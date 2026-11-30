/**
 * CLI との相互運用テストで、SDK の側の操作を行うスクリプト。
 *
 * CLI の結合テスト `crates/fidelogic-cli/tests/sdk_interop.rs` が起動する。
 * 本番ビルドの Wasm と実際の入口 `worker.ts` を、公開の API から使う。
 * 扱うパスワードとリカバリーコードは、テスト専用で秘密ではない。
 *
 * ```text
 * node interop-driver.ts edit-fixture <フィクスチャの名前> <変更なしの保存先> <編集後の保存先>
 * node interop-driver.ts save-stale <古い Vault> <新しい Vault> <保存先>
 * node interop-driver.ts create <保存先> <リカバリーコードの保存先>
 * node interop-driver.ts verify <Vault> <export の JSON> <パスワードのファイル> <リカバリーコードのファイル>
 * ```
 *
 * 成功した場合は、標準出力に `完了: <操作>` を書く。失敗した場合は、例外で終了する。
 */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { VaultClient, type VaultSession } from "../../src/client.ts";
import { type EntrySummary, readVaultMetadata, type SecretFieldName } from "../../src/codec.ts";
import { VaultError } from "../../src/errors.ts";
import { createThreadPort, type ThreadPort } from "./thread-port.ts";
import { WASM_URL } from "./wasm.ts";

/** フィクスチャの置き場所。 */
const FIXTURE_DIR = new URL("../../../../tests/vectors/interop/", import.meta.url);

/** `fixtures.json` のうち、このスクリプトが使う項目。 */
interface Fixture {
  readonly name: string;
  readonly vault_file: string;
  readonly export_file: string;
  readonly master_password_input: string;
  readonly recovery_code: string;
}

/** `fidelogic-cli export` の出力のうち、SDK から読める項目。 */
interface ExportedEntry {
  readonly id: string;
  readonly title?: string;
  readonly username?: string;
  readonly password?: string;
  readonly url?: string;
  readonly totp?: string;
  readonly notes?: string;
  readonly updated_at?: number;
}

const SECRET_FIELDS: readonly SecretFieldName[] = ["password", "totp", "notes"];

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const text = (value: string) => encoder.encode(value);

const ports: ThreadPort[] = [];

function readFixtures(): readonly Fixture[] {
  const document = JSON.parse(readFileSync(new URL("fixtures.json", FIXTURE_DIR), "utf8")) as {
    fixtures: Fixture[];
  };
  return document.fixtures;
}

function findFixture(name: string): Fixture {
  const fixture = readFixtures().find((item) => item.name === name);
  assert.ok(fixture, `フィクスチャ ${name} の検索に失敗。`);
  return fixture;
}

/** すべてのフィクスチャに共通の、正準化前のマスターパスワード。 */
function passwordInput(): string {
  const [first] = readFixtures();
  assert.ok(first);
  return first.master_password_input;
}

function readExport(path: string | URL): readonly ExportedEntry[] {
  const document = JSON.parse(readFileSync(path, "utf8")) as { entries: ExportedEntry[] };
  return document.entries;
}

/** CLI のテストが書いた 1 行のファイルを、末尾の改行を除いて読む。 */
function readLine(path: string): string {
  return readFileSync(path, "utf8").replace(/\n$/, "");
}

/** Vault を開き、解錠して `use` に渡す。終了時に施錠する。 */
async function withSession<T>(
  client: VaultClient,
  vault: Uint8Array,
  unlock: (session: VaultSession) => Promise<void>,
  use: (session: VaultSession) => Promise<T>,
): Promise<T> {
  const session = await client.openVault(vault);
  await unlock(session);
  const result = await use(session);
  await session.lock();
  return result;
}

const byPassword = (password: string) => (session: VaultSession) =>
  session.unlockWithPassword(text(password));
const byRecoveryCode = (code: string) => (session: VaultSession) =>
  session.unlockWithRecoveryCode(text(code));

function decodeOptional(value: Uint8Array | undefined): string | undefined {
  return value === undefined ? undefined : decoder.decode(value);
}

/** セッションから読める内容が、`export` の出力と順序を含めて一致することを確かめる。 */
async function assertMatchesExport(
  session: VaultSession,
  expected: readonly ExportedEntry[],
): Promise<void> {
  const entries: EntrySummary[] = await session.listEntries();
  assert.deepEqual(
    entries.map((entry) => entry.entryId),
    expected.map((entry) => entry.id),
    "エントリの識別子の一致の確認に失敗。",
  );
  for (const [index, entry] of entries.entries()) {
    const wanted = expected[index];
    assert.ok(wanted);
    const label = `エントリ ${entry.entryId} の`;
    for (const name of ["title", "username", "url"] as const) {
      assert.equal(
        decodeOptional(entry[name]),
        wanted[name],
        `${label} ${name} の一致の確認に失敗。`,
      );
    }
    assert.equal(
      entry.updatedAt,
      wanted.updated_at === undefined ? undefined : BigInt(wanted.updated_at),
      `${label}更新日時の一致の確認に失敗。`,
    );
    for (const name of SECRET_FIELDS) {
      assert.equal(
        entry.secretFields[name],
        wanted[name] !== undefined,
        `${label} ${name} の有無の一致の確認に失敗。`,
      );
      if (wanted[name] !== undefined) {
        const value = await session.withSecretField(entry.entryId, name, (bytes) =>
          decoder.decode(bytes),
        );
        assert.equal(value, wanted[name], `${label} ${name} の一致の確認に失敗。`);
      }
    }
  }
}

/**
 * フィクスチャを解錠して内容を確かめ、変更なしの保存と、更新、削除、追加をした保存を、別々のセッションで行う。
 *
 * 変更なしの保存は、保存の処理を 1 回だけ通る。偶数回の暗号化し直しで元に戻る誤り (順序の反転など) を、
 * 編集後の保存だけでは区別できないためである。
 * 変更する値は、CLI の結合テストが期待値として同じものを持つ。
 */
async function editFixture(
  client: VaultClient,
  name: string,
  unchangedOutput: string,
  editedOutput: string,
): Promise<void> {
  const fixture = findFixture(name);
  const vault = readFileSync(new URL(fixture.vault_file, FIXTURE_DIR));
  const expected = readExport(new URL(fixture.export_file, FIXTURE_DIR));

  await withSession(client, vault, byRecoveryCode(fixture.recovery_code), async (session) => {
    await assertMatchesExport(session, expected);
    const sealed = await session.seal(readVaultMetadata(vault).epoch);
    writeFileSync(unchangedOutput, sealed.vault, { mode: 0o600 });
  });

  await withSession(client, vault, byPassword(fixture.master_password_input), async (session) => {
    await assertMatchesExport(session, expected);
    const [, updated, removed] = expected;
    assert.ok(updated && removed);
    await session.upsertEntry(
      {
        title: text("SDK で更新したメモ"),
        username: text("Carol@Example.COM"),
        password: text("cafe\u{0301}\u{3000}pass"),
        url: text("https://sdk.example.com/path"),
        // 長さ 0 はフィールドの削除である。
        totp: new Uint8Array(0),
      },
      { entryId: updated.id, now: 1_800_000_000n },
    );
    await session.upsertEntry(
      {
        title: text("SDK で追加"),
        username: text("Dave"),
        password: text("pa\u{0308}ss"),
        url: text("https://added.example.com"),
        totp: text("otpauth://totp/SDK?secret=JBSWY3DPEHPK3PXP"),
        notes: text(longNotes()),
      },
      { now: 1_800_000_001n },
    );
    // 追加の後に削除し、末尾でないエントリを対象にする。末尾を消す誤りと区別するためである。
    await session.deleteEntry(removed.id);
    const sealed = await session.seal(readVaultMetadata(vault).epoch);
    writeFileSync(editedOutput, sealed.vault, { mode: 0o600 });
  });
}

/** 複数のチャンクに分かれる長さのメモ。改行を含む。 */
function longNotes(): string {
  return Array.from({ length: 8 }, (_, index) => `${index + 1} 行目: SDK で書いたメモ。\n`).join(
    "",
  );
}

/**
 * 保管先の世代として `expectedEpoch` を指定した保存が、巻き戻しの検知で拒否されることを確かめる。
 *
 * 拒否の後に、同じセッションで正しい世代を指定した保存が成功することも確かめる。出力は書き出さない。
 */
async function assertRollbackDetected(
  client: VaultClient,
  vault: Uint8Array,
  expectedEpoch: bigint,
): Promise<void> {
  await withSession(client, vault, byPassword(passwordInput()), async (session) => {
    await session.upsertEntry({ title: text("書き出さない変更") }, { now: 1_800_000_002n });
    await assert.rejects(
      session.seal(expectedEpoch),
      (error) => error instanceof VaultError && error.code === "rollbackDetected",
      `世代 ${expectedEpoch} を指定した保存の拒否の確認に失敗。`,
    );
    const { epoch } = readVaultMetadata(vault);
    assert.equal(
      session.metadata.epoch,
      epoch,
      "拒否の後にセッションの世代が変わらないことの確認に失敗。",
    );
    const sealed = await session.seal(epoch);
    assert.equal(sealed.metadata.epoch, epoch + 1n, "拒否の後の保存の世代の確認に失敗。");
  });
}

/**
 * 古い Vault と新しい Vault の世代を食い違わせた保存が拒否され、新しい Vault の開き直しでは保存できることを確かめる。
 */
async function saveStale(
  client: VaultClient,
  olderPath: string,
  newerPath: string,
  output: string,
): Promise<void> {
  const older = readFileSync(olderPath);
  const newer = readFileSync(newerPath);
  const olderEpoch = readVaultMetadata(older).epoch;
  const newerEpoch = readVaultMetadata(newer).epoch;
  assert.ok(olderEpoch < newerEpoch, "2 つの Vault の世代の前後の確認に失敗。");

  // 読み込みの後に保管先が進んだ場合と、保管先が巻き戻った場合である。
  await assertRollbackDetected(client, older, newerEpoch);
  await assertRollbackDetected(client, newer, olderEpoch);

  await withSession(client, newer, byPassword(passwordInput()), async (session) => {
    await session.upsertEntry({ title: text("開き直して保存") }, { now: 1_800_000_003n });
    const sealed = await session.seal(newerEpoch);
    writeFileSync(output, sealed.vault, { mode: 0o600 });
  });
}

/** Vault を作成し、エントリを 2 件追加して保存する。 */
async function create(client: VaultClient, output: string, codeOutput: string): Promise<void> {
  const created = await client.createVault(text(passwordInput()), (code) => {
    writeFileSync(codeOutput, code, { mode: 0o600 });
  });
  await withSession(client, created.vault, byPassword(passwordInput()), async (session) => {
    await session.upsertEntry(
      {
        title: text("SDK の銀行"),
        username: text("Alice@Example.com"),
        password: text("cafe\u{0301}\u{3000}secret"),
        url: text("https://bank.example.com"),
        totp: text("otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP"),
        notes: text(longNotes()),
      },
      { now: 1_800_000_000n },
    );
    await session.upsertEntry(
      { title: text("SDK の削除対象"), password: text("to-be-deleted") },
      { now: 1_800_000_001n },
    );
    const sealed = await session.seal(created.metadata.epoch);
    writeFileSync(output, sealed.vault, { mode: 0o600 });
  });
}

/** パスワードとリカバリーコードのそれぞれで解錠し、内容が `export` の出力と一致することを確かめる。 */
async function verify(
  client: VaultClient,
  vaultPath: string,
  exportPath: string,
  passwordPath: string,
  codePath: string,
): Promise<void> {
  const vault = readFileSync(vaultPath);
  const expected = readExport(exportPath);
  assert.ok(expected.length > 0, "比較するエントリがあることの確認に失敗。");
  for (const unlock of [byPassword(readLine(passwordPath)), byRecoveryCode(readLine(codePath))]) {
    await withSession(client, vault, unlock, (session) => assertMatchesExport(session, expected));
  }
}

async function run(command: string | undefined, args: readonly string[]): Promise<void> {
  const client = await VaultClient.load(
    { module: new WebAssembly.Module(readFileSync(WASM_URL)) },
    {
      createWorker: () => {
        const port = createThreadPort();
        ports.push(port);
        return port;
      },
    },
  );
  const [first, second, third, fourth] = args;
  if (command === "edit-fixture" && args.length === 3) {
    await editFixture(client, first!, second!, third!);
  } else if (command === "save-stale" && args.length === 3) {
    await saveStale(client, first!, second!, third!);
  } else if (command === "create" && args.length === 2) {
    await create(client, first!, second!);
  } else if (command === "verify" && args.length === 4) {
    await verify(client, first!, second!, third!, fourth!);
  } else {
    assert.fail(`引数の解釈に失敗: ${command} (${args.length} 個)`);
  }
}

const [command, ...args] = process.argv.slice(2);
try {
  await run(command, args);
  process.stdout.write(`完了: ${command}\n`);
} finally {
  // 失敗したセッションの Worker が、プロセスを引き止めないようにする。
  for (const port of ports) {
    port.terminate();
  }
}
