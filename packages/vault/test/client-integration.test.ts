/**
 * 本番ビルドの Wasm、実際の入口 `worker.ts`、`worker_threads` を使う、公開の API の結合テスト。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, describe, test } from "node:test";
import { VaultClient, type VaultSession } from "../src/client.ts";
import { readVaultMetadata } from "../src/codec.ts";
import { VaultError, type VaultErrorCode } from "../src/errors.ts";
import { createThreadPort, type ThreadPort } from "./support/thread-port.ts";
import { WASM_URL } from "./support/wasm.ts";

const encoder = new TextEncoder();
const MASTER_PASSWORD = "correct horse battery staple";
const text = (value: string) => encoder.encode(value);
const decode = (value: Uint8Array | undefined) => new TextDecoder().decode(value);

const rejectsVault = (code: VaultErrorCode) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

describe("公開の API と本番の Wasm", { timeout: 120_000 }, () => {
  const ports: ThreadPort[] = [];
  let client: VaultClient;

  before(async () => {
    const module = new WebAssembly.Module(readFileSync(WASM_URL));
    client = await VaultClient.load(
      { module },
      {
        createWorker: () => {
          const port = createThreadPort();
          ports.push(port);
          return port;
        },
      },
    );
  });

  after(() => {
    // 失敗したテストの Worker が、プロセスを引き止めないようにする。
    for (const port of ports) {
      port.terminate();
    }
  });

  /** 新しい Vault を作り、リカバリーコードの複製とともに返す。 */
  async function create() {
    const password = text(MASTER_PASSWORD);
    let recoveryCode = new Uint8Array(0);
    let passed: Uint8Array | undefined;
    const created = await client.createVault(password, (code) => {
      passed = code;
      recoveryCode = code.slice();
    });
    assert.deepEqual(password, new Uint8Array(password.length));
    assert.ok(passed);
    assert.deepEqual(passed, new Uint8Array(passed.length));
    return { ...created, recoveryCode };
  }

  async function open(vault: Uint8Array): Promise<VaultSession> {
    return client.openVault(vault);
  }

  test("作成から、解錠、追加、取得、更新、削除、保存、読み込み直しまでに成功", async () => {
    const created = await create();
    assert.equal(created.recoveryCode.length, 35);
    assert.deepEqual(created.metadata, readVaultMetadata(created.vault));

    const session = await open(created.vault);
    assert.deepEqual(session.metadata, created.metadata);
    await assert.rejects(session.listEntries(), rejectsVault("invalidState"));
    await assert.rejects(
      session.unlockWithPassword(text("wrong")),
      rejectsVault("authenticationFailed"),
    );
    await session.unlockWithPassword(text(MASTER_PASSWORD));
    assert.deepEqual(await session.listEntries(), []);

    const entryId = await session.upsertEntry(
      {
        title: text("銀行"),
        username: text("Alice"),
        password: text("canary-password"),
        url: text("https://example.com"),
        notes: text("canary-notes"),
      },
      { now: 1_700_000_000n },
    );
    assert.match(entryId, /^[0-9a-f]{32}$/);

    const [entry, ...rest] = await session.listEntries();
    assert.deepEqual(rest, []);
    assert.ok(entry);
    assert.equal(entry.entryId, entryId);
    assert.equal(decode(entry.title), "銀行");
    // ユーザー名は PRECIS の UsernameCaseMapped で小文字にそろう。
    assert.equal(decode(entry.username), "alice");
    assert.equal(decode(entry.url), "https://example.com");
    assert.equal(entry.updatedAt, 1_700_000_000n);
    assert.deepEqual(entry.secretFields, { password: true, totp: false, notes: true });

    let leaked: Uint8Array | undefined;
    const password = await session.withSecretField(entryId, "password", (value) => {
      leaked = value;
      return decode(value);
    });
    assert.equal(password, "canary-password");
    assert.ok(leaked);
    assert.deepEqual(leaked, new Uint8Array(leaked.length));
    await assert.rejects(
      session.withSecretField(entryId, "totp", () => {}),
      rejectsVault("invalidParameter"),
    );

    await session.upsertEntry(
      { password: new Uint8Array(0), totp: text("JBSWY3DPEHPK3PXP") },
      {
        entryId,
        now: 1_700_000_100n,
      },
    );
    const [updated] = await session.listEntries();
    assert.deepEqual(updated?.secretFields, { password: false, totp: true, notes: true });
    assert.equal(updated?.updatedAt, 1_700_000_100n);

    const other = await session.upsertEntry({ title: text("other") });
    await session.deleteEntry(other);
    await assert.rejects(session.deleteEntry(other), rejectsVault("invalidParameter"));

    const epoch = session.metadata.epoch;
    await assert.rejects(session.seal(epoch + 1n), rejectsVault("rollbackDetected"));
    const sealed = await session.seal(epoch);
    assert.equal(sealed.metadata.epoch, epoch + 1n);
    assert.deepEqual(sealed.metadata, readVaultMetadata(sealed.vault));
    assert.deepEqual(session.metadata, sealed.metadata);
    await assert.rejects(session.seal(epoch), rejectsVault("rollbackDetected"));
    await session.lock();

    const reopened = await open(sealed.vault);
    await reopened.unlockWithRecoveryCode(created.recoveryCode);
    const entries = await reopened.listEntries();
    assert.deepEqual(
      entries.map((item) => item.entryId),
      [entryId],
    );
    assert.equal(
      await reopened.withSecretField(entryId, "totp", (value) => decode(value)),
      "JBSWY3DPEHPK3PXP",
    );
    await reopened.close();
  });

  test("形式の誤った Vault の読み込みは executionFailed で、Worker を停止する", async () => {
    const before = ports.length;
    await assert.rejects(open(text("not a vault")), rejectsVault("executionFailed"));
    const port = ports[before];
    assert.ok(port);
    assert.notEqual(port.receivedAtTerminate, undefined);
    await port.exited;
  });

  test("正準化で拒否されるパスワードの作成は invalidParameter になる", async () => {
    await assert.rejects(
      client.createVault(new Uint8Array(0), () => {
        assert.fail("コールバックの呼び出しは想定外。");
      }),
      rejectsVault("invalidParameter"),
    );
  });

  test("await using のスコープを抜けると Worker を停止する", async () => {
    const created = await create();
    const before = ports.length;
    {
      await using session = await open(created.vault);
      await session.unlockWithPassword(text(MASTER_PASSWORD));
    }
    const port = ports[before];
    assert.ok(port);
    assert.notEqual(port.receivedAtTerminate, undefined);
    await port.exited;
  });
});
