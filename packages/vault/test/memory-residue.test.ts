/**
 * 本番ビルドの Wasm の線形メモリと、JS のヒープに、秘密と鍵が残らないことを確かめる。
 *
 * Worker の代わりに、同じプロセスで `serveSession` を動かす足場 (`support/capture-port.ts`) を使い、
 * `terminate()` の直前に線形メモリの全体を複製して走査する。セッションの各操作の後も、DEK を除いた値で走査する。
 * 走査の仕組みはテストだけにあり、`src/` と Wasm には無い。
 * 探す値は、秘密そのものに加え、導出した鍵、XChaCha20 のサブキーと Poly1305 の鍵、HMAC の中間値、
 * 鍵導出の作業メモリの末尾のブロックである。
 *
 * JS のヒープは、`node:v8` のヒープスナップショットで確かめる。スナップショットは型付き配列の中身を含まないため、
 * 対象は、秘密を文字列にして残すことと、停止した Worker のインスタンスへの参照を保つことである。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { argon2Sync, createDecipheriv, createHash, createHmac, getRandomValues } from "node:crypto";
import { readFileSync } from "node:fs";
import { before, describe, test } from "node:test";
import { VaultClient, type VaultSession } from "../src/client.ts";
import type { EntryFields, EntrySummary, SecretFieldName } from "../src/codec.ts";
import { VaultError } from "../src/errors.ts";
import type { WorkerPort } from "../src/protocol.ts";
import { SessionWorkerError } from "../src/session-worker.ts";
import { type CapturedWorker, createCapturePort } from "./support/capture-port.ts";
import {
  blake2b,
  type Canary,
  countHeapObjects,
  createScanner,
  findRecomputableBlock,
  formsOf,
  type Hit,
  hchacha20,
  hmacPaddedKey,
  indexOfBytes,
  PAGE,
  sha256Midstate,
  takeHeapSnapshot,
} from "./support/residue.ts";
import { WASM_URL } from "./support/wasm.ts";

/** Wasm の Slot 0 の Argon2id のメモリ (KiB)。`kdf.rs` の `DEFAULT_WASM_M_COST` である。反復は 1、並列度は 1。 */
const ARGON2_MEMORY_KIB = 47_104;
/** Slot 2 の HKDF の `info`。 */
const SLOT2_INFO = new TextEncoder().encode("fidelogic-slot2-recovery-hkdf-sha256-kek-v1");
const FIELD_NAMES = ["title", "username", "password", "url", "totp", "notes"] as const;
const SECRET_FIELDS: readonly SecretFieldName[] = ["password", "totp", "notes"];
const ALPHABET = new TextEncoder().encode(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
);
/** `username` は PRECIS の `UsernameCaseMapped` で小文字になるため、正準化で変わらない文字だけを使う。 */
const LOWERCASE_ALPHABET = new TextEncoder().encode("abcdefghijklmnopqrstuvwxyz0123456789");
/** ヒープスナップショットで数える、Wasm のインスタンスと線形メモリのオブジェクトの名前。 */
const WASM_OBJECTS = ["Instance", "Memory"] as const;

type FieldValues = Record<(typeof FIELD_NAMES)[number], Uint8Array<ArrayBuffer>>;

/** 英数字のカナリアを作る。文字列を経由しないため、テスト自身はヒープに文字列を残さない。 */
function canaryText(length = 24, alphabet = ALPHABET): Uint8Array<ArrayBuffer> {
  return getRandomValues(new Uint8Array(length)).map((byte) => alphabet[byte % alphabet.length]!);
}

/** 各フィールドのカナリア。値は正準化で変わらないため、Wasm が保存する値と一致する。 */
function fieldCanaries(): FieldValues {
  return Object.fromEntries(
    FIELD_NAMES.map((name) => [
      name,
      canaryText(24, name === "username" ? LOWERCASE_ALPHABET : ALPHABET),
    ]),
  ) as FieldValues;
}

/** 一覧の値が、エントリのカナリアと一致することを確かめる。 */
function assertSummary(summary: EntrySummary | undefined, values: FieldValues): void {
  assert.ok(summary);
  for (const name of ["title", "username", "url"] as const) {
    assert.deepEqual(summary[name], values[name], name);
  }
}

const rejectsWith = (code: string) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

/** SDK は渡した値を消去しうるため、複製を渡す。 */
function copyFields(fields: Partial<FieldValues>): EntryFields {
  return Object.fromEntries(
    Object.entries(fields).map(([name, value]) => [name, value.slice()]),
  ) as EntryFields;
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const hmac = (key: Uint8Array, message: Uint8Array) =>
  new Uint8Array(createHmac("sha256", key).update(message).digest());
const sha256 = (...parts: Uint8Array[]) => {
  const hash = createHash("sha256");
  for (const part of parts) {
    hash.update(part);
  }
  return new Uint8Array(hash.digest());
};

/**
 * XChaCha20 の鍵流を、ブロックの番号 `counter` から `length` バイト求める。
 * XChaCha20-Poly1305 では、ブロック 0 の先頭 32 バイトが Poly1305 の鍵で、本文の鍵流はブロック 1 から始まる。
 */
function xchacha20Keystream(
  key: Uint8Array,
  nonce: Uint8Array,
  counter: number,
  length: number,
): Uint8Array {
  const iv = new Uint8Array(16);
  new DataView(iv.buffer).setUint32(0, counter, true);
  iv.set(nonce.subarray(16, 24), 8);
  const cipher = createDecipheriv("chacha20", hchacha20(key, nonce.subarray(0, 16)), iv);
  return new Uint8Array(cipher.update(new Uint8Array(length)));
}

/** XChaCha20 で、Poly1305 のタグを確かめずに復号する。 */
function xchacha20Decrypt(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  const keystream = xchacha20Keystream(key, nonce, 1, ciphertext.length);
  return ciphertext.map((byte, index) => byte ^ keystream[index]!);
}

/** 一致の一覧を、値の中身を含めずに表す。 */
function describeHits(hits: readonly Hit[]): string {
  return hits
    .map((hit) => `${hit.label} [${hit.form}] ${hit.windows} 窓 @${hit.address}`)
    .join("\n");
}

describe("線形メモリとヒープの残留", { timeout: 300_000 }, () => {
  const workers: CapturedWorker[] = [];
  const password = canaryText();
  const wrongPassword = canaryText();
  const entryA = fieldCanaries();
  const entryB = fieldCanaries();
  const entryAUpdated = fieldCanaries();
  /** ヒープの検査の対照。解錠中だけ文字列として保持する。 */
  const control = canaryText();
  let recoveryCode = new Uint8Array(0);
  let vault = new Uint8Array(0);
  let unlockedMemory: Uint8Array | undefined;
  let heapBefore: Buffer = Buffer.alloc(0);
  let heapUnlocked: Buffer = Buffer.alloc(0);
  let heapAfter: Buffer = Buffer.alloc(0);
  /** 施錠の後もアプリがセッションを保持する場合を見るため、施錠と停止の後のスナップショットまで保持する。 */
  const retainedSessions: VaultSession[] = [];
  /** 解錠中の各操作の後の走査の結果。複製を保持しないよう、その場で走査する。 */
  const checkpoints: Array<{
    readonly label: string;
    readonly hits: Hit[];
    readonly blocks: string[];
  }> = [];

  /**
   * 直前の操作の後の線形メモリを、DEK 以外のカナリアで走査する。DEK は解錠中に線形メモリにある。
   * 各操作のスタックの消去が外れた場合は、後の操作が同じ範囲を消去する前に、ここで検出する。
   * `keks` の KEK を再計算できる作業メモリのブロックも探す。
   */
  function checkpoint(label: string, keks: ReadonlyArray<"kek0" | "wrongKek0"> = []): void {
    const memory = workers.at(-1)?.copyMemory();
    assert.ok(memory, label);
    const hits = createScanner(canaries().filter((canary) => canary.label !== "DEK"))(memory);
    const blocks = keks.filter((name) => findRecomputableBlock(memory, deriveKeys()[name]) >= 0);
    checkpoints.push({ label, hits, blocks });
  }

  async function create(client: VaultClient): Promise<void> {
    const created = await client.createVault(password.slice(), (code) => {
      recoveryCode = code.slice();
    });
    vault = created.vault;
  }

  /** 誤ったパスワードの後に正しいパスワードで解錠し、すべての操作を通して保存し、施錠する。保存した Vault を返す。 */
  async function usePassword(client: VaultClient): Promise<Uint8Array> {
    const session = await client.openVault(vault);
    retainedSessions.push(session);
    await assert.rejects(
      session.unlockWithPassword(wrongPassword.slice()),
      rejectsWith("authenticationFailed"),
    );
    checkpoint("誤ったパスワードでの解錠の失敗", ["wrongKek0"]);
    await session.unlockWithPassword(password.slice());
    checkpoint("パスワードでの解錠", ["kek0"]);
    const first = await session.upsertEntry(copyFields(entryA), { now: 1n });
    const second = await session.upsertEntry(copyFields(entryB), { now: 2n });
    checkpoint("エントリの追加");
    // 一覧と取得の値がカナリアと一致することは、フィールドのカナリアが保存後の値を探すことの対照である。
    const summaries = await session.listEntries();
    assert.equal(summaries.length, 2);
    assertSummary(
      summaries.find((summary) => summary.entryId === first),
      entryA,
    );
    checkpoint("一覧");
    for (const field of SECRET_FIELDS) {
      await session.withSecretField(first, field, (value) =>
        assert.deepEqual(value, entryA[field]),
      );
    }
    checkpoint("秘密の取得");
    await session.upsertEntry(copyFields(entryAUpdated), {
      entryId: first,
      now: 3n,
    });
    checkpoint("エントリの更新");
    await session.deleteEntry(second);
    checkpoint("エントリの削除");
    const sealed = await session.seal(session.metadata.epoch);
    checkpoint("保存");
    unlockedMemory = workers.at(-1)?.copyMemory();
    let held: string | undefined = new TextDecoder().decode(control);
    heapUnlocked = await takeHeapSnapshot();
    assert.equal(held.length, control.length);
    held = undefined;
    await session.lock();
    return sealed.vault;
  }

  /** リカバリーコードで解錠し、一覧と取得の後に `close()` で閉じる。 */
  async function useRecoveryCode(client: VaultClient, sealed: Uint8Array): Promise<void> {
    const session = await client.openVault(sealed);
    retainedSessions.push(session);
    await session.unlockWithRecoveryCode(recoveryCode.slice());
    checkpoint("リカバリーコードでの解錠");
    // 更新と削除が保存に反映されていることも確かめる。
    const summaries = await session.listEntries();
    assert.equal(summaries.length, 1);
    const [entry] = summaries;
    assertSummary(entry, entryAUpdated);
    checkpoint("リカバリーコードのセッションの一覧");
    for (const field of SECRET_FIELDS) {
      await session.withSecretField(entry!.entryId, field, (value) =>
        assert.deepEqual(value, entryAUpdated[field]),
      );
    }
    checkpoint("リカバリーコードのセッションの秘密の取得");
    await session.close();
  }

  before(async () => {
    const client = await VaultClient.load(
      { module: new WebAssembly.Module(readFileSync(WASM_URL)) },
      {
        createWorker: () => createCapturePort((worker) => workers.push(worker)),
      },
    );
    heapBefore = await takeHeapSnapshot();
    await create(client);
    const sealed = await usePassword(client);
    await useRecoveryCode(client, sealed);
    heapAfter = await takeHeapSnapshot();
    assert.equal(retainedSessions.length, 2);
    retainedSessions.length = 0;
  });

  let derived: ReturnType<typeof computeKeys> | undefined;
  function deriveKeys() {
    derived ??= computeKeys();
    return derived;
  }

  /** 作成の Worker の乱数から、鍵と中間値を求める。乱数の順は `vault_create` の呼び出しの順である。 */
  function computeKeys() {
    const [creator] = workers;
    assert.ok(creator);
    const [recoverySecret, dek, salt0, nonce0, salt2, nonce2] = creator.randoms;
    assert.deepEqual(
      creator.randoms.slice(0, 6).map((random) => random.length),
      [16, 32, 16, 24, 32, 24],
    );
    const slot0Kek = (message: Uint8Array) =>
      new Uint8Array(
        argon2Sync("argon2id", {
          message,
          nonce: salt0!,
          parallelism: 1,
          tagLength: 32,
          memory: ARGON2_MEMORY_KIB,
          passes: 1,
        }),
      );
    const kek0 = slot0Kek(password);
    const wrongKek0 = slot0Kek(wrongPassword);
    const canonicalCode = recoveryCode.filter((byte) => byte !== 0x2d);
    const prk2 = hmac(salt2!, canonicalCode);
    const kek2 = hmac(prk2, concat(SLOT2_INFO, Uint8Array.of(1)));
    return {
      recoverySecret: recoverySecret!,
      dek: dek!,
      salt0: salt0!,
      nonce0: nonce0!,
      salt2: salt2!,
      nonce2: nonce2!,
      kek0,
      wrongKek0,
      canonicalCode,
      prk2,
      kek2,
    };
  }

  /**
   * 残ってはならない値。秘密、導出した鍵、HMAC の中間値、エントリのフィールドと、
   * 鍵と記録した nonce の組ごとの XChaCha20 のサブキーと Poly1305 の鍵、KEK の本文の鍵流の先頭 32 バイトである。
   */
  function canaries(): Canary[] {
    const keys = deriveKeys();
    const list: Canary[] = [
      { label: "マスターパスワード", value: password },
      { label: "誤ったパスワード", value: wrongPassword },
      { label: "リカバリーコード", value: recoveryCode },
      { label: "リカバリーコード (区切りなし)", value: keys.canonicalCode },
      { label: "リカバリーコードの乱数", value: keys.recoverySecret },
      { label: "DEK", value: keys.dek },
      { label: "Slot 0 の KEK", value: keys.kek0 },
      {
        label: "誤ったパスワードから導出した Slot 0 の KEK",
        value: keys.wrongKek0,
      },
      { label: "Slot 2 の PRK", value: keys.prk2 },
      { label: "Slot 2 の KEK", value: keys.kek2 },
      {
        label: "Slot 2 の PRK の導出の内側のハッシュ",
        value: sha256(hmacPaddedKey(keys.salt2, 0x36), keys.canonicalCode),
      },
      {
        label: "Slot 2 の KEK の導出の内側のハッシュ",
        value: sha256(hmacPaddedKey(keys.prk2, 0x36), SLOT2_INFO, Uint8Array.of(1)),
      },
      {
        label: "Slot 2 の PRK の HMAC の内側の状態",
        value: sha256Midstate(hmacPaddedKey(keys.prk2, 0x36)),
      },
      {
        label: "Slot 2 の PRK の HMAC の外側の状態",
        value: sha256Midstate(hmacPaddedKey(keys.prk2, 0x5c)),
      },
    ];
    const nonces = workers.flatMap((worker) =>
      worker.randoms.filter((random) => random.length === 24),
    );
    for (const [name, key] of [
      ["DEK", keys.dek],
      ["Slot 0 の KEK", keys.kek0],
      ["誤ったパスワードから導出した Slot 0 の KEK", keys.wrongKek0],
      ["Slot 2 の KEK", keys.kek2],
    ] as const) {
      nonces.forEach((nonce, index) => {
        list.push(
          {
            label: `${name} のサブキー (nonce ${index})`,
            value: hchacha20(key, nonce.subarray(0, 16)),
          },
          {
            label: `${name} の Poly1305 の鍵 (nonce ${index})`,
            value: xchacha20Keystream(key, nonce, 0, 32),
          },
        );
        // 平文がゼロの区間の暗号文は鍵流そのものである。暗号文は公開の値のため、本文の鍵流は、
        // 平文が乱数の DEK である KEK の包みだけで探す。
        if (key !== keys.dek) {
          list.push({
            label: `${name} の本文の鍵流の先頭 (nonce ${index})`,
            value: xchacha20Keystream(key, nonce, 1, 32),
          });
        }
      });
    }
    for (const [entry, values] of [
      ["A", entryA],
      ["B", entryB],
      ["A の更新", entryAUpdated],
    ] as const) {
      for (const name of FIELD_NAMES) {
        list.push({
          label: `エントリ ${entry} の ${name}`,
          value: values[name],
        });
      }
    }
    return list;
  }

  /** ヒープに文字列として残ってはならない値。 */
  function canaryTexts(): Array<readonly [label: string, value: Uint8Array]> {
    return [
      ["マスターパスワード", password],
      ["誤ったパスワード", wrongPassword],
      ["リカバリーコード", recoveryCode],
      ["リカバリーコード (区切りなし)", deriveKeys().canonicalCode],
      ...[entryA, entryB, entryAUpdated].flatMap((values, entry) =>
        FIELD_NAMES.map((name) => [`エントリ ${entry} の ${name}`, values[name]] as const),
      ),
    ];
  }

  test("3 つの Worker が停止し、停止の直前の線形メモリを複製済み", () => {
    assert.equal(workers.length, 3);
    for (const worker of workers) {
      assert.ok(worker.final);
      assert.equal(worker.copyMemory(), undefined);
    }
  });

  test("鍵の計算は Vault の Slot 0 と Slot 2 の DEK の包みに一致 (対照)", () => {
    const keys = deriveKeys();
    // 包みは、ソルト、nonce (24 バイト)、DEK の暗号文 (32 バイト)、タグの順に並ぶ。
    for (const [kek, salt, nonce] of [
      [keys.kek0, keys.salt0, keys.nonce0],
      [keys.kek2, keys.salt2, keys.nonce2],
    ] as const) {
      const at = indexOfBytes(vault, salt);
      assert.ok(at >= 0);
      const start = at + salt.length;
      assert.deepEqual(vault.subarray(start, start + 24), nonce);
      assert.deepEqual(
        xchacha20Decrypt(kek, nonce, vault.subarray(start + 24, start + 56)),
        keys.dek,
      );
    }
    for (const secret of [keys.recoverySecret, keys.dek]) {
      assert.equal(indexOfBytes(vault, secret), -1);
    }
  });

  test("BLAKE2b と SHA-256 の中間状態の実装は Node.js の計算に一致 (対照)", () => {
    for (const length of [0, 1, 127, 128, 129, 1028]) {
      const input = getRandomValues(new Uint8Array(length));
      assert.deepEqual(
        blake2b(input, 64),
        new Uint8Array(createHash("blake2b512").update(input).digest()),
      );
    }
    // Node.js は BLAKE2b の出力長を指定できないため、32 バイトの出力は参照値と比べる。
    // 入力は `i & 0xff` の列で、参照値は Python の `hashlib.blake2b(digest_size=32)` で求めた。
    for (const [length, expected] of [
      [0, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"],
      [3, "3d8c3d594928271f44aad7a04b177154806867bcf918e1549c0bc16f9da2b09b"],
      [1028, "64a7891133a87d13886a0ca2cf351cca4933a34c189d9c9a491fb35e5dccdd51"],
    ] as const) {
      const input = Uint8Array.from({ length }, (_, index) => index & 0xff);
      assert.equal(Buffer.from(blake2b(input, 32)).toString("hex"), expected);
    }
    // 55 バイトの入力は、パディングを含めて 1 ブロックに収まる。
    const message = getRandomValues(new Uint8Array(55));
    const block = new Uint8Array(64);
    block.set(message);
    block[55] = 0x80;
    new DataView(block.buffer).setUint32(60, 55 * 8, false);
    assert.deepEqual(sha256Midstate(block), sha256(message));
  });

  test("解錠中の線形メモリでは DEK を検出 (走査の対照)", () => {
    assert.ok(unlockedMemory);
    const hits = createScanner([{ label: "DEK", value: deriveKeys().dek }])(unlockedMemory);
    // 32 バイトの値の 8 バイトの窓は 25 個ある。
    assert.ok(hits.some((hit) => hit.form === "そのまま" && hit.windows >= 25));
  });

  test("埋め込んだ値を、すべての形で、区画の境界と末尾でも検出 (走査の対照)", () => {
    // 先頭の 3 バイトをゼロにし、すべてゼロの区画の末尾から始まる値も見る。
    const value = getRandomValues(new Uint8Array(32)).fill(0, 0, 3);
    const scan = createScanner([{ label: "対照", value }]);
    const length = 3 * PAGE + 100;
    for (const [form, bytes] of formsOf(value)) {
      for (const at of [PAGE - 3, 2 * PAGE - 4, length - bytes.length]) {
        const memory = new Uint8Array(length);
        memory.set(bytes, at);
        const hits = scan(memory);
        assert.ok(
          hits.some(
            (hit) => hit.form === form && hit.address === at && hit.windows === bytes.length - 7,
          ),
          `${form} @${at}`,
        );
      }
    }
  });

  test("埋め込んだ末尾のブロックから、作業メモリの探索が出力を再計算 (探索の対照)", () => {
    const block = getRandomValues(new Uint8Array(1024));
    const input = new Uint8Array(4 + block.length);
    new DataView(input.buffer).setUint32(0, 32, true);
    input.set(block, 4);
    const tag = blake2b(input, 32);
    const memory = new Uint8Array(4 * PAGE);
    const at = PAGE + 3 * 64;
    memory.set(block, at);
    assert.equal(findRecomputableBlock(memory, tag), at);
  });

  for (const [index, point] of [
    [0, "作成の後"],
    [1, "誤ったパスワードの後にパスワードで解錠し、全操作を行い、施錠と破棄をした後"],
    [2, "リカバリーコードで解錠し、一覧と取得の後に施錠と破棄をした後"],
  ] as const) {
    test(`${point}の線形メモリに、秘密と鍵の断片が無い`, () => {
      const memory = workers[index]?.final;
      assert.ok(memory);
      const hits = createScanner(canaries())(memory);
      assert.equal(hits.length, 0, describeHits(hits));
    });
  }

  test("解錠中の各操作の後の線形メモリに、DEK 以外の秘密と鍵の断片と、作業メモリのブロックが無い", () => {
    assert.equal(checkpoints.length, 11);
    for (const { label, hits, blocks } of checkpoints) {
      assert.equal(hits.length, 0, `${label}\n${describeHits(hits)}`);
      assert.deepEqual(blocks, [], label);
    }
  });

  // リカバリーコードのセッションは Argon2id を実行しない (ダミー演算も HKDF である) ため、作業メモリは調べない。
  for (const [index, point, kekNames] of [
    [0, "作成の後", ["kek0"]],
    [
      1,
      "誤ったパスワードの後にパスワードで解錠し、全操作を行い、施錠と破棄をした後",
      ["kek0", "wrongKek0"],
    ],
  ] as const) {
    test(`${point}の線形メモリに、Slot 0 の KEK を再計算できる作業メモリのブロックが無い`, () => {
      const memory = workers[index]?.final;
      assert.ok(memory);
      for (const name of kekNames) {
        assert.equal(findRecomputableBlock(memory, deriveKeys()[name]), -1, name);
      }
    });
  }

  test("解錠中のヒープでは、対照の文字列と Wasm のインスタンスを検出 (ヒープの検査の対照)", () => {
    assert.ok(heapUnlocked.indexOf(control) >= 0);
    for (const [label, value] of canaryTexts()) {
      assert.equal(heapUnlocked.indexOf(value), -1, `解錠中: ${label}`);
    }
    const before = countHeapObjects(heapBefore, WASM_OBJECTS);
    const unlocked = countHeapObjects(heapUnlocked, WASM_OBJECTS);
    for (const name of WASM_OBJECTS) {
      assert.ok(unlocked.get(name)! > before.get(name)!, name);
    }
  });

  test("施錠と停止の後のヒープに、カナリアの文字列と Wasm のインスタンスが残らない", () => {
    for (const [label, value] of [["対照", control] as const, ...canaryTexts()]) {
      assert.equal(heapBefore.indexOf(value), -1, label);
      assert.equal(heapAfter.indexOf(value), -1, label);
    }
    assert.deepEqual(
      countHeapObjects(heapAfter, WASM_OBJECTS),
      countHeapObjects(heapBefore, WASM_OBJECTS),
    );
  });
});

describe("故障した Worker の線形メモリ", { timeout: 120_000 }, () => {
  test("解錠中に未知の要求で故障した Worker は、停止の直前に線形メモリの全体がゼロ", async () => {
    const workers: CapturedWorker[] = [];
    const ports: WorkerPort[] = [];
    const client = await VaultClient.load(
      { module: new WebAssembly.Module(readFileSync(WASM_URL)) },
      {
        createWorker: () => {
          const port = createCapturePort((worker) => workers.push(worker));
          ports.push(port);
          return port;
        },
      },
    );
    const password = canaryText();
    const created = await client.createVault(password.slice(), () => {});
    const dek = workers[0]?.randoms[1];
    assert.equal(dek?.length, 32);
    const session = await client.openVault(created.vault);
    await session.unlockWithPassword(password.slice());
    const worker = workers.at(-1);
    const port = ports.at(-1);
    assert.ok(worker && port && dek);
    // 対照: 解錠中の線形メモリには DEK がある。
    const unlocked = worker.copyMemory();
    assert.ok(unlocked);
    assert.ok(createScanner([{ label: "DEK", value: dek }])(unlocked).length > 0);

    // Worker の入口を通さずに、未知の操作を送って故障させる。
    port.postMessage({ id: 0x7fff_ffff, op: "erase" }, []);
    await assert.rejects(
      session.listEntries(),
      (error: unknown) => error instanceof SessionWorkerError && error.code === "crashed",
    );

    const final = worker.final;
    assert.ok(final);
    assert.equal(final.length, unlocked.length);
    assert.ok(final.every((byte) => byte === 0));
  });
});
