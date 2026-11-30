/**
 * 本番ビルドの Wasm、実際の入口 `worker.ts`、`worker_threads` を使う結合テスト。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, before, describe, test } from "node:test";
import { LinearMemory, type MemoryScope, type Region } from "../src/memory.ts";
import { createHostRandom } from "../src/random.ts";
import {
  SessionWorker,
  SessionWorkerError,
  type SessionWorkerErrorCode,
} from "../src/session-worker.ts";
import {
  createThreadPort,
  type ThreadFault,
  type ThreadOptions,
  type ThreadPort,
} from "./support/thread-port.ts";
import { instantiateVault, WASM_URL } from "./support/wasm.ts";

const SUCCESS = 0;
const INVALID_PARAMETER = 2;
const AUTHENTICATION_FAILED = 4;
const INVALID_STATE = 5;
const ROLLBACK_DETECTED = 6;
const FIELD_PASSWORD = 3;
const FIELD_NOTES = 6;

const encoder = new TextEncoder();
const MASTER_PASSWORD = "correct horse battery staple";
const SECRET = "canary-entry-password";
const NOTES = "canary-entry-notes";

interface Seed {
  readonly vault: Uint8Array;
  readonly recoveryCode: Uint8Array;
  readonly entryId: Uint8Array;
}

/** パスワードとメモを持つエントリ 1 件の Vault を、このプロセスの中で作る。 */
async function createSeed(): Promise<Seed> {
  const memory = new LinearMemory(await instantiateVault((resolve) => createHostRandom(resolve)));
  const succeed = (status: number) => assert.equal(status, SUCCESS);
  const password = (scope: MemoryScope) => scope.input(encoder.encode(MASTER_PASSWORD));

  const created = memory.scope((scope) => {
    const input = password(scope);
    const vault = scope.hostBuffer();
    const code = scope.hostBuffer();
    succeed(
      memory.call(
        (e) => e.fidelogic_wasm_vault_create,
        input.ptr,
        input.len,
        vault.outPtr,
        code.outPtr,
      ),
    );
    return { vault: scope.copyHostBuffer(vault), code: scope.copyHostBuffer(code) };
  });

  const handle = memory.scope((scope) => {
    const input = scope.input(created.vault);
    const out = scope.alloc(4);
    succeed(memory.call((e) => e.fidelogic_wasm_vault_open, input.ptr, input.len, out.ptr));
    return scope.readU32(out);
  });
  memory.scope((scope) => {
    const input = password(scope);
    succeed(
      memory.call((e) => e.fidelogic_wasm_vault_unlock_password, handle, input.ptr, input.len),
    );
  });
  const entryId = memory.scope((scope) => {
    // タグ 1 がタイトル、タグ 3 がパスワード、タグ 6 がメモである。
    const secret = encoder.encode(SECRET);
    const notes = encoder.encode(NOTES);
    const fields = scope.input(
      Uint8Array.of(1, 1, 97, 3, secret.length, ...secret, 6, notes.length, ...notes),
    );
    const id: Region = scope.alloc(16);
    succeed(
      memory.call(
        (e) => e.fidelogic_wasm_vault_upsert_entry,
        handle,
        0,
        0,
        fields.ptr,
        fields.len,
        1n,
        id.ptr,
      ),
    );
    return scope.copy(id);
  });
  const vault = memory.scope((scope) => {
    const out = scope.hostBuffer();
    succeed(memory.call((e) => e.fidelogic_wasm_vault_seal, handle, 1n, out.outPtr));
    return scope.copyHostBuffer(out);
  });
  succeed(memory.call((e) => e.fidelogic_wasm_vault_destroy, handle));
  return { vault, recoveryCode: created.code, entryId };
}

/** `(tag u8 | len (LEB128) | value)` の列を作る。値は 127 バイトまでとする。 */
function encodeFields(fields: ReadonlyArray<readonly [tag: number, value: string]>): Uint8Array {
  return Uint8Array.from(
    fields.flatMap(([tag, value]) => {
      const encoded = encoder.encode(value);
      assert.ok(encoded.length < 128);
      return [tag, encoded.length, ...encoded];
    }),
  );
}

/** 一覧の件数と、各エントリの識別子を読み出す。 */
function listedIds(list: Uint8Array | undefined): number[][] {
  assert.ok(list);
  const view = new DataView(list.buffer, list.byteOffset, list.byteLength);
  const count = view.getUint32(0);
  const ids: number[][] = [];
  let offset = 4;
  for (let index = 0; index < count; index += 1) {
    ids.push([...list.subarray(offset, offset + 16)]);
    // 識別子 (16)、フラグ (1)、本体の長さ (4)、本体の順に並ぶ。
    offset += 21 + view.getUint32(offset + 17);
  }
  assert.equal(offset, list.length);
  return ids;
}

const rejectsWith = (code: SessionWorkerErrorCode) => (error: unknown) =>
  error instanceof SessionWorkerError && error.code === code;

/** 条件が成り立つまで待つ。成り立たない場合は、テストの上限時間で失敗する。 */
async function until(condition: () => boolean): Promise<void> {
  while (!condition()) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

describe("Worker を介したセッション", { timeout: 60_000 }, () => {
  let seed: Seed;
  let module: WebAssembly.Module;
  const ports: ThreadPort[] = [];

  before(async () => {
    seed = await createSeed();
    module = new WebAssembly.Module(readFileSync(WASM_URL));
  });

  after(() => {
    // 失敗したテストの Worker が、プロセスを引き止めないようにする。
    for (const port of ports) {
      port.terminate();
    }
  });

  async function start(fault?: ThreadFault, lockTimeoutMs?: number, threadOptions?: ThreadOptions) {
    let created: ThreadPort | undefined;
    const createWorker = () => {
      created = createThreadPort(fault, threadOptions);
      ports.push(created);
      return created;
    };
    const options = { module, createWorker };
    const session = await SessionWorker.start(
      lockTimeoutMs === undefined ? options : { ...options, lockTimeoutMs },
    );
    assert.ok(created);
    return { session, port: created };
  }

  const password = () => encoder.encode(MASTER_PASSWORD);
  const decode = (value: Uint8Array | undefined) => new TextDecoder().decode(value);

  /** 使い捨ての Worker で Vault を作る。 */
  async function create(input: Uint8Array, fault?: ThreadFault) {
    let port: ThreadPort | undefined;
    const createWorker = () => {
      port = createThreadPort(fault);
      ports.push(port);
      return port;
    };
    const result = SessionWorker.createVault({ module, createWorker }, input);
    return { result, port: () => port };
  }

  test("作成、追加、更新、削除、保存、読み込み直しに成功", async () => {
    const input = password();
    const creation = await create(input);
    const created = await creation.result;
    assert.equal(created.status, SUCCESS);
    assert.ok(created.vault && created.recoveryCode);
    assert.deepEqual(input, new Uint8Array(input.length));
    assert.equal(created.recoveryCode.length, 35);
    await creation.port()?.exited;
    assert.deepEqual(creation.port()?.sentByteLengths, [0]);

    const { session, port } = await start();
    assert.equal(await session.open(created.vault), SUCCESS);
    assert.equal(await session.unlockPassword(password()), SUCCESS);
    assert.deepEqual(listedIds((await session.listEntries()).list), []);

    const fields = encodeFields([
      [1, "title"],
      [3, SECRET],
    ]);
    const added = await session.upsertEntry(new Uint8Array(0), fields, 1n);
    assert.equal(added.status, SUCCESS);
    assert.ok(added.entryId);
    assert.equal(added.entryId.length, 16);
    assert.deepEqual(fields, new Uint8Array(fields.length));
    const other = await session.upsertEntry(new Uint8Array(0), encodeFields([[1, "other"]]), 2n);
    assert.ok(other.entryId);
    assert.deepEqual(listedIds((await session.listEntries()).list), [
      [...added.entryId],
      [...other.entryId],
    ]);

    const updated = await session.upsertEntry(added.entryId, encodeFields([[6, NOTES]]), 3n);
    assert.deepEqual(updated, { status: SUCCESS, entryId: added.entryId });
    assert.equal(
      decode((await session.getSecretField(added.entryId, FIELD_PASSWORD)).value),
      SECRET,
    );
    assert.equal(decode((await session.getSecretField(added.entryId, FIELD_NOTES)).value), NOTES);

    assert.equal(await session.deleteEntry(other.entryId), SUCCESS);
    assert.equal(await session.deleteEntry(other.entryId), INVALID_PARAMETER);
    assert.deepEqual(listedIds((await session.listEntries()).list), [[...added.entryId]]);

    assert.deepEqual(await session.seal(2n), { status: ROLLBACK_DETECTED });
    const sealed = await session.seal(1n);
    assert.equal(sealed.status, SUCCESS);
    assert.ok(sealed.vault);
    assert.deepEqual(await session.seal(1n), { status: ROLLBACK_DETECTED });
    assert.equal((await session.seal(2n)).status, SUCCESS);
    await session.lock();
    await port.exited;
    assert.deepEqual(
      port.sentByteLengths,
      port.sentByteLengths.map(() => 0),
    );

    const reopened = await start();
    assert.equal(await reopened.session.open(sealed.vault), SUCCESS);
    assert.equal(await reopened.session.unlockRecoveryCode(created.recoveryCode), SUCCESS);
    const found = await reopened.session.getSecretField(added.entryId, FIELD_PASSWORD);
    assert.equal(decode(found.value), SECRET);
    assert.deepEqual(listedIds((await reopened.session.listEntries()).list), [[...added.entryId]]);
    await reopened.session.lock();
    await reopened.port.exited;
  });

  test("解錠していないセッションの一覧、変更、保存は InvalidState になる", async () => {
    const { session, port } = await start();
    assert.equal(await session.open(seed.vault), SUCCESS);

    assert.deepEqual(await session.listEntries(), { status: INVALID_STATE });
    const fields = encodeFields([[1, "title"]]);
    assert.deepEqual(await session.upsertEntry(new Uint8Array(0), fields, 1n), {
      status: INVALID_STATE,
    });
    assert.equal(await session.deleteEntry(seed.entryId), INVALID_STATE);
    assert.deepEqual(await session.seal(2n), { status: INVALID_STATE });

    await session.lock();
    await port.exited;
  });

  test("空のパスワードでの作成は InvalidParameter で、Worker を停止する", async () => {
    const creation = await create(new Uint8Array(0));

    assert.deepEqual(await creation.result, { status: INVALID_PARAMETER });

    await creation.port()?.exited;
  });

  test("作成中のトラップは crashed で、Worker を停止する", async () => {
    const creation = await create(password(), "trap");

    await assert.rejects(creation.result, rejectsWith("crashed"));

    await creation.port()?.exited;
  });

  test("保存中のトラップは crashed になる", async () => {
    const { session, port } = await start("trap");
    assert.equal(await session.open(seed.vault), SUCCESS);

    await assert.rejects(session.seal(2n), rejectsWith("crashed"));

    await port.exited;
  });

  test("読み込み、解錠、秘密の取得、施錠に成功", async () => {
    const { session, port } = await start();
    assert.equal(await session.open(seed.vault), SUCCESS);

    assert.equal(await session.unlockPassword(encoder.encode("wrong")), AUTHENTICATION_FAILED);
    const input = password();
    assert.equal(await session.unlockPassword(input), SUCCESS);
    assert.deepEqual(input, new Uint8Array(input.length));

    const found = await session.getSecretField(seed.entryId, FIELD_PASSWORD);
    assert.equal(found.status, SUCCESS);
    assert.equal(new TextDecoder().decode(found.value), SECRET);
    const noted = await session.getSecretField(seed.entryId, FIELD_NOTES);
    assert.equal(new TextDecoder().decode(noted.value), NOTES);
    assert.deepEqual(await session.getSecretField(new Uint8Array(16), FIELD_PASSWORD), {
      status: INVALID_PARAMETER,
    });

    await session.lock();

    await port.exited;
    // 停止は、施錠の応答を受け取った後に行う。
    assert.equal(port.receivedAtTerminate, port.received.length);
    assert.deepEqual(port.received.at(-1), { type: "reply", id: 8, status: SUCCESS });
    await until(() => port.reports.filter((report) => report.event === "export").length === 2);
    assert.deepEqual(
      port.reports.filter((report) => report.event === "export"),
      [
        { event: "export", name: "fidelogic_wasm_vault_lock", status: SUCCESS },
        { event: "export", name: "fidelogic_wasm_vault_destroy", status: SUCCESS },
      ],
    );
    // 転送した領域は、両側の送信元で長さが 0 になる。
    // 読み込み、解錠 2 回、取得 3 回の要求が、領域を 1 つずつ転送する。
    assert.deepEqual(port.sentByteLengths, [0, 0, 0, 0, 0, 0]);
    const posted = port.reports.flatMap((report) =>
      report.event === "posted" ? report.byteLengths : [],
    );
    assert.deepEqual(posted, [0, 0]);
    await assert.rejects(session.open(seed.vault), rejectsWith("closed"));
  });

  test("リカバリーコードでの解錠に成功", async () => {
    const { session, port } = await start();
    assert.equal(await session.open(seed.vault), SUCCESS);

    assert.equal(await session.unlockRecoveryCode(seed.recoveryCode.slice()), SUCCESS);

    await session.lock();
    await port.exited;
  });

  test("解錠していないセッションの施錠に成功", async () => {
    const { session, port } = await start();
    assert.equal(await session.open(seed.vault), SUCCESS);

    await session.lock();

    await port.exited;
  });

  test("トラップの後は Worker を破棄し、新しい Worker で解錠に成功", async () => {
    const broken = await start("trap");
    assert.equal(await broken.session.open(seed.vault), SUCCESS);

    await assert.rejects(broken.session.unlockPassword(password()), rejectsWith("crashed"));
    await broken.port.exited;
    await assert.rejects(broken.session.lock(), rejectsWith("lockNotConfirmed"));

    const replacement = await start();
    assert.notEqual(replacement.port, broken.port);
    assert.equal(await replacement.session.open(seed.vault), SUCCESS);
    assert.equal(await replacement.session.unlockPassword(password()), SUCCESS);
    await replacement.session.lock();
    await replacement.port.exited;
  });

  for (const [label, fault, execArgv] of [
    ["非同期の例外", "asyncThrow", []],
    ["処理されない拒否", "asyncReject", []],
    // 既定の設定では、処理されない拒否は捕捉されない例外に変わる。
    // 変えない設定で、入口が `unhandledRejection` を受け取ることを確かめる。
    ["処理されない拒否 (例外に変えない設定)", "asyncReject", ["--unhandled-rejections=none"]],
  ] as const) {
    // 入口が捕捉しないと Worker が終了しないため、待ち続けずに失敗するように上限を設ける。
    test(`Worker の${label}は、内容を含まない crashed になる`, { timeout: 10_000 }, async () => {
      const { session, port } = await start(fault, undefined, { execArgv: [...execArgv] });
      assert.equal(await session.open(seed.vault), SUCCESS);
      assert.equal(await session.unlockPassword(password()), AUTHENTICATION_FAILED);

      await port.exited;
      assert.deepEqual(port.received.at(-1), { type: "fatal" });
      // 入口が捕捉し、例外は親の `Worker` の `error` イベントへ伝わらない。
      assert.deepEqual(port.errors, []);

      await assert.rejects(session.open(seed.vault), (error: unknown) => {
        assert.ok(error instanceof SessionWorkerError);
        assert.equal(error.code, "crashed");
        assert.ok(!`${error.message}${error.stack}`.includes("canary"));
        return true;
      });
    });
  }

  test("応答しない Worker は、施錠の上限で停止する", async () => {
    const { session, port } = await start("hang", 200);
    assert.equal(await session.open(seed.vault), SUCCESS);
    const unlocking = assert.rejects(session.unlockPassword(password()), rejectsWith("closed"));

    await assert.rejects(session.lock(), rejectsWith("lockNotConfirmed"));

    await unlocking;
    await port.exited;
  });
});
