/**
 * WebAuthn PRF (Slot 1) の API のテスト。
 *
 * 3 つの層を、模擬の送受信口で確かめる。
 *
 * - Worker 側 ({@link serveSession}): 要求の受け渡しと、秘密の消去。
 * - メインスレッド側 ({@link SessionWorker}): 要求の送信、転送、呼び出し元の配列の消去。
 * - 公開の API ({@link VaultSession}、{@link generatePrfSalt}): 引数の検査と、状態コードの変換。
 *
 * 本番ビルドの Wasm を使う確認は `prf-integration.test.ts` で行う。
 */
import assert from "node:assert/strict";
import { afterEach, describe, mock, test } from "node:test";
import { generatePrfSalt, VaultClient, type VaultSession } from "../src/client.ts";
import { VaultError, type VaultErrorCode } from "../src/errors.ts";
import { serveSession } from "../src/serve.ts";
import { SessionWorker, SessionWorkerError } from "../src/session-worker.ts";
import { buildModule, SESSION_EXPORTS, SESSION_IMPORTS } from "./support/module-builder.ts";
import {
  createFakeEndpoint,
  createFakeSessionModule,
  createFakeWorkerPort,
  FAKE_HANDLE,
  FAKE_PRF_SALT,
  type FakeWorkerPort,
} from "./support/ports.ts";

const EMPTY_MODULE = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
const MODULE = new WebAssembly.Module(
  buildModule({ imports: SESSION_IMPORTS, exports: SESSION_EXPORTS }),
);

/** `FVAU | version | suite_id | epoch` のヘッダーで始まる Vault。 */
const VAULT = Uint8Array.from([0x46, 0x56, 0x41, 0x55, 1, 2, 0, 0, 0, 0, 0, 0, 0, 7, 0xaa, 0xbb]);

/** 長さ 32 の PRF の出力と salt の例。 */
const PRF_OUTPUT = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const SALT = Uint8Array.from({ length: 32 }, (_, index) => 0x80 + index);

const settle = () => new Promise((resolve) => setImmediate(resolve));
const bufferOf = (value: unknown) => [...new Uint8Array(value as ArrayBuffer)];
const isZero = (value: Uint8Array) => value.every((byte) => byte === 0);

afterEach(() => {
  mock.timers.reset();
  mock.restoreAll();
});

function sentOf(port: FakeWorkerPort, op: string) {
  const message = [...port.sent].reverse().find((sent) => sent.op === op);
  assert.ok(message, `${op} の送信の確認に失敗。`);
  return message;
}

const rejectsVault = (code: VaultErrorCode) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

// ---------------------------------------------------------------------------
// Worker 側
// ---------------------------------------------------------------------------

describe("Worker: PRF の要求", () => {
  async function openedWorker() {
    const endpoint = createFakeEndpoint();
    const module = createFakeSessionModule();
    serveSession(endpoint, async () => ({ exports: module }));
    endpoint.deliver({ id: 1, op: "init", module: EMPTY_MODULE });
    await settle();
    endpoint.deliver({ id: 2, op: "open", vault: Uint8Array.of(70, 86).buffer });
    endpoint.posted.length = 0;
    module.calls.length = 0;
    module.inputs.length = 0;
    return { endpoint, module };
  }

  for (const length of [0, 31, 32, 33, 64]) {
    test(`PRF の出力は、長さ ${length} のままモジュールへ渡し、領域を消去する`, async () => {
      const { endpoint, module } = await openedWorker();
      const secret = Uint8Array.from({ length }, (_, index) => index + 1).buffer;

      endpoint.deliver({ id: 5, op: "unlockPrf", secret });

      assert.deepEqual(module.calls, [["unlockPrf", FAKE_HANDLE]]);
      assert.equal(module.inputs[0]?.length, length);
      assert.ok(isZero(new Uint8Array(secret)));
      assert.equal(module.live.size, 0);
    });
  }

  test("Slot 1 の追加で、PRF の出力と salt のどちらが先かを固定する", async () => {
    const { endpoint, module } = await openedWorker();

    endpoint.deliver({
      id: 5,
      op: "addPrfSlot",
      secret: PRF_OUTPUT.slice().buffer,
      salt: SALT.slice().buffer,
    });

    assert.deepEqual(module.inputs, [[...PRF_OUTPUT], [...SALT]]);
  });

  test("salt の取得は、モジュールが書いた 32 バイトを転送する", async () => {
    const { endpoint, module } = await openedWorker();

    endpoint.deliver({ id: 5, op: "prfSalt" });

    assert.deepEqual(module.calls, [["prfSalt", FAKE_HANDLE]]);
    const [posted] = endpoint.posted as Array<{ status: number; output: ArrayBuffer }>;
    assert.equal(posted?.status, 0);
    assert.deepEqual(bufferOf(posted?.output), [...FAKE_PRF_SALT]);
    assert.equal(endpoint.transferred.length, 1);
    assert.equal(module.live.size, 0);
  });

  test("Slot 1 の削除は、ハンドルだけを渡す", async () => {
    const { endpoint, module } = await openedWorker();

    endpoint.deliver({ id: 5, op: "removePrfSlot" });

    assert.deepEqual(module.calls, [["removePrfSlot", FAKE_HANDLE]]);
    assert.deepEqual(module.inputs, []);
  });

  test("追加と削除の失敗では、解錠状態でなければ locked を付ける", async () => {
    for (const [message, exportName] of [
      [
        { id: 5, op: "addPrfSlot", secret: PRF_OUTPUT.slice().buffer, salt: SALT.slice().buffer },
        "addPrfSlot",
      ],
      [{ id: 5, op: "removePrfSlot" }, "removePrfSlot"],
    ] as const) {
      const { endpoint, module } = await openedWorker();
      module.statuses.set(exportName, 5);
      module.unlocked = false;

      endpoint.deliver(message);

      assert.deepEqual(endpoint.posted, [{ type: "reply", id: 5, status: 5, locked: true }]);
    }
  });

  test("salt の取得は、施錠を確かめない", async () => {
    const { endpoint, module } = await openedWorker();
    module.statuses.set("prfSalt", 5);
    module.unlocked = false;

    endpoint.deliver({ id: 5, op: "prfSalt" });

    assert.deepEqual(endpoint.posted, [{ type: "reply", id: 5, status: 5 }]);
    assert.deepEqual(module.lockChecks, []);
  });
});

// ---------------------------------------------------------------------------
// SessionWorker
// ---------------------------------------------------------------------------

async function startWorker(onExpired?: () => void) {
  const port = createFakeWorkerPort();
  const started = SessionWorker.start({
    module: EMPTY_MODULE,
    createWorker: () => port,
    onExpired,
  });
  port.reply("init", 0);
  return { port, session: await started };
}

describe("SessionWorker: PRF の操作", () => {
  test("unlockPrf は、出力の複製を転送し、呼び出し元の配列を消去する", async () => {
    const { port, session } = await startWorker();
    const input = PRF_OUTPUT.slice();
    const result = session.unlockPrf(input);
    port.reply("unlockPrf", 4);

    assert.equal(await result, 4);

    assert.deepEqual(bufferOf(sentOf(port, "unlockPrf").secret), [...PRF_OUTPUT]);
    assert.ok(isZero(input));
    assert.equal(port.transferred.at(-1)?.byteLength, 0);
  });

  test("unlockPrf は、受け付けない状態では、要求を送らず出力を消去する", async () => {
    const { port, session } = await startWorker();
    port.fail();
    const input = PRF_OUTPUT.slice();

    await assert.rejects(session.unlockPrf(input), (error: unknown) => {
      return error instanceof SessionWorkerError && error.code === "crashed";
    });

    assert.ok(isZero(input));
    assert.equal(port.sent.filter((message) => message.op === "unlockPrf").length, 0);
  });

  test("unlockPrf の成功の後は、施錠の印で onExpired を呼ぶ", async () => {
    let expired = 0;
    const { port, session } = await startWorker(() => {
      expired += 1;
    });
    const unlock = session.unlockPrf(PRF_OUTPUT.slice());
    port.reply("unlockPrf", 0);
    await unlock;

    const elapse = session.elapse(1n);
    port.emit({ type: "reply", id: port.idOf("elapse"), status: 0, locked: true });
    await elapse;

    assert.equal(expired, 1);
  });

  test("unlockPrf の失敗では、施錠の印を受けても onExpired を呼ばない", async () => {
    let expired = 0;
    const { port, session } = await startWorker(() => {
      expired += 1;
    });
    const unlock = session.unlockPrf(PRF_OUTPUT.slice());
    port.reply("unlockPrf", 4);
    await unlock;

    const elapse = session.elapse(1n);
    port.emit({ type: "reply", id: port.idOf("elapse"), status: 0, locked: true });
    await elapse;

    assert.equal(expired, 0);
  });

  test("prfSalt は、要求に本文を含めず、値を複製して返す", async () => {
    const { port, session } = await startWorker();
    const result = session.prfSalt();
    port.reply("prfSalt", 0, SALT.slice().buffer);

    const reply = await result;

    assert.deepEqual(Object.keys(sentOf(port, "prfSalt")).sort(), ["id", "op"]);
    assert.equal(reply.status, 0);
    assert.deepEqual([...(reply.salt ?? [])], [...SALT]);
  });

  test("prfSalt の失敗は、値を付けずに状態コードを返す", async () => {
    const { port, session } = await startWorker();
    const result = session.prfSalt();
    port.reply("prfSalt", 5);

    assert.deepEqual(await result, { status: 5 });
  });

  test("addPrfSlot は、出力と salt の複製を転送し、出力だけを消去する", async () => {
    const { port, session } = await startWorker();
    const prf = PRF_OUTPUT.slice();
    const salt = SALT.slice();
    const result = session.addPrfSlot(prf, salt);
    port.reply("addPrfSlot", 0);

    assert.equal(await result, 0);

    const sent = sentOf(port, "addPrfSlot");
    assert.deepEqual(bufferOf(sent.secret), [...PRF_OUTPUT]);
    assert.deepEqual(bufferOf(sent.salt), [...SALT]);
    assert.ok(isZero(prf));
    assert.deepEqual([...salt], [...SALT]);
    // 送った 2 つの領域は、どちらも送信側から切り離される。
    assert.deepEqual(
      port.transferred.slice(-2).map((buffer) => buffer.byteLength),
      [0, 0],
    );
  });

  test("addPrfSlot は、ビューの範囲だけを複製する", async () => {
    const { port, session } = await startWorker();
    const backing = new Uint8Array(48).fill(0xee);
    backing.set(PRF_OUTPUT, 8);
    const saltBacking = new Uint8Array(48).fill(0xdd);
    saltBacking.set(SALT, 4);
    const result = session.addPrfSlot(backing.subarray(8, 40), saltBacking.subarray(4, 36));
    port.reply("addPrfSlot", 0);
    await result;

    const sent = sentOf(port, "addPrfSlot");
    assert.deepEqual(bufferOf(sent.secret), [...PRF_OUTPUT]);
    assert.deepEqual(bufferOf(sent.salt), [...SALT]);
    assert.ok(isZero(backing.subarray(8, 40)));
    assert.equal(backing[7], 0xee);
    assert.equal(backing[40], 0xee);
  });

  test("addPrfSlot は、受け付けない状態では、要求を送らず出力を消去する", async () => {
    const { port, session } = await startWorker();
    port.fail();
    const prf = PRF_OUTPUT.slice();
    const salt = SALT.slice();

    await assert.rejects(session.addPrfSlot(prf, salt), (error: unknown) => {
      return error instanceof SessionWorkerError && error.code === "crashed";
    });

    assert.ok(isZero(prf));
    assert.deepEqual([...salt], [...SALT]);
    assert.equal(port.sent.filter((message) => message.op === "addPrfSlot").length, 0);
  });

  test("removePrfSlot は、状態コードを返す", async () => {
    const { port, session } = await startWorker();
    const result = session.removePrfSlot();
    port.reply("removePrfSlot", 5);

    assert.equal(await result, 5);
    assert.deepEqual(Object.keys(sentOf(port, "removePrfSlot")).sort(), ["id", "op"]);
  });

  test("prfSalt と removePrfSlot は、受け付けない状態では、要求を送らない", async () => {
    const { port, session } = await startWorker();
    port.fail();

    for (const call of [() => session.prfSalt(), () => session.removePrfSlot()]) {
      await assert.rejects(call(), (error: unknown) => {
        return error instanceof SessionWorkerError && error.code === "crashed";
      });
    }

    assert.equal(
      port.sent.filter((message) => message.op === "prfSalt" || message.op === "removePrfSlot")
        .length,
      0,
    );
  });
});

// ---------------------------------------------------------------------------
// VaultSession
// ---------------------------------------------------------------------------

async function openSession() {
  const ports: FakeWorkerPort[] = [];
  const client = await VaultClient.load(
    { module: MODULE },
    {
      createWorker: () => {
        const port = createFakeWorkerPort();
        ports.push(port);
        return port;
      },
    },
  );
  const opened = client.openVault(VAULT);
  await settle();
  const port = ports.at(-1);
  assert.ok(port, "Worker の生成の確認に失敗。");
  port.reply("init", 0);
  await settle();
  port.reply("open", 0);
  const session = await opened;
  return { port, session };
}

/** 停止の応答を返して、セッションを閉じる。 */
async function closeSession(port: FakeWorkerPort, session: VaultSession): Promise<void> {
  const lock = session.lock();
  if (port.sent.some((message) => message.op === "shutdown")) {
    port.reply("shutdown", 0);
  }
  await lock.catch(() => {});
}

describe("VaultSession: unlockWithPrf", () => {
  test("成功で戻り、出力を転送して消去し、無操作の見張りを始める", async () => {
    mock.timers.enable({ apis: ["setInterval", "Date"], now: 1_000_000 });
    const { port, session } = await openSession();
    const input = PRF_OUTPUT.slice();
    const result = session.unlockWithPrf(input);
    port.reply("unlockPrf", 0);

    await result;

    assert.deepEqual(bufferOf(sentOf(port, "unlockPrf").secret), [...PRF_OUTPUT]);
    assert.ok(isZero(input));
    mock.timers.tick(1_000);
    await settle();
    assert.ok(port.sent.some((message) => message.op === "elapse"));
    await closeSession(port, session);
  });

  for (const [status, code] of [
    [4, "authenticationFailed"],
    [5, "invalidState"],
    [1, "internalError"],
  ] as const) {
    test(`状態コード ${status} を ${code} にし、見張りを始めない`, async () => {
      mock.timers.enable({ apis: ["setInterval", "Date"], now: 1_000_000 });
      const { port, session } = await openSession();
      const input = PRF_OUTPUT.slice();
      const result = session.unlockWithPrf(input);
      port.reply("unlockPrf", status);

      await assert.rejects(result, rejectsVault(code));

      assert.ok(isZero(input));
      mock.timers.tick(5_000);
      await settle();
      assert.equal(port.sent.filter((message) => message.op === "elapse").length, 0);
      await closeSession(port, session);
    });
  }

  test("Uint8Array でない値は TypeError で、要求を送らない", async () => {
    const { port, session } = await openSession();

    for (const value of ["text", [1, 2], new ArrayBuffer(32), new Uint16Array(16), null]) {
      await assert.rejects(session.unlockWithPrf(value as unknown as Uint8Array), TypeError);
    }

    assert.equal(port.sent.filter((message) => message.op === "unlockPrf").length, 0);
    await closeSession(port, session);
  });
});

describe("VaultSession: prfSalt", () => {
  test("32 バイトの salt を返す", async () => {
    const { port, session } = await openSession();
    const result = session.prfSalt();
    port.reply("prfSalt", 0, SALT.slice().buffer);

    assert.deepEqual([...(await result)], [...SALT]);
  });

  test("状態コード 5 は invalidState にする", async () => {
    const { port, session } = await openSession();
    const result = session.prfSalt();
    port.reply("prfSalt", 5);

    await assert.rejects(result, rejectsVault("invalidState"));
  });

  for (const [label, length] of [
    ["空", 0],
    ["31 バイト", 31],
    ["33 バイト", 33],
  ] as const) {
    test(`長さが取り決めと合わない成功 (${label}) は internalError にする`, async () => {
      const { port, session } = await openSession();
      const result = session.prfSalt();
      port.reply("prfSalt", 0, new ArrayBuffer(length));

      await assert.rejects(result, rejectsVault("internalError"));
    });
  }

  test("値の無い成功は internalError にする", async () => {
    const { port, session } = await openSession();
    const result = session.prfSalt();
    port.reply("prfSalt", 0);

    await assert.rejects(result, rejectsVault("internalError"));
  });
});

describe("VaultSession: addPrfSlot", () => {
  test("成功で戻り、出力を消去し、salt は変えない", async () => {
    const { port, session } = await openSession();
    const prf = PRF_OUTPUT.slice();
    const salt = SALT.slice();
    const result = session.addPrfSlot(prf, salt);
    port.reply("addPrfSlot", 0);

    await result;

    const sent = sentOf(port, "addPrfSlot");
    assert.deepEqual(bufferOf(sent.secret), [...PRF_OUTPUT]);
    assert.deepEqual(bufferOf(sent.salt), [...SALT]);
    assert.ok(isZero(prf));
    assert.deepEqual([...salt], [...SALT]);
  });

  for (const [status, code] of [
    [5, "invalidState"],
    [2, "invalidParameter"],
    [3, "executionFailed"],
    [7, "systemError"],
  ] as const) {
    test(`状態コード ${status} を ${code} にし、出力を消去する`, async () => {
      const { port, session } = await openSession();
      const prf = PRF_OUTPUT.slice();
      const result = session.addPrfSlot(prf, SALT.slice());
      port.reply("addPrfSlot", status);

      await assert.rejects(result, rejectsVault(code));

      assert.ok(isZero(prf));
    });
  }

  test("salt が Uint8Array でない場合は TypeError で、出力を消去し、要求を送らない", async () => {
    const { port, session } = await openSession();
    const prf = PRF_OUTPUT.slice();

    await assert.rejects(session.addPrfSlot(prf, "salt" as unknown as Uint8Array), TypeError);

    assert.ok(isZero(prf));
    assert.equal(port.sent.filter((message) => message.op === "addPrfSlot").length, 0);
  });

  test("出力が Uint8Array でない場合は TypeError で、要求を送らず、salt を変えない", async () => {
    const { port, session } = await openSession();
    const salt = SALT.slice();

    await assert.rejects(session.addPrfSlot(new ArrayBuffer(32) as never, salt), TypeError);

    assert.deepEqual([...salt], [...SALT]);
    assert.equal(port.sent.filter((message) => message.op === "addPrfSlot").length, 0);
  });
});

describe("VaultSession: removePrfSlot", () => {
  test("成功で戻る", async () => {
    const { port, session } = await openSession();
    const result = session.removePrfSlot();
    port.reply("removePrfSlot", 0);

    await result;

    assert.ok(sentOf(port, "removePrfSlot"));
  });

  for (const [status, code] of [
    [5, "invalidState"],
    [3, "executionFailed"],
    [7, "systemError"],
  ] as const) {
    test(`状態コード ${status} を ${code} にする`, async () => {
      const { port, session } = await openSession();
      const result = session.removePrfSlot();
      port.reply("removePrfSlot", status);

      await assert.rejects(result, rejectsVault(code));
    });
  }
});

describe("generatePrfSalt", () => {
  test("32 バイトの乱数を返し、呼び出しごとに異なる", () => {
    const first = generatePrfSalt();
    const second = generatePrfSalt();

    assert.equal(first.length, 32);
    assert.equal(second.length, 32);
    assert.notDeepEqual([...first], [...second]);
    assert.ok(!isZero(first));
  });

  test("`crypto.getRandomValues` に 32 バイトの配列を渡し、その配列を返す", () => {
    let received: Uint8Array | undefined;
    mock.method(globalThis.crypto, "getRandomValues", (array: Uint8Array) => {
      received = array;
      array.fill(7);
      return array;
    });

    const salt = generatePrfSalt();

    assert.equal(received, salt);
    assert.deepEqual([...salt], Array(32).fill(7));
  });
});
