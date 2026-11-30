/**
 * メインスレッド側の {@link SessionWorker} のテスト。
 *
 * 状態は `running` (要求を受け付ける)、`locking` (施錠の応答待ち)、`closed` (施錠の処理の後)、
 * `crashed` (Worker の故障の後) の 4 つで、状態と出来事の組を 1 件ずつ確かめる。
 * Vault の作成は、セッションを返さない使い捨ての Worker として別に確かめる。
 */
import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, mock, test } from "node:test";
import {
  assertTimeouts,
  createModuleWorker,
  SessionWorker,
  SessionWorkerError,
  type SessionWorkerErrorCode,
} from "../src/session-worker.ts";
import { createFakeWorkerPort, type FakeWorkerPort } from "./support/ports.ts";

const EMPTY_MODULE = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
const LOCK_TIMEOUT_MS = 10_000;

/** 約束の結果を、待たずに読めるようにする。 */
function observe(promise: Promise<unknown>): { outcome: string } {
  const state = { outcome: "pending" };
  promise.then(
    () => {
      state.outcome = "resolved";
    },
    (error: unknown) => {
      state.outcome = error instanceof SessionWorkerError ? error.code : "unexpected";
    },
  );
  return state;
}

/** 解決済みの約束の後続処理を進める。 */
const settle = () => new Promise((resolve) => setImmediate(resolve));

const rejectsWith = (code: SessionWorkerErrorCode) => (error: unknown) =>
  error instanceof SessionWorkerError && error.code === code;

async function startSession(lockTimeoutMs?: number) {
  const port = createFakeWorkerPort();
  const options = { module: EMPTY_MODULE, createWorker: () => port };
  const started = SessionWorker.start(
    lockTimeoutMs === undefined ? options : { ...options, lockTimeoutMs },
  );
  port.reply("init", 0);
  return { port, session: await started };
}

type StateName = "running" | "locking" | "closed" | "crashed";

/** 追加した操作の呼び出し。 */
const OPERATIONS = {
  listEntries: (session: SessionWorker) => session.listEntries(),
  upsertEntry: (session: SessionWorker) =>
    session.upsertEntry(Uint8Array.of(9), Uint8Array.of(11, 22, 33), 7n),
  deleteEntry: (session: SessionWorker) => session.deleteEntry(Uint8Array.of(9)),
  seal: (session: SessionWorker) => session.seal(5n),
};

type OperationName = keyof typeof OPERATIONS;

const OPERATION_NAMES = Object.keys(OPERATIONS) as OperationName[];

/** 状態を作る前に送り、応答を待たせる要求。 */
const PENDING = {
  unlockPassword: (session: SessionWorker) => session.unlockPassword(Uint8Array.of(1, 2, 3)),
  ...OPERATIONS,
};

type PendingName = keyof typeof PENDING;

const PENDING_NAMES = Object.keys(PENDING) as PendingName[];

interface Fixture {
  readonly port: FakeWorkerPort;
  readonly session: SessionWorker;
  /** 状態を作る前に送り、応答していない要求。 */
  readonly pending: { outcome: string };
  /** `lock` の結果。呼んでいない場合は `undefined`。 */
  readonly lock: { outcome: string } | undefined;
}

/** 指定の状態を作る。どの状態でも、先に `op` の要求を 1 件送っておく。 */
async function enter(state: StateName, op: PendingName = "unlockPassword"): Promise<Fixture> {
  const { port, session } = await startSession();
  const pending = observe(PENDING[op](session));
  let lock: { outcome: string } | undefined;
  if (state === "locking" || state === "closed") {
    lock = observe(session.lock());
  }
  if (state === "closed") {
    port.reply(op, 0);
    port.reply("shutdown", 0);
  }
  if (state === "crashed") {
    port.fail();
  }
  await settle();
  return { port, session, pending, lock };
}

type EventName =
  | "reply"
  | "allocationFailed"
  | "shutdownConfirmed"
  | "shutdownRejected"
  | "fatal"
  | "portFailure"
  | "malformed"
  | "unknownId"
  | "timeout";

/** 出来事を起こす。`op` は応答を待たせている要求である。 */
const EVENTS: Record<EventName, (port: FakeWorkerPort, op: PendingName) => void> = {
  reply: (port, op) => port.reply(op, 4),
  allocationFailed: (port, op) => port.emit({ type: "allocationFailed", id: port.idOf(op) }),
  shutdownConfirmed: (port) => port.reply("shutdown", 0),
  shutdownRejected: (port) => port.reply("shutdown", 5),
  fatal: (port) => port.emit({ type: "fatal" }),
  portFailure: (port) => port.fail(),
  malformed: (port) => port.emit(null),
  unknownId: (port) => port.emit({ type: "reply", id: 9_999, status: 0 }),
  timeout: () => mock.timers.tick(LOCK_TIMEOUT_MS),
};

interface Cell {
  readonly state: StateName;
  readonly event: EventName;
  readonly next: StateName;
  readonly pending: string;
  readonly lock: string | undefined;
}

const cell = (
  state: StateName,
  event: EventName,
  next: StateName,
  pending: string,
  lock?: string,
): Cell => ({ state, event, next, pending, lock });

const CELLS: Cell[] = [
  cell("running", "reply", "running", "resolved"),
  cell("running", "allocationFailed", "running", "allocationFailed"),
  cell("running", "fatal", "crashed", "crashed"),
  cell("running", "portFailure", "crashed", "crashed"),
  cell("running", "malformed", "crashed", "crashed"),
  cell("running", "unknownId", "crashed", "crashed"),
  // 施錠していない間は、タイマーが無い。
  cell("running", "timeout", "running", "pending"),

  // 先行する要求の応答は、施錠の応答より前に届く。
  cell("locking", "reply", "locking", "resolved", "pending"),
  cell("locking", "allocationFailed", "locking", "allocationFailed", "pending"),
  // 先行する要求の応答が無いまま停止の応答が届いた場合、残る要求は打ち切る。
  cell("locking", "shutdownConfirmed", "closed", "closed", "resolved"),
  cell("locking", "shutdownRejected", "closed", "closed", "lockNotConfirmed"),
  cell("locking", "fatal", "closed", "crashed", "lockNotConfirmed"),
  cell("locking", "portFailure", "closed", "crashed", "lockNotConfirmed"),
  cell("locking", "malformed", "closed", "crashed", "lockNotConfirmed"),
  cell("locking", "unknownId", "closed", "crashed", "lockNotConfirmed"),
  cell("locking", "timeout", "closed", "closed", "lockNotConfirmed"),

  // 停止した Worker から遅れて届く通知は無視する。
  cell("closed", "reply", "closed", "resolved", "resolved"),
  cell("closed", "allocationFailed", "closed", "resolved", "resolved"),
  cell("closed", "shutdownConfirmed", "closed", "resolved", "resolved"),
  cell("closed", "shutdownRejected", "closed", "resolved", "resolved"),
  cell("closed", "fatal", "closed", "resolved", "resolved"),
  cell("closed", "portFailure", "closed", "resolved", "resolved"),
  cell("closed", "malformed", "closed", "resolved", "resolved"),
  cell("closed", "unknownId", "closed", "resolved", "resolved"),
  cell("closed", "timeout", "closed", "resolved", "resolved"),

  cell("crashed", "reply", "crashed", "crashed"),
  cell("crashed", "allocationFailed", "crashed", "crashed"),
  cell("crashed", "fatal", "crashed", "crashed"),
  cell("crashed", "portFailure", "crashed", "crashed"),
  cell("crashed", "malformed", "crashed", "crashed"),
  cell("crashed", "unknownId", "crashed", "crashed"),
  cell("crashed", "timeout", "crashed", "crashed"),
];

describe("SessionWorker の状態と出来事", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout"] }));
  afterEach(() => mock.timers.reset());

  for (const op of PENDING_NAMES) {
    for (const expected of CELLS) {
      const label = `${op} を待つ ${expected.state} の ${expected.event} の後は ${expected.next}`;
      test(label, async () => {
        const fixture = await enter(expected.state, op);

        EVENTS[expected.event](fixture.port, op);
        await settle();

        assert.equal(fixture.pending.outcome, expected.pending);
        assert.equal(fixture.lock?.outcome, expected.lock);
        const ended = expected.next === "closed" || expected.next === "crashed";
        assert.equal(fixture.port.terminations, ended ? 1 : 0);

        // 次の要求の扱いで、遷移先の状態を確かめる。
        const sentBefore = fixture.port.sent.length;
        const probe = observe(fixture.session.open(Uint8Array.of(1)));
        await settle();
        const accepted = expected.next === "running";
        assert.equal(fixture.port.sent.length, sentBefore + (accepted ? 1 : 0));
        const rejection = expected.next === "crashed" ? "crashed" : "closed";
        assert.equal(probe.outcome, accepted ? "pending" : rejection);
      });
    }
  }

  for (const state of ["running", "locking", "closed", "crashed"] as const) {
    test(`${state} の lock の結果`, async () => {
      const fixture = await enter(state);
      const sentBefore = fixture.port.sent.length;

      const again = observe(fixture.session.lock());
      await settle();

      const shutdowns = fixture.port.sent.slice(sentBefore).map((message) => message.op);
      assert.deepEqual(shutdowns, state === "running" ? ["shutdown"] : []);
      const outcome = {
        running: "pending",
        locking: "pending",
        closed: "resolved",
        crashed: "lockNotConfirmed",
      }[state];
      assert.equal(again.outcome, outcome);
    });
  }

  test("施錠は、停止の応答が届くまで Worker を停止しない", async () => {
    const { port, session } = await startSession();
    const lock = observe(session.lock());
    await settle();
    assert.equal(port.terminations, 0);
    assert.equal(lock.outcome, "pending");

    port.reply("shutdown", 0);
    await settle();

    assert.equal(port.terminations, 1);
    assert.equal(lock.outcome, "resolved");
  });

  test("施錠の重複した呼び出しは、停止の要求を 1 回だけ送り、同じ結果になる", async () => {
    const { port, session } = await startSession();
    const first = observe(session.lock());
    const second = observe(session.lock());
    port.reply("shutdown", 0);
    await settle();

    assert.equal(port.sent.filter((message) => message.op === "shutdown").length, 1);
    assert.deepEqual([first.outcome, second.outcome], ["resolved", "resolved"]);
  });

  test("上限で失敗した施錠の後の呼び出しも、同じ失敗になる", async () => {
    const { session } = await startSession();
    const first = observe(session.lock());
    mock.timers.tick(LOCK_TIMEOUT_MS);
    await settle();

    await assert.rejects(session.lock(), rejectsWith("lockNotConfirmed"));
    assert.equal(first.outcome, "lockNotConfirmed");
  });

  for (const [label, option, limit] of [
    ["既定の上限", undefined, LOCK_TIMEOUT_MS],
    ["指定の上限", 250, 250],
  ] as const) {
    test(`${label}の直前は待ち、ちょうどで打ち切る`, async () => {
      const { port, session } = await startSession(option);
      const lock = observe(session.lock());

      mock.timers.tick(limit - 1);
      await settle();
      assert.deepEqual([lock.outcome, port.terminations], ["pending", 0]);

      mock.timers.tick(1);
      await settle();
      assert.deepEqual([lock.outcome, port.terminations], ["lockNotConfirmed", 1]);
    });
  }

  test("施錠に成功した後は、タイマーが経過しても停止を繰り返さない", async () => {
    const { port, session } = await startSession();
    const lock = observe(session.lock());
    port.reply("shutdown", 0);
    await settle();
    mock.timers.tick(LOCK_TIMEOUT_MS * 2);
    await settle();

    assert.deepEqual([lock.outcome, port.terminations], ["resolved", 1]);
  });
});

describe("SessionWorker のタイマー", () => {
  const timers = () =>
    process.getActiveResourcesInfo().filter((resource) => resource === "Timeout").length;

  for (const [label, act] of [
    ["停止の応答", (port: FakeWorkerPort) => port.reply("shutdown", 0)],
    ["故障", (port: FakeWorkerPort) => port.fail()],
  ] as const) {
    test(`${label}で終わった施錠は、タイマーを残さない`, async () => {
      const { port, session } = await startSession();
      const before = timers();
      const lock = observe(session.lock());
      assert.equal(timers(), before + 1);

      act(port);
      await settle();

      assert.notEqual(lock.outcome, "pending");
      assert.equal(timers(), before);
    });
  }
});

describe("SessionWorker の開始", () => {
  test("モジュールを渡す初期化の要求を送り、応答の後にセッションを返す", async () => {
    const port = createFakeWorkerPort();
    const started = observe(
      SessionWorker.start({ module: EMPTY_MODULE, createWorker: () => port }),
    );
    await settle();
    assert.equal(started.outcome, "pending");
    assert.equal(port.sent[0]?.op, "init");
    assert.ok(port.sent[0]?.["module"] instanceof WebAssembly.Module);

    port.reply("init", 0);
    await settle();

    assert.equal(started.outcome, "resolved");
    assert.equal(port.terminations, 0);
  });

  for (const [label, act] of [
    ["fatal の通知", (port: FakeWorkerPort) => port.emit({ type: "fatal" })],
    ["Worker の例外", (port: FakeWorkerPort) => port.fail()],
    ["成功でない応答", (port: FakeWorkerPort) => port.reply("init", 3)],
    ["不正な通知", (port: FakeWorkerPort) => port.emit("ready")],
  ] as const) {
    test(`${label}が原因の開始の失敗は startFailed で、Worker を 1 回停止する`, async () => {
      const port = createFakeWorkerPort();
      const started = SessionWorker.start({ module: EMPTY_MODULE, createWorker: () => port });
      act(port);

      await assert.rejects(started, rejectsWith("startFailed"));
      assert.equal(port.terminations, 1);
    });
  }

  test("Worker の生成の例外は、元の内容を含まない startFailed になる", async () => {
    const started = SessionWorker.start({
      module: EMPTY_MODULE,
      createWorker: () => {
        throw new Error("canary-create");
      },
    });

    await assert.rejects(started, (error: unknown) => {
      assert.ok(error instanceof SessionWorkerError);
      assert.equal(error.code, "startFailed");
      assert.equal(error.cause, undefined);
      assert.ok(!`${error.message}${error.stack}`.includes("canary-create"));
      return true;
    });
  });

  for (const method of ["listen", "postMessage"] as const) {
    test(`${method} の例外は startFailed になり、Worker を 1 回停止する`, async () => {
      const port = createFakeWorkerPort();
      port[method] = () => {
        throw new Error("送受信口の失敗");
      };
      const started = SessionWorker.start({ module: EMPTY_MODULE, createWorker: () => port });

      await assert.rejects(started, rejectsWith("startFailed"));
      assert.equal(port.terminations, 1);
    });
  }

  for (const lockTimeoutMs of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31]) {
    test(`施錠の上限 ${lockTimeoutMs} は RangeError になり、Worker を作らない`, async () => {
      let created = 0;
      const started = SessionWorker.start({
        module: EMPTY_MODULE,
        lockTimeoutMs,
        createWorker: () => {
          created += 1;
          return createFakeWorkerPort();
        },
      });

      await assert.rejects(started, RangeError);
      assert.equal(created, 0);
    });
  }

  for (const lockTimeoutMs of [0, 2_147_483_647]) {
    test(`施錠の上限 ${lockTimeoutMs} を受け付ける`, async () => {
      const { port, session } = await startSession(lockTimeoutMs);

      const lock = session.lock();
      port.reply("shutdown", 0);

      await lock;
      assert.equal(port.terminations, 1);
    });
  }

  test("故障の後の開始は、新しい Worker を作って成功する", async () => {
    const ports: FakeWorkerPort[] = [];
    const createWorker = () => {
      const port = createFakeWorkerPort();
      ports.push(port);
      return port;
    };
    const begin = async () => {
      const started = SessionWorker.start({ module: EMPTY_MODULE, createWorker });
      ports.at(-1)?.reply("init", 0);
      return started;
    };
    const first = await begin();
    ports[0]?.fail();

    const second = await begin();

    assert.equal(ports.length, 2);
    assert.deepEqual([ports[0]?.terminations, ports[1]?.terminations], [1, 0]);
    await assert.rejects(first.open(Uint8Array.of(1)), rejectsWith("crashed"));
    const opened = second.open(Uint8Array.of(1));
    ports[1]?.reply("open", 0);
    assert.equal(await opened, 0);
  });
});

describe("SessionWorker の受け渡し", () => {
  for (const op of ["unlockPassword", "unlockRecoveryCode"] as const) {
    test(`${op} は秘密を転送し、呼び出し元の配列をゼロで上書きする`, async () => {
      const { port, session } = await startSession();
      const secret = Uint8Array.of(11, 22, 33);

      const result = session[op](secret);

      assert.deepEqual([...secret], [0, 0, 0]);
      const buffer = port.transferred.at(-1);
      assert.equal(buffer?.byteLength, 0);
      const received = port.sent.at(-1)?.["secret"] as ArrayBuffer;
      assert.deepEqual([...new Uint8Array(received)], [11, 22, 33]);
      port.reply(op, 4);
      assert.equal(await result, 4);
    });
  }

  test("部分ビューの秘密は、ビューの範囲だけを渡して消去する", async () => {
    const { port, session } = await startSession();
    const whole = Uint8Array.of(1, 2, 3, 4, 5, 6);

    void session.unlockPassword(whole.subarray(2, 4));

    const received = port.sent.at(-1)?.["secret"] as ArrayBuffer;
    assert.deepEqual([...new Uint8Array(received)], [3, 4]);
    assert.deepEqual([...whole], [1, 2, 0, 0, 5, 6]);
  });

  test("プール上の Buffer の秘密も渡せる", async () => {
    const { port, session } = await startSession();
    const secret = Buffer.from("pw");
    assert.ok(secret.buffer.byteLength > secret.length);

    void session.unlockPassword(secret);

    const received = port.sent.at(-1)?.["secret"] as ArrayBuffer;
    assert.equal(new TextDecoder().decode(received), "pw");
    assert.deepEqual([...secret], [0, 0]);
  });

  for (const state of ["closed", "crashed"] as const) {
    test(`${state} で拒否した解錠も、秘密を消去し、送信しない`, async () => {
      const { port, session } = await enter(state);
      const secret = Uint8Array.of(11, 22, 33);
      const sentBefore = port.sent.length;

      await assert.rejects(session.unlockPassword(secret), rejectsWith(state));

      assert.deepEqual([...secret], [0, 0, 0]);
      assert.equal(port.sent.length, sentBefore);
    });
  }

  test("拒否する取得と読み込みは、何も送信しない", async () => {
    const { port, session } = await enter("locking");
    const sentBefore = port.sent.length;

    await assert.rejects(session.open(Uint8Array.of(1)), rejectsWith("closed"));
    await assert.rejects(session.getSecretField(Uint8Array.of(1), 3), rejectsWith("closed"));

    assert.equal(port.sent.length, sentBefore);
    port.reply("shutdown", 0);
  });

  test("送信に失敗した秘密は消去し、Worker を停止する", async () => {
    const { port, session } = await startSession();
    let unsent: ArrayBuffer | undefined;
    port.postMessage = (_message, transfer) => {
      unsent = transfer[0];
      throw new Error("送信の失敗");
    };
    const secret = Uint8Array.of(11, 22, 33);

    await assert.rejects(session.unlockPassword(secret), rejectsWith("crashed"));

    assert.ok(unsent);
    assert.deepEqual([...new Uint8Array(unsent)], [0, 0, 0]);
    assert.deepEqual([...secret], [0, 0, 0]);
    assert.equal(port.terminations, 1);
  });

  test("Vault と識別子は呼び出し元の配列を変えずに渡す", async () => {
    const { port, session } = await startSession();
    const vault = Uint8Array.of(70, 86);
    const entryId = Uint8Array.of(9, 8, 7);

    void session.open(vault);
    void session.getSecretField(entryId, 6);

    assert.deepEqual([...vault], [70, 86]);
    assert.deepEqual([...entryId], [9, 8, 7]);
    const [open, get] = port.sent.slice(-2);
    assert.deepEqual([...new Uint8Array(open?.["vault"] as ArrayBuffer)], [70, 86]);
    assert.deepEqual([...new Uint8Array(get?.["entryId"] as ArrayBuffer)], [9, 8, 7]);
    assert.equal(get?.["field"], 6);
  });

  for (const [label, view] of [
    ["プール上の Buffer", () => Buffer.from([70, 86])],
    ["部分ビュー", () => Uint8Array.of(1, 70, 86, 2).subarray(1, 3)],
  ] as const) {
    test(`${label}の Vault と識別子は、ビューの範囲だけを渡す`, async () => {
      const { port, session } = await startSession();
      const vault = view();
      const entryId = view();
      assert.ok(vault.buffer.byteLength > vault.length);

      void session.open(vault);
      void session.getSecretField(entryId, 3);

      const [open, get] = port.sent.slice(-2);
      assert.deepEqual([...new Uint8Array(open?.["vault"] as ArrayBuffer)], [70, 86]);
      assert.deepEqual([...new Uint8Array(get?.["entryId"] as ArrayBuffer)], [70, 86]);
      assert.deepEqual([...vault], [70, 86]);
      assert.deepEqual([...entryId], [70, 86]);
      assert.equal(port.terminations, 0);
    });
  }

  test("空の値の取得は、長さ 0 の値を返す", async () => {
    const { port, session } = await startSession();

    const found = session.getSecretField(Uint8Array.of(1), 6);
    port.reply("getSecretField", 0, new ArrayBuffer(0));

    assert.deepEqual(await found, { status: 0, value: new Uint8Array(0) });
  });

  test("取得の成功は値を返し、失敗は値を返さない", async () => {
    const { port, session } = await startSession();
    const found = session.getSecretField(Uint8Array.of(1), 3);
    port.reply("getSecretField", 0, Uint8Array.of(5, 6).buffer);
    const value = await found;
    assert.equal(value.status, 0);
    assert.deepEqual([...(value.value ?? [])], [5, 6]);

    const missing = session.getSecretField(Uint8Array.of(1), 3);
    port.reply("getSecretField", 2);
    assert.deepEqual(await missing, { status: 2 });
  });

  for (const state of ["closed", "crashed"] as const) {
    test(`${state} に遅れて届いた値は消去する`, async () => {
      const { port } = await enter(state);
      const output = Uint8Array.of(5, 6);

      port.emit({ type: "reply", id: 2, status: 0, output: output.buffer });

      assert.deepEqual([...output], [0, 0]);
    });
  }

  test("対応する要求の無い値は消去する", async () => {
    const { port } = await startSession();
    const output = Uint8Array.of(5, 6);
    const recoveryCode = Uint8Array.of(7, 8);

    port.emit({
      type: "reply",
      id: 9_999,
      status: 0,
      output: output.buffer,
      recoveryCode: recoveryCode.buffer,
    });

    assert.deepEqual([...output], [0, 0]);
    assert.deepEqual([...recoveryCode], [0, 0]);
  });

  for (const state of ["closed", "crashed"] as const) {
    test(`${state} に遅れて届いたリカバリーコードは消去する`, async () => {
      const { port } = await enter(state);
      const recoveryCode = Uint8Array.of(7, 8);

      port.emit({ type: "reply", id: 2, status: 0, recoveryCode: recoveryCode.buffer });

      assert.deepEqual([...recoveryCode], [0, 0]);
    });
  }
});

describe("SessionWorker の追加の操作", () => {
  for (const state of ["locking", "closed", "crashed"] as const) {
    for (const op of OPERATION_NAMES) {
      test(`${state} の ${op} は拒否し、何も送信しない`, async () => {
        const { port, session } = await enter(state);
        const sentBefore = port.sent.length;

        const result = OPERATIONS[op](session);

        // 送信した場合は応答が無く終わらないため、待つ前に調べる。
        assert.equal(port.sent.length, sentBefore);
        await assert.rejects(result, rejectsWith(state === "crashed" ? "crashed" : "closed"));
        if (state === "locking") {
          port.reply("shutdown", 0);
        }
      });
    }

    test(`${state} で拒否した追加は、秘密を消去する`, async () => {
      const { port, session } = await enter(state);
      const fields = Uint8Array.of(11, 22, 33);
      const sentBefore = port.sent.length;

      const result = session.upsertEntry(Uint8Array.of(9), fields, 7n);

      assert.equal(port.sent.length, sentBefore);
      assert.deepEqual([...fields], [0, 0, 0]);
      await assert.rejects(result);
      if (state === "locking") {
        port.reply("shutdown", 0);
      }
    });
  }

  for (const op of OPERATION_NAMES) {
    test(`running の ${op} の失敗は、状態コードだけを返す`, async () => {
      const { port, session } = await startSession();

      const result = OPERATIONS[op](session);
      port.reply(op, 5);

      assert.deepEqual(await result, op === "deleteEntry" ? 5 : { status: 5 });
    });

    test(`${op} の確保の失敗は allocationFailed で、次の要求を受け付ける`, async () => {
      const { port, session } = await startSession();

      const result = OPERATIONS[op](session);
      port.emit({ type: "allocationFailed", id: port.idOf(op) });

      await assert.rejects(result, rejectsWith("allocationFailed"));
      const next = session.deleteEntry(Uint8Array.of(1));
      port.reply("deleteEntry", 0);
      assert.equal(await next, 0);
    });
  }

  test("送信に失敗した追加は、識別子とフィールドの複製を消去し、Worker を停止する", async () => {
    const { port, session } = await startSession();
    let unsent: ArrayBuffer[] = [];
    port.postMessage = (_message, transfer) => {
      unsent = [...transfer];
      throw new Error("送信の失敗");
    };
    const fields = Uint8Array.of(11, 22, 33);

    const result = session.upsertEntry(Uint8Array.of(9, 8), fields, 7n);

    await assert.rejects(result, rejectsWith("crashed"));
    assert.deepEqual(
      unsent.map((buffer) => [...new Uint8Array(buffer)]),
      [
        [0, 0],
        [0, 0, 0],
      ],
    );
    assert.deepEqual([...fields], [0, 0, 0]);
    assert.equal(port.terminations, 1);
  });

  test("一覧は引数の無い要求を送り、値を返す", async () => {
    const { port, session } = await startSession();

    const result = session.listEntries();
    assert.deepEqual(Object.keys(port.sent.at(-1) ?? {}).sort(), ["id", "op"]);
    port.reply("listEntries", 0, Uint8Array.of(0, 0, 0, 0).buffer);

    assert.deepEqual(await result, { status: 0, list: Uint8Array.of(0, 0, 0, 0) });
  });

  test("追加はフィールドを転送し、呼び出し元の配列をゼロで上書きする", async () => {
    const { port, session } = await startSession();
    const entryId = Uint8Array.of(9, 8);
    const fields = Uint8Array.of(11, 22, 33);

    const result = session.upsertEntry(entryId, fields, 7n);

    assert.deepEqual([...fields], [0, 0, 0]);
    assert.deepEqual([...entryId], [9, 8]);
    assert.deepEqual(
      port.transferred.slice(-2).map((buffer) => buffer.byteLength),
      [0, 0],
    );
    const sent = port.sent.at(-1);
    assert.deepEqual([...new Uint8Array(sent?.["entryId"] as ArrayBuffer)], [9, 8]);
    assert.deepEqual([...new Uint8Array(sent?.["secret"] as ArrayBuffer)], [11, 22, 33]);
    assert.equal(sent?.["now"], 7n);
    port.reply("upsertEntry", 0, Uint8Array.of(1, 2).buffer);
    assert.deepEqual(await result, { status: 0, entryId: Uint8Array.of(1, 2) });
  });

  test("追加の部分ビューは、ビューの範囲だけを渡して消去する", async () => {
    const { port, session } = await startSession();
    // 識別子とフィールドが、同じ領域の別の範囲を指す。
    const whole = Uint8Array.of(1, 2, 3, 4, 5, 6);

    void session.upsertEntry(whole.subarray(0, 2), whole.subarray(2, 4), 7n);

    const sent = port.sent.at(-1);
    assert.deepEqual([...new Uint8Array(sent?.["entryId"] as ArrayBuffer)], [1, 2]);
    assert.deepEqual([...new Uint8Array(sent?.["secret"] as ArrayBuffer)], [3, 4]);
    assert.deepEqual([...whole], [1, 2, 0, 0, 5, 6]);
  });

  test("識別子がフィールドと重なる場合も、消去の前の内容を渡す", async () => {
    const { port, session } = await startSession();
    const whole = Uint8Array.of(1, 2, 3);

    void session.upsertEntry(whole, whole, 7n);

    assert.deepEqual([...new Uint8Array(port.sent.at(-1)?.["entryId"] as ArrayBuffer)], [1, 2, 3]);
  });

  test("削除は識別子の範囲だけを渡し、状態コードを返す", async () => {
    const { port, session } = await startSession();
    const entryId = Uint8Array.of(1, 9, 8, 2).subarray(1, 3);

    const result = session.deleteEntry(entryId);

    assert.deepEqual([...new Uint8Array(port.sent.at(-1)?.["entryId"] as ArrayBuffer)], [9, 8]);
    assert.deepEqual([...entryId], [9, 8]);
    port.reply("deleteEntry", 0);
    assert.equal(await result, 0);
  });

  test("保存は世代を渡し、Vault を返す", async () => {
    const { port, session } = await startSession();

    const result = session.seal(5n);
    assert.equal(port.sent.at(-1)?.["expectedEpoch"], 5n);
    port.reply("seal", 0, Uint8Array.of(70, 86).buffer);

    assert.deepEqual(await result, { status: 0, vault: Uint8Array.of(70, 86) });
  });

  for (const value of [0n, 2n ** 64n - 1n]) {
    test(`現在時刻と世代の ${value} を受け付ける`, async () => {
      const { port, session } = await startSession();

      void session.upsertEntry(new Uint8Array(0), Uint8Array.of(1), value);
      void session.seal(value);

      const [upsert, seal] = port.sent.slice(-2);
      assert.equal(upsert?.["now"], value);
      assert.equal(seal?.["expectedEpoch"], value);
    });
  }

  for (const [label, value] of [
    ["負の値", -1n],
    ["上限の超過", 2n ** 64n],
    // 下位 64 ビットが 1 になり、そのまま渡すと世代 1 として照合される。
    ["下位ビットが一致する超過", 2n ** 64n + 1n],
    ["number", 1 as unknown as bigint],
  ] as const) {
    test(`現在時刻と世代の${label}は RangeError で、何も送信せず、秘密を消去する`, async () => {
      const { port, session } = await startSession();
      const sentBefore = port.sent.length;
      const fields = Uint8Array.of(11, 22, 33);

      const upsert = session.upsertEntry(Uint8Array.of(9), fields, value);
      const seal = session.seal(value);

      // 送信した場合は応答が無く終わらないため、待つ前に調べる。
      assert.equal(port.sent.length, sentBefore);
      assert.deepEqual([...fields], [0, 0, 0]);
      await assert.rejects(upsert, RangeError);
      await assert.rejects(seal, RangeError);
      assert.equal(port.terminations, 0);
    });
  }
});

describe("SessionWorker の Vault の作成", () => {
  /** 作成を始め、初期化の応答まで進める。 */
  async function startCreate(password = Uint8Array.of(11, 22, 33)) {
    const port = createFakeWorkerPort();
    const options = { module: EMPTY_MODULE, createWorker: () => port };
    const result = SessionWorker.createVault(options, password);
    const state = observe(result);
    port.reply("init", 0);
    await settle();
    return { port, result, state, password };
  }

  const vault = () => Uint8Array.of(70, 86).buffer;
  const code = () => Uint8Array.of(65, 66).buffer;

  test("パスワードは呼び出しの中で消去し、初期化の後に転送する", async () => {
    const port = createFakeWorkerPort();
    const password = Uint8Array.of(11, 22, 33);

    void SessionWorker.createVault({ module: EMPTY_MODULE, createWorker: () => port }, password);

    assert.deepEqual([...password], [0, 0, 0]);
    assert.deepEqual(
      port.sent.map((message) => message.op),
      ["init"],
    );
    port.reply("init", 0);
    await settle();
    const sent = port.sent.at(-1);
    assert.equal(sent?.op, "createVault");
    assert.deepEqual([...new Uint8Array(sent?.["secret"] as ArrayBuffer)], [11, 22, 33]);
    assert.equal(port.transferred.at(-1)?.byteLength, 0);
    port.reply("createVault", 0, vault(), code());
  });

  test("部分ビューのパスワードは、ビューの範囲だけを渡して消去する", async () => {
    const whole = Uint8Array.of(1, 2, 3, 4);

    const { port } = await startCreate(whole.subarray(1, 3));

    assert.deepEqual([...new Uint8Array(port.sent.at(-1)?.["secret"] as ArrayBuffer)], [2, 3]);
    assert.deepEqual([...whole], [1, 0, 0, 4]);
    port.reply("createVault", 0, vault(), code());
  });

  test("成功は Vault とリカバリーコードを返し、Worker を 1 回停止する", async () => {
    const { port, result } = await startCreate();
    assert.equal(port.terminations, 0);

    port.reply("createVault", 0, vault(), code());

    assert.deepEqual(await result, {
      status: 0,
      vault: new Uint8Array(vault()),
      recoveryCode: new Uint8Array(code()),
    });
    assert.equal(port.terminations, 1);
  });

  test("失敗の状態コードは、値を付けずに返し、Worker を停止する", async () => {
    const { port, result } = await startCreate();

    port.reply("createVault", 2);

    assert.deepEqual(await result, { status: 2 });
    assert.equal(port.terminations, 1);
  });

  for (const [label, expected, act] of [
    [
      "確保の失敗",
      "allocationFailed",
      (port: FakeWorkerPort) =>
        port.emit({ type: "allocationFailed", id: port.idOf("createVault") }),
    ],
    ["fatal の通知", "crashed", (port: FakeWorkerPort) => port.emit({ type: "fatal" })],
    ["Worker の例外", "crashed", (port: FakeWorkerPort) => port.fail()],
    ["不正な通知", "crashed", (port: FakeWorkerPort) => port.emit(null)],
  ] as const) {
    test(`作成中の${label}は ${expected} で、Worker を 1 回停止する`, async () => {
      const { port, result } = await startCreate();

      act(port);

      await assert.rejects(result, rejectsWith(expected));
      assert.equal(port.terminations, 1);
    });
  }

  test("停止の後に届いた値は消去する", async () => {
    const { port, result } = await startCreate();
    port.reply("createVault", 2);
    await result;
    const output = Uint8Array.of(5, 6);
    const recoveryCode = Uint8Array.of(7, 8);

    port.emit({
      type: "reply",
      id: 2,
      status: 0,
      output: output.buffer,
      recoveryCode: recoveryCode.buffer,
    });

    assert.deepEqual([...output, ...recoveryCode], [0, 0, 0, 0]);
  });

  test("送信に失敗した秘密は消去し、Worker を停止する", async () => {
    const port = createFakeWorkerPort();
    const result = SessionWorker.createVault(
      { module: EMPTY_MODULE, createWorker: () => port },
      Uint8Array.of(11, 22, 33),
    );
    let unsent: ArrayBuffer | undefined;
    port.reply("init", 0);
    port.postMessage = (_message, transfer) => {
      unsent = transfer[0];
      throw new Error("送信の失敗");
    };

    await assert.rejects(result, rejectsWith("crashed"));

    assert.ok(unsent);
    assert.deepEqual([...new Uint8Array(unsent)], [0, 0, 0]);
    assert.equal(port.terminations, 1);
  });

  test("開始の失敗は startFailed で、パスワードと複製を消去する", async (context) => {
    const fills = context.mock.method(Uint8Array.prototype, "fill");
    const port = createFakeWorkerPort();
    const password = Uint8Array.of(11, 22, 33);

    const result = SessionWorker.createVault(
      { module: EMPTY_MODULE, createWorker: () => port },
      password,
    );
    port.reply("init", 3);

    await assert.rejects(result, rejectsWith("startFailed"));
    assert.equal(port.terminations, 1);
    assert.deepEqual([...password], [0, 0, 0]);
    const wiped = new Set(
      fills.mock.calls
        .map((call) => call.this as Uint8Array)
        .filter((view) => view.length === 3)
        .map((view) => view.buffer),
    );
    // 呼び出し元の配列と、送信前の複製の 2 つである。
    assert.equal(wiped.size, 2);
    for (const buffer of wiped) {
      assert.deepEqual([...new Uint8Array(buffer)], [0, 0, 0]);
    }
  });
});

describe("既定の Worker", () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "Worker");
  afterEach(() => {
    if (original === undefined) {
      Reflect.deleteProperty(globalThis, "Worker");
    } else {
      Object.defineProperty(globalThis, "Worker", original);
    }
  });

  /** `Worker` の生成の引数と、操作を記録する。 */
  function stubWorker() {
    const record = {
      args: [] as unknown[],
      posted: [] as unknown[],
      terminations: 0,
      instance: undefined as Record<string, (event: unknown) => void> | undefined,
    };
    Object.defineProperty(globalThis, "Worker", {
      configurable: true,
      value: class {
        constructor(...args: unknown[]) {
          record.args = args;
          record.instance = this as unknown as Record<string, (event: unknown) => void>;
        }
        postMessage(message: unknown, transfer: unknown) {
          record.posted.push([message, transfer]);
        }
        terminate() {
          record.terminations += 1;
        }
      },
    });
    return record;
  }

  test("worker.js を ES モジュールの Worker として起動する", () => {
    const record = stubWorker();

    const port = createModuleWorker();

    const [url, options] = record.args;
    assert.ok(url instanceof URL);
    assert.equal(url.href, new URL("../src/worker.js", import.meta.url).href);
    assert.deepEqual(options, { type: "module" });
    port.postMessage("要求", []);
    port.terminate();
    assert.deepEqual(record.posted, [["要求", []]]);
    assert.equal(record.terminations, 1);
  });

  test("通知を届け、例外のイベントは親へ伝えずに故障として扱う", () => {
    const record = stubWorker();
    const messages: unknown[] = [];
    let failures = 0;
    createModuleWorker().listen({
      message: (data) => messages.push(data),
      failure: () => {
        failures += 1;
      },
    });
    let prevented = 0;

    record.instance?.["onmessage"]?.({ data: "応答" });
    record.instance?.["onmessageerror"]?.({});
    record.instance?.["onerror"]?.({
      preventDefault: () => {
        prevented += 1;
      },
    });

    assert.deepEqual(messages, ["応答"]);
    assert.equal(failures, 2);
    assert.equal(prevented, 1);
  });
});

/** 範囲外の上限の時間。 */
const INVALID_TIMEOUTS = [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31, "10", null];

const timerCount = () =>
  process.getActiveResourcesInfo().filter((resource) => resource === "Timeout").length;

describe("上限の時間の指定の検査", () => {
  for (const option of ["lockTimeoutMs", "startTimeoutMs", "createTimeoutMs"] as const) {
    for (const value of [0, 1, 2_147_483_647, undefined]) {
      test(`${option} の ${value} を受け付ける`, () => {
        assert.doesNotThrow(() => assertTimeouts({ [option]: value }));
      });
    }
    for (const value of INVALID_TIMEOUTS) {
      test(`${option} の ${String(value)} は RangeError になる`, () => {
        const message = {
          lockTimeoutMs: "施錠の上限の指定が範囲外です。",
          startTimeoutMs: "開始の上限の指定が範囲外です。",
          createTimeoutMs: "作成の上限の指定が範囲外です。",
        }[option];
        assert.throws(() => assertTimeouts({ [option]: value as number }), {
          name: "RangeError",
          message,
        });
      });
    }
  }

  test("空の指定を受け付ける", () => {
    assert.doesNotThrow(() => assertTimeouts({}));
  });
});

describe("SessionWorker の開始の上限", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout"] }));
  afterEach(() => mock.timers.reset());

  for (const [label, option, limit] of [
    ["既定の上限", undefined, 10_000],
    ["指定の上限", 250, 250],
    ["上限 0", 0, 0],
  ] as const) {
    test(`初期化の応答が無い場合、${label}の直前は待ち、ちょうどで startFailed になる`, async () => {
      const port = createFakeWorkerPort();
      const started = observe(
        SessionWorker.start({
          module: EMPTY_MODULE,
          createWorker: () => port,
          ...(option === undefined ? {} : { startTimeoutMs: option }),
        }),
      );

      if (limit > 0) {
        mock.timers.tick(limit - 1);
        await settle();
        assert.deepEqual([started.outcome, port.terminations], ["pending", 0]);
      }

      mock.timers.tick(1);
      await settle();
      assert.deepEqual([started.outcome, port.terminations], ["startFailed", 1]);

      // 停止の後に届いた初期化の応答は、結果を変えない。
      port.reply("init", 0);
      await settle();
      assert.deepEqual([started.outcome, port.terminations], ["startFailed", 1]);
    });
  }

  test("開始に成功した後は、上限を過ぎても停止しない", async () => {
    const port = createFakeWorkerPort();
    const started = SessionWorker.start({ module: EMPTY_MODULE, createWorker: () => port });
    port.reply("init", 0);
    const session = await started;

    mock.timers.tick(20_000);
    await settle();

    assert.equal(port.terminations, 0);
    const opened = observe(session.open(Uint8Array.of(1)));
    await settle();
    assert.equal(port.sent.at(-1)?.op, "open");
    assert.equal(opened.outcome, "pending");
  });

  for (const value of INVALID_TIMEOUTS) {
    test(`開始の上限 ${String(value)} は RangeError になり、Worker を作らない`, async () => {
      let created = 0;
      const started = SessionWorker.start({
        module: EMPTY_MODULE,
        startTimeoutMs: value as number,
        createWorker: () => {
          created += 1;
          return createFakeWorkerPort();
        },
      });

      await assert.rejects(started, {
        name: "RangeError",
        message: "開始の上限の指定が範囲外です。",
      });
      assert.equal(created, 0);
    });
  }
});

describe("SessionWorker の開始のタイマー", () => {
  for (const [label, act] of [
    ["成功の応答", (port: FakeWorkerPort) => port.reply("init", 0)],
    ["失敗の応答", (port: FakeWorkerPort) => port.reply("init", 3)],
    ["故障", (port: FakeWorkerPort) => port.fail()],
  ] as const) {
    test(`${label}で終わった開始は、タイマーを残さない`, async () => {
      const before = timerCount();
      const port = createFakeWorkerPort();
      const started = SessionWorker.start({ module: EMPTY_MODULE, createWorker: () => port });
      assert.equal(timerCount(), before + 1);

      act(port);
      await started.catch(() => {});

      assert.equal(timerCount(), before);
    });
  }

  test("Worker の生成に失敗した開始は、タイマーを残さない", async () => {
    const before = timerCount();
    const started = SessionWorker.start({
      module: EMPTY_MODULE,
      createWorker: () => {
        throw new Error("生成の失敗");
      },
    });

    await assert.rejects(started, rejectsWith("startFailed"));
    assert.equal(timerCount(), before);
  });
});

describe("SessionWorker の作成の上限", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout"] }));
  afterEach(() => mock.timers.reset());

  /** 作成を始め、初期化の応答まで進める。 */
  async function startCreate(createTimeoutMs?: number) {
    const port = createFakeWorkerPort();
    const result = SessionWorker.createVault(
      {
        module: EMPTY_MODULE,
        createWorker: () => port,
        ...(createTimeoutMs === undefined ? {} : { createTimeoutMs }),
      },
      Uint8Array.of(11, 22, 33),
    );
    const state = observe(result);
    port.reply("init", 0);
    await settle();
    assert.equal(port.sent.at(-1)?.op, "createVault");
    return { port, result, state };
  }

  for (const [label, option, limit] of [
    ["既定の上限", undefined, 10_000],
    ["指定の上限", 250, 250],
  ] as const) {
    test(`作成の応答が無い場合、${label}の直前は待ち、ちょうどで timedOut になる`, async () => {
      const { port, state } = await startCreate(option);

      mock.timers.tick(limit - 1);
      await settle();
      assert.deepEqual([state.outcome, port.terminations], ["pending", 0]);

      mock.timers.tick(1);
      await settle();
      assert.deepEqual([state.outcome, port.terminations], ["timedOut", 1]);
    });
  }

  test("上限の後に届いた Vault とリカバリーコードは消去する", async () => {
    const { port, result } = await startCreate();
    mock.timers.tick(10_000);
    await assert.rejects(result, rejectsWith("timedOut"));
    const vault = Uint8Array.of(1, 2);
    const recoveryCode = Uint8Array.of(3, 4);

    port.reply("createVault", 0, vault.buffer, recoveryCode.buffer);

    assert.deepEqual([...vault, ...recoveryCode], [0, 0, 0, 0]);
  });

  test("作成の上限は、初期化の後に数え始める", async () => {
    const port = createFakeWorkerPort();
    const state = observe(
      SessionWorker.createVault(
        {
          module: EMPTY_MODULE,
          createWorker: () => port,
          createTimeoutMs: 100,
          startTimeoutMs: 500,
        },
        Uint8Array.of(1),
      ),
    );
    mock.timers.tick(400);
    await settle();
    port.reply("init", 0);
    await settle();

    mock.timers.tick(99);
    await settle();
    assert.equal(state.outcome, "pending");

    mock.timers.tick(1);
    await settle();
    assert.equal(state.outcome, "timedOut");
  });

  test("初期化の応答が無い作成は、開始の上限で startFailed になる", async () => {
    const port = createFakeWorkerPort();
    const password = Uint8Array.of(1, 2);
    const state = observe(
      SessionWorker.createVault(
        { module: EMPTY_MODULE, createWorker: () => port, startTimeoutMs: 300 },
        password,
      ),
    );

    mock.timers.tick(300);
    await settle();

    assert.deepEqual([state.outcome, port.terminations], ["startFailed", 1]);
    assert.deepEqual([...password], [0, 0]);
  });

  test("上限より前の応答は成功し、上限を過ぎても停止を繰り返さない", async () => {
    const { port, result } = await startCreate();
    mock.timers.tick(9_999);
    port.reply("createVault", 0, Uint8Array.of(1).buffer, Uint8Array.of(2).buffer);
    assert.equal((await result).status, 0);

    mock.timers.tick(10_000);
    await settle();

    assert.equal(port.terminations, 1);
  });

  for (const [option, message] of [
    ["createTimeoutMs", "作成の上限の指定が範囲外です。"],
    ["startTimeoutMs", "開始の上限の指定が範囲外です。"],
  ] as const) {
    test(`${option} の範囲外の値は RangeError で、Worker を作らずにパスワードを消去する`, async () => {
      let created = 0;
      const password = Uint8Array.of(1, 2, 3);

      const result = SessionWorker.createVault(
        {
          module: EMPTY_MODULE,
          [option]: -1,
          createWorker: () => {
            created += 1;
            return createFakeWorkerPort();
          },
        },
        password,
      );

      await assert.rejects(result, { name: "RangeError", message });
      assert.equal(created, 0);
      assert.deepEqual([...password], [0, 0, 0]);
    });
  }
});

describe("SessionWorker の作成のタイマー", () => {
  for (const [label, act] of [
    [
      "成功の応答",
      (port: FakeWorkerPort) =>
        port.reply("createVault", 0, Uint8Array.of(1).buffer, Uint8Array.of(2).buffer),
    ],
    ["失敗の応答", (port: FakeWorkerPort) => port.reply("createVault", 2)],
    ["故障", (port: FakeWorkerPort) => port.fail()],
  ] as const) {
    test(`${label}で終わった作成は、タイマーを残さない`, async () => {
      const before = timerCount();
      const port = createFakeWorkerPort();
      const result = SessionWorker.createVault(
        { module: EMPTY_MODULE, createWorker: () => port },
        Uint8Array.of(1),
      );
      port.reply("init", 0);
      await settle();
      assert.equal(timerCount(), before + 1);

      act(port);
      await result.catch(() => {});

      assert.equal(timerCount(), before);
    });
  }
});

describe("SessionWorker の指定の型", () => {
  for (const [label, value] of [
    ["null", null],
    ["undefined", undefined],
    ["数値", 1],
    ["文字列", "module"],
    ["真偽値", true],
  ] as const) {
    test(`${label}の開始の指定は、固定のメッセージの TypeError になる`, async () => {
      await assert.rejects(SessionWorker.start(value as never), {
        name: "TypeError",
        message: "指定がオブジェクトではありません。",
      });
    });

    test(`${label}の作成の指定は TypeError で、パスワードを消去する`, async () => {
      const password = Uint8Array.of(1, 2);
      await assert.rejects(SessionWorker.createVault(value as never, password), {
        name: "TypeError",
        message: "指定がオブジェクトではありません。",
      });
      assert.deepEqual([...password], [0, 0]);
    });
  }
});
