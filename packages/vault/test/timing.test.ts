/**
 * 無操作の期限、再認証、マスターパスワードの変更のテスト。
 *
 * 3 つの層を、模擬の送受信口で確かめる。
 *
 * - Worker 側 ({@link serveSession}): 設定の受け渡しと、施錠の印 (`locked`) の付与。
 * - メインスレッド側 ({@link SessionWorker}): 新しい操作の送信と、施錠の通知による Worker の停止。
 * - 公開の API ({@link VaultSession}): 設定の検査、経過時間の通知、ページの出来事、再認証の API。
 *
 * 本番ビルドの Wasm を使う確認は `client-integration.test.ts` で行う。
 */
import assert from "node:assert/strict";
import { afterEach, describe, mock, test } from "node:test";
import { type OpenVaultOptions, VaultClient, type VaultSession } from "../src/client.ts";
import { VaultError, type VaultErrorCode } from "../src/errors.ts";
import type { SessionRequest, TimingConfig } from "../src/protocol.ts";
import { type Instantiate, serveSession } from "../src/serve.ts";
import { SessionWorker, SessionWorkerError } from "../src/session-worker.ts";
import { buildModule, SESSION_EXPORTS, SESSION_IMPORTS } from "./support/module-builder.ts";
import {
  createFakeEndpoint,
  createFakeSessionModule,
  createFakeWorkerPort,
  FAKE_HANDLE,
  type FakeEndpoint,
  type FakeSessionModule,
  type FakeWorkerPort,
} from "./support/ports.ts";

const EMPTY_MODULE = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
const MODULE = new WebAssembly.Module(
  buildModule({ imports: SESSION_IMPORTS, exports: SESSION_EXPORTS }),
);

/** `FVAU | version | suite_id | epoch` のヘッダーで始まる Vault。 */
const VAULT = Uint8Array.from([0x46, 0x56, 0x41, 0x55, 1, 2, 0, 0, 0, 0, 0, 0, 0, 7, 0xaa, 0xbb]);

/** 解決済みの約束の後続処理を進める。 */
const settle = () => new Promise((resolve) => setImmediate(resolve));

const bytes = (...values: number[]) => Uint8Array.from(values).buffer;
const bufferOf = (value: unknown) => [...new Uint8Array(value as ArrayBuffer)];

const TIMING: TimingConfig = {
  idleLimit: 100n,
  reauthWindow: 30n,
  failureLimit: 3,
  singleUse: true,
};

afterEach(() => {
  mock.timers.reset();
  mock.restoreAll();
  uninstallPage();
});

/** 約束の結果を、待たずに読めるようにする。 */
function observe(promise: Promise<unknown>): { outcome: string; value?: unknown } {
  const state: { outcome: string; value?: unknown } = { outcome: "pending" };
  promise.then(
    (value) => {
      state.outcome = "resolved";
      state.value = value;
    },
    (error: unknown) => {
      state.outcome =
        error instanceof VaultError || error instanceof SessionWorkerError
          ? error.code
          : error instanceof Error
            ? error.name
            : "unexpected";
      state.value = error;
    },
  );
  return state;
}

// ---------------------------------------------------------------------------
// Worker 側
// ---------------------------------------------------------------------------

interface WorkerFixture {
  readonly endpoint: FakeEndpoint;
  readonly module: FakeSessionModule;
}

/** 初期化を終えた Worker。 */
async function readyWorker(): Promise<WorkerFixture> {
  const endpoint = createFakeEndpoint();
  const module = createFakeSessionModule();
  const instantiate: Instantiate = async () => ({ exports: module });
  serveSession(endpoint, instantiate);
  endpoint.deliver({ id: 1, op: "init", module: EMPTY_MODULE });
  await settle();
  endpoint.posted.length = 0;
  return { endpoint, module };
}

/** Vault を開いた Worker。開くまでの記録は空にする。 */
async function openedWorker(timing?: TimingConfig): Promise<WorkerFixture> {
  const fixture = await readyWorker();
  fixture.endpoint.deliver({ id: 2, op: "open", vault: bytes(70, 86), timing });
  fixture.endpoint.posted.length = 0;
  fixture.module.calls.length = 0;
  fixture.module.inputs.length = 0;
  fixture.module.timings.length = 0;
  fixture.module.lockChecks.length = 0;
  return fixture;
}

const reply = (id: number, status: number, locked = false) => ({
  type: "reply",
  id,
  status,
  ...(locked ? { locked: true } : {}),
});

describe("Worker: 設定の受け渡し", () => {
  test("設定は、開く前に渡し、1 回で使い切る指定を 1 と 0 に変える", async () => {
    for (const [singleUse, expected] of [
      [true, 1],
      [false, 0],
    ] as const) {
      const { endpoint, module } = await readyWorker();
      endpoint.deliver({
        id: 2,
        op: "open",
        vault: bytes(70, 86),
        timing: { ...TIMING, singleUse },
      });

      assert.deepEqual(module.calls, [["setTiming"], ["open"]]);
      assert.deepEqual(module.timings, [[100n, 30n, 3, expected]]);
      assert.deepEqual(endpoint.posted, [reply(2, 0)]);
    }
  });

  test("設定が無い要求では、設定を渡さない", async () => {
    const { endpoint, module } = await readyWorker();

    endpoint.deliver({ id: 2, op: "open", vault: bytes(70, 86) });

    assert.deepEqual(module.calls, [["open"]]);
  });

  test("設定の失敗は状態コードで返し、Vault を開かない", async () => {
    const { endpoint, module } = await readyWorker();
    module.statuses.set("setTiming", 2);

    endpoint.deliver({ id: 2, op: "open", vault: bytes(70, 86), timing: TIMING });
    endpoint.deliver({ id: 3, op: "unlockPassword", secret: bytes(1) });

    assert.deepEqual(endpoint.posted, [reply(2, 2), reply(3, 0)]);
    // 開いていないため、解錠は無効なハンドル 0 を指す。
    assert.deepEqual(module.calls, [["setTiming"], ["unlockPassword", 0]]);
  });

  test("開いているセッションがある場合は、設定を渡さず拒否する", async () => {
    const { endpoint, module } = await openedWorker(TIMING);

    endpoint.deliver({ id: 5, op: "open", vault: bytes(70, 86), timing: TIMING });

    assert.deepEqual(endpoint.posted, [reply(5, 5)]);
    assert.deepEqual(module.calls, []);
  });
});

describe("Worker: 経過の通知と再認証", () => {
  test("経過時間をそのまま渡す", async () => {
    const { endpoint, module } = await openedWorker();

    endpoint.deliver({ id: 5, op: "elapse", delta: 1_500n });

    assert.deepEqual(module.calls, [["elapse"]]);
    assert.deepEqual(module.wide, [1_500n]);
  });

  test("再認証とパスワードの変更は、ハンドルと入力を渡して、入力を消去する", async () => {
    for (const op of ["reauthPassword", "reauthRecoveryCode", "changePassword"] as const) {
      const { endpoint, module } = await openedWorker();
      const secret = bytes(11, 22, 33);

      endpoint.deliver({ id: 5, op, secret });

      assert.deepEqual(module.calls, [[op, FAKE_HANDLE]], op);
      assert.deepEqual(module.inputs, [[11, 22, 33]], op);
      assert.deepEqual(bufferOf(secret), [0, 0, 0], op);
      assert.equal(module.live.size, 0, op);
    }
  });
});

/** 失敗した場合に、施錠の有無を確かめる要求と、その状態コードを返すエクスポートの名前。 */
const GUARDED: ReadonlyArray<readonly [SessionRequest, string]> = [
  [{ id: 5, op: "elapse", delta: 1n }, "elapse"],
  [{ id: 5, op: "reauthPassword", secret: bytes(1) }, "reauthPassword"],
  [{ id: 5, op: "reauthRecoveryCode", secret: bytes(1) }, "reauthRecoveryCode"],
  [{ id: 5, op: "changePassword", secret: bytes(1) }, "changePassword"],
  [{ id: 5, op: "listEntries" }, "list"],
  [{ id: 5, op: "getSecretField", entryId: bytes(9), field: 3 }, "getSecretField"],
  [{ id: 5, op: "upsertEntry", entryId: bytes(9), secret: bytes(1), now: 1n }, "upsert"],
  [{ id: 5, op: "deleteEntry", entryId: bytes(9) }, "delete"],
  [{ id: 5, op: "seal", expectedEpoch: 1n }, "seal"],
];

describe("Worker: 施錠の印", () => {
  for (const [message, exportName] of GUARDED) {
    test(`${message.op} が失敗し、解錠状態でなければ、locked を付ける`, async () => {
      const { endpoint, module } = await openedWorker();
      module.statuses.set(exportName, 4);
      module.unlocked = false;

      endpoint.deliver(message);

      assert.deepEqual(endpoint.posted, [reply(5, 4, true)]);
      assert.deepEqual(module.lockChecks, [FAKE_HANDLE]);
    });

    test(`${message.op} が失敗しても、解錠状態なら、locked を付けない`, async () => {
      const { endpoint, module } = await openedWorker();
      module.statuses.set(exportName, 4);

      endpoint.deliver(message);

      assert.deepEqual(endpoint.posted, [reply(5, 4)]);
      assert.deepEqual(module.lockChecks, [FAKE_HANDLE]);
    });
  }

  test("経過の通知は、成功しても施錠を確かめる", async () => {
    const { endpoint, module } = await openedWorker();
    module.unlocked = false;

    endpoint.deliver({ id: 5, op: "elapse", delta: 1n });

    assert.deepEqual(endpoint.posted, [reply(5, 0, true)]);
  });

  test("経過の通知以外の成功は、施錠を確かめない", async () => {
    for (const [message] of GUARDED.filter(([item]) => item.op !== "elapse")) {
      const { endpoint, module } = await openedWorker();
      module.unlocked = false;

      endpoint.deliver(message);

      assert.deepEqual(module.lockChecks, [], message.op);
      assert.deepEqual(endpoint.posted.length, 1, message.op);
      assert.equal((endpoint.posted[0] as { locked?: unknown }).locked, undefined, message.op);
    }
  });

  test("開く前の要求では、施錠を確かめない", async () => {
    const { endpoint, module } = await readyWorker();
    module.unlocked = false;

    endpoint.deliver({ id: 5, op: "elapse", delta: 1n });

    assert.deepEqual(endpoint.posted, [reply(5, 0)]);
    assert.deepEqual(module.lockChecks, []);
  });

  test("解錠、読み込み、停止の失敗では、施錠を確かめない", async () => {
    const { endpoint, module } = await openedWorker();
    module.unlocked = false;
    module.statuses.set("unlockPassword", 4);
    module.statuses.set("destroy", 5);

    endpoint.deliver({ id: 5, op: "unlockPassword", secret: bytes(1) });
    endpoint.deliver({ id: 6, op: "unlockRecoveryCode", secret: bytes(1) });
    endpoint.deliver({ id: 7, op: "shutdown" });

    assert.deepEqual(module.lockChecks, []);
    for (const posted of endpoint.posted) {
      assert.equal((posted as { locked?: unknown }).locked, undefined);
    }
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

/** 解錠まで終えた SessionWorker。 */
async function unlockedWorker(onExpired?: () => void) {
  const fixture = await startWorker(onExpired);
  const unlock = fixture.session.unlockPassword(Uint8Array.of(1));
  fixture.port.reply("unlockPassword", 0);
  await unlock;
  return fixture;
}

/** 最後に送った `op` の要求への、施錠の印つきの応答。 */
function replyLocked(port: FakeWorkerPort, op: string, status = 0): void {
  port.emit({ type: "reply", id: port.idOf(op), status, locked: true });
}

function sentOf(port: FakeWorkerPort, op: string) {
  const message = [...port.sent].reverse().find((sent) => sent.op === op);
  assert.ok(message, `${op} の送信の確認に失敗。`);
  return message;
}

describe("SessionWorker: 新しい操作", () => {
  test("設定は、Vault とともに送る", async () => {
    const { port, session } = await startWorker();
    const opened = session.open(VAULT, TIMING);
    port.reply("open", 0);

    assert.equal(await opened, 0);

    assert.deepEqual(sentOf(port, "open").timing, TIMING);
  });

  test("設定を省略した場合は、要求に含めない", async () => {
    const { port, session } = await startWorker();
    const opened = session.open(VAULT);
    port.reply("open", 0);
    await opened;

    assert.equal("timing" in sentOf(port, "open"), false);
  });

  test("u64 の範囲外の設定は、RangeError で、要求を送らない", async () => {
    const { port, session } = await startWorker();
    const before = port.sent.length;

    for (const timing of [
      { ...TIMING, idleLimit: 2n ** 64n },
      { ...TIMING, idleLimit: -1n },
      { ...TIMING, reauthWindow: 2n ** 64n },
    ]) {
      await assert.rejects(session.open(VAULT, timing), RangeError);
    }

    assert.equal(port.sent.length, before);
  });

  test("経過時間は、そのまま送り、状態コードを返す", async () => {
    const { port, session } = await startWorker();
    const result = session.elapse(1_500n);
    port.reply("elapse", 5);

    assert.equal(await result, 5);

    assert.equal(sentOf(port, "elapse").delta, 1_500n);
  });

  test("u64 の範囲外の経過時間は、RangeError で、要求を送らない", async () => {
    const { port, session } = await startWorker();
    const before = port.sent.length;

    for (const delta of [-1n, 2n ** 64n]) {
      await assert.rejects(session.elapse(delta), RangeError);
    }

    assert.equal(port.sent.length, before);
  });

  for (const [name, op] of [
    ["reauthPassword", "reauthPassword"],
    ["reauthRecoveryCode", "reauthRecoveryCode"],
    ["changePassword", "changePassword"],
  ] as const) {
    test(`${name} は、入力の複製を転送し、呼び出し元の配列を消去する`, async () => {
      const { port, session } = await startWorker();
      const input = Uint8Array.of(1, 2, 3);
      const result = session[name](input);
      port.reply(op, 4);

      assert.equal(await result, 4);

      assert.deepEqual(bufferOf(sentOf(port, op).secret), [1, 2, 3]);
      assert.deepEqual([...input], [0, 0, 0]);
      assert.equal(port.transferred.at(-1)?.byteLength, 0);
    });

    test(`${name} は、受け付けない状態では、要求を送らず入力を消去する`, async () => {
      const { port, session } = await startWorker();
      port.fail();
      const input = Uint8Array.of(1, 2, 3);

      await assert.rejects(session[name](input), (error: unknown) => {
        return error instanceof SessionWorkerError && error.code === "crashed";
      });

      assert.deepEqual([...input], [0, 0, 0]);
      assert.equal(port.sent.filter((message) => message.op === op).length, 0);
    });
  }
});

describe("SessionWorker: 期限による施錠", () => {
  test("施錠の印つきの応答は、応答を返してから、Worker を停止して通知する", async () => {
    let expired = 0;
    const { port, session } = await unlockedWorker(() => {
      expired += 1;
    });
    const result = observe(session.elapse(1_000n));
    const other = observe(session.listEntries());

    replyLocked(port, "elapse");
    await settle();

    assert.equal(result.outcome, "resolved");
    assert.equal(result.value, 0);
    assert.equal(other.outcome, "closed");
    assert.equal(expired, 1);
    assert.equal(port.terminations, 1);
  });

  test("通知の後の操作は closed で失敗し、施錠は確認済みとして成功する", async () => {
    const { port, session } = await unlockedWorker();
    const result = session.elapse(1_000n);
    replyLocked(port, "elapse");
    await result;
    const sentBefore = port.sent.length;

    await assert.rejects(session.listEntries(), (error: unknown) => {
      return error instanceof SessionWorkerError && error.code === "closed";
    });
    await session.lock();
    await session.lock();

    // 停止の要求は送らない。
    assert.equal(port.sent.length, sentBefore);
    assert.equal(port.terminations, 1);
  });

  test("再認証の失敗の応答に施錠の印がある場合も、状態コードを返してから停止する", async () => {
    let expired = 0;
    const { port, session } = await unlockedWorker(() => {
      expired += 1;
    });
    const result = observe(session.reauthPassword(Uint8Array.of(1)));

    replyLocked(port, "reauthPassword", 4);
    await settle();

    assert.equal(result.value, 4);
    assert.equal(expired, 1);
    assert.equal(port.terminations, 1);
  });

  test("解錠していない間の施錠の印は、無視する", async () => {
    let expired = 0;
    const { port, session } = await startWorker(() => {
      expired += 1;
    });
    const result = observe(session.listEntries());

    replyLocked(port, "listEntries", 5);
    await settle();

    assert.equal(result.value !== undefined, true);
    assert.equal(expired, 0);
    assert.equal(port.terminations, 0);
  });

  test("解錠に失敗した後の施錠の印は、無視する", async () => {
    let expired = 0;
    const { port, session } = await startWorker(() => {
      expired += 1;
    });
    const unlock = session.unlockPassword(Uint8Array.of(1));
    port.reply("unlockPassword", 4);
    await unlock;

    const result = session.elapse(1n);
    replyLocked(port, "elapse");
    await result;

    assert.equal(expired, 0);
    assert.equal(port.terminations, 0);
  });

  test("再認証の成功は、解錠とみなさない", async () => {
    let expired = 0;
    const { port, session } = await startWorker(() => {
      expired += 1;
    });
    const reauth = session.reauthPassword(Uint8Array.of(1));
    port.reply("reauthPassword", 0);
    await reauth;

    const result = session.elapse(1n);
    replyLocked(port, "elapse");
    await result;

    assert.equal(expired, 0);
  });

  test("施錠の処理の途中の施錠の印は、通知しない", async () => {
    let expired = 0;
    const { port, session } = await unlockedWorker(() => {
      expired += 1;
    });
    const result = session.elapse(1_000n);
    const lock = session.lock();

    replyLocked(port, "elapse");
    await result;
    port.reply("shutdown", 0);
    await lock;

    assert.equal(expired, 0);
  });

  test("通知先の例外は、停止を妨げない", async () => {
    const { port, session } = await unlockedWorker(() => {
      throw new Error("canary-expired");
    });
    const result = session.elapse(1_000n);

    replyLocked(port, "elapse");

    assert.equal(await result, 0);
    assert.equal(port.terminations, 1);
    await session.lock();
  });

  test("通知先は、1 回しか呼ばれない", async () => {
    let expired = 0;
    const { port, session } = await unlockedWorker(() => {
      expired += 1;
    });
    const result = session.elapse(1_000n);
    replyLocked(port, "elapse");
    await result;

    // 停止の後に届いた通知は捨てる。
    port.emit({ type: "reply", id: 99, status: 0, locked: true });
    await settle();

    assert.equal(expired, 1);
  });
});

// ---------------------------------------------------------------------------
// ページの模擬
// ---------------------------------------------------------------------------

type Listener = () => void;

interface FakePage {
  visibilityState: "visible" | "hidden";
  /** 登録されている購読の数。 */
  count(type: string): number;
  /** 出来事を起こす。 */
  dispatch(type: string): void;
}

const PAGE_GLOBALS = ["document", "addEventListener", "removeEventListener"] as const;

/** `document` と `window` の購読を模擬する。`afterEach` で取り除く。 */
function installPage(): FakePage {
  const listeners = new Map<string, Listener[]>();
  const add = (type: string, listener: Listener): void => {
    listeners.set(type, [...(listeners.get(type) ?? []), listener]);
  };
  const remove = (type: string, listener: Listener): void => {
    listeners.set(
      type,
      (listeners.get(type) ?? []).filter((item) => item !== listener),
    );
  };
  const page: FakePage = {
    visibilityState: "visible",
    count: (type) => listeners.get(type)?.length ?? 0,
    dispatch(type) {
      for (const listener of listeners.get(type) ?? []) {
        listener();
      }
    },
  };
  const target = globalThis as Record<string, unknown>;
  target["document"] = {
    get visibilityState() {
      return page.visibilityState;
    },
    addEventListener: add,
    removeEventListener: remove,
  };
  target["addEventListener"] = add;
  target["removeEventListener"] = remove;
  return page;
}

function uninstallPage(): void {
  const target = globalThis as Record<string, unknown>;
  for (const name of PAGE_GLOBALS) {
    delete target[name];
  }
}

// ---------------------------------------------------------------------------
// VaultSession
// ---------------------------------------------------------------------------

/** 模擬の Worker で、セッションを開く。 */
async function openSession(options: OpenVaultOptions = {}) {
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
  const opened = client.openVault(VAULT, options);
  await settle();
  const port = ports.at(-1);
  assert.ok(port, "Worker の生成の確認に失敗。");
  port.reply("init", 0);
  await settle();
  port.reply("open", 0);
  const session = await opened;
  return { client, ports, port, session };
}

/** 解錠まで終えたセッション。 */
async function unlockedSession(options: OpenVaultOptions = {}) {
  const fixture = await openSession(options);
  const unlock = fixture.session.unlockWithPassword(Uint8Array.of(1));
  fixture.port.reply("unlockPassword", 0);
  await unlock;
  return fixture;
}

/** 停止の応答を返して、セッションを閉じる。応答を待たせると、施錠の上限の時間まで待つ。 */
async function closeSession(port: FakeWorkerPort, session: VaultSession): Promise<void> {
  const lock = session.lock();
  if (port.sent.some((message) => message.op === "shutdown")) {
    port.reply("shutdown", 0);
  }
  await lock.catch(() => {});
}

const deltasOf = (port: FakeWorkerPort) =>
  port.sent.filter((message) => message.op === "elapse").map((message) => message.delta);

const rejectsVault = (code: VaultErrorCode) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

/** 模擬した単調時計 (`performance.now()`) の値。`enableClock` が 0 に戻す。 */
let monotonicNow = 0;

/** 時計を模擬する。壁時計は `mock.timers` で、単調時計は `monotonicNow` で、テストが進める。 */
function enableClock(): void {
  mock.timers.enable({ apis: ["setInterval", "Date"], now: 1_000_000 });
  monotonicNow = 0;
  mock.method(performance, "now", () => monotonicNow);
}

describe("VaultClient.openVault の設定", () => {
  test("既定の設定を、開く要求に含める", async () => {
    const { port } = await openSession();

    assert.deepEqual(sentOf(port, "open").timing, {
      idleLimit: 300_000n,
      reauthWindow: 60_000n,
      failureLimit: 5,
      singleUse: false,
    });
  });

  test("指定した設定を、開く要求に含める", async () => {
    const { port } = await openSession({
      idleLimitMs: 1,
      reauthWindowMs: Number.MAX_SAFE_INTEGER,
      maxReauthFailures: 0xffff_ffff,
      singleUseReauth: true,
    });

    assert.deepEqual(sentOf(port, "open").timing, {
      idleLimit: 1n,
      reauthWindow: BigInt(Number.MAX_SAFE_INTEGER),
      failureLimit: 0xffff_ffff,
      singleUse: true,
    });
  });

  for (const [label, options] of [
    ["無操作の上限 0", { idleLimitMs: 0 }],
    ["無操作の上限が小数", { idleLimitMs: 1.5 }],
    ["無操作の上限が安全な整数の外", { idleLimitMs: Number.MAX_SAFE_INTEGER + 1 }],
    ["無操作の上限が NaN", { idleLimitMs: Number.NaN }],
    ["無操作の上限が文字列", { idleLimitMs: "5" }],
    ["無操作の上限が負", { idleLimitMs: -1 }],
    ["再認証の有効期間 0", { reauthWindowMs: 0 }],
    ["再認証の有効期間が無限大", { reauthWindowMs: Number.POSITIVE_INFINITY }],
    ["失敗の上限 0", { maxReauthFailures: 0 }],
    ["失敗の上限が u32 の外", { maxReauthFailures: 0x1_0000_0000 }],
  ] as const) {
    test(`${label} は RangeError で、Worker を起動しない`, async () => {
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

      await assert.rejects(client.openVault(VAULT, options as OpenVaultOptions), RangeError);

      assert.equal(ports.length, 0);
    });
  }

  for (const [label, options] of [
    ["singleUseReauth が真偽値でない", { singleUseReauth: "yes" }],
    ["lockOnHidden が真偽値でない", { lockOnHidden: 1 }],
    ["onLocked が関数でない", { onLocked: "callback" }],
    ["指定が null", null],
    ["指定が文字列", "options"],
  ] as const) {
    test(`${label} は TypeError で、Worker を起動しない`, async () => {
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

      await assert.rejects(
        client.openVault(VAULT, options as unknown as OpenVaultOptions),
        TypeError,
      );

      assert.equal(ports.length, 0);
    });
  }

  test("設定は、呼び出しの時点の値を使う", async () => {
    const options = { idleLimitMs: 10 };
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
    const opened = client.openVault(VAULT, options);
    options.idleLimitMs = 99;
    await settle();
    ports[0]?.reply("init", 0);
    await settle();
    ports[0]?.reply("open", 0);
    await opened;

    assert.equal(
      (sentOf(ports[0] as FakeWorkerPort, "open").timing as TimingConfig).idleLimit,
      10n,
    );
  });

  test("設定が Wasm に拒否された場合は、VaultError で失敗し、Worker を停止する", async () => {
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
    const opened = observe(client.openVault(VAULT));
    await settle();
    const port = ports[0] as FakeWorkerPort;
    port.reply("init", 0);
    await settle();
    port.reply("open", 2);
    // 開くのに失敗すると、Worker に停止を求める。
    await settle();
    port.reply("shutdown", 0);
    await settle();

    assert.equal(opened.outcome, "invalidParameter");
    assert.equal(port.terminations, 1);
  });
});

describe("VaultSession の再認証とパスワードの変更", () => {
  for (const [method, op] of [
    ["reauthWithPassword", "reauthPassword"],
    ["reauthWithRecoveryCode", "reauthRecoveryCode"],
    ["changePassword", "changePassword"],
  ] as const) {
    test(`${method} は、入力を転送して消去し、成功で戻る`, async () => {
      const { port, session } = await openSession();
      const input = Uint8Array.of(1, 2, 3);
      const result = observe(session[method](input));
      port.reply(op, 0);
      await settle();

      assert.equal(result.outcome, "resolved");
      assert.deepEqual(bufferOf(sentOf(port, op).secret), [1, 2, 3]);
      assert.deepEqual([...input], [0, 0, 0]);
    });

    for (const [status, code] of [
      [4, "authenticationFailed"],
      [5, "invalidState"],
      [2, "invalidParameter"],
      [3, "executionFailed"],
      [7, "systemError"],
    ] as const) {
      test(`${method} は、状態コード ${status} を ${code} にする`, async () => {
        const { port, session } = await openSession();
        const input = Uint8Array.of(1, 2, 3);
        const result = session[method](input);
        port.reply(op, status);

        await assert.rejects(result, rejectsVault(code));

        assert.deepEqual([...input], [0, 0, 0]);
      });
    }

    test(`${method} は、Uint8Array 以外を TypeError にし、要求を送らない`, async () => {
      const { port, session } = await openSession();
      const before = port.sent.length;

      for (const value of ["secret", [1, 2, 3], new ArrayBuffer(3), undefined]) {
        await assert.rejects(session[method](value as unknown as Uint8Array), TypeError);
      }

      assert.equal(port.sent.length, before);
    });
  }
});

describe("VaultSession の経過時間の通知", () => {
  test("解錠の前は通知せず、解錠の後は 1 秒ごとに経過を通知する", async () => {
    enableClock();
    const { port, session } = await openSession();
    mock.timers.tick(5_000);
    assert.deepEqual(deltasOf(port), []);

    const unlock = session.unlockWithPassword(Uint8Array.of(1));
    port.reply("unlockPassword", 0);
    await unlock;
    mock.timers.tick(1_000);

    assert.deepEqual(deltasOf(port), [1_000n]);
    await closeSession(port, session);
  });

  test("応答を待っている間は、続けて送らない。応答の後は、前回からの経過を送る", async () => {
    enableClock();
    const { port, session } = await unlockedSession();
    mock.timers.tick(1_000);
    mock.timers.tick(1_000);
    assert.deepEqual(deltasOf(port), [1_000n]);

    port.reply("elapse", 0);
    await settle();
    mock.timers.tick(1_000);

    // 送信中に見送った 1 秒は、失われず、次の通知に含まれる。
    assert.deepEqual(deltasOf(port), [1_000n, 2_000n]);
    await closeSession(port, session);
  });

  test("通知が失敗した場合は、次の通知で、その分もまとめて送る", async () => {
    enableClock();
    const { port, session } = await unlockedSession();
    mock.timers.tick(1_000);
    port.emit({ type: "allocationFailed", id: port.idOf("elapse") });
    await settle();

    mock.timers.tick(1_000);

    assert.deepEqual(deltasOf(port), [1_000n, 2_000n]);
    await closeSession(port, session);
  });

  test("スリープなどで壁時計だけが進んだ場合も、その経過を送る", async () => {
    enableClock();
    const { port, session } = await unlockedSession();
    // 単調時計は進まず、壁時計だけが 10 分進む。
    mock.timers.setTime(Date.now() + 600_000);

    mock.timers.tick(1_000);

    const [delta] = deltasOf(port) as bigint[];
    assert.ok(delta !== undefined && delta >= 600_000n, `経過 ${String(delta)} の確認に失敗。`);
    await closeSession(port, session);
  });

  test("単調時計だけが進んだ場合も、その経過を送る", async () => {
    enableClock();
    monotonicNow = 5_000;
    const { port, session } = await unlockedSession();
    monotonicNow += 10_000;

    // 壁時計は 1 秒だけ進み、単調時計は 10 秒進む。大きいほうを採る。
    mock.timers.tick(1_000);

    assert.deepEqual(deltasOf(port), [10_000n]);
    await closeSession(port, session);
  });

  test("壁時計が戻った場合は、逆行を数えず、単調時計の進みを送る", async () => {
    enableClock();
    // 模擬したタイマーと壁時計を切り離す。壁時計を戻すと、模擬したタイマーも戻り、発火しなくなるため。
    let wall = 1_000_000;
    mock.method(Date, "now", () => wall);
    const { port, session } = await unlockedSession();
    wall -= 600_000;

    // 単調時計が進まないため、壁時計の逆行は 0 に数え、通知しない。
    mock.timers.tick(1_000);
    assert.deepEqual(deltasOf(port), []);

    // 壁時計が基準より前のままでも、単調時計の進みを送る。
    monotonicNow = 2_000;
    wall += 1_000;
    mock.timers.tick(1_000);
    assert.deepEqual(deltasOf(port), [2_000n]);
    await closeSession(port, session);
  });

  test("両方の時計が逆行した場合は、負の経過を通知しない", async () => {
    enableClock();
    let wall = 1_000_000;
    mock.method(Date, "now", () => wall);
    const { port, session } = await unlockedSession();
    wall -= 5_000;
    monotonicNow = -5_000;

    mock.timers.tick(1_000);

    assert.deepEqual(deltasOf(port), []);
    await closeSession(port, session);
  });

  test("片方の時計が NaN の場合は、その時計を 0 に数え、もう片方の進みを送る", async () => {
    enableClock();
    const { port, session } = await unlockedSession();
    monotonicNow = Number.NaN;

    mock.timers.tick(1_000);

    assert.deepEqual(deltasOf(port), [1_000n]);
    await closeSession(port, session);
  });

  test("経過が安全な整数の上限を超える場合は、上限に切り詰める", async () => {
    enableClock();
    const { port, session } = await unlockedSession();
    monotonicNow = 1e20;

    mock.timers.tick(1_000);

    assert.deepEqual(deltasOf(port), [BigInt(Number.MAX_SAFE_INTEGER)]);
    await closeSession(port, session);
  });

  test("施錠の通知を受けると、Worker を停止し、onLocked を 1 回呼び、通知を止める", async () => {
    enableClock();
    const reasons: string[] = [];
    const { port, session } = await unlockedSession({ onLocked: (reason) => reasons.push(reason) });
    mock.timers.tick(1_000);

    replyLocked(port, "elapse");
    await settle();
    const sent = port.sent.length;
    mock.timers.tick(5_000);

    assert.deepEqual(reasons, ["expired"]);
    assert.equal(port.terminations, 1);
    assert.equal(port.sent.length, sent);
    await assert.rejects(session.listEntries(), (error: unknown) => {
      return error instanceof SessionWorkerError && error.code === "closed";
    });
    await session.lock();
  });

  test("再認証の連続失敗による施錠も、onLocked で知らせ、失敗は authenticationFailed である", async () => {
    const reasons: string[] = [];
    const { port, session } = await unlockedSession({ onLocked: (reason) => reasons.push(reason) });
    const result = observe(session.reauthWithPassword(Uint8Array.of(1)));

    replyLocked(port, "reauthPassword", 4);
    await settle();

    assert.equal(result.outcome, "authenticationFailed");
    assert.deepEqual(reasons, ["expired"]);
    assert.equal(port.terminations, 1);
  });

  test("onLocked の例外は、施錠を妨げない", async () => {
    enableClock();
    const { port, session } = await unlockedSession({
      onLocked: () => {
        throw new Error("canary-callback");
      },
    });
    mock.timers.tick(1_000);

    replyLocked(port, "elapse");
    await settle();

    assert.equal(port.terminations, 1);
    await session.lock();
  });

  test("lock は通知を止め、onLocked を呼ばない", async () => {
    enableClock();
    const reasons: string[] = [];
    const { port, session } = await unlockedSession({ onLocked: (reason) => reasons.push(reason) });
    const lock = session.lock();
    port.reply("shutdown", 0);
    await lock;
    const sent = port.sent.length;

    mock.timers.tick(5_000);

    assert.equal(port.sent.length, sent);
    assert.deepEqual(reasons, []);
  });

  test("Worker が故障した場合は、通知を止める", async () => {
    enableClock();
    const page = installPage();
    const { port } = await unlockedSession();
    assert.equal(page.count("visibilitychange"), 1);
    port.fail();

    mock.timers.tick(1_000);
    await settle();

    assert.equal(page.count("visibilitychange"), 0);
    assert.equal(page.count("pagehide"), 0);
  });

  test("再び解錠しても、見張りは重ならない", async () => {
    const page = installPage();
    const { port, session } = await unlockedSession();

    // 解錠済みのセッションの解錠は Wasm が拒否する。拒否では見張りを増やさない。
    const again = session.unlockWithPassword(Uint8Array.of(1));
    port.reply("unlockPassword", 5);
    await again.catch(() => {});

    assert.equal(page.count("visibilitychange"), 1);
    await closeSession(port, session);
  });
});

describe("VaultSession のページの出来事", () => {
  test("見張りは解錠の後に購読し、施錠で解除する", async () => {
    const page = installPage();
    const { port, session } = await openSession();
    assert.equal(page.count("visibilitychange"), 0);
    assert.equal(page.count("pagehide"), 0);

    const unlock = session.unlockWithPassword(Uint8Array.of(1));
    port.reply("unlockPassword", 0);
    await unlock;
    assert.equal(page.count("visibilitychange"), 1);
    assert.equal(page.count("pagehide"), 1);

    const lock = session.lock();
    port.reply("shutdown", 0);
    await lock;
    assert.equal(page.count("visibilitychange"), 0);
    assert.equal(page.count("pagehide"), 0);
  });

  test("lockOnHidden が偽の場合、隠れても施錠しない", async () => {
    const page = installPage();
    const { port, session } = await unlockedSession();

    page.visibilityState = "hidden";
    page.dispatch("visibilitychange");
    await settle();

    assert.equal(
      port.sent.some((message) => message.op === "shutdown"),
      false,
    );
    await closeSession(port, session);
  });

  test("lockOnHidden が真の場合、隠れると施錠し、施錠の後に onLocked を呼ぶ", async () => {
    const page = installPage();
    const reasons: string[] = [];
    const { port } = await unlockedSession({
      lockOnHidden: true,
      onLocked: (reason) => reasons.push(reason),
    });

    page.visibilityState = "hidden";
    page.dispatch("visibilitychange");
    await settle();
    assert.deepEqual(reasons, []);
    port.reply("shutdown", 0);
    await settle();

    assert.deepEqual(reasons, ["hidden"]);
    assert.equal(port.terminations, 1);
    // 隠れて施錠した後は、見張りの購読を外す。続く pagehide で、重ねて施錠しない。
    assert.equal(page.count("visibilitychange"), 0);
    assert.equal(page.count("pagehide"), 0);
    page.dispatch("pagehide");
    await settle();
    assert.deepEqual(reasons, ["hidden"]);
  });

  test("pagehide では、設定によらず施錠する", async () => {
    const page = installPage();
    const reasons: string[] = [];
    const { port } = await unlockedSession({ onLocked: (reason) => reasons.push(reason) });

    page.dispatch("pagehide");
    await settle();
    port.reply("shutdown", 0);
    await settle();

    assert.deepEqual(reasons, ["pagehide"]);
    assert.equal(port.terminations, 1);
  });

  test("施錠を確認できなくても、onLocked を呼ぶ", async () => {
    const page = installPage();
    const reasons: string[] = [];
    const { port } = await unlockedSession({ onLocked: (reason) => reasons.push(reason) });

    page.dispatch("pagehide");
    await settle();
    // 施錠の失敗の応答。
    port.reply("shutdown", 5);
    await settle();

    assert.deepEqual(reasons, ["pagehide"]);
  });

  test("表示に戻ると、溜まった経過をすぐに通知する", async () => {
    enableClock();
    const page = installPage();
    const { port, session } = await unlockedSession();
    mock.timers.setTime(Date.now() + 30_000);

    page.visibilityState = "visible";
    page.dispatch("visibilitychange");

    const [delta] = deltasOf(port) as bigint[];
    assert.ok(delta !== undefined && delta >= 30_000n, `経過 ${String(delta)} の確認に失敗。`);
    await closeSession(port, session);
  });

  test("document が無い実行環境でも、解錠から施錠までが動く", async () => {
    assert.equal("document" in globalThis, false);
    const { port, session } = await unlockedSession();

    const lock = session.lock();
    port.reply("shutdown", 0);

    await lock;
  });
});
