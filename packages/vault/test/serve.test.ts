/**
 * Worker 側の {@link serveSession} のテスト。
 *
 * 状態は `uninitialized`、`initializing`、`ready` (Vault を開いていない)、`opened`、
 * `dead` (故障を通知した後) の 5 つで、状態と出来事の組を 1 件ずつ確かめる。
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { SessionRequest } from "../src/protocol.ts";
import { type Instantiate, serveSession } from "../src/serve.ts";
import {
  createFakeEndpoint,
  createFakeSessionModule,
  FAKE_HANDLE,
  FAKE_SECRET,
  type FakeEndpoint,
  type FakeSessionModule,
} from "./support/ports.ts";

const EMPTY_MODULE = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
const FATAL = { type: "fatal" };
const reply = (id: number, status: number) => ({ type: "reply", id, status });

const settle = () => new Promise((resolve) => setImmediate(resolve));

const bytes = (...values: number[]) => Uint8Array.from(values).buffer;

type OpName = SessionRequest["op"];

/** 要求を作る。秘密の領域は呼び出しごとに作り直す。 */
function request(op: OpName, id: number): SessionRequest {
  switch (op) {
    case "init":
      return { id, op, module: EMPTY_MODULE };
    case "open":
      return { id, op, vault: bytes(70, 86) };
    case "unlockPassword":
    case "unlockRecoveryCode":
      return { id, op, secret: bytes(11, 22, 33) };
    case "getSecretField":
      return { id, op, entryId: bytes(9, 8), field: 3 };
    case "shutdown":
      return { id, op };
  }
}

interface Fixture {
  readonly endpoint: FakeEndpoint;
  readonly module: FakeSessionModule;
  /** `initializing` の場合に、インスタンス化を完了させる。 */
  complete(): void;
}

function serve(module = createFakeSessionModule()): Fixture {
  const endpoint = createFakeEndpoint();
  let complete = () => {};
  const instantiate: Instantiate = () =>
    new Promise((resolve) => {
      complete = () => resolve({ exports: module });
    });
  serveSession(endpoint, instantiate);
  return { endpoint, module, complete: () => complete() };
}

type StateName = "uninitialized" | "initializing" | "ready" | "opened" | "dead";

/** 指定の状態を作り、そこまでの通知と呼び出しの記録を空にする。 */
async function enter(state: StateName): Promise<Fixture> {
  const fixture = serve();
  const { endpoint, module } = fixture;
  if (state !== "uninitialized") {
    endpoint.deliver(request("init", 1));
  }
  if (state === "ready" || state === "opened" || state === "dead") {
    fixture.complete();
    await settle();
  }
  if (state === "opened") {
    endpoint.deliver(request("open", 2));
  }
  if (state === "dead") {
    endpoint.fail();
  }
  await settle();
  endpoint.posted.length = 0;
  module.calls.length = 0;
  module.inputs.length = 0;
  return fixture;
}

interface Cell {
  readonly state: StateName;
  readonly op: OpName | "failure";
  readonly posted: unknown[];
  readonly calls: Array<[string, ...number[]]>;
}

const cell = (
  state: StateName,
  op: OpName | "failure",
  posted: unknown[],
  calls: Array<[string, ...number[]]> = [],
): Cell => ({ state, op, posted, calls });

const ALL_OPS = [
  "init",
  "open",
  "unlockPassword",
  "unlockRecoveryCode",
  "getSecretField",
  "shutdown",
  "failure",
] as const;

const CELLS: Cell[] = [
  // 初期化の要求は、インスタンス化が終わってから応答する。
  cell("uninitialized", "init", []),
  ...ALL_OPS.filter((op) => op !== "init").map((op) => cell("uninitialized", op, [FATAL])),
  ...ALL_OPS.map((op) => cell("initializing", op, [FATAL])),

  cell("ready", "init", [FATAL]),
  cell("ready", "open", [reply(5, 0)], [["open"]]),
  // 開く前の操作は、無効なハンドル 0 でモジュールに判定させる。
  cell("ready", "unlockPassword", [reply(5, 0)], [["unlockPassword", 0]]),
  cell("ready", "unlockRecoveryCode", [reply(5, 0)], [["unlockRecoveryCode", 0]]),
  cell(
    "ready",
    "getSecretField",
    [{ ...reply(5, 0), output: FAKE_SECRET.slice().buffer }],
    [["getSecretField", 0, 3]],
  ),
  cell("ready", "shutdown", [reply(5, 0)]),
  cell("ready", "failure", [FATAL]),

  cell("opened", "init", [FATAL]),
  // 1 つの Worker は 1 件のセッションだけを担う。
  cell("opened", "open", [reply(5, 5)]),
  cell("opened", "unlockPassword", [reply(5, 0)], [["unlockPassword", FAKE_HANDLE]]),
  cell("opened", "unlockRecoveryCode", [reply(5, 0)], [["unlockRecoveryCode", FAKE_HANDLE]]),
  cell(
    "opened",
    "getSecretField",
    [{ ...reply(5, 0), output: FAKE_SECRET.slice().buffer }],
    [["getSecretField", FAKE_HANDLE, 3]],
  ),
  cell(
    "opened",
    "shutdown",
    [reply(5, 0)],
    [
      ["lock", FAKE_HANDLE],
      ["destroy", FAKE_HANDLE],
    ],
  ),
  cell("opened", "failure", [FATAL]),

  // 故障を通知した後は、何も実行せず、通知もしない。
  ...ALL_OPS.map((op) => cell("dead", op, [])),
];

describe("serveSession の状態と出来事", () => {
  for (const expected of CELLS) {
    test(`${expected.state} の ${expected.op}`, async () => {
      const { endpoint, module } = await enter(expected.state);
      const message = expected.op === "failure" ? undefined : request(expected.op, 5);

      if (message === undefined) {
        endpoint.fail();
      } else {
        endpoint.deliver(message);
      }
      await settle();

      assert.deepEqual(endpoint.posted, expected.posted);
      assert.deepEqual(module.calls, expected.calls);
      assert.equal(module.live.size, 0);
      // 受け取った秘密は、扱いによらず消去する。
      if (message !== undefined && "secret" in message) {
        assert.deepEqual([...new Uint8Array(message.secret)], [0, 0, 0]);
      }
    });
  }
});

describe("serveSession の受け渡し", () => {
  test("初期化はモジュールと乱数のインポートでインスタンス化する", async () => {
    const endpoint = createFakeEndpoint();
    const module = createFakeSessionModule();
    let received: [WebAssembly.Module, WebAssembly.Imports] | undefined;
    serveSession(endpoint, async (wasm, imports) => {
      received = [wasm, imports];
      return { exports: module };
    });

    endpoint.deliver(request("init", 1));
    await settle();

    assert.deepEqual(endpoint.posted, [reply(1, 0)]);
    assert.equal(received?.[0], EMPTY_MODULE);
    const random = received?.[1]["env"]?.["fidelogic_host_random"];
    assert.equal(typeof random, "function");
    const call = random as (ptr: number, len: number) => number;
    assert.equal(call(64, 32), 0);
    assert.notDeepEqual([...new Uint8Array(module.memory.buffer, 64, 32)], Array(32).fill(0));
  });

  for (const [label, instantiate] of [
    ["拒否", () => Promise.reject(new Error("canary-instantiate"))],
    [
      "同期の例外",
      () => {
        throw new Error("canary-instantiate");
      },
    ],
  ] as const) {
    test(`インスタンス化の${label}は、内容を含まない fatal になる`, async () => {
      const endpoint = createFakeEndpoint();
      serveSession(endpoint, instantiate);

      endpoint.deliver(request("init", 1));
      await settle();

      assert.deepEqual(endpoint.posted, [FATAL]);
    });
  }

  test("初期化中に故障した場合は、完了の後も応答しない", async () => {
    const fixture = await enter("initializing");
    fixture.endpoint.fail();

    fixture.complete();
    await settle();
    fixture.endpoint.deliver(request("open", 5));

    assert.deepEqual(fixture.endpoint.posted, [FATAL]);
    assert.deepEqual(fixture.module.calls, []);
  });

  test("入力をそのまま線形メモリへ渡し、解放する", async () => {
    const { endpoint, module } = await enter("ready");

    endpoint.deliver(request("open", 5));
    endpoint.deliver(request("unlockPassword", 6));
    endpoint.deliver(request("getSecretField", 7));

    assert.deepEqual(module.inputs, [
      [70, 86],
      [11, 22, 33],
      [9, 8],
    ]);
    assert.equal(module.live.size, 0);
  });

  test("読み込みに失敗した場合はハンドルを保持せず、次の読み込みを受け付ける", async () => {
    const { endpoint, module } = await enter("ready");
    module.statuses.set("open", 3);
    endpoint.deliver(request("open", 5));
    module.statuses.delete("open");

    endpoint.deliver(request("open", 6));
    endpoint.deliver(request("unlockPassword", 7));

    assert.deepEqual(endpoint.posted, [reply(5, 3), reply(6, 0), reply(7, 0)]);
    assert.deepEqual(module.calls.at(-1), ["unlockPassword", FAKE_HANDLE]);
  });

  test("取得した値は転送し、Worker 側の領域は切り離される", async () => {
    const { endpoint } = await enter("opened");

    endpoint.deliver(request("getSecretField", 5));

    assert.equal(endpoint.transferred.length, 1);
    assert.equal(endpoint.transferred[0]?.byteLength, 0);
  });

  for (const field of [3, 5, 6]) {
    test(`取得するフィールド ${field} を、そのままモジュールへ渡す`, async () => {
      const { endpoint, module } = await enter("opened");

      endpoint.deliver({ id: 5, op: "getSecretField", entryId: bytes(9, 8), field });

      assert.deepEqual(module.calls, [["getSecretField", FAKE_HANDLE, field]]);
    });
  }

  test("空の値の取得は、長さ 0 の値を返す", async () => {
    const { endpoint, module } = await enter("opened");
    // 値が空の場合、モジュールは出力引数を空のままにして成功を返す。
    module.fidelogic_wasm_vault_get_secret_field = () => 0;

    endpoint.deliver(request("getSecretField", 5));

    assert.deepEqual(endpoint.posted, [{ ...reply(5, 0), output: new ArrayBuffer(0) }]);
    assert.equal(module.live.size, 0);
  });

  test("取得に失敗した場合は、値を付けずに状態コードを返す", async () => {
    const { endpoint, module } = await enter("opened");
    module.statuses.set("getSecretField", 2);

    endpoint.deliver(request("getSecretField", 5));

    assert.deepEqual(endpoint.posted, [reply(5, 2)]);
    assert.equal(endpoint.transferred.length, 0);
  });

  test("施錠していないセッションの停止は、破棄の状態コードを返す", async () => {
    const { endpoint, module } = await enter("opened");
    module.statuses.set("lock", 5);

    endpoint.deliver(request("shutdown", 5));

    assert.deepEqual(endpoint.posted, [reply(5, 0)]);
  });

  test("破棄の拒否は状態コードで伝える", async () => {
    const { endpoint, module } = await enter("opened");
    module.statuses.set("destroy", 5);

    endpoint.deliver(request("shutdown", 5));

    assert.deepEqual(endpoint.posted, [reply(5, 5)]);
  });

  test("停止の後は、ハンドルを使わない", async () => {
    const { endpoint, module } = await enter("opened");
    endpoint.deliver(request("shutdown", 5));
    module.calls.length = 0;

    endpoint.deliver(request("shutdown", 6));
    endpoint.deliver(request("unlockPassword", 7));

    assert.deepEqual(module.calls, [["unlockPassword", 0]]);
  });

  test("確保の失敗は allocationFailed になり、次の要求を受け付ける", async () => {
    const { endpoint, module } = await enter("opened");
    const alloc = module.fidelogic_wasm_alloc;
    module.fidelogic_wasm_alloc = () => 0;
    const message = request("unlockPassword", 5);
    endpoint.deliver(message);
    module.fidelogic_wasm_alloc = alloc;

    endpoint.deliver(request("unlockPassword", 6));

    assert.deepEqual(endpoint.posted, [{ type: "allocationFailed", id: 5 }, reply(6, 0)]);
    assert.ok("secret" in message);
    assert.deepEqual([...new Uint8Array(message.secret)], [0, 0, 0]);
  });

  const trap = () => {
    throw new WebAssembly.RuntimeError("canary-trap");
  };

  for (const [label, breakModule] of [
    ["エクスポートのトラップ", (module: FakeSessionModule) => {
      module.fidelogic_wasm_vault_unlock_password = trap;
    }],
    ["確保のトラップ", (module: FakeSessionModule) => {
      module.fidelogic_wasm_alloc = trap;
    }],
    ["解放の拒否", (module: FakeSessionModule) => {
      module.fidelogic_wasm_dealloc = () => 1;
    }],
    ["線形メモリの範囲外の出力", (module: FakeSessionModule) => {
      module.fidelogic_wasm_alloc = () => 0x7fff_0000;
    }],
  ] as const) {
    test(`${label}は fatal を 1 回だけ通知し、秘密を消去する`, async () => {
      const { endpoint, module } = await enter("opened");
      breakModule(module);
      const first = request("unlockPassword", 5);
      const second = request("unlockPassword", 6);

      endpoint.deliver(first);
      endpoint.deliver(second);

      assert.deepEqual(endpoint.posted, [FATAL]);
      for (const message of [first, second]) {
        assert.ok("secret" in message);
        assert.deepEqual([...new Uint8Array(message.secret)], [0, 0, 0]);
      }
    });
  }

  test("確保の失敗の後始末で解放が拒否された場合は、fatal になる", async () => {
    const { endpoint, module } = await enter("ready");
    const alloc = module.fidelogic_wasm_alloc;
    let allocations = 0;
    // 1 回目の確保は成功し、2 回目が失敗する。
    module.fidelogic_wasm_alloc = (len) => (++allocations === 1 ? alloc(len) : 0);
    module.fidelogic_wasm_dealloc = () => 1;

    endpoint.deliver(request("open", 5));

    assert.deepEqual(endpoint.posted, [FATAL]);
  });

  test("値の読み出しの後に解放が拒否された場合は、値を渡さない", async () => {
    const { endpoint, module } = await enter("opened");
    module.fidelogic_wasm_dealloc = () => 1;

    endpoint.deliver(request("getSecretField", 5));

    assert.deepEqual(endpoint.posted, [FATAL]);
    assert.equal(endpoint.transferred.length, 0);
  });

  for (const [label, message] of [
    ["未知の操作", { id: 5, op: "erase" }],
    ["オブジェクトでない値", null],
  ] as const) {
    test(`${label}は fatal になる`, async () => {
      const { endpoint, module } = await enter("opened");

      endpoint.deliver(message);

      assert.deepEqual(endpoint.posted, [FATAL]);
      assert.deepEqual(module.calls, []);
    });
  }

  test("送信の例外は外へ漏らさず、fatal の通知を試みる", async () => {
    const { endpoint } = await enter("opened");
    const attempts: unknown[] = [];
    let unsent: ArrayBuffer | undefined;
    endpoint.postMessage = (message, transfer) => {
      attempts.push(message);
      unsent ??= transfer[0];
      throw new Error("送信の失敗");
    };

    assert.doesNotThrow(() => endpoint.deliver(request("getSecretField", 5)));

    assert.deepEqual(attempts.at(-1), FATAL);
    // 送信できなかった値は消去する。
    assert.ok(unsent);
    assert.deepEqual([...new Uint8Array(unsent)], [0, 0, 0, 0]);
  });
});
