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
  FAKE_ENTRY_ID,
  FAKE_HANDLE,
  FAKE_LIST,
  FAKE_PRF_SALT,
  FAKE_RECOVERY_CODE,
  FAKE_SEALED,
  FAKE_SECRET,
  FAKE_VAULT,
  type FakeEndpoint,
  type FakeSessionModule,
} from "./support/ports.ts";

const EMPTY_MODULE = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
const FATAL = { type: "fatal" };
const reply = (id: number, status: number) => ({ type: "reply", id, status });
/** 値を持つ成功の応答。 */
const outputReply = (id: number, output: Uint8Array) => ({
  ...reply(id, 0),
  output: output.slice().buffer,
});
const createdReply = (id: number) => ({
  ...outputReply(id, FAKE_VAULT),
  recoveryCode: FAKE_RECOVERY_CODE.slice().buffer,
});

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
    case "unlockPrf":
    case "reauthPassword":
    case "reauthRecoveryCode":
    case "changePassword":
      return { id, op, secret: bytes(11, 22, 33) };
    case "addPrfSlot":
      return { id, op, secret: bytes(11, 22, 33), salt: bytes(44, 55) };
    case "prfSalt":
    case "removePrfSlot":
      return { id, op };
    case "elapse":
      return { id, op, delta: 1_000n };
    case "getSecretField":
      return { id, op, entryId: bytes(9, 8), field: 3 };
    case "createVault":
      return { id, op, secret: bytes(11, 22, 33) };
    case "listEntries":
      return { id, op };
    case "upsertEntry":
      return { id, op, entryId: bytes(9, 8), secret: bytes(11, 22, 33), now: 7n };
    case "deleteEntry":
      return { id, op, entryId: bytes(9, 8) };
    case "seal":
      return { id, op, expectedEpoch: 5n };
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
  "unlockPrf",
  "reauthPassword",
  "reauthRecoveryCode",
  "changePassword",
  "prfSalt",
  "addPrfSlot",
  "removePrfSlot",
  "elapse",
  "getSecretField",
  "createVault",
  "listEntries",
  "upsertEntry",
  "deleteEntry",
  "seal",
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
  cell("ready", "unlockPrf", [reply(5, 0)], [["unlockPrf", 0]]),
  cell("ready", "reauthPassword", [reply(5, 0)], [["reauthPassword", 0]]),
  cell("ready", "reauthRecoveryCode", [reply(5, 0)], [["reauthRecoveryCode", 0]]),
  cell("ready", "changePassword", [reply(5, 0)], [["changePassword", 0]]),
  cell("ready", "prfSalt", [outputReply(5, FAKE_PRF_SALT)], [["prfSalt", 0]]),
  cell("ready", "addPrfSlot", [reply(5, 0)], [["addPrfSlot", 0]]),
  cell("ready", "removePrfSlot", [reply(5, 0)], [["removePrfSlot", 0]]),
  cell("ready", "elapse", [reply(5, 0)], [["elapse"]]),
  cell(
    "ready",
    "getSecretField",
    [{ ...reply(5, 0), output: FAKE_SECRET.slice().buffer }],
    [["getSecretField", 0, 3]],
  ),
  cell("ready", "createVault", [createdReply(5)], [["create"]]),
  cell("ready", "listEntries", [outputReply(5, FAKE_LIST)], [["list", 0]]),
  cell("ready", "upsertEntry", [outputReply(5, FAKE_ENTRY_ID)], [["upsert", 0]]),
  cell("ready", "deleteEntry", [reply(5, 0)], [["delete", 0]]),
  cell("ready", "seal", [outputReply(5, FAKE_SEALED)], [["seal", 0]]),
  cell("ready", "shutdown", [reply(5, 0)]),
  cell("ready", "failure", [FATAL]),

  cell("opened", "init", [FATAL]),
  // 1 つの Worker は 1 件のセッションだけを担う。
  cell("opened", "open", [reply(5, 5)]),
  cell("opened", "unlockPassword", [reply(5, 0)], [["unlockPassword", FAKE_HANDLE]]),
  cell("opened", "unlockRecoveryCode", [reply(5, 0)], [["unlockRecoveryCode", FAKE_HANDLE]]),
  cell("opened", "unlockPrf", [reply(5, 0)], [["unlockPrf", FAKE_HANDLE]]),
  cell("opened", "reauthPassword", [reply(5, 0)], [["reauthPassword", FAKE_HANDLE]]),
  cell("opened", "reauthRecoveryCode", [reply(5, 0)], [["reauthRecoveryCode", FAKE_HANDLE]]),
  cell("opened", "changePassword", [reply(5, 0)], [["changePassword", FAKE_HANDLE]]),
  cell("opened", "prfSalt", [outputReply(5, FAKE_PRF_SALT)], [["prfSalt", FAKE_HANDLE]]),
  cell("opened", "addPrfSlot", [reply(5, 0)], [["addPrfSlot", FAKE_HANDLE]]),
  cell("opened", "removePrfSlot", [reply(5, 0)], [["removePrfSlot", FAKE_HANDLE]]),
  cell("opened", "elapse", [reply(5, 0)], [["elapse"]]),
  cell(
    "opened",
    "getSecretField",
    [{ ...reply(5, 0), output: FAKE_SECRET.slice().buffer }],
    [["getSecretField", FAKE_HANDLE, 3]],
  ),
  // 作成はセッションを持たない Worker で行う。
  cell("opened", "createVault", [reply(5, 5)]),
  cell("opened", "listEntries", [outputReply(5, FAKE_LIST)], [["list", FAKE_HANDLE]]),
  cell("opened", "upsertEntry", [outputReply(5, FAKE_ENTRY_ID)], [["upsert", FAKE_HANDLE]]),
  cell("opened", "deleteEntry", [reply(5, 0)], [["delete", FAKE_HANDLE]]),
  cell("opened", "seal", [outputReply(5, FAKE_SEALED)], [["seal", FAKE_HANDLE]]),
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

  for (const [label, version] of [
    ["古い版", 0],
    ["新しい版", 2],
    ["数値でない版", Number.NaN],
  ] as const) {
    test(`C ABI の${label}のモジュールは、内容を含まない fatal になり、以後の要求を実行しない`, async () => {
      const module = createFakeSessionModule();
      module.abiVersion = version;
      const fixture = serve(module);
      fixture.endpoint.deliver(request("init", 1));
      fixture.complete();
      await settle();

      fixture.endpoint.deliver(request("open", 2));

      assert.deepEqual(fixture.endpoint.posted, [FATAL]);
      assert.deepEqual(module.calls, []);
    });
  }

  test("C ABI の版の照会が例外を投げた場合は、fatal になる", async () => {
    const module = createFakeSessionModule();
    module.fidelogic_wasm_abi_version = () => {
      throw new Error("canary-abi");
    };
    const fixture = serve(module);
    fixture.endpoint.deliver(request("init", 1));
    fixture.complete();
    await settle();

    assert.deepEqual(fixture.endpoint.posted, [FATAL]);
  });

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

  test("Slot 1 の追加は、PRF の出力と salt をこの順で渡し、salt の領域は消去しない", async () => {
    const { endpoint, module } = await enter("opened");
    const message = request("addPrfSlot", 5);

    endpoint.deliver(message);

    assert.deepEqual(module.inputs, [
      [11, 22, 33],
      [44, 55],
    ]);
    assert.equal(module.live.size, 0);
    assert.deepEqual([...new Uint8Array((message as { secret: ArrayBuffer }).secret)], [0, 0, 0]);
    assert.deepEqual([...new Uint8Array((message as { salt: ArrayBuffer }).salt)], [44, 55]);
  });

  test("Slot 1 の削除の失敗は、値を付けずに状態コードを返し、トラップは fatal になる", async () => {
    const failing = await enter("opened");
    failing.module.statuses.set("removePrfSlot", 5);

    failing.endpoint.deliver(request("removePrfSlot", 5));

    assert.deepEqual(failing.endpoint.posted, [reply(5, 5)]);
    assert.equal(failing.endpoint.transferred.length, 0);

    const trapping = await enter("opened");
    trapping.module.fidelogic_wasm_vault_remove_prf_slot = () => {
      throw new WebAssembly.RuntimeError("canary-trap");
    };

    trapping.endpoint.deliver(request("removePrfSlot", 5));
    trapping.endpoint.deliver(request("removePrfSlot", 6));

    assert.deepEqual(trapping.endpoint.posted, [FATAL]);
  });

  test("Slot 1 の追加で、2 つ目の領域の確保に失敗した場合は、1 つ目の領域を解放し、入力を消去する", async () => {
    const { endpoint, module } = await enter("opened");
    const alloc = module.fidelogic_wasm_alloc;
    let calls = 0;
    module.fidelogic_wasm_alloc = (len) => {
      calls += 1;
      return calls === 2 ? 0 : alloc(len);
    };
    const message = request("addPrfSlot", 5);

    endpoint.deliver(message);

    assert.deepEqual(endpoint.posted, [{ type: "allocationFailed", id: 5 }]);
    assert.deepEqual(module.calls, []);
    assert.equal(module.live.size, 0);
    assert.deepEqual([...new Uint8Array((message as { secret: ArrayBuffer }).secret)], [0, 0, 0]);
  });

  test("salt の取得に失敗した場合は、値を付けずに状態コードを返す", async () => {
    const { endpoint, module } = await enter("opened");
    module.statuses.set("prfSalt", 5);

    endpoint.deliver(request("prfSalt", 5));

    assert.deepEqual(endpoint.posted, [reply(5, 5)]);
    assert.equal(endpoint.transferred.length, 0);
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
    [
      "エクスポートのトラップ",
      (module: FakeSessionModule) => {
        module.fidelogic_wasm_vault_unlock_password = trap;
      },
    ],
    [
      "確保のトラップ",
      (module: FakeSessionModule) => {
        module.fidelogic_wasm_alloc = trap;
      },
    ],
    [
      "解放の拒否",
      (module: FakeSessionModule) => {
        module.fidelogic_wasm_dealloc = () => 1;
      },
    ],
    [
      "線形メモリの範囲外の出力",
      (module: FakeSessionModule) => {
        module.fidelogic_wasm_alloc = () => 0x7fff_0000;
      },
    ],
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

/** 追加した操作。`state` は成功する状態、`exportName` は模擬モジュールの状態コードの名前。 */
const OPERATIONS = [
  { op: "createVault", state: "ready", exportName: "create", outputs: 2 },
  { op: "listEntries", state: "opened", exportName: "list", outputs: 1 },
  { op: "upsertEntry", state: "opened", exportName: "upsert", outputs: 1 },
  { op: "deleteEntry", state: "opened", exportName: "delete", outputs: 0 },
  { op: "seal", state: "opened", exportName: "seal", outputs: 1 },
  { op: "prfSalt", state: "opened", exportName: "prfSalt", outputs: 1 },
  { op: "addPrfSlot", state: "opened", exportName: "addPrfSlot", outputs: 0 },
] as const;

const EXPORTS = {
  createVault: "fidelogic_wasm_vault_create",
  listEntries: "fidelogic_wasm_vault_list_entries",
  upsertEntry: "fidelogic_wasm_vault_upsert_entry",
  deleteEntry: "fidelogic_wasm_vault_delete_entry",
  seal: "fidelogic_wasm_vault_seal",
  prfSalt: "fidelogic_wasm_vault_prf_salt",
  addPrfSlot: "fidelogic_wasm_vault_add_prf_slot",
} as const;

/** 要求の秘密がゼロで上書きされていることを確かめる。 */
function assertSecretWiped(message: SessionRequest): void {
  if ("secret" in message) {
    assert.deepEqual([...new Uint8Array(message.secret)], [0, 0, 0]);
  }
}

describe("serveSession の追加の操作", () => {
  for (const { op, state, exportName, outputs } of OPERATIONS) {
    test(`${op} の失敗は、値を付けずに状態コードを返す`, async () => {
      const { endpoint, module } = await enter(state);
      module.statuses.set(exportName, 2);

      endpoint.deliver(request(op, 5));

      assert.deepEqual(endpoint.posted, [reply(5, 2)]);
      assert.equal(endpoint.transferred.length, 0);
      assert.equal(module.live.size, 0);
    });

    test(`${op} の値は転送し、Worker 側の領域は切り離される`, async () => {
      const { endpoint, module } = await enter(state);

      endpoint.deliver(request(op, 5));

      assert.equal((endpoint.posted[0] as { status?: number }).status, 0);
      assert.deepEqual(
        endpoint.transferred.map((buffer) => buffer.byteLength),
        Array(outputs).fill(0),
      );
      assert.equal(module.live.size, 0);
    });

    test(`${op} の確保の失敗は allocationFailed になり、次の要求を受け付ける`, async () => {
      const { endpoint, module } = await enter(state);
      const alloc = module.fidelogic_wasm_alloc;
      module.fidelogic_wasm_alloc = () => 0;
      const message = request(op, 5);
      endpoint.deliver(message);
      module.fidelogic_wasm_alloc = alloc;

      endpoint.deliver(request(op, 6));

      assert.deepEqual(endpoint.posted[0], { type: "allocationFailed", id: 5 });
      assert.equal((endpoint.posted[1] as { status: number }).status, 0);
      assert.deepEqual(
        module.calls.map(([name]) => name),
        [exportName],
      );
      assertSecretWiped(message);
    });

    test(`${op} のトラップは fatal を 1 回だけ通知し、秘密を消去する`, async () => {
      const { endpoint, module } = await enter(state);
      module[EXPORTS[op]] = () => {
        throw new WebAssembly.RuntimeError("canary-trap");
      };
      const first = request(op, 5);
      const second = request(op, 6);

      endpoint.deliver(first);
      endpoint.deliver(second);

      assert.deepEqual(endpoint.posted, [FATAL]);
      assertSecretWiped(first);
      assertSecretWiped(second);
    });
  }

  /** 値を返す操作。 */
  const READING = [
    ...OPERATIONS.filter((entry) => entry.outputs > 0),
    { op: "getSecretField", state: "opened", outputs: 1 } as const,
  ];

  for (const { op, state, outputs } of READING) {
    test(`${op} の後の解放の拒否は、値を渡さず、複製を消去する`, async (context) => {
      const { endpoint, module } = await enter(state);
      module.fidelogic_wasm_dealloc = () => 1;
      const copies = context.mock.method(Uint8Array.prototype, "slice");

      endpoint.deliver(request(op, 5));

      assert.deepEqual(endpoint.posted, [FATAL]);
      assert.equal(endpoint.transferred.length, 0);
      assert.equal(copies.mock.callCount(), outputs);
      for (const call of copies.mock.calls) {
        const copy = call.result as Uint8Array;
        assert.deepEqual([...copy], Array(copy.length).fill(0));
      }
    });

    test(`${op} の値の送信の失敗は、値を消去して fatal の通知を試みる`, async () => {
      const { endpoint } = await enter(state);
      const attempts: unknown[] = [];
      const unsent: ArrayBuffer[] = [];
      endpoint.postMessage = (message, transfer) => {
        attempts.push(message);
        unsent.push(...transfer);
        throw new Error("送信の失敗");
      };

      assert.doesNotThrow(() => endpoint.deliver(request(op, 5)));

      assert.deepEqual(attempts.at(-1), FATAL);
      assert.equal(unsent.length, outputs);
      for (const buffer of unsent) {
        const view = new Uint8Array(buffer);
        assert.ok(view.length > 0);
        assert.deepEqual([...view], Array(view.length).fill(0));
      }
    });
  }

  test("2 つ目の値の読み出しに失敗した場合は、1 つ目の複製を消去する", async (context) => {
    const { endpoint, module } = await enter("ready");
    const create = module.fidelogic_wasm_vault_create;
    module.fidelogic_wasm_vault_create = (ptr, len, vaultOut, codeOut) => {
      const status = create(ptr, len, vaultOut, codeOut);
      // 2 つ目の出力を、線形メモリの範囲外にする。
      new DataView(module.memory.buffer, codeOut, 8).setUint32(0, 0x7fff_0000, true);
      return status;
    };
    const copies = context.mock.method(Uint8Array.prototype, "slice");

    endpoint.deliver(request("createVault", 5));

    assert.deepEqual(endpoint.posted, [FATAL]);
    const first = copies.mock.calls[0]?.result as Uint8Array;
    assert.equal(first.length, FAKE_VAULT.length);
    assert.deepEqual([...first], Array(first.length).fill(0));
  });

  for (const [op, inputs] of [
    ["createVault", [[11, 22, 33]]],
    [
      "upsertEntry",
      [
        [9, 8],
        [11, 22, 33],
      ],
    ],
    ["deleteEntry", [[9, 8]]],
  ] as const) {
    test(`${op} の入力をそのまま線形メモリへ渡し、解放する`, async () => {
      const { endpoint, module } = await enter(op === "createVault" ? "ready" : "opened");

      endpoint.deliver(request(op, 5));

      assert.deepEqual(module.inputs, inputs);
      assert.equal(module.live.size, 0);
    });
  }

  test("追加の要求は、長さ 0 の識別子をそのまま渡す", async () => {
    const { endpoint, module } = await enter("opened");

    endpoint.deliver({
      id: 5,
      op: "upsertEntry",
      entryId: new ArrayBuffer(0),
      secret: bytes(11),
      now: 7n,
    });

    assert.deepEqual(module.inputs, [[], [11]]);
    assert.deepEqual(endpoint.posted, [outputReply(5, FAKE_ENTRY_ID)]);
  });

  for (const value of [0n, 2n ** 63n + 1n, 2n ** 64n - 1n]) {
    test(`現在時刻と世代の ${value} を、そのままモジュールへ渡す`, async () => {
      const { endpoint, module } = await enter("opened");

      endpoint.deliver({
        id: 5,
        op: "upsertEntry",
        entryId: bytes(9),
        secret: bytes(11),
        now: value,
      });
      endpoint.deliver({ id: 6, op: "seal", expectedEpoch: value });

      assert.deepEqual(module.wide, [value, value]);
    });
  }
});

describe("故障した Worker の線形メモリ", () => {
  /** 上書きの確認に使う、ゼロにならない値。 */
  const CANARY = 0xa5;

  /** 線形メモリの全体を、ゼロにならない値で埋める。 */
  function fillCanary(module: FakeSessionModule): void {
    new Uint8Array(module.memory.buffer).fill(CANARY);
  }

  const isZero = (memory: Uint8Array) => memory.every((byte) => byte === 0);

  /** `fatal` を送る瞬間の、線形メモリの全体の複製を記録する。 */
  function recordAtFatal(endpoint: FakeEndpoint, module: FakeSessionModule) {
    const snapshots: Uint8Array[] = [];
    const post = endpoint.postMessage.bind(endpoint);
    endpoint.postMessage = (message, transfer) => {
      if ((message as { type?: unknown }).type === "fatal") {
        snapshots.push(new Uint8Array(module.memory.buffer).slice());
      }
      post(message, transfer);
    };
    return snapshots;
  }

  for (const [label, trigger] of [
    [
      "エクスポートのトラップ",
      ({ endpoint, module }: Fixture) => {
        module.fidelogic_wasm_vault_unlock_password = () => {
          throw new WebAssembly.RuntimeError("canary-trap");
        };
        endpoint.deliver(request("unlockPassword", 5));
      },
    ],
    [
      "解放の拒否",
      ({ endpoint, module }: Fixture) => {
        module.fidelogic_wasm_dealloc = () => 1;
        endpoint.deliver(request("unlockPassword", 5));
      },
    ],
    ["未知の操作", ({ endpoint }: Fixture) => endpoint.deliver({ id: 5, op: "erase" })],
    ["Worker の例外の通知", ({ endpoint }: Fixture) => endpoint.fail()],
  ] as const) {
    test(`${label}の後は、fatal の通知の前に線形メモリの全体を上書き`, async () => {
      const fixture = await enter("opened");
      const { endpoint, module } = fixture;
      fillCanary(module);
      const snapshots = recordAtFatal(endpoint, module);

      trigger(fixture);

      assert.deepEqual(endpoint.posted, [FATAL]);
      assert.equal(snapshots.length, 1);
      assert.ok(isZero(snapshots[0]!));
    });
  }

  test("拡張した線形メモリも、全体を上書き", async () => {
    const { endpoint, module } = await enter("opened");
    module.memory.grow(2);
    fillCanary(module);
    const snapshots = recordAtFatal(endpoint, module);

    endpoint.deliver({ id: 5, op: "erase" });

    assert.equal(snapshots[0]?.length, 3 * 65_536);
    assert.ok(isZero(snapshots[0]!));
  });

  test("fatal の送信が失敗しても、線形メモリを上書き", async () => {
    const { endpoint, module } = await enter("opened");
    fillCanary(module);
    endpoint.postMessage = () => {
      throw new Error("送信の失敗");
    };

    assert.doesNotThrow(() => endpoint.deliver({ id: 5, op: "erase" }));

    assert.ok(isZero(new Uint8Array(module.memory.buffer)));
  });

  test("2 回目の故障の通知は、線形メモリへ書き込まない", async () => {
    const { endpoint, module } = await enter("opened");
    endpoint.deliver({ id: 5, op: "erase" });
    fillCanary(module);

    endpoint.fail();

    assert.ok(new Uint8Array(module.memory.buffer).every((byte) => byte === CANARY));
  });

  test("成功した要求と、確保の失敗からの復帰では、線形メモリを上書きしない", async () => {
    const { endpoint, module } = await enter("opened");
    // 確保の領域と重ならない末尾に、値を置く。
    const tail = new Uint8Array(module.memory.buffer, module.memory.buffer.byteLength - 8, 8);
    tail.fill(CANARY);

    endpoint.deliver(request("listEntries", 5));
    const alloc = module.fidelogic_wasm_alloc;
    module.fidelogic_wasm_alloc = () => 0;
    endpoint.deliver(request("listEntries", 6));
    module.fidelogic_wasm_alloc = alloc;

    assert.deepEqual(
      endpoint.posted.map((message) => (message as { type: string }).type),
      ["reply", "allocationFailed"],
    );
    assert.ok(tail.every((byte) => byte === CANARY));
  });

  test("線形メモリを持たないモジュールの故障は、上書きせずに fatal を通知", async () => {
    const module = createFakeSessionModule();
    Object.defineProperty(module, "memory", { value: {} });
    const fixture = serve(module);
    fixture.endpoint.deliver(request("init", 1));
    fixture.complete();
    await settle();

    assert.deepEqual(fixture.endpoint.posted, [FATAL]);
  });

  test("C ABI の版の不一致でも、線形メモリを上書きしてから fatal を通知", async () => {
    const module = createFakeSessionModule();
    module.abiVersion = 0;
    fillCanary(module);
    const fixture = serve(module);
    const snapshots = recordAtFatal(fixture.endpoint, module);
    fixture.endpoint.deliver(request("init", 1));
    fixture.complete();
    await settle();

    assert.deepEqual(fixture.endpoint.posted, [FATAL]);
    assert.ok(isZero(snapshots[0]!));
  });

  test("線形メモリの参照が例外を投げても、fatal を通知", async () => {
    const { endpoint, module } = await enter("opened");
    Object.defineProperty(module.memory, "buffer", {
      get() {
        throw new WebAssembly.RuntimeError("canary-buffer");
      },
    });

    assert.doesNotThrow(() => endpoint.deliver({ id: 5, op: "erase" }));

    assert.deepEqual(endpoint.posted, [FATAL]);
  });
});
