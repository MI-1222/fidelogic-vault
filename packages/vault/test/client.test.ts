/**
 * 公開の API (`VaultClient` と `VaultSession`) のテスト。
 *
 * Worker は模擬の送受信口で置き換え、状態コードの変換、秘密の消去、引数の検査を確かめる。
 * 本番ビルドの Wasm を使う確認は `client-integration.test.ts` で行う。
 */
import assert from "node:assert/strict";
import { afterEach, describe, mock, test } from "node:test";
import { VaultClient, type VaultClientOptions, VaultSession } from "../src/client.ts";
import { VaultError, type VaultErrorCode } from "../src/errors.ts";
import { VaultLoadError } from "../src/load.ts";
import { SessionWorkerError, type SessionWorkerErrorCode } from "../src/session-worker.ts";
import { buildModule, SESSION_EXPORTS, SESSION_IMPORTS } from "./support/module-builder.ts";
import { createFakeWorkerPort, type FakeWorkerPort } from "./support/ports.ts";

const MODULE = new WebAssembly.Module(
  buildModule({ imports: SESSION_IMPORTS, exports: SESSION_EXPORTS }),
);

const ENTRY_ID = Uint8Array.from({ length: 16 }, (_, index) => index + 0xa0);
const ENTRY_HEX = "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

/** 解決済みの約束の後続処理を進める。 */
const settle = () => new Promise((resolve) => setImmediate(resolve));

const u64 = (value: bigint) =>
  Array.from({ length: 8 }, (_, index) => Number((value >> BigInt(56 - index * 8)) & 0xffn));

/** `FVAU | version | suite_id | epoch` のヘッダーで始まる Vault。 */
const vaultBytes = (epoch: bigint, version = 1, suiteId = 2) =>
  Uint8Array.from([0x46, 0x56, 0x41, 0x55, version, suiteId, ...u64(epoch), 0xaa, 0xbb]);

const VAULT = vaultBytes(7n);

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

const rejectsVault = (code: VaultErrorCode) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

const rejectsWorker = (code: SessionWorkerErrorCode) => (error: unknown) =>
  error instanceof SessionWorkerError && error.code === code;

/** 模擬の Worker を使うクライアント。 */
async function harness(options: Omit<VaultClientOptions, "createWorker"> = {}) {
  const ports: FakeWorkerPort[] = [];
  const client = await VaultClient.load(
    { module: MODULE },
    {
      ...options,
      createWorker: () => {
        const port = createFakeWorkerPort();
        ports.push(port);
        return port;
      },
    },
  );
  const last = () => {
    const port = ports.at(-1);
    assert.ok(port, "Worker の生成の確認に失敗。");
    return port;
  };
  return { client, ports, last };
}

/** セッションを開き、模擬の Worker とともに返す。 */
async function openSession(vault: Uint8Array = VAULT, options = {}) {
  const fixture = await harness(options);
  const opened = fixture.client.openVault(vault);
  await settle();
  fixture.last().reply("init", 0);
  await settle();
  fixture.last().reply("open", 0);
  const session = await opened;
  return { ...fixture, session, port: fixture.last() };
}

/** 最後に送った `op` の要求。 */
function sentOf(port: FakeWorkerPort, op: string) {
  const message = [...port.sent].reverse().find((sent) => sent.op === op);
  assert.ok(message, `${op} の送信の確認に失敗。`);
  return message;
}

const bufferOf = (value: unknown) => [...new Uint8Array(value as ArrayBuffer)];

afterEach(() => mock.timers.reset());

describe("VaultClient の作成", () => {
  test("コンパイル済みのモジュールからクライアントを作る", async () => {
    const { client } = await harness();
    assert.ok(client instanceof VaultClient);
  });

  test("コンストラクタは直接呼べない", () => {
    assert.throws(() => Reflect.construct(VaultClient as unknown as new () => unknown, []), {
      name: "TypeError",
      message: "VaultClient は VaultClient.load で作る必要があります。",
    });
    assert.throws(() => Reflect.construct(VaultSession as unknown as new () => unknown, []), {
      name: "TypeError",
      message: "VaultSession は VaultClient.openVault で作る必要があります。",
    });
  });

  test("形の合わないモジュールは invalidModule になる", async () => {
    const empty = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0));
    await assert.rejects(
      VaultClient.load({ module: empty }),
      (error: unknown) => error instanceof VaultLoadError && error.code === "invalidModule",
    );
  });

  test("クライアントの指定を省くか undefined にしてもクライアントを作る", async () => {
    assert.ok((await VaultClient.load({ module: MODULE })) instanceof VaultClient);
    assert.ok((await VaultClient.load({ module: MODULE }, undefined)) instanceof VaultClient);
  });

  for (const [label, value] of [
    ["null", null],
    ["数値", 1],
    ["文字列", "options"],
    ["関数", () => {}],
  ] as const) {
    test(`${label}のクライアントの指定は TypeError になる`, async () => {
      await assert.rejects(VaultClient.load({ module: MODULE }, value as never), {
        name: "TypeError",
        message: "指定がオブジェクトではありません。",
      });
    });
  }

  test("読み込みの指定がオブジェクトでない場合は TypeError になる", async () => {
    await assert.rejects(VaultClient.load(null as never), {
      name: "TypeError",
      message: "指定がオブジェクトではありません。",
    });
  });

  for (const [label, value] of [
    ["null", null],
    ["数値", 1],
    ["文字列", "createWorker"],
    ["オブジェクト", {}],
  ] as const) {
    test(`createWorker が${label}の場合は、読み込む前に TypeError になる`, async () => {
      const originalFetch = globalThis.fetch;
      let fetched = 0;
      globalThis.fetch = (() => {
        fetched += 1;
        return Promise.reject(new Error("呼ばれない"));
      }) as typeof fetch;
      try {
        await assert.rejects(
          VaultClient.load(
            { integrity: `sha256-${"A".repeat(43)}=` },
            { createWorker: value as never },
          ),
          { name: "TypeError", message: "コールバックの指定が関数ではありません。" },
        );
        assert.equal(fetched, 0);
      } finally {
        globalThis.fetch = originalFetch;
      }
    });
  }

  for (const [option, message] of [
    ["startTimeoutMs", "開始の上限の指定が範囲外です。"],
    ["lockTimeoutMs", "施錠の上限の指定が範囲外です。"],
    ["createTimeoutMs", "作成の上限の指定が範囲外です。"],
  ] as const) {
    test(`${option} の範囲外の値は、読み込む前に RangeError になる`, async () => {
      const originalFetch = globalThis.fetch;
      let fetched = 0;
      globalThis.fetch = (() => {
        fetched += 1;
        return Promise.reject(new Error("呼ばれない"));
      }) as typeof fetch;
      try {
        await assert.rejects(
          VaultClient.load({ integrity: `sha256-${"A".repeat(43)}=` }, { [option]: -1 }),
          { name: "RangeError", message },
        );
        assert.equal(fetched, 0);
      } finally {
        globalThis.fetch = originalFetch;
      }
    });
  }
});

describe("VaultClient の Vault の作成", () => {
  const CODE = () => Uint8Array.from("ABCDE-FGHIJ", (char) => char.charCodeAt(0));

  /** 作成を始め、作成の要求の送信まで進める。 */
  async function beginCreate(
    use: (code: Uint8Array) => unknown = () => {},
    password = Uint8Array.of(11, 22, 33),
    options = {},
  ) {
    const fixture = await harness(options);
    const result = fixture.client.createVault(password, use);
    const state = observe(result);
    await settle();
    fixture.last().reply("init", 0);
    await settle();
    return { ...fixture, port: fixture.last(), result, state, password };
  }

  test("成功は Vault とヘッダーの情報を返し、リカバリーコードは渡した後に消去する", async () => {
    let received: Uint8Array | undefined;
    let duringCall: number[] = [];
    const { port, result, password } = await beginCreate((code) => {
      received = code;
      duringCall = [...code];
      return "無視される戻り値";
    });
    assert.deepEqual([...password], [0, 0, 0]);
    assert.deepEqual(bufferOf(sentOf(port, "createVault")["secret"]), [11, 22, 33]);
    const code = CODE();

    port.reply("createVault", 0, vaultBytes(1n, 1, 3).buffer, code.buffer);
    const created = await result;

    assert.deepEqual(created, {
      vault: vaultBytes(1n, 1, 3),
      metadata: { version: 1, suiteId: 3, epoch: 1n },
    });
    assert.deepEqual(duringCall, [...CODE()]);
    assert.ok(received);
    assert.deepEqual([...received], new Array(CODE().length).fill(0));
    assert.deepEqual([...code], new Array(CODE().length).fill(0));
    assert.equal(port.terminations, 1);
  });

  test("非同期のコールバックは、決着するまでリカバリーコードを消去しない", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let received: Uint8Array | undefined;
    const { port, state } = await beginCreate(async (code) => {
      received = code;
      await gate;
    });

    port.reply("createVault", 0, VAULT.slice().buffer, CODE().buffer);
    await settle();
    assert.equal(state.outcome, "pending");
    assert.deepEqual([...(received ?? [])], [...CODE()]);

    release();
    await settle();
    assert.equal(state.outcome, "resolved");
    assert.deepEqual([...(received ?? [])], new Array(CODE().length).fill(0));
  });

  for (const [label, use] of [
    [
      "例外",
      () => {
        throw new Error("表示の失敗");
      },
    ],
    ["拒否", () => Promise.reject(new Error("表示の失敗"))],
  ] as const) {
    test(`コールバックの${label}は、そのまま失敗にし、Vault を返さずにコードを消去する`, async () => {
      const { port, result } = await beginCreate(use);
      const code = CODE();

      port.reply("createVault", 0, VAULT.slice().buffer, code.buffer);

      await assert.rejects(result, { name: "Error", message: "表示の失敗" });
      assert.deepEqual([...code], new Array(CODE().length).fill(0));
    });
  }

  for (const [status, code] of [
    [2, "invalidParameter"],
    [3, "executionFailed"],
    [7, "systemError"],
    [1, "internalError"],
  ] as const) {
    test(`作成の状態コード ${status} は ${code} で、コールバックを呼ばない`, async () => {
      let called = 0;
      const { port, result } = await beginCreate(() => {
        called += 1;
      });

      port.reply("createVault", status);

      await assert.rejects(result, rejectsVault(code));
      assert.equal(called, 0);
      assert.equal(port.terminations, 1);
    });
  }

  for (const [label, vault, code] of [
    ["ヘッダーの無い Vault", Uint8Array.of(1, 2, 3), CODE()],
    ["Vault の欠落", undefined, CODE()],
    ["リカバリーコードの欠落", VAULT.slice(), undefined],
  ] as const) {
    test(`成功の応答の${label}は internalError で、コールバックを呼ばずにコードを消去する`, async () => {
      let called = 0;
      const { port, result } = await beginCreate(() => {
        called += 1;
      });

      port.reply("createVault", 0, vault?.buffer, code?.buffer);

      await assert.rejects(result, rejectsVault("internalError"));
      assert.equal(called, 0);
      if (code !== undefined) {
        assert.deepEqual([...code], new Array(code.length).fill(0));
      }
    });
  }

  test("Worker の失敗は SessionWorkerError のまま伝える", async () => {
    const { port, result } = await beginCreate();
    port.fail();
    await assert.rejects(result, rejectsWorker("crashed"));
  });

  test("作成の上限の指定を Worker の作成に渡す", async () => {
    mock.timers.enable({ apis: ["setTimeout"] });
    const { port, state } = await beginCreate(() => {}, Uint8Array.of(1), { createTimeoutMs: 50 });

    mock.timers.tick(49);
    await settle();
    assert.equal(state.outcome, "pending");
    mock.timers.tick(1);
    await settle();

    assert.equal(state.outcome, "timedOut");
    assert.equal(port.terminations, 1);
  });

  test("開始の上限の指定を Worker の作成に渡す", async () => {
    mock.timers.enable({ apis: ["setTimeout"] });
    const fixture = await harness({ startTimeoutMs: 30 });
    const state = observe(fixture.client.createVault(Uint8Array.of(1), () => {}));
    await settle();

    mock.timers.tick(30);
    await settle();

    assert.equal(state.outcome, "startFailed");
  });

  for (const [label, value] of [
    ["ArrayBuffer", new ArrayBuffer(2)],
    ["文字列", "password"],
    ["null", null],
  ] as const) {
    test(`${label}のパスワードは TypeError で、Worker を作らない`, async () => {
      const fixture = await harness();
      await assert.rejects(
        fixture.client.createVault(value as never, () => {}),
        {
          name: "TypeError",
          message: "バイト列の指定が Uint8Array ではありません。",
        },
      );
      assert.equal(fixture.ports.length, 0);
    });
  }

  for (const [label, value] of [
    ["undefined", undefined],
    ["オブジェクト", {}],
  ] as const) {
    test(`${label}のコールバックは TypeError で、Worker を作らずにパスワードを消去する`, async () => {
      const fixture = await harness();
      const password = Uint8Array.of(1, 2);
      await assert.rejects(fixture.client.createVault(password, value as never), {
        name: "TypeError",
        message: "コールバックの指定が関数ではありません。",
      });
      assert.equal(fixture.ports.length, 0);
      assert.deepEqual([...password], [0, 0]);
    });
  }
});

describe("VaultClient の読み込み", () => {
  test("Vault を渡して施錠状態のセッションを開き、ヘッダーの情報を持つ", async () => {
    const vault = vaultBytes(42n, 1, 9);
    const { session, port } = await openSession(vault);

    assert.ok(session instanceof VaultSession);
    assert.deepEqual(session.metadata, { version: 1, suiteId: 9, epoch: 42n });
    assert.deepEqual(bufferOf(sentOf(port, "open")["vault"]), [...vaultBytes(42n, 1, 9)]);
    assert.deepEqual([...vault], [...vaultBytes(42n, 1, 9)]);
    assert.equal(port.terminations, 0);
  });

  test("呼び出しの後に配列を変更しても、呼び出しの時点の内容を開き、その情報を持つ", async () => {
    const fixture = await harness();
    const vault = vaultBytes(5n);
    const opened = fixture.client.openVault(vault);
    vault.fill(0);
    await settle();
    fixture.last().reply("init", 0);
    await settle();
    assert.deepEqual(bufferOf(sentOf(fixture.last(), "open")["vault"]), [...vaultBytes(5n)]);
    fixture.last().reply("open", 0);

    assert.equal((await opened).metadata.epoch, 5n);
  });

  test("Buffer を渡して呼び出しの後に配列を変更しても、呼び出しの時点の内容を開き、その情報を持つ", async () => {
    const fixture = await harness();
    // Buffer.prototype.slice は複製ではなく、同じメモリのビューを返す。
    const vault = Buffer.from(vaultBytes(5n));
    const opened = fixture.client.openVault(vault);
    vault.fill(0);
    await settle();
    fixture.last().reply("init", 0);
    await settle();
    assert.deepEqual(bufferOf(sentOf(fixture.last(), "open")["vault"]), [...vaultBytes(5n)]);
    fixture.last().reply("open", 0);

    assert.equal((await opened).metadata.epoch, 5n);
  });

  test("クライアントの作成の後に指定を変更しても、作成の時点の指定を使う", async () => {
    mock.timers.enable({ apis: ["setTimeout"] });
    const ports: FakeWorkerPort[] = [];
    const options = {
      startTimeoutMs: 40,
      createWorker: () => {
        const port = createFakeWorkerPort();
        ports.push(port);
        return port;
      },
    };
    const client = await VaultClient.load({ module: MODULE }, options);
    options.startTimeoutMs = 1_000;
    const state = observe(client.openVault(VAULT));
    await settle();

    mock.timers.tick(40);
    await settle();

    assert.equal(ports.length, 1);
    assert.equal(state.outcome, "startFailed");
  });

  test("セッションごとに別の Worker を起動する", async () => {
    const fixture = await harness();
    for (let index = 0; index < 2; index += 1) {
      const opened = fixture.client.openVault(VAULT);
      await settle();
      fixture.last().reply("init", 0);
      await settle();
      fixture.last().reply("open", 0);
      await opened;
    }
    assert.equal(fixture.ports.length, 2);
  });

  for (const [status, code] of [
    [2, "invalidParameter"],
    [3, "executionFailed"],
    [5, "invalidState"],
    [8, "unsupportedVersion"],
    [1, "internalError"],
  ] as const) {
    test(`読み込みの状態コード ${status} は ${code} で、Worker を施錠して停止する`, async () => {
      const fixture = await harness();
      const state = observe(fixture.client.openVault(VAULT));
      await settle();
      const port = fixture.last();
      port.reply("init", 0);
      await settle();
      port.reply("open", status);
      await settle();
      assert.equal(state.outcome, "pending");
      assert.equal(port.sent.at(-1)?.op, "shutdown");

      port.reply("shutdown", 0);
      await settle();

      assert.equal(state.outcome, code);
      assert.equal(port.terminations, 1);
    });
  }

  test("施錠を確認できない場合も、読み込みの失敗を伝える", async () => {
    const fixture = await harness({ lockTimeoutMs: 0 });
    const opened = fixture.client.openVault(VAULT);
    await settle();
    const port = fixture.last();
    port.reply("init", 0);
    await settle();
    port.reply("open", 3);

    await assert.rejects(opened, rejectsVault("executionFailed"));
    assert.equal(port.terminations, 1);
  });

  test("成功の応答でもヘッダーを読めない場合は internalError で、Worker を停止する", async () => {
    const fixture = await harness();
    const opened = fixture.client.openVault(Uint8Array.of(1, 2, 3));
    await settle();
    const port = fixture.last();
    port.reply("init", 0);
    await settle();
    port.reply("open", 0);
    await settle();
    port.reply("shutdown", 0);

    await assert.rejects(opened, rejectsVault("internalError"));
    assert.equal(port.terminations, 1);
  });

  test("読み込み中の確保の失敗は allocationFailed で、Worker を施錠して停止する", async () => {
    const fixture = await harness();
    const opened = fixture.client.openVault(VAULT);
    await settle();
    const port = fixture.last();
    port.reply("init", 0);
    await settle();
    port.emit({ type: "allocationFailed", id: port.idOf("open") });
    await settle();
    port.reply("shutdown", 0);

    await assert.rejects(opened, rejectsWorker("allocationFailed"));
    assert.equal(port.terminations, 1);
  });

  test("読み込み中の故障は crashed になる", async () => {
    const fixture = await harness();
    const opened = fixture.client.openVault(VAULT);
    await settle();
    const port = fixture.last();
    port.reply("init", 0);
    await settle();
    port.fail();

    await assert.rejects(opened, rejectsWorker("crashed"));
    assert.equal(port.terminations, 1);
  });

  test("開始の失敗は startFailed になる", async () => {
    const fixture = await harness();
    const opened = fixture.client.openVault(VAULT);
    await settle();
    fixture.last().reply("init", 3);

    await assert.rejects(opened, rejectsWorker("startFailed"));
  });

  for (const [label, value] of [
    ["ArrayBuffer", VAULT.slice().buffer],
    ["数値の配列", [...VAULT]],
    ["undefined", undefined],
  ] as const) {
    test(`${label}の Vault は TypeError で、Worker を作らない`, async () => {
      const fixture = await harness();
      await assert.rejects(fixture.client.openVault(value as never), {
        name: "TypeError",
        message: "バイト列の指定が Uint8Array ではありません。",
      });
      assert.equal(fixture.ports.length, 0);
    });
  }
});

describe("VaultSession の解錠", () => {
  for (const [method, op] of [
    ["unlockWithPassword", "unlockPassword"],
    ["unlockWithRecoveryCode", "unlockRecoveryCode"],
  ] as const) {
    test(`${method} は秘密を渡して消去し、成功で解決する`, async () => {
      const { session, port } = await openSession();
      const secret = Uint8Array.of(1, 2, 3);

      const result = session[method](secret);
      assert.deepEqual([...secret], [0, 0, 0]);
      await settle();
      assert.deepEqual(bufferOf(sentOf(port, op)["secret"]), [1, 2, 3]);
      port.reply(op, 0);

      assert.equal(await result, undefined);
    });

    for (const [status, code] of [
      [4, "authenticationFailed"],
      [5, "invalidState"],
      [1, "internalError"],
    ] as const) {
      test(`${method} の状態コード ${status} は ${code} になり、セッションを使い続けられる`, async () => {
        const { session, port } = await openSession();
        const result = session[method](Uint8Array.of(1));
        await settle();
        port.reply(op, status);

        await assert.rejects(result, rejectsVault(code));
        assert.equal(port.terminations, 0);
        const again = session[method](Uint8Array.of(1));
        await settle();
        port.reply(op, 0);
        await again;
      });
    }

    test(`${method} の型の誤りは TypeError で、何も送信しない`, async () => {
      const { session, port } = await openSession();
      const before = port.sent.length;
      await assert.rejects(session[method]("password" as never), {
        name: "TypeError",
        message: "バイト列の指定が Uint8Array ではありません。",
      });
      assert.equal(port.sent.length, before);
    });
  }
});

/** 一覧の 1 件を組み立てる。 */
const listItem = (id: Uint8Array, flags: number, body: number[]) => [
  ...id,
  flags,
  0,
  0,
  0,
  body.length,
  ...body,
];

describe("VaultSession の一覧", () => {
  test("一覧を復号し、受け取った一覧の領域を消去する", async () => {
    const { session, port } = await openSession();
    const list = Uint8Array.from([0, 0, 0, 1, ...listItem(ENTRY_ID, 5, [1, 2, 0x61, 0x62])]);

    const result = session.listEntries();
    await settle();
    port.reply("listEntries", 0, list.buffer);
    const entries = await result;

    assert.deepEqual(entries, [
      {
        entryId: ENTRY_HEX,
        title: Uint8Array.of(0x61, 0x62),
        secretFields: { password: true, totp: false, notes: true },
      },
    ]);
    assert.ok(list.every((byte) => byte === 0));
  });

  test("形の合わない一覧は internalError で、領域を消去する", async () => {
    const { session, port } = await openSession();
    const list = Uint8Array.from([0, 0, 0, 1, ...listItem(ENTRY_ID, 0, [3, 1, 0x70])]);

    const result = session.listEntries();
    await settle();
    port.reply("listEntries", 0, list.buffer);

    await assert.rejects(result, rejectsVault("internalError"));
    assert.ok(list.every((byte) => byte === 0));
  });

  test("成功の応答に一覧が無い場合は internalError になる", async () => {
    const { session, port } = await openSession();
    const result = session.listEntries();
    await settle();
    port.reply("listEntries", 0);
    await assert.rejects(result, rejectsVault("internalError"));
  });

  for (const [status, code] of [
    [5, "invalidState"],
    [3, "executionFailed"],
    [7, "systemError"],
  ] as const) {
    test(`一覧の状態コード ${status} は ${code} になる`, async () => {
      const { session, port } = await openSession();
      const result = session.listEntries();
      await settle();
      port.reply("listEntries", status);
      await assert.rejects(result, rejectsVault(code));
    });
  }
});

describe("VaultSession の秘密の取得", () => {
  for (const [field, tag] of [
    ["password", 3],
    ["totp", 5],
    ["notes", 6],
  ] as const) {
    test(`${field} は識別子とタグ ${tag} を送る`, async () => {
      const { session, port } = await openSession();
      const result = session.withSecretField(ENTRY_HEX, field, () => "done");
      await settle();
      const sent = sentOf(port, "getSecretField");
      assert.deepEqual(bufferOf(sent["entryId"]), [...ENTRY_ID]);
      assert.equal(sent["field"], tag);
      port.reply("getSecretField", 0, Uint8Array.of(1).buffer);
      assert.equal(await result, "done");
    });
  }

  test("値をコールバックに渡し、戻った後に消去して、戻り値を返す", async () => {
    const { session, port } = await openSession();
    const secret = Uint8Array.of(7, 8, 9);
    let received: Uint8Array | undefined;
    let duringCall: number[] = [];

    const result = session.withSecretField(ENTRY_HEX, "password", (value) => {
      received = value;
      duringCall = [...value];
      return value.length;
    });
    await settle();
    port.reply("getSecretField", 0, secret.buffer);

    assert.equal(await result, 3);
    assert.deepEqual(duringCall, [7, 8, 9]);
    assert.deepEqual([...(received ?? [1])], [0, 0, 0]);
    assert.deepEqual([...secret], [0, 0, 0]);
  });

  test("非同期のコールバックは、決着するまで値を消去しない", async () => {
    const { session, port } = await openSession();
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let received: Uint8Array | undefined;
    const result = session.withSecretField(ENTRY_HEX, "notes", async (value) => {
      received = value;
      await gate;
      return [...value];
    });
    await settle();
    port.reply("getSecretField", 0, Uint8Array.of(4, 5).buffer);
    await settle();
    assert.deepEqual([...(received ?? [])], [4, 5]);

    release();

    assert.deepEqual(await result, [4, 5]);
    assert.deepEqual([...(received ?? [1])], [0, 0]);
  });

  for (const [label, use] of [
    [
      "例外",
      () => {
        throw new Error("利用の失敗");
      },
    ],
    ["拒否", () => Promise.reject(new Error("利用の失敗"))],
  ] as const) {
    test(`コールバックの${label}は、そのまま失敗にし、値を消去する`, async () => {
      const { session, port } = await openSession();
      const secret = Uint8Array.of(1, 2);
      const result = session.withSecretField(ENTRY_HEX, "totp", use);
      await settle();
      port.reply("getSecretField", 0, secret.buffer);

      await assert.rejects(result, { name: "Error", message: "利用の失敗" });
      assert.deepEqual([...secret], [0, 0]);
    });
  }

  test("空の値は長さ 0 の配列として渡す", async () => {
    const { session, port } = await openSession();
    const result = session.withSecretField(ENTRY_HEX, "notes", (value) => value.length);
    await settle();
    port.reply("getSecretField", 0, new ArrayBuffer(0));
    assert.equal(await result, 0);
  });

  test("成功の応答に値が無い場合は internalError で、コールバックを呼ばない", async () => {
    const { session, port } = await openSession();
    let called = 0;
    const result = session.withSecretField(ENTRY_HEX, "password", () => {
      called += 1;
    });
    await settle();
    port.reply("getSecretField", 0);
    await assert.rejects(result, rejectsVault("internalError"));
    assert.equal(called, 0);
  });

  for (const [status, code] of [
    [2, "invalidParameter"],
    [5, "invalidState"],
    [3, "executionFailed"],
  ] as const) {
    test(`取得の状態コード ${status} は ${code} で、コールバックを呼ばない`, async () => {
      const { session, port } = await openSession();
      let called = 0;
      const result = session.withSecretField(ENTRY_HEX, "password", () => {
        called += 1;
      });
      await settle();
      port.reply("getSecretField", status);
      await assert.rejects(result, rejectsVault(code));
      assert.equal(called, 0);
    });
  }

  for (const [label, args, expected] of [
    ["大文字の識別子", [ENTRY_HEX.toUpperCase(), "password", () => {}], "TypeError"],
    ["短い識別子", [ENTRY_HEX.slice(2), "password", () => {}], "TypeError"],
    ["バイト列の識別子", [ENTRY_ID, "password", () => {}], "TypeError"],
    ["秘密でないフィールド", [ENTRY_HEX, "title", () => {}], "RangeError"],
    ["数値のフィールド", [ENTRY_HEX, 3, () => {}], "RangeError"],
    ["関数でないコールバック", [ENTRY_HEX, "password", "use"], "TypeError"],
  ] as const) {
    test(`${label}は ${expected} で、何も送信しない`, async () => {
      const { session, port } = await openSession();
      const before = port.sent.length;
      const call = session.withSecretField as (...values: unknown[]) => Promise<unknown>;
      await assert.rejects(call.apply(session, [...args]), { name: expected });
      assert.equal(port.sent.length, before);
    });
  }
});

describe("VaultSession の追加と更新", () => {
  test("識別子を省略すると追加になり、現在時刻と符号化したフィールドを送る", async () => {
    mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_999 });
    const { session, port } = await openSession();
    const title = Uint8Array.of(0x61);
    const password = Uint8Array.of(0x70, 0x77);

    const result = session.upsertEntry({ password, title });
    assert.deepEqual([...title, ...password], [0, 0, 0]);
    await settle();
    const sent = sentOf(port, "upsertEntry");
    assert.deepEqual(bufferOf(sent["entryId"]), []);
    assert.deepEqual(bufferOf(sent["secret"]), [1, 1, 0x61, 3, 2, 0x70, 0x77]);
    assert.equal(sent["now"], 1_700_000_000n);
    port.reply("upsertEntry", 0, ENTRY_ID.slice().buffer);

    assert.equal(await result, ENTRY_HEX);
  });

  test("識別子と現在時刻を指定すると、その値を送る", async () => {
    const { session, port } = await openSession();
    const result = session.upsertEntry(
      { notes: new Uint8Array(0) },
      { entryId: ENTRY_HEX, now: 5n },
    );
    await settle();
    const sent = sentOf(port, "upsertEntry");
    assert.deepEqual(bufferOf(sent["entryId"]), [...ENTRY_ID]);
    assert.deepEqual(bufferOf(sent["secret"]), [6, 0]);
    assert.equal(sent["now"], 5n);
    port.reply("upsertEntry", 0, ENTRY_ID.slice().buffer);

    assert.equal(await result, ENTRY_HEX);
  });

  for (const [status, code] of [
    [2, "invalidParameter"],
    [5, "invalidState"],
    [7, "systemError"],
  ] as const) {
    test(`追加と更新の状態コード ${status} は ${code} になる`, async () => {
      const { session, port } = await openSession();
      const result = session.upsertEntry({ title: Uint8Array.of(1) });
      await settle();
      port.reply("upsertEntry", status);
      await assert.rejects(result, rejectsVault(code));
    });
  }

  for (const [label, output] of [
    ["識別子の欠落", undefined],
    ["15 バイトの識別子", new ArrayBuffer(15)],
  ] as const) {
    test(`成功の応答の${label}は internalError になる`, async () => {
      const { session, port } = await openSession();
      const result = session.upsertEntry({ title: Uint8Array.of(1) });
      await settle();
      port.reply("upsertEntry", 0, output);
      await assert.rejects(result, rejectsVault("internalError"));
    });
  }

  for (const [label, call, expected] of [
    ["文字列の値", (s: VaultSession) => s.upsertEntry({ title: "x" } as never), "TypeError"],
    [
      "未知のフィールド",
      (s: VaultSession) => s.upsertEntry({ extra: Uint8Array.of(1) } as never),
      "TypeError",
    ],
    ["null のフィールド", (s: VaultSession) => s.upsertEntry(null as never), "TypeError"],
    ["null の指定", (s: VaultSession) => s.upsertEntry({}, null as never), "TypeError"],
    ["文字列の指定", (s: VaultSession) => s.upsertEntry({}, "id" as never), "TypeError"],
    ["誤った識別子", (s: VaultSession) => s.upsertEntry({}, { entryId: "abc" }), "TypeError"],
    ["負の現在時刻", (s: VaultSession) => s.upsertEntry({}, { now: -1n }), "RangeError"],
    ["数値の現在時刻", (s: VaultSession) => s.upsertEntry({}, { now: 1 as never }), "RangeError"],
    [
      "u64 を超える現在時刻",
      (s: VaultSession) => s.upsertEntry({}, { now: 2n ** 64n }),
      "RangeError",
    ],
  ] as const) {
    test(`${label}は ${expected} で、何も送信しない`, async () => {
      const { session, port } = await openSession();
      const before = port.sent.length;
      await assert.rejects(call(session), { name: expected });
      assert.equal(port.sent.length, before);
    });
  }

  for (const [label, options, message] of [
    ["誤った識別子", { entryId: "abc" }, "エントリの識別子の書式が不正です。"],
    ["範囲外の現在時刻", { now: -1n }, "64 ビット符号なし整数の指定が範囲外です。"],
    ["オブジェクトでない指定", 1, "指定がオブジェクトではありません。"],
  ] as const) {
    test(`${label}で拒否した追加も、フィールドの値と符号化した複製を消去する`, async (context) => {
      const { session } = await openSession();
      const fills = context.mock.method(Uint8Array.prototype, "fill");
      const password = Uint8Array.of(1, 2, 3);

      await assert.rejects(session.upsertEntry({ password }, options as never), { message });

      assert.deepEqual([...password], [0, 0, 0]);
      // 符号化した複製は `3 | 3 | 1 2 3` の 5 バイトである。
      const encoded = fills.mock.calls
        .map((call) => call.this as Uint8Array)
        .filter((view) => view.length === 5);
      assert.equal(encoded.length, 1, "符号化した複製の消去の確認に失敗。");
      assert.deepEqual([...(encoded[0] ?? [])], [0, 0, 0, 0, 0]);
    });
  }

  test("施錠の後の追加は closed で、フィールドの値を消去する", async () => {
    const { session, port } = await openSession();
    const locked = session.lock();
    port.reply("shutdown", 0);
    await locked;
    const password = Uint8Array.of(1, 2);

    await assert.rejects(session.upsertEntry({ password }), rejectsWorker("closed"));
    assert.deepEqual([...password], [0, 0]);
  });
});

describe("VaultSession の削除", () => {
  test("識別子を送り、成功で解決する", async () => {
    const { session, port } = await openSession();
    const result = session.deleteEntry(ENTRY_HEX);
    await settle();
    assert.deepEqual(bufferOf(sentOf(port, "deleteEntry")["entryId"]), [...ENTRY_ID]);
    port.reply("deleteEntry", 0);
    assert.equal(await result, undefined);
  });

  for (const [status, code] of [
    [2, "invalidParameter"],
    [5, "invalidState"],
  ] as const) {
    test(`削除の状態コード ${status} は ${code} になる`, async () => {
      const { session, port } = await openSession();
      const result = session.deleteEntry(ENTRY_HEX);
      await settle();
      port.reply("deleteEntry", status);
      await assert.rejects(result, rejectsVault(code));
    });
  }

  test("誤った識別子は TypeError で、何も送信しない", async () => {
    const { session, port } = await openSession();
    const before = port.sent.length;
    await assert.rejects(session.deleteEntry(`${ENTRY_HEX}0`), { name: "TypeError" });
    assert.equal(port.sent.length, before);
  });
});

describe("VaultSession の保存", () => {
  test("世代を送り、Vault と進めた後の情報を返して、セッションの情報を更新する", async () => {
    const { session, port } = await openSession(vaultBytes(7n));
    const result = session.seal(7n);
    await settle();
    assert.equal(sentOf(port, "seal")["expectedEpoch"], 7n);
    port.reply("seal", 0, vaultBytes(8n).buffer);

    assert.deepEqual(await result, {
      vault: vaultBytes(8n),
      metadata: { version: 1, suiteId: 2, epoch: 8n },
    });
    assert.deepEqual(session.metadata, { version: 1, suiteId: 2, epoch: 8n });
  });

  for (const [status, code] of [
    [6, "rollbackDetected"],
    [5, "invalidState"],
    [3, "executionFailed"],
    [7, "systemError"],
  ] as const) {
    test(`保存の状態コード ${status} は ${code} で、セッションの情報を変えない`, async () => {
      const { session, port } = await openSession(vaultBytes(7n));
      const result = session.seal(6n);
      await settle();
      port.reply("seal", status);

      await assert.rejects(result, rejectsVault(code));
      assert.equal(session.metadata.epoch, 7n);
    });
  }

  for (const [label, output] of [
    ["Vault の欠落", undefined],
    ["ヘッダーの無い Vault", Uint8Array.of(1, 2).buffer],
  ] as const) {
    test(`成功の応答の${label}は internalError で、セッションの情報を変えない`, async () => {
      const { session, port } = await openSession(vaultBytes(7n));
      const result = session.seal(7n);
      await settle();
      port.reply("seal", 0, output);

      await assert.rejects(result, rejectsVault("internalError"));
      assert.equal(session.metadata.epoch, 7n);
    });
  }

  for (const value of [-1n, 2n ** 64n, 7]) {
    test(`世代 ${String(value)} は RangeError で、何も送信しない`, async () => {
      const { session, port } = await openSession();
      const before = port.sent.length;
      await assert.rejects(session.seal(value as bigint), { name: "RangeError" });
      assert.equal(port.sent.length, before);
    });
  }
});

describe("VaultSession の施錠", () => {
  test("lock は停止を要求し、応答の後に Worker を停止する", async () => {
    const { session, port } = await openSession();
    const locked = observe(session.lock());
    await settle();
    assert.equal(port.sent.at(-1)?.op, "shutdown");
    assert.equal(port.terminations, 0);

    port.reply("shutdown", 0);
    await settle();

    assert.equal(locked.outcome, "resolved");
    assert.equal(port.terminations, 1);
  });

  for (const method of ["close", "asyncDispose"] as const) {
    test(`${method} は lock と同じ施錠で、停止の要求を 1 回だけ送る`, async () => {
      const { session, port } = await openSession();
      const call =
        method === "close" ? () => session.close() : () => session[Symbol.asyncDispose]();

      const first = call();
      const second = session.lock();
      const third = call();
      port.reply("shutdown", 0);

      await Promise.all([first, second, third]);
      assert.equal(port.sent.filter((message) => message.op === "shutdown").length, 1);
      assert.equal(port.terminations, 1);
    });
  }

  test("確認できない施錠は lockNotConfirmed で、別名も同じ結果になる", async () => {
    const { session, port } = await openSession();
    port.fail();

    await assert.rejects(session.lock(), rejectsWorker("lockNotConfirmed"));
    await assert.rejects(session.close(), rejectsWorker("lockNotConfirmed"));
    await assert.rejects(session[Symbol.asyncDispose](), rejectsWorker("lockNotConfirmed"));
  });

  test("await using のスコープを抜けると施錠する", async () => {
    const { session, port } = await openSession();
    const scope = (async () => {
      await using scoped = session;
      void scoped;
    })();
    await settle();
    assert.equal(port.sent.at(-1)?.op, "shutdown");
    port.reply("shutdown", 0);

    await scope;
    assert.equal(port.terminations, 1);
  });

  test("Symbol.asyncDispose はプロトタイプの関数で、名前の undefined を定義しない", () => {
    assert.equal(typeof VaultSession.prototype[Symbol.asyncDispose], "function");
    assert.ok(!Object.hasOwn(VaultSession.prototype, "undefined"));
  });

  test("施錠の後の操作は closed になる", async () => {
    const { session, port } = await openSession();
    const locked = session.lock();
    port.reply("shutdown", 0);
    await locked;

    await assert.rejects(session.listEntries(), rejectsWorker("closed"));
    await assert.rejects(session.unlockWithPassword(Uint8Array.of(1)), rejectsWorker("closed"));
    await assert.rejects(session.seal(1n), rejectsWorker("closed"));
  });

  test("故障の後の操作は crashed になる", async () => {
    const { session, port } = await openSession();
    port.fail();
    await assert.rejects(session.deleteEntry(ENTRY_HEX), rejectsWorker("crashed"));
  });
});
