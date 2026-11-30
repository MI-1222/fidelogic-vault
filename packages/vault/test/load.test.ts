/**
 * Wasm の読み込みのテスト。
 *
 * 実際の `fetch` と SRI の検証はローカルの HTTP サーバーで、応答の種類は `fetch` の差し替えで確かめる。
 * 事前に `scripts/ci/check_wasm_size.sh` で本番ビルドのバイナリを生成する。
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, afterEach, before, describe, test, type TestContext } from "node:test";
import { SessionWorker } from "../src/session-worker.ts";
import {
  loadVaultModule,
  VaultLoadError,
  type VaultLoadErrorCode,
  type VaultModuleSource,
} from "../src/load.ts";
import {
  buildModule,
  type ModuleShape,
  SESSION_EXPORTS,
  SESSION_IMPORTS,
} from "./support/module-builder.ts";
import { createThreadPort } from "./support/thread-port.ts";
import { WASM_URL } from "./support/wasm.ts";

const LITE_URL = new URL("../../../target/wasm-size/fidelogic_lite_prod_opt.wasm", import.meta.url);

function readBinary(url: URL): Uint8Array<ArrayBuffer> {
  if (!existsSync(url)) {
    throw new Error(
      "本番ビルドの Wasm が無いため、読み込みに失敗しました。scripts/ci/check_wasm_size.sh を先に実行してください。",
    );
  }
  return new Uint8Array(readFileSync(url));
}

const VAULT_BYTES = readBinary(WASM_URL);
const LITE_BYTES = readBinary(LITE_URL);
const GARBAGE_BYTES = new TextEncoder().encode("<!doctype html><title>not wasm</title>");

type Algorithm = "sha256" | "sha384" | "sha512";

function sri(bytes: Uint8Array, algorithm: Algorithm = "sha384"): string {
  return `${algorithm}-${createHash(algorithm).update(bytes).digest("base64")}`;
}

const VAULT_SHA384 = sri(VAULT_BYTES);
/** 本番のバイナリと一致しない、書式の正しいハッシュ。 */
const OTHER_SHA384 = sri(GARBAGE_BYTES);

const MESSAGES: Record<VaultLoadErrorCode, string> = {
  fetchFailed: "Wasm の取得に失敗しました。",
  invalidModule: "Wasm のモジュールが不正なため、読み込みに失敗しました。",
};

/** `integrity` の違反の `TypeError` のメッセージ。 */
const INTEGRITY_MESSAGES = {
  required: "integrity の指定が必要です。",
  invalid: "integrity の書式が不正です。",
};

/** 固定の種類とメッセージの {@link VaultLoadError} で拒否されることを確かめる。 */
async function assertLoadError(promise: Promise<unknown>, code: VaultLoadErrorCode): Promise<void> {
  await assert.rejects(promise, (error: unknown) => {
    assert.ok(error instanceof VaultLoadError, "VaultLoadError で拒否する必要がある");
    assert.equal(error.code, code);
    assert.equal(error.name, "VaultLoadError");
    assert.equal(error.message, MESSAGES[code]);
    assert.equal(error.cause, undefined, "原因の例外を含めない");
    return true;
  });
}

/** モジュールのエクスポートの名前の一覧。 */
function exportNames(module: WebAssembly.Module): string[] {
  return WebAssembly.Module.exports(module).map((item) => item.name);
}

interface FetchCall {
  readonly input: unknown;
  readonly init: unknown;
}

const originalFetch = globalThis.fetch;

/** `fetch` を差し替え、呼び出しを記録する。`respond` の戻り値か例外を、そのまま `fetch` の結果にする。 */
function stubFetch(respond: () => Response | Promise<Response>): FetchCall[] {
  const calls: FetchCall[] = [];
  globalThis.fetch = ((input: unknown, init: unknown) => {
    calls.push({ input, init });
    return respond();
  }) as typeof fetch;
  return calls;
}

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function wasmResponse(
  body: BodyInit | null,
  contentType: string | null = "application/wasm",
  status = 200,
): Response {
  const headers = new Headers();
  if (contentType !== null) {
    headers.set("content-type", contentType);
  }
  return new Response(body, { status, headers });
}

/** 読み出すと失敗する本文。 */
function failingBody(): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      controller.error(new Error("本文の秘密の文言"));
    },
  });
}

/** `compileStreaming` と `compile` の呼び出しを記録する。 */
function spyCompilers(context: TestContext) {
  return {
    streaming: context.mock.method(WebAssembly, "compileStreaming"),
    buffered: context.mock.method(WebAssembly, "compile"),
  };
}

interface Route {
  readonly status: number;
  readonly contentType: string | null;
  readonly body: Uint8Array;
}

const ROUTES: Record<string, Route> = {
  "/vault.wasm": { status: 200, contentType: "application/wasm", body: VAULT_BYTES },
  "/octet/vault.wasm": { status: 200, contentType: "application/octet-stream", body: VAULT_BYTES },
  "/missing.wasm": { status: 404, contentType: "application/wasm", body: VAULT_BYTES },
  "/octet/missing.wasm": {
    status: 404,
    contentType: "application/octet-stream",
    body: VAULT_BYTES,
  },
  "/garbage.wasm": { status: 200, contentType: "application/wasm", body: GARBAGE_BYTES },
  "/lite.wasm": { status: 200, contentType: "application/wasm", body: LITE_BYTES },
};

let server: Server;
let origin: string;

before(async () => {
  server = createServer((request, response) => {
    const route = ROUTES[request.url ?? ""];
    if (route === undefined) {
      response.writeHead(500);
      response.end();
      return;
    }
    response.writeHead(
      route.status,
      route.contentType === null ? {} : { "content-type": route.contentType },
    );
    response.end(route.body);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe("URL からの読み込み (実際の fetch)", () => {
  for (const path of ["/vault.wasm", "/octet/vault.wasm"]) {
    test(`${path}: ハッシュが一致する本番のバイナリの読み込みに成功`, async () => {
      const module = await loadVaultModule({ url: `${origin}${path}`, integrity: VAULT_SHA384 });

      assert.ok(module instanceof WebAssembly.Module);
      assert.ok(exportNames(module).includes("fidelogic_wasm_vault_seal"));
    });

    test(`${path}: ハッシュの不一致で取得に失敗`, async () => {
      await assertLoadError(
        loadVaultModule({ url: `${origin}${path}`, integrity: OTHER_SHA384 }),
        "fetchFailed",
      );
    });
  }

  for (const path of ["/vault.wasm", "/octet/vault.wasm"]) {
    test(`${path}: 読み込んだモジュールを Worker へ渡し、Vault の作成に成功`, async () => {
      const module = await loadVaultModule({ url: `${origin}${path}`, integrity: VAULT_SHA384 });

      const created = await SessionWorker.createVault(
        { module, createWorker: () => createThreadPort() },
        new TextEncoder().encode("correct horse battery staple"),
      );

      assert.equal(created.status, 0);
      assert.ok(created.vault && created.recoveryCode);
    });
  }

  for (const algorithm of ["sha256", "sha512"] as const) {
    test(`${algorithm} のハッシュでの読み込みに成功`, async () => {
      const module = await loadVaultModule({
        url: `${origin}/vault.wasm`,
        integrity: sri(VAULT_BYTES, algorithm),
      });

      assert.ok(module instanceof WebAssembly.Module);
    });
  }

  test("URL オブジェクトでの読み込みに成功", async () => {
    const module = await loadVaultModule({
      url: new URL("/vault.wasm", origin),
      integrity: VAULT_SHA384,
    });

    assert.ok(module instanceof WebAssembly.Module);
  });

  for (const path of ["/missing.wasm", "/octet/missing.wasm"]) {
    test(`${path}: 成功以外の HTTP の状態で取得に失敗`, async () => {
      // 本文は本番のバイナリで、ハッシュも一致する。状態だけで拒否することを確かめる。
      await assertLoadError(
        loadVaultModule({ url: `${origin}${path}`, integrity: VAULT_SHA384 }),
        "fetchFailed",
      );
    });
  }

  test("Wasm でない本文は、モジュールの不正で失敗", async () => {
    await assertLoadError(
      loadVaultModule({ url: `${origin}/garbage.wasm`, integrity: sri(GARBAGE_BYTES) }),
      "invalidModule",
    );
  });

  test("profile-lite のバイナリは、モジュールの不正で失敗", async () => {
    await assertLoadError(
      loadVaultModule({ url: `${origin}/lite.wasm`, integrity: sri(LITE_BYTES) }),
      "invalidModule",
    );
  });

  test("接続できない URL で取得に失敗", async () => {
    // 閉じたサーバーのポートへ接続する。
    const closed = createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const port = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));

    await assertLoadError(
      loadVaultModule({ url: `http://127.0.0.1:${port}/vault.wasm`, integrity: VAULT_SHA384 }),
      "fetchFailed",
    );
  });
});

describe("fetch への引数", () => {
  test("URL を省略した場合は、モジュールと同じディレクトリの vault.wasm の取得に成功", async () => {
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

    await loadVaultModule({ integrity: VAULT_SHA384 });

    assert.equal(calls.length, 1);
    assert.equal(String(calls[0]?.input), new URL("../src/vault.wasm", import.meta.url).href);
  });

  test("URL を undefined にした場合も、既定の URL の取得に成功", async () => {
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

    await loadVaultModule({ url: undefined, integrity: VAULT_SHA384 });

    assert.equal(String(calls[0]?.input), new URL("../src/vault.wasm", import.meta.url).href);
  });

  test("module が undefined の場合は、URL からの読み込みに成功", async () => {
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));
    const source = { module: undefined, integrity: VAULT_SHA384 } as unknown as VaultModuleSource;

    const module = await loadVaultModule(source);

    assert.ok(module instanceof WebAssembly.Module);
    assert.equal(calls.length, 1);
  });

  test("文字列と URL オブジェクトは、そのまま fetch に渡す", async () => {
    for (const url of ["relative/vault.wasm", new URL("https://example.invalid/a/vault.wasm")]) {
      const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

      await loadVaultModule({ url, integrity: VAULT_SHA384 });

      assert.equal(calls.length, 1);
      assert.equal(calls[0]?.input, url);
    }
  });

  test("integrity だけを、指定のまま fetch に渡す", async () => {
    const integrity = ` ${sri(VAULT_BYTES, "sha256")}\t${VAULT_SHA384}\n`;
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

    await loadVaultModule({ url: "vault.wasm", integrity });

    assert.deepEqual(calls[0]?.init, { integrity });
  });
});

describe("integrity の書式", () => {
  const sha256 = sri(VAULT_BYTES, "sha256");
  const sha512 = sri(VAULT_BYTES, "sha512");
  const base64Of384 = VAULT_SHA384.slice("sha384-".length);

  const valid: Array<[string, string]> = [
    ["sha256", sha256],
    ["sha384", VAULT_SHA384],
    ["sha512", sha512],
    ["前後の空白", ` \t${VAULT_SHA384}\r\n\f`],
    ["複数の組", `${sha256} ${VAULT_SHA384}\t${sha512}`],
  ];

  for (const [name, integrity] of valid) {
    test(`${name}: 受け付けて取得に成功`, async () => {
      const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

      const module = await loadVaultModule({ url: "vault.wasm", integrity });

      assert.ok(module instanceof WebAssembly.Module);
      assert.equal(calls.length, 1);
    });
  }

  const invalid: Array<[string, unknown]> = [
    ["省略", undefined],
    ["null", null],
    ["数値", 384],
    ["split を持つオブジェクト", { split: () => [VAULT_SHA384], toString: () => "garbage" }],
    ["String オブジェクト", new String(VAULT_SHA384)],
    ["空文字列", ""],
    ["空白だけ", " \t\n"],
    ["接頭辞の無い base64", base64Of384],
    ["解釈できない文字列", "garbage"],
    ["sha1", `sha1-${createHash("sha1").update(VAULT_BYTES).digest("base64")}`],
    ["md5", `md5-${createHash("md5").update(VAULT_BYTES).digest("base64")}`],
    ["アルゴリズムの大文字", `SHA384-${base64Of384}`],
    ["ダイジェストが空", "sha384-"],
    ["区切りの無いダイジェスト", `sha384${base64Of384}`],
    ["sha384 の 1 文字の不足", `sha384-${base64Of384.slice(1)}`],
    ["sha384 の 1 文字の超過", `sha384-${base64Of384}A`],
    ["sha384 のパディングの付加", `sha384-${base64Of384}=`],
    ["sha256 のパディングの欠落", sha256.slice(0, -1)],
    ["sha256 のパディングの過剰", `${sha256}=`],
    ["sha512 のパディングの欠落", sha512.slice(0, -2)],
    ["sha512 のパディングの不足", sha512.slice(0, -1)],
    ["sha512 のパディングの過剰", `${sha512}=`],
    ["未知のアルゴリズムと sha384 の長さ", `sha999-${base64Of384}`],
    ["sha3-384", `sha3-384-${base64Of384}`],
    ["パディングが途中にある", `sha384-${base64Of384.slice(0, 32)}=${base64Of384.slice(33)}`],
    ["base64url の文字 (-)", `sha384-${"-".repeat(64)}`],
    ["base64url の文字 (_)", `sha384-${"_".repeat(64)}`],
    ["base64 でない文字", `sha384-${"!".repeat(64)}`],
    ["sha256 の長さの sha384", `sha384-${sha256.slice("sha256-".length)}`],
    ["オプションの付加", `${VAULT_SHA384}?ct=application/wasm`],
    ["有効な組と不正な組", `${VAULT_SHA384} garbage`],
    ["カンマでの区切り", `${sha256},${VAULT_SHA384}`],
    ["ASCII でない空白での区切り", `${sha256} ${VAULT_SHA384}`],
  ];

  for (const [name, integrity] of invalid) {
    test(`${name}: fetch の前に TypeError で拒否`, async () => {
      const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

      const source = (integrity === undefined
        ? { url: "vault.wasm" }
        : { url: "vault.wasm", integrity }) as unknown as VaultModuleSource;

      await assert.rejects(loadVaultModule(source), (error: unknown) => {
        assert.ok(error instanceof TypeError, "TypeError で拒否する必要がある");
        assert.ok(!(error instanceof VaultLoadError));
        assert.equal(
          error.message,
          typeof integrity === "string" ? INTEGRITY_MESSAGES.invalid : INTEGRITY_MESSAGES.required,
        );
        return true;
      });
      assert.equal(calls.length, 0, "fetch を呼ばない");
    });
  }

  test("integrity も module も無い指定は、fetch の前に TypeError で拒否", async () => {
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

    await assert.rejects(loadVaultModule({} as unknown as VaultModuleSource), {
      name: "TypeError",
      message: INTEGRITY_MESSAGES.required,
    });
    assert.equal(calls.length, 0);
  });
});

describe("応答の種類とコンパイルの経路", () => {
  test("application/wasm は compileStreaming での読み込みに成功", async (context) => {
    const spies = spyCompilers(context);
    const response = wasmResponse(VAULT_BYTES);
    stubFetch(() => response);

    const module = await loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 });

    assert.ok(module instanceof WebAssembly.Module);
    assert.equal(spies.streaming.mock.callCount(), 1);
    assert.equal(spies.streaming.mock.calls[0]?.arguments[0], response);
    assert.equal(spies.buffered.mock.callCount(), 0);
  });

  const fallbackTypes: Array<[string, string | null]> = [
    ["application/octet-stream", "application/octet-stream"],
    ["Content-Type の無い応答", null],
    ["大文字の Application/WASM", "Application/WASM"],
    ["パラメータ付きの application/wasm", "application/wasm; charset=binary"],
    ["text/html", "text/html"],
  ];

  for (const [name, contentType] of fallbackTypes) {
    test(`${name}: arrayBuffer と compile での読み込みに成功`, async (context) => {
      const spies = spyCompilers(context);
      stubFetch(() => wasmResponse(VAULT_BYTES, contentType));

      const module = await loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 });

      assert.ok(module instanceof WebAssembly.Module);
      assert.equal(spies.streaming.mock.callCount(), 0);
      assert.equal(spies.buffered.mock.callCount(), 1);
      const [bytes] = spies.buffered.mock.calls[0]?.arguments ?? [];
      assert.deepEqual(new Uint8Array(bytes as ArrayBuffer), VAULT_BYTES);
    });
  }

  test("前後に空白のある application/wasm は、compileStreaming での読み込みに成功", async (context) => {
    const spies = spyCompilers(context);
    // Headers は値の前後の空白を取り除く。
    stubFetch(() => wasmResponse(VAULT_BYTES, " application/wasm\t"));

    await loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 });

    assert.equal(spies.streaming.mock.callCount(), 1);
    assert.equal(spies.buffered.mock.callCount(), 0);
  });

  test("compileStreaming の無い環境では、compile での読み込みに成功", async (context) => {
    const descriptor = Object.getOwnPropertyDescriptor(WebAssembly, "compileStreaming");
    assert.ok(descriptor !== undefined);
    delete (WebAssembly as { compileStreaming?: unknown }).compileStreaming;
    try {
      const buffered = context.mock.method(WebAssembly, "compile");
      stubFetch(() => wasmResponse(VAULT_BYTES));

      const module = await loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 });

      assert.ok(module instanceof WebAssembly.Module);
      assert.equal(buffered.mock.callCount(), 1);
    } finally {
      Object.defineProperty(WebAssembly, "compileStreaming", descriptor);
    }
  });

  for (const contentType of ["application/wasm", "application/octet-stream"]) {
    test(`${contentType}: 本文の読み出しの失敗で取得に失敗`, async () => {
      stubFetch(() => wasmResponse(failingBody(), contentType));

      await assertLoadError(
        loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
        "fetchFailed",
      );
    });

    test(`${contentType}: Wasm でない本文は、モジュールの不正で失敗`, async () => {
      stubFetch(() => wasmResponse(GARBAGE_BYTES, contentType));

      await assertLoadError(
        loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
        "invalidModule",
      );
    });

    test(`${contentType}: 空の本文は、モジュールの不正で失敗`, async () => {
      stubFetch(() => wasmResponse(new Uint8Array(0), contentType));

      await assertLoadError(
        loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
        "invalidModule",
      );
    });
  }

  const statuses: Array<[string, () => Response]> = [
    ["404", () => wasmResponse(VAULT_BYTES, "application/wasm", 404)],
    ["500 (Content-Type 無し)", () => wasmResponse(VAULT_BYTES, null, 500)],
    ["成功の範囲の外の 300", () => wasmResponse(VAULT_BYTES, "application/wasm", 300)],
    ["ネットワークの失敗 (Response.error)", () => Response.error()],
  ];

  for (const [name, respond] of statuses) {
    test(`${name}: 成功以外の応答で、コンパイルせずに取得に失敗`, async (context) => {
      const spies = spyCompilers(context);
      stubFetch(respond);

      await assertLoadError(
        loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
        "fetchFailed",
      );
      assert.equal(spies.streaming.mock.callCount(), 0);
      assert.equal(spies.buffered.mock.callCount(), 0);
    });
  }

  test("成功の範囲の端の 299 は、読み込みに成功", async () => {
    stubFetch(() => wasmResponse(VAULT_BYTES, "application/octet-stream", 299));

    const module = await loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 });

    assert.ok(module instanceof WebAssembly.Module);
  });

  test("fetch の拒否は、原因を含めずに取得の失敗", async () => {
    stubFetch(() => Promise.reject(new TypeError("取得の秘密の文言")));

    await assertLoadError(
      loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
      "fetchFailed",
    );
  });

  test("fetch の同期的な例外は、取得の失敗", async () => {
    stubFetch(() => {
      throw new TypeError("同期の秘密の文言");
    });

    await assertLoadError(
      loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
      "fetchFailed",
    );
  });

  test("compileStreaming の CompileError 以外の拒否は、取得の失敗", async (context) => {
    context.mock.method(WebAssembly, "compileStreaming", () =>
      Promise.reject(new TypeError("ストリームの秘密の文言")),
    );
    stubFetch(() => wasmResponse(VAULT_BYTES));

    await assertLoadError(
      loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
      "fetchFailed",
    );
  });

  test("compile の CompileError 以外の拒否は、取得の失敗", async (context) => {
    context.mock.method(WebAssembly, "compile", () =>
      Promise.reject(new RangeError("コンパイルの秘密の文言")),
    );
    stubFetch(() => wasmResponse(VAULT_BYTES, "application/octet-stream"));

    await assertLoadError(
      loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
      "fetchFailed",
    );
  });
});

describe("モジュールの形の検査", () => {
  async function compileShape(shape: ModuleShape): Promise<WebAssembly.Module> {
    return WebAssembly.compile(buildModule(shape));
  }

  test("本番のバイナリのモジュールを注入した場合は、同じモジュールを返す", async () => {
    const module = await WebAssembly.compile(VAULT_BYTES);
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

    assert.equal(await loadVaultModule({ module }), module);
    assert.equal(calls.length, 0, "fetch を呼ばない");
  });

  test("必要なインポートとエクスポートだけを持つモジュールの読み込みに成功", async () => {
    const module = await compileShape({ imports: SESSION_IMPORTS, exports: SESSION_EXPORTS });

    assert.equal(await loadVaultModule({ module }), module);
  });

  test("エクスポートの順序によらず、読み込みに成功", async () => {
    const module = await compileShape({
      imports: SESSION_IMPORTS,
      exports: [...SESSION_EXPORTS].reverse(),
    });

    assert.equal(await loadVaultModule({ module }), module);
  });

  test("余分なエクスポートがあっても、読み込みに成功", async () => {
    const module = await compileShape({
      imports: SESSION_IMPORTS,
      exports: [
        ...SESSION_EXPORTS,
        { name: "fidelogic_wasm_status", kind: "function" },
        { name: "extra_memory", kind: "memory" },
      ],
    });

    assert.equal(await loadVaultModule({ module }), module);
  });

  test("取得したモジュールも、形が合わなければモジュールの不正で失敗", async () => {
    const bytes = buildModule({ imports: [], exports: SESSION_EXPORTS });
    stubFetch(() => wasmResponse(bytes));

    await assertLoadError(
      loadVaultModule({ url: "vault.wasm", integrity: VAULT_SHA384 }),
      "invalidModule",
    );
  });

  for (const removed of SESSION_EXPORTS) {
    test(`エクスポート ${removed.name} が無いモジュールは、モジュールの不正で失敗`, async () => {
      const module = await compileShape({
        imports: SESSION_IMPORTS,
        exports: SESSION_EXPORTS.filter((item) => item !== removed),
      });

      await assertLoadError(loadVaultModule({ module }), "invalidModule");
    });

    test(`エクスポート ${removed.name} の種類が違うモジュールは、モジュールの不正で失敗`, async () => {
      const module = await compileShape({
        imports: SESSION_IMPORTS,
        exports: SESSION_EXPORTS.map((item) =>
          item === removed
            ? { name: item.name, kind: item.kind === "memory" ? "function" : "memory" }
            : item,
        ),
      });

      await assertLoadError(loadVaultModule({ module }), "invalidModule");
    });
  }

  const wrongImports: Array<[string, ModuleShape["imports"]]> = [
    ["インポートが無い", []],
    [
      "余分なインポートがある",
      [...SESSION_IMPORTS, { module: "env", name: "extra", kind: "function" }],
    ],
    ["同じインポートが 2 つある", [...SESSION_IMPORTS, ...SESSION_IMPORTS]],
    [
      "インポートのモジュール名が違う",
      [{ module: "env2", name: "fidelogic_host_random", kind: "function" }],
    ],
    [
      "インポートの名前が違う",
      [{ module: "env", name: "fidelogic_host_random2", kind: "function" }],
    ],
    ["インポートの種類が違う", [{ module: "env", name: "fidelogic_host_random", kind: "memory" }]],
  ];

  for (const [name, imports] of wrongImports) {
    test(`${name}モジュールは、モジュールの不正で失敗`, async () => {
      const module = await compileShape({ imports, exports: SESSION_EXPORTS });

      await assertLoadError(loadVaultModule({ module }), "invalidModule");
    });
  }

  const notModules: Array<[string, unknown]> = [
    ["null", null],
    ["空のオブジェクト", {}],
    ["Wasm のバイト列", VAULT_BYTES.slice().buffer],
    [
      "インスタンス",
      new WebAssembly.Instance(new WebAssembly.Module(buildModule({ imports: [], exports: [] }))),
    ],
  ];

  for (const [name, value] of notModules) {
    test(`${name}を注入した場合は、モジュールの不正で失敗`, async () => {
      const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

      await assertLoadError(
        loadVaultModule({ module: value } as unknown as VaultModuleSource),
        "invalidModule",
      );
      assert.equal(calls.length, 0, "fetch を呼ばない");
    });
  }

  test("module と integrity の両方がある場合は、module を使い integrity を検査しない", async () => {
    const module = await WebAssembly.compile(VAULT_BYTES);
    const calls = stubFetch(() => wasmResponse(VAULT_BYTES));
    const source = {
      module,
      url: "vault.wasm",
      integrity: "garbage",
    } as unknown as VaultModuleSource;

    assert.equal(await loadVaultModule(source), module);
    assert.equal(calls.length, 0);
  });
});

describe("読み込みの指定の型", () => {
  for (const [label, value] of [
    ["null", null],
    ["undefined", undefined],
    ["数値", 1],
    ["URL の文字列", "https://example.com/vault.wasm"],
    ["真偽値", true],
  ] as const) {
    test(`${label}の指定は、取得せずに固定のメッセージの TypeError になる`, async () => {
      const calls = stubFetch(() => wasmResponse(VAULT_BYTES));

      await assert.rejects(loadVaultModule(value as never), {
        name: "TypeError",
        message: "指定がオブジェクトではありません。",
      });
      assert.equal(calls.length, 0);
    });
  }
});
