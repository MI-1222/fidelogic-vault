/**
 * `profile-vault` の Wasm (`vault.wasm`) を、Worker へ渡すコンパイル済みのモジュールとして読み込む。
 *
 * メインスレッドではインスタンス化しない。インスタンス化は各 Worker が行い、
 * 乱数のインポートも Worker ごとに付ける。
 *
 * URL から読み込む場合は、SRI (Subresource Integrity) のハッシュを必須とする。
 * 書式を解釈できない `integrity` を `fetch` は検証せずに受け入れるため、
 * `fetch` の前に書式を検査する。
 *
 * @example
 * ```ts
 * const module = await loadVaultModule({ integrity: "sha384-..." });
 * const session = await SessionWorker.start({ module });
 * ```
 */
import { assertObject } from "./arguments.ts";
import type { SessionExports } from "./serve.ts";

/**
 * 読み込みの指定。
 *
 * - `module`: コンパイル済みのモジュールを使う。取得とコンパイルを行わない。
 * - `url`: 取得する URL。省略した場合は、このモジュールと同じディレクトリの `vault.wasm`。
 *   文字列は `fetch` にそのまま渡す。
 * - `integrity`: SRI のハッシュ。`sha256-`、`sha384-`、`sha512-` のいずれかと、
 *   ダイジェストの長さに合う base64 (パディングを含む) の組を、ASCII の空白で区切って 1 つ以上並べる。
 */
export type VaultModuleSource =
  | { readonly module: WebAssembly.Module }
  | { readonly url?: string | URL; readonly integrity: string };

/**
 * {@link loadVaultModule} の失敗の種類。
 *
 * - `fetchFailed`: 取得に失敗した。通信の失敗、ハッシュの不一致、成功以外の HTTP の状態、本文の読み出しの失敗を含む。
 * - `invalidModule`: Wasm としてコンパイルできないか、`profile-vault` のインポートとエクスポートを持たない。
 *   ページの CSP の `script-src` に `'wasm-unsafe-eval'` が無く、ブラウザがコンパイルを拒否した場合も、このコードになる。
 *   ブラウザは拒否を `WebAssembly.CompileError` として送出するため、不正なモジュールと区別できない。
 *   原因が CSP かは、ブラウザの開発者ツールのコンソールに出る CSP の違反の報告で確かめる。
 */
export type VaultLoadErrorCode = "fetchFailed" | "invalidModule";

const ERROR_MESSAGES: Record<VaultLoadErrorCode, string> = {
  fetchFailed: "Wasm の取得に失敗しました。",
  invalidModule: "Wasm のモジュールが不正なため、読み込みに失敗しました。",
};

/** Wasm の読み込みの失敗。メッセージは種類ごとに固定で、原因の例外や可変の値を含まない。 */
export class VaultLoadError extends Error {
  readonly code: VaultLoadErrorCode;

  constructor(code: VaultLoadErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = "VaultLoadError";
    this.code = code;
  }
}

/**
 * SRI のハッシュの 1 組。ダイジェストの長さは sha256 が 32、sha384 が 48、sha512 が 64 バイトで、
 * base64 ではそれぞれ 44 文字 (`=` が 1 つ)、64 文字、88 文字 (`=` が 2 つ) になる。
 */
const INTEGRITY_TOKEN =
  /^(?:sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)$/;
/** SRI のメタデータの区切りに使う、ASCII の空白。 */
const ASCII_WHITESPACE = /[\t\n\f\r ]+/;

/** `integrity` の書式を調べる。1 組でも解釈できなければ拒否する。 */
function assertIntegrity(integrity: unknown): asserts integrity is string {
  if (typeof integrity !== "string") {
    throw new TypeError("integrity の指定が必要です。");
  }
  const tokens = integrity.split(ASCII_WHITESPACE).filter((token) => token !== "");
  if (tokens.length === 0 || !tokens.every((token) => INTEGRITY_TOKEN.test(token))) {
    throw new TypeError("integrity の書式が不正です。");
  }
}

/**
 * セッションが使うエクスポートと、その種類。
 *
 * `Record` の型により、`SessionExports` の名前の過不足をコンパイル時に検出する。
 */
const REQUIRED_EXPORTS: Record<keyof SessionExports, WebAssembly.ImportExportKind> = {
  memory: "memory",
  fidelogic_wasm_abi_version: "function",
  fidelogic_wasm_alloc: "function",
  fidelogic_wasm_dealloc: "function",
  fidelogic_wasm_vault_create: "function",
  fidelogic_wasm_vault_open: "function",
  fidelogic_wasm_vault_unlock_password: "function",
  fidelogic_wasm_vault_unlock_recovery_code: "function",
  fidelogic_wasm_vault_get_secret_field: "function",
  fidelogic_wasm_vault_list_entries: "function",
  fidelogic_wasm_vault_upsert_entry: "function",
  fidelogic_wasm_vault_delete_entry: "function",
  fidelogic_wasm_vault_seal: "function",
  fidelogic_wasm_vault_lock: "function",
  fidelogic_wasm_vault_destroy: "function",
  fidelogic_wasm_vault_set_timing: "function",
  fidelogic_wasm_vault_elapse: "function",
  fidelogic_wasm_vault_reauth_password: "function",
  fidelogic_wasm_vault_reauth_recovery_code: "function",
  fidelogic_wasm_vault_change_password: "function",
  fidelogic_wasm_vault_is_unlocked: "function",
  fidelogic_wasm_vault_unlock_prf: "function",
  fidelogic_wasm_vault_prf_salt: "function",
  fidelogic_wasm_vault_add_prf_slot: "function",
  fidelogic_wasm_vault_remove_prf_slot: "function",
};

/** モジュールのインポートとエクスポートが、セッションの要件を満たすかを調べる。 */
function hasSessionShape(module: WebAssembly.Module): boolean {
  const imports = WebAssembly.Module.imports(module);
  const [random] = imports;
  if (
    imports.length !== 1 ||
    random?.module !== "env" ||
    random.name !== "fidelogic_host_random" ||
    random.kind !== "function"
  ) {
    return false;
  }
  const exported = new Map(
    WebAssembly.Module.exports(module).map((item) => [item.name, item.kind] as const),
  );
  return Object.entries(REQUIRED_EXPORTS).every(([name, kind]) => exported.get(name) === kind);
}

/** 取得した応答の本文をコンパイルする。コンパイルの失敗だけを `invalidModule` にする。 */
async function compileResponse(response: Response): Promise<WebAssembly.Module> {
  try {
    // `compileStreaming` は MIME の不一致を拒否し、本文を読み終えた応答は再利用できない。
    // 経路は先に `Content-Type` で選ぶ。大文字小文字の違いは、Node.js 24 が拒否するため代替の経路へ回す。
    if (
      response.headers.get("content-type") === "application/wasm" &&
      typeof WebAssembly.compileStreaming === "function"
    ) {
      return await WebAssembly.compileStreaming(response);
    }
    return await WebAssembly.compile(await response.arrayBuffer());
  } catch (error) {
    throw new VaultLoadError(
      error instanceof WebAssembly.CompileError ? "invalidModule" : "fetchFailed",
    );
  }
}

/**
 * `vault.wasm` を取得してコンパイルし、Worker へ渡すモジュールを返す。
 *
 * URL から読み込む場合は、`fetch(url, { integrity })` で取得する。
 * 応答の `Content-Type` が `application/wasm` なら `WebAssembly.compileStreaming` を、
 * それ以外 (または `compileStreaming` が無い環境) は `arrayBuffer()` と `WebAssembly.compile` を使う。
 * いずれの経路も、ハッシュを検証した同じ応答の本文を使う。
 *
 * 取得したモジュールと注入されたモジュールの両方について、次の 2 点を確かめる。
 *
 * - インポートが `env.fidelogic_host_random` (関数) の 1 つだけであること。
 * - セッションが使うエクスポートがそろっていること。他のエクスポートは許す。
 *
 * @param source 読み込みの指定。`module` が `undefined` 以外なら、`url` と `integrity` は使わない。
 * @returns コンパイル済みのモジュール。注入された場合は、同じオブジェクト。
 * @throws {TypeError} `source` がオブジェクトでない場合と、`integrity` が無いか書式が不正な場合。`fetch` を呼ばない。
 * @throws {VaultLoadError} `fetchFailed`, `invalidModule`。
 */
export async function loadVaultModule(source: VaultModuleSource): Promise<WebAssembly.Module> {
  assertObject(source);
  let module: unknown;
  if ("module" in source && source.module !== undefined) {
    module = source.module;
  } else {
    const { url, integrity } = source as { url?: string | URL; integrity?: unknown };
    assertIntegrity(integrity);
    let response: Response;
    try {
      // URL と生成の式は、バンドラーが資産として見つけられるように、この形のまま書く。
      response = await fetch(url ?? new URL("./vault.wasm", import.meta.url), { integrity });
    } catch {
      throw new VaultLoadError("fetchFailed");
    }
    if (!response.ok) {
      throw new VaultLoadError("fetchFailed");
    }
    module = await compileResponse(response);
  }
  if (!(module instanceof WebAssembly.Module) || !hasSessionShape(module)) {
    throw new VaultLoadError("invalidModule");
  }
  return module;
}
