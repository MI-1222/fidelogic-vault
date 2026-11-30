/**
 * 実ブラウザのテストが読み込むファイルの出力と、配信するローカルの HTTP サーバー。
 *
 * SDK は `src/` から一時ディレクトリへ出力する。配布物を作る工程は無いため、
 * テストの対象は型注釈を取り除き、拡張子を書き換えただけの JS である。
 *
 * URL の先頭の区切りで {@link ScenarioName} を選ぶ。ページと SDK は相対の URL で参照し合うため、
 * 同じ区切りの下で完結する。
 */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { transform } from "esbuild";
import { WASM_URL } from "../../test/support/wasm.ts";

const PACKAGE_DIR = fileURLToPath(new URL("../../", import.meta.url));
const FIXTURE_URL = new URL("../../../../tests/vectors/interop/v1-native.fvl", import.meta.url);

/**
 * 配信に付ける厳しい CSP。外部の読み込みをすべて拒否し、同一オリジンのスクリプトと Wasm のコンパイルだけを許す。
 */
export const STRICT_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "connect-src 'self'",
  "worker-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join("; ");

const WITHOUT_WASM_EVAL = STRICT_CSP.replace(" 'wasm-unsafe-eval'", "");
const TRUSTED_TYPES = `${STRICT_CSP}; require-trusted-types-for 'script'`;

/** 配信の条件。指定しない項目は、厳しい CSP、`application/wasm`、実際の `worker.js` である。 */
interface Scenario {
  /** `worker.js` 以外の応答の CSP。 */
  readonly documentCsp?: string;
  /** `worker.js` の応答の CSP。Dedicated Worker に適用される。 */
  readonly workerCsp?: string;
  /** `vault.wasm` の `Content-Type`。 */
  readonly wasmType?: string;
  /**
   * `faulty` は故障を読み込んでから実際の入口を読み込む。`probe` は CSP を調べるスクリプトに置き換える。
   * `silent` は何も応答しない空のスクリプトに置き換え、`missing` は 404 にする。
   */
  readonly worker?: "faulty" | "probe" | "silent" | "missing";
}

const SCENARIOS = {
  strict: {},
  "wasm-octet-stream": { wasmType: "application/octet-stream" },
  "document-without-wasm-eval": { documentCsp: WITHOUT_WASM_EVAL },
  "worker-without-wasm-eval": { workerCsp: WITHOUT_WASM_EVAL },
  "probe-worker-strict": { worker: "probe" },
  "probe-worker-without-wasm-eval": { worker: "probe", workerCsp: WITHOUT_WASM_EVAL },
  "trusted-types": { documentCsp: TRUSTED_TYPES, workerCsp: TRUSTED_TYPES },
  "fault-trap": { worker: "faulty" },
  "fault-async-throw": { worker: "faulty" },
  "fault-async-reject": { worker: "faulty" },
  "fault-hang": { worker: "faulty" },
  "silent-worker": { worker: "silent" },
  "missing-worker": { worker: "missing" },
} as const satisfies Record<string, Scenario>;

export type ScenarioName = keyof typeof SCENARIOS;

/** 起動したサーバー。 */
export interface Site {
  /** 指定の条件のページの URL。 */
  pageUrl(scenario: ScenarioName): string;
  /** 配信する `vault.wasm` の SRI のハッシュ。 */
  readonly integrity: string;
  close(): Promise<void>;
}

interface File {
  readonly type: string;
  readonly body: string | Uint8Array;
}

const HTML = "text/html; charset=utf-8";
const JAVASCRIPT = "text/javascript; charset=utf-8";

/** テストのページ。 */
const PAGE = `<!doctype html>
<html lang="ja">
<meta charset="utf-8">
<title>@fidelogic/vault browser test</title>
<script type="module" src="./harness.js"></script>
</html>
`;

/** `src/` を JS へ出力し、ファイル名と内容の組を返す。 */
async function emitSdk(): Promise<Map<string, string>> {
  const outDir = await mkdtemp(join(tmpdir(), "fidelogic-vault-browser-sdk-"));
  try {
    await promisify(execFile)(
      process.execPath,
      [
        join(PACKAGE_DIR, "node_modules/typescript/bin/tsc"),
        ...["-p", "tsconfig.json", "--noEmit", "false", "--outDir", outDir],
        ...["--rootDir", "src", "--rewriteRelativeImportExtensions"],
      ],
      { cwd: PACKAGE_DIR },
    );
    const files = new Map<string, string>();
    for (const name of await readdir(outDir)) {
      files.set(name, await readFile(join(outDir, name), "utf8"));
    }
    return files;
  } finally {
    await rm(outDir, { recursive: true, force: true });
  }
}

/** テストのページと Worker で動くスクリプトを、JS にする。 */
async function emitPageScript(name: string): Promise<string> {
  const source = await readFile(new URL(`../page/${name}.ts`, import.meta.url), "utf8");
  return (await transform(source, { loader: "ts", format: "esm", target: "es2022" })).code;
}

/** `scenario` の下の `path` で配信する内容を返す。無い場合は `undefined`。 */
function resolveFile(
  files: ReadonlyMap<string, File>,
  scenario: Scenario,
  path: string,
): File | undefined {
  if (path === "sdk/worker.js") {
    switch (scenario.worker) {
      case "faulty":
        // 静的インポートは書いた順に評価されるため、故障が実際の入口より先に有効になる。
        return { type: JAVASCRIPT, body: 'import "./fault.js";\nimport "./worker-real.js";\n' };
      case "probe":
        return files.get("sdk/csp-probe.js");
      case "silent":
        return { type: JAVASCRIPT, body: "" };
      case "missing":
        return undefined;
    }
  }
  const file = files.get(path === "sdk/worker-real.js" ? "sdk/worker.js" : path);
  if (path === "sdk/vault.wasm" && file !== undefined && scenario.wasmType !== undefined) {
    return { ...file, type: scenario.wasmType };
  }
  return file;
}

/**
 * ファイルを出力し、`127.0.0.1` の空いているポートで配信を始める。
 *
 * @throws 本番ビルドの Wasm が無い場合。`scripts/ci/check_wasm_size.sh` が生成する。
 */
export async function startSite(): Promise<Site> {
  if (!existsSync(WASM_URL)) {
    throw new Error(
      "本番ビルドの Wasm が無いため、配信の開始に失敗しました。scripts/ci/check_wasm_size.sh を先に実行してください。",
    );
  }
  const wasm = await readFile(WASM_URL);
  const files = new Map<string, File>([
    ["", { type: HTML, body: PAGE }],
    ["harness.js", { type: JAVASCRIPT, body: await emitPageScript("harness") }],
    ["sdk/fault.js", { type: JAVASCRIPT, body: await emitPageScript("fault") }],
    ["sdk/csp-probe.js", { type: JAVASCRIPT, body: await emitPageScript("csp-probe") }],
    ["sdk/vault.wasm", { type: "application/wasm", body: wasm }],
    [
      "fixtures/native.fvl",
      { type: "application/octet-stream", body: await readFile(FIXTURE_URL) },
    ],
  ]);
  for (const [name, body] of await emitSdk()) {
    files.set(`sdk/${name}`, { type: JAVASCRIPT, body });
  }

  const server = createServer((request, response) => {
    const [, name = "", ...rest] = new URL(request.url ?? "/", "http://localhost").pathname.split(
      "/",
    );
    const scenario: Scenario | undefined = Object.hasOwn(SCENARIOS, name)
      ? SCENARIOS[name as ScenarioName]
      : undefined;
    const path = rest.join("/");
    const file = scenario === undefined ? undefined : resolveFile(files, scenario, path);
    if (scenario === undefined || file === undefined) {
      response.writeHead(404, { "content-type": "text/plain" });
      response.end();
      return;
    }
    const csp = path === "sdk/worker.js" ? scenario.workerCsp : scenario.documentCsp;
    response.writeHead(200, {
      "content-type": file.type,
      "content-security-policy": csp ?? STRICT_CSP,
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    });
    response.end(file.body);
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  return {
    pageUrl: (scenario) => `${origin}/${scenario}/`,
    integrity: `sha384-${createHash("sha384").update(wasm).digest("base64")}`,
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => (error === undefined ? resolve() : reject(error)));
      }),
  };
}
