/**
 * 実ブラウザのテストが読み込むファイルの出力と、配信するローカルの HTTP サーバー。
 *
 * SDK は、配布物と同じ工程 (`scripts/build.ts`) で一時ディレクトリへ組み立て、その JS と `vault.wasm` を配信する。
 * テストのページが使う SRI のハッシュは、出力の `integrity.json` の値である。
 *
 * URL の先頭の区切りで {@link ScenarioName} を選ぶ。ページと SDK は相対の URL で参照し合うため、
 * 同じ区切りの下で完結する。
 */
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { transform } from "esbuild";
import { buildPackage, type IntegrityManifest } from "../../scripts/build.ts";

const FIXTURE_URL = new URL("../../../../tests/vectors/interop/v1-native.fvl", import.meta.url);
const PRF_FIXTURE_URL = new URL("../../../../tests/vectors/interop/v1-prf.fvl", import.meta.url);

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
  /**
   * 指定の条件のページの URL。
   * 既定のホストは `127.0.0.1`。WebAuthn は IP アドレスを RP ID にできないため、その場合は `localhost` を指定する。
   */
  pageUrl(scenario: ScenarioName, host?: "127.0.0.1" | "localhost"): string;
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

/** SDK を組み立て、配信するファイルと、`vault.wasm` の SRI のハッシュを返す。 */
async function emitSdk(): Promise<{ files: Map<string, File>; integrity: string }> {
  const outDir = await mkdtemp(join(tmpdir(), "fidelogic-vault-browser-sdk-"));
  try {
    await buildPackage({ outDir });
    const files = new Map<string, File>();
    for (const name of await readdir(outDir)) {
      if (name.endsWith(".js")) {
        files.set(`sdk/${name}`, { type: JAVASCRIPT, body: await readFile(join(outDir, name)) });
      }
    }
    files.set("sdk/vault.wasm", {
      type: "application/wasm",
      body: await readFile(join(outDir, "vault.wasm")),
    });
    const manifest = JSON.parse(
      await readFile(join(outDir, "integrity.json"), "utf8"),
    ) as IntegrityManifest;
    return { files, integrity: manifest["vault.wasm"].integrity };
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
  const sdk = await emitSdk();
  const files = new Map<string, File>([
    ...sdk.files,
    ["", { type: HTML, body: PAGE }],
    ["harness.js", { type: JAVASCRIPT, body: await emitPageScript("harness") }],
    ["sdk/fault.js", { type: JAVASCRIPT, body: await emitPageScript("fault") }],
    ["sdk/csp-probe.js", { type: JAVASCRIPT, body: await emitPageScript("csp-probe") }],
    [
      "fixtures/native.fvl",
      { type: "application/octet-stream", body: await readFile(FIXTURE_URL) },
    ],
    [
      "fixtures/prf.fvl",
      { type: "application/octet-stream", body: await readFile(PRF_FIXTURE_URL) },
    ],
  ]);

  const server = createServer((request, response) => {
    let pathname: string;
    try {
      pathname = new URL(request.url ?? "/", "http://localhost").pathname;
    } catch {
      // `//` のように URL として解釈できない要求は、配信するファイルに当たらない。
      response.writeHead(404, { "content-type": "text/plain" });
      response.end();
      return;
    }
    const [, name = "", ...rest] = pathname.split("/");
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
  const { port } = server.address() as AddressInfo;

  return {
    pageUrl: (scenario, host = "127.0.0.1") => `http://${host}:${port}/${scenario}/`,
    integrity: sdk.integrity,
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => (error === undefined ? resolve() : reject(error)));
      }),
  };
}
