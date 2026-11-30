/**
 * サンプル SPA を組み立て、`127.0.0.1` で配信する。
 *
 * 画面のスクリプトと SDK の Worker の入口を esbuild で 1 つずつに束ね、本番ビルドの `vault.wasm` と同じ場所に置く。
 * `vault.wasm` の SRI のハッシュは、組み立ての時に画面のスクリプトへ埋め込む。
 *
 * 直接実行すると、配信を始めて URL を表示する (`npm run sample`)。引数でポート番号を指定できる。
 * 事前に `scripts/ci/check_wasm_size.sh` で本番ビルドの Wasm を生成する。
 */
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { TRUSTED_TYPES_POLICY } from './app/worker-policy.ts';

const WASM_URL = new URL(
  '../../../target/wasm-size/fidelogic_vault_prod_opt.wasm',
  import.meta.url,
);

/**
 * 配信に付ける CSP。
 *
 * 同一オリジンのスクリプト、スタイル、画像、Worker と、Wasm のコンパイルだけを許し、Trusted Types を強制する。
 * Worker の応答にも同じ値を付ける。Firefox と WebKit は、Worker の CSP でも Wasm のコンパイルを制限する。
 */
export const SAMPLE_CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  // ブラウザが自動で要求する `/favicon.ico` を、違反にしない。
  "img-src 'self'",
  "connect-src 'self'",
  "worker-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  "require-trusted-types-for 'script'",
  `trusted-types ${TRUSTED_TYPES_POLICY}`,
].join('; ');

/** すべての応答に付けるヘッダー。COOP と COEP で、ページをオリジンの隔離の下に置く。 */
export const SAMPLE_HEADERS: Readonly<Record<string, string>> = {
  'content-security-policy': SAMPLE_CSP,
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'require-corp',
  'cross-origin-resource-policy': 'same-origin',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'cache-control': 'no-store',
};

/** 配信するファイル。 */
export interface SampleFile {
  readonly type: string;
  readonly body: string | Uint8Array;
}

const JAVASCRIPT = 'text/javascript; charset=utf-8';

/**
 * 配信するファイルを組み立てる。キーは URL のパス (先頭の `/` を除く) である。
 *
 * @throws 本番ビルドの Wasm が無い場合。
 */
export async function buildSample(): Promise<{
  files: Map<string, SampleFile>;
  integrity: string;
}> {
  if (!existsSync(WASM_URL)) {
    throw new Error(
      '本番ビルドの Wasm が無いため、サンプルの組み立てに失敗しました。scripts/ci/check_wasm_size.sh を先に実行してください。',
    );
  }
  const wasm = await readFile(WASM_URL);
  const integrity = `sha384-${createHash('sha384').update(wasm).digest('base64')}`;
  const result = await build({
    entryPoints: {
      app: fileURLToPath(new URL('./app/main.ts', import.meta.url)),
      worker: fileURLToPath(new URL('../src/worker.ts', import.meta.url)),
    },
    bundle: true,
    format: 'esm',
    target: 'es2022',
    outdir: '/',
    write: false,
    define: { VAULT_WASM_INTEGRITY: JSON.stringify(integrity) },
    logLevel: 'silent',
  });
  const files = new Map<string, SampleFile>([
    [
      '',
      {
        type: 'text/html; charset=utf-8',
        body: await readFile(new URL('./index.html', import.meta.url)),
      },
    ],
    [
      'style.css',
      {
        type: 'text/css; charset=utf-8',
        body: await readFile(new URL('./style.css', import.meta.url)),
      },
    ],
    ['vault.wasm', { type: 'application/wasm', body: wasm }],
  ]);
  for (const output of result.outputFiles) {
    files.set(output.path.replace(/^\//, ''), {
      type: JAVASCRIPT,
      body: output.contents,
    });
  }
  return { files, integrity };
}

/** 起動したサーバー。 */
export interface SampleServer {
  /** 配信の起点の URL。末尾は `/` である。 */
  readonly origin: string;
  /** 配信する `vault.wasm` の SRI のハッシュ。 */
  readonly integrity: string;
  close(): Promise<void>;
}

/**
 * 組み立てたサンプルの配信を始める。
 *
 * @param port 待ち受けるポート。0 は空いているポートである。
 * @param extraFiles サンプルに加えて配信するファイル。テストのページに使う。
 */
export async function startSampleServer(
  port = 0,
  extraFiles: ReadonlyMap<string, SampleFile> = new Map(),
): Promise<SampleServer> {
  const { files, integrity } = await buildSample();
  for (const [path, file] of extraFiles) {
    files.set(path, file);
  }
  const server = createServer((request, response) => {
    let path: string | undefined;
    try {
      path = new URL(request.url ?? '/', 'http://localhost').pathname.replace(
        /^\//,
        '',
      );
    } catch {
      // `//` のように URL として解釈できない要求は、配信するファイルに当たらない。
      path = undefined;
    }
    const file =
      request.method === 'GET' && path !== undefined
        ? files.get(path)
        : undefined;
    if (file === undefined) {
      response.writeHead(404, {
        ...SAMPLE_HEADERS,
        'content-type': 'text/plain',
      });
      response.end();
      return;
    }
    response.writeHead(200, { ...SAMPLE_HEADERS, 'content-type': file.type });
    response.end(file.body);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`,
    integrity,
    close: () =>
      new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) =>
          error === undefined ? resolve() : reject(error),
        );
      }),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2] ?? '8787');
  const server = await startSampleServer(port);
  console.log(`サンプルの配信を開始: ${server.origin}`);
}
