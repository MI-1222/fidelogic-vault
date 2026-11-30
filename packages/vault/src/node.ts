/**
 * `@fidelogic/vault/node` の入口。Node.js で SDK を使うための、Worker の生成を公開する。
 *
 * Node.js にはブラウザの `Worker` が無いため、
 * `VaultClient.load` の `createWorker` に、この入口の {@link createNodeWorker} を渡す。
 * Wasm は `fetch` で取得せず、パッケージの `vault.wasm` を読んでコンパイルしたモジュールを、`module` に渡す。
 *
 * セッションの Worker は、施錠するまでプロセスの終了を引き止める。使い終えたセッションは施錠する。
 *
 * @example
 * ```ts
 * import { readFile } from "node:fs/promises";
 * import { VaultClient } from "@fidelogic/vault";
 * import { createNodeWorker } from "@fidelogic/vault/node";
 *
 * const wasm = await readFile(new URL(import.meta.resolve("@fidelogic/vault/vault.wasm")));
 * const client = await VaultClient.load(
 *   { module: await WebAssembly.compile(wasm) },
 *   { createWorker: createNodeWorker },
 * );
 * ```
 */
import { Worker } from "node:worker_threads";
import { wrapNodeWorker } from "./node-port.ts";
import type { WorkerPort } from "./protocol.ts";

/**
 * 同じディレクトリの `node-worker.js` を、`worker_threads` の Worker として起動する。
 *
 * `VaultClient.load` の `createWorker` に渡す。呼び出しごとに Worker を 1 つ起動する。
 */
export function createNodeWorker(): WorkerPort {
  return wrapNodeWorker(new Worker(new URL("./node-worker.js", import.meta.url)));
}
