/**
 * Node.js の `worker_threads` で、セッションを担う Worker の入口。`node.ts` の `createNodeWorker` が起動する。
 *
 * ブラウザ向けの入口 `worker.ts` と同じく、要求を `serveSession` へ渡す。
 * 捕捉されない例外と、処理されない拒否は、Worker の外へ伝えずに固定の通知に置き換える。
 * 処理を登録しないと、例外 (メッセージを含む) が親の `Worker` の `error` イベントへ渡り、Worker のスレッドも終了する。
 */
import { parentPort } from "node:worker_threads";
import { serveSession } from "./serve.ts";

const port = parentPort;
if (port === null) {
  throw new Error("Worker の外で読み込んだため、起動に失敗しました。");
}

serveSession({
  postMessage: (message, transfer) => port.postMessage(message, transfer),
  listen(listener) {
    port.on("message", (data: unknown) => listener.message(data));
    port.on("messageerror", () => listener.failure());
    process.on("uncaughtException", () => listener.failure());
    process.on("unhandledRejection", () => listener.failure());
  },
});
