/**
 * セッションを担う Dedicated Worker の入口。ES モジュールの Worker として読み込む。
 *
 * 捕捉されない例外と、処理されない拒否は、既定の伝播を止めて固定の通知に置き換える。
 */
import { serveSession } from "./serve.ts";

declare const self: DedicatedWorkerGlobalScope;

serveSession({
  postMessage: (message, transfer) => self.postMessage(message, transfer),
  listen(listener) {
    self.addEventListener("message", (event) => listener.message(event.data));
    self.addEventListener("messageerror", () => listener.failure());
    for (const type of ["error", "unhandledrejection"] as const) {
      self.addEventListener(type, (event) => {
        event.preventDefault();
        listener.failure();
      });
    }
  },
});
