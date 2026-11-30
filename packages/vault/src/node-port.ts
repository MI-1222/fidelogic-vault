/** `worker_threads` の Worker を、メインスレッドから見た {@link WorkerPort} として扱う。 */
import type { Worker } from "node:worker_threads";
import type { WorkerPort } from "./protocol.ts";

/**
 * `worker_threads` の Worker を {@link WorkerPort} に包む。
 *
 * 次の出来事を、内容を渡さずに故障として通知する。
 *
 * - `messageerror`: 受け取った通知を復元できなかった。
 * - `error`: Worker の中の捕捉されない例外と、起動の失敗。例外の値は読まない。
 * - `exit`: Worker のスレッドの終了。停止を命じた後の終了も通知するが、受け取る側は停止の後の故障を無視する。
 *   ブラウザの Worker と違い、Worker の中から終了できる (`process.exit` など) ため、応答を待つ要求を残さないように扱う。
 *
 * @param worker 起動した Worker。通知先の登録は {@link WorkerPort.listen} で行う。
 */
export function wrapNodeWorker(worker: Worker): WorkerPort {
  return {
    postMessage: (message, transfer) => worker.postMessage(message, transfer),
    listen(listener): void {
      worker.on("message", (data: unknown) => listener.message(data));
      worker.on("messageerror", () => listener.failure());
      worker.on("error", () => listener.failure());
      worker.on("exit", () => listener.failure());
    },
    terminate(): void {
      void worker.terminate();
    },
  };
}
