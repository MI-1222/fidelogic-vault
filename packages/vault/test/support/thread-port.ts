/** `worker_threads` の Worker を、{@link WorkerPort} として扱う足場。 */
import { MessageChannel, Worker } from "node:worker_threads";
import type { WorkerPort } from "../../src/protocol.ts";

/** Worker の中で起こす故障。パスワードでの解錠のエクスポートを置き換える。 */
export type ThreadFault = "trap" | "hang" | "asyncThrow" | "asyncReject";

/** Worker の中の出来事の記録。通信とは別の経路で届く。 */
export type ThreadReport =
  | { readonly event: "export"; readonly name: string; readonly status: number }
  /** 送信の直後の、Worker 側の転送元の長さ。 */
  | { readonly event: "posted"; readonly byteLengths: number[] }
  /** 入口が、例外のイベントの既定の伝播を止めた。 */
  | { readonly event: "prevented"; readonly type: "error" | "unhandledrejection" };

export interface ThreadPort extends WorkerPort {
  readonly reports: ThreadReport[];
  /** Worker から届いた通知。 */
  readonly received: unknown[];
  /** `terminate` を呼んだ時点までに届いていた通知の数。呼んでいない場合は `undefined`。 */
  receivedAtTerminate: number | undefined;
  /** 送信の直後の、メインスレッド側の転送元の長さ。 */
  readonly sentByteLengths: number[];
  /** Worker のスレッドの終了。 */
  readonly exited: Promise<number>;
}

export function createThreadPort(fault?: ThreadFault): ThreadPort {
  const channel = new MessageChannel();
  const worker = new Worker(new URL("./thread-worker.ts", import.meta.url), {
    workerData: { fault, reports: channel.port2 },
    transferList: [channel.port2],
  });
  const port: ThreadPort = {
    reports: [],
    received: [],
    receivedAtTerminate: undefined,
    sentByteLengths: [],
    exited: new Promise((resolve) => worker.once("exit", resolve)),
    postMessage(message, transfer) {
      worker.postMessage(message, transfer);
      port.sentByteLengths.push(...transfer.map((buffer) => buffer.byteLength));
    },
    listen(listener) {
      worker.on("message", (data) => {
        port.received.push(data);
        listener.message(data);
      });
      worker.on("messageerror", () => listener.failure());
      worker.on("error", () => listener.failure());
    },
    terminate() {
      port.receivedAtTerminate ??= port.received.length;
      void worker.terminate();
    },
  };
  channel.port1.on("message", (message: ThreadReport) => port.reports.push(message));
  // 記録の受信は、テストのプロセスを引き止めない。
  channel.port1.unref();
  return port;
}
