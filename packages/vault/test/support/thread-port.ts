/**
 * `worker_threads` の Worker を、配布する `wrapNodeWorker` で {@link WorkerPort} にし、記録を付ける足場。
 *
 * Worker では、故障の注入と記録の足場 `thread-worker.ts` が、配布する入口 `node-worker.ts` を読み込む。
 */
import { MessageChannel, Worker } from "node:worker_threads";
import { wrapNodeWorker } from "../../src/node-port.ts";
import type { WorkerPort } from "../../src/protocol.ts";

/** Worker の中で起こす故障。パスワードでの解錠のエクスポートを置き換える。 */
export type ThreadFault = "trap" | "hang" | "asyncThrow" | "asyncReject";

/** Worker の中の出来事の記録。通信とは別の経路で届く。 */
export type ThreadReport =
  | { readonly event: "export"; readonly name: string; readonly status: number }
  /** 送信の直後の、Worker 側の転送元の長さ。 */
  | { readonly event: "posted"; readonly byteLengths: number[] };

/** {@link createThreadPort} の指定。 */
export interface ThreadOptions {
  /** Worker のスレッドに渡す Node.js のオプション。 */
  readonly execArgv?: string[];
}

export interface ThreadPort extends WorkerPort {
  readonly reports: ThreadReport[];
  /** Worker から届いた通知。 */
  readonly received: unknown[];
  /** `terminate` を呼んだ時点までに届いていた通知の数。呼んでいない場合は `undefined`。 */
  receivedAtTerminate: number | undefined;
  /**
   * 送信の直前の、メインスレッド側の転送元の長さ。{@link ThreadPort.sentByteLengths} と同じ順に並ぶ。
   * 送信の直後の 0 だけでは区別できない、空の領域や別の領域の転送を検出するために使う。
   */
  readonly byteLengthsBeforeSend: number[];
  /** 送信の直後の、メインスレッド側の転送元の長さ。 */
  readonly sentByteLengths: number[];
  /** 親の `Worker` に届いた `error` イベントの値。入口が例外を捕捉していれば空のままである。 */
  readonly errors: unknown[];
  /** Worker のスレッドの終了。 */
  readonly exited: Promise<number>;
}

export function createThreadPort(fault?: ThreadFault, options: ThreadOptions = {}): ThreadPort {
  const channel = new MessageChannel();
  const worker = new Worker(new URL("./thread-worker.ts", import.meta.url), {
    workerData: { fault, reports: channel.port2 },
    transferList: [channel.port2],
    ...(options.execArgv === undefined ? {} : { execArgv: options.execArgv }),
  });
  const inner = wrapNodeWorker(worker);
  const port: ThreadPort = {
    reports: [],
    received: [],
    receivedAtTerminate: undefined,
    byteLengthsBeforeSend: [],
    sentByteLengths: [],
    errors: [],
    exited: new Promise((resolve) => worker.once("exit", resolve)),
    postMessage(message, transfer) {
      port.byteLengthsBeforeSend.push(...transfer.map((buffer) => buffer.byteLength));
      inner.postMessage(message, transfer);
      port.sentByteLengths.push(...transfer.map((buffer) => buffer.byteLength));
    },
    listen(listener) {
      inner.listen({
        message(data) {
          port.received.push(data);
          listener.message(data);
        },
        failure: () => listener.failure(),
      });
    },
    terminate() {
      port.receivedAtTerminate ??= port.received.length;
      inner.terminate();
    },
  };
  worker.on("error", (error) => port.errors.push(error));
  channel.port1.on("message", (message: ThreadReport) => port.reports.push(message));
  // 記録の受信は、テストのプロセスを引き止めない。
  channel.port1.unref();
  return port;
}
