/**
 * `worker_threads` の中で、実際の入口 `worker.ts` を動かすための足場。
 *
 * ブラウザの Worker のグローバルスコープ (`self`) のうち、入口が使う部分を模擬する。
 * 捕捉されない例外と処理されない拒否は、入口が登録した `error` と `unhandledrejection` へ渡す。
 * 故障を指定した場合は、インスタンス化の結果のエクスポートを置き換える。
 */
import { type MessagePort, parentPort, workerData } from "node:worker_threads";
import type { ThreadFault, ThreadReport } from "./thread-port.ts";

const { fault, reports } = workerData as { fault: ThreadFault | undefined; reports: MessagePort };
const report = (message: ThreadReport) => reports.postMessage(message);

/** `unreachable` だけを実行する関数。呼び出すと本物の `WebAssembly.RuntimeError` になる。 */
function createTrap(): () => number {
  const bytes = Uint8Array.of(
    0,
    97,
    115,
    109,
    1,
    0,
    0,
    0,
    1,
    4,
    1,
    96,
    0,
    0,
    3,
    2,
    1,
    0,
    7,
    5,
    1,
    1,
    102,
    0,
    0,
    10,
    5,
    1,
    3,
    0,
    0,
    11,
  );
  const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes));
  return instance.exports["f"] as () => number;
}

const faults: Record<ThreadFault, () => number> = {
  trap: createTrap(),
  hang: () => {
    for (;;) {
      // 応答しない処理。
    }
  },
  // 状態コードを返した後に、どの要求にも対応しない例外を起こす。
  asyncThrow: () => {
    setTimeout(() => {
      throw new Error("canary-async");
    }, 0);
    return 4;
  },
  asyncReject: () => {
    void Promise.reject(new Error("canary-rejection"));
    return 4;
  },
};

const instantiate = WebAssembly.instantiate as (
  module: WebAssembly.Module,
  imports: WebAssembly.Imports,
) => Promise<WebAssembly.Instance>;

Object.defineProperty(WebAssembly, "instantiate", {
  configurable: true,
  value: async (module: WebAssembly.Module, imports: WebAssembly.Imports) => {
    const instance = await instantiate(module, imports);
    const exports: Record<string, unknown> = { ...instance.exports };
    for (const name of ["fidelogic_wasm_vault_lock", "fidelogic_wasm_vault_destroy"]) {
      const original = exports[name] as (handle: number) => number;
      exports[name] = (handle: number) => {
        const status = original(handle);
        report({ event: "export", name, status });
        return status;
      };
    }
    if (fault !== undefined) {
      exports["fidelogic_wasm_vault_unlock_password"] = faults[fault];
      exports["fidelogic_wasm_vault_create"] = faults[fault];
      exports["fidelogic_wasm_vault_seal"] = faults[fault];
    }
    return { exports };
  },
});

const port = parentPort;
if (port === null) {
  throw new Error("Worker の外での実行が原因で失敗しました。");
}

/** 入口が登録した、`message` 以外のイベントの処理。 */
const handlers = new Map<string, (event: unknown) => void>();

/**
 * 例外のイベントを入口へ渡し、既定の伝播を止めた場合に記録する。
 *
 * 記録は `preventDefault` の中で送る。入口が故障を通知した後は、Worker が停止されうるためである。
 */
function dispatchUncaught(type: "error" | "unhandledrejection"): void {
  handlers.get(type)?.({ preventDefault: () => report({ event: "prevented", type }) });
}

process.on("uncaughtException", () => dispatchUncaught("error"));
process.on("unhandledRejection", () => dispatchUncaught("unhandledrejection"));

Object.defineProperty(globalThis, "self", {
  configurable: true,
  value: {
    addEventListener(type: string, handler: (event: unknown) => void) {
      if (type === "message") {
        port.on("message", (data) => handler({ data }));
      } else {
        handlers.set(type, handler);
      }
    },
    postMessage(message: unknown, transfer: ArrayBuffer[]) {
      port.postMessage(message, transfer);
      report({ event: "posted", byteLengths: transfer.map((buffer) => buffer.byteLength) });
    },
  },
});

await import("../../src/worker.ts");
