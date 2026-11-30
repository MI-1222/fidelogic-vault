/**
 * 同じプロセスの中で {@link serveSession} を動かし、Worker として扱う足場。
 *
 * 線形メモリの残留の検査で使う。停止の直前に線形メモリの全体を複製し、
 * ホストの乱数の関数が書いた値を記録する。本番の `src/` には、この口は無い。
 */
import type { EndpointListener, WorkerPort } from '../../src/protocol.ts';
import { serveSession } from '../../src/serve.ts';

/** 1 つの Worker のインスタンスの記録。 */
export interface CapturedWorker {
  /** ホストの乱数の関数が書いた値。呼び出しの順に並ぶ。 */
  readonly randoms: Uint8Array[];
  /** `terminate` の直前の、線形メモリの全体の複製。停止する前は `undefined`。 */
  readonly final: Uint8Array | undefined;
  /** 現在の線形メモリの全体を複製する。インスタンス化の前と停止の後は `undefined`。 */
  copyMemory(): Uint8Array | undefined;
}

type HostRandomImport = (ptr: number, len: number) => number;

/**
 * Worker の代わりに、同じプロセスでセッションを処理する送受信口を作る。
 *
 * 要求と応答は `structuredClone` の `transfer` で複製し、転送元を切り離す。届けるのは次のタスクである。
 * 停止の後は、どちらの向きの通知も届けない。停止で、セッションと線形メモリへの参照を手放す。
 *
 * @param record 作成した Worker の記録を受け取る関数。
 */
export function createCapturePort(
  record: (worker: CapturedWorker) => void,
): WorkerPort {
  let toWorker: EndpointListener | undefined;
  let toMain: EndpointListener | undefined;
  let memory: WebAssembly.Memory | undefined;
  let stopped = false;
  const randoms: Uint8Array[] = [];
  let final: Uint8Array | undefined;
  const copyMemory = () =>
    memory === undefined ? undefined : new Uint8Array(memory.buffer).slice();

  record({
    randoms,
    get final() {
      return final;
    },
    copyMemory,
  });

  serveSession(
    {
      postMessage(message, transfer) {
        const copy = structuredClone(message, { transfer });
        setImmediate(() => {
          if (!stopped) {
            toMain?.message(copy);
          }
        });
      },
      listen(listener) {
        toWorker = listener;
      },
    },
    async (module, imports) => {
      const hostRandom = (
        imports.env as { fidelogic_host_random: HostRandomImport }
      ).fidelogic_host_random;
      const instance = await WebAssembly.instantiate(module, {
        env: {
          fidelogic_host_random(ptr: number, len: number) {
            const status = hostRandom(ptr, len);
            if (memory !== undefined) {
              randoms.push(
                new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0).slice(),
              );
            }
            return status;
          },
        },
      });
      memory = instance.exports.memory as WebAssembly.Memory;
      return instance;
    },
  );

  return {
    postMessage(message, transfer) {
      const copy = structuredClone(message, { transfer });
      setImmediate(() => {
        if (!stopped) {
          toWorker?.message(copy);
        }
      });
    },
    listen(listener) {
      toMain = listener;
    },
    terminate() {
      if (stopped) {
        return;
      }
      stopped = true;
      final = copyMemory();
      memory = undefined;
      toWorker = undefined;
      toMain = undefined;
    },
  };
}
