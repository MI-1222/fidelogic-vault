/**
 * Wasm モジュールがインポートする乱数源 `env.fidelogic_host_random` のホスト側の実装。
 *
 * @example
 * ```ts
 * let memory: WebAssembly.Memory | undefined;
 * const { instance } = await WebAssembly.instantiate(bytes, {
 *   env: { fidelogic_host_random: createHostRandom(() => memory) },
 * });
 * memory = instance.exports.memory as WebAssembly.Memory;
 * ```
 */
import { viewOf } from "./memory.ts";

/** `crypto.getRandomValues` が 1 回の呼び出しで受け付けるバイト数の上限。 */
const MAX_RANDOM_CHUNK_BYTES = 65_536;

const SUCCESS = 0;
const FAILURE = 1;

/** 暗号論的乱数源。ブラウザと Node.js の `crypto` が満たす。 */
export interface RandomSource {
  getRandomValues(array: Uint8Array<ArrayBuffer>): unknown;
}

/** `env.fidelogic_host_random` として渡す関数。成功は 0、失敗は 1 を返し、例外を送出しない。 */
export type HostRandom = (ptr: number, len: number) => number;

/**
 * 乱数のインポートを作る。
 *
 * 返す関数は、`[ptr, ptr + len)` の全体を乱数で埋めて 0 を返す。埋められない場合は 1 を返す。
 * 失敗した場合の領域の内容は不定で、モジュールは使わずに処理を中断する。固定値などで代替しない。
 *
 * 例外は送出しない。インポートから例外が出ると、モジュールは後処理を終えずに停止し、
 * セッションの操作がすべて拒否される状態になるためである。
 *
 * @param resolveMemory 呼び出し先のインスタンスの線形メモリを返す。未確定の場合は `undefined`。
 * @param source 乱数源。省略した場合は、呼び出しの時点の `globalThis.crypto`。
 */
export function createHostRandom(
  resolveMemory: () => WebAssembly.Memory | undefined,
  source?: RandomSource,
): HostRandom {
  return (ptr, len) => {
    try {
      const random = source ?? globalThis.crypto;
      const memory = resolveMemory();
      if (memory === undefined || typeof random?.getRandomValues !== "function") {
        return FAILURE;
      }
      // 範囲の全体を先に検査し、範囲外の指定には何も書き込まない。
      const target = viewOf(memory, ptr, len);
      for (let offset = 0; offset < target.length; offset += MAX_RANDOM_CHUNK_BYTES) {
        random.getRandomValues(target.subarray(offset, offset + MAX_RANDOM_CHUNK_BYTES));
      }
      return SUCCESS;
    } catch {
      return FAILURE;
    }
  };
}
