import type { AllocatorExports } from "../../src/memory.ts";

/** 確保と解放の呼び出しを記録する、テスト用の模擬モジュール。 */
export interface FakeModule extends AllocatorExports {
  /** 解放していない領域。キーはポインタ、値は長さ。 */
  readonly live: Map<number, number>;
  /** `alloc` に渡された長さの記録。 */
  readonly allocCalls: number[];
  /** `dealloc` に渡されたポインタと長さの記録。 */
  readonly deallocCalls: Array<[number, number]>;
}

/**
 * 1 ページの線形メモリと、先頭から順に切り出すアロケータを持つ模擬モジュールを作る。
 *
 * 本物のモジュールと同じく、確保した領域はゼロで初期化し、解放はゼロ消去してから行う。
 * 表に無いポインタの解放は 1、長さの不一致は 2 を返す。
 */
export function createFakeModule(): FakeModule {
  const memory = new WebAssembly.Memory({ initial: 1 });
  const live = new Map<number, number>();
  const allocCalls: number[] = [];
  const deallocCalls: Array<[number, number]> = [];
  let next = 8;

  return {
    memory,
    live,
    allocCalls,
    deallocCalls,
    fidelogic_wasm_alloc(len) {
      allocCalls.push(len);
      const size = len >>> 0;
      if (size === 0 || next + size > memory.buffer.byteLength) {
        return 0;
      }
      const ptr = next;
      next += Math.ceil(size / 8) * 8;
      new Uint8Array(memory.buffer, ptr, size).fill(0);
      live.set(ptr, size);
      return ptr;
    },
    fidelogic_wasm_dealloc(ptr, len) {
      deallocCalls.push([ptr, len]);
      const size = live.get(ptr);
      if (size === undefined) {
        return 1;
      }
      if (size !== len) {
        return 2;
      }
      new Uint8Array(memory.buffer, ptr, size).fill(0);
      live.delete(ptr);
      return 0;
    },
  };
}

/** `HostBuffer { ptr, len }` を出力引数の位置へ書き込む。 */
export function writeHostBuffer(
  memory: WebAssembly.Memory,
  outPtr: number,
  ptr: number,
  len: number,
): void {
  const view = new DataView(memory.buffer, outPtr, 8);
  view.setUint32(0, ptr, true);
  view.setUint32(4, len, true);
}
