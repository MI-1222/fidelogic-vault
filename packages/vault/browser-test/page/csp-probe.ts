/**
 * `worker.js` の代わりに配信し、Worker に適用されている CSP を調べるスクリプト。
 *
 * `eval` と、バイト列からの Wasm のコンパイルを試し、結果を 1 回だけ通知する。
 */

/** 各操作が許されたかどうか。 */
export interface CspProbe {
  readonly eval: boolean;
  readonly compileWasm: boolean;
}

async function allowed(operation: () => unknown): Promise<boolean> {
  try {
    await operation();
    return true;
  } catch {
    return false;
  }
}

/** 中身の無い Wasm のモジュール (マジックと版)。 */
const EMPTY_MODULE = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0);

void (async (): Promise<void> => {
  const result: CspProbe = {
    eval: await allowed(() => (0, eval)("1")),
    compileWasm: await allowed(() => WebAssembly.compile(EMPTY_MODULE)),
  };
  self.postMessage(result);
})();
