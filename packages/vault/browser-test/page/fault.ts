/**
 * テスト用の Worker の故障。実際の入口 `worker.js` より先に読み込み、インスタンス化の結果を置き換える。
 *
 * 故障の種類は、Worker の URL の先頭の区切り (`/fault-<種類>/…`) で決める。
 * 置き換えるのはパスワードでの解錠と作成のエクスポートだけで、リカバリーコードでの解錠は本物のままにする。
 */

/** `unreachable` だけを実行する関数。呼び出すと本物の `WebAssembly.RuntimeError` になる。 */
async function createTrap(): Promise<() => number> {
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
  const { instance } = await instantiate(bytes, {});
  return instance.exports["f"] as () => number;
}

/** 置き換える前のインスタンス化。モジュールを渡す呼び出しと、バイト列を渡す呼び出しで結果の形が異なる。 */
const originalInstantiate = WebAssembly.instantiate as (
  source: unknown,
  imports: WebAssembly.Imports,
) => Promise<unknown>;

function instantiate(
  bytes: Uint8Array<ArrayBuffer>,
  imports: WebAssembly.Imports,
): Promise<WebAssembly.WebAssemblyInstantiatedSource> {
  return originalInstantiate(bytes, imports) as Promise<WebAssembly.WebAssemblyInstantiatedSource>;
}

/** 指定の種類の故障を起こす関数を返す。 */
async function createFault(kind: string): Promise<() => number> {
  switch (kind) {
    case "trap":
      return createTrap();
    case "async-throw":
      // 状態コードを返した後に、どの要求にも対応しない例外を起こす。
      return () => {
        setTimeout(() => {
          throw new Error("canary-async");
        }, 0);
        return 4;
      };
    case "async-reject":
      return () => {
        void Promise.reject(new Error("canary-rejection"));
        return 4;
      };
    case "hang":
      return () => {
        const channel = new BroadcastChannel("fidelogic-fault-liveness");
        for (;;) {
          // 応答を返さずに実行を続け、一定の間隔で実行中であることを通知する。
          const next = performance.now() + 20;
          while (performance.now() < next) {
            // 次の通知まで待つ。
          }
          channel.postMessage(null);
        }
      };
    default:
      throw new Error("故障の種類の指定が原因で失敗しました。");
  }
}

const kind = /^\/fault-([a-z-]+)\//.exec(self.location.pathname)?.[1] ?? "";

Object.defineProperty(WebAssembly, "instantiate", {
  configurable: true,
  value: async (module: WebAssembly.Module, imports: WebAssembly.Imports) => {
    const instance = (await originalInstantiate(module, imports)) as WebAssembly.Instance;
    const fault = await createFault(kind);
    return {
      exports: {
        ...instance.exports,
        fidelogic_wasm_vault_unlock_password: fault,
        fidelogic_wasm_vault_create: fault,
      },
    };
  },
});
