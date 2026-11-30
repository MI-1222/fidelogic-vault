/**
 * Trusted Types を強制するページで、SDK の Worker を起動する。
 *
 * CSP に `require-trusted-types-for 'script'` があると、`new Worker` に文字列や `URL` を渡せない。
 * SDK の既定の Worker の生成はこの制限で失敗するため、`VaultClient.load` の `createWorker` に、
 * ポリシーを通した URL で Worker を作る関数を渡す。ポリシーは決まった 1 つの URL だけを許す。
 */
import type { WorkerPort } from '../../src/index.ts';

/** このサンプルが作るポリシーの名前。CSP の `trusted-types` に同じ名前を書く。 */
export const TRUSTED_TYPES_POLICY = 'fidelogic-vault-sample';

/** Trusted Types のうち、ここで使う部分。TypeScript の DOM の型に含まれないため、自前で定義する。 */
interface TrustedTypePolicyFactory {
  createPolicy(
    name: string,
    rules: { createScriptURL(input: string): string },
  ): { createScriptURL(input: string): unknown };
}

/**
 * `workerUrl` の ES モジュールの Worker を起動する関数を作る。
 *
 * ポリシーは同じ名前で 1 回しか作れないため、ページで 1 回だけ呼ぶ。
 * Trusted Types に対応しないエンジンでは、URL をそのまま使う。
 *
 * @param workerUrl SDK の `worker.js` の URL。
 */
export function moduleWorkerFactory(workerUrl: URL): () => WorkerPort {
  const href = workerUrl.href;
  const factory = (
    globalThis as { readonly trustedTypes?: TrustedTypePolicyFactory }
  ).trustedTypes;
  const policy = factory?.createPolicy(TRUSTED_TYPES_POLICY, {
    createScriptURL(input) {
      if (input !== href) {
        throw new TypeError('許可していない Worker の URL です。');
      }
      return input;
    },
  });

  return () => {
    // `TrustedScriptURL` は DOM の型に無いため、`Worker` の引数の型に合わせる。
    const scriptUrl = (policy?.createScriptURL(href) ?? href) as string;
    const worker = new Worker(scriptUrl, { type: 'module' });
    return {
      postMessage: (message, transfer) => worker.postMessage(message, transfer),
      listen(listener): void {
        worker.onmessage = (event): void => listener.message(event.data);
        worker.onmessageerror = (): void => listener.failure();
        worker.onerror = (event): void => {
          // 例外の内容を、ページのグローバルスコープへ伝えない。
          event.preventDefault();
          listener.failure();
        };
      },
      terminate: () => worker.terminate(),
    };
  };
}
