/**
 * 配布する SDK が対象とするブラウザの最低の版。
 *
 * 版は、配布する JS の構文と、SDK が必ず使う API と Wasm の機能の下限のうち、最も新しいものである。
 * 根拠は `docs/sdk-integration.md` の「対象の環境」にある。版を変えたら、手引きの表も直す。
 * `test/package.test.ts` が、`dist/` の JS をこの版に向けて esbuild で変換しても変わらないことと、手引きとの一致を確かめる。
 */

/** 対象のブラウザ。 */
export interface BrowserTarget {
  /** 手引きの表に書く名前。 */
  readonly name: string;
  /** esbuild の `target` に指定するエンジンの名前。 */
  readonly engine: "chrome" | "edge" | "firefox" | "safari" | "ios";
  /** 最低の版。 */
  readonly version: string;
}

export const BROWSER_TARGETS: readonly BrowserTarget[] = [
  { name: "Chrome", engine: "chrome", version: "94" },
  { name: "Edge", engine: "edge", version: "94" },
  { name: "Firefox", engine: "firefox", version: "114" },
  { name: "Safari", engine: "safari", version: "16.4" },
  { name: "Safari (iOS、iPadOS)", engine: "ios", version: "16.4" },
];

/** esbuild の `target` の指定。 */
export function esbuildTargets(targets: readonly BrowserTarget[] = BROWSER_TARGETS): string[] {
  return targets.map(({ engine, version }) => `${engine}${version}`);
}
