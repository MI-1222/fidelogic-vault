/**
 * 解錠したセッションの、経過時間の通知とページの生存の見張り。
 *
 * 期限の判定と施錠は Wasm が行う。ここは時計 (`performance.now()` と `Date.now()`) を読み、
 * 経過時間を Wasm へ通知し、ページが隠れる出来事に応じてセッションを施錠するだけである。
 * `document` が無い実行環境 (Node.js など) では、ページの出来事を購読しない。
 * 通知が止まると期限では施錠されないため、タイマーの遅れは施錠の遅れになる。
 * そのため、遅れを取り戻せるように、通知は前回の成功した時点からの経過をまとめて渡す。
 *
 * 経過は、単調時計と壁時計のうち大きいほうを採る。ブラウザは、スリープの間に単調時計が止まることがあり、
 * 壁時計は、利用者が時刻を戻すと逆行する。どちらか一方が進めば、その分を無操作の経過に数える。
 */
import { SessionWorkerError } from "./session-worker.ts";

/** `document` のうち、使う範囲。 */
interface PageDocument {
  readonly visibilityState: "visible" | "hidden";
  addEventListener(type: "visibilitychange", listener: () => void): void;
  removeEventListener(type: "visibilitychange", listener: () => void): void;
}

/** `window` のうち、使う範囲。 */
interface PageWindow {
  addEventListener(type: "pagehide", listener: () => void): void;
  removeEventListener(type: "pagehide", listener: () => void): void;
}

/** 見張りが施錠を求める理由。 */
export type GuardLockReason = "hidden" | "pagehide";

/** 経過時間を通知する間隔 (ミリ秒)。施錠は、期限からこの間隔の分だけ遅れうる。 */
export const TICK_INTERVAL_MS = 1_000;

/**
 * 見張りを始める。経過の通知を定期的に行い、ページの出来事に応じて施錠を求める。
 *
 * - タブが表示に戻ったとき: スリープやタイマーの抑制で溜まった経過を、すぐに通知する。
 * - タブが隠れたとき: `lockOnHidden` なら施錠を求める。
 * - ページを離れるとき (`pagehide`): 常に施錠を求める。
 *
 * @param lockOnHidden タブが隠れたときに施錠するか。
 * @param elapse 経過時間 (ミリ秒) を Wasm へ通知する。失敗した場合は、次の通知で、その分もまとめて渡す。
 * @param lock 施錠を求める。
 * @returns 見張りを止める関数。タイマーと購読を解除する。2 回目以降は何もしない。
 */
export function startGuard(
  lockOnHidden: boolean,
  elapse: (delta: bigint) => Promise<unknown>,
  lock: (reason: GuardLockReason) => void,
): () => void {
  let baseMonotonic = performance.now();
  let baseWall = Date.now();
  let sending = false;
  let stopped = false;

  /** 前回の成功からの経過を通知する。送信中と、経過が無い場合は何もしない。 */
  function tick(): void {
    if (sending || stopped) {
      return;
    }
    const monotonic = performance.now();
    const wall = Date.now();
    // 単調時計と壁時計のうち、進みが大きいほうを採る。時計ごとに、`NaN` と逆行は 0 に数える。
    // 切り上げて、端数の分も数える。経過を少なく数える向きの誤差は、施錠の遅れになる。
    const delta = Math.ceil(
      Math.min(
        Math.max(monotonic - baseMonotonic || 0, wall - baseWall || 0, 0),
        Number.MAX_SAFE_INTEGER,
      ),
    );
    if (delta === 0) {
      return;
    }
    sending = true;
    elapse(BigInt(delta))
      .then(
        () => {
          baseMonotonic = monotonic;
          baseWall = wall;
        },
        (error: unknown) => {
          // 終了したセッションへの通知は続けない。それ以外の失敗は、次の通知で取り戻す。
          if (error instanceof SessionWorkerError && ["closed", "crashed"].includes(error.code)) {
            stop();
          }
        },
      )
      .finally(() => {
        sending = false;
      });
  }

  const timer = setInterval(tick, TICK_INTERVAL_MS);
  // Node.js では、見張りだけでプロセスを引き止めない。セッションの Worker が、プロセスを保つ。
  (timer as { unref?: () => void }).unref?.();
  // 型の検査は Worker で使える API に限るため、`document` と `window` は必要な範囲だけを宣言する。
  const page = (globalThis as unknown as { document?: PageDocument }).document;
  const target = globalThis as unknown as PageWindow;
  const onVisibility = (): void => {
    if (page?.visibilityState !== "hidden") {
      tick();
    } else if (lockOnHidden) {
      lock("hidden");
    }
  };
  const onPageHide = (): void => lock("pagehide");
  page?.addEventListener("visibilitychange", onVisibility);
  if (page !== undefined) {
    target.addEventListener("pagehide", onPageHide);
  }

  function stop(): void {
    if (!stopped) {
      stopped = true;
      clearInterval(timer);
      page?.removeEventListener("visibilitychange", onVisibility);
      if (page !== undefined) {
        target.removeEventListener("pagehide", onPageHide);
      }
    }
  }
  return stop;
}
