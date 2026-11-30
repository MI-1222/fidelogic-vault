/**
 * Web Locks API による、タブ間の排他。
 *
 * CLI のサイドカーロックと同じく、待たずに取得し、取れなければ失敗にする。
 * ロックは {@link HeldLock.release} を呼ぶか、ロックを取得したページが破棄されると解放される。
 * 解放は非同期に行われ、`release` を呼んだ直後には、同じページからも取得できない。
 * 同じオリジンの、ロックを使わない書き込みは防げない。その場合は保存の世代の照合が検知する。
 */
import { SampleError } from './errors.ts';

/** 保持しているロック。 */
export interface HeldLock {
  /**
   * ロックを解放する。2 回目以降の呼び出しは解放をやり直さず、同じく解放が済んだ後に決着する約束を返す。
   *
   * @returns 解放が済んだ後に決着する約束。決着の後は、同じ名前のロックを取得できる。
   */
  release(): Promise<void>;
}

/**
 * 排他のロックを、待たずに取得する。
 *
 * @param name ロックの名前。同じ名前を使うタブの間で排他になる。
 * @returns 取得したロック。別のタブが保持している場合は `undefined`。
 * @throws {SampleError} `unavailable`: Web Locks API を使えない (安全なコンテキストでない場合など)。
 */
export function tryAcquireLock(name: string): Promise<HeldLock | undefined> {
  const locks = (navigator as { readonly locks?: LockManager }).locks;
  if (locks === undefined) {
    return Promise.reject(new SampleError('unavailable'));
  }
  return new Promise((resolve, reject) => {
    // `request` の約束は、コールバックが返す約束が決着し、ロックが解放された後に決着する。
    const released: Promise<unknown> = locks.request(
      name,
      { mode: 'exclusive', ifAvailable: true },
      (lock) => {
        if (lock === null) {
          resolve(undefined);
          return undefined;
        }
        // コールバックが返す約束が決着するまで、ロックは保持される。
        return new Promise<void>((release) =>
          resolve({
            release: () => {
              release();
              return released.then(() => undefined);
            },
          }),
        );
      },
    );
    released.catch(reject);
  });
}
