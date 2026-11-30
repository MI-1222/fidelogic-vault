/**
 * 公開の API の引数の実行時の検査。
 *
 * 型に従わない呼び出しを、固定のメッセージの `TypeError` にする。
 * エンジンのメッセージは呼び出し元の値の名前を含みうるため、検査はその前に行う。
 */

/**
 * `value` が `null` でないオブジェクトであることを確かめる。配列は許し、関数は拒否する。
 *
 * @throws {TypeError} オブジェクトでない場合。
 */
export function assertObject(value: unknown): asserts value is object {
  if (typeof value !== "object" || value === null) {
    throw new TypeError("指定がオブジェクトではありません。");
  }
}

/**
 * 型付き配列の種類の名前を返す、`%TypedArray%.prototype[Symbol.toStringTag]` の getter。
 * 型付き配列でない値には `undefined` を返し、名前を偽ったオブジェクトや別の realm の配列も正しく判定する。
 */
const typedArrayName = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype) as object,
  Symbol.toStringTag,
)?.get as (this: unknown) => string | undefined;

/** `value` が `Uint8Array` (別の realm のものと派生を含む) かを返す。 */
export function isBytes(value: unknown): value is Uint8Array {
  return typedArrayName.call(value) === "Uint8Array";
}

/**
 * `value` が `Uint8Array` であることを確かめる。別の realm の `Uint8Array` と、`Buffer` などの派生も受け付ける。
 *
 * @throws {TypeError} `Uint8Array` でない場合 (他の型付き配列と `ArrayBuffer` を含む)。
 */
export function assertBytes(value: unknown): asserts value is Uint8Array {
  if (!isBytes(value)) {
    throw new TypeError("バイト列の指定が Uint8Array ではありません。");
  }
}

/**
 * `value` が関数であることを確かめる。
 *
 * @throws {TypeError} 関数でない場合。
 */
export function assertFunction(value: unknown): asserts value is (...args: never[]) => unknown {
  if (typeof value !== "function") {
    throw new TypeError("コールバックの指定が関数ではありません。");
  }
}
