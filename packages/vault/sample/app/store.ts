/**
 * Vault の保管先の共通の取り決め。
 *
 * 実装は IndexedDB (`indexeddb-store.ts`) と OPFS (`opfs-store.ts`) の 2 つである。
 * どちらも Vault を 1 件だけ保管し、置き換えは世代の照合を通った場合だけ行う。
 */
import { readVaultMetadata } from '../../src/index.ts';

/** 保管している Vault の世代。空なら `null`、Vault として読めなければ `"invalid"`。 */
export type StoredEpoch = bigint | null | 'invalid';

/** Vault を 1 件保管する保管先。 */
export interface VaultStore {
  /**
   * 保管している Vault を読む。
   *
   * @returns 呼び出し元が所有する複製。保管先が空なら `undefined`。
   * @throws {SampleError} `corrupted`: 保管先の内容を Vault として読めない。
   */
  read(): Promise<Uint8Array<ArrayBuffer> | undefined>;
  /**
   * 保管先の世代が `expectedEpoch` と一致する場合に限り、`next` に置き換える。
   *
   * 照合と置き換えの間に別の書き込みが入る余地は、実装ごとに異なる (各実装の doc を参照)。
   *
   * @param next 新しい Vault のバイト列。呼び出しの中で複製し、配列は変更しない。
   *   Vault のヘッダーとして読めなければならない。読めない値を置くと、以後の読み込みが `corrupted` で失敗するためである。
   *   `expectedEpoch` が `null` でなければ、世代は `expectedEpoch` より大きくなければならない。
   *   OPFS は新しい世代の面を読むため、世代が進まない置き換えは書き込めても読めない。
   * @param expectedEpoch 置き換える前の世代。`null` は保管先が空であることを求める。
   * @throws {RangeError} `next` をヘッダーとして読めないか、世代が `expectedEpoch` 以下である。保管先は変更しない。
   * @throws {SampleError} `conflict`: 世代が一致しない。保管先は変更しない。
   */
  replace(next: Uint8Array, expectedEpoch: bigint | null): Promise<void>;
}

/**
 * 置き換えの前提 (`next` をヘッダーとして読めることと、世代が `expectedEpoch` より大きいこと) を確かめる。
 *
 * @throws {RangeError} ヘッダーとして読めないか、世代が進んでいない。
 */
export function assertReplaceable(
  next: Uint8Array,
  expectedEpoch: bigint | null,
): void {
  const { epoch } = readVaultMetadata(next);
  if (expectedEpoch !== null && epoch <= expectedEpoch) {
    throw new RangeError(
      '置き換える Vault の世代が、置き換える前の世代より大きくありません。',
    );
  }
}

/**
 * 保管先から読んだ値の世代を求める。
 *
 * ヘッダーだけを読むため、本体が壊れていても世代は求まる。本体の検証は、解錠の認証で行われる。
 */
export function storedEpochOf(value: unknown): StoredEpoch {
  if (value === undefined) {
    return null;
  }
  if (!(value instanceof Uint8Array)) {
    return 'invalid';
  }
  try {
    return readVaultMetadata(value).epoch;
  } catch {
    return 'invalid';
  }
}
