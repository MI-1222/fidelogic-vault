/**
 * サンプルが使う保管先と、ロックの名前。
 *
 * 保管先ごとに別の Vault を 1 件保管し、別の名前のロックで排他にする。
 */
import { openIndexedDbStore } from './indexeddb-store.ts';
import { openOpfsStore } from './opfs-store.ts';
import type { VaultTarget } from './vault-service.ts';

/** IndexedDB のデータベースと、OPFS のディレクトリの名前。 */
export const STORAGE_NAME = 'fidelogic-vault-sample';
/** IndexedDB の保管先のロックの名前。 */
export const INDEXEDDB_LOCK_NAME = `${STORAGE_NAME}:indexeddb`;
/** OPFS の保管先のロックの名前。 */
export const OPFS_LOCK_NAME = `${STORAGE_NAME}:opfs`;

let indexedDb: Promise<VaultTarget> | undefined;
let opfs: Promise<VaultTarget> | undefined;

/** 開けなかった場合は、次の呼び出しで開き直す。 */
function cached(
  current: Promise<VaultTarget> | undefined,
  open: () => Promise<VaultTarget>,
  store: (value: Promise<VaultTarget> | undefined) => void,
): Promise<VaultTarget> {
  if (current !== undefined) {
    return current;
  }
  const opening = open();
  store(opening);
  opening.catch(() => store(undefined));
  return opening;
}

/** IndexedDB の保管先。 */
export function indexedDbTarget(): Promise<VaultTarget> {
  return cached(
    indexedDb,
    async () => ({
      store: await openIndexedDbStore(STORAGE_NAME),
      lockName: INDEXEDDB_LOCK_NAME,
    }),
    (value) => {
      indexedDb = value;
    },
  );
}

/** OPFS の保管先。 */
export function opfsTarget(): Promise<VaultTarget> {
  return cached(
    opfs,
    async () => ({
      store: await openOpfsStore(STORAGE_NAME),
      lockName: OPFS_LOCK_NAME,
    }),
    (value) => {
      opfs = value;
    },
  );
}
