/**
 * IndexedDB の保管先。
 *
 * 世代の照合と置き換えを 1 つの `readwrite` トランザクションで行う。
 * トランザクションは、照合と置き換えの間に別の書き込みが入らないことを保証する。
 * 一方で、`await` で処理を待つと自動でコミットされるため、`VaultSession.seal` の待機をまたいで保持できない。
 * 保存の手順 (`vault-service.ts`) は、Web Locks API の排他の中で読み直し、`seal` の後にこの照合で書き込む。
 */
import { SampleError } from './errors.ts';
import { assertReplaceable, storedEpochOf, type VaultStore } from './store.ts';

const DATABASE_VERSION = 1;
const OBJECT_STORE = 'vaults';
const VAULT_KEY = 'default';

/** 要求の完了を待つ。 */
function settle<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = (): void => resolve(request.result);
    request.onerror = (): void => reject(request.error);
  });
}

/** トランザクションの完了を待つ。中止された場合は拒否する。 */
function completion(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = (): void => resolve();
    transaction.onabort = (): void => reject(transaction.error);
    transaction.onerror = (): void => reject(transaction.error);
  });
}

/** データベースを開く。初回は保管用のオブジェクトストアを作る。 */
function openDatabase(name: string): Promise<IDBDatabase> {
  const request = indexedDB.open(name, DATABASE_VERSION);
  request.onupgradeneeded = (): void => {
    request.result.createObjectStore(OBJECT_STORE);
  };
  return settle(request);
}

/**
 * IndexedDB の保管先を開く。
 *
 * @param databaseName データベースの名前。
 * @throws {SampleError} `unavailable`: IndexedDB を使えない。
 */
export async function openIndexedDbStore(
  databaseName: string,
): Promise<VaultStore> {
  let database: IDBDatabase;
  try {
    database = await openDatabase(databaseName);
  } catch {
    throw new SampleError('unavailable');
  }

  return {
    async read() {
      const transaction = database.transaction(OBJECT_STORE, 'readonly');
      const value: unknown = await settle(
        transaction.objectStore(OBJECT_STORE).get(VAULT_KEY),
      );
      if (value === undefined) {
        return undefined;
      }
      if (storedEpochOf(value) === 'invalid') {
        throw new SampleError('corrupted');
      }
      return (value as Uint8Array).slice();
    },

    async replace(next, expectedEpoch) {
      assertReplaceable(next, expectedEpoch);
      const copy = next.slice();
      // 保存した直後にブラウザが終了しても失われないように、書き込みの永続化を待ってから完了させる。
      const transaction = database.transaction(OBJECT_STORE, 'readwrite', {
        durability: 'strict',
      });
      const done = completion(transaction);
      const store = transaction.objectStore(OBJECT_STORE);
      let conflicted = false;
      const current = store.get(VAULT_KEY);
      current.onsuccess = (): void => {
        // トランザクションが有効な間 (このコールバックの中) に、照合と置き換えを続けて行う。
        if (storedEpochOf(current.result) !== expectedEpoch) {
          conflicted = true;
          transaction.abort();
          return;
        }
        store.put(copy, VAULT_KEY);
      };
      try {
        await done;
      } catch (error) {
        if (conflicted) {
          throw new SampleError('conflict');
        }
        throw error;
      }
    },
  };
}
