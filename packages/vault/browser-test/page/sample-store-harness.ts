/**
 * サンプルの保管先と排他を、ページで直接呼び出すスクリプト。`test/store.html` が読み込む。
 *
 * Vault の代わりに、ヘッダーだけが正しい合成のバイト列を使う。保管先はヘッダーの世代だけを読むためである。
 * 作成と保存の手順 (`createStoredVault`、`OpenedVault`) は、Worker を使わない偽のクライアントで呼び出す。
 * 判定は Node.js のテストが行い、ここでは結果を集めるだけにする。
 */
import {
  type VaultClient,
  VaultError,
  type VaultMetadata,
} from '../../src/index.ts';
import { SampleError } from '../../sample/app/errors.ts';
import { openIndexedDbStore } from '../../sample/app/indexeddb-store.ts';
import { OPFS_FACE_NAMES, openOpfsStore } from '../../sample/app/opfs-store.ts';
import type { VaultStore } from '../../sample/app/store.ts';
import { STORAGE_NAME } from '../../sample/app/targets.ts';
import { type HeldLock, tryAcquireLock } from '../../sample/app/vault-lock.ts';
import {
  createStoredVault,
  OpenedVault,
} from '../../sample/app/vault-service.ts';

/** 合成の Vault の本体の長さ。 */
const BODY_LEN = 32;

/**
 * 世代 `epoch` の合成の Vault を作る。先頭の 14 バイトは Vault のヘッダーの形 (`FVAU`、版、暗号スイート、世代) で、
 * 本体は `marker` で埋める。
 */
function syntheticVault(epoch: number, marker: number): Uint8Array {
  const vault = new Uint8Array(14 + BODY_LEN).fill(marker);
  vault.set([0x46, 0x56, 0x41, 0x55, 1, 1]);
  new DataView(vault.buffer).setBigUint64(6, BigInt(epoch));
  return vault;
}

/** 失敗のコード。成功は `null`、`SampleError` 以外は名前を返す。 */
async function failureOf(operation: Promise<unknown>): Promise<string | null> {
  try {
    await operation;
    return null;
  } catch (error) {
    return error instanceof SampleError
      ? error.code
      : `${(error as Error).name}`;
  }
}

function openStore(kind: 'indexeddb' | 'opfs'): Promise<VaultStore> {
  return kind === 'indexeddb'
    ? openIndexedDbStore(STORAGE_NAME)
    : openOpfsStore(STORAGE_NAME);
}

const heldLocks = new Map<number, HeldLock>();
let nextLockId = 1;

/** 置き換えの操作。`[世代, 印, 期待する世代 (null は空)]` である。 */
type ReplaceOperation = readonly [number, number, number | null];

/** 偽のセッションの振る舞い。 */
interface FakeOptions {
  /** 施錠を失敗させる。 */
  readonly lockFails?: boolean;
  /** 最初の `seal` の直前に、排他を通らずに行う置き換え。 */
  readonly interleave?: ReplaceOperation;
}

/** 偽のセッションで開いた Vault と、セッションが受けた操作の記録。 */
const fakeVaults = new Map<
  number,
  { vault: OpenedVault; events: string[]; lockName: string }
>();
let nextFakeId = 1;

/** ロックを待たずに取得できるかを確かめる。取得できた場合は、すぐに解放する。 */
async function acquiredNow(name: string): Promise<boolean> {
  const lock = await tryAcquireLock(name);
  await lock?.release();
  return lock !== undefined;
}

/** 次のタスクまで待つ。Worker との往復の代わりである。 */
function nextTask(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * `OpenedVault` に渡す偽のクライアント。セッションは世代だけを持ち、`seal` は SDK と同じく、
 * 期待する世代がセッションと異なれば `rollbackDetected` で拒否し、一致すれば世代を 1 つ進めた合成の Vault を返す。
 * `seal` の結果と、施錠の時点の保管先の内容を `events` に記録する。
 */
function fakeClient(
  kind: 'indexeddb' | 'opfs',
  events: string[],
  options: FakeOptions,
): VaultClient {
  return {
    async openVault(stored: Uint8Array) {
      let epoch = new DataView(stored.buffer, stored.byteOffset).getBigUint64(
        6,
      );
      let interleave = options.interleave;
      const metadata = (): VaultMetadata => ({ version: 1, suiteId: 1, epoch });
      return {
        get metadata() {
          return metadata();
        },
        async seal(expectedEpoch: bigint) {
          if (interleave !== undefined) {
            const [next, marker, expected] = interleave;
            interleave = undefined;
            await (
              await openStore(kind)
            ).replace(
              syntheticVault(next, marker),
              expected === null ? null : BigInt(expected),
            );
          }
          await nextTask();
          if (expectedEpoch !== epoch) {
            events.push(`seal:${expectedEpoch}:rollbackDetected`);
            throw new VaultError('rollbackDetected');
          }
          epoch += 1n;
          events.push(`seal:${epoch}`);
          return {
            vault: syntheticVault(Number(epoch), 0xc0 + Number(epoch)),
            metadata: metadata(),
          };
        },
        async lock() {
          events.push(`lock:${await storeHarness.read(kind)}`);
          if (options.lockFails === true) {
            throw new Error('施錠の失敗。');
          }
        },
      };
    },
  } as unknown as VaultClient;
}

/**
 * `createStoredVault` に渡す偽のクライアント。`createVault` は、リカバリーコードを示す関数の決着を待ってから、
 * 世代 1 の合成の Vault を返す。パスワードの配列は変更しない (ゼロでの上書きが呼び出し元によることを確かめるため)。
 */
function fakeCreatingClient(): VaultClient {
  return {
    async createVault(
      _password: Uint8Array,
      presentRecoveryCode: (
        recoveryCode: Uint8Array<ArrayBuffer>,
      ) => Promise<void>,
    ) {
      await presentRecoveryCode(new Uint8Array(4).fill(0x52));
      return {
        vault: syntheticVault(1, 0xd1),
        metadata: { version: 1, suiteId: 1, epoch: 1n },
      };
    },
  } as unknown as VaultClient;
}

const storeHarness = {
  /** 保管先を開けるか。開けない場合は失敗のコード。 */
  async probe(kind: 'indexeddb' | 'opfs'): Promise<string | null> {
    return failureOf(openStore(kind));
  },

  /**
   * 置き換えの操作の列を実行し、各操作の結果と、その後に読んだ内容 (本体の印と世代) を返す。
   *
   * @param operations `[世代, 印, 期待する世代 (null は空)]` の列。
   */
  async replaceSequence(
    kind: 'indexeddb' | 'opfs',
    operations: readonly (readonly [number, number, number | null])[],
  ): Promise<{ failure: string | null; read: string | null }[]> {
    const store = await openStore(kind);
    const results: { failure: string | null; read: string | null }[] = [];
    for (const [epoch, marker, expected] of operations) {
      const failure = await failureOf(
        store.replace(
          syntheticVault(epoch, marker),
          expected === null ? null : BigInt(expected),
        ),
      );
      results.push({ failure, read: await this.read(kind) });
    }
    return results;
  },

  /** 保管先を読み、`世代:印` の形で返す。空なら `null`、失敗は `!コード`。 */
  async read(kind: 'indexeddb' | 'opfs'): Promise<string | null> {
    const store = await openStore(kind);
    try {
      const vault = await store.read();
      if (vault === undefined) {
        return null;
      }
      return `${new DataView(vault.buffer).getBigUint64(6)}:${vault[14]}`;
    } catch (error) {
      return `!${error instanceof SampleError ? error.code : (error as Error).name}`;
    }
  },

  /**
   * 置き換えの操作を同時に始め、各操作の結果と、すべての決着の後に読んだ内容を返す。
   *
   * @param operations `[世代, 印, 期待する世代 (null は空)]` の列。
   */
  async replaceConcurrently(
    kind: 'indexeddb' | 'opfs',
    operations: readonly (readonly [number, number, number | null])[],
  ): Promise<{ failures: (string | null)[]; read: string | null }> {
    const store = await openStore(kind);
    const failures = await Promise.all(
      operations.map(([epoch, marker, expected]) =>
        failureOf(
          store.replace(
            syntheticVault(epoch, marker),
            expected === null ? null : BigInt(expected),
          ),
        ),
      ),
    );
    return { failures, read: await this.read(kind) };
  },

  /**
   * 任意のバイト列への置き換えを 1 回行い、結果と、その後に読んだ内容を返す。
   *
   * @param bytes 置き換える値。Vault として読めない値を渡せる。
   */
  async replaceBytes(
    kind: 'indexeddb' | 'opfs',
    bytes: readonly number[],
    expected: number | null,
  ): Promise<{ failure: string | null; read: string | null }> {
    const store = await openStore(kind);
    const failure = await failureOf(
      store.replace(
        Uint8Array.from(bytes),
        expected === null ? null : BigInt(expected),
      ),
    );
    return { failure, read: await this.read(kind) };
  },

  /**
   * 偽のクライアントで `createStoredVault` を呼ぶ。
   *
   * @returns 失敗のコード (成功は `null`)、パスワードの配列がすべてゼロになったか、
   *   リカバリーコードを示している間に同じページでロックを取得できなかったか (示さなかった場合は `null`)、
   *   決着の直後に同じページでロックを取得できたか、決着の後に読んだ保管先の内容。
   */
  async createFake(
    kind: 'indexeddb' | 'opfs',
    lockName: string,
  ): Promise<{
    failure: string | null;
    passwordZeroed: boolean;
    heldWhilePresenting: boolean | null;
    reacquired: boolean;
    read: string | null;
  }> {
    const password = new Uint8Array(16).fill(0x70);
    let heldWhilePresenting: boolean | null = null;
    const failure = await failureOf(
      createStoredVault(
        fakeCreatingClient(),
        { store: await openStore(kind), lockName },
        password,
        async () => {
          heldWhilePresenting = !(await acquiredNow(lockName));
        },
      ),
    );
    return {
      failure,
      passwordZeroed: password.every((byte) => byte === 0),
      heldWhilePresenting,
      reacquired: await acquiredNow(lockName),
      read: await this.read(kind),
    };
  },

  /** 保管先を排他を通らずに空にする。 */
  async clear(kind: 'indexeddb' | 'opfs'): Promise<void> {
    if (kind === 'indexeddb') {
      const database = await new Promise<IDBDatabase>((resolve, reject) => {
        const request = indexedDB.open(STORAGE_NAME);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        await new Promise<void>((resolve, reject) => {
          const transaction = database.transaction('vaults', 'readwrite');
          transaction.objectStore('vaults').delete('default');
          transaction.oncomplete = () => resolve();
          transaction.onerror = () => reject(transaction.error);
        });
      } finally {
        database.close();
      }
      return;
    }
    const directory = await (
      await navigator.storage.getDirectory()
    ).getDirectoryHandle(STORAGE_NAME);
    for (const name of OPFS_FACE_NAMES) {
      await directory.removeEntry(name).catch(() => undefined);
    }
  },

  /**
   * 偽のセッションで、保管先の Vault を `OpenedVault.open` で開く。
   *
   * @returns 開いた Vault の識別子。失敗した場合はコード。
   */
  async openFake(
    kind: 'indexeddb' | 'opfs',
    lockName: string,
    options: FakeOptions = {},
  ): Promise<number | string> {
    const events: string[] = [];
    try {
      const vault = await OpenedVault.open(fakeClient(kind, events, options), {
        store: await openStore(kind),
        lockName,
      });
      const id = nextFakeId;
      nextFakeId += 1;
      fakeVaults.set(id, { vault, events, lockName });
      return id;
    } catch (error) {
      return error instanceof SampleError
        ? error.code
        : `${(error as Error).name}`;
    }
  },

  /** 保存を 1 回行い、失敗のコードを返す。成功は `null`。 */
  async save(id: number): Promise<string | null> {
    return failureOf(fakeVaults.get(id)!.vault.save());
  },

  /**
   * 保存を `saves` 回と施錠を、決着を待たずに続けて呼ぶ。施錠の後にもう 1 回保存を呼ぶ。
   *
   * @returns 各呼び出しの失敗のコード (保存、施錠、施錠の後の保存の順) と、
   *   すべての決着の直後に、同じページでロックを取得できたか。
   */
  async saveAndClose(
    id: number,
    saves: number,
  ): Promise<{ failures: (string | null)[]; reacquired: boolean }> {
    const { vault, lockName } = fakeVaults.get(id)!;
    const pending: Promise<unknown>[] = Array.from({ length: saves }, () =>
      vault.save(),
    );
    pending.push(vault.close());
    pending.push(vault.save());
    const failures = await Promise.all(
      pending.map((operation) => failureOf(operation)),
    );
    return { failures, reacquired: await acquiredNow(lockName) };
  },

  /**
   * 施錠する。
   *
   * @returns 失敗のコード (成功は `null`) と、決着の直後に、同じページでロックを取得できたか。
   */
  async close(
    id: number,
  ): Promise<{ failure: string | null; reacquired: boolean }> {
    const { vault, lockName } = fakeVaults.get(id)!;
    const failure = await failureOf(vault.close());
    return { failure, reacquired: await acquiredNow(lockName) };
  },

  /** 偽のセッションが受けた操作の記録。 */
  events(id: number): string[] {
    return [...fakeVaults.get(id)!.events];
  },

  /** ロックを待たずに取得する。取得できれば識別子、できなければ `null`。 */
  async acquire(name: string): Promise<number | null> {
    const lock = await tryAcquireLock(name);
    if (lock === undefined) {
      return null;
    }
    const id = nextLockId;
    nextLockId += 1;
    heldLocks.set(id, lock);
    return id;
  },

  /** 取得したロックを解放する。2 回呼んでも失敗しない。 */
  async release(id: number): Promise<void> {
    const lock = heldLocks.get(id);
    await lock?.release();
    await lock?.release();
    heldLocks.delete(id);
  },

  /** 取得したロックを解放し、その決着の直後に、同じ名前のロックを待たずに取得できたかを返す。 */
  async releaseAndAcquire(id: number, name: string): Promise<boolean> {
    await heldLocks.get(id)!.release();
    heldLocks.delete(id);
    return acquiredNow(name);
  },
};

export type StoreHarness = typeof storeHarness;

(globalThis as { storeHarness?: StoreHarness }).storeHarness = storeHarness;
