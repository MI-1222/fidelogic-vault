/**
 * 保管先と排他を組み合わせた、Vault の作成、読み込み、保存、施錠の手順。
 *
 * 排他は、開いてから施錠するまで保持する。別のタブは、その間は同じ Vault を開けない。
 *
 * 保存は次の順に行う。
 *
 * 1. 保管先を読み直し、その世代を `VaultSession.seal` の `expectedEpoch` に渡す。
 *    開いた時点の世代を渡すと、セッションの世代と常に一致するため、保管先の変化を検知できない。
 * 2. `seal` は、セッションの世代と一致しなければ `rollbackDetected` で拒否する。
 * 3. 保管先の置き換えで、世代が 1. から変わっていないことをもう一度確かめる。
 *
 * 2. と 3. は、ロックに従わない書き込み (別の実装、開発者ツール、バックアップからの復元など) への備えである。
 *
 * `seal` に成功した後に 3. の書き込みが失敗すると、セッションの世代だけが 1 つ進む。
 * 次の保存は、保管先がその時の世代のままである場合に限り、セッションの世代で `seal` し直す。
 * 保管先が変わっていれば、たまたまセッションと同じ世代でも `conflict` で拒否する。
 *
 * 同じ `OpenedVault` の保存は、呼び出しの順に 1 つずつ行う。
 * 前の保存が書き込む前に次の保存が保管先を読むと、`seal` が `rollbackDetected` で誤って失敗するためである。
 *
 * 検知には限界がある。
 *
 * - 読み込みより前に保管先が古い Vault へ差し替えられた場合は、検知できない。
 * - 照合するのは世代だけである。同じ世代の別の内容 (別の Vault、分岐したバックアップ) は区別できず、上書きする。
 */
import {
  type LockReason,
  readVaultMetadata,
  type VaultClient,
  type VaultMetadata,
  type VaultSession,
} from "../../src/index.ts";
import { SampleError } from "./errors.ts";
import type { VaultStore } from "./store.ts";
import { type HeldLock, tryAcquireLock } from "./vault-lock.ts";

/** 操作の対象。保管先と、その保管先の排他のロックの名前の組である。 */
export interface VaultTarget {
  readonly store: VaultStore;
  readonly lockName: string;
}

/** ロックを取得する。取れなければ `busy` で失敗する。 */
async function acquire(lockName: string): Promise<HeldLock> {
  const lock = await tryAcquireLock(lockName);
  if (lock === undefined) {
    throw new SampleError("busy");
  }
  return lock;
}

/** 保管先を置き換える。`SampleError` 以外の失敗は、`writeFailed` にする。 */
async function replaceOrFail(
  store: VaultStore,
  next: Uint8Array,
  expectedEpoch: bigint | null,
): Promise<void> {
  try {
    await store.replace(next, expectedEpoch);
  } catch (error) {
    throw error instanceof SampleError ? error : new SampleError("writeFailed", { cause: error });
  }
}

/**
 * 新しい Vault を作り、空の保管先に保管する。
 *
 * @param password マスターパスワード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
 * @param presentRecoveryCode リカバリーコードを利用者に示し、控えたことを確かめて決着する関数。
 *   決着するまで Vault を保管しない。コードの配列は決着の後に SDK がゼロで上書きする。
 * @throws {SampleError} `busy`、`alreadyExists`、`conflict`、`corrupted`、`unavailable`。
 *   `writeFailed`: 書き込みに失敗した。保管先は空のままで、示したリカバリーコードは使われない。
 */
export async function createStoredVault(
  client: VaultClient,
  target: VaultTarget,
  password: Uint8Array,
  presentRecoveryCode: (recoveryCode: Uint8Array<ArrayBuffer>) => Promise<void>,
): Promise<VaultMetadata> {
  let lock: HeldLock | undefined;
  try {
    lock = await acquire(target.lockName);
    if ((await target.store.read()) !== undefined) {
      throw new SampleError("alreadyExists");
    }
    const created = await client.createVault(password, presentRecoveryCode);
    await replaceOrFail(target.store, created.vault, null);
    return created.metadata;
  } finally {
    // SDK に渡す前に失敗した場合も、パスワードの配列を残さない。
    password.fill(0);
    await lock?.release();
  }
}

/** 排他を保持して開いた Vault。 */
export class OpenedVault {
  /** 施錠状態で開いたセッション。解錠と、エントリの操作に使う。 */
  readonly session: VaultSession;
  readonly #store: VaultStore;
  readonly #lock: HeldLock;
  /** `seal` に成功し、保管先への書き込みに失敗した時の、保管先の世代。 */
  #unstoredFrom: bigint | undefined;
  /** 最後に呼ばれた保存。失敗しても決着する。次の保存と施錠は、これの決着を待つ。 */
  #saving: Promise<void> = Promise.resolve();
  #closing: Promise<void> | undefined;

  private constructor(session: VaultSession, store: VaultStore, lock: HeldLock) {
    this.session = session;
    this.#store = store;
    this.#lock = lock;
  }

  /**
   * ロックを取得し、保管先の Vault を読み込んでセッションを開く。
   *
   * 失敗した場合は、ロックを解放してから失敗する。
   *
   * SDK が自動で施錠した場合 (無操作の期限、連続失敗、タブが隠れた、ページの離脱) は、`onLocked` を呼ぶ。
   * SDK は Worker を止めるだけで、ロックは解放しない。`onLocked` で {@link OpenedVault.close} を呼び、
   * ロックを解放する。`close` の `lock` は、SDK が行った施錠と同じ結果になる。
   * 期限と連続失敗では確認済みとして成功し、タブが隠れた場合とページの離脱では、成功を確認できなければ失敗する。
   *
   * @param onLocked 自動で施錠されたときに、理由とこの `OpenedVault` を渡して呼ぶ関数。
   *   `OpenedVault.close` を呼んだ後は、呼ばれない場合がある。例外は SDK が無視する。
   * @throws {SampleError} `busy`、`notFound`、`corrupted`、`unavailable`。SDK の失敗はそのまま伝える。
   */
  static async open(
    client: VaultClient,
    target: VaultTarget,
    onLocked: (reason: LockReason, vault: OpenedVault) => void,
  ): Promise<OpenedVault> {
    const lock = await acquire(target.lockName);
    try {
      const stored = await target.store.read();
      if (stored === undefined) {
        throw new SampleError("notFound");
      }
      // 通知は解錠の後にしか起きないため、`opened` は必ず代入済みである。
      let opened: OpenedVault | undefined;
      const session = await client.openVault(stored, {
        onLocked: (reason) => {
          if (opened !== undefined) {
            onLocked(reason, opened);
          }
        },
      });
      opened = new OpenedVault(session, target.store, lock);
      return opened;
    } catch (error) {
      await lock.release();
      throw error;
    }
  }

  /**
   * セッションの変更を保管先に保存する。
   *
   * 前に呼んだ保存が実行中なら、その決着を待ってから始める。
   *
   * @returns 保存した Vault の情報。
   * @throws {VaultError} `rollbackDetected`: 保管先の世代がセッションと異なる。保管先は変更しない。
   * @throws {SampleError} `conflict`: `seal` の後に保管先が変わった、保管先が空になった、
   *   または書き込みに失敗した後に保管先が変わった。保管先は変更しない。
   *   `corrupted`: 保管先を Vault として読めない。
   *   この 2 つの場合は、保管先が別の書き込みで変わっているため、施錠して開き直す。
   *   `writeFailed`: 書き込みに失敗した。保管先は変更していない。もう一度保存できる。
   *   `closed`: 施錠を始めた後に呼ばれた。
   */
  save(): Promise<VaultMetadata> {
    if (this.#closing !== undefined) {
      return Promise.reject(new SampleError("closed"));
    }
    const saving = this.#saving.then(() => this.#save());
    this.#saving = saving.then(
      () => undefined,
      () => undefined,
    );
    return saving;
  }

  async #save(): Promise<VaultMetadata> {
    const stored = await this.#store.read();
    if (stored === undefined) {
      throw new SampleError("conflict");
    }
    const storedEpoch = readVaultMetadata(stored).epoch;
    let sealEpoch = storedEpoch;
    if (this.#unstoredFrom !== undefined) {
      // セッションの世代は、保管先より 1 つ進んでいる。保管先が書き込みの失敗の時のままであることを確かめる。
      if (storedEpoch !== this.#unstoredFrom) {
        throw new SampleError("conflict");
      }
      sealEpoch = this.session.metadata.epoch;
    }
    const sealed = await this.session.seal(sealEpoch);
    try {
      await replaceOrFail(this.#store, sealed.vault, storedEpoch);
    } catch (error) {
      this.#unstoredFrom = storedEpoch;
      throw error;
    }
    this.#unstoredFrom = undefined;
    return sealed.metadata;
  }

  /**
   * セッションを施錠して破棄し、ロックを解放する。保存していない変更は失われる。
   * 施錠に失敗しても、ロックは解放する。決着の時点で、ロックの解放は済んでいる。
   *
   * 実行中と待機中の保存があれば、すべての決着を待ってから施錠する。保存の途中でロックを解放しないためである。
   * 重複した呼び出しは、最初の呼び出しと同じ結果になる。
   */
  close(): Promise<void> {
    this.#closing ??= (async () => {
      try {
        await this.#saving;
        await this.session.lock();
      } finally {
        await this.#lock.release();
      }
    })();
    return this.#closing;
  }
}
