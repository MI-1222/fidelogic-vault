// 公開の型が使う `Disposable` の定義を、利用側の `lib` の指定に頼らず読み込ませる。
/// <reference lib="esnext.disposable" preserve="true" />
/**
 * `@fidelogic/vault` の公開の API。
 *
 * {@link VaultClient} がコンパイル済みのモジュールを保持し、Vault の作成と読み込みを行う。
 * 読み込んだ Vault は {@link VaultSession} として扱い、1 件のセッションが 1 つの Worker を占有する。
 *
 * 秘密 (パスワード、リカバリーコード、秘密のフィールドの値) は `Uint8Array` で受け渡す。
 * 受け取った秘密の配列は呼び出しの中でゼロで上書きし、返す秘密はコールバックの終了時にゼロで上書きする。
 * 消去を扱う範囲は `Uint8Array` の上書きまでで、呼び出し元が作った文字列や DOM への反映は含まない。
 * 確かめた範囲は、リポジトリの `docs/assurance-scope.md` にある。
 *
 * 失敗は次の型で通知する。
 *
 * - {@link VaultError}: Wasm が操作を拒否した。セッションは使い続けられる。
 * - `SessionWorkerError`: Worker の起動、故障、施錠の失敗。
 * - `VaultLoadError`: Wasm の取得とコンパイルの失敗。
 * - `TypeError` と `RangeError`: 引数の誤り。要求は送らない。
 *
 * @example
 * ```ts
 * const client = await VaultClient.load({ integrity: "sha384-..." });
 * await using session = await client.openVault(storedBytes);
 * await session.unlockWithPassword(passwordBytes);
 * for (const entry of await session.listEntries()) {
 *   if (entry.secretFields.password) {
 *     await session.withSecretField(entry.entryId, "password", (value) => copyToClipboard(value));
 *   }
 * }
 * const sealed = await session.seal(readVaultMetadata(await loadStoredBytes()).epoch);
 * await store(sealed.vault);
 * ```
 */
import { assertBytes, assertFunction, assertObject } from "./arguments.ts";
import {
  decodeEntryList,
  ENTRY_ID_LEN,
  encodeEntryFields,
  type EntryFields,
  type EntrySummary,
  formatEntryId,
  parseEntryId,
  readVaultMetadata,
  type SecretFieldName,
  secretFieldTag,
  type VaultMetadata,
} from "./codec.ts";
import { VaultError, vaultErrorOf } from "./errors.ts";
import { startGuard } from "./guard.ts";
import { loadVaultModule, type VaultModuleSource } from "./load.ts";
import type { TimingConfig, WorkerPort } from "./protocol.ts";
import { assertTimeouts, SessionWorker } from "./session-worker.ts";

/** {@link VaultClient.load} の指定。 */
export interface VaultClientOptions {
  /**
   * Worker の生成。省略した場合は、同じディレクトリの `worker.js` を ES モジュールの Worker として起動する。
   * Node.js では、`@fidelogic/vault/node` の `createNodeWorker` を渡す。
   */
  readonly createWorker?: () => WorkerPort;
  /** Worker の初期化の応答を待つ上限 (ミリ秒)。0 以上 2,147,483,647 以下の整数。省略した場合は 10,000。 */
  readonly startTimeoutMs?: number;
  /** 施錠の応答を待つ上限 (ミリ秒)。範囲は同じで、省略した場合は 10,000。解錠の鍵導出より長くする。 */
  readonly lockTimeoutMs?: number;
  /** Vault の作成の応答を待つ上限 (ミリ秒)。範囲は同じで、省略した場合は 10,000。 */
  readonly createTimeoutMs?: number;
}

/** セッションが施錠された理由。`expired` は、無操作の期限か再認証の連続失敗である。 */
export type LockReason = "expired" | "hidden" | "pagehide";

/**
 * {@link VaultClient.openVault} の指定。時間はミリ秒で、省略した項目は既定を使う。
 *
 * 期限の判定と施錠は Wasm が行う。SDK は 1 秒ごとに経過時間を通知するため、施錠は期限から最大で約 1 秒遅れる。
 * ブラウザがタブのタイマーを抑制している間は、通知が遅れ、施錠もその分だけ遅れる。
 * タブが前面に戻ると、溜まった経過をすぐに通知する。
 */
export interface OpenVaultOptions {
  /** 無操作で施錠するまでの時間。1 以上 `Number.MAX_SAFE_INTEGER` 以下の整数。既定は 300,000 (5 分)。 */
  readonly idleLimitMs?: number;
  /** 再認証から特権操作 (パスワードの変更と Slot 1 の追加・削除) を許可する時間。範囲は同じで、既定は 60,000。 */
  readonly reauthWindowMs?: number;
  /** 再認証の連続失敗がこの回数に達すると施錠する。1 以上 4,294,967,295 以下の整数。既定は 5。 */
  readonly maxReauthFailures?: number;
  /** `true` の場合、特権操作を 1 回許可するたびに再認証を使い切る。既定は `false`。 */
  readonly singleUseReauth?: boolean;
  /** `true` の場合、タブが隠れたときにすぐ施錠する。ページの離脱 (`pagehide`) では、この指定によらず施錠する。既定は `false`。 */
  readonly lockOnHidden?: boolean;
  /**
   * セッションが、{@link VaultSession.lock} によらずに施錠されたときに呼ぶ。Worker は停止している。
   * 施錠した後は、{@link VaultClient.openVault} で開き直す。例外は無視する。
   */
  readonly onLocked?: (reason: LockReason) => void;
}

/** 検査した {@link OpenVaultOptions}。 */
interface SessionSettings {
  readonly timing: TimingConfig;
  readonly lockOnHidden: boolean;
  readonly onLocked: ((reason: LockReason) => void) | undefined;
}

/** Slot 1 の salt の長さ (バイト)。 */
const PRF_SALT_LEN = 32;
const DEFAULT_IDLE_LIMIT_MS = 300_000;
const DEFAULT_REAUTH_WINDOW_MS = 60_000;
const DEFAULT_MAX_REAUTH_FAILURES = 5;
const MAX_U32 = 0xffff_ffff;

/** 省略するか、1 以上 `max` 以下の整数である値を調べる。範囲外の場合は `reject` の例外を送出する。 */
function readCount(
  value: unknown,
  fallback: number,
  max: number,
  reject: () => RangeError,
): number {
  if (value === undefined) {
    return fallback;
  }
  if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > max) {
    throw reject();
  }
  return value as number;
}

/** 省略するか、真偽値である値を調べる。 */
function readFlag(value: unknown): boolean {
  if (value !== undefined && typeof value !== "boolean") {
    throw new TypeError("真偽値の指定が不正です。");
  }
  return value === true;
}

/**
 * 指定を調べて、値を写し取る。呼び出しの後に指定のオブジェクトが変わっても影響を受けないようにする。
 *
 * @throws {TypeError} 型の誤り。
 * @throws {RangeError} 時間と回数の範囲外。
 */
function readSettings(options: unknown): SessionSettings {
  assertObject(options);
  const given = options as OpenVaultOptions;
  const { onLocked } = given;
  if (onLocked !== undefined) {
    assertFunction(onLocked);
  }
  return {
    timing: {
      idleLimit: BigInt(
        readCount(
          given.idleLimitMs,
          DEFAULT_IDLE_LIMIT_MS,
          Number.MAX_SAFE_INTEGER,
          () => new RangeError("無操作の上限の指定が範囲外です。"),
        ),
      ),
      reauthWindow: BigInt(
        readCount(
          given.reauthWindowMs,
          DEFAULT_REAUTH_WINDOW_MS,
          Number.MAX_SAFE_INTEGER,
          () => new RangeError("再認証の有効期間の指定が範囲外です。"),
        ),
      ),
      failureLimit: readCount(
        given.maxReauthFailures,
        DEFAULT_MAX_REAUTH_FAILURES,
        MAX_U32,
        () => new RangeError("再認証の連続失敗の上限の指定が範囲外です。"),
      ),
      singleUse: readFlag(given.singleUseReauth),
    },
    lockOnHidden: readFlag(given.lockOnHidden),
    onLocked,
  };
}

/**
 * Slot 1 (WebAuthn PRF) に使う salt を、乱数で作る。32 バイトで、秘密ではない。
 *
 * 登録時の `prf.eval.first` と {@link VaultSession.addPrfSlot} に、同じ値を渡す。
 * 保存した Vault から取り出す場合は {@link VaultSession.prfSalt} を使う。
 *
 * @throws {TypeError} 実行環境に `crypto.getRandomValues` が無い場合。
 */
export function generatePrfSalt(): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(PRF_SALT_LEN));
}

/** 作成した Vault。 */
export interface CreatedVault {
  /** 保管する Vault のバイト列。 */
  readonly vault: Uint8Array<ArrayBuffer>;
  readonly metadata: VaultMetadata;
}

/** 保存の結果。 */
export interface SealedVault {
  /** 世代を進めた Vault のバイト列。 */
  readonly vault: Uint8Array<ArrayBuffer>;
  /** 進めた後の世代を含む情報。 */
  readonly metadata: VaultMetadata;
}

/** {@link VaultSession.upsertEntry} の指定。 */
export interface UpsertEntryOptions {
  /** 更新するエントリの識別子。省略した場合は追加する。 */
  readonly entryId?: string;
  /** 現在時刻 (Unix 秒)。`u64` の範囲。省略した場合は `Date.now()` から求める。 */
  readonly now?: bigint;
}

const SUCCESS = 0;

/** コンストラクタを、このモジュールの中からだけ呼べるようにする印。 */
const INTERNAL = Symbol("internal");

/** 状態コードが成功でなければ、{@link VaultError} を送出する。 */
function assertSuccess(status: number): void {
  if (status !== SUCCESS) {
    throw vaultErrorOf(status);
  }
}

/** 値が無いか、取り決めに合わない成功の応答を表す。 */
function internalError(): VaultError {
  return new VaultError("internalError");
}

/** Wasm が返した Vault のヘッダーを読む。読めない場合は `internalError` にする。 */
function metadataOf(vault: Uint8Array | undefined): VaultMetadata {
  if (vault === undefined) {
    throw internalError();
  }
  try {
    return readVaultMetadata(vault);
  } catch {
    throw internalError();
  }
}

/** 施錠し、その失敗を無視する。先に起きた失敗を置き換えないために使う。 */
async function lockQuietly(worker: SessionWorker): Promise<void> {
  try {
    await worker.lock();
  } catch {
    // Worker は停止している。
  }
}

/**
 * コンパイル済みの `profile-vault` のモジュールを保持し、Vault の作成と読み込みを行う。
 *
 * モジュールは Worker の間で共有し、インスタンスは Worker ごとに作る。
 */
export class VaultClient {
  readonly #module: WebAssembly.Module;
  readonly #options: VaultClientOptions;

  private constructor(token: symbol, module: WebAssembly.Module, options: VaultClientOptions) {
    if (token !== INTERNAL) {
      throw new TypeError("VaultClient は VaultClient.load で作る必要があります。");
    }
    this.#module = module;
    this.#options = options;
  }

  /**
   * モジュールを読み込み、クライアントを作る。
   *
   * @param source 読み込みの指定。`loadVaultModule` と同じである。
   * @throws {TypeError} 指定がオブジェクトでない場合、`createWorker` が関数でない場合と、`integrity` の誤り。取得しない。
   * @throws {RangeError} 上限の時間の指定が範囲外の場合。取得しない。
   * @throws {VaultLoadError} `fetchFailed`, `invalidModule`。
   */
  static async load(
    source: VaultModuleSource,
    options: VaultClientOptions = {},
  ): Promise<VaultClient> {
    assertObject(options);
    assertTimeouts(options);
    // 呼び出しの後に指定のオブジェクトが変わっても影響を受けないように、値を写し取る。
    const { createWorker, startTimeoutMs, lockTimeoutMs, createTimeoutMs } = options;
    // 関数でない値は Worker の起動の失敗と区別できなくなるため、ここで拒否する。
    if (createWorker !== undefined) {
      assertFunction(createWorker);
    }
    const module = await loadVaultModule(source);
    return new VaultClient(INTERNAL, module, {
      createWorker,
      startTimeoutMs,
      lockTimeoutMs,
      createTimeoutMs,
    });
  }

  /**
   * マスターパスワードから、エントリの無い新しい Vault を作る。セッションは開かない。
   *
   * リカバリーコード (ASCII の 35 文字) は `useRecoveryCode` に渡し、その終了 (戻り値の約束の決着) の後にゼロで上書きする。
   * `useRecoveryCode` が例外を送出するか拒否した場合は、Vault を返さずにその例外で失敗する。
   * 利用者にコードを控えてもらう前に Vault を保管しないためである。
   *
   * @param password 正準化前のマスターパスワード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `password` が `Uint8Array` でない場合と、`useRecoveryCode` が関数でない場合。
   * @throws {VaultError} `invalidParameter`: パスワードが UTF-8 でないか、正準化で拒否された。他に `executionFailed`, `systemError`。
   * @throws {SessionWorkerError} `startFailed`, `crashed`, `allocationFailed`, `timedOut`。
   */
  async createVault(
    password: Uint8Array,
    useRecoveryCode: (recoveryCode: Uint8Array<ArrayBuffer>) => unknown,
  ): Promise<CreatedVault> {
    assertBytes(password);
    try {
      assertFunction(useRecoveryCode);
    } catch (error) {
      password.fill(0);
      throw error;
    }
    const { createWorker, startTimeoutMs, createTimeoutMs } = this.#options;
    const reply = await SessionWorker.createVault(
      { module: this.#module, createWorker, startTimeoutMs, createTimeoutMs },
      password,
    );
    const { recoveryCode } = reply;
    try {
      assertSuccess(reply.status);
      const metadata = metadataOf(reply.vault);
      if (reply.vault === undefined || recoveryCode === undefined) {
        throw internalError();
      }
      await useRecoveryCode(recoveryCode);
      return { vault: reply.vault, metadata };
    } finally {
      recoveryCode?.fill(0);
    }
  }

  /**
   * Vault のバイト列を読み込み、施錠状態のセッションを開く。セッションごとに Worker を 1 つ起動する。
   *
   * 失敗した場合は、起動した Worker を停止してから失敗する。
   *
   * @param vault Vault のバイト列。複製して渡し、配列は変更しない。
   * @param options 時間に関する設定など。解錠した後に、無操作の期限とページの出来事を見張る。
   * @throws {TypeError} `vault` が `Uint8Array` でない場合と、`options` の型の誤り。Worker は起動しない。
   * @throws {RangeError} `options` の時間と回数が範囲外の場合。Worker は起動しない。
   * @throws {VaultError} `executionFailed`: 形式の誤り。他に `invalidParameter` (Wasm の上限を超える鍵導出のパラメータ)、
   *   `invalidState`、`unsupportedVersion`。長さ 0 の入力は、Wasm が拒否し、`internalError` になる。
   * @throws {SessionWorkerError} `startFailed`, `crashed`, `allocationFailed`。
   */
  async openVault(vault: Uint8Array, options: OpenVaultOptions = {}): Promise<VaultSession> {
    assertBytes(vault);
    const settings = readSettings(options);
    // Worker の起動を待つ間に呼び出し元が配列を変えても、開く内容とヘッダーの情報が食い違わないように、先に複製する。
    // `Buffer.prototype.slice` は複製ではなくビューを返すため、`new Uint8Array(...)` で確実に複製する。
    const snapshot = new Uint8Array(vault);
    const { createWorker, startTimeoutMs, lockTimeoutMs } = this.#options;
    // セッションは、Worker の後に作る。期限の通知は、解錠の後にしか起きない。
    const expiry: { notify?: () => void } = {};
    const worker = await SessionWorker.start({
      module: this.#module,
      createWorker,
      startTimeoutMs,
      lockTimeoutMs,
      onExpired: () => expiry.notify?.(),
    });
    try {
      assertSuccess(await worker.open(snapshot, settings.timing));
      return createSession(worker, metadataOf(snapshot), settings, expiry);
    } catch (error) {
      await lockQuietly(worker);
      throw error;
    }
  }
}

/** {@link VaultSession} を作る。{@link VaultSession} の静的初期化で設定する。 */
let createSession: (
  worker: SessionWorker,
  metadata: VaultMetadata,
  settings: SessionSettings,
  expiry: { notify?: () => void },
) => VaultSession;

/**
 * 1 件の Vault のセッション。{@link VaultClient.openVault} で作る。
 *
 * 操作は送った順に処理される。Wasm が操作を拒否した場合 ({@link VaultError}) は、セッションを使い続けられる。
 * Worker が故障した場合 (`SessionWorkerError` の `crashed`) は、セッションは失われている。
 * 使い終えたら {@link VaultSession.lock} を呼ぶ。`close()` と `Symbol.asyncDispose` は、その別名である。
 * `Symbol.asyncDispose` は、実行環境に `Symbol.asyncDispose` がある場合に限り定義する。
 *
 * 変更 (追加、更新、削除) はセッションの中にだけ反映し、保管するバイト列は {@link VaultSession.seal} で取り出す。
 *
 * 解錠した後は、無操作の期限とページの出来事を見張る ({@link OpenVaultOptions})。
 * 期限か再認証の連続失敗で施錠すると、Worker を停止する。以後の操作は `closed` で失敗し、
 * {@link OpenVaultOptions.onLocked} が呼ばれる。続けて使う場合は、Vault を開き直す。
 * マスターパスワードの変更と、Slot 1 (WebAuthn PRF) の追加・削除は、
 * {@link VaultSession.reauthWithPassword} などで再認証した後の、一定の時間だけ許可する。
 */
export class VaultSession {
  declare readonly [Symbol.asyncDispose]: () => Promise<void>;

  readonly #worker: SessionWorker;
  readonly #settings: SessionSettings;
  #metadata: VaultMetadata;
  #stopGuard: (() => void) | undefined;

  static {
    createSession = (worker, metadata, settings, expiry): VaultSession =>
      new VaultSession(INTERNAL, worker, metadata, settings, expiry);
  }

  private constructor(
    token: symbol,
    worker: SessionWorker,
    metadata: VaultMetadata,
    settings: SessionSettings,
    expiry: { notify?: () => void },
  ) {
    if (token !== INTERNAL) {
      throw new TypeError("VaultSession は VaultClient.openVault で作る必要があります。");
    }
    this.#worker = worker;
    this.#metadata = metadata;
    this.#settings = settings;
    expiry.notify = (): void => {
      this.#stopWatching();
      this.#notifyLocked("expired");
    };
  }

  /** 見張りを止める。 */
  #stopWatching(): void {
    this.#stopGuard?.();
    this.#stopGuard = undefined;
  }

  #notifyLocked(reason: LockReason): void {
    try {
      this.#settings.onLocked?.(reason);
    } catch {
      // 通知先の例外で、施錠の処理を妨げない。
    }
  }

  /** 解錠の後に、見張りを始める。 */
  #watch(): void {
    this.#stopGuard ??= startGuard(
      this.#settings.lockOnHidden,
      (delta) => this.#worker.elapse(delta),
      (reason) => {
        void this.lock().then(
          () => this.#notifyLocked(reason),
          () => this.#notifyLocked(reason),
        );
      },
    );
  }

  /** 開いた時点のヘッダーの情報。保存に成功すると、進めた後の世代に変わる。 */
  get metadata(): VaultMetadata {
    return this.#metadata;
  }

  /**
   * マスターパスワードで解錠する。
   *
   * @param password 正準化前のパスワード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `password` が `Uint8Array` でない場合。
   * @throws {VaultError} `authenticationFailed`: 認証の失敗。`invalidState`: 施錠状態でない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async unlockWithPassword(password: Uint8Array): Promise<void> {
    assertBytes(password);
    assertSuccess(await this.#worker.unlockPassword(password));
    this.#watch();
  }

  /**
   * リカバリーコードで解錠する。
   *
   * @param code 利用者が入力したコード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `code` が `Uint8Array` でない場合。
   * @throws {VaultError} `authenticationFailed`: 認証の失敗。`invalidState`: 施錠状態でない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async unlockWithRecoveryCode(code: Uint8Array): Promise<void> {
    assertBytes(code);
    assertSuccess(await this.#worker.unlockRecoveryCode(code));
    this.#watch();
  }

  /**
   * WebAuthn PRF の出力で解錠する。出力は、{@link VaultSession.prfSalt} の salt を `eval.first` に渡して得た値である。
   *
   * 出力は正準化せずに使う。32 バイト未満の出力と、別のパスキーの出力は、認証の失敗として区別しない。
   * 認証器と OS、ブラウザの内部にある出力の複製は、この SDK では消せない。
   *
   * @param prfOutput PRF の出力。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `prfOutput` が `Uint8Array` でない場合。
   * @throws {VaultError} `authenticationFailed`: 認証の失敗 (出力の長さの不正と、Slot 1 の不在や破損を含む)。
   *   `invalidState`: 施錠状態でない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async unlockWithPrf(prfOutput: Uint8Array): Promise<void> {
    assertBytes(prfOutput);
    assertSuccess(await this.#worker.unlockPrf(prfOutput));
    this.#watch();
  }

  /**
   * 施錠中のセッションの、Slot 1 の salt を取得する。WebAuthn の `prf.eval.first` に渡して、PRF の出力を得る。
   *
   * salt は Vault のファイルに平文で入っており、秘密ではない。
   *
   * @returns salt (32 バイト)。
   * @throws {VaultError} `invalidState`: 施錠状態でないか、Slot 1 が無いか使えない。
   *   `internalError`: salt の長さが取り決めと合わない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async prfSalt(): Promise<Uint8Array<ArrayBuffer>> {
    const { status, salt } = await this.#worker.prfSalt();
    assertSuccess(status);
    if (salt?.length !== PRF_SALT_LEN) {
      throw internalError();
    }
    return salt;
  }

  /**
   * 解錠したセッションを、マスターパスワードで再認証する。成功すると、再認証の有効期間が始まる。
   *
   * 連続して失敗した回数が上限 ({@link OpenVaultOptions.maxReauthFailures}) に達すると、セッションを施錠する。
   *
   * @param password 正準化前のパスワード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `password` が `Uint8Array` でない場合。
   * @throws {VaultError} `authenticationFailed`: 認証の失敗。`invalidState`: 解錠していない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async reauthWithPassword(password: Uint8Array): Promise<void> {
    assertBytes(password);
    assertSuccess(await this.#worker.reauthPassword(password));
  }

  /**
   * 解錠したセッションを、リカバリーコードで再認証する。結果の扱いは {@link VaultSession.reauthWithPassword} と同じである。
   *
   * @param code 利用者が入力したコード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `code` が `Uint8Array` でない場合。
   * @throws {VaultError} `authenticationFailed`: 認証の失敗。`invalidState`: 解錠していない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async reauthWithRecoveryCode(code: Uint8Array): Promise<void> {
    assertBytes(code);
    assertSuccess(await this.#worker.reauthRecoveryCode(code));
  }

  /**
   * マスターパスワードを変える。直前の再認証から {@link OpenVaultOptions.reauthWindowMs} の間だけ実行できる。
   *
   * DEK は変えず、Slot 0 だけを作り直す。リカバリーコードと、エントリの内容は変わらない。
   * 変更はセッションの中にだけ反映するため、{@link VaultSession.seal} で取り出して保管する。
   * 変更の前に保管した Vault と古いパスワードがあれば、変更の後の内容も復号できる。
   *
   * @param newPassword 正準化前の新しいパスワード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @throws {TypeError} `newPassword` が `Uint8Array` でない場合。
   * @throws {VaultError} `invalidState`: 再認証が無いか、有効期間の外、解錠していない。要求の中身は処理しない。
   *   `invalidParameter`: 正準化での拒否か、容量の超過。他に `executionFailed`, `systemError`。失敗した場合は、Vault も再認証も変わらない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async changePassword(newPassword: Uint8Array): Promise<void> {
    assertBytes(newPassword);
    assertSuccess(await this.#worker.changePassword(newPassword));
  }

  /**
   * Slot 1 (WebAuthn PRF) を追加する。既にある場合は置き換える。直前の再認証から {@link OpenVaultOptions.reauthWindowMs} の間だけ実行できる。
   *
   * DEK は変えず、Slot 1 だけを作り直す。Slot 0 と Slot 2 は変わらない。
   * 変更はセッションの中にだけ反映するため、{@link VaultSession.seal} で取り出して保管する。
   * `salt` は {@link generatePrfSalt} で作り、登録時の `prf.eval.first` に渡した値と同じものにする。
   * 登録の直後に、保管した Vault を {@link VaultSession.unlockWithPrf} で解錠できることを確かめるとよい。
   *
   * @param prfOutput 登録時の PRF の出力 (32 バイト以上)。結果によらず、呼び出しの中でゼロで上書きする。
   * @param salt PRF の評価に使った salt (32 バイト)。複製して渡し、配列は変更しない。
   * @throws {TypeError} `prfOutput` か `salt` が `Uint8Array` でない場合。要求は送らない。
   * @throws {VaultError} `invalidState`: 再認証が無いか、有効期間の外、解錠していない。要求の中身は処理しない。
   *   `invalidParameter`: 出力か salt の長さの不正。他に `executionFailed`, `systemError`。失敗した場合は、Vault も再認証も変わらない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async addPrfSlot(prfOutput: Uint8Array, salt: Uint8Array): Promise<void> {
    assertBytes(prfOutput);
    try {
      assertBytes(salt);
    } catch (error) {
      prfOutput.fill(0);
      throw error;
    }
    assertSuccess(await this.#worker.addPrfSlot(prfOutput, salt));
  }

  /**
   * Slot 1 (WebAuthn PRF) を取り除く。直前の再認証から {@link OpenVaultOptions.reauthWindowMs} の間だけ実行できる。
   *
   * Slot 1 が無い場合は、Vault を変えずに成功する。
   * 変更はセッションの中にだけ反映するため、{@link VaultSession.seal} で取り出して保管する。
   *
   * @throws {VaultError} `invalidState`: 再認証が無いか、有効期間の外、解錠していない。
   *   取り除くと、健全な Slot 0 と Slot 2 がどちらも残らない場合も同じである。他に `executionFailed`, `systemError`。
   *   失敗した場合は、Vault も再認証も変わらない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async removePrfSlot(): Promise<void> {
    assertSuccess(await this.#worker.removePrfSlot());
  }

  /**
   * 全エントリの要約を、Vault の記録順に取得する。秘密のフィールドは有無だけを含む。
   *
   * @throws {VaultError} `invalidState`: 解錠していない。`executionFailed`: エントリを解釈できない。
   *   `systemError`: 出力の領域を確保できない。`internalError`: 一覧の形が取り決めと合わない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async listEntries(): Promise<EntrySummary[]> {
    const { status, list } = await this.#worker.listEntries();
    try {
      assertSuccess(status);
      if (list === undefined) {
        throw internalError();
      }
      try {
        return decodeEntryList(list);
      } catch {
        throw internalError();
      }
    } finally {
      list?.fill(0);
    }
  }

  /**
   * 1 件のエントリの秘密のフィールド 1 つを取得し、`use` に渡す。
   *
   * 値 (UTF-8) は `use` の終了 (戻り値の約束の決着) の後に、結果によらずゼロで上書きする。
   * `use` の外へ値を持ち出す場合は、呼び出し元が複製して管理する。
   *
   * @param entryId 一覧の `entryId`。
   * @returns `use` の戻り値 (約束の場合は、その値)。
   * @throws {TypeError} `entryId` の書式の誤りと、`use` が関数でない場合。要求は送らない。
   * @throws {RangeError} `field` が `password`、`totp`、`notes` のいずれでもない場合。要求は送らない。
   * @throws {VaultError} `invalidParameter`: 存在しないエントリか、値の無いフィールド。`invalidState`: 解錠していない。
   *   `executionFailed`: エントリを解釈できない。`systemError`: 出力の領域を確保できない。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async withSecretField<T>(
    entryId: string,
    field: SecretFieldName,
    use: (value: Uint8Array<ArrayBuffer>) => T | PromiseLike<T>,
  ): Promise<Awaited<T>> {
    const id = parseEntryId(entryId);
    const tag = secretFieldTag(field);
    assertFunction(use);
    const { status, value } = await this.#worker.getSecretField(id, tag);
    try {
      assertSuccess(status);
      if (value === undefined) {
        throw internalError();
      }
      return await use(value);
    } finally {
      value?.fill(0);
    }
  }

  /**
   * エントリを追加または更新する。
   *
   * ユーザー名とパスワードは Wasm の中で PRECIS により正準化する。実装は RFC 8265 の一部である。
   *
   * ユーザー名 (`UsernameCaseMapped`) には、幅の写像、小文字化、完全な NFC (Unicode 18.0.0) を、この順に適用する。
   * 結果が安定するまで繰り返し、安定しない場合は拒否する。保存されるユーザー名は、渡した文字列と違う場合がある。
   * たとえば、全角の `ＡＬＩＣＥ` は `alice`、分解された `U+304B U+3099` は `U+304C` になる。
   *
   * RFC 8265 と異なる点は、次のとおりである。
   *
   * - 小文字化は、文字ごとの 1 対 1 の写像である。`toLowerCase()` と違い、`U+0130` は `i` になり、
   *   語末の `Σ` も `σ` になる (`ς` にならない)。
   * - Bidi 規則を適用しない。
   * - 禁止する文字は、制御文字、空白、サロゲート、私用領域、非文字などに限る。
   *   互換文字 (`Ⅳ` など) や記号 (`∞` など)、未割り当てのコードポイントは拒否しない。
   *
   * パスワード (`OpaqueString`) には、完全な NFC を適用する。
   *
   * @param fields 変更するフィールド。渡した値の配列は、結果によらず、呼び出しの中でゼロで上書きする。
   * @returns 対象のエントリの識別子。
   * @throws {TypeError} `fields` と `options` の型の誤り、`entryId` の書式の誤り。要求は送らない。
   * @throws {RangeError} `now` が `u64` の範囲外の場合。要求は送らない。
   * @throws {VaultError} `invalidParameter`: 存在しないエントリ、UTF-8 でない値、正準化での拒否、容量の超過。
   *   `invalidState`: 解錠していない。他に `executionFailed`, `systemError`。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async upsertEntry(fields: EntryFields, options: UpsertEntryOptions = {}): Promise<string> {
    const encoded = encodeEntryFields(fields);
    let entryId: Uint8Array;
    try {
      assertObject(options);
      entryId = options.entryId === undefined ? new Uint8Array(0) : parseEntryId(options.entryId);
    } catch (error) {
      encoded.fill(0);
      throw error;
    }
    const now = options.now ?? BigInt(Math.floor(Date.now() / 1000));
    // `encoded` は、送信の可否によらず `upsertEntry` が消去する。
    const reply = await this.#worker.upsertEntry(entryId, encoded, now);
    assertSuccess(reply.status);
    if (reply.entryId?.length !== ENTRY_ID_LEN) {
      throw internalError();
    }
    return formatEntryId(reply.entryId);
  }

  /**
   * エントリを 1 件削除する。
   *
   * @throws {TypeError} `entryId` の書式の誤り。要求は送らない。
   * @throws {VaultError} `invalidParameter`: 存在しないエントリ。`invalidState`: 解錠していない。他に `executionFailed`, `systemError`。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async deleteEntry(entryId: string): Promise<void> {
    assertSuccess(await this.#worker.deleteEntry(parseEntryId(entryId)));
  }

  /**
   * 世代を 1 つ進めた Vault のバイト列を取得する。
   *
   * 成功すると、セッションの世代も進む ({@link VaultSession.metadata})。
   * 出力の保管に失敗した場合は、返した Vault を保管し直すか、セッションを開き直す。
   *
   * @param expectedEpoch 保管先にある Vault の世代。保管先を読み直して `readVaultMetadata` で求める。
   *   セッションの世代と異なる場合は拒否する。
   * @throws {RangeError} `expectedEpoch` が `u64` の範囲外の場合。要求は送らない。
   * @throws {VaultError} `rollbackDetected`: 世代の不一致。`invalidState`: 解錠していない。
   *   `executionFailed`: 世代の上限への到達、暗号化の失敗。他に `systemError`。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async seal(expectedEpoch: bigint): Promise<SealedVault> {
    const { status, vault } = await this.#worker.seal(expectedEpoch);
    assertSuccess(status);
    const metadata = metadataOf(vault);
    if (vault === undefined) {
      throw internalError();
    }
    this.#metadata = metadata;
    return { vault, metadata };
  }

  /**
   * セッションを施錠して破棄し、Worker を停止する。
   *
   * Worker に施錠と破棄を依頼し、成功の応答を上限の時間まで待ってから停止する。重複した呼び出しは、最初の呼び出しと同じ結果になる。
   *
   * @throws {SessionWorkerError} `lockNotConfirmed`: 施錠と破棄の成功を確認できない場合 (失敗の応答、故障、上限の経過)。Worker は停止している。
   */
  lock(): Promise<void> {
    this.#stopWatching();
    return this.#worker.lock();
  }

  /** {@link VaultSession.lock} の別名。 */
  close(): Promise<void> {
    return this.lock();
  }
}

// `Symbol.asyncDispose` の無い実行環境では、計算されたキーが文字列の "undefined" になるため定義しない。
const asyncDispose = (Symbol as { readonly asyncDispose?: symbol }).asyncDispose;
if (typeof asyncDispose === "symbol") {
  Object.defineProperty(VaultSession.prototype, asyncDispose, {
    configurable: true,
    writable: true,
    value(this: VaultSession): Promise<void> {
      return this.lock();
    },
  });
}
