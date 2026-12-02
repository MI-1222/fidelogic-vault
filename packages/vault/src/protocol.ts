/**
 * メインスレッドと、セッションを担う Worker の間の通信の型。
 *
 * 1 つの Worker は 1 件のセッションを担う。セッションのハンドルは Worker の中で保持し、
 * メインスレッドへは渡さない。Vault の作成はセッションを開かないため、使い捨ての Worker で行う。
 *
 * 秘密を含むバイト列は `ArrayBuffer` の転送で渡し、受け取った側が消去する。
 * 失敗の通知は固定の型で行い、例外のメッセージや値は含めない。
 */

/**
 * 時間に関する設定。時間の単位はミリ秒で、意味は `fidelogic_wasm_vault_set_timing` と同じである。
 *
 * - `idleLimit`: 無操作の経過がこの値以上になると施錠する。
 * - `reauthWindow`: 再認証からの経過がこの値未満の間だけ、特権操作を許可する。
 * - `failureLimit`: 再認証の連続失敗がこの値に達すると施錠する。
 * - `singleUse`: 特権操作を許可するたびに、再認証を使い切る。
 */
export interface TimingConfig {
  readonly idleLimit: bigint;
  readonly reauthWindow: bigint;
  readonly failureLimit: number;
  readonly singleUse: boolean;
}

/**
 * メインスレッドから Worker への要求。`id` は応答との対応に使う。
 *
 * - `init`: モジュールをインスタンス化する。最初に 1 回だけ送る。
 * - `createVault`: マスターパスワードから新しい Vault を作る。セッションを開いた後は受け付けない。
 * - `open`: Vault のバイト列を読み込み、施錠状態のセッションを開く。`timing` がある場合は、開く前に設定する。
 * - `unlockPassword`, `unlockRecoveryCode`, `unlockPrf`: 開いたセッションを解錠する。`unlockPrf` の `secret` は PRF の出力である。
 * - `reauthPassword`, `reauthRecoveryCode`: 解錠したセッションを再認証する。
 * - `changePassword`: 再認証の後に、マスターパスワードを変える。`secret` は新しいパスワードである。
 * - `prfSalt`: 施錠中のセッションの Slot 1 の salt を取得する。
 * - `addPrfSlot`: 再認証の後に、Slot 1 を追加する。`secret` は PRF の出力、`salt` は PRF の評価に使った salt である。
 * - `removePrfSlot`: 再認証の後に、Slot 1 を取り除く。
 * - `elapse`: 経過時間 (ミリ秒) を通知する。
 * - `listEntries`: 全エントリの要約を取得する。
 * - `getSecretField`: 1 件のエントリの秘密のフィールド 1 つを取得する。
 * - `upsertEntry`: エントリを追加または更新する。`secret` は変更するフィールドの列である。
 * - `deleteEntry`: エントリを 1 件削除する。
 * - `seal`: 世代を 1 つ進めた Vault のバイト列を取得する。
 * - `shutdown`: セッションを施錠して破棄する。
 *
 * `now`、`expectedEpoch`、`delta` は、符号なし 64 ビット整数の範囲で渡す。
 */
export type SessionRequest =
  | { readonly id: number; readonly op: "init"; readonly module: WebAssembly.Module }
  | { readonly id: number; readonly op: "createVault"; readonly secret: ArrayBuffer }
  | {
      readonly id: number;
      readonly op: "open";
      readonly vault: ArrayBuffer;
      readonly timing?: TimingConfig;
    }
  | { readonly id: number; readonly op: "unlockPassword"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "unlockRecoveryCode"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "unlockPrf"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "reauthPassword"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "reauthRecoveryCode"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "changePassword"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "prfSalt" }
  | {
      readonly id: number;
      readonly op: "addPrfSlot";
      readonly secret: ArrayBuffer;
      readonly salt: ArrayBuffer;
    }
  | { readonly id: number; readonly op: "removePrfSlot" }
  | { readonly id: number; readonly op: "elapse"; readonly delta: bigint }
  | { readonly id: number; readonly op: "listEntries" }
  | {
      readonly id: number;
      readonly op: "getSecretField";
      readonly entryId: ArrayBuffer;
      readonly field: number;
    }
  | {
      readonly id: number;
      readonly op: "upsertEntry";
      readonly entryId: ArrayBuffer;
      readonly secret: ArrayBuffer;
      readonly now: bigint;
    }
  | { readonly id: number; readonly op: "deleteEntry"; readonly entryId: ArrayBuffer }
  | { readonly id: number; readonly op: "seal"; readonly expectedEpoch: bigint }
  | { readonly id: number; readonly op: "shutdown" };

/**
 * Worker からメインスレッドへの通知。
 *
 * - `reply`: 要求の結果。`status` は Wasm の状態コードである。`output` は成功した要求の値で、
 *   作成と保存の Vault、一覧、秘密のフィールドの値、追加と更新の対象の識別子、Slot 1 の salt のいずれかである。
 *   `recoveryCode` は、作成に成功した場合のリカバリーコードである。
 *   `locked` は、セッションの操作の後に、セッションが解錠状態でなくなっていた場合に付く。
 *   無操作の期限と再認証の連続失敗による施錠は、経過の通知と失敗の状態コードには現れないため、この印で知らせる。
 * - `allocationFailed`: Wasm の領域を確保できず、要求を実行しなかった。セッションは使い続けられる。
 * - `fatal`: Worker が使えなくなった。受け取った側は Worker を破棄する。
 */
export type SessionResponse =
  | {
      readonly type: "reply";
      readonly id: number;
      readonly status: number;
      readonly output?: ArrayBuffer;
      readonly recoveryCode?: ArrayBuffer;
      readonly locked?: true;
    }
  | { readonly type: "allocationFailed"; readonly id: number }
  | { readonly type: "fatal" };

/** {@link MessageEndpoint} が受け取った出来事の通知先。 */
export interface EndpointListener {
  /** メッセージを受け取った。 */
  message(data: unknown): void;
  /** 捕捉されない例外や、受け取れないメッセージがあった。内容は渡さない。 */
  failure(): void;
}

/** メッセージの送受信口。Worker の両端で使う。 */
export interface MessageEndpoint {
  postMessage(message: unknown, transfer: ArrayBuffer[]): void;
  /** 通知先を登録する。1 回だけ呼ぶ。 */
  listen(listener: EndpointListener): void;
}

/** メインスレッドから見た Worker。 */
export interface WorkerPort extends MessageEndpoint {
  /** Worker を停止する。実行中の処理があっても停止する。 */
  terminate(): void;
}
