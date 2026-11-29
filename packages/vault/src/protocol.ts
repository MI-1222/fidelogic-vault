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
 * メインスレッドから Worker への要求。`id` は応答との対応に使う。
 *
 * - `init`: モジュールをインスタンス化する。最初に 1 回だけ送る。
 * - `createVault`: マスターパスワードから新しい Vault を作る。セッションを開いた後は受け付けない。
 * - `open`: Vault のバイト列を読み込み、施錠状態のセッションを開く。
 * - `unlockPassword`, `unlockRecoveryCode`: 開いたセッションを解錠する。
 * - `listEntries`: 全エントリの要約を取得する。
 * - `getSecretField`: 1 件のエントリの秘密のフィールド 1 つを取得する。
 * - `upsertEntry`: エントリを追加または更新する。`secret` は変更するフィールドの列である。
 * - `deleteEntry`: エントリを 1 件削除する。
 * - `seal`: 世代を 1 つ進めた Vault のバイト列を取得する。
 * - `shutdown`: セッションを施錠して破棄する。
 *
 * `now` と `expectedEpoch` は、符号なし 64 ビット整数の範囲で渡す。
 */
export type SessionRequest =
  | { readonly id: number; readonly op: "init"; readonly module: WebAssembly.Module }
  | { readonly id: number; readonly op: "createVault"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "open"; readonly vault: ArrayBuffer }
  | { readonly id: number; readonly op: "unlockPassword"; readonly secret: ArrayBuffer }
  | { readonly id: number; readonly op: "unlockRecoveryCode"; readonly secret: ArrayBuffer }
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
 *   作成と保存の Vault、一覧、秘密のフィールドの値、追加と更新の対象の識別子のいずれかである。
 *   `recoveryCode` は、作成に成功した場合のリカバリーコードである。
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
