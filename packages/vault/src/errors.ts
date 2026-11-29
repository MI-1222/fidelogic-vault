/**
 * Wasm の状態コードを、公開の API のエラー型へ写す。
 *
 * メッセージは種類ごとに固定で、原因を推測できる文字列や可変の値を含まない。
 */

/**
 * {@link VaultError} の種類。Wasm の状態コードに対応する。
 *
 * - `invalidParameter` (2): 入力の誤り。正準化での拒否、存在しないエントリ、値の無いフィールド、
 *   Vault の容量の超過、Wasm の上限を超える鍵導出のパラメータを含む。
 * - `executionFailed` (3): Vault の形式の誤り、暗号化と復号の失敗、世代の上限への到達。
 * - `authenticationFailed` (4): 解錠の失敗。原因は区別しない。
 * - `invalidState` (5): 状態に合わない操作。解錠していないセッションへの操作、開いているセッションの上限を含む。
 * - `rollbackDetected` (6): 保存の前提とする世代が、セッションの世代と異なる。
 * - `systemError` (7): 乱数の取得の失敗など、実行環境に起因する失敗。
 * - `unsupportedVersion` (8): 非対応のフォーマットバージョン。
 * - `internalError`: SDK と Wasm の間の取り決めに合わない結果。ポインタの検証の失敗 (1) と、未知の状態コードを含む。
 */
export type VaultErrorCode =
  | "invalidParameter"
  | "executionFailed"
  | "authenticationFailed"
  | "invalidState"
  | "rollbackDetected"
  | "systemError"
  | "unsupportedVersion"
  | "internalError";

const ERROR_MESSAGES: Record<VaultErrorCode, string> = {
  invalidParameter: "入力の誤りが原因で失敗しました。",
  executionFailed: "Vault の処理に失敗しました。",
  authenticationFailed: "Vault の解錠に失敗しました。",
  invalidState: "セッションの状態に合わない操作のため、失敗しました。",
  rollbackDetected: "Vault の世代の不一致を検知したため、保存に失敗しました。",
  systemError: "実行環境の失敗が原因で失敗しました。",
  unsupportedVersion: "非対応のフォーマットバージョンのため、読み込みに失敗しました。",
  internalError: "SDK の内部の不整合が原因で失敗しました。",
};

/** 状態コード 2 から 8 の種類。添字は状態コードから 2 を引いた値である。 */
const STATUS_CODES: readonly VaultErrorCode[] = [
  "invalidParameter",
  "executionFailed",
  "authenticationFailed",
  "invalidState",
  "rollbackDetected",
  "systemError",
  "unsupportedVersion",
];

/** Vault の操作の失敗。メッセージは種類ごとに固定で、原因の例外や可変の値を含まない。 */
export class VaultError extends Error {
  readonly code: VaultErrorCode;

  constructor(code: VaultErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = "VaultError";
    this.code = code;
  }
}

/**
 * 失敗の状態コードを {@link VaultError} にする。
 *
 * @param status 0 以外の状態コード。2 から 8 以外の値 (0 を含む) は `internalError` にする。
 */
export function vaultErrorOf(status: number): VaultError {
  const code = Number.isInteger(status) ? STATUS_CODES[status - 2] : undefined;
  return new VaultError(code ?? "internalError");
}
