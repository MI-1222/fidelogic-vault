/**
 * サンプルの保管と排他の失敗。
 *
 * SDK の失敗 (`VaultError` など) はそのまま伝え、ここではサンプルが自分で判定する失敗だけを表す。
 */

/**
 * 失敗の種類。
 *
 * - `busy`: 別のタブが同じ Vault を開いている。
 * - `notFound`: 保管先に Vault が無い。
 * - `alreadyExists`: 作成しようとした保管先に、既に Vault がある。
 * - `conflict`: 書き込みの直前に、保管先の世代が想定と変わっていた。
 * - `writeFailed`: 保管先への書き込みに失敗した (容量の超過など)。保管先は変えていない。
 * - `corrupted`: 保管先の内容を Vault として読めない。
 * - `unavailable`: 保管先か Web Locks API を使えない。
 * - `closed`: 施錠を始めた Vault を保存しようとした。
 */
export type SampleErrorCode =
  | "busy"
  | "notFound"
  | "alreadyExists"
  | "conflict"
  | "corrupted"
  | "writeFailed"
  | "unavailable"
  | "closed";

/** サンプルが判定した失敗。メッセージは固定で、保管先の内容を含めない。 */
export class SampleError extends Error {
  readonly code: SampleErrorCode;

  /**
   * @param code 失敗の種類。
   * @param options `cause` に元の失敗を渡せる。
   */
  constructor(code: SampleErrorCode, options?: ErrorOptions) {
    super(`サンプルの操作に失敗しました (${code})。`, options);
    this.name = "SampleError";
    this.code = code;
  }
}
