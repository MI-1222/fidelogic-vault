/**
 * インポートとエクスポートの組み合わせだけを指定した、最小の Wasm バイナリを組み立てる。
 *
 * 関数はすべて引数と戻り値の無い空の本体で、インスタンス化は想定しない。
 * モジュールの形の検査を、本番のバイナリに無い組み合わせで確かめるために使う。
 */

/** インポートの種類。 */
export type ImportKind = "function" | "memory";
/** エクスポートの種類。 */
export type ExportKind = "function" | "memory";

export interface ModuleShape {
  readonly imports: ReadonlyArray<{
    readonly module: string;
    readonly name: string;
    readonly kind: ImportKind;
  }>;
  readonly exports: ReadonlyArray<{ readonly name: string; readonly kind: ExportKind }>;
}

/** `profile-vault` のセッションが使うエクスポート。 */
export const SESSION_EXPORTS: ReadonlyArray<{ readonly name: string; readonly kind: ExportKind }> =
  [
    { name: "memory", kind: "memory" },
    { name: "fidelogic_wasm_abi_version", kind: "function" },
    { name: "fidelogic_wasm_alloc", kind: "function" },
    { name: "fidelogic_wasm_dealloc", kind: "function" },
    { name: "fidelogic_wasm_vault_create", kind: "function" },
    { name: "fidelogic_wasm_vault_open", kind: "function" },
    { name: "fidelogic_wasm_vault_unlock_password", kind: "function" },
    { name: "fidelogic_wasm_vault_unlock_recovery_code", kind: "function" },
    { name: "fidelogic_wasm_vault_get_secret_field", kind: "function" },
    { name: "fidelogic_wasm_vault_list_entries", kind: "function" },
    { name: "fidelogic_wasm_vault_upsert_entry", kind: "function" },
    { name: "fidelogic_wasm_vault_delete_entry", kind: "function" },
    { name: "fidelogic_wasm_vault_seal", kind: "function" },
    { name: "fidelogic_wasm_vault_lock", kind: "function" },
    { name: "fidelogic_wasm_vault_destroy", kind: "function" },
    { name: "fidelogic_wasm_vault_set_timing", kind: "function" },
    { name: "fidelogic_wasm_vault_elapse", kind: "function" },
    { name: "fidelogic_wasm_vault_reauth_password", kind: "function" },
    { name: "fidelogic_wasm_vault_reauth_recovery_code", kind: "function" },
    { name: "fidelogic_wasm_vault_change_password", kind: "function" },
    { name: "fidelogic_wasm_vault_is_unlocked", kind: "function" },
    { name: "fidelogic_wasm_vault_unlock_prf", kind: "function" },
    { name: "fidelogic_wasm_vault_prf_salt", kind: "function" },
    { name: "fidelogic_wasm_vault_add_prf_slot", kind: "function" },
    { name: "fidelogic_wasm_vault_remove_prf_slot", kind: "function" },
  ];

/** `profile-vault` のインポート。 */
export const SESSION_IMPORTS: ModuleShape["imports"] = [
  { module: "env", name: "fidelogic_host_random", kind: "function" },
];

function unsignedLeb128(value: number): number[] {
  const bytes: number[] = [];
  let rest = value >>> 0;
  do {
    let byte = rest & 0x7f;
    rest >>>= 7;
    if (rest !== 0) {
      byte |= 0x80;
    }
    bytes.push(byte);
  } while (rest !== 0);
  return bytes;
}

function encodeName(name: string): number[] {
  const utf8 = new TextEncoder().encode(name);
  return [...unsignedLeb128(utf8.length), ...utf8];
}

function vector(items: number[][]): number[] {
  return [...unsignedLeb128(items.length), ...items.flat()];
}

function section(id: number, content: number[]): number[] {
  return [id, ...unsignedLeb128(content.length), ...content];
}

const KIND_CODE: Record<ExportKind, number> = { function: 0x00, memory: 0x02 };
/** 最小 1 ページで上限の無いメモリ。 */
const MEMORY_LIMITS = [0x00, 0x01];

/** 指定の形のモジュールのバイナリを返す。 */
export function buildModule(shape: ModuleShape): Uint8Array<ArrayBuffer> {
  const importedFunctions = shape.imports.filter((item) => item.kind === "function").length;
  const importedMemories = shape.imports.filter((item) => item.kind === "memory").length;
  const exportedFunctions = shape.exports.filter((item) => item.kind === "function");
  if (importedMemories > 1) {
    throw new Error("メモリは 1 つまでのため、組み立てに失敗しました。");
  }
  // メモリをインポートした場合は、そのメモリ (添字 0) をエクスポートする。
  const definesMemory =
    importedMemories === 0 && shape.exports.some((item) => item.kind === "memory");

  const bytes: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  // 型 0: 引数と戻り値の無い関数。
  bytes.push(...section(1, vector([[0x60, 0x00, 0x00]])));
  if (shape.imports.length > 0) {
    const imports = shape.imports.map((item) => [
      ...encodeName(item.module),
      ...encodeName(item.name),
      ...(item.kind === "function" ? [0x00, 0x00] : [0x02, ...MEMORY_LIMITS]),
    ]);
    bytes.push(...section(2, vector(imports)));
  }
  if (exportedFunctions.length > 0) {
    bytes.push(...section(3, vector(exportedFunctions.map(() => [0x00]))));
  }
  if (definesMemory) {
    bytes.push(...section(5, vector([MEMORY_LIMITS])));
  }
  let functionIndex = importedFunctions;
  const exports = shape.exports.map((item) => [
    ...encodeName(item.name),
    KIND_CODE[item.kind],
    ...unsignedLeb128(item.kind === "function" ? functionIndex++ : 0),
  ]);
  if (exports.length > 0) {
    bytes.push(...section(7, vector(exports)));
  }
  if (exportedFunctions.length > 0) {
    // 本体: ローカル変数 0 個と `end` の 2 バイト。
    bytes.push(...section(10, vector(exportedFunctions.map(() => [0x02, 0x00, 0x0b]))));
  }
  return new Uint8Array(bytes);
}
