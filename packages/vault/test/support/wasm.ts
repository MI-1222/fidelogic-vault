import { existsSync, readFileSync } from "node:fs";
import type { AllocatorExports } from "../../src/memory.ts";
import type { HostRandom } from "../../src/random.ts";

/** テストが呼び出す、本番ビルドの `profile-vault` のエクスポート。 */
export interface VaultExports extends AllocatorExports {
  fidelogic_wasm_abi_version(): number;
  fidelogic_wasm_vault_create(
    passwordPtr: number,
    passwordLen: number,
    vaultOut: number,
    codeOut: number,
  ): number;
  fidelogic_wasm_vault_open(bytesPtr: number, bytesLen: number, handleOut: number): number;
  fidelogic_wasm_vault_unlock_password(handle: number, ptr: number, len: number): number;
  fidelogic_wasm_vault_upsert_entry(
    handle: number,
    idPtr: number,
    idLen: number,
    fieldsPtr: number,
    fieldsLen: number,
    now: bigint,
    idOut: number,
  ): number;
  fidelogic_wasm_vault_seal(handle: number, expectedEpoch: bigint, out: number): number;
  fidelogic_wasm_vault_lock(handle: number): number;
  fidelogic_wasm_vault_destroy(handle: number): number;
}

/** 本番ビルドの `profile-vault` の場所。 */
export const WASM_URL = new URL(
  "../../../../target/wasm-size/fidelogic_vault_prod_opt.wasm",
  import.meta.url,
);

/**
 * 本番ビルドの `profile-vault` を、新しいインスタンスとして読み込む。
 *
 * `makeRandom` には、このインスタンスの線形メモリを返す関数を渡す。
 *
 * @throws バイナリが無い場合。`scripts/ci/check_wasm_size.sh` が生成する。
 */
export async function instantiateVault(
  makeRandom: (resolveMemory: () => WebAssembly.Memory | undefined) => HostRandom,
): Promise<VaultExports> {
  if (!existsSync(WASM_URL)) {
    throw new Error(
      "本番ビルドの Wasm が無いため、読み込みに失敗しました。scripts/ci/check_wasm_size.sh を先に実行してください。",
    );
  }
  let exports: VaultExports | undefined;
  const { instance } = await WebAssembly.instantiate(readFileSync(WASM_URL), {
    env: { fidelogic_host_random: makeRandom(() => exports?.memory) },
  });
  exports = instance.exports as unknown as VaultExports;
  return exports;
}
