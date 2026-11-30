/**
 * 配布する `dist/` の組み立て。
 *
 * `src/` を JS と型定義に出力し、本番ビルドの `vault.wasm` と、そのハッシュの `integrity.json` を並べる。
 * 出力は入力だけで決まり、日時や環境のパスを含まない。
 *
 * 使い方: `node scripts/build.ts [--wasm <vault.wasm のパス>]`。
 * このパッケージの `dist/` を作り直す。`--wasm` を省略した場合は、
 * サイズゲート (`scripts/ci/check_wasm_size.sh`) が作る本番ビルドを使う。
 */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { copyFile, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs, promisify } from "node:util";

/** このパッケージのディレクトリ。 */
export const PACKAGE_DIR = fileURLToPath(new URL("..", import.meta.url));

/** サイズゲートが作る本番ビルドの `profile-vault`。 */
export const DEFAULT_WASM_PATH = fileURLToPath(
  new URL("../../../target/wasm-size/fidelogic_vault_prod_opt.wasm", import.meta.url),
);

/** `integrity.json` の内容。キーは `dist/` のファイル名である。 */
export interface IntegrityManifest {
  readonly "vault.wasm": {
    /** SHA-256 の 16 進。配布物の照合に使う。 */
    readonly sha256: string;
    /** SHA-384 の SRI の書式。SDK の `integrity` にそのまま指定できる。 */
    readonly integrity: string;
  };
}

/** {@link buildPackage} の指定。 */
export interface BuildPackageOptions {
  /** 出力先。存在しないか、空のディレクトリを指定する。 */
  readonly outDir: string;
  /** 同梱する Wasm。省略した場合は {@link DEFAULT_WASM_PATH}。 */
  readonly wasmPath?: string;
}

/** `vault.wasm` のハッシュの一覧を作る。 */
export function integrityOf(wasm: Uint8Array): IntegrityManifest {
  return {
    "vault.wasm": {
      sha256: createHash("sha256").update(wasm).digest("hex"),
      integrity: `sha384-${createHash("sha384").update(wasm).digest("base64")}`,
    },
  };
}

/**
 * 配布するファイルを `outDir` に出力する。既にあるファイルは削除せず、空でない出力先は拒否する。
 *
 * @throws Wasm が無い場合、出力先が空でない場合、型検査か出力に失敗した場合。
 */
export async function buildPackage(options: BuildPackageOptions): Promise<void> {
  const outDir = resolve(options.outDir);
  const wasmPath = resolve(options.wasmPath ?? DEFAULT_WASM_PATH);
  if (!existsSync(wasmPath)) {
    throw new Error(
      "本番ビルドの Wasm が無いため、組み立てに失敗しました。scripts/ci/check_wasm_size.sh を先に実行してください。",
    );
  }
  if (existsSync(outDir) && (await readdir(outDir)).length > 0) {
    throw new Error("出力先が空でないため、組み立てに失敗しました。");
  }
  try {
    await promisify(execFile)(
      process.execPath,
      [
        join(PACKAGE_DIR, "node_modules/typescript/bin/tsc"),
        ...["-p", "tsconfig.build.json", "--outDir", outDir],
      ],
      { cwd: PACKAGE_DIR },
    );
  } catch (error) {
    const { stdout } = error as { stdout?: string };
    throw new Error(`TypeScript の出力に失敗しました。\n${stdout ?? String(error)}`);
  }
  const wasm = await readFile(wasmPath);
  await writeFile(join(outDir, "vault.wasm"), wasm);
  await writeFile(
    join(outDir, "integrity.json"),
    `${JSON.stringify(integrityOf(wasm), null, 2)}\n`,
  );
}

/**
 * リポジトリの直下の `LICENSE` を、パッケージの直下へ複製する。npm は直下の `LICENSE` を必ず同梱する。
 *
 * @returns 複製した場合は `true`。`LICENSE` が無い場合は、複製先の古いファイルを削除して `false`。
 */
export async function copyLicense(repositoryDir: string, packageDir: string): Promise<boolean> {
  const source = join(repositoryDir, "LICENSE");
  const target = join(packageDir, "LICENSE");
  if (!existsSync(source)) {
    await rm(target, { force: true });
    return false;
  }
  await copyFile(source, target);
  return true;
}

if (import.meta.main) {
  const { values } = parseArgs({ options: { wasm: { type: "string" } } });
  // 削除するのは、このパッケージの `dist/` だけである。前の出力のファイルを残さない。
  const outDir = join(PACKAGE_DIR, "dist");
  await rm(outDir, { recursive: true, force: true });
  await buildPackage({
    outDir,
    ...(values.wasm === undefined ? {} : { wasmPath: values.wasm }),
  });
  const licensed = await copyLicense(resolve(PACKAGE_DIR, "../.."), PACKAGE_DIR);
  const manifest = integrityOf(await readFile(join(outDir, "vault.wasm")));
  console.log(`vault.wasm SHA-256: ${manifest["vault.wasm"].sha256}`);
  if (!licensed) {
    console.warn("Warning: リポジトリの直下に LICENSE が無いため、同梱しません。");
  }
  console.log("配布物の組み立てに成功。");
}
