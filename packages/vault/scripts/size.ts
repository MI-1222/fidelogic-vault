/**
 * 配布する JS (Wasm を除く) のサイズと、実行時の依存の検査。
 *
 * メインスレッドと Worker の入口をそれぞれ 1 つに束ねて minify し、
 * Brotli (品質 11) で圧縮した後のバイト数の和を上限と比べる。
 * あわせて、次の 2 点を確かめる。実行時の依存が無いこと。
 * `dist/` の実行されるコードが、すべて計測の対象か、Node.js の入口から読まれるファイルであること。
 *
 * Node.js の入口はブラウザが読み込まないため、サイズの和に含めない。束ねた内容が `dist/` の中で完結し、
 * 外部に残すのが Node.js の組み込みモジュール (`node:` で始まる指定) だけであることを確かめる。
 *
 * 任意に読み込む補助 (`dist/webauthn.js`) は、コアの和に含めず、入口ごとに別の上限で測る。
 * コアの入口 (メインスレッドと Worker) が補助を束ねていないことも確かめる。補助を読み込まない利用者の束に、補助が入らないためである。
 *
 * 対象は、配布する `dist/` の JS (`scripts/build.ts` の出力) である。配布物は束ねずに出力するため、
 * 計測の値は、利用側が同じ指定で束ねて圧縮した場合の目安になる。
 */
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { brotliCompressSync, constants } from "node:zlib";
import { build, type BuildOptions, type Metafile, transform } from "esbuild";

/** Brotli の後のサイズの和の上限 (バイト)。この値と等しい場合は合格とする。 */
export const MAX_WIRE_BYTES = 10_240;

/** 計測の入口。メインスレッドと Worker で、別々に読み込まれる。 */
export const ENTRY_POINTS = ["dist/index.js", "dist/worker.js"] as const;

/** 利用者が任意に読み込む補助の入口。コアの和に含めず、入口ごとに {@link MAX_ADDON_WIRE_BYTES} で測る。 */
export const ADDON_ENTRY_POINTS = ["dist/webauthn.js"] as const;

/** 補助の入口 1 つあたりの、Brotli の後のサイズの上限 (バイト)。この値と等しい場合は合格とする。 */
export const MAX_ADDON_WIRE_BYTES = 1_024;

/** Node.js でだけ読み込まれる入口。公開の入口と、その Worker の入口である。サイズは測らない。 */
export const NODE_ENTRY_POINTS = ["dist/node.js", "dist/node-worker.js"] as const;

/** `package.json` の、配布先に依存を持ち込む指定。 */
const RUNTIME_DEPENDENCY_FIELDS = [
  "dependencies",
  "peerDependencies",
  "optionalDependencies",
  "bundleDependencies",
  "bundledDependencies",
] as const;

/** 実行されるファイルの拡張子。型の宣言 (`.d.ts`) は含まない。 */
const SCRIPT_PATTERN = /\.([cm]?js|jsx)$/;

const BUILD_OPTIONS = {
  bundle: true,
  minify: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  // 日本語のメッセージを `\u` 形式にせず、配布で使う UTF-8 のまま測る。
  charset: "utf8",
  legalComments: "none",
} as const satisfies BuildOptions;

/**
 * 違反の種類。
 *
 * - `sizeExceeded`: Brotli の後のサイズの和、または補助の入口 1 つのサイズが上限を超えた。
 * - `addonInCore`: コアの入口 (メインスレッドと Worker) が、補助の入口を束ねている。
 * - `runtimeDependency`: `package.json` が実行時の依存を指定している。
 * - `externalInput`: `dist/` の外のファイル (依存のパッケージを含む) を束ねている。
 * - `externalImport`: 束ねられずに残るインポート (URL の指定など) がある。Node.js の入口の `node:` の指定は除く。
 * - `unmeasuredSource`: 実行されるコードを持つのに、どの入口 (Node.js の入口を含む) からも読まれないファイルがある。
 */
export type SizeViolationKind =
  | "sizeExceeded"
  | "addonInCore"
  | "runtimeDependency"
  | "externalInput"
  | "externalImport"
  | "unmeasuredSource";

/** 検査の違反の 1 件。 */
export interface SizeViolation {
  readonly kind: SizeViolationKind;
  /** 対象のファイルや指定を含む説明。 */
  readonly message: string;
}

/** 1 つの入口の計測の結果。 */
export interface BundleSize {
  readonly entryPoint: string;
  /** 束ねて minify した後のバイト数。 */
  readonly minifiedBytes: number;
  /** 上を Brotli で圧縮した後のバイト数。 */
  readonly wireBytes: number;
}

/** 検査の結果。合格は `violations` が空の場合である。 */
export interface SizeReport {
  /** {@link ENTRY_POINTS} の順の結果。 */
  readonly bundles: readonly BundleSize[];
  /** `wireBytes` の和。 */
  readonly totalWireBytes: number;
  readonly maxWireBytes: number;
  /** {@link ADDON_ENTRY_POINTS} の順の結果。和には含まれない。 */
  readonly addons: readonly BundleSize[];
  /** 補助の入口 1 つあたりの上限。 */
  readonly maxAddonWireBytes: number;
  readonly violations: readonly SizeViolation[];
}

/** {@link measureSize} の指定。 */
export interface MeasureOptions {
  /** 和の上限 (バイト)。省略した場合は {@link MAX_WIRE_BYTES}。 */
  readonly maxWireBytes?: number;
  /** 補助の入口 1 つあたりの上限 (バイト)。省略した場合は {@link MAX_ADDON_WIRE_BYTES}。 */
  readonly maxAddonWireBytes?: number;
}

/** `package.json` の実行時の依存の指定を調べる。空の指定と `false` は依存が無いとみなす。 */
async function checkDependencies(packageDir: string): Promise<SizeViolation[]> {
  const manifest = JSON.parse(await readFile(join(packageDir, "package.json"), "utf8")) as Record<
    string,
    unknown
  >;
  return RUNTIME_DEPENDENCY_FIELDS.filter((field) => {
    const value = manifest[field];
    return typeof value === "object" && value !== null
      ? Object.keys(value).length > 0
      : Boolean(value);
  }).map((field) => ({
    kind: "runtimeDependency",
    message: `package.json の ${field} の指定が原因で失敗しました。`,
  }));
}

/**
 * 束ねた内容が `dist/` の中で完結しているかを調べる。
 *
 * @param allowBuiltins `true` なら、Node.js の組み込みモジュール (`node:` で始まる指定) を外部に残してよい。
 */
function checkBundle(metafile: Metafile, allowBuiltins: boolean): SizeViolation[] {
  const external: SizeViolation[] = Object.keys(metafile.inputs)
    .filter((input) => !input.startsWith("dist/"))
    .map((input) => ({
      kind: "externalInput",
      message: `dist の外のファイル ${input} の取り込みが原因で失敗しました。`,
    }));
  const unresolved: SizeViolation[] = Object.values(metafile.outputs)
    .flatMap((output) => output.imports)
    .filter((item) => item.external === true && !(allowBuiltins && item.path.startsWith("node:")))
    .map((item) => ({
      kind: "externalImport",
      message: `束ねられないインポート ${item.path} が原因で失敗しました。`,
    }));
  return [...external, ...unresolved];
}

/** 束ねの入力 (Node.js の入口のものを含む) に無いファイルのうち、実行されるコードを持つものを調べる。 */
async function checkUnmeasured(
  packageDir: string,
  measured: ReadonlySet<string>,
): Promise<SizeViolation[]> {
  const names = await readdir(join(packageDir, "dist"), { recursive: true });
  const violations: SizeViolation[] = [];
  for (const name of names.sort()) {
    const path = `dist/${name.replaceAll("\\", "/")}`;
    const extension = SCRIPT_PATTERN.exec(path)?.[1];
    if (extension === undefined || measured.has(path)) {
      continue;
    }
    const loader = extension === "jsx" ? "jsx" : "js";
    const { code } = await transform(await readFile(join(packageDir, path), "utf8"), {
      loader,
      minify: true,
      format: "esm",
    });
    // 型だけのソースの出力 (`export {};` とコメント) は、minify すると空になる。
    if (code.trim() !== "") {
      violations.push({
        kind: "unmeasuredSource",
        message: `どの入口からも読まれない ${path} が原因で失敗しました。`,
      });
    }
  }
  return violations;
}

/** ブラウザ向けに束ねた入口の計測の結果と、束ねの入力の情報。 */
async function bundleBrowserEntry(
  packageDir: string,
  entryPoint: string,
): Promise<{ size: BundleSize; metafile: Metafile }> {
  const result = await build({
    ...BUILD_OPTIONS,
    absWorkingDir: resolve(packageDir),
    entryPoints: [entryPoint],
    write: false,
    metafile: true,
    logLevel: "silent",
  });
  const [output] = result.outputFiles;
  if (output === undefined) {
    throw new Error(`${entryPoint} の出力が無いため、計測に失敗しました。`);
  }
  const size = {
    entryPoint,
    minifiedBytes: output.contents.length,
    wireBytes: brotliCompressSync(output.contents, {
      params: { [constants.BROTLI_PARAM_QUALITY]: 11 },
    }).length,
  };
  return { size, metafile: result.metafile };
}

/**
 * パッケージの JS のサイズと依存を調べる。
 *
 * @param packageDir `package.json` と、組み立て済みの `dist/` を持つディレクトリ。
 * @returns 入口ごとのサイズと、違反の一覧。違反があっても例外にしない。
 * @throws `dist/` か入口 (補助と Node.js の入口を含む) が無いか、インポートを解決できないなど、束ねられない場合。
 *   ブラウザの入口が Node.js の組み込みモジュールを読む場合も、解決できずに失敗する。
 */
export async function measureSize(
  packageDir: string,
  options: MeasureOptions = {},
): Promise<SizeReport> {
  const maxWireBytes = options.maxWireBytes ?? MAX_WIRE_BYTES;
  const maxAddonWireBytes = options.maxAddonWireBytes ?? MAX_ADDON_WIRE_BYTES;
  if (!existsSync(join(packageDir, "dist"))) {
    throw new Error("dist が無いため、計測に失敗しました。npm run build を先に実行してください。");
  }
  const violations = await checkDependencies(packageDir);
  const bundles: BundleSize[] = [];
  const addons: BundleSize[] = [];
  const measured = new Set<string>();
  const found: SizeViolation[] = [];
  const addonInputs = new Set<string>(ADDON_ENTRY_POINTS);
  for (const entryPoint of ENTRY_POINTS) {
    const { size, metafile } = await bundleBrowserEntry(packageDir, entryPoint);
    bundles.push(size);
    for (const input of Object.keys(metafile.inputs)) {
      measured.add(input);
      if (addonInputs.has(input)) {
        found.push({
          kind: "addonInCore",
          message: `コアの入口 ${entryPoint} が補助 ${input} を束ねているため失敗しました。`,
        });
      }
    }
    found.push(...checkBundle(metafile, false));
  }
  for (const entryPoint of ADDON_ENTRY_POINTS) {
    const { size, metafile } = await bundleBrowserEntry(packageDir, entryPoint);
    addons.push(size);
    for (const input of Object.keys(metafile.inputs)) {
      measured.add(input);
    }
    found.push(...checkBundle(metafile, false));
    if (size.wireBytes > maxAddonWireBytes) {
      found.push({
        kind: "sizeExceeded",
        message: `補助 ${entryPoint} のサイズ ${size.wireBytes} B が上限 ${maxAddonWireBytes} B を超過したため失敗しました。`,
      });
    }
  }
  for (const entryPoint of NODE_ENTRY_POINTS) {
    const result = await build({
      ...BUILD_OPTIONS,
      platform: "node",
      absWorkingDir: resolve(packageDir),
      entryPoints: [entryPoint],
      write: false,
      metafile: true,
      logLevel: "silent",
    });
    for (const input of Object.keys(result.metafile.inputs)) {
      measured.add(input);
    }
    found.push(...checkBundle(result.metafile, true));
  }
  // 複数の入口が同じファイルを読む場合は、同じ違反を 1 件にする。
  violations.push(...new Map(found.map((violation) => [violation.message, violation])).values());
  violations.push(...(await checkUnmeasured(packageDir, measured)));
  const totalWireBytes = bundles.reduce((sum, bundle) => sum + bundle.wireBytes, 0);
  if (totalWireBytes > maxWireBytes) {
    violations.push({
      kind: "sizeExceeded",
      message: `サイズの和 ${totalWireBytes} B が上限 ${maxWireBytes} B を超過したため失敗しました。`,
    });
  }
  return { bundles, totalWireBytes, maxWireBytes, addons, maxAddonWireBytes, violations };
}
