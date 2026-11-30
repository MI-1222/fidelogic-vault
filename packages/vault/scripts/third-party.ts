/**
 * 配布物に同梱する第三者のライセンス表示 (`THIRD_PARTY_LICENSES.txt`) の生成。
 *
 * 本番ビルドの `vault.wasm` に静的にリンクする依存のクレートを `cargo` で調べ、
 * 各クレートが配布するライセンスの原文を並べる。末尾に、`licenses/` に置いた
 * Rust の標準ライブラリと Unicode のデータの表示を加える。
 *
 * 複数のライセンスから選べるクレートは MIT を選ぶ。選び方を決めていないライセンスは失敗にして、
 * 人の確認を求める。依存を変えた場合は、出力を作り直してコミットする。
 *
 * 使い方: `node scripts/third-party.ts` (書き出し)、`node scripts/third-party.ts --check` (照合)。
 */
import { execFile } from "node:child_process";
import { readdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs, promisify } from "node:util";

/** 生成するファイル。 */
export const OUTPUT_PATH = fileURLToPath(new URL("../THIRD_PARTY_LICENSES.txt", import.meta.url));

/** 配布する Wasm のフィーチャー。`scripts/ci/lib_wasm_build.sh` の指定と同じである。 */
export const WASM_FEATURES = "profile-vault";

/** クレート以外の表示。この順に末尾へ加える。 */
const FIXED_NOTICES = ["rust-standard-library.txt", "unicode.txt"] as const;

const REPOSITORY_DIR = fileURLToPath(new URL("../../..", import.meta.url));

const HEAVY_RULE = "=".repeat(80);
const LIGHT_RULE = "-".repeat(80);

/** 表示に使えるライセンスと、原文にあるはずの語句。 */
const LICENSE_MARKERS = {
  MIT: "Permission is hereby granted, free of charge",
  "BSD-3-Clause": "Redistribution and use in source and binary forms",
} as const;

export type SelectedLicense = keyof typeof LICENSE_MARKERS;

/** Wasm にリンクするクレートの 1 つ。 */
export interface LinkedCrate {
  readonly name: string;
  readonly version: string;
  /** `Cargo.toml` の SPDX の式。 */
  readonly license: string;
  /** 展開されたソースのディレクトリ。 */
  readonly directory: string;
}

/**
 * SPDX の式から、表示に使うライセンスを選ぶ。
 *
 * @throws MIT を選べず、単独の BSD-3-Clause でもない場合。
 */
export function selectLicense(expression: string): SelectedLicense {
  const alternatives = expression.split(/\s+OR\s+|\//).map((item) => item.trim());
  if (alternatives.includes("MIT")) {
    return "MIT";
  }
  if (expression === "BSD-3-Clause") {
    return "BSD-3-Clause";
  }
  throw new Error(`ライセンス ${expression} の扱いが決まっていないため、生成に失敗しました。`);
}

/** 改行を LF にそろえ、前後の空行を除いた内容を読む。 */
async function readText(path: string): Promise<string> {
  const text = await readFile(path, "utf8");
  return text.replaceAll("\r\n", "\n").replace(/^\n+|\s+$/g, "");
}

/**
 * 選んだライセンスの原文と、著作権の注記のファイルを読む。
 *
 * @returns ファイルの内容。ライセンスの原文が先頭である。
 * @throws 原文のファイルが無いか、内容が選んだライセンスでない場合。
 */
export async function readLicenseTexts(
  directory: string,
  selected: SelectedLicense,
): Promise<string[]> {
  const names = (await readdir(directory)).sort();
  const candidates = selected === "MIT" ? ["LICENSE-MIT", "LICENSE"] : ["LICENSE"];
  const licenseName = candidates.find((name) => names.includes(name));
  const license =
    licenseName === undefined ? undefined : await readText(join(directory, licenseName));
  // 折り返しの位置はクレートごとに違うため、空白をそろえてから語句を探す。
  if (!license?.replace(/\s+/g, " ").includes(LICENSE_MARKERS[selected])) {
    throw new Error(`${directory} に ${selected} の原文が無いため、生成に失敗しました。`);
  }
  const notices = names.filter((name) => /^(?:NOTICE|COPYRIGHT)/i.test(name));
  return [license, ...(await Promise.all(notices.map((name) => readText(join(directory, name)))))];
}

async function cargo(args: readonly string[]): Promise<string> {
  const { stdout } = await promisify(execFile)("cargo", [...args], {
    cwd: REPOSITORY_DIR,
    maxBuffer: 64 * 1024 * 1024,
  });
  return stdout;
}

/** `cargo metadata` の出力のうち、使う項目。 */
interface Metadata {
  readonly packages: readonly {
    readonly name: string;
    readonly version: string;
    readonly license: string | null;
    readonly manifest_path: string;
    /** ワークスペースのクレートは `null`。 */
    readonly source: string | null;
  }[];
}

/** 本番ビルドの Wasm にリンクする、ワークスペース外のクレートを名前の順に返す。 */
export async function linkedCrates(): Promise<LinkedCrate[]> {
  // 手続きマクロとその依存は、ホストで動くだけで成果物に入らない。
  const tree = await cargo([
    ...["tree", "--locked", "-p", "fidelogic-wasm"],
    ...["--no-default-features", "--features", WASM_FEATURES],
    ...["--target", "wasm32-unknown-unknown", "--edges", "normal,no-proc-macro"],
    ...["--prefix", "none", "--format", "{p}"],
  ]);
  const linked = new Set(
    tree.split("\n").flatMap((line) => {
      const match = /^(\S+) v(\S+)/.exec(line);
      return match === null ? [] : [`${match[1]}@${match[2]}`];
    }),
  );
  const metadata = JSON.parse(
    await cargo([
      ...["metadata", "--locked", "--format-version", "1"],
      ...["--filter-platform", "wasm32-unknown-unknown"],
    ]),
  ) as Metadata;
  const found = metadata.packages.filter((item) => linked.has(`${item.name}@${item.version}`));
  if (found.length !== linked.size) {
    throw new Error("依存のクレートの情報がそろわないため、生成に失敗しました。");
  }
  return found
    .filter((item) => item.source !== null)
    .map((item) => {
      if (item.license === null) {
        throw new Error(`${item.name} にライセンスの指定が無いため、生成に失敗しました。`);
      }
      return {
        name: item.name,
        version: item.version,
        license: item.license,
        directory: dirname(item.manifest_path),
      };
    })
    .sort((left, right) =>
      `${left.name}@${left.version}` < `${right.name}@${right.version}` ? -1 : 1,
    );
}

/** `THIRD_PARTY_LICENSES.txt` の内容を作る。 */
export async function renderThirdPartyLicenses(): Promise<string> {
  const sections = [
    [
      HEAVY_RULE,
      "Third-party licenses of @fidelogic/vault",
      HEAVY_RULE,
      "",
      "The JavaScript in this package has no runtime dependencies. vault.wasm",
      "statically links the Rust crates listed below, parts of the Rust standard",
      "library, and tables derived from Unicode data.",
      "",
      "Generated by scripts/third-party.ts. Do not edit by hand.",
    ].join("\n"),
  ];
  for (const crate of await linkedCrates()) {
    const selected = selectLicense(crate.license);
    sections.push(
      [
        LIGHT_RULE,
        `${crate.name} ${crate.version}`,
        `License: ${crate.license}. Used here under the ${selected} License.`,
        `Source: https://crates.io/crates/${crate.name}/${crate.version}`,
        LIGHT_RULE,
      ].join("\n"),
      ...(await readLicenseTexts(crate.directory, selected)),
    );
  }
  for (const name of FIXED_NOTICES) {
    sections.push(await readText(fileURLToPath(new URL(`../licenses/${name}`, import.meta.url))));
  }
  return `${sections.join("\n\n")}\n`;
}

if (import.meta.main) {
  const { values } = parseArgs({ options: { check: { type: "boolean" } } });
  const rendered = await renderThirdPartyLicenses();
  if (values.check !== true) {
    await writeFile(OUTPUT_PATH, rendered);
    console.log("第三者のライセンス表示の書き出しに成功。");
  } else if ((await readFile(OUTPUT_PATH, "utf8")) === rendered) {
    console.log("第三者のライセンス表示の照合に成功。");
  } else {
    console.error("第三者のライセンス表示が依存と一致しないため、照合に失敗しました。");
    process.exitCode = 1;
  }
}
