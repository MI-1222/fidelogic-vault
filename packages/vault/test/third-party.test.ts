/**
 * 第三者のライセンス表示 (`scripts/third-party.ts`) のテスト。
 *
 * 依存のクレートの調査に `cargo` を使う。
 */
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, test, type TestContext } from "node:test";
import {
  linkedCrates,
  OUTPUT_PATH,
  readLicenseTexts,
  renderThirdPartyLicenses,
  selectLicense,
  WASM_FEATURES,
} from "../scripts/third-party.ts";

const MIT = "Permission is hereby granted, free of\ncharge, to any person";
const BSD = "Redistribution and use in source and binary\nforms, with or without modification";

/** リポジトリのファイルを読む。 */
function repositoryFile(path: string): Promise<string> {
  return readFile(new URL(`../../../${path}`, import.meta.url), "utf8");
}

/** パッケージのファイルを読む。 */
function packageFile(path: string): Promise<string> {
  return readFile(new URL(`../${path}`, import.meta.url), "utf8");
}

/** ファイルを持つ一時ディレクトリを作る。 */
async function crateDirectory(
  context: TestContext,
  files: Readonly<Record<string, string>>,
): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "vault-crate-"));
  context.after(() => rm(directory, { recursive: true, force: true }));
  for (const [name, content] of Object.entries(files)) {
    await writeFile(join(directory, name), content);
  }
  return directory;
}

describe("ライセンスの選択", () => {
  for (const expression of ["MIT", "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT/Apache-2.0"]) {
    test(`${expression} は MIT を選ぶ`, () => {
      assert.equal(selectLicense(expression), "MIT");
    });
  }

  test("BSD-3-Clause だけの指定は、そのまま使う", () => {
    assert.equal(selectLicense("BSD-3-Clause"), "BSD-3-Clause");
  });

  for (const expression of [
    "Apache-2.0",
    "MIT AND Unicode-3.0",
    "(MIT OR Apache-2.0) AND Unicode-3.0",
    "BSD-3-Clause OR Apache-2.0",
    "MPL-2.0",
    "",
  ]) {
    test(`扱いを決めていない "${expression}" は失敗する`, () => {
      assert.throws(() => selectLicense(expression), /扱いが決まっていない/);
    });
  }
});

describe("ライセンスの原文の読み取り", () => {
  test("MIT は LICENSE-MIT を優先し、改行と前後の空行をそろえる", async (context) => {
    const directory = await crateDirectory(context, {
      "LICENSE-MIT": `\r\nCopyright A\r\n\r\n${MIT}\r\n\r\n`,
      LICENSE: "other",
      "LICENSE-APACHE": "apache",
    });

    assert.deepEqual(await readLicenseTexts(directory, "MIT"), [`Copyright A\n\n${MIT}`]);
  });

  test("著作権の注記のファイルを、原文の後に加える", async (context) => {
    const directory = await crateDirectory(context, {
      LICENSE: MIT,
      NOTICE: "notice\n",
      COPYRIGHT: "copyright\n",
    });

    assert.deepEqual(await readLicenseTexts(directory, "MIT"), [MIT, "copyright", "notice"]);
  });

  test("BSD-3-Clause は LICENSE を読む", async (context) => {
    const directory = await crateDirectory(context, { LICENSE: BSD });

    assert.deepEqual(await readLicenseTexts(directory, "BSD-3-Clause"), [BSD]);
  });

  for (const [name, files, selected] of [
    ["原文のファイルが無い", { "README.md": MIT }, "MIT"],
    ["MIT の指定で内容が違う", { LICENSE: BSD }, "MIT"],
    ["BSD の指定で内容が違う", { LICENSE: MIT }, "BSD-3-Clause"],
  ] as const) {
    test(`${name}場合は失敗する`, async (context) => {
      const directory = await crateDirectory(context, files);

      await assert.rejects(readLicenseTexts(directory, selected), /原文が無い/);
    });
  }
});

describe("同梱する表示", () => {
  test("Wasm にリンクするクレートを挙げ、手続きマクロと自作のクレートを含めない", async () => {
    const names = (await linkedCrates()).map((crate) => crate.name);

    for (const name of ["argon2", "chacha20poly1305", "curve25519-dalek", "dlmalloc", "subtle"]) {
      assert.ok(names.includes(name), name);
    }
    for (const name of ["aquamarine", "zeroize_derive", "syn", "libc", "fidelogic-core"]) {
      assert.ok(!names.includes(name), name);
    }
  });

  test("コミットした表示は、現在の依存から作ったものと一致する", async () => {
    // 失敗した場合は、`node scripts/third-party.ts` で作り直して差分を確かめる。
    assert.equal(await readFile(OUTPUT_PATH, "utf8"), await renderThirdPartyLicenses());
  });

  test("調べるフィーチャーは、配布する Wasm のビルドと同じである", async () => {
    const script = await repositoryFile("scripts/ci/lib_wasm_build.sh");

    assert.equal(/^DIST_WASM_FEATURES="([^"]+)"$/m.exec(script)?.[1], WASM_FEATURES);
  });

  test("標準ライブラリの表示の版は、ツールチェーンの指定と一致する", async () => {
    const channel = /^channel = "([^"]+)"$/m.exec(await repositoryFile("rust-toolchain.toml"))?.[1];

    assert.ok(channel !== undefined);
    assert.ok(
      (await packageFile("licenses/rust-standard-library.txt")).includes(
        `distributed with Rust ${channel}\n`,
      ),
    );
  });

  test("Unicode の表示の版は、正規化の表と一致する", async () => {
    const tables = await repositoryFile("crates/fidelogic-core/src/nfc/tables.rs");
    const version = /UNICODE_VERSION: \(u8, u8, u8\) = \((\d+), (\d+), (\d+)\);/.exec(tables);

    assert.ok(version !== null);
    assert.ok(
      (await packageFile("licenses/unicode.txt")).includes(`Unicode ${version.slice(1).join(".")}`),
    );
  });
});
