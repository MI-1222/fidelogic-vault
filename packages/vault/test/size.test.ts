/**
 * JS のサイズゲート (`scripts/size.ts`、`scripts/check-size.ts`) のテスト。
 *
 * 一時ディレクトリに、組み立て済みの `dist/` を持つ仮のパッケージを作って測る。
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { describe, test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { brotliCompressSync, constants } from "node:zlib";
import { build } from "esbuild";
import {
  ADDON_ENTRY_POINTS,
  ENTRY_POINTS,
  MAX_ADDON_WIRE_BYTES,
  MAX_WIRE_BYTES,
  measureSize,
  NODE_ENTRY_POINTS,
  type SizeViolationKind,
} from "../scripts/size.ts";

const CLI = fileURLToPath(new URL("../scripts/check-size.ts", import.meta.url));
const BUILD_CLI = fileURLToPath(new URL("../scripts/build.ts", import.meta.url));
const PACKAGE_DIR = fileURLToPath(new URL("..", import.meta.url));

/** 最小の仮のパッケージ。 */
const BASE_FILES: Readonly<Record<string, string>> = {
  "package.json": JSON.stringify({ name: "fixture", type: "module" }),
  "dist/index.js": "export const main = 1;\n",
  "dist/worker.js": 'self.postMessage("ready");\n',
  "dist/webauthn.js": "export const addon = 1;\n",
  "dist/node.js":
    'import { Worker } from "node:worker_threads";\nexport const start = () => new Worker(new URL("./node-worker.js", import.meta.url));\n',
  "dist/node-worker.js":
    'import { parentPort } from "node:worker_threads";\nparentPort.postMessage("ready");\n',
};

/** 仮のパッケージを作る。テストの終了時に削除する。値が `undefined` のファイルは作らない。 */
async function fixture(
  context: TestContext,
  files: Readonly<Record<string, string | undefined>> = {},
): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "vault-size-"));
  context.after(() => rm(directory, { recursive: true, force: true }));
  for (const [path, content] of Object.entries({ ...BASE_FILES, ...files })) {
    if (content === undefined) {
      continue;
    }
    const target = join(directory, path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, content);
  }
  return directory;
}

/** 圧縮の効きにくい、`length` 文字の定数を公開するソース。内容は実行のたびに変わらない。 */
function noise(length: number): string {
  let state = 1;
  let text = "";
  while (text.length < length) {
    // xorshift32。乱数の質は問わない。
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    text += (state >>> 0).toString(36);
  }
  return `export const noise = "${text.slice(0, length)}";\n`;
}

/** 違反の種類を返す。 */
async function violationKinds(directory: string): Promise<SizeViolationKind[]> {
  const report = await measureSize(directory);
  return report.violations.map((violation) => violation.kind);
}

describe("サイズの計測", () => {
  test("上限は 10 KiB で、入口はメインスレッドと Worker の 2 つである", () => {
    assert.equal(MAX_WIRE_BYTES, 10_240);
    assert.deepEqual(ENTRY_POINTS, ["dist/index.js", "dist/worker.js"]);
    assert.deepEqual(ADDON_ENTRY_POINTS, ["dist/webauthn.js"]);
    assert.equal(MAX_ADDON_WIRE_BYTES, 1_024);
    assert.deepEqual(NODE_ENTRY_POINTS, ["dist/node.js", "dist/node-worker.js"]);
  });

  test("入口ごとに束ねて minify し、Brotli の後の和を返す", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": 'export { helper } from "./helper.js";\n',
      "dist/helper.js": `// ${"c".repeat(500)}\n/*! ${"l".repeat(500)} */\nexport function helper(argumentName) {\n  return argumentName + 1;\n}\n`,
      "dist/worker.js": 'import { helper } from "./helper.js";\nself.postMessage(helper(1));\n',
    });

    const report = await measureSize(directory);

    assert.deepEqual(report.violations, []);
    assert.equal(report.maxWireBytes, MAX_WIRE_BYTES);
    assert.deepEqual(
      report.bundles.map((bundle) => bundle.entryPoint),
      ["dist/index.js", "dist/worker.js"],
    );
    for (const bundle of report.bundles) {
      // 期待値は、同じ指定の束ねと Brotli (品質 11) を、テストの側で行って求める。
      const built = await build({
        absWorkingDir: directory,
        entryPoints: [bundle.entryPoint],
        bundle: true,
        minify: true,
        format: "esm",
        target: "es2022",
        charset: "utf8",
        legalComments: "none",
        write: false,
      });
      const code = built.outputFiles[0]?.contents ?? new Uint8Array();
      assert.ok(code.length < 200, "コメントか長い名前が残っています。");
      assert.equal(bundle.minifiedBytes, code.length);
      assert.equal(
        bundle.wireBytes,
        brotliCompressSync(code, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length,
      );
    }
    assert.equal(
      report.totalWireBytes,
      report.bundles.reduce((sum, bundle) => sum + bundle.wireBytes, 0),
    );
  });

  test("ES2022 に無い構文は、書き換えた後のサイズを測る", async (context) => {
    const source = "export async function use(resource) {\n  await using held = resource;\n}\n";
    const directory = await fixture(context, { "dist/index.js": source });

    const [main] = (await measureSize(directory)).bundles;

    // `await using` を書き換える補助の関数が加わるため、ソースより長くなる。
    assert.ok((main?.minifiedBytes ?? 0) > source.length * 2);
  });

  test("構文は ES2022 を対象に出力する", async (context) => {
    // 非公開のフィールドは ES2021 で、正規表現の `v` フラグは ES2022 で書き換わる。
    const source = [
      "export class Held {",
      "  #value = 1;",
      "  read() {",
      "    return this.#value;",
      "  }",
      "}",
      "export const pattern = /[a]/v;",
      "",
    ].join("\n");
    const directory = await fixture(context, { "dist/index.js": source });

    const [main] = (await measureSize(directory)).bundles;
    const expected = await build({
      absWorkingDir: directory,
      entryPoints: ["dist/index.js"],
      bundle: true,
      minify: true,
      format: "esm",
      target: "es2022",
      charset: "utf8",
      legalComments: "none",
      write: false,
      logLevel: "silent",
    });

    assert.equal(main?.minifiedBytes, expected.outputFiles[0]?.contents.length);
  });

  test("相対パスのディレクトリも測れる", async (context) => {
    const directory = await fixture(context);

    const report = await measureSize(relative(process.cwd(), directory));

    assert.deepEqual(report.violations, []);
  });

  test("非 ASCII の文字は UTF-8 のまま出力して測る", async (context) => {
    const text = "失敗しました。".repeat(20);
    const directory = await fixture(context, {
      "dist/index.js": `export const message = "${text}";\n`,
    });

    const [main] = (await measureSize(directory)).bundles;

    // `\u` 形式の出力は 1 文字が 6 バイトになる。
    assert.ok((main?.minifiedBytes ?? 0) < Buffer.byteLength(text) + 100);
  });

  test("和が上限と等しければ通り、1 バイト超えると失敗する", async (context) => {
    const directory = await fixture(context);
    const { totalWireBytes } = await measureSize(directory);

    const equal = await measureSize(directory, { maxWireBytes: totalWireBytes });
    const over = await measureSize(directory, { maxWireBytes: totalWireBytes - 1 });

    assert.deepEqual(equal.violations, []);
    assert.equal(over.maxWireBytes, totalWireBytes - 1);
    assert.deepEqual(
      over.violations.map((violation) => violation.kind),
      ["sizeExceeded"],
    );
  });

  test("各入口が上限以内でも、和が超えると失敗する", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": noise(8_000),
      "dist/worker.js": `import { noise } from "./other.js";\nself.postMessage(noise);\n`,
      "dist/other.js": noise(8_000),
    });

    const report = await measureSize(directory);

    assert.ok(report.bundles.every((bundle) => bundle.wireBytes <= MAX_WIRE_BYTES));
    assert.ok(report.totalWireBytes > MAX_WIRE_BYTES);
    assert.deepEqual(
      report.violations.map((violation) => violation.kind),
      ["sizeExceeded"],
    );
  });

  test("シンボリックリンクを経由したディレクトリも測れる", async (context) => {
    const directory = await fixture(context);
    const parent = await mkdtemp(join(tmpdir(), "vault-size-link-"));
    context.after(() => rm(parent, { recursive: true, force: true }));
    const link = join(parent, "link");
    await symlink(directory, link, "dir");

    const report = await measureSize(link);

    assert.deepEqual(report.violations, []);
    assert.equal(report.totalWireBytes, (await measureSize(directory)).totalWireBytes);
  });

  test("入口が無い場合は失敗する", async (context) => {
    const directory = await fixture(context, { "dist/worker.js": undefined });

    await assert.rejects(measureSize(directory), /dist\/worker\.js/);
  });

  for (const entryPoint of NODE_ENTRY_POINTS) {
    test(`Node.js の入口 ${entryPoint} が無い場合も失敗する`, async (context) => {
      const directory = await fixture(context, { [entryPoint]: undefined });

      await assert.rejects(measureSize(directory), new RegExp(entryPoint.replace(".", "\\.")));
    });
  }

  test("ブラウザの入口が Node.js の組み込みモジュールを読むと失敗する", async (context) => {
    const directory = await fixture(context, {
      "dist/worker.js":
        'import { parentPort } from "node:worker_threads";\nparentPort.postMessage(1);\n',
    });

    await assert.rejects(measureSize(directory), /node:worker_threads/);
  });

  test("dist が無い場合は、組み立てを促して失敗する", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": undefined,
      "dist/worker.js": undefined,
      "dist/webauthn.js": undefined,
      "dist/node.js": undefined,
      "dist/node-worker.js": undefined,
      "src/index.ts": "export const main: number = 1;\n",
    });

    await assert.rejects(measureSize(directory), /dist が無い.*npm run build/);
  });

  test("解決できないインポートがある場合は失敗する", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": 'export { missing } from "missing-package";\n',
    });

    await assert.rejects(measureSize(directory), /missing-package/);
  });
});

describe("補助の入口", () => {
  test("補助は入口ごとに測り、コアのサイズの和に含めない", async (context) => {
    const base = await measureSize(await fixture(context));
    const directory = await fixture(context, {
      "dist/webauthn.js": `// ${"c".repeat(500)}\nexport function addon(argumentName) {\n  return argumentName + 1;\n}\n`,
    });

    const report = await measureSize(directory);

    assert.deepEqual(report.violations, []);
    assert.equal(report.maxAddonWireBytes, MAX_ADDON_WIRE_BYTES);
    assert.deepEqual(
      report.addons.map((addon) => addon.entryPoint),
      ["dist/webauthn.js"],
    );
    assert.equal(report.totalWireBytes, base.totalWireBytes);
    const built = await build({
      absWorkingDir: directory,
      entryPoints: ["dist/webauthn.js"],
      bundle: true,
      minify: true,
      format: "esm",
      target: "es2022",
      charset: "utf8",
      legalComments: "none",
      write: false,
    });
    const code = built.outputFiles[0]?.contents ?? new Uint8Array();
    assert.equal(report.addons[0]?.minifiedBytes, code.length);
    assert.equal(
      report.addons[0]?.wireBytes,
      brotliCompressSync(code, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length,
    );
  });

  test("補助が上限と等しければ通り、1 バイト超えると失敗する", async (context) => {
    const directory = await fixture(context);
    const { addons } = await measureSize(directory);
    const wireBytes = addons[0]?.wireBytes ?? 0;

    const equal = await measureSize(directory, { maxAddonWireBytes: wireBytes });
    const over = await measureSize(directory, { maxAddonWireBytes: wireBytes - 1 });

    assert.deepEqual(equal.violations, []);
    assert.equal(over.maxAddonWireBytes, wireBytes - 1);
    assert.deepEqual(
      over.violations.map((violation) => violation.kind),
      ["sizeExceeded"],
    );
    assert.match(over.violations[0]?.message ?? "", /dist\/webauthn\.js/);
  });

  test("補助が上限を超えても、コアの和の判定には影響しない", async (context) => {
    const directory = await fixture(context, { "dist/webauthn.js": noise(4_000) });

    const report = await measureSize(directory);

    assert.ok(report.addons.every((addon) => addon.wireBytes > MAX_ADDON_WIRE_BYTES));
    assert.ok(report.totalWireBytes < MAX_WIRE_BYTES);
    assert.deepEqual(
      report.violations.map((violation) => violation.kind),
      ["sizeExceeded"],
    );
  });

  for (const core of ENTRY_POINTS) {
    test(`コアの入口 ${core} が補助を束ねると失敗する`, async (context) => {
      const directory = await fixture(context, {
        [core]: 'export { addon } from "./webauthn.js";\n',
      });

      const kinds = await violationKinds(directory);

      assert.ok(kinds.includes("addonInCore"), `違反の種類: ${kinds.join(", ")}`);
    });
  }

  test("コアと補助が共通のモジュールを読むことは許す", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": 'export { shared } from "./shared.js";\n',
      "dist/webauthn.js": 'import { shared } from "./shared.js";\nexport const addon = shared;\n',
      "dist/shared.js": "export const shared = 1;\n",
    });

    assert.deepEqual((await measureSize(directory)).violations, []);
  });

  test("補助の入口が無い場合は失敗する", async (context) => {
    const directory = await fixture(context, { "dist/webauthn.js": undefined });

    await assert.rejects(measureSize(directory), /dist\/webauthn\.js/);
  });

  test("補助が dist の外のファイルを束ねると失敗する", async (context) => {
    const directory = await fixture(context, {
      "dist/webauthn.js": 'export { outside } from "../outside.js";\n',
      "outside.js": "export const outside = 1;\n",
    });

    assert.ok((await violationKinds(directory)).includes("externalInput"));
  });
});

describe("Node.js の入口", () => {
  test("Node.js の入口と、それだけが読むファイルは、サイズの和に含めない", async (context) => {
    const base = await measureSize(await fixture(context));
    const directory = await fixture(context, {
      "dist/node.js": `import { noise } from "./node-helper.js";\nexport const start = () => noise;\n`,
      "dist/node-helper.js": noise(MAX_WIRE_BYTES * 2),
    });

    const report = await measureSize(directory);

    assert.deepEqual(report.violations, []);
    assert.deepEqual(
      report.bundles.map((bundle) => bundle.entryPoint),
      ["dist/index.js", "dist/worker.js"],
    );
    assert.equal(report.totalWireBytes, base.totalWireBytes);
  });

  test("Node.js の入口は、node: の組み込みモジュールだけを外部に残せる", async (context) => {
    const directory = await fixture(context, {
      "dist/node.js": [
        'import { Worker } from "node:worker_threads";',
        'import { readFile } from "fs";',
        'import { remote } from "https://example.invalid/remote.js";',
        "export const start = () => [Worker, readFile, remote];",
        "",
      ].join("\n"),
    });

    const report = await measureSize(directory);

    assert.deepEqual(
      report.violations.map((violation) => violation.kind),
      ["externalImport", "externalImport"],
    );
    assert.match(report.violations[0]?.message ?? "", / fs /);
    assert.match(report.violations[1]?.message ?? "", /example\.invalid/);
  });

  test("Node.js の入口が dist の外のファイルを束ねると違反になる", async (context) => {
    const directory = await fixture(context, {
      "dist/node-worker.js": 'import { outside } from "../outside.js";\nconsole.log(outside);\n',
      "outside.js": "export const outside = 1;\n",
    });

    const report = await measureSize(directory);

    assert.deepEqual(
      report.violations.map((violation) => violation.kind),
      ["externalInput"],
    );
    assert.match(report.violations[0]?.message ?? "", /outside\.js/);
  });
});

describe("実行時の依存の検査", () => {
  for (const [field, value] of [
    ["dependencies", { left: "1.0.0" }],
    ["peerDependencies", { left: "1.0.0" }],
    ["optionalDependencies", { left: "1.0.0" }],
    ["bundleDependencies", ["left"]],
    ["bundledDependencies", ["left"]],
    ["bundleDependencies", true],
  ] as const) {
    test(`${field} の ${JSON.stringify(value)} は違反になる`, async (context) => {
      const directory = await fixture(context, {
        "package.json": JSON.stringify({ name: "fixture", [field]: value }),
      });

      const report = await measureSize(directory);

      assert.deepEqual(
        report.violations.map((violation) => violation.kind),
        ["runtimeDependency"],
      );
      assert.match(report.violations[0]?.message ?? "", new RegExp(field));
    });
  }

  test("空の指定と開発用の依存は違反にならない", async (context) => {
    const directory = await fixture(context, {
      "package.json": JSON.stringify({
        name: "fixture",
        dependencies: {},
        peerDependencies: {},
        optionalDependencies: {},
        bundleDependencies: [],
        bundledDependencies: false,
        devDependencies: { left: "1.0.0" },
      }),
    });

    assert.deepEqual(await violationKinds(directory), []);
  });

  test("node_modules のパッケージを束ねると違反になる", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": 'export { left } from "left";\n',
      "node_modules/left/package.json": JSON.stringify({ name: "left", main: "src/index.js" }),
      "node_modules/left/src/index.js": "export const left = 1;\n",
    });

    const report = await measureSize(directory);

    assert.deepEqual(
      report.violations.map((violation) => violation.kind),
      ["externalInput"],
    );
    assert.match(report.violations[0]?.message ?? "", /node_modules\/left/);
  });

  test("2 つの入口が同じ外部のファイルを読んでも、違反は 1 件になる", async (context) => {
    const directory = await fixture(context, {
      "dist/index.js": 'export { outside } from "../outside.js";\n',
      "dist/worker.js": 'import { outside } from "../outside.js";\nself.postMessage(outside);\n',
      "outside.js": "export const outside = 1;\n",
    });

    assert.deepEqual(await violationKinds(directory), ["externalInput"]);
  });

  test("dist の外のファイルを束ねると違反になる", async (context) => {
    const directory = await fixture(context, {
      "dist/worker.js":
        'import { outside } from "../src/outside.ts";\nself.postMessage(outside);\n',
      "src/outside.ts": "export const outside: number = 1;\n",
    });

    assert.deepEqual(await violationKinds(directory), ["externalInput"]);
  });

  for (const [name, source] of [
    ["静的な", 'import "https://example.invalid/a.js";\n'],
    ["動的な", 'export const load = () => import("https://example.invalid/a.js");\n'],
  ] as const) {
    test(`URL からの${name}インポートは違反になる`, async (context) => {
      const directory = await fixture(context, { "dist/index.js": source });

      const report = await measureSize(directory);

      assert.deepEqual(
        report.violations.map((violation) => violation.kind),
        ["externalImport"],
      );
      assert.match(report.violations[0]?.message ?? "", /example\.invalid/);
    });
  }
});

describe("計測の対象の漏れの検査", () => {
  for (const [path, content] of [
    ["dist/extra.js", "self.postMessage(1);\n"],
    ["dist/nested/extra.js", "self.postMessage(1);\n"],
    ["dist/extra.mjs", "self.postMessage(1);\n"],
    ["dist/extra.cjs", "self.postMessage(1);\n"],
    ["dist/extra.jsx", "export const view = <b />;\n"],
    ["dist/side-effect.js", 'import "./index.js";\n'],
  ] as const) {
    test(`どの入口からも読まれない ${path} は違反になる`, async (context) => {
      const directory = await fixture(context, { [path]: content });

      const report = await measureSize(directory);

      assert.deepEqual(
        report.violations.map((violation) => violation.kind),
        ["unmeasuredSource"],
      );
      assert.ok(report.violations[0]?.message.includes(path));
    });
  }

  test("読まれないファイルがコードでなければ違反にならない", async (context) => {
    const directory = await fixture(context, {
      "dist/integrity.json": '{ "a": 1 }\n',
      "dist/vault.wasm": "wasm",
      "dist/comment.js": "// コメントだけのファイル。\n",
    });

    assert.deepEqual(await violationKinds(directory), []);
  });

  test("型だけのソースの出力と型の宣言は、読まれなくてよい", async (context) => {
    const directory = await fixture(context, {
      "dist/types.js": "/** 型だけ。 */\nexport {};\n",
      "dist/types.d.ts": "export interface Shape {\n  readonly size: number;\n}\n",
      "dist/index.d.ts": "export declare const main = 1;\n",
    });

    assert.deepEqual(await violationKinds(directory), []);
  });

  test("dist の外のファイルは、漏れの対象にしない", async (context) => {
    const directory = await fixture(context, {
      "src/extra.js": "self.postMessage(1);\n",
    });

    assert.deepEqual(await violationKinds(directory), []);
  });
});

/** CLI を実行し、終了コードと出力を返す。 */
function runCli(
  directory: string,
  summary?: string,
): Promise<{ code: number; stdout: string; stderr: string }> {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env["GITHUB_STEP_SUMMARY"];
  if (summary !== undefined) {
    env["GITHUB_STEP_SUMMARY"] = summary;
  }
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI, directory], { env }, (error, stdout, stderr) => {
      resolve({ code: error === null ? 0 : Number(error.code), stdout, stderr });
    });
  });
}

describe("サイズゲートの実行", () => {
  test("このパッケージは組み立ての後に、ディレクトリの指定なしで通る", async () => {
    // このテストだけが、パッケージの `dist/` を書き換える。
    const stale = join(PACKAGE_DIR, "dist", "stale.js");
    await mkdir(dirname(stale), { recursive: true });
    await writeFile(stale, "self.postMessage(1);\n");
    await promisify(execFile)(process.execPath, [BUILD_CLI], { cwd: tmpdir() });
    await assert.rejects(readFile(stale), { code: "ENOENT" });
    const report = await measureSize(PACKAGE_DIR);

    const result = await new Promise<{ code: number; stdout: string }>((resolve) => {
      const env: NodeJS.ProcessEnv = { ...process.env };
      delete env["GITHUB_STEP_SUMMARY"];
      execFile(process.execPath, [CLI], { env, cwd: tmpdir() }, (error, stdout) => {
        resolve({ code: error === null ? 0 : Number(error.code), stdout });
      });
    });

    assert.equal(result.code, 0);
    assert.match(result.stdout, new RegExp(`合計.*${report.totalWireBytes} B`));
  });

  test("違反が無ければ終了コード 0 で、入口ごとのサイズと和を出力する", async (context) => {
    const directory = await fixture(context);
    const report = await measureSize(directory);

    const result = await runCli(directory);

    assert.equal(result.code, 0, result.stderr);
    for (const bundle of report.bundles) {
      assert.match(result.stdout, new RegExp(`${bundle.entryPoint}.*${bundle.wireBytes} B`));
    }
    assert.match(result.stdout, new RegExp(`合計.*${report.totalWireBytes} B.*10240 B`));
    for (const addon of report.addons) {
      assert.match(
        result.stdout,
        new RegExp(`補助 ${addon.entryPoint}.*${addon.wireBytes} B.*1024 B`),
      );
    }
    assert.match(result.stdout, /成功/);
  });

  test("上限を超えると終了コード 1 で、違反を出力する", async (context) => {
    const directory = await fixture(context, { "dist/index.js": noise(16_000), "summary.md": "" });
    const summary = join(directory, "summary.md");

    const result = await runCli(directory, summary);

    assert.equal(result.code, 1);
    assert.match(await readFile(summary, "utf8"), /合計.*FAIL/);
    assert.match(result.stderr, /上限.*超過/);
    assert.doesNotMatch(result.stdout, /成功/);
  });

  test("サイズが上限以内でも実行時の依存があると、終了コード 1 で、結果の表は FAIL になる", async (context) => {
    const directory = await fixture(context, {
      "package.json": JSON.stringify({ name: "fixture", dependencies: { left: "1.0.0" } }),
      "summary.md": "",
    });
    const summary = join(directory, "summary.md");

    const result = await runCli(directory, summary);

    assert.equal(result.code, 1);
    assert.match(result.stderr, /dependencies/);
    assert.match(await readFile(summary, "utf8"), /合計.*FAIL/);
  });

  test("束ねられない場合は 0 以外で終了する", async (context) => {
    const directory = await fixture(context, { "dist/worker.js": undefined });

    const result = await runCli(directory);

    assert.notEqual(result.code, 0);
    assert.doesNotMatch(result.stdout, /成功/);
  });

  test("GITHUB_STEP_SUMMARY があれば、結果の表を追記する", async (context) => {
    const directory = await fixture(context, { "summary.md": "前の内容\n" });
    const summary = join(directory, "summary.md");
    const report = await measureSize(directory);

    const result = await runCli(directory, summary);

    assert.equal(result.code, 0, result.stderr);
    const written = await readFile(summary, "utf8");
    assert.ok(written.startsWith("前の内容\n"));
    assert.match(written, new RegExp(`dist/worker\\.js.*${report.bundles[1]?.wireBytes} bytes`));
    assert.match(written, new RegExp(`合計.*${report.totalWireBytes} bytes.*PASS`));
    assert.match(
      written,
      new RegExp(`dist/webauthn\\.js.*${report.addons[0]?.wireBytes} bytes.*1024 bytes.*PASS`),
    );
  });

  test("補助が上限を超えると終了コード 1 で、結果の表の補助の行は FAIL になる", async (context) => {
    const directory = await fixture(context, {
      "dist/webauthn.js": noise(4_000),
      "summary.md": "",
    });
    const summary = join(directory, "summary.md");

    const result = await runCli(directory, summary);

    assert.equal(result.code, 1);
    assert.match(result.stderr, /dist\/webauthn\.js.*超過/);
    assert.match(await readFile(summary, "utf8"), /dist\/webauthn\.js.*1024 bytes.*FAIL/);
  });
});
