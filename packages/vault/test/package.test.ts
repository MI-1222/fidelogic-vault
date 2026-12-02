/**
 * 配布するパッケージ (`scripts/build.ts` の出力と `package.json` の公開の指定) のテスト。
 *
 * 一時ディレクトリに、`package.json`、第三者のライセンス表示、組み立てた `dist/` を持つパッケージを作る。
 * 本番ビルドの Wasm は、`scripts/ci/check_wasm_size.sh` で先に生成する。
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, test, type TestContext } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { transform } from "esbuild";
import { buildPackage, copyLicense, DEFAULT_WASM_PATH } from "../scripts/build.ts";
import { BROWSER_TARGETS, esbuildTargets, NODE_MINIMUM_VERSION } from "../scripts/targets.ts";
import * as source from "../src/index.ts";
import * as nodeSource from "../src/node.ts";
import * as webauthnSource from "../src/webauthn.ts";

const PACKAGE_DIR = fileURLToPath(new URL("..", import.meta.url));
const TSC = join(PACKAGE_DIR, "node_modules/typescript/bin/tsc");
const run = promisify(execFile);

/** `src/` のモジュールの名前。 */
const MODULES = (await readdir(join(PACKAGE_DIR, "src")))
  .filter((name) => name.endsWith(".ts"))
  .map((name) => name.slice(0, -".ts".length));

/** `dist/` にあるはずのファイル。 */
const DIST_FILES = [
  ...MODULES.flatMap((name) => [`${name}.d.ts`, `${name}.js`]),
  "integrity.json",
  "vault.wasm",
].sort();

/** 一時ディレクトリを作る。 */
function temporaryDirectory(prefix: string): Promise<string> {
  return mkdtemp(join(tmpdir(), `vault-${prefix}-`));
}

/** テストの終了時に削除する一時ディレクトリを作る。 */
async function scratch(context: TestContext): Promise<string> {
  const directory = await temporaryDirectory("package-case");
  context.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

/** ディレクトリの中のファイルの名前と内容の SHA-256 を、名前の順に返す。 */
async function digests(directory: string): Promise<[string, string][]> {
  const names = (await readdir(directory)).sort();
  return Promise.all(
    names.map(async (name): Promise<[string, string]> => {
      const content = await readFile(join(directory, name));
      return [name, createHash("sha256").update(content).digest("hex")];
    }),
  );
}

/** 組み立てたパッケージ。 */
let packageDir = "";
/** 上のパッケージを、`node_modules` から参照する利用側のディレクトリ。 */
let consumerDir = "";

before(async () => {
  packageDir = await temporaryDirectory("package");
  for (const name of ["package.json", "THIRD_PARTY_LICENSES.txt"]) {
    await copyFile(join(PACKAGE_DIR, name), join(packageDir, name));
  }
  await buildPackage({ outDir: join(packageDir, "dist") });

  consumerDir = await temporaryDirectory("consumer");
  await writeFile(join(consumerDir, "package.json"), '{ "name": "consumer", "type": "module" }\n');
  await mkdir(join(consumerDir, "node_modules/@fidelogic"), { recursive: true });
  await symlink(packageDir, join(consumerDir, "node_modules/@fidelogic/vault"), "dir");
});

after(async () => {
  for (const directory of [packageDir, consumerDir]) {
    await rm(directory, { recursive: true, force: true });
  }
});

describe("基準のビルド環境", () => {
  test("Node.js の版は、CI と公開のワークフローの指定と一致する", async () => {
    const dockerfile = await readFile(new URL("../../../Dockerfile.dist", import.meta.url), "utf8");
    const pinned = /^FROM node:(\d+\.\d+\.\d+)-/m.exec(dockerfile)?.[1];
    assert.ok(pinned !== undefined);

    for (const name of ["ci.yml", "release.yml"]) {
      const workflow = await readFile(
        new URL(`../../../.github/workflows/${name}`, import.meta.url),
        "utf8",
      );
      const versions = [...workflow.matchAll(/node-version: (\S+)/g)].map((match) => match[1]);
      assert.ok(versions.length > 0, name);
      assert.deepEqual(new Set(versions), new Set([pinned]), name);
    }
  });
});

describe("配布する dist の内容", () => {
  test("各モジュールの JS と型定義、Wasm、ハッシュの一覧だけを持つ", async () => {
    assert.deepEqual((await readdir(join(packageDir, "dist"))).sort(), DIST_FILES);
  });

  test("同梱する Wasm は本番ビルドで、ハッシュの一覧が一致する", async () => {
    const wasm = await readFile(join(packageDir, "dist/vault.wasm"));
    const manifest: unknown = JSON.parse(
      await readFile(join(packageDir, "dist/integrity.json"), "utf8"),
    );

    assert.deepEqual(wasm, await readFile(DEFAULT_WASM_PATH));
    assert.deepEqual(manifest, {
      "vault.wasm": {
        sha256: createHash("sha256").update(wasm).digest("hex"),
        integrity: `sha384-${createHash("sha384").update(wasm).digest("base64")}`,
      },
    });
  });

  test("出力する JS は、TypeScript の拡張子を指定しない", async () => {
    for (const name of MODULES) {
      const code = await readFile(join(packageDir, `dist/${name}.js`), "utf8");

      assert.doesNotMatch(
        code,
        /(?:\bfrom|\bimport\s*\(?)\s*["'][^"'\n]*\.ts["']|new URL\(\s*["'][^"'\n]*\.ts["']/,
        name,
      );
    }
  });

  test("同じ入力からは、同じ内容を出力する", async (context) => {
    const outDir = join(await scratch(context), "dist");

    await buildPackage({ outDir });

    assert.deepEqual(await digests(outDir), await digests(join(packageDir, "dist")));
  });

  test("指定の Wasm を同梱する", async (context) => {
    const directory = await scratch(context);
    const wasmPath = join(directory, "other.wasm");
    await writeFile(wasmPath, "other");

    await buildPackage({ outDir: join(directory, "dist"), wasmPath });

    assert.equal(await readFile(join(directory, "dist/vault.wasm"), "utf8"), "other");
  });

  test("空でない出力先は拒否して、中のファイルを残す", async (context) => {
    const outDir = await scratch(context);
    await writeFile(join(outDir, "keep.txt"), "keep");

    await assert.rejects(buildPackage({ outDir }), /出力先が空でない/);

    assert.deepEqual(await readdir(outDir), ["keep.txt"]);
  });

  test("Wasm が無い場合は、生成の手順を示して失敗し、何も出力しない", async (context) => {
    const directory = await scratch(context);

    await assert.rejects(
      buildPackage({ outDir: join(directory, "dist"), wasmPath: join(directory, "missing.wasm") }),
      /check_wasm_size\.sh/,
    );

    assert.deepEqual(await readdir(directory), []);
  });
});

/** esbuild で ES モジュールとして変換した結果。 */
async function lowered(code: string, target: string | string[]): Promise<string> {
  return (await transform(code, { format: "esm", target, logLevel: "silent" })).code;
}

describe("対象のブラウザ", () => {
  test("dist の JS は、最低の版に向けて変換しても変わらない", async () => {
    for (const name of MODULES) {
      const code = await readFile(join(packageDir, `dist/${name}.js`), "utf8");

      assert.equal(await lowered(code, esbuildTargets()), await lowered(code, "esnext"), name);
    }
  });

  test("最低の版が対応しない構文を含む JS は、変換で変わる", async () => {
    // 自動アクセサーは、どの最低の版にも無い構文である。
    const code = "export class Sample { accessor value = 1; }\n";

    assert.notEqual(await lowered(code, esbuildTargets()), await lowered(code, "esnext"));
  });

  test("手引きの表は、最低の版と一致する", async () => {
    const guide = await readFile(
      new URL("../../../docs/sdk-integration.md", import.meta.url),
      "utf8",
    );
    const section = /^## 対象の環境\n([\s\S]*?)^## /m.exec(guide)?.[1] ?? "";
    const rows = [...section.matchAll(/^\| ([^|]+?) \| ([\d.]+) \|$/gm)].map(
      ([, name, version]) => ({ name, version }),
    );

    assert.deepEqual(
      rows,
      BROWSER_TARGETS.map(({ name, version }) => ({ name, version })),
    );
  });
});

describe("対象の Node.js", () => {
  test("dist の JS は、最低の版に向けて変換しても変わらない", async () => {
    for (const name of MODULES) {
      const code = await readFile(join(packageDir, `dist/${name}.js`), "utf8");

      assert.equal(
        await lowered(code, `node${NODE_MINIMUM_VERSION}`),
        await lowered(code, "esnext"),
        name,
      );
    }
  });

  test("最低の版は、engines と、CI で実行するコンテナの版と一致する", async () => {
    const manifest = JSON.parse(await readFile(join(PACKAGE_DIR, "package.json"), "utf8")) as {
      engines: { node: string };
    };
    const workflow = await readFile(
      new URL("../../../.github/workflows/ci.yml", import.meta.url),
      "utf8",
    );
    const images = [...workflow.matchAll(/\bnode:(\S+)/g)].map((match) => match[1]);

    assert.equal(manifest.engines.node, `>=${NODE_MINIMUM_VERSION}`);
    assert.equal(images.length, 1);
    assert.match(
      images[0] ?? "",
      new RegExp(`^${NODE_MINIMUM_VERSION.replaceAll(".", "\\.")}-[a-z-]+@sha256:[0-9a-f]{64}$`),
    );
  });

  test("手引きは、最低の版を示す", async () => {
    const guide = await readFile(
      new URL("../../../docs/sdk-integration.md", import.meta.url),
      "utf8",
    );
    const section = /^## 対象の環境\n([\s\S]*?)^## /m.exec(guide)?.[1] ?? "";

    assert.ok(section.includes(`Node.js ${NODE_MINIMUM_VERSION} 以降`));
  });
});

describe("公開の指定", () => {
  test("公開の指定が指すファイルは、すべて存在する", async () => {
    const manifest = JSON.parse(await readFile(join(packageDir, "package.json"), "utf8")) as {
      exports: Record<string, string | Record<string, string>>;
    };
    const targets = Object.values(manifest.exports).flatMap((value) =>
      typeof value === "string" ? [value] : Object.values(value),
    );

    assert.ok(targets.length > 0);
    for (const target of targets) {
      await assert.doesNotReject(readFile(join(packageDir, target)), target);
    }
  });

  test("ライセンスは MIT で、公開を禁止したままである", async () => {
    const manifest = JSON.parse(await readFile(join(packageDir, "package.json"), "utf8")) as {
      license: unknown;
      private: unknown;
    };

    assert.equal(manifest.license, "MIT");
    assert.equal(manifest.private, true);
  });

  test("パッケージ名で読み込むと、ソースの入口と同じ名前を公開する", async () => {
    const script = `
      const sdk = await import("@fidelogic/vault");
      const node = await import("@fidelogic/vault/node");
      const webauthn = await import("@fidelogic/vault/webauthn");
      const paths = ["worker.js", "vault.wasm", "integrity.json"].map((name) =>
        import.meta.resolve("@fidelogic/vault/" + name));
      console.log(JSON.stringify({
        names: Object.keys(sdk).sort(),
        nodeNames: Object.keys(node).sort(),
        webauthnNames: Object.keys(webauthn).sort(),
        paths,
      }));
    `;

    const { stdout } = await run(process.execPath, ["--input-type=module", "-e", script], {
      cwd: consumerDir,
    });
    const result = JSON.parse(stdout) as {
      names: string[];
      nodeNames: string[];
      webauthnNames: string[];
      paths: string[];
    };

    assert.deepEqual(result.names, Object.keys(source).sort());
    assert.deepEqual(result.nodeNames, Object.keys(nodeSource).sort());
    assert.deepEqual(result.webauthnNames, Object.keys(webauthnSource).sort());
    // 補助の名前は、コアの入口に含めない。
    assert.deepEqual(
      result.webauthnNames.filter((name) => result.names.includes(name)),
      [],
    );
    assert.deepEqual(
      result.paths.map((path) => path.split("/").slice(-2).join("/")),
      ["dist/worker.js", "dist/vault.wasm", "dist/integrity.json"],
    );
  });

  test("Node.js で、パッケージ名で読み込んだ配布物による一連の操作に成功する", async () => {
    const script = join(consumerDir, "check-node.mjs");
    await copyFile(join(PACKAGE_DIR, "scripts/check-node.mjs"), script);

    const { stdout } = await run(process.execPath, [script], { cwd: consumerDir });

    assert.match(stdout, /での作成、保存、読み込み直しに成功。/);
  });

  for (const [name, module, moduleResolution, lib] of [
    ["NodeNext と DOM", "nodenext", "nodenext", ["ES2022", "DOM"]],
    ["バンドラーと DOM", "esnext", "bundler", ["ES2022", "DOM"]],
    ["NodeNext と WebWorker", "nodenext", "nodenext", ["ES2022", "WebWorker"]],
  ] as const) {
    test(`利用側の型検査は、${name} の指定で通る`, async () => {
      // DOM の型を読み込む指定では、WebAuthn の型にも渡せることを確かめる。
      const domCode = (lib as readonly string[]).includes("DOM")
        ? `export function register(options: PublicKeyCredentialCreationOptions, salt: Uint8Array): PublicKeyCredentialCreationOptions {
  return prfCreateOptions(options, salt);
}
export function request(options: PublicKeyCredentialRequestOptions, salt: Uint8Array): PublicKeyCredentialRequestOptions {
  return prfGetOptions(options, salt);
}
export function prfOutputOf(credential: PublicKeyCredential): Uint8Array | undefined {
  return readPrfOutput(credential);
}
`
        : "";
      // 型が `any` に落ちると、`@ts-expect-error` の行に誤りが無くなり、型検査が失敗する。
      await writeFile(
        join(consumerDir, "main.ts"),
        `import { readVaultMetadata, VaultClient, type VaultSession, type WorkerPort } from "@fidelogic/vault";
import { createNodeWorker } from "@fidelogic/vault/node";
import { prfCreateOptions, prfGetOptions, readPrfOutput } from "@fidelogic/vault/webauthn";
import integrity from "@fidelogic/vault/integrity.json" with { type: "json" };

// Node.js 向けの入口の型は、Node.js の型を読み込まない指定でも解決できる。
export const nodeWorker: () => WorkerPort = createNodeWorker;

export async function open(bytes: Uint8Array, createWorker: () => WorkerPort): Promise<VaultSession> {
  const client = await VaultClient.load(
    { url: "/vault.wasm", integrity: integrity["vault.wasm"].integrity },
    { createWorker },
  );
  await using session = await client.openVault(bytes);
  const epoch: bigint = readVaultMetadata(bytes).epoch;
  await session.seal(epoch);
  return session;
}

// 補助は、渡した指定の型を保つ。DOM の型を読み込まない指定でも解決できる。
export const created = prfCreateOptions({ challenge: new Uint8Array(32) }, new Uint8Array(32));
export const challenge: Uint8Array = created.challenge;
export const output: Uint8Array | undefined = readPrfOutput({ getClientExtensionResults: () => ({}) });

// 既に \`userVerification\` を別の値で指定していても、戻り値の型は \`never\` に潰れず、他の項目を保つ。
const salt = new Uint8Array(32);
const requested = prfGetOptions({ challenge: salt, userVerification: "preferred" as const }, salt);
export const requestedChallenge: Uint8Array = requested.challenge;
export const requestedVerification: "required" = requested.userVerification;
const registered = prfCreateOptions(
  { authenticatorSelection: { residentKey: "required" as const, userVerification: "preferred" as const } },
  salt,
);
export const registeredResidentKey: "required" = registered.authenticatorSelection.residentKey;
export const registeredVerification: "required" = registered.authenticatorSelection.userVerification;
${domCode}
// @ts-expect-error 引数の型の誤りを検出する。
readVaultMetadata("text");

// @ts-expect-error salt の型の誤りを検出する。
prfCreateOptions({}, "text");
`,
      );
      const compilerOptions = {
        target: "ES2022",
        module,
        moduleResolution,
        lib,
        types: [],
        strict: true,
        noEmit: true,
        skipLibCheck: false,
        resolveJsonModule: true,
      };
      await writeFile(
        join(consumerDir, "tsconfig.json"),
        JSON.stringify({ compilerOptions, files: ["main.ts"] }),
      );

      await assert.doesNotReject(
        run(process.execPath, [TSC, "-p", "tsconfig.json"], { cwd: consumerDir }).catch(
          (error: { stdout?: string }) => {
            throw new Error(error.stdout);
          },
        ),
      );
    });
  }
});

/** `npm pack` が同梱するファイルの名前を返す。 */
async function packedFiles(directory: string): Promise<string[]> {
  // `npm test` から実行した場合は、同じ npm を使う。
  const npm = process.env["npm_execpath"];
  const args = ["pack", "--dry-run", "--json"];
  const { stdout } = await (npm === undefined
    ? run("npm", args, { cwd: directory })
    : run(process.execPath, [npm, ...args], { cwd: directory }));
  const [report] = JSON.parse(stdout) as [{ files: { path: string }[] }];
  return report.files.map((file) => file.path).sort();
}

describe("同梱するファイル", () => {
  const expected = [
    "THIRD_PARTY_LICENSES.txt",
    "package.json",
    ...DIST_FILES.map((name) => `dist/${name}`),
  ].sort();

  test("配布物と指定のファイルだけを同梱する", async (context) => {
    // ソースやテストにあたるファイルを置いても、同梱しないことを確かめる。
    const extras = ["src/index.ts", "test/extra.test.ts", "tsconfig.json"];
    for (const path of extras) {
      await mkdir(join(packageDir, path, ".."), { recursive: true });
      await writeFile(join(packageDir, path), "extra\n");
    }
    context.after(async () => {
      for (const path of ["src", "test", "tsconfig.json"]) {
        await rm(join(packageDir, path), { recursive: true, force: true });
      }
    });

    assert.deepEqual(await packedFiles(packageDir), expected);
  });

  test("LICENSE があれば同梱する", async (context) => {
    const repository = await scratch(context);
    await writeFile(join(repository, "LICENSE"), "license text\n");
    context.after(() => rm(join(packageDir, "LICENSE"), { force: true }));

    assert.equal(await copyLicense(repository, packageDir), true);

    assert.equal(await readFile(join(packageDir, "LICENSE"), "utf8"), "license text\n");
    assert.deepEqual(await packedFiles(packageDir), [...expected, "LICENSE"].sort());
  });

  test("LICENSE が無ければ、古い複製を残さない", async (context) => {
    const repository = await scratch(context);
    const target = await scratch(context);
    await writeFile(join(target, "LICENSE"), "old\n");

    assert.equal(await copyLicense(repository, target), false);

    assert.deepEqual(await readdir(target), []);
  });
});
