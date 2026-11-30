/**
 * `src/` の lint の設定 (`eslint.config.js`) のテスト。
 *
 * 仮のソースを設定に通し、報告される規則を確かめる。ファイルは書き込まない。
 */
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { ESLint } from "eslint";

const PACKAGE_DIR = fileURLToPath(new URL("..", import.meta.url));
const STRING_RULE = "vault/no-unlisted-string";

/** 許可の一覧を持たない、`src/` の仮のファイル名。 */
const EXAMPLE = "src/example.ts";

const eslint = new ESLint({ cwd: PACKAGE_DIR });

/** 仮のソースを lint にかけ、報告を返す。 */
async function lint(
  code: string,
  options: { readonly file?: string; readonly linter?: ESLint } = {},
): Promise<Array<{ ruleId: string | null; message: string; fatal?: boolean }>> {
  const [result] = await (options.linter ?? eslint).lintText(code, {
    filePath: `${PACKAGE_DIR}${options.file ?? EXAMPLE}`,
    warnIgnored: true,
  });
  assert.ok(result !== undefined, "lint の結果がありません。");
  const messages = result.messages;
  // 構文の誤りや設定の対象外は、規則の報告と区別する。
  assert.deepEqual(
    messages.filter((message) => message.fatal === true || /ignored/i.test(message.message)),
    [],
  );
  return messages;
}

/** 報告した規則の名前を、重複を除いて返す。 */
async function ruleIds(code: string, options?: Parameters<typeof lint>[1]): Promise<string[]> {
  const messages = await lint(code, options);
  return [...new Set(messages.map((message) => message.ruleId ?? "(なし)"))].sort();
}

/** 許可の一覧を指定した lint。 */
function linterAllowing(allow: string[]): ESLint {
  return new ESLint({
    cwd: PACKAGE_DIR,
    overrideConfig: [{ files: [EXAMPLE], rules: { [STRING_RULE]: ["error", { allow }] } }],
  });
}

const FORBIDDEN: ReadonlyArray<readonly [name: string, code: string, ruleId: string]> = [
  ["TextDecoder の生成", "new TextDecoder();", "no-restricted-globals"],
  ["TextDecoderStream の生成", "new TextDecoderStream();", "no-restricted-globals"],
  ["TextDecoder の参照の代入", "export const decoder = TextDecoder;", "no-restricted-globals"],
  ["globalThis 経由の TextDecoder", "new globalThis.TextDecoder();", "no-restricted-properties"],
  ["self 経由の TextDecoder", "new self.TextDecoder();", "no-restricted-properties"],
  [
    "分割代入の TextDecoder",
    "const { TextDecoder: D } = globalThis;\nnew D();",
    "no-restricted-properties",
  ],
  ["文字列の添字の TextDecoder", 'new globalThis["TextDecoder"]();', "no-restricted-properties"],
  ["FileReader の生成", "new FileReader();", "no-restricted-globals"],
  ["FileReaderSync の生成", "new FileReaderSync();", "no-restricted-globals"],
  [
    "crypto.subtle",
    'crypto.subtle.digest("SHA-256", new Uint8Array(1));',
    "no-restricted-properties",
  ],
  [
    "globalThis.crypto の subtle",
    "export const s = globalThis.crypto.subtle;",
    "no-restricted-properties",
  ],
  [
    "別名の crypto の subtle",
    "const c = crypto;\nexport const s = c.subtle;",
    "no-restricted-properties",
  ],
  ["文字列の添字の subtle", 'export const s = crypto["subtle"];', "no-restricted-properties"],
  ["テンプレートの添字の subtle", "export const s = crypto[`subtle`];", "no-restricted-properties"],
  ["分割代入の subtle", "export const { subtle } = crypto;", "no-restricted-properties"],
  [
    "Reflect.get の subtle",
    'export const s: unknown = Reflect.get(crypto, "subtle");',
    "no-restricted-syntax",
  ],
  [
    "定数を介した subtle",
    "const name = `subtle`;\nexport const s: unknown = Reflect.get(crypto, name);",
    "no-restricted-syntax",
  ],
  ["normalize の呼び出し", '"a".normalize("NFC");', "no-restricted-properties"],
  [
    "省略可能な normalize",
    "declare const v: { normalize?(): void };\nv.normalize?.();",
    "no-restricted-properties",
  ],
  [
    "String.prototype の normalize",
    "String.prototype.normalize.call(undefined);",
    "no-restricted-properties",
  ],
  [
    "Reflect.get の normalize",
    'export const n: unknown = Reflect.get(String.prototype, "normalize");',
    "no-restricted-syntax",
  ],
  ["String.fromCharCode", "String.fromCharCode(97);", "no-restricted-properties"],
  ["String.fromCodePoint", "String.fromCodePoint(97);", "no-restricted-properties"],
  ["Response の text", "new Response(new Uint8Array(1)).text();", "no-restricted-properties"],
  ["Blob の text", "new Blob([new Uint8Array(1)]).text();", "no-restricted-properties"],
  ["toBase64", "declare const b: { toBase64(): void };\nb.toBase64();", "no-restricted-properties"],
  ["toHex", "declare const b: { toHex(): void };\nb.toHex();", "no-restricted-properties"],
  ["JSON.stringify", "JSON.stringify(new Uint8Array(1));", "no-restricted-properties"],
  ["String の呼び出し", "String(new Uint8Array(1));", "no-restricted-globals"],
  ["String の生成", "new String(new Uint8Array(1));", "no-restricted-globals"],
  [
    "String の別名",
    "const stringify = String;\nstringify(new Uint8Array(1));",
    "no-restricted-globals",
  ],
  ["map に渡す String", "Array.from(new Uint8Array(1)).map(String);", "no-restricted-globals"],
  ["String.call", "String.call(undefined, new Uint8Array(1));", "no-restricted-globals"],
  [
    "型を表明した String",
    "(String as (v: unknown) => unknown)(new Uint8Array(1));",
    "no-restricted-globals",
  ],
  ["非 null を表明した String", "String!(new Uint8Array(1));", "no-restricted-globals"],
  ["コンマ演算子の後の String", "(0, String)(new Uint8Array(1));", "no-restricted-globals"],
  [
    "globalThis の String の呼び出し",
    "globalThis.String(new Uint8Array(1));",
    "no-restricted-properties",
  ],
  [
    "globalThis の添字の String",
    'globalThis["String"](new Uint8Array(1));',
    "no-restricted-properties",
  ],
  [
    "self の String の生成",
    "new (self as any).String(new Uint8Array(1));",
    "no-restricted-properties",
  ],
  [
    "変数を指定した import()",
    "export const f = (u: URL): unknown => import(u.href);",
    "no-restricted-syntax",
  ],
  [
    "連結を指定した import()",
    'export const f = (): unknown => import("./a" + ".ts");',
    "no-restricted-syntax",
  ],
  [
    "テンプレートを指定した import()",
    "export const f = (n: number): unknown => import(`./${n}.ts`);",
    "no-restricted-syntax",
  ],
  [
    "文でない場所の import()",
    "export async function f(u: URL): Promise<void> {\n  await import(u.href);\n}",
    "no-restricted-syntax",
  ],
  ["Response の json", "new Response(new Uint8Array(1)).json();", "no-restricted-properties"],
  [
    "Response の formData",
    "new Response(new Uint8Array(1)).formData();",
    "no-restricted-properties",
  ],
  [
    "数値を埋め込むテンプレートの型",
    "export function f(v: `a${number}`): void {\n  void v;\n}",
    STRING_RULE,
  ],
  [
    "globalThis の String の型",
    "export function f(v: globalThis.String): void {\n  void v;\n}",
    STRING_RULE,
  ],
  ...(
    [
      ["非公開の関数", 'function f() {\n  return "";\n}\nf();'],
      ["非公開のアロー関数", 'const f = () => "";\nf();'],
      ["非公開の関数式", 'const f = function () {\n  return "";\n};\nf();'],
      [
        "# のメソッド",
        'export class C {\n  #d() {\n    return "";\n  }\n  m(): void {\n    this.#d();\n  }\n}',
      ],
      [
        "private のメソッド",
        'export class C {\n  private d() {\n    return "";\n  }\n  m(): void {\n    this.d();\n  }\n}',
      ],
      [
        "# のフィールドのアロー関数",
        'export class C {\n  #d = () => "";\n  m(): void {\n    this.#d();\n  }\n}',
      ],
      [
        "# の getter",
        'export class C {\n  get #v() {\n    return "";\n  }\n  m(): void {\n    void this.#v;\n  }\n}',
      ],
      [
        "入れ子の関数",
        'export function f(): void {\n  function g() {\n    return "";\n  }\n  g();\n}',
      ],
      ["型の無いオブジェクトのメソッド", 'const o = {\n  m() {\n    return "";\n  },\n};\no.m();'],
      ["型の無いオブジェクトのアロー関数", 'const o = { m: () => "" };\no.m();'],
      ["後から代入する関数", 'let f: unknown;\nf = () => "";\nvoid f;'],
      ["その場で呼び出す関数", 'export const v: unknown = (() => "")();'],
      ["関数を返すアロー関数", 'const f = () => (): string => "";\nf();'],
    ] as const
  ).map(
    ([name, code]) =>
      [
        `${name}の戻り値の型の省略`,
        code,
        "@typescript-eslint/explicit-function-return-type",
      ] as const,
  ),
  ["string の引数", "export function f(secret: string): void {\n  void secret;\n}", STRING_RULE],
  ["string の戻り値", 'export function f(): string {\n  return "";\n}', STRING_RULE],
  [
    "string を含む Promise の戻り値",
    'export async function f(): Promise<string> {\n  return "";\n}',
    STRING_RULE,
  ],
  [
    "string を含む和集合の引数",
    "export function f(v: Uint8Array | string): void {\n  void v;\n}",
    STRING_RULE,
  ],
  ["string の配列の引数", "export function f(v: string[]): void {\n  void v;\n}", STRING_RULE],
  [
    "公開しない関数の string の引数",
    "function f(v: string): void {\n  void v;\n}\nf as unknown;",
    STRING_RULE,
  ],
  ["アロー関数の string の引数", "export const f = (v: string): void => void v;", STRING_RULE],
  ["インターフェースの string の値", "export interface I {\n  password: string;\n}", STRING_RULE],
  ["string の型の別名", "export type Secret = string;", STRING_RULE],
  ["ラッパーの String 型", "export function f(v: String): void {\n  void v;\n}", STRING_RULE],
  [
    "テンプレートの string 型",
    "export function f(v: `a${string}`): void {\n  void v;\n}",
    STRING_RULE,
  ],
  ["型引数の string", "export const m = new Map<string, number>();", STRING_RULE],
  [
    "戻り値の型の省略",
    'export function f() {\n  return "";\n}',
    "@typescript-eslint/explicit-module-boundary-types",
  ],
  [
    "公開のメソッドの戻り値の型の省略",
    'export class C {\n  m() {\n    return "";\n  }\n}',
    "@typescript-eslint/explicit-module-boundary-types",
  ],
  [
    "公開の getter の戻り値の型の省略",
    'export class C {\n  get v() {\n    return "";\n  }\n}',
    "@typescript-eslint/explicit-module-boundary-types",
  ],
  [
    "引数の型の省略",
    "export function f(v): void {\n  void v;\n}",
    "@typescript-eslint/explicit-module-boundary-types",
  ],
  ["既定値だけの引数", 'export function f(v = ""): void {\n  void v;\n}', "no-restricted-syntax"],
  [
    "公開しないアロー関数の既定値だけの引数",
    'const f = (v = ""): void => void v;\nf();',
    "no-restricted-syntax",
  ],
  [
    "メソッドの既定値だけの引数",
    'export class C {\n  m(v = ""): void {\n    void v;\n  }\n}',
    "no-restricted-syntax",
  ],
  [
    "既定値だけの分割代入の引数",
    'function f({ v } = { v: "" }): void {\n  void v;\n}\nf();',
    "no-restricted-syntax",
  ],
  [
    "any の引数",
    "export function f(v: any): void {\n  void v;\n}",
    "@typescript-eslint/no-explicit-any",
  ],
];

/** 直接の参照も、グローバルオブジェクト経由の参照も拒否するグローバル。 */
const GLOBAL_NAMES = [
  "TextDecoder",
  "TextDecoderStream",
  "FileReader",
  "FileReaderSync",
  "String",
] as const;

/** 実行時にコードを読み込む手段。 */
const LOADER_NAMES = ["importScripts", "require"] as const;

/** どのオブジェクトのプロパティでも拒否する名前。 */
const PROPERTY_NAMES = [
  ...GLOBAL_NAMES,
  ...LOADER_NAMES,
  "formData",
  "fromCharCode",
  "fromCodePoint",
  "json",
  "normalize",
  "readAsText",
  "stringify",
  "subtle",
  "text",
  "toBase64",
  "toHex",
] as const;

/** プロパティとしては拒否するが、一般的な語のため文字列は拒否しない名前。 */
const COMMON_WORDS: readonly string[] = ["formData", "json", "require", "text"];

/** 文字列としても拒否する名前。実行時に参照へ使われうるためである。 */
const LITERAL_NAMES = PROPERTY_NAMES.filter((name) => !COMMON_WORDS.includes(name));

describe("禁止する名前と経路", () => {
  for (const name of GLOBAL_NAMES) {
    test(`${name} の直接の参照は拒否される`, async () => {
      assert.ok(
        (await ruleIds(`export const v: unknown = ${name};`)).includes("no-restricted-globals"),
      );
    });
  }

  for (const name of PROPERTY_NAMES) {
    for (const [route, code] of [
      ["プロパティ", `declare const o: any;\no.${name};`],
      ["globalThis のプロパティ", `export const v: unknown = (globalThis as any).${name};`],
      ["self のプロパティ", `export const v: unknown = self.${name};`],
      ["window のプロパティ", `export const v: unknown = window.${name};`],
      ["添字", `declare const o: any;\no["${name}"];`],
      ["分割代入", `declare const o: any;\nexport const { ${name}: v } = o;`],
      ["引数の分割代入", `export function f({ ${name}: v }: any): unknown {\n  return v;\n}`],
    ] as const) {
      test(`${name} の${route}は拒否される`, async () => {
        assert.ok((await ruleIds(code)).includes("no-restricted-properties"));
      });
    }
  }

  for (const name of LITERAL_NAMES) {
    for (const [route, literal] of [
      ["文字列", `"${name}"`],
      ["テンプレート", `\`${name}\``],
    ] as const) {
      test(`${name} の${route}は拒否される`, async () => {
        assert.ok(
          (await ruleIds(`export const v: unknown = ${literal};`)).includes("no-restricted-syntax"),
        );
      });
    }
  }

  for (const name of LOADER_NAMES) {
    for (const [route, code] of [
      ["直接の参照", `export const v: unknown = ${name};`],
      ["呼び出し", `declare const u: URL;\n${name}(u);`],
      ["宣言した後の呼び出し", `declare function ${name}(u: number): void;\n${name}(1);`],
      [
        "宣言した後の別名",
        `declare const ${name}: (u: number) => void;\nconst load = ${name};\nload(1);`,
      ],
    ] as const) {
      test(`${name} の${route}は拒否される`, async () => {
        assert.ok((await ruleIds(code)).includes("no-restricted-syntax"));
      });
    }
  }

  test("禁止する名前を一部に含むだけの名前は報告されない", async () => {
    const code = [
      "declare const o: { context: number; subtlety: number; toHexadecimal: number };",
      'export const v: unknown = [o.context, o.subtlety, o.toHexadecimal, "normalized", `subtle-ish`];',
      'export const w: unknown = ["json", "text", "formData", "Strings", "require", "required"];',
      "const REQUIRED_EXPORTS: number = 1;",
      "export const prerequire: number = 1;",
      "export function requireValue(required: number, importScriptsCount: number): number {",
      "  return required + importScriptsCount + REQUIRED_EXPORTS;",
      "}",
    ].join("\n");

    assert.deepEqual(await lint(code), []);
  });
});

describe("禁止する構文", () => {
  for (const [name, code, ruleId] of FORBIDDEN) {
    test(`${name} は拒否される`, async () => {
      const reported = await ruleIds(code);

      assert.ok(reported.includes(ruleId), `${ruleId} の報告がありません: ${reported.join(", ")}`);
    });
  }

  for (const [name, directive] of [
    ["次の行の無効化", "// eslint-disable-next-line"],
    ["ファイル全体の無効化", "/* eslint-disable */"],
    ["規則の設定の上書き", '/* eslint no-restricted-globals: "off" */'],
  ] as const) {
    test(`${name}のコメントは効かない`, async () => {
      const reported = await ruleIds(`${directive}\nnew TextDecoder();`);

      assert.ok(reported.includes("no-restricted-globals"));
    });
  }

  for (const extension of ["mts", "cts", "tsx", "js", "mjs", "cjs", "jsx"]) {
    test(`.${extension} のソースも対象にする`, async () => {
      const reported = await ruleIds("new TextDecoder();", { file: `src/example.${extension}` });

      assert.ok(reported.includes("no-restricted-globals"));
    });
  }

  test("下の階層のソースも対象にする", async () => {
    const reported = await ruleIds("new TextDecoder();", { file: "src/nested/example.ts" });

    assert.ok(reported.includes("no-restricted-globals"));
  });
});

const ALLOWED: ReadonlyArray<readonly [name: string, code: string]> = [
  ["バイト列の引数と戻り値", "export function f(v: Uint8Array): Uint8Array {\n  return v;\n}"],
  ["乱数の取得", "crypto.getRandomValues(new Uint8Array(1));"],
  ["数値の 16 進の表記", "export const hex = (value: number): unknown => value.toString(16);"],
  [
    "文字列リテラルの型",
    'export type Code = "a" | "b";\nexport function f(v: Code): Code {\n  return v;\n}',
  ],
  ["TextEncoder", "new TextEncoder();"],
  [
    "引数の型を持つ公開のクラス",
    "export class C {\n  m(v: number): number {\n    return v;\n  }\n}",
  ],
  [
    "引数に渡す関数の戻り値の型の省略",
    "export function f(v: number[]): unknown {\n  return v.map((x) => x + 1);\n}",
  ],
  [
    "型を宣言した変数の関数の戻り値の型の省略",
    "type Count = () => number;\nexport const count: Count = () => 1;",
  ],
  ["文字列リテラルを指定した import()", 'export const f = (): unknown => import("./other.ts");'],
  ["型と既定値を持つ引数", "export function f(v: number = 0): number {\n  return v;\n}"],
  [
    "分割代入の中の既定値",
    "export function f({ v = 0 }: { v?: number }): number {\n  return v;\n}",
  ],
];

describe("許可する構文", () => {
  for (const [name, code] of ALLOWED) {
    test(`${name} は報告されない`, async () => {
      assert.deepEqual(await lint(code), []);
    });
  }
});

/** `string` の出現と、許可の指定に使う位置の名前。 */
const PATHS: ReadonlyArray<readonly [name: string, code: string, paths: string[]]> = [
  [
    "関数の引数と戻り値",
    "export function f(v: string): string {\n  return v;\n}",
    ["f.v", "f.return"],
  ],
  [
    "クラスのメソッドと非公開のフィールド",
    "export class C {\n  readonly #v: string[] = [];\n  m(id: string): Promise<string> {\n    return Promise.resolve(id + this.#v.length);\n  }\n}",
    ["C.#v", "C.m.id", "C.m.return"],
  ],
  [
    "インターフェースの値とメソッド",
    "export interface I {\n  readonly id?: string;\n  m(v: string): void;\n}",
    ["I.id", "I.m.v"],
  ],
  [
    "型の別名の中の値",
    "export type T = { readonly m: number } | { readonly url?: string | URL };",
    ["T.url"],
  ],
  ["型の別名", "export type S = string;", ["S"]],
  [
    "変数の型と型引数",
    'export const messages: Record<number, string> = { 1: "a" };\nexport const set = new Set<string>();',
    ["messages", "set"],
  ],
  ["アロー関数", "export const f = (v: string): string => v;", ["f.v", "f.return"]],
  [
    "分割代入の型",
    "export function f(source: unknown): unknown {\n  const { url } = source as { url?: string };\n  return url;\n}",
    ["f.url"],
  ],
  [
    "名前付きのタプルの要素",
    "export const read: Array<[name: string, value: unknown]> = [];",
    ["read.name"],
  ],
  [
    "引数の型の中の関数の型",
    "export function f(use: (id: string) => string): void {\n  void use;\n}",
    ["f.use.id", "f.use.return"],
  ],
  ["可変長の引数", "export function f(...names: string[]): void {\n  void names;\n}", ["f.names"]],
  [
    "コンストラクタの引数",
    "export class C {\n  constructor(name: string) {\n    void name;\n  }\n}",
    ["C.constructor.name"],
  ],
  ["本体の無い関数の宣言", "declare function f(v: string): void;\nf as unknown;", ["f.v"]],
  [
    "名前空間の中の宣言",
    "declare namespace N {\n  const v: string;\n}\nexport const w = N;",
    ["N.v"],
  ],
  [
    "名前付きの関数式とクラス式",
    "export const a = function b(v: string): void {\n  void v;\n};\nexport const c = class D {\n  e: string[] = [];\n};",
    ["a.b.v", "c.D.e"],
  ],
  [
    "オブジェクトのメソッド",
    'export const o = { "key": (v: string): void => void v, other(w: string): void {\n  void w;\n} };',
    ["o.key.v", "o.other.w"],
  ],
  [
    "抽象クラスの要素",
    "export abstract class C {\n  abstract v: string;\n  abstract m(w: string): void;\n  accessor x: string[] = [];\n}",
    ["C.v", "C.m.w", "C.x"],
  ],
];

describe("string の型の許可の一覧", () => {
  for (const [name, code, paths] of PATHS) {
    test(`${name} は、位置の名前を指定すると報告されない`, async () => {
      assert.deepEqual(await lint(code, { linter: linterAllowing(paths) }), []);
    });

    test(`${name} は、許可が無いと位置の名前を報告する`, async () => {
      const messages = await lint(code);
      const reported = messages
        .filter((message) => message.ruleId === STRING_RULE)
        .map((message) => /`([^`]+)`/.exec(message.message)?.[1]);

      assert.deepEqual([...new Set(reported)].sort(), [...paths].sort());
    });
  }

  test("許可した位置の他にある string は報告する", async () => {
    const messages = await lint(
      "export function f(a: string, b: string): void {\n  void [a, b];\n}",
      {
        linter: linterAllowing(["f.a"]),
      },
    );

    assert.deepEqual(
      messages.map((message) => message.ruleId),
      [STRING_RULE],
    );
    assert.match(messages[0]?.message ?? "", /`f\.b`/);
  });

  for (const [name, allow] of [
    ["位置の一部だけの指定", "f"],
    ["末尾だけの指定", "a"],
  ] as const) {
    test(`${name}は許可にならない`, async () => {
      const messages = await lint("export function f(a: string): void {\n  void a;\n}", {
        linter: linterAllowing([allow]),
      });

      assert.ok(messages.some((message) => /`f\.a`/.test(message.message)));
    });
  }

  test("使われていない許可は報告する", async () => {
    const messages = await lint("export function f(a: number): void {\n  void a;\n}", {
      linter: linterAllowing(["f.a"]),
    });

    assert.deepEqual(
      messages.map((message) => message.ruleId),
      [STRING_RULE],
    );
    assert.match(messages[0]?.message ?? "", /使われていない.*`f\.a`/);
  });

  test("ファイルごとの許可は、別のファイルに適用されない", async () => {
    // `parseEntryId` の引数は `codec.ts` でだけ許可している。
    const code = "export function parseEntryId(entryId: string): void {\n  void entryId;\n}";
    const messages = await lint(code);

    // 使われていない許可の報告も同じ規則のため、位置の名前の未許可の報告を確かめる。
    assert.deepEqual(
      messages.map((message) => message.ruleId),
      [STRING_RULE],
    );
    assert.match(
      messages[0]?.message ?? "",
      /^`parseEntryId\.entryId` の string 型は許可されていません。/,
    );
  });

  test("許可を指定するファイルは、すべて存在する", async () => {
    // 無いファイルの許可は lint が報告せず、同じ名前のファイルを後で足すと引き継がれる。
    const { default: configs } = (await import(
      pathToFileURL(`${PACKAGE_DIR}eslint.config.js`).href
    )) as {
      default: Array<{ files: string[] }>;
    };
    const files = configs.flatMap((config) => config.files).filter((file) => !file.includes("*"));

    assert.ok(files.length > 0);
    assert.deepEqual(
      files.filter((file) => !existsSync(`${PACKAGE_DIR}${file}`)),
      [],
    );
  });
});
