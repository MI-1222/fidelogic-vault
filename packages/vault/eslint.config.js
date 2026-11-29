/**
 * `src/` の JS グルーの規律を検査する ESLint の設定。
 *
 * 証明と逆アセンブル検査の対象外である JS が、秘密の処理の抜け道にならないように、次を禁止する。
 *
 * - 秘密を扱う引数と戻り値の `string`。許可した位置を除く、すべての `string` 型を拒否する。
 * - バイト列の文字列化。`TextDecoder`、`FileReader`、`String`、`JSON.stringify`、`text()`、`json()` など。
 * - `crypto.subtle`。暗号処理は Wasm の中で行う。
 * - `String.prototype.normalize`。正準化は Wasm の中で行う。
 * - 実行時のコードの読み込み。指定が文字列リテラルでない `import()`、`importScripts`、`require`。
 *
 * 構文の検査であり、実行時に組み立てた名前による参照と、暗黙の型変換は検出しない。
 * 暗黙の型変換は、テンプレートの埋め込み、文字列との連結、`toString()`、`join()` などである。
 * 一般的な品質の規則は含めない。例外は設定の中だけで指定し、ソースのコメントでは無効にできない。
 */
import tseslint from "typescript-eslint";
import { noUnlistedString } from "./lint/no-unlisted-string.js";

const SOURCE_FILES = ["src/**/*.{ts,mts,cts,tsx,js,mjs,cjs,jsx}"];

/**
 * `string` 型を許可する位置。ファイルごとに指定する。位置の名前の形は規則の doc を参照。
 *
 * 足せるのは秘密でない値だけである。秘密 (パスワード、リカバリーコード、フィールドの値、鍵素材) は足さない。
 */
const STRING_ALLOWLIST = {
  // 型の検査に使う、型付き配列の種類の名前。
  "arguments.ts": ["typedArrayName.return"],
  // 公開の API のエントリの識別子。秘密でない。
  "client.ts": [
    "UpsertEntryOptions.entryId",
    "VaultSession.withSecretField.entryId",
    "VaultSession.upsertEntry.return",
    "VaultSession.deleteEntry.entryId",
  ],
  // エントリの識別子と、フィールドの名前。値は含まない。
  "codec.ts": [
    "ENTRY_FIELD_TAGS",
    "EntrySummary.entryId",
    "parseEntryId.entryId",
    "formatEntryId.return",
    "encodeEntryFields.record",
    "encodeEntryFields.read.name",
  ],
  // 固定のエラーのメッセージ。
  "errors.ts": ["ERROR_MESSAGES"],
  // 固定のエラーのメッセージ、Wasm の取得先と SRI のハッシュ。
  "load.ts": [
    "VaultModuleSource.url",
    "VaultModuleSource.integrity",
    "ERROR_MESSAGES",
    "assertIntegrity.return",
    "loadVaultModule.url",
  ],
  // 固定のエラーのメッセージ。
  "memory.ts": ["ERROR_MESSAGES"],
  // 固定のエラーのメッセージと、上限の指定の名前。
  "session-worker.ts": ["ERROR_MESSAGES", "TIMEOUT_MESSAGES"],
};

/**
 * 直接の参照も拒否するグローバル。バイト列を文字列にする手段である。
 * グローバルオブジェクト経由の参照は、プロパティの名前の禁止で拒否する。
 */
const STRINGIFY_GLOBALS = [
  "TextDecoder",
  "TextDecoderStream",
  "FileReader",
  "FileReaderSync",
  "String",
];

/** どのオブジェクトのプロパティでも拒否する名前のうち、バイト列を文字列にするもの。 */
const STRINGIFY_PROPERTIES = [
  ...STRINGIFY_GLOBALS,
  "formData",
  "fromCharCode",
  "fromCodePoint",
  "json",
  "readAsText",
  "stringify",
  "text",
  "toBase64",
  "toHex",
];

/** 実行時にコードを読み込む手段。束ねられないコードは、実行時の依存になる。 */
const CODE_LOADERS = ["importScripts", "require"];

const STRINGIFY_MESSAGE = "秘密を文字列にしないでください。バイト列は Uint8Array のまま扱います。";
const SUBTLE_MESSAGE = "暗号処理は Wasm の中で行います。";
const NORMALIZE_MESSAGE = "正準化は Wasm の中で行います。";
const LOAD_MESSAGE = "実行時にコードを読み込まないでください。コードは束ねて配布します。";

const RESTRICTED_PROPERTIES = [
  ...STRINGIFY_PROPERTIES.map((property) => ({ property, message: STRINGIFY_MESSAGE })),
  { property: "subtle", message: SUBTLE_MESSAGE },
  { property: "normalize", message: NORMALIZE_MESSAGE },
  ...CODE_LOADERS.map((property) => ({ property, message: LOAD_MESSAGE })),
];

/** プロパティとしては拒否するが、一般的な語のため文字列は拒否しない名前。 */
const COMMON_WORDS = ["formData", "json", "require", "text"];

/**
 * 文字列リテラルとしても拒否する名前。`Reflect.get` や定数を介した添字で、
 * プロパティの禁止を避ける書き方を拒否する。
 */
const FORBIDDEN_LITERALS = RESTRICTED_PROPERTIES.map(({ property }) => property)
  .filter((name) => !COMMON_WORDS.includes(name))
  .join("|");

const LITERAL_MESSAGE = "禁止した名前の文字列は使えません。";

export default [
  {
    files: SOURCE_FILES,
    languageOptions: {
      parser: tseslint.parser,
    },
    linterOptions: { noInlineConfig: true },
    plugins: {
      "@typescript-eslint": tseslint.plugin,
      vault: { rules: { "no-unlisted-string": noUnlistedString } },
    },
    rules: {
      "vault/no-unlisted-string": "error",
      // 推論された型と `any` は、`string` の検査を通り抜ける。
      "@typescript-eslint/explicit-module-boundary-types": "error",
      // 公開しない関数とメソッドの戻り値も型を必須にする。
      // 型を宣言した位置の関数 (引数に直接書く関数など) は除く。
      "@typescript-eslint/explicit-function-return-type": [
        "error",
        { allowHigherOrderFunctions: false },
      ],
      "@typescript-eslint/no-explicit-any": "error",
      "no-restricted-globals": [
        "error",
        ...STRINGIFY_GLOBALS.map((name) => ({ name, message: STRINGIFY_MESSAGE })),
      ],
      "no-restricted-properties": ["error", ...RESTRICTED_PROPERTIES],
      "no-restricted-syntax": [
        "error",
        { selector: `Literal[value=/^(${FORBIDDEN_LITERALS})$/]`, message: LITERAL_MESSAGE },
        {
          selector: `TemplateElement[value.cooked=/^(${FORBIDDEN_LITERALS})$/]`,
          message: LITERAL_MESSAGE,
        },
        // `require` は型の宣言が無いため、使うにはソースで宣言する。
        // 宣言した名前はグローバルの参照として扱われないため、識別子の名前で拒否する。
        { selector: `Identifier[name=/^(${CODE_LOADERS.join("|")})$/]`, message: LOAD_MESSAGE },
        {
          selector: "ImportExpression:not([source.type='Literal'])",
          message: "import() の指定は、文字列リテラルにしてください。",
        },
        // 型を推論する引数は、`string` の検査と上の型の省略の検査を通り抜ける。
        {
          selector: ":function > AssignmentPattern.params:not([left.typeAnnotation])",
          message: "既定値を持つ引数には、型を書いてください。",
        },
      ],
    },
  },
  ...Object.entries(STRING_ALLOWLIST).map(([file, allow]) => ({
    files: [`src/${file}`],
    rules: { "vault/no-unlisted-string": ["error", { allow }] },
  })),
];
