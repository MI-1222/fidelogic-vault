/**
 * `string` 型の出現を、許可した位置に限る ESLint の規則。
 *
 * 秘密はバイト列で受け渡し、ゼロで上書きできるようにする。文字列は上書きできないため、
 * 秘密でないと確かめた位置だけを、設定の `allow` に列挙する。
 * 対象は、ソースに書いた `string` 型、テンプレートの型、`String` 型で、推論される型は調べない。
 * 引数と戻り値の型の省略は、別の規則で禁止する。
 *
 * 位置の名前は、外側の宣言から内側へ、名前を `.` でつないだものである。
 * 戻り値の型の中は `return` を足す。名前を持たない構文 (和集合、型引数、分割代入など) は飛ばす。
 *
 * - `parseEntryId.entryId`: 関数 `parseEntryId` の引数 `entryId`。
 * - `VaultSession.upsertEntry.return`: クラスのメソッドの戻り値。
 * - `EntrySummary.entryId`: インターフェースの値。
 */

/** 名前を持つ宣言。`id` の名前を位置の名前に使う。 */
const DECLARATIONS = new Set([
  "ClassDeclaration",
  "ClassExpression",
  "FunctionDeclaration",
  "FunctionExpression",
  "TSDeclareFunction",
  "TSInterfaceDeclaration",
  "TSModuleDeclaration",
  "TSTypeAliasDeclaration",
  "VariableDeclarator",
]);

/** `key` の名前を位置の名前に使う、クラス、型、オブジェクトの要素。 */
const MEMBERS = new Set([
  "AccessorProperty",
  "MethodDefinition",
  "Property",
  "PropertyDefinition",
  "TSAbstractMethodDefinition",
  "TSAbstractPropertyDefinition",
  "TSMethodSignature",
  "TSPropertySignature",
]);

/** 名前の節の文字列。名前を持たない場合は `undefined`。 */
function nameOf(node) {
  switch (node?.type) {
    case "Identifier":
      return node.name;
    case "PrivateIdentifier":
      return `#${node.name}`;
    case "Literal":
      return String(node.value);
    default:
      return undefined;
  }
}

/** `node` が `parent` の中で加える名前。加えない場合は `undefined`。 */
function segmentOf(node, parent) {
  if (DECLARATIONS.has(node.type)) {
    return nameOf(node.id);
  }
  if (MEMBERS.has(node.type)) {
    return nameOf(node.key);
  }
  switch (node.type) {
    case "TSNamedTupleMember":
      return nameOf(node.label);
    case "TSTypeAnnotation":
      return parent?.returnType === node ? "return" : undefined;
    // 型注釈を持つ引数と束縛。宣言の `id` は、宣言の側で名前を加える。
    case "Identifier":
      return node.typeAnnotation && parent?.id !== node ? node.name : undefined;
    case "RestElement":
      return node.typeAnnotation ? nameOf(node.argument) : undefined;
    default:
      return undefined;
  }
}

/** @type {import("eslint").Rule.RuleModule} */
export const noUnlistedString = {
  meta: {
    type: "problem",
    schema: [
      {
        type: "object",
        properties: { allow: { type: "array", items: { type: "string" }, uniqueItems: true } },
        additionalProperties: false,
      },
    ],
    messages: {
      unlisted:
        "`{{path}}` の string 型は許可されていません。秘密は Uint8Array で受け渡し、秘密でなければ eslint.config.js の一覧に足してください。",
      unused:
        "使われていない string の許可があります: `{{path}}`。eslint.config.js の一覧から削除してください。",
    },
  },
  create(context) {
    const allowed = new Set(context.options[0]?.allow ?? []);
    const used = new Set();

    /** `node` の位置の名前を調べ、許可に無ければ報告する。 */
    function check(node) {
      const chain = [...context.sourceCode.getAncestors(node), node];
      const path = chain
        .map((item, index) => segmentOf(item, chain[index - 1]))
        .filter((segment) => segment !== undefined)
        .join(".");
      if (allowed.has(path)) {
        used.add(path);
      } else {
        context.report({ node, messageId: "unlisted", data: { path } });
      }
    }

    return {
      TSStringKeyword: check,
      TSTemplateLiteralType: check,
      'TSTypeReference[typeName.name="String"]': check,
      // `globalThis.String` のように、修飾した名前の `String` 型。
      'TSTypeReference[typeName.right.name="String"]': check,
      "Program:exit"(node) {
        for (const path of allowed) {
          if (!used.has(path)) {
            context.report({ node, messageId: "unused", data: { path } });
          }
        }
      },
    };
  },
};
