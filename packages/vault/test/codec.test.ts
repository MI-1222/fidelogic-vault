/**
 * 公開の API と Wasm の境界のバイト列の変換 (`codec.ts`) のテスト。
 *
 * 期待値は、Wasm の一覧の形 (`crates/fidelogic-wasm/src/entries.rs` の List Format) と、
 * クレデンシャルの符号化 (`crates/fidelogic-core/src/credential.rs`) の仕様から手で決めた。
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  decodeEntryList,
  encodeEntryFields,
  type EntryFields,
  formatEntryId,
  parseEntryId,
  readVaultMetadata,
  secretFieldTag,
  type SecretFieldName,
} from "../src/codec.ts";

const ID_A = Uint8Array.from({ length: 16 }, (_, index) => index);
const HEX_A = "000102030405060708090a0b0c0d0e0f";
const ID_B = new Uint8Array(16).fill(0xff);
const HEX_B = "ffffffffffffffffffffffffffffffff";

const u32 = (value: number) => [
  (value >>> 24) & 0xff,
  (value >>> 16) & 0xff,
  (value >>> 8) & 0xff,
  value & 0xff,
];

const u64 = (value: bigint) =>
  Array.from({ length: 8 }, (_, index) => Number((value >> BigInt(56 - index * 8)) & 0xffn));

/** 一覧の 1 件。 */
const item = (id: Uint8Array, flags: number, body: number[]) => [
  ...id,
  flags,
  ...u32(body.length),
  ...body,
];

/** 件数と各件を並べた一覧。 */
const list = (count: number, ...items: number[][]) =>
  Uint8Array.from([...u32(count), ...items.flat()]);

/** 1 バイトの長さで表せる本体のフィールド。 */
const field = (tag: number, value: number[]) => [tag, value.length, ...value];

const bytes = (text: string) => [...Buffer.from(text, "utf8")];

describe("識別子の変換", () => {
  for (const [label, id, hex] of [
    ["連番", ID_A, HEX_A],
    ["すべて 0xff", ID_B, HEX_B],
    ["すべて 0", new Uint8Array(16), "0".repeat(32)],
  ] as const) {
    test(`${label}の識別子を相互に変換する`, () => {
      assert.equal(formatEntryId(id), hex);
      assert.deepEqual(parseEntryId(hex), new Uint8Array(id));
    });
  }

  test("部分ビューの識別子は、ビューの範囲だけを変換する", () => {
    const whole = Uint8Array.from([0xaa, ...ID_A, 0xbb]);
    assert.equal(formatEntryId(whole.subarray(1, 17)), HEX_A);
  });

  test("変換した識別子は 16 バイトの独立した領域である", () => {
    const parsed = parseEntryId(HEX_A);
    assert.equal(parsed.byteOffset, 0);
    assert.equal(parsed.buffer.byteLength, 16);
  });

  for (const [label, value] of [
    ["空文字列", ""],
    ["31 文字", HEX_A.slice(1)],
    ["33 文字", `${HEX_A}0`],
    ["大文字", HEX_A.toUpperCase()],
    ["16 進数でない文字", `${HEX_A.slice(0, 31)}g`],
    ["前後の空白", ` ${HEX_A.slice(1)}`],
    ["末尾の改行", `${HEX_A}\n`],
    ["全角の数字", `${HEX_A.slice(0, 31)}０`],
  ] as const) {
    test(`${label}の識別子の解釈は TypeError で失敗する`, () => {
      assert.throws(() => parseEntryId(value), {
        name: "TypeError",
        message: "エントリの識別子の書式が不正です。",
      });
    });
  }

  for (const [label, value] of [
    ["数値", 1],
    ["undefined", undefined],
    ["null", null],
    ["バイト列", ID_A],
  ] as const) {
    test(`${label}の識別子の解釈は TypeError で失敗する`, () => {
      assert.throws(() => parseEntryId(value as never), {
        name: "TypeError",
        message: "エントリの識別子の書式が不正です。",
      });
    });
  }

  for (const length of [0, 15, 17]) {
    test(`${length} バイトの識別子の表記は RangeError で失敗する`, () => {
      assert.throws(() => formatEntryId(new Uint8Array(length)), {
        name: "RangeError",
        message: "エントリの識別子の長さが不正です。",
      });
    });
  }
});

describe("秘密のフィールドの名前", () => {
  for (const [name, tag] of [
    ["password", 3],
    ["totp", 5],
    ["notes", 6],
  ] as const) {
    test(`${name} はタグ ${tag} になる`, () => {
      assert.equal(secretFieldTag(name), tag);
    });
  }

  for (const name of [
    "title",
    "username",
    "url",
    "",
    "Password",
    "toString",
    "__proto__",
    "constructor",
    3,
    undefined,
  ]) {
    test(`${String(name)} は RangeError になる`, () => {
      assert.throws(() => secretFieldTag(name as SecretFieldName), {
        name: "RangeError",
        message: "秘密のフィールドの指定が不正です。",
      });
    });
  }
});

describe("追加と更新の入力の符号化", () => {
  test("空の指定は空の列になる", () => {
    assert.deepEqual([...encodeEntryFields({})], []);
  });

  test("値が undefined のフィールドは出力しない", () => {
    assert.deepEqual(
      [...encodeEntryFields({ title: undefined, url: Uint8Array.of(0x75) })],
      [4, 1, 0x75],
    );
  });

  test("フィールドはタグの昇順に並ぶ", () => {
    const fields: EntryFields = {
      notes: Uint8Array.of(6),
      totp: Uint8Array.of(5),
      url: Uint8Array.of(4),
      password: Uint8Array.of(3),
      username: Uint8Array.of(2),
      title: Uint8Array.of(1),
    };
    assert.deepEqual(
      [...encodeEntryFields(fields)],
      [1, 1, 1, 2, 1, 2, 3, 1, 3, 4, 1, 4, 5, 1, 5, 6, 1, 6],
    );
  });

  test("長さ 0 の値は、長さ 0 のフィールドになる", () => {
    assert.deepEqual([...encodeEntryFields({ password: new Uint8Array(0) })], [3, 0]);
  });

  test("マルチバイト文字の値は、バイト数を長さにする", () => {
    const title = Uint8Array.from(bytes("日本語🔑"));
    assert.deepEqual([...encodeEntryFields({ title })], [1, 13, ...bytes("日本語🔑")]);
  });

  for (const [length, prefix] of [
    [127, [127]],
    [128, [0x80, 0x01]],
    [300, [0xac, 0x02]],
    [16_383, [0xff, 0x7f]],
    [16_384, [0x80, 0x80, 0x01]],
    [2_097_152, [0x80, 0x80, 0x80, 0x01]],
  ] as const) {
    test(`${length} バイトの値の長さは最短の LEB128 になる`, () => {
      const encoded = encodeEntryFields({ notes: new Uint8Array(length).fill(7) });
      assert.deepEqual([...encoded.subarray(0, prefix.length + 1)], [6, ...prefix]);
      assert.equal(encoded.length, 1 + prefix.length + length);
      assert.ok(encoded.subarray(1 + prefix.length).every((byte) => byte === 7));
    });
  }

  test("渡した値の配列は、符号化の後にゼロで上書きする", () => {
    const title = Uint8Array.of(1, 2);
    const password = Uint8Array.of(3, 4, 5);

    const encoded = encodeEntryFields({ title, password });

    assert.deepEqual([...encoded], [1, 2, 1, 2, 3, 3, 3, 4, 5]);
    assert.deepEqual([...title, ...password], [0, 0, 0, 0, 0]);
  });

  test("部分ビューの値は、ビューの範囲だけを符号化して消去する", () => {
    const whole = Uint8Array.of(9, 1, 2, 9);

    const encoded = encodeEntryFields({ password: whole.subarray(1, 3) });

    assert.deepEqual([...encoded], [3, 2, 1, 2]);
    assert.deepEqual([...whole], [9, 0, 0, 9]);
  });

  test("同じ配列を 2 つのフィールドに渡しても、消去の前の内容を符号化する", () => {
    const shared = Uint8Array.of(1, 2);

    const encoded = encodeEntryFields({ title: shared, url: shared });

    assert.deepEqual([...encoded], [1, 2, 1, 2, 4, 2, 1, 2]);
    assert.deepEqual([...shared], [0, 0]);
  });

  test("出力は入力と領域を共有しない", () => {
    const title = Uint8Array.of(1);
    const encoded = encodeEntryFields({ title });
    assert.notEqual(encoded.buffer, title.buffer);
    assert.equal(encoded.byteOffset, 0);
    assert.equal(encoded.buffer.byteLength, encoded.length);
  });

  for (const [label, fields] of [
    ["null", null],
    ["undefined", undefined],
    ["数値", 1],
    ["文字列", "title"],
  ] as const) {
    test(`${label}の指定は TypeError になる`, () => {
      assert.throws(() => encodeEntryFields(fields as never), {
        name: "TypeError",
        message: "指定がオブジェクトではありません。",
      });
    });
  }

  for (const [label, value] of [
    ["文字列", "secret"],
    ["ArrayBuffer", new ArrayBuffer(1)],
    ["Uint16Array", new Uint16Array(1)],
    ["Uint8ClampedArray", new Uint8ClampedArray(1)],
    ["DataView", new DataView(new ArrayBuffer(1))],
    ["数値の配列", [1, 2]],
    ["null", null],
  ] as const) {
    test(`${label}の値は TypeError になる`, () => {
      assert.throws(() => encodeEntryFields({ title: value } as never), {
        name: "TypeError",
        message: "バイト列の指定が Uint8Array ではありません。",
      });
    });
  }

  test("未知の名前のフィールドは TypeError になる", () => {
    assert.throws(() => encodeEntryFields({ created_at: Uint8Array.of(1) } as never), {
      name: "TypeError",
      message: "フィールドの名前が不正です。",
    });
  });

  test("誤りのある指定でも、渡した Uint8Array の値は消去する", () => {
    const password = Uint8Array.of(3, 4);
    const notes = Uint8Array.of(5);

    assert.throws(() => encodeEntryFields({ password, title: "x", notes } as never), TypeError);
    assert.throws(
      () => encodeEntryFields({ password: Uint8Array.of(1), extra: notes } as never),
      TypeError,
    );

    assert.deepEqual([...password, ...notes], [0, 0, 0]);
  });

  test("誤りのあるフィールドより後の値も消去する", () => {
    const afterName = Uint8Array.of(1);
    const afterValue = Uint8Array.of(2);

    assert.throws(
      () => encodeEntryFields({ extra: undefined, password: afterName } as never),
      TypeError,
    );
    assert.throws(() => encodeEntryFields({ title: "x", notes: afterValue } as never), TypeError);

    assert.deepEqual([...afterName, ...afterValue], [0, 0]);
  });

  test("読むたびに別の配列を返すフィールドは 1 回だけ読み、読んだ配列を消去する", () => {
    const returned: Uint8Array[] = [];
    const encoded = encodeEntryFields({
      get password() {
        const value = Uint8Array.of(1, 2, 3);
        returned.push(value);
        return value;
      },
    });
    assert.deepEqual(
      returned.map((value) => [...value]),
      [[0, 0, 0]],
    );
    assert.deepEqual([...encoded], [3, 3, 1, 2, 3]);
  });

  test("誤りのある指定でも、読むたびに別の配列を返すフィールドの配列を消去する", () => {
    const returned: Uint8Array[] = [];
    const fields = {
      get password() {
        const value = Uint8Array.of(1, 2, 3);
        returned.push(value);
        return value;
      },
      unknown: undefined,
    };
    assert.throws(() => encodeEntryFields(fields as EntryFields), {
      name: "TypeError",
      message: "フィールドの名前が不正です。",
    });
    assert.deepEqual(
      returned.map((value) => [...value]),
      [[0, 0, 0]],
    );
  });
});

describe("一覧の復号", () => {
  test("0 件の一覧は空の配列になる", () => {
    assert.deepEqual(decodeEntryList(list(0)), []);
  });

  test("本体の無いエントリは、識別子と秘密の有無だけを持つ", () => {
    const [entry, ...rest] = decodeEntryList(list(1, item(ID_A, 0, [])));

    assert.deepEqual(rest, []);
    assert.deepEqual(entry, {
      entryId: HEX_A,
      secretFields: { password: false, totp: false, notes: false },
    });
    for (const name of ["title", "username", "url", "updatedAt"]) {
      assert.ok(!(name in (entry ?? {})), name);
    }
  });

  test("4 つのフィールドを持つエントリを復号する", () => {
    const body = [
      ...field(1, bytes("銀行")),
      ...field(2, bytes("alice")),
      ...field(4, bytes("https://example.com")),
      ...field(8, u64(1_700_000_000n)),
    ];

    const [entry] = decodeEntryList(list(1, item(ID_B, 7, body)));

    assert.deepEqual(entry, {
      entryId: HEX_B,
      title: Uint8Array.from(bytes("銀行")),
      username: Uint8Array.from(bytes("alice")),
      url: Uint8Array.from(bytes("https://example.com")),
      updatedAt: 1_700_000_000n,
      secretFields: { password: true, totp: true, notes: true },
    });
  });

  for (const [flags, expected] of [
    [1, { password: true, totp: false, notes: false }],
    [2, { password: false, totp: true, notes: false }],
    [4, { password: false, totp: false, notes: true }],
    [5, { password: true, totp: false, notes: true }],
  ] as const) {
    test(`flags ${flags} の秘密の有無`, () => {
      const [entry] = decodeEntryList(list(1, item(ID_A, flags, [])));
      assert.deepEqual(entry?.secretFields, expected);
    });
  }

  for (const value of [0n, 1n, 0xffff_ffff_ffff_ffffn, 0x0102_0304_0506_0708n]) {
    test(`更新日時 ${value} を符号なしのビッグエンディアンで読む`, () => {
      const [entry] = decodeEntryList(list(1, item(ID_A, 0, field(8, u64(value)))));
      assert.equal(entry?.updatedAt, value);
    });
  }

  test("長さ 0 の値は、長さ 0 の配列になる", () => {
    const [entry] = decodeEntryList(list(1, item(ID_A, 0, field(1, []))));
    assert.deepEqual(entry?.title, new Uint8Array(0));
  });

  test("2 バイトの LEB128 の長さを読む", () => {
    const title = new Array<number>(200).fill(0x61);
    const [entry] = decodeEntryList(list(1, item(ID_A, 0, [1, 0xc8, 0x01, ...title])));
    assert.deepEqual(entry?.title, Uint8Array.from(title));
  });

  test("複数のエントリを一覧の順に返す", () => {
    const entries = decodeEntryList(
      list(3, item(ID_B, 1, field(1, [0x62])), item(ID_A, 0, []), item(ID_B, 4, [])),
    );

    assert.deepEqual(
      entries.map((entry) => [entry.entryId, entry.title?.[0], entry.secretFields.notes]),
      [
        [HEX_B, 0x62, false],
        [HEX_A, undefined, false],
        [HEX_B, undefined, true],
      ],
    );
  });

  test("値は入力から複製し、入力を変更しない", () => {
    const input = list(1, item(ID_A, 0, field(1, [0x61, 0x62])));

    const [entry] = decodeEntryList(input);
    input.fill(0);

    assert.deepEqual(entry?.title, Uint8Array.of(0x61, 0x62));
    assert.equal(entry?.title?.byteOffset, 0);
    assert.equal(entry?.title?.buffer.byteLength, 2);
  });

  test("入力を変更しない", () => {
    const input = list(1, item(ID_A, 3, field(1, [0x61])));
    const original = [...input];
    decodeEntryList(input);
    assert.deepEqual([...input], original);
  });

  test("部分ビューの一覧は、ビューの範囲だけを読む", () => {
    const inner = list(1, item(ID_A, 0, field(4, [0x75])));
    const whole = Uint8Array.from([0xee, 0xee, 0xee, ...inner, 0xee]);

    const [entry] = decodeEntryList(whole.subarray(3, 3 + inner.length));

    assert.equal(entry?.entryId, HEX_A);
    assert.deepEqual(entry?.url, Uint8Array.of(0x75));
  });

  const malformed: Array<readonly [string, Uint8Array]> = [
    ["空", new Uint8Array(0)],
    ["3 バイトの件数", Uint8Array.of(0, 0, 0)],
    ["件数より少ないエントリ", list(2, item(ID_A, 0, []))],
    ["件数より多いエントリ", list(1, item(ID_A, 0, []), item(ID_B, 0, []))],
    ["0 件の後の余り", Uint8Array.of(0, 0, 0, 0, 0)],
    ["途中で切れた識別子", Uint8Array.from([...u32(1), ...ID_A.subarray(0, 10)])],
    ["本体の長さの欠落", Uint8Array.from([...u32(1), ...ID_A, 0, 0, 0])],
    ["本体の長さが残りを超える", Uint8Array.from([...u32(1), ...ID_A, 0, ...u32(3), 1, 1])],
    ["大きすぎる件数", Uint8Array.from([0xff, 0xff, 0xff, 0xff])],
    ["未定義の flags (8)", list(1, item(ID_A, 8, []))],
    ["未定義の flags (0x80)", list(1, item(ID_A, 0x80, []))],
    ["秘密のタグ (password)", list(1, item(ID_A, 1, field(3, [0x70])))],
    ["秘密のタグ (totp)", list(1, item(ID_A, 0, field(5, [0x70])))],
    ["秘密のタグ (notes)", list(1, item(ID_A, 0, field(6, [0x70])))],
    ["予約のタグ 0", list(1, item(ID_A, 0, field(0, [])))],
    ["作成日時のタグ 7", list(1, item(ID_A, 0, field(7, u64(1n))))],
    ["未知のタグ 9", list(1, item(ID_A, 0, field(9, [1])))],
    ["重複したタグ", list(1, item(ID_A, 0, [...field(1, [1]), ...field(1, [2])]))],
    ["降順のタグ", list(1, item(ID_A, 0, [...field(2, [1]), ...field(1, [2])]))],
    ["最短でない長さ (1)", list(1, item(ID_A, 0, [1, 0x81, 0x00, 0x61]))],
    ["最短でない長さ (0)", list(1, item(ID_A, 0, [1, 0x80, 0x00]))],
    ["u32 を超える長さ", list(1, item(ID_A, 0, [1, 0x80, 0x80, 0x80, 0x80, 0x10]))],
    ["6 バイトの長さ", list(1, item(ID_A, 0, [1, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00]))],
    ["途中で切れた長さ", list(1, item(ID_A, 0, [1, 0x80]))],
    ["タグだけの本体", list(1, item(ID_A, 0, [1]))],
    ["値が本体を超える", list(1, item(ID_A, 0, [1, 3, 0x61]))],
    ["7 バイトの更新日時", list(1, item(ID_A, 0, field(8, [0, 0, 0, 0, 0, 0, 1])))],
    ["9 バイトの更新日時", list(1, item(ID_A, 0, field(8, [0, 0, 0, 0, 0, 0, 0, 0, 1])))],
    ["本体の後の余り", Uint8Array.from([...list(1, item(ID_A, 0, [])), 0])],
  ];

  for (const [label, input] of malformed) {
    test(`${label}の一覧は RangeError になる`, () => {
      assert.throws(() => decodeEntryList(input), {
        name: "RangeError",
        message: "一覧の形式が不正です。",
      });
    });
  }
});

describe("ヘッダーの読み取り", () => {
  const header = (version: number, suiteId: number, epoch: bigint) =>
    Uint8Array.from([...bytes("FVAU"), version, suiteId, ...u64(epoch)]);

  for (const [version, suiteId, epoch] of [
    [1, 1, 0n],
    [2, 3, 1n],
    [255, 255, 0xffff_ffff_ffff_ffffn],
    [1, 2, 0x0102_0304_0506_0708n],
  ] as const) {
    test(`版 ${version}、スイート ${suiteId}、世代 ${epoch} を読む`, () => {
      assert.deepEqual(readVaultMetadata(header(version, suiteId, epoch)), {
        version,
        suiteId,
        epoch,
      });
    });
  }

  test("ヘッダーより後ろは調べない", () => {
    const vault = Uint8Array.from([...header(1, 2, 5n), 0xde, 0xad]);
    assert.deepEqual(readVaultMetadata(vault), { version: 1, suiteId: 2, epoch: 5n });
  });

  test("部分ビューは、ビューの先頭から読む", () => {
    const whole = Uint8Array.from([0, 0, ...header(1, 2, 9n)]);
    assert.deepEqual(readVaultMetadata(whole.subarray(2)), { version: 1, suiteId: 2, epoch: 9n });
  });

  for (const [label, input] of [
    ["空", new Uint8Array(0)],
    ["13 バイト", header(1, 1, 1n).subarray(0, 13)],
    ["マジックの不一致", Uint8Array.from([...bytes("FVAX"), 1, 1, ...u64(1n)])],
    ["小文字のマジック", Uint8Array.from([...bytes("fvau"), 1, 1, ...u64(1n)])],
  ] as const) {
    test(`${label}のヘッダーは RangeError になる`, () => {
      assert.throws(() => readVaultMetadata(input), {
        name: "RangeError",
        message: "Vault のヘッダーが不正です。",
      });
    });
  }

  for (const [label, input] of [
    ["ArrayBuffer", header(1, 1, 1n).buffer],
    ["数値の配列", [...header(1, 1, 1n)]],
    ["null", null],
    ["文字列", "FVAU"],
  ] as const) {
    test(`${label}の指定は TypeError になる`, () => {
      assert.throws(() => readVaultMetadata(input as never), {
        name: "TypeError",
        message: "バイト列の指定が Uint8Array ではありません。",
      });
    });
  }
});
