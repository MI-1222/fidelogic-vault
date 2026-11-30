/**
 * 公開の API と Wasm の境界のバイト列を、相互に変換する純粋な関数。
 *
 * 文字列の符号化と復号は行わない。フィールドの値は UTF-8 のバイト列のまま扱い、
 * 文字列への変換は呼び出し元のアプリが行う。
 */
import { assertBytes, assertObject, isBytes } from "./arguments.ts";

/** エントリの識別子のバイト長。 */
export const ENTRY_ID_LEN = 16;

/** Vault のヘッダーのバイト長。`magic (4) | version u8 | suite_id u8 | epoch_id u64` である。 */
export const VAULT_HEADER_LEN = 14;

/** Vault のヘッダーの先頭のマジック (`FVAU`)。 */
const VAULT_MAGIC = [0x46, 0x56, 0x41, 0x55] as const;

/** 一覧の 1 件のうち、本体より前の部分 (`entry_id (16) | flags u8 | body_len u32`) の長さ。 */
const LIST_ITEM_HEADER_LEN = ENTRY_ID_LEN + 1 + 4;

/** 一覧の `flags` のビット。 */
const FLAG_PASSWORD = 1;
const FLAG_TOTP = 2;
const FLAG_NOTES = 4;

/** 更新日時の値のバイト長。 */
const TIMESTAMP_LEN = 8;

/** 一覧の本体に含まれるタグと、{@link EntrySummary} の名前。 */
const SUMMARY_FIELDS = new Map([
  [1, "title"],
  [2, "username"],
  [4, "url"],
  [8, "updatedAt"],
] as const);

/** 追加と更新のフィールドの名前と、タグ。 */
const ENTRY_FIELD_TAGS = new Map<string, number>([
  ["title", 1],
  ["username", 2],
  ["password", 3],
  ["url", 4],
  ["totp", 5],
  ["notes", 6],
]);

const ENTRY_ID_PATTERN = /^[0-9a-f]{32}$/;

/** ヘッダーから読み取る、秘密でない情報。 */
export interface VaultMetadata {
  /** フォーマットのバージョン。 */
  readonly version: number;
  /** 暗号スイートの識別子。 */
  readonly suiteId: number;
  /** 世代。保存のたびに 1 つ進む。 */
  readonly epoch: bigint;
}

/** 秘密のフィールドの有無。 */
export interface SecretFieldPresence {
  readonly password: boolean;
  readonly totp: boolean;
  readonly notes: boolean;
}

/**
 * 一覧の 1 件。秘密のフィールドの値は含まない。
 *
 * 値は UTF-8 のバイト列である。値の無いフィールドは、プロパティを持たない。
 * タイトルなどの平文を含むため、使い終えた後は呼び出し元が消去してよい。
 */
export interface EntrySummary {
  /** エントリの識別子。16 バイトを小文字の 16 進数で表した 32 文字である。 */
  readonly entryId: string;
  readonly title?: Uint8Array<ArrayBuffer>;
  readonly username?: Uint8Array<ArrayBuffer>;
  readonly url?: Uint8Array<ArrayBuffer>;
  /** 更新日時 (Unix 秒)。 */
  readonly updatedAt?: bigint;
  readonly secretFields: SecretFieldPresence;
}

/**
 * 追加と更新で変更するフィールド。値は UTF-8 のバイト列である。
 *
 * 指定しないフィールドは現在の値を保ち、長さ 0 の値はフィールドを削除する。
 */
export interface EntryFields {
  readonly title?: Uint8Array;
  readonly username?: Uint8Array;
  readonly password?: Uint8Array;
  readonly url?: Uint8Array;
  readonly totp?: Uint8Array;
  readonly notes?: Uint8Array;
}

/** 秘密のフィールドの名前。 */
export type SecretFieldName = keyof SecretFieldPresence;

/**
 * 16 進数の識別子をバイト列にする。
 *
 * @param entryId 小文字の 16 進数の 32 文字。
 * @throws {TypeError} 文字列でない場合と、書式が合わない場合 (大文字を含む)。
 */
export function parseEntryId(entryId: string): Uint8Array<ArrayBuffer> {
  if (typeof entryId !== "string" || !ENTRY_ID_PATTERN.test(entryId)) {
    throw new TypeError("エントリの識別子の書式が不正です。");
  }
  const bytes = new Uint8Array(ENTRY_ID_LEN);
  for (let index = 0; index < ENTRY_ID_LEN; index += 1) {
    bytes[index] = Number.parseInt(entryId.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

/**
 * 16 バイトの識別子を、小文字の 16 進数の 32 文字にする。
 *
 * @throws {RangeError} 長さが 16 バイトでない場合。
 */
export function formatEntryId(entryId: Uint8Array): string {
  if (entryId.length !== ENTRY_ID_LEN) {
    throw new RangeError("エントリの識別子の長さが不正です。");
  }
  return Array.from(entryId, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * 秘密のフィールドの名前を、Wasm のフィールドのタグにする。
 *
 * @returns `password` が 3、`totp` が 5、`notes` が 6。
 * @throws {RangeError} 3 つの名前のいずれでもない場合。
 */
export function secretFieldTag(field: SecretFieldName): number {
  switch (field) {
    case "password":
      return 3;
    case "totp":
      return 5;
    case "notes":
      return 6;
    default:
      throw new RangeError("秘密のフィールドの指定が不正です。");
  }
}

/**
 * 追加と更新の入力を、Wasm の入力の形に符号化する。
 *
 * 出力は `(tag u8 | len (符号なし LEB128、最短の表現) | value)` をタグの昇順に並べた列である。
 * タグは `title` が 1、`username` が 2、`password` が 3、`url` が 4、`totp` が 5、`notes` が 6。
 * 値が `undefined` のフィールドは出力しない。
 *
 * 渡された値の配列は、結果によらずゼロで上書きする (`Uint8Array` でない値を除く)。
 * 各フィールドの値は 1 回だけ読み、読んだ配列を消去する。
 * 出力は秘密を含むため、使った後に呼び出し元が消去する。
 *
 * @throws {TypeError} `fields` がオブジェクトでない場合、上の 6 つ以外の名前を持つ場合、
 *   値が `undefined` でも `Uint8Array` でもない場合。
 */
export function encodeEntryFields(fields: EntryFields): Uint8Array<ArrayBuffer> {
  assertObject(fields);
  const record = fields as Readonly<Record<string, unknown>>;
  const read: Array<readonly [name: string, value: unknown]> = [];
  try {
    // getter は読むたびに別の配列を返しうるため、読み取りは 1 回にして、符号化と消去で同じ値を使う。
    // 名前の誤りより後のフィールドも消去できるように、検査の前にすべて読む。
    for (const name of Object.keys(record)) {
      read.push([name, record[name]]);
    }
    const parts: Array<readonly [tag: number, value: Uint8Array]> = [];
    for (const [name, value] of read) {
      const tag = ENTRY_FIELD_TAGS.get(name);
      if (tag === undefined) {
        throw new TypeError("フィールドの名前が不正です。");
      }
      if (value !== undefined) {
        assertBytes(value);
        parts.push([tag, value]);
      }
    }
    parts.sort(([left], [right]) => left - right);
    const total = parts.reduce(
      (sum, [, value]) => sum + 1 + leb128Length(value.length) + value.length,
      0,
    );
    const encoded = new Uint8Array(total);
    let offset = 0;
    for (const [tag, value] of parts) {
      encoded[offset] = tag;
      offset = writeLeb128(encoded, offset + 1, value.length);
      encoded.set(value, offset);
      offset += value.length;
    }
    return encoded;
  } finally {
    // 同じ配列が複数のフィールドに渡されうるため、消去は符号化の後にまとめて行う。
    for (const [, value] of read) {
      if (isBytes(value)) {
        value.fill(0);
      }
    }
  }
}

/**
 * Wasm の一覧を復号する。値は入力から複製し、入力は変更しない。
 *
 * 一覧の形は `count u32 | (entry_id (16) | flags u8 | body_len u32 | body) × count` で、整数はビッグエンディアンである。
 * `flags` は `1` がパスワード、`2` が TOTP、`4` がメモの有無を表す。
 * `body` は `(tag u8 | len (符号なし LEB128) | value)` の列で、タグは `1` (title)、`2` (username)、
 * `4` (url)、`8` (updated_at、8 バイトのビッグエンディアン) に限り、昇順に各 1 回までである。
 *
 * @returns 一覧の順のエントリ。
 * @throws {RangeError} 形が上と合わない場合。長さの不足と余り、未定義のビットを持つ `flags`、
 *   上の 4 つ以外のタグ、昇順でない並び、最短でない `len`、`u32` を超える `len`、8 バイトでない `updated_at` を含む。
 */
export function decodeEntryList(list: Uint8Array): EntrySummary[] {
  const view = new DataView(list.buffer, list.byteOffset, list.byteLength);
  if (list.length < 4) {
    malformedList();
  }
  const count = view.getUint32(0);
  // 1 件は本体より前の部分だけで 21 バイトあるため、長さに収まらない件数は先に拒否する。
  if (count > (list.length - 4) / LIST_ITEM_HEADER_LEN) {
    malformedList();
  }
  const entries: EntrySummary[] = [];
  let offset = 4;
  for (let index = 0; index < count; index += 1) {
    if (list.length - offset < LIST_ITEM_HEADER_LEN) {
      malformedList();
    }
    const entryId = formatEntryId(list.subarray(offset, offset + ENTRY_ID_LEN));
    const flags = view.getUint8(offset + ENTRY_ID_LEN);
    if ((flags & ~(FLAG_PASSWORD | FLAG_TOTP | FLAG_NOTES)) !== 0) {
      malformedList();
    }
    const bodyLength = view.getUint32(offset + ENTRY_ID_LEN + 1);
    const bodyStart = offset + LIST_ITEM_HEADER_LEN;
    if (bodyLength > list.length - bodyStart) {
      malformedList();
    }
    offset = bodyStart + bodyLength;
    entries.push({
      entryId,
      ...decodeSummaryBody(list.subarray(bodyStart, offset)),
      secretFields: {
        password: (flags & FLAG_PASSWORD) !== 0,
        totp: (flags & FLAG_TOTP) !== 0,
        notes: (flags & FLAG_NOTES) !== 0,
      },
    });
  }
  if (offset !== list.length) {
    malformedList();
  }
  return entries;
}

/**
 * Vault のバイト列の先頭のヘッダーを読む。ヘッダーより後ろは調べない。
 *
 * 保管先にある Vault の世代 (保存の `expectedEpoch`) を、セッションを開かずに読むために使える。
 * バージョンが対応しているかは調べない。
 *
 * @throws {TypeError} `Uint8Array` でない場合。
 * @throws {RangeError} 14 バイトに満たない場合と、先頭が `FVAU` でない場合。
 */
export function readVaultMetadata(vault: Uint8Array): VaultMetadata {
  assertBytes(vault);
  if (vault.length < VAULT_HEADER_LEN || VAULT_MAGIC.some((byte, index) => vault[index] !== byte)) {
    throw new RangeError("Vault のヘッダーが不正です。");
  }
  const view = new DataView(vault.buffer, vault.byteOffset, VAULT_HEADER_LEN);
  return { version: view.getUint8(4), suiteId: view.getUint8(5), epoch: view.getBigUint64(6) };
}

function malformedList(): never {
  throw new RangeError("一覧の形式が不正です。");
}

/** 符号なし LEB128 で `value` を表すバイト数。 */
function leb128Length(value: number): number {
  let length = 1;
  for (let rest = value; rest >= 0x80; rest = Math.floor(rest / 0x80)) {
    length += 1;
  }
  return length;
}

/** `value` を最短の符号なし LEB128 で `offset` から書き、次の位置を返す。 */
function writeLeb128(target: Uint8Array, offset: number, value: number): number {
  let position = offset;
  let rest = value;
  while (rest >= 0x80) {
    target[position] = (rest % 0x80) | 0x80;
    rest = Math.floor(rest / 0x80);
    position += 1;
  }
  target[position] = rest;
  return position + 1;
}

/**
 * `offset` から符号なし LEB128 を読み、値と次の位置を返す。
 *
 * 最短の表現で 5 バイトまでの値だけを受け付ける。`u32` を超える値は、本体の長さ (`u32`) を必ず超えるため、
 * 呼び出し元の長さの検査で拒否される。
 */
function readLeb128(source: Uint8Array, offset: number): [value: number, next: number] {
  let value = 0;
  for (let index = 0; index < 5; index += 1) {
    const byte = source[offset + index];
    if (byte === undefined) {
      malformedList();
    }
    value += (byte & 0x7f) * 2 ** (7 * index);
    if ((byte & 0x80) === 0) {
      // 2 バイト目以降の 0 で終わる表現は、より短く書ける。
      if (index > 0 && byte === 0) {
        malformedList();
      }
      return [value, offset + index + 1];
    }
  }
  return malformedList();
}

type SummaryValues = Omit<EntrySummary, "entryId" | "secretFields">;

/** 一覧の本体を読む。値は入力から複製する。 */
function decodeSummaryBody(body: Uint8Array): SummaryValues {
  const values: { -readonly [K in keyof SummaryValues]: SummaryValues[K] } = {};
  let offset = 0;
  let previousTag = 0;
  while (offset < body.length) {
    const tag = body[offset] ?? 0;
    const name = SUMMARY_FIELDS.get(tag as 1 | 2 | 4 | 8);
    if (name === undefined || tag <= previousTag) {
      malformedList();
    }
    previousTag = tag;
    const [length, start] = readLeb128(body, offset + 1);
    if (length > body.length - start) {
      malformedList();
    }
    offset = start + length;
    const value = body.slice(start, offset);
    if (name === "updatedAt") {
      if (length !== TIMESTAMP_LEN) {
        malformedList();
      }
      values.updatedAt = new DataView(value.buffer).getBigUint64(0);
    } else {
      values[name] = value;
    }
  }
  return values;
}
