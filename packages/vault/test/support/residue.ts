/**
 * 線形メモリとヒープの残留の検査で使う、鍵と中間値の計算と走査。
 *
 * Node.js の `crypto` に無い計算 (HChaCha20、出力長を指定する BLAKE2b、SHA-256 の中間状態) は、
 * ここで実装する。どの実装も、テストで Node.js の計算か参照値との一致を確かめてから使う。
 */
import { getHeapSnapshot } from 'node:v8';

/** 走査で探す値。`label` に値の中身を含めない。 */
export interface Canary {
  readonly label: string;
  readonly value: Uint8Array;
}

/** 走査で見つかった一致。 */
export interface Hit {
  readonly label: string;
  /** 一致した形 (そのまま、バイト順の反転、パディングとの排他的論理和)。 */
  readonly form: string;
  /** 一致した 8 バイトの窓の数。 */
  readonly windows: number;
  /** 最初に一致した線形メモリの位置。 */
  readonly address: number;
}

/** 一致を判定する窓の長さ。 */
const WINDOW = 8;
/** 走査で読み飛ばす、すべてゼロの区画の大きさ。 */
export const PAGE = 4096;

function rotl32(value: number, shift: number): number {
  return ((value << shift) | (value >>> (32 - shift))) >>> 0;
}

/** HChaCha20 (draft-irtf-cfrg-xchacha) でサブキーを導出する。XChaCha20 の鍵は、これと nonce の後半で決まる。 */
export function hchacha20(key: Uint8Array, nonce16: Uint8Array): Uint8Array {
  const keyView = new DataView(key.buffer, key.byteOffset, 32);
  const nonceView = new DataView(nonce16.buffer, nonce16.byteOffset, 16);
  const s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
  for (let index = 0; index < 8; index += 1) {
    s.push(keyView.getUint32(index * 4, true));
  }
  for (let index = 0; index < 4; index += 1) {
    s.push(nonceView.getUint32(index * 4, true));
  }
  const quarter = (a: number, b: number, c: number, d: number) => {
    s[a] = (s[a]! + s[b]!) >>> 0;
    s[d] = rotl32(s[d]! ^ s[a]!, 16);
    s[c] = (s[c]! + s[d]!) >>> 0;
    s[b] = rotl32(s[b]! ^ s[c]!, 12);
    s[a] = (s[a]! + s[b]!) >>> 0;
    s[d] = rotl32(s[d]! ^ s[a]!, 8);
    s[c] = (s[c]! + s[d]!) >>> 0;
    s[b] = rotl32(s[b]! ^ s[c]!, 7);
  };
  for (let round = 0; round < 10; round += 1) {
    quarter(0, 4, 8, 12);
    quarter(1, 5, 9, 13);
    quarter(2, 6, 10, 14);
    quarter(3, 7, 11, 15);
    quarter(0, 5, 10, 15);
    quarter(1, 6, 11, 12);
    quarter(2, 7, 8, 13);
    quarter(3, 4, 9, 14);
  }
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((word, index) =>
    view.setUint32(index * 4, s[word]!, true),
  );
  return out;
}

const MASK64 = (1n << 64n) - 1n;
const BLAKE2B_IV = [
  0x6a09e667f3bcc908n,
  0xbb67ae8584caa73bn,
  0x3c6ef372fe94f82bn,
  0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n,
  0x9b05688c2b3e6c1fn,
  0x1f83d9abfb41bd6bn,
  0x5be0cd19137e2179n,
];
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

function rotr64(value: bigint, shift: bigint): bigint {
  return ((value >> shift) | (value << (64n - shift))) & MASK64;
}

function blake2bCompress(
  h: bigint[],
  block: Uint8Array,
  counter: bigint,
  last: boolean,
): void {
  const view = new DataView(block.buffer, block.byteOffset, 128);
  const m: bigint[] = [];
  for (let index = 0; index < 16; index += 1) {
    m.push(view.getBigUint64(index * 8, true));
  }
  const v = [...h, ...BLAKE2B_IV];
  v[12] = v[12]! ^ (counter & MASK64);
  v[13] = v[13]! ^ (counter >> 64n);
  if (last) {
    v[14] = v[14]! ^ MASK64;
  }
  const mix = (
    a: number,
    b: number,
    c: number,
    d: number,
    x: bigint,
    y: bigint,
  ) => {
    v[a] = (v[a]! + v[b]! + x) & MASK64;
    v[d] = rotr64(v[d]! ^ v[a]!, 32n);
    v[c] = (v[c]! + v[d]!) & MASK64;
    v[b] = rotr64(v[b]! ^ v[c]!, 24n);
    v[a] = (v[a]! + v[b]! + y) & MASK64;
    v[d] = rotr64(v[d]! ^ v[a]!, 16n);
    v[c] = (v[c]! + v[d]!) & MASK64;
    v[b] = rotr64(v[b]! ^ v[c]!, 63n);
  };
  for (let round = 0; round < 12; round += 1) {
    const s = SIGMA[round % 10]!;
    const word = (index: number) => m[s[index]!]!;
    mix(0, 4, 8, 12, word(0), word(1));
    mix(1, 5, 9, 13, word(2), word(3));
    mix(2, 6, 10, 14, word(4), word(5));
    mix(3, 7, 11, 15, word(6), word(7));
    mix(0, 5, 10, 15, word(8), word(9));
    mix(1, 6, 11, 12, word(10), word(11));
    mix(2, 7, 8, 13, word(12), word(13));
    mix(3, 4, 9, 14, word(14), word(15));
  }
  for (let index = 0; index < 8; index += 1) {
    h[index] = h[index]! ^ v[index]! ^ v[index + 8]!;
  }
}

/** 鍵なしの BLAKE2b (RFC 7693)。`outputLength` は 1 以上 64 以下のバイト数。 */
export function blake2b(input: Uint8Array, outputLength: number): Uint8Array {
  const h = [...BLAKE2B_IV];
  h[0] = h[0]! ^ 0x01010000n ^ BigInt(outputLength);
  let offset = 0;
  while (input.length - offset > 128) {
    blake2bCompress(
      h,
      input.subarray(offset, offset + 128),
      BigInt(offset + 128),
      false,
    );
    offset += 128;
  }
  const lastBlock = new Uint8Array(128);
  lastBlock.set(input.subarray(offset));
  blake2bCompress(h, lastBlock, BigInt(input.length), true);
  const out = new Uint8Array(64);
  const view = new DataView(out.buffer);
  h.forEach((word, index) => view.setBigUint64(index * 8, word, true));
  return out.slice(0, outputLength);
}

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const SHA256_IV = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
  0x1f83d9ab, 0x5be0cd19,
];

function rotr32(value: number, shift: number): number {
  return ((value >>> shift) | (value << (32 - shift))) >>> 0;
}

/**
 * 初期値から 64 バイトのブロックを 1 つ圧縮した、SHA-256 の中間状態を返す。
 *
 * 状態の 8 語をビッグエンディアンで並べる。HMAC の鍵とパディングの排他的論理和を圧縮した状態は、
 * 鍵そのものと同じく、HMAC を計算できる。
 */
export function sha256Midstate(block: Uint8Array): Uint8Array {
  const view = new DataView(block.buffer, block.byteOffset, 64);
  const w: number[] = [];
  for (let index = 0; index < 16; index += 1) {
    w.push(view.getUint32(index * 4, false));
  }
  for (let index = 16; index < 64; index += 1) {
    const a = w[index - 15]!;
    const b = w[index - 2]!;
    const s0 = rotr32(a, 7) ^ rotr32(a, 18) ^ (a >>> 3);
    const s1 = rotr32(b, 17) ^ rotr32(b, 19) ^ (b >>> 10);
    w.push((w[index - 16]! + s0 + w[index - 7]! + s1) >>> 0);
  }
  let [a, b, c, d, e, f, g, h] = SHA256_IV as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  for (let index = 0; index < 64; index += 1) {
    const t1 =
      (h +
        (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) +
        ((e & f) ^ (~e & g)) +
        SHA256_K[index]! +
        w[index]!) >>>
      0;
    const t2 =
      ((rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) +
        ((a & b) ^ (a & c) ^ (b & c))) >>>
      0;
    h = g;
    g = f;
    f = e;
    e = (d + t1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (t1 + t2) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  [a, b, c, d, e, f, g, h].forEach((word, index) =>
    outView.setUint32(index * 4, (word + SHA256_IV[index]!) >>> 0, false),
  );
  return out;
}

/** HMAC-SHA256 の鍵 (64 バイト以下) をブロックの長さに広げ、`pad` との排他的論理和をとる。 */
export function hmacPaddedKey(key: Uint8Array, pad: 0x36 | 0x5c): Uint8Array {
  const block = new Uint8Array(64);
  block.set(key);
  return block.map((byte) => byte ^ pad);
}

/** 4 バイトまたは 8 バイトの単位でバイト順を反転する。端数は捨てる。 */
function reverseWords(value: Uint8Array, size: number): Uint8Array {
  const length = value.length - (value.length % size);
  const out = new Uint8Array(length);
  for (let start = 0; start < length; start += size) {
    for (let index = 0; index < size; index += 1) {
      out[start + index] = value[start + size - 1 - index]!;
    }
  }
  return out;
}

/**
 * 値がメモリに置かれうる形。語の単位の格納と、HMAC のパディングとの排他的論理和を含む。
 *
 * SHA-256 は入力のブロックをビッグエンディアンの 32 ビットの語として読むため、パディングとの排他的論理和は、
 * 32 ビット単位で反転した形も加える。HMAC の鍵はブロックの先頭に置かれるため、反転の開始位置は先頭だけである。
 */
export function formsOf(
  value: Uint8Array,
): Array<readonly [form: string, bytes: Uint8Array]> {
  const forms: Array<readonly [string, Uint8Array]> = [['そのまま', value]];
  for (const size of [4, 8]) {
    for (let start = 0; start < size; start += 1) {
      forms.push([
        `${size * 8} ビット単位の反転 (+${start})`,
        reverseWords(value.subarray(start), size),
      ]);
    }
  }
  for (const pad of [0x36, 0x5c]) {
    const padded = value.map((byte) => byte ^ pad);
    const name = `0x${pad.toString(16)} との排他的論理和`;
    forms.push([name, padded]);
    forms.push([`${name}の 32 ビット単位の反転`, reverseWords(padded, 4)]);
  }
  return forms;
}

interface WindowEntry {
  readonly tail: number;
  readonly key: string;
}

/**
 * カナリアの 8 バイトの断片を、1 回の走査で探す関数を作る。
 *
 * カナリアの各形について、すべての開始位置の 8 バイトの窓を登録する。値の一部だけが残った場合も検出する。
 * すべてゼロの窓は登録しない。
 */
export function createScanner(
  canaries: readonly Canary[],
): (memory: Uint8Array) => Hit[] {
  const windows = new Map<number, WindowEntry[]>();
  const keys = new Map<
    string,
    { readonly label: string; readonly form: string }
  >();
  for (const { label, value } of canaries) {
    for (const [form, bytes] of formsOf(value)) {
      const key = `${keys.size}`;
      keys.set(key, { label, form });
      const view = new DataView(
        bytes.buffer,
        bytes.byteOffset,
        bytes.byteLength,
      );
      for (let start = 0; start + WINDOW <= bytes.length; start += 1) {
        const head = view.getUint32(start, true);
        const tail = view.getUint32(start + 4, true);
        if (head === 0 && tail === 0) {
          continue;
        }
        const list = windows.get(head) ?? [];
        list.push({ tail, key });
        windows.set(head, list);
      }
    }
  }

  return (memory) => {
    const view = new DataView(
      memory.buffer,
      memory.byteOffset,
      memory.byteLength,
    );
    const found = new Map<string, { windows: number; address: number }>();
    const zero = isZeroPage(memory);
    for (let position = 0; position + WINDOW <= memory.length; position += 1) {
      const page = Math.floor(position / PAGE);
      // すべてゼロの区画の中で始まり、その中で終わる窓は、すべてゼロである。末尾の区画は短くありうる。
      const skipTo = Math.min((page + 1) * PAGE, memory.length) - WINDOW;
      if (zero[page] === 1 && position < skipTo) {
        position = skipTo;
      }
      const list = windows.get(view.getUint32(position, true));
      if (list === undefined) {
        continue;
      }
      const tail = view.getUint32(position + 4, true);
      for (const entry of list) {
        if (entry.tail !== tail) {
          continue;
        }
        const previous = found.get(entry.key);
        found.set(entry.key, {
          windows: (previous?.windows ?? 0) + 1,
          address: previous?.address ?? position,
        });
      }
    }
    return [...found].map(([key, { windows: count, address }]) => ({
      ...keys.get(key)!,
      windows: count,
      address,
    }));
  };
}

/** 区画ごとに、すべてゼロなら 1 を返す。 */
function isZeroPage(memory: Uint8Array): Uint8Array {
  const pages = Math.ceil(memory.length / PAGE);
  const zero = new Uint8Array(pages);
  for (let page = 0; page < pages; page += 1) {
    const end = Math.min(memory.length, (page + 1) * PAGE);
    let allZero = 1;
    for (let index = page * PAGE; index < end; index += 1) {
      if (memory[index] !== 0) {
        allZero = 0;
        break;
      }
    }
    zero[page] = allZero;
  }
  return zero;
}

/** Argon2 のブロックの長さ。ブロックは 64 バイト境界に置かれる (`argon2::Block` の `align(64)`)。 */
const ARGON2_BLOCK = 1024;
const ARGON2_ALIGN = 64;

/**
 * Argon2id (並列度 1) の作業メモリの末尾のブロックとして、`tag` を再計算できる区画を探す。
 *
 * 並列度 1 の出力は、末尾のブロック `B` の `H'^T(B)` (RFC 9106 の 3.3 節) である。
 * 出力が 64 バイト以下なら、`BLAKE2b-T(LE32(T) || B)` になる。調べるのは 64 バイト境界から始まる区画だけである。
 * ゼロの語を多く含む区画は、疑似乱数のブロックではないため調べない。
 * 作業メモリが残る場合に早く見つかるよう、上位のアドレスから調べ、最初の一致の位置を返す。
 *
 * @returns 一致した区画の位置。無ければ -1。
 */
export function findRecomputableBlock(
  memory: Uint8Array,
  tag: Uint8Array,
): number {
  const words = new Uint32Array(
    memory.buffer,
    memory.byteOffset,
    Math.floor(memory.byteLength / 4),
  );
  const input = new Uint8Array(4 + ARGON2_BLOCK);
  new DataView(input.buffer).setUint32(0, tag.length, true);
  const last = memory.length - ARGON2_BLOCK;
  for (
    let offset = last - (last % ARGON2_ALIGN);
    offset >= 0;
    offset -= ARGON2_ALIGN
  ) {
    let zeroWords = 0;
    for (let index = offset / 4; index < offset / 4 + 16; index += 1) {
      if (words[index] === 0) {
        zeroWords += 1;
      }
    }
    if (zeroWords > 2) {
      continue;
    }
    input.set(memory.subarray(offset, offset + ARGON2_BLOCK), 4);
    if (equalBytes(blake2b(input, tag.length), tag)) {
      return offset;
    }
  }
  return -1;
}

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return (
    left.length === right.length &&
    left.every((byte, index) => byte === right[index])
  );
}

/** `needle` が `haystack` に現れる位置。無ければ -1。 */
export function indexOfBytes(haystack: Uint8Array, needle: Uint8Array): number {
  return Buffer.from(
    haystack.buffer,
    haystack.byteOffset,
    haystack.byteLength,
  ).indexOf(needle);
}

/** このプロセスのヒープスナップショットを取る。取る前に GC が走る。 */
export async function takeHeapSnapshot(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of getHeapSnapshot()) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

/**
 * ヒープスナップショットのうち、名前が `names` のいずれかであるオブジェクトの数を数える。
 *
 * V8 は Wasm のインスタンスと線形メモリを、`Instance` と `Memory` の名前のオブジェクトとして出力する。
 */
export function countHeapObjects(
  snapshot: Buffer,
  names: readonly string[],
): Map<string, number> {
  const parsed = JSON.parse(snapshot.toString('utf8')) as {
    snapshot: {
      meta: { node_fields: string[]; node_types: [string[], ...unknown[]] };
    };
    nodes: number[];
    strings: string[];
  };
  const fields = parsed.snapshot.meta.node_fields;
  const typeIndex = fields.indexOf('type');
  const nameIndex = fields.indexOf('name');
  const objectType = parsed.snapshot.meta.node_types[0].indexOf('object');
  const counts = new Map(names.map((name) => [name, 0]));
  for (let index = 0; index < parsed.nodes.length; index += fields.length) {
    if (parsed.nodes[index + typeIndex] !== objectType) {
      continue;
    }
    const name = parsed.strings[parsed.nodes[index + nameIndex]!]!;
    const count = counts.get(name);
    if (count !== undefined) {
      counts.set(name, count + 1);
    }
  }
  return counts;
}
