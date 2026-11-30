import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { createHostRandom, type RandomSource } from "../src/random.ts";

const FILL = 0xa5;
const PTR = 16;

/** 固定値で埋め、呼び出しごとの長さを記録する乱数源を作る。`failAt` 回目の呼び出しは例外にする。 */
function createRecordingSource(failAt = 0) {
  const lengths: number[] = [];
  const source: RandomSource = {
    getRandomValues(array) {
      assert.equal(this, source, "乱数源のメソッドとして呼び出す必要がある");
      lengths.push(array.length);
      if (lengths.length === failAt) {
        throw new Error("乱数の失敗");
      }
      array.fill(FILL);
      return array;
    },
  };
  return { source, lengths };
}

function isZero(bytes: Uint8Array): boolean {
  return bytes.every((byte) => byte === 0);
}

describe("乱数の書き込み", () => {
  const cases: Array<[number, number[]]> = [
    [0, []],
    [1, [1]],
    [65_535, [65_535]],
    [65_536, [65_536]],
    [65_537, [65_536, 1]],
    [200_000, [65_536, 65_536, 65_536, 3_392]],
  ];

  for (const [len, chunks] of cases) {
    test(`${len} バイトは分割して、指定の範囲だけへの書き込みに成功`, () => {
      const memory = new WebAssembly.Memory({ initial: 4 });
      const { source, lengths } = createRecordingSource();
      const random = createHostRandom(() => memory, source);

      assert.equal(random(PTR, len), 0);

      const bytes = new Uint8Array(memory.buffer);
      assert.deepEqual(lengths, chunks);
      assert.ok(bytes.subarray(PTR, PTR + len).every((byte) => byte === FILL));
      assert.ok(isZero(bytes.subarray(0, PTR)));
      assert.ok(isZero(bytes.subarray(PTR + len)));
    });
  }

  test("既定の乱数源で、上限を超える長さの書き込みに成功", () => {
    const memory = new WebAssembly.Memory({ initial: 4 });
    const random = createHostRandom(() => memory);

    assert.equal(random(0, 200_000), 0);

    const bytes = new Uint8Array(memory.buffer);
    // 末尾の分割まで書き込んだことを確かめる。32 バイトがすべて 0 になる確率は無視できる。
    assert.ok(!isZero(bytes.subarray(0, 32)));
    assert.ok(!isZero(bytes.subarray(199_968, 200_000)));
    assert.ok(isZero(bytes.subarray(200_000)));
  });

  test("拡張の後も、新しいメモリへの書き込みに成功", () => {
    const memory = new WebAssembly.Memory({ initial: 1 });
    const { source } = createRecordingSource();
    const random = createHostRandom(() => memory, source);
    assert.equal(random(0, 4), 0);

    memory.grow(1);
    assert.equal(random(65_536, 4), 0);

    assert.deepEqual([...new Uint8Array(memory.buffer, 65_536, 4)], [FILL, FILL, FILL, FILL]);
  });
});

describe("乱数の失敗", () => {
  /** 例外を投げずに 1 を返すことと、線形メモリへ書かないことを確かめる。 */
  function assertFailsWithoutWrite(run: (memory: WebAssembly.Memory) => number): void {
    const memory = new WebAssembly.Memory({ initial: 1 });
    assert.equal(run(memory), 1);
    assert.ok(isZero(new Uint8Array(memory.buffer)));
  }

  test("乱数源の例外は 1 になる", () => {
    assertFailsWithoutWrite((memory) =>
      createHostRandom(() => memory, createRecordingSource(1).source)(0, 8),
    );
  });

  test("2 回目の分割の例外は 1 になる", () => {
    const memory = new WebAssembly.Memory({ initial: 2 });
    const { source, lengths } = createRecordingSource(2);
    assert.equal(createHostRandom(() => memory, source)(0, 65_537), 1);
    assert.deepEqual(lengths, [65_536, 1]);
  });

  test("getRandomValues を持たない乱数源は 1 になる", () => {
    assertFailsWithoutWrite((memory) => createHostRandom(() => memory, {} as RandomSource)(0, 8));
  });

  test("crypto の無い環境は 1 になる", () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, "crypto");
    assert.ok(original);
    Object.defineProperty(globalThis, "crypto", { value: undefined, configurable: true });
    try {
      for (const len of [0, 8]) {
        assertFailsWithoutWrite((memory) => createHostRandom(() => memory)(0, len));
      }
    } finally {
      Object.defineProperty(globalThis, "crypto", original);
    }
  });

  test("線形メモリが未確定の場合は 1 になる", () => {
    const { source, lengths } = createRecordingSource();
    assert.equal(createHostRandom(() => undefined, source)(0, 8), 1);
    assert.deepEqual(lengths, []);
  });

  test("線形メモリの取得の例外は 1 になる", () => {
    const random = createHostRandom(() => {
      throw new Error("取得の失敗");
    }, createRecordingSource().source);
    assert.equal(random(0, 8), 1);
  });

  for (const [ptr, len] of [
    [65_535, 2],
    [0, 65_537],
    [-1, 1],
    [-16, 8],
    [0, -1],
  ] as const) {
    test(`範囲外の指定 (ptr=${ptr}, len=${len}) は、書き込まずに 1 になる`, () => {
      const { source, lengths } = createRecordingSource();
      assertFailsWithoutWrite((memory) => createHostRandom(() => memory, source)(ptr, len));
      assert.deepEqual(lengths, []);
    });
  }
});
