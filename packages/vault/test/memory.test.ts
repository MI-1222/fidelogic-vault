import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  LinearMemory,
  LinearMemoryError,
  type LinearMemoryErrorCode,
  type MemoryScope,
  type Region,
  viewOf,
} from "../src/memory.ts";
import { createFakeModule, type FakeModule, writeHostBuffer } from "./support/fake.ts";

/** 模擬モジュールと、それを扱う `LinearMemory` の組を作る。 */
function setup(): { fake: FakeModule; memory: LinearMemory<FakeModule> } {
  const fake = createFakeModule();
  return { fake, memory: new LinearMemory(fake) };
}

/** 模擬モジュールの線形メモリの内容を複製して返す。 */
function bytesAt(fake: FakeModule, ptr: number, len: number): number[] {
  return [...new Uint8Array(fake.memory.buffer, ptr, len)];
}

/** 指定した種類の `LinearMemoryError` かを判定する。 */
function isMemoryError(code: LinearMemoryErrorCode): (error: unknown) => boolean {
  return (error) => error instanceof LinearMemoryError && error.code === code;
}

/** エクスポートから出た例外を模擬して、インスタンスを使えなくする呼び出し。 */
function trap(memory: LinearMemory<FakeModule>, error: Error): never {
  memory.call(() => () => {
    throw error;
  });
  assert.fail("例外の送出に失敗しました。");
}

describe("viewOf", () => {
  test("指定した範囲のビューの作成に成功", () => {
    const memory = new WebAssembly.Memory({ initial: 1 });
    new Uint8Array(memory.buffer).set([1, 2, 3], 16);
    assert.deepEqual([...viewOf(memory, 16, 3)], [1, 2, 3]);
  });

  test("拡張の後は、新しいメモリのビューの作成に成功", () => {
    const memory = new WebAssembly.Memory({ initial: 1 });
    const stale = viewOf(memory, 0, 4);
    memory.grow(1);
    assert.equal(stale.length, 0);
    assert.equal(viewOf(memory, 65_536, 4).length, 4);
  });

  test("範囲外の指定は RangeError になる", () => {
    const memory = new WebAssembly.Memory({ initial: 1 });
    for (const [ptr, len] of [
      [65_535, 2],
      [-1, 1],
      [0, -1],
    ] as const) {
      assert.throws(() => viewOf(memory, ptr, len), RangeError, `ptr=${ptr} len=${len}`);
    }
  });
});

describe("確保と読み書き", () => {
  test("入力の複製と読み出しに成功", () => {
    const { fake, memory } = setup();
    const source = new Uint8Array([10, 20, 30]);
    memory.scope((scope) => {
      const region = scope.input(source);
      assert.equal(region.len, 3);
      assert.deepEqual(bytesAt(fake, region.ptr, 3), [10, 20, 30]);
      assert.deepEqual([...scope.copy(region)], [10, 20, 30]);
    });
    assert.deepEqual([...source], [10, 20, 30]);
  });

  test("複製した値は、スコープの終了後も保たれる", () => {
    const { memory } = setup();
    const copied = memory.scope((scope) => scope.copy(scope.input(new Uint8Array([7, 8]))));
    assert.deepEqual([...copied], [7, 8]);
  });

  test("本体の戻り値の返却に成功", () => {
    const { memory } = setup();
    assert.equal(
      memory.scope(() => 42),
      42,
    );
  });

  test("スコープの終了で、すべての領域の解放に成功", () => {
    const { fake, memory } = setup();
    memory.scope((scope) => {
      scope.alloc(4);
      scope.input(new Uint8Array(24));
      scope.hostBuffer();
      assert.equal(fake.live.size, 3);
    });
    assert.equal(fake.live.size, 0);
    assert.equal(fake.deallocCalls.length, 3);
    assert.equal(memory.discarded, false);
  });

  test("長さ 0 の入力と確保は、モジュールを呼ばずに空の領域になる", () => {
    const { fake, memory } = setup();
    memory.scope((scope) => {
      for (const region of [scope.alloc(0), scope.input(new Uint8Array(0))]) {
        assert.deepEqual(region, { ptr: 0, len: 0 });
        assert.equal(scope.copy(region).length, 0);
      }
    });
    assert.deepEqual(fake.allocCalls, []);
    assert.deepEqual(fake.deallocCalls, []);
  });

  test("u32 はリトルエンディアンで読み出す", () => {
    const { memory } = setup();
    memory.scope((scope) => {
      const region = scope.input(new Uint8Array([0x01, 0x02, 0x03, 0xff]));
      assert.equal(scope.readU32(region), 0xff030201);
    });
  });

  for (const len of [0, 1, 3]) {
    test(`長さ ${len} の領域からの u32 の読み出しは RangeError になる`, () => {
      const { fake, memory } = setup();
      memory.scope((scope) => {
        const region = scope.alloc(len);
        assert.throws(() => scope.readU32(region), RangeError);
      });
      assert.equal(fake.live.size, 0);
    });
  }

  test("符号付きで返るポインタは、符号なしに直して扱う", () => {
    const fake = createFakeModule();
    const deallocated: Array<[number, number]> = [];
    const memory = new LinearMemory({
      memory: fake.memory,
      fidelogic_wasm_alloc: () => -8,
      fidelogic_wasm_dealloc: (ptr: number, len: number) => {
        deallocated.push([ptr, len]);
        return 0;
      },
    });
    memory.scope((scope) => {
      assert.equal(scope.alloc(8).ptr, 0xffff_fff8);
    });
    assert.deepEqual(deallocated, [[0xffff_fff8, 8]]);
  });
});

describe("出力引数", () => {
  test("指す領域の読み出しと解放に成功", () => {
    const { fake, memory } = setup();
    const copied = memory.scope((scope) => {
      const slot = scope.hostBuffer();
      // モジュール側の出力を模擬する。
      const ptr = fake.fidelogic_wasm_alloc(3);
      new Uint8Array(fake.memory.buffer, ptr, 3).set([4, 5, 6]);
      writeHostBuffer(fake.memory, slot.outPtr, ptr, 3);
      return scope.copyHostBuffer(slot);
    });
    assert.deepEqual([...copied], [4, 5, 6]);
    assert.equal(fake.live.size, 0);
  });

  test("本体が読み出さなくても、指す領域の解放に成功", () => {
    const { fake, memory } = setup();
    memory.scope((scope) => {
      for (let i = 0; i < 2; i += 1) {
        const slot = scope.hostBuffer();
        writeHostBuffer(fake.memory, slot.outPtr, fake.fidelogic_wasm_alloc(5), 5);
      }
    });
    assert.equal(fake.live.size, 0);
    assert.equal(fake.deallocCalls.length, 4);
  });

  test("空の出力は、長さ 0 の値になり、指す領域を解放しない", () => {
    const { fake, memory } = setup();
    memory.scope((scope) => {
      assert.equal(scope.copyHostBuffer(scope.hostBuffer()).length, 0);
    });
    // 解放するのは出力引数の領域だけである。
    assert.equal(fake.deallocCalls.length, 1);
    assert.equal(memory.discarded, false);
  });
});

describe("確保の失敗", () => {
  test("確保できない場合は、先の領域を解放して allocationFailed になる", () => {
    const { fake, memory } = setup();
    assert.throws(
      () =>
        memory.scope((scope) => {
          scope.alloc(16);
          scope.alloc(1_000_000);
        }),
      isMemoryError("allocationFailed"),
    );
    assert.equal(fake.live.size, 0);
    assert.equal(memory.discarded, false);
  });

  for (const len of [-1, 1.5, Number.NaN, 2 ** 32, 2 ** 32 + 16]) {
    test(`長さ ${len} は、モジュールを呼ばずに allocationFailed になる`, () => {
      const { fake, memory } = setup();
      assert.throws(
        () => memory.scope((scope) => scope.alloc(len)),
        isMemoryError("allocationFailed"),
      );
      assert.deepEqual(fake.allocCalls, []);
    });
  }
});

describe("JavaScript 側の例外", () => {
  test("領域を解放して、同じ例外を伝える", () => {
    const { fake, memory } = setup();
    const failure = new Error("本体の失敗");
    assert.throws(
      () =>
        memory.scope((scope) => {
          scope.input(new Uint8Array([1]));
          const slot = scope.hostBuffer();
          writeHostBuffer(fake.memory, slot.outPtr, fake.fidelogic_wasm_alloc(2), 2);
          throw failure;
        }),
      (error) => error === failure,
    );
    assert.equal(fake.live.size, 0);
    assert.equal(memory.discarded, false);
    assert.equal(
      memory.scope(() => "再利用"),
      "再利用",
    );
  });
});

describe("エクスポートの呼び出し", () => {
  test("戻り値の返却と引数の受け渡しに成功", () => {
    const { fake, memory } = setup();
    const ptr = memory.call((exports) => exports.fidelogic_wasm_alloc, 8);
    assert.deepEqual(fake.allocCalls, [8]);
    assert.equal(
      memory.call((exports) => exports.fidelogic_wasm_dealloc, ptr, 8),
      0,
    );
    assert.equal(memory.discarded, false);
  });

  test("例外が出ると、同じ例外を伝えてインスタンスを使えなくする", () => {
    const { memory } = setup();
    const failure = new WebAssembly.RuntimeError("unreachable");
    assert.throws(
      () => trap(memory, failure),
      (error) => error === failure,
    );
    assert.equal(memory.discarded, true);
  });

  test("使えなくなった後は、呼び出しもスコープも instanceDiscarded になる", () => {
    const { fake, memory } = setup();
    assert.throws(() => trap(memory, new Error("失敗")));
    assert.throws(
      () => memory.call((exports) => exports.fidelogic_wasm_alloc, 8),
      isMemoryError("instanceDiscarded"),
    );
    let entered = false;
    assert.throws(
      () =>
        memory.scope(() => {
          entered = true;
        }),
      isMemoryError("instanceDiscarded"),
    );
    assert.equal(entered, false);
    assert.deepEqual(fake.allocCalls, []);
  });
});

describe("エクスポートの例外の後の消去", () => {
  test("dealloc を呼ばず、入力と出力引数を直接ゼロ消去する", () => {
    const { fake, memory } = setup();
    const failure = new WebAssembly.RuntimeError("unreachable");
    let input: Region | undefined;
    let slotPtr = 0;
    let output = 0;
    assert.throws(
      () =>
        memory.scope((scope) => {
          input = scope.input(new Uint8Array([1, 2, 3]));
          const slot = scope.hostBuffer();
          slotPtr = slot.outPtr;
          // 出力を書いた後で、モジュールが停止した状況を模擬する。
          output = fake.fidelogic_wasm_alloc(2);
          new Uint8Array(fake.memory.buffer, output, 2).set([9, 9]);
          writeHostBuffer(fake.memory, slotPtr, output, 2);
          trap(memory, failure);
        }),
      (error) => error === failure,
    );
    assert.ok(input);
    assert.deepEqual(fake.deallocCalls, []);
    assert.deepEqual(bytesAt(fake, input.ptr, 3), [0, 0, 0]);
    assert.deepEqual(bytesAt(fake, output, 2), [0, 0]);
    assert.deepEqual(bytesAt(fake, slotPtr, 8), [0, 0, 0, 0, 0, 0, 0, 0]);
  });

  test("出力引数の値が範囲外でも、元の例外を伝えて残りを消去する", () => {
    const { fake, memory } = setup();
    const failure = new WebAssembly.RuntimeError("unreachable");
    let input: Region | undefined;
    assert.throws(
      () =>
        memory.scope((scope) => {
          input = scope.input(new Uint8Array([5]));
          writeHostBuffer(fake.memory, scope.hostBuffer().outPtr, 0xffff_0000, 64);
          trap(memory, failure);
        }),
      (error) => error === failure,
    );
    assert.ok(input);
    assert.deepEqual(bytesAt(fake, input.ptr, 1), [0]);
  });

  test("本体が例外を捕捉して戻る場合も、範囲外の出力引数は失敗にしない", () => {
    const { fake, memory } = setup();
    const result = memory.scope((scope) => {
      writeHostBuffer(fake.memory, scope.hostBuffer().outPtr, 0xffff_0000, 64);
      assert.throws(() => trap(memory, new Error("失敗")));
      return "継続";
    });
    assert.equal(result, "継続");
  });

  test("本体が例外を捕捉して戻っても、dealloc を呼ばずに消去する", () => {
    const { fake, memory } = setup();
    let input: Region | undefined;
    const result = memory.scope((scope) => {
      input = scope.input(new Uint8Array([5]));
      assert.throws(() => trap(memory, new Error("失敗")));
      assert.throws(() => scope.alloc(1), isMemoryError("instanceDiscarded"));
      assert.throws(() => scope.copy(input as Region), isMemoryError("instanceDiscarded"));
      return "継続";
    });
    assert.equal(result, "継続");
    assert.ok(input);
    assert.deepEqual(fake.deallocCalls, []);
    assert.deepEqual(bytesAt(fake, input.ptr, 1), [0]);
  });

  test("内側のスコープで起きた場合は、外側の領域も消去する", () => {
    const { fake, memory } = setup();
    const regions: Region[] = [];
    assert.throws(() =>
      memory.scope((outer) => {
        regions.push(outer.input(new Uint8Array([1])));
        memory.scope((inner) => {
          regions.push(inner.input(new Uint8Array([2])));
          trap(memory, new Error("失敗"));
        });
      }),
    );
    assert.equal(regions.length, 2);
    assert.deepEqual(fake.deallocCalls, []);
    for (const region of regions) {
      assert.deepEqual(bytesAt(fake, region.ptr, 1), [0]);
    }
  });
});

describe("解放の失敗", () => {
  /** `dealloc` の振る舞いだけを差し替えた模擬モジュールを作る。 */
  function setupDealloc(dealloc: () => number) {
    const fake = createFakeModule();
    let calls = 0;
    const memory = new LinearMemory({
      memory: fake.memory,
      fidelogic_wasm_alloc: fake.fidelogic_wasm_alloc,
      fidelogic_wasm_dealloc: (_ptr: number, _len: number) => {
        calls += 1;
        return dealloc();
      },
    });
    return { fake, memory, calls: () => calls };
  }

  test("0 以外の戻り値は deallocationFailed になり、残りは直接消去する", () => {
    const { fake, memory, calls } = setupDealloc(() => 1);
    const regions: Region[] = [];
    assert.throws(
      () =>
        memory.scope((scope) => {
          regions.push(scope.input(new Uint8Array([1])), scope.input(new Uint8Array([2])));
        }),
      isMemoryError("deallocationFailed"),
    );
    assert.equal(memory.discarded, true);
    assert.equal(calls(), 1);
    for (const region of regions) {
      assert.deepEqual(bytesAt(fake, region.ptr, 1), [0]);
    }
  });

  test("本体の例外と重なる場合は、本体の例外を伝える", () => {
    const { memory } = setupDealloc(() => 1);
    const failure = new Error("本体の失敗");
    assert.throws(
      () =>
        memory.scope((scope) => {
          scope.alloc(1);
          throw failure;
        }),
      (error) => error === failure,
    );
    assert.equal(memory.discarded, true);
  });

  test("dealloc の例外は、そのまま伝えて残りを直接消去する", () => {
    const failure = new WebAssembly.RuntimeError("unreachable");
    const { fake, memory, calls } = setupDealloc(() => {
      throw failure;
    });
    const regions: Region[] = [];
    assert.throws(
      () =>
        memory.scope((scope) => {
          regions.push(scope.input(new Uint8Array([1])), scope.input(new Uint8Array([2])));
        }),
      (error) => error === failure,
    );
    assert.equal(memory.discarded, true);
    assert.equal(calls(), 1);
    for (const region of regions) {
      assert.deepEqual(bytesAt(fake, region.ptr, 1), [0]);
    }
  });
});

describe("終了したスコープ", () => {
  const operations: Array<[string, (scope: MemoryScope) => unknown]> = [
    ["alloc", (scope) => scope.alloc(1)],
    ["alloc (長さ 0)", (scope) => scope.alloc(0)],
    ["input", (scope) => scope.input(new Uint8Array([1]))],
    ["hostBuffer", (scope) => scope.hostBuffer()],
    ["copy", (scope) => scope.copy({ ptr: 8, len: 1 })],
    ["readU32", (scope) => scope.readU32({ ptr: 8, len: 4 })],
    ["copyHostBuffer", (scope) => scope.copyHostBuffer({ outPtr: 8 })],
  ];

  for (const [name, operation] of operations) {
    test(`${name} は scopeClosed になる`, () => {
      const { fake, memory } = setup();
      let captured: MemoryScope | undefined;
      memory.scope((scope) => {
        captured = scope;
      });
      assert.throws(() => operation(captured as MemoryScope), isMemoryError("scopeClosed"));
      assert.deepEqual(fake.allocCalls, []);
    });
  }

  test("非同期の本体の後続の操作は scopeClosed になる", async () => {
    const { fake, memory } = setup();
    const pending = memory.scope(async (scope) => {
      scope.alloc(1);
      await Promise.resolve();
      scope.alloc(1);
    });
    await assert.rejects(pending, isMemoryError("scopeClosed"));
    assert.equal(fake.live.size, 0);
  });
});
