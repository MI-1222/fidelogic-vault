/**
 * 本番ビルドの Wasm を使う結合テスト。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { LinearMemory, LinearMemoryError, type Region, viewOf } from "../src/memory.ts";
import { createHostRandom, type RandomSource } from "../src/random.ts";
import { EXPECTED_ABI_VERSION } from "../src/serve.ts";
import { instantiateVault, type VaultExports } from "./support/wasm.ts";

const SUCCESS = 0;
const INVALID_POINTER = 1;
const SYSTEM_ERROR = 7;
const PASSWORD = new TextEncoder().encode("correct horse battery staple");

/** 本物の乱数源を使うインスタンスを読み込む。 */
async function load(source?: RandomSource) {
  const exports = await instantiateVault((resolveMemory) =>
    createHostRandom(resolveMemory, source),
  );
  return { exports, memory: new LinearMemory(exports) };
}

/** 線形メモリの全体に、指定のバイト列が現れるかを調べる。 */
function containsBytes(exports: VaultExports, needle: Uint8Array): boolean {
  return Buffer.from(exports.memory.buffer).includes(Buffer.from(needle));
}

/** Vault を作り、バイト列とリカバリーコードを返す。 */
function createVault(memory: LinearMemory<VaultExports>) {
  return memory.scope((scope) => {
    const password = scope.input(PASSWORD);
    const vault = scope.hostBuffer();
    const code = scope.hostBuffer();
    const status = memory.call(
      (e) => e.fidelogic_wasm_vault_create,
      password.ptr,
      password.len,
      vault.outPtr,
      code.outPtr,
    );
    return { status, vault: scope.copyHostBuffer(vault), code: scope.copyHostBuffer(code) };
  });
}

/** Vault を読み込んで解錠し、ハンドルを返す。 */
function openAndUnlock(memory: LinearMemory<VaultExports>, bytes: Uint8Array): number {
  const handle = memory.scope((scope) => {
    const input = scope.input(bytes);
    const out = scope.alloc(4);
    const status = memory.call((e) => e.fidelogic_wasm_vault_open, input.ptr, input.len, out.ptr);
    assert.equal(status, SUCCESS);
    return scope.readU32(out);
  });
  memory.scope((scope) => {
    const password = scope.input(PASSWORD);
    const status = memory.call(
      (e) => e.fidelogic_wasm_vault_unlock_password,
      handle,
      password.ptr,
      password.len,
    );
    assert.equal(status, SUCCESS);
  });
  return handle;
}

describe("本番ビルドの Wasm との受け渡し", () => {
  test("C ABI の版が SDK の想定と一致", async () => {
    const { exports } = await load();

    assert.equal(exports.fidelogic_wasm_abi_version(), EXPECTED_ABI_VERSION);
  });

  test("線形メモリの拡張をまたぐ読み書きに成功", async () => {
    const { exports, memory } = await load();
    const canary = crypto.getRandomValues(new Uint8Array(32));
    memory.scope((scope) => {
      const region = scope.input(canary);
      const stale = new Uint8Array(exports.memory.buffer);
      const before = exports.memory.buffer.byteLength;

      scope.alloc(8 * 1024 * 1024);

      assert.ok(exports.memory.buffer.byteLength > before);
      assert.equal(stale.byteLength, 0);
      assert.deepEqual(scope.copy(region), canary);
      assert.deepEqual(scope.copy(scope.input(canary)), canary);
    });
  });

  test("作成、解錠、破棄に成功し、呼び出し中の拡張の後も出力の読み出しに成功", async () => {
    const { exports, memory } = await load();
    const before = exports.memory.buffer.byteLength;

    const created = createVault(memory);

    assert.equal(created.status, SUCCESS);
    // 鍵導出の作業メモリのため、呼び出しの中で拡張が起きる。
    assert.ok(exports.memory.buffer.byteLength > before);
    assert.equal(new TextDecoder().decode(created.vault.subarray(0, 4)), "FVAU");
    assert.equal(created.code.length, 35);
    const handle = openAndUnlock(memory, created.vault);
    assert.equal(
      memory.call((e) => e.fidelogic_wasm_vault_destroy, handle),
      SUCCESS,
    );
  });

  test("スコープの終了の後は、領域が解放され、内容が残らない", async () => {
    const { exports, memory } = await load();
    const canary = crypto.getRandomValues(new Uint8Array(32));
    const region = memory.scope((scope) => {
      const input = scope.input(canary);
      assert.ok(containsBytes(exports, canary));
      return input;
    });
    assert.equal(containsBytes(exports, canary), false);
    // 解放済みの領域の解放は、拒否される。
    assert.equal(
      memory.call((e) => e.fidelogic_wasm_dealloc, region.ptr, region.len),
      INVALID_POINTER,
    );
  });

  test("モジュールが返した出力の領域も解放する", async () => {
    const { memory } = await load();
    let output: Region | undefined;
    memory.scope((scope) => {
      const password = scope.input(PASSWORD);
      const vault = scope.hostBuffer();
      const code = scope.hostBuffer();
      memory.call(
        (e) => e.fidelogic_wasm_vault_create,
        password.ptr,
        password.len,
        vault.outPtr,
        code.outPtr,
      );
      output = { ptr: scope.readU32({ ptr: code.outPtr, len: 4 }), len: 35 };
    });
    assert.ok(output);
    assert.equal(
      memory.call((e) => e.fidelogic_wasm_dealloc, output.ptr, output.len),
      INVALID_POINTER,
    );
  });

  test("本体の例外の後は、領域を解放してインスタンスを使い続けられる", async () => {
    const { memory } = await load();
    const failure = new Error("本体の失敗");
    let region: Region | undefined;
    assert.throws(
      () =>
        memory.scope((scope) => {
          region = scope.input(PASSWORD);
          throw failure;
        }),
      (error) => error === failure,
    );
    assert.ok(region);
    assert.equal(
      memory.call((e) => e.fidelogic_wasm_dealloc, region.ptr, region.len),
      INVALID_POINTER,
    );
    assert.equal(memory.discarded, false);
  });

  test("同時に保持できる数を超える確保は失敗し、解放の後は再び確保できる", async () => {
    const { memory } = await load();
    assert.throws(
      () =>
        memory.scope((scope) => {
          for (let i = 0; i < 33; i += 1) {
            scope.alloc(8);
          }
        }),
      (error) => error instanceof LinearMemoryError && error.code === "allocationFailed",
    );
    memory.scope((scope) => {
      for (let i = 0; i < 32; i += 1) {
        scope.alloc(8);
      }
    });
    assert.equal(memory.discarded, false);
  });

  test("アドレス空間の上限の長さは、確保に失敗する", async () => {
    const { memory } = await load();
    assert.throws(
      () => memory.scope((scope) => scope.alloc(0xffff_ffff)),
      (error) => error instanceof LinearMemoryError && error.code === "allocationFailed",
    );
    assert.equal(memory.discarded, false);
  });
});

describe("本番ビルドの Wasm の乱数", () => {
  test("取得の失敗は状態コード 7 になり、次の呼び出しは成功する", async () => {
    let fail = true;
    const { memory } = await load({
      getRandomValues(array) {
        if (fail) {
          throw new Error("乱数の失敗");
        }
        return crypto.getRandomValues(array);
      },
    });

    const failed = createVault(memory);
    fail = false;
    const succeeded = createVault(memory);

    assert.equal(failed.status, SYSTEM_ERROR);
    assert.equal(failed.vault.length, 0);
    assert.equal(succeeded.status, SUCCESS);
    assert.equal(memory.discarded, false);
  });

  test("インポートが例外を投げた場合は、入力を消去してインスタンスを使えなくする", async () => {
    // `createHostRandom` は例外を投げないため、例外を投げるインポートへ差し替える。
    const failure = new Error("インポートの例外");
    let throwing = false;
    const exports = await instantiateVault((resolveMemory) => {
      const random = createHostRandom(resolveMemory);
      return (ptr, len) => {
        if (throwing) {
          throw failure;
        }
        return random(ptr, len);
      };
    });
    const memory = new LinearMemory(exports);
    const handle = openAndUnlock(memory, createVault(memory).vault);
    // タグ 1 (タイトル)、長さ 3 の入力。
    const fields = new Uint8Array([1, 3, 0x61, 0x62, 0x63]);
    let region: Region | undefined;
    throwing = true;

    assert.throws(
      () =>
        memory.scope((scope) => {
          region = scope.input(fields);
          const id = scope.alloc(16);
          memory.call(
            (e) => e.fidelogic_wasm_vault_upsert_entry,
            handle,
            0,
            0,
            region.ptr,
            region.len,
            1n,
            id.ptr,
          );
        }),
      (error) => error === failure,
    );

    assert.ok(region);
    assert.deepEqual([...viewOf(exports.memory, region.ptr, region.len)], [0, 0, 0, 0, 0]);
    assert.equal(memory.discarded, true);
    assert.throws(
      () => memory.call((e) => e.fidelogic_wasm_vault_lock, handle),
      (error) => error instanceof LinearMemoryError && error.code === "instanceDiscarded",
    );
  });
});
