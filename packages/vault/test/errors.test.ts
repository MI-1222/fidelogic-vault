/** 状態コードからエラー型への変換 (`errors.ts`) と、引数の実行時の検査 (`arguments.ts`) のテスト。 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { runInNewContext } from "node:vm";
import { assertBytes, assertFunction, assertObject } from "../src/arguments.ts";
import { VaultError, type VaultErrorCode, vaultErrorOf } from "../src/errors.ts";

const MESSAGES: Record<VaultErrorCode, string> = {
  invalidParameter: "入力の誤りが原因で失敗しました。",
  executionFailed: "Vault の処理に失敗しました。",
  authenticationFailed: "Vault の解錠に失敗しました。",
  invalidState: "セッションの状態に合わない操作のため、失敗しました。",
  rollbackDetected: "Vault の世代の不一致を検知したため、保存に失敗しました。",
  systemError: "実行環境の失敗が原因で失敗しました。",
  unsupportedVersion: "非対応のフォーマットバージョンのため、読み込みに失敗しました。",
  internalError: "SDK の内部の不整合が原因で失敗しました。",
};

describe("VaultError", () => {
  for (const [code, message] of Object.entries(MESSAGES) as Array<[VaultErrorCode, string]>) {
    test(`${code} は固定のメッセージを持つ`, () => {
      const error = new VaultError(code);

      assert.ok(error instanceof Error);
      assert.equal(error.name, "VaultError");
      assert.equal(error.code, code);
      assert.equal(error.message, message);
      assert.equal(error.cause, undefined);
    });
  }
});

describe("状態コードの変換", () => {
  for (const [status, code] of [
    [2, "invalidParameter"],
    [3, "executionFailed"],
    [4, "authenticationFailed"],
    [5, "invalidState"],
    [6, "rollbackDetected"],
    [7, "systemError"],
    [8, "unsupportedVersion"],
    // ポインタの検証の失敗は、SDK が正しく呼べば起きない。
    [1, "internalError"],
    // 成功を失敗として変換するのは、呼び出し側の誤りである。
    [0, "internalError"],
    [9, "internalError"],
    [255, "internalError"],
    [-1, "internalError"],
    [2.5, "internalError"],
    [Number.NaN, "internalError"],
    [2 ** 32 + 2, "internalError"],
  ] as const) {
    test(`状態コード ${status} は ${code} になる`, () => {
      const error = vaultErrorOf(status);

      assert.ok(error instanceof VaultError);
      assert.equal(error.code, code);
      assert.equal(error.message, MESSAGES[code]);
    });
  }

  test("同じ状態コードの変換は、別のインスタンスを返す", () => {
    assert.notEqual(vaultErrorOf(4), vaultErrorOf(4));
  });
});

describe("引数の実行時の検査", () => {
  for (const [label, value] of [
    ["空のオブジェクト", {}],
    ["配列", []],
    ["プロトタイプの無いオブジェクト", Object.create(null)],
    ["バイト列", new Uint8Array(1)],
  ] as const) {
    test(`${label}はオブジェクトとして受け付ける`, () => {
      assert.doesNotThrow(() => assertObject(value));
    });
  }

  for (const [label, value] of [
    ["null", null],
    ["undefined", undefined],
    ["0", 0],
    ["空文字列", ""],
    ["文字列", "x"],
    ["真偽値", true],
    ["シンボル", Symbol("x")],
    ["BigInt", 1n],
    ["関数", () => {}],
  ] as const) {
    test(`${label}はオブジェクトでないため TypeError になる`, () => {
      assert.throws(() => assertObject(value), {
        name: "TypeError",
        message: "指定がオブジェクトではありません。",
      });
    });
  }

  for (const [label, value] of [
    ["Uint8Array", new Uint8Array(2)],
    ["部分ビュー", new Uint8Array(4).subarray(1, 2)],
    ["Buffer", Buffer.from("ab")],
    ["別の realm の Uint8Array", runInNewContext("new Uint8Array(2)")],
  ] as const) {
    test(`${label}はバイト列として受け付ける`, () => {
      assert.doesNotThrow(() => assertBytes(value));
    });
  }

  for (const [label, value] of [
    ["ArrayBuffer", new ArrayBuffer(1)],
    ["Uint8ClampedArray", new Uint8ClampedArray(1)],
    ["Int8Array", new Int8Array(1)],
    ["DataView", new DataView(new ArrayBuffer(1))],
    ["数値の配列", [1, 2]],
    ["名前を偽ったオブジェクト", { [Symbol.toStringTag]: "Uint8Array", length: 1 }],
    ["Uint8Array を継承したオブジェクト", Object.create(Uint8Array.prototype)],
    ["null", null],
    ["文字列", "ab"],
  ] as const) {
    test(`${label}はバイト列でないため TypeError になる`, () => {
      assert.throws(() => assertBytes(value), {
        name: "TypeError",
        message: "バイト列の指定が Uint8Array ではありません。",
      });
    });
  }

  for (const [label, value] of [
    ["アロー関数", () => {}],
    ["非同期関数", async () => {}],
    ["組み込みの関数", Math.max],
  ] as const) {
    test(`${label}は関数として受け付ける`, () => {
      assert.doesNotThrow(() => assertFunction(value));
    });
  }

  for (const [label, value] of [
    ["オブジェクト", {}],
    ["null", null],
    ["undefined", undefined],
    ["文字列", "fn"],
  ] as const) {
    test(`${label}は関数でないため TypeError になる`, () => {
      assert.throws(() => assertFunction(value), {
        name: "TypeError",
        message: "コールバックの指定が関数ではありません。",
      });
    });
  }
});
