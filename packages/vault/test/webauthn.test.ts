/**
 * WebAuthn PRF の補助 (`src/webauthn.ts`) のテスト。
 *
 * 実際の `navigator.credentials` は呼ばない。ブラウザが返す形の模擬の値で、指定の組み立てと出力の取り出しを確かめる。
 */
import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";
import { runInNewContext } from "node:vm";
import * as entry from "../src/index.ts";
import {
  probePrfSupport,
  prfCreateOptions,
  prfGetOptions,
  readPrfOutput,
} from "../src/webauthn.ts";

/** 32 バイトの salt。 */
function salt(): Uint8Array {
  return Uint8Array.from({ length: 32 }, (_, index) => index + 1);
}

/** `getClientExtensionResults` が `results` を返す資格情報の模擬。 */
function credential(results: unknown): { getClientExtensionResults(): unknown } {
  return { getClientExtensionResults: () => results };
}

describe("公開する名前", () => {
  test("補助の名前は、コアの入口に含めない", () => {
    const names = ["probePrfSupport", "prfCreateOptions", "prfGetOptions", "readPrfOutput"];

    for (const name of names) {
      assert.equal(name in entry, false, name);
    }
  });
});

describe("probePrfSupport", () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "PublicKeyCredential");

  /** `globalThis.PublicKeyCredential` を差し替える。`undefined` なら削除する。 */
  function install(value: unknown): void {
    if (value === undefined) {
      Reflect.deleteProperty(globalThis, "PublicKeyCredential");
    } else {
      Object.defineProperty(globalThis, "PublicKeyCredential", {
        value,
        configurable: true,
        writable: true,
      });
    }
  }

  afterEach(() => {
    if (original === undefined) {
      Reflect.deleteProperty(globalThis, "PublicKeyCredential");
    } else {
      Object.defineProperty(globalThis, "PublicKeyCredential", original);
    }
  });

  test("PublicKeyCredential が無い場合は unknown", async () => {
    install(undefined);

    assert.equal(await probePrfSupport(), "unknown");
  });

  test("getClientCapabilities が無い場合は unknown", async () => {
    install({});

    assert.equal(await probePrfSupport(), "unknown");
  });

  test("getClientCapabilities が関数でない場合は unknown", async () => {
    install({ getClientCapabilities: true });

    assert.equal(await probePrfSupport(), "unknown");
  });

  for (const [reported, expected] of [
    [{ "extension:prf": true }, "available"],
    [{ "extension:prf": false }, "unavailable"],
    [{}, "unknown"],
    [{ "extension:prf": "yes" }, "unknown"],
    [{ "extension:prf": 1 }, "unknown"],
    [undefined, "unknown"],
    [null, "unknown"],
  ] as const) {
    test(`報告が ${JSON.stringify(reported)} の場合は ${expected}`, async () => {
      install({ getClientCapabilities: () => Promise.resolve(reported) });

      assert.equal(await probePrfSupport(), expected);
    });
  }

  test("取得が拒否された場合と、同期で例外を投げた場合は unknown", async () => {
    install({ getClientCapabilities: () => Promise.reject(new Error("拒否")) });
    assert.equal(await probePrfSupport(), "unknown");

    install({
      getClientCapabilities: () => {
        throw new Error("例外");
      },
    });
    assert.equal(await probePrfSupport(), "unknown");
  });

  test("getClientCapabilities は、PublicKeyCredential を this にして呼ぶ", async () => {
    const provider = {
      marker: "provider",
      getClientCapabilities(this: unknown): Promise<{ "extension:prf": boolean }> {
        return Promise.resolve({ "extension:prf": this === provider });
      },
    };
    install(provider);

    assert.equal(await probePrfSupport(), "available");
  });
});

describe("prfCreateOptions", () => {
  test("eval.first に salt を入れ、userVerification を required にする", () => {
    const value = salt();

    const result = prfCreateOptions({ challenge: new Uint8Array(32) }, value);

    assert.deepEqual(result.extensions, { prf: { eval: { first: value } } });
    assert.deepEqual(result.authenticatorSelection, { userVerification: "required" });
  });

  test("既にある userVerification は required に置き換え、他の項目は保つ", () => {
    const challenge = new Uint8Array([1, 2, 3]);

    const result = prfCreateOptions(
      {
        challenge,
        rp: { name: "app" },
        authenticatorSelection: { userVerification: "preferred", residentKey: "required" },
      },
      salt(),
    );

    assert.equal(result.challenge, challenge);
    assert.deepEqual(result.rp, { name: "app" });
    assert.deepEqual(result.authenticatorSelection, {
      userVerification: "required",
      residentKey: "required",
    });
  });

  test("他の拡張は保ち、既にある prf の指定は置き換える", () => {
    const result = prfCreateOptions(
      {
        extensions: { credProps: true, prf: { evalByCredential: { id: new Uint8Array(1) } } },
      },
      salt(),
    );

    assert.deepEqual(result.extensions, {
      credProps: true,
      prf: { eval: { first: salt() } },
    });
  });

  test("渡した指定は変えず、複製を返す", () => {
    const authenticatorSelection = { userVerification: "discouraged" };
    const extensions = { credProps: true };
    const options = { authenticatorSelection, extensions };

    const result = prfCreateOptions(options, salt());

    assert.notEqual(result, options);
    assert.notEqual(result.authenticatorSelection, authenticatorSelection);
    assert.notEqual(result.extensions, extensions);
    assert.deepEqual(authenticatorSelection, { userVerification: "discouraged" });
    assert.deepEqual(extensions, { credProps: true });
    assert.deepEqual(Object.keys(options), ["authenticatorSelection", "extensions"]);
  });

  test("salt は複製せず、渡した配列をそのまま使う", () => {
    const value = salt();

    const result = prfCreateOptions({}, value);

    assert.equal(
      (result.extensions as { prf: { eval: { first: unknown } } }).prf.eval.first,
      value,
    );
  });

  for (const length of [0, 16, 31, 33, 64]) {
    test(`salt が ${length} バイトの場合は RangeError`, () => {
      assert.throws(() => prfCreateOptions({}, new Uint8Array(length)), RangeError);
    });
  }

  for (const [name, value] of [
    ["文字列", "a".repeat(32)],
    ["ArrayBuffer", new ArrayBuffer(32)],
    ["Uint16Array", new Uint16Array(16)],
    ["undefined", undefined],
    ["null", null],
    ["配列", Array.from({ length: 32 }, () => 0)],
  ] as const) {
    test(`salt が ${name} の場合は TypeError`, () => {
      assert.throws(() => prfCreateOptions({}, value as unknown as Uint8Array), TypeError);
    });
  }

  for (const [name, value] of [
    ["null", null],
    ["undefined", undefined],
    ["文字列", "options"],
    ["数値", 1],
  ] as const) {
    test(`指定が ${name} の場合は TypeError`, () => {
      assert.throws(() => prfCreateOptions(value as unknown as object, salt()), TypeError);
    });
  }

  test("別の realm の Uint8Array も salt として受け付ける", () => {
    const foreign = runInNewContext("Uint8Array.from({ length: 32 }, (_, i) => i)") as Uint8Array;

    const result = prfCreateOptions({}, foreign);

    assert.equal(
      (result.extensions as { prf: { eval: { first: unknown } } }).prf.eval.first,
      foreign,
    );
  });
});

describe("prfGetOptions", () => {
  test("eval.first に salt を入れ、userVerification を required にする", () => {
    const value = salt();

    const result = prfGetOptions({ challenge: new Uint8Array(32) }, value);

    assert.deepEqual(result.extensions, { prf: { eval: { first: value } } });
    assert.equal((result as { userVerification?: unknown }).userVerification, "required");
  });

  test("既にある userVerification は置き換え、allowCredentials などは保つ", () => {
    const allowCredentials = [{ id: new Uint8Array([9]), type: "public-key" }];

    const result = prfGetOptions(
      { allowCredentials, userVerification: "discouraged", rpId: "example.test" },
      salt(),
    );

    assert.equal((result as { userVerification?: unknown }).userVerification, "required");
    assert.equal((result as { allowCredentials?: unknown }).allowCredentials, allowCredentials);
    assert.equal((result as { rpId?: unknown }).rpId, "example.test");
  });

  test("他の拡張は保ち、既にある prf の指定は置き換える", () => {
    const result = prfGetOptions(
      {
        extensions: { appid: "https://example.test", prf: { eval: { first: new Uint8Array(1) } } },
      },
      salt(),
    );

    assert.deepEqual(result.extensions, {
      appid: "https://example.test",
      prf: { eval: { first: salt() } },
    });
  });

  test("渡した指定は変えず、複製を返す", () => {
    const options = { extensions: { appid: "https://example.test" } };

    const result = prfGetOptions(options, salt());

    assert.notEqual(result, options);
    assert.deepEqual(options, { extensions: { appid: "https://example.test" } });
  });

  for (const length of [0, 31, 33]) {
    test(`salt が ${length} バイトの場合は RangeError`, () => {
      assert.throws(() => prfGetOptions({}, new Uint8Array(length)), RangeError);
    });
  }

  test("salt が Uint8Array でない場合と、指定がオブジェクトでない場合は TypeError", () => {
    assert.throws(() => prfGetOptions({}, new ArrayBuffer(32) as unknown as Uint8Array), TypeError);
    assert.throws(() => prfGetOptions(null as unknown as object, salt()), TypeError);
  });
});

describe("readPrfOutput", () => {
  /** 0 から始まる、`length` バイトの出力の領域。 */
  function output(length = 32): ArrayBuffer {
    const buffer = new ArrayBuffer(length);
    new Uint8Array(buffer).set(Uint8Array.from({ length }, (_, index) => index + 1));
    return buffer;
  }

  test("ArrayBuffer の出力を、同じ領域を指す Uint8Array で返す", () => {
    const buffer = output();

    const result = readPrfOutput(credential({ prf: { results: { first: buffer } } }));

    assert.ok(result instanceof Uint8Array);
    assert.equal(result.buffer, buffer);
    assert.equal(result.byteLength, 32);
    assert.deepEqual([...result.subarray(0, 3)], [1, 2, 3]);
  });

  test("返した配列をゼロで上書きすると、ブラウザが返した領域も消える", () => {
    const buffer = output();

    readPrfOutput(credential({ prf: { enabled: true, results: { first: buffer } } }))?.fill(0);

    assert.ok(new Uint8Array(buffer).every((byte) => byte === 0));
  });

  test("ArrayBufferView の出力は、範囲を保って同じ領域を指す", () => {
    const buffer = output(48);
    const view = new Uint8Array(buffer, 8, 32);

    const result = readPrfOutput(credential({ prf: { results: { first: view } } }));

    assert.equal(result?.buffer, buffer);
    assert.equal(result?.byteOffset, 8);
    assert.equal(result?.byteLength, 32);
    assert.equal(result?.[0], 9);
  });

  test("DataView の出力も受け付ける", () => {
    const buffer = output(32);

    const result = readPrfOutput(
      credential({ prf: { results: { first: new DataView(buffer, 4, 16) } } }),
    );

    assert.equal(result?.byteLength, 16);
    assert.equal(result?.[0], 5);
  });

  test("別の realm の ArrayBuffer も受け付ける", () => {
    const foreign = runInNewContext("new ArrayBuffer(32)") as ArrayBuffer;
    assert.equal(foreign instanceof ArrayBuffer, false);

    const result = readPrfOutput(credential({ prf: { results: { first: foreign } } }));

    assert.equal(result?.byteLength, 32);
    assert.equal(result?.buffer, foreign);
  });

  test("長さは検査しない。32 バイト未満でもそのまま返す", () => {
    assert.equal(
      readPrfOutput(credential({ prf: { results: { first: new ArrayBuffer(5) } } }))?.byteLength,
      5,
    );
    assert.equal(
      readPrfOutput(credential({ prf: { results: { first: new ArrayBuffer(0) } } }))?.byteLength,
      0,
    );
  });

  for (const [name, results] of [
    ["拡張の結果が無い", undefined],
    ["拡張の結果が null", null],
    ["空の結果", {}],
    ["prf が null", { prf: null }],
    ["prf だけ (有効化のみ)", { prf: { enabled: true } }],
    ["results が null", { prf: { enabled: true, results: null } }],
    ["results が空", { prf: { results: {} } }],
    ["first が undefined", { prf: { results: { first: undefined } } }],
    ["first が null", { prf: { results: { first: null } } }],
  ] as const) {
    test(`出力が無い場合 (${name}) は undefined`, () => {
      assert.equal(readPrfOutput(credential(results)), undefined);
    });
  }

  for (const [name, first] of [
    ["文字列", "a".repeat(32)],
    ["数値", 32],
    ["空のオブジェクト", {}],
    ["配列", Array.from({ length: 32 }, () => 0)],
    ["SharedArrayBuffer", new SharedArrayBuffer(32)],
    ["ArrayBuffer を名乗るオブジェクト", { [Symbol.toStringTag]: "ArrayBuffer", length: 32 }],
    ["ArrayBuffer を名乗る配列風のオブジェクト", { [Symbol.toStringTag]: "ArrayBuffer" }],
  ] as const) {
    test(`出力が ${name} の場合は TypeError`, () => {
      assert.throws(() => readPrfOutput(credential({ prf: { results: { first } } })), {
        name: "TypeError",
        message: "PRF の出力の型が不正です。",
      });
    });
  }

  test("資格情報の形が不正な場合は TypeError", () => {
    for (const value of [null, undefined, "credential", {}, { getClientExtensionResults: 1 }]) {
      assert.throws(() => readPrfOutput(value as never), TypeError);
    }
  });

  test("getClientExtensionResults は、資格情報を this にして 1 回だけ呼ぶ", () => {
    const calls: unknown[] = [];
    const source = {
      getClientExtensionResults(this: unknown): unknown {
        calls.push(this);
        return { prf: { results: { first: new ArrayBuffer(32) } } };
      },
    };

    readPrfOutput(source);

    assert.deepEqual(calls, [source]);
  });

  test("出力を保持しない。2 回の呼び出しは、それぞれの領域を指す", () => {
    const first = output();
    const second = output();

    const a = readPrfOutput(credential({ prf: { results: { first } } }));
    const b = readPrfOutput(credential({ prf: { results: { first: second } } }));

    assert.equal(a?.buffer, first);
    assert.equal(b?.buffer, second);
  });
});
