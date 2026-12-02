/**
 * 実ブラウザで、WebAuthn PRF (Slot 1) の API を確かめる。
 *
 * WebAuthn は使わない。PRF の出力は、固定のフィクスチャの値か、ページが作った乱数で与える。
 * 実際の `navigator.credentials` を通した確認は、別のテストで行う。
 * 厳しい CSP の下で、実際の Worker と本番の Wasm を使う。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { describeEachEngine, expectedEntry, prfFixture } from "./support/engines.ts";

const MASTER_PASSWORD = "password for the prf test";
const authenticationFailed = { name: "VaultError", code: "authenticationFailed" };
const invalidState = { name: "VaultError", code: "invalidState" };

describeEachEngine("WebAuthn PRF の API", (open) => {
  test("Slot 1 を持つフィクスチャを、salt の取得と PRF の出力で解錠して読める", async (context) => {
    const page = await open(context, "strict");
    const fixture = prfFixture();

    const result = await page.call("prfFixture", page.integrity, fixture.prfSecretHex);

    assert.equal(result.saltLength, 32);
    // 31 バイトと誤った 32 バイトは、認証の失敗に統一し、渡した配列を消去する。
    assert.deepEqual(result.attempts, [
      { label: "31 バイト", failure: authenticationFailed, wiped: true },
      { label: "誤った 32 バイト", failure: authenticationFailed, wiped: true },
    ]);
    assert.equal(result.unlock, null);
    assert.equal(result.correctWiped, true);
    assert.deepEqual(result.entries, fixture.entries.map(expectedEntry));
    // 解錠した後は、salt を取り出せない。
    assert.deepEqual(result.saltAfterUnlock, invalidState);
    // 3 回の解錠のどれも、送信した長さ (31、32、32) の領域が、送信側で切り離される。
    assert.deepEqual(result.transfers, [
      { op: "unlockPrf", sentByteLengths: [31], byteLengths: [0] },
      { op: "unlockPrf", sentByteLengths: [32], byteLengths: [0] },
      { op: "unlockPrf", sentByteLengths: [32], byteLengths: [0] },
    ]);
    await page.assertWorkersClosed(1);
    assert.deepEqual(await page.call("violations"), []);
    assert.deepEqual(page.pageErrors, []);
  });

  test("追加から、保存、読み込み直し、PRF での解錠までに成功し、パスワードでも解錠できる", async (context) => {
    const page = await open(context, "strict");

    const result = await page.call("prfRoundTrip", page.integrity, MASTER_PASSWORD);

    // 再認証の前の追加は拒否し、渡した出力を消去する。
    assert.deepEqual(result.addBeforeReauth, invalidState);
    assert.equal(result.earlyWiped, true);
    assert.equal(result.add, null);
    assert.equal(result.registeredWiped, true);
    assert.equal(result.saltMatches, true);
    assert.deepEqual(result.wrong, authenticationFailed);
    assert.equal(result.otherWiped, true);
    assert.equal(result.unlock, null);
    assert.deepEqual(result.entries, [
      { id: result.entries?.[0]?.id, title: "kept entry", updatedAt: "1", password: "kept secret" },
    ]);
    assert.equal(result.passwordUnlock, null);
    // 追加は、出力と salt の 2 つの領域を転送する。どれも送信側で切り離される。
    assert.deepEqual(result.transfers, [
      { op: "addPrfSlot", sentByteLengths: [32, 32], byteLengths: [0, 0] },
      { op: "addPrfSlot", sentByteLengths: [32, 32], byteLengths: [0, 0] },
      { op: "unlockPrf", sentByteLengths: [32], byteLengths: [0] },
      { op: "unlockPrf", sentByteLengths: [32], byteLengths: [0] },
    ]);
    // 作成、最初のセッション、読み込み直し、パスワードでの解錠で、Worker を 1 つずつ使う。
    await page.assertWorkersClosed(4);
    assert.deepEqual(await page.call("violations"), []);
    assert.deepEqual(page.pageErrors, []);
  });
});
