/**
 * CSP の指定を変えた場合の実ブラウザの挙動を確かめる。
 *
 * 厳しい CSP のテストが、ページと Worker に CSP が適用されない状態で成功していないことの対照である。
 * エンジンによって結果が異なる条件は、結果をそのまま固定し、版を上げたときの変化に気づけるようにする。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { describeEachEngine } from "./support/engines.ts";

const START_FAILED = { name: "SessionWorkerError", code: "startFailed" };
/** 起動の失敗が、上限の経過ではなく通知で分かることを確かめるための上限 (ミリ秒)。 */
const START_TIMEOUT_MS = 60_000;

describeEachEngine("CSP の指定ごとの挙動", (open, engine) => {
  test("厳しい CSP のページで、違反の記録に成功", async (context) => {
    const page = await open(context, "strict");
    const violations = await page.call("provokeViolation");
    assert.equal(violations.length, 1);
    assert.match(violations[0] ?? "", /^img-src .*\/strict\/blocked\.png$/);
  });

  test("ページの CSP に 'wasm-unsafe-eval' が無い場合は、読み込みが invalidModule で失敗", async (context) => {
    const page = await open(context, "document-without-wasm-eval");
    const result = await page.call("load", page.integrity);
    assert.deepEqual(result.failure, { name: "VaultLoadError", code: "invalidModule" });
    await page.assertWorkersClosed(0);
  });

  for (const [scenario, label, compileWasm] of [
    ["probe-worker-strict", "厳しい CSP", true],
    ["probe-worker-without-wasm-eval", "'wasm-unsafe-eval' の無い CSP", false],
  ] as const) {
    const result = compileWasm ? "許可" : "拒否";
    test(`${label} の Worker では、eval が拒否され、Wasm のコンパイルが${result}されることを確認`, async (context) => {
      const page = await open(context, scenario);
      assert.deepEqual(await page.call("probeWorkerCsp"), { eval: false, compileWasm });
    });
  }

  // Chromium は、コンパイル済みのモジュールのインスタンス化を、Worker の CSP で制限しない。
  const expected = engine === "chromium" ? null : START_FAILED;
  const outcome = expected === null ? "成功" : " startFailed で失敗";
  test(`Worker の CSP にだけ 'wasm-unsafe-eval' が無い場合の作成は${outcome}`, async (context) => {
    const page = await open(context, "worker-without-wasm-eval");
    const result = await page.call("createVault", page.integrity, {
      startTimeoutMs: START_TIMEOUT_MS,
    });
    assert.deepEqual(result.failure, expected);
    assert.ok(result.elapsedMs < START_TIMEOUT_MS / 2);
    await page.assertWorkersClosed(1);
  });

  test("Trusted Types を強制する場合は、既定の Worker の生成が startFailed で失敗", async (context) => {
    const page = await open(context, "trusted-types");
    const result = await page.call("createVault", page.integrity, {
      startTimeoutMs: START_TIMEOUT_MS,
    });
    assert.deepEqual(result.failure, START_FAILED);
    assert.ok(result.elapsedMs < START_TIMEOUT_MS / 2);
    await page.assertWorkersClosed(0);
  });
});
