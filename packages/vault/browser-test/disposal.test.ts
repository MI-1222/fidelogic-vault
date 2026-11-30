/**
 * 実ブラウザで失敗が起きた場合に、Worker が破棄されることを確かめる。
 *
 * 失敗は、Worker の故障、応答の上限時間の経過、読み込みと作成の拒否である。
 * 故障は、実際の入口より先に読み込むテスト用のスクリプトで起こす (`page/fault.ts`)。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { describeEachEngine, nativeFixture, type TestPage } from "./support/engines.ts";

const CRASHED = { name: "SessionWorkerError", code: "crashed" };
const START_FAILED = { name: "SessionWorkerError", code: "startFailed" };
const LOCK_NOT_CONFIRMED = { name: "SessionWorkerError", code: "lockNotConfirmed" };
/** 非同期の故障は、状態コード (認証の失敗) を返した後に起きる。 */
const AUTHENTICATION_FAILED = { name: "VaultError", code: "authenticationFailed" };
/** 経過させる上限の時間 (ミリ秒)。 */
const SHORT_TIMEOUT_MS = 1_000;
/** タイマーの丸めを見込んだ、上限の経過とみなす所要時間の下限 (ミリ秒)。 */
const MIN_ELAPSED_MS = SHORT_TIMEOUT_MS - 100;

/** 応答しない故障の Worker が、実行を止めていることを確かめる。 */
async function assertStoppedRunning(page: TestPage): Promise<void> {
  // 停止の前に送られた通知が届き終えた後は、通知が増えない。
  await new Promise((resolve) => setTimeout(resolve, 500));
  const stopped = await page.call("liveness");
  assert.ok(stopped > 0, "故障の Worker の実行の確認に失敗。");
  await new Promise((resolve) => setTimeout(resolve, 500));
  assert.equal(await page.call("liveness"), stopped);
}

describeEachEngine("失敗した Worker の破棄", (open) => {
  for (const [scenario, label, unlock] of [
    ["fault-trap", "エクスポートのトラップ", CRASHED],
    ["fault-async-throw", "非同期の例外", AUTHENTICATION_FAILED],
    ["fault-async-reject", "処理されない拒否", AUTHENTICATION_FAILED],
  ] as const) {
    test(`${label}の後は Worker を破棄し、新しいセッションの解錠に成功`, async (context) => {
      const page = await open(context, scenario);
      const result = await page.call("faultUnlock", page.integrity);
      assert.deepEqual(result, { unlock, next: CRASHED, lock: LOCK_NOT_CONFIRMED });
      // 新しいセッションを開く前に、故障した Worker は終了している。
      await page.assertWorkersClosed(1);

      const count = await page.call("reopenAfterFault", nativeFixture().recoveryCode);
      assert.equal(count, 3);
      await page.assertWorkersClosed(2);
      // 非同期の失敗が、ページの捕捉されない例外にならないことも確かめる。
      // 伝播は Worker とメインスレッドの両方で止めていて、片方の欠落は単体のテストが確かめる。
      assert.deepEqual(page.pageErrors, []);
    });
  }

  test("作成のトラップは crashed で失敗し、作成の Worker を破棄", async (context) => {
    const page = await open(context, "fault-trap");
    const result = await page.call("createVault", page.integrity);
    assert.deepEqual(result.failure, CRASHED);
    await page.assertWorkersClosed(1);
  });

  test("応答しない Worker は、施錠の上限の経過で実行を止めて破棄", async (context) => {
    const page = await open(context, "fault-hang");
    const result = await page.call("lockWhileHung", page.integrity, SHORT_TIMEOUT_MS);
    assert.deepEqual(result, {
      runningBeforeLock: true,
      lock: LOCK_NOT_CONFIRMED,
      unlock: { name: "SessionWorkerError", code: "closed" },
    });
    await page.assertWorkersClosed(1);
    await assertStoppedRunning(page);
  });

  test("作成の応答が無い場合は、上限の経過の timedOut で失敗し、Worker の実行を止めて破棄", async (context) => {
    const page = await open(context, "fault-hang");
    const result = await page.call("createVault", page.integrity, {
      createTimeoutMs: SHORT_TIMEOUT_MS,
    });
    assert.deepEqual(result.failure, { name: "SessionWorkerError", code: "timedOut" });
    assert.ok(result.elapsedMs >= MIN_ELAPSED_MS, `所要時間は ${result.elapsedMs} ミリ秒。`);
    await page.assertWorkersClosed(1);
    await assertStoppedRunning(page);
  });

  test("初期化の応答が無い場合は、上限の経過の startFailed で失敗し、Worker を破棄", async (context) => {
    const page = await open(context, "silent-worker");
    const result = await page.call("createVault", page.integrity, {
      startTimeoutMs: SHORT_TIMEOUT_MS,
    });
    assert.deepEqual(result.failure, START_FAILED);
    assert.ok(result.elapsedMs >= MIN_ELAPSED_MS, `所要時間は ${result.elapsedMs} ミリ秒。`);
    await page.assertWorkersClosed(1);
  });

  test("読み込めない Worker は、上限の経過を待たずに startFailed で失敗", async (context) => {
    const page = await open(context, "missing-worker");
    const result = await page.call("createVault", page.integrity, { startTimeoutMs: 60_000 });
    assert.deepEqual(result.failure, START_FAILED);
    assert.ok(result.elapsedMs < 30_000);
  });

  test("Vault の読み込みの拒否は executionFailed で失敗し、Worker を破棄", async (context) => {
    const page = await open(context, "strict");
    const failure = await page.call("openInvalidVault", page.integrity);
    assert.deepEqual(failure, { name: "VaultError", code: "executionFailed" });
    await page.assertWorkersClosed(1);
  });

  test("Vault の作成の拒否は invalidParameter で失敗し、作成の Worker を破棄", async (context) => {
    const page = await open(context, "strict");
    const result = await page.call("createVault", page.integrity, { password: "" });
    assert.deepEqual(result.failure, { name: "VaultError", code: "invalidParameter" });
    await page.assertWorkersClosed(1);
  });
});
