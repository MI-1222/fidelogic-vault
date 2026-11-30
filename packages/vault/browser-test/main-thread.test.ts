/**
 * 解錠の前後と実行中のメインスレッドに、50 ミリ秒を超える占有が無いことを確かめる。
 *
 * 判定は 2 つである。すべてのエンジンで、連続するタイマーの実行の間隔が 50 ミリ秒以下であること。
 * `longtask` に対応する Chromium では、あわせて `longtask` の記録が 0 件であること。
 * ページで動くのはテストと SDK だけのため、検出した占有はすべて失敗にする。実行環境の負荷でも失敗しうる。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { describeEachEngine, nativeFixture } from "./support/engines.ts";

/** 占有とみなす長さの境界 (ミリ秒)。 */
const LONG_TASK_MS = 50;
/** 対照でメインスレッドを占有する時間 (ミリ秒)。 */
const BLOCK_MS = 80;

describeEachEngine("解錠中のメインスレッド", (open, engine) => {
  const supportsLongTask = engine === "chromium";

  test(`${BLOCK_MS} ミリ秒の占有の検出に成功`, async (context) => {
    const page = await open(context, "strict");
    const result = await page.call("monitoredBlock", BLOCK_MS);
    assert.ok(result.maxGapMs > LONG_TASK_MS, `間隔の最大値は ${result.maxGapMs} ミリ秒。`);
    assert.match(result.maxGapPhase, /占有/);
    assert.equal(result.longTasks !== null, supportsLongTask);
    if (result.longTasks !== null) {
      assert.ok(result.longTasks.some((duration) => duration >= BLOCK_MS));
    }
  });

  test("解錠と取得の間に、50 ミリ秒を超える占有が無いことを確認", async (context) => {
    const page = await open(context, "strict");
    const result = await page.call(
      "monitoredSession",
      page.integrity,
      nativeFixture().masterPassword,
    );
    context.diagnostic(
      `解錠 ${result.unlockMs.toFixed(1)} ミリ秒、間隔の最大値 ${result.maxGapMs.toFixed(1)} ミリ秒 ` +
        `(区間: ${result.maxGapPhase})、解錠中のタイマー ${result.ticksDuringUnlock} 回。`,
    );
    assert.equal(result.entryCount, 3);
    // 解錠が境界より短いと、メインスレッドで実行する誤りがあっても検出できない。
    assert.ok(result.unlockMs > LONG_TASK_MS, `解錠は ${result.unlockMs} ミリ秒。`);
    // 解錠の間も、メインスレッドのタイマーが実行されている。
    assert.ok(result.ticksDuringUnlock >= 3, `解錠中のタイマーは ${result.ticksDuringUnlock} 回。`);
    assert.ok(
      result.maxGapMs <= LONG_TASK_MS,
      `間隔の最大値は ${result.maxGapMs} ミリ秒 (区間: ${result.maxGapPhase})。`,
    );
    assert.deepEqual(result.longTasks, supportsLongTask ? [] : null);
    await page.assertWorkersClosed(1);
  });
});
