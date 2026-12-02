/**
 * 実ブラウザで、無操作の期限、再認証、パスワードの変更、ページの出来事による施錠を確かめる。
 *
 * ページの時計は Playwright の `clock` で進める。時計は `install` の後も実時間で進むため、
 * 期限の判定は、進めた量に対して十分な余裕のある値で行う。境界の値は、無操作の上限を Wasm の C ABI のテスト (`session_timing.rs`)、
 * 再認証の有効期間を Node.js のテスト (`client-integration.test.ts`) が確かめる。
 * バックグラウンドのタブのタイマーの抑制は、ここでは再現しない。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestPage } from "./support/engines.ts";
import { describeEachEngine } from "./support/engines.ts";

const MASTER_PASSWORD = "password for the timing test";
/** 期限の判定を待つ上限 (ミリ秒)。 */
const WAIT_LIMIT_MS = 15_000;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const closed = { name: "SessionWorkerError", code: "closed" };

/** 自動施錠の通知が `expected` の順で届くまで待つ。届かなければ、失敗する。 */
async function waitForLocked(page: TestPage, expected: string[]): Promise<void> {
  const deadline = Date.now() + WAIT_LIMIT_MS;
  let locked = await page.call("guardLocked");
  while (locked.length < expected.length && Date.now() < deadline) {
    await sleep(50);
    locked = await page.call("guardLocked");
  }
  assert.deepEqual(locked, expected);
}

describeEachEngine("無操作の期限と再認証", (open) => {
  test("期限が経過すると施錠し、Worker を停止して、以後の操作を closed にする", async (context) => {
    const page = await open(context, "strict");
    await page.clock.install();
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, { idleLimitMs: 120_000 });
    assert.equal(await page.call("guardTry", "list"), null);
    assert.deepEqual(await page.call("guardLocked"), []);

    // 期限の手前までの経過では、施錠しない。操作で無操作の経過は 0 に戻る。
    // 通知の送信中に重なった分は、次の通知にまとまる。2 回分でも期限を超えない値にする。
    await page.clock.fastForward(40_000);
    assert.equal(await page.call("guardTry", "list"), null);
    await page.clock.fastForward(40_000);
    assert.equal(await page.call("guardTry", "list"), null);
    assert.deepEqual(await page.call("guardLocked"), []);

    await page.clock.fastForward(200_000);

    await waitForLocked(page, ["expired"]);
    assert.deepEqual(await page.call("guardTry", "list"), closed);
    await page.assertWorkersClosed(2);
    assert.deepEqual(page.pageErrors, []);
  });

  test("壁時計だけが進んだ場合 (スリープを模す) も、その経過で施錠する", async (context) => {
    const page = await open(context, "strict");
    await page.clock.install();
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, { idleLimitMs: 60_000 });
    assert.equal(await page.call("guardTry", "list"), null);

    // 単調時計とタイマーは進めずに、壁時計だけを 10 分進める。
    await page.clock.setSystemTime(new Date(Date.now() + 600_000));

    await waitForLocked(page, ["expired"]);
    assert.deepEqual(await page.call("guardTry", "list"), closed);
    await page.assertWorkersClosed(2);
  });

  test("壁時計だけが進んで再認証の有効期間が過ぎた場合も、変更は拒否し、セッションは施錠しない", async (context) => {
    const page = await open(context, "strict");
    await page.clock.install();
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, {
      idleLimitMs: 600_000,
      reauthWindowMs: 20_000,
    });
    assert.equal(await page.call("guardTry", "reauth"), null);

    // 単調時計は進めずに、壁時計だけを有効期間より先へ進める。SDK が経過を通知するまでは、変更が通る。
    await page.clock.setSystemTime(new Date(Date.now() + 60_000));
    const deadline = Date.now() + WAIT_LIMIT_MS;
    let failure = await page.call("guardTry", "change");
    while (failure === null && Date.now() < deadline) {
      await sleep(100);
      failure = await page.call("guardTry", "change");
    }

    assert.deepEqual(failure, { name: "VaultError", code: "invalidState" });
    assert.equal(await page.call("guardTry", "list"), null);
    assert.deepEqual(await page.call("guardLocked"), []);
  });

  test("再認証の前と有効期間の後の変更は拒否し、再認証の後の変更は保存して開き直せる", async (context) => {
    const page = await open(context, "strict");
    await page.clock.install();
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, {
      idleLimitMs: 600_000,
      reauthWindowMs: 20_000,
    });

    assert.deepEqual(await page.call("guardTry", "change"), {
      name: "VaultError",
      code: "invalidState",
    });
    assert.equal(await page.call("guardTry", "reauth"), null);
    await page.clock.fastForward(60_000);
    assert.deepEqual(await page.call("guardTry", "change"), {
      name: "VaultError",
      code: "invalidState",
    });
    // 有効期間の外の拒否では、セッションは施錠されない。
    assert.equal(await page.call("guardTry", "list"), null);

    assert.equal(await page.call("guardTry", "reauth"), null);
    assert.equal(await page.call("guardTry", "change"), null);
    const reopened = await page.call("guardSealAndReopen");

    // 変更の前に保存したエントリを、新しいパスワードで復号できる (DEK は変わらない)。
    assert.deepEqual(reopened, {
      newFailure: null,
      entries: ["kept entry:kept secret"],
      oldFailure: { name: "VaultError", code: "authenticationFailed" },
    });
    assert.deepEqual(await page.call("guardLocked"), []);
    await page.assertWorkersClosed(4);
  });

  test("再認証の連続失敗が上限に達すると施錠し、Worker を停止する", async (context) => {
    const page = await open(context, "strict");
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, { maxReauthFailures: 2 });
    const failure = { name: "VaultError", code: "authenticationFailed" };

    assert.deepEqual(await page.call("guardTry", "reauthWrong"), failure);
    assert.equal(await page.call("guardTry", "list"), null);
    assert.deepEqual(await page.call("guardTry", "reauthWrong"), failure);

    await waitForLocked(page, ["expired"]);
    assert.deepEqual(await page.call("guardTry", "list"), closed);
    await page.assertWorkersClosed(2);
  });
});

describeEachEngine("ページの出来事による施錠", (open) => {
  test("lockOnHidden が真なら、タブが隠れたときに施錠する", async (context) => {
    const page = await open(context, "strict");
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, { lockOnHidden: true });

    await page.call("guardPageEvent", "hidden");

    await waitForLocked(page, ["hidden"]);
    assert.deepEqual(await page.call("guardTry", "list"), closed);
    await page.assertWorkersClosed(2);
  });

  test("既定では、隠れても施錠せず、ページを離れるときに施錠する", async (context) => {
    const page = await open(context, "strict");
    await page.call("guardStart", page.integrity, MASTER_PASSWORD, {});

    await page.call("guardPageEvent", "hidden");
    await sleep(500);
    assert.equal(await page.call("guardTry", "list"), null);
    assert.deepEqual(await page.call("guardLocked"), []);

    await page.call("guardPageEvent", "pagehide");

    await waitForLocked(page, ["pagehide"]);
    assert.deepEqual(await page.call("guardTry", "list"), closed);
    await page.assertWorkersClosed(2);
  });
});
