/**
 * 厳しい CSP の下の実ブラウザで、読み込みから施錠までの公開の API を確かめる。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import type { ObservedEntry } from "./page/harness.ts";
import { describeEachEngine, nativeFixture } from "./support/engines.ts";

const WORKER_PATH = "/strict/sdk/worker.js";

/** CLI の export の 1 件を、ページが観測する形にする。 */
function expectedEntry(entry: Record<string, unknown>): ObservedEntry {
  const expected: Record<string, string> = { id: entry["id"] as string };
  for (const name of ["title", "username", "url", "password", "totp", "notes"]) {
    const value = entry[name];
    if (value !== undefined) {
      expected[name] = value as string;
    }
  }
  if (entry["updated_at"] !== undefined) {
    expected["updatedAt"] = String(entry["updated_at"]);
  }
  return expected as unknown as ObservedEntry;
}

describeEachEngine("厳しい CSP の下の読み込みと操作", (open) => {
  test("SRI を指定した読み込みは、compileStreaming の経路で成功", async (context) => {
    const page = await open(context, "strict");
    const result = await page.call("load", page.integrity);
    assert.deepEqual(result, { failure: null, calls: { compileStreaming: 1, compile: 0 } });
    assert.deepEqual(await page.call("violations"), []);
    // 読み込みは Worker を起動しない。
    await page.assertWorkersClosed(0);
  });

  test("application/wasm でない応答の読み込みは、compile の経路で成功", async (context) => {
    const page = await open(context, "wasm-octet-stream");
    const result = await page.call("load", page.integrity);
    assert.deepEqual(result, { failure: null, calls: { compileStreaming: 0, compile: 1 } });
    assert.deepEqual(await page.call("violations"), []);
  });

  test("ハッシュが一致しない読み込みは、コンパイルの前に fetchFailed で失敗", async (context) => {
    const page = await open(context, "strict");
    const digest = Buffer.alloc(48).toString("base64");
    const result = await page.call("load", `sha384-${digest}`);
    assert.deepEqual(result, {
      failure: { name: "VaultLoadError", code: "fetchFailed" },
      calls: { compileStreaming: 0, compile: 0 },
    });
    await page.assertWorkersClosed(0);
  });

  test("作成から、解錠、追加、更新、削除、保存、施錠、読み込み直しまでに成功", async (context) => {
    const page = await open(context, "strict");
    const result = await page.call("flow", page.integrity, "correct horse battery staple");

    assert.equal(result.recoveryCodeLength, 35);
    assert.deepEqual(result.listWhileLocked, { name: "VaultError", code: "invalidState" });
    assert.deepEqual(result.wrongPassword, { name: "VaultError", code: "authenticationFailed" });
    assert.match(result.kept, /^[0-9a-f]{32}$/);
    assert.equal(result.updated, result.kept);
    const entries = [
      {
        id: result.kept,
        title: "改名",
        username: "alice@example.com",
        url: "https://mail.example.com/",
        updatedAt: "300",
        password: "pässwörd-例え",
        totp: "otpauth://totp/example?secret=JBSWY3DPEHPK3PXP",
        notes: "1 行目\n2 行目",
      },
    ];
    assert.deepEqual(result.entries, entries);
    assert.equal(result.createdEpoch, "1");
    assert.equal(result.sealedEpoch, "2");
    assert.deepEqual(result.staleSeal, { name: "VaultError", code: "rollbackDetected" });
    assert.deepEqual(result.listAfterLock, { name: "SessionWorkerError", code: "closed" });
    assert.deepEqual(result.reopenedEntries, entries);

    // 作成、最初のセッション、読み込み直しのセッションで、Worker を 1 つずつ使う。
    await page.assertWorkersClosed(3);
    assert.deepEqual(page.openedWorkers, [WORKER_PATH, WORKER_PATH, WORKER_PATH]);
    assert.deepEqual(await page.call("violations"), []);
    assert.deepEqual(page.pageErrors, []);
  });

  test("CLI が作った 64 MiB の Vault の解錠と、公開の API が返すフィールドの一致を確認", async (context) => {
    const page = await open(context, "strict");
    const fixture = nativeFixture();
    const entries = await page.call("readFixture", page.integrity, fixture.masterPassword);
    assert.equal(entries.length, 3);
    assert.deepEqual(entries, fixture.entries.map(expectedEntry));
    await page.assertWorkersClosed(1);
    assert.deepEqual(await page.call("violations"), []);
  });
});
