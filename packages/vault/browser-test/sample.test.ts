/**
 * サンプル SPA を実ブラウザの画面から操作し、保管、タブ間の排他、巻き戻しの検知を確かめる。
 *
 * サンプルは、厳しい CSP、Trusted Types の強制、COOP / COEP の下で配信する (`sample/serve.ts`)。
 * 扱うパスワードは、テスト専用で秘密ではない。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { readVaultMetadata } from "../src/index.ts";
import {
  describeSampleEachEngine,
  injectWriteFailure,
  openSample,
  rawStorageOf,
  readRawStorage,
  STORE_KINDS,
  vaultOf,
  writeRawStorage,
} from "./support/sample-site.ts";

const PASSWORD = "correct horse battery staple";
const OK = "";

/** `condition` が成り立つまで、10 秒を上限に待つ。 */
async function waitUntil(condition: () => boolean, message: string): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (!condition()) {
    assert.ok(Date.now() < deadline, message);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describeSampleEachEngine("サンプル SPA", (environment, engine) => {
  for (const kind of STORE_KINDS) {
    test(`${kind}: 作成、解錠、追加、保存、施錠の後、別のページで同じ内容を開くことに成功`, async (context) => {
      const browserContext = await environment.persistentContext(context);
      const first = await openSample(browserContext, environment.origin);
      assert.equal(await first.page.evaluate(() => globalThis.crossOriginIsolated), true);
      await first.selectStore(kind);

      const created = await first.create(PASSWORD);
      assert.equal(created.status.code, OK, created.status.message);
      assert.match(created.recoveryCode, /^[0-9A-Z]{5}(-[0-9A-Z]{5}){5}$/);
      // コードは控えた後に画面から消える。
      assert.equal(await first.page.textContent("#recovery-code"), "");
      const createdVault = vaultOf(kind, await readRawStorage(first.page, kind));
      assert.ok(createdVault, "作成した Vault の保管の確認に失敗。");
      const createdEpoch = readVaultMetadata(createdVault).epoch;

      // 作成の欄に入力したまま解錠しても、送信していないパスワードを残さない。
      await first.page.fill("#create-password", "unsent");
      assert.equal((await first.unlock(PASSWORD)).code, OK);
      assert.equal(await first.page.inputValue("#create-password"), "");
      assert.equal(await first.epoch(), String(createdEpoch));
      assert.equal(
        (
          await first.addEntry({
            title: "Example",
            username: "alice",
            password: "pw-1",
          })
        ).code,
        OK,
      );
      assert.equal(
        (await first.addEntry({ title: "Second", url: "https://example.com/" })).code,
        OK,
      );
      assert.equal((await first.save()).code, OK);
      assert.equal(await first.epoch(), String(createdEpoch + 1n));
      const saved = vaultOf(kind, await readRawStorage(first.page, kind));
      assert.ok(saved, "保存した Vault の確認に失敗。");
      assert.equal(readVaultMetadata(saved).epoch, createdEpoch + 1n);
      // 送信していない入力も、施錠で取り除く。施錠の画面の欄は、解錠中は隠れているため、自動入力などで入った値を模して直接置く。
      await first.page.fill("#entry-password", "unsent");
      await first.page.evaluate(() => {
        for (const id of ["unlock-secret", "create-password"]) {
          (document.getElementById(id) as HTMLInputElement).value = "unsent";
        }
      });
      assert.equal((await first.lock()).code, OK);
      assert.deepEqual(await first.titles(), []);
      for (const selector of ["#entry-password", "#unlock-secret", "#create-password"]) {
        assert.equal(await first.page.inputValue(selector), "", selector);
      }
      // 作成と解錠で 1 つずつ起動した Worker は、どちらも停止している。
      assert.deepEqual(first.openedWorkers, ["/worker.js", "/worker.js"]);
      await waitUntil(() => first.page.workers().length === 0, "Worker の停止の確認に失敗。");

      const second = await openSample(browserContext, environment.origin);
      await second.selectStore(kind);
      assert.equal((await second.unlock(created.recoveryCode, "recovery")).code, OK);
      assert.deepEqual(await second.titles(), ["Example", "Second"]);
      assert.equal(await second.epoch(), String(createdEpoch + 1n));
      const status = await second.step(() =>
        second.page.click("#entries li:first-child button:not(.delete)"),
      );
      assert.equal(status.code, OK);
      assert.equal(
        await second.page.textContent("#entries li:first-child output.password"),
        "pw-1",
      );
      // 削除は保存で保管先に反映され、開き直しても残らない。
      const deleted = await second.step(() =>
        second.page.click("#entries li:first-child button.delete"),
      );
      assert.equal(deleted.code, OK, deleted.message);
      assert.deepEqual(await second.titles(), ["Second"]);
      assert.equal((await second.save()).code, OK);
      assert.equal((await second.lock()).code, OK);
      assert.equal(await second.page.locator("#entries li").count(), 0);
      assert.equal((await second.unlock(PASSWORD)).code, OK);
      assert.deepEqual(await second.titles(), ["Second"]);
      assert.equal(await second.epoch(), String(createdEpoch + 2n));
      assert.equal((await second.lock()).code, OK);

      assert.deepEqual(await first.problems(), []);
      assert.deepEqual(await second.problems(), []);
    });
  }

  test("違反の記録の対照として、data: の画像の読み込みが記録されることを確認", async (context) => {
    const sample = await openSample(
      await environment.ephemeralContext(context),
      environment.origin,
    );
    await sample.page.evaluate(() => {
      const image = document.createElement("img");
      image.src = "data:image/gif;base64,R0lGODlhAQABAAAAACw=";
      document.body.append(image);
    });
    await sample.page.waitForFunction(
      () => ((globalThis as { sampleViolations?: string[] }).sampleViolations ?? []).length > 0,
    );
    const problems = await sample.problems();
    assert.equal(problems.length, 1);
    assert.match(problems[0] ?? "", /^img-src data$/);
  });

  test("Trusted Types の強制で、文字列の URL による Worker の起動と、許可していないポリシーの作成が拒否されることを確認", async (context) => {
    const sample = await openSample(
      await environment.ephemeralContext(context),
      environment.origin,
    );
    const outcome = await sample.page.evaluate(() => {
      const attempt = (action: () => unknown): string => {
        try {
          action();
          return "成功";
        } catch (error) {
          return (error as Error).name;
        }
      };
      const factory = (
        globalThis as unknown as {
          trustedTypes: { createPolicy(name: string, rules: object): unknown };
        }
      ).trustedTypes;
      return {
        worker: attempt(() => new Worker("./worker.js", { type: "module" })),
        // サンプルが作ったポリシーと同じ名前と、CSP に無い名前。
        duplicatePolicy: attempt(() => factory.createPolicy("fidelogic-vault-sample", {})),
        otherPolicy: attempt(() => factory.createPolicy("other", {})),
      };
    });
    assert.deepEqual(outcome, {
      worker: "TypeError",
      duplicatePolicy: "TypeError",
      otherPolicy: "TypeError",
    });
    assert.deepEqual(await sample.problems(), [
      "require-trusted-types-for trusted-types-sink",
      "trusted-types trusted-types-policy",
      "trusted-types trusted-types-policy",
    ]);
  });

  for (const kind of STORE_KINDS) {
    const otherKind = kind === "indexeddb" ? "opfs" : "indexeddb";
    test(`${kind}: 別のタブが開いている間は作成も解錠も busy で失敗し、施錠かページの破棄の後は開くことに成功`, async (context) => {
      const browserContext = await environment.persistentContext(context);
      const first = await openSample(browserContext, environment.origin);
      await first.selectStore(kind);
      // 空の保管先を開く失敗は、ロックを解放する。
      assert.equal((await first.unlock(PASSWORD)).code, "notFound");
      assert.equal((await first.create(PASSWORD)).status.code, OK);
      assert.equal((await first.createFailing(PASSWORD)).code, "alreadyExists");
      assert.equal((await first.unlock(PASSWORD)).code, OK);

      const second = await openSample(browserContext, environment.origin);
      await second.selectStore(kind);
      assert.equal((await second.unlock(PASSWORD)).code, "busy");
      assert.equal((await second.createFailing(PASSWORD)).code, "busy");
      // 保存の後もロックを保持する。
      assert.equal((await first.addEntry({ title: "Held" })).code, OK);
      assert.equal((await first.save()).code, OK);
      assert.equal((await second.unlock(PASSWORD)).code, "busy");
      // 別の保管先は、別のロックである。
      await second.selectStore(otherKind);
      assert.equal((await second.create(PASSWORD)).status.code, OK);
      await second.selectStore(kind);
      // 誤ったパスワードの解錠は、ロックを解放して失敗する。
      assert.equal((await first.lock()).code, OK);
      assert.equal((await second.unlock("wrong password")).code, "authenticationFailed");
      assert.equal((await second.unlock(PASSWORD)).code, OK);
      assert.deepEqual(await second.titles(), ["Held"]);
      assert.equal((await first.unlock(PASSWORD)).code, "busy");

      // ロックを持つページを閉じると、ロックは解放される。
      await second.page.close();
      assert.equal((await first.unlock(PASSWORD)).code, OK);
      assert.deepEqual(await first.problems(), []);
    });
  }

  test("pagehide で施錠の画面に戻り、施錠の後にロックを解放", async (context) => {
    const browserContext = await environment.persistentContext(context);
    const first = await openSample(browserContext, environment.origin);
    assert.equal((await first.create(PASSWORD)).status.code, OK);
    assert.equal((await first.unlock(PASSWORD)).code, OK);
    assert.equal((await first.addEntry({ title: "Shown" })).code, OK);

    // ページは破棄しない。破棄によるロックの解放と区別するためである。
    await first.page.evaluate(() => dispatchEvent(new Event("pagehide")));
    await first.page.waitForSelector("#locked-view", { state: "visible" });
    assert.equal(await first.page.isVisible("#unlocked-view"), false);
    assert.deepEqual(await first.titles(), []);
    await waitUntil(() => first.page.workers().length === 0, "Worker の停止の確認に失敗。");

    // ロックの解放は施錠の後に行われるため、解錠に成功するまで繰り返す。
    const second = await openSample(browserContext, environment.origin);
    const deadline = Date.now() + 10_000;
    let unlocked = await second.unlock(PASSWORD);
    while (unlocked.code === "busy" && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      unlocked = await second.unlock(PASSWORD);
    }
    assert.equal(unlocked.code, OK, unlocked.message);
    // 保存していない追加は、保管先に無い。
    assert.deepEqual(await second.titles(), []);
    assert.deepEqual(await first.problems(), []);
    assert.deepEqual(await second.problems(), []);
  });

  test("無操作の期限で自動施錠すると、施錠の画面に戻り、平文と入力を取り除き、ロックを解放して、開き直しに成功", async (context) => {
    const browserContext = await environment.persistentContext(context);
    const first = await openSample(browserContext, environment.origin);
    assert.equal((await first.create(PASSWORD)).status.code, OK);
    // SDK が時計を読むのは解錠の時である。解錠より前に、時計を差し替える。
    await first.page.clock.install();
    assert.equal((await first.unlock(PASSWORD)).code, OK);
    assert.equal((await first.addEntry({ title: "Saved" })).code, OK);
    assert.equal((await first.save()).code, OK);
    assert.equal(
      (await first.addEntry({ title: "Unsaved", password: "revealed-secret" })).code,
      OK,
    );
    const revealed = await first.step(() =>
      first.page.click("#entries li button:has-text('パスワードを表示')"),
    );
    assert.equal(revealed.code, OK);
    assert.equal(await first.page.textContent("#entries .password"), "revealed-secret");
    // 送信していない入力。
    await first.page.fill("#entry-title", "unsent-title");
    await first.page.fill("#entry-password", "unsent-secret");

    // 期限の前は、別のタブが開けない (ロックを保持している)。
    const second = await openSample(browserContext, environment.origin);
    assert.equal((await second.unlock(PASSWORD)).code, "busy");

    // 期限の手前までの経過では、施錠しない。
    await first.page.clock.fastForward(200_000);
    await new Promise((resolve) => setTimeout(resolve, 500));
    assert.equal(await first.page.isVisible("#unlocked-view"), true);
    assert.equal(await first.page.getAttribute("#status", "data-code"), "");

    // 既定の期限 (5 分) を越える。
    await first.page.clock.fastForward(360_000);

    await first.page.waitForSelector("#locked-view", { state: "visible" });
    await first.page.waitForFunction(
      () => document.getElementById("status")?.dataset["code"] === "autoLocked:expired",
    );
    const message = (await first.page.textContent("#status")) ?? "";
    assert.match(message, /自動で施錠/u);
    assert.match(message, /保存していない変更は失われました/u);
    assert.equal(await first.page.isVisible("#unlocked-view"), false);
    assert.deepEqual(await first.titles(), []);
    const remaining = await first.page.evaluate(() => ({
      text: document.body.textContent ?? "",
      values: [...document.querySelectorAll("input")].map((input) => input.value),
    }));
    assert.equal(remaining.text.includes("revealed-secret"), false);
    assert.equal(remaining.text.includes("Unsaved"), false);
    assert.deepEqual(
      remaining.values.filter((value) => value !== ""),
      [],
    );
    await waitUntil(() => first.page.workers().length === 0, "Worker の停止の確認に失敗。");

    // 状態の表示は、ロックの解放を終えてから出る。繰り返さずに、1 回で解錠できる。
    const unlocked = await second.unlock(PASSWORD);
    assert.equal(unlocked.code, OK, unlocked.message);
    // 保存した内容は残り、保存していない追加は失われる。
    assert.deepEqual(await second.titles(), ["Saved"]);
    assert.equal((await second.lock()).code, OK);

    // 自動施錠したページも、同じページで開き直せる。
    const reopened = await first.unlock(PASSWORD);
    assert.equal(reopened.code, OK, reopened.message);
    assert.deepEqual(await first.titles(), ["Saved"]);
    assert.deepEqual(await first.problems(), []);
    assert.deepEqual(await second.problems(), []);
  });

  test("Wasm の取得に失敗すると、SDK のメッセージを表示し、以後の操作も同じ失敗で失敗", async (context) => {
    const browserContext = await environment.ephemeralContext(context);
    await browserContext.route("**/vault.wasm", (route) => route.abort());
    const page = await browserContext.newPage();
    await page.goto(environment.origin);
    await page.waitForSelector('#status[data-sequence="1"]');
    const status = async (): Promise<[string | null, string | null]> => [
      await page.getAttribute("#status", "data-code"),
      await page.textContent("#status"),
    ];
    assert.deepEqual(await status(), ["fetchFailed", "Wasm の取得に失敗しました。"]);
    await page.fill("#create-password", PASSWORD);
    await page.click("#create-form button");
    await page.waitForSelector('#status[data-sequence="2"]');
    assert.deepEqual(await status(), ["fetchFailed", "Wasm の取得に失敗しました。"]);
    assert.equal(await page.inputValue("#create-password"), "");
  });

  test("Worker を開始できない作成は、SDK のメッセージで失敗", async (context) => {
    const browserContext = await environment.ephemeralContext(context);
    await browserContext.route("**/worker.js", (route) => route.abort());
    const sample = await openSample(browserContext, environment.origin);
    const failed = await sample.createFailing(PASSWORD);
    assert.deepEqual(failed, {
      code: "startFailed",
      message: "Worker の開始に失敗しました。",
    });
  });

  for (const kind of STORE_KINDS) {
    test(`${kind}: 書き込みに失敗した作成と保存は writeFailed で失敗し、作成し直すことと、保管先がその時のままなら保存し直すことに成功`, async (context) => {
      const sample = await openSample(
        await environment.persistentContext(context),
        environment.origin,
      );
      await sample.selectStore(kind);
      // 作成の書き込みの失敗は、保管先を空のまま残し、作成し直せる。
      await injectWriteFailure(sample.page, kind);
      const failedCreate = (await sample.create(PASSWORD)).status;
      assert.equal(failedCreate.code, "writeFailed", failedCreate.message);
      assert.equal(vaultOf(kind, await readRawStorage(sample.page, kind)), undefined);
      assert.equal((await sample.create(PASSWORD)).status.code, OK);
      const created = vaultOf(kind, await readRawStorage(sample.page, kind));
      assert.ok(created, "作成した Vault の確認に失敗。");
      const createdEpoch = readVaultMetadata(created).epoch;
      assert.equal((await sample.unlock(PASSWORD)).code, OK);
      assert.equal((await sample.addEntry({ title: "Kept" })).code, OK);

      await injectWriteFailure(sample.page, kind);
      const failed = await sample.save();
      assert.equal(failed.code, "writeFailed", failed.message);
      assert.deepEqual(vaultOf(kind, await readRawStorage(sample.page, kind)), created);
      assert.equal(await sample.epoch(), String(createdEpoch));

      // セッションの世代は 1 つ進んでいる。ロックに従わない書き込みがその世代を置いても、上書きしない。
      const forged = created.slice();
      new DataView(forged.buffer).setBigUint64(6, createdEpoch + 1n);
      const forgedRaw = rawStorageOf(kind, forged);
      await writeRawStorage(sample.page, kind, forgedRaw);
      const conflicted = await sample.save();
      assert.equal(conflicted.code, "conflict", conflicted.message);
      assert.deepEqual(await readRawStorage(sample.page, kind), forgedRaw);

      // 書き込みに失敗した時の内容に戻すと、保存し直せる。
      await writeRawStorage(sample.page, kind, rawStorageOf(kind, created));
      const retried = await sample.save();
      assert.equal(retried.code, OK, retried.message);
      assert.equal(await sample.epoch(), String(createdEpoch + 2n));
      const saved = vaultOf(kind, await readRawStorage(sample.page, kind));
      assert.ok(saved, "保存した Vault の確認に失敗。");
      assert.equal(readVaultMetadata(saved).epoch, createdEpoch + 2n);

      // 保存し直した後は、通常の保存に戻る。
      assert.equal((await sample.addEntry({ title: "Next" })).code, OK);
      const next = await sample.save();
      assert.equal(next.code, OK, next.message);
      assert.equal(await sample.epoch(), String(createdEpoch + 3n));

      assert.equal((await sample.lock()).code, OK);
      assert.equal((await sample.unlock(PASSWORD)).code, OK);
      assert.deepEqual((await sample.titles()).sort(), ["Kept", "Next"]);
      assert.deepEqual(await sample.problems(), []);
    });
  }

  for (const kind of STORE_KINDS) {
    test(`${kind}: ロックに従わない書き込みで世代が変わった保管先への保存は、rollbackDetected で失敗し保管先を変えない`, async (context) => {
      const browserContext = await environment.persistentContext(context);
      const sample = await openSample(browserContext, environment.origin);
      await sample.selectStore(kind);
      assert.equal((await sample.create(PASSWORD)).status.code, OK);
      const snapshots = [vaultOf(kind, await readRawStorage(sample.page, kind))];
      for (const title of ["First", "Second"]) {
        assert.equal((await sample.unlock(PASSWORD)).code, OK);
        assert.equal((await sample.addEntry({ title })).code, OK);
        assert.equal((await sample.save()).code, OK);
        assert.equal((await sample.lock()).code, OK);
        snapshots.push(vaultOf(kind, await readRawStorage(sample.page, kind)));
      }
      const [oldest, middle, newest] = snapshots;
      assert.ok(oldest && middle && newest, "保管した Vault の確認に失敗。");
      const epochs = snapshots.map((vault) => readVaultMetadata(vault as Uint8Array).epoch);
      assert.deepEqual(epochs, [epochs[0], (epochs[0] ?? 0n) + 1n, (epochs[0] ?? 0n) + 2n]);

      // 中間の世代を置き、そこから開く。
      await writeRawStorage(sample.page, kind, rawStorageOf(kind, middle));
      assert.equal((await sample.unlock(PASSWORD)).code, OK);
      assert.deepEqual(await sample.titles(), ["First"]);
      assert.equal((await sample.addEntry({ title: "Unsaved" })).code, OK);

      for (const [label, injected] of [
        ["新しい世代", newest],
        ["古い世代", oldest],
      ] as const) {
        const raw = rawStorageOf(kind, injected);
        await writeRawStorage(sample.page, kind, raw);
        const status = await sample.save();
        assert.equal(status.code, "rollbackDetected", `${label}: ${status.message}`);
        assert.deepEqual(
          await readRawStorage(sample.page, kind),
          raw,
          `${label}の保管先の確認に失敗。`,
        );
        assert.equal(await sample.epoch(), String(epochs[1]));
      }

      // 開き直すと、ロックに従わない書き込みの内容 (最も古い世代) が読まれる。
      assert.equal((await sample.lock()).code, OK);
      assert.equal((await sample.unlock(PASSWORD)).code, OK);
      assert.deepEqual(await sample.titles(), []);
      assert.equal(await sample.epoch(), String(epochs[0]));
    });
  }

  // WebKit は、一時的なコンテキスト (プライベートブラウズに相当) で OPFS を使えない。
  const expected = engine === "webkit" ? "unavailable" : OK;
  test(`一時的なコンテキストで OPFS を選んだ作成は${expected === OK ? "成功" : " unavailable で失敗"}`, async (context) => {
    const sample = await openSample(
      await environment.ephemeralContext(context),
      environment.origin,
    );
    await sample.selectStore("opfs");
    if (expected === OK) {
      assert.equal((await sample.create(PASSWORD)).status.code, OK);
    } else {
      assert.equal((await sample.createFailing(PASSWORD)).code, expected);
      // IndexedDB は使える。
      await sample.selectStore("indexeddb");
      assert.equal((await sample.create(PASSWORD)).status.code, OK);
    }
  });
});
