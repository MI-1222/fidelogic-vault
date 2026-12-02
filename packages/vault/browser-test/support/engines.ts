/**
 * Chromium、Firefox、WebKit で同じテストを実行する足場。
 *
 * ブラウザは `npx playwright-core install chromium firefox webkit` で導入する。
 * 導入は、どの Playwright も使っていないと判断したキャッシュのブラウザを削除する。
 * 削除を避ける場合は、環境変数 `PLAYWRIGHT_SKIP_BROWSER_GC=1` を指定する。
 * 起動できないエンジンは、テストの失敗にする。
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, type TestContext } from "node:test";
import { promisify } from "node:util";
import {
  type Browser,
  type BrowserType,
  type CDPSession,
  type Clock,
  chromium,
  firefox,
  webkit,
} from "playwright-core";
import type { Harness, ObservedEntry } from "../page/harness.ts";
import { type ScenarioName, type Site, startSite } from "./site.ts";

export const ENGINES = { chromium, firefox, webkit } satisfies Record<string, BrowserType>;

export type EngineName = keyof typeof ENGINES;

/** 相互運用フィクスチャのうち、テストが使う項目。 */
export interface Fixture {
  readonly masterPassword: string;
  readonly recoveryCode: string;
  /** `fidelogic-cli export` が出力したエントリ。 */
  readonly entries: readonly Record<string, unknown>[];
}

const FIXTURE_DIR = new URL("../../../../tests/vectors/interop/", import.meta.url);

/** CLI の既定の鍵導出のパラメータ (64 MiB、t=3、p=4) で作ったフィクスチャを読む。 */
export function nativeFixture(): Fixture {
  const read = (name: string): unknown =>
    JSON.parse(readFileSync(new URL(name, FIXTURE_DIR), "utf8"));
  const { fixtures } = read("fixtures.json") as {
    fixtures: {
      name: string;
      master_password_input: string;
      recovery_code: string;
    }[];
  };
  const found = fixtures.find((item) => item.name === "v1-native");
  assert.ok(found, "フィクスチャの検索に失敗。");
  const { entries } = read("v1-native.export.json") as {
    entries: Record<string, unknown>[];
  };
  return {
    masterPassword: found.master_password_input,
    recoveryCode: found.recovery_code,
    entries,
  };
}

/** Slot 1 (WebAuthn PRF) を持つ相互運用フィクスチャのうち、テストが使う項目。 */
export interface PrfFixture {
  /** Slot 1 の鍵導出に使う PRF の出力 (16 進数)。固定の値で、秘密ではない。 */
  readonly prfSecretHex: string;
  /** `fidelogic-cli export` が出力したエントリ。 */
  readonly entries: readonly Record<string, unknown>[];
}

/** `v1-prf` のフィクスチャを読む。 */
export function prfFixture(): PrfFixture {
  const read = (name: string): unknown =>
    JSON.parse(readFileSync(new URL(name, FIXTURE_DIR), "utf8"));
  const { fixtures } = read("fixtures.json") as {
    fixtures: { name: string; prf_secret_hex: string | null }[];
  };
  const found = fixtures.find((item) => item.name === "v1-prf");
  assert.ok(found?.prf_secret_hex, "フィクスチャの検索に失敗。");
  const { entries } = read("v1-prf.export.json") as {
    entries: Record<string, unknown>[];
  };
  return { prfSecretHex: found.prf_secret_hex, entries };
}

/** CLI の export の 1 件を、ページが観測する形 ({@link ObservedEntry}) にする。 */
export function expectedEntry(entry: Record<string, unknown>): ObservedEntry {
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

/** 開いたテストのページ。 */
export interface TestPage {
  /** 配信する `vault.wasm` の SRI のハッシュ。 */
  readonly integrity: string;
  /** ページの CDP のセッションを開く。Chromium だけで使える。 */
  newCdpSession(): Promise<CDPSession>;
  /** ページの操作を呼び出す。 */
  call<K extends keyof Harness>(
    name: K,
    ...args: Parameters<Harness[K]>
  ): Promise<Awaited<ReturnType<Harness[K]>>>;
  /** これまでに起動した Worker の URL。 */
  readonly openedWorkers: readonly string[];
  /** 起動した Worker がすべて終了するまで待ち、起動した数が `expected` であることを確かめる。 */
  assertWorkersClosed(expected: number): Promise<void>;
  /** ページへ伝わった捕捉されない例外。 */
  readonly pageErrors: readonly string[];
  /**
   * ページの時計の操作。使う場合は、SDK を使う操作より前に `install` を呼ぶ。
   * 時計は `install` の後も実時間で進む。進みを止めると、ページの操作の開始 (`setTimeout`) が止まる。
   */
  readonly clock: Clock;
}

/** ページを開く条件。 */
export interface OpenOptions {
  /** ページのホスト。WebAuthn を使うテストは、IP アドレスを RP ID にできないため `localhost` を指定する。 */
  readonly host?: "127.0.0.1" | "localhost";
}

/** Worker の終了の通知を待つ上限 (ミリ秒)。 */
const WORKER_CLOSE_TIMEOUT_MS = 10_000;
/** 想定より多い Worker の起動の通知が届くのを待つ時間 (ミリ秒)。 */
const WORKER_EVENT_SETTLE_MS = 200;

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * Firefox を起動するための環境変数。
 *
 * macOS 27 では、起動元のアプリが利用者の `Library` の保護されたフォルダーを読めないと、
 * Firefox が `Could not find profile folder` で終了する。一時ディレクトリを利用者のホームに見せて避ける。
 */
export async function firefoxEnvironment(): Promise<
  { env: Record<string, string>; home: string } | undefined
> {
  if (process.platform !== "darwin") {
    return undefined;
  }
  const home = await mkdtemp(join(tmpdir(), "fidelogic-vault-firefox-home-"));
  return {
    env: {
      ...(process.env as Record<string, string>),
      CFFIXED_USER_HOME: home,
    },
    home,
  };
}

/** {@link firefoxEnvironment} が作ったホームを削除する。 */
export async function removeHome(home: string): Promise<void> {
  // macOS がホームの中に作るフォルダーは、削除を拒否する ACL を持つ。先に取り除く。
  await promisify(execFile)("/bin/chmod", ["-R", "-N", home]);
  await rm(home, { recursive: true, force: true });
}

/**
 * エンジンごとに `describe` を作り、サーバーとブラウザを用意して `body` のテストを登録する。
 *
 * @param body テストを登録する関数。`open` は、テストの終了時に閉じるページを開く。
 */
export function describeEachEngine(
  title: string,
  body: (
    open: (
      context: TestContext,
      scenario: ScenarioName,
      options?: OpenOptions,
    ) => Promise<TestPage>,
    engine: EngineName,
  ) => void,
): void {
  for (const engine of Object.keys(ENGINES) as EngineName[]) {
    describe(`${title} (${engine})`, { timeout: 180_000 }, () => {
      let site: Site | undefined;
      let browser: Browser | undefined;
      let home: string | undefined;

      before(async () => {
        site = await startSite();
        const environment = engine === "firefox" ? await firefoxEnvironment() : undefined;
        home = environment?.home;
        browser = await ENGINES[engine].launch(
          environment === undefined ? {} : { env: environment.env },
        );
      });

      after(async () => {
        await browser?.close();
        await site?.close();
        if (home !== undefined) {
          await removeHome(home);
        }
      });

      body(async (context, scenario, options) => {
        assert.ok(site && browser, "ブラウザの準備に失敗。");
        const browserContext = await browser.newContext();
        context.after(() => browserContext.close());
        const page = await browserContext.newPage();
        const openedWorkers: string[] = [];
        let closed = 0;
        const pageErrors: string[] = [];
        page.on("worker", (worker) => {
          openedWorkers.push(new URL(worker.url()).pathname);
          worker.on("close", () => {
            closed += 1;
          });
        });
        page.on("pageerror", (error) => pageErrors.push(error.message));
        await page.goto(site.pageUrl(scenario, options?.host));
        return {
          integrity: site.integrity,
          newCdpSession: () => browserContext.newCDPSession(page),
          call: (name, ...args) =>
            page.evaluate(
              ([operation, values]) => {
                const { harness } = globalThis as unknown as {
                  harness: Record<string, (...input: unknown[]) => Promise<unknown>>;
                };
                const run = harness[operation];
                if (run === undefined) {
                  throw new Error("ページの操作の検索に失敗しました。");
                }
                return run(...values);
              },
              [name, args as unknown[]] as const,
            ) as never,
          openedWorkers,
          async assertWorkersClosed(expected) {
            const deadline = Date.now() + WORKER_CLOSE_TIMEOUT_MS;
            while (
              (openedWorkers.length < expected || closed < openedWorkers.length) &&
              Date.now() < deadline
            ) {
              await sleep(20);
            }
            await sleep(WORKER_EVENT_SETTLE_MS);
            assert.equal(openedWorkers.length, expected, "起動した Worker の数の確認に失敗。");
            assert.equal(closed, expected, "終了した Worker の数の確認に失敗。");
            assert.equal(page.workers().length, 0, "残っている Worker の確認に失敗。");
          },
          pageErrors,
          clock: page.clock,
        };
      }, engine);
    });
  }
}
