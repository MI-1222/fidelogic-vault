/**
 * サンプル SPA の実ブラウザのテストの足場。
 *
 * サンプルを `sample/serve.ts` で組み立てて配信し、エンジンごとにブラウザのコンテキストを開く。
 * 保管先の検査用のページ (`test/store.html`) も同じオリジンで配信する。
 *
 * 保管先の内容は、テストから `page.evaluate` で直接読み書きする。
 * サンプルの排他を通らない書き込み (ロックに従わない書き込み) を再現するためである。
 */
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, type TestContext } from 'node:test';
import { build } from 'esbuild';
import type { Browser, BrowserContext, Page } from 'playwright-core';
import {
  decodeFace,
  encodeFace,
  OPFS_FACE_NAMES,
} from '../../sample/app/opfs-store.ts';
import { STORAGE_NAME } from '../../sample/app/targets.ts';
import {
  type SampleFile,
  type SampleServer,
  startSampleServer,
} from '../../sample/serve.ts';
import {
  ENGINES,
  type EngineName,
  firefoxEnvironment,
  removeHome,
} from './engines.ts';

/** サンプルの保管先の種類。画面の `#store` の値と同じである。 */
export type StoreKind = 'indexeddb' | 'opfs';

export const STORE_KINDS: readonly StoreKind[] = ['indexeddb', 'opfs'];

/** 保管先の検査用のページ。 */
const STORE_PAGE = `<!doctype html>
<html lang="ja">
<meta charset="utf-8">
<title>sample store test</title>
<script type="module" src="./store-harness.js"></script>
</html>
`;

/** 保管先の検査用のページのスクリプトを束ねる。 */
async function storeHarnessFiles(): Promise<Map<string, SampleFile>> {
  const result = await build({
    entryPoints: [
      fileURLToPath(
        new URL('../page/sample-store-harness.ts', import.meta.url),
      ),
    ],
    bundle: true,
    format: 'esm',
    target: 'es2022',
    write: false,
    logLevel: 'silent',
  });
  const [output] = result.outputFiles;
  assert.ok(output, '検査用のスクリプトの組み立てに失敗。');
  return new Map([
    ['test/store.html', { type: 'text/html; charset=utf-8', body: STORE_PAGE }],
    [
      'test/store-harness.js',
      { type: 'text/javascript; charset=utf-8', body: output.contents },
    ],
  ]);
}

/** エンジンごとのテストの環境。 */
export interface SampleEnvironment {
  /** 配信の起点の URL。末尾は `/` である。 */
  readonly origin: string;
  /**
   * 永続的なコンテキストを開く。テストの終了で閉じ、データを削除する。
   *
   * WebKit は、一時的なコンテキストでは OPFS を使えないため、保管のテストはこちらを使う。
   */
  persistentContext(context: TestContext): Promise<BrowserContext>;
  /** 一時的なコンテキストを開く。テストの終了で閉じる。 */
  ephemeralContext(context: TestContext): Promise<BrowserContext>;
}

/**
 * エンジンごとに `describe` を作り、サンプルの配信とブラウザを用意して `body` のテストを登録する。
 */
export function describeSampleEachEngine(
  title: string,
  body: (environment: SampleEnvironment, engine: EngineName) => void,
): void {
  for (const engine of Object.keys(ENGINES) as EngineName[]) {
    describe(`${title} (${engine})`, { timeout: 240_000 }, () => {
      let server: SampleServer | undefined;
      let browser: Browser | undefined;
      let environment:
        { env: Record<string, string>; home: string } | undefined;

      before(async () => {
        server = await startSampleServer(0, await storeHarnessFiles());
        environment =
          engine === 'firefox' ? await firefoxEnvironment() : undefined;
        browser = await ENGINES[engine].launch(
          environment === undefined ? {} : { env: environment.env },
        );
      });

      after(async () => {
        await browser?.close();
        await server?.close();
        if (environment !== undefined) {
          await removeHome(environment.home);
        }
      });

      body(
        {
          get origin() {
            assert.ok(server, '配信の準備に失敗。');
            return server.origin;
          },
          async persistentContext(context) {
            const dataDir = await mkdtemp(
              join(tmpdir(), 'fidelogic-vault-sample-profile-'),
            );
            const browserContext = await ENGINES[
              engine
            ].launchPersistentContext(
              dataDir,
              environment === undefined ? {} : { env: environment.env },
            );
            // WebKit の永続的なコンテキストは、データのディレクトリを変えても OPFS を共有する (IndexedDB は共有しない)。
            // 前後のテストの内容が混ざらないように、テストの前後でサンプルの OPFS のディレクトリを削除する。
            const clearOpfs = async (): Promise<void> => {
              assert.ok(server, '配信の準備に失敗。');
              const page = await browserContext.newPage();
              await page.goto(`${server.origin}test/store.html`);
              await page.evaluate(async (name) => {
                const root = await navigator.storage.getDirectory();
                await root
                  .removeEntry(name, { recursive: true })
                  .catch(() => undefined);
              }, STORAGE_NAME);
              await page.close();
            };
            context.after(async () => {
              await clearOpfs();
              await browserContext.close();
              await rm(dataDir, { recursive: true, force: true });
            });
            await clearOpfs();
            return browserContext;
          },
          async ephemeralContext(context) {
            assert.ok(browser, 'ブラウザの準備に失敗。');
            const browserContext = await browser.newContext();
            context.after(() => browserContext.close());
            return browserContext;
          },
        },
        engine,
      );
    });
  }
}

/** 画面の状態の表示。 */
export interface Status {
  readonly message: string;
  /** 失敗のコード。成功は空文字列。 */
  readonly code: string;
}

/** 開いたサンプルの画面。 */
export interface SamplePage {
  readonly page: Page;
  /** 起動した Worker の URL のパス。 */
  readonly openedWorkers: readonly string[];
  /** ページで起きた CSP の違反と、捕捉されない例外。 */
  problems(): Promise<string[]>;
  /** `action` で始めた操作が終わるまで待ち、状態の表示を返す。 */
  step(action: () => Promise<void>): Promise<Status>;
  selectStore(kind: StoreKind): Promise<void>;
  /** 作成に成功し、リカバリーコードを控える。 */
  create(password: string): Promise<{ status: Status; recoveryCode: string }>;
  /** リカバリーコードの表示より前に失敗する作成を行う。 */
  createFailing(password: string): Promise<Status>;
  unlock(secret: string, method?: 'password' | 'recovery'): Promise<Status>;
  addEntry(fields: {
    title?: string;
    username?: string;
    url?: string;
    password?: string;
  }): Promise<Status>;
  save(): Promise<Status>;
  lock(): Promise<Status>;
  /** 表示しているエントリのタイトル。 */
  titles(): Promise<string[]>;
  /** 表示している世代。 */
  epoch(): Promise<string>;
}

/**
 * サンプルの画面を開き、準備ができるまで待つ。
 *
 * CSP の違反は、ページのスクリプトより先に実行する初期化のスクリプトで記録する。
 */
export async function openSample(
  browserContext: BrowserContext,
  origin: string,
): Promise<SamplePage> {
  const page = await browserContext.newPage();
  const openedWorkers: string[] = [];
  const pageErrors: string[] = [];
  page.on('worker', (worker) =>
    openedWorkers.push(new URL(worker.url()).pathname),
  );
  page.on('pageerror', (error) => pageErrors.push(error.message));
  await page.addInitScript(() => {
    const recorded: string[] = [];
    (globalThis as { sampleViolations?: string[] }).sampleViolations = recorded;
    document.addEventListener('securitypolicyviolation', (event) => {
      recorded.push(`${event.violatedDirective} ${event.blockedURI}`);
    });
  });
  await page.goto(origin);
  await page.waitForSelector('#status[data-sequence="1"]');
  const sequence = async (): Promise<number> =>
    Number(await page.getAttribute('#status', 'data-sequence'));
  const step = async (action: () => Promise<void>): Promise<Status> => {
    const before = await sequence();
    await action();
    await page.waitForFunction(
      (previous) =>
        Number(document.getElementById('status')?.dataset['sequence']) >
        previous,
      before,
      { timeout: 60_000 },
    );
    return {
      message: (await page.textContent('#status')) ?? '',
      code: (await page.getAttribute('#status', 'data-code')) ?? '',
    };
  };
  const initial = await page.getAttribute('#status', 'data-code');
  assert.equal(initial, '', `サンプルの準備に失敗 (${initial})。`);

  return {
    page,
    openedWorkers,
    async problems() {
      const violations = await page.evaluate(
        () =>
          (globalThis as { sampleViolations?: string[] }).sampleViolations ?? [
            '記録の仕組みが無い',
          ],
      );
      return [...violations, ...pageErrors];
    },
    step,
    selectStore: (kind) =>
      page.selectOption('#store', kind).then(() => undefined),
    async create(password) {
      // 属性ではなく、実際に表示されているかを確かめる (スタイルが `hidden` を打ち消す場合がある)。
      assert.equal(
        await page.isVisible('#recovery-panel'),
        false,
        '作成の前のリカバリーコードの欄の非表示の確認に失敗。',
      );
      await page.fill('#create-password', password);
      await page.click('#create-form button');
      await page.waitForSelector('#recovery-panel', { state: 'visible' });
      const recoveryCode = (await page.textContent('#recovery-code')) ?? '';
      const status = await step(() => page.click('#recovery-confirm'));
      assert.equal(
        await page.isVisible('#recovery-panel'),
        false,
        '控えた後のリカバリーコードの欄の非表示の確認に失敗。',
      );
      return { status, recoveryCode };
    },
    async createFailing(password) {
      await page.fill('#create-password', password);
      const status = await step(() => page.click('#create-form button'));
      assert.equal(await page.isVisible('#recovery-panel'), false);
      return status;
    },
    async unlock(secret, method = 'password') {
      await page.fill('#unlock-secret', secret);
      return step(() => page.click(`#unlock-form button[value="${method}"]`));
    },
    async addEntry(fields) {
      for (const [name, value] of Object.entries(fields)) {
        await page.fill(`#entry-${name}`, value);
      }
      return step(() => page.click('#entry-form button'));
    },
    save: () => step(() => page.click('#save')),
    lock: () => step(() => page.click('#lock')),
    titles: () => page.locator('#entries li .title').allTextContents(),
    epoch: async () => (await page.textContent('#epoch')) ?? '',
  };
}

/**
 * 保管先の生の内容。IndexedDB は保管した値、OPFS は 2 つの面のファイルの内容である。無いものは `null`。
 */
export type RawStorage = (number[] | null)[];

/** 保管先の生の内容を、排他を通らずに読む。 */
export function readRawStorage(
  page: Page,
  kind: StoreKind,
): Promise<RawStorage> {
  return page.evaluate(
    async ([storeKind, name, faceNames]) => {
      if (storeKind === 'indexeddb') {
        const database = await new Promise<IDBDatabase>((resolve, reject) => {
          // サンプルより先に開いた場合も、サンプルと同じ版とオブジェクトストアを作る。
          const request = indexedDB.open(name, 1);
          request.onupgradeneeded = () =>
            request.result.createObjectStore('vaults');
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        });
        try {
          const value = await new Promise<unknown>((resolve, reject) => {
            const request = database
              .transaction('vaults')
              .objectStore('vaults')
              .get('default');
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          return [value instanceof Uint8Array ? Array.from(value) : null];
        } finally {
          database.close();
        }
      }
      const directory = await (
        await navigator.storage.getDirectory()
      ).getDirectoryHandle(name, { create: true });
      const faces: (number[] | null)[] = [];
      for (const faceName of faceNames) {
        try {
          const file = await (
            await directory.getFileHandle(faceName)
          ).getFile();
          faces.push(Array.from(new Uint8Array(await file.arrayBuffer())));
        } catch {
          faces.push(null);
        }
      }
      return faces;
    },
    [kind, STORAGE_NAME, [...OPFS_FACE_NAMES]] as const,
  );
}

/** 保管先の生の内容を、排他を通らずに書く。`null` の項目は変えない。 */
export async function writeRawStorage(
  page: Page,
  kind: StoreKind,
  raw: RawStorage,
): Promise<void> {
  await page.evaluate(
    async ([storeKind, name, faceNames, values]) => {
      if (storeKind === 'indexeddb') {
        const database = await new Promise<IDBDatabase>((resolve, reject) => {
          // サンプルより先に開いた場合も、サンプルと同じ版とオブジェクトストアを作る。
          const request = indexedDB.open(name, 1);
          request.onupgradeneeded = () =>
            request.result.createObjectStore('vaults');
          request.onsuccess = () => resolve(request.result);
          request.onerror = () => reject(request.error);
        });
        try {
          await new Promise<void>((resolve, reject) => {
            const transaction = database.transaction('vaults', 'readwrite');
            const [value] = values;
            if (value !== null && value !== undefined) {
              transaction
                .objectStore('vaults')
                .put(new Uint8Array(value), 'default');
            }
            transaction.oncomplete = () => resolve();
            transaction.onerror = () => reject(transaction.error);
          });
        } finally {
          database.close();
        }
        return;
      }
      const directory = await (
        await navigator.storage.getDirectory()
      ).getDirectoryHandle(name, { create: true });
      for (const [index, faceName] of faceNames.entries()) {
        const value = values[index];
        if (value === null || value === undefined) {
          continue;
        }
        const writable = await (
          await directory.getFileHandle(faceName, { create: true })
        ).createWritable();
        await writable.write(new Uint8Array(value));
        await writable.close();
      }
    },
    [kind, STORAGE_NAME, [...OPFS_FACE_NAMES], raw] as const,
  );
}

/** 生の内容から、サンプルが読み込む Vault を求める。OPFS は完全な面のうち世代の新しい方である。 */
export function vaultOf(
  kind: StoreKind,
  raw: RawStorage,
): Uint8Array<ArrayBuffer> | undefined {
  if (kind === 'indexeddb') {
    return raw[0] ? new Uint8Array(raw[0]) : undefined;
  }
  let newest: { vault: Uint8Array<ArrayBuffer>; epoch: bigint } | undefined;
  for (const face of raw) {
    const decoded =
      face === null ? undefined : decodeFace(new Uint8Array(face));
    if (
      decoded !== undefined &&
      (newest === undefined || decoded.epoch > newest.epoch)
    ) {
      newest = decoded;
    }
  }
  return newest?.vault;
}

/**
 * 保管先への次の 1 回の書き込みを、ページの中で失敗させる。
 *
 * IndexedDB は `put` の代わりにトランザクションを中止し、OPFS は `write` を `QuotaExceededError` で拒否する。
 * 1 回の失敗の後は、元の関数に戻す。
 */
export async function injectWriteFailure(
  page: Page,
  kind: StoreKind,
): Promise<void> {
  await page.evaluate((storeKind) => {
    if (storeKind === 'indexeddb') {
      const original = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.put = function (
        this: IDBObjectStore,
      ): IDBRequest<IDBValidKey> {
        IDBObjectStore.prototype.put = original;
        this.transaction.abort();
        return undefined as unknown as IDBRequest<IDBValidKey>;
      };
      return;
    }
    const prototype = FileSystemWritableFileStream.prototype;
    const original = prototype.write;
    prototype.write = function (): Promise<void> {
      prototype.write = original;
      return Promise.reject(
        new DOMException('書き込みの失敗の注入。', 'QuotaExceededError'),
      );
    };
  }, kind);
}

/** Vault を、ロックに従わない書き込みとして保管先に置く。OPFS は 2 つの面の両方を置き換える。 */
export function rawStorageOf(kind: StoreKind, vault: Uint8Array): RawStorage {
  if (kind === 'indexeddb') {
    return [Array.from(vault)];
  }
  const face = Array.from(encodeFace(vault));
  return [face, face];
}
