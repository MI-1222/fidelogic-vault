/**
 * サンプルの保管先 (IndexedDB、OPFS)、排他、作成と保存の手順を、実ブラウザで確かめる。
 *
 * 保管先は、ヘッダーだけが正しい合成の Vault で確かめる。Wasm は使わない。
 * 作成と保存の手順 (`createStoredVault`、`OpenedVault`) も、Worker を使わない偽のクライアントで確かめる。
 * 読み込みの結果は `世代:印` の形で表す (印は本体を埋めた値)。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する (サンプルの配信に要る)。
 */
import assert from 'node:assert/strict';
import { type TestContext, test } from 'node:test';
import type { Page } from 'playwright-core';
import { encodeFace, FOOTER_LEN } from '../sample/app/opfs-store.ts';
import type { StoreHarness } from './page/sample-store-harness.ts';
import {
  describeSampleEachEngine,
  readRawStorage,
  STORE_KINDS,
  type SampleEnvironment,
  type StoreKind,
  writeRawStorage,
} from './support/sample-site.ts';

/** 検査用のページを開き、保管先の操作を呼び出す関数を返す。 */
async function openStorePage(
  environment: SampleEnvironment,
  context: TestContext,
): Promise<{
  page: Page;
  call<K extends keyof StoreHarness>(
    name: K,
    ...args: Parameters<StoreHarness[K]>
  ): Promise<Awaited<ReturnType<StoreHarness[K]>>>;
}> {
  const browserContext = await environment.persistentContext(context);
  const page = await browserContext.newPage();
  await page.goto(`${environment.origin}test/store.html`);
  await page.waitForFunction(() => 'storeHarness' in globalThis);
  return {
    page,
    call: (name, ...args) =>
      page.evaluate(
        ([operation, values]) => {
          const harness = (
            globalThis as unknown as {
              storeHarness: Record<string, (...input: unknown[]) => unknown>;
            }
          ).storeHarness;
          return harness[operation]?.(...values);
        },
        [name, args as unknown[]] as const,
      ) as never,
  };
}

type StoreCall = Awaited<ReturnType<typeof openStorePage>>['call'];

/** 合成の Vault (`sample-store-harness.ts` と同じ形)。 */
function syntheticVault(epoch: number, marker: number): Uint8Array {
  const vault = new Uint8Array(14 + 32).fill(marker);
  vault.set([0x46, 0x56, 0x41, 0x55, 1, 1]);
  new DataView(vault.buffer).setBigUint64(6, BigInt(epoch));
  return vault;
}

/** 偽のセッションで開く Vault のロックの名前。 */
const FAKE_LOCK = 'fidelogic-vault-sample:fake';

/**
 * 空の保管先に世代 1 の合成の Vault を置き、偽のセッションで開く。
 *
 * 前準備の結果も確かめる。後の検証の失敗が、前準備の失敗によるものでないことを分かるようにするためである。
 */
async function openFakeOnFirstVault(
  call: StoreCall,
  kind: StoreKind,
  options?: Parameters<StoreHarness['openFake']>[2],
): Promise<number> {
  assert.deepEqual(await call('replaceSequence', kind, [[1, 0xa1, null]]), [
    { failure: null, read: '1:161' },
  ]);
  const id = await call('openFake', kind, FAKE_LOCK, options);
  assert.equal(typeof id, 'number', `偽のセッションで開くことに失敗 (${id})。`);
  return id as number;
}

describeSampleEachEngine('サンプルの保管先', (environment) => {
  for (const kind of STORE_KINDS) {
    test(`${kind}: 空の保管先への作成と、世代が一致する置き換えに成功`, async (context) => {
      const { call } = await openStorePage(environment, context);
      assert.equal(await call('read', kind), null);
      assert.deepEqual(
        await call('replaceSequence', kind, [
          [1, 0xa1, null],
          [2, 0xa2, 1],
          [3, 0xa3, 2],
        ]),
        [
          { failure: null, read: '1:161' },
          { failure: null, read: '2:162' },
          { failure: null, read: '3:163' },
        ],
      );
    });

    test(`${kind}: 世代が一致しない置き換えは、conflict で失敗し内容を変えない`, async (context) => {
      const { call } = await openStorePage(environment, context);
      assert.deepEqual(
        await call('replaceSequence', kind, [
          [1, 0xa1, null],
          // 空であることを求める置き換え (作成の重複)。
          [9, 0xb1, null],
          // 古い世代、新しい世代を前提とした置き換え。
          [2, 0xb2, 0],
          [3, 0xb3, 2],
          // 次の書き込みが、失敗した置き換えの影響を受けないこと。
          [2, 0xa2, 1],
        ]),
        [
          { failure: null, read: '1:161' },
          { failure: 'conflict', read: '1:161' },
          { failure: 'conflict', read: '1:161' },
          { failure: 'conflict', read: '1:161' },
          { failure: null, read: '2:162' },
        ],
      );
    });

    test(`${kind}: 世代が進まない置き換えは、RangeError で失敗し内容を変えない`, async (context) => {
      const { call } = await openStorePage(environment, context);
      assert.deepEqual(
        await call('replaceSequence', kind, [
          [2, 0xa2, null],
          [2, 0xb2, 2],
          [1, 0xb1, 2],
        ]),
        [
          { failure: null, read: '2:162' },
          { failure: 'RangeError', read: '2:162' },
          { failure: 'RangeError', read: '2:162' },
        ],
      );
    });

    test(`${kind}: Vault として読めない値への置き換えは、RangeError で失敗し保管先を空のまま残す`, async (context) => {
      const { call } = await openStorePage(environment, context);
      assert.deepEqual(
        await call(
          'replaceBytes',
          kind,
          new Array<number>(40).fill(0x5a),
          null,
        ),
        { failure: 'RangeError', read: null },
      );
      // 読めない値は、作成の後にも置けない。
      assert.deepEqual(await call('replaceSequence', kind, [[1, 0xa1, null]]), [
        { failure: null, read: '1:161' },
      ]);
      assert.deepEqual(
        await call('replaceBytes', kind, new Array<number>(40).fill(0x5a), 1),
        { failure: 'RangeError', read: '1:161' },
      );
    });

    test(`${kind}: Vault として読めない内容は、読み込みが corrupted、置き換えが conflict で失敗`, async (context) => {
      const { page, call } = await openStorePage(environment, context);
      const garbage = Array.from(new Uint8Array(40).fill(0x5a));
      await writeRawStorage(
        page,
        kind,
        kind === 'indexeddb' ? [garbage] : [garbage, garbage],
      );
      assert.equal(await call('read', kind), '!corrupted');
      assert.deepEqual(await call('replaceSequence', kind, [[1, 0xa1, null]]), [
        { failure: 'conflict', read: '!corrupted' },
      ]);
    });
  }

  test('indexeddb: 同じ世代を前提とした置き換えを同時に行うと、1 つだけが成功', async (context) => {
    const { call } = await openStorePage(environment, context);
    await call('replaceSequence', 'indexeddb', [[1, 0xa1, null]]);
    const { failures, read } = await call('replaceConcurrently', 'indexeddb', [
      [2, 0xa2, 1],
      [2, 0xb2, 1],
    ]);
    // 照合と書き込みが 1 つのトランザクションなので、後のトランザクションは先の書き込みを見る。
    assert.deepEqual([...failures].sort(), ['conflict', null].sort());
    assert.equal(read, failures[0] === null ? '2:162' : '2:178');
  });

  test('opfs: 空の面しか無い保管先は空とみなし、作成に成功', async (context) => {
    const { page, call } = await openStorePage(environment, context);
    // 最初の書き込みが中断し、`getFileHandle` が作った空のファイルだけが残った状態。
    await writeRawStorage(page, 'opfs', [[], null]);
    assert.equal(await call('read', 'opfs'), null);
    assert.deepEqual(await call('replaceSequence', 'opfs', [[1, 0xa1, null]]), [
      { failure: null, read: '1:161' },
    ]);
  });

  test('opfs: 2 つの面に交互に書き込み、新しい世代の面を読む', async (context) => {
    const { page, call } = await openStorePage(environment, context);
    const faces = async (): Promise<(string | null)[]> =>
      (await readRawStorage(page, 'opfs')).map((face) =>
        face === null
          ? null
          : `${new DataView(new Uint8Array(face).buffer).getBigUint64(6)}:${face[14]}`,
      );
    await call('replaceSequence', 'opfs', [[1, 0xa1, null]]);
    assert.deepEqual(await faces(), ['1:161', null]);
    await call('replaceSequence', 'opfs', [[2, 0xa2, 1]]);
    assert.deepEqual(await faces(), ['1:161', '2:162']);
    await call('replaceSequence', 'opfs', [[3, 0xa3, 2]]);
    assert.deepEqual(await faces(), ['3:163', '2:162']);
    assert.equal(await call('read', 'opfs'), '3:163');
    // 面の内容は、Vault と完了の印 (`FVSF`、Vault の長さ、世代。整数はビッグエンディアン) である。
    const [first] = await readRawStorage(page, 'opfs');
    assert.deepEqual(first, [
      ...syntheticVault(3, 0xa3),
      ...[0x46, 0x56, 0x53, 0x46],
      ...[0, 0, 0, 46],
      ...[0, 0, 0, 0, 0, 0, 0, 3],
    ]);
  });

  const older = Array.from(encodeFace(syntheticVault(1, 0xa1)));
  const newer = Array.from(encodeFace(syntheticVault(2, 0xa2)));
  const tornFaces: readonly (readonly [string, number[]])[] = [
    ['印の無い面', newer.slice(0, newer.length - FOOTER_LEN)],
    // 長さと世代は正しく、先頭の `FVSF` だけが異なる面。
    [
      '印の種別が合わない面',
      [
        ...newer.slice(0, newer.length - FOOTER_LEN),
        0x00,
        ...newer.slice(1 - FOOTER_LEN),
      ],
    ],
    ['途中で切れた面', newer.slice(0, 20)],
    ['印の長さに満たない面', newer.slice(0, FOOTER_LEN - 1)],
    // 印は正しく、先頭の Vault のヘッダーの `FVAU` が異なる面。
    ['ヘッダーの壊れた面', [0x00, ...newer.slice(1)]],
    [
      '印の長さが合わない面',
      [...newer.slice(0, 30), ...newer.slice(-FOOTER_LEN)],
    ],
    // 古い内容の上に、新しいヘッダーだけが書かれた面。古い印の世代が残る。
    ['印の世代が合わない面', [...newer.slice(0, 14), ...older.slice(14)]],
    ['空の面', []],
  ];
  for (const [label, torn] of tornFaces) {
    test(`opfs: ${label}は読み飛ばし、もう一方の面を読む`, async (context) => {
      const { page, call } = await openStorePage(environment, context);
      // 壊れた面が 1 番目の場合と、0 番目の場合を順に確かめる。
      for (const tornIndex of [1, 0] as const) {
        const keptIndex = 1 - tornIndex;
        const faces = tornIndex === 1 ? [older, torn] : [torn, older];
        await writeRawStorage(page, 'opfs', faces);
        assert.equal(await call('read', 'opfs'), '1:161');
        // 次の書き込みは、壊れた面を上書きし、完全な面を残す。
        assert.deepEqual(
          await call('replaceSequence', 'opfs', [[2, 0xb2, 1]]),
          [{ failure: null, read: '2:178' }],
        );
        assert.deepEqual(
          (await readRawStorage(page, 'opfs'))[keptIndex],
          older,
        );
      }
    });
  }

  test('ロックは、解放されるまで同じ名前で取得できず、別の名前は取得できる', async (context) => {
    const { call } = await openStorePage(environment, context);
    const first = await call('acquire', 'fidelogic-vault-sample:test');
    assert.notEqual(first, null);
    assert.equal(await call('acquire', 'fidelogic-vault-sample:test'), null);
    const other = await call('acquire', 'fidelogic-vault-sample:other');
    assert.notEqual(other, null);
    // 解放の決着の直後に、同じページから取得できる。
    assert.equal(
      await call(
        'releaseAndAcquire',
        first as number,
        'fidelogic-vault-sample:test',
      ),
      true,
    );
    // 2 回の解放は失敗しない。
    await call('release', other as number);
  });
});

// 作成と保存の手順は、保管先の検査と別の `describe` にする。1 つの `describe` の所要時間を、上限の内側に保つためである。
describeSampleEachEngine('サンプルの作成と保存の手順', (environment) => {
  for (const kind of STORE_KINDS) {
    test(`${kind}: 作成はリカバリーコードを示している間もロックを保持し、パスワードをゼロで上書きして保管`, async (context) => {
      const { call } = await openStorePage(environment, context);
      assert.deepEqual(await call('createFake', kind, FAKE_LOCK), {
        failure: null,
        passwordZeroed: true,
        heldWhilePresenting: true,
        reacquired: true,
        read: '1:209',
      });
    });

    test(`${kind}: 作成は、既に Vault があれば alreadyExists、ロックを取れなければ busy で失敗し、どちらもパスワードをゼロで上書き`, async (context) => {
      const { call } = await openStorePage(environment, context);
      assert.deepEqual(await call('replaceSequence', kind, [[1, 0xa1, null]]), [
        { failure: null, read: '1:161' },
      ]);
      assert.deepEqual(await call('createFake', kind, FAKE_LOCK), {
        failure: 'alreadyExists',
        passwordZeroed: true,
        heldWhilePresenting: null,
        reacquired: true,
        read: '1:161',
      });

      await call('clear', kind);
      const held = await call('acquire', FAKE_LOCK);
      assert.equal(typeof held, 'number', 'ロックの取得に失敗。');
      assert.deepEqual(await call('createFake', kind, FAKE_LOCK), {
        failure: 'busy',
        passwordZeroed: true,
        heldWhilePresenting: null,
        reacquired: false,
        read: null,
      });
      await call('release', held as number);
    });

    test(`${kind}: 保存を続けて呼ぶと 1 つずつ行い、施錠はすべての保存の決着を待ってからロックを解放`, async (context) => {
      const { call } = await openStorePage(environment, context);
      const id = await openFakeOnFirstVault(call, kind);
      // 保存 2 回と施錠を決着を待たずに呼び、施錠の後にもう 1 回保存を呼ぶ。
      // 施錠の決着の直後には、ロックの解放が済んでいる。
      assert.deepEqual(await call('saveAndClose', id, 2), {
        failures: [null, null, null, 'closed'],
        reacquired: true,
      });
      // 2 回目の保存は 1 回目の書き込みの後に読み直す。施錠の時点で、2 回目の書き込みが終わっている。
      assert.deepEqual(await call('events', id), [
        'seal:2',
        'seal:3',
        'lock:3:195',
      ]);
      assert.equal(await call('read', kind), '3:195');
    });

    test(`${kind}: 施錠に失敗しても、ロックを解放`, async (context) => {
      const { call } = await openStorePage(environment, context);
      const id = await openFakeOnFirstVault(call, kind, { lockFails: true });
      assert.deepEqual(await call('close', id), {
        failure: 'Error',
        reacquired: true,
      });
    });

    test(`${kind}: 読み直しの後に別の書き込みが入った保存は conflict で失敗し、以後の保存も保管先を変えない`, async (context) => {
      const { call } = await openStorePage(environment, context);
      const id = await openFakeOnFirstVault(call, kind, {
        interleave: [5, 0xee, 1],
      });
      assert.equal(await call('save', id), 'conflict');
      assert.equal(await call('read', kind), '5:238');
      // セッションの世代は 2 に進んだが、保管先は書き込みの失敗の時の世代 1 ではない。
      assert.equal(await call('save', id), 'conflict');
      assert.equal(await call('read', kind), '5:238');
      assert.deepEqual(await call('events', id), ['seal:2']);
    });

    test(`${kind}: 保存の時に保管先が空なら、conflict で失敗し作り直さない`, async (context) => {
      const { call } = await openStorePage(environment, context);
      const id = await openFakeOnFirstVault(call, kind);
      await call('clear', kind);
      assert.equal(await call('save', id), 'conflict');
      assert.equal(await call('read', kind), null);
      assert.deepEqual(await call('events', id), []);
    });
  }
});
