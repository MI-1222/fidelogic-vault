/**
 * WebAuthn PRF (Slot 1) の API の、本番ビルドの Wasm と `worker_threads` を使う結合テスト。
 *
 * WebAuthn は使わない。PRF の出力は、固定の配列かテストが作った乱数で与える。
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, afterEach, before, describe, mock, test } from "node:test";
import { generatePrfSalt, VaultClient, type VaultSession } from "../src/client.ts";
import { VaultError, type VaultErrorCode } from "../src/errors.ts";
import { createCapturePort, type CapturedWorker } from "./support/capture-port.ts";
import { createScanner } from "./support/residue.ts";
import { createThreadPort, type ThreadPort } from "./support/thread-port.ts";
import { WASM_URL } from "./support/wasm.ts";

const encoder = new TextEncoder();
const text = (value: string) => encoder.encode(value);
const MASTER_PASSWORD = "correct horse battery staple";
const isZero = (value: Uint8Array) => value.every((byte) => byte === 0);

const rejectsVault = (code: VaultErrorCode) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

/** 相互運用のフィクスチャの置き場所。 */
const FIXTURE_DIR = new URL("../../../tests/vectors/interop/", import.meta.url);

/** `fixtures.json` の `v1-prf` の項目のうち、このテストが使う値。 */
interface PrfFixture {
  readonly name: string;
  readonly vault_file: string;
  readonly master_password_input: string;
  readonly prf_secret_hex: string | null;
}

function loadPrfFixture() {
  const document = JSON.parse(readFileSync(new URL("fixtures.json", FIXTURE_DIR), "utf8")) as {
    fixtures: PrfFixture[];
  };
  const fixture = document.fixtures.find((item) => item.name === "v1-prf");
  assert.ok(fixture?.prf_secret_hex, "v1-prf の項目の確認に失敗。");
  return {
    vault: new Uint8Array(readFileSync(new URL(fixture.vault_file, FIXTURE_DIR))),
    password: fixture.master_password_input,
    prf: new Uint8Array(Buffer.from(fixture.prf_secret_hex, "hex")),
  };
}

/**
 * `start` 番目以降の転送した領域の長さを、送信の前と後の組で返す。
 * 送信の後の 0 だけでは、空の領域や別の領域を送った場合と区別できないため、前の長さと組で比べる。
 */
function transfersSince(port: ThreadPort, start: number) {
  return {
    before: port.byteLengthsBeforeSend.slice(start),
    after: port.sentByteLengths.slice(start),
  };
}

/** 長さ 32 の PRF の出力を、乱数で作る。 */
function randomPrf(): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(32));
}

describe("PRF の API と本番の Wasm", { timeout: 180_000 }, () => {
  const ports: ThreadPort[] = [];
  let client: VaultClient;

  before(async () => {
    const module = new WebAssembly.Module(readFileSync(WASM_URL));
    client = await VaultClient.load(
      { module },
      {
        createWorker: () => {
          const port = createThreadPort();
          ports.push(port);
          return port;
        },
      },
    );
  });

  after(() => {
    for (const port of ports) {
      port.terminate();
    }
  });

  /** 新しい Vault を作る。 */
  async function create() {
    let recoveryCode = new Uint8Array(0);
    const created = await client.createVault(text(MASTER_PASSWORD), (code) => {
      recoveryCode = code.slice();
    });
    return { ...created, recoveryCode };
  }

  /** パスワードで解錠して、再認証までを終えたセッションを返す。 */
  async function privileged(vault: Uint8Array): Promise<VaultSession> {
    const session = await client.openVault(vault);
    await session.unlockWithPassword(text(MASTER_PASSWORD));
    await session.reauthWithPassword(text(MASTER_PASSWORD));
    return session;
  }

  /** 保存して施錠し、保存した Vault を返す。 */
  async function sealAndLock(session: VaultSession): Promise<Uint8Array> {
    const sealed = await session.seal(session.metadata.epoch);
    await session.lock();
    return sealed.vault;
  }

  describe("v1-prf.fvl", () => {
    test("施錠中に salt を取り出し、PRF の出力で解錠して、エントリを読める", async () => {
      const { vault, prf } = loadPrfFixture();
      const session = await client.openVault(vault);

      const salt = await session.prfSalt();
      assert.equal(salt.length, 32);
      assert.ok(!isZero(salt));
      // salt は Vault のファイルに平文で入っている。固定の値を返す実装では通らない。
      assert.ok(Buffer.from(vault).includes(Buffer.from(salt)));
      const output = prf.slice();
      await session.unlockWithPrf(output);

      assert.ok(isZero(output));
      assert.equal((await session.listEntries()).length, 3);
      // 解錠した後は、salt を取り出せない。
      await assert.rejects(session.prfSalt(), rejectsVault("invalidState"));
      await assert.rejects(session.unlockWithPrf(prf.slice()), rejectsVault("invalidState"));
      await session.lock();
    });

    test("31 バイト、空、誤った 32 バイトは authenticationFailed で、配列を消去し、続けて正しい出力で解錠できる", async () => {
      const { vault, prf } = loadPrfFixture();
      const session = await client.openVault(vault);
      const port = ports.at(-1);
      assert.ok(port);
      const sent = port.sentByteLengths.length;

      for (const wrong of [prf.slice(0, 31), new Uint8Array(0), randomPrf(), new Uint8Array(32)]) {
        await assert.rejects(session.unlockWithPrf(wrong), rejectsVault("authenticationFailed"));
        assert.ok(isZero(wrong));
      }
      // 失敗しても、セッションは施錠状態のまま使える。
      assert.equal((await session.prfSalt()).length, 32);
      await session.unlockWithPrf(prf.slice());
      assert.equal((await session.listEntries()).length, 3);
      await session.lock();
      // 送った領域は、すべて送信側から切り離されている。
      assert.ok(port.sentByteLengths.every((length) => length === 0));
      // 失敗した 4 回と成功した 1 回は、渡した出力と同じ長さの複製を送っている。
      assert.deepEqual(transfersSince(port, sent), {
        before: [31, 0, 32, 32, 32],
        after: [0, 0, 0, 0, 0],
      });
    });

    test("PRF の出力の複製を転送し、転送した配列の長さは 0 になる", async () => {
      const { vault, prf } = loadPrfFixture();
      const session = await client.openVault(vault);
      const port = ports.at(-1);
      assert.ok(port);
      const sent = port.sentByteLengths.length;

      await session.unlockWithPrf(prf.slice());

      assert.deepEqual(transfersSince(port, sent), { before: [32], after: [0] });
      await session.lock();
    });

    test("PRF で解錠したセッションも、パスワードで再認証すれば Slot 1 を取り除ける", async () => {
      const { vault, prf, password } = loadPrfFixture();
      const session = await client.openVault(vault);
      await session.unlockWithPrf(prf.slice());
      await assert.rejects(session.removePrfSlot(), rejectsVault("invalidState"));
      await session.reauthWithPassword(text(password));
      await session.removePrfSlot();
      const stored = await sealAndLock(session);

      const reopened = await client.openVault(stored);
      await assert.rejects(reopened.prfSalt(), rejectsVault("invalidState"));
      await assert.rejects(
        reopened.unlockWithPrf(prf.slice()),
        rejectsVault("authenticationFailed"),
      );
      await reopened.unlockWithPassword(text(password));
      assert.equal((await reopened.listEntries()).length, 3);
      await reopened.lock();
    });
  });

  describe("新しい Vault", () => {
    test("追加から、保存、読み込み直し、PRF での解錠までに成功し、他のスロットも使える", async () => {
      const created = await create();
      const session = await privileged(created.vault);
      const entryId = await session.upsertEntry({ title: text("銀行") }, { now: 1_700_000_000n });
      const salt = generatePrfSalt();
      const saltBefore = salt.slice();
      const prf = randomPrf();
      const prfBefore = prf.slice();
      const port = ports.at(-1);
      assert.ok(port);
      const sent = port.sentByteLengths.length;

      await session.addPrfSlot(prf, salt);

      assert.ok(isZero(prf));
      assert.deepEqual(salt, saltBefore);
      // 出力と salt の 2 つの領域を送り、どちらも切り離される。
      assert.deepEqual(transfersSince(port, sent), { before: [32, 32], after: [0, 0] });
      const stored = await sealAndLock(session);

      const reopened = await client.openVault(stored);
      assert.deepEqual(await reopened.prfSalt(), saltBefore);
      await reopened.unlockWithPrf(prfBefore.slice());
      assert.deepEqual(
        (await reopened.listEntries()).map((item) => item.entryId),
        [entryId],
      );
      await reopened.lock();

      // Slot 0 と Slot 2 は変わらず使える。
      const byPassword = await client.openVault(stored);
      await byPassword.unlockWithPassword(text(MASTER_PASSWORD));
      await byPassword.lock();
      const byCode = await client.openVault(stored);
      await byCode.unlockWithRecoveryCode(created.recoveryCode.slice());
      await byCode.lock();
    });

    test("Slot 1 の無い Vault では、salt を取り出せない", async () => {
      const created = await create();
      const session = await client.openVault(created.vault);

      await assert.rejects(session.prfSalt(), rejectsVault("invalidState"));
      await assert.rejects(
        session.unlockWithPrf(randomPrf()),
        rejectsVault("authenticationFailed"),
      );
      await session.lock();
    });

    test("再認証の前の追加と削除は invalidState で、出力を消去し、Vault を変えない", async () => {
      const created = await create();
      const session = await client.openVault(created.vault);
      await session.unlockWithPassword(text(MASTER_PASSWORD));
      const prf = randomPrf();

      await assert.rejects(
        session.addPrfSlot(prf, generatePrfSalt()),
        rejectsVault("invalidState"),
      );
      await assert.rejects(session.removePrfSlot(), rejectsVault("invalidState"));

      assert.ok(isZero(prf));
      const stored = await sealAndLock(session);
      const reopened = await client.openVault(stored);
      await assert.rejects(reopened.prfSalt(), rejectsVault("invalidState"));
      await reopened.lock();
    });

    test("長さが不正な出力と salt の追加は invalidParameter で、Vault を変えない", async () => {
      const created = await create();
      const session = await privileged(created.vault);
      const port = ports.at(-1);
      assert.ok(port);
      const sent = port.sentByteLengths.length;
      const short = randomPrf().slice(0, 31);

      await assert.rejects(
        session.addPrfSlot(short, generatePrfSalt()),
        rejectsVault("invalidParameter"),
      );
      await assert.rejects(
        session.addPrfSlot(randomPrf(), generatePrfSalt().slice(0, 31)),
        rejectsVault("invalidParameter"),
      );
      await assert.rejects(
        session.addPrfSlot(randomPrf(), new Uint8Array(33)),
        rejectsVault("invalidParameter"),
      );

      assert.ok(isZero(short));
      // 失敗した 3 回の送信でも、出力と salt の 2 つの領域を送り、すべて切り離される。
      assert.deepEqual(transfersSince(port, sent), {
        before: [31, 32, 32, 31, 32, 33],
        after: Array(6).fill(0),
      });
      // 失敗で再認証は失効せず、正しい追加が続けて通る。
      await session.addPrfSlot(randomPrf(), generatePrfSalt());
      await session.lock();
    });

    test("置き換えた後は、古い出力で解錠できず、新しい出力と salt で解錠できる", async () => {
      const created = await create();
      const first = { prf: randomPrf(), salt: generatePrfSalt() };
      const second = { prf: randomPrf(), salt: generatePrfSalt() };
      let session = await privileged(created.vault);
      await session.addPrfSlot(first.prf.slice(), first.salt);
      const afterFirst = await sealAndLock(session);

      session = await privileged(afterFirst);
      await session.addPrfSlot(second.prf.slice(), second.salt);
      const afterSecond = await sealAndLock(session);

      const reopened = await client.openVault(afterSecond);
      assert.deepEqual(await reopened.prfSalt(), second.salt);
      await assert.rejects(
        reopened.unlockWithPrf(first.prf.slice()),
        rejectsVault("authenticationFailed"),
      );
      await reopened.unlockWithPrf(second.prf.slice());
      await reopened.lock();
    });

    test("登録とは別のパスキーに当たる出力 (並びを逆にした値) は authenticationFailed になる", async () => {
      const created = await create();
      const prf = randomPrf();
      const session = await privileged(created.vault);
      await session.addPrfSlot(prf.slice(), generatePrfSalt());
      const stored = await sealAndLock(session);

      // 登録とは別のパスキーの出力に当たる、別の 32 バイト。
      const reopened = await client.openVault(stored);
      const other = prf.slice().reverse();
      await assert.rejects(reopened.unlockWithPrf(other), rejectsVault("authenticationFailed"));
      await reopened.unlockWithPrf(prf.slice());
      await reopened.lock();
    });

    test("削除の後は、PRF で解錠できず、パスワードで解錠できる。Slot 1 が無い場合の削除は成功", async () => {
      const created = await create();
      const prf = randomPrf();
      let session = await privileged(created.vault);
      await session.addPrfSlot(prf.slice(), generatePrfSalt());
      const withPrf = await sealAndLock(session);

      session = await privileged(withPrf);
      await session.removePrfSlot();
      // もう一度の削除は、Slot 1 が無くても成功し、Vault を変えない。
      await session.removePrfSlot();
      const withoutPrf = await sealAndLock(session);

      const reopened = await client.openVault(withoutPrf);
      await assert.rejects(reopened.prfSalt(), rejectsVault("invalidState"));
      await assert.rejects(
        reopened.unlockWithPrf(prf.slice()),
        rejectsVault("authenticationFailed"),
      );
      await reopened.unlockWithPassword(text(MASTER_PASSWORD));
      await reopened.lock();
    });

    describe("再認証の有効期間", () => {
      afterEach(() => {
        mock.timers.reset();
        mock.restoreAll();
      });

      /** 壁時計を `ms` ミリ秒進めて、経過の通知の応答を待つ。単調時計は進めない。 */
      async function advance(port: ThreadPort, ms: number): Promise<void> {
        const received = port.received.length;
        mock.timers.setTime(Date.now() + ms - 1_000);
        mock.timers.tick(1_000);
        for (let attempt = 0; port.received.length <= received; attempt += 1) {
          assert.ok(attempt < 2_000, "経過の通知の応答の待機に失敗。");
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
      }

      /** 時計を模擬して、解錠と再認証を終えたセッションを返す。窓は 3 秒である。 */
      async function reauthenticated(vault: Uint8Array) {
        mock.timers.enable({ apis: ["setInterval", "Date"], now: 1_000_000 });
        mock.method(performance, "now", () => 0);
        const session = await client.openVault(vault, {
          idleLimitMs: 60_000,
          reauthWindowMs: 3_000,
        });
        const port = ports.at(-1);
        assert.ok(port);
        await session.unlockWithPassword(text(MASTER_PASSWORD));
        await session.reauthWithPassword(text(MASTER_PASSWORD));
        return { session, port };
      }

      test("追加と削除は、窓の中 (2,999 ms) で成功し、窓の外 (3,000 ms) で invalidState になる", async () => {
        const created = await create();

        const inside = await reauthenticated(created.vault);
        await advance(inside.port, 2_999);
        await inside.session.addPrfSlot(randomPrf(), generatePrfSalt());
        await inside.session.lock();
        mock.timers.reset();

        for (const operation of ["add", "remove"] as const) {
          const { session, port } = await reauthenticated(created.vault);
          await advance(port, 3_000);
          const prf = randomPrf();

          await assert.rejects(
            operation === "add"
              ? session.addPrfSlot(prf, generatePrfSalt())
              : session.removePrfSlot(),
            rejectsVault("invalidState"),
          );

          if (operation === "add") {
            assert.ok(isZero(prf));
          }
          await session.lock();
          mock.timers.reset();
        }
      });
    });

    test("singleUseReauth では、追加のたびに再認証が要る", async () => {
      const created = await create();
      const session = await client.openVault(created.vault, { singleUseReauth: true });
      await session.unlockWithPassword(text(MASTER_PASSWORD));
      await session.reauthWithPassword(text(MASTER_PASSWORD));

      await session.addPrfSlot(randomPrf(), generatePrfSalt());
      await assert.rejects(
        session.addPrfSlot(randomPrf(), generatePrfSalt()),
        rejectsVault("invalidState"),
      );
      await assert.rejects(session.removePrfSlot(), rejectsVault("invalidState"));
      await session.lock();
    });
  });
});

describe("PRF の出力の線形メモリの残留", { timeout: 180_000 }, () => {
  const workers: CapturedWorker[] = [];
  let client: VaultClient;

  before(async () => {
    client = await VaultClient.load(
      { module: new WebAssembly.Module(readFileSync(WASM_URL)) },
      { createWorker: () => createCapturePort((worker) => workers.push(worker)) },
    );
  });

  /** 直前の Worker の線形メモリを、PRF の出力で走査する。 */
  function scan(prf: Uint8Array): string[] {
    const memory = workers.at(-1)?.copyMemory();
    assert.ok(memory);
    return createScanner([{ label: "PRF の出力", value: prf }])(memory).map((hit) => hit.label);
  }

  test("走査は、線形メモリに埋め込んだ PRF の出力を検出 (走査の対照)", async () => {
    const { vault } = loadPrfFixture();
    const session = await client.openVault(vault);
    const memory = workers.at(-1)?.copyMemory();
    assert.ok(memory);
    const canary = randomPrf();
    const scanner = createScanner([{ label: "PRF の出力", value: canary }]);
    assert.deepEqual(scanner(memory), []);

    memory.set(canary, 70_000);

    assert.equal(scanner(memory).length > 0, true);
    await session.lock();
  });

  test("解錠の成功と失敗、追加の後の線形メモリに、PRF の出力が残らない", async () => {
    const { vault, prf, password } = loadPrfFixture();

    const session = await client.openVault(vault);
    await session.unlockWithPrf(prf.slice());
    assert.deepEqual(scan(prf), []);
    await session.reauthWithPassword(text(password));
    const added = randomPrf();
    await session.addPrfSlot(added.slice(), generatePrfSalt());
    assert.deepEqual(scan(added), []);
    assert.deepEqual(scan(prf), []);
    await session.lock();

    const failing = await client.openVault(vault);
    const wrong = randomPrf();
    await assert.rejects(
      failing.unlockWithPrf(wrong.slice()),
      rejectsVault("authenticationFailed"),
    );
    assert.deepEqual(scan(wrong), []);
    await failing.lock();
  });
});
