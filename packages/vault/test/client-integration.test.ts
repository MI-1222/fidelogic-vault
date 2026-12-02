/**
 * 本番ビルドの Wasm、実際の入口 `worker.ts`、`worker_threads` を使う、公開の API の結合テスト。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { after, afterEach, before, describe, mock, test } from "node:test";
import { type OpenVaultOptions, VaultClient, type VaultSession } from "../src/client.ts";
import { readVaultMetadata } from "../src/codec.ts";
import { VaultError, type VaultErrorCode } from "../src/errors.ts";
import { SessionWorkerError } from "../src/session-worker.ts";
import { createThreadPort, type ThreadPort } from "./support/thread-port.ts";
import { WASM_URL } from "./support/wasm.ts";

const encoder = new TextEncoder();
const MASTER_PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "Tr0ub4dor&3 but longer";
const text = (value: string) => encoder.encode(value);
const decode = (value: Uint8Array | undefined) => new TextDecoder().decode(value);

const rejectsVault = (code: VaultErrorCode) => (error: unknown) =>
  error instanceof VaultError && error.code === code;

describe("公開の API と本番の Wasm", { timeout: 120_000 }, () => {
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
    // 失敗したテストの Worker が、プロセスを引き止めないようにする。
    for (const port of ports) {
      port.terminate();
    }
  });

  /** 新しい Vault を作り、リカバリーコードの複製とともに返す。 */
  async function create() {
    const password = text(MASTER_PASSWORD);
    let recoveryCode = new Uint8Array(0);
    let passed: Uint8Array | undefined;
    const created = await client.createVault(password, (code) => {
      passed = code;
      recoveryCode = code.slice();
    });
    assert.deepEqual(password, new Uint8Array(password.length));
    assert.ok(passed);
    assert.deepEqual(passed, new Uint8Array(passed.length));
    return { ...created, recoveryCode };
  }

  async function open(vault: Uint8Array, options?: OpenVaultOptions): Promise<VaultSession> {
    return client.openVault(vault, options);
  }

  test("作成から、解錠、追加、取得、更新、削除、保存、読み込み直しまでに成功", async () => {
    const created = await create();
    assert.equal(created.recoveryCode.length, 35);
    assert.deepEqual(created.metadata, readVaultMetadata(created.vault));

    const session = await open(created.vault);
    assert.deepEqual(session.metadata, created.metadata);
    await assert.rejects(session.listEntries(), rejectsVault("invalidState"));
    await assert.rejects(
      session.unlockWithPassword(text("wrong")),
      rejectsVault("authenticationFailed"),
    );
    await session.unlockWithPassword(text(MASTER_PASSWORD));
    assert.deepEqual(await session.listEntries(), []);

    const entryId = await session.upsertEntry(
      {
        title: text("銀行"),
        username: text("Alice"),
        password: text("canary-password"),
        url: text("https://example.com"),
        notes: text("canary-notes"),
      },
      { now: 1_700_000_000n },
    );
    assert.match(entryId, /^[0-9a-f]{32}$/);

    const [entry, ...rest] = await session.listEntries();
    assert.deepEqual(rest, []);
    assert.ok(entry);
    assert.equal(entry.entryId, entryId);
    assert.equal(decode(entry.title), "銀行");
    // ユーザー名は PRECIS の UsernameCaseMapped で小文字にそろう。
    assert.equal(decode(entry.username), "alice");
    assert.equal(decode(entry.url), "https://example.com");
    assert.equal(entry.updatedAt, 1_700_000_000n);
    assert.deepEqual(entry.secretFields, { password: true, totp: false, notes: true });

    let leaked: Uint8Array | undefined;
    const password = await session.withSecretField(entryId, "password", (value) => {
      leaked = value;
      return decode(value);
    });
    assert.equal(password, "canary-password");
    assert.ok(leaked);
    assert.deepEqual(leaked, new Uint8Array(leaked.length));
    await assert.rejects(
      session.withSecretField(entryId, "totp", () => {}),
      rejectsVault("invalidParameter"),
    );

    await session.upsertEntry(
      { password: new Uint8Array(0), totp: text("JBSWY3DPEHPK3PXP") },
      {
        entryId,
        now: 1_700_000_100n,
      },
    );
    const [updated] = await session.listEntries();
    assert.deepEqual(updated?.secretFields, { password: false, totp: true, notes: true });
    assert.equal(updated?.updatedAt, 1_700_000_100n);

    const other = await session.upsertEntry({ title: text("other") });
    await session.deleteEntry(other);
    await assert.rejects(session.deleteEntry(other), rejectsVault("invalidParameter"));

    const epoch = session.metadata.epoch;
    await assert.rejects(session.seal(epoch + 1n), rejectsVault("rollbackDetected"));
    const sealed = await session.seal(epoch);
    assert.equal(sealed.metadata.epoch, epoch + 1n);
    assert.deepEqual(sealed.metadata, readVaultMetadata(sealed.vault));
    assert.deepEqual(session.metadata, sealed.metadata);
    await assert.rejects(session.seal(epoch), rejectsVault("rollbackDetected"));
    await session.lock();

    const reopened = await open(sealed.vault);
    await reopened.unlockWithRecoveryCode(created.recoveryCode);
    const entries = await reopened.listEntries();
    assert.deepEqual(
      entries.map((item) => item.entryId),
      [entryId],
    );
    assert.equal(
      await reopened.withSecretField(entryId, "totp", (value) => decode(value)),
      "JBSWY3DPEHPK3PXP",
    );
    await reopened.close();
  });

  test("形式の誤った Vault の読み込みは executionFailed で、Worker を停止する", async () => {
    const before = ports.length;
    await assert.rejects(open(text("not a vault")), rejectsVault("executionFailed"));
    const port = ports[before];
    assert.ok(port);
    assert.notEqual(port.receivedAtTerminate, undefined);
    await port.exited;
  });

  test("正準化で拒否されるパスワードの作成は invalidParameter になる", async () => {
    await assert.rejects(
      client.createVault(new Uint8Array(0), () => {
        assert.fail("コールバックの呼び出しは想定外。");
      }),
      rejectsVault("invalidParameter"),
    );
  });

  test("await using のスコープを抜けると Worker を停止する", async () => {
    const created = await create();
    const before = ports.length;
    {
      await using session = await open(created.vault);
      await session.unlockWithPassword(text(MASTER_PASSWORD));
    }
    const port = ports[before];
    assert.ok(port);
    assert.notEqual(port.receivedAtTerminate, undefined);
    await port.exited;
  });

  describe("無操作の期限、再認証、パスワードの変更", () => {
    afterEach(() => {
      mock.timers.reset();
      mock.restoreAll();
    });

    /** 条件が成り立つまで待つ。 */
    async function until(condition: () => boolean): Promise<void> {
      const deadline = Date.now() + 10_000;
      // `Date` を模擬している場合も終わるように、回数でも打ち切る。
      for (let attempt = 0; !condition(); attempt += 1) {
        if (attempt > 2_000 || Date.now() > deadline) {
          assert.fail("条件の成立の待機に失敗。");
        }
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
    }

    /**
     * 壁時計を `ms` ミリ秒進めて、経過の通知の応答を待つ。単調時計は進まない。
     * スリープで壁時計だけが進む状況に当たる。`ms` は 1,000 以上にする。
     */
    async function advance(port: ThreadPort, ms: number): Promise<void> {
      const received = port.received.length;
      mock.timers.setTime(Date.now() + ms - 1_000);
      mock.timers.tick(1_000);
      await until(() => port.received.length > received);
    }

    /** 時計を模擬してから、セッションを開いて解錠する。 */
    async function unlockedSession(vault: Uint8Array, options: OpenVaultOptions) {
      mock.timers.enable({ apis: ["setInterval", "Date"], now: 1_000_000 });
      // 単調時計は進めない。実時間の経過 (鍵導出の時間など) が、経過の通知に混ざらないようにする。
      mock.method(performance, "now", () => 0);
      const locked: string[] = [];
      const session = await open(vault, { ...options, onLocked: (reason) => locked.push(reason) });
      const port = ports.at(-1);
      assert.ok(port);
      await session.unlockWithPassword(text(MASTER_PASSWORD));
      return { session, port, locked };
    }

    const closed = (error: unknown) =>
      error instanceof SessionWorkerError && error.code === "closed";

    test("期限の経過で施錠し、Worker を停止して、以後の操作を closed にする", async () => {
      const created = await create();
      const { session, port, locked } = await unlockedSession(created.vault, {
        idleLimitMs: 5_000,
      });
      await advance(port, 4_000);
      assert.deepEqual(await session.listEntries(), []);

      // スリープを模した、壁時計だけの経過。
      await advance(port, 5_000);

      assert.deepEqual(locked, ["expired"]);
      assert.notEqual(port.receivedAtTerminate, undefined);
      await port.exited;
      await assert.rejects(session.listEntries(), closed);
      await session.lock();
    });

    test("操作は無操作の経過を戻し、戻した後の経過だけで施錠する", async () => {
      const created = await create();
      const { session, port, locked } = await unlockedSession(created.vault, {
        idleLimitMs: 5_000,
      });

      await advance(port, 4_000);
      await session.listEntries();
      await advance(port, 4_000);
      await session.listEntries();
      assert.deepEqual(locked, []);

      await advance(port, 5_000);
      assert.deepEqual(locked, ["expired"]);
      await session.lock();
    });

    test("再認証の前のパスワードの変更は invalidState で拒否し、Vault を変えない", async () => {
      const created = await create();
      const { session } = await unlockedSession(created.vault, {});

      await assert.rejects(
        session.changePassword(text(NEW_PASSWORD)),
        rejectsVault("invalidState"),
      );
      const sealed = await session.seal(session.metadata.epoch);
      await session.lock();

      // 拒否された変更は反映されず、古いパスワードのままである。
      const reopened = await open(sealed.vault);
      await assert.rejects(
        reopened.unlockWithPassword(text(NEW_PASSWORD)),
        rejectsVault("authenticationFailed"),
      );
      await reopened.unlockWithPassword(text(MASTER_PASSWORD));
      await reopened.lock();
    });

    test("再認証の有効期間の中は変更でき、期間の外は invalidState で拒否する", async () => {
      const created = await create();
      for (const [elapsed, expected] of [
        [2_999, "success"],
        [3_000, "invalidState"],
      ] as const) {
        const { session, port } = await unlockedSession(created.vault, {
          idleLimitMs: 60_000,
          reauthWindowMs: 3_000,
        });
        await session.reauthWithPassword(text(MASTER_PASSWORD));
        await advance(port, elapsed);

        const change = session.changePassword(text(NEW_PASSWORD));
        if (expected === "success") {
          await change;
        } else {
          await assert.rejects(change, rejectsVault("invalidState"));
        }
        await session.lock();
        mock.timers.reset();
      }
    });

    test("誤ったパスワードでの再認証は authenticationFailed で、変更を許可しない", async () => {
      const created = await create();
      const { session } = await unlockedSession(created.vault, {});

      await assert.rejects(
        session.reauthWithPassword(text("wrong password")),
        rejectsVault("authenticationFailed"),
      );
      await assert.rejects(
        session.changePassword(text(NEW_PASSWORD)),
        rejectsVault("invalidState"),
      );
      assert.deepEqual(await session.listEntries(), []);
      await session.lock();
    });

    test("再認証の連続失敗が上限に達すると施錠し、Worker を停止する。成功は失敗数を戻す", async () => {
      const created = await create();
      const { session, port, locked } = await unlockedSession(created.vault, {
        maxReauthFailures: 2,
      });
      const wrong = () => session.reauthWithPassword(text("wrong password"));

      await assert.rejects(wrong(), rejectsVault("authenticationFailed"));
      await session.reauthWithPassword(text(MASTER_PASSWORD));
      await assert.rejects(wrong(), rejectsVault("authenticationFailed"));
      assert.deepEqual(locked, []);
      assert.deepEqual(await session.listEntries(), []);

      await assert.rejects(wrong(), rejectsVault("authenticationFailed"));

      assert.deepEqual(locked, ["expired"]);
      assert.notEqual(port.receivedAtTerminate, undefined);
      await port.exited;
      await assert.rejects(session.listEntries(), closed);
      await session.lock();
    });

    test("再認証の後のパスワードの変更から、保存、読み込み直し、新しいパスワードでの解錠までに成功", async () => {
      const created = await create();
      const { session } = await unlockedSession(created.vault, {});
      const entryId = await session.upsertEntry(
        { title: text("銀行"), password: text("canary-password") },
        { now: 1_700_000_000n },
      );

      await session.reauthWithPassword(text(MASTER_PASSWORD));
      const newPassword = text(NEW_PASSWORD);
      await session.changePassword(newPassword);
      assert.deepEqual(newPassword, new Uint8Array(newPassword.length));
      const sealed = await session.seal(session.metadata.epoch);
      await session.lock();

      const reopened = await open(sealed.vault);
      await assert.rejects(
        reopened.unlockWithPassword(text(MASTER_PASSWORD)),
        rejectsVault("authenticationFailed"),
      );
      await reopened.unlockWithPassword(text(NEW_PASSWORD));
      assert.equal(
        await reopened.withSecretField(entryId, "password", (value) => decode(value)),
        "canary-password",
      );
      await reopened.lock();

      // リカバリーコードは、変更の前と同じものが使える。
      const byCode = await open(sealed.vault);
      await byCode.unlockWithRecoveryCode(created.recoveryCode);
      assert.deepEqual(
        (await byCode.listEntries()).map((item) => item.entryId),
        [entryId],
      );
      await byCode.lock();

      // 変更の前に保管した Vault は、古いパスワードで解錠できる。
      const previous = await open(created.vault);
      await previous.unlockWithPassword(text(MASTER_PASSWORD));
      await previous.lock();
    });

    test("リカバリーコードでの再認証の後に、パスワードを変えられる", async () => {
      const created = await create();
      const { session } = await unlockedSession(created.vault, {});

      await assert.rejects(
        session.reauthWithRecoveryCode(text("FLZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZW10")),
        rejectsVault("authenticationFailed"),
      );
      await session.reauthWithRecoveryCode(created.recoveryCode.slice());
      await session.changePassword(text(NEW_PASSWORD));
      const sealed = await session.seal(session.metadata.epoch);
      await session.lock();

      const reopened = await open(sealed.vault);
      await reopened.unlockWithPassword(text(NEW_PASSWORD));
      await reopened.lock();
    });

    test("singleUseReauth では、変更のたびに再認証が要る", async () => {
      const created = await create();
      const { session } = await unlockedSession(created.vault, { singleUseReauth: true });

      await session.reauthWithPassword(text(MASTER_PASSWORD));
      await session.changePassword(text(NEW_PASSWORD));
      await assert.rejects(
        session.changePassword(text(MASTER_PASSWORD)),
        rejectsVault("invalidState"),
      );

      await session.reauthWithPassword(text(NEW_PASSWORD));
      await session.changePassword(text(MASTER_PASSWORD));
      await session.lock();
    });

    test("lock は見張りを止め、期限の通知を送らない", async () => {
      const created = await create();
      const { session, port, locked } = await unlockedSession(created.vault, {
        idleLimitMs: 5_000,
      });
      await session.lock();
      const received = port.received.length;

      mock.timers.setTime(Date.now() + 60_000);
      mock.timers.tick(5_000);
      await new Promise((resolve) => setTimeout(resolve, 20));

      assert.equal(port.received.length, received);
      assert.deepEqual(locked, []);
    });
  });
});
