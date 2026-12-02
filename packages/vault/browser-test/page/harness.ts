/**
 * テストのページで動くスクリプト。公開の API を実ブラウザで操作し、観測した結果を返す。
 *
 * 判定は Node.js のテストが行い、ここでは値を集めるだけにする。
 * 戻り値は、テストへ渡せるように、文字列、数値、真偽値、配列、オブジェクトで組み立てる。
 * 扱うパスワードとリカバリーコードは、テスト専用で秘密ではない。
 */
import type {
  SecretFieldName,
  VaultClient,
  VaultClientOptions,
  VaultSession,
} from "../../src/index.ts";
import type { CspProbe } from "./csp-probe.ts";

type Sdk = typeof import("../../src/index.ts");
type Webauthn = typeof import("../../src/webauthn.ts");

/** 送出された例外の名前と、SDK の固定のコード。コードの無い例外は `null`。 */
export interface Failure {
  readonly name: string;
  readonly code: string | null;
}

/** 一覧の 1 件と、その秘密のフィールドの値。文字列は UTF-8 として復号した値。 */
export interface ObservedEntry {
  readonly id: string;
  readonly title?: string;
  readonly username?: string;
  readonly url?: string;
  readonly updatedAt?: string;
  readonly password?: string;
  readonly totp?: string;
  readonly notes?: string;
}

/** メインスレッドの監視の結果。 */
export interface Monitoring {
  /** タイマーの実行の間隔の最大値 (ミリ秒)。 */
  readonly maxGapMs: number;
  /** 最大の間隔の始まりと終わりの区間の名前。区間をまたぐ場合は `始まり → 終わり` の形。 */
  readonly maxGapPhase: string;
  /** 監視の全体で、タイマーが実行された回数。 */
  readonly ticks: number;
  /** `longtask` の所要時間 (ミリ秒)。対応しないエンジンは `null`。 */
  readonly longTasks: number[] | null;
}

/** パスワードの変更で使う、テスト専用の新しいパスワード。 */
const NEW_PASSWORD = "changed password for browser";
const SECRET_FIELDS: readonly SecretFieldName[] = ["password", "totp", "notes"];
/** 故障を起こす Worker が、実行を続けている間に通知を送るチャンネル。 */
const LIVENESS_CHANNEL = "fidelogic-fault-liveness";
/** 監視する操作の前後に置く、操作の無い時間 (ミリ秒)。 */
const MONITOR_MARGIN_MS = 200;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const text = (value: string) => encoder.encode(value);
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** CSP の違反のイベントが届くのを待つ時間 (ミリ秒)。イベントは、違反した操作より後のタスクで届く。 */
const VIOLATION_SETTLE_MS = 100;

/**
 * このページで起きた CSP の違反。Worker の中の違反は含まない。
 * Wasm のコンパイルの拒否は、WebKit では違反として通知されない。
 */
const violations: string[] = [];
document.addEventListener("securitypolicyviolation", (event) => {
  violations.push(`${event.violatedDirective} ${event.blockedURI}`);
});

let livenessCount = 0;
new BroadcastChannel(LIVENESS_CHANNEL).onmessage = (): void => {
  livenessCount += 1;
};

/** 配信された SDK の入口を読み込む。 */
function loadSdk(): Promise<Sdk> {
  return import(new URL("./sdk/index.js", import.meta.url).href) as Promise<Sdk>;
}

/** 配信された WebAuthn の補助を読み込む。 */
function loadWebauthn(): Promise<Webauthn> {
  return import(new URL("./sdk/webauthn.js", import.meta.url).href) as Promise<Webauthn>;
}

/** 既定の URL の `vault.wasm` を読み込み、クライアントを作る。 */
async function loadClient(integrity: string, options?: VaultClientOptions): Promise<VaultClient> {
  const sdk = await loadSdk();
  return sdk.VaultClient.load({ integrity }, options);
}

/** 失敗を {@link Failure} にする。成功した場合は `null`。 */
async function failureOf(operation: PromiseLike<unknown>): Promise<Failure | null> {
  try {
    await operation;
    return null;
  } catch (error) {
    const { name, code } = error as { name?: unknown; code?: unknown };
    return { name: String(name), code: typeof code === "string" ? code : null };
  }
}

async function fetchFixture(name = "native.fvl"): Promise<Uint8Array<ArrayBuffer>> {
  const response = await fetch(new URL(`./fixtures/${name}`, import.meta.url));
  if (!response.ok) {
    throw new Error("フィクスチャの取得に失敗しました。");
  }
  return new Uint8Array(await response.arrayBuffer());
}

/** 解錠済みのセッションから、全エントリと秘密のフィールドの値を読む。 */
async function readEntries(session: VaultSession): Promise<ObservedEntry[]> {
  const entries: ObservedEntry[] = [];
  for (const summary of await session.listEntries()) {
    const entry: Record<string, string> = { id: summary.entryId };
    for (const name of ["title", "username", "url"] as const) {
      const value = summary[name];
      if (value !== undefined) {
        entry[name] = decoder.decode(value);
      }
    }
    if (summary.updatedAt !== undefined) {
      entry["updatedAt"] = String(summary.updatedAt);
    }
    for (const field of SECRET_FIELDS) {
      if (summary.secretFields[field]) {
        entry[field] = await session.withSecretField(summary.entryId, field, (value) =>
          decoder.decode(value),
        );
      }
    }
    entries.push(entry as unknown as ObservedEntry);
  }
  return entries;
}

/** 監視する操作が使う、監視の状態の口。 */
interface MonitorProbe {
  /** これまでにタイマーが実行された回数。 */
  ticks(): number;
  /** 以降の処理の区間の名前を切り替える。 */
  enter(phase: string): void;
}

/**
 * `operation` の実行中のメインスレッドを監視する。
 *
 * すべてのエンジンで、連続するタイマーの実行の間隔を測る。`longtask` に対応するエンジンでは、あわせて記録する。
 * タイマーの間隔は SDK の処理に限らず、このページのすべての処理と実行環境の遅れを含む。
 *
 * @param operation 監視する操作。`probe.enter` で区間の名前を切り替える。
 */
async function monitor<T>(
  operation: (probe: MonitorProbe) => Promise<T>,
): Promise<[T, Monitoring]> {
  const longTasks: number[] = [];
  const record = (entries: PerformanceEntryList): void => {
    longTasks.push(...entries.map((entry) => entry.duration));
  };
  let observer: PerformanceObserver | undefined;
  if (PerformanceObserver.supportedEntryTypes.includes("longtask")) {
    observer = new PerformanceObserver((list) => record(list.getEntries()));
    observer.observe({ entryTypes: ["longtask"] });
  }
  let maxGapMs = 0;
  let maxGapPhase = "";
  let phase = "監視の開始";
  let lastPhase = phase;
  let ticks = 0;
  let active = true;
  let last = performance.now();
  const tick = (): void => {
    const now = performance.now();
    if (now - last > maxGapMs) {
      maxGapMs = now - last;
      maxGapPhase = lastPhase === phase ? phase : `${lastPhase} → ${phase}`;
    }
    last = now;
    lastPhase = phase;
    ticks += 1;
    if (active) {
      setTimeout(tick, 0);
    }
  };
  setTimeout(tick, 0);
  await sleep(MONITOR_MARGIN_MS);
  const result = await operation({
    ticks: () => ticks,
    enter: (name) => {
      phase = name;
    },
  });
  phase = "監視の終了";
  await sleep(MONITOR_MARGIN_MS);
  active = false;
  if (observer !== undefined) {
    record(observer.takeRecords());
    observer.disconnect();
  }
  return [
    result,
    { maxGapMs, maxGapPhase, ticks, longTasks: observer === undefined ? null : longTasks },
  ];
}

/** 無操作の期限と再認証のテストが指定する、`openVault` の設定。 */
export interface GuardOptions {
  readonly idleLimitMs?: number;
  readonly reauthWindowMs?: number;
  readonly maxReauthFailures?: number;
  readonly lockOnHidden?: boolean;
}

/** 無操作の期限と再認証のテストで、操作の間に保つセッション。 */
let guarded:
  | {
      client: VaultClient;
      session: VaultSession;
      locked: string[];
      masterPassword: string;
    }
  | undefined;

/** {@link guarded} を返す。無い場合は、操作の順序の誤りとして失敗する。 */
function guardedState(): NonNullable<typeof guarded> {
  if (guarded === undefined) {
    throw new Error("セッションの作成の前に呼び出したことが原因で失敗しました。");
  }
  return guarded;
}

/** Worker へ転送した、PRF の出力を含む要求の記録。送信の直後の、転送元の領域の長さを持つ。 */
export interface TransferRecord {
  readonly op: string;
  /** 送信の前の長さ。空の領域を送った場合に、送信の後の 0 と区別するために記録する。 */
  readonly sentByteLengths: number[];
  /** 送信の後の長さ。転送で切り離されると 0 になる。 */
  readonly byteLengths: number[];
}

/**
 * `Worker.prototype.postMessage` を包み、PRF の出力を含む要求 (`unlockPrf`、`addPrfSlot`) の転送を記録する。
 * 転送された `ArrayBuffer` は、送信側で切り離されて長さが 0 になる。
 */
function recordTransfers(): TransferRecord[] {
  const records: TransferRecord[] = [];
  const original = Worker.prototype.postMessage;
  Object.defineProperty(Worker.prototype, "postMessage", {
    configurable: true,
    value(this: Worker, message: unknown, transfer: Transferable[] = []): void {
      const sentByteLengths = transfer.map((item) => (item as ArrayBuffer).byteLength);
      (original as (message: unknown, transfer: Transferable[]) => void).call(
        this,
        message,
        transfer,
      );
      const op = (message as { op?: unknown } | null)?.op;
      if (op === "unlockPrf" || op === "addPrfSlot") {
        records.push({
          op,
          sentByteLengths,
          byteLengths: transfer.map((item) => (item as ArrayBuffer).byteLength),
        });
      }
    },
  });
  return records;
}

/** 長さを保ったまま、すべて 0 であること。切り離されて空になった配列は含めない。 */
const isZero = (value: Uint8Array): boolean =>
  value.length > 0 && value.every((byte) => byte === 0);

function fromHex(hex: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
}

/** パスキーの登録の結果。 */
interface Registration {
  readonly credential: PublicKeyCredential;
  /** `create()` が出力を返さず、`get()` で評価した場合は `true`。 */
  readonly evaluatedByGet: boolean;
  /** PRF の出力。ブラウザが返した領域を指す。 */
  readonly output: Uint8Array;
  /** 出力を取り出した結果 (`create()` か `get()`)。消去がブラウザの領域に届いたかを、取り出し直して確かめるために持つ。 */
  readonly source: PublicKeyCredential;
}

/** `navigator.credentials` の呼び出しに渡された、WebAuthn の補助が決める指定の記録。 */
interface CredentialCall {
  readonly op: "create" | "get";
  /** `create()` は `authenticatorSelection.userVerification`、`get()` は `userVerification`。 */
  readonly userVerification: string | undefined;
  /** `extensions.prf.eval.first` の長さ。 */
  readonly saltLength: number | undefined;
}

/** `navigator.credentials.create()` と `get()` を包み、渡された指定を記録する。呼び出しの結果は変えない。 */
function recordCredentialCalls(): CredentialCall[] {
  const calls: CredentialCall[] = [];
  const { credentials } = navigator;
  for (const op of ["create", "get"] as const) {
    const original = credentials[op].bind(credentials) as (
      options?: CredentialCreationOptions & CredentialRequestOptions,
    ) => Promise<Credential | null>;
    Object.defineProperty(credentials, op, {
      configurable: true,
      value(
        options?: CredentialCreationOptions & CredentialRequestOptions,
      ): Promise<Credential | null> {
        const publicKey = options?.publicKey as
          | (Partial<PublicKeyCredentialCreationOptions & PublicKeyCredentialRequestOptions> & {
              extensions?: { prf?: { eval?: { first?: BufferSource } } };
            })
          | undefined;
        calls.push({
          op,
          userVerification:
            op === "create"
              ? publicKey?.authenticatorSelection?.userVerification
              : publicKey?.userVerification,
          saltLength: publicKey?.extensions?.prf?.eval?.first?.byteLength,
        });
        return original(options);
      },
    });
  }
  return calls;
}

/** 解錠の指定を作って `get()` を呼び、PRF の出力を取り出す。 */
async function evaluateWithGet(
  helper: Webauthn,
  credentialId: BufferSource,
  salt: Uint8Array,
): Promise<{ assertion: PublicKeyCredential; output: Uint8Array | undefined }> {
  // 補助は渡した型を保つ。リテラルの型を保つため、型を付けた変数で渡す。
  const request: PublicKeyCredentialRequestOptions = {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rpId: location.hostname,
    allowCredentials: [{ type: "public-key", id: credentialId }],
  };
  const assertion = (await navigator.credentials.get({
    publicKey: helper.prfGetOptions(request, salt),
  })) as PublicKeyCredential;
  return { assertion, output: helper.readPrfOutput(assertion) };
}

/**
 * パスキーを登録し、PRF の出力を得る。`create()` が出力を返さない場合は、同じ salt で `get()` を呼ぶ。
 * 別のパスキーは、`userByte` で区別する。
 *
 * @param withoutCreateOutput `true` の場合、`create()` の結果から PRF の出力を取り除く。
 *   出力を返さない認証器を模し、`get()` で評価する経路を実際の `get()` で確かめるために使う。
 */
async function registerPasskey(
  helper: Webauthn,
  salt: Uint8Array,
  userByte: number,
  withoutCreateOutput: boolean,
): Promise<Registration> {
  const registration: PublicKeyCredentialCreationOptions = {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { name: "browser test", id: location.hostname },
    user: {
      id: new Uint8Array(8).fill(userByte),
      name: `user${userByte}`,
      displayName: `user${userByte}`,
    },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { residentKey: "preferred" },
  };
  const credential = (await navigator.credentials.create({
    publicKey: helper.prfCreateOptions(registration, salt),
  })) as PublicKeyCredential;
  if (withoutCreateOutput) {
    Object.defineProperty(credential, "getClientExtensionResults", {
      value: () => ({ prf: { enabled: true } }),
    });
  }
  const created = helper.readPrfOutput(credential);
  if (created !== undefined) {
    return { credential, evaluatedByGet: false, output: created, source: credential };
  }
  const { assertion, output } = await evaluateWithGet(helper, credential.rawId, salt);
  if (output === undefined) {
    throw new Error("PRF の出力の取得に失敗しました。");
  }
  return { credential, evaluatedByGet: true, output, source: assertion };
}

/** 故障の前後で同じページの状態を使うための、クライアントとセッション。 */
let faulted: { client: VaultClient; session: VaultSession } | undefined;

const operations = {
  /** このページで起きた CSP の違反を返す。 */
  async violations(): Promise<string[]> {
    await sleep(VIOLATION_SETTLE_MS);
    return violations;
  },

  /** 違反の記録の対照として、CSP が拒否する画像の読み込みを行い、記録された違反を返す。 */
  async provokeViolation(): Promise<string[]> {
    new Image().src = new URL("./blocked.png", import.meta.url).href;
    for (let attempt = 0; attempt < 500 && violations.length === 0; attempt += 1) {
      await sleep(10);
    }
    return violations;
  },

  /** `worker.js` の URL で Worker を起動し、CSP を調べるスクリプトの通知を受け取る。 */
  probeWorkerCsp(): Promise<CspProbe> {
    return new Promise((resolve, reject) => {
      const worker = new Worker(new URL("./sdk/worker.js", import.meta.url), { type: "module" });
      worker.onmessage = (event: MessageEvent<CspProbe>): void => {
        worker.terminate();
        resolve(event.data);
      };
      worker.onerror = (): void => {
        worker.terminate();
        reject(new Error("確認用の Worker の起動に失敗しました。"));
      };
    });
  },

  /** モジュールの読み込みと、使われたコンパイルの経路を観測する。 */
  async load(integrity: string) {
    const calls = { compileStreaming: 0, compile: 0 };
    for (const name of ["compileStreaming", "compile"] as const) {
      const original = WebAssembly[name] as (source: unknown) => Promise<WebAssembly.Module>;
      Object.defineProperty(WebAssembly, name, {
        configurable: true,
        value: (source: unknown) => {
          calls[name] += 1;
          return original(source);
        },
      });
    }
    return { failure: await failureOf(loadClient(integrity)), calls };
  },

  /** 公開の API で、作成から施錠、保存した Vault の読み込み直しまでを行う。 */
  async flow(integrity: string, masterPassword: string) {
    const client = await loadClient(integrity);
    let recoveryCode = new Uint8Array(0);
    const created = await client.createVault(text(masterPassword), (code) => {
      recoveryCode = code.slice();
    });
    const recoveryCodeLength = recoveryCode.length;

    const session = await client.openVault(created.vault);
    const listWhileLocked = await failureOf(session.listEntries());
    const wrongPassword = await failureOf(session.unlockWithPassword(text("wrong password")));
    await session.unlockWithPassword(text(masterPassword));
    const kept = await session.upsertEntry(
      {
        title: text("メール"),
        username: text("alice@example.com"),
        password: text("pässwörd-例え"),
        url: text("https://mail.example.com/"),
        totp: text("otpauth://totp/example?secret=JBSWY3DPEHPK3PXP"),
        notes: text("1 行目\n2 行目"),
      },
      { now: 100n },
    );
    const removed = await session.upsertEntry({ title: text("削除の対象") }, { now: 200n });
    const updated = await session.upsertEntry(
      { title: text("改名") },
      { entryId: kept, now: 300n },
    );
    await session.deleteEntry(removed);
    const entries = await readEntries(session);
    const sealed = await session.seal(created.metadata.epoch);
    const staleSeal = await failureOf(session.seal(created.metadata.epoch));
    await session.lock();
    const listAfterLock = await failureOf(session.listEntries());

    const reopened = await client.openVault(sealed.vault);
    await reopened.unlockWithRecoveryCode(recoveryCode);
    const reopenedEntries = await readEntries(reopened);
    await reopened.lock();

    return {
      recoveryCodeLength,
      listWhileLocked,
      wrongPassword,
      kept,
      updated,
      entries,
      createdEpoch: String(created.metadata.epoch),
      sealedEpoch: String(sealed.metadata.epoch),
      staleSeal,
      listAfterLock,
      reopenedEntries,
    };
  },

  /** 配信した相互運用フィクスチャを、マスターパスワードで解錠して読む。 */
  async readFixture(integrity: string, masterPassword: string): Promise<ObservedEntry[]> {
    const client = await loadClient(integrity);
    const session = await client.openVault(await fetchFixture());
    await session.unlockWithPassword(text(masterPassword));
    const entries = await readEntries(session);
    await session.lock();
    return entries;
  },

  /**
   * Slot 1 を持つ相互運用フィクスチャを、PRF の出力で解錠して読む。
   * 解錠の前に、31 バイトと誤った 32 バイトの出力での失敗と、渡した配列の消去を観測する。
   */
  async prfFixture(integrity: string, prfHex: string) {
    const client = await loadClient(integrity);
    const transfers = recordTransfers();
    const session = await client.openVault(await fetchFixture("prf.fvl"));
    const salt = await session.prfSalt();
    const prf = fromHex(prfHex);
    const wrong = prf.slice().reverse();
    const attempts = [];
    for (const [label, input] of [
      ["31 バイト", prf.slice(0, 31)],
      ["誤った 32 バイト", wrong],
    ] as const) {
      attempts.push({
        label,
        failure: await failureOf(session.unlockWithPrf(input)),
        wiped: isZero(input),
      });
    }
    const correct = prf.slice();
    const unlock = await failureOf(session.unlockWithPrf(correct));
    const entries = await readEntries(session);
    const saltAfterUnlock = await failureOf(session.prfSalt());
    await session.lock();
    return {
      saltLength: salt.length,
      attempts,
      unlock,
      correctWiped: isZero(correct),
      entries,
      saltAfterUnlock,
      transfers,
    };
  },

  /**
   * 新しい Vault で、再認証の前と後の Slot 1 の追加、保存、読み込み直し、PRF での解錠を行う。
   * 別の PRF の出力での失敗と、パスワードでの解錠も観測する。
   */
  async prfRoundTrip(integrity: string, masterPassword: string) {
    const sdk = await loadSdk();
    const client = await sdk.VaultClient.load({ integrity });
    const transfers = recordTransfers();
    const created = await client.createVault(text(masterPassword), () => {});
    const session = await client.openVault(created.vault);
    await session.unlockWithPassword(text(masterPassword));
    await session.upsertEntry(
      { title: text("kept entry"), password: text("kept secret") },
      { now: 1n },
    );
    const salt = sdk.generatePrfSalt();
    const prf = crypto.getRandomValues(new Uint8Array(32));

    const early = prf.slice();
    const addBeforeReauth = await failureOf(session.addPrfSlot(early, salt));
    const earlyWiped = isZero(early);
    await session.reauthWithPassword(text(masterPassword));
    const registered = prf.slice();
    const add = await failureOf(session.addPrfSlot(registered, salt));
    const registeredWiped = isZero(registered);
    const sealed = await session.seal(session.metadata.epoch);
    await session.lock();

    const reopened = await client.openVault(sealed.vault);
    const reopenedSalt = await reopened.prfSalt();
    const saltMatches =
      reopenedSalt.length === salt.length &&
      reopenedSalt.every((byte, index) => byte === salt[index]);
    const other = crypto.getRandomValues(new Uint8Array(32));
    const wrong = await failureOf(reopened.unlockWithPrf(other));
    const unlock = await failureOf(reopened.unlockWithPrf(prf.slice()));
    const entries = unlock === null ? await readEntries(reopened) : null;
    await reopened.lock();

    const byPassword = await client.openVault(sealed.vault);
    const passwordUnlock = await failureOf(byPassword.unlockWithPassword(text(masterPassword)));
    await byPassword.lock();

    return {
      addBeforeReauth,
      earlyWiped,
      add,
      registeredWiped,
      saltMatches,
      wrong,
      otherWiped: isZero(other),
      unlock,
      entries,
      passwordUnlock,
      transfers,
    };
  },

  /**
   * Slot 1 を持つ Vault で、再認証の前と後の Slot 1 の削除、保存、開き直しを行う。
   * 削除の前に、salt の取得と PRF での解錠で、Slot 1 の存在を確かめる。
   * 削除の後は、PRF での解錠の失敗、salt の取得の失敗、パスワードとリカバリーコードでの解錠、
   * 削除の前と同じエントリの読み出しを観測する。
   */
  async prfRemoveRoundTrip(integrity: string, masterPassword: string) {
    const sdk = await loadSdk();
    const client = await sdk.VaultClient.load({ integrity });
    const transfers = recordTransfers();
    let recoveryCode = new Uint8Array(0);
    const created = await client.createVault(text(masterPassword), (code) => {
      recoveryCode = code.slice();
    });
    const salt = sdk.generatePrfSalt();
    const prf = crypto.getRandomValues(new Uint8Array(32));

    const withPrfSession = await client.openVault(created.vault);
    await withPrfSession.unlockWithPassword(text(masterPassword));
    await withPrfSession.upsertEntry(
      { title: text("kept entry"), password: text("kept secret") },
      { now: 1n },
    );
    await withPrfSession.upsertEntry(
      { title: text("second entry"), password: text("second secret") },
      { now: 2n },
    );
    await withPrfSession.reauthWithPassword(text(masterPassword));
    await withPrfSession.addPrfSlot(prf.slice(), salt);
    const withPrf = await withPrfSession.seal(withPrfSession.metadata.epoch);
    await withPrfSession.lock();

    // 削除の前は、Slot 1 の salt を取得でき、PRF で解錠できる。
    const session = await client.openVault(withPrf.vault);
    const saltBeforeRemoval = await session.prfSalt();
    const saltMatches =
      saltBeforeRemoval.length === salt.length &&
      saltBeforeRemoval.every((byte, index) => byte === salt[index]);
    const prfBeforeRemoval = await failureOf(session.unlockWithPrf(prf.slice()));
    const entriesBeforeRemoval = prfBeforeRemoval === null ? await readEntries(session) : null;
    const removeBeforeReauth = await failureOf(session.removePrfSlot());
    await session.reauthWithPassword(text(masterPassword));
    const remove = await failureOf(session.removePrfSlot());
    // 2 回目の削除は、Slot 1 が無い状態で呼ぶ。
    const removeAgain = await failureOf(session.removePrfSlot());
    const removed = await session.seal(session.metadata.epoch);
    await session.lock();

    const reopened = await client.openVault(removed.vault);
    const saltAfterRemoval = await failureOf(reopened.prfSalt());
    const old = prf.slice();
    const prfAfterRemoval = await failureOf(reopened.unlockWithPrf(old));
    const passwordUnlock = await failureOf(reopened.unlockWithPassword(text(masterPassword)));
    const entries = passwordUnlock === null ? await readEntries(reopened) : null;
    await reopened.lock();

    const byRecovery = await client.openVault(removed.vault);
    const recoveryUnlock = await failureOf(byRecovery.unlockWithRecoveryCode(recoveryCode));
    const recoveryEntries = recoveryUnlock === null ? await readEntries(byRecovery) : null;
    await byRecovery.lock();

    return {
      saltMatches,
      prfBeforeRemoval,
      entriesBeforeRemoval,
      removeBeforeReauth,
      remove,
      removeAgain,
      saltAfterRemoval,
      prfAfterRemoval,
      oldWiped: isZero(old),
      passwordUnlock,
      entries,
      recoveryUnlock,
      recoveryEntries,
      transfers,
    };
  },

  /**
   * 実際の `navigator.credentials` (仮想認証器) で、パスキーの登録から、Slot 1 の追加、保存、開き直し、
   * PRF での解錠までを行う。補助 (`@fidelogic/vault/webauthn`) を通して、指定を作り、出力を取り出す。
   *
   * 仮想認証器は、ページを開く前に、テストが CDP で足しておく。
   */
  async passkeyRoundTrip(integrity: string, masterPassword: string, withoutCreateOutput: boolean) {
    const sdk = await loadSdk();
    const helper = await loadWebauthn();
    const client = await sdk.VaultClient.load({ integrity });
    const support = await helper.probePrfSupport();
    const transfers = recordTransfers();
    const calls = recordCredentialCalls();
    const created = await client.createVault(text(masterPassword), () => {});
    const session = await client.openVault(created.vault);
    await session.unlockWithPassword(text(masterPassword));
    await session.upsertEntry(
      { title: text("kept entry"), password: text("kept secret") },
      { now: 1n },
    );
    await session.reauthWithPassword(text(masterPassword));

    const salt = sdk.generatePrfSalt();
    const registration = await registerPasskey(helper, salt, 1, withoutCreateOutput);
    const outputLength = registration.output.length;
    const registeredCopy = registration.output.slice();
    await session.addPrfSlot(registration.output, salt);
    // 登録に使った出力が消えると、ブラウザが返した領域も消える。
    const registeredRead = helper.readPrfOutput(registration.source);
    const registeredWiped = registeredRead !== undefined && isZero(registeredRead);
    const sealed = await session.seal(session.metadata.epoch);
    await session.lock();

    const reopened = await client.openVault(sealed.vault);
    const reopenedSalt = await reopened.prfSalt();
    const saltMatches =
      reopenedSalt.length === salt.length &&
      reopenedSalt.every((byte, index) => byte === salt[index]);
    const evaluated = await evaluateWithGet(helper, registration.credential.rawId, reopenedSalt);
    const unlockOutput = evaluated.output;
    const getMatchesRegistration =
      unlockOutput !== undefined &&
      unlockOutput.length === registeredCopy.length &&
      unlockOutput.every((byte, index) => byte === registeredCopy[index]);
    const unlock =
      unlockOutput === undefined ? null : await failureOf(reopened.unlockWithPrf(unlockOutput));
    const entries = unlock === null ? await readEntries(reopened) : null;
    const unlockWiped = unlockOutput !== undefined && isZero(unlockOutput);
    // 同じ資格情報から取り出し直すと、消去済みの領域が返る。
    const secondRead = helper.readPrfOutput(evaluated.assertion);
    const secondReadWiped = secondRead !== undefined && isZero(secondRead);
    await reopened.lock();

    // 同じ認証器の別のパスキーは、同じ salt でも別の出力になり、解錠できない。
    const other = await registerPasskey(helper, salt, 2, withoutCreateOutput);
    const otherDiffers =
      other.output.length !== registeredCopy.length ||
      other.output.some((byte, index) => byte !== registeredCopy[index]);
    const another = await client.openVault(sealed.vault);
    const wrong = await failureOf(another.unlockWithPrf(other.output));
    const otherRead = helper.readPrfOutput(other.source);
    const otherWiped = otherRead !== undefined && isZero(otherRead);
    await another.lock();

    return {
      support,
      evaluatedByGet: registration.evaluatedByGet,
      outputLength,
      registeredWiped,
      saltMatches,
      getMatchesRegistration,
      unlock,
      entries,
      unlockWiped,
      secondReadWiped,
      otherDiffers,
      otherEvaluatedByGet: other.evaluatedByGet,
      wrong,
      otherWiped,
      calls,
      transfers,
    };
  },

  /**
   * PRF に対応しない仮想認証器で、パスキーを登録し、`create()` と `get()` の両方で出力が無いことを確かめる。
   * 仮想認証器は、ページを開く前に、テストが CDP で足しておく。
   */
  async passkeyWithoutPrf() {
    const helper = await loadWebauthn();
    const support = await helper.probePrfSupport();
    const salt = crypto.getRandomValues(new Uint8Array(32));
    const registration: PublicKeyCredentialCreationOptions = {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: "browser test", id: location.hostname },
      user: { id: new Uint8Array(8), name: "user", displayName: "user" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    };
    const credential = (await navigator.credentials.create({
      publicKey: helper.prfCreateOptions(registration, salt),
    })) as PublicKeyCredential;
    const fromCreate = helper.readPrfOutput(credential);
    const evaluated = await evaluateWithGet(helper, credential.rawId, salt);
    return {
      support,
      createHasOutput: fromCreate !== undefined,
      getHasOutput: evaluated.output !== undefined,
    };
  },

  /**
   * Vault の作成だけを行い、失敗と所要時間を返す。
   *
   * @param options 上限の時間の指定と、マスターパスワード。パスワードを省略した場合は、受け付けられる値を使う。
   */
  async createVault(
    integrity: string,
    options: { startTimeoutMs?: number; createTimeoutMs?: number; password?: string } = {},
  ) {
    const { password = "password for creation", ...timeouts } = options;
    const client = await loadClient(integrity, timeouts);
    const start = performance.now();
    const failure = await failureOf(client.createVault(text(password), () => {}));
    return { failure, elapsedMs: performance.now() - start };
  },

  /** Vault でないバイト列を開き、失敗を返す。 */
  async openInvalidVault(integrity: string): Promise<Failure | null> {
    const client = await loadClient(integrity);
    return failureOf(client.openVault(text("not a vault")));
  },

  /**
   * セッションを開き、故障する解錠を行う。故障が非同期の場合に備えて、
   * 一覧の失敗が施錠中の拒否 (`invalidState`) でなくなるまで待つ。
   */
  async faultUnlock(integrity: string) {
    const client = await loadClient(integrity);
    const session = await client.openVault(await fetchFixture());
    faulted = { client, session };
    const unlock = await failureOf(session.unlockWithPassword(text("any password")));
    let next = await failureOf(session.listEntries());
    for (let attempt = 0; attempt < 200 && next?.code === "invalidState"; attempt += 1) {
      await sleep(10);
      next = await failureOf(session.listEntries());
    }
    const lock = await failureOf(session.lock());
    return { unlock, next, lock };
  },

  /** 故障の後に、同じクライアントで新しいセッションを開き、故障しない経路で解錠する。 */
  async reopenAfterFault(recoveryCode: string) {
    if (faulted === undefined) {
      throw new Error("故障の操作の前に呼び出したことが原因で失敗しました。");
    }
    const session = await faulted.client.openVault(await fetchFixture());
    await session.unlockWithRecoveryCode(text(recoveryCode));
    const count = (await session.listEntries()).length;
    await session.lock();
    return count;
  },

  /** 応答を返さない解錠の間に施錠し、上限の経過で終わることを観測する。 */
  async lockWhileHung(integrity: string, lockTimeoutMs: number) {
    const client = await loadClient(integrity, { lockTimeoutMs });
    const session = await client.openVault(await fetchFixture());
    const unlocking = failureOf(session.unlockWithPassword(text("any password")));
    for (let attempt = 0; attempt < 500 && livenessCount === 0; attempt += 1) {
      await sleep(10);
    }
    const runningBeforeLock = livenessCount > 0;
    const lock = await failureOf(session.lock());
    return { runningBeforeLock, lock, unlock: await unlocking };
  },

  /** 故障を起こす Worker から届いた通知の数を返す。 */
  async liveness(): Promise<number> {
    return livenessCount;
  },

  /**
   * メインスレッドを監視しながら、相互運用フィクスチャの読み込み、パスワードでの解錠、
   * 一覧と秘密の取得、施錠を行う。
   */
  async monitoredSession(integrity: string, masterPassword: string) {
    const client = await loadClient(integrity);
    const vault = await fetchFixture();
    const password = text(masterPassword);
    const [result, monitoring] = await monitor(async (probe) => {
      probe.enter("読み込み");
      const session = await client.openVault(vault);
      probe.enter("解錠");
      const ticksBefore = probe.ticks();
      const start = performance.now();
      await session.unlockWithPassword(password);
      const unlockMs = performance.now() - start;
      const ticksDuringUnlock = probe.ticks() - ticksBefore;
      probe.enter("取得");
      const entries = await readEntries(session);
      probe.enter("施錠");
      await session.lock();
      return { unlockMs, ticksDuringUnlock, entryCount: entries.length };
    });
    return { ...result, ...monitoring };
  },

  /**
   * Vault を作り、`options` の設定で開いて、パスワードで解錠する。
   * SDK が自動で施錠した理由は、{@link operations.guardLocked} で読む。
   */
  async guardStart(integrity: string, masterPassword: string, options: GuardOptions) {
    const client = await loadClient(integrity);
    const created = await client.createVault(text(masterPassword), () => {});
    const locked: string[] = [];
    const session = await client.openVault(created.vault, {
      ...options,
      onLocked: (reason) => locked.push(reason),
    });
    await session.unlockWithPassword(text(masterPassword));
    await session.upsertEntry(
      { title: text("kept entry"), password: text("kept secret") },
      { now: 1n },
    );
    guarded = { client, session, locked, masterPassword };
  },

  /** SDK が自動で施錠した理由を、通知された順に返す。 */
  async guardLocked(): Promise<string[]> {
    return [...guardedState().locked];
  },

  /**
   * セッションに操作を行い、失敗を返す。成功した場合は `null`。
   *
   * @param operation `list`: 一覧の取得。`reauth`: 正しいパスワードでの再認証。`reauthWrong`: 誤ったパスワードでの再認証。
   *   `change`: 新しいパスワードへの変更。
   */
  async guardTry(operation: "list" | "reauth" | "reauthWrong" | "change") {
    const { session, masterPassword } = guardedState();
    switch (operation) {
      case "list":
        return failureOf(session.listEntries());
      case "reauth":
        return failureOf(session.reauthWithPassword(text(masterPassword)));
      case "reauthWrong":
        return failureOf(session.reauthWithPassword(text("wrong password")));
      case "change":
        return failureOf(session.changePassword(text(NEW_PASSWORD)));
    }
  },

  /**
   * 変更したパスワードの Vault を保存して施錠し、開き直す。
   * 新しいパスワードで解錠でき、古いパスワードでは解錠できないことを観測する。
   */
  async guardSealAndReopen() {
    const { client, session, masterPassword } = guardedState();
    const sealed = await session.seal(session.metadata.epoch);
    await session.lock();
    const withNew = await client.openVault(sealed.vault);
    const newFailure = await failureOf(withNew.unlockWithPassword(text(NEW_PASSWORD)));
    const entries =
      newFailure === null
        ? await Promise.all(
            (await withNew.listEntries()).map(async (entry) => {
              const password = await withNew.withSecretField(entry.entryId, "password", (value) =>
                decoder.decode(value),
              );
              return `${decoder.decode(entry.title)}:${password}`;
            }),
          )
        : null;
    await withNew.lock();
    const withOld = await client.openVault(sealed.vault);
    const oldFailure = await failureOf(withOld.unlockWithPassword(text(masterPassword)));
    await withOld.lock();
    return { newFailure, entries, oldFailure };
  },

  /** タブが隠れた出来事 (`hidden`) か、ページを離れる出来事 (`pagehide`) を、ページで起こす。 */
  async guardPageEvent(kind: "hidden" | "pagehide"): Promise<void> {
    if (kind === "hidden") {
      Object.defineProperty(document, "visibilityState", { configurable: true, value: "hidden" });
      document.dispatchEvent(new Event("visibilitychange"));
    } else {
      window.dispatchEvent(new Event("pagehide"));
    }
  },

  /** 監視の対照として、メインスレッドを指定の時間だけ占有する。 */
  async monitoredBlock(durationMs: number): Promise<Monitoring> {
    const [, monitoring] = await monitor(async (probe) => {
      probe.enter("占有");
      await sleep(0);
      const end = performance.now() + durationMs;
      while (performance.now() < end) {
        // メインスレッドを占有する。
      }
      // 区間の名前を切り替える前に、占有の後のタイマーを実行させる。
      await sleep(20);
    });
    return monitoring;
  },
};

/** テストから呼び出す操作の一覧の型。 */
export type Harness = typeof operations;

// テストからの呼び出しの中で同期的に実行するコードは、CSP が禁じる eval を実行できる。
// 操作はページの別のタスクで始め、CSP が適用される状態で実行する。
(globalThis as { harness?: unknown }).harness = Object.fromEntries(
  Object.entries(operations).map(([name, operation]) => [
    name,
    async (...args: unknown[]) => {
      await sleep(0);
      return (operation as (...values: unknown[]) => Promise<unknown>)(...args);
    },
  ]),
);
