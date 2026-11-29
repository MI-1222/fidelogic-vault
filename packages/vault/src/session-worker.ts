/**
 * 1 件のセッションを担う Worker を、メインスレッドから扱う。
 *
 * 1 つの {@link SessionWorker} は 1 つの Worker を持ち、Worker を使い回さない。
 * 施錠するか Worker が故障すると、Worker を停止して終わる。続けて使う場合は、新しく開始する。
 * 停止した Worker の線形メモリは、後の Worker に引き継がれない。
 *
 * Worker は UI の応答性と、線形メモリの寿命の分離のための仕組みである。
 * 同一オリジンで動く他のスクリプトからの保護にはならない。
 *
 * @example
 * ```ts
 * const session = await SessionWorker.start({ module });
 * try {
 *   await session.open(vaultBytes);
 *   const status = await session.unlockPassword(passwordBytes);
 * } finally {
 *   await session.lock();
 * }
 * ```
 */
import type { SessionRequest, SessionResponse, WorkerPort } from "./protocol.ts";

/**
 * {@link SessionWorker} の失敗の種類。
 *
 * - `startFailed`: Worker を起動できないか、モジュールを初期化できない。
 * - `crashed`: Worker が故障した。セッションは失われている。
 * - `closed`: 施錠を始めた後の要求か、施錠の終了までに応答の無かった要求。
 * - `lockNotConfirmed`: Worker を停止したが、秘密の消去の完了を確認できていない。
 * - `allocationFailed`: Wasm の領域を確保できず、要求を実行しなかった。セッションは使い続けられる。
 */
export type SessionWorkerErrorCode =
  | "startFailed"
  | "crashed"
  | "closed"
  | "lockNotConfirmed"
  | "allocationFailed";

const ERROR_MESSAGES: Record<SessionWorkerErrorCode, string> = {
  startFailed: "Worker の開始に失敗しました。",
  crashed: "Worker の故障が原因で失敗しました。",
  closed: "終了したセッションへの要求に失敗しました。",
  lockNotConfirmed: "秘密の消去の確認に失敗しました。",
  allocationFailed: "Wasm の領域の確保に失敗しました。",
};

/** Worker を介した操作の失敗。メッセージは種類ごとに固定で、原因の例外や可変の値を含まない。 */
export class SessionWorkerError extends Error {
  readonly code: SessionWorkerErrorCode;

  constructor(code: SessionWorkerErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = "SessionWorkerError";
    this.code = code;
  }
}

/** {@link SessionWorker.start} の指定。 */
export interface SessionWorkerOptions {
  /** `profile-vault` のコンパイル済みのモジュール。 */
  readonly module: WebAssembly.Module;
  /** Worker の生成。省略した場合は {@link createModuleWorker}。 */
  readonly createWorker?: () => WorkerPort;
  /**
   * 施錠の応答を待つ上限 (ミリ秒)。0 以上 2,147,483,647 以下の整数。省略した場合は 10,000。
   *
   * 解錠の鍵導出の実行中は施錠が後回しになるため、鍵導出の所要時間より長くする。
   */
  readonly lockTimeoutMs?: number;
}

/** 秘密のフィールドの取得の結果。 */
export interface SecretFieldReply {
  /** Wasm の状態コード。成功は 0。 */
  readonly status: number;
  /** 成功した場合の値 (UTF-8)。秘密であり、呼び出し元が使った後に消去する。 */
  readonly value?: Uint8Array<ArrayBuffer>;
}

const DEFAULT_LOCK_TIMEOUT_MS = 10_000;
/** タイマーが受け付ける遅延の上限。超える値は、すぐに経過した扱いになる。 */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

const SUCCESS = 0;

/**
 * 同じディレクトリの `worker.js` を、ES モジュールの Worker として起動する。
 *
 * URL と生成の式は、バンドラーが Worker の入口を見つけられるように、この形のまま書く。
 */
export function createModuleWorker(): WorkerPort {
  const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
  return {
    postMessage: (message, transfer) => worker.postMessage(message, transfer),
    listen(listener) {
      worker.onmessage = (event) => listener.message(event.data);
      worker.onmessageerror = () => listener.failure();
      worker.onerror = (event) => {
        // 例外の内容を、親のグローバルスコープへ伝えない。
        event.preventDefault();
        listener.failure();
      };
    },
    terminate: () => worker.terminate(),
  };
}

type Reply = Extract<SessionResponse, { type: "reply" }>;

/** `id` を除いた要求。 */
type RequestBody = SessionRequest extends infer R
  ? R extends SessionRequest
    ? Omit<R, "id">
    : never
  : never;

/** 応答を待っている要求。 */
interface Pending {
  resolve(reply: Reply): void;
  reject(error: SessionWorkerError): void;
}

/**
 * `running` は要求を受け付ける状態、`locking` は施錠の応答待ち、
 * `closed` は施錠の処理の後、`crashed` は施錠していない間の故障の後である。
 */
type Phase = "running" | "locking" | "closed" | "crashed";

/** 通知に含まれる秘密の領域を消去する。使わない通知にも適用する。 */
function wipeOutput(data: unknown): void {
  const output = (data as { output?: unknown } | null | undefined)?.output;
  if (output instanceof ArrayBuffer) {
    new Uint8Array(output).fill(0);
  }
}

function terminateQuietly(port: WorkerPort | undefined): void {
  try {
    port?.terminate();
  } catch {
    // 停止の失敗は、呼び出し元へ返す失敗を置き換えない。
  }
}

/**
 * 1 件のセッションを担う Worker。{@link SessionWorker.start} で作る。
 *
 * 各操作は Wasm の状態コードを返す。状態コードが失敗でも、セッションは使い続けられる。
 * 要求は送った順に処理される。
 *
 * ```mermaid
 * stateDiagram-v2
 *   [*] --> running: start
 *   running --> locking: lock
 *   running --> crashed: 故障
 *   locking --> closed: 停止の応答、故障、上限の経過
 *   closed --> [*]
 *   crashed --> [*]
 * ```
 */
export class SessionWorker {
  readonly #port: WorkerPort;
  readonly #lockTimeoutMs: number;
  readonly #pending = new Map<number, Pending>();
  #phase: Phase = "running";
  #nextId = 1;
  #lockResult: Promise<void> | undefined;
  #lockTimer: ReturnType<typeof setTimeout> | undefined;

  private constructor(port: WorkerPort, lockTimeoutMs: number) {
    this.#port = port;
    this.#lockTimeoutMs = lockTimeoutMs;
    port.listen({
      message: (data) => this.#receive(data),
      failure: () => this.#crash(),
    });
  }

  /**
   * Worker を起動し、モジュールを初期化する。
   *
   * @throws {RangeError} `lockTimeoutMs` が範囲外の場合。Worker は起動しない。
   * @throws {SessionWorkerError} `startFailed`: 起動か初期化に失敗した場合。
   */
  static async start(options: SessionWorkerOptions): Promise<SessionWorker> {
    const lockTimeoutMs = options.lockTimeoutMs ?? DEFAULT_LOCK_TIMEOUT_MS;
    if (
      !Number.isInteger(lockTimeoutMs) ||
      lockTimeoutMs < 0 ||
      lockTimeoutMs > MAX_TIMER_DELAY_MS
    ) {
      throw new RangeError("施錠の上限の指定が範囲外です。");
    }
    let port: WorkerPort | undefined;
    let session: SessionWorker | undefined;
    try {
      port = (options.createWorker ?? createModuleWorker)();
      session = new SessionWorker(port, lockTimeoutMs);
      const reply = await session.#send({ op: "init", module: options.module }, []);
      if (reply.status === SUCCESS) {
        return session;
      }
    } catch {
      // 原因の例外は伝えない。
    }
    if (session === undefined) {
      terminateQuietly(port);
    } else {
      session.#dispose("crashed", "crashed");
    }
    throw new SessionWorkerError("startFailed");
  }

  /**
   * Vault のバイト列を読み込み、施錠状態のセッションを開く。1 つの Worker で開けるのは 1 件である。
   *
   * @param vault Vault のバイト列。複製して渡し、配列は変更しない。
   * @returns Wasm の状態コード。すでに開いている場合は 5。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async open(vault: Uint8Array): Promise<number> {
    this.#assertRunning();
    const buffer = new Uint8Array(vault).buffer;
    const reply = await this.#send({ op: "open", vault: buffer }, [buffer]);
    return reply.status;
  }

  /**
   * マスターパスワードで解錠する。
   *
   * @param password 正準化前のパスワード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @returns Wasm の状態コード。認証の失敗は 4。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  unlockPassword(password: Uint8Array): Promise<number> {
    return this.#unlock("unlockPassword", password);
  }

  /**
   * リカバリーコードで解錠する。
   *
   * @param code 利用者が入力したコード (UTF-8)。結果によらず、呼び出しの中でゼロで上書きする。
   * @returns Wasm の状態コード。認証の失敗は 4。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  unlockRecoveryCode(code: Uint8Array): Promise<number> {
    return this.#unlock("unlockRecoveryCode", code);
  }

  /**
   * 1 件のエントリの秘密のフィールド 1 つを取得する。
   *
   * @param entryId エントリの識別子 (16 バイト)。
   * @param field `3` がパスワード、`5` が TOTP、`6` がメモ。
   * @throws {SessionWorkerError} `closed`, `crashed`, `allocationFailed`。
   */
  async getSecretField(entryId: Uint8Array, field: number): Promise<SecretFieldReply> {
    this.#assertRunning();
    const buffer = new Uint8Array(entryId).buffer;
    const reply = await this.#send({ op: "getSecretField", entryId: buffer, field }, [buffer]);
    return reply.output === undefined
      ? { status: reply.status }
      : { status: reply.status, value: new Uint8Array(reply.output) };
  }

  /**
   * セッションを施錠して破棄し、Worker を停止する。
   *
   * Worker が秘密の消去を終えた応答を待ってから停止する。上限の時間まで応答が無い場合は、
   * 応答を待たずに停止する。重複した呼び出しは、最初の呼び出しと同じ結果になる。
   *
   * @throws {SessionWorkerError} `lockNotConfirmed`: 消去の完了を確認できない場合。Worker は停止している。
   */
  lock(): Promise<void> {
    if (this.#phase === "crashed") {
      return Promise.reject(new SessionWorkerError("lockNotConfirmed"));
    }
    this.#lockResult ??= this.#shutdown();
    return this.#lockResult;
  }

  async #shutdown(): Promise<void> {
    this.#phase = "locking";
    this.#lockTimer = setTimeout(() => this.#dispose("closed", "closed"), this.#lockTimeoutMs);
    let confirmed = false;
    try {
      const reply = await this.#send({ op: "shutdown" }, []);
      confirmed = reply.status === SUCCESS;
    } catch {
      // 故障と上限の経過は、確認の失敗として扱う。
    }
    this.#dispose("closed", "closed");
    if (!confirmed) {
      throw new SessionWorkerError("lockNotConfirmed");
    }
  }

  async #unlock(op: "unlockPassword" | "unlockRecoveryCode", input: Uint8Array): Promise<number> {
    let secret: ArrayBuffer;
    try {
      // 受け付けない状態では、秘密を複製しない。
      this.#assertRunning();
      // 呼び出し元の配列は、ビューの範囲だけを長さの合う領域へ複製する。
      secret = new Uint8Array(input).buffer;
    } finally {
      input.fill(0);
    }
    const reply = await this.#send({ op, secret }, [secret]);
    return reply.status;
  }

  /** 利用者の操作の要求を受け付けない状態の場合は、`closed` か `crashed` を送出する。 */
  #assertRunning(): void {
    if (this.#phase !== "running") {
      throw new SessionWorkerError(this.#phase === "crashed" ? "crashed" : "closed");
    }
  }

  #send(body: RequestBody, transfer: ArrayBuffer[]): Promise<Reply> {
    const id = this.#nextId;
    this.#nextId += 1;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      try {
        this.#port.postMessage({ ...body, id }, transfer);
      } catch {
        for (const buffer of transfer) {
          // 送信できていない領域は、まだこちら側にある。
          if (buffer.byteLength > 0) {
            new Uint8Array(buffer).fill(0);
          }
        }
        this.#crash();
      }
    });
  }

  #receive(data: unknown): void {
    if (this.#phase === "closed" || this.#phase === "crashed") {
      wipeOutput(data);
      return;
    }
    const response = data as SessionResponse | null | undefined;
    if (response?.type === "reply" || response?.type === "allocationFailed") {
      const pending = this.#pending.get(response.id);
      if (pending !== undefined && response.type === "allocationFailed") {
        this.#pending.delete(response.id);
        pending.reject(new SessionWorkerError("allocationFailed"));
        return;
      }
      if (pending !== undefined && "status" in response && typeof response.status === "number") {
        this.#pending.delete(response.id);
        pending.resolve(response);
        return;
      }
    }
    // `fatal` の通知と、解釈できない通知は、故障として扱う。
    wipeOutput(data);
    this.#crash();
  }

  #crash(): void {
    this.#dispose(this.#phase === "running" ? "crashed" : "closed", "crashed");
  }

  /** Worker を停止し、応答を待つ要求を `code` で失敗させる。2 回目以降は何もしない。 */
  #dispose(phase: "closed" | "crashed", code: SessionWorkerErrorCode): void {
    if (this.#phase === "closed" || this.#phase === "crashed") {
      return;
    }
    this.#phase = phase;
    clearTimeout(this.#lockTimer);
    terminateQuietly(this.#port);
    const pending = [...this.#pending.values()];
    this.#pending.clear();
    for (const request of pending) {
      request.reject(new SessionWorkerError(code));
    }
  }
}
