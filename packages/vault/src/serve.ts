/**
 * Worker の中で、1 件のセッションの要求を処理する。
 *
 * セッションのハンドルは、ここで保持する。要求は届いた順に処理し、
 * 初期化を除く操作は、受け取ったその場で終える。
 *
 * 受け取った秘密の領域は、処理の結果によらず消去する。
 * モジュールが使えなくなった場合と、想定外の例外があった場合は `fatal` を 1 回だけ通知し、
 * 以後の要求を実行しない。通知には、例外のメッセージや値を含めない。
 */
import { type AllocatorExports, LinearMemory, LinearMemoryError } from "./memory.ts";
import type { MessageEndpoint, SessionRequest, SessionResponse } from "./protocol.ts";
import { createHostRandom } from "./random.ts";

/** セッションの処理で呼び出す、`profile-vault` のエクスポート。 */
export interface SessionExports extends AllocatorExports {
  fidelogic_wasm_vault_open(bytesPtr: number, bytesLen: number, handleOut: number): number;
  fidelogic_wasm_vault_unlock_password(handle: number, ptr: number, len: number): number;
  fidelogic_wasm_vault_unlock_recovery_code(handle: number, ptr: number, len: number): number;
  fidelogic_wasm_vault_get_secret_field(
    handle: number,
    entryIdPtr: number,
    entryIdLen: number,
    field: number,
    out: number,
  ): number;
  fidelogic_wasm_vault_lock(handle: number): number;
  fidelogic_wasm_vault_destroy(handle: number): number;
}

/** モジュールのインスタンス化。 */
export type Instantiate = (
  module: WebAssembly.Module,
  imports: WebAssembly.Imports,
) => Promise<{ readonly exports: object }>;

const SUCCESS = 0;
const INVALID_STATE = 5;
/** どのセッションも指さないハンドル。モジュールは `InvalidState` で拒否する。 */
const NO_HANDLE = 0;

/** 要求の実行の結果。 */
interface Result {
  readonly status: number;
  readonly output?: Uint8Array<ArrayBuffer> | undefined;
}

/** 要求に含まれる秘密の領域を消去する。実行しない要求にも適用する。 */
function wipeSecret(data: unknown): void {
  const secret = (data as { secret?: unknown } | null | undefined)?.secret;
  if (secret instanceof ArrayBuffer) {
    new Uint8Array(secret).fill(0);
  }
}

/** 1 つの Worker が担う、1 件のセッション。 */
class Session {
  readonly #endpoint: MessageEndpoint;
  readonly #instantiate: Instantiate;
  #memory: LinearMemory<SessionExports> | undefined;
  #handle: number | undefined;
  #initializing = false;
  #failed = false;

  constructor(endpoint: MessageEndpoint, instantiate: Instantiate) {
    this.#endpoint = endpoint;
    this.#instantiate = instantiate;
  }

  receive(data: unknown): void {
    try {
      if (this.#failed) {
        return;
      }
      const request = data as SessionRequest;
      if (request.op === "init") {
        void this.#initialize(request.id, request.module);
        return;
      }
      if (this.#memory === undefined) {
        this.fail();
        return;
      }
      this.#respond(this.#memory, request);
    } catch {
      this.fail();
    } finally {
      wipeSecret(data);
    }
  }

  /** `fatal` を通知し、以後の要求を実行しない状態にする。 */
  fail(): void {
    if (this.#failed) {
      return;
    }
    this.#failed = true;
    try {
      this.#post({ type: "fatal" });
    } catch {
      // 通知の手段が無い場合は、呼び出し元の上限の経過に任せる。
    }
  }

  async #initialize(id: number, module: WebAssembly.Module): Promise<void> {
    if (this.#initializing || this.#memory !== undefined) {
      this.fail();
      return;
    }
    this.#initializing = true;
    try {
      let linearMemory: WebAssembly.Memory | undefined;
      const instance = await this.#instantiate(module, {
        env: { fidelogic_host_random: createHostRandom(() => linearMemory) },
      });
      if (this.#failed) {
        return;
      }
      const exports = instance.exports as SessionExports;
      if (!(exports.memory instanceof WebAssembly.Memory)) {
        this.fail();
        return;
      }
      linearMemory = exports.memory;
      this.#memory = new LinearMemory(exports);
      this.#initializing = false;
      this.#post({ type: "reply", id, status: SUCCESS });
    } catch {
      this.fail();
    }
  }

  #respond(
    memory: LinearMemory<SessionExports>,
    request: Exclude<SessionRequest, { op: "init" }>,
  ): void {
    let result: Result;
    try {
      result = this.#execute(memory, request);
    } catch (error) {
      const recoverable =
        error instanceof LinearMemoryError &&
        error.code === "allocationFailed" &&
        !memory.discarded;
      if (!recoverable) {
        throw error;
      }
      this.#post({ type: "allocationFailed", id: request.id });
      return;
    }
    const { status, output } = result;
    if (output === undefined) {
      this.#post({ type: "reply", id: request.id, status });
      return;
    }
    try {
      this.#post({ type: "reply", id: request.id, status, output: output.buffer }, [output.buffer]);
    } catch (error) {
      output.fill(0);
      throw error;
    }
  }

  #execute(
    memory: LinearMemory<SessionExports>,
    request: Exclude<SessionRequest, { op: "init" }>,
  ): Result {
    switch (request.op) {
      case "open":
        return { status: this.#open(memory, new Uint8Array(request.vault)) };
      case "unlockPassword":
      case "unlockRecoveryCode": {
        const unlock =
          request.op === "unlockPassword"
            ? "fidelogic_wasm_vault_unlock_password"
            : "fidelogic_wasm_vault_unlock_recovery_code";
        const status = memory.scope((scope) => {
          const secret = scope.input(new Uint8Array(request.secret));
          return memory.call((e) => e[unlock], this.#handle ?? NO_HANDLE, secret.ptr, secret.len);
        });
        return { status };
      }
      case "getSecretField":
        return this.#getSecretField(memory, new Uint8Array(request.entryId), request.field);
      case "shutdown":
        return { status: this.#shutdown(memory) };
      default:
        request satisfies never;
        throw new TypeError("未知の要求が原因で失敗しました。");
    }
  }

  #open(memory: LinearMemory<SessionExports>, vault: Uint8Array): number {
    if (this.#handle !== undefined) {
      return INVALID_STATE;
    }
    return memory.scope((scope) => {
      const input = scope.input(vault);
      const out = scope.alloc(4);
      const status = memory.call(
        (e) => e.fidelogic_wasm_vault_open,
        input.ptr,
        input.len,
        out.ptr,
      );
      if (status === SUCCESS) {
        this.#handle = scope.readU32(out);
      }
      return status;
    });
  }

  #getSecretField(
    memory: LinearMemory<SessionExports>,
    entryId: Uint8Array,
    field: number,
  ): Result {
    let output: Uint8Array<ArrayBuffer> | undefined;
    try {
      const status = memory.scope((scope) => {
        const id = scope.input(entryId);
        const slot = scope.hostBuffer();
        const result = memory.call(
          (e) => e.fidelogic_wasm_vault_get_secret_field,
          this.#handle ?? NO_HANDLE,
          id.ptr,
          id.len,
          field,
          slot.outPtr,
        );
        if (result === SUCCESS) {
          output = scope.copyHostBuffer(slot);
        }
        return result;
      });
      return { status, output };
    } catch (error) {
      // 複製の後の解放に失敗した場合は、複製を渡さない。
      output?.fill(0);
      throw error;
    }
  }

  /** セッションを施錠して破棄し、破棄の状態コードを返す。開いていない場合は成功とする。 */
  #shutdown(memory: LinearMemory<SessionExports>): number {
    const handle = this.#handle;
    if (handle === undefined) {
      return SUCCESS;
    }
    // 解錠していないセッションの施錠は拒否されるため、結果は破棄で判定する。
    memory.call((e) => e.fidelogic_wasm_vault_lock, handle);
    const status = memory.call((e) => e.fidelogic_wasm_vault_destroy, handle);
    this.#handle = undefined;
    return status;
  }

  #post(response: SessionResponse, transfer: ArrayBuffer[] = []): void {
    this.#endpoint.postMessage(response, transfer);
  }
}

/**
 * `endpoint` に届く要求を、1 件のセッションとして処理する。
 *
 * @param instantiate モジュールのインスタンス化。省略した場合は `WebAssembly.instantiate`。
 */
export function serveSession(
  endpoint: MessageEndpoint,
  instantiate: Instantiate = (module, imports) => WebAssembly.instantiate(module, imports),
): void {
  const session = new Session(endpoint, instantiate);
  endpoint.listen({
    message: (data) => session.receive(data),
    failure: () => session.fail(),
  });
}
