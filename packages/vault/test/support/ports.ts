import type { EndpointListener, MessageEndpoint, WorkerPort } from "../../src/protocol.ts";
import type { SessionExports } from "../../src/serve.ts";
import { createFakeModule, type FakeModule, writeHostBuffer } from "./fake.ts";

/** 送信した要求。受信側に届く複製である。 */
export type SentMessage = Record<string, unknown> & { readonly id: number; readonly op: string };

/** メインスレッドから見た、模擬の Worker。 */
export interface FakeWorkerPort extends WorkerPort {
  /** 受信側に届いた要求。 */
  readonly sent: SentMessage[];
  /** 送信側が転送に指定した領域。 */
  readonly transferred: ArrayBuffer[];
  /** `terminate` の呼び出し回数。 */
  terminations: number;
  /** Worker からの通知を届ける。 */
  emit(data: unknown): void;
  /** Worker の例外の通知を届ける。 */
  fail(): void;
  /** 最後に送った `op` の要求の `id`。 */
  idOf(op: string): number;
  /** 最後に送った `op` の要求に応答する。 */
  reply(op: string, status: number, output?: ArrayBuffer): void;
}

/** 実際の Worker と同じく、転送した領域を送信側から切り離す模擬の Worker を作る。 */
export function createFakeWorkerPort(): FakeWorkerPort {
  let listener: EndpointListener | undefined;
  const port: FakeWorkerPort = {
    sent: [],
    transferred: [],
    terminations: 0,
    postMessage(message, transfer) {
      port.transferred.push(...transfer);
      port.sent.push(structuredClone(message, { transfer }) as SentMessage);
    },
    listen(next) {
      listener = next;
    },
    terminate() {
      port.terminations += 1;
    },
    emit(data) {
      listener?.message(data);
    },
    fail() {
      listener?.failure();
    },
    idOf(op) {
      const request = [...port.sent].reverse().find((message) => message.op === op);
      if (request === undefined) {
        throw new Error(`未送信の要求 ${op} の参照に失敗しました。`);
      }
      return request.id;
    },
    reply(op, status, output) {
      const base = { type: "reply", id: port.idOf(op), status };
      port.emit(output === undefined ? base : { ...base, output });
    },
  };
  return port;
}

/** Worker 側から見た、模擬の送受信口。 */
export interface FakeEndpoint extends MessageEndpoint {
  /** メインスレッドに届いた通知。 */
  readonly posted: unknown[];
  /** Worker が転送に指定した領域。 */
  readonly transferred: ArrayBuffer[];
  /** 要求を届ける。 */
  deliver(data: unknown): void;
  /** 捕捉されない例外の通知を届ける。 */
  fail(): void;
}

export function createFakeEndpoint(): FakeEndpoint {
  let listener: EndpointListener | undefined;
  const endpoint: FakeEndpoint = {
    posted: [],
    transferred: [],
    postMessage(message, transfer) {
      endpoint.transferred.push(...transfer);
      endpoint.posted.push(structuredClone(message, { transfer }));
    },
    listen(next) {
      listener = next;
    },
    deliver(data) {
      listener?.message(data);
    },
    fail() {
      listener?.failure();
    },
  };
  return endpoint;
}

/** 模擬モジュールが返す秘密の値。 */
export const FAKE_SECRET = Uint8Array.of(0x70, 0x61, 0x73, 0x73);
/** 模擬モジュールが発行するハンドル。 */
export const FAKE_HANDLE = 256;

/** Vault のエクスポートを持つ模擬モジュール。 */
export interface FakeSessionModule extends FakeModule, SessionExports {
  /** Vault のエクスポートの呼び出し。名前と、ハンドルなどの引数。 */
  readonly calls: Array<[string, ...number[]]>;
  /** エクスポートへ渡された入力の内容。 */
  readonly inputs: number[][];
  /** エクスポートが返す状態コード。未指定は 0。 */
  readonly statuses: Map<string, number>;
}

export function createFakeSessionModule(): FakeSessionModule {
  const base = createFakeModule();
  const calls: Array<[string, ...number[]]> = [];
  const inputs: number[][] = [];
  const statuses = new Map<string, number>();
  const read = (ptr: number, len: number) => {
    inputs.push([...new Uint8Array(base.memory.buffer, ptr, len)]);
  };
  const status = (name: string) => statuses.get(name) ?? 0;

  return {
    ...base,
    calls,
    inputs,
    statuses,
    fidelogic_wasm_vault_open(ptr, len, handleOut) {
      calls.push(["open"]);
      read(ptr, len);
      if (status("open") === 0) {
        new DataView(base.memory.buffer, handleOut, 4).setUint32(0, FAKE_HANDLE, true);
      }
      return status("open");
    },
    fidelogic_wasm_vault_unlock_password(handle, ptr, len) {
      calls.push(["unlockPassword", handle]);
      read(ptr, len);
      return status("unlockPassword");
    },
    fidelogic_wasm_vault_unlock_recovery_code(handle, ptr, len) {
      calls.push(["unlockRecoveryCode", handle]);
      read(ptr, len);
      return status("unlockRecoveryCode");
    },
    fidelogic_wasm_vault_get_secret_field(handle, idPtr, idLen, field, out) {
      calls.push(["getSecretField", handle, field]);
      read(idPtr, idLen);
      if (status("getSecretField") === 0) {
        const ptr = base.fidelogic_wasm_alloc(FAKE_SECRET.length);
        new Uint8Array(base.memory.buffer, ptr, FAKE_SECRET.length).set(FAKE_SECRET);
        writeHostBuffer(base.memory, out, ptr, FAKE_SECRET.length);
      }
      return status("getSecretField");
    },
    fidelogic_wasm_vault_lock(handle) {
      calls.push(["lock", handle]);
      return status("lock");
    },
    fidelogic_wasm_vault_destroy(handle) {
      calls.push(["destroy", handle]);
      return status("destroy");
    },
  };
}
