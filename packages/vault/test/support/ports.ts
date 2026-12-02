import type { EndpointListener, MessageEndpoint, WorkerPort } from "../../src/protocol.ts";
import { EXPECTED_ABI_VERSION, type SessionExports } from "../../src/serve.ts";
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
  reply(op: string, status: number, output?: ArrayBuffer, recoveryCode?: ArrayBuffer): void;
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
    reply(op, status, output, recoveryCode) {
      port.emit({
        type: "reply",
        id: port.idOf(op),
        status,
        ...(output === undefined ? {} : { output }),
        ...(recoveryCode === undefined ? {} : { recoveryCode }),
      });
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
/** 模擬モジュールの作成が返す Vault。 */
export const FAKE_VAULT = Uint8Array.of(0x46, 0x56, 0x01);
/** 模擬モジュールの作成が返すリカバリーコード。 */
export const FAKE_RECOVERY_CODE = Uint8Array.of(0x41, 0x42, 0x43, 0x44, 0x45);
/** 模擬モジュールが返す一覧。 */
export const FAKE_LIST = Uint8Array.of(0, 0, 0, 1, 0x6c);
/** 模擬モジュールの追加と更新が返す識別子。 */
export const FAKE_ENTRY_ID = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
/** 模擬モジュールの `prf_salt` が返す salt。 */
export const FAKE_PRF_SALT = Uint8Array.from({ length: 32 }, (_, index) => 0xa0 + index);
/** 模擬モジュールの保存が返す Vault。 */
export const FAKE_SEALED = Uint8Array.of(0x46, 0x56, 0x02);

/** Vault のエクスポートを持つ模擬モジュール。 */
export interface FakeSessionModule extends FakeModule, SessionExports {
  /** Vault のエクスポートの呼び出し。名前と、ハンドルなどの引数。 */
  readonly calls: Array<[string, ...number[]]>;
  /** エクスポートへ渡された入力の内容。 */
  readonly inputs: number[][];
  /** エクスポートが返す状態コード。未指定は 0。 */
  readonly statuses: Map<string, number>;
  /** 64 ビットの引数 (現在時刻、世代、経過時間) の記録。 */
  readonly wide: bigint[];
  /** `set_timing` に渡された設定。順に、無操作の上限、窓、失敗の上限、1 回で使い切るか。 */
  readonly timings: Array<[bigint, bigint, number, number]>;
  /** `is_unlocked` に渡されたハンドル。 */
  readonly lockChecks: number[];
  /** `is_unlocked` が返す値。未指定は解錠状態。 */
  unlocked: boolean;
  /** `fidelogic_wasm_abi_version` が返す版。未指定は SDK が想定する版。 */
  abiVersion: number;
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
  const wide: bigint[] = [];
  const timings: Array<[bigint, bigint, number, number]> = [];
  const lockChecks: number[] = [];
  /** 成功する場合に限り、出力を確保して出力引数へ書く。 */
  const emit = (name: string, out: number, value: Uint8Array) => {
    if (status(name) !== 0) {
      return;
    }
    const ptr = base.fidelogic_wasm_alloc(value.length);
    new Uint8Array(base.memory.buffer, ptr, value.length).set(value);
    writeHostBuffer(base.memory, out, ptr, value.length);
  };

  // `memory.call` は関数を取り出して呼ぶため、`this` に頼らず、このオブジェクトを参照する。
  const module: FakeSessionModule = {
    ...base,
    calls,
    inputs,
    statuses,
    wide,
    timings,
    lockChecks,
    unlocked: true,
    abiVersion: EXPECTED_ABI_VERSION,
    fidelogic_wasm_abi_version() {
      return this.abiVersion;
    },
    fidelogic_wasm_vault_create(ptr, len, vaultOut, codeOut) {
      calls.push(["create"]);
      read(ptr, len);
      emit("create", vaultOut, FAKE_VAULT);
      emit("create", codeOut, FAKE_RECOVERY_CODE);
      return status("create");
    },
    fidelogic_wasm_vault_list_entries(handle, out) {
      calls.push(["list", handle]);
      emit("list", out, FAKE_LIST);
      return status("list");
    },
    fidelogic_wasm_vault_upsert_entry(handle, idPtr, idLen, fieldsPtr, fieldsLen, now, idOut) {
      calls.push(["upsert", handle]);
      read(idPtr, idLen);
      read(fieldsPtr, fieldsLen);
      wide.push(now);
      if (status("upsert") === 0) {
        new Uint8Array(base.memory.buffer, idOut, FAKE_ENTRY_ID.length).set(FAKE_ENTRY_ID);
      }
      return status("upsert");
    },
    fidelogic_wasm_vault_delete_entry(handle, idPtr, idLen) {
      calls.push(["delete", handle]);
      read(idPtr, idLen);
      return status("delete");
    },
    fidelogic_wasm_vault_seal(handle, expectedEpoch, out) {
      calls.push(["seal", handle]);
      wide.push(expectedEpoch);
      emit("seal", out, FAKE_SEALED);
      return status("seal");
    },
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
      emit("getSecretField", out, FAKE_SECRET);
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
    fidelogic_wasm_vault_set_timing(idleLimit, reauthWindow, failureLimit, singleUse) {
      calls.push(["setTiming"]);
      timings.push([idleLimit, reauthWindow, failureLimit, singleUse]);
      return status("setTiming");
    },
    fidelogic_wasm_vault_elapse(delta) {
      calls.push(["elapse"]);
      wide.push(delta);
      return status("elapse");
    },
    fidelogic_wasm_vault_reauth_password(handle, ptr, len) {
      calls.push(["reauthPassword", handle]);
      read(ptr, len);
      return status("reauthPassword");
    },
    fidelogic_wasm_vault_reauth_recovery_code(handle, ptr, len) {
      calls.push(["reauthRecoveryCode", handle]);
      read(ptr, len);
      return status("reauthRecoveryCode");
    },
    fidelogic_wasm_vault_change_password(handle, ptr, len) {
      calls.push(["changePassword", handle]);
      read(ptr, len);
      return status("changePassword");
    },
    fidelogic_wasm_vault_is_unlocked(handle) {
      lockChecks.push(handle);
      return module.unlocked ? 1 : 0;
    },
    fidelogic_wasm_vault_unlock_prf(handle, ptr, len) {
      calls.push(["unlockPrf", handle]);
      read(ptr, len);
      return status("unlockPrf");
    },
    fidelogic_wasm_vault_prf_salt(handle, saltOut) {
      calls.push(["prfSalt", handle]);
      if (status("prfSalt") === 0) {
        new Uint8Array(base.memory.buffer, saltOut, FAKE_PRF_SALT.length).set(FAKE_PRF_SALT);
      }
      return status("prfSalt");
    },
    fidelogic_wasm_vault_add_prf_slot(handle, prfPtr, prfLen, saltPtr, saltLen) {
      calls.push(["addPrfSlot", handle]);
      read(prfPtr, prfLen);
      read(saltPtr, saltLen);
      return status("addPrfSlot");
    },
    fidelogic_wasm_vault_remove_prf_slot(handle) {
      calls.push(["removePrfSlot", handle]);
      return status("removePrfSlot");
    },
  };
  return module;
}
