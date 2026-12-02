/**
 * `@fidelogic/vault` の入口。
 *
 * 公開するのは {@link VaultClient} と {@link VaultSession}、ヘッダーの読み取り、PRF の salt の生成、エラー型、型の定義だけである。
 * Worker との通信と線形メモリの受け渡しの層は公開しない。
 */
export {
  type CreatedVault,
  generatePrfSalt,
  type LockReason,
  type OpenVaultOptions,
  type SealedVault,
  type UpsertEntryOptions,
  VaultClient,
  type VaultClientOptions,
  VaultSession,
} from "./client.ts";
export {
  type EntryFields,
  type EntrySummary,
  readVaultMetadata,
  type SecretFieldName,
  type SecretFieldPresence,
  type VaultMetadata,
} from "./codec.ts";
export { VaultError, type VaultErrorCode } from "./errors.ts";
export { VaultLoadError, type VaultLoadErrorCode, type VaultModuleSource } from "./load.ts";
export type { EndpointListener, MessageEndpoint, WorkerPort } from "./protocol.ts";
export { SessionWorkerError, type SessionWorkerErrorCode } from "./session-worker.ts";
