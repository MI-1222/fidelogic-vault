/** 公開の入口 (`index.ts`) が公開する名前のテスト。 */
import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { generatePrfSalt, VaultClient, VaultSession } from "../src/client.ts";
import { readVaultMetadata } from "../src/codec.ts";
import { VaultError } from "../src/errors.ts";
import * as entry from "../src/index.ts";
import type {
  CreatedVault,
  EndpointListener,
  EntryFields,
  EntrySummary,
  MessageEndpoint,
  SealedVault,
  SecretFieldName,
  SecretFieldPresence,
  SessionWorkerErrorCode,
  UpsertEntryOptions,
  VaultClientOptions,
  VaultErrorCode,
  VaultLoadErrorCode,
  VaultMetadata,
  VaultModuleSource,
  WorkerPort,
} from "../src/index.ts";
import { VaultLoadError } from "../src/load.ts";
import { SessionWorkerError } from "../src/session-worker.ts";

/** 公開する型の一覧。入口から型が外れると、型検査が失敗する。 */
export type PublicTypes = [
  CreatedVault,
  EndpointListener,
  EntryFields,
  EntrySummary,
  MessageEndpoint,
  SealedVault,
  SecretFieldName,
  SecretFieldPresence,
  SessionWorkerErrorCode,
  UpsertEntryOptions,
  VaultClientOptions,
  VaultErrorCode,
  VaultLoadErrorCode,
  VaultMetadata,
  VaultModuleSource,
  WorkerPort,
];

describe("公開の入口", () => {
  test("公開する値は、クライアント、セッション、ヘッダーの読み取り、salt の生成、3 種類の例外に限る", () => {
    assert.deepEqual(
      { ...entry },
      {
        SessionWorkerError,
        VaultClient,
        VaultError,
        VaultLoadError,
        VaultSession,
        generatePrfSalt,
        readVaultMetadata,
      },
    );
  });
});
