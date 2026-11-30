/**
 * 配布物を Node.js で読み込み、Vault の作成から読み込み直しまでの一連の操作を行う確認。
 *
 * 利用側として、パッケージ名 `@fidelogic/vault` で配布物を解決できる場所に置いて実行する。
 * 型注釈を取り除けない版の Node.js (対象の最低の版) でも実行できるように、JS で書く。
 * CI は、最低の版の Node.js のコンテナで実行する。`test/package.test.ts` は、テストを実行する版で実行する。
 *
 * 使い方: `node check-node.mjs`。失敗した場合は、0 以外の終了コードで終わる。
 */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { VaultClient } from "@fidelogic/vault";
import { createNodeWorker } from "@fidelogic/vault/node";

const encoder = new TextEncoder();
const password = () => encoder.encode("correct horse battery staple");
const secret = encoder.encode("secret-value");

const wasm = await readFile(new URL(import.meta.resolve("@fidelogic/vault/vault.wasm")));
const client = await VaultClient.load(
  { module: await WebAssembly.compile(wasm) },
  { createWorker: createNodeWorker },
);

let recoveryCodeLength = 0;
const created = await client.createVault(password(), (recoveryCode) => {
  recoveryCodeLength = recoveryCode.length;
});
assert.equal(recoveryCodeLength, 35);

const session = await client.openVault(created.vault);
await session.unlockWithPassword(password());
const entryId = await session.upsertEntry({
  title: encoder.encode("example"),
  password: secret.slice(),
});
const sealed = await session.seal(created.metadata.epoch);
await session.lock();
assert.equal(sealed.metadata.epoch, created.metadata.epoch + 1n);

const reopened = await client.openVault(sealed.vault);
await reopened.unlockWithPassword(password());
const entries = await reopened.listEntries();
assert.deepEqual(
  entries.map((entry) => entry.entryId),
  [entryId],
);
const value = await reopened.withSecretField(entryId, "password", (bytes) => bytes.slice());
assert.deepEqual(value, secret);
await reopened.lock();

console.log(`Node.js ${process.version} での作成、保存、読み込み直しに成功。`);
