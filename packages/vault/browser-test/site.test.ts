/**
 * 実ブラウザのテストの配信 (`support/site.ts`) の、不正な要求への挙動を確かめる。
 *
 * ブラウザは使わず、生の HTTP で要求を送る。`fetch` や `new URL` は要求の対象を正規化するため、
 * `//` のような URL として解釈できない対象を送るには、`node:http` を使う。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { request } from "node:http";
import { after, before, describe, test } from "node:test";
import { type Site, startSite } from "./support/site.ts";

/** 1 件のテストの上限 (ミリ秒)。応答が返らない欠陥があるとき、待ち続けないための値である。 */
const TEST_TIMEOUT_MS = 15_000;

/** 要求の対象 (`path`) を加工せずに GET で送り、状態コードを返す。 */
function statusOf(origin: URL, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const outgoing = request(
      { host: origin.hostname, port: origin.port, path, method: "GET" },
      (response) => {
        response.resume();
        response.once("end", () => resolve(response.statusCode ?? 0));
      },
    );
    outgoing.once("error", reject);
    outgoing.end();
  });
}

describe("実ブラウザのテストの配信", () => {
  let site: Site;
  let origin: URL;

  before(async () => {
    site = await startSite();
    origin = new URL(site.pageUrl("strict"));
  });

  after(async () => {
    await site.close();
  });

  for (const path of ["//", "///", "http://", "//a:b/"]) {
    test(
      `URL として解釈できない要求 ${JSON.stringify(path)} は、停止せずに 404 を返すことを確認`,
      { timeout: TEST_TIMEOUT_MS },
      async () => {
        assert.equal(await statusOf(origin, path), 404);
        // 直前の要求で停止していないことを、正常な要求で確かめる。
        assert.equal(await statusOf(origin, "/strict/"), 200);
      },
    );
  }
});
