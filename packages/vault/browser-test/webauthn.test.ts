/**
 * 実ブラウザで、WebAuthn の補助 (`@fidelogic/vault/webauthn`) を、実際の `navigator.credentials` を通して確かめる。
 *
 * 認証器は、Chromium の CDP の仮想認証器 (PRF に対応し、ユーザー検証を自動で通す) である。
 * このテストは、Chromium の CDP だけを使い、Firefox と WebKit では実行しない。
 * 本物のパスキーと外部のセキュリティキー、`userVerification` の食い違いで出力が変わる挙動は、確かめていない
 * (仮想認証器は `userVerification` の違いを区別しない)。
 *
 * 事前に `scripts/ci/check_wasm_size.sh` でバイナリを生成する。
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { describeEachEngine } from "./support/engines.ts";

const MASTER_PASSWORD = "password for the webauthn test";
/** 仮想認証器の指定。ユーザー検証を自動で通す。`hasPrf` は、テストごとに指定する。 */
const VIRTUAL_AUTHENTICATOR = {
  protocol: "ctap2",
  ctap2Version: "ctap2_1",
  transport: "internal",
  hasResidentKey: true,
  hasUserVerification: true,
  isUserVerified: true,
  automaticPresenceSimulation: true,
} as const;
const authenticationFailed = { name: "VaultError", code: "authenticationFailed" };

describeEachEngine("WebAuthn の補助", (open, engine) => {
  for (const withoutCreateOutput of [false, true]) {
    test(
      withoutCreateOutput
        ? "`create()` が出力を返さない場合に、`get()` で評価した出力で、登録から PRF での解錠までに成功"
        : "パスキーの登録から、Slot 1 の追加、保存、開き直し、PRF での解錠までに成功",
      {
        skip:
          engine === "chromium" ? false : "CDP の仮想認証器を使うため、Chromium だけで実行する。",
      },
      async (context) => {
        // WebAuthn は IP アドレスを RP ID にできないため、`localhost` で開く。
        const page = await open(context, "strict", { host: "localhost" });
        const cdp = await page.newCdpSession();
        await cdp.send("WebAuthn.enable");
        await cdp.send("WebAuthn.addVirtualAuthenticator", {
          options: { ...VIRTUAL_AUTHENTICATOR, hasPrf: true },
        });

        const result = await page.call(
          "passkeyRoundTrip",
          page.integrity,
          MASTER_PASSWORD,
          withoutCreateOutput,
        );

        assert.equal(result.support, "available");
        // Chromium は `create()` の結果にも出力を返す。返さない認証器は、結果から出力を取り除いて模す。
        assert.equal(result.evaluatedByGet, withoutCreateOutput);
        assert.equal(result.outputLength, 32);
        // 登録に使った出力をゼロで上書きすると、ブラウザが返した領域も消える (取り出し直して確かめる)。
        assert.equal(result.registeredWiped, true);
        assert.equal(result.saltMatches, true);
        // `create()` と `get()` は、同じ salt と `userVerification` で同じ出力を返す。
        assert.equal(result.getMatchesRegistration, true);
        assert.equal(result.unlock, null);
        assert.deepEqual(result.entries, [
          {
            id: result.entries?.[0]?.id,
            title: "kept entry",
            updatedAt: "1",
            password: "kept secret",
          },
        ]);
        assert.equal(result.unlockWiped, true);
        // 同じ資格情報から取り出し直すと、消去済みの領域が返る。2 回取り出さない。
        // `getClientExtensionResults()` が毎回同じ `ArrayBuffer` を返す、Chromium の挙動に依存する。
        // ブラウザの更新で失敗した場合は、実装の変更として、手引きの記述とあわせて見直す。
        assert.equal(result.secondReadWiped, true);
        // 同じ認証器の別のパスキーは、同じ salt でも別の出力になり、解錠できない。
        assert.equal(result.otherDiffers, true);
        assert.equal(result.otherEvaluatedByGet, withoutCreateOutput);
        assert.deepEqual(result.wrong, authenticationFailed);
        assert.equal(result.otherWiped, true);
        // 補助が作った指定が、実際の呼び出しに渡る。どちらも `userVerification` は `required` で、salt は 32 バイトである。
        const operations = result.calls.map((call) => call.op);
        assert.deepEqual(
          operations,
          withoutCreateOutput
            ? ["create", "get", "get", "create", "get"]
            : ["create", "get", "create"],
        );
        for (const call of result.calls) {
          assert.equal(call.userVerification, "required", call.op);
          assert.equal(call.saltLength, 32, call.op);
        }
        assert.deepEqual(result.transfers, [
          { op: "addPrfSlot", sentByteLengths: [32, 32], byteLengths: [0, 0] },
          { op: "unlockPrf", sentByteLengths: [32], byteLengths: [0] },
          { op: "unlockPrf", sentByteLengths: [32], byteLengths: [0] },
        ]);
        // 作成、最初のセッション、開き直し、別のパスキーでの解錠で、Worker を 1 つずつ使う。
        await page.assertWorkersClosed(4);
        assert.deepEqual(await page.call("violations"), []);
        assert.deepEqual(page.pageErrors, []);
      },
    );
  }

  test(
    "PRF に対応しない認証器では、`create()` と `get()` のどちらも出力が無く、`undefined` になる",
    {
      skip: engine === "chromium" ? false : "CDP の仮想認証器を使うため、Chromium だけで実行する。",
    },
    async (context) => {
      const page = await open(context, "strict", { host: "localhost" });
      const cdp = await page.newCdpSession();
      await cdp.send("WebAuthn.enable");
      await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: { ...VIRTUAL_AUTHENTICATOR, hasPrf: false },
      });

      const result = await page.call("passkeyWithoutPrf");

      assert.deepEqual(result, {
        support: "available",
        createHasOutput: false,
        getHasOutput: false,
      });
      // 上の `support` は、ブラウザの報告である。Chromium 159 は、PRF に対応しない認証器でも `available` と報告する。
      // 能力の判定が、登録を止める根拠にならないことを示す。ブラウザが直った場合は、手引きとあわせて見直す。
      assert.deepEqual(page.pageErrors, []);
    },
  );
});
