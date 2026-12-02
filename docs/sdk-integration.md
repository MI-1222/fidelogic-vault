# SDK の導入の手引き

ブラウザのアプリに `@fidelogic/vault` (`packages/vault`) を組み込むときに、アプリの側で行うことをまとめる。Node.js で使う場合の違いは「Node.js で使う」の節にある。
SDK が消去を扱うのは、Wasm の線形メモリと、SDK が受け渡す `Uint8Array` の中の秘密までである。確かめた範囲は [保証の範囲](assurance-scope.md) にある。ページのスクリプトの完全性、画面に表示した平文、Vault の保管と排他は、アプリの責任になる。

参照実装として、`packages/vault/sample/` にサンプル SPA がある。この手引きの設定はサンプルの配信 (`sample/serve.ts`) と同じで、サンプルの動作は実ブラウザのテスト (Chromium、Firefox、WebKit) で確かめている。保証の範囲と対象外は [保証の範囲](assurance-scope.md) にある。

## 責任の分担

| 対象 | SDK が行うこと | アプリが行うこと |
| :-- | :-- | :-- |
| Wasm の取得 | `integrity` (SRI のハッシュ) を必須とし、`fetch` で検証する | 配布物のハッシュを指定する |
| 秘密の受け渡し | 受け取った秘密の `Uint8Array` を、呼び出しの中でゼロで上書きする。返す秘密は、コールバックの終了時にゼロで上書きする | 入力欄の文字列、表示した平文、複製した値を扱う |
| セッション | セッションごとに Worker を 1 つ起動し、施錠と破棄の応答を上限の時間まで待って Worker を停止する。成功を確認できなければ `lockNotConfirmed` で失敗する | 使い終えたセッションと、ページを離れるときのセッションを施錠する |
| 保存 | `seal` に渡された世代がセッションの世代と違えば、`rollbackDetected` で拒否する | Vault を保管し、タブ間で排他し、保管先を読み直した世代を渡す |
| ページ | なし | XSS への備え (CSP、Trusted Types、SRI、依存の監査) と、COOP / COEP の設定 |

## 対象の環境

SDK は、次のブラウザの版以降を対象にする。

| ブラウザ | 最低の版 |
| :-- | :-- |
| Chrome | 94 |
| Edge | 94 |
| Firefox | 114 |
| Safari | 16.4 |
| Safari (iOS、iPadOS) | 16.4 |

最低の版は、SDK が必ず使う機能の下限のうち、最も新しいものである。下限の値は MDN の互換性のデータ (`@mdn/browser-compat-data` 8.1.11) による。

| 機能 | Chrome、Edge | Firefox | Safari |
| :-- | :-- | :-- | :-- |
| クラスの静的ブロック (配布する JS の構文) | 94 | 93 | 16.4 |
| モジュールの Worker (`new Worker(url, { type: "module" })`) | 80 | 114 | 15 |
| `DataView` の `getBigUint64` | 67 | 68 | 15 |
| Wasm の bulk memory 命令 | 75 | 79 | 15.1 |
| Wasm の符号拡張命令 | 69 | 62 | 14.1 |

次の機能は、無くても SDK が動く。

- `WebAssembly.compileStreaming`: 無ければ、`arrayBuffer()` と `WebAssembly.compile` でコンパイルする
- `Symbol.asyncDispose` (Chrome 127、Firefox 141、Safari 27.3 以降): 無ければ、セッションを `await using` で扱えない。`lock()` と `close()` は使える
- ページの側の `Worker` の `messageerror` イベント: Worker からの通知を復元できなかったことの検出に使う。Chromium には実装が無く (MDN のデータによる)、Safari は 16.4 以降である

実行して確かめたのは、「確かめていること」の節にある 3 つのエンジンの版だけで、表の最低の版では確かめていない。配布する JS の構文が最低の版を超えないことは、`dist/` の JS を最低の版に向けて esbuild で変換し、出力が変わらないことでテストする。API の下限は自動では確かめない。Worker への `WebAssembly.Module` の受け渡しは、MDN のデータに項目が無く、版ごとには確かめていない。

Node.js は、Node.js 22.0.0 以降を対象にする。保守の期間内にある LTS のうち、最も古い系列 (22) の最初の版である。CI は、検査した `dist/` を Node.js 22.0.0 のコンテナ (linux/amd64) で読み込み、Vault の作成から読み込み直しまでを行う (`packages/vault/scripts/check-node.mjs`)。`dist/` の JS の構文が Node.js 22.0.0 で変換を要しないことも、ブラウザと同じ方法でテストする。ほかのテストは Node.js 24 で実行する。SDK の組み立てとテストには Node.js 24 が要る。

SDK はセッションごとに Worker を起動するため、Worker を起動できない実行環境 (エッジのランタイムなど) では使えない。Node.js では、利用者の端末で動くアプリ (CLI、デスクトップアプリ) とテストでの利用を想定している。サーバーの上で利用者の Vault を復号する使い方は対象外である。

同じオリジンで攻撃者のスクリプトが動くと、SDK は秘密を守れない。そのスクリプトは入力欄の値や表示した平文を読めるうえ、ページと Worker の間のメッセージを横取りできるからである。SDK の消去と Worker への分離は、ページの完全性が保たれていることを前提にしている。

## 配置するファイル

パッケージは npm には公開せず、GitHub Release に tarball を添付して配布する。Release の tarball の URL を指定してインストールする。

```bash
npm install https://github.com/<owner>/<repo>/releases/download/v<版>/fidelogic-vault-<版>.tgz
```

ロックファイルには、tarball の URL と `integrity` が記録される。インストールの前に、[配布物を確かめる](reproducible-build.md#配布物を確かめる) 手順で、ハッシュと来歴の証明を確かめられる。[再現可能なビルド](reproducible-build.md) の手順で作り直した tarball も、同じようにインストールできる。

パッケージの `dist/` には次のファイルがある。

| ファイル | 内容 |
| :-- | :-- |
| `index.js` と、ここに挙げていない JS | ページが読み込む SDK のモジュール。型定義 (`.d.ts`) が付く |
| `worker.js` | セッションの Worker の入口。同じディレクトリのモジュールを読み込むため、単独では動かない |
| `node.js`、`node-port.js`、`node-worker.js` | Node.js 向けの入口と、`worker_threads` の Worker の入口。ブラウザ向けの入口からは読み込まない |
| `vault.wasm` | `profile-vault` の本番ビルド |
| `integrity.json` | `vault.wasm` の SHA-256 (16 進) と、SRI の書式の SHA-384 |

パッケージ名では、入口の `@fidelogic/vault` のほかに、`@fidelogic/vault/node`、`@fidelogic/vault/worker.js`、`@fidelogic/vault/vault.wasm`、`@fidelogic/vault/integrity.json` を参照できる。

`vault.wasm` は、C ABI の版を `fidelogic_wasm_abi_version` で返す。セッションの Worker は、インスタンス化の直後に SDK が想定する版と照らし、一致しなければ起動の失敗 (`SessionWorkerError` の `startFailed`) にする。このため、`worker.js` と `vault.wasm` は同じ版のパッケージのものを組み合わせる。起動の失敗の原因が版の不一致であることは、コードから分からない。

束ねずに配信する場合は、`dist/` をディレクトリごと配置する。既定では、`worker.js` と `vault.wasm` を SDK のモジュールと同じディレクトリから読み込む (`import.meta.url` からの相対の URL)。バンドラーでページのスクリプトに束ねると、この URL は束ねた後のファイルを基準にする。束ねる場合は `worker.js` も入口の 1 つとして束ね、`VaultClient.load` の `url` と `createWorker` で、配置した場所を指定する。

`integrity` には、`integrity.json` の `vault.wasm` の `integrity` の値を指定する。次は JSON を読み込めるバンドラーで束ねる場合の例である。

```ts
import integrity from '@fidelogic/vault/integrity.json' with { type: 'json' };

const client = await VaultClient.load(
  { url: new URL('./vault.wasm', import.meta.url), integrity: integrity['vault.wasm'].integrity },
  { createWorker: moduleWorkerFactory(new URL('./worker.js', import.meta.url)) },
);
```

`moduleWorkerFactory` は、下の「Trusted Types」の節でアプリが用意する関数である。`integrity` は `sha256-`、`sha384-`、`sha512-` のいずれかで始まる SRI の書式で、無ければ `VaultClient.load` は `TypeError` で失敗し、取得を行わない。

## Node.js で使う

Node.js にはブラウザの `Worker` が無いため、`@fidelogic/vault/node` の `createNodeWorker` を `createWorker` に渡す。`createNodeWorker` は、同じディレクトリの `node-worker.js` を `worker_threads` の Worker として起動する。Node.js の `fetch` は `file:` の URL を取得できないため、Wasm はパッケージの `vault.wasm` を読んでコンパイルし、`module` に渡す。

```ts
import { readFile } from 'node:fs/promises';
import { VaultClient } from '@fidelogic/vault';
import { createNodeWorker } from '@fidelogic/vault/node';

const wasm = await readFile(new URL(import.meta.resolve('@fidelogic/vault/vault.wasm')));
const client = await VaultClient.load(
  { module: await WebAssembly.compile(wasm) },
  { createWorker: createNodeWorker },
);
```

- `module` を渡すと、SDK は SRI のハッシュを検証しない。`vault.wasm` の検証は、パッケージマネージャーのロックファイルの `integrity` に頼る。`integrity.json` の `sha256` と照合することもできる
- セッションの Worker は、施錠するまでプロセスの終了を引き止める。使い終えたセッションは施錠する
- Worker の中の捕捉されない例外と処理されない拒否は、ブラウザと同じく内容を含まない故障 (`SessionWorkerError` の `crashed`) になる。Worker のスレッドが終了した場合も同じである
- 上の CSP、Trusted Types、SRI、COOP / COEP の節は、ブラウザだけに当てはまる

## CSP

サンプルの配信は次の CSP を付けている (改行は読みやすさのためで、実際は 1 行である)。`trusted-types` には、アプリが作るポリシーの名前を書く。

```text
default-src 'none';
script-src 'self' 'wasm-unsafe-eval';
style-src 'self';
img-src 'self';
connect-src 'self';
worker-src 'self';
base-uri 'none';
form-action 'none';
frame-ancestors 'none';
require-trusted-types-for 'script';
trusted-types fidelogic-vault-sample
```

SDK に関わる指定は次のとおりである。

- `script-src` の `'wasm-unsafe-eval'`: SDK はページで `vault.wasm` をコンパイルする。無いと、`VaultClient.load` が `VaultLoadError` の `invalidModule` で失敗する。このコードは不正なモジュールの場合と同じで、CSP が原因であることはコードから分からない
- `connect-src`: `vault.wasm` の取得に使う
- `worker-src`: `worker.js` の起動に使う
- `'unsafe-eval'` は要らない。`'unsafe-eval'` の無い上の CSP の下で、作成から施錠までの操作を確かめている

`worker.js` の応答にもページと同じ CSP を付ける。Firefox と WebKit は、Worker の CSP に `'wasm-unsafe-eval'` が無いと Wasm のインスタンスを作れず、作成と読み込みが `SessionWorkerError` の `startFailed` で失敗する。Chromium は Worker の CSP でこれを制限しない。

## Trusted Types

CSP に `require-trusted-types-for 'script'` があると、`new Worker` に文字列や `URL` を渡せない。SDK の既定の Worker の生成はこの制限で失敗し、作成と読み込みが `SessionWorkerError` の `startFailed` になる。この場合も、原因が Trusted Types であることはコードから分からない。

Trusted Types を強制するページでは、`VaultClient.load` の `createWorker` に、ポリシーを通した URL で Worker を作る関数を渡す。ポリシーは `worker.js` の URL だけを許す。次はサンプルの `sample/app/worker-policy.ts` を短くしたものである。

```ts
export function moduleWorkerFactory(workerUrl: URL): () => WorkerPort {
  const href = workerUrl.href;
  const policy = globalThis.trustedTypes?.createPolicy('fidelogic-vault-sample', {
    createScriptURL(input) {
      if (input !== href) {
        throw new TypeError('許可していない Worker の URL です。');
      }
      return input;
    },
  });
  return () => {
    const worker = new Worker(policy?.createScriptURL(href) ?? href, { type: 'module' });
    return {
      postMessage: (message, transfer) => worker.postMessage(message, transfer),
      listen(listener) {
        worker.onmessage = (event) => listener.message(event.data);
        worker.onmessageerror = () => listener.failure();
        worker.onerror = (event) => {
          event.preventDefault();
          listener.failure();
        };
      },
      terminate: () => worker.terminate(),
    };
  };
}
```

- `moduleWorkerFactory` はページで 1 回だけ呼び、返った関数を `createWorker` に渡す。CSP の `trusted-types` に `'allow-duplicates'` が無ければ、同じ名前のポリシーの 2 回目の作成は拒否される
- `listen` の `failure` には例外の内容を渡さない。`onerror` で `preventDefault` を呼び、Worker の例外をページのグローバルスコープへ伝えない
- `trustedTypes` の無いエンジンでは URL をそのまま使う

## SRI

- `vault.wasm`: SDK が `integrity` を必須にし、`fetch` で検証する。`VaultClient.load` にコンパイル済みのモジュール (`module`) を渡す場合は、SDK は取得も検証も行わないため、モジュールの完全性はアプリが確かめる。`integrity.json` の値は Wasm と同じパッケージから得るため、この値で検知できるのは配信の経路やサーバーでの改変で、パッケージ自体の改ざんは検知できない
- ページのスクリプト: SDK やアプリのスクリプトをページと別のオリジン (CDN など) から配る場合は、`<script>` に `integrity` と `crossorigin` を付ける。ページの HTML と同じサーバーから配る場合は、SRI を付けても、そのサーバーの改ざんは防げない (改ざんした側がハッシュも書き換えられる)
- `worker.js`: `Worker` のコンストラクターには `integrity` を指定する口が無いため、SRI で固定できない。ページと同じオリジンから配り、CSP の `worker-src` で起動できる URL をオリジンに絞り、Trusted Types を強制するブラウザでは、上のポリシーで URL を 1 つに絞る

サンプルは `vault.wasm` にだけ SRI を付けている。画面のスクリプトと `worker.js` はページと同じオリジンから配っている。

## 表示した平文の扱い

SDK が消去するのは、SDK が受け取る秘密の `Uint8Array` と、コールバックに渡す秘密の `Uint8Array` (秘密のフィールドの値、リカバリーコード) までである。`listEntries` が返すタイトル、ユーザー名、URL の配列は消去しない。JavaScript の文字列は書き換えられず、ガベージコレクションまで残る。入力欄の値と DOM に置いた文字列も、SDK は消去できない。サンプルは次のように扱っている。

- 入力欄の値は SDK を呼ぶ直前に `TextEncoder` で `Uint8Array` にし、入力欄を空にする。SDK に渡す前に失敗した場合も、配列をゼロで上書きする
- 秘密のフィールドは `withSecretField` で取り出し、コールバックの外へ配列を持ち出さない。持ち出す場合は、複製した値をアプリが管理する
- 表示は `textContent` で行い、HTML として解釈させない
- 施錠するときに、表示した平文と、送信していない入力を DOM から取り除く
- ページを離れるとき (`pagehide`) もセッションを施錠する
- 作成で示されたリカバリーコードは、利用者が控えたことを確かめるまで Vault を保管せず、確かめた後に DOM から取り除く。`createVault` は、コールバックの決着を待ってから Vault を返す

クリップボードへの複写、画面の読み上げ、ブラウザの自動入力などに渡した値も、SDK の消去の対象外である。

## Spectre 系への備え (COOP / COEP)

SDK は `SharedArrayBuffer` を使わないため、オリジンの隔離 (`crossOriginIsolated`) を必要としない。ただし、Spectre 系への備えとして、COOP と COEP の設定を推奨する。

- SDK の Worker (Dedicated Worker) は、ページと同じオリジンで動く。Worker に分けても、ページと別のプロセスになるとは限らないため、投機的実行による読み出しへの備えにはならない
- SDK の保証は CPU の投機的実行を扱わない ([保証の範囲](assurance-scope.md))。ブラウザが別のオリジンのページを同じプロセスに置かないことが、この攻撃への主な備えになる

サンプルはすべての応答に次のヘッダーを付けている。

```text
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
Cross-Origin-Resource-Policy: same-origin
```

- `Cross-Origin-Opener-Policy: same-origin` は、別のオリジンのウィンドウとページの間の参照 (`window.opener` など) を切る
- `Cross-Origin-Embedder-Policy: require-corp` は、読み込みを許可していない別のオリジンのリソースを、ページに読み込ませない
- `Cross-Origin-Resource-Policy: same-origin` は、アプリの応答を別のオリジンのページに読み込ませない
- 両方を設定すると、`crossOriginIsolated` が `true` になる。設定が効いているかは、ページでこの値を見て確かめる
- 別のオリジンの画像やスクリプトを使う場合は、その応答に CORP か CORS の許可が要る。ポップアップとの `window.opener` での連携も使えなくなる
- `crossOriginIsolated` のページでは、ページのスクリプトが `SharedArrayBuffer` と精度の高いタイマーを使える。ページで攻撃者のスクリプトが動く場合は、上の「責任の分担」で述べたとおり、SDK は秘密を守れない

## 保管とタブ間の排他

SDK は Vault を保管しない。保管先、タブ間の排他、世代の照合はアプリが行う。サンプルの手順は次のとおりである。

1. Vault を開くときに、Web Locks API でロックを待たずに取得する (`ifAvailable`)。取得できなければ、別のタブで使用中として開かない
2. ロックを保持したまま、保管先から Vault を読み込み、`openVault` でセッションを開く。ロックは施錠するまで保持する
3. 保存では保管先を読み直し、`readVaultMetadata` で求めた世代を `seal` に渡す
4. `seal` が返した Vault で、保管先を置き換える。置き換えでは、保管先の世代が手順 3 で読んだ世代のままであることを確かめる
5. 施錠するときは実行中の保存の決着を待ってから `lock` を呼び、その後にロックを解放する

- 開いた時点の世代を `seal` に渡すと、セッションの世代と常に一致するため、保管先の変化を検知できない
- 同じセッションの保存は 1 つずつ行う。続けて呼ぶと、2 回目の読み直しが 1 回目の書き込みの前になり、`rollbackDetected` で失敗する
- `seal` に成功した後に書き込みが失敗すると、セッションの世代だけが 1 つ進む。保管先の世代が失敗の時のままなら、セッションの世代を `seal` に渡し、置き換えでは保管先の世代を照合して、保存し直せる。保管先の世代が変わっていれば、施錠して開き直す (サンプルの `sample/app/vault-service.ts`)
- Web Locks のロックの解放は非同期である。解放の直後に同じ名前のロックを取得すると、失敗することがある。`navigator.locks.request` が返す約束の決着で、解放が済んだことを待つ
- IndexedDB では世代の照合と置き換えを 1 つの `readwrite` のトランザクションで行う
- OPFS では、照合と置き換えが 1 つの操作にならないため、ロックの中で行う。サンプルは `move()` を使わず、2 つのファイルに交互に書き、完了の印 (長さと世代) で途中で切れたファイルを読み飛ばす。WebKit のプライベートブラウズのように、OPFS を使えない環境がある

ロックに従わない書き込みで保管先の世代が変わった場合は、`seal` が `rollbackDetected` で拒否するか、手順 4 の照合が失敗する。どちらの場合も、この呼び出しは保管先を変えない。ただし OPFS では、照合と置き換えが 1 つの操作でないため、その間の書き込みは検知できない。世代が同じで内容の異なる書き込みも、検知できない。

## サンプルの動かし方

1. リポジトリの最上位で `scripts/ci/check_wasm_size.sh` を実行し、本番ビルドの `vault.wasm` を作る
2. `packages/vault` で `npm run sample` を実行し、表示された URL を開く

| ファイル | 内容 |
| :-- | :-- |
| `sample/serve.ts` | 組み立てと配信。CSP、COOP / COEP のヘッダー、`vault.wasm` の SRI のハッシュの埋め込み |
| `sample/app/worker-policy.ts` | Trusted Types のポリシーを通した Worker の生成 |
| `sample/app/vault-lock.ts` | Web Locks API のロック |
| `sample/app/vault-service.ts` | 作成、開く、保存、施錠の手順 |
| `sample/app/indexeddb-store.ts`、`sample/app/opfs-store.ts` | 保管先 |
| `sample/app/main.ts` | 画面と、平文の扱い |

## 確かめていること

SDK とサンプルの挙動は `packages/vault/browser-test/` の実ブラウザのテスト (Chromium 159、Firefox 159、WebKit 27.2) で確かめている。COOP、COEP、CORP の各ヘッダーの働きの説明は各仕様によるもので、テストで確かめたのは、サンプルで `crossOriginIsolated` が `true` になることである。サンプルのテストは `src/` を束ねて配信し、ほかのテストは配布物と同じ工程で組み立てた `dist/` を配信する。

- `policy.test.ts`: CSP に `'wasm-unsafe-eval'` が無い場合の失敗、Worker の CSP の違い、Trusted Types の強制で既定の Worker の生成が失敗すること
- `sample.test.ts`: 上の CSP、Trusted Types の強制、COOP / COEP の下でのサンプルの操作、`crossOriginIsolated`、タブ間の排他、`rollbackDetected`、書き込みの失敗からの保存し直し
- `sample-store.test.ts`: 保管先の世代の照合、OPFS の途中で切れたファイルの読み飛ばし、ロックの取得と解放、保存の手順

モバイルのブラウザ、CDN からの配信、別のオリジンのリソースを使うページでは確かめていない。

Node.js での挙動は、`packages/vault/test/` のテスト (Node.js 24) と、CI の Node.js 22.0.0 での確認で確かめている。

- `session-integration.test.ts`、`client-integration.test.ts`: 配布する `worker_threads` の入口と送受信口で、本番ビルドの Wasm を使った一連の操作、故障 (トラップ、応答しない Worker、非同期の例外、処理されない拒否) の扱い
- `node.test.ts`: 送受信口が、例外と Worker のスレッドの終了を内容を渡さない故障にすること
- `package.test.ts`: 組み立てた配布物をパッケージ名で読み込み、`scripts/check-node.mjs` で一連の操作を行う
