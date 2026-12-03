# SDK の導入の手引き

ブラウザのアプリに `@fidelogic/vault` (`packages/vault`) を組み込むときに、アプリの側で行うことをまとめる。Node.js で使う場合の違いは「Node.js で使う」の節にある。
SDK が消去を扱うのは、Wasm の線形メモリと、SDK が受け渡す `Uint8Array` の中の秘密までである。確かめた範囲は [保証の範囲](assurance-scope.md) にある。ページのスクリプトの完全性、画面に表示した平文、Vault の保管と排他は、アプリの責任になる。

参照実装として、`packages/vault/sample/` にサンプル SPA がある。この手引きの設定はサンプルの配信 (`sample/serve.ts`) と同じで、サンプルの動作は実ブラウザのテスト (Chromium、Firefox、WebKit) で確かめている。保証の範囲と対象外は [保証の範囲](assurance-scope.md) にある。

## 責任の分担

| 対象 | SDK が行うこと | アプリが行うこと |
| :-- | :-- | :-- |
| Wasm の取得 | `integrity` (SRI のハッシュ) を必須とし、`fetch` で検証する | 配布物のハッシュを指定する |
| 秘密の受け渡し | 受け取った秘密の `Uint8Array` を、呼び出しの中でゼロで上書きする。返す秘密は、コールバックの終了時にゼロで上書きする | 入力欄の文字列、表示した平文、複製した値を扱う |
| セッション | セッションごとに Worker を 1 つ起動し、施錠と破棄の応答を上限の時間まで待って Worker を停止する。成功を確認できなければ `lockNotConfirmed` で失敗する。Worker が故障を検知した場合は、`fatal` を通知する前に線形メモリの全体をゼロで上書きする (応答しない Worker とスレッドが終了した Worker の線形メモリは、上書きされずにブラウザかプロセスが解放するまで残る)。無操作の期限、タブが隠れたとき、ページを離れるときにも施錠する (「自動施錠と再認証」の節) | 使い終えたセッションを施錠する。自動で施錠されたセッションの後始末 (`onLocked` の通知を受けた画面の切り替え) と、開き直し |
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

TypeScript で使う場合は、TypeScript 5.7 以降を対象にする。配布する型定義 (`dist/*.d.ts`) は、`Uint8Array<ArrayBuffer>` のように `Uint8Array` を型引数付きで使い、この書き方は 5.7 で導入された。TypeScript 5.9.3 と 6.0.3 では、Release の tarball を導入して SDK を使う `.ts` を `--strict` で検査し、通ることを確かめた。5.6.3 では、型定義の 15 か所で `TS2315: Type 'Uint8Array' is not generic.` になり、検査が止まる。5.7 と 5.8 は、版ごとには確かめていない。5.6.3 でも、`--skipLibCheck` を付けると検査は通る。JS の実行には影響しない。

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
| `webauthn.js` | WebAuthn PRF の補助。`index.js` は読み込まない。使う場合だけ `@fidelogic/vault/webauthn` を読み込む。使わずに、アプリが `navigator.credentials` を直接呼んでもよい |
| `node.js`、`node-port.js`、`node-worker.js` | Node.js 向けの入口と、`worker_threads` の Worker の入口。ブラウザ向けの入口からは読み込まない |
| `vault.wasm` | `profile-vault` の本番ビルド |
| `integrity.json` | `vault.wasm` の SHA-256 (16 進) と、SRI の書式の SHA-384 |

パッケージ名では、入口の `@fidelogic/vault` のほかに、`@fidelogic/vault/node`、`@fidelogic/vault/webauthn`、`@fidelogic/vault/worker.js`、`@fidelogic/vault/vault.wasm`、`@fidelogic/vault/integrity.json` を参照できる。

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
- Worker の中の捕捉されない例外と処理されない拒否は、ブラウザと同じく内容を含まない故障 (`SessionWorkerError` の `crashed`) になる。Worker のスレッドが終了した場合も同じである。故障を検知した Worker は、線形メモリの全体を上書きしてから通知する。スレッドが終了した場合と、応答しない場合は、線形メモリが上書きされない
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

CSP が SDK の動作を拒否したときの失敗は、次のとおりである。どの場合も、エラーのコードと内容からは CSP が原因と分からない。原因は、ブラウザの開発者ツールのコンソールに出る、CSP の違反の報告で確かめる。

| 拒否された指定 | 失敗 | 確認 |
| :-- | :-- | :-- |
| ページの `script-src` に `'wasm-unsafe-eval'` が無い | `VaultClient.load` が `VaultLoadError` の `invalidModule` で失敗する。モジュールが不正な場合と同じコードである | 実ブラウザ |
| `worker.js` の CSP に `'wasm-unsafe-eval'` が無い (Firefox、WebKit) | 作成と読み込みが `SessionWorkerError` の `startFailed` で失敗する | 実ブラウザ |
| `require-trusted-types-for 'script'` の下で、既定の Worker を生成する | 同上 (「Trusted Types」の節) | 実ブラウザ |
| `connect-src` が `vault.wasm` の取得を拒否する | `VaultLoadError` の `fetchFailed` で失敗する。通信の失敗とハッシュの不一致も同じコードである | ソースの読解。実ブラウザでは確かめていない |
| `worker-src` が `worker.js` の起動を拒否する | `SessionWorkerError` の `startFailed` で失敗する | ソースの読解。実ブラウザでは確かめていない |

実ブラウザで確かめたのは、Chromium 159、Firefox 159、WebKit 27.2 である。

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
- 施錠するときに、表示した平文と、送信していない入力を DOM から取り除く。SDK が自動で施錠した場合 (`onLocked` の通知) も同じである。SDK は DOM を扱わないため、通知を受けたアプリが取り除く
- ページを離れるとき (`pagehide`) もセッションを施錠する
- 作成で示されたリカバリーコードは、利用者が控えたことを確かめるまで Vault を保管せず、確かめた後に DOM から取り除く。`createVault` は、コールバックの決着を待ってから Vault を返す

クリップボードへの複写、画面の読み上げ、ブラウザの自動入力などに渡した値も、SDK の消去の対象外である。

## ユーザー名の正準化

`upsertEntry` は、ユーザー名を PRECIS の `UsernameCaseMapped` で、パスワードを `OpaqueString` で、Wasm の中で正準化する。ユーザー名の正準化は RFC 8265 の一部で、保存されるユーザー名は、アプリが渡した文字列と違う場合がある。

ユーザー名には、次の規則を、この順に適用する。結果が安定するまで繰り返し、安定しない場合は拒否する (`invalidParameter`)。

| 規則 | この SDK の動作 |
| :-- | :-- |
| 幅の写像 | 全角と半角の文字を、通常の幅の文字へ写す。全角の `ＡＬＩＣＥ` は `ALICE` になる。半角カナの濁点 (`ｶﾞ`) は、結合文字を経て `ガ` になる。全角の空白は ASCII の空白になり、禁止される |
| 小文字化 | Unicode 18.0.0 の、文字ごとの 1 対 1 の写像で、大文字とタイトルケースの文字を小文字にする。ASCII だけでなく、ラテン文字、ギリシャ文字、キリル文字、アルメニア文字、ジョージア文字なども対象である |
| 正規化 | 完全な NFC (Unicode 18.0.0)。`U+304B` (か) と `U+3099` (濁点) の分解された並びは、`U+304C` (が) になる |

RFC 8265 と異なる点は、次のとおりである。

| 項目 | この SDK の動作 |
| :-- | :-- |
| 小文字化の方式 | JavaScript の `toLowerCase()` と違い、前後の文字で結果を変えない。`U+0130` は `i` になり (`toLowerCase()` は `i` と `U+0307`)、語末の `Σ` も `σ` になる (`toLowerCase()` は `ς`) |
| Bidi 規則 | 適用しない |
| `IdentifierClass` の禁止 | 制御文字、空白、サロゲート、私用領域、非文字などに限る。互換文字 (`Ⅳ` など)、記号 (`∞` など)、未割り当てのコードポイントは拒否しない |

- ユーザー名は鍵の導出に使わない。正準化の違いが、Vault の解錠に影響することはない
- 全角と半角、大文字と小文字、合成済みと分解された並びは、同じユーザー名になる。ただし、見た目が似た別の文字 (`I` と `l` など) や、Bidi 規則と互換文字の扱いの違いは、SDK では同一視しない。アプリが必要なら、渡す前にそろえる
- パスワードは、完全な NFC (Unicode 18.0.0) を適用する。合成済みの文字で入力した場合と、分解された文字で入力した場合は、同じパスワードになる

## 自動施錠と再認証

解錠したセッションは、次の場合に SDK が自動で施錠する。期限の判定と施錠は Wasm が行い、SDK は経過時間の通知とページの出来事の購読だけを担う。

| 場合 | 動作 |
| :-- | :-- |
| 無操作の経過が `idleLimitMs` に達した | Wasm が施錠し、Worker を停止する。DEK と付随データは Wasm の線形メモリから消える |
| 再認証が `maxReauthFailures` 回続けて失敗した | 同上 |
| ページを離れる (`pagehide`) | 常に施錠する。bfcache から復元されたページでも、セッションは施錠済みのままである。アプリは、`pageshow` の `persisted` が真のときに、`openVault` し直す |
| タブが隠れた (`visibilitychange`) | `lockOnHidden: true` のときだけ施錠する。既定は施錠しない |

`openVault` の第 2 引数で設定する。省略した項目は既定値になる。設定は、セッションを開く前に検査する。範囲外の値は `RangeError`、型の誤りは `TypeError` になり、Worker は起動しない。

| 項目 | 既定値 | 内容 |
| :-- | :-- | :-- |
| `idleLimitMs` | 300000 (5 分) | 無操作の上限 (ミリ秒)。エントリの操作を行うたびに、経過は 0 に戻る |
| `reauthWindowMs` | 60000 (1 分) | 再認証の有効期間 (ミリ秒)。特権操作 (`changePassword`、`addPrfSlot`、`removePrfSlot`) は、再認証からこの間だけ行える |
| `maxReauthFailures` | 5 | 再認証の連続失敗の上限。上限に達すると施錠する |
| `singleUseReauth` | `false` | `true` なら、1 回の再認証で特権操作を 1 回だけ許す |
| `lockOnHidden` | `false` | タブが隠れたときに施錠するか |
| `onLocked` | なし | SDK が自動で施錠したときに、理由 (`"expired"`、`"hidden"`、`"pagehide"`) を受け取る関数。関数が例外を投げても、SDK は無視する |

```ts
const session = await client.openVault(vaultBytes, {
  idleLimitMs: 120_000,
  lockOnHidden: true,
  onLocked: (reason) => showLockedScreen(reason),
});
await session.unlockWithPassword(password);

// 特権操作の前に再認証する。再認証の資格情報が違えば、認証の失敗で拒否する。
await session.reauthWithPassword(currentPassword);
await session.changePassword(newPassword);
```

- 期限などで自動で施錠された後、そのセッションの操作は `SessionWorkerError` (`closed`) で失敗する。Vault は、保管先から読み直して `openVault` し直す。`seal` していない変更 (追加、更新、削除、`changePassword`、`addPrfSlot`、`removePrfSlot`) は、施錠で失われる。保存の頻度は、`idleLimitMs` に合わせて決める
- `onLocked` が呼ばれる時点は、理由によって異なる。
  - `"expired"` (無操作の期限と、再認証の連続失敗): Worker を停止した直後に、同期で呼ぶ。通知の時点で、DEK は Wasm の線形メモリから消えている
  - `"hidden"` (`lockOnHidden`) と `"pagehide"`: SDK が `lock()` を呼び、その決着の後で呼ぶ。`lock()` は Worker の応答を `lockTimeoutMs` (既定 10 秒) まで待つため、Worker の応答が遅いと、通知までの間、アプリは施錠を知らず、DOM の平文も残る。成功を確認できなかった場合 (`lockNotConfirmed`) も、決着の後に通知する
  - 画面から平文を早く取り除きたい場合は、アプリが `visibilitychange` と `pagehide` を自前でも購読し、通知を待たずに DOM を消す。この遅れは、ソースの読解による。実ブラウザで遅延は確かめていない
- `changePassword` は、マスターパスワードのスロットだけを新しいパスワードで包み直す。DEK は変わらない。結果を保管先へ書くには、これまでどおり `seal` を呼ぶ。保管先の古い Vault は、古いパスワードで開けるままになる。DEK が同じため、変更前の Vault の複製と古いパスワードを持つ者は、その複製から DEK を得て、変更後の Vault の内容も復号できる。古いパスワードの漏洩に備える場合は、パスワードの変更ではなく、DEK を入れ替える手段 (CLI の `rotate-key --full-dek`。既定の `--kek-only` は DEK を変えない。SDK には無い) を使う
- 再認証の資格情報は、マスターパスワード (`reauthWithPassword`) かリカバリーコード (`reauthWithRecoveryCode`) である。再認証に失敗する原因は区別されない
- Wasm が経過を知るのは、SDK が通知したときだけである。通知は 1 秒ごとのため、期限を過ぎてから施錠されるまで、最大で約 1 秒かかる。その間に行った操作は、期限の前の操作として扱われる。ブラウザがタイマーを抑制するバックグラウンドのタブでは、施錠はさらに遅れる。タブが表示に戻ったときは、すぐに通知する
- 経過時間は、単調時計 (`performance.now()`) と壁時計 (`Date.now()`) の進みのうち、大きいほうを採る。スリープで単調時計が止まる環境でも、壁時計が進めばその分を数える。利用者が時刻を戻しても、単調時計が進めばその分を数える。この SDK は、時計を差し替える手段を提供しない
- 通知が止まると、期限では施錠されない。ページのスクリプトが止まる場合 (タブの凍結など) は、再開した最初の通知で、溜まった経過をまとめて渡す。凍結中の秘密の保護は、ブラウザに依存する
- 実ブラウザでの確認は、Playwright の `clock` で時計を進めて行った。バックグラウンドのタブでブラウザがタイマーを抑制する挙動と、実際のスリープは再現していない。どちらも、タブが表示に戻ったときの通知か、壁時計の進みで取り戻す設計で、その挙動は Node.js のテスト (偽の時計) で確かめた。実ブラウザでは確かめていない
- この見張りの処理 (タイマーとページの出来事の購読) は、Rocq の証明と Wasm の逆アセンブル検査の対象外である。期限の判定そのもの (Wasm の側) は、証明のモデルに対応する。範囲は [保証の範囲](assurance-scope.md) にある
- サンプルは、`pagehide` での施錠を自前でも行う。SDK の自動施錠と重複しても、施錠は 1 回だけ行われる
- サンプルは `onLocked` を購読し、自動で施錠された場合に、ユーザーの施錠と同じ後始末 (施錠の画面、DOM の消去、ロックの解放) を行う。状態の表示には、理由と、保存していない変更が失われたことを出す。期限などの設定の画面は持たず、既定 (無操作 5 分) のままである

## WebAuthn PRF (Slot 1)

Vault の DEK を包むスロットのうち、Slot 1 は WebAuthn の PRF 拡張の出力を鍵素材にする。この SDK は `navigator.credentials` を呼ばない。WebAuthn の実行はアプリが行い、SDK は、PRF の評価に渡す salt と、得た出力の受け渡しだけを担う。

| API | 内容 |
| :-- | :-- |
| `generatePrfSalt()` | 32 バイトの乱数を返す。PRF の評価と `addPrfSlot` へ、同じ値を渡す。秘密ではない |
| `session.prfSalt()` | 施錠中のセッションの Slot 1 の salt を返す。解錠のための PRF の評価に使う。Vault のファイルに平文で入っている値で、秘密ではない |
| `session.unlockWithPrf(prfOutput)` | PRF の出力で解錠する |
| `session.addPrfSlot(prfOutput, salt)` | Slot 1 を追加する。既にある場合は置き換える。再認証が要る |
| `session.removePrfSlot()` | Slot 1 を取り除く。再認証が要る。Slot 1 が無い場合は、何も変えずに成功する |

```ts
// 登録 (解錠した後)。PRF の評価と `addPrfSlot` に、同じ salt を渡す。
const salt = generatePrfSalt();
const prfOutput = await evaluatePrf(salt); // アプリが WebAuthn で行い、32 バイト以上の出力を Uint8Array で得る
await session.reauthWithPassword(password);
await session.addPrfSlot(prfOutput, salt); // prfOutput は、呼び出しの中でゼロで上書きされる
const sealed = await session.seal(storedEpoch);

// 解錠 (施錠中)。
const locked = await client.openVault(storedBytes);
const challengeSalt = await locked.prfSalt();
await locked.unlockWithPrf(await evaluatePrf(challengeSalt));
```

- PRF の出力は 32 バイト以上、salt は 32 バイトである。外れた場合、`addPrfSlot` は `invalidParameter` で、Vault は変わらない
- 解錠に失敗した原因は区別されない。32 バイト未満の出力、別のパスキーの出力、Slot 1 の無い Vault は、どれも `authenticationFailed` である。`prfSalt` は、Slot 1 が無い Vault と、解錠済みのセッションで `invalidState` になる。解錠の前に `prfSalt` で、PRF での解錠を試せるかを調べられる
- 追加と削除は、パスワードの変更と同じ特権操作で、再認証の有効期間 (`reauthWindowMs`) の中だけ行える。再認証が無いか有効期間の外の場合は `invalidState` で、Vault は変わらない。追加と削除はセッションの中の Vault にだけ反映するため、結果を保管先へ書くには `seal` を呼ぶ
- Slot 1 があるとき、健全な Slot 0 (マスターパスワード) か Slot 2 (リカバリーコード) の少なくとも一方が必要である。追加の結果がこれを満たさない場合は、`invalidState` で拒否する。パスキーを失っても、他のスロットで解錠できる
- PRF の出力は、`unlockWithPrf` と `addPrfSlot` の呼び出しの中でゼロで上書きする。Worker へは複製を転送し、Worker は受け取った領域を消去する。認証器、OS、ブラウザの内部にある出力の複製は、この SDK では消せない
- Slot 0 と Slot 2 が無く、Slot 1 だけがあるファイルでの動作は、実ファイルでは確かめていない。追加を拒否する条件は Wasm 側にあり、この SDK のテストは、Slot 0 を持つ Vault での追加と削除だけを対象にしている

### WebAuthn の呼び出し

アプリは、登録 (`create()`) と解錠 (`get()`) で `navigator.credentials` を呼ぶ。呼び出しで間違えやすい点を引き受ける補助が、サブパス `@fidelogic/vault/webauthn` にある。`@fidelogic/vault` の入口は、この補助を読み込まない。使わずに、アプリが直接呼んでもよい。

| API | 内容 |
| :-- | :-- |
| `probePrfSupport()` | `PublicKeyCredential.getClientCapabilities()` の `extension:prf` を、`available`、`unavailable`、`unknown` で返す。助言であり、例外は投げない |
| `prfCreateOptions(options, salt)` | `create()` の `publicKey` に、`extensions.prf.eval.first` と `authenticatorSelection.userVerification: "required"` を足した複製を返す |
| `prfGetOptions(options, salt)` | `get()` の `publicKey` に、`extensions.prf.eval.first` と `userVerification: "required"` を足した複製を返す |
| `readPrfOutput(credential)` | `create()` か `get()` の結果から、PRF の出力を `Uint8Array` で取り出す。無い場合は `undefined` |

```ts
import { generatePrfSalt } from "@fidelogic/vault";
import { prfCreateOptions, prfGetOptions, readPrfOutput } from "@fidelogic/vault/webauthn";

// 登録。`create()` の結果に出力があれば、それを使う。無い認証器では、同じ salt で `get()` を呼んで評価する。
const salt = generatePrfSalt();
const registration: PublicKeyCredentialCreationOptions = { challenge, rp, user, pubKeyCredParams };
const created = (await navigator.credentials.create({
  publicKey: prfCreateOptions(registration, salt),
})) as PublicKeyCredential;
const prfOutput = readPrfOutput(created) ?? (await evaluateWithGet(created.rawId, salt));
await session.reauthWithPassword(password);
await session.addPrfSlot(prfOutput, salt); // prfOutput は、呼び出しの中でゼロで上書きされる

// 解錠。Slot 1 は資格情報の ID を持たないため、アプリが保管しておき、`allowCredentials` に渡す。
async function evaluateWithGet(credentialId: BufferSource, challengeSalt: Uint8Array): Promise<Uint8Array> {
  const request: PublicKeyCredentialRequestOptions = {
    challenge: freshChallenge(),
    allowCredentials: [{ type: "public-key", id: credentialId }],
  };
  const assertion = (await navigator.credentials.get({
    publicKey: prfGetOptions(request, challengeSalt),
  })) as PublicKeyCredential;
  const output = readPrfOutput(assertion);
  if (output === undefined) {
    throw new Error("PRF の出力が得られませんでした。");
  }
  return output;
}
const locked = await client.openVault(storedBytes);
await locked.unlockWithPrf(await evaluateWithGet(storedCredentialId, await locked.prfSalt()));
```

- `userVerification` は、`create()` と `get()` の両方で `required` にそろえる。補助は、渡された指定を `required` に置き換える。食い違うと、認証器が別の内部の秘密を使い、同じ salt でも別の出力になりうる (Chromium の課題 40140659)。この挙動は、仮想認証器が区別しないため、このリポジトリのテストでは確かめていない
- 能力の判定は助言である。`getClientCapabilities()` は、対応する認証器を `false` と報告する提供元と、対応しないのに `true` と報告する提供元がある。Chromium 159 では、PRF に対応しない仮想認証器でも `true` と報告されることを測った。登録と解錠は、報告によらず試し、`readPrfOutput` が `undefined` を返した場合や、`unlockWithPrf` が失敗した場合の案内を用意する。登録時の `prf.enabled` も、登録後の評価の成功を保証しない
- 補助は、`salt` が 32 バイトの `Uint8Array` でない場合に、`TypeError` か `RangeError` を投げる。DOM の型には依存せず、渡された指定の型を保つ。型を保つため、`PublicKeyCredentialCreationOptions` のように型を付けた変数で渡す。リテラルを直接渡すと、`"public-key"` が `string` に広がる場合がある
- `readPrfOutput` は、出力を複製せず、ブラウザが返した領域を指す `Uint8Array` を返す。`addPrfSlot` と `unlockWithPrf` がゼロで上書きすると、ブラウザが返した領域も消える。同じ資格情報から 2 回取り出さない。Chromium では、`getClientExtensionResults()` が毎回同じ領域を返すため、消去の後の 2 回目はゼロだけの出力になる
- 認証器、OS、ブラウザ、パスキーの提供元の内部にある出力の複製は、この SDK では消せない。補助も、`salt` を複製せず、渡された値のまま保つ
- WebKit には、PRF に関する不具合の報告がある。外部のセキュリティキーでは、WebKit Bug 311099 により、復号されていない値が `results.first` に入ることがあった (Safari Technology Preview 241 で修正されたと報告されている。安定版への取り込みは確かめていない)。PIN の入力を省くキーで `get()` が `null` を返す WebKit Bug 314934 も報告されている (ソースは確かめていない)。PRF の出力と暗号文は、バイトから区別できないため、SDK は検知できない。解錠に失敗しても Slot 0 か Slot 2 で解錠できるように、パスワードかリカバリーコードを常に残す
- `prfUsageDetails` は、W3C の Passkey Endpoints (Working Draft) で、RP が `.well-known` に置く、PRF の利用の説明ページの URL である。SDK の API ではなく、アプリが自分のサイトに置く情報である
- パスキーを削除すると、PRF の内部の秘密も失われ、Slot 1 では解錠できなくなる。WebAuthn の Signal API をアプリが誤って呼ぶと、ブラウザやパスキーの提供元が、有効なパスキーを隠すか削除する場合がある。`signalUnknownCredential` で Slot 1 のパスキーを「不明」と通知しない。`signalAllAcceptedCredentials` に渡す資格情報の ID の一覧に、Slot 1 のパスキーの ID を入れ忘れない (一覧に無いパスキーは、無効と扱われうる)。この SDK は Signal API を呼ばない
- 複数のパスキーの登録と、資格情報の ID の保管は、この SDK の範囲外である。Slot 1 に入る PRF の出力は 1 つで、`addPrfSlot` は既存の Slot 1 を置き換える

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
5. 施錠するときは実行中の保存の決着を待ってから `lock` を呼び、その後にロックを解放する。SDK が自動で施錠した場合 (期限、連続失敗、`pagehide`、`lockOnHidden`) も、`onLocked` の通知を受けて同じ手順を行う。SDK は Worker を止めるだけで、ロックを解放しない。解放しないと、画面が解錠状態のまま残り、別のタブも同じ Vault を開けない。止まったセッションの `lock` は、SDK が行った施錠と同じ結果になる。期限と連続失敗では確認済みとして成功し、タブが隠れた場合と `pagehide` では、成功を確認できなければ `lockNotConfirmed` で失敗する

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
| `sample/app/vault-service.ts` | 作成、開く、保存、施錠の手順。自動施錠の通知を受ける関数の受け渡し |
| `sample/app/indexeddb-store.ts`、`sample/app/opfs-store.ts` | 保管先 |
| `sample/app/main.ts` | 画面と、平文の扱い |

## 確かめていること

SDK とサンプルの挙動は `packages/vault/browser-test/` の実ブラウザのテスト (Chromium 159、Firefox 159、WebKit 27.2) で確かめている。COOP、COEP、CORP の各ヘッダーの働きの説明は各仕様によるもので、テストで確かめたのは、サンプルで `crossOriginIsolated` が `true` になることである。サンプルのテストは `src/` を束ねて配信し、ほかのテストは配布物と同じ工程で組み立てた `dist/` を配信する。

- `policy.test.ts`: CSP に `'wasm-unsafe-eval'` が無い場合の失敗、Worker の CSP の違い、Trusted Types の強制で既定の Worker の生成が失敗すること
- `sample.test.ts`: 上の CSP、Trusted Types の強制、COOP / COEP の下でのサンプルの操作、`crossOriginIsolated`、タブ間の排他、`rollbackDetected`、書き込みの失敗からの保存し直し、無操作の期限での自動施錠 (施錠の画面、平文と入力の消去、ロックの解放、開き直し。時計は Playwright の `clock` で進める)
- `sample-store.test.ts`: 保管先の世代の照合、OPFS の途中で切れたファイルの読み飛ばし、ロックの取得と解放、保存の手順
- `prf.test.ts`: 実ブラウザで、`v1-prf.fvl` の PRF での解錠と、新しい Vault への Slot 1 の追加から保存、開き直し、PRF での解錠までに、渡した配列の消去と転送した領域の長さを確かめる。WebAuthn は使わない
- `webauthn.test.ts`: Chromium の仮想認証器 (PRF 対応) で、補助を通した `navigator.credentials` の登録、Slot 1 の追加、保存、開き直し、`get()` の出力での解錠までに加え、別のパスキーでの解錠の拒否、`create()` が出力を返さない場合の `get()` での評価 (結果から出力を取り除いて模す)、補助が作った `userVerification: "required"` と salt が実際の呼び出しに渡ること、PRF に対応しない認証器での `undefined` を確かめる。CDP の仮想認証器を使うため、Chromium だけで実行する。本物のパスキーと外部のセキュリティキー、`userVerification` の食い違いで出力が変わる挙動は確かめていない (仮想認証器は区別しない)
- `timing.test.ts`: 無操作の期限での施錠と Worker の停止、壁時計だけが進む場合 (スリープを模す) の施錠、再認証の前と有効期間の後のパスワードの変更の拒否、再認証の後の変更から保存、開き直し、新しいパスワードでの解錠、連続失敗での施錠、`lockOnHidden` と `pagehide`。時計は Playwright の `clock` で進める。ページの出来事は、`visibilityState` の差し替えと、`visibilitychange`、`pagehide` の発火で起こす (タブの切り替えそのものではない)

モバイルのブラウザ、CDN からの配信、別のオリジンのリソースを使うページ、本物のパスキーと外部のセキュリティキー、Firefox と WebKit の実際の WebAuthn では確かめていない。

Node.js での挙動は、`packages/vault/test/` のテスト (Node.js 24) と、CI の Node.js 22.0.0 での確認で確かめている。

- `session-integration.test.ts`、`client-integration.test.ts`: 配布する `worker_threads` の入口と送受信口で、本番ビルドの Wasm を使った一連の操作、故障 (トラップ、応答しない Worker、非同期の例外、処理されない拒否) の扱い
- `serve.test.ts`: 模擬のモジュールで、故障 (トラップ、解放の拒否、未知の要求、Worker の例外の通知、C ABI の版の不一致) の後に、`fatal` の通知の前に線形メモリの全体を上書きすること。拡張した線形メモリの上書きと、通知の送信の失敗、上書きの失敗の後も通知することを含む
- `memory-residue.test.ts`: 本番ビルドの Wasm で、解錠中に未知の要求で故障した Worker の線形メモリの全体が、停止の直前にゼロであること (線形メモリの走査は [保証の範囲](assurance-scope.md) にある)
- `client-integration.test.ts` (無操作の期限の節): 本番ビルドの Wasm で、期限の施錠、無操作の経過のリセット、再認証の窓の境界、連続失敗での施錠、パスワードの変更から保存と開き直しまで、1 回で使い切る再認証
- `timing.test.ts`: 設定の検査、経過時間の通知 (2 つの時計、失敗した通知の取り戻し、重複の抑止)、ページの出来事 (表示、隠れる、`pagehide`)、Wasm の施錠の通知を受けた Worker の停止。時計とページの出来事は、テストで差し替えた偽の実装で確かめた。実ブラウザでのタイマーの抑制は確かめていない
- `prf-integration.test.ts`: 本番ビルドの Wasm で、`v1-prf.fvl` の PRF での解錠 (31 バイトと誤った 32 バイトの失敗を含む)、新しい Vault への Slot 1 の追加から保存、開き直し、PRF での解錠まで、置き換えと削除、再認証の有効期間の境界、渡した配列の消去と転送した領域の長さ、線形メモリに PRF の出力が残らないこと。WebAuthn は使わず、出力は固定の値か乱数で与える
- `node.test.ts`: 送受信口が、例外と Worker のスレッドの終了を内容を渡さない故障にすること
- `package.test.ts`: 組み立てた配布物をパッケージ名で読み込み、`scripts/check-node.mjs` で一連の操作を行う
