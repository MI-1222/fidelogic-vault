# 配布物の再現可能なビルド

配布する `vault.wasm` と npm パッケージ (tarball) は、同じソースから作り直すと同じバイト列になるようにビルドする。
手元で作り直してハッシュを比べると、配布物がそのソースから作られたことを確かめられる。

## 作り直して比べる

Docker (linux/amd64 のコンテナを実行できること) と、クレートと npm の依存を取得するためのネットワークが要る。

```bash
git checkout <確かめたいコミット>
./scripts/docker_build_dist.sh out
shasum -a 256 out/vault.wasm out/fidelogic-vault-*.tgz    # Linux では sha256sum
```

`docker_build_dist.sh` は [Dockerfile.dist](../Dockerfile.dist) のイメージを作り、そのコンテナで `out/vault.wasm` とパッケージの tarball を作って、それぞれの SHA-256 を出力する。出力先を省略した場合は `dist/` になる。このハッシュを配布されたファイルのハッシュと比べる。パッケージの `dist/vault.wasm` は `out/vault.wasm` と同じ内容で、そのハッシュは `dist/integrity.json` にも入る。

作業ツリーに未コミットの変更や未追跡のファイルがあると、警告を出してそのままビルドする。比べるときは変更の無いチェックアウトを使う。

## 一致する条件

- 基準の成果物は `Dockerfile.dist` の linux/amd64 の環境で作る
- OS、CPU アーキテクチャ、ツールの版が同じなら、チェックアウト先と `CARGO_HOME` が違っても `vault.wasm` は一致する (CI が確かめる)。tarball の一致は、CI では確かめていない (実機とエミュレーションの比較は次の段落)
- macOS (arm64) と linux/amd64 の `vault.wasm` は一致しないため、パッケージの tarball も一致しない。macOS で作った成果物は、基準の成果物との比較に使えない。パッケージの JS と型定義の出力は、2 つの環境で一致した

amd64 の実機との一致は、`vault.wasm` と tarball について確かめた。GitHub Actions のランナー (amd64 の実機) が `Dockerfile.dist` のコンテナで作った `vault.wasm` と tarball の SHA-256 は、Apple シリコン上のエミュレーションで同じコンテナが同じコミットから作った値と、どちらも一致した。確かめたのは `v0.1.0` の下書きを作ったコミットでの 1 回で、ソースが変わるたびに比べているわけではない。

次の一致は確かめていない。

- linux/arm64 の成果物どうし、または linux/amd64 との比較

## 固定しているもの

| 対象 | 固定する場所 |
| :-- | :-- |
| rustc | [rust-toolchain.toml](../rust-toolchain.toml) と、`Dockerfile.dist` のベースイメージ |
| ビルドの環境 | `Dockerfile.dist` のベースイメージのダイジェスト |
| 依存クレート | `Cargo.lock` (ビルドは `--locked`) |
| Node.js と npm | `Dockerfile.dist` の Node.js のイメージのダイジェスト |
| TypeScript などの開発用の依存 | `packages/vault/package-lock.json` (導入は `npm ci`) |
| パッケージに記録するファイルの権限 | [build_dist.sh](../scripts/build_dist.sh) の `umask` |
| `wasm-opt` (Binaryen) | [install_wasm_tools.sh](../scripts/ci/install_wasm_tools.sh) の版と SHA-256 |
| ビルドと最適化の指定 | [lib_wasm_build.sh](../scripts/ci/lib_wasm_build.sh) と、ルートの `Cargo.toml` の `[profile.release]` |
| 成果物に残るパス | `--remap-path-prefix` で、環境の絶対パスを固定の名前に置き換える |

`Dockerfile.dist` が apt で入れる `ca-certificates` と `curl` は版を固定していない。この 2 つはツールを取得するためにだけ使う。

ビルドのスクリプトは呼び出し元の `RUSTFLAGS` を引き継がない。基準のコンテナの外でビルドする場合は、Cargo の設定ファイルや `CARGO_PROFILE_RELEASE_*` の環境変数が出力を変えうる。

## CI の検査

CI は [check_reproducible_build.sh](../scripts/ci/check_reproducible_build.sh) で、次を確かめる。

- リポジトリでのビルドと、一時ディレクトリに複製して空の `CARGO_HOME` で作ったビルドが一致する
- どちらの成果物にもビルドした環境の絶対パスが残っていない
- サイズゲートが作った本番ビルドが、上のビルドと一致する

パッケージについては、`npm test` が同じ環境で 2 回組み立てた `dist/` の一致を確かめる。tarball の一致は CI では確かめていない。

通常の CI は `Dockerfile.dist` のコンテナではビルドしない。逆アセンブル検査は、検査用の関数を加えたビルドと、配布するビルドの両方に掛ける。2 つは別のバイナリである ([保証の範囲](assurance-scope.md))。

## GitHub Release での配布

配布は [release.yml](../.github/workflows/release.yml) で行い、GitHub Release の下書きを作る。npm には公開しない。手動で起動し、`main` からの起動だけを受け付ける。

1. 通常の CI と同じ検査を、Cargo のキャッシュを使わずに実行する。あわせて、開発用の依存を `npm audit` で検査する
2. `Dockerfile.dist` のコンテナで `vault.wasm` と tarball を作る。tarball に `LICENSE` があることと、tarball の `dist/` が手順 1 で検査した `dist/` と同じであることを確かめる (比べる値は [digest_package_dist.sh](../scripts/ci/digest_package_dist.sh) で求める)。tarball の `package.json` の版が `0.0.0` (未公開を表す値) でなく、tarball の名前と合うことも確かめる ([check_release_version.sh](../scripts/ci/check_release_version.sh))
3. 別のジョブで、ハッシュを照合した `vault.wasm` と tarball に、GitHub の artifact attestation で来歴の証明を付ける
4. さらに別のジョブで、タグ `v<版>` と、同じ版の Release (下書きを含む) が無いことを確かめる。そのうえで Release の下書きを作り、`vault.wasm`、tarball、両者の SHA-256 の一覧 (`SHA256SUMS`) を添付する。版に pre-release の部分 (`0.2.0-beta.1` など) がある場合は、pre-release の Release として作る。公開しても「Latest」にならない
5. 下書きの Release は一覧に出ない。タグ `v<版>` は Release の公開の時に作られ、手順 1 で検査したコミットを指す。公開の前に同じ名前のタグが作られた場合は、そのタグが使われる

手順 3 と 4 のジョブはリポジトリのコードを取得せず、手順 2 のジョブから受け取ったファイルのハッシュを照合してから使う。照合の基準は、同じ成果物に入る `SHA256SUMS` と、tarball についての手順 2 のジョブの出力である。`vault.wasm` は、同じ成果物の `SHA256SUMS` とだけ照合する。証明を付ける権限 (`id-token: write`、`attestations: write`) と Release を作る権限 (`contents: write`) は、それぞれのジョブにだけ与える。手順 2 の 3 つのファイルは、ワークフローの実行結果の成果物としても 7 日間取得できる。

来歴の証明は、下書きと違い、作った時点で公開される。公開リポジトリのため、Sigstore の公開の透明性ログにも記録される。記録されるのはファイルのハッシュ、ワークフロー、コミットで、ファイルそのものは含まない。

### 配布物を確かめる

Release の 3 つのファイルを同じディレクトリに置いて、次を実行する。`<owner>/<repo>` はこのリポジトリである。Release の本文には、名前を埋めたコマンドを載せる。`gh attestation verify` には GitHub CLI が要る。

```bash
sha256sum --check SHA256SUMS    # macOS では shasum -a 256 --check SHA256SUMS
gh attestation verify fidelogic-vault-<版>.tgz --repo <owner>/<repo> \
  --signer-workflow <owner>/<repo>/.github/workflows/release.yml
gh attestation verify vault.wasm --repo <owner>/<repo> \
  --signer-workflow <owner>/<repo>/.github/workflows/release.yml
```

証明が示すのは、ファイルがこのリポジトリの `release.yml` の実行で作られたことと、その実行のコミットである。ソースの内容が正しいことは示さない。ファイルがそのコミットのソースから作られたことは、[作り直して比べる](#作り直して比べる) 手順で、証明とは別に確かめられる。
