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
- OS、CPU アーキテクチャ、ツールの版が同じなら、チェックアウト先と `CARGO_HOME` が違っても一致する
- macOS (arm64) と linux/amd64 の `vault.wasm` は一致しないため、パッケージの tarball も一致しない。macOS で作った成果物は、基準の成果物との比較に使えない。パッケージの JS と型定義の出力は、2 つの環境で一致した

次の一致は確かめていない。

- Apple シリコン上のエミュレーションのコンテナと、amd64 の実機 (GitHub Actions のランナーを含む)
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

通常の CI は `Dockerfile.dist` のコンテナではビルドしない。逆アセンブル検査の対象は検査用のビルドで、配布するビルドとは別のバイナリである ([保証の範囲](assurance-scope.md))。

## npm への公開

公開は [release.yml](../.github/workflows/release.yml) で行う。手動で起動し、`main` からの起動だけを受け付ける。

1. 通常の CI と同じ検査を、Cargo のキャッシュを使わずに実行する。あわせて、開発用の依存を `npm audit` で検査する
2. `Dockerfile.dist` のコンテナで `vault.wasm` と tarball を作る。tarball に `LICENSE` があることと、tarball の `dist/` が手順 1 で検査した `dist/` と同じであることを確かめる (比べる値は [digest_package_dist.sh](../scripts/ci/digest_package_dist.sh) で求める)
3. 別のジョブで、ハッシュを照合した tarball を `npm stage publish` で登録する。このジョブはリポジトリのコードを取得しない。npm の認証には Trusted Publishing (OIDC) を使い、来歴 (provenance) を付ける
4. 登録した版は、npm のサイトで 2 要素認証によって承認するまで公開されない

手順 2 の `vault.wasm`、tarball、両者の SHA-256 の一覧 (`SHA256SUMS`) は、ワークフローの実行結果の成果物として 7 日間取得できる。
