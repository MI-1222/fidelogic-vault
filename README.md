# Fidelogic Vault (Fides Logic Vault System)

セキュリティの不変条件をテストするだけでなくRocq (旧 Coq)でモデルとして形式化して、そのモデルについて**証明**し、Rustの`no_std`コアに実装して、最適化後のWasmバイトコードを一部の経路についてCIで検査する暗号化Vault基盤

> **Fidelogic**(/fɪ.dəˈlɑː.dʒɪk/) — _Fides (ラテン語: 信義・信託・信頼) + Logic_

## 保証の範囲

- Rocq の定理は、定理が扱うモデルについての事実である。Rust の実装との対応は、性質ごとに異なる
- Wasm に対する保証は、`wasm-opt -Oz` で最適化した後のバイトコードについて、CI が静的に検査する範囲と、決めた操作の列で線形メモリを走査する範囲に限る。逆アセンブル検査は、検査用の関数を加えたビルドと、配布するビルドの両方に掛ける。2 つは別のバイナリで、検査用の関数を起点にする確認は前者だけである
- ブラウザの JIT / AOT コンパイラが生成する機械語、CPU の投機的実行 (Spectre 系)、実行時間、JavaScript 側の処理は保証しない

性質ごとの確認の方法と限界は、[保証の範囲](docs/assurance-scope.md) にまとめている。

ブラウザのアプリに SDK を組み込むときにアプリの側で行うこと (CSP、Trusted Types、SRI、COOP / COEP、平文の扱い、保管と排他) は、[SDK の導入の手引き](docs/sdk-integration.md) にまとめている。

配布する `vault.wasm` と npm パッケージをソースから作り直して比べる手順は、[配布物の再現可能なビルド](docs/reproducible-build.md) にまとめている。

## ライセンス

[MIT License](LICENSE) で公開している。
