//! # fidelogic-core
//!
//! 高セキュリティ認証・暗号化ストレージ基盤を提供するコアライブラリ。
//! `no_std` 環境および WebAssembly (Wasm) での安全かつ決定論的な動作に対応する。
//!
//! ## Architecture
//!
//! 本クレートは、メモリの保護 (ゼロ消去・ページロック)、内容で分岐しない比較、
//! ならびに形式検証 (Rocq) でモデル化したエンベロープ状態機械を基盤とする。
//! アプリケーションの要件およびリソース制約に応じて、フィーチャーフラグによる二重プロファイル構成を提供する。
//!
//! - **profile-lite**: エッジ環境およびブラウザ初期認証向けの極小バイナリプロファイル。
//!   共通基盤 (TLV、エラー、ゼロ消去、定数時間、NFC) に加えて、PRECIS フレームワーク (ユーザー名・パスワード正準化) と、
//!   Curve25519 スカラー乗算を含み、Argon2id と AEAD は含まない。
//!   メモリ・ストレージ制約の極めて厳しい実行環境に最適化される。
//! - **profile-vault**: 完全な暗号化ストレージ (Vault) 運用および多重暗号スイートを提供するプロファイル。
//!   TLV パース、Argon2id / HKDF 鍵導出、XChaCha20-Poly1305 / AES-256-GCM-SIV AEAD、
//!   ならびに多重スロット (パスワード、WebAuthn PRF、リカバリーコード) によるエンベロープ復号を統括する。
//!
//! ## Security
//!
//! 確認の方法は性質ごとに異なる。範囲と限界は、リポジトリの `docs/assurance-scope.md` にまとめる。
//!
//! - **メモリ消去**: 秘密を持つ型 ([`SecretBytes`], [`SecretVec`]) は、破棄の際に内容をゼロ消去する。
//!   `panic = "abort"` では panic 時に `Drop` が走らず、Wasm のトラップはメモリを消去しない。
//!   依存クレートの内部やコンパイラが作る複製の消去は、対象に含まない。
//! - **サイドチャネル対策**: 32 バイトの値の比較には [`ct_eq_32`] を使い、内容に依存する分岐を避ける。
//!   AEAD の認証タグの照合は、依存クレートの内部で行う。
//!   Wasm では一部の経路を最適化後のバイトコードで検査するが、実行時間は保証しない。
//! - **形式仕様との対応**: 状態機械 (`EnvelopeFsm.v`) と非干渉性 (`NonInterference.v`) の定理は、
//!   手書きのモデルについての事実である。実装との対応はテストで確かめる。

#![no_std]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
extern crate alloc;

// `aquamarine` は doc ビルドの図の描画だけに使う。
// 通常のビルドで未使用の依存と判定されないように、名前だけを取り込む。
use aquamarine as _;

#[cfg(feature = "profile-lite")]
pub mod profile_lite;

#[cfg(feature = "profile-vault")]
pub mod profile_vault;

#[cfg(feature = "memlock")]
pub mod memlock;

#[cfg(feature = "profile-vault")]
pub mod cipher;
pub mod constant_time;
#[cfg(feature = "profile-vault")]
pub mod credential;
#[cfg(feature = "profile-lite")]
pub mod curve25519;
#[cfg(feature = "profile-vault")]
pub mod entry;
#[cfg(feature = "profile-vault")]
pub mod envelope;
pub mod error;
#[cfg(feature = "profile-vault")]
pub mod kdf;
pub mod nfc;
pub mod precis;
#[cfg(feature = "profile-vault")]
pub mod recovery_code;
#[cfg(feature = "profile-vault")]
pub mod slots;
pub mod tlv;
#[cfg(feature = "profile-vault")]
pub mod vault_create;
#[cfg(feature = "profile-vault")]
pub mod vault_load;
pub mod zeroize;

#[cfg(feature = "profile-vault")]
pub use profile_vault::*;

#[cfg(all(feature = "profile-lite", not(feature = "profile-vault")))]
pub use profile_lite::*;

#[cfg(not(feature = "profile-vault"))]
pub use error::{CryptoError, PrecisError, SystemError, TlvParseError, VaultError};

#[cfg(all(not(feature = "profile-lite"), not(feature = "profile-vault")))]
pub use precis::*;

pub use constant_time::{
    ct_assign_slice, ct_eq_32, ct_eq_array, ct_eq_bytes, ct_eq_bytes_bool, ct_select,
    ct_select_slice,
};
#[cfg(feature = "profile-lite")]
pub use curve25519::{
    X25519PublicKey, X25519SharedSecret, edwards_basepoint_mul, ristretto_basepoint_mul,
    x25519_basepoint_mul, x25519_diffie_hellman,
};
pub use zeroize::{SecretBytes, volatile_zeroize, volatile_zeroize_words};

#[cfg(feature = "alloc")]
pub use zeroize::SecretVec;

#[cfg(feature = "memlock")]
pub use memlock::LockedBuffer;

#[cfg_attr(doc, aquamarine::aquamarine)]
/// 現在コンパイル時に有効化されているプロファイルの識別子を返す。
///
/// 本クレートの機能セットは、コンパイル時の Cargo のフィーチャーフラグで決まる。
/// 実行時には選択しない。
///
/// # プロファイル構成とモジュール包含関係
///
/// ```mermaid
/// stateDiagram-v2
///     state "FidelogicCore （コアクレート）" as Core {
///         state "常にコンパイルする部分" as Common {
///             error
///             zeroize
///             constant_time
///             tlv
///             nfc
///             precis
///         }
///         state "memlock （別のフィーチャー。ネイティブ限定）" as Memlock {
///             memlock
///         }
///         state "profile-vault （profile-lite を含む完全機能Vault）" as Vault {
///             state "profile-lite （極小フットプリント）" as Lite {
///                 curve25519
///             }
///             vault_load
///             vault_create
///             recovery_code
///             cipher
///             kdf
///             entry
///             credential
///             envelope
///             slots
///         }
///     }
/// ```
///
/// # Returns
///
/// - `"profile-vault"`: `profile-vault` フィーチャーが有効な場合 (完全機能)。
/// - `"profile-lite"`: `profile-vault` が無効で `profile-lite` のみが有効な場合。
/// - `"none"`: いずれのプロファイルフィーチャーも有効化されていない場合。
#[must_use]
pub fn active_profile() -> &'static str {
    #[cfg(feature = "profile-vault")]
    {
        "profile-vault"
    }
    #[cfg(all(feature = "profile-lite", not(feature = "profile-vault")))]
    {
        "profile-lite"
    }
    #[cfg(all(not(feature = "profile-lite"), not(feature = "profile-vault")))]
    {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_active_profile_not_empty() {
        let profile_name = active_profile();
        assert!(!profile_name.is_empty());

        #[cfg(feature = "profile-vault")]
        assert_eq!(profile_name, "profile-vault");
        #[cfg(all(feature = "profile-lite", not(feature = "profile-vault")))]
        assert_eq!(profile_name, "profile-lite");
        #[cfg(all(not(feature = "profile-lite"), not(feature = "profile-vault")))]
        assert_eq!(profile_name, "none");
    }

    #[cfg(feature = "profile-lite")]
    #[test]
    fn test_profile_lite_engine() {
        let engine = profile_lite::LiteProfileEngine::new();
        assert_eq!(engine.name(), "profile-lite");
    }

    #[cfg(feature = "profile-vault")]
    #[test]
    fn test_profile_vault_engine() {
        let engine = profile_vault::VaultProfileEngine::new();
        assert_eq!(engine.name(), "profile-vault");
    }

    #[cfg(feature = "memlock")]
    #[test]
    fn test_memlock_locked_buffer_export() {
        let buf = LockedBuffer::<32>::zero();
        assert_eq!(
            buf.len(),
            32,
            "エクスポートされたLockedBufferの生成に成功。"
        );
    }

    #[cfg(feature = "profile-lite")]
    #[test]
    fn test_curve25519_export() {
        let private_key = SecretBytes::new([1u8; 32]);
        let public_key = x25519_basepoint_mul(&private_key);
        assert_ne!(
            public_key.as_bytes(),
            &[0u8; 32],
            "エクスポートされたX25519ベースポイント乗算に成功。"
        );
    }
}
