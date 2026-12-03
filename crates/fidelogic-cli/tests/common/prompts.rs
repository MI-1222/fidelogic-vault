//! 実行ファイルが表示するプロンプトと、失敗の案内の文言。
//!
//! 実装の文言を変えたときに直す箇所を、このファイルだけにするための定義である。
//! 画面の待ち受けは部分一致のため、末尾が異なる別の案内と取り違えない長さで定義する。

/// マスターパスワードを求める案内。
pub const PASSWORD_PROMPT: &str = "マスターパスワード: ";

/// 現在のマスターパスワードを求める案内。
pub const CURRENT_PASSWORD_PROMPT: &str = "現在のマスターパスワード: ";

/// 新しいマスターパスワードを求める案内。
pub const NEW_PASSWORD_PROMPT: &str = "新しいマスターパスワード: ";

/// パスワードの再入力を求める案内。マスターパスワードとエントリのパスワードで共通である。
pub const REPEAT_PASSWORD_PROMPT: &str = "確認のため、もう一度入力してください: ";

/// リカバリーコードの末尾の確認を求める案内。
pub const CONFIRMATION_PROMPT: &str = "末尾 5 文字 (入力は表示されません): ";

/// リカバリーコードを求める案内。
pub const CODE_PROMPT: &str = "リカバリーコード (入力は表示されません): ";

/// 同意を求める案内の、共通の末尾。
pub const CONSENT_PROMPT: &str = "(y/N、入力は表示されません): ";

/// 対話モードのコマンドを求める案内。
pub const COMMAND_PROMPT: &str = "fidelogic> ";

/// エントリのユーザー名を求める案内。
///
/// 追加の `(空の Enter で省略)` と、編集の `(空の Enter で変更しない)` の両方に一致するよう、
/// 項目名と空の入力の案内の冒頭までを定義する。次の 4 つも同じである。
pub const USERNAME_PROMPT: &str = "ユーザー名 (空の Enter で";

/// エントリのパスワードを求める案内。
pub const PASSWORD_FIELD_PROMPT: &str = "パスワード (空の Enter で";

/// エントリの URL を求める案内。
pub const URL_PROMPT: &str = "URL (空の Enter で";

/// エントリの TOTP のシードを求める案内。
pub const TOTP_PROMPT: &str = "otpauth URI (空の Enter で";

/// エントリのメモを求める案内。
pub const NOTES_PROMPT: &str = "メモ (1 行) (空の Enter で";

/// 認証の失敗を伝えるエラーの本文。
pub const AUTHENTICATION_FAILED: &str = "Vault の解錠に失敗しました。";

/// 認証の失敗を標準エラー出力に書いた 1 行。
pub const AUTHENTICATION_FAILED_LINE: &str = "fidelogic-cli: Vault の解錠に失敗しました。\n";
