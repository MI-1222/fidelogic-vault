//! # Vault の作成 (`init`)
//!
//! `init` サブコマンドの処理を置く。このモジュールは OS に依存しない。
//! 端末、ファイル、乱数の操作は [`crate::sys`] が行う。
//!
//! ## 作成する Vault
//!
//! 組み立てはコアの [`create_vault`] が行う。構成はそのモジュール doc のとおりで、
//! スロットは Slot 0 (マスターパスワード、[`Argon2Params::for_native`]) と Slot 2 (リカバリーコード) の 2 つ、
//! エントリは持たず、空のマニフェストだけを持つ。
//!
//! ## 手順
//!
//! 1. 制御端末を開き、中断の捕捉を始める。
//! 2. サイドカーロックを待たずに取得し、Vault と HTML の出力先が空いていることを確かめる。
//! 3. マスターパスワードを読み込んで正準化する。端末から読み込む場合は 2 回入力させる。
//! 4. リカバリーコードを生成し、Vault の内容をメモリ上に組み立てる。
//! 5. `--kit-html` の指定がある場合は、HTML を権限 `0600` で新規に書き出す。
//! 6. 端末の代替画面にリカバリーキットを表示し、コードの末尾の再入力を確認する。
//! 7. Vault ファイルを新規に作成する。既存のファイルは置き換えない。
//!
//! コードの末尾の再入力が一致するまで、Vault ファイルは作成しない。再入力が一致しても、コードを控えたかどうかまでは確かめられない。
//! Vault ファイルを作成せずに終わる場合 (7 の失敗を含む失敗と、中断) は、書き出した HTML を削除する。
//! `SIGKILL` などでプロセスが終了した場合は、HTML が残ることがある。
//! 残った HTML のコードに対応する Vault が作成されている場合がある (Vault の作成の後、HTML を確定する前に終了したとき)。
//! Vault の有無を確かめ、HTML は秘密として扱う。
//!
//! HTML を確認より前に書き出すのは、書き込めない出力先を、利用者がコードを控える前に検出するためである。
//!
//! 画面の表示、控えの確認、HTML の後始末は、他のサブコマンドと共有する非公開のモジュール `interaction` が行う。
//! 次の「端末の表示の限界」は、コードを再発行するサブコマンドにも当てはまる。
//!
//! ## 端末の表示の限界
//!
//! リカバリーキットは代替画面 (`ESC[?1049h`) に表示し、消去してから元の画面に戻る。
//! 次の場合は、コードが画面やスクロールバックに残ることがある。
//!
//! - 代替画面に対応しない端末、代替画面の内容を履歴に保存する端末や端末多重化ソフト
//! - 端末の出力が停止していて、元の画面に戻す書き込みができない場合
//! - 表示中にプロセスが停止 (`Ctrl+Z`) または強制終了した場合
//!
//! 画面の記録、録画、撮影には対処しない。

use std::io::Write;
use std::path::Path;

use fidelogic_core::{Argon2Params, create_vault};

use crate::error::CliError;
use crate::interaction::{
    PendingKit, confirm_recovery_kit, ensure_kit_destination_is_free, ensure_not_interrupted,
    read_new_password, report_kit, warn_if_directory_not_synced,
};
use crate::recovery_code::RecoveryCode;
use crate::secret_input::PasswordSource;
use crate::sys::random::fill_random;
use crate::sys::signal::InterruptWatcher;
use crate::sys::storage::{
    StorageError, VaultLock, VaultPath, create_vault_file_atomically, vault_file_exists,
};
use crate::sys::tty::Terminal;

/// `init` サブコマンドの指定。
#[derive(Debug, Clone, Copy)]
pub struct InitRequest<'a> {
    /// `--vault` で指定された Vault のパス。
    pub vault: Option<&'a Path>,
    /// マスターパスワードの入力元。
    pub password_source: &'a PasswordSource,
    /// `--kit-html` で指定された、HTML の出力先。
    pub kit_html: Option<&'a Path>,
}

/// Vault を作成する。手順はモジュール doc のとおりである。
///
/// # Args
///
/// - `request`: サブコマンドの指定。
/// - `stdout`: 作成の結果の書き込み先。
/// - `stderr`: 警告の書き込み先。
///
/// # Errors
///
/// - `--vault` の指定が無い場合は [`CliError::VaultPathRequired`]。
/// - 制御端末を開けない場合は [`CliError::TerminalRequired`]。入力元の指定があっても、端末は必要である。
/// - Vault のパスにファイルがある場合は [`CliError::VaultAlreadyExists`]。
/// - HTML の出力先にファイルがある場合は [`CliError::KitAlreadyExists`]。
///   出力先が Vault のパスと重なる場合は [`CliError::KitPathConflictsWithVault`]。
/// - 端末から入力した 2 回のパスワードが異なる場合は [`CliError::PasswordMismatch`]。
/// - コードの再入力の前に端末の入力が終わった場合は [`CliError::RecoveryKitNotConfirmed`]。
/// - 中断のシグナルを受けた場合は、[`CliError::Interrupted`] または中断を示す入力のエラー。
/// - その他の読み込み、乱数、暗号処理、ファイル操作の失敗は、対応する [`CliError`]。
/// - 結果を書き込めない場合は [`CliError::OutputFailed`]。このとき Vault は作成済みである。
///
/// [`CliError::OutputFailed`] 以外の失敗では、Vault ファイルを作成も変更もしない。
pub fn run(
    request: InitRequest<'_>,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), CliError> {
    let vault = request.vault.ok_or(CliError::VaultPathRequired)?;
    // リカバリーキットを表示できない環境では、パスワードを読み込む前に中止する。
    let terminal = Terminal::open().map_err(|_| CliError::TerminalRequired)?;
    // 秘密を保持している間は、中断のシグナルでプロセスを終了させない。
    let watcher = InterruptWatcher::install()?;
    let lock = VaultLock::try_acquire(VaultPath::resolve(vault)?)?;
    if vault_file_exists(&lock)? {
        return Err(CliError::VaultAlreadyExists);
    }
    ensure_kit_destination_is_free(request.kit_html)?;

    let password = read_new_password(request.password_source, &watcher)?;
    let code = RecoveryCode::generate(fill_random)?;
    let contents = create_vault(
        password.as_slice(),
        code.as_bytes(),
        &Argon2Params::for_native(),
        fill_random,
    )
    .map_err(CliError::from_creation_error)?;
    drop(password);
    ensure_not_interrupted(&watcher)?;
    // 鍵導出の間に、ロックに従わない処理が作ったファイルを、出力と表示の前に検出する。
    if vault_file_exists(&lock)? {
        return Err(CliError::VaultAlreadyExists);
    }

    let grouped = code.grouped()?;
    let grouped = core::str::from_utf8(grouped.as_slice()).map_err(|_| CliError::InvalidState)?;
    let kit = match request.kit_html {
        Some(path) => Some(PendingKit::write(path, grouped)?),
        None => None,
    };
    // 出力先が Vault と同じファイルを指す場合は、利用者がコードを控える前に中止する。
    if kit.is_some() && vault_file_exists(&lock)? {
        return Err(CliError::KitPathConflictsWithVault);
    }

    confirm_recovery_kit(&terminal, grouped, &code, &watcher)?;
    ensure_not_interrupted(&watcher)?;

    let vault_sync =
        create_vault_file_atomically(&lock, &contents).map_err(|error| match error {
            StorageError::AlreadyExists => CliError::VaultAlreadyExists,
            other => CliError::from(other),
        })?;
    // Vault を作成した後は、中断のシグナルを受けていても、作成の結果を報告する。
    let kit_sync = kit.map(PendingKit::keep);

    for sync in [Some(vault_sync), kit_sync].into_iter().flatten() {
        warn_if_directory_not_synced(stderr, sync);
    }
    report_created(stdout, lock.vault_path().file(), request.kit_html)
        .map_err(|_| CliError::OutputFailed)
}

/// 作成の結果を書く。
fn report_created(
    stdout: &mut impl Write,
    vault: &Path,
    kit_html: Option<&Path>,
) -> std::io::Result<()> {
    writeln!(stdout, "Vault を作成しました: {}", vault.display())?;
    report_kit(stdout, kit_html)?;
    stdout.flush()
}
