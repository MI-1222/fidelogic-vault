//! CLI と TypeScript SDK (`packages/vault`) の相互運用の統合テスト。
//!
//! - SDK が解錠して保存した相互運用フィクスチャ (変更なしと編集後) を CLI が解錠でき、内容が一致すること。
//!   スロット (Slot 1 を含む) と未知のレコードはバイト単位で変わらず、全エントリは新しい世代で認証し直されること。
//! - 読み込んだ世代と保管先の世代が食い違う SDK の保存が、巻き戻しの検知で拒否されること。
//! - SDK が作成した Vault を CLI が解錠、編集でき、その結果を SDK が読めること。
//!   SDK が渡したリカバリーコードを CLI の `recover` が受け付けること。
//!
//! SDK の操作は、`packages/vault/test/support/interop-driver.ts` を Node.js で実行して行う。
//! Node.js (24 以上) と本番ビルドの Wasm が必要なため、既定では実行しない。
//! Rust のソースを変えた後は Wasm を作り直す。古いバイナリでも実行できてしまう。
//!
//! ```text
//! ./scripts/ci/check_wasm_size.sh
//! cargo test --release -p fidelogic-cli --test sdk_interop -- --ignored
//! ```

mod common;

#[path = "../examples/interop_fixtures/fixtures.rs"]
// 生成プログラムが使う項目のうち、このテストで使わないものを許す。
#[allow(dead_code)]
mod fixtures;

use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use common::entry_vault::{assert_process_failure, run_without_terminal, write_private};
use common::fixture::dek_by_password;
use common::{Options, Session, TIMEOUT, TempDir, TestResult, spawn_lock, text};
use fidelogic_core::{
    Argon2Params, Argon2idSlotPayload, CipherSuiteId, Credential, EntryId, KEK_SLOT_HEADER_LEN,
    SecretVec, TLV_HEADER_LEN, TlvRecord, VAULT_HEADER_LEN, Vault, VaultCipher, open_entries,
    serialize,
};
use fixtures::{MASTER_PASSWORD, MASTER_PASSWORD_INPUT, export_json, fixture_dir, specs};

const PASSWORD_PROMPT: &str = "マスターパスワード: ";
const USERNAME_PROMPT: &str = "ユーザー名 (空の Enter で";
const PASSWORD_FIELD_PROMPT: &str = "パスワード (空の Enter で";
const REPEAT_PROMPT: &str = "もう一度入力してください: ";
const URL_PROMPT: &str = "URL (空の Enter で";
const TOTP_PROMPT: &str = "otpauth URI (空の Enter で";
const NOTES_PROMPT: &str = "メモ (1 行) (空の Enter で";
const RECOVERY_CODE_PROMPT: &str = "リカバリーコード (入力は表示されません): ";
const AUTHENTICATION_FAILED: &str = "Vault の解錠に失敗しました。";

/// `recover` で設定する新しいマスターパスワード。
const NEW_PASSWORD: &str = "interop new password 2";

/// SDK の操作を行うスクリプトを実行し、成功を確かめる。
///
/// 出力は一時ディレクトリのファイルに受ける。パイプにすると、読み出す前に満杯になった場合に停止するためである。
fn run_sdk(directory: &TempDir, command: &str, args: &[&Path]) -> TestResult {
    let driver = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/vault/test/support/interop-driver.ts");
    let stdout_path = directory.path("sdk.stdout");
    let stderr_path = directory.path("sdk.stderr");
    let mut node = Command::new("node");
    node.arg(driver)
        .arg(command)
        .args(args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout_path)?)
        .stderr(fs::File::create(&stderr_path)?);
    let mut child = {
        let _guard = spawn_lock();
        node.spawn()
            .map_err(|error| format!("node の起動に失敗: {error}"))?
    };
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            child.kill()?;
            child.wait()?;
            return Err(format!("SDK の {command} が時間内に終了せず失敗。").into());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let stderr = fs::read_to_string(&stderr_path)?;
    if !status.success() {
        return Err(format!("SDK の {command} に失敗: {status}\n{stderr}").into());
    }
    assert_eq!(
        fs::read_to_string(&stdout_path)?,
        format!("完了: {command}\n"),
        "SDK の {command} の完了の確認に失敗: {stderr}"
    );
    Ok(())
}

/// 1 行のパスワードファイルを作る。
fn password_file(
    directory: &TempDir,
    name: &str,
    password: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    let path = directory.path(name);
    write_private(&path, format!("{password}\n").as_bytes())?;
    Ok(path)
}

/// CLI で Vault を解錠し、平文の JSON を書き出す。Vault は変えないことも確かめる。
fn cli_export(vault: &Path, password: &Path) -> Result<String, Box<dyn Error>> {
    let before = fs::read(vault)?;
    let output = run_without_terminal(
        &[
            "export",
            "--vault",
            text(vault)?,
            "--stdout",
            "--confirm-plaintext",
            "--password-file",
            text(password)?,
        ],
        b"",
    )?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "CLI の書き出しに失敗: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        fs::read(vault)? == before,
        "書き出しで Vault が変わらないことの確認に失敗。"
    );
    Ok(String::from_utf8(output.stdout)?)
}

/// CLI で、タイトルが `title` のエントリを削除する。
fn cli_delete(vault: &Path, password: &Path, title: &str) -> TestResult {
    let output = run_without_terminal(
        &[
            "delete",
            "--vault",
            text(vault)?,
            "--yes",
            "--password-file",
            text(password)?,
            title,
        ],
        b"",
    )?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "CLI の削除に失敗: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// CLI の `set` を疑似端末で実行する。`answers` は `username`, `password`, `url`, `totp`, `notes` の順である。
fn cli_set(vault: &Path, password: &str, title: &str, answers: [&str; 5]) -> TestResult {
    let args = ["set", "--vault", text(vault)?, title];
    let mut session = Session::spawn(&args, &Options::default())?;
    session.answer(PASSWORD_PROMPT, password)?;
    let [username, new_password, url, totp, notes] = answers;
    session.answer(USERNAME_PROMPT, username)?;
    session.answer(PASSWORD_FIELD_PROMPT, new_password)?;
    if !new_password.is_empty() {
        session.answer(REPEAT_PROMPT, new_password)?;
    }
    session.answer(URL_PROMPT, url)?;
    session.answer(TOTP_PROMPT, totp)?;
    session.answer(NOTES_PROMPT, notes)?;
    let outcome = session.finish()?;
    assert_eq!(outcome.status, 0, "CLI の set に失敗: {}", outcome.stderr);
    Ok(())
}

/// `password` で解錠し、全エントリを認証して記録順に返す。
fn decrypt(vault: &Vault, password: &str) -> Result<Vec<Credential>, Box<dyn Error>> {
    let dek = dek_by_password(vault, password).ok_or("パスワードでの解錠に失敗。")?;
    let suite = CipherSuiteId::from_u8(vault.header.suite_id)?;
    let cipher = VaultCipher::new(suite, &dek);
    Ok(open_entries(&cipher, vault)?
        .iter()
        .map(Credential::decode_opened)
        .collect::<Result<Vec<_>, _>>()?)
}

/// タイトルが `title` のエントリを返す。
fn by_title<'a>(
    credentials: &'a [Credential],
    title: &str,
) -> Result<&'a Credential, Box<dyn Error>> {
    Ok(credentials
        .iter()
        .find(|credential| credential.title.as_deref() == Some(title))
        .ok_or_else(|| format!("{title} の検索に失敗。"))?)
}

fn secret(value: &str) -> Option<SecretVec> {
    Some(SecretVec::from_slice(value.as_bytes()))
}

/// 追加した直後の期待値。作成日時と更新日時は同じである。
fn added(entry_id: EntryId, title: &str, now: u64) -> Credential {
    let mut credential = Credential::new(entry_id);
    credential.title = Some(title.to_owned());
    credential.created_at = Some(now);
    credential.updated_at = Some(now);
    credential
}

/// SDK のスクリプトが書く、複数のチャンクに分かれるメモ。
fn sdk_notes() -> String {
    (1..=8)
        .map(|line| format!("{line} 行目: SDK で書いたメモ。\n"))
        .collect()
}

/// スロットの個数と、全スロットの直列化の領域を返す。
fn slot_region(contents: &[u8], vault: &Vault) -> Result<Vec<u8>, Box<dyn Error>> {
    let length = 1 + vault
        .slots
        .iter()
        .map(|slot| KEK_SLOT_HEADER_LEN + usize::from(slot.wrapped_dek_len()))
        .sum::<usize>();
    Ok(contents
        .get(VAULT_HEADER_LEN..VAULT_HEADER_LEN + length)
        .ok_or("スロットの領域の切り出しに失敗。")?
        .to_vec())
}

/// 末尾に並ぶ未知のレコードの直列化の領域を返す。
fn unknown_region(contents: &[u8], vault: &Vault) -> Result<Vec<u8>, Box<dyn Error>> {
    let length: usize = vault
        .records
        .iter()
        .filter_map(|record| match record {
            TlvRecord::Unknown { raw_bytes, .. } => Some(TLV_HEADER_LEN + raw_bytes.len()),
            TlvRecord::Entry(_) => None,
        })
        .sum();
    let start = contents
        .len()
        .checked_sub(length)
        .ok_or("未知のレコードの領域の切り出しに失敗。")?;
    Ok(contents[start..].to_vec())
}

/// `after` が `before` から 1 回以上の保存を経た Vault で、スロットと未知のレコードがバイト単位で変わらず、
/// すべてのエントリのレコードが新しいノンスで暗号化し直されていることを確かめる。
fn assert_resealed(before: &[u8], after: &[u8], epochs: u64) -> TestResult {
    let (old, new) = (
        fidelogic_core::load_vault(before)?,
        fidelogic_core::load_vault(after)?,
    );
    assert_eq!(new.header.version, old.header.version);
    assert_eq!(new.header.suite_id, old.header.suite_id);
    assert_eq!(
        new.header.epoch_id,
        old.header.epoch_id + epochs,
        "世代の確認に失敗。"
    );
    assert!(
        slot_region(after, &new)? == slot_region(before, &old)?,
        "スロットがバイト単位で変わらないことの確認に失敗。"
    );
    assert!(
        unknown_region(after, &new)? == unknown_region(before, &old)?,
        "未知のレコードがバイト単位で変わらないことの確認に失敗。"
    );
    // レコード全体の比較では、ノンスを再利用してもタグが変わるため、ノンスだけを比べる。
    let mut used: HashSet<Vec<u8>> = entry_nonces(&old)?.into_iter().collect();
    assert!(
        entry_nonces(&new)?
            .into_iter()
            .all(|nonce| used.insert(nonce)),
        "全エントリのレコードを、重複の無い新しいノンスで暗号化し直したことの確認に失敗。"
    );
    Ok(())
}

/// エントリのレコードの先頭にあるノンスを、記録順に返す。
fn entry_nonces(vault: &Vault) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    let length = CipherSuiteId::from_u8(vault.header.suite_id)?.nonce_len();
    vault
        .records
        .iter()
        .filter_map(|record| match record {
            TlvRecord::Entry(payload) => Some(payload),
            TlvRecord::Unknown { .. } => None,
        })
        .map(|payload| {
            Ok(payload
                .ciphertext
                .get(..length)
                .ok_or("ノンスの切り出しに失敗。")?
                .to_vec())
        })
        .collect()
}

/// ヘッダーの世代だけを `epoch` に戻した Vault を、CLI が認証の失敗として拒否することを確かめる。
///
/// エントリの認証が、保存した世代に結び付いていることの確認である。
fn assert_epoch_is_authenticated(
    directory: &TempDir,
    contents: &[u8],
    epoch: u64,
    password: &Path,
) -> TestResult {
    let mut vault = fidelogic_core::load_vault(contents)?;
    vault.header.epoch_id = epoch;
    let path = directory.path("epoch-rewritten.fvl");
    write_private(&path, &serialize(&vault)?)?;
    let output = run_without_terminal(
        &[
            "export",
            "--vault",
            text(&path)?,
            "--stdout",
            "--confirm-plaintext",
            "--password-file",
            text(password)?,
        ],
        b"",
    )?;
    assert_process_failure(&output, 3, AUTHENTICATION_FAILED);
    Ok(())
}

#[test]
#[ignore = "Node.js と本番ビルドの Wasm が必要。"]
fn test_cli_opens_fixtures_edited_by_sdk() -> TestResult {
    assert!(
        specs().iter().any(|spec| spec.prf_slot),
        "Slot 1 を持つフィクスチャがあることの確認に失敗。"
    );
    for spec in specs() {
        let directory = TempDir::new()?;
        let original = fs::read(fixture_dir().join(spec.vault_file()))?;
        let unchanged_path = directory.path("unchanged.fvl");
        let saved_path = directory.path("saved.fvl");
        run_sdk(
            &directory,
            "edit-fixture",
            &[Path::new(spec.name), &unchanged_path, &saved_path],
        )?;
        let unchanged = fs::read(&unchanged_path)?;
        let saved = fs::read(&saved_path)?;
        let password = password_file(&directory, "password", MASTER_PASSWORD)?;

        // 変更なしの保存の後は、コミット済みの期待値と同じ内容である。
        assert_resealed(&original, &unchanged, 1)?;
        assert_eq!(
            cli_export(&unchanged_path, &password)?,
            fs::read_to_string(fixture_dir().join(spec.export_file()))?,
            "{} の変更なしの保存の後の内容の一致の確認に失敗。",
            spec.name
        );

        let before = fidelogic_core::load_vault(&original)?;
        let after = fidelogic_core::load_vault(&saved)?;
        assert_eq!(
            before.slots.iter().any(|slot| slot.slot_id() == 1),
            spec.prf_slot,
            "{} の Slot 1 の有無の確認に失敗。",
            spec.name
        );
        assert!(
            !unknown_region(&original, &before)?.is_empty(),
            "{} に未知のレコードがあることの確認に失敗。",
            spec.name
        );
        assert_resealed(&original, &saved, 1)?;

        let mut expected = decrypt(&before, MASTER_PASSWORD)?;
        assert_eq!(expected.len(), 3);
        expected.truncate(2);
        let updated = &mut expected[1];
        assert!(
            !updated.unknown_fields.is_empty() && updated.totp.is_some(),
            "更新の対象が未知のフィールドと TOTP を持つことの確認に失敗。"
        );
        updated.title = Some("SDK で更新したメモ".to_owned());
        updated.username = secret("carol@example.com");
        updated.password = secret("caf\u{e9} pass");
        updated.url = Some("https://sdk.example.com/path".to_owned());
        updated.totp = None;
        updated.updated_at = Some(1_800_000_000);

        let new_id = decrypt(&after, MASTER_PASSWORD)?
            .last()
            .ok_or("追加したエントリの取得に失敗。")?
            .entry_id;
        assert!(
            decrypt(&before, MASTER_PASSWORD)?
                .iter()
                .all(|credential| credential.entry_id != new_id),
            "追加したエントリの識別子が新しいことの確認に失敗。"
        );
        let mut appended = added(new_id, "SDK で追加", 1_800_000_001);
        appended.username = secret("dave");
        appended.password = secret("p\u{e4}ss");
        appended.url = Some("https://added.example.com".to_owned());
        appended.totp = secret("otpauth://totp/SDK?secret=JBSWY3DPEHPK3PXP");
        appended.notes = secret(&sdk_notes());
        expected.push(appended);

        assert_eq!(
            cli_export(&saved_path, &password)?,
            export_json(&expected)?,
            "{} の内容の一致の確認に失敗。",
            spec.name
        );
        assert_epoch_is_authenticated(&directory, &saved, before.header.epoch_id, &password)?;
    }
    Ok(())
}

#[test]
#[ignore = "Node.js と本番ビルドの Wasm が必要。"]
fn test_sdk_rejects_save_over_other_epoch() -> TestResult {
    let directory = TempDir::new()?;
    let original = fs::read(fixture_dir().join("v1-wasm-default.fvl"))?;
    let older = directory.path("older.fvl");
    let newer = directory.path("newer.fvl");
    write_private(&older, &original)?;
    write_private(&newer, &original)?;
    let password = password_file(&directory, "password", MASTER_PASSWORD)?;
    // CLI の保存で、保管先の世代を進める。
    cli_delete(&newer, &password, "Example Mail")?;
    let advanced = fs::read(&newer)?;
    assert_resealed(&original, &advanced, 1)?;

    let saved_path = directory.path("saved.fvl");
    run_sdk(&directory, "save-stale", &[&older, &newer, &saved_path])?;
    let saved = fs::read(&saved_path)?;

    assert_resealed(&advanced, &saved, 1)?;
    let mut expected = decrypt(&fidelogic_core::load_vault(&advanced)?, MASTER_PASSWORD)?;
    let new_id = decrypt(&fidelogic_core::load_vault(&saved)?, MASTER_PASSWORD)?
        .last()
        .ok_or("追加したエントリの取得に失敗。")?
        .entry_id;
    expected.push(added(new_id, "開き直して保存", 1_800_000_003));
    assert_eq!(
        cli_export(&saved_path, &password)?,
        export_json(&expected)?,
        "CLI の削除と、開き直した SDK の保存だけを含むことの確認に失敗。"
    );
    Ok(())
}

#[test]
#[ignore = "Node.js と本番ビルドの Wasm が必要。"]
fn test_cli_edits_and_recovers_vault_created_by_sdk() -> TestResult {
    let directory = TempDir::new()?;
    let vault_path = directory.path("sdk.fvl");
    let code_path = directory.path("recovery-code");
    run_sdk(&directory, "create", &[&vault_path, &code_path])?;
    let password = password_file(&directory, "password", MASTER_PASSWORD)?;
    let password_input = password_file(&directory, "password-input", MASTER_PASSWORD_INPUT)?;

    let created = fs::read(&vault_path)?;
    let parsed = fidelogic_core::load_vault(&created)?;
    assert_eq!(parsed.header.epoch_id, 2, "保存の後の世代の確認に失敗。");
    let slot_ids: Vec<u8> = parsed.slots.iter().map(|slot| slot.slot_id()).collect();
    assert_eq!(slot_ids, [0, 2], "作成したスロットの確認に失敗。");
    let params = Argon2idSlotPayload::from_slot_entry(&parsed.slots[0])?.params;
    assert!(
        params == Argon2Params::for_wasm(),
        "Slot 0 の鍵導出パラメータが Wasm の既定値であることの確認に失敗。"
    );

    // SDK が書いた内容を、CLI が正準化済みのパスワードで読む。
    let ids: Vec<EntryId> = decrypt(&parsed, MASTER_PASSWORD)?
        .iter()
        .map(|credential| credential.entry_id)
        .collect();
    let [bank_id, removed_id] = ids[..] else {
        return Err("SDK が作成した Vault のエントリ数の確認に失敗。".into());
    };
    let mut bank = added(bank_id, "SDK の銀行", 1_800_000_000);
    bank.username = secret("alice@example.com");
    bank.password = secret("caf\u{e9} secret");
    bank.url = Some("https://bank.example.com".to_owned());
    bank.totp = secret("otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP");
    bank.notes = secret(&sdk_notes());
    let mut removed = added(removed_id, "SDK の削除対象", 1_800_000_001);
    removed.password = secret("to-be-deleted");
    assert_eq!(
        cli_export(&vault_path, &password)?,
        export_json(&[bank.clone(), removed])?,
        "SDK が作成した内容の一致の確認に失敗。"
    );

    // 更新と追加は、分解された入力のパスワードで解錠する。
    cli_set(
        &vault_path,
        MASTER_PASSWORD_INPUT,
        "SDK の銀行",
        ["Erin", "u\u{0308}ber secret", "", "", ""],
    )?;
    cli_set(
        &vault_path,
        MASTER_PASSWORD_INPUT,
        "CLI で追加",
        [
            "Frank",
            "cli secret",
            "https://cli.example.com",
            "CLI-SEED",
            "CLI のメモ",
        ],
    )?;
    cli_delete(&vault_path, &password_input, "SDK の削除対象")?;
    let edited = fs::read(&vault_path)?;
    assert_resealed(&created, &edited, 3)?;

    let current = decrypt(&fidelogic_core::load_vault(&edited)?, MASTER_PASSWORD)?;
    // CLI が書く日時は実行時の時刻のため、読み取った値を期待値に使う。
    let bank_updated_at = by_title(&current, "SDK の銀行")?
        .updated_at
        .ok_or("更新日時の取得に失敗。")?;
    let appended = by_title(&current, "CLI で追加")?;
    let added_at = appended.created_at.ok_or("作成日時の取得に失敗。")?;
    bank.username = secret("erin");
    bank.password = secret("\u{fc}ber secret");
    bank.updated_at = Some(bank_updated_at);
    let mut by_cli = added(appended.entry_id, "CLI で追加", added_at);
    by_cli.username = secret("frank");
    by_cli.password = secret("cli secret");
    by_cli.url = Some("https://cli.example.com".to_owned());
    by_cli.totp = secret("CLI-SEED");
    by_cli.notes = secret("CLI のメモ");
    let exported = cli_export(&vault_path, &password)?;
    assert_eq!(
        exported,
        export_json(&[bank, by_cli])?,
        "CLI で編集した内容の一致の確認に失敗。"
    );

    // CLI が編集した内容を、SDK が読む。
    let export_path = directory.path("export.json");
    write_private(&export_path, exported.as_bytes())?;
    run_sdk(
        &directory,
        "verify",
        &[&vault_path, &export_path, &password_input, &code_path],
    )?;

    // SDK が渡したリカバリーコードで、CLI がマスターパスワードを再設定する。
    let code = fs::read_to_string(&code_path)?;
    let new_password = password_file(&directory, "new-password", NEW_PASSWORD)?;
    let args = [
        "recover",
        "--vault",
        text(&vault_path)?,
        "--keep-recovery-code",
        "--password-file",
        text(&new_password)?,
    ];
    let mut session = Session::spawn(&args, &Options::default())?;
    session.answer(RECOVERY_CODE_PROMPT, &code)?;
    let outcome = session.finish()?;
    assert_eq!(
        outcome.status, 0,
        "CLI の recover に失敗: {}",
        outcome.stderr
    );
    assert_eq!(
        cli_export(&vault_path, &new_password)?,
        exported,
        "recover の後の内容の一致の確認に失敗。"
    );
    // CLI が作り直した Slot 0 を、SDK が解錠できる。
    run_sdk(
        &directory,
        "verify",
        &[&vault_path, &export_path, &new_password, &code_path],
    )?;
    Ok(())
}
