//! 相互運用テスト用のフィクスチャ (`tests/vectors/interop/`) の統合テスト。
//!
//! - 生成プログラム (`examples/interop_fixtures`) で作り直した結果が、コミット済みのファイルとバイト単位で一致すること。
//!   一致しなくなった場合は、v1 形式か CLI の組み立ての処理が変わっている。
//! - 実行ファイルの `export` が、分解された文字を含むパスワードの入力で解錠し、期待する平文を書き出すこと。
//! - コミット済みの Vault を、正準化済みのパスワード、リカバリーコード、PRF の値のそれぞれで解錠できること。
//! - コミット済みの Vault が、Slot 0 と Slot 2、未知のスロット、複数のチャンクに分かれるエントリ、
//!   本体が空のものと 255 バイトのものを含む未知のレコードを持つこと。
//!
//! 最適化しないビルドでは、64 MiB の鍵導出を含むため数十秒かかる。

mod common;

#[path = "../examples/interop_fixtures/fixtures.rs"]
// 生成プログラムが使う項目のうち、テストで使わないものを許す。
#[allow(dead_code)]
mod fixtures;

use std::error::Error;
use std::fs;
use std::sync::OnceLock;

use common::TempDir;
use common::TestResult;
use common::entry_vault::{run_without_terminal, write_private};
use fidelogic_cli::recovery_code::RecoveryCode;
use fidelogic_core::entry::chunk_data_capacity;
use fidelogic_core::{
    CipherSuiteId, Credential, SlotCredential, TlvRecord, Vault, VaultCipher, VaultEngine,
    load_vault, open_entries,
};
use fixtures::{
    Fixture, MASTER_PASSWORD, MASTER_PASSWORD_INPUT, build_all, export_json, files_of, fixture_dir,
};

/// 作り直したフィクスチャ。鍵導出に時間がかかるため、テストの間で共有する。
fn built() -> Result<&'static [Fixture], Box<dyn Error>> {
    static BUILT: OnceLock<Result<Vec<Fixture>, String>> = OnceLock::new();
    match BUILT.get_or_init(|| build_all().map_err(|error| error.to_string())) {
        Ok(fixtures) => Ok(fixtures),
        Err(error) => Err(format!("フィクスチャの組み立てに失敗: {error}").into()),
    }
}

#[test]
fn test_committed_fixtures_match_generator() -> TestResult {
    let directory = fixture_dir();
    let files = files_of(built()?)?;
    for file in &files {
        let committed = fs::read(directory.join(&file.name))?;
        assert!(
            committed == file.contents,
            "{} の一致の確認に失敗。形式を意図して変えた場合に限り、\
             `cargo run -p fidelogic-cli --example interop_fixtures -- --write` で作り直す。",
            file.name
        );
    }
    let mut names = fs::read_dir(&directory)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, std::io::Error>>()?;
    names.sort();
    let generated: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
    assert_eq!(
        names, generated,
        "生成物以外のファイルが無いことの確認に失敗。"
    );
    Ok(())
}

#[test]
fn test_cli_export_writes_expected_plaintext() -> TestResult {
    let source = fixture_dir();
    for fixture in built()? {
        let spec = &fixture.spec;
        let directory = TempDir::new()?;
        let vault = directory.path(&spec.vault_file());
        let committed = fs::read(source.join(spec.vault_file()))?;
        write_private(&vault, &committed)?;
        let password = directory.path("password");
        write_private(&password, format!("{MASTER_PASSWORD_INPUT}\n").as_bytes())?;

        let output = run_without_terminal(
            &[
                "export",
                "--vault",
                common::text(&vault)?,
                "--stdout",
                "--confirm-plaintext",
                "--password-file",
                common::text(&password)?,
            ],
            b"",
        )?;
        assert_eq!(
            output.status.code(),
            Some(0),
            "{} の書き出しに失敗: {}",
            spec.name,
            String::from_utf8_lossy(&output.stderr)
        );
        let expected = fs::read(source.join(spec.export_file()))?;
        assert!(
            output.stdout == expected,
            "{} の平文の一致の確認に失敗。",
            spec.name
        );
        assert!(
            fs::read(&vault)? == committed,
            "{} の書き出しで Vault が変わらないことの確認に失敗。",
            spec.name
        );
    }
    Ok(())
}

#[test]
fn test_committed_fixtures_unlock_with_every_credential() -> TestResult {
    let source = fixture_dir();
    for fixture in built()? {
        let spec = &fixture.spec;
        let vault = load_vault(&fs::read(source.join(spec.vault_file()))?)?;
        assert_covered_layout(spec.name, &vault, fixture.prf_secret.is_some());
        let suite = CipherSuiteId::from_u8(vault.header.suite_id)?;
        let code = RecoveryCode::parse(fixture.recovery_code.as_bytes())?;
        let mut credentials = vec![
            (
                "パスワード",
                SlotCredential::password(MASTER_PASSWORD.as_bytes()),
            ),
            (
                "リカバリーコード",
                SlotCredential::recovery(code.as_bytes()),
            ),
        ];
        if let Some(secret) = &fixture.prf_secret {
            credentials.push(("PRF", SlotCredential::prf(secret)));
        }

        for (label, credential) in credentials {
            let mut engine = VaultEngine::from_slot_entries(&vault.slots);
            engine
                .unlock_vault_with_credential(&vault, credential)
                .map_err(|error| format!("{} の{label}での解錠に失敗: {error}", spec.name))?;
            let dek = engine.dek()?;
            assert!(
                dek.as_bytes() == &fixture.dek,
                "{} の{label}で得た DEK の一致の確認に失敗。",
                spec.name
            );
            let cipher = VaultCipher::new(suite, dek.as_bytes());
            let entries = open_entries(&cipher, &vault)?;
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.data.len() > chunk_data_capacity(suite)),
                "{} に複数のチャンクに分かれるエントリがあることの確認に失敗。",
                spec.name
            );
            let opened = entries
                .iter()
                .map(Credential::decode_opened)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                export_json(&opened)?,
                export_json(&fixture.credentials)?,
                "{} の{label}で復号したエントリの一致の確認に失敗。",
                spec.name
            );
            engine.zeroize_key()?;
        }
    }
    Ok(())
}

/// コミット済みの Vault が、相互運用の確認に必要な構成を含むことを確かめる。
///
/// 生成プログラムを書き換えて作り直したときに、網羅する要素が抜け落ちることを防ぐ。
/// Slot 0 と Slot 2、未知のスロット、PRF を持つものでは Slot 1、
/// 本体が空の未知のレコードと 255 バイトの未知のレコードを求める。
fn assert_covered_layout(name: &str, vault: &Vault, has_prf_slot: bool) {
    let has_slot = |slot_id: u8| vault.slots.iter().any(|slot| slot.slot_id() == slot_id);
    assert!(
        has_slot(0) && has_slot(2),
        "{name} に Slot 0 と Slot 2 があることの確認に失敗。"
    );
    assert_eq!(
        has_slot(1),
        has_prf_slot,
        "{name} の Slot 1 の有無の確認に失敗。"
    );
    assert!(
        vault.slots.iter().any(|slot| slot.slot_id() >= 3),
        "{name} に未知のスロットがあることの確認に失敗。"
    );
    let unknown_lengths: Vec<usize> = vault
        .records
        .iter()
        .filter_map(|record| match record {
            TlvRecord::Unknown { raw_bytes, .. } => Some(raw_bytes.len()),
            TlvRecord::Entry(_) => None,
        })
        .collect();
    assert!(
        unknown_lengths.contains(&0) && unknown_lengths.contains(&255),
        "{name} に本体が空の未知のレコードと 255 バイトの未知のレコードがあることの確認に失敗。"
    );
}
