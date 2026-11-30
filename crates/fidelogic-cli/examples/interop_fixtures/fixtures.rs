//! # 相互運用テスト用の Vault の定義と生成
//!
//! CLI と TypeScript SDK の相互運用テストで使う、v1 形式の Vault と期待値を作る。
//! 生成物は `tests/vectors/interop/` にコミットし、
//! CLI の結合テスト (`tests/interop_fixtures.rs`) が、作り直した結果とバイト単位で一致することを確かめる。
//! 一致しなくなった場合は、形式か CLI の組み立ての処理が変わったことを意味する。
//!
//! ## Determinism
//!
//! 乱数は、フィクスチャの名前を入力鍵とする HKDF-SHA256 の出力で置き換える。
//! `fill_random` の呼び出しごとに、`info` を呼び出しの通し番号 (`u64` のビッグエンディアン) にして、
//! 要求された長さを導出する。ソルトは [`RANDOM_SALT`] である。
//! Vault の組み立ては、CLI のライブラリ関数 (`RecoveryCode::generate`) と、
//! コアの関数 (`new_password_slot`、`new_recovery_slot`、`new_entry_id`、`seal_vault`) で行う。
//! 乱数を読む順は次のとおりである。
//!
//! 1. DEK (32 バイト)。
//! 2. リカバリーコードの乱数 (16 バイト)。
//! 3. Slot 0 のソルトとノンス。
//! 4. Slot 2 のソルトとノンス。
//! 5. Slot 1 を持つ場合は、PRF の出力の代わりの値 (32 バイト)、Slot 1 のソルトとノンス。
//! 6. エントリの識別子 (エントリの順に 16 バイトずつ)。
//! 7. レコードごとのノンス (`seal_vault`)。
//!
//! この固定の乱数はテスト専用で、秘密ではない。本番の Vault には OS の乱数源を使う。
//!
//! ## Outputs
//!
//! | ファイル | 内容 |
//! | :-- | :-- |
//! | `<名前>.fvl` | Vault ファイル |
//! | `<名前>.export.json` | `fidelogic-cli export --stdout` が書き出すはずの平文の JSON |
//! | `fixtures.json` | 各フィクスチャの解錠に使う秘密、鍵導出パラメータ、スロットとレコードの構成 |
//!
//! `fixtures.json` は ASCII だけで書き、非 ASCII の文字は `\uXXXX` にする。
//! 分解された文字を含むパスワードが、エディタの正規化で書き換わらないようにするためである。

use std::error::Error;
use std::fmt::Write as _;
use std::path::PathBuf;

use fidelogic_cli::entry_ops::{is_unsafe_for_display, new_credential};
use fidelogic_cli::password::canonicalize_password;
use fidelogic_cli::recovery_code::RecoveryCode;
use fidelogic_core::{
    Argon2Params, CipherSuiteId, Credential, DEK_LEN, EntryId, EntrySource, INITIAL_EPOCH_ID,
    KekSlotEntry, SLOT1_NONCE_LEN, SLOT1_SALT_LEN, SUPPORTED_VAULT_VERSION, SecretBytes, SecretVec,
    SystemError, TlvRecord, UnknownField, Vault, VaultCipher, VaultHeader, hkdf_sha256_derive,
    new_entry_id, new_password_slot, new_recovery_slot, seal_vault, serialize,
    wrap_dek_slot1_for_header,
};

/// 固定の乱数の導出に使うソルト。
pub const RANDOM_SALT: &[u8] = b"fidelogic-interop-fixture-v1";

/// 生成物を置くディレクトリ (リポジトリのルートからの相対パス)。
pub const FIXTURE_DIR: &str = "tests/vectors/interop";

/// 期待値の JSON のファイル名。
pub const METADATA_FILE: &str = "fixtures.json";

/// 期待値の JSON の形式の版。
pub const SCHEMA_VERSION: &str = "1.0.0";

/// マスターパスワードの入力。分解された文字 (`U+309A`, `U+3099`, `U+0301`) と和字間隔 (`U+3000`) を含む。
pub const MASTER_PASSWORD_INPUT: &str =
    "相互運用\u{3000}テスト は\u{309A}すわーと\u{3099} cafe\u{0301}";

/// [`MASTER_PASSWORD_INPUT`] を正準化した結果 (NFC、空白は `U+0020`)。鍵導出にはこの UTF-8 を渡す。
pub const MASTER_PASSWORD: &str = "相互運用 テスト ぱすわーど café";

/// 作成日時と更新日時 (Unix 秒、2027-01-01T00:00:00Z)。
pub const TIMESTAMP: u64 = 1_798_761_600;

/// 解釈できないスロットの識別子。
pub const UNKNOWN_SLOT_ID: u8 = 7;

/// 解釈できないスロットの鍵導出の種別。
pub const UNKNOWN_SLOT_KDF_KIND: u8 = 9;

/// 1 つのフィクスチャの定義。
#[derive(Debug, Clone, Copy)]
pub struct FixtureSpec {
    /// ファイル名の基になる名前。乱数の入力鍵にも使う。
    pub name: &'static str,
    /// `fixtures.json` に書く説明 (英語)。
    pub description: &'static str,
    /// Slot 0 の鍵導出パラメータ。
    pub params: Argon2Params,
    /// Slot 1 (WebAuthn PRF) を持つか。
    pub prf_slot: bool,
}

impl FixtureSpec {
    /// Vault ファイルの名前。
    #[must_use]
    pub fn vault_file(&self) -> String {
        format!("{}.fvl", self.name)
    }

    /// 期待する `export` の出力のファイル名。
    #[must_use]
    pub fn export_file(&self) -> String {
        format!("{}.export.json", self.name)
    }
}

/// 生成するフィクスチャの一覧。
#[must_use]
pub fn specs() -> [FixtureSpec; 3] {
    [
        FixtureSpec {
            name: "v1-native",
            description: "Native CLI default Argon2id parameters (64 MiB, t=3, p=4). Slot 0, Slot 2 and an unknown slot",
            params: Argon2Params::for_native(),
            prf_slot: false,
        },
        FixtureSpec {
            name: "v1-wasm-default",
            description: "Wasm default Argon2id parameters (46 MiB, t=1, p=1). Slot 0, Slot 2 and an unknown slot",
            params: Argon2Params::for_wasm(),
            prf_slot: false,
        },
        FixtureSpec {
            name: "v1-prf",
            description: "Wasm default Argon2id parameters. Slot 0, Slot 1 (fixed PRF output), Slot 2 and an unknown slot",
            params: Argon2Params::for_wasm(),
            prf_slot: true,
        },
    ]
}

/// HKDF-SHA256 で作る、再現できる乱数源。
pub struct FixtureRandom {
    /// 入力鍵 (フィクスチャの名前)。
    seed: &'static [u8],
    /// 次の呼び出しの通し番号。
    counter: u64,
}

impl FixtureRandom {
    /// `seed` を入力鍵とする乱数源を作る。
    #[must_use]
    pub const fn new(seed: &'static str) -> Self {
        Self {
            seed: seed.as_bytes(),
            counter: 0,
        }
    }

    /// `destination` の全体を、次の通し番号の出力で埋める。
    ///
    /// # Errors
    ///
    /// 長さが 0、または HKDF-SHA256 の出力の上限 (8,160 バイト) を超える場合は、
    /// [`SystemError::EntropySourceFailed`]。
    pub fn fill(&mut self, destination: &mut [u8]) -> Result<(), SystemError> {
        let info = self.counter.to_be_bytes();
        self.counter += 1;
        hkdf_sha256_derive(RANDOM_SALT, self.seed, &info, destination)
            .map_err(|_| SystemError::EntropySourceFailed)
    }
}

/// 1 つのフィクスチャを組み立てた結果。
pub struct Fixture {
    /// 定義。
    pub spec: FixtureSpec,
    /// Vault ファイルの内容。
    pub bytes: Vec<u8>,
    /// 組み立てた Vault。
    pub vault: Vault,
    /// DEK。
    pub dek: [u8; DEK_LEN],
    /// 表示用の形 (5 文字ずつ `-` で区切る) のリカバリーコード。
    pub recovery_code: String,
    /// Slot 1 を包む PRF の出力の代わり。Slot 1 を持たない場合は `None`。
    pub prf_secret: Option<[u8; 32]>,
    /// 格納したエントリ。値は正準化済みである。
    pub credentials: Vec<Credential>,
}

/// 生成物の 1 ファイル。
pub struct GeneratedFile {
    /// [`FIXTURE_DIR`] の中のファイル名。
    pub name: String,
    /// 内容。
    pub contents: Vec<u8>,
}

/// 生成物を置くディレクトリの絶対パス。
#[must_use]
pub fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(FIXTURE_DIR)
}

/// すべてのフィクスチャを組み立てる。
///
/// # Errors
///
/// 正準化、鍵導出、暗号化、直列化のいずれかに失敗した場合。
pub fn build_all() -> Result<Vec<Fixture>, Box<dyn Error>> {
    specs().into_iter().map(build).collect()
}

/// すべてのフィクスチャを組み立て、生成物をファイル名の順に返す。
///
/// # Errors
///
/// [`build_all`] と [`files_of`] の失敗。
pub fn generate() -> Result<Vec<GeneratedFile>, Box<dyn Error>> {
    files_of(&build_all()?)
}

/// 組み立て済みの `fixtures` の生成物を、ファイル名の順に返す。
///
/// # Errors
///
/// 期待値を JSON にできない値がある場合。
pub fn files_of(fixtures: &[Fixture]) -> Result<Vec<GeneratedFile>, Box<dyn Error>> {
    let mut files = Vec::new();
    for fixture in fixtures {
        files.push(GeneratedFile {
            name: fixture.spec.vault_file(),
            contents: fixture.bytes.clone(),
        });
        files.push(GeneratedFile {
            name: fixture.spec.export_file(),
            contents: export_json(&fixture.credentials)?.into_bytes(),
        });
    }
    files.push(GeneratedFile {
        name: METADATA_FILE.to_owned(),
        contents: metadata_json(fixtures)?.into_bytes(),
    });
    files.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(files)
}

/// 1 つのフィクスチャを組み立てる。乱数を読む順はモジュール doc のとおりである。
fn build(spec: FixtureSpec) -> Result<Fixture, Box<dyn Error>> {
    let mut random = FixtureRandom::new(spec.name);
    let header = VaultHeader::new(
        SUPPORTED_VAULT_VERSION,
        CipherSuiteId::XChaCha20Poly1305.as_u8(),
        INITIAL_EPOCH_ID,
    );

    let password = canonicalize_password(MASTER_PASSWORD_INPUT.as_bytes())?;
    if password.as_slice() != MASTER_PASSWORD.as_bytes() {
        return Err("マスターパスワードの正準化の結果が定数と一致しません。".into());
    }

    let mut dek = SecretBytes::<DEK_LEN>::zero();
    random.fill(dek.as_mut_slice())?;
    let code = RecoveryCode::generate(|buffer: &mut [u8]| random.fill(buffer))?;
    let recovery_code = String::from_utf8(code.grouped()?.as_slice().to_vec())?;

    let mut fill = |buffer: &mut [u8]| random.fill(buffer);
    let password_slot =
        new_password_slot(&dek, &header, password.as_slice(), &spec.params, &mut fill)?;
    let recovery_slot = new_recovery_slot(&dek, &header, code.as_bytes(), &mut fill)?;

    let mut slots = vec![password_slot];
    let prf_secret = if spec.prf_slot {
        let mut secret = [0u8; 32];
        let mut salt = [0u8; SLOT1_SALT_LEN];
        let mut nonce = [0u8; SLOT1_NONCE_LEN];
        fill(&mut secret)?;
        fill(&mut salt)?;
        fill(&mut nonce)?;
        slots.push(wrap_dek_slot1_for_header(
            &dek, &secret, &salt, &nonce, &header,
        )?);
        Some(secret)
    } else {
        None
    };
    slots.push(recovery_slot);
    slots.push(unknown_slot()?);

    let credentials = credentials(&mut fill)?;
    let bodies = credentials
        .iter()
        .map(|credential| Ok((credential.entry_id, credential.encode()?)))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let sources: Vec<EntrySource<'_>> = bodies
        .iter()
        .map(|(entry_id, body)| EntrySource {
            entry_id: *entry_id,
            data: body.as_slice(),
        })
        .collect();

    let cipher = VaultCipher::new(CipherSuiteId::XChaCha20Poly1305, dek.as_bytes());
    let vault = seal_vault(&cipher, header, slots, &unknown_records()?, &sources, fill)?;
    let bytes = serialize(&vault)?;
    Ok(Fixture {
        spec,
        bytes,
        vault,
        dek: *dek.as_bytes(),
        recovery_code,
        prf_secret,
        credentials,
    })
}

/// 格納するエントリ。2 件目は複数のチャンクに分かれ、3 件目はフィールドを持たない。
fn credentials<R>(fill: &mut R) -> Result<Vec<Credential>, Box<dyn Error>>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let mut credentials: Vec<Credential> = Vec::new();

    let mut mail = new_credential(
        unused_entry_id(&credentials, fill)?,
        "Example Mail",
        TIMESTAMP,
    );
    mail.set_username("Alice@Example.com")?;
    // 分解された入力を、PRECIS の OpaqueString で NFC にして格納する。
    mail.set_password("pa\u{0308}sswo\u{0308}rd-例え")?;
    mail.url = Some(SecretVec::from_slice(b"https://mail.example.com/login"));
    credentials.push(mail);

    let mut notes = new_credential(unused_entry_id(&credentials, fill)?, "長いメモ", TIMESTAMP);
    notes.totp = Some(SecretVec::from_slice(
        b"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    ));
    notes.notes = Some(SecretVec::from_slice(long_notes().as_bytes()));
    notes.updated_at = Some(TIMESTAMP + 86_400);
    notes.unknown_fields = vec![
        UnknownField {
            tag: 9,
            value: SecretVec::from_slice(&[0xde, 0xad, 0xbe, 0xef]),
        },
        UnknownField {
            tag: 200,
            value: SecretVec::from_slice(b"future field"),
        },
    ];
    credentials.push(notes);

    let empty = Credential::new(unused_entry_id(&credentials, fill)?);
    credentials.push(empty);
    Ok(credentials)
}

/// `credentials` で使っていない識別子を、固定の乱数から選ぶ。
fn unused_entry_id<R>(credentials: &[Credential], fill: &mut R) -> Result<EntryId, SystemError>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    new_entry_id(
        |id| credentials.iter().any(|existing| existing.entry_id == *id),
        fill,
    )
}

/// 複数のチャンク (1 チャンク 193 バイト) に分かれる長さのメモ。改行を含む。
fn long_notes() -> String {
    (1..=8)
        .map(|line| format!("{line} 行目: 相互運用テストのためのメモ。Interop test note.\n"))
        .collect()
}

/// 解釈できない種別のスロット。後の版が追加するスロットの代わりである。
fn unknown_slot() -> Result<KekSlotEntry, Box<dyn Error>> {
    let wrapped = (0u8..40).map(|index| index ^ 0xC3).collect();
    Ok(KekSlotEntry::new(
        UNKNOWN_SLOT_ID,
        UNKNOWN_SLOT_KDF_KIND,
        wrapped,
    )?)
}

/// 解釈できないタグのレコード。2 件目は本体が空、3 件目は本体が上限の 255 バイトである。
fn unknown_records() -> Result<Vec<TlvRecord>, Box<dyn Error>> {
    Ok(vec![
        TlvRecord::new_unknown(0x7e, b"future record".to_vec())?,
        TlvRecord::new_unknown(0x80, Vec::new())?,
        TlvRecord::new_unknown(0xff, (0..=254u8).collect())?,
    ])
}

/// `fidelogic-cli export --stdout` と同じ形式で、`credentials` を JSON にする。
///
/// # Errors
///
/// 秘密のフィールドが UTF-8 でない場合。
pub fn export_json(credentials: &[Credential]) -> Result<String, Box<dyn Error>> {
    let mut out = String::from(
        "{\n  \"format\": \"fidelogic-vault-export\",\n  \"version\": 1,\n  \"entries\": [",
    );
    let mut separator = "\n";
    for credential in credentials {
        out.push_str(separator);
        separator = ",\n";
        out.push_str("    {\n      \"id\": \"");
        push_hex(&mut out, &credential.entry_id);
        out.push('"');
        let secret = |value: &Option<SecretVec>| -> Result<Option<String>, Box<dyn Error>> {
            Ok(match value {
                Some(value) => Some(String::from_utf8(value.as_slice().to_vec())?),
                None => None,
            })
        };
        let members = [
            ("title", secret(&credential.title)?),
            ("username", secret(&credential.username)?),
            ("password", secret(&credential.password)?),
            ("url", secret(&credential.url)?),
            ("totp", secret(&credential.totp)?),
            ("notes", secret(&credential.notes)?),
        ];
        for (name, value) in members {
            if let Some(value) = value {
                write!(out, ",\n      \"{name}\": \"")?;
                push_export_string(&mut out, &value)?;
                out.push('"');
            }
        }
        for (name, timestamp) in [
            ("created_at", credential.created_at),
            ("updated_at", credential.updated_at),
        ] {
            if let Some(seconds) = timestamp {
                write!(out, ",\n      \"{name}\": {seconds}")?;
            }
        }
        if !credential.unknown_fields.is_empty() {
            out.push_str(",\n      \"unknown_fields\": [");
            let mut field_separator = "";
            for field in &credential.unknown_fields {
                write!(
                    out,
                    "{field_separator}{{\"tag\": {}, \"value_hex\": \"",
                    field.tag
                )?;
                push_hex(&mut out, field.value.as_slice());
                out.push_str("\"}");
                field_separator = ", ";
            }
            out.push(']');
        }
        out.push_str("\n    }");
    }
    if !credentials.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("]\n}\n");
    Ok(out)
}

/// `export` の JSON と同じ規則で、文字列の中身を書く。非 ASCII の文字はそのまま書く。
fn push_export_string(out: &mut String, text: &str) -> Result<(), Box<dyn Error>> {
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            other if is_unsafe_for_display(other) => write!(out, "\\u{:04x}", u32::from(other))?,
            other => out.push(other),
        }
    }
    Ok(())
}

/// 各フィクスチャの秘密と構成を、ASCII だけの JSON にする。
fn metadata_json(fixtures: &[Fixture]) -> Result<String, Box<dyn Error>> {
    let mut out = String::from("{\n");
    writeln!(out, "  \"schema_version\": \"{SCHEMA_VERSION}\",")?;
    out.push_str("  \"description\": ");
    push_ascii_string(
        &mut out,
        "Interoperability fixtures for the v1 vault format. Generated from fixed pseudo-random bytes; every secret here is test-only and public.",
    )?;
    out.push_str(",\n  \"generator\": ");
    push_ascii_string(
        &mut out,
        "cargo run -p fidelogic-cli --example interop_fixtures -- --write",
    )?;
    out.push_str(",\n  \"fixtures\": [");
    let mut separator = "\n";
    for fixture in fixtures {
        out.push_str(separator);
        separator = ",\n";
        push_fixture(&mut out, fixture)?;
    }
    out.push_str("\n  ]\n}\n");
    Ok(out)
}

/// 1 つのフィクスチャの期待値を、JSON のオブジェクトとして書く。
fn push_fixture(out: &mut String, fixture: &Fixture) -> Result<(), Box<dyn Error>> {
    let spec = &fixture.spec;
    let header = &fixture.vault.header;
    out.push_str("    {\n      \"name\": ");
    push_ascii_string(out, spec.name)?;
    out.push_str(",\n      \"description\": ");
    push_ascii_string(out, spec.description)?;
    out.push_str(",\n      \"vault_file\": ");
    push_ascii_string(out, &spec.vault_file())?;
    out.push_str(",\n      \"export_file\": ");
    push_ascii_string(out, &spec.export_file())?;
    write!(
        out,
        ",\n      \"version\": {},\n      \"suite_id\": {},\n      \"epoch_id\": {}",
        header.version, header.suite_id, header.epoch_id
    )?;
    write!(
        out,
        ",\n      \"argon2id\": {{\"m_cost_kib\": {}, \"t_cost\": {}, \"p_cost\": {}}}",
        spec.params.m_cost(),
        spec.params.t_cost(),
        spec.params.p_cost()
    )?;
    out.push_str(",\n      \"master_password_input\": ");
    push_ascii_string(out, MASTER_PASSWORD_INPUT)?;
    out.push_str(",\n      \"master_password\": ");
    push_ascii_string(out, MASTER_PASSWORD)?;
    out.push_str(",\n      \"master_password_utf8_hex\": \"");
    push_hex(out, MASTER_PASSWORD.as_bytes());
    out.push_str("\",\n      \"recovery_code\": ");
    push_ascii_string(out, &fixture.recovery_code)?;
    out.push_str(",\n      \"prf_secret_hex\": ");
    match &fixture.prf_secret {
        Some(secret) => {
            out.push('"');
            push_hex(out, secret);
            out.push('"');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\n      \"dek_hex\": \"");
    push_hex(out, &fixture.dek);
    out.push_str("\",\n      \"slots\": [");
    let mut slot_separator = "";
    for slot in &fixture.vault.slots {
        write!(
            out,
            "{slot_separator}{{\"slot_id\": {}, \"kdf_kind\": {}, \"len\": {}}}",
            slot.slot_id(),
            slot.kdf_kind(),
            slot.wrapped_dek_len()
        )?;
        slot_separator = ", ";
    }
    let entry_records = fixture
        .vault
        .records
        .iter()
        .filter(|record| matches!(record, TlvRecord::Entry(_)))
        .count();
    write!(out, "],\n      \"entry_record_count\": {entry_records}")?;
    out.push_str(",\n      \"unknown_records\": [");
    let mut record_separator = "";
    for record in &fixture.vault.records {
        if let TlvRecord::Unknown { tag, raw_bytes } = record {
            write!(
                out,
                "{record_separator}{{\"tag\": {tag}, \"payload_hex\": \""
            )?;
            push_hex(out, raw_bytes);
            out.push_str("\"}");
            record_separator = ", ";
        }
    }
    out.push_str("]\n    }");
    Ok(())
}

/// JSON の文字列を、引用符を含めて ASCII だけで書く。非 ASCII の文字は UTF-16 の `\uXXXX` にする。
fn push_ascii_string(out: &mut String, text: &str) -> Result<(), Box<dyn Error>> {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(character),
            other => {
                let mut units = [0u16; 2];
                for unit in other.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}")?;
                }
            }
        }
    }
    out.push('"');
    Ok(())
}

/// バイト列を小文字の 16 進で書く。
fn push_hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        // `String` への書き込みは失敗しない。
        let _ = write!(out, "{byte:02x}");
    }
}
