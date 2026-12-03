//! # Vault のエントリの操作と保存
//!
//! C ABI のエクスポートが使う、エントリの一覧、秘密の取得、追加と更新、削除、保存の処理である。
//! ポインタ、静的変数、ホストの乱数源を扱わず、表と乱数源を引数で受け取る。
//!
//! どの操作も解錠状態のセッションを対象とする。無効なハンドルと施錠状態は、引数を調べる前に
//! [`WasmStatusCode::InvalidState`] で拒否する。
//!
//! ## Plaintext Lifetime
//!
//! エントリを読む操作は、呼び出しの中で全エントリを復号して認証し、戻る前に復号した内容を消去する。
//! セッションは暗号化した Vault だけを保持し、平文を呼び出しをまたいで保持しない。
//!
//! ## Pending Changes
//!
//! 追加、更新、削除は、全エントリを同じ世代のまま新しいノンスで暗号化し直して、セッションの Vault を置き換える。
//! この Vault はホストへ出さない。世代を進めたバイト列を出すのは [`seal`] だけである。
//! 変更は施錠しても残り、セッションの破棄で失われる。失敗した操作は、セッションの Vault を変えない。
//!
//! ## List Format
//!
//! 一覧は次の形である。整数はビッグエンディアンで、エントリは Vault の記録順に並べる。
//!
//! ```text
//! count u32 | (entry_id (16) | flags u8 | body_len u32 | body) × count
//! ```
//!
//! `flags` は、秘密のフィールドの有無を表す ([`FLAG_PASSWORD`]、[`FLAG_TOTP`]、[`FLAG_NOTES`])。
//! `body` は [`Credential`] の符号化で、`title`、`username`、`url`、`updated_at` だけを含む。
//!
//! ## Update Input
//!
//! 追加と更新の入力は [`Credential`] の符号化で、タグ 1 (`title`) から 6 (`notes`) までを受け付ける。
//!
//! | 入力のフィールド | 結果 |
//! | :-- | :-- |
//! | 無い | 現在の値を保つ |
//! | 長さが 0 | 削除する |
//! | 長さが 1 以上 | 置き換える |
//!
//! `username` は PRECIS の `UsernameCaseMapped`、`password` は `OpaqueString` で正準化する。実装は RFC 8265 の一部である。
//! `created_at` と未知のフィールドは保ち、`updated_at` は呼び出し元が渡す現在時刻にする。
//! タイトルの空、重複、制御文字は調べない。

use alloc::vec::Vec;

use fidelogic_core::cipher::{CipherSuiteId, VaultCipher};
use fidelogic_core::credential::{Credential, TAG_NOTES, TAG_PASSWORD, TAG_TOTP};
use fidelogic_core::entry::{
    ENTRY_ID_LEN, EntryId, EntrySource, OpenedEntry, new_entry_id, open_entries, seal_vault,
};
use fidelogic_core::error::{CryptoError, SystemError, VaultError};
use fidelogic_core::precis::PrecisProfile;
use fidelogic_core::tlv::{KekSlotEntry, Vault, VaultHeader, serialize};
use fidelogic_core::zeroize::SecretVec;

use crate::WasmStatusCode;
use crate::handle_table::SessionHandle;
use crate::session::SessionTable;

/// 一覧の `flags` のうち、パスワードがあることを表すビット。
pub(crate) const FLAG_PASSWORD: u8 = 1;
/// 一覧の `flags` のうち、TOTP があることを表すビット。
pub(crate) const FLAG_TOTP: u8 = 2;
/// 一覧の `flags` のうち、メモがあることを表すビット。
pub(crate) const FLAG_NOTES: u8 = 4;

/// 一覧の 1 件のうち、本体より前の部分 (`entry_id`、`flags`、`body_len`) の長さ。
const LIST_ITEM_HEADER_LEN: usize = ENTRY_ID_LEN + 1 + 4;

/// 全エントリの要約を返す。形式はモジュール doc の「List Format」のとおりである。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - エントリをクレデンシャルとして解釈できない場合は [`WasmStatusCode::ExecutionFailed`]。
pub(crate) fn list(
    table: &mut SessionTable,
    handle: SessionHandle,
) -> Result<SecretVec, WasmStatusCode> {
    with_open_vault(table, handle, |cipher, vault| {
        encode_list(&decrypt_entries(cipher, vault)?)
    })
}

/// 1 件のエントリの、秘密のフィールド 1 つを返す。
///
/// # Args
///
/// - `entry_id`: 対象のエントリの識別子 (16 バイト)。
/// - `field`: フィールドのタグ。パスワード (3)、TOTP (5)、メモ (6) のいずれか。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - `entry_id` の長さの誤り、秘密でないフィールドの指定、存在しないエントリ、値の無いフィールドは
///   [`WasmStatusCode::InvalidParameter`]。
/// - エントリをクレデンシャルとして解釈できない場合は [`WasmStatusCode::ExecutionFailed`]。
pub(crate) fn secret_field(
    table: &mut SessionTable,
    handle: SessionHandle,
    entry_id: &[u8],
    field: u32,
) -> Result<SecretVec, WasmStatusCode> {
    with_open_vault(table, handle, |cipher, vault| {
        let target = parse_entry_id(entry_id)?;
        let tag = parse_secret_tag(field)?;
        let opened = decrypt_entries(cipher, vault)?;
        let mut credential = decode(find_entry(&opened, &target)?)?;
        let value = match tag {
            SecretTag::Password => credential.password.take(),
            SecretTag::Totp => credential.totp.take(),
            SecretTag::Notes => credential.notes.take(),
        };
        value.ok_or(WasmStatusCode::InvalidParameter)
    })
}

/// エントリを追加または更新し、対象の識別子を返す。
///
/// # Args
///
/// - `entry_id`: 更新するエントリの識別子 (16 バイト)。空の場合は、新しい識別子でエントリを追加する。
/// - `fields`: 変更するフィールド。形式はモジュール doc の「Update Input」のとおりである。消去は呼び出し元の責務である。
/// - `now`: 現在時刻 (Unix 秒)。`updated_at` と、追加する場合の `created_at` にする。
/// - `fill_random`: 追加する場合の識別子 (16 バイト) を読み、続けて [`seal_vault`](fidelogic_core::entry::seal_vault) の順に読む。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - `entry_id` の長さの誤り、存在しないエントリ、`fields` の形式の誤り、正準化での拒否、
///   レコード数が 65,535 を超える場合は [`WasmStatusCode::InvalidParameter`]。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]。
/// - エントリの解釈と暗号化の失敗は [`WasmStatusCode::ExecutionFailed`]。
pub(crate) fn upsert<R>(
    table: &mut SessionTable,
    handle: SessionHandle,
    entry_id: &[u8],
    fields: &[u8],
    now: u64,
    mut fill_random: R,
) -> Result<EntryId, WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    with_open_vault(table, handle, |cipher, vault| {
        let target = match entry_id {
            [] => None,
            bytes => Some(parse_entry_id(bytes)?),
        };
        // 入力の誤りは、復号と乱数の読み込みより前に拒否する。
        let changes = parse_changes(fields)?;
        let opened = decrypt_entries(cipher, vault)?;
        let mut credential = match target {
            Some(id) => decode(find_entry(&opened, &id)?)?,
            None => {
                let id = new_entry_id(
                    |candidate| opened.iter().any(|entry| entry.entry_id == *candidate),
                    &mut fill_random,
                )?;
                let mut credential = Credential::new(id);
                credential.created_at = Some(now);
                credential
            }
        };
        apply_changes(&mut credential, changes, now);
        let encoded = credential
            .encode()
            .map_err(|_| WasmStatusCode::ExecutionFailed)?;
        let replacement = EntrySource {
            entry_id: credential.entry_id,
            data: encoded.as_slice(),
        };
        let mut sources: Vec<EntrySource<'_>> = opened.iter().map(source_of).collect();
        match sources
            .iter_mut()
            .find(|source| source.entry_id == replacement.entry_id)
        {
            Some(source) => *source = replacement,
            None => sources.push(replacement),
        }
        let updated = reseal(cipher, vault.header, vault, &sources, &mut fill_random)?;
        if updated.records.len() > usize::from(u16::MAX) {
            return Err(WasmStatusCode::InvalidParameter);
        }
        *vault = updated;
        Ok(credential.entry_id)
    })
}

/// エントリを 1 件削除する。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - `entry_id` の長さの誤りと、存在しないエントリは [`WasmStatusCode::InvalidParameter`]。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]。
/// - 暗号化の失敗は [`WasmStatusCode::ExecutionFailed`]。
pub(crate) fn delete<R>(
    table: &mut SessionTable,
    handle: SessionHandle,
    entry_id: &[u8],
    fill_random: R,
) -> Result<(), WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    with_open_vault(table, handle, |cipher, vault| {
        let target = parse_entry_id(entry_id)?;
        let opened = decrypt_entries(cipher, vault)?;
        find_entry(&opened, &target)?;
        let sources: Vec<EntrySource<'_>> = opened
            .iter()
            .filter(|entry| entry.entry_id != target)
            .map(source_of)
            .collect();
        *vault = reseal(cipher, vault.header, vault, &sources, fill_random)?;
        Ok(())
    })
}

/// 世代を 1 つ進めた Vault のバイト列を作り、`deliver` に渡す。
///
/// `deliver` が成功した場合に限り、セッションの Vault を渡した内容に置き換える。
/// 以後の保存では、進めた後の世代を `expected_epoch` に指定する。
///
/// # Args
///
/// - `expected_epoch`: 呼び出し元の保管先にある Vault の世代。セッションの Vault の世代と一致しなければならない。
/// - `fill_random`: [`seal_vault`](fidelogic_core::entry::seal_vault) の順に読む。
/// - `deliver`: 直列化した Vault を受け取る処理。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - `expected_epoch` がセッションの世代と異なる場合は [`WasmStatusCode::RollbackDetected`]。乱数は読まない。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]。
/// - スロットがバックアップ不変条件を満たさない場合 (Slot 1 だけの構成など) と、1 エントリのチャンク数の超過は
///   [`WasmStatusCode::InvalidParameter`]。この 2 つは区別できない。
/// - 世代が上限に達している場合と、暗号化と直列化の失敗は [`WasmStatusCode::ExecutionFailed`]。
/// - `deliver` の失敗は、そのまま返す。
pub(crate) fn seal<R, D, T>(
    table: &mut SessionTable,
    handle: SessionHandle,
    expected_epoch: u64,
    fill_random: R,
    deliver: D,
) -> Result<T, WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
    D: FnOnce(&[u8]) -> Result<T, WasmStatusCode>,
{
    with_open_vault(table, handle, |cipher, vault| {
        if vault.header.epoch_id != expected_epoch {
            return Err(WasmStatusCode::RollbackDetected);
        }
        let next = vault
            .header
            .checked_increment_epoch()
            .ok_or(WasmStatusCode::ExecutionFailed)?;
        // 上の一致の確認により成り立つが、出力する世代が保管先の世代より進んでいることを独立に確かめる。
        next.verify_epoch_progression(expected_epoch)
            .map_err(|_| WasmStatusCode::RollbackDetected)?;
        let opened = decrypt_entries(cipher, vault)?;
        let sources: Vec<EntrySource<'_>> = opened.iter().map(source_of).collect();
        let sealed = reseal(cipher, next, vault, &sources, fill_random)?;
        let bytes = serialize(&sealed).map_err(|_| WasmStatusCode::ExecutionFailed)?;
        let delivered = deliver(&bytes)?;
        *vault = sealed;
        Ok(delivered)
    })
}

/// 解錠状態のセッションの暗号器と Vault を、`operation` に渡す。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
///   `operation` は呼ばない。
/// - Vault の暗号スイートに対応していない場合は [`WasmStatusCode::ExecutionFailed`]。
/// - `operation` の失敗は、そのまま返す。
fn with_open_vault<T>(
    table: &mut SessionTable,
    handle: SessionHandle,
    operation: impl FnOnce(&VaultCipher, &mut Vault) -> Result<T, WasmStatusCode>,
) -> Result<T, WasmStatusCode> {
    table.with_unlocked(handle, |dek, vault| {
        let suite = CipherSuiteId::from_u8(vault.header.suite_id)
            .map_err(|_| WasmStatusCode::ExecutionFailed)?;
        operation(&VaultCipher::new(suite, dek.as_bytes()), vault)
    })?
}

/// 全エントリを認証して復号する。復号した内容は破棄時に消去する。
///
/// セッションの Vault は解錠で認証し、変更はこのモジュールが暗号化するため、失敗は内部の誤りを表す。
fn decrypt_entries(
    cipher: &VaultCipher,
    vault: &Vault,
) -> Result<Vec<OpenedEntry>, WasmStatusCode> {
    open_entries(cipher, vault).map_err(|_| WasmStatusCode::ExecutionFailed)
}

fn decode(entry: &OpenedEntry) -> Result<Credential, WasmStatusCode> {
    Credential::decode_opened(entry).map_err(|_| WasmStatusCode::ExecutionFailed)
}

/// ホストが渡した識別子を読み取る。長さが 16 バイトでない場合は [`WasmStatusCode::InvalidParameter`]。
fn parse_entry_id(bytes: &[u8]) -> Result<EntryId, WasmStatusCode> {
    EntryId::try_from(bytes).map_err(|_| WasmStatusCode::InvalidParameter)
}

fn find_entry<'a>(
    opened: &'a [OpenedEntry],
    entry_id: &EntryId,
) -> Result<&'a OpenedEntry, WasmStatusCode> {
    opened
        .iter()
        .find(|entry| entry.entry_id == *entry_id)
        .ok_or(WasmStatusCode::InvalidParameter)
}

/// 単独で取得できる秘密のフィールド。
#[derive(Clone, Copy)]
enum SecretTag {
    Password,
    Totp,
    Notes,
}

/// ホストが指定したタグを読み取る。秘密のフィールドでない場合は [`WasmStatusCode::InvalidParameter`]。
fn parse_secret_tag(field: u32) -> Result<SecretTag, WasmStatusCode> {
    match u8::try_from(field) {
        Ok(TAG_PASSWORD) => Ok(SecretTag::Password),
        Ok(TAG_TOTP) => Ok(SecretTag::Totp),
        Ok(TAG_NOTES) => Ok(SecretTag::Notes),
        _ => Err(WasmStatusCode::InvalidParameter),
    }
}

/// 復号した全エントリを、一覧の形式にする。秘密のフィールドは有無だけを書き、値は複写しない。
fn encode_list(opened: &[OpenedEntry]) -> Result<SecretVec, WasmStatusCode> {
    let count = u32::try_from(opened.len()).map_err(|_| WasmStatusCode::ExecutionFailed)?;
    let mut items = Vec::with_capacity(opened.len());
    let mut total = core::mem::size_of::<u32>();
    for entry in opened {
        let mut credential = decode(entry)?;
        let flags = [
            (credential.password.is_some(), FLAG_PASSWORD),
            (credential.totp.is_some(), FLAG_TOTP),
            (credential.notes.is_some(), FLAG_NOTES),
        ]
        .into_iter()
        .filter(|(present, _)| *present)
        .fold(0, |flags, (_, bit)| flags | bit);
        let mut summary = Credential::new(credential.entry_id);
        summary.title = credential.title.take();
        summary.username = credential.username.take();
        summary.url = credential.url.take();
        summary.updated_at = credential.updated_at;
        let body = summary
            .encode()
            .map_err(|_| WasmStatusCode::ExecutionFailed)?;
        let body_len = u32::try_from(body.len()).map_err(|_| WasmStatusCode::ExecutionFailed)?;
        total = total
            .checked_add(LIST_ITEM_HEADER_LEN)
            .and_then(|total| total.checked_add(body.len()))
            .ok_or(WasmStatusCode::ExecutionFailed)?;
        items.push((entry.entry_id, flags, body_len, body));
    }
    // 再割り当てを避けるため、全体の長さを先に求めて一度で確保する。
    let mut list = SecretVec::with_capacity(total);
    list.extend_from_slice(&count.to_be_bytes());
    for (entry_id, flags, body_len, body) in &items {
        list.extend_from_slice(entry_id);
        list.push(*flags);
        list.extend_from_slice(&body_len.to_be_bytes());
        list.extend_from_slice(body.as_slice());
    }
    Ok(list)
}

/// 追加と更新の入力を読み取り、ユーザー名とパスワードを正準化する。
///
/// 戻り値の `None` は変更しないフィールド、空の値は削除するフィールドを表す。
///
/// # Errors
///
/// 形式の誤り、受け付けないタグ、正準化での拒否は [`WasmStatusCode::InvalidParameter`]。
fn parse_changes(fields: &[u8]) -> Result<Credential, WasmStatusCode> {
    // 識別子は読み取りに使わないため、予約値でない値を仮に置く。
    let mut changes = Credential::decode([0xFF; ENTRY_ID_LEN], fields)
        .map_err(|_| WasmStatusCode::InvalidParameter)?;
    if changes.created_at.is_some()
        || changes.updated_at.is_some()
        || !changes.unknown_fields.is_empty()
    {
        return Err(WasmStatusCode::InvalidParameter);
    }
    canonicalize(&mut changes.username, PrecisProfile::UsernameCaseMapped)?;
    canonicalize(&mut changes.password, PrecisProfile::OpaqueString)?;
    Ok(changes)
}

/// 空でない値を、PRECIS の `profile` で正準化した値に置き換える。
fn canonicalize(
    value: &mut Option<SecretVec>,
    profile: PrecisProfile,
) -> Result<(), WasmStatusCode> {
    let Some(raw) = value.as_ref().filter(|raw| !raw.is_empty()) else {
        return Ok(());
    };
    let text =
        core::str::from_utf8(raw.as_slice()).map_err(|_| WasmStatusCode::InvalidParameter)?;
    let canonical = profile
        .enforce_str_secret(text)
        .map_err(|_| WasmStatusCode::InvalidParameter)?;
    // 置き換える前の値は、破棄で消去される。
    *value = Some(canonical);
    Ok(())
}

/// [`parse_changes`] の結果を反映し、更新日時を `now` にする。作成日時と未知のフィールドは変えない。
fn apply_changes(credential: &mut Credential, changes: Credential, now: u64) {
    // フィールドを足したときに反映の漏れがコンパイルエラーになるよう、すべて分解する。
    let Credential {
        entry_id: _,
        title,
        username,
        password,
        url,
        totp,
        notes,
        created_at: _,
        updated_at: _,
        unknown_fields: _,
    } = changes;
    merge(&mut credential.title, title);
    merge(&mut credential.username, username);
    merge(&mut credential.password, password);
    merge(&mut credential.url, url);
    merge(&mut credential.totp, totp);
    merge(&mut credential.notes, notes);
    credential.updated_at = Some(now);
}

/// 変更が無ければ現在の値を保ち、空の値なら削除し、それ以外は置き換える。
fn merge<T: AsRef<[u8]>>(current: &mut Option<T>, change: Option<T>) {
    if let Some(value) = change {
        *current = Some(value).filter(|value| !value.as_ref().is_empty());
    }
}

fn source_of(entry: &OpenedEntry) -> EntrySource<'_> {
    EntrySource {
        entry_id: entry.entry_id,
        data: entry.data.as_slice(),
    }
}

/// `vault` のスロットを `slots` に差し替えた Vault を、同じ世代で組み立てる。
///
/// マニフェストはスロットの構成に結び付くため、スロットだけを差し替えると、エントリの認証が通らなくなる。
/// 全エントリを復号して、新しいスロットの構成で暗号化し直す。ヘッダーと未知のレコードは引き継ぐ。
/// `vault` は変えない。
///
/// # Errors
///
/// - エントリの認証と復号の失敗は [`WasmStatusCode::ExecutionFailed`]。
/// - 暗号化し直す処理の失敗は [`reseal`] と同じ。
pub(crate) fn with_replaced_slots<R>(
    cipher: &VaultCipher,
    vault: &Vault,
    slots: Vec<KekSlotEntry>,
    fill_random: R,
) -> Result<Vault, WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let opened = decrypt_entries(cipher, vault)?;
    let sources: Vec<EntrySource<'_>> = opened.iter().map(source_of).collect();
    let base = Vault::new(vault.header, slots, vault.records.clone());
    reseal(cipher, vault.header, &base, &sources, fill_random)
}

/// `base` のスロットと未知のレコードを引き継ぎ、`entries` を `header` の世代で暗号化し直す。
///
/// `base` は、先に [`decrypt_entries`] で認証した Vault を渡す。
///
/// # Errors
///
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]。
/// - スロットがバックアップ不変条件を満たさない場合 (Slot 1 だけの構成など) と、1 エントリのチャンク数の超過は
///   [`WasmStatusCode::InvalidParameter`]。この 2 つは区別できない。
/// - その他の暗号化の失敗は [`WasmStatusCode::ExecutionFailed`]。
fn reseal<R>(
    cipher: &VaultCipher,
    header: VaultHeader,
    base: &Vault,
    entries: &[EntrySource<'_>],
    fill_random: R,
) -> Result<Vault, WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    seal_vault(
        cipher,
        header,
        base.slots.clone(),
        &base.records,
        entries,
        fill_random,
    )
    .map_err(|error| match error {
        VaultError::System(_) => WasmStatusCode::SystemError,
        VaultError::Crypto(CryptoError::InvalidParameter) => WasmStatusCode::InvalidParameter,
        _ => WasmStatusCode::ExecutionFailed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use fidelogic_core::cipher::CipherSuiteId;
    use fidelogic_core::credential::UnknownField;
    use fidelogic_core::entry::{OpenedEntry, open_entries, seal_vault};
    use fidelogic_core::envelope::{DEK_LEN, VaultEngine, VaultState};
    use fidelogic_core::error::VaultError;
    use fidelogic_core::kdf::Argon2Params;
    use fidelogic_core::slots::SlotCredential;
    use fidelogic_core::tlv::{TlvRecord, serialize};
    use fidelogic_core::vault_create::{create_vault, new_password_slot};
    use fidelogic_core::vault_load::{SUPPORTED_VAULT_VERSION, load_vault};
    use fidelogic_core::zeroize::SecretBytes;

    use crate::session;

    const PASSWORD: &[u8] = b"correct horse battery staple";
    /// 乱数が全ビット 0 のリカバリーコードの正準形。
    const CANONICAL_CODE: &[u8; 30] = b"FL0000000000000000000000000014";

    const INVALID_STATE: WasmStatusCode = WasmStatusCode::InvalidState;
    const INVALID_PARAMETER: WasmStatusCode = WasmStatusCode::InvalidParameter;
    const EXECUTION_FAILED: WasmStatusCode = WasmStatusCode::ExecutionFailed;
    const ROLLBACK: WasmStatusCode = WasmStatusCode::RollbackDetected;
    const SYSTEM_ERROR: WasmStatusCode = WasmStatusCode::SystemError;

    /// 追加と更新で渡す現在時刻。
    const NOW: u64 = 0x0102_0304_0506_0708;
    /// 既存のエントリの作成日時と更新日時。
    const THEN: u64 = 1_000;

    /// 全フィールドと未知のフィールドを持つエントリ。
    const FULL: EntryId = [0xA1; 16];
    /// タイトルだけを持つエントリ。
    const TITLED: EntryId = [0xB2; 16];
    /// フィールドを持たないエントリ。
    const BARE: EntryId = [0xC3; 16];

    type TestResult = Result<(), String>;

    /// 呼び出しのたびに異なる値で埋める乱数源。要求された長さを記録する。
    #[derive(Default)]
    struct Source {
        lengths: Vec<usize>,
    }

    impl Source {
        fn fill(&mut self) -> impl FnMut(&mut [u8]) -> Result<(), SystemError> + '_ {
            move |destination| {
                self.lengths.push(destination.len());
                let count = (self.lengths.len() as u64).to_le_bytes();
                for (index, byte) in destination.iter_mut().enumerate() {
                    *byte = count[index % count.len()] ^ 0x5A;
                }
                Ok(())
            }
        }
    }

    /// `successes` 回の成功の後に失敗する乱数源。
    fn failing_after(successes: usize) -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
        let mut calls = 0;
        move |destination| {
            calls += 1;
            if calls > successes {
                return Err(SystemError::EntropySourceFailed);
            }
            destination.fill(calls as u8);
            Ok(())
        }
    }

    /// `(tag, value)` の列を、クレデンシャルの符号化の形式で並べる。値は 127 バイトまで。
    fn tlv(fields: &[(u8, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, value) in fields {
            assert!(value.len() < 128, "テストの値が長すぎます。");
            bytes.push(*tag);
            bytes.push(value.len() as u8);
            bytes.extend_from_slice(value);
        }
        bytes
    }

    fn secret(value: &[u8]) -> SecretVec {
        SecretVec::from_slice(value)
    }

    fn full_credential() -> Credential {
        let mut credential = Credential::new(FULL);
        credential.title = Some(secret("mail".as_bytes()));
        credential.username = Some(secret(b"alice"));
        credential.password = Some(secret(b"pw"));
        credential.url = Some(secret("https://example.com".as_bytes()));
        credential.totp = Some(secret(b"seed"));
        credential.notes = Some(secret(b"memo"));
        credential.created_at = Some(THEN);
        credential.updated_at = Some(THEN + 1);
        credential.unknown_fields = vec![UnknownField {
            tag: 9,
            value: secret(b"future"),
        }];
        credential
    }

    fn sample_credentials() -> Vec<Credential> {
        let mut titled = Credential::new(TITLED);
        titled.title = Some(secret("bank".as_bytes()));
        vec![full_credential(), titled, Credential::new(BARE)]
    }

    /// `credentials` と、未知のレコード 1 件を持つ Vault を、`epoch` の世代で作る。
    fn vault_with(credentials: &[Credential], epoch: u64) -> Result<Vault, String> {
        let mut source = Source::default();
        let bytes = create_vault(
            PASSWORD,
            CANONICAL_CODE,
            &Argon2Params::fast_test(),
            source.fill(),
        )
        .map_err(|error| format!("{error}"))?;
        let vault = load_vault(&bytes).map_err(|error| format!("{error}"))?;
        let mut engine = VaultEngine::from_slot_entries(&vault.slots);
        engine
            .unlock_vault_with_credential(&vault, SlotCredential::password(PASSWORD))
            .map_err(|error| format!("{error}"))?;
        let suite =
            CipherSuiteId::from_u8(vault.header.suite_id).map_err(|error| format!("{error}"))?;
        let dek = engine.dek().map_err(|error| format!("{error}"))?;
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        let bodies = credentials
            .iter()
            .map(|credential| Ok((credential.entry_id, credential.encode()?)))
            .collect::<Result<Vec<_>, VaultError>>()
            .map_err(|error| format!("{error}"))?;
        let sources: Vec<EntrySource<'_>> = bodies
            .iter()
            .map(|(entry_id, body)| EntrySource {
                entry_id: *entry_id,
                data: body.as_slice(),
            })
            .collect();
        let header = VaultHeader {
            epoch_id: epoch,
            ..vault.header
        };
        let unknown = [TlvRecord::Unknown {
            tag: 0x7F,
            raw_bytes: vec![1, 2, 3],
        }];
        seal_vault(
            &cipher,
            header,
            vault.slots.clone(),
            &unknown,
            &sources,
            source.fill(),
        )
        .map_err(|error| format!("{error}"))
    }

    /// [`sample_credentials`] を持つ、AES-256-GCM-SIV の Vault を作る。スロットは Slot 0 だけを持つ。
    fn aes_vault(epoch: u64) -> Result<Vault, String> {
        let mut source = Source::default();
        let suite = CipherSuiteId::Aes256GcmSiv;
        let header = VaultHeader::new(SUPPORTED_VAULT_VERSION, suite.as_u8(), epoch);
        let mut dek = SecretBytes::<DEK_LEN>::zero();
        dek.as_mut_slice().fill(0x42);
        let slot = new_password_slot(
            &dek,
            &header,
            PASSWORD,
            &Argon2Params::fast_test(),
            &mut source.fill(),
        )
        .map_err(|error| format!("{error}"))?;
        let bodies = sample_credentials()
            .iter()
            .map(|credential| Ok((credential.entry_id, credential.encode()?)))
            .collect::<Result<Vec<_>, VaultError>>()
            .map_err(|error| format!("{error}"))?;
        let sources: Vec<EntrySource<'_>> = bodies
            .iter()
            .map(|(entry_id, body)| EntrySource {
                entry_id: *entry_id,
                data: body.as_slice(),
            })
            .collect();
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        seal_vault(&cipher, header, vec![slot], &[], &sources, source.fill())
            .map_err(|error| format!("{error}"))
    }

    /// `vault` を開いて解錠したセッションを作る。
    fn unlocked(vault: &Vault) -> Result<(SessionTable, SessionHandle), String> {
        let bytes = serialize(vault).map_err(|error| format!("{error}"))?;
        let mut table = SessionTable::new();
        let handle = session::open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
        session::unlock_with_password(&mut table, handle, PASSWORD)
            .map_err(|code| format!("{code:?}"))?;
        Ok((table, handle))
    }

    /// [`sample_credentials`] を持つ、世代 5 の解錠状態のセッション。
    fn sample_session() -> Result<(SessionTable, SessionHandle), String> {
        unlocked(&vault_with(&sample_credentials(), 5)?)
    }

    /// 解錠状態のセッションが保持する Vault を、直列化したバイト列。
    fn held_bytes(table: &mut SessionTable, handle: SessionHandle) -> Result<Vec<u8>, String> {
        table
            .with_unlocked(handle, |_, vault| serialize(vault))
            .map_err(|code| format!("{code:?}"))?
            .map_err(|error| format!("{error}"))
    }

    /// 解錠状態のセッションが保持する全エントリを、認証して復号する。
    fn held_entries(
        table: &mut SessionTable,
        handle: SessionHandle,
    ) -> Result<Vec<(EntryId, Vec<u8>)>, String> {
        table
            .with_unlocked(
                handle,
                |dek, vault| -> Result<Vec<OpenedEntry>, VaultError> {
                    let suite = CipherSuiteId::from_u8(vault.header.suite_id)?;
                    let cipher = VaultCipher::new(suite, dek.as_bytes());
                    open_entries(&cipher, vault)
                },
            )
            .map_err(|code| format!("{code:?}"))?
            .map_err(|error| format!("{error}"))
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| (entry.entry_id, entry.data.as_slice().to_vec()))
                    .collect()
            })
    }

    fn encoded(credential: &Credential) -> Result<Vec<u8>, String> {
        credential
            .encode()
            .map(|body| body.as_slice().to_vec())
            .map_err(|error| format!("{error}"))
    }

    fn expected_entries(credentials: &[Credential]) -> Result<Vec<(EntryId, Vec<u8>)>, String> {
        credentials
            .iter()
            .map(|credential| Ok((credential.entry_id, encoded(credential)?)))
            .collect()
    }

    /// 一覧の 1 件分を、形式のとおりに組み立てる。
    fn list_item(entry_id: EntryId, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut item = entry_id.to_vec();
        item.push(flags);
        item.extend_from_slice(&(body.len() as u32).to_be_bytes());
        item.extend_from_slice(body);
        item
    }

    // ---- 暗号スイート ----

    #[test]
    fn test_operations_follow_vault_cipher_suite() -> TestResult {
        let (mut table, handle) = unlocked(&aes_vault(5)?)?;
        let listed = list(&mut table, handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            listed.as_slice().first_chunk::<4>(),
            Some(&3u32.to_be_bytes()),
            "一覧の件数の確認に失敗。"
        );
        let password =
            secret_field(&mut table, handle, &FULL, 3).map_err(|code| format!("{code:?}"))?;
        assert_eq!(password.as_slice(), b"pw", "秘密の取得の確認に失敗。");

        let mut source = Source::default();
        let fields = tlv(&[(3, b"next")]);
        upsert(&mut table, handle, &FULL, &fields, NOW, source.fill())
            .map_err(|code| format!("{code:?}"))?;
        delete(&mut table, handle, &BARE, source.fill()).map_err(|code| format!("{code:?}"))?;
        let sealed = seal(&mut table, handle, 5, source.fill(), |bytes| {
            Ok(bytes.to_vec())
        })
        .map_err(|code| format!("{code:?}"))?;
        // ノンスは 12 バイトで読む。更新はマニフェストと 3 エントリ、削除と保存はマニフェストと 2 エントリ。
        assert_eq!(source.lengths, [12; 10], "乱数を読む長さの確認に失敗。");

        let saved = load_vault(&sealed).map_err(|error| format!("{error}"))?;
        assert_eq!(
            saved.header.suite_id,
            CipherSuiteId::Aes256GcmSiv.as_u8(),
            "暗号スイートの保持に失敗。"
        );
        let (mut reopened, reopened_handle) = unlocked(&saved)?;
        let mut expected = sample_credentials();
        expected[0].password = Some(secret(b"next"));
        expected[0].updated_at = Some(NOW);
        expected.pop();
        assert_eq!(
            held_entries(&mut reopened, reopened_handle)?,
            expected_entries(&expected)?,
            "保存した内容の確認に失敗。"
        );
        Ok(())
    }

    // ---- 状態 × 操作 ----

    /// 5 つの操作。
    #[derive(Debug, Clone, Copy)]
    enum Operation {
        List,
        SecretField,
        Upsert,
        Delete,
        Seal,
    }

    const OPERATIONS: [Operation; 5] = [
        Operation::List,
        Operation::SecretField,
        Operation::Upsert,
        Operation::Delete,
        Operation::Seal,
    ];

    /// `operation` を、`sample_session` で成功する引数で実行する。
    fn run(
        operation: Operation,
        table: &mut SessionTable,
        handle: SessionHandle,
        source: &mut Source,
    ) -> Result<(), WasmStatusCode> {
        match operation {
            Operation::List => list(table, handle).map(drop),
            Operation::SecretField => secret_field(table, handle, &FULL, 3).map(drop),
            Operation::Upsert => upsert(table, handle, &FULL, &[], NOW, source.fill()).map(drop),
            Operation::Delete => delete(table, handle, &FULL, source.fill()),
            Operation::Seal => seal(table, handle, 5, source.fill(), |_| Ok(())),
        }
    }

    #[test]
    fn test_operations_succeed_when_unlocked() -> TestResult {
        for operation in OPERATIONS {
            let (mut table, handle) = sample_session()?;
            let result = run(operation, &mut table, handle, &mut Source::default());
            assert_eq!(result, Ok(()), "解錠状態の {operation:?} に失敗。");
            assert_eq!(
                table.state(handle),
                Ok(VaultState::Unlocked),
                "{operation:?} の後の状態の確認に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_operations_are_rejected_when_locked_or_destroyed() -> TestResult {
        for operation in OPERATIONS {
            // 施錠状態。
            let (mut table, handle) = sample_session()?;
            let before = held_bytes(&mut table, handle)?;
            table.lock(handle).map_err(|code| format!("{code:?}"))?;
            let mut source = Source::default();
            let result = run(operation, &mut table, handle, &mut source);
            assert_eq!(
                result,
                Err(INVALID_STATE),
                "施錠状態の {operation:?} の拒否に失敗。"
            );
            assert!(
                source.lengths.is_empty(),
                "施錠状態の {operation:?} で乱数を読まないことの確認に失敗。"
            );
            assert_eq!(
                table.state(handle),
                Ok(VaultState::Locked),
                "{operation:?} の拒否の後の状態の確認に失敗。"
            );
            session::unlock_with_password(&mut table, handle, PASSWORD)
                .map_err(|code| format!("{code:?}"))?;
            assert_eq!(
                held_bytes(&mut table, handle)?,
                before,
                "施錠状態の {operation:?} で Vault を保つことの確認に失敗。"
            );

            // 破棄の後。
            table.destroy(handle).map_err(|code| format!("{code:?}"))?;
            let result = run(operation, &mut table, handle, &mut source);
            assert_eq!(
                result,
                Err(INVALID_STATE),
                "破棄したハンドルの {operation:?} の拒否に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_locked_session_reports_state_before_arguments() -> TestResult {
        let (mut table, handle) = sample_session()?;
        table.lock(handle).map_err(|code| format!("{code:?}"))?;
        let mut source = Source::default();
        assert_eq!(
            [
                secret_field(&mut table, handle, b"short", 99).map(drop),
                upsert(&mut table, handle, b"short", b"\xFF", NOW, source.fill()).map(drop),
                delete(&mut table, handle, b"short", source.fill()),
                seal(&mut table, handle, 0, source.fill(), |_| Ok(())),
            ],
            [Err(INVALID_STATE); 4],
            "不正な引数より状態を先に調べることの確認に失敗。"
        );
        Ok(())
    }

    // ---- 一覧 ----

    #[test]
    fn test_list_returns_summaries_in_record_order() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let updated_at = (THEN + 1).to_be_bytes();
        let mut expected = 3u32.to_be_bytes().to_vec();
        expected.extend(list_item(
            FULL,
            FLAG_PASSWORD | FLAG_TOTP | FLAG_NOTES,
            &tlv(&[
                (1, b"mail"),
                (2, b"alice"),
                (4, b"https://example.com"),
                (8, &updated_at),
            ]),
        ));
        expected.extend(list_item(TITLED, 0, &tlv(&[(1, b"bank")])));
        expected.extend(list_item(BARE, 0, &[]));
        let result = list(&mut table, handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(result.as_slice(), expected, "一覧の内容の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_list_of_empty_vault_is_zero_count() -> TestResult {
        let (mut table, handle) = unlocked(&vault_with(&[], 1)?)?;
        let result = list(&mut table, handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(result.as_slice(), [0, 0, 0, 0], "空の一覧の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_list_flags_follow_each_secret_field() -> TestResult {
        // (名前, タグ, 期待するビット)。
        let cases: [(&str, u8, u8); 3] = [("パスワード", 3, 1), ("TOTP", 5, 2), ("メモ", 6, 4)];
        for (name, tag, flags) in cases {
            let credential = Credential::decode(FULL, &tlv(&[(tag, b"x")]))
                .map_err(|error| format!("{error}"))?;
            let (mut table, handle) = unlocked(&vault_with(&[credential], 1)?)?;
            let result = list(&mut table, handle).map_err(|code| format!("{code:?}"))?;
            let mut expected = 1u32.to_be_bytes().to_vec();
            expected.extend(list_item(FULL, flags, &[]));
            assert_eq!(result.as_slice(), expected, "{name}の有無の確認に失敗。");
        }
        Ok(())
    }

    #[test]
    fn test_list_encodes_long_fields() -> TestResult {
        // 本体の中の長さ (LEB128) と、本体の長さ (`u32`) の両方が 1 バイトに収まらない。
        let mut credential = Credential::new(FULL);
        credential.title = Some(secret("t".repeat(300).as_bytes()));
        let (mut table, handle) = unlocked(&vault_with(&[credential], 1)?)?;
        let mut body = vec![1, 0xAC, 0x02];
        body.extend_from_slice(&[b't'; 300]);
        let mut expected = 1u32.to_be_bytes().to_vec();
        expected.extend(list_item(FULL, 0, &body));
        let result = list(&mut table, handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(result.as_slice(), expected, "長いフィールドの確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_list_rejects_uninterpretable_entry() -> TestResult {
        // 認証には通るが、クレデンシャルの形式ではないエントリ。
        let vault = vault_with(&[], 1)?;
        let (mut table, handle) = unlocked(&vault)?;
        table
            .with_unlocked(handle, |dek, vault| -> Result<(), VaultError> {
                let suite = CipherSuiteId::from_u8(vault.header.suite_id)?;
                let cipher = VaultCipher::new(suite, dek.as_bytes());
                let malformed = EntrySource {
                    entry_id: FULL,
                    data: &[0, 0],
                };
                *vault = seal_vault(
                    &cipher,
                    vault.header,
                    vault.slots.clone(),
                    &vault.records,
                    &[malformed],
                    Source::default().fill(),
                )?;
                Ok(())
            })
            .map_err(|code| format!("{code:?}"))?
            .map_err(|error| format!("{error}"))?;
        assert_eq!(
            list(&mut table, handle).map(drop),
            Err(EXECUTION_FAILED),
            "解釈できないエントリの拒否に失敗。"
        );
        Ok(())
    }

    // ---- 秘密の取得 ----

    #[test]
    fn test_secret_field_returns_only_requested_value() -> TestResult {
        let (mut table, handle) = sample_session()?;
        for (field, expected) in [(3, b"pw".as_slice()), (5, b"seed"), (6, b"memo")] {
            let value = secret_field(&mut table, handle, &FULL, field)
                .map_err(|code| format!("{code:?}"))?;
            assert_eq!(value.as_slice(), expected, "タグ {field} の取得に失敗。");
        }
        Ok(())
    }

    #[test]
    fn test_secret_field_returns_stored_empty_value() -> TestResult {
        let mut credential = Credential::new(FULL);
        credential.notes = Some(SecretVec::new());
        let (mut table, handle) = unlocked(&vault_with(&[credential], 1)?)?;
        let value =
            secret_field(&mut table, handle, &FULL, 6).map_err(|code| format!("{code:?}"))?;
        assert!(value.is_empty(), "空の値の取得に失敗。");
        Ok(())
    }

    #[test]
    fn test_secret_field_rejects_invalid_requests() -> TestResult {
        let (mut table, handle) = sample_session()?;
        // 秘密でないタグと、`u8` に切り詰めると秘密のタグになる値を含む。
        for field in [0, 1, 2, 4, 7, 8, 9, 255, 259, u32::MAX] {
            assert_eq!(
                secret_field(&mut table, handle, &FULL, field).map(drop),
                Err(INVALID_PARAMETER),
                "タグ {field} の拒否に失敗。"
            );
        }
        let long = [0xA1u8; 17];
        let cases: [(&str, &[u8]); 6] = [
            ("空の識別子", &[]),
            ("短い識別子", &long[..15]),
            ("長い識別子", &long),
            ("予約値", &[0; 16]),
            ("存在しない識別子", &[0xEE; 16]),
            ("値の無いフィールド", &TITLED),
        ];
        for (name, entry_id) in cases {
            assert_eq!(
                secret_field(&mut table, handle, entry_id, 3).map(drop),
                Err(INVALID_PARAMETER),
                "{name}の拒否に失敗。"
            );
        }
        Ok(())
    }

    // ---- 追加と更新 ----

    #[test]
    fn test_upsert_adds_canonicalized_entry_at_end() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let mut source = Source::default();
        let fields = tlv(&[
            (1, b"new"),
            (2, b"Bob"),
            (3, "pa\u{308}ss".as_bytes()),
            (4, b"https://new.example"),
            (5, b"totp"),
            (6, b"note"),
        ]);
        let added = upsert(&mut table, handle, &[], &fields, NOW, source.fill())
            .map_err(|code| format!("{code:?}"))?;
        let mut expected_added = Credential::new(added);
        expected_added.title = Some(secret("new".as_bytes()));
        expected_added.username = Some(secret(b"bob"));
        expected_added.password = Some(secret("p\u{e4}ss".as_bytes()));
        expected_added.url = Some(secret("https://new.example".as_bytes()));
        expected_added.totp = Some(secret(b"totp"));
        expected_added.notes = Some(secret(b"note"));
        expected_added.created_at = Some(NOW);
        expected_added.updated_at = Some(NOW);
        let mut expected = sample_credentials();
        expected.push(expected_added);
        assert_eq!(
            held_entries(&mut table, handle)?,
            expected_entries(&expected)?,
            "追加の結果の確認に失敗。"
        );
        // 識別子 (16 バイト) の後に、マニフェストと 4 エントリのノンスを読む。
        assert_eq!(
            source.lengths,
            [16, 24, 24, 24, 24, 24],
            "乱数を読む順の確認に失敗。"
        );
        assert_ne!(added, [0; 16], "予約値でない識別子の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_upsert_canonicalizes_username_with_width_mapping_and_full_nfc() -> TestResult {
        // (名前, 入力のユーザー名, 保存されるユーザー名)。
        let cases: [(&str, &str, &str); 7] = [
            (
                "全角の英字",
                "\u{FF21}\u{FF2C}\u{FF29}\u{FF23}\u{FF25}",
                "alice",
            ),
            ("半角カナの濁点", "\u{FF76}\u{FF9E}", "\u{30AC}"),
            ("分解されたかな", "\u{304B}\u{3099}", "\u{304C}"),
            ("ケルビン記号", "\u{212A}", "k"),
            (
                "モデルの範囲外の大文字",
                "\u{0401}\u{0531}",
                "\u{0451}\u{0561}",
            ),
            ("結合文字の並べ替え", "a\u{0323}\u{0302}", "\u{1EAD}"),
            ("正準化済みの値", "alice", "alice"),
        ];
        for (name, raw, stored) in cases {
            let (mut table, handle) = sample_session()?;
            let mut source = Source::default();
            let fields = tlv(&[(2, raw.as_bytes())]);
            let added = upsert(&mut table, handle, &[], &fields, NOW, source.fill())
                .map_err(|code| format!("{name}: {code:?}"))?;
            let mut expected_added = Credential::new(added);
            expected_added.username = Some(secret(stored.as_bytes()));
            expected_added.created_at = Some(NOW);
            expected_added.updated_at = Some(NOW);
            let mut expected = sample_credentials();
            expected.push(expected_added);
            assert_eq!(
                held_entries(&mut table, handle)?,
                expected_entries(&expected)?,
                "{name}のユーザー名の正準化の確認に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_upsert_adds_entry_without_fields() -> TestResult {
        let all_empty = tlv(&[(1, b""), (2, b""), (3, b""), (4, b""), (5, b""), (6, b"")]);
        let cases: [(&str, &[u8]); 2] = [("入力なし", &[]), ("長さ 0 の値", all_empty.as_slice())];
        for (name, fields) in cases {
            let (mut table, handle) = unlocked(&vault_with(&[], 1)?)?;
            let source = &mut Source::default();
            let added = upsert(&mut table, handle, &[], fields, NOW, source.fill())
                .map_err(|code| format!("{name}: {code:?}"))?;
            let mut credential = Credential::new(added);
            credential.created_at = Some(NOW);
            credential.updated_at = Some(NOW);
            assert_eq!(
                held_entries(&mut table, handle)?,
                expected_entries(&[credential])?,
                "{name}: フィールドの無い追加の確認に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_upsert_does_not_validate_titles() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let mut source = Source::default();
        // (名前, 入力のタイトル, 保存されるタイトル)。長さ 0 の値は、タイトルを持たないエントリになる。
        let cases: [(&str, &str, Option<&str>); 4] = [
            ("既存と同じタイトル", "mail", Some("mail")),
            ("制御文字", "a\nb\u{0}c", Some("a\nb\u{0}c")),
            ("表示の向きを変える文字", "a\u{202e}b", Some("a\u{202e}b")),
            ("空のタイトル", "", None),
        ];
        for (name, title, stored) in cases {
            let fields = tlv(&[(1, title.as_bytes())]);
            let added = upsert(&mut table, handle, &[], &fields, NOW, source.fill())
                .map_err(|code| format!("{name}: {code:?}"))?;
            let entries = held_entries(&mut table, handle)?;
            let Some((entry_id, body)) = entries.last() else {
                return Err(format!("{name}: 追加したエントリがありません。"));
            };
            assert_eq!(*entry_id, added, "{name}: 識別子の確認に失敗。");
            let credential = Credential::decode(added, body).map_err(|error| format!("{error}"))?;
            assert_eq!(
                credential.title_str(),
                stored,
                "{name}: タイトルの確認に失敗。"
            );
        }
        assert_eq!(
            held_entries(&mut table, handle)?.len(),
            sample_credentials().len() + cases.len(),
            "件数の確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_upsert_avoids_existing_identifier() -> TestResult {
        let (mut table, handle) = sample_session()?;
        // 1 回目は既存の識別子を返し、以後は別の値を返す。
        let mut calls = 0u8;
        let added = upsert(&mut table, handle, &[], &[], NOW, |destination| {
            calls += 1;
            destination.fill(if calls == 1 { FULL[0] } else { calls });
            Ok(())
        })
        .map_err(|code| format!("{code:?}"))?;
        assert_eq!(added, [2; 16], "使用中の識別子を避けることの確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_upsert_keeps_absent_fields_and_replaces_present_ones() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let mut source = Source::default();
        let fields = tlv(&[(3, b"next"), (4, b"https://next.example")]);
        let updated = upsert(&mut table, handle, &FULL, &fields, NOW, source.fill());
        assert_eq!(updated, Ok(FULL), "対象の識別子の返却に失敗。");
        let mut expected = sample_credentials();
        expected[0].password = Some(secret(b"next"));
        expected[0].url = Some(secret("https://next.example".as_bytes()));
        expected[0].updated_at = Some(NOW);
        assert_eq!(
            held_entries(&mut table, handle)?,
            expected_entries(&expected)?,
            "更新の結果の確認に失敗。"
        );
        // 更新では識別子を読まない。
        assert_eq!(
            source.lengths,
            [24, 24, 24, 24],
            "乱数を読む順の確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_upsert_removes_field_with_empty_value() -> TestResult {
        type Remove = fn(&mut Credential);
        // (タグ, そのフィールドを消す処理)。
        let cases: [(u8, Remove); 6] = [
            (1, |credential| credential.title = None),
            (2, |credential| credential.username = None),
            (3, |credential| credential.password = None),
            (4, |credential| credential.url = None),
            (5, |credential| credential.totp = None),
            (6, |credential| credential.notes = None),
        ];
        for (tag, remove) in cases {
            let (mut table, handle) = sample_session()?;
            let result = upsert(
                &mut table,
                handle,
                &FULL,
                &tlv(&[(tag, b"")]),
                NOW,
                Source::default().fill(),
            );
            assert_eq!(result, Ok(FULL), "タグ {tag} の削除に失敗。");
            let mut expected = sample_credentials();
            remove(&mut expected[0]);
            expected[0].updated_at = Some(NOW);
            assert_eq!(
                held_entries(&mut table, handle)?,
                expected_entries(&expected)?,
                "タグ {tag} の削除の結果の確認に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_upsert_without_fields_updates_time_only() -> TestResult {
        let (mut table, handle) = sample_session()?;
        // 作成日時の無いエントリは、更新しても作成日時を持たない。
        let result = upsert(
            &mut table,
            handle,
            &TITLED,
            &[],
            NOW,
            Source::default().fill(),
        );
        assert_eq!(result, Ok(TITLED), "更新に失敗。");
        let mut expected = sample_credentials();
        expected[1].updated_at = Some(NOW);
        assert_eq!(
            held_entries(&mut table, handle)?,
            expected_entries(&expected)?,
            "更新日時だけの変更の確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_upsert_preserves_epoch_slots_and_unknown_records() -> TestResult {
        let vault = vault_with(&sample_credentials(), 5)?;
        let (mut table, handle) = unlocked(&vault)?;
        upsert(&mut table, handle, &[], &[], NOW, Source::default().fill())
            .map_err(|code| format!("{code:?}"))?;
        let held =
            load_vault(&held_bytes(&mut table, handle)?).map_err(|error| format!("{error}"))?;
        assert!(held.header == vault.header, "ヘッダーの保持に失敗。");
        assert_eq!(
            serialize_slots(&held)?,
            serialize_slots(&vault)?,
            "スロットの保持に失敗。"
        );
        assert_eq!(unknown_records(&held), 1, "未知のレコードの保持に失敗。");
        assert!(
            held.records
                .iter()
                .zip(&vault.records)
                .filter(|(_, old)| matches!(old, TlvRecord::Entry(_)))
                .all(|(new, old)| entry_ciphertext(new) != entry_ciphertext(old)),
            "暗号化のやり直しの確認に失敗。"
        );
        Ok(())
    }

    /// スロットの一覧だけを直列化する。
    fn serialize_slots(vault: &Vault) -> Result<Vec<u8>, String> {
        serialize(&Vault::new(vault.header, vault.slots.clone(), Vec::new()))
            .map_err(|error| format!("{error}"))
    }

    fn unknown_records(vault: &Vault) -> usize {
        vault
            .records
            .iter()
            .filter(|record| {
                matches!(record, TlvRecord::Unknown { tag: 0x7F, raw_bytes } if raw_bytes == &[1, 2, 3])
            })
            .count()
    }

    fn entry_ciphertext(record: &TlvRecord) -> Option<&[u8]> {
        match record {
            TlvRecord::Entry(payload) => Some(payload.ciphertext.as_slice()),
            TlvRecord::Unknown { .. } => None,
        }
    }

    #[test]
    fn test_upsert_rejects_invalid_fields_without_changes() -> TestResult {
        let timestamp = 1u64.to_be_bytes();
        let cases: [(&str, Vec<u8>); 14] = [
            ("予約のタグ", tlv(&[(0, b"x")])),
            ("作成日時", tlv(&[(7, &timestamp)])),
            ("更新日時", tlv(&[(8, &timestamp)])),
            ("未知のタグ", tlv(&[(9, b"x")])),
            ("最大のタグ", tlv(&[(255, b"")])),
            ("降順のタグ", tlv(&[(4, b"x"), (1, b"y")])),
            ("重複したタグ", tlv(&[(1, b"x"), (1, b"y")])),
            ("途中で終わる入力", vec![1, 2, b'x']),
            ("最短でない長さ", vec![1, 0x81, 0x00, b'x']),
            ("UTF-8 でないタイトル", tlv(&[(1, b"\xFF")])),
            ("UTF-8 でないメモ", tlv(&[(6, b"\xFF")])),
            ("正準化で拒否されるユーザー名", tlv(&[(2, b"a b")])),
            (
                "幅の写像の後に拒否されるユーザー名",
                tlv(&[(2, "a\u{3000}b".as_bytes())]),
            ),
            ("正準化で拒否されるパスワード", tlv(&[(3, b"a\tb")])),
        ];
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        for (name, fields) in cases {
            for target in [&FULL[..], &[]] {
                let mut source = Source::default();
                assert_eq!(
                    upsert(&mut table, handle, target, &fields, NOW, source.fill()),
                    Err(INVALID_PARAMETER),
                    "{name}の拒否に失敗。"
                );
                assert!(
                    source.lengths.is_empty(),
                    "{name}で乱数を読まないことの確認に失敗。"
                );
            }
        }
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "拒否の後の Vault の保持に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_upsert_rejects_invalid_target() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        let long = [0xA1u8; 17];
        let cases: [(&str, &[u8]); 5] = [
            ("1 バイトの識別子", &long[..1]),
            ("短い識別子", &long[..15]),
            ("長い識別子", &long),
            ("予約値", &[0; 16]),
            ("存在しない識別子", &[0xEE; 16]),
        ];
        for (name, entry_id) in cases {
            let mut source = Source::default();
            assert_eq!(
                upsert(&mut table, handle, entry_id, &[], NOW, source.fill()),
                Err(INVALID_PARAMETER),
                "{name}の拒否に失敗。"
            );
            assert!(
                source.lengths.is_empty(),
                "{name}で乱数を読まないことの確認に失敗。"
            );
        }
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "拒否の後の Vault の保持に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_upsert_reports_entropy_failure_without_changes() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        // 追加は識別子、マニフェスト、4 エントリの順に 6 回、更新は 4 回読む。
        for (target, reads) in [(&[][..], 6), (&FULL[..], 4)] {
            for successes in 0..reads {
                assert_eq!(
                    upsert(
                        &mut table,
                        handle,
                        target,
                        &[],
                        NOW,
                        failing_after(successes)
                    ),
                    Err(SYSTEM_ERROR),
                    "{} 回目の乱数の失敗の報告に失敗。",
                    successes + 1
                );
            }
        }
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "失敗の後の Vault の保持に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_upsert_enforces_record_limit() -> TestResult {
        // マニフェスト 1 件を除く 65,534 件が、1 エントリに使える上限である。
        // メモの符号化は、タグ 1 バイト、長さ 4 バイト、日時 2 件の 20 バイトを加える。
        const CAPACITY: usize = 193;
        const OVERHEAD: usize = 1 + 4 + 20;
        let largest = (u16::MAX as usize - 1) * CAPACITY - OVERHEAD;
        // 未知のレコードを持たない Vault を使う。
        let (mut table, handle) = unlocked(&vault_without_unknown()?)?;
        let before = held_bytes(&mut table, handle)?;
        for (name, len) in [
            ("レコード数の超過", largest + 1),
            ("1 エントリのチャンク数の超過", largest + 1 + CAPACITY),
        ] {
            assert_eq!(
                upsert(
                    &mut table,
                    handle,
                    &[],
                    &notes_input(len)?,
                    NOW,
                    Source::default().fill()
                ),
                Err(INVALID_PARAMETER),
                "{name}の拒否に失敗。"
            );
            assert_eq!(
                held_bytes(&mut table, handle)?,
                before,
                "{name}の拒否の後の Vault の保持に失敗。"
            );
        }
        upsert(
            &mut table,
            handle,
            &[],
            &notes_input(largest)?,
            NOW,
            Source::default().fill(),
        )
        .map_err(|code| format!("{code:?}"))?;
        let held =
            load_vault(&held_bytes(&mut table, handle)?).map_err(|error| format!("{error}"))?;
        assert_eq!(
            held.records.len(),
            u16::MAX as usize,
            "上限ちょうどのレコード数の受け付けに失敗。"
        );
        Ok(())
    }

    /// `len` バイトのメモだけを持つ、追加と更新の入力。
    fn notes_input(len: usize) -> Result<Vec<u8>, String> {
        let mut credential = Credential::new(FULL);
        credential.notes = Some(SecretVec::from_slice(&vec![b'a'; len]));
        encoded(&credential)
    }

    #[test]
    fn test_upsert_record_limit_counts_every_record() -> TestResult {
        // マニフェスト、他の 2 エントリ、未知のレコードの 4 件を除く 65,531 件が、更新するエントリに使える上限である。
        // 作成日時の無いエントリの更新は、タグ 1 バイト、長さ 4 バイト、更新日時の 10 バイトを加える。
        const CAPACITY: usize = 193;
        const OVERHEAD: usize = 1 + 4 + 10;
        let largest = (u16::MAX as usize - 4) * CAPACITY - OVERHEAD;
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        assert_eq!(
            upsert(
                &mut table,
                handle,
                &BARE,
                &notes_input(largest + 1)?,
                NOW,
                Source::default().fill()
            ),
            Err(INVALID_PARAMETER),
            "他のレコードを含む超過の拒否に失敗。"
        );
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "拒否の後の Vault の保持に失敗。"
        );
        upsert(
            &mut table,
            handle,
            &BARE,
            &notes_input(largest)?,
            NOW,
            Source::default().fill(),
        )
        .map_err(|code| format!("{code:?}"))?;
        let held =
            load_vault(&held_bytes(&mut table, handle)?).map_err(|error| format!("{error}"))?;
        assert_eq!(
            held.records.len(),
            u16::MAX as usize,
            "上限ちょうどのレコード数の受け付けに失敗。"
        );
        assert_eq!(unknown_records(&held), 1, "未知のレコードの保持に失敗。");
        Ok(())
    }

    /// エントリも未知のレコードも持たない Vault。
    fn vault_without_unknown() -> Result<Vault, String> {
        let bytes = create_vault(
            PASSWORD,
            CANONICAL_CODE,
            &Argon2Params::fast_test(),
            Source::default().fill(),
        )
        .map_err(|error| format!("{error}"))?;
        load_vault(&bytes).map_err(|error| format!("{error}"))
    }

    // ---- 削除 ----

    #[test]
    fn test_delete_removes_only_target() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let mut source = Source::default();
        assert_eq!(
            delete(&mut table, handle, &TITLED, source.fill()),
            Ok(()),
            "削除に失敗。"
        );
        let mut expected = sample_credentials();
        expected.remove(1);
        assert_eq!(
            held_entries(&mut table, handle)?,
            expected_entries(&expected)?,
            "削除の結果の確認に失敗。"
        );
        assert_eq!(source.lengths, [24, 24, 24], "乱数を読む順の確認に失敗。");
        assert_eq!(
            delete(&mut table, handle, &TITLED, source.fill()),
            Err(INVALID_PARAMETER),
            "削除したエントリの再度の削除の拒否に失敗。"
        );
        for entry_id in [FULL, BARE] {
            delete(&mut table, handle, &entry_id, source.fill())
                .map_err(|code| format!("{code:?}"))?;
        }
        assert_eq!(
            held_entries(&mut table, handle)?,
            Vec::new(),
            "全件の削除の確認に失敗。"
        );
        let held =
            load_vault(&held_bytes(&mut table, handle)?).map_err(|error| format!("{error}"))?;
        assert_eq!(unknown_records(&held), 1, "未知のレコードの保持に失敗。");
        assert_eq!(held.header.epoch_id, 5, "世代の保持に失敗。");
        Ok(())
    }

    #[test]
    fn test_delete_rejects_invalid_target_without_changes() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        let long = [0xA1u8; 17];
        let cases: [(&str, &[u8]); 5] = [
            ("空の識別子", &[]),
            ("短い識別子", &long[..15]),
            ("長い識別子", &long),
            ("予約値", &[0; 16]),
            ("存在しない識別子", &[0xEE; 16]),
        ];
        for (name, entry_id) in cases {
            let mut source = Source::default();
            assert_eq!(
                delete(&mut table, handle, entry_id, source.fill()),
                Err(INVALID_PARAMETER),
                "{name}の拒否に失敗。"
            );
            assert!(
                source.lengths.is_empty(),
                "{name}で乱数を読まないことの確認に失敗。"
            );
        }
        assert_eq!(
            delete(&mut table, handle, &FULL, failing_after(0)),
            Err(SYSTEM_ERROR),
            "乱数の失敗の報告に失敗。"
        );
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "失敗の後の Vault の保持に失敗。"
        );
        Ok(())
    }

    // ---- 保存 ----

    /// `expected` の世代で保存し、受け取ったバイト列を返す。
    fn seal_bytes(
        table: &mut SessionTable,
        handle: SessionHandle,
        expected: u64,
    ) -> Result<Vec<u8>, WasmStatusCode> {
        let mut source = Source::default();
        seal(table, handle, expected, source.fill(), |bytes| {
            Ok(bytes.to_vec())
        })
    }

    #[test]
    fn test_seal_advances_epoch_and_keeps_contents() -> TestResult {
        let vault = vault_with(&sample_credentials(), 5)?;
        let (mut table, handle) = unlocked(&vault)?;
        let bytes = seal_bytes(&mut table, handle, 5).map_err(|code| format!("{code:?}"))?;
        let sealed = load_vault(&bytes).map_err(|error| format!("{error}"))?;
        let expected_header = VaultHeader {
            epoch_id: 6,
            ..vault.header
        };
        assert!(sealed.header == expected_header, "ヘッダーの確認に失敗。");
        assert_eq!(
            serialize_slots(&sealed)?,
            serialize_slots(&Vault::new(sealed.header, vault.slots.clone(), Vec::new()))?,
            "スロットの保持に失敗。"
        );
        assert_eq!(unknown_records(&sealed), 1, "未知のレコードの保持に失敗。");
        assert_eq!(
            held_bytes(&mut table, handle)?,
            bytes,
            "セッションの Vault の置き換えに失敗。"
        );
        // 出力は、2 つの資格情報のどちらでも解錠でき、同じエントリを持つ。
        let (mut reopened, second) = unlocked(&sealed)?;
        assert_eq!(
            held_entries(&mut reopened, second)?,
            expected_entries(&sample_credentials())?,
            "保存したエントリの確認に失敗。"
        );
        let third = session::open(&mut reopened, &bytes).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            session::unlock_with_recovery_code(&mut reopened, third, CANONICAL_CODE),
            Ok(()),
            "リカバリーコードでの解錠に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_seal_includes_pending_changes_after_relock() -> TestResult {
        let (mut table, handle) = sample_session()?;
        delete(&mut table, handle, &BARE, Source::default().fill())
            .map_err(|code| format!("{code:?}"))?;
        // 施錠と解錠をまたいで、変更が残る。
        table.lock(handle).map_err(|code| format!("{code:?}"))?;
        session::unlock_with_password(&mut table, handle, PASSWORD)
            .map_err(|code| format!("{code:?}"))?;
        let bytes = seal_bytes(&mut table, handle, 5).map_err(|code| format!("{code:?}"))?;
        let (mut reopened, second) =
            unlocked(&load_vault(&bytes).map_err(|error| format!("{error}"))?)?;
        let mut expected = sample_credentials();
        expected.truncate(2);
        assert_eq!(
            held_entries(&mut reopened, second)?,
            expected_entries(&expected)?,
            "未保存の変更の反映に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_seal_requires_previous_epoch_after_success() -> TestResult {
        let (mut table, handle) = sample_session()?;
        seal_bytes(&mut table, handle, 5).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            seal_bytes(&mut table, handle, 5).map(drop),
            Err(ROLLBACK),
            "古い世代を前提とした保存の拒否に失敗。"
        );
        let bytes = seal_bytes(&mut table, handle, 6).map_err(|code| format!("{code:?}"))?;
        let sealed = load_vault(&bytes).map_err(|error| format!("{error}"))?;
        assert_eq!(
            sealed.header.epoch_id, 7,
            "続けての保存の世代の確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_seal_rejects_every_other_epoch() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        for expected in [0, 4, 6, u64::MAX] {
            let mut source = Source::default();
            let mut delivered = false;
            let result = seal(&mut table, handle, expected, source.fill(), |_| {
                delivered = true;
                Ok(())
            });
            assert_eq!(result, Err(ROLLBACK), "世代 {expected} の拒否に失敗。");
            assert!(
                source.lengths.is_empty() && !delivered,
                "世代 {expected} の拒否で、乱数を読まず出力しないことの確認に失敗。"
            );
        }
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "拒否の後の Vault の保持に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_seal_stops_at_maximum_epoch() -> TestResult {
        let (mut table, handle) = unlocked(&vault_with(&[], u64::MAX - 1)?)?;
        seal_bytes(&mut table, handle, u64::MAX - 1).map_err(|code| format!("{code:?}"))?;
        let before = held_bytes(&mut table, handle)?;
        assert_eq!(
            seal_bytes(&mut table, handle, u64::MAX).map(drop),
            Err(EXECUTION_FAILED),
            "上限の世代の拒否に失敗。"
        );
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "拒否の後の Vault の保持に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_seal_keeps_session_when_delivery_or_entropy_fails() -> TestResult {
        let (mut table, handle) = sample_session()?;
        let before = held_bytes(&mut table, handle)?;
        let mut source = Source::default();
        assert_eq!(
            seal(&mut table, handle, 5, source.fill(), |_| {
                Err::<(), _>(SYSTEM_ERROR)
            }),
            Err(SYSTEM_ERROR),
            "出力の失敗の伝播に失敗。"
        );
        // マニフェストと 3 エントリの順に 4 回読む。
        for successes in 0..4 {
            assert_eq!(
                seal(&mut table, handle, 5, failing_after(successes), |_| Ok(())),
                Err(SYSTEM_ERROR),
                "{} 回目の乱数の失敗の報告に失敗。",
                successes + 1
            );
        }
        assert_eq!(
            held_bytes(&mut table, handle)?,
            before,
            "失敗の後の Vault の保持に失敗。"
        );
        assert!(
            seal_bytes(&mut table, handle, 5).is_ok(),
            "失敗の後の同じ世代での保存に失敗。"
        );
        Ok(())
    }
}
