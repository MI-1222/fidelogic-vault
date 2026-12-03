//! # Vault のセッション
//!
//! C ABI のエクスポートが使う、Vault の作成、読み込み、解錠の処理である。
//! ポインタ、静的変数、ホストの乱数源を扱わず、表と乱数源を引数で受け取る。
//!
//! ## Session Table
//!
//! セッションはハンドル表 ([`SessionTable`]) の 1 行で、状態機械と、読み込んだ [`Vault`] を持つ。
//! 状態の遷移はハンドル表の規則に従い、表の操作の前後で観測できる状態は `Locked` と `Unlocked` だけである。
//!
//! ## Unlocking
//!
//! 解錠は次の順に行う。どの段階の失敗も [`WasmStatusCode::AuthenticationFailed`] にそろえ、
//! DEK を消去して `Locked` へ戻す (ハンドル表の `unlock`)。
//!
//! 1. 入力を正準化する。パスワードは UTF-8 として読み、PRECIS の `OpaqueString` で正準化する。
//!    リカバリーコードはコアの [`parse_recovery_code`] で読み取り、チェックサムを確かめる。
//!    形式の誤りは、鍵導出をせずに失敗にする。
//! 2. コアの [`VaultEngine::unlock_vault_with_credential`] で解錠する。対象のスロットが無い場合と無効な場合は、
//!    同じ種類のダミーの演算を行う。
//! 3. DEK で全エントリとマニフェストを認証する ([`open_entries`])。復号したエントリは保持せず、消去する。
//!
//! リカバリーコードは、正準化を伴わない [`SlotCredential::recovery`] に渡す。
//!
//! ## Reauthentication
//!
//! 再認証は、解錠状態のセッションに資格情報を求め直す。解錠と同じ規則で入力を正準化し、
//! 同じ種類のスロットを開き直して、得た DEK をセッションの DEK と、内容で分岐しない書き方で比べる。
//! 検証用の秘密は別に持たない。開き直しは、セッションの状態機械とは別の一時の状態機械で行い、
//! 比べた後に DEK ごと消去する。対象のスロットが無い場合と無効な場合は、解錠と同じダミーの演算を行う。
//! 失敗は原因によらず [`WasmStatusCode::AuthenticationFailed`] にそろえ、連続失敗の上限と施錠はハンドル表が扱う。
//!
//! ## Password Change
//!
//! マスターパスワードの変更は特権操作で、再認証が窓の中にあるときだけ実行する。
//! DEK を保ち、Slot 0 だけを、作成と同じ規則で作り直す ([`change_password`])。
//! マニフェストはスロットの構成に結び付くため、新しいスロットで Vault を組み立て直し (全エントリを同じ世代で暗号化し直す)、
//! 乱数、鍵導出、暗号化がすべて成功した後で、セッションの Vault に置く。
//! 失敗では、Vault も時刻の状態も変えない。
//!
//! ## PRF Slot
//!
//! Slot 1 (WebAuthn PRF) は、ホストが PRF の出力を渡して解錠する。出力は正準化せず、そのまま HKDF の入力にする。
//! 長さの不正 (32 バイト未満)、スロットの不在と破損は、コアがダミーの演算を行い、原因によらず
//! [`WasmStatusCode::AuthenticationFailed`] にそろえる。
//! ホストは、PRF の評価に使う salt を、施錠中に [`prf_salt`] で読む。salt は秘密ではない。
//!
//! Slot 1 の追加と削除は特権操作で、再認証が窓の中にあるときだけ実行する ([`add_prf_slot`]、[`remove_prf_slot`])。
//! 結果の構成はバックアップ不変条件を満たす場合に限る (Slot 1 だけの構成と、健全なスロットが無い構成を作らない)。
//! マスターパスワードの変更と同じく、マニフェストを作り直し、失敗では Vault も時刻の状態も変えない。
//! Slot 1 だけの既存ファイルは、PRF で解錠できるが、エントリの変更と保存は、コアの保存の検査が `InvalidParameter` で拒否する
//! (バックアップのスロットが無いため)。この値は、1 エントリのチャンク数の超過と区別できない。
//!
//! ## Key Derivation Limit
//!
//! 読み込みでは、Slot 0 の `m_cost` が [`MAX_WASM_SLOT0_M_COST_KIB`] を超える Vault を拒否する。
//! 解錠とダミーの演算は Slot 0 の値で鍵導出を行うため、メモリを確保する前に、平文の値だけで判断する。
//! `t_cost` と `p_cost` はコアの上限に任せる。コアが解析できない Slot 0 の値は、鍵導出に使われない。
//!
//! ## Creation
//!
//! 作成では、リカバリーコードの乱数、Vault の組み立て ([`create_vault`]) の順に乱数を読む。
//! リカバリーコードはモジュールの中で作り、ホストからは受け取らない。

use alloc::vec::Vec;

use fidelogic_core::constant_time::ct_eq_32;
use fidelogic_core::entry::open_entries;
use fidelogic_core::envelope::{
    DEK_LEN, SLOT_ID_ARGON2ID, SLOT_ID_PRF, SlotKind, SlotStatus, VaultEngine,
};
use fidelogic_core::error::{SystemError, TlvParseError, VaultError};
use fidelogic_core::kdf::Argon2Params;
use fidelogic_core::precis::PrecisProfile;
use fidelogic_core::recovery_code::{
    GROUPED_RECOVERY_CODE_LEN, RECOVERY_CODE_LEN, RECOVERY_SECRET_LEN, encode_recovery_code,
    group_recovery_code, parse_recovery_code,
};
use fidelogic_core::slots::{
    Argon2idSlotPayload, PrfSlotPayload, SLOT1_MIN_PRF_LEN, SLOT1_SALT_LEN, SlotCredential,
};
use fidelogic_core::tlv::{KekSlotEntry, Vault};
use fidelogic_core::vault_create::{create_vault, new_password_slot, new_prf_slot, replace_slot};
use fidelogic_core::vault_load::load_vault;
use fidelogic_core::zeroize::{SecretBytes, SecretVec, volatile_zeroize};
use fidelogic_core::{CipherSuiteId, VaultCipher};

use crate::WasmStatusCode;
use crate::entries::with_replaced_slots;
use crate::handle_table::{HandleTable, MAX_SESSIONS, SessionHandle};

/// Wasm で受け付ける Slot 0 の `m_cost` の上限 (KiB 単位、128 MiB)。
pub(crate) const MAX_WASM_SLOT0_M_COST_KIB: u32 = 131_072;

/// セッションの表。付随データは読み込んだ Vault である。
pub(crate) type SessionTable = HandleTable<Vault, MAX_SESSIONS>;

/// Vault のバイト列を読み込み、施錠状態のセッションを表に登録する。
///
/// # Errors
///
/// - 非対応のフォーマットバージョンは [`WasmStatusCode::UnsupportedVersion`]。
/// - その他の解析の失敗は [`WasmStatusCode::ExecutionFailed`]。
/// - Slot 0 の `m_cost` が [`MAX_WASM_SLOT0_M_COST_KIB`] を超える場合は [`WasmStatusCode::InvalidParameter`]。
/// - 表に空きが無い場合は [`WasmStatusCode::InvalidState`]。
pub(crate) fn open(
    table: &mut SessionTable,
    bytes: &[u8],
) -> Result<SessionHandle, WasmStatusCode> {
    let vault = load_vault(bytes).map_err(|error| match error {
        TlvParseError::UnsupportedVersion => WasmStatusCode::UnsupportedVersion,
        _ => WasmStatusCode::ExecutionFailed,
    })?;
    if exceeds_wasm_kdf_limit(&vault.slots) {
        return Err(WasmStatusCode::InvalidParameter);
    }
    let engine = VaultEngine::from_slot_entries(&vault.slots);
    table.open(engine, vault)
}

/// 施錠状態のセッションを、利用者が入力したパスワードで解錠する。手順はモジュール doc のとおりである。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Locked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - 正準化、解錠、エントリの認証のいずれかの失敗は [`WasmStatusCode::AuthenticationFailed`]。
pub(crate) fn unlock_with_password(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.unlock(handle, |engine, vault| {
        let password =
            canonicalize_password(input).map_err(|()| VaultError::AuthenticationFailed)?;
        engine
            .unlock_vault_with_credential(vault, SlotCredential::password(password.as_slice()))?;
        authenticate_entries(engine, vault)
    })
}

/// 施錠状態のセッションを、利用者が入力したリカバリーコードで解錠する。手順はモジュール doc のとおりである。
///
/// # Errors
///
/// [`unlock_with_password`] と同じ。
pub(crate) fn unlock_with_recovery_code(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.unlock(handle, |engine, vault| {
        let code = read_recovery_code(input)?;
        engine.unlock_vault_with_credential(vault, SlotCredential::recovery(code.as_slice()))?;
        authenticate_entries(engine, vault)
    })
}

/// 解錠状態のセッションを、利用者が入力したパスワードで再認証する。手順はモジュール doc のとおりである。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。鍵導出はしない。
/// - 正準化、スロットの開き直し、DEK の比較のいずれかの失敗は [`WasmStatusCode::AuthenticationFailed`]。
///   連続失敗数が上限に達したセッションは、施錠する。
pub(crate) fn reauth_with_password(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.reauth(handle, |engine, vault| {
        let password =
            canonicalize_password(input).map_err(|()| VaultError::AuthenticationFailed)?;
        verify_credential(engine, vault, SlotCredential::password(password.as_slice()))
    })
}

/// 解錠状態のセッションを、利用者が入力したリカバリーコードで再認証する。手順はモジュール doc のとおりである。
///
/// # Errors
///
/// [`reauth_with_password`] と同じ。
pub(crate) fn reauth_with_recovery_code(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.reauth(handle, |engine, vault| {
        let code = read_recovery_code(input)?;
        verify_credential(engine, vault, SlotCredential::recovery(code.as_slice()))
    })
}

/// 解錠状態のセッションの Slot 0 (マスターパスワード) を、新しいパスワードで作り直す。
///
/// 特権操作で、再認証が窓の中にあるときだけ実行する。DEK は変えず、Slot 0 だけを、作成と同じ規則で
/// 作り直して、セッションの Vault の同じ位置に置く。他のスロットとヘッダーは変えない。
/// マニフェストはスロットの構成に結び付くため、全エントリを同じ世代で暗号化し直す (`entries::with_replaced_slots`)。
/// ファイルへの書き出しは、次の保存 (`vault_seal`) が行う。
///
/// # Args
///
/// - `input`: 正準化前の新しいパスワード。
/// - `params`: 新しい Slot 0 の鍵導出パラメータ。
/// - `fill_random`: Slot 0 のソルト、ノンスの順に読み、続けて、エントリを暗号化し直すための乱数を読む。
///
/// # Errors
///
/// - ハンドルが無効な場合、`Unlocked` でない場合、再認証が無いか窓の外の場合は [`WasmStatusCode::InvalidState`]。
///   パスワードの正準化も、乱数と鍵導出も行わず、セッションは変わらない。
/// - 新しいパスワードが UTF-8 でない場合と、正準化で拒否された場合は [`WasmStatusCode::InvalidParameter`]。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]、鍵導出と暗号化の失敗は [`WasmStatusCode::ExecutionFailed`]。
///
/// どのエラーでも、セッションの Vault は変えず、時刻の状態も進めない。
pub(crate) fn change_password<R>(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
    params: &Argon2Params,
    mut fill_random: R,
) -> Result<(), WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    table.privileged(handle, |engine, vault| {
        let password =
            canonicalize_password(input).map_err(|()| WasmStatusCode::InvalidParameter)?;
        let dek = engine.dek().map_err(|_| WasmStatusCode::InvalidState)?;
        let slot = new_password_slot(
            dek,
            &vault.header,
            password.as_slice(),
            params,
            &mut fill_random,
        )
        .map_err(|error| match error {
            VaultError::System(_) => WasmStatusCode::SystemError,
            _ => WasmStatusCode::ExecutionFailed,
        })?;
        let mut slots = vault.slots.clone();
        replace_slot(&mut slots, slot);
        // マニフェストがスロットの構成に結び付くため、エントリも同じ世代で暗号化し直す。
        let suite = CipherSuiteId::from_u8(vault.header.suite_id)
            .map_err(|_| WasmStatusCode::ExecutionFailed)?;
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        let rebuilt = with_replaced_slots(&cipher, vault, slots, fill_random)?;
        // Slot 0 が無かった Vault でも、以後の解錠で使えるように、健全性を有効にする。
        // 失敗しうる処理は、すべてここより前に終える。失敗時に、Vault もスロットの健全性も変えないため。
        engine
            .set_slot_status(SlotKind::Argon2id, SlotStatus::Valid)
            .map_err(|_| WasmStatusCode::InvalidState)?;
        *vault = rebuilt;
        Ok(())
    })
}

/// 施錠状態のセッションを、WebAuthn PRF の出力で解錠する。手順はモジュール doc のとおりである。
///
/// `input` は PRF の出力そのもので、正準化しない。
///
/// # Errors
///
/// [`unlock_with_password`] と同じ。長さの不正も [`WasmStatusCode::AuthenticationFailed`] にそろえる。
pub(crate) fn unlock_with_prf(
    table: &mut SessionTable,
    handle: SessionHandle,
    input: &[u8],
) -> Result<(), WasmStatusCode> {
    table.unlock(handle, |engine, vault| {
        engine.unlock_vault_with_credential(vault, SlotCredential::prf(input))?;
        authenticate_entries(engine, vault)
    })
}

/// 施錠状態のセッションの Slot 1 から、PRF の評価に使う salt を読む。
///
/// salt は Vault のファイルに平文で入っており、秘密ではない。
///
/// # Errors
///
/// - `handle` が無効な場合と、`Locked` でない場合は [`WasmStatusCode::InvalidState`]。
/// - Slot 1 が無いか、重複するか、形式が不正な場合も [`WasmStatusCode::InvalidState`]。
pub(crate) fn prf_salt(
    table: &SessionTable,
    handle: SessionHandle,
) -> Result<[u8; SLOT1_SALT_LEN], WasmStatusCode> {
    table
        .with_locked(handle, |engine, vault| {
            if !engine.slots().is_kind_valid(SlotKind::Prf) {
                return None;
            }
            vault
                .slots
                .iter()
                .find(|slot| slot.slot_id() == SLOT_ID_PRF)
                .and_then(|slot| PrfSlotPayload::from_slot_entry(slot).ok())
                .map(|payload| payload.salt)
        })?
        .ok_or(WasmStatusCode::InvalidState)
}

/// 解錠状態のセッションに、Slot 1 (WebAuthn PRF) を追加する。既にあれば置き換える。
///
/// 特権操作で、再認証が窓の中にあるときだけ実行する。DEK は変えず、Slot 1 だけを作って、
/// セッションの Vault の同じ位置 (無ければ末尾) に置く。他のスロットとヘッダーは変えない。
/// マニフェストはスロットの構成に結び付くため、全エントリを同じ世代で暗号化し直す (`entries::with_replaced_slots`)。
/// ファイルへの書き出しは、次の保存 (`vault_seal`) が行う。
///
/// # Args
///
/// - `prf_secret`: PRF の出力。32 バイト以上。
/// - `salt`: PRF の評価に使った salt。32 バイト。
/// - `fill_random`: Slot 1 のノンスを読み、続けて、エントリを暗号化し直すための乱数を読む。
///
/// # Errors
///
/// - ハンドルが無効な場合、`Unlocked` でない場合、再認証が無いか窓の外の場合は [`WasmStatusCode::InvalidState`]。
///   入力の検査も、乱数と暗号化もしない。
/// - 追加の結果が、バックアップ不変条件を満たさない場合 (Slot 0 と Slot 2 のどちらも健全でない) は
///   [`WasmStatusCode::InvalidState`]。乱数と暗号化は使わない。
/// - `prf_secret` が 32 バイト未満の場合と、`salt` が 32 バイトでない場合は [`WasmStatusCode::InvalidParameter`]。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]、暗号化の失敗は [`WasmStatusCode::ExecutionFailed`]。
///
/// どのエラーでも、セッションの Vault は変えず、時刻の状態も進めない。
pub(crate) fn add_prf_slot<R>(
    table: &mut SessionTable,
    handle: SessionHandle,
    prf_secret: &[u8],
    salt: &[u8],
    mut fill_random: R,
) -> Result<(), WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    table.privileged(handle, |engine, vault| {
        let salt: &[u8; SLOT1_SALT_LEN] = salt
            .try_into()
            .map_err(|_| WasmStatusCode::InvalidParameter)?;
        if prf_secret.len() < SLOT1_MIN_PRF_LEN {
            return Err(WasmStatusCode::InvalidParameter);
        }
        let mut after = *engine.slots();
        after.set_status(SlotKind::Prf, SlotStatus::Valid);
        if !after.satisfies_backup_invariant() {
            return Err(WasmStatusCode::InvalidState);
        }
        let dek = engine.dek().map_err(|_| WasmStatusCode::InvalidState)?;
        let slot = new_prf_slot(dek, &vault.header, prf_secret, salt, &mut fill_random).map_err(
            |error| match error {
                VaultError::System(_) => WasmStatusCode::SystemError,
                _ => WasmStatusCode::ExecutionFailed,
            },
        )?;
        let mut slots = vault.slots.clone();
        replace_slot(&mut slots, slot);
        let suite = CipherSuiteId::from_u8(vault.header.suite_id)
            .map_err(|_| WasmStatusCode::ExecutionFailed)?;
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        let rebuilt = with_replaced_slots(&cipher, vault, slots, fill_random)?;
        // 失敗しうる処理は、すべてここより前に終える。失敗時に、Vault もスロットの健全性も変えないため。
        engine
            .set_slot_status(SlotKind::Prf, SlotStatus::Valid)
            .map_err(|_| WasmStatusCode::InvalidState)?;
        *vault = rebuilt;
        Ok(())
    })
}

/// 解錠状態のセッションから、Slot 1 (WebAuthn PRF) を取り除く。
///
/// 特権操作で、再認証が窓の中にあるときだけ実行する。Slot 1 以外のスロットとヘッダーは変えず、
/// マニフェストを作り直す。Slot 1 が無い場合は、何も変えずに成功する (再認証の窓は、他の特権操作と同じく扱う)。
/// ファイルへの書き出しは、次の保存 (`vault_seal`) が行う。
///
/// # Args
///
/// - `fill_random`: エントリを暗号化し直すための乱数を読む。
///
/// # Errors
///
/// - ハンドルが無効な場合、`Unlocked` でない場合、再認証が無いか窓の外の場合は [`WasmStatusCode::InvalidState`]。
/// - 取り除いた後に、健全なスロットが 1 つも残らない場合は [`WasmStatusCode::InvalidState`]。
///   乱数と暗号化は使わない。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]、暗号化の失敗は [`WasmStatusCode::ExecutionFailed`]。
///
/// どのエラーでも、セッションの Vault は変えず、時刻の状態も進めない。
pub(crate) fn remove_prf_slot<R>(
    table: &mut SessionTable,
    handle: SessionHandle,
    fill_random: R,
) -> Result<(), WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    table.privileged(handle, |engine, vault| {
        if !vault.slots.iter().any(|slot| slot.slot_id() == SLOT_ID_PRF) {
            return Ok(());
        }
        let mut after = *engine.slots();
        after.set_status(SlotKind::Prf, SlotStatus::Unset);
        if !after.any_valid() {
            return Err(WasmStatusCode::InvalidState);
        }
        let dek = engine.dek().map_err(|_| WasmStatusCode::InvalidState)?;
        let mut slots = vault.slots.clone();
        slots.retain(|slot| slot.slot_id() != SLOT_ID_PRF);
        let suite = CipherSuiteId::from_u8(vault.header.suite_id)
            .map_err(|_| WasmStatusCode::ExecutionFailed)?;
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        let rebuilt = with_replaced_slots(&cipher, vault, slots, fill_random)?;
        engine
            .set_slot_status(SlotKind::Prf, SlotStatus::Unset)
            .map_err(|_| WasmStatusCode::InvalidState)?;
        *vault = rebuilt;
        Ok(())
    })
}

/// 利用者が入力したリカバリーコードを、正準形に読み取る。
///
/// 読み取りに失敗した場合は、途中まで書いた正準形を消去して [`VaultError::AuthenticationFailed`] を返す。
/// コアの [`parse_recovery_code`] も失敗時に消去するが、呼び出し元が複数になると最適化が同関数を
/// 取り込まなくなるため、各エクスポートの本体に消去が残るよう、ここでも消去する。
/// 呼び出し元ごとに展開する。
#[inline(always)]
fn read_recovery_code(input: &[u8]) -> Result<SecretBytes<RECOVERY_CODE_LEN>, VaultError> {
    let mut code = SecretBytes::<RECOVERY_CODE_LEN>::zero();
    if parse_recovery_code(input, code.as_mut_bytes()).is_err() {
        volatile_zeroize(code.as_mut_bytes());
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(code)
}

/// 一時の状態機械で `credential` のスロットを開き、得た DEK がセッションの DEK と一致することを確かめる。
///
/// 一時の状態機械は、戻る前に DEK ごと消去する。
/// 呼び出し元ごとに展開する。[`deks_match`] の呼び出し元が 1 つになると、最適化がその関数を取り込み、
/// 比較と、その後の分岐が同じ関数に入る。
#[inline(always)]
fn verify_credential(
    engine: &VaultEngine,
    vault: &Vault,
    credential: SlotCredential<'_>,
) -> Result<(), VaultError> {
    let mut probe = VaultEngine::from_slot_entries(&vault.slots);
    probe.unlock_vault_with_credential(vault, credential)?;
    if deks_match(engine.dek()?, probe.dek()?) {
        Ok(())
    } else {
        Err(VaultError::AuthenticationFailed)
    }
}

/// 2 つの DEK が一致するかを、内容で分岐しない書き方で判定する。
///
/// 比較は分岐を持たない。結果の `bool` への変換と、その結果による分岐は、呼び出し元で行う。
/// 比較とその後の分岐が同じ関数に入ると、逆アセンブル検査が比較の関数に分岐を見つけるため、
/// インライン化せず、独立した関数として残す。
#[inline(never)]
fn deks_match(a: &SecretBytes<DEK_LEN>, b: &SecretBytes<DEK_LEN>) -> bool {
    ct_eq_32(a.as_bytes(), b.as_bytes()).into()
}

/// 利用者が入力したパスワードで、新しい Vault を作る。
///
/// # Args
///
/// - `input`: 正準化前のパスワード。
/// - `params`: Slot 0 の鍵導出パラメータ。
/// - `grouped_code`: 5 文字ずつ `-` で区切ったリカバリーコードの出力先。成功した場合に限り書く。
///   コードは秘密である。値で返すと移動元の複製がスタックに残るため、呼び出し元の領域に直接書く。
/// - `fill_random`: リカバリーコードの乱数 (16 バイト) を読み、続けて [`create_vault`] の順に読む。
///
/// # Errors
///
/// - パスワードが UTF-8 でない場合と、正準化で拒否された場合は [`WasmStatusCode::InvalidParameter`]。
///   乱数は読まない。
/// - 乱数源の失敗は [`WasmStatusCode::SystemError`]。
/// - 鍵導出、暗号化、直列化の失敗は [`WasmStatusCode::ExecutionFailed`]。
pub(crate) fn create<R>(
    input: &[u8],
    params: &Argon2Params,
    grouped_code: &mut SecretBytes<GROUPED_RECOVERY_CODE_LEN>,
    mut fill_random: R,
) -> Result<Vec<u8>, WasmStatusCode>
where
    R: FnMut(&mut [u8]) -> Result<(), SystemError>,
{
    let password = canonicalize_password(input).map_err(|()| WasmStatusCode::InvalidParameter)?;
    let mut code = SecretBytes::<RECOVERY_CODE_LEN>::zero();
    {
        let mut secret = SecretBytes::<RECOVERY_SECRET_LEN>::zero();
        fill_random(secret.as_mut_slice())?;
        encode_recovery_code(secret.as_bytes(), code.as_mut_bytes());
    }
    let bytes = create_vault(password.as_slice(), code.as_bytes(), params, fill_random).map_err(
        |error| match error {
            VaultError::System(_) => WasmStatusCode::SystemError,
            _ => WasmStatusCode::ExecutionFailed,
        },
    )?;
    group_recovery_code(code.as_bytes(), grouped_code.as_mut_bytes());
    Ok(bytes)
}

/// 入力を UTF-8 として読み、PRECIS の `OpaqueString` で正準化する。
///
/// 入力を借用するだけで、正準化の前の複写は作らない。CLI のパスワードの正準化と同じ規則である。
fn canonicalize_password(input: &[u8]) -> Result<SecretVec, ()> {
    let text = core::str::from_utf8(input).map_err(|_| ())?;
    PrecisProfile::OpaqueString
        .enforce_str_secret(text)
        .map_err(|_| ())
}

/// Slot 0 のいずれかが、Wasm の上限を超える `m_cost` を持つかを返す。
///
/// 同じ識別子のスロットが複数ある場合も、すべてを調べる。コアが解析できないスロットは、鍵導出に使われないため数えない。
fn exceeds_wasm_kdf_limit(slots: &[KekSlotEntry]) -> bool {
    slots
        .iter()
        .filter(|slot| slot.slot_id() == SLOT_ID_ARGON2ID)
        .filter_map(|slot| Argon2idSlotPayload::from_slot_entry(slot).ok())
        .any(|payload| payload.params.m_cost() > MAX_WASM_SLOT0_M_COST_KIB)
}

/// 解錠した DEK で、全エントリとマニフェストを認証する。復号したエントリは破棄時に消去する。
fn authenticate_entries(engine: &VaultEngine, vault: &Vault) -> Result<(), VaultError> {
    let suite = CipherSuiteId::from_u8(vault.header.suite_id)?;
    let cipher = VaultCipher::new(suite, engine.dek()?.as_bytes());
    open_entries(&cipher, vault).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use fidelogic_core::entry::{EntrySource, seal_vault};
    use fidelogic_core::envelope::VaultState;
    use fidelogic_core::slots::MAX_SLOT0_M_COST;
    use fidelogic_core::tlv::{TlvRecord, deserialize, serialize};

    const PASSWORD: &[u8] = b"correct horse battery staple";
    /// 乱数が全ビット 0 のリカバリーコード。
    const RECOVERY_CODE: &[u8] = b"FL000-00000-00000-00000-00000-00014";
    /// 形式は正しいが、Vault のものではないリカバリーコード (乱数が全ビット 1)。
    const OTHER_RECOVERY_CODE: &[u8] = b"FLZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZW10";

    const AUTH_FAILED: WasmStatusCode = WasmStatusCode::AuthenticationFailed;
    const INVALID_STATE: WasmStatusCode = WasmStatusCode::InvalidState;

    type TestResult = Result<(), String>;

    /// 呼び出しの順に、全バイトが 1, 2, 3, ... となる値で埋める乱数源。要求された長さを記録する。
    fn counting_source(
        lengths: &mut Vec<usize>,
    ) -> impl FnMut(&mut [u8]) -> Result<(), SystemError> {
        move |destination| {
            lengths.push(destination.len());
            let value =
                u8::try_from(lengths.len()).map_err(|_| SystemError::EntropySourceFailed)?;
            destination.fill(value);
            Ok(())
        }
    }

    /// 高速な鍵導出パラメータで、[`PASSWORD`] と [`RECOVERY_CODE`] の Vault を作る。
    fn sample_vault() -> Result<Vault, String> {
        let mut code = [0u8; RECOVERY_CODE_LEN];
        parse_recovery_code(RECOVERY_CODE, &mut code).map_err(|error| format!("{error}"))?;
        let bytes = create_vault(
            PASSWORD,
            &code,
            &Argon2Params::fast_test(),
            counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))?;
        load_vault(&bytes).map_err(|error| format!("{error}"))
    }

    fn sample_bytes() -> Result<Vec<u8>, String> {
        serialize(&sample_vault()?).map_err(|error| format!("{error}"))
    }

    /// Slot 0 の `m_cost` だけを `m_cost` に書き換えたバイト列。鍵導出は行わない。
    fn bytes_with_slot0_m_cost(m_cost: u32) -> Result<Vec<u8>, String> {
        let mut vault = sample_vault()?;
        for slot in &mut vault.slots {
            if slot.slot_id() == SLOT_ID_ARGON2ID {
                let mut payload = slot.wrapped_dek().to_vec();
                let Some(field) = payload.get_mut(..4) else {
                    return Err(String::from("Slot 0 の内容が短すぎます。"));
                };
                field.copy_from_slice(&m_cost.to_be_bytes());
                *slot = KekSlotEntry::new(slot.slot_id(), slot.kdf_kind(), payload)
                    .map_err(|error| format!("{error}"))?;
            }
        }
        serialize(&vault).map_err(|error| format!("{error}"))
    }

    /// [`sample_vault`] に、2 チャンクになるエントリ 1 件を封入した Vault。
    fn vault_with_entry() -> Result<Vault, String> {
        vault_with_entry_and_records(&[])
    }

    /// [`vault_with_entry`] に、未知のレコード `records` を加えた Vault。
    fn vault_with_entry_and_records(records: &[TlvRecord]) -> Result<Vault, String> {
        let vault = sample_vault()?;
        let mut engine = VaultEngine::from_slot_entries(&vault.slots);
        engine
            .unlock_vault_with_credential(&vault, SlotCredential::password(PASSWORD))
            .map_err(|error| format!("{error}"))?;
        let suite =
            CipherSuiteId::from_u8(vault.header.suite_id).map_err(|error| format!("{error}"))?;
        let dek = engine.dek().map_err(|error| format!("{error}"))?;
        let cipher = VaultCipher::new(suite, dek.as_bytes());
        let data = [0xA5u8; 300];
        let entry = EntrySource {
            entry_id: [7; 16],
            data: &data,
        };
        seal_vault(
            &cipher,
            vault.header,
            vault.slots.clone(),
            records,
            &[entry],
            counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))
    }

    /// 遷移表の初期状態。
    #[derive(Debug, Clone, Copy)]
    enum Start {
        Locked,
        Unlocked,
        Destroyed,
    }

    /// 遷移表のイベント。
    #[derive(Debug, Clone, Copy)]
    enum Event {
        Password(&'static [u8]),
        RecoveryCode(&'static [u8]),
        Lock,
        Destroy,
    }

    /// 遷移の後の観測。`None` はハンドルが無効であることを表す。
    type Observed = Option<VaultState>;

    /// 初期状態のセッションを作り、表とハンドルを返す。
    fn start(at: Start) -> Result<(SessionTable, SessionHandle), String> {
        let mut table = SessionTable::new();
        let handle = open(&mut table, &sample_bytes()?).map_err(|code| format!("{code:?}"))?;
        match at {
            Start::Locked => {}
            Start::Unlocked => unlock_with_password(&mut table, handle, PASSWORD)
                .map_err(|code| format!("{code:?}"))?,
            Start::Destroyed => table.destroy(handle).map_err(|code| format!("{code:?}"))?,
        }
        Ok((table, handle))
    }

    fn apply(
        table: &mut SessionTable,
        handle: SessionHandle,
        event: Event,
    ) -> Result<(), WasmStatusCode> {
        match event {
            Event::Password(input) => unlock_with_password(table, handle, input),
            Event::RecoveryCode(input) => unlock_with_recovery_code(table, handle, input),
            Event::Lock => table.lock(handle),
            Event::Destroy => table.destroy(handle),
        }
    }

    /// 遷移表を検査する。各行は (初期状態, イベント, 期待する結果, 期待する観測)。
    fn check_cells(cells: &[(Start, Event, Result<(), WasmStatusCode>, Observed)]) -> TestResult {
        for &(at, event, expected, observed) in cells {
            let (mut table, handle) = start(at)?;
            let result = apply(&mut table, handle, event);
            assert_eq!(
                result, expected,
                "{at:?} での {event:?} の結果の確認に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                observed,
                "{at:?} での {event:?} の後の状態の確認に失敗。"
            );
        }
        Ok(())
    }

    const LOCKED: Observed = Some(VaultState::Locked);
    const UNLOCKED: Observed = Some(VaultState::Unlocked);

    #[test]
    fn test_transitions_from_locked() -> TestResult {
        check_cells(&[
            (Start::Locked, Event::Password(PASSWORD), Ok(()), UNLOCKED),
            (
                Start::Locked,
                Event::RecoveryCode(RECOVERY_CODE),
                Ok(()),
                UNLOCKED,
            ),
            // 区切り、大文字と小文字、誤読しやすい文字の読み替えを経ても解錠できる。
            (
                Start::Locked,
                Event::RecoveryCode(b"fl000 ooooo 00000 00000 00000 000i4".as_slice()),
                Ok(()),
                UNLOCKED,
            ),
            (Start::Locked, Event::Lock, Err(INVALID_STATE), LOCKED),
            (Start::Locked, Event::Destroy, Ok(()), None),
        ])
    }

    #[test]
    fn test_authentication_failures_return_to_locked() -> TestResult {
        let cells: [(&str, Event); 9] = [
            ("誤ったパスワード", Event::Password(b"wrong password")),
            ("空のパスワード", Event::Password(b"")),
            ("UTF-8 でないパスワード", Event::Password(b"\xff\xfe")),
            (
                "正準化で拒否されるパスワード",
                Event::Password(b"tab\tpassword"),
            ),
            (
                "別のリカバリーコード",
                Event::RecoveryCode(OTHER_RECOVERY_CODE),
            ),
            (
                "チェックサムの誤り",
                Event::RecoveryCode(b"FL000-00000-00000-00000-00000-00015"),
            ),
            ("文字数の誤り", Event::RecoveryCode(b"FL000-00000")),
            (
                "使えない文字",
                Event::RecoveryCode(b"FL000-00000-00000-00000-00000-0001U"),
            ),
            ("空のリカバリーコード", Event::RecoveryCode(b"")),
        ];
        for (name, event) in cells {
            let (mut table, handle) = start(Start::Locked)?;
            assert_eq!(
                apply(&mut table, handle, event),
                Err(AUTH_FAILED),
                "{name}の拒否に失敗。"
            );
            assert_eq!(table.state(handle).ok(), LOCKED, "{name}の後の施錠に失敗。");
            // 失敗の後も、正しい資格情報で解錠できる。
            assert_eq!(
                unlock_with_password(&mut table, handle, PASSWORD),
                Ok(()),
                "{name}の後の解錠に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_transitions_from_unlocked() -> TestResult {
        check_cells(&[
            (
                Start::Unlocked,
                Event::Password(PASSWORD),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (
                Start::Unlocked,
                Event::Password(b"wrong password"),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (
                Start::Unlocked,
                Event::RecoveryCode(RECOVERY_CODE),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (
                Start::Unlocked,
                Event::RecoveryCode(b""),
                Err(INVALID_STATE),
                UNLOCKED,
            ),
            (Start::Unlocked, Event::Lock, Ok(()), LOCKED),
            (Start::Unlocked, Event::Destroy, Ok(()), None),
        ])
    }

    #[test]
    fn test_transitions_from_destroyed() -> TestResult {
        check_cells(&[
            (
                Start::Destroyed,
                Event::Password(PASSWORD),
                Err(INVALID_STATE),
                None,
            ),
            (
                Start::Destroyed,
                Event::RecoveryCode(RECOVERY_CODE),
                Err(INVALID_STATE),
                None,
            ),
            (Start::Destroyed, Event::Lock, Err(INVALID_STATE), None),
            (Start::Destroyed, Event::Destroy, Err(INVALID_STATE), None),
        ])
    }

    #[test]
    fn test_unlock_authenticates_entries() -> TestResult {
        // マニフェストは末尾のレコードで、最後のバイトはその認証タグに含まれる。
        let mut bytes = sample_bytes()?;
        let Some(last) = bytes.last_mut() else {
            return Err(String::from("Vault が空です。"));
        };
        *last ^= 0x01;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, PASSWORD),
            Err(AUTH_FAILED),
            "改ざんしたマニフェストの拒否に失敗。"
        );
        assert_eq!(
            table.state(handle).ok(),
            LOCKED,
            "改ざんの検出後の施錠に失敗。"
        );
        assert_eq!(
            unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE),
            Err(AUTH_FAILED),
            "改ざんしたマニフェストのリカバリーコードでの拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_unlock_authenticates_every_entry_record() -> TestResult {
        let vault = vault_with_entry()?;
        let sealed = serialize(&vault).map_err(|error| format!("{error}"))?;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &sealed).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, PASSWORD),
            Ok(()),
            "エントリを持つ Vault の解錠に失敗。"
        );
        assert_eq!(table.destroy(handle), Ok(()), "破棄に失敗。");

        // 先頭はマニフェスト、残りはエントリのチャンクである。どのレコードの改ざんも拒否する。
        assert_eq!(vault.records.len(), 3, "レコードの構成の確認に失敗。");
        for index in 0..vault.records.len() {
            let mut tampered = vault.clone();
            let Some(TlvRecord::Entry(payload)) = tampered.records.get_mut(index) else {
                return Err(format!("{index} 番目のレコードがエントリではありません。"));
            };
            let Some(byte) = payload.ciphertext.first_mut() else {
                return Err(String::from("暗号文が空です。"));
            };
            *byte ^= 0x01;
            let bytes = serialize(&tampered).map_err(|error| format!("{error}"))?;
            let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
            assert_eq!(
                unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE),
                Err(AUTH_FAILED),
                "{index} 番目のレコードの改ざんの拒否に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                LOCKED,
                "{index} 番目のレコードの改ざんの検出後の施錠に失敗。"
            );
            assert_eq!(table.destroy(handle), Ok(()), "破棄に失敗。");
        }
        Ok(())
    }

    #[test]
    fn test_open_rejects_unreadable_input() -> TestResult {
        let mut unsupported = sample_bytes()?;
        // ヘッダーの 5 バイト目がフォーマットバージョンである。
        let Some(version) = unsupported.get_mut(4) else {
            return Err(String::from("Vault が短すぎます。"));
        };
        *version = 2;
        let mut trailing = sample_bytes()?;
        trailing.push(0);
        let cases: [(&str, Vec<u8>, WasmStatusCode); 4] = [
            (
                "非対応の版",
                unsupported,
                WasmStatusCode::UnsupportedVersion,
            ),
            ("空の入力", Vec::new(), WasmStatusCode::ExecutionFailed),
            (
                "マジックの誤り",
                b"XXXX".repeat(8),
                WasmStatusCode::ExecutionFailed,
            ),
            (
                "末尾の余分なバイト",
                trailing,
                WasmStatusCode::ExecutionFailed,
            ),
        ];
        for (name, bytes, expected) in cases {
            let mut table = SessionTable::new();
            assert_eq!(
                open(&mut table, &bytes).err(),
                Some(expected),
                "{name}の拒否に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_open_enforces_slot0_memory_limit() -> TestResult {
        let accepted = bytes_with_slot0_m_cost(MAX_WASM_SLOT0_M_COST_KIB)?;
        let rejected = bytes_with_slot0_m_cost(MAX_WASM_SLOT0_M_COST_KIB + 1)?;
        let mut table = SessionTable::new();
        assert!(
            open(&mut table, &accepted).is_ok(),
            "上限ちょうどの受け付けに失敗。"
        );
        assert_eq!(
            open(&mut table, &rejected).err(),
            Some(WasmStatusCode::InvalidParameter),
            "上限を超える値の拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_unparsable_slot0_parameters_are_not_used() -> TestResult {
        // コアの上限 (1 GiB) を超える値の Slot 0 は、コアが解析できないため読み込みでは拒否しない。
        // 鍵導出はこの値で行われず (行われれば 1 GiB を超える確保になる)、解錠は失敗する。
        // スロットの一覧はマニフェストが認証するため、Slot 2 でもエントリの認証で失敗する。
        let bytes = bytes_with_slot0_m_cost(MAX_SLOT0_M_COST + 1)?;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, PASSWORD),
            Err(AUTH_FAILED),
            "解析できない Slot 0 での拒否に失敗。"
        );
        assert_eq!(
            unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE),
            Err(AUTH_FAILED),
            "書き換えたスロットの一覧の検出に失敗。"
        );
        assert_eq!(table.state(handle).ok(), LOCKED, "失敗の後の施錠に失敗。");
        Ok(())
    }

    #[test]
    fn test_open_rejects_when_table_is_full() -> TestResult {
        let bytes = sample_bytes()?;
        let mut table = SessionTable::new();
        for index in 0..MAX_SESSIONS {
            assert!(
                open(&mut table, &bytes).is_ok(),
                "{index} 件目の登録に失敗。"
            );
        }
        assert_eq!(
            open(&mut table, &bytes).err(),
            Some(INVALID_STATE),
            "満杯の表での拒否に失敗。"
        );
        Ok(())
    }

    /// 作成した Vault と、表示用のリカバリーコード。
    struct Created {
        bytes: Vec<u8>,
        grouped_code: SecretBytes<GROUPED_RECOVERY_CODE_LEN>,
    }

    /// [`create`] を呼び、出力をまとめて返す。
    fn create_collected<R>(
        input: &[u8],
        params: &Argon2Params,
        fill_random: R,
    ) -> Result<Created, WasmStatusCode>
    where
        R: FnMut(&mut [u8]) -> Result<(), SystemError>,
    {
        let mut grouped_code = SecretBytes::zero();
        let bytes = create(input, params, &mut grouped_code, fill_random)?;
        Ok(Created {
            bytes,
            grouped_code,
        })
    }

    #[test]
    fn test_create_reads_code_then_vault_randomness() -> TestResult {
        let mut lengths = Vec::new();
        let created = create_collected(
            PASSWORD,
            &Argon2Params::fast_test(),
            counting_source(&mut lengths),
        )
        .map_err(|code| format!("{code:?}"))?;
        // コードの乱数、DEK、Slot 0 のソルトとノンス、Slot 2 のソルトとノンス、マニフェストのノンス。
        assert_eq!(
            lengths,
            [16, 32, 16, 24, 32, 24, 24],
            "乱数を読む順の確認に失敗。"
        );
        // コードの乱数は全バイトが 1 である。
        let mut expected_code = [0u8; RECOVERY_CODE_LEN];
        encode_recovery_code(&[1; RECOVERY_SECRET_LEN], &mut expected_code);
        let mut expected_grouped = [0u8; GROUPED_RECOVERY_CODE_LEN];
        group_recovery_code(&expected_code, &mut expected_grouped);
        assert_eq!(
            created.grouped_code.as_bytes(),
            &expected_grouped,
            "表示用のコードの確認に失敗。"
        );
        let (vault, rest) = deserialize(&created.bytes).map_err(|error| format!("{error}"))?;
        assert!(
            rest.is_empty(),
            "末尾の余分なバイトが無いことの確認に失敗。"
        );
        let slot_ids: Vec<u8> = vault.slots.iter().map(KekSlotEntry::slot_id).collect();
        assert_eq!(slot_ids, vec![0, 2], "スロットの構成の確認に失敗。");
        Ok(())
    }

    #[test]
    fn test_created_vault_unlocks_with_both_credentials() -> TestResult {
        let created = create_collected(
            "Passwörd".as_bytes(),
            &Argon2Params::fast_test(),
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("{code:?}"))?;
        let mut table = SessionTable::new();
        let first = open(&mut table, &created.bytes).map_err(|code| format!("{code:?}"))?;
        let second = open(&mut table, &created.bytes).map_err(|code| format!("{code:?}"))?;
        // 正準化が同じ結果になる入力 (NFD の分解された文字) でも解錠できる。
        assert_eq!(
            unlock_with_password(&mut table, first, "Passwo\u{308}rd".as_bytes()),
            Ok(()),
            "パスワードでの解錠に失敗。"
        );
        assert_eq!(
            unlock_with_recovery_code(&mut table, second, created.grouped_code.as_bytes()),
            Ok(()),
            "表示用のコードでの解錠に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_create_rejects_password_without_reading_randomness() {
        for (name, input) in [
            ("空のパスワード", b"".as_slice()),
            ("UTF-8 でないパスワード", b"\xff".as_slice()),
            ("正準化で拒否されるパスワード", b"tab\tpassword".as_slice()),
        ] {
            let mut lengths = Vec::new();
            let result = create_collected(
                input,
                &Argon2Params::fast_test(),
                counting_source(&mut lengths),
            );
            assert_eq!(
                result.err(),
                Some(WasmStatusCode::InvalidParameter),
                "{name}の拒否に失敗。"
            );
            assert!(lengths.is_empty(), "{name}での乱数の未使用の確認に失敗。");
        }
    }

    #[test]
    fn test_create_reports_entropy_failure_at_any_request() {
        for failing in 0..7 {
            let mut calls = 0;
            let mut grouped_code = SecretBytes::zero();
            let result = create(
                PASSWORD,
                &Argon2Params::fast_test(),
                &mut grouped_code,
                |buffer: &mut [u8]| {
                    calls += 1;
                    if calls > failing {
                        return Err(SystemError::EntropySourceFailed);
                    }
                    buffer.fill(7);
                    Ok(())
                },
            );
            assert_eq!(
                result.err(),
                Some(WasmStatusCode::SystemError),
                "{} 回目の乱数の失敗の報告に失敗。",
                failing + 1
            );
            assert_eq!(
                grouped_code.as_bytes(),
                &[0u8; GROUPED_RECOVERY_CODE_LEN],
                "{} 回目の乱数の失敗で出力先が空であることの確認に失敗。",
                failing + 1
            );
        }
    }

    // 再認証のテスト。

    use crate::handle_table::TimingConfig;

    /// 失敗の上限を `failure_limit` にした、解錠状態のセッション。
    fn unlocked_with_failure_limit(
        failure_limit: u32,
    ) -> Result<(SessionTable, SessionHandle), String> {
        let mut table = SessionTable::new();
        let config = TimingConfig::new(1_000, 1_000, failure_limit, false)
            .ok_or_else(|| String::from("設定の範囲の確認に失敗。"))?;
        table
            .set_config(config)
            .map_err(|code| format!("{code:?}"))?;
        let handle = open(&mut table, &sample_bytes()?).map_err(|code| format!("{code:?}"))?;
        unlock_with_password(&mut table, handle, PASSWORD).map_err(|code| format!("{code:?}"))?;
        Ok((table, handle))
    }

    #[test]
    fn test_reauth_succeeds_with_password_and_recovery_code() -> TestResult {
        let (mut table, handle) = start(Start::Unlocked)?;
        assert_eq!(
            reauth_with_password(&mut table, handle, PASSWORD),
            Ok(()),
            "パスワードでの再認証に失敗。"
        );
        assert_eq!(
            reauth_with_recovery_code(&mut table, handle, RECOVERY_CODE),
            Ok(()),
            "リカバリーコードでの再認証に失敗。"
        );
        assert_eq!(
            reauth_with_recovery_code(&mut table, handle, b"fl000 ooooo 00000 00000 00000 000i4"),
            Ok(()),
            "区切りと読み替えを含むリカバリーコードでの再認証に失敗。"
        );
        assert_eq!(
            table.state(handle).ok(),
            Some(VaultState::Unlocked),
            "再認証の後も解錠状態であることの確認に失敗。"
        );
        // 再認証は DEK を変えず、エントリの認証も引き続き通る。
        let authenticated = table
            .with_unlocked(handle, |dek, vault| {
                let suite = CipherSuiteId::from_u8(vault.header.suite_id).ok()?;
                let cipher = VaultCipher::new(suite, dek.as_bytes());
                open_entries(&cipher, vault).ok().map(drop)
            })
            .map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            authenticated,
            Some(()),
            "再認証の後のエントリの認証に失敗。"
        );
        Ok(())
    }

    /// 資格情報を受け取る再認証の関数。
    type Reauth = fn(&mut SessionTable, SessionHandle, &[u8]) -> Result<(), WasmStatusCode>;

    #[test]
    fn test_reauth_failures_are_uniform_and_lock_at_limit() -> TestResult {
        let cases: [(&str, Reauth, &[u8]); 8] = [
            ("誤ったパスワード", reauth_with_password, b"wrong password"),
            ("空のパスワード", reauth_with_password, b""),
            ("UTF-8 でないパスワード", reauth_with_password, b"\xff\xfe"),
            (
                "正準化で拒否されるパスワード",
                reauth_with_password,
                b"tab\tpassword",
            ),
            (
                "別のリカバリーコード",
                reauth_with_recovery_code,
                OTHER_RECOVERY_CODE,
            ),
            (
                "チェックサムの誤り",
                reauth_with_recovery_code,
                b"FL000-00000-00000-00000-00000-00015",
            ),
            ("文字数の誤り", reauth_with_recovery_code, b"FL000-00000"),
            (
                "使えない文字",
                reauth_with_recovery_code,
                b"FL000-00000-00000-00000-00000-0001U",
            ),
        ];
        for (name, reauth, input) in cases {
            let (mut table, handle) = unlocked_with_failure_limit(3)?;
            for count in 1..=2 {
                assert_eq!(
                    reauth(&mut table, handle, input),
                    Err(AUTH_FAILED),
                    "{name}の{count}回目の失敗の報告に失敗。"
                );
                assert_eq!(
                    table.state(handle).ok(),
                    UNLOCKED,
                    "{name}の{count}回目の失敗の後も解錠状態であることの確認に失敗。"
                );
            }
            assert_eq!(
                reauth(&mut table, handle, input),
                Err(AUTH_FAILED),
                "{name}の上限に達した失敗の報告に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                LOCKED,
                "{name}の上限での施錠に失敗。"
            );
            assert_eq!(
                reauth_with_password(&mut table, handle, PASSWORD),
                Err(INVALID_STATE),
                "{name}の施錠の後の再認証の拒否に失敗。"
            );
            assert_eq!(
                unlock_with_password(&mut table, handle, PASSWORD),
                Ok(()),
                "{name}の施錠の後の解錠に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_reauth_success_resets_consecutive_failures() -> TestResult {
        let (mut table, handle) = unlocked_with_failure_limit(3)?;
        for _ in 0..2 {
            assert_eq!(
                reauth_with_password(&mut table, handle, b"wrong password"),
                Err(AUTH_FAILED),
                "失敗の報告に失敗。"
            );
        }
        assert_eq!(
            reauth_with_password(&mut table, handle, PASSWORD),
            Ok(()),
            "成功した再認証に失敗。"
        );
        for _ in 0..2 {
            assert_eq!(
                reauth_with_recovery_code(&mut table, handle, OTHER_RECOVERY_CODE),
                Err(AUTH_FAILED),
                "成功の後の失敗の報告に失敗。"
            );
        }
        assert_eq!(
            table.state(handle).ok(),
            UNLOCKED,
            "成功による連続失敗数の復帰の確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_reauth_requires_unlocked_session() -> TestResult {
        for at in [Start::Locked, Start::Destroyed] {
            let (mut table, handle) = start(at)?;
            for reauth in [reauth_with_password as Reauth, reauth_with_recovery_code] {
                for input in [PASSWORD, RECOVERY_CODE, b"wrong password".as_slice()] {
                    assert_eq!(
                        reauth(&mut table, handle, input),
                        Err(INVALID_STATE),
                        "{at:?} での再認証の拒否に失敗。"
                    );
                }
            }
            assert_eq!(
                table.state(handle).ok(),
                (!matches!(at, Start::Destroyed)).then_some(VaultState::Locked),
                "{at:?} での拒否の後の状態の確認に失敗。"
            );
        }
        Ok(())
    }

    /// 乱数が全バイト 0x55 で、DEK だけが [`sample_vault`] と異なる Vault。パスワードとリカバリーコードは同じである。
    fn vault_with_other_dek() -> Result<Vec<u8>, String> {
        let mut code = [0u8; RECOVERY_CODE_LEN];
        parse_recovery_code(RECOVERY_CODE, &mut code).map_err(|error| format!("{error}"))?;
        create_vault(
            PASSWORD,
            &code,
            &Argon2Params::fast_test(),
            |destination: &mut [u8]| {
                destination.fill(0x55);
                Ok(())
            },
        )
        .map_err(|error| format!("{error}"))
    }

    /// セッションの DEK を複写して返す。
    fn dek_of(table: &mut SessionTable, handle: SessionHandle) -> Result<[u8; 32], String> {
        table
            .with_unlocked(handle, |dek, _| *dek.as_bytes())
            .map_err(|code| format!("{code:?}"))
    }

    #[test]
    fn test_reauth_rejects_credential_that_opens_a_different_dek() -> TestResult {
        let (mut table, handle) = start(Start::Unlocked)?;
        let other_bytes = vault_with_other_dek()?;
        // 同じパスワードで解錠できる別の Vault の DEK は、セッションの DEK と異なる。
        let mut other_table = SessionTable::new();
        let other_handle =
            open(&mut other_table, &other_bytes).map_err(|code| format!("{code:?}"))?;
        unlock_with_password(&mut other_table, other_handle, PASSWORD)
            .map_err(|code| format!("{code:?}"))?;
        assert_ne!(
            dek_of(&mut table, handle)?,
            dek_of(&mut other_table, other_handle)?,
            "異なる DEK であることの確認に失敗。"
        );

        // セッションの DEK はそのままで、スロットだけを別の DEK を包んだものに差し替える。
        let other_slots = load_vault(&other_bytes)
            .map_err(|error| format!("{error}"))?
            .slots;
        table
            .with_unlocked(handle, |_, vault| vault.slots = other_slots)
            .map_err(|code| format!("{code:?}"))?;
        let cases: [(Reauth, &[u8]); 2] = [
            (reauth_with_password, PASSWORD),
            (reauth_with_recovery_code, RECOVERY_CODE),
        ];
        for (reauth, input) in cases {
            assert_eq!(
                reauth(&mut table, handle, input),
                Err(AUTH_FAILED),
                "別の DEK を包んだスロットでの再認証の拒否に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_reauth_rejects_when_credential_slot_is_missing() -> TestResult {
        use fidelogic_core::envelope::SLOT_ID_RECOVERY;

        let cases: [(Reauth, &[u8], u8); 2] = [
            (reauth_with_password, PASSWORD, SLOT_ID_ARGON2ID),
            (reauth_with_recovery_code, RECOVERY_CODE, SLOT_ID_RECOVERY),
        ];
        for (reauth, input, slot_id) in cases {
            let (mut table, handle) = start(Start::Unlocked)?;
            table
                .with_unlocked(handle, |_, vault| {
                    vault.slots.retain(|slot| slot.slot_id() != slot_id);
                })
                .map_err(|code| format!("{code:?}"))?;
            assert_eq!(
                reauth(&mut table, handle, input),
                Err(AUTH_FAILED),
                "スロット {slot_id} が無い Vault での再認証の拒否に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                Some(VaultState::Unlocked),
                "失敗の上限に達しない拒否の後の状態の確認に失敗。"
            );
        }
        Ok(())
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        /// 任意のバイト列 (長さ 0 を含む) の再認証は、パニックせず、認証の失敗で拒否され、解錠状態を保つ。
        #[test]
        fn prop_reauth_rejects_arbitrary_input(
            input in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..300),
            use_recovery_code in proptest::prelude::any::<bool>(),
        ) {
            let (mut table, handle) = unlocked_with_failure_limit(1_000)
                .map_err(proptest::test_runner::TestCaseError::fail)?;
            let result = if use_recovery_code {
                reauth_with_recovery_code(&mut table, handle, &input)
            } else {
                reauth_with_password(&mut table, handle, &input)
            };
            proptest::prop_assert_eq!(result, Err(AUTH_FAILED));
            proptest::prop_assert_eq!(table.state(handle).ok(), Some(VaultState::Unlocked));
        }
    }

    // パスワードの変更のテスト。

    const NEW_PASSWORD: &[u8] = b"a completely different password";

    /// Slot 0 の作り直しで使う、高速な鍵導出パラメータ。
    fn change_params() -> Argon2Params {
        Argon2Params::fast_test()
    }

    /// `config` を設定した、再認証を済ませた解錠状態のセッション。`vault_bytes` を読み込む。
    fn reauthenticated(
        config: TimingConfig,
        vault_bytes: &[u8],
    ) -> Result<(SessionTable, SessionHandle), String> {
        let mut table = SessionTable::new();
        table
            .set_config(config)
            .map_err(|code| format!("{code:?}"))?;
        let handle = open(&mut table, vault_bytes).map_err(|code| format!("{code:?}"))?;
        unlock_with_password(&mut table, handle, PASSWORD).map_err(|code| format!("{code:?}"))?;
        reauth_with_password(&mut table, handle, PASSWORD).map_err(|code| format!("{code:?}"))?;
        Ok((table, handle))
    }

    fn default_config() -> Result<TimingConfig, String> {
        // 無操作の上限は、窓より十分に大きくする。窓の外での拒否を、無操作の施錠と区別するため。
        TimingConfig::new(100_000, 1_000, 5, false)
            .ok_or_else(|| String::from("設定の範囲の確認に失敗。"))
    }

    /// セッションの Vault のスロットの識別子と内容の組。
    fn slot_snapshot(
        table: &mut SessionTable,
        handle: SessionHandle,
    ) -> Result<Vec<(u8, Vec<u8>)>, String> {
        table
            .with_unlocked(handle, |_, vault| {
                vault
                    .slots
                    .iter()
                    .map(|slot| (slot.slot_id(), slot.wrapped_dek().to_vec()))
                    .collect()
            })
            .map_err(|code| format!("{code:?}"))
    }

    /// セッションの Vault 全体 (ヘッダー、スロット、未知のレコード、エントリ) を直列化したバイト列。
    fn vault_snapshot(table: &mut SessionTable, handle: SessionHandle) -> Result<Vec<u8>, String> {
        table
            .with_unlocked(handle, |_, vault| {
                serialize(vault).map_err(|error| format!("{error}"))
            })
            .map_err(|code| format!("{code:?}"))?
    }

    /// 保存して直列化した Vault のバイト列。世代は進む。
    fn sealed_bytes(table: &mut SessionTable, handle: SessionHandle) -> Result<Vec<u8>, String> {
        let epoch = table
            .with_unlocked(handle, |_, vault| vault.header.epoch_id)
            .map_err(|code| format!("{code:?}"))?;
        crate::entries::seal(
            table,
            handle,
            epoch,
            counting_source(&mut Vec::new()),
            |bytes| Ok(bytes.to_vec()),
        )
        .map_err(|code| format!("保存に失敗: {code:?}"))
    }

    #[test]
    fn test_change_password_requires_valid_reauthentication() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let config = default_config()?;
        let cases: [&str; 4] = ["再認証が無い", "窓の外", "施錠状態", "無操作の期限"];
        for case in cases {
            let mut table = SessionTable::new();
            table
                .set_config(config)
                .map_err(|code| format!("{code:?}"))?;
            let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
            unlock_with_password(&mut table, handle, PASSWORD)
                .map_err(|code| format!("{code:?}"))?;
            let before = vault_snapshot(&mut table, handle)?;
            // 施錠した後は、Vault を読めないため、不変の確認は施錠しないケースに限る。
            let mut snapshot = Some(before);
            match case {
                "窓の外" => {
                    reauth_with_password(&mut table, handle, PASSWORD)
                        .map_err(|code| format!("{code:?}"))?;
                    // 窓 (1,000) に届く。無操作の上限 (100,000) には届かない。
                    table.elapse(1_000);
                }
                "施錠状態" => {
                    reauth_with_password(&mut table, handle, PASSWORD)
                        .map_err(|code| format!("{code:?}"))?;
                    table.lock(handle).map_err(|code| format!("{code:?}"))?;
                    snapshot = None;
                }
                "無操作の期限" => {
                    reauth_with_password(&mut table, handle, PASSWORD)
                        .map_err(|code| format!("{code:?}"))?;
                    // 無操作の上限に届くと、セッションが施錠される。
                    table.elapse(100_000);
                    snapshot = None;
                }
                _ => {}
            }
            // 入力の形式の誤りがあっても、先に状態の誤りで拒否され、乱数も読まない。
            for input in [NEW_PASSWORD, b"\xff\xfe".as_slice()] {
                let mut lengths = Vec::new();
                let result = change_password(
                    &mut table,
                    handle,
                    input,
                    &change_params(),
                    counting_source(&mut lengths),
                );
                assert_eq!(
                    result,
                    Err(WasmStatusCode::InvalidState),
                    "{case}での拒否に失敗。"
                );
                assert!(
                    lengths.is_empty(),
                    "{case}で乱数を読まないことの確認に失敗。"
                );
            }
            if let Some(snapshot) = snapshot {
                assert_eq!(
                    vault_snapshot(&mut table, handle)?,
                    snapshot,
                    "{case}で Vault が変わらないことの確認に失敗。"
                );
            }
        }
        Ok(())
    }

    /// 未知のレコードのタグと生バイト列の列と、全エントリの識別子と平文の組の列。
    type ContentsSnapshot = (Vec<(u8, Vec<u8>)>, Vec<([u8; 16], Vec<u8>)>);

    /// セッションの Vault の、未知のレコードと、全エントリの識別子と平文の組。
    fn contents_snapshot(
        table: &mut SessionTable,
        handle: SessionHandle,
    ) -> Result<ContentsSnapshot, String> {
        table
            .with_unlocked(handle, |dek, vault| {
                let suite = CipherSuiteId::from_u8(vault.header.suite_id)
                    .map_err(|error| format!("{error}"))?;
                let cipher = VaultCipher::new(suite, dek.as_bytes());
                let opened = open_entries(&cipher, vault).map_err(|error| format!("{error}"))?;
                let entries = opened
                    .iter()
                    .map(|entry| (entry.entry_id, entry.data.as_slice().to_vec()))
                    .collect();
                let unknown = vault
                    .records
                    .iter()
                    .filter_map(|record| {
                        record
                            .raw_bytes()
                            .map(|raw_bytes| (record.tag(), raw_bytes.to_vec()))
                    })
                    .collect();
                Ok((unknown, entries))
            })
            .map_err(|code| format!("{code:?}"))?
    }

    #[test]
    fn test_changed_password_unlocks_saved_vault_and_other_slots_stay() -> TestResult {
        let unknown =
            TlvRecord::new_unknown(0x7e, b"keep".to_vec()).map_err(|error| format!("{error}"))?;
        let bytes = serialize(&vault_with_entry_and_records(&[unknown])?)
            .map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        let before = slot_snapshot(&mut table, handle)?;
        let contents_before = contents_snapshot(&mut table, handle)?;
        assert_eq!(
            contents_before.0.len(),
            1,
            "未知のレコードを持つ Vault の準備に失敗。"
        );
        let dek_before = dek_of(&mut table, handle)?;
        let header_before = table
            .with_unlocked(handle, |_, vault| {
                (
                    vault.header.version,
                    vault.header.suite_id,
                    vault.header.epoch_id,
                )
            })
            .map_err(|code| format!("{code:?}"))?;

        let mut lengths = Vec::new();
        change_password(
            &mut table,
            handle,
            NEW_PASSWORD,
            &change_params(),
            counting_source(&mut lengths),
        )
        .map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            lengths.get(..2),
            Some([16, 24].as_slice()),
            "Slot 0 の乱数の要求 (ソルト、ノンス) の確認に失敗。"
        );
        assert!(
            lengths.len() > 2,
            "エントリの暗号化し直しの乱数の要求の確認に失敗。"
        );

        let after = slot_snapshot(&mut table, handle)?;
        assert_eq!(
            after.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            before.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            "スロットの識別子と順序が変わらないことの確認に失敗。"
        );
        assert_ne!(after.first(), before.first(), "Slot 0 の更新の確認に失敗。");
        assert_eq!(
            after.get(1..),
            before.get(1..),
            "Slot 0 以外が変わらないことの確認に失敗。"
        );
        assert_eq!(
            dek_of(&mut table, handle)?,
            dek_before,
            "DEK が変わらないことの確認に失敗。"
        );
        let header_after = table
            .with_unlocked(handle, |_, vault| {
                (
                    vault.header.version,
                    vault.header.suite_id,
                    vault.header.epoch_id,
                )
            })
            .map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            header_after, header_before,
            "ヘッダーが変わらないことの確認に失敗。"
        );
        assert_eq!(
            contents_snapshot(&mut table, handle)?,
            contents_before,
            "未知のレコードとエントリの平文が変わらないことの確認に失敗。"
        );

        // 保存した Vault は、新しいパスワードとリカバリーコードで解錠でき、古いパスワードでは解錠できない。
        let saved = sealed_bytes(&mut table, handle)?;
        let cases: [(&str, Result<(), WasmStatusCode>); 3] = [
            ("新しいパスワード", Ok(())),
            ("リカバリーコード", Ok(())),
            ("古いパスワード", Err(AUTH_FAILED)),
        ];
        for (label, expected) in cases {
            let mut fresh = SessionTable::new();
            let opened = open(&mut fresh, &saved).map_err(|code| format!("{code:?}"))?;
            let result = match label {
                "新しいパスワード" => {
                    unlock_with_password(&mut fresh, opened, NEW_PASSWORD)
                }
                "リカバリーコード" => {
                    unlock_with_recovery_code(&mut fresh, opened, RECOVERY_CODE)
                }
                _ => unlock_with_password(&mut fresh, opened, PASSWORD),
            };
            assert_eq!(result, expected, "{label}での解錠の確認に失敗。");
        }
        Ok(())
    }

    #[test]
    fn test_failed_change_keeps_vault_and_reauthentication() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        // 乱数の要求の総数 (Slot 0 の 2 回と、エントリの暗号化し直し) を、別のセッションで数える。
        let total_requests = {
            let (mut counted, counted_handle) = reauthenticated(default_config()?, &bytes)?;
            let mut lengths = Vec::new();
            change_password(
                &mut counted,
                counted_handle,
                NEW_PASSWORD,
                &change_params(),
                counting_source(&mut lengths),
            )
            .map_err(|code| format!("{code:?}"))?;
            lengths.len()
        };
        // 1 回で使い切る設定でも、失敗は再認証を使い切らない。
        let config = TimingConfig::new(1_000, 1_000, 5, true)
            .ok_or_else(|| String::from("設定の範囲の確認に失敗。"))?;
        let (mut table, handle) = reauthenticated(config, &bytes)?;
        let before = vault_snapshot(&mut table, handle)?;

        let mut lengths = Vec::new();
        assert_eq!(
            change_password(
                &mut table,
                handle,
                b"\xff\xfe",
                &change_params(),
                counting_source(&mut lengths),
            ),
            Err(WasmStatusCode::InvalidParameter),
            "UTF-8 でないパスワードの拒否に失敗。"
        );
        assert!(
            lengths.is_empty(),
            "拒否の前に乱数を読まないことの確認に失敗。"
        );

        for failing in 0..total_requests {
            let mut requests = 0usize;
            let source = |destination: &mut [u8]| -> Result<(), SystemError> {
                if requests == failing {
                    return Err(SystemError::EntropySourceFailed);
                }
                requests += 1;
                destination.fill(1);
                Ok(())
            };
            assert_eq!(
                change_password(&mut table, handle, NEW_PASSWORD, &change_params(), source),
                Err(WasmStatusCode::SystemError),
                "{} 回目の乱数の失敗の報告に失敗。",
                failing + 1
            );
        }
        assert_eq!(
            vault_snapshot(&mut table, handle)?,
            before,
            "失敗の後に Vault が変わらないことの確認に失敗。"
        );

        change_password(
            &mut table,
            handle,
            NEW_PASSWORD,
            &change_params(),
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("再認証が使い切られていた: {code:?}"))?;
        assert_eq!(
            change_password(
                &mut table,
                handle,
                NEW_PASSWORD,
                &change_params(),
                counting_source(&mut Vec::new()),
            ),
            Err(WasmStatusCode::InvalidState),
            "1 回で使い切る設定での 2 回目の拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_change_adds_slot0_when_vault_has_none() -> TestResult {
        // マニフェストはスロットの構成に結び付くため、Slot 2 だけを持つ Vault は、正規の手順で組み立てる。
        let vault = sample_vault()?;
        let mut engine = VaultEngine::from_slot_entries(&vault.slots);
        engine
            .unlock_vault_with_credential(&vault, SlotCredential::password(PASSWORD))
            .map_err(|error| format!("{error}"))?;
        let dek = engine.dek().map_err(|error| format!("{error}"))?;
        let mut code = [0u8; RECOVERY_CODE_LEN];
        parse_recovery_code(RECOVERY_CODE, &mut code).map_err(|error| format!("{error}"))?;
        let recovery_slot = fidelogic_core::vault_create::new_recovery_slot(
            dek,
            &vault.header,
            &code,
            &mut counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))?;
        let cipher = VaultCipher::new(CipherSuiteId::XChaCha20Poly1305, dek.as_bytes());
        let slot2_only = seal_vault(
            &cipher,
            vault.header,
            vec![recovery_slot],
            &[],
            &[],
            counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))?;
        let bytes = serialize(&slot2_only).map_err(|error| format!("{error}"))?;
        let mut table = SessionTable::new();
        let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
        unlock_with_recovery_code(&mut table, handle, RECOVERY_CODE)
            .map_err(|code| format!("リカバリーコードでの解錠に失敗: {code:?}"))?;
        reauth_with_recovery_code(&mut table, handle, RECOVERY_CODE)
            .map_err(|code| format!("リカバリーコードでの再認証に失敗: {code:?}"))?;
        change_password(
            &mut table,
            handle,
            NEW_PASSWORD,
            &change_params(),
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("{code:?}"))?;
        let ids: Vec<u8> = slot_snapshot(&mut table, handle)?
            .iter()
            .map(|(id, _)| *id)
            .collect();
        assert_eq!(ids, [2, 0], "Slot 0 が末尾に加わることの確認に失敗。");

        // 施錠した後も、追加した Slot 0 で解錠できる。
        table.lock(handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            unlock_with_password(&mut table, handle, NEW_PASSWORD),
            Ok(()),
            "追加した Slot 0 での再解錠に失敗。"
        );
        Ok(())
    }

    // WebAuthn PRF (Slot 1) のテスト。

    const PRF_SECRET: [u8; 32] = [0xA5; 32];
    const OTHER_PRF_SECRET: [u8; 32] = [0x5A; 32];
    const PRF_SALT: [u8; 32] = [0x3C; 32];
    const OTHER_PRF_SALT: [u8; 32] = [0xC3; 32];
    const INVALID_PARAMETER: WasmStatusCode = WasmStatusCode::InvalidParameter;
    const SYSTEM_ERROR: WasmStatusCode = WasmStatusCode::SystemError;

    /// セッションの Vault のスロットの識別子を、並びの順に返す。
    fn slot_ids(table: &mut SessionTable, handle: SessionHandle) -> Result<Vec<u8>, String> {
        Ok(slot_snapshot(table, handle)?
            .iter()
            .map(|(id, _)| *id)
            .collect())
    }

    /// 新しい表で `bytes` を開き、ハンドルを返す。
    fn fresh_session(bytes: &[u8]) -> Result<(SessionTable, SessionHandle), String> {
        let mut table = SessionTable::new();
        let handle = open(&mut table, bytes).map_err(|code| format!("{code:?}"))?;
        Ok((table, handle))
    }

    /// 保存した Vault を新しい表で開き、PRF の出力で解錠した結果を返す。
    fn unlock_saved_with_prf(
        saved: &[u8],
        prf_secret: &[u8],
    ) -> Result<Result<(), WasmStatusCode>, String> {
        let (mut table, handle) = fresh_session(saved)?;
        Ok(unlock_with_prf(&mut table, handle, prf_secret))
    }

    /// 保存した Vault を新しい表で開き、PRF の評価に使う salt を読む。
    fn saved_prf_salt(saved: &[u8]) -> Result<Result<[u8; 32], WasmStatusCode>, String> {
        let (table, handle) = fresh_session(saved)?;
        Ok(prf_salt(&table, handle))
    }

    /// 保存した Vault を新しい表で開き、パスワードで解錠した結果を返す。
    fn unlock_saved_with_password(saved: &[u8]) -> Result<Result<(), WasmStatusCode>, String> {
        let (mut table, handle) = fresh_session(saved)?;
        Ok(unlock_with_password(&mut table, handle, PASSWORD))
    }

    /// エントリを持つ Vault に Slot 1 ([`PRF_SECRET`]、[`PRF_SALT`]) を足して保存したバイト列。
    fn saved_vault_with_prf() -> Result<Vec<u8>, String> {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        add_prf_slot(
            &mut table,
            handle,
            &PRF_SECRET,
            &PRF_SALT,
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("{code:?}"))?;
        sealed_bytes(&mut table, handle)
    }

    #[test]
    fn test_prf_slot_add_replace_and_remove_round_trip() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        let before = slot_snapshot(&mut table, handle)?;
        let contents_before = contents_snapshot(&mut table, handle)?;
        let dek_before = dek_of(&mut table, handle)?;

        // 追加: Slot 1 は末尾に加わり、他のスロットと DEK、エントリは変わらない。
        let mut lengths = Vec::new();
        add_prf_slot(
            &mut table,
            handle,
            &PRF_SECRET,
            &PRF_SALT,
            counting_source(&mut lengths),
        )
        .map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            lengths.first(),
            Some(&24),
            "Slot 1 の乱数の要求 (ノンス) の確認に失敗。"
        );
        assert!(
            lengths.len() > 1,
            "エントリの暗号化し直しの乱数の要求の確認に失敗。"
        );
        assert_eq!(
            slot_ids(&mut table, handle)?,
            [0, 2, 1],
            "Slot 1 が末尾に加わることの確認に失敗。"
        );
        assert_eq!(
            slot_snapshot(&mut table, handle)?.get(..2),
            before.get(..2),
            "Slot 0 と Slot 2 が変わらないことの確認に失敗。"
        );
        assert_eq!(
            dek_of(&mut table, handle)?,
            dek_before,
            "DEK が変わらないことの確認に失敗。"
        );
        assert_eq!(
            contents_snapshot(&mut table, handle)?,
            contents_before,
            "エントリの平文が変わらないことの確認に失敗。"
        );

        // 保存した Vault は、PRF の出力、パスワード、リカバリーコードで解錠できる。
        let saved = sealed_bytes(&mut table, handle)?;
        assert_eq!(
            saved_prf_salt(&saved)?,
            Ok(PRF_SALT),
            "施錠中の salt の取得に失敗。"
        );
        assert_eq!(
            unlock_saved_with_prf(&saved, &PRF_SECRET)?,
            Ok(()),
            "追加した Slot 1 での解錠に失敗。"
        );
        assert_eq!(
            unlock_saved_with_prf(&saved, &PRF_SECRET[..31])?,
            Err(AUTH_FAILED),
            "31 バイトの PRF の出力の拒否に失敗。"
        );
        assert_eq!(
            unlock_saved_with_prf(&saved, &OTHER_PRF_SECRET)?,
            Err(AUTH_FAILED),
            "誤った PRF の出力の拒否に失敗。"
        );
        assert_eq!(
            unlock_saved_with_password(&saved)?,
            Ok(()),
            "追加の後のパスワードでの解錠に失敗。"
        );
        let (mut recovery, recovery_handle) = fresh_session(&saved)?;
        assert_eq!(
            unlock_with_recovery_code(&mut recovery, recovery_handle, RECOVERY_CODE),
            Ok(()),
            "追加の後のリカバリーコードでの解錠に失敗。"
        );

        // 同じセッションで施錠しても、追加した Slot 1 は使える (スロットの健全性の更新の確認)。
        table.lock(handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            prf_salt(&table, handle),
            Ok(PRF_SALT),
            "同じセッションの施錠中の salt の取得に失敗。"
        );
        assert_eq!(
            unlock_with_prf(&mut table, handle, &PRF_SECRET),
            Ok(()),
            "同じセッションでの PRF での再解錠に失敗。"
        );
        reauth_with_password(&mut table, handle, PASSWORD).map_err(|code| format!("{code:?}"))?;

        // 置き換え: 位置を保ち、古い PRF の出力は使えなくなる。
        add_prf_slot(
            &mut table,
            handle,
            &OTHER_PRF_SECRET,
            &OTHER_PRF_SALT,
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            slot_ids(&mut table, handle)?,
            [0, 2, 1],
            "置き換えで位置が保たれることの確認に失敗。"
        );
        let replaced = sealed_bytes(&mut table, handle)?;
        assert_eq!(saved_prf_salt(&replaced)?, Ok(OTHER_PRF_SALT));
        assert_eq!(
            unlock_saved_with_prf(&replaced, &PRF_SECRET)?,
            Err(AUTH_FAILED),
            "置き換えの後の古い PRF の出力の拒否に失敗。"
        );
        assert_eq!(
            unlock_saved_with_prf(&replaced, &OTHER_PRF_SECRET)?,
            Ok(()),
            "置き換えの後の新しい PRF の出力での解錠に失敗。"
        );

        // 削除: Slot 1 だけが無くなり、PRF では解錠できない。他の経路は残る。
        remove_prf_slot(&mut table, handle, counting_source(&mut Vec::new()))
            .map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            slot_ids(&mut table, handle)?,
            [0, 2],
            "Slot 1 の削除の確認に失敗。"
        );
        assert_eq!(
            contents_snapshot(&mut table, handle)?,
            contents_before,
            "削除の後のエントリの平文の確認に失敗。"
        );
        let removed = sealed_bytes(&mut table, handle)?;
        assert_eq!(
            unlock_saved_with_prf(&removed, &OTHER_PRF_SECRET)?,
            Err(AUTH_FAILED),
            "削除の後の PRF の出力の拒否に失敗。"
        );
        assert_eq!(
            saved_prf_salt(&removed)?,
            Err(INVALID_STATE),
            "削除の後の salt の取得の拒否に失敗。"
        );
        assert_eq!(
            unlock_saved_with_password(&removed)?,
            Ok(()),
            "削除の後のパスワードでの解錠に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_prf_slot_accepts_long_prf_output() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        let long_secret = [0x77u8; 48];
        add_prf_slot(
            &mut table,
            handle,
            &long_secret,
            &PRF_SALT,
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("{code:?}"))?;
        let saved = sealed_bytes(&mut table, handle)?;
        assert_eq!(
            unlock_saved_with_prf(&saved, &long_secret)?,
            Ok(()),
            "32 バイトを超える PRF の出力での解錠に失敗。"
        );
        assert_eq!(
            unlock_saved_with_prf(&saved, &long_secret[..32])?,
            Err(AUTH_FAILED),
            "先頭の 32 バイトだけの PRF の出力の拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_prf_slot_changes_require_valid_reauthentication() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let config = default_config()?;
        for case in ["再認証が無い", "窓の外", "施錠状態"] {
            for removal in [false, true] {
                let mut table = SessionTable::new();
                table
                    .set_config(config)
                    .map_err(|code| format!("{code:?}"))?;
                let handle = open(&mut table, &bytes).map_err(|code| format!("{code:?}"))?;
                unlock_with_password(&mut table, handle, PASSWORD)
                    .map_err(|code| format!("{code:?}"))?;
                match case {
                    "窓の外" => {
                        reauth_with_password(&mut table, handle, PASSWORD)
                            .map_err(|code| format!("{code:?}"))?;
                        table.elapse(1_000);
                    }
                    "施錠状態" => table.lock(handle).map_err(|code| format!("{code:?}"))?,
                    _ => {}
                }
                let before = if case == "施錠状態" {
                    None
                } else {
                    Some(vault_snapshot(&mut table, handle)?)
                };
                let mut lengths = Vec::new();
                let result = if removal {
                    remove_prf_slot(&mut table, handle, counting_source(&mut lengths))
                } else {
                    add_prf_slot(
                        &mut table,
                        handle,
                        &PRF_SECRET,
                        &PRF_SALT,
                        counting_source(&mut lengths),
                    )
                };
                assert_eq!(
                    result,
                    Err(INVALID_STATE),
                    "{case} (削除: {removal}) の拒否に失敗。"
                );
                assert!(
                    lengths.is_empty(),
                    "{case} (削除: {removal}) で乱数を読んだ。"
                );
                if let Some(before) = before {
                    assert_eq!(
                        vault_snapshot(&mut table, handle)?,
                        before,
                        "{case} (削除: {removal}) の拒否の後の Vault の不変の確認に失敗。"
                    );
                }
            }
        }
        Ok(())
    }

    /// 窓 (1,000) の直前までは受け付け、窓に達すると拒否する。
    #[test]
    fn test_prf_slot_changes_accept_until_the_window_closes() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        table.elapse(999);
        add_prf_slot(
            &mut table,
            handle,
            &PRF_SECRET,
            &PRF_SALT,
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("窓の内側での追加に失敗: {code:?}"))?;
        table.elapse(1);
        assert_eq!(
            remove_prf_slot(&mut table, handle, counting_source(&mut Vec::new())),
            Err(INVALID_STATE),
            "窓に達した後の削除の拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_prf_slot_add_rejects_invalid_input_and_keeps_vault() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        let before = vault_snapshot(&mut table, handle)?;
        let cases: [(&str, &[u8], &[u8]); 5] = [
            ("PRF の出力が 31 バイト", &PRF_SECRET[..31], &PRF_SALT),
            ("PRF の出力が空", &[], &PRF_SALT),
            ("salt が 31 バイト", &PRF_SECRET, &PRF_SALT[..31]),
            ("salt が 33 バイト", &PRF_SECRET, &[0x3C; 33]),
            ("salt が空", &PRF_SECRET, &[]),
        ];
        for (label, secret, salt) in cases {
            let mut lengths = Vec::new();
            assert_eq!(
                add_prf_slot(
                    &mut table,
                    handle,
                    secret,
                    salt,
                    counting_source(&mut lengths)
                ),
                Err(INVALID_PARAMETER),
                "{label}の拒否に失敗。"
            );
            assert!(lengths.is_empty(), "{label}で乱数を読んだ。");
            assert_eq!(
                vault_snapshot(&mut table, handle)?,
                before,
                "{label}の拒否の後の Vault の不変の確認に失敗。"
            );
        }
        // 拒否は再認証を消費しない。
        add_prf_slot(
            &mut table,
            handle,
            &PRF_SECRET,
            &PRF_SALT,
            counting_source(&mut Vec::new()),
        )
        .map_err(|code| format!("拒否の後の追加に失敗: {code:?}"))
    }

    #[test]
    fn test_prf_slot_changes_report_entropy_failure_and_keep_vault() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        // 追加と削除のそれぞれで、乱数の要求の総数を数える。
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        let mut add_lengths = Vec::new();
        add_prf_slot(
            &mut table,
            handle,
            &PRF_SECRET,
            &PRF_SALT,
            counting_source(&mut add_lengths),
        )
        .map_err(|code| format!("{code:?}"))?;
        let mut remove_lengths = Vec::new();
        remove_prf_slot(&mut table, handle, counting_source(&mut remove_lengths))
            .map_err(|code| format!("{code:?}"))?;

        for removal in [false, true] {
            let total = if removal {
                remove_lengths.len()
            } else {
                add_lengths.len()
            };
            assert!(total > 0, "乱数の要求の数の確認に失敗。");
            for failing_request in 1..=total {
                let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
                if removal {
                    add_prf_slot(
                        &mut table,
                        handle,
                        &PRF_SECRET,
                        &PRF_SALT,
                        counting_source(&mut Vec::new()),
                    )
                    .map_err(|code| format!("{code:?}"))?;
                }
                let before = vault_snapshot(&mut table, handle)?;
                let mut seen = 0usize;
                let failing = |destination: &mut [u8]| -> Result<(), SystemError> {
                    seen += 1;
                    if seen == failing_request {
                        return Err(SystemError::EntropySourceFailed);
                    }
                    destination.fill(0xEE);
                    Ok(())
                };
                let result = if removal {
                    remove_prf_slot(&mut table, handle, failing)
                } else {
                    add_prf_slot(&mut table, handle, &PRF_SECRET, &PRF_SALT, failing)
                };
                assert_eq!(
                    result,
                    Err(SYSTEM_ERROR),
                    "{failing_request} 回目の乱数の失敗の報告に失敗 (削除: {removal})。"
                );
                assert_eq!(
                    vault_snapshot(&mut table, handle)?,
                    before,
                    "{failing_request} 回目の乱数の失敗の後の Vault の不変の確認に失敗 (削除: {removal})。"
                );
                // 失敗は再認証を消費せず、スロットの健全性も変えない。
                let retry = if removal {
                    remove_prf_slot(&mut table, handle, counting_source(&mut Vec::new()))
                } else {
                    add_prf_slot(
                        &mut table,
                        handle,
                        &PRF_SECRET,
                        &PRF_SALT,
                        counting_source(&mut Vec::new()),
                    )
                };
                assert_eq!(
                    retry,
                    Ok(()),
                    "{failing_request} 回目の乱数の失敗の後の再試行に失敗 (削除: {removal})。"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn test_prf_slot_removal_without_slot1_changes_nothing() -> TestResult {
        let bytes = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let (mut table, handle) = reauthenticated(default_config()?, &bytes)?;
        let before = vault_snapshot(&mut table, handle)?;
        let mut lengths = Vec::new();
        assert_eq!(
            remove_prf_slot(&mut table, handle, counting_source(&mut lengths)),
            Ok(()),
            "Slot 1 が無い Vault での削除の成功に失敗。"
        );
        assert!(lengths.is_empty(), "Slot 1 が無い Vault で乱数を読んだ。");
        assert_eq!(
            vault_snapshot(&mut table, handle)?,
            before,
            "Slot 1 が無い Vault が変わらないことの確認に失敗。"
        );
        Ok(())
    }

    /// 追加と削除は、結果にバックアップのスロットが無くなる場合に拒否する。
    ///
    /// 通常は、再認証に使うスロット (Slot 0 または Slot 2) が健全なため到達しない。
    /// Slot 1 だけの既存のファイルを PRF で解錠し、再認証の窓だけを開いて確かめる。
    #[test]
    fn test_prf_slot_changes_reject_when_no_backup_slot_remains() -> TestResult {
        let source = sample_vault()?;
        let mut engine = VaultEngine::from_slot_entries(&source.slots);
        engine
            .unlock_vault_with_credential(&source, SlotCredential::password(PASSWORD))
            .map_err(|error| format!("{error}"))?;
        let dek = engine.dek().map_err(|error| format!("{error}"))?;
        let slot1 = new_prf_slot(
            dek,
            &source.header,
            &PRF_SECRET,
            &PRF_SALT,
            &mut counting_source(&mut Vec::new()),
        )
        .map_err(|error| format!("{error}"))?;
        let legacy = Vault::new(source.header, vec![slot1], Vec::new());

        let mut table = SessionTable::new();
        table
            .set_config(default_config()?)
            .map_err(|code| format!("{code:?}"))?;
        let handle = table
            .open(VaultEngine::from_slot_entries(&legacy.slots), legacy)
            .map_err(|code| format!("{code:?}"))?;
        table
            .unlock(handle, |engine, vault| {
                engine.unlock_vault_with_credential(vault, SlotCredential::prf(&PRF_SECRET))
            })
            .map_err(|code| format!("{code:?}"))?;
        // Slot 1 だけの構成には、再認証の手段が無い。窓だけを開く。
        table
            .reauth(handle, |_, _| Ok(()))
            .map_err(|code| format!("{code:?}"))?;

        let mut lengths = Vec::new();
        assert_eq!(
            add_prf_slot(
                &mut table,
                handle,
                &OTHER_PRF_SECRET,
                &OTHER_PRF_SALT,
                counting_source(&mut lengths),
            ),
            Err(INVALID_STATE),
            "バックアップが無い構成での置き換えの拒否に失敗。"
        );
        assert_eq!(
            remove_prf_slot(&mut table, handle, counting_source(&mut lengths)),
            Err(INVALID_STATE),
            "バックアップが無い構成での削除の拒否に失敗。"
        );
        assert!(lengths.is_empty(), "拒否で乱数を読んだ。");
        assert_eq!(
            slot_ids(&mut table, handle)?,
            [1],
            "拒否の後のスロットの不変の確認に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_prf_unlock_failures_are_uniform_and_return_to_locked() -> TestResult {
        let with_prf = saved_vault_with_prf()?;
        let without_prf = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        let long_wrong = [0x11u8; 64];
        let cases: [(&str, &[u8], &[u8]); 6] = [
            ("31 バイト", &with_prf, &PRF_SECRET[..31]),
            ("空", &with_prf, &[]),
            ("誤った 32 バイト", &with_prf, &OTHER_PRF_SECRET),
            ("誤った 64 バイト", &with_prf, &long_wrong),
            ("Slot 1 が無い Vault", &without_prf, &PRF_SECRET),
            (
                "Slot 1 が無い Vault と短い入力",
                &without_prf,
                &PRF_SECRET[..5],
            ),
        ];
        for (label, bytes, input) in cases {
            let (mut table, handle) = fresh_session(bytes)?;
            assert_eq!(
                unlock_with_prf(&mut table, handle, input),
                Err(AUTH_FAILED),
                "{label}の失敗の一様化に失敗。"
            );
            assert_eq!(
                table.state(handle).ok(),
                Some(VaultState::Locked),
                "{label}の失敗の後の施錠状態の確認に失敗。"
            );
        }
        // 失敗の後に、正しい入力で解錠できる。
        let (mut table, handle) = fresh_session(&with_prf)?;
        assert_eq!(
            unlock_with_prf(&mut table, handle, &OTHER_PRF_SECRET),
            Err(AUTH_FAILED)
        );
        assert_eq!(
            unlock_with_prf(&mut table, handle, &PRF_SECRET),
            Ok(()),
            "失敗の後の解錠に失敗。"
        );
        assert_eq!(
            unlock_with_prf(&mut table, handle, &PRF_SECRET),
            Err(INVALID_STATE),
            "解錠状態での解錠の拒否に失敗。"
        );
        Ok(())
    }

    #[test]
    fn test_prf_unlock_rejects_tampered_slot1() -> TestResult {
        let saved = saved_vault_with_prf()?;
        let vault = load_vault(&saved).map_err(|error| format!("{error}"))?;
        let Some(slot1) = vault.slots.iter().find(|slot| slot.slot_id() == 1).cloned() else {
            return Err(String::from("Slot 1 の取得に失敗。"));
        };
        let short = KekSlotEntry::new(1, slot1.kdf_kind(), vec![0u8; 10])
            .map_err(|error| format!("{error}"))?;
        let mut flipped_payload = slot1.wrapped_dek().to_vec();
        if let Some(last) = flipped_payload.last_mut() {
            *last ^= 0x01;
        }
        let flipped = KekSlotEntry::new(1, slot1.kdf_kind(), flipped_payload)
            .map_err(|error| format!("{error}"))?;
        for (label, replacement) in [("長さが不正", short), ("タグの改ざん", flipped)] {
            let mut tampered = vault.clone();
            replace_slot(&mut tampered.slots, replacement);
            let bytes = serialize(&tampered).map_err(|error| format!("{error}"))?;
            assert_eq!(
                unlock_saved_with_prf(&bytes, &PRF_SECRET)?,
                Err(AUTH_FAILED),
                "{label}の Slot 1 での解錠の拒否に失敗。"
            );
        }
        Ok(())
    }

    #[test]
    fn test_prf_salt_is_readable_only_while_locked_with_usable_slot1() -> TestResult {
        let saved = saved_vault_with_prf()?;
        let (mut table, handle) = fresh_session(&saved)?;
        assert_eq!(
            prf_salt(&table, handle),
            Ok(PRF_SALT),
            "施錠状態での salt の取得に失敗。"
        );
        let idle_before = table.timing(handle);
        assert_eq!(prf_salt(&table, handle), Ok(PRF_SALT));
        assert_eq!(
            table.timing(handle),
            idle_before,
            "salt の取得が時刻の状態を変えないことの確認に失敗。"
        );

        unlock_with_prf(&mut table, handle, &PRF_SECRET).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            prf_salt(&table, handle),
            Err(INVALID_STATE),
            "解錠状態での salt の取得の拒否に失敗。"
        );
        table.destroy(handle).map_err(|code| format!("{code:?}"))?;
        assert_eq!(
            prf_salt(&table, handle),
            Err(INVALID_STATE),
            "破棄したハンドルでの salt の取得の拒否に失敗。"
        );

        let without_prf = serialize(&vault_with_entry()?).map_err(|error| format!("{error}"))?;
        assert_eq!(
            saved_prf_salt(&without_prf)?,
            Err(INVALID_STATE),
            "Slot 1 が無い Vault での salt の取得の拒否に失敗。"
        );

        let vault = load_vault(&saved).map_err(|error| format!("{error}"))?;
        let Some(slot1) = vault.slots.iter().find(|slot| slot.slot_id() == 1).cloned() else {
            return Err(String::from("Slot 1 の取得に失敗。"));
        };
        let short = KekSlotEntry::new(1, slot1.kdf_kind(), vec![0u8; 10])
            .map_err(|error| format!("{error}"))?;
        let mut broken = vault.clone();
        replace_slot(&mut broken.slots, short);
        let mut duplicated = vault.clone();
        duplicated.slots.push(slot1);
        for (label, tampered) in [("形式が不正", broken), ("重複", duplicated)] {
            let bytes = serialize(&tampered).map_err(|error| format!("{error}"))?;
            assert_eq!(
                saved_prf_salt(&bytes)?,
                Err(INVALID_STATE),
                "Slot 1 が{label}の Vault での salt の取得の拒否に失敗。"
            );
        }
        Ok(())
    }
}
