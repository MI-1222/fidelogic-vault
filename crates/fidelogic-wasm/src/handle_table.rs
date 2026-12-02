//! # ハンドル表
//!
//! ホスト環境へは世代付きの不透明な整数だけを渡し、
//! 解錠の状態と DEK を表の中に保持するための部品である。
//!
//! ## Handle Layout
//!
//! ハンドルは `u32` で、下位 8 ビットが表の添字、上位 24 ビットが世代である。
//! 世代は 1 から始まるため、値 0 のハンドルは常に無効になる。
//! 破棄のたびに行の世代を進め、世代を使い切った行は以後使わない。
//! このため、破棄したハンドルが、後から開いたセッションを指すことは無い。
//!
//! ## State Transitions
//!
//! 状態は [`VaultState`] で表し、遷移は [`VaultEngine`] に任せる。
//! 表の操作の前後で観測できる状態は、`Locked` と `Unlocked` だけである。
//! 無効なハンドルと、状態に合わない操作は、[`WasmStatusCode::InvalidState`] で拒否する。
//!
//! ## Timing
//!
//! 行ごとに、無操作の経過、再認証からの経過、再認証の連続失敗数を持つ ([`RowTiming`])。
//! 時間は、ホストが [`HandleTable::elapse`] で渡す差分だけで進む。モジュールは時計を読まない。
//! 経過は `u64` の飽和加算で数え、巻き戻らない。時間に関する値は [`TimingConfig`] で表の全体に 1 つ持つ。
//!
//! - 無操作の経過が上限以上になった解錠状態の行は、施錠する (上限ちょうどで施錠)。
//! - 再認証 ([`HandleTable::reauth`]) は、解錠状態の行だけを受け付ける。成功すると再認証からの経過を 0 にする。
//!   失敗は原因によらず同じ結果で、連続失敗数が上限に達した行は施錠する。
//! - 特権操作 ([`HandleTable::privileged`]) は、再認証からの経過が窓未満の間だけ許可する。
//! - 成功した解錠、施錠、破棄は時刻の状態を初期に戻す。解錠状態の内容の利用の成功は、無操作の経過だけを 0 に戻す。
//!   拒否された入力と、解錠の失敗は、時刻の状態を変えない。
//!
//! ## Secret Placement
//!
//! セッションは施錠状態で登録するため、登録で DEK が複写されることは無い。
//! 解錠した DEK は、表の中の状態機械が保持する。
//! 破棄では状態機械を取り出さず、行の中で破棄する。
//! DEK は [`VaultEngine`] の `Drop` がその場でゼロ消去する。
//!
//! 本モジュールは `unsafe` とポインタを扱わない。
//!
//! ## Formal Model
//!
//! 表の形式モデルは `proofs/Theories/HandleTableFsm.v` である。
//! 時間と権限を加えたモデルは `proofs/Theories/TimedHandleTableFsm.v` である。
//! モデルは手書きである。本モジュールとの一致は、テストで確かめる。
//! テストは `proofs/Theories/HandleTableGolden.v` と `proofs/Theories/TimedHandleTableGolden.v` のベクタを読み込み、
//! 出力と状態を照合する。遷移を変える場合は、モデルとベクタも合わせて直すこと。
//!
//! モデルと違う点は次のとおりである。ベクタは観測できる出力と時刻の状態だけを照合するため、どちらも影響しない。
//!
//! - 時刻の状態は、モデルでは表と同じ長さの別の列で持つが、本モジュールでは行のセッションに持たせる。
//! - 特権操作の中身が失敗した場合は、時刻の状態を変えない。モデルは操作の中身を持たず、許可されるかどうかだけを扱う。

use fidelogic_core::envelope::{DEK_LEN, VaultEngine, VaultState};
use fidelogic_core::error::VaultError;
use fidelogic_core::zeroize::SecretBytes;

use crate::WasmStatusCode;

/// 同時に開けるセッションの数。
pub(crate) const MAX_SESSIONS: usize = 8;

/// ハンドルのうち、表の添字に使う下位のビット数。
const INDEX_BITS: u32 = 8;
/// ハンドルから添字を取り出すマスク。
const INDEX_MASK: u32 = (1 << INDEX_BITS) - 1;
/// ハンドルに収まる世代の最大値。
const MAX_GENERATION: u32 = u32::MAX >> INDEX_BITS;
/// 世代を使い切り、以後使わない行を表す値。
const RETIRED_GENERATION: u32 = 0;

/// ホスト環境へ渡すセッションの識別子。
///
/// 任意の整数から作れる。表のどのセッションも指さない値は、表の操作が拒否する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionHandle(u32);

impl SessionHandle {
    /// ホスト環境から受け取った整数をハンドルとして扱う。
    pub(crate) const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// ホスト環境へ渡す整数値。
    pub(crate) const fn as_raw(self) -> u32 {
        self.0
    }

    /// `index` の行の `generation` 世代を指すハンドルを作る。
    ///
    /// `index` は 256 未満、`generation` は [`MAX_GENERATION`] 以下であること。
    const fn from_parts(index: usize, generation: u32) -> Self {
        Self((generation << INDEX_BITS) | (index as u32 & INDEX_MASK))
    }

    /// 表の添字。
    const fn index(self) -> usize {
        (self.0 & INDEX_MASK) as usize
    }

    /// 世代。
    const fn generation(self) -> u32 {
        self.0 >> INDEX_BITS
    }
}

/// 時間に関する設定。値は表の全体に 1 つ持ち、単位はホストが [`HandleTable::elapse`] で渡す時間の単位と同じである。
///
/// 上限と窓と失敗の上限は、いずれも 1 以上である。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TimingConfig {
    /// 無操作の経過がこの値以上になった解錠状態の行を施錠する。
    idle_limit: u64,
    /// 再認証からの経過がこの値未満の間だけ、特権操作を許可する。
    reauth_window: u64,
    /// 再認証の連続失敗数がこの値以上になった行を施錠する。
    failure_limit: u32,
    /// 特権操作の許可で、再認証を使い切るかどうか。
    single_use: bool,
}

impl TimingConfig {
    /// 設定が呼ばれる前の既定。
    ///
    /// 無操作の上限は `u64` の最大値で、経過の通知が飽和しない限り自動施錠は起きない。
    pub(crate) const DEFAULT: Self = Self {
        idle_limit: u64::MAX,
        reauth_window: 60_000,
        failure_limit: 5,
        single_use: false,
    };

    /// 設定を作る。上限、窓、失敗の上限のいずれかが 0 の場合は `None`。
    pub(crate) const fn new(
        idle_limit: u64,
        reauth_window: u64,
        failure_limit: u32,
        single_use: bool,
    ) -> Option<Self> {
        if idle_limit == 0 || reauth_window == 0 || failure_limit == 0 {
            return None;
        }
        Some(Self {
            idle_limit,
            reauth_window,
            failure_limit,
            single_use,
        })
    }
}

/// 行ごとの時刻の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RowTiming {
    /// 最後の操作からの経過。
    idle_elapsed: u64,
    /// 最後の再認証の成功からの経過。再認証が無い、または使い切った場合は `None`。
    reauth_elapsed: Option<u64>,
    /// 再認証の連続失敗数。
    failure_count: u32,
}

impl RowTiming {
    /// 解錠の直後と、施錠している行の状態。
    const FRESH: Self = Self {
        idle_elapsed: 0,
        reauth_elapsed: None,
        failure_count: 0,
    };

    /// 無操作の経過だけを 0 に戻す。
    const fn touched(self) -> Self {
        Self {
            idle_elapsed: 0,
            ..self
        }
    }
}

/// 開いている 1 件の Vault の状態。
struct Session<T> {
    engine: VaultEngine,
    payload: T,
    timing: RowTiming,
}

impl<T> Session<T> {
    /// 解錠状態のセッションを施錠し、時刻の状態を初期に戻す。
    ///
    /// 施錠できない場合は、DEK を消去して施錠状態へ戻す。
    fn force_lock(&mut self) {
        if self.engine.lock().is_err() {
            self.engine.emergency_zeroize();
            // 再初期化の失敗は、状態機械が `Zeroized` のまま残るだけで、DEK は既に消えている。
            let _ = self.engine.reset();
        }
        self.timing = RowTiming::FRESH;
    }
}

/// 表の 1 行。
struct Row<T> {
    /// 使用中の行では発行済みのハンドルの世代、空きの行では次に発行する世代。
    /// [`RETIRED_GENERATION`] の行は使わない。
    generation: u32,
    session: Option<Session<T>>,
}

impl<T> Row<T> {
    const fn vacant() -> Self {
        Self {
            generation: 1,
            session: None,
        }
    }

    /// 新しいセッションを登録できる行かどうか。
    const fn is_available(&self) -> bool {
        self.session.is_none() && self.generation != RETIRED_GENERATION
    }
}

#[cfg_attr(doc, aquamarine::aquamarine)]
/// 最大 `N` 件のセッションを保持する固定長の表。
///
/// `T` はセッションごとの付随データである。ヒープの確保は行わない。
///
/// ```mermaid
/// stateDiagram-v2
///   [*] --> Vacant
///   Vacant --> Locked: open （空いている添字の最小の行）
///   Locked --> Unlocked: unlock （認証成功）
///   Locked --> Locked: unlock （認証失敗）
///   Unlocked --> Locked: lock
///   Locked --> Vacant: destroy （世代を進める）
///   Unlocked --> Vacant: destroy （DEKを消去して世代を進める）
///   Locked --> Retired: destroy （最後の世代）
///   Unlocked --> Retired: destroy （最後の世代）
/// ```
pub(crate) struct HandleTable<T, const N: usize> {
    rows: [Row<T>; N],
    config: TimingConfig,
}

impl<T, const N: usize> HandleTable<T, N> {
    /// すべての行が空きの表を作る。`N` が 256 を超える場合はコンパイルできない。
    pub(crate) const fn new() -> Self {
        const {
            assert!(
                N <= 1 << INDEX_BITS,
                "表の行数がハンドルの添字の範囲を超えています。"
            );
        }
        Self {
            rows: [const { Row::vacant() }; N],
            config: TimingConfig::DEFAULT,
        }
    }

    /// 施錠状態の状態機械と付随データを、空いている行のうち添字が最小のものに登録する。
    ///
    /// # Errors
    ///
    /// 次の場合は [`WasmStatusCode::InvalidState`] を返し、`engine` と `payload` を破棄する。
    /// 表は変化しない。
    ///
    /// - `engine` が `Locked` でない場合。
    /// - 使える行が無い場合 (すべて使用中か、世代を使い切っている)。
    pub(crate) fn open(
        &mut self,
        engine: VaultEngine,
        payload: T,
    ) -> Result<SessionHandle, WasmStatusCode> {
        if !engine.state().is_locked() {
            return Err(WasmStatusCode::InvalidState);
        }
        let (index, row) = self
            .rows
            .iter_mut()
            .enumerate()
            .find(|(_, row)| row.is_available())
            .ok_or(WasmStatusCode::InvalidState)?;
        row.session = Some(Session {
            engine,
            payload,
            timing: RowTiming::FRESH,
        });
        Ok(SessionHandle::from_parts(index, row.generation))
    }

    /// セッションの状態を返す。
    ///
    /// # Errors
    ///
    /// `handle` が無効な場合は [`WasmStatusCode::InvalidState`]。
    pub(crate) fn state(&self, handle: SessionHandle) -> Result<VaultState, WasmStatusCode> {
        self.rows
            .get(handle.index())
            .filter(|row| row.generation == handle.generation())
            .and_then(|row| row.session.as_ref())
            .map(|session| session.engine.state())
            .ok_or(WasmStatusCode::InvalidState)
    }

    /// 施錠状態のセッションを、`authenticate` で解錠する。
    ///
    /// `authenticate` は、状態機械を `Unlocked` にして `Ok` を返すと成功になる。
    /// 解錠に続く検査 (エントリの認証など) もこの中で行い、失敗した場合は `Err` を返す。
    /// 失敗した場合は、状態機械がどの状態で止まっていても、DEK を消去して `Locked` へ戻す。
    /// 付随データは戻さないため、失敗する場合に秘密を残さないことは `authenticate` の責任である。
    ///
    /// # Errors
    ///
    /// - `handle` が無効な場合と、`Locked` でない場合は [`WasmStatusCode::InvalidState`]。
    ///   `authenticate` は呼ばない。
    /// - `authenticate` が `Err` を返した場合と、状態機械を `Unlocked` にしなかった場合は、
    ///   原因によらず [`WasmStatusCode::AuthenticationFailed`]。
    pub(crate) fn unlock(
        &mut self,
        handle: SessionHandle,
        authenticate: impl FnOnce(&mut VaultEngine, &mut T) -> Result<(), VaultError>,
    ) -> Result<(), WasmStatusCode> {
        let session = self.session_mut(handle)?;
        if !session.engine.state().is_locked() {
            return Err(WasmStatusCode::InvalidState);
        }
        let result = authenticate(&mut session.engine, &mut session.payload);
        if result.is_ok() && session.engine.state().is_unlocked() {
            session.timing = RowTiming::FRESH;
            return Ok(());
        }
        // どの状態からでも DEK を消去して隔離し、再初期化して施錠状態へ戻す。
        session.engine.emergency_zeroize();
        session
            .engine
            .reset()
            .map_err(|_| WasmStatusCode::InvalidState)?;
        Err(WasmStatusCode::AuthenticationFailed)
    }

    /// 解錠状態のセッションを施錠し、DEK を消去する。
    ///
    /// # Errors
    ///
    /// `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
    pub(crate) fn lock(&mut self, handle: SessionHandle) -> Result<(), WasmStatusCode> {
        let session = self.session_mut(handle)?;
        session
            .engine
            .lock()
            .map_err(|_| WasmStatusCode::InvalidState)?;
        session.timing = RowTiming::FRESH;
        Ok(())
    }

    /// 解錠状態のセッションの DEK と付随データを、`operation` に渡す。
    ///
    /// エントリの参照や保存など、解錠済みであることを前提とする操作に使う。
    /// 呼び出しが受け付けられると、無操作の経過を 0 に戻す。`operation` の結果は問わない。
    ///
    /// # Errors
    ///
    /// `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
    /// `operation` は呼ばない。
    pub(crate) fn with_unlocked<R>(
        &mut self,
        handle: SessionHandle,
        operation: impl FnOnce(&SecretBytes<DEK_LEN>, &mut T) -> R,
    ) -> Result<R, WasmStatusCode> {
        let Session {
            engine,
            payload,
            timing,
        } = self.session_mut(handle)?;
        let dek = engine.dek().map_err(|_| WasmStatusCode::InvalidState)?;
        *timing = timing.touched();
        Ok(operation(dek, payload))
    }

    /// 施錠状態のセッションの状態機械と付随データを、読み取りだけの `operation` に渡す。
    ///
    /// 解錠の前に、スロットの公開情報 (秘密ではない値) を読むために使う。
    /// 時刻の状態は変えない。施錠状態の行は無操作の経過を数えないため。
    ///
    /// # Errors
    ///
    /// `handle` が無効な場合と、`Locked` でない場合は [`WasmStatusCode::InvalidState`]。
    /// `operation` は呼ばない。
    pub(crate) fn with_locked<R>(
        &self,
        handle: SessionHandle,
        operation: impl FnOnce(&VaultEngine, &T) -> R,
    ) -> Result<R, WasmStatusCode> {
        let session = self
            .rows
            .get(handle.index())
            .filter(|row| row.generation == handle.generation())
            .and_then(|row| row.session.as_ref())
            .filter(|session| session.engine.state().is_locked())
            .ok_or(WasmStatusCode::InvalidState)?;
        Ok(operation(&session.engine, &session.payload))
    }

    /// 時間に関する設定を置き換える。
    ///
    /// 時刻の状態は設定を前提に保たれるため、開いているセッションがある間は変えられない。
    ///
    /// # Errors
    ///
    /// 使用中の行がある場合は [`WasmStatusCode::InvalidState`]。設定は変わらない。
    pub(crate) fn set_config(&mut self, config: TimingConfig) -> Result<(), WasmStatusCode> {
        if self.rows.iter().any(|row| row.session.is_some()) {
            return Err(WasmStatusCode::InvalidState);
        }
        self.config = config;
        Ok(())
    }

    /// 経過時間 `delta` を全行に加え、無操作の経過が上限以上になった解錠状態の行を施錠する。
    ///
    /// 加算は `u64` の飽和加算である。施錠状態の行と空きの行は変わらない。
    pub(crate) fn elapse(&mut self, delta: u64) {
        let idle_limit = self.config.idle_limit;
        for session in self.rows.iter_mut().filter_map(|row| row.session.as_mut()) {
            if !session.engine.state().is_unlocked() {
                continue;
            }
            let idle_elapsed = session.timing.idle_elapsed.saturating_add(delta);
            if idle_elapsed >= idle_limit {
                session.force_lock();
            } else {
                session.timing = RowTiming {
                    idle_elapsed,
                    reauth_elapsed: session
                        .timing
                        .reauth_elapsed
                        .map(|elapsed| elapsed.saturating_add(delta)),
                    failure_count: session.timing.failure_count,
                };
            }
        }
    }

    /// 解錠状態の全行を施錠し、全行の時刻の状態を初期に戻す。
    ///
    /// セッションが無い表でも成功する。
    pub(crate) fn lock_all(&mut self) {
        for session in self.rows.iter_mut().filter_map(|row| row.session.as_mut()) {
            if session.engine.state().is_unlocked() {
                session.force_lock();
            }
            session.timing = RowTiming::FRESH;
        }
    }

    /// 解錠状態のセッションを、`verify` による資格情報の照合で再認証する。
    ///
    /// `verify` は、解錠状態の状態機械と付随データを読むだけで、照合に成功すると `Ok` を返す。
    /// 成功すると、再認証からの経過を 0 にし、無操作の経過と連続失敗数を 0 に戻す。
    /// 失敗は原因によらず同じ結果で、連続失敗数を 1 増やす。増やした値が上限以上になると、セッションを施錠する。
    ///
    /// # Errors
    ///
    /// - `handle` が無効な場合と、`Unlocked` でない場合は [`WasmStatusCode::InvalidState`]。
    ///   `verify` は呼ばず、時刻の状態は変わらない。
    /// - `verify` が `Err` を返した場合は、原因によらず [`WasmStatusCode::AuthenticationFailed`]。
    pub(crate) fn reauth(
        &mut self,
        handle: SessionHandle,
        verify: impl FnOnce(&VaultEngine, &T) -> Result<(), VaultError>,
    ) -> Result<(), WasmStatusCode> {
        let failure_limit = self.config.failure_limit;
        let session = self.session_mut(handle)?;
        if !session.engine.state().is_unlocked() {
            return Err(WasmStatusCode::InvalidState);
        }
        if verify(&session.engine, &session.payload).is_ok() {
            session.timing = RowTiming {
                idle_elapsed: 0,
                reauth_elapsed: Some(0),
                failure_count: 0,
            };
            return Ok(());
        }
        let failure_count = session.timing.failure_count.saturating_add(1);
        if failure_count >= failure_limit {
            session.force_lock();
        } else {
            session.timing.failure_count = failure_count;
        }
        Err(WasmStatusCode::AuthenticationFailed)
    }

    /// 再認証が有効な解錠状態のセッションに対して、特権操作 `operation` を実行する。
    ///
    /// 再認証からの経過が窓未満の間だけ許可する。`operation` が `Ok` を返すと、無操作の経過を 0 に戻し、
    /// 1 回で使い切る設定では再認証を失効させる。`operation` が `Err` を返した場合は、時刻の状態を変えない。
    ///
    /// # Errors
    ///
    /// - `handle` が無効な場合、`Unlocked` でない場合、再認証が無い場合、再認証が窓の外の場合は、
    ///   [`WasmStatusCode::InvalidState`]。`operation` は呼ばず、時刻の状態は変わらない。
    /// - `operation` が返した `Err`。
    pub(crate) fn privileged<R>(
        &mut self,
        handle: SessionHandle,
        operation: impl FnOnce(&mut VaultEngine, &mut T) -> Result<R, WasmStatusCode>,
    ) -> Result<R, WasmStatusCode> {
        let TimingConfig {
            reauth_window,
            single_use,
            ..
        } = self.config;
        let session = self.session_mut(handle)?;
        if !session.engine.state().is_unlocked() {
            return Err(WasmStatusCode::InvalidState);
        }
        let elapsed = session
            .timing
            .reauth_elapsed
            .filter(|&elapsed| elapsed < reauth_window)
            .ok_or(WasmStatusCode::InvalidState)?;
        let result = operation(&mut session.engine, &mut session.payload)?;
        session.timing = RowTiming {
            idle_elapsed: 0,
            reauth_elapsed: if single_use { None } else { Some(elapsed) },
            failure_count: session.timing.failure_count,
        };
        Ok(result)
    }

    /// セッションを状態によらず破棄し、行の世代を進める。
    ///
    /// 状態機械と付随データを、行の中で破棄する。
    ///
    /// # Errors
    ///
    /// `handle` が無効な場合 (二重の破棄を含む) は [`WasmStatusCode::InvalidState`]。
    pub(crate) fn destroy(&mut self, handle: SessionHandle) -> Result<(), WasmStatusCode> {
        let row = self.row_mut(handle)?;
        // `take` は DEK を行の外へ複写しうるため使わない。代入で行の中の値を破棄すると、
        // `VaultEngine` の `Drop` が DEK をその場でゼロ消去する。
        row.session = None;
        row.generation = if row.generation < MAX_GENERATION {
            row.generation + 1
        } else {
            RETIRED_GENERATION
        };
        Ok(())
    }

    /// `handle` の添字の行の時刻の状態。世代と使用中かどうかは問わず、空きの行は初期の状態を返す。
    #[cfg(test)]
    pub(crate) fn timing(&self, handle: SessionHandle) -> RowTiming {
        self.rows
            .get(handle.index())
            .and_then(|row| row.session.as_ref())
            .map_or(RowTiming::FRESH, |session| session.timing)
    }

    /// `handle` が指す使用中の行。
    fn row_mut(&mut self, handle: SessionHandle) -> Result<&mut Row<T>, WasmStatusCode> {
        self.rows
            .get_mut(handle.index())
            .filter(|row| row.generation == handle.generation() && row.session.is_some())
            .ok_or(WasmStatusCode::InvalidState)
    }

    /// `handle` が指すセッション。
    fn session_mut(&mut self, handle: SessionHandle) -> Result<&mut Session<T>, WasmStatusCode> {
        self.row_mut(handle)?
            .session
            .as_mut()
            .ok_or(WasmStatusCode::InvalidState)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod golden;
    mod timed;
    mod timed_golden;
    mod vector_reader;

    use alloc::boxed::Box;
    use alloc::collections::BTreeSet;
    use alloc::rc::Rc;
    use alloc::vec::Vec;
    use core::cell::Cell;

    use fidelogic_core::envelope::{KekSlots, SlotKind, SlotStatus};
    use fidelogic_core::error::{CryptoError, SystemError, TlvParseError};
    use proptest::prelude::*;

    const INVALID_STATE: WasmStatusCode = WasmStatusCode::InvalidState;
    const AUTH_FAILED: WasmStatusCode = WasmStatusCode::AuthenticationFailed;

    /// テストの付随データ。`id` でセッションを区別し、破棄された回数を数える。
    struct Payload {
        id: u8,
        drops: Rc<Cell<usize>>,
    }

    impl Payload {
        fn new(id: u8) -> Self {
            Self {
                id,
                drops: Rc::new(Cell::new(0)),
            }
        }
    }

    impl Drop for Payload {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    /// 全スロットが健全な、施錠状態の状態機械。
    fn locked_engine() -> VaultEngine {
        VaultEngine::new(KekSlots::new(
            SlotStatus::Valid,
            SlotStatus::Valid,
            SlotStatus::Valid,
        ))
    }

    /// 全バイトが `id` の DEK で解錠を完了させる。
    fn unlock_engine(engine: &mut VaultEngine, id: u8) -> Result<(), VaultError> {
        engine.start_unlock(SlotKind::Argon2id)?;
        engine.complete_unlock(SlotKind::Argon2id, &mut SecretBytes::new([id; DEK_LEN]))
    }

    /// 表への入力。遷移を入力と出力の組として記述するための型。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TableInput {
        /// 付随データの識別子が `id` のセッションを開く。
        Open { id: u8 },
        /// 解錠する。`authenticated` は認証の結果。
        Unlock {
            handle: SessionHandle,
            authenticated: bool,
        },
        /// 施錠する。
        Lock { handle: SessionHandle },
        /// 解錠中の内容を参照する。
        Access { handle: SessionHandle },
        /// 破棄する。
        Destroy { handle: SessionHandle },
    }

    /// 表からの出力。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TableOutput {
        /// 開いたセッションのハンドル。
        Opened(SessionHandle),
        /// 解錠、施錠、破棄の成功。
        Done,
        /// 参照した内容。DEK の先頭バイトと付随データの識別子。
        Observed { dek_byte: u8, id: u8 },
        /// 拒否した状態コード。
        Rejected(WasmStatusCode),
    }

    /// 入力を表に適用して、出力を返す。
    fn apply<const N: usize>(
        table: &mut HandleTable<Payload, N>,
        input: TableInput,
    ) -> TableOutput {
        let done = |result: Result<(), WasmStatusCode>| match result {
            Ok(()) => TableOutput::Done,
            Err(code) => TableOutput::Rejected(code),
        };
        match input {
            TableInput::Open { id } => match table.open(locked_engine(), Payload::new(id)) {
                Ok(handle) => TableOutput::Opened(handle),
                Err(code) => TableOutput::Rejected(code),
            },
            TableInput::Unlock {
                handle,
                authenticated,
            } => done(table.unlock(handle, |engine, payload| {
                if authenticated {
                    unlock_engine(engine, payload.id)
                } else {
                    engine.start_unlock(SlotKind::Argon2id)?;
                    engine.fail_unlock()?;
                    Err(VaultError::AuthenticationFailed)
                }
            })),
            TableInput::Lock { handle } => done(table.lock(handle)),
            TableInput::Access { handle } => {
                match table.with_unlocked(handle, |dek, payload| (dek.as_bytes()[0], payload.id)) {
                    Ok((dek_byte, id)) => TableOutput::Observed { dek_byte, id },
                    Err(code) => TableOutput::Rejected(code),
                }
            }
            TableInput::Destroy { handle } => done(table.destroy(handle)),
        }
    }

    /// 開くことに成功した場合のハンドル。
    fn open<const N: usize>(table: &mut HandleTable<Payload, N>, id: u8) -> SessionHandle {
        match apply(table, TableInput::Open { id }) {
            TableOutput::Opened(handle) => handle,
            other => panic!("セッションを開くことに失敗: {other:?}"),
        }
    }

    /// 解錠状態のセッションを開く。
    fn open_unlocked<const N: usize>(table: &mut HandleTable<Payload, N>, id: u8) -> SessionHandle {
        let handle = open(table, id);
        let unlock = TableInput::Unlock {
            handle,
            authenticated: true,
        };
        assert_eq!(apply(table, unlock), TableOutput::Done, "解錠に成功。");
        handle
    }

    /// 開く以外の全入力。
    fn session_inputs(handle: SessionHandle) -> [TableInput; 5] {
        [
            TableInput::Unlock {
                handle,
                authenticated: true,
            },
            TableInput::Unlock {
                handle,
                authenticated: false,
            },
            TableInput::Lock { handle },
            TableInput::Access { handle },
            TableInput::Destroy { handle },
        ]
    }

    #[test]
    fn test_handle_layout_is_index_low_generation_high() {
        for (index, generation, raw) in [
            (0usize, 1u32, 0x0000_0100u32),
            (7, 1, 0x0000_0107),
            (255, 2, 0x0000_02FF),
            (3, 0x00FF_FFFF, 0xFFFF_FF03),
        ] {
            let handle = SessionHandle::from_parts(index, generation);
            assert_eq!(handle.as_raw(), raw, "整数値の組み立てに成功。");
            let parsed = SessionHandle::from_raw(raw);
            assert_eq!(parsed, handle, "整数値からの復元に成功。");
            assert_eq!(parsed.index(), index, "添字の取り出しに成功。");
            assert_eq!(parsed.generation(), generation, "世代の取り出しに成功。");
        }
        assert_eq!(MAX_GENERATION, 0x00FF_FFFF, "世代の最大値の確認に成功。");
        assert_eq!(MAX_SESSIONS, 8, "セッション数の上限の確認に成功。");
    }

    #[test]
    fn test_open_uses_lowest_vacant_row_in_locked_state() {
        let mut table = HandleTable::<Payload, 3>::new();
        for index in 0..3u8 {
            let handle = open(&mut table, index);
            assert_eq!(
                handle,
                SessionHandle::from_parts(usize::from(index), 1),
                "添字の小さい行の割り当てに成功。"
            );
            assert_eq!(
                table.state(handle),
                Ok(VaultState::Locked),
                "施錠状態での登録に成功。"
            );
        }

        let middle = SessionHandle::from_parts(1, 1);
        assert_eq!(
            apply(&mut table, TableInput::Destroy { handle: middle }),
            TableOutput::Done,
            "中央の行の破棄に成功。"
        );
        assert_eq!(
            open(&mut table, 9),
            SessionHandle::from_parts(1, 2),
            "空いた行の世代を進めた再利用に成功。"
        );
    }

    #[test]
    fn test_open_rejects_engine_not_locked() {
        let mut unlocking = locked_engine();
        assert_eq!(unlocking.start_unlock(SlotKind::Argon2id), Ok(()));
        let mut unlocked = locked_engine();
        assert_eq!(unlock_engine(&mut unlocked, 1), Ok(()));
        let mut zeroized = locked_engine();
        zeroized.emergency_zeroize();

        let mut table = HandleTable::<Payload, 1>::new();
        for engine in [unlocking, unlocked, zeroized] {
            let state = engine.state();
            let payload = Payload::new(1);
            let drops = Rc::clone(&payload.drops);
            assert_eq!(
                table.open(engine, payload),
                Err(INVALID_STATE),
                "{state:?}の状態機械の拒否に成功。"
            );
            assert_eq!(drops.get(), 1, "拒否した付随データの破棄に成功。");
        }
        assert_eq!(
            open(&mut table, 2),
            SessionHandle::from_parts(0, 1),
            "拒否の後の表の不変に成功。"
        );
    }

    #[test]
    fn test_open_rejects_when_full() {
        let mut table = HandleTable::<Payload, MAX_SESSIONS>::new();
        let handles: Vec<SessionHandle> = (0..MAX_SESSIONS as u8)
            .map(|id| open_unlocked(&mut table, id))
            .collect();

        let payload = Payload::new(0xEE);
        let drops = Rc::clone(&payload.drops);
        assert_eq!(
            table.open(locked_engine(), payload),
            Err(INVALID_STATE),
            "満杯の表の拒否に成功。"
        );
        assert_eq!(drops.get(), 1, "拒否した付随データの破棄に成功。");

        for (id, &handle) in (0u8..).zip(&handles) {
            assert_eq!(
                apply(&mut table, TableInput::Access { handle }),
                TableOutput::Observed { dek_byte: id, id },
                "拒否の後の既存のセッションの保持に成功。"
            );
        }
    }

    #[test]
    fn test_zero_capacity_table_rejects_open() {
        let mut table = HandleTable::<Payload, 0>::new();
        assert_eq!(
            apply(&mut table, TableInput::Open { id: 1 }),
            TableOutput::Rejected(INVALID_STATE),
            "容量0の表の拒否に成功。"
        );
    }

    /// 行数の上限の表では、添字の全値を割り当てて、末尾の行も操作できる。
    #[test]
    fn test_maximum_capacity_table_uses_every_index() {
        let mut table = HandleTable::<Payload, 256>::new();
        let handles: Vec<SessionHandle> = (0..=u8::MAX).map(|id| open(&mut table, id)).collect();
        for (index, &handle) in handles.iter().enumerate() {
            assert_eq!(
                handle,
                SessionHandle::from_parts(index, 1),
                "添字{index}の割り当てに成功。"
            );
        }
        assert_eq!(
            apply(&mut table, TableInput::Open { id: 0 }),
            TableOutput::Rejected(INVALID_STATE),
            "満杯の表の拒否に成功。"
        );

        let last = SessionHandle::from_parts(255, 1);
        let unlock = TableInput::Unlock {
            handle: last,
            authenticated: true,
        };
        assert_eq!(apply(&mut table, unlock), TableOutput::Done, "解錠に成功。");
        assert_eq!(
            apply(&mut table, TableInput::Access { handle: last }),
            TableOutput::Observed {
                dek_byte: 255,
                id: 255
            },
            "末尾の行の参照に成功。"
        );
        assert_eq!(
            apply(&mut table, TableInput::Destroy { handle: last }),
            TableOutput::Done,
            "末尾の行の破棄に成功。"
        );
        assert_eq!(
            open(&mut table, 1),
            SessionHandle::from_parts(255, 2),
            "末尾の行の再利用に成功。"
        );
    }

    /// 施錠状態と解錠状態の行と、開く以外の全入力の組を確かめる。
    #[test]
    fn test_transition_table() {
        struct Transition {
            name: &'static str,
            unlocked: bool,
            input: fn(SessionHandle) -> TableInput,
            output: TableOutput,
            next: Option<VaultState>,
        }
        let unlock_ok = |handle| TableInput::Unlock {
            handle,
            authenticated: true,
        };
        let unlock_fail = |handle| TableInput::Unlock {
            handle,
            authenticated: false,
        };
        let lock = |handle| TableInput::Lock { handle };
        let access = |handle| TableInput::Access { handle };
        let destroy = |handle| TableInput::Destroy { handle };
        let rejected = TableOutput::Rejected(INVALID_STATE);
        let observed = TableOutput::Observed {
            dek_byte: 0x5A,
            id: 0x5A,
        };

        let cells = [
            Transition {
                name: "locked-unlock_ok",
                unlocked: false,
                input: unlock_ok,
                output: TableOutput::Done,
                next: Some(VaultState::Unlocked),
            },
            Transition {
                name: "locked-unlock_fail",
                unlocked: false,
                input: unlock_fail,
                output: TableOutput::Rejected(AUTH_FAILED),
                next: Some(VaultState::Locked),
            },
            Transition {
                name: "locked-lock",
                unlocked: false,
                input: lock,
                output: rejected,
                next: Some(VaultState::Locked),
            },
            Transition {
                name: "locked-access",
                unlocked: false,
                input: access,
                output: rejected,
                next: Some(VaultState::Locked),
            },
            Transition {
                name: "locked-destroy",
                unlocked: false,
                input: destroy,
                output: TableOutput::Done,
                next: None,
            },
            Transition {
                name: "unlocked-unlock_ok",
                unlocked: true,
                input: unlock_ok,
                output: rejected,
                next: Some(VaultState::Unlocked),
            },
            Transition {
                name: "unlocked-unlock_fail",
                unlocked: true,
                input: unlock_fail,
                output: rejected,
                next: Some(VaultState::Unlocked),
            },
            Transition {
                name: "unlocked-lock",
                unlocked: true,
                input: lock,
                output: TableOutput::Done,
                next: Some(VaultState::Locked),
            },
            Transition {
                name: "unlocked-access",
                unlocked: true,
                input: access,
                output: observed,
                next: Some(VaultState::Unlocked),
            },
            Transition {
                name: "unlocked-destroy",
                unlocked: true,
                input: destroy,
                output: TableOutput::Done,
                next: None,
            },
        ];

        for cell in cells {
            let mut table = HandleTable::<Payload, 2>::new();
            let handle = if cell.unlocked {
                open_unlocked(&mut table, 0x5A)
            } else {
                open(&mut table, 0x5A)
            };
            assert_eq!(
                apply(&mut table, (cell.input)(handle)),
                cell.output,
                "{}の出力の確認に成功。",
                cell.name
            );
            assert_eq!(
                table.state(handle),
                cell.next.ok_or(INVALID_STATE),
                "{}の次の状態の確認に成功。",
                cell.name
            );
        }
    }

    /// 無効なハンドルは、開く以外のすべての入力で拒否し、他のセッションを変えない。
    #[test]
    fn test_invalid_handles_are_rejected_for_every_input() {
        let mut table = HandleTable::<Payload, 3>::new();
        let live = open_unlocked(&mut table, 0x11);
        let destroyed = open_unlocked(&mut table, 0x22);
        assert_eq!(
            apply(&mut table, TableInput::Destroy { handle: destroyed }),
            TableOutput::Done,
            "破棄に成功。"
        );

        let invalid = [
            ("値0", SessionHandle::from_raw(0)),
            ("全ビット1", SessionHandle::from_raw(u32::MAX)),
            ("添字が範囲外", SessionHandle::from_parts(3, 1)),
            ("添字が255", SessionHandle::from_parts(255, 1)),
            ("世代0", SessionHandle::from_parts(0, 0)),
            ("世代が先", SessionHandle::from_parts(0, 2)),
            ("世代が最大", SessionHandle::from_parts(0, MAX_GENERATION)),
            ("未使用の行", SessionHandle::from_parts(2, 1)),
            ("破棄済み", destroyed),
            ("破棄済みの行の次の世代", SessionHandle::from_parts(1, 2)),
        ];
        for (name, handle) in invalid {
            for input in session_inputs(handle) {
                assert_eq!(
                    apply(&mut table, input),
                    TableOutput::Rejected(INVALID_STATE),
                    "{name}の{input:?}の拒否に成功。"
                );
            }
            assert_eq!(
                table.state(handle),
                Err(INVALID_STATE),
                "{name}の状態の参照の拒否に成功。"
            );
            assert_eq!(
                apply(&mut table, TableInput::Access { handle: live }),
                TableOutput::Observed {
                    dek_byte: 0x11,
                    id: 0x11
                },
                "{name}の後の他のセッションの保持に成功。"
            );
        }
    }

    /// 解錠できない状態では、認証の処理 (鍵導出) を呼ばない。
    #[test]
    fn test_unlock_does_not_authenticate_unless_locked() {
        let mut table = HandleTable::<Payload, 1>::new();
        let handle = open_unlocked(&mut table, 1);
        for handle in [handle, SessionHandle::from_parts(0, 2)] {
            let mut calls = 0;
            let result = table.unlock(handle, |_, _| {
                calls += 1;
                Ok(())
            });
            assert_eq!(result, Err(INVALID_STATE), "解錠の拒否に成功。");
            assert_eq!(calls, 0, "認証の処理を呼ばないことの確認に成功。");
        }
    }

    /// 解錠の失敗は、原因と状態機械の止まった位置によらず認証の失敗にして、施錠状態へ戻す。
    #[test]
    fn test_unlock_failure_is_uniform_and_returns_to_locked() {
        type Authenticate = Box<dyn FnOnce(&mut VaultEngine) -> Result<(), VaultError>>;

        let mut cases: Vec<(&str, Authenticate)> = Vec::new();
        for error in [
            VaultError::Parse(TlvParseError::InvalidFormat),
            VaultError::Crypto(CryptoError::AeadDecryptionFailed),
            VaultError::System(SystemError::EntropySourceFailed),
            VaultError::SlotNotFound,
            VaultError::InvalidState,
            VaultError::AuthenticationFailed,
            VaultError::RollbackDetected,
        ] {
            cases.push(("開始前の失敗", Box::new(move |_| Err(error))));
        }
        cases.push((
            "解錠の途中の失敗",
            Box::new(|engine| {
                engine.start_unlock(SlotKind::Argon2id)?;
                Err(VaultError::AuthenticationFailed)
            }),
        ));
        cases.push((
            "解錠の後の失敗",
            Box::new(|engine| {
                unlock_engine(engine, 0x77)?;
                Err(VaultError::Parse(TlvParseError::InvalidFormat))
            }),
        ));
        cases.push((
            "ゼロ消去の後の失敗",
            Box::new(|engine| {
                engine.emergency_zeroize();
                Err(VaultError::AuthenticationFailed)
            }),
        ));
        cases.push(("解錠せずに成功", Box::new(|_| Ok(()))));
        cases.push((
            "解錠の途中で成功",
            Box::new(|engine| engine.start_unlock(SlotKind::Argon2id)),
        ));
        cases.push((
            "ゼロ消去の状態で成功",
            Box::new(|engine| {
                engine.emergency_zeroize();
                Ok(())
            }),
        ));

        for (name, authenticate) in cases {
            let mut table = HandleTable::<Payload, 1>::new();
            let handle = open(&mut table, 3);
            assert_eq!(
                table.unlock(handle, |engine, _| authenticate(engine)),
                Err(AUTH_FAILED),
                "{name}の認証の失敗への一様化に成功。"
            );
            assert_eq!(
                table.state(handle),
                Ok(VaultState::Locked),
                "{name}の後の施錠状態への復帰に成功。"
            );
            assert!(
                table.rows[0]
                    .session
                    .as_ref()
                    .is_some_and(|session| session.engine.is_safe_state()),
                "{name}の後のDEKの消去に成功。"
            );
            let retry = TableInput::Unlock {
                handle,
                authenticated: true,
            };
            assert_eq!(
                apply(&mut table, retry),
                TableOutput::Done,
                "{name}の後の再解錠に成功。"
            );
        }
    }

    #[test]
    fn test_with_unlocked_can_update_payload() {
        let mut table = HandleTable::<Payload, 1>::new();
        let handle = open_unlocked(&mut table, 4);
        assert_eq!(
            table.with_unlocked(handle, |_, payload| payload.id = 5),
            Ok(()),
            "付随データの更新に成功。"
        );
        assert_eq!(
            apply(&mut table, TableInput::Access { handle }),
            TableOutput::Observed { dek_byte: 4, id: 5 },
            "更新の保持に成功。"
        );
    }

    #[test]
    fn test_with_locked_reads_only_locked_sessions_and_keeps_timing() {
        let mut table = HandleTable::<Payload, 1>::new();
        let handle = match table.open(locked_engine(), Payload::new(8)) {
            Ok(handle) => handle,
            Err(code) => panic!("セッションを開くことに失敗: {code:?}"),
        };
        assert_eq!(
            table.with_locked(handle, |engine, payload| (engine.state(), payload.id)),
            Ok((VaultState::Locked, 8)),
            "施錠状態の読み取りに成功。"
        );
        assert_eq!(
            table.timing(handle),
            RowTiming::FRESH,
            "読み取りが時刻の状態を変えないことの確認に成功。"
        );
        assert_eq!(
            table.unlock(handle, |engine, _| unlock_engine(engine, 8)),
            Ok(()),
            "解錠に成功。"
        );
        assert_eq!(
            table.with_locked(handle, |_, payload| payload.id),
            Err(WasmStatusCode::InvalidState),
            "解錠状態の読み取りの拒否に成功。"
        );
        assert_eq!(table.destroy(handle), Ok(()), "破棄に成功。");
        assert_eq!(
            table.with_locked(handle, |_, payload| payload.id),
            Err(WasmStatusCode::InvalidState),
            "破棄したハンドルの読み取りの拒否に成功。"
        );
    }

    #[test]
    fn test_destroy_drops_payload_exactly_once() {
        for unlocked in [false, true] {
            let mut table = HandleTable::<Payload, 1>::new();
            let payload = Payload::new(6);
            let drops = Rc::clone(&payload.drops);
            let handle = match table.open(locked_engine(), payload) {
                Ok(handle) => handle,
                Err(code) => panic!("セッションを開くことに失敗: {code:?}"),
            };
            if unlocked {
                assert_eq!(
                    table.unlock(handle, |engine, _| unlock_engine(engine, 6)),
                    Ok(()),
                    "解錠に成功。"
                );
            }
            assert_eq!(drops.get(), 0, "破棄前の保持に成功。");
            assert_eq!(table.destroy(handle), Ok(()), "破棄に成功。");
            assert_eq!(drops.get(), 1, "付随データの破棄に成功。");
            assert_eq!(
                table.destroy(handle),
                Err(INVALID_STATE),
                "二重の破棄の拒否に成功。"
            );
            assert_eq!(drops.get(), 1, "二重の破棄をしないことの確認に成功。");
        }
    }

    /// 破棄した行を再利用しても、古いハンドルは新しいセッションに届かない。
    #[test]
    fn test_stale_handle_does_not_reach_reused_row() {
        let mut table = HandleTable::<Payload, 1>::new();
        let mut stale = Vec::new();
        for id in 0..4u8 {
            let handle = open_unlocked(&mut table, id);
            for &old in &stale {
                for input in session_inputs(old) {
                    assert_eq!(
                        apply(&mut table, input),
                        TableOutput::Rejected(INVALID_STATE),
                        "古いハンドルの{input:?}の拒否に成功。"
                    );
                }
            }
            assert_eq!(
                apply(&mut table, TableInput::Access { handle }),
                TableOutput::Observed { dek_byte: id, id },
                "新しいハンドルの参照に成功。"
            );
            assert_eq!(
                apply(&mut table, TableInput::Destroy { handle }),
                TableOutput::Done,
                "破棄に成功。"
            );
            stale.push(handle);
        }
    }

    #[test]
    fn test_exhausted_row_is_retired() {
        let mut table = HandleTable::<Payload, 2>::new();
        table.rows[0].generation = MAX_GENERATION - 1;

        let before_last = open(&mut table, 1);
        assert_eq!(
            before_last,
            SessionHandle::from_parts(0, MAX_GENERATION - 1),
            "最後の1つ前の世代の割り当てに成功。"
        );
        assert_eq!(table.destroy(before_last), Ok(()), "破棄に成功。");
        let last = open(&mut table, 2);
        assert_eq!(
            last,
            SessionHandle::from_parts(0, MAX_GENERATION),
            "最後の世代の割り当てに成功。"
        );
        assert_eq!(table.destroy(last), Ok(()), "破棄に成功。");

        assert_eq!(
            open(&mut table, 3),
            SessionHandle::from_parts(1, 1),
            "世代を使い切った行を飛ばす割り当てに成功。"
        );
        assert_eq!(
            apply(&mut table, TableInput::Open { id: 4 }),
            TableOutput::Rejected(INVALID_STATE),
            "使える行が無い表の拒否に成功。"
        );
        for handle in [
            before_last,
            last,
            SessionHandle::from_parts(0, 0),
            SessionHandle::from_parts(0, 1),
        ] {
            for input in session_inputs(handle) {
                assert_eq!(
                    apply(&mut table, input),
                    TableOutput::Rejected(INVALID_STATE),
                    "使い切った行の{input:?}の拒否に成功。"
                );
            }
        }
    }

    /// プロパティテストの 1 手。`target` は発行済みのハンドルの選び方を表す。
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Open,
        Unlock { target: Target, authenticated: bool },
        Lock { target: Target },
        Access { target: Target },
        Destroy { target: Target },
    }

    /// 操作の対象のハンドルの選び方。
    #[derive(Debug, Clone, Copy)]
    enum Target {
        /// 発行済みのハンドルのうち、新しい順で数えたもの。
        Issued(usize),
        /// 任意の整数値。
        Raw(u32),
    }

    fn target_strategy() -> impl Strategy<Value = Target> {
        prop_oneof![
            8 => (0usize..6).prop_map(Target::Issued),
            1 => any::<u32>().prop_map(Target::Raw),
            // 表の添字の近くの値。有効なハンドルと取り違えやすい。
            // 世代は、最初の付近と、使い切る直前の付近の両方から選ぶ。
            1 => (0u32..5, prop_oneof![0u32..5, MAX_GENERATION - 3..=MAX_GENERATION])
                .prop_map(|(index, generation)| Target::Raw((generation << 8) | index)),
        ]
    }

    fn step_strategy() -> impl Strategy<Value = Step> {
        prop_oneof![
            3 => Just(Step::Open),
            3 => (target_strategy(), any::<bool>()).prop_map(|(target, authenticated)| {
                Step::Unlock {
                    target,
                    authenticated,
                }
            }),
            1 => target_strategy().prop_map(|target| Step::Lock { target }),
            2 => target_strategy().prop_map(|target| Step::Access { target }),
            2 => target_strategy().prop_map(|target| Step::Destroy { target }),
        ]
    }

    /// 参照モデルの 1 件のセッション。
    #[derive(Debug, Clone, Copy)]
    struct ModelSession {
        handle: SessionHandle,
        id: u8,
        unlocked: bool,
    }

    /// 参照モデルの 1 行。
    #[derive(Debug, Clone, Copy)]
    struct ModelRow {
        /// この行でこれから破棄できる回数。0 の行は使わない。
        remaining: u32,
        session: Option<ModelSession>,
    }

    /// `handle` が指す生きたセッションを持つ行。
    fn model_row(rows: &mut [ModelRow], handle: SessionHandle) -> Option<&mut ModelRow> {
        rows.iter_mut()
            .find(|row| row.session.is_some_and(|session| session.handle == handle))
    }

    proptest! {
        /// 任意の操作列で出力と状態が参照モデルに一致し、ハンドルは再発行されない。
        #[test]
        fn prop_operation_sequences_follow_model(
            // 各行の残りの回数。小さい値で、世代を使い切る場合を通す。
            remaining in prop::array::uniform3(prop_oneof![1u32..4, Just(MAX_GENERATION)]),
            steps in prop::collection::vec(step_strategy(), 0..200),
        ) {
            let mut table = HandleTable::<Payload, 3>::new();
            for (row, count) in table.rows.iter_mut().zip(remaining) {
                row.generation = MAX_GENERATION - (count - 1);
            }
            let mut model = remaining.map(|remaining| ModelRow {
                remaining,
                session: None,
            });
            let mut issued: Vec<SessionHandle> = Vec::new();
            let mut seen = BTreeSet::new();
            let mut next_id = 0u8;
            let rejected = TableOutput::Rejected(INVALID_STATE);

            for step in steps {
                let resolve = |target: Target| match target {
                    Target::Issued(back) => issued
                        .iter()
                        .rev()
                        .nth(back)
                        .copied()
                        .unwrap_or(SessionHandle::from_raw(0)),
                    Target::Raw(raw) => SessionHandle::from_raw(raw),
                };
                let input = match step {
                    Step::Open => {
                        next_id = next_id.wrapping_add(1);
                        TableInput::Open { id: next_id }
                    }
                    Step::Unlock { target, authenticated } => TableInput::Unlock {
                        handle: resolve(target),
                        authenticated,
                    },
                    Step::Lock { target } => TableInput::Lock { handle: resolve(target) },
                    Step::Access { target } => TableInput::Access { handle: resolve(target) },
                    Step::Destroy { target } => TableInput::Destroy { handle: resolve(target) },
                };

                let expected = match input {
                    TableInput::Open { id } => {
                        let vacancy = model
                            .iter_mut()
                            .enumerate()
                            .find(|(_, row)| row.session.is_none() && row.remaining > 0);
                        match vacancy {
                            Some((index, row)) => {
                                let generation = MAX_GENERATION - (row.remaining - 1);
                                let handle = SessionHandle::from_parts(index, generation);
                                row.session = Some(ModelSession {
                                    handle,
                                    id,
                                    unlocked: false,
                                });
                                prop_assert!(seen.insert(handle.as_raw()), "ハンドルの再発行。");
                                issued.push(handle);
                                TableOutput::Opened(handle)
                            }
                            None => rejected,
                        }
                    }
                    TableInput::Unlock { handle, authenticated } => {
                        match model_row(&mut model, handle).and_then(|row| row.session.as_mut()) {
                            Some(session) if !session.unlocked => {
                                session.unlocked = authenticated;
                                if authenticated {
                                    TableOutput::Done
                                } else {
                                    TableOutput::Rejected(AUTH_FAILED)
                                }
                            }
                            _ => rejected,
                        }
                    }
                    TableInput::Lock { handle } => {
                        match model_row(&mut model, handle).and_then(|row| row.session.as_mut()) {
                            Some(session) if session.unlocked => {
                                session.unlocked = false;
                                TableOutput::Done
                            }
                            _ => rejected,
                        }
                    }
                    TableInput::Access { handle } => {
                        match model_row(&mut model, handle).and_then(|row| row.session) {
                            Some(session) if session.unlocked => TableOutput::Observed {
                                dek_byte: session.id,
                                id: session.id,
                            },
                            _ => rejected,
                        }
                    }
                    TableInput::Destroy { handle } => match model_row(&mut model, handle) {
                        Some(row) => {
                            row.session = None;
                            row.remaining -= 1;
                            TableOutput::Done
                        }
                        None => rejected,
                    },
                };
                prop_assert_eq!(apply(&mut table, input), expected, "入力: {:?}", input);

                // 発行した全ハンドルの観測できる状態が、参照モデルと一致する。
                for &handle in &issued {
                    let session = model_row(&mut model, handle).and_then(|row| row.session);
                    let state = match session {
                        Some(session) if session.unlocked => Ok(VaultState::Unlocked),
                        Some(_) => Ok(VaultState::Locked),
                        None => Err(INVALID_STATE),
                    };
                    prop_assert_eq!(table.state(handle), state, "対象: {:?}", handle);
                }
            }
        }
    }
}
