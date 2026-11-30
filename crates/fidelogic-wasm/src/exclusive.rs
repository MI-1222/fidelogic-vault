//! # 待たない排他
//!
//! 静的変数に置く値を、一度に 1 つの呼び出しだけが変更できるようにする部品である。
//!
//! ## Behavior
//!
//! [`TryLock::try_lock`] は、ロックが空いていれば取得し、使用中であれば待たずに `None` を返す。
//! Wasm は単一スレッドで動くため、使用中になるのは、ロックを保持したままの処理から
//! 同じ値を使うエクスポートが呼ばれた場合 (ホストの関数からの再入) に限られる。
//! この場合に待つと、ロックが解放されないまま止まるため、待たずに拒否する。
//! ネイティブでは複数のスレッドから呼べるが、使用中の呼び出しは同じく拒否する。
//!
//! ロックの保持は [`TryLockGuard`] の生存期間で表し、破棄で解放する。
//! ガードは別のスレッドへ渡せない。
//!
//! 本モジュールは、値の参照を作る箇所に `unsafe` を持つ。

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

/// 待たずに取得を試みるロックで保護した値。
pub(crate) struct TryLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: 値への参照は `TryLockGuard` を通してだけ作る。ガードはロックを取得した 1 つだけが存在するため、
// 複数のスレッドから同時に値へ触れることは無い。値はスレッドの間を移るため `T: Send` を要求する。
unsafe impl<T: Send> Sync for TryLock<T> {}

impl<T> TryLock<T> {
    /// ロックが空いた状態で `value` を保護する。
    pub(crate) const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// ロックが空いていれば取得してガードを返す。使用中であれば待たずに `None` を返す。
    ///
    /// 取得と解放の順序付けにより、ガードを通した値の読み書きは、前の保持者の書き込みの後に行われる。
    pub(crate) fn try_lock(&self) -> Option<TryLockGuard<'_, T>> {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(TryLockGuard {
            lock: self,
            _not_send: PhantomData,
        })
    }
}

/// ロックを保持している間だけ値を参照できるガード。破棄でロックを解放する。
pub(crate) struct TryLockGuard<'a, T> {
    lock: &'a TryLock<T>,
    /// ガードを別のスレッドへ渡したり共有したりできないようにする。
    _not_send: PhantomData<*mut T>,
}

impl<T> Deref for TryLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: ガードはロックを保持しており、同じ値への参照は、このガードを通したものだけである。
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for TryLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: ガードはロックを保持しており、`&mut self` により、このガードを通した他の参照も無い。
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for TryLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::TryLock;

    #[test]
    fn test_try_lock_is_rejected_while_held() {
        let lock = TryLock::new(0u32);
        let guard = lock.try_lock();
        assert!(guard.is_some(), "空いているロックの取得に失敗。");
        assert!(lock.try_lock().is_none(), "保持中のロックの拒否に失敗。");
        drop(guard);
        assert!(lock.try_lock().is_some(), "解放後のロックの取得に失敗。");
    }

    #[test]
    fn test_changes_through_guard_are_kept() {
        let lock = TryLock::new(1u32);
        if let Some(mut guard) = lock.try_lock() {
            *guard += 41;
        }
        let value = lock.try_lock().map(|guard| *guard);
        assert_eq!(value, Some(42), "ガードを通した変更の保持に失敗。");
    }

    #[test]
    fn test_nested_attempt_does_not_wait() {
        // 保持したままの処理から再び取得を試みても、待たずに拒否される。
        let lock = TryLock::new(());
        let outer = lock.try_lock();
        let inner_rejected = (0..3).all(|_| lock.try_lock().is_none());
        assert!(outer.is_some() && inner_rejected, "再入の拒否に失敗。");
    }

    #[cfg(feature = "std")]
    #[test]
    fn test_concurrent_updates_are_not_lost() {
        // 取得できた回数だけ加算されていれば、同時に値へ触れた更新は無い。
        static COUNTER: TryLock<u64> = TryLock::new(0);
        let threads: std::vec::Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    let mut acquired = 0u64;
                    for _ in 0..10_000 {
                        if let Some(mut guard) = COUNTER.try_lock() {
                            let current = *guard;
                            std::hint::black_box(current);
                            *guard = current + 1;
                            acquired += 1;
                        }
                    }
                    acquired
                })
            })
            .collect();
        let mut total = 0u64;
        for thread in threads {
            match thread.join() {
                Ok(acquired) => total += acquired,
                Err(_) => panic!("スレッドの終了の待機に失敗。"),
            }
        }
        let value = COUNTER.try_lock().map(|guard| *guard);
        assert_eq!(value, Some(total), "同時の更新の保持に失敗。");
    }
}
