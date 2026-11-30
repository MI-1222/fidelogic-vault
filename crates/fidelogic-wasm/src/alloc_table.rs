//! # 確保中バッファの表
//!
//! ホスト環境へ渡したバッファの (先頭ポインタ, バイト長) を固定長の表に記録する。
//! 解放の要求を表と照合し、確保していないポインタ、二重解放、長さの誤りを、
//! メモリに触れる前に拒否するための部品である。
//!
//! 表の操作はポインタを参照外しせず、`unsafe` を持たない。

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

use crate::WasmStatusCode;

/// 表の 1 行。ポインタが NULL の行は空きである。
struct Slot {
    ptr: AtomicPtr<u8>,
    len: AtomicUsize,
}

impl Slot {
    const fn vacant() -> Self {
        Self {
            ptr: AtomicPtr::new(core::ptr::null_mut()),
            len: AtomicUsize::new(0),
        }
    }
}

/// 最大 `N` 件の確保を記録する固定長の表。
///
/// 行のポインタと長さは 1 つの組として読み書きする必要があるため、表の操作はロックで直列化する。
/// Wasm は単一スレッドで動くので競合しないが、ネイティブでは複数のスレッドから呼べる。
/// 行をアトミック型で持つのは、`unsafe` を使わずに静的変数に置くためである。
pub(crate) struct AllocationTable<const N: usize> {
    locked: AtomicBool,
    slots: [Slot; N],
}

/// 表のロックを保持している間だけ生存する値。破棄でロックを解放する。
struct TableGuard<'a>(&'a AtomicBool);

impl Drop for TableGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<const N: usize> AllocationTable<N> {
    /// すべての行が空きの表を作る。
    pub(crate) const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            slots: [const { Slot::vacant() }; N],
        }
    }

    /// 表のロックを取得するまで待つ。
    ///
    /// ロックの取得と解放の順序付けにより、保持している間の行の読み書きは `Relaxed` でよい。
    fn lock(&self) -> TableGuard<'_> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        TableGuard(&self.locked)
    }

    /// 確保したバッファを空き行に記録する。
    ///
    /// # Returns
    ///
    /// 記録した場合は `true`。空きが無い場合、`ptr` が NULL の場合、`len` が 0 の場合は `false`。
    pub(crate) fn insert(&self, ptr: *mut u8, len: usize) -> bool {
        if ptr.is_null() || len == 0 {
            return false;
        }
        let _guard = self.lock();
        let Some(slot) = self
            .slots
            .iter()
            .find(|slot| slot.ptr.load(Ordering::Relaxed).is_null())
        else {
            return false;
        };
        slot.ptr.store(ptr, Ordering::Relaxed);
        slot.len.store(len, Ordering::Relaxed);
        true
    }

    /// (`ptr`, `len`) が一致する確保を表から取り除き、記録していたポインタを返す。
    ///
    /// # Errors
    ///
    /// - `ptr` が NULL か、表に無い場合は [`WasmStatusCode::InvalidPointer`]。
    /// - `ptr` は表にあるが、長さが異なる場合は [`WasmStatusCode::InvalidParameter`]。表は変化しない。
    pub(crate) fn remove(&self, ptr: *const u8, len: usize) -> Result<*mut u8, WasmStatusCode> {
        if ptr.is_null() {
            return Err(WasmStatusCode::InvalidPointer);
        }
        let _guard = self.lock();
        for slot in &self.slots {
            let recorded = slot.ptr.load(Ordering::Relaxed);
            if !core::ptr::eq(recorded, ptr) {
                continue;
            }
            if slot.len.load(Ordering::Relaxed) != len {
                return Err(WasmStatusCode::InvalidParameter);
            }
            slot.ptr.store(core::ptr::null_mut(), Ordering::Relaxed);
            return Ok(recorded);
        }
        Err(WasmStatusCode::InvalidPointer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 表は参照外しをしないため、テストでは実体のある配列の要素をポインタに使う。
    fn element(storage: &mut [u8], index: usize) -> *mut u8 {
        core::ptr::from_mut(&mut storage[index])
    }

    #[test]
    fn test_remove_returns_recorded_pointer() {
        let table = AllocationTable::<2>::new();
        let mut storage = [0u8; 2];
        let first = element(&mut storage, 0);

        assert!(table.insert(first, 16), "記録に成功。");
        assert_eq!(table.remove(first, 16), Ok(first), "取り出しに成功。");
    }

    #[test]
    fn test_remove_twice_is_rejected() {
        let table = AllocationTable::<2>::new();
        let mut storage = [0u8; 2];
        let first = element(&mut storage, 0);

        assert!(table.insert(first, 16), "記録に成功。");
        assert_eq!(table.remove(first, 16), Ok(first), "取り出しに成功。");
        assert_eq!(
            table.remove(first, 16),
            Err(WasmStatusCode::InvalidPointer),
            "二重の取り出しの拒否に成功。"
        );
    }

    #[test]
    fn test_remove_unknown_pointer_is_rejected() {
        let table = AllocationTable::<2>::new();
        let mut storage = [0u8; 8];
        let first = element(&mut storage, 0);
        let interior = element(&mut storage, 1);
        assert!(table.insert(first, 8), "記録に成功。");

        for (name, ptr, len) in [
            ("NULL", core::ptr::null_mut(), 8),
            ("NULLと長さ0", core::ptr::null_mut(), 0),
            ("確保の途中", interior, 7),
            ("確保の途中と元の長さ", interior, 8),
        ] {
            assert_eq!(
                table.remove(ptr, len),
                Err(WasmStatusCode::InvalidPointer),
                "{name}の拒否に成功。"
            );
        }
        assert_eq!(table.remove(first, 8), Ok(first), "元の記録の保持に成功。");
    }

    #[test]
    fn test_remove_with_wrong_length_keeps_entry() {
        let table = AllocationTable::<2>::new();
        let mut storage = [0u8; 1];
        let first = element(&mut storage, 0);
        assert!(table.insert(first, 16), "記録に成功。");

        for len in [0usize, 1, 15, 17, usize::MAX] {
            assert_eq!(
                table.remove(first, len),
                Err(WasmStatusCode::InvalidParameter),
                "長さ{len}の不一致の拒否に成功。"
            );
        }
        assert_eq!(table.remove(first, 16), Ok(first), "元の記録の保持に成功。");
    }

    #[test]
    fn test_insert_rejects_null_and_zero_length() {
        let table = AllocationTable::<1>::new();
        let mut storage = [0u8; 1];
        let first = element(&mut storage, 0);

        assert!(
            !table.insert(core::ptr::null_mut(), 1),
            "NULLの拒否に成功。"
        );
        assert!(!table.insert(first, 0), "長さ0の拒否に成功。");
        assert!(table.insert(first, 1), "拒否の後の記録に成功。");
    }

    #[test]
    fn test_full_table_rejects_insert_and_reuses_vacated_slot() {
        let table = AllocationTable::<3>::new();
        let mut storage = [0u8; 4];
        let pointers: [*mut u8; 4] = core::array::from_fn(|i| element(&mut storage, i));

        for (i, &ptr) in pointers.iter().take(3).enumerate() {
            assert!(table.insert(ptr, i + 1), "{i}件目の記録に成功。");
        }
        assert!(!table.insert(pointers[3], 4), "満杯の表の拒否に成功。");
        assert_eq!(
            table.remove(pointers[3], 4),
            Err(WasmStatusCode::InvalidPointer),
            "拒否した確保の取り出しの拒否に成功。"
        );

        assert_eq!(
            table.remove(pointers[1], 2),
            Ok(pointers[1]),
            "中央の取り出しに成功。"
        );
        assert!(table.insert(pointers[3], 4), "空いた行の再利用に成功。");
        for (ptr, len) in [(pointers[0], 1), (pointers[2], 3), (pointers[3], 4)] {
            assert_eq!(table.remove(ptr, len), Ok(ptr), "他の記録の保持に成功。");
        }
    }

    /// 同じアドレスの記録と取り出しを複数のスレッドで繰り返し、
    /// 取り出しに成功した長さが、そのとき記録していた長さと一致することを確かめる。
    #[cfg(feature = "std")]
    #[test]
    fn test_concurrent_remove_matches_recorded_length() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        const ROUNDS: usize = 200_000;
        let table = AllocationTable::<1>::new();
        let mut storage = [0u8; 1];
        let shared = AtomicPtr::new(element(&mut storage, 0));
        let recorded = AtomicUsize::new(0);
        let live = AtomicBool::new(false);
        let done = AtomicBool::new(false);
        let mismatches = AtomicUsize::new(0);
        let rejected_inserts = AtomicUsize::new(0);

        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    let ptr = shared.load(Ordering::SeqCst);
                    while !done.load(Ordering::SeqCst) {
                        for len in [1usize, 2] {
                            if table.remove(ptr, len).is_ok() {
                                if recorded.load(Ordering::SeqCst) != len {
                                    mismatches.fetch_add(1, Ordering::SeqCst);
                                }
                                live.store(false, Ordering::SeqCst);
                            }
                        }
                    }
                });
            }
            let ptr = shared.load(Ordering::SeqCst);
            for round in 0..ROUNDS {
                while live.load(Ordering::SeqCst) {
                    std::hint::spin_loop();
                }
                let len = 1 + round % 2;
                recorded.store(len, Ordering::SeqCst);
                live.store(true, Ordering::SeqCst);
                if !table.insert(ptr, len) {
                    rejected_inserts.fetch_add(1, Ordering::SeqCst);
                    break;
                }
            }
            while live.load(Ordering::SeqCst) && rejected_inserts.load(Ordering::SeqCst) == 0 {
                std::hint::spin_loop();
            }
            done.store(true, Ordering::SeqCst);
        });

        assert_eq!(
            rejected_inserts.load(Ordering::SeqCst),
            0,
            "取り出し後の記録に成功。"
        );
        assert_eq!(
            mismatches.load(Ordering::SeqCst),
            0,
            "記録と異なる長さの取り出しが無いことの確認に成功。"
        );
    }

    #[test]
    fn test_zero_capacity_table_rejects_everything() {
        let table = AllocationTable::<0>::new();
        let mut storage = [0u8; 1];
        let first = element(&mut storage, 0);

        assert!(!table.insert(first, 1), "容量0の表の拒否に成功。");
        assert_eq!(
            table.remove(first, 1),
            Err(WasmStatusCode::InvalidPointer),
            "容量0の表からの取り出しの拒否に成功。"
        );
    }
}
