// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! `scope_drop_late_read` from `drop-pair.rs` alone in its crate, so that no other harness calls
//! the writer directly. The writer is reachable only through drop glue.
//!
//! The `.expected` file records the observed result, which reproduces the missed check.

#[inline(never)]
fn write_padded(target: *mut u128) {
    unsafe {
        *(target as *mut (u8, u32, u64)) = (4, 4, 4);
    }
}

struct PadOnDrop(*mut u128);

impl Drop for PadOnDrop {
    fn drop(&mut self) {
        write_padded(self.0);
    }
}

/// Current: SUCCESSFUL, the late read is not checked; this reproduces the missed check. Correct:
/// FAILURE: the destructor writes a `(u8, u32, u64)` over `value`.
#[kani::proof]
fn drop_only_late_read() {
    let mut value: u128 = 0;
    {
        let _guard = PadOnDrop(&mut value as *mut u128);
    }
    let _read = value; // UB: reads padding
}
