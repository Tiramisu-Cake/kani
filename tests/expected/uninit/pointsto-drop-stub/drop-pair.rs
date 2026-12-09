// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! The same write, reached through a call and through a destructor.
//!
//! `write_padded` writes a `(u8, u32, u64)` over a `u128`, which leaves its padding bytes
//! uninitialized, so a later read of the `u128` is UB. The delayed UB checks find the place to
//! check with a points-to analysis from each harness. That analysis follows `Call` terminators
//! only: a destructor that runs at a `Drop` terminator is not visited, so the place it writes is
//! not checked.
//!
//! The `.expected` file records the observed result. The correct result for each harness is
//! stated above it; where the two differ, the test reproduces the missed check.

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

/// Current: FAILURE at the late read. Correct: FAILURE.
#[kani::proof]
fn call_padded_late_read() {
    let mut value: u128 = 0;
    write_padded(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

/// Current: SUCCESSFUL, the late read is not checked; this reproduces the missed check. Correct:
/// FAILURE, as in `call_padded_late_read`: the destructor runs and performs the same write, as
/// `scope_drop_raw_read` shows.
#[kani::proof]
fn scope_drop_late_read() {
    let mut value: u128 = 0;
    {
        let _guard = PadOnDrop(&mut value as *mut u128);
    }
    let _read = value; // UB: reads padding
}

/// Control: the destructor did write. A read through a raw pointer is checked by the local pass,
/// which needs no points-to information. Current: FAILURE. Correct: FAILURE.
#[kani::proof]
fn scope_drop_raw_read() {
    let mut value: u128 = 0;
    let ptr = &mut value as *mut u128;
    {
        let _guard = PadOnDrop(ptr);
    }
    let _read = unsafe { *ptr }; // UB: reads padding
}
