// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! Two more ways to run the same destructor. `mem::drop` is a call, but the destructor runs at a
//! `Drop` terminator inside it. `ManuallyDrop::drop` calls `ptr::drop_in_place`, whose drop glue
//! calls `Drop::drop` through a `Call` terminator.
//!
//! The `.expected` file records the observed result. The correct result for each harness is
//! stated above it; where the two differ, the test reproduces the missed check.

use std::mem::ManuallyDrop;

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
/// FAILURE, as in `manually_drop_late_read`.
#[kani::proof]
fn mem_drop_late_read() {
    let mut value: u128 = 0;
    let guard = PadOnDrop(&mut value as *mut u128);
    std::mem::drop(guard);
    let _read = value; // UB: reads padding
}

/// Current: FAILURE at the late read, every step is a call. Correct: FAILURE.
#[kani::proof]
fn manually_drop_late_read() {
    let mut value: u128 = 0;
    let mut guard = ManuallyDrop::new(PadOnDrop(&mut value as *mut u128));
    unsafe { ManuallyDrop::drop(&mut guard) };
    let _read = value; // UB: reads padding
}
