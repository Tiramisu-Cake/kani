// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z stubbing

//! A stub with a different effect on memory initialization than the body it replaces.
//!
//! The delayed UB checks collect the pointer casts and run the points-to analysis on the bodies
//! before stubbing, while the instrumentation and the execution use the stubbed body. A write
//! that only the stub makes is not tracked.
//!
//! The `.expected` file records the current result. The correct result for each harness is
//! stated above it.

#[inline(never)]
fn write_padded(target: *mut u128) {
    unsafe {
        *(target as *mut (u8, u32, u64)) = (4, 4, 4);
    }
}

#[inline(never)]
fn write_full(target: *mut u128) {
    unsafe {
        *target = 7;
    }
}

#[inline(never)]
fn pad_first(first: *mut u128, _second: *mut u128) {
    unsafe {
        *(first as *mut (u8, u32, u64)) = (4, 4, 4);
    }
}

#[inline(never)]
fn pad_second(_first: *mut u128, second: *mut u128) {
    unsafe {
        *(second as *mut (u8, u32, u64)) = (4, 4, 4);
    }
}

/// No stub. Current: FAILURE at the late read. Correct: FAILURE.
#[kani::proof]
fn direct_padded_read() {
    let mut value: u128 = 0;
    write_padded(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

/// The executed body pads, the original body writes all bytes. Current: SUCCESSFUL, the late
/// read is not checked. Correct: FAILURE, as in `direct_padded_read`.
#[kani::proof]
#[kani::stub(write_full, write_padded)]
fn stub_adds_padding_read() {
    let mut value: u128 = 0;
    write_full(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

/// The original body pads `first`, the executed body pads `second`. Only `first` is tracked.
/// Current: SUCCESSFUL, the read of `second` is not checked. Correct: FAILURE.
#[kani::proof]
#[kani::stub(pad_first, pad_second)]
fn stub_moves_padding_read() {
    let mut first: u128 = 0;
    let mut second: u128 = 0;
    pad_first(&mut first as *mut u128, &mut second as *mut u128);
    let _read = second; // UB: reads padding
}

/// The original body pads, the executed body writes all bytes. The late read is checked, and
/// the shadow memory follows the executed body. Current: SUCCESSFUL. Correct: SUCCESSFUL.
#[kani::proof]
#[kani::stub(write_padded, write_full)]
fn stub_removes_padding_read() {
    let mut value: u128 = 0;
    write_padded(&mut value as *mut u128);
    let _read = value;
}
