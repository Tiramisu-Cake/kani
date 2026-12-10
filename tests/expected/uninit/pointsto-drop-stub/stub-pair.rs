// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z stubbing

//! A stub with a different effect on memory initialization than the body it replaces.
//!
//! The delayed UB checks collect the pointer casts and run the points-to analysis on the bodies
//! before stubbing, while the instrumentation and the execution use the stubbed body. A write
//! that only the stub makes is not tracked.
//!
//! The `.expected` file records the result observed in CI run 48435200881. The correct result
//! for each harness is stated above it; where the two differ, the test reproduces the missed
//! check.
//!
//! The `*_raw_control` harnesses show which body ran. Each reads the first byte, which both bodies
//! initialize with different values, and then the whole `u128` through a raw pointer, which the
//! local pass checks without points-to information. With the stub, the assertion holds and only
//! the raw read fails. Without it, the assertion would fail and the raw read would pass.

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
/// read is not checked; this reproduces the missed check. Correct: FAILURE, as in
/// `direct_padded_read`. `adds_stub_raw_control` shows that the stub ran.
#[kani::proof]
#[kani::stub(write_full, write_padded)]
fn stub_adds_padding_read() {
    let mut value: u128 = 0;
    write_full(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

/// The original body pads `first`, the executed body pads `second`. Only `first` is tracked.
/// Current: SUCCESSFUL, the read of `second` is not checked; this reproduces the missed check.
/// Correct: FAILURE. `moves_stub_raw_control` shows that the stub ran.
#[kani::proof]
#[kani::stub(pad_first, pad_second)]
fn stub_moves_padding_read() {
    let mut first: u128 = 0;
    let mut second: u128 = 0;
    pad_first(&mut first as *mut u128, &mut second as *mut u128);
    let _read = second; // UB: reads padding
}

/// Control for `stub_adds_padding_read`. `write_padded` sets the first byte to 4, `write_full` to
/// 7. Current, observed (run 48435200881): FAILURE of the raw read only; the assertion holds, so
/// the stub ran. Correct: the same.
#[kani::proof]
#[kani::stub(write_full, write_padded)]
fn adds_stub_raw_control() {
    let mut value: u128 = 0;
    let ptr = &mut value as *mut u128;
    write_full(ptr);
    let low = unsafe { *(ptr as *const u8) };
    kani::assert(low == 4, "the executed body is write_padded");
    let _read = unsafe { *ptr }; // UB: reads padding
}

/// Control for `stub_moves_padding_read`. `pad_second` sets the first byte of `second` to 4,
/// `pad_first` leaves it 0. Current, observed (run 48435200881): FAILURE of the raw read only; the
/// assertion holds, so the stub ran. Correct: the same.
#[kani::proof]
#[kani::stub(pad_first, pad_second)]
fn moves_stub_raw_control() {
    let mut first: u128 = 0;
    let mut second: u128 = 0;
    let second_ptr = &mut second as *mut u128;
    pad_first(&mut first as *mut u128, second_ptr);
    let low = unsafe { *(second_ptr as *const u8) };
    kani::assert(low == 4, "the executed body is pad_second");
    let _read = unsafe { *second_ptr }; // UB: reads padding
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
