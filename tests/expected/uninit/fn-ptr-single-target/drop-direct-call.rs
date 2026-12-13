// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! The same indirect call in a proof harness is analyzed.

#[inline(never)]
fn write_padded(ptr: *mut u128) {
    unsafe { *(ptr as *mut (u8, u32, u64)) = (4, 4, 4) };
}

#[kani::proof]
fn fn_ptr_outside_drop() {
    let mut value: u128 = 0;
    let f: fn(*mut u128) = write_padded;
    f(&raw mut value);
    let _read = value; // Reads a padding byte.
}
