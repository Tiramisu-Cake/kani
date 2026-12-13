// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! An explicit drop_in_place call lets points-to analyze the glue.

use std::mem::MaybeUninit;

#[inline(never)]
fn write_padded(ptr: *mut u128) {
    unsafe { *(ptr as *mut (u8, u32, u64)) = (4, 4, 4) };
}

struct ViaFnPtr(*mut u128);

impl Drop for ViaFnPtr {
    fn drop(&mut self) {
        let f: fn(*mut u128) = write_padded;
        f(self.0);
    }
}

#[kani::proof]
fn explicit_drop_in_place_reports_ub() {
    let mut value: u128 = 0;
    let mut dropper = MaybeUninit::new(ViaFnPtr(&raw mut value));
    unsafe { std::ptr::drop_in_place(dropper.as_mut_ptr()) };
    let _read = value; // Reads a padding byte.
}
