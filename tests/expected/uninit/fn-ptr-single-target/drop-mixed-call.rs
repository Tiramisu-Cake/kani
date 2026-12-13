// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

use std::{mem::MaybeUninit, ptr::drop_in_place};

#[inline(never)]
fn write_padded(ptr: *mut u128) {
    unsafe { *(ptr as *mut (u8, u32, u64)) = (4, 4, 4) };
}

#[inline(never)]
fn invoke(ptr: *mut u128) {
    let f: fn(*mut u128) = write_padded;
    f(ptr);
}

struct ViaDrop(*mut u128);
trait Erased {}
impl Erased for ViaDrop {}
impl Drop for ViaDrop {
    fn drop(&mut self) {
        invoke(self.0);
    }
}

#[kani::proof]
fn mixed_call_and_drop() {
    let (mut via_call, mut via_drop) = (0, 0);
    invoke(&raw mut via_call);
    let _d = ViaDrop(&raw mut via_drop);
}

#[kani::proof]
fn mixed_direct_and_vtable_drop() {
    let (mut via_call, mut via_vtable) = (0, 0);
    let mut direct = MaybeUninit::new(ViaDrop(&raw mut via_call));
    let mut erased = MaybeUninit::new(ViaDrop(&raw mut via_vtable));
    unsafe {
        drop_in_place(direct.as_mut_ptr());
        drop_in_place(erased.as_mut_ptr() as *mut dyn Erased);
    }
}
