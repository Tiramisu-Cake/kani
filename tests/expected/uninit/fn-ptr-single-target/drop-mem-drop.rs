// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! The body of mem::drop invokes drop glue through a Drop terminator.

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
fn mem_drop_fn_ptr_in_drop() {
    let mut value: u128 = 0;
    std::mem::drop(ViaFnPtr(&raw mut value));
    let _read = value;
}
