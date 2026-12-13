// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[inline(never)]
fn write(ptr: *mut u128, value: (u8, u32, u64)) {
    unsafe { *(ptr as *mut (u8, u32, u64)) = value };
}

#[inline(never)]
fn invoke_padded(ptr: *mut u128) {
    let f: fn(*mut u128, _) = write;
    f(ptr, (4, 4, 4));
}

struct ViaPaddedDrop(*mut u128);

impl Drop for ViaPaddedDrop {
    fn drop(&mut self) {
        invoke_padded(self.0);
    }
}

#[kani::proof]
fn fn_ptr_in_drop() {
    let mut value = 0u128;
    drop(ViaPaddedDrop(&raw mut value));
    let _read = value; // Reads a padding byte.
}
