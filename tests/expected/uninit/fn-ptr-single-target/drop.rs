// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[inline(never)]
fn write<T, U: Copy>(ptr: *mut T, value: U) {
    unsafe { *(ptr as *mut U) = value };
}

struct ViaFnPtr<T, U: Copy>(*mut T, U);
impl<T, U: Copy> Drop for ViaFnPtr<T, U> {
    fn drop(&mut self) {
        let f: fn(*mut T, U) = write;
        f(self.0, self.1);
    }
}

#[kani::proof]
fn fn_ptr_in_drop() {
    let mut value = 0u128;
    {
        let _d = ViaFnPtr(&raw mut value, (4u8, 4u32, 4u64));
    }
    let _read = value; // Reads a padding byte.
}

#[kani::proof]
fn scope_end_without_targets() {
    let mut value = 0u8;
    let _d = ViaFnPtr(&raw mut value, 1u8);
}
