// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! A Drop terminator bypasses the call traversal even without delayed UB targets.

#[inline(never)]
fn write_byte(ptr: *mut u8) {
    unsafe { *ptr = 1 };
}

struct ViaFnPtr(*mut u8);

impl Drop for ViaFnPtr {
    fn drop(&mut self) {
        let f: fn(*mut u8) = write_byte;
        f(self.0);
    }
}

#[kani::proof]
fn scope_end_fn_ptr_in_drop() {
    let mut value = 0u8;
    let _d = ViaFnPtr(&raw mut value);
}
