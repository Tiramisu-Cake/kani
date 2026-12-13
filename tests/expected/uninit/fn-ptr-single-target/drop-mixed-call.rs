// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! The same helper receives distinct arguments through a Call and a Drop path.

#[inline(never)]
fn write_padded(ptr: *mut u128) {
    unsafe { *(ptr as *mut (u8, u32, u64)) = (4, 4, 4) };
}

#[inline(never)]
fn invoke(ptr: *mut u128) {
    let f: fn(*mut u128) = write_padded;
    f(ptr);
}

struct ViaFnPtr(*mut u128);

impl Drop for ViaFnPtr {
    fn drop(&mut self) {
        invoke(self.0);
    }
}

#[kani::proof]
fn mixed_call_and_drop_is_unsupported() {
    let mut via_call: u128 = 0;
    let mut via_drop: u128 = 0;
    invoke(&raw mut via_call);
    {
        let _d = ViaFnPtr(&raw mut via_drop);
    }
    let _read = via_drop; // Reads a padding byte if the indirect call is allowed.
}
