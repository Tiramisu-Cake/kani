// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[inline(never)]
fn write_padded(target: *mut u128) {
    unsafe {
        *(target as *mut (u8, u32, u64)) = (4, 4, 4);
    }
}

struct PadOnDrop(*mut u128);

impl Drop for PadOnDrop {
    fn drop(&mut self) {
        write_padded(self.0);
    }
}

#[kani::proof]
fn call_padded_late_read() {
    let mut value: u128 = 0;
    write_padded(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

#[kani::proof]
fn scope_drop_late_read() {
    let mut value: u128 = 0;
    {
        let _guard = PadOnDrop(&mut value as *mut u128);
    }
    let _read = value; // UB: reads padding
}

#[kani::proof]
fn scope_drop_raw_read() {
    let mut value: u128 = 0;
    let ptr = &mut value as *mut u128;
    {
        let _guard = PadOnDrop(ptr);
    }
    let low = unsafe { *(ptr as *const u8) };
    kani::assert(low == 4, "the destructor wrote the first byte");
    let _read = unsafe { *ptr }; // UB: reads padding
}
