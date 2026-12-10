// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z stubbing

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

#[kani::proof]
fn direct_padded_read() {
    let mut value: u128 = 0;
    write_padded(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

#[kani::proof]
#[kani::stub(write_full, write_padded)]
fn stub_adds_padding_read() {
    let mut value: u128 = 0;
    write_full(&mut value as *mut u128);
    let _read = value; // UB: reads padding
}

/// `write_padded` sets the first byte to 4, `write_full` to 7.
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
