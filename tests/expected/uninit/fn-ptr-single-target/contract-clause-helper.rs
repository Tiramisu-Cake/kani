// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

#[inline(never)]
fn write_padded(ptr: *mut u128) {
    unsafe { *(ptr as *mut (u8, u32, u64)) = (4, 4, 4) };
}

#[inline(never)]
fn pre(ptr: *mut u128) -> bool {
    let f: fn(*mut u128) = write_padded;
    f(ptr);
    true
}

#[kani::requires(!run_pre || pre(ptr))]
#[kani::ensures(|_| run_pre || pre(ptr))]
fn contracted(ptr: *mut u128, run_pre: bool) {}

#[kani::proof_for_contract(contracted)]
fn check() {
    let mut value = 0u128;
    contracted(&raw mut value, kani::any());
    let _read = value;
}
