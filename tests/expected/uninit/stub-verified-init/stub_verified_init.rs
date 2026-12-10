// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts -Z stubbing -Z mem-predicates

#[kani::modifies(target)]
fn write_padded(target: &mut u128) {
    unsafe { *(target as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
}

#[kani::proof]
fn original_late_read() {
    let mut value: u128 = 0;
    write_padded(&mut value);
    let _read = value; // UB: reads padding
}

#[kani::proof]
#[kani::stub_verified(write_padded)]
fn replaced_late_read() {
    let mut value: u128 = 0;
    write_padded(&mut value);
    let _read = value; // UB with the original body
}

#[kani::proof_for_contract(write_padded)]
fn check_write_padded() {
    let mut value: u128 = 0;
    write_padded(&mut value);
}

#[kani::proof]
#[kani::stub_verified(write_padded)]
fn replaced_value_is_arbitrary() {
    let mut value: u128 = 0;
    write_padded(&mut value);
    kani::cover!(value == u128::MAX, "the target holds u128::MAX after the call");
}

#[kani::proof]
#[kani::stub_verified(write_padded)]
fn padded_then_replaced_read() {
    let mut value: u128 = 0;
    unsafe { *(&mut value as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
    write_padded(&mut value);
    let _read = value; // UB with the original body
}

#[kani::proof_for_contract(write_padded)]
fn check_then_read() {
    let mut value: u128 = 0;
    write_padded(&mut value);
    let _read = value; // UB: reads padding
}

#[kani::modifies(target)]
#[kani::ensures(|_| kani::mem::can_dereference(target))]
unsafe fn write_padded_ensures(target: *mut u128) {
    unsafe { *(target as *mut (u8, u32, u64)) = (4, 4, 4) };
}

#[kani::proof_for_contract(write_padded_ensures)]
fn check_ensures_initialized() {
    let mut value: u128 = 0;
    unsafe { write_padded_ensures(&mut value as *mut u128) };
}
