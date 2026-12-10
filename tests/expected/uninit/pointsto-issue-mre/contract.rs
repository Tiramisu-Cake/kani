// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

fn pad_read_plain() -> u128 {
    let mut value: u128 = 0;
    unsafe { *(&mut value as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
    value
}

#[kani::requires(true)]
fn pad_read_contract() -> u128 {
    let mut value: u128 = 0;
    unsafe { *(&mut value as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
    value
}

#[kani::proof]
fn plain_inner_read() {
    let _ = pad_read_plain();
}

#[kani::proof_for_contract(pad_read_contract)]
fn contract_inner_read() {
    let _ = pad_read_contract();
}

#[kani::proof]
fn asserted_inner_read() {
    let _ = pad_read_contract();
}
