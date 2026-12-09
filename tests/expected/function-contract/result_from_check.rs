// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts

#[kani::ensures(|r| *r == other)]
#[kani::result_from(p)]
fn wrong_object(p: *const u32, other: *const u32) -> *const u32 {
    let _ = p;
    other
}

#[kani::proof_for_contract(wrong_object)]
fn check_wrong_object() {
    let first = [1];
    let second = [2];
    wrong_object(first.as_ptr(), second.as_ptr());
}
