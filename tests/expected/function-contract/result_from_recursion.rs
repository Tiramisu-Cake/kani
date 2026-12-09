// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

#[kani::requires(!p.is_null())]
#[kani::recursion]
#[kani::result_from(p)]
fn descend(p: *const u8, recurse: bool) -> *const u8 {
    if recurse { descend(p, false) } else { p }
}

#[kani::proof_for_contract(descend)]
fn check_recursive_replace() {
    let first = [1u8];
    let second = [2u8];
    let p = first.as_ptr();
    let out = descend(p, true);
    kani::assert(out != second.as_ptr(), "Recursive Replace excludes a different object");
    kani::cover!(out == p, "Recursive Replace can return the input pointer");
    // The body always returns p. Only the induction hypothesis can produce this offset.
    kani::cover!(out == p.wrapping_sub(1), "Recursive Replace can return a before-begin pointer");
}

#[kani::ensures(|r| *r == other)]
#[kani::recursion]
#[kani::result_from(p)]
fn return_foreign(p: *const u8, other: *const u8, recurse: bool) -> *const u8 {
    if recurse { return_foreign(p, other, false) } else { other }
}

#[kani::proof_for_contract(return_foreign)]
fn check_recursive_postcondition() {
    let first = [1u8];
    let second = [2u8];
    // The initial call takes the Check arm of the recursion wrapper.
    return_foreign(first.as_ptr(), second.as_ptr(), false);
}
