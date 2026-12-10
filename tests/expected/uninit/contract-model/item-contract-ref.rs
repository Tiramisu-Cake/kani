// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

//! The contract reads the `old` snapshot through a reference: `old(..)` becomes a local of the
//! check closure, so no parameter is passed by value. Predicted: `lt` still fails, because the
//! points-to analysis does not see the contract closures and the local is never marked.

#![allow(dead_code)]

include!("auxiliary/model.rs");

#[kani::requires(a != b)]
#[kani::modifies(v.wrapping_add(a), v.wrapping_add(b))]
#[kani::ensures(|_| transfer_ref::<Shared>(&old(pair(v, a, b)), v, a, b))]
#[kani::ensures(|_| ordered::<Shared>(v, a, b))]
unsafe fn exchange(v: *mut u8, a: usize, b: usize) {
    unsafe { swap_if_less(v, a, b, &mut less::<u8>) }
}

#[kani::proof_for_contract(exchange)]
#[kani::unwind(25)]
fn item_contract_ref() {
    let mut v: [u8; 3] = kani::any();
    let (a, b) = positions();
    let taken = less(&v[b], &v[a]);
    unsafe { exchange(v.as_mut_ptr(), a, b) };
    kani::cover!(taken);
    kani::cover!(!taken);
}
