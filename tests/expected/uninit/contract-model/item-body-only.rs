// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

//! No call on the array outside the body: the body calls the comparator through a function item,
//! which the points-to analysis follows, so `lt` is still checked. Predicted: `lt` fails on the
//! model copies made inside the contract; no `eq` check without a frame check.

#![allow(dead_code)]

include!("auxiliary/model.rs");

#[kani::requires(a != b)]
#[kani::modifies(v.wrapping_add(a), v.wrapping_add(b))]
#[kani::ensures(|_| transfer::<Shared>(old(pair(v, a, b)), v, a, b))]
#[kani::ensures(|_| ordered::<Shared>(v, a, b))]
unsafe fn exchange(v: *mut u8, a: usize, b: usize) {
    unsafe { swap_if_less(v, a, b, &mut less::<u8>) }
}

#[kani::proof_for_contract(exchange)]
#[kani::unwind(25)]
fn item_body_only() {
    let mut v: [u8; 3] = kani::any();
    let (a, b) = positions();
    let (x, y) = (v[b], v[a]);
    let taken = less(&x, &y);
    unsafe { exchange(v.as_mut_ptr(), a, b) };
    kani::cover!(taken);
    kani::cover!(!taken);
}
