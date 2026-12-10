// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

//! The comparator is the model order, it is called on the array before the call under contract,
//! and a frame check compares the other position. Predicted: the reads of the model copies made
//! inside the contract (the `old` snapshot passed by value, `now_a`/`now_b`) fail in
//! `<u8 as PartialOrd>::lt` and in `<u8 as PartialEq>::eq` on `self`.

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
fn item_base() {
    let mut v: [u8; 3] = kani::any();
    let pre = v;
    let (a, b) = positions();
    let taken = less(&v[b], &v[a]);
    unsafe { exchange(v.as_mut_ptr(), a, b) };
    frame(&v, &pre, a, b);
    kani::cover!(taken);
    kani::cover!(!taken);
}
