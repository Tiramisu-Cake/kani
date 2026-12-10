// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

//! Only the ordering postcondition, with the frame check. Predicted: `lt` fails on `now_a`/`now_b`
//! inside the contract, and `eq` succeeds: it reads only the array in the frame check. Together
//! with `item-base` this places the `eq` failure in `transfer`.

#![allow(dead_code)]

include!("auxiliary/model.rs");

#[kani::requires(a != b)]
#[kani::modifies(v.wrapping_add(a), v.wrapping_add(b))]
#[kani::ensures(|_| ordered::<Shared>(v, a, b))]
unsafe fn exchange(v: *mut u8, a: usize, b: usize) {
    unsafe { swap_if_less(v, a, b, &mut less::<u8>) }
}

#[kani::proof_for_contract(exchange)]
#[kani::unwind(25)]
fn item_frame_ordered() {
    let mut v: [u8; 3] = kani::any();
    let pre = v;
    let (a, b) = positions();
    let taken = less(&v[b], &v[a]);
    unsafe { exchange(v.as_mut_ptr(), a, b) };
    frame(&v, &pre, a, b);
    kani::cover!(taken);
    kani::cover!(!taken);
}
