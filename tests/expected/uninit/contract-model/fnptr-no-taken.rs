// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

//! The comparator is called on the array only inside the body, through the shim whose effects the
//! diagnostic build skips. Diagnostic build: no `lt` check at all, `eq` is checked through the
//! frame check and fails on `now_a` inside the contract. Main: the barrier.

#![allow(dead_code)]

include!("auxiliary/model.rs");

#[kani::requires(a != b)]
#[kani::modifies(v.wrapping_add(a), v.wrapping_add(b))]
#[kani::ensures(|_| transfer::<Shared>(old(pair(v, a, b)), v, a, b))]
#[kani::ensures(|_| ordered::<Shared>(v, a, b))]
unsafe fn exchange(v: *mut u8, a: usize, b: usize, cmp: fn(&u8, &u8) -> bool) {
    let mut is_less = cmp;
    unsafe { swap_if_less(v, a, b, &mut is_less) }
}

#[kani::proof_for_contract(exchange)]
#[kani::unwind(25)]
fn fnptr_no_taken() {
    let mut v: [u8; 3] = kani::any();
    let pre = v;
    let (a, b) = positions();
    let (x, y) = (v[b], v[a]);
    let taken = (CMP)(&x, &y);
    unsafe { exchange(v.as_mut_ptr(), a, b, CMP) };
    frame(&v, &pre, a, b);
    kani::cover!(taken);
    kani::cover!(!taken);
}
