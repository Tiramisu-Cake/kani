// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts

//! The same checks without a contract, so the points-to analysis sees every local. The snapshot
//! is passed by value to `transfer`. Predicted: `lt` fails on the parameter `pre`, which receives
//! no initialization state from the caller.

#![allow(dead_code)]

include!("auxiliary/model.rs");

#[kani::proof]
#[kani::unwind(25)]
fn item_plain_val() {
    let mut v: [u8; 3] = kani::any();
    let (a, b) = positions();
    let taken = less(&v[b], &v[a]);
    let p = v.as_mut_ptr();
    let snap = pair(p, a, b);
    unsafe { swap_if_less(p, a, b, &mut less::<u8>) };
    assert!(transfer::<Shared>(snap, p, a, b));
    assert!(ordered::<Shared>(p, a, b));
    kani::cover!(taken);
    kani::cover!(!taken);
}
