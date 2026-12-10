// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

// Items shared by the `contract-model` fixtures through `include!`. Each fixture defines its own
// function under contract and a single harness, so that its points-to graph is computed from that
// harness alone: harnesses of one file that check the same contract share a codegen unit.
//
// The shape follows a swap contract whose comparator and model order may be one function: the
// comparator is called on the array before the call, a branchless swap reads both positions, and
// the postconditions compare copies of the pre- and post-state models with the model order.
//
// Unwinding bounds. The only loop of these items is the one in `frame`: three iterations, so a
// harness that calls `frame` needs `#[kani::unwind(4)]`. The other harnesses have no loop of
// their own; under a contract, CBMC's write-set library may loop over the two targets of the
// `modifies` clause, which needs at most 3, and a harness without a contract needs 1. All loop
// counts are constants, so the bound does not change the program that CBMC checks.

use std::mem::ManuallyDrop;
use std::ptr;

/// Generic order: on `u8` it calls `<u8 as PartialOrd>::lt`.
fn less<T: PartialOrd>(a: &T, b: &T) -> bool {
    a < b
}

/// Generic equality: on `u8` it calls `<u8 as PartialEq>::eq`.
fn same<T: PartialEq>(a: &T, b: &T) -> bool {
    a == b
}

/// A constant function pointer, as an associated constant comparator.
const CMP: fn(&u8, &u8) -> bool = less::<u8>;

trait Order {
    fn model_less(a: &u8, b: &u8) -> bool;
}

/// The model order is the comparator itself.
struct Shared;

impl Order for Shared {
    fn model_less(a: &u8, b: &u8) -> bool {
        less(a, b)
    }
}

/// The model order is a separate scalar comparison.
struct Split;

impl Order for Split {
    fn model_less(a: &u8, b: &u8) -> bool {
        *a < *b
    }
}

fn model(x: &u8) -> u8 {
    *x
}

/// Models of positions `a` and `b`; the caller passes an initialized array.
fn pair(v: *const u8, a: usize, b: usize) -> (u8, u8) {
    unsafe { (model(&*v.add(a)), model(&*v.add(b))) }
}

/// The snapshot `pre` arrives as a parameter passed by value.
fn transfer<O: Order>(pre: (u8, u8), v: *const u8, a: usize, b: usize) -> bool {
    let (now_a, now_b) = pair(v, a, b);
    if O::model_less(&pre.1, &pre.0) {
        same(&now_a, &pre.1) && same(&now_b, &pre.0)
    } else {
        same(&now_a, &pre.0) && same(&now_b, &pre.1)
    }
}

/// The same check with the snapshot read through a reference to the caller's local.
fn transfer_ref<O: Order>(pre: &(u8, u8), v: *const u8, a: usize, b: usize) -> bool {
    let (now_a, now_b) = pair(v, a, b);
    if O::model_less(&pre.1, &pre.0) {
        same(&now_a, &pre.1) && same(&now_b, &pre.0)
    } else {
        same(&now_a, &pre.0) && same(&now_b, &pre.1)
    }
}

fn ordered<O: Order>(v: *const u8, a: usize, b: usize) -> bool {
    let (now_a, now_b) = pair(v, a, b);
    !O::model_less(&now_b, &now_a)
}

/// Branchless conditional swap of two distinct positions.
unsafe fn swap_if_less<F: FnMut(&u8, &u8) -> bool>(
    v: *mut u8,
    a: usize,
    b: usize,
    is_less: &mut F,
) {
    unsafe {
        let (pa, pb) = (v.add(a), v.add(b));
        let should_swap = is_less(&*pb, &*pa);
        let pa_swap = std::hint::select_unpredictable(should_swap, pb, pa);
        let pb_swap = std::hint::select_unpredictable(should_swap, pa, pb);
        let tmp = ManuallyDrop::new(ptr::read(pb_swap));
        ptr::copy(pa_swap, pa, 1);
        ptr::copy_nonoverlapping(&*tmp, pb, 1);
    }
}

/// Positions other than `a` and `b` keep their values.
fn frame(v: &[u8; 3], pre: &[u8; 3], a: usize, b: usize) {
    for i in 0..3 {
        if i != a && i != b {
            assert!(same(&v[i], &pre[i]));
        }
    }
}

/// Two distinct positions of a three-element array.
fn positions() -> (usize, usize) {
    let a: usize = kani::any_where(|&i: &usize| i < 3);
    let b: usize = kani::any_where(|&i: &usize| i < 3 && i != a);
    (a, b)
}
