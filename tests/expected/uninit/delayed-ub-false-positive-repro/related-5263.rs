// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! The example of model-checking/kani#5263, a closure that reads its captured reference, and a
//! variant that moves the closure out of the parameter `f` into a local before the loop.

use std::mem::MaybeUninit;

fn fill<F: FnMut(usize) -> u8>(mut f: F, out: &mut [MaybeUninit<u8>]) {
    for i in 0..out.len() {
        unsafe { out.get_unchecked_mut(i).write(f(i)) };
    }
}

fn fill_local<F: FnMut(usize) -> u8>(f: F, out: &mut [MaybeUninit<u8>]) {
    let mut f = std::convert::identity(f);
    for i in 0..out.len() {
        unsafe { out.get_unchecked_mut(i).write(f(i)) };
    }
}

/// The closure captures a reference.
#[kani::proof]
#[kani::unwind(3)]
fn fill_captured_ref() {
    let input: [u8; 2] = kani::any();
    let mut out = [MaybeUninit::<u8>::uninit(); 2];
    fill(|i| input[i], &mut out);
    assert_eq!(unsafe { out[0].assume_init() }, input[0]);
}

/// Control: the closure captures nothing.
#[kani::proof]
#[kani::unwind(3)]
fn fill_no_capture() {
    let mut out = [MaybeUninit::<u8>::uninit(); 2];
    fill(|i| i as u8, &mut out);
    assert_eq!(unsafe { out[1].assume_init() }, 1);
}

/// The closure captures a reference and is called from a local of `fill_local`.
#[kani::proof]
#[kani::unwind(3)]
fn fill_local_captured_ref() {
    let input: [u8; 2] = kani::any();
    let mut out = [MaybeUninit::<u8>::uninit(); 2];
    fill_local(|i| input[i], &mut out);
    assert_eq!(unsafe { out[0].assume_init() }, input[0]);
}
