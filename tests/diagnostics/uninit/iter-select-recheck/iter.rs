// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

extern crate core;

use core::mem::MaybeUninit;

#[kani::proof]
fn iter_by_value() {
    let mut iter: core::array::IntoIter<usize, 2> = IntoIterator::into_iter([0usize, 1]);
    let first = iter.next();
    assert!(first == Some(0));
    let second = iter.next();
    assert!(second == Some(1));
    let end = iter.next();
    assert!(end.is_none());
    kani::cover!(end.is_none(), "iter completed");
}

// Control: same values, read directly from `MaybeUninit::new` slots.
#[kani::proof]
fn iter_initialized() {
    let slots = [MaybeUninit::new(0usize), MaybeUninit::new(1usize)];
    let first = unsafe { slots[0].assume_init_read() };
    assert!(first == 0);
    let second = unsafe { slots[1].assume_init_read() };
    assert!(second == 1);
    kani::cover!(first == 0 && second == 1, "initialized reads completed");
}
