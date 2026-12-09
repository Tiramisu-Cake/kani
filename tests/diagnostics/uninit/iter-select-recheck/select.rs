// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

extern crate core;

use core::mem::MaybeUninit;

const LEFT: u64 = 17;
const RIGHT: u64 = 43;

#[inline(never)]
fn inputs(left: &u64, right: &u64) -> (bool, *const u64, *const u64) {
    let condition = kani::any::<bool>();
    kani::cover!(condition, "select true arm entered");
    kani::cover!(!condition, "select false arm entered");
    (condition, left, right)
}

#[inline(never)]
fn observe(condition: bool, left: *const u64, right: *const u64, selected: *const u64) {
    assert!(selected == if condition { left } else { right });
    assert!(unsafe { *selected } == if condition { LEFT } else { RIGHT });
    kani::cover!(condition, "select true arm returned");
    kani::cover!(!condition, "select false arm returned");
}

#[kani::proof]
fn select_pointer() {
    let (left, right) = (LEFT, RIGHT);
    let (condition, left_ptr, right_ptr) = inputs(&left, &right);
    let selected = core::hint::select_unpredictable(condition, left_ptr, right_ptr);
    observe(condition, left_ptr, right_ptr, selected);
}

// Control: `if` selection, then the same `MaybeUninit` round trip.
#[kani::proof]
fn select_initialized() {
    let (left, right) = (LEFT, RIGHT);
    let (condition, left_ptr, right_ptr) = inputs(&left, &right);
    let plain = if condition { left_ptr } else { right_ptr };
    let selected = unsafe { MaybeUninit::new(plain).assume_init() };
    observe(condition, left_ptr, right_ptr, selected);
}
