// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

extern crate core;

const LEFT: u64 = 17;
const RIGHT: u64 = 43;

#[kani::proof]
fn select_then_iter_by_value() {
    let (left, right) = (LEFT, RIGHT);
    let (left_ptr, right_ptr) = (&left as *const u64, &right as *const u64);
    let condition: bool = kani::any();
    let picked = core::hint::select_unpredictable(condition, left_ptr, right_ptr);
    let mut sum = 0usize;
    let mut iter = IntoIterator::into_iter([0usize, 1]);
    while let Some(offset) = iter.next() {
        sum += offset;
    }
    assert!(sum == 1);
    assert!(unsafe { *picked } == if condition { LEFT } else { RIGHT });
    kani::cover!(condition, "select then iter true arm");
    kani::cover!(!condition, "select then iter false arm");
}

#[kani::proof]
fn if_then_iter_by_value() {
    let (left, right) = (LEFT, RIGHT);
    let (left_ptr, right_ptr) = (&left as *const u64, &right as *const u64);
    let condition: bool = kani::any();
    let picked = if condition { left_ptr } else { right_ptr };
    let mut sum = 0usize;
    let mut iter = IntoIterator::into_iter([0usize, 1]);
    while let Some(offset) = iter.next() {
        sum += offset;
    }
    assert!(sum == 1);
    assert!(unsafe { *picked } == if condition { LEFT } else { RIGHT });
    kani::cover!(condition, "if then iter true arm");
    kani::cover!(!condition, "if then iter false arm");
}
