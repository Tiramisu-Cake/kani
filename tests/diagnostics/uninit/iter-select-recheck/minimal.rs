// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

extern crate core;

use core::mem::MaybeUninit;

#[kani::proof]
fn array_for_loop() {
    let mut sum = 0usize;
    for x in [1usize, 2] {
        sum += x;
    }
    assert_eq!(sum, 3);
}

#[inline(never)]
fn initialized_pair() -> MaybeUninit<[u64; 2]> {
    MaybeUninit::new([3, 4])
}

#[kani::proof]
fn select_then_union_return() {
    let condition: bool = kani::any();
    let selected = core::hint::select_unpredictable(condition, 17u64, 43u64);
    let pair = initialized_pair();
    assert_eq!(unsafe { pair.assume_init() }, [3, 4]);
    assert_eq!(selected, if condition { 17 } else { 43 });
}
