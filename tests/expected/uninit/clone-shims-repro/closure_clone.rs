// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

use std::mem::MaybeUninit;

#[kani::proof]
fn closure_clone() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let read = move || unsafe { slot.assume_init() };
    let cloned = read.clone();
    assert!(cloned() == value);
}
