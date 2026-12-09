// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

use std::mem::MaybeUninit;

#[kani::proof]
fn tuple_clone() {
    let value: u8 = kani::any();
    let original = (MaybeUninit::new(value), 7u8);
    let cloned = original.clone();
    assert!(unsafe { cloned.0.assume_init() } == value);
    assert!(cloned.1 == 7);
}
