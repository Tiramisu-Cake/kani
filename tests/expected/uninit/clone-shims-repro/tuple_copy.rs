// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

use std::mem::MaybeUninit;

#[kani::proof]
fn tuple_copy() {
    let value: u8 = kani::any();
    let original = (MaybeUninit::new(value), 7u8);
    let copied = original;
    assert!(unsafe { copied.0.assume_init() } == value);
    assert!(copied.1 == 7);
}
