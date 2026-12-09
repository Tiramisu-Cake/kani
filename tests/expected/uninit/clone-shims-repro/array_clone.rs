// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

use std::mem::MaybeUninit;

#[kani::proof]
fn array_clone() {
    let value: u8 = kani::any();
    let original = [MaybeUninit::new(value); 2];
    let cloned = original.clone();
    assert!(unsafe { cloned[1].assume_init() } == value);
}
