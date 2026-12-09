// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reads of an element of an array of initialized `MaybeUninit`, built with a repeat expression
//! or with an array literal, before and after a clone or a copy. Each harness is run with and
//! without `-Z uninit-checks`.

use std::mem::MaybeUninit;

/// `[x; 2]`, read directly.
#[kani::proof]
fn repeat_read() {
    let value: u8 = kani::any();
    let array = [MaybeUninit::new(value); 2];
    assert!(unsafe { array[1].assume_init() } == value);
}

/// `[x; 2]`, read from a clone.
#[kani::proof]
fn repeat_clone() {
    let value: u8 = kani::any();
    let original = [MaybeUninit::new(value); 2];
    let cloned = original.clone();
    assert!(unsafe { cloned[1].assume_init() } == value);
}

/// `[x; 2]`, read from a copy.
#[kani::proof]
fn repeat_copy() {
    let value: u8 = kani::any();
    let original = [MaybeUninit::new(value); 2];
    let copied = original;
    assert!(unsafe { copied[1].assume_init() } == value);
}

/// `[x, x]`, read directly.
#[kani::proof]
fn literal_read() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let array = [slot, slot];
    assert!(unsafe { array[1].assume_init() } == value);
}

/// `[x, x]`, read from a clone.
#[kani::proof]
fn literal_clone() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let original = [slot, slot];
    let cloned = original.clone();
    assert!(unsafe { cloned[1].assume_init() } == value);
}
