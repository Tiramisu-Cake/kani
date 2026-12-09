// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Reads of an initialized `MaybeUninit` after it is moved into a closure, a struct, an enum
//! variant or a function argument. Each harness is run with and without `-Z uninit-checks`.

use std::mem::MaybeUninit;

/// Read in place, without moving the value anywhere.
#[kani::proof]
fn local_assume_init() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    assert!(unsafe { slot.assume_init() } == value);
}

/// Captured by value in a `move` closure.
#[kani::proof]
fn move_closure() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let read = move || unsafe { slot.assume_init() };
    assert!(read() == value);
}

/// Captured by reference in a closure without `move`.
#[kani::proof]
fn ref_closure() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let read = || unsafe { slot.assume_init() };
    assert!(read() == value);
}

/// `move_closure` with an 8-byte value.
#[kani::proof]
fn move_closure_u64() {
    let value: u64 = kani::any();
    let slot = MaybeUninit::new(value);
    let read = move || unsafe { slot.assume_init() };
    assert!(read() == value);
}

/// `move_closure` reading through `assume_init_read`.
#[kani::proof]
fn move_closure_assume_init_read() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let read = move || unsafe { slot.assume_init_read() };
    assert!(read() == value);
}

/// Passed to a closure as an argument instead of being captured.
#[kani::proof]
fn closure_argument() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let read = |s: MaybeUninit<u8>| unsafe { s.assume_init() };
    assert!(read(slot) == value);
}

#[inline(never)]
fn read_by_value(slot: MaybeUninit<u8>) -> u8 {
    unsafe { slot.assume_init() }
}

/// Passed by value to a function.
#[kani::proof]
fn by_value_call() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    assert!(read_by_value(slot) == value);
}

struct Wrapper(MaybeUninit<u8>);

/// Moved into a struct field.
#[kani::proof]
fn struct_field() {
    let value: u8 = kani::any();
    let wrapper = Wrapper(MaybeUninit::new(value));
    assert!(unsafe { wrapper.0.assume_init() } == value);
}

/// Moved into an enum variant.
#[kani::proof]
fn enum_variant() {
    let value: u8 = kani::any();
    let slot = MaybeUninit::new(value);
    let option = Some(slot);
    let read = match option {
        Some(s) => unsafe { s.assume_init() },
        None => 0,
    };
    assert!(read == value);
}
