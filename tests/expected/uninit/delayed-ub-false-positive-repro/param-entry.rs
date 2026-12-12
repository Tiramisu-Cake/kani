// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[inline(never)]
fn first(a: &u64) -> u64 {
    *a
}

#[inline(never)]
fn first_of_param(pair: (u64, u64)) -> u64 {
    first(&pair.0)
}

#[inline(never)]
fn first_of_local(pair: (u64, u64)) -> u64 {
    let copy = (pair.0, pair.1);
    first(&copy.0)
}

#[kani::proof]
fn param_read() {
    let mut value: u64 = 0;
    // The cast through `(u8, u32)` makes `value` a delayed UB target.
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    unsafe { *p = 1 };
    let x = first(&value);
    let y = first_of_param((2, 3)); // all initialized
    assert!(x + y == 3);
}

#[kani::proof]
fn local_read() {
    let mut value: u64 = 0;
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    unsafe { *p = 1 };
    let x = first(&value);
    let y = first_of_local((2, 3));
    assert!(x + y == 3);
}

#[kani::proof]
fn target_read() {
    let mut value: u64 = 0;
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    unsafe { *p = 1 };
    assert!(first(&value) == 1);
}

#[kani::proof]
fn target_padding_read() {
    let mut value: u64 = 0;
    let p = &raw mut value as *mut (u8, u32);
    unsafe { *p = (1, 2) };
    let _ = first(&value); // UB: reads padding
}
