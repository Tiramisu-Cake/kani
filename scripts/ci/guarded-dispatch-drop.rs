// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for the empty scalar drop admitted by guarded dispatch.
//!
//! `early_return` returns without consuming its generic argument, so its MIR drops the argument
//! on that path, as Kani's `offset` model drops its `offset: O`. With a `usize` argument the
//! drop glue is empty and the call through `FnMut::call_mut` must behave as the direct call.
//! With a raw pointer or a type with a `Drop` impl the planner must still decline.

#![feature(fn_traits)]

type Target = fn(*mut u32, usize) -> u32;

trait Value {
    fn value(self) -> u32;
}

impl Value for usize {
    fn value(self) -> u32 {
        self as u32
    }
}

impl Value for *const u32 {
    fn value(self) -> u32 {
        unsafe { *self }
    }
}

struct Glue(u32);

impl Drop for Glue {
    fn drop(&mut self) {}
}

impl Value for Glue {
    fn value(self) -> u32 {
        self.0
    }
}

/// Return early without consuming `value`: the generic MIR drops it on that path.
#[inline(never)]
fn early_return<V: Value>(early: bool, value: V) -> u32 {
    if early {
        return 7;
    }
    value.value()
}

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

#[inline(never)]
fn drop_scalar(_base: *mut u32, choice: usize) -> u32 {
    kani::cover!(true, "scalar target entered");
    early_return(choice == 1, choice + 40)
}

#[inline(never)]
fn drop_raw(base: *mut u32, choice: usize) -> u32 {
    early_return(choice == 1, base as *const u32)
}

#[inline(never)]
fn drop_glue(_base: *mut u32, choice: usize) -> u32 {
    early_return(choice == 1, Glue(9))
}

fn scalar_direct(choice: usize, expected: u32) {
    let mut word = 5u32;
    let result = drop_scalar(&raw mut word, choice);
    kani::assert(result == expected, "scalar target result");
}

fn scalar_guarded(choice: usize, expected: u32) {
    let mut word = 5u32;
    let mut f: Target = drop_scalar;
    let result = call_through_fn_mut(&mut f, &raw mut word, choice);
    kani::assert(result == expected, "scalar target result");
}

#[kani::proof]
fn drop_scalar_direct_early() {
    scalar_direct(1, 7);
}

#[kani::proof]
fn drop_scalar_direct_late() {
    scalar_direct(0, 40);
}

#[kani::proof]
fn drop_scalar_guarded_early() {
    scalar_guarded(1, 7);
}

#[kani::proof]
fn drop_scalar_guarded_late() {
    scalar_guarded(0, 40);
}

#[kani::proof]
fn drop_raw_guarded() {
    let mut word = 5u32;
    let mut f: Target = drop_raw;
    let result = call_through_fn_mut(&mut f, &raw mut word, 1);
    kani::assert(result == 7, "raw pointer target result");
}

#[kani::proof]
fn drop_glue_guarded() {
    let mut word = 5u32;
    let mut f: Target = drop_glue;
    let result = call_through_fn_mut(&mut f, &raw mut word, 1);
    kani::assert(result == 7, "drop glue target result");
}
