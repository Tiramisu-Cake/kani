// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for drops that only call a `Drop` impl, admitted by guarded dispatch.
//!
//! The contract macros bracket each clause with `kani::internal::enter_contract_clause_guard`.
//! Its guard has no fields, and its `Drop` impl lowers the clause depth, a static, as in the U3
//! row. A user guard with its own static has the same shape. Through `FnMut::call_mut` these
//! targets must behave as the direct calls, and the drop must run: the depth is restored after
//! it. A struct with a field that has drop glue, and a guard whose `Drop` impl calls a foreign
//! function, must stay declined. The census harness has both refusals in one target.

#![feature(fn_traits)]

type Target = fn(*mut u32, usize) -> u32;

static mut DEPTH: usize = 0;

/// A user guard: no fields, a `Drop` impl that writes a static.
struct Guard;

impl Drop for Guard {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            let depth = DEPTH;
            if depth > 0 {
                DEPTH = depth - 1;
            }
        }
    }
}

#[inline(never)]
fn enter() -> Guard {
    unsafe {
        let depth = DEPTH;
        if depth < usize::MAX {
            DEPTH = depth + 1;
        }
    }
    Guard
}

#[allow(dead_code)]
struct Glue(u32);

impl Drop for Glue {
    fn drop(&mut self) {}
}

/// A struct whose field has drop glue.
#[allow(dead_code)]
struct Outer(Glue);

unsafe extern "C" {
    fn clauseguard_opaque_effect();
}

/// A guard whose `Drop` impl calls a foreign function.
struct Opaque;

impl Drop for Opaque {
    fn drop(&mut self) {
        unsafe { clauseguard_opaque_effect() }
    }
}

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

/// Bracket a check with the Kani clause guard, then read through the pointer after the drop.
#[inline(never)]
fn kani_guard(base: *mut u32, _choice: usize) -> u32 {
    let before = kani::internal::in_contract_clause();
    {
        let _guard = kani::internal::enter_contract_clause_guard();
        kani::assert(kani::internal::in_contract_clause(), "clause depth raised");
    }
    kani::cover!(true, "kani guard dropped");
    kani::assert(kani::internal::in_contract_clause() == before, "clause depth restored");
    unsafe { *base }
}

/// The same with the user guard.
#[inline(never)]
fn user_guard(base: *mut u32, choice: usize) -> u32 {
    let before = unsafe { DEPTH };
    {
        let _guard = enter();
        kani::assert(unsafe { DEPTH } == before + 1, "user depth raised");
    }
    kani::cover!(true, "user guard dropped");
    kani::assert(unsafe { DEPTH } == before, "user depth restored");
    unsafe { *base + choice as u32 }
}

#[inline(never)]
fn drop_outer(_base: *mut u32, _choice: usize) -> u32 {
    {
        let _value = Outer(Glue(3));
    }
    7
}

#[inline(never)]
fn drop_opaque(_base: *mut u32, _choice: usize) -> u32 {
    {
        let _value = Opaque;
    }
    7
}

#[inline(never)]
fn census_two(_base: *mut u32, _choice: usize) -> u32 {
    {
        let _value = Outer(Glue(1));
    }
    {
        let _value = Opaque;
    }
    7
}

fn guarded(target: Target, choice: usize, expected: u32) {
    let mut word = 5u32;
    let mut f: Target = target;
    let result = call_through_fn_mut(&mut f, &raw mut word, choice);
    kani::assert(result == expected, "clauseguard target result");
}

#[kani::proof]
fn clauseguard_kani_direct() {
    let mut word = 5u32;
    kani::assert(kani_guard(&raw mut word, 0) == 5, "clauseguard target result");
}

#[kani::proof]
fn clauseguard_kani_guarded() {
    guarded(kani_guard, 0, 5);
}

#[kani::proof]
fn clauseguard_user_direct() {
    let mut word = 5u32;
    kani::assert(user_guard(&raw mut word, 0) == 5, "clauseguard target result");
}

#[kani::proof]
fn clauseguard_user_guarded() {
    guarded(user_guard, 0, 5);
}

#[kani::proof]
fn clauseguard_outer_guarded() {
    guarded(drop_outer, 0, 7);
}

#[kani::proof]
fn clauseguard_opaque_guarded() {
    guarded(drop_opaque, 0, 7);
}

#[kani::proof]
fn clauseguard_census_guarded() {
    guarded(census_two, 0, 7);
}
