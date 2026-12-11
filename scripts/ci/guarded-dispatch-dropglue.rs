// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for calls to empty drop glue admitted by guarded dispatch.
//!
//! `ptr::drop_in_place::<T>` calls the `drop_glue` lang item. For a raw pointer or a
//! pointer-free scalar that glue is an empty shim, and `hint::select_unpredictable` reaches it
//! for the unselected value, as in the U3 row. Through `FnMut::call_mut` these targets must
//! behave as the direct calls. Drop glue of an ADT, empty or not, must stay declined.

#![feature(fn_traits)]

use std::hint;
use std::mem::MaybeUninit;
use std::ptr;

type Target = fn(*mut u32, usize) -> u32;

#[allow(dead_code)]
struct Glue(u32);

impl Drop for Glue {
    fn drop(&mut self) {}
}

/// An ADT whose drop glue is empty.
#[allow(dead_code)]
struct Plain(u32);

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

/// Drop a raw pointer in place, then read it back through the same pointer. The memory
/// initialization checks would flag the read if the drop had cleared the slot's state.
#[inline(never)]
fn drop_raw(base: *mut u32, _choice: usize) -> u32 {
    let mut slot: *const u32 = base;
    let place = &raw mut slot;
    unsafe { ptr::drop_in_place(place) };
    kani::cover!(true, "raw drop glue returned");
    unsafe { **place }
}

/// Drop a scalar in place, then read it back through the same pointer.
#[inline(never)]
fn drop_scalar(_base: *mut u32, choice: usize) -> u32 {
    let mut value: usize = choice + 40;
    let place = &raw mut value;
    unsafe { ptr::drop_in_place(place) };
    kani::cover!(true, "scalar drop glue returned");
    unsafe { *place as u32 }
}

/// Select one of two raw pointers; the library drops the other in place.
#[inline(never)]
fn select_raw(base: *mut u32, choice: usize) -> u32 {
    let other = base.wrapping_add(1) as *const u32;
    let chosen = hint::select_unpredictable(choice == 0, base as *const u32, other);
    kani::cover!(true, "select returned");
    unsafe { *chosen }
}

#[inline(never)]
fn drop_glue(_base: *mut u32, _choice: usize) -> u32 {
    let mut value = MaybeUninit::new(Glue(9));
    unsafe { ptr::drop_in_place(value.as_mut_ptr()) };
    7
}

#[inline(never)]
fn drop_plain(_base: *mut u32, _choice: usize) -> u32 {
    let mut value = MaybeUninit::new(Plain(3));
    unsafe { ptr::drop_in_place(value.as_mut_ptr()) };
    7
}

fn guarded(target: Target, choice: usize, expected: u32) {
    let mut word = 5u32;
    let mut f: Target = target;
    let result = call_through_fn_mut(&mut f, &raw mut word, choice);
    kani::assert(result == expected, "drop glue target result");
}

#[kani::proof]
fn dropglue_raw_direct() {
    let mut word = 5u32;
    kani::assert(drop_raw(&raw mut word, 0) == 5, "drop glue target result");
}

#[kani::proof]
fn dropglue_raw_guarded() {
    guarded(drop_raw, 0, 5);
}

#[kani::proof]
fn dropglue_scalar_direct() {
    let mut word = 5u32;
    kani::assert(drop_scalar(&raw mut word, 0) == 40, "drop glue target result");
}

#[kani::proof]
fn dropglue_scalar_guarded() {
    guarded(drop_scalar, 0, 40);
}

#[kani::proof]
fn dropglue_select_direct() {
    let mut word = 5u32;
    kani::assert(select_raw(&raw mut word, 0) == 5, "drop glue target result");
}

#[kani::proof]
fn dropglue_select_guarded() {
    guarded(select_raw, 0, 5);
}

#[kani::proof]
fn dropglue_glue_guarded() {
    guarded(drop_glue, 0, 7);
}

#[kani::proof]
fn dropglue_plain_guarded() {
    guarded(drop_plain, 0, 7);
}
