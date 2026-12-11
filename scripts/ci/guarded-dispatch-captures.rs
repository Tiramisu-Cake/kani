// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for reads of closure upvars once guarded dispatch admits a harness.
//!
//! Points-to connects the argument tuple of a closure call to every parameter of the closure,
//! `_1` included. A read of an upvar then resolves to what the arguments point to. When an
//! argument points to an analysis target, the read is checked, and an upvar that borrows a
//! parameter of the enclosing function fails: no statement initializes a parameter. The contract
//! macros call the `modifies` closure by value with a tuple that points to the modified memory,
//! and its upvars borrow the parameters of the function under contract, as in the U3 row.
//!
//! - `captures_contract_guarded`: the U3 shape, a function under contract that calls
//!   `FnMut::call_mut` of its function pointer argument.
//! - `captures_closure_{guarded,direct}`: the same reads without a contract. B analyzes the
//!   direct call and fails there too.
//! - `captures_padding_{guarded,direct}`: an upvar that borrows a local with padding written
//!   through a cast pointer. The read must fail through either call.
//! - `drops_adt_{guarded,direct}`: drops with empty glue of a struct with a reference, of
//!   `ManuallyDrop<*mut u32>` and of `MaybeUninit<*mut u32>`, a union.

#![feature(fn_traits)]

use std::mem::{ManuallyDrop, MaybeUninit};

type Target = fn(*mut u32, usize) -> u32;
type Cmp = fn(&u32, &u32) -> bool;

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

/// Calls `f` by value with one argument, as the contract macros call the `modifies` closure.
#[inline(never)]
fn call_once_with<F: FnOnce(*mut u32) -> u32>(f: F, slot: *mut u32) -> u32 {
    f(slot)
}

/// The comparator that the guarded call reaches.
#[inline(never)]
fn lt(a: &u32, b: &u32) -> bool {
    *a < *b
}

/// Like `sort4_stable`: compares through `is_less`, then writes the smaller element to `dst`.
#[inline(never)]
unsafe fn pick<F: FnMut(&u32, &u32) -> bool>(src: *const u32, dst: *mut u32, is_less: &mut F) {
    let (a, b) = unsafe { (&*src, &*src.add(1)) };
    let value = if is_less(b, a) { *b } else { *a };
    unsafe { *dst = value };
}

/// Like `sort4_profile`: the body runs in the `modifies` closure, whose upvars borrow `src`,
/// `dst` and `cmp`.
#[kani::requires(src != dst as *const u32)]
#[kani::modifies(dst)]
#[kani::ensures(|_| src != dst as *const u32)]
unsafe fn pick_profile(src: *const u32, dst: *mut u32, cmp: Cmp) {
    let mut is_less = cmp;
    unsafe { pick(src, dst, &mut is_less) }
}

#[kani::proof_for_contract(pick_profile)]
fn captures_contract_guarded() {
    let src = [7u32, 5];
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    unsafe { pick_profile(src.as_ptr(), dst.as_mut_ptr() as *mut u32, lt) };
    kani::cover!(true, "captures contract returns");
}

/// The closure borrows the parameters `slot` and `value` and receives `slot` as its argument.
#[inline(never)]
fn captures_params(slot: *mut u32, value: usize) -> u32 {
    call_once_with(
        |dst: *mut u32| {
            let kept = value as u32;
            let same = slot == dst;
            unsafe { *dst = kept };
            kept + same as u32
        },
        slot,
    )
}

#[kani::proof]
fn captures_closure_direct() {
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    let result = captures_params(dst.as_mut_ptr() as *mut u32, 9);
    kani::assert(result == 10, "captures target result");
}

#[kani::proof]
fn captures_closure_guarded() {
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    let mut f: Target = captures_params;
    let result = call_through_fn_mut(&mut f, dst.as_mut_ptr() as *mut u32, 9);
    kani::assert(result == 10, "captures target result");
}

/// The closure borrows `value`, whose padding a cast pointer leaves uninitialized.
#[inline(never)]
fn captures_padding(slot: *mut u32, _choice: usize) -> u32 {
    let mut value: u128 = 0;
    let tuple = &raw mut value as *mut (u8, u32, u64);
    unsafe { *tuple = (4, 4, 4) };
    call_once_with(
        |dst: *mut u32| {
            let read: u128 = value;
            unsafe { *dst = 7 };
            (read != 0) as u32 + 6
        },
        slot,
    )
}

#[kani::proof]
fn captures_padding_direct() {
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    let result = captures_padding(dst.as_mut_ptr() as *mut u32, 0);
    kani::assert(result == 7, "captures target result");
}

#[kani::proof]
fn captures_padding_guarded() {
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    let mut f: Target = captures_padding;
    let result = call_through_fn_mut(&mut f, dst.as_mut_ptr() as *mut u32, 0);
    kani::assert(result == 7, "captures target result");
}

/// A struct with a reference: no drop glue.
#[allow(dead_code)]
struct Holder<'a>(&'a u32);

/// Takes `_value` by value and drops it at its end, as `kani::internal::apply_closure`.
#[inline(never)]
fn consume<T>(_value: T) {}

#[inline(never)]
fn drops_adt(base: *mut u32, _choice: usize) -> u32 {
    let word = unsafe { &*base };
    consume(Holder(word));
    consume(ManuallyDrop::new(base));
    consume(MaybeUninit::new(base));
    unsafe { *base }
}

#[kani::proof]
fn drops_adt_direct() {
    let mut words = [5u32, 6];
    kani::assert(drops_adt(words.as_mut_ptr(), 0) == 5, "captures target result");
}

#[kani::proof]
fn drops_adt_guarded() {
    let mut words = [5u32, 6];
    let mut f: Target = drops_adt;
    let result = call_through_fn_mut(&mut f, words.as_mut_ptr(), 0);
    kani::assert(result == 5, "captures target result");
}
