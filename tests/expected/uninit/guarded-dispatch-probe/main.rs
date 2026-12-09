// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks --output-format regular
// compile-flags: -D warnings

//! A guarded dispatch of a call through a function pointer, written by hand on an unmodified
//! Kani: compare the address with each listed function and call the matching one directly. Any
//! other address reaches the original indirect call, which keeps the memory initialization
//! barrier.
//!
//! - A known target leaves the remaining branch unreachable: `direct_known`, `direct_assumed`,
//!   `closure_known` verify.
//! - With two listed targets chosen nondeterministically, the late read is reported on the path
//!   of the target that leaves the slot uninitialized: `*_two_targets` fail in `read_slot`.
//! - A function of the same type that is not listed reaches the barrier: `*_excluded` fail in
//!   `dispatch`.
//!
//! The `closure_*` harnesses pass the pointer through `&mut F` and `FnMut::call_mut`, with the
//! address restricted by an assumption, as a closure whose body is the dispatch.
//! `fn_pointer_shim` keeps `F` the function pointer type itself: the standard shim then makes the
//! indirect call, and the barrier inside it stays reachable.

#![feature(fn_traits)]

use std::{mem::MaybeUninit, ptr};

type Target = fn(*mut u8) -> u8;

/// A listed target that initializes the slot.
#[inline(never)]
fn initialize(slot: *mut u8) -> u8 {
    let byte = 7;
    // The copy both initializes the slot and gives the delayed UB analysis a target.
    unsafe { ptr::copy_nonoverlapping(&raw const byte, slot, 1) };
    1
}

/// A listed target of the same type that leaves the slot uninitialized.
#[inline(never)]
fn leave_uninitialized(_slot: *mut u8) -> u8 {
    2
}

/// A function of the same type that the dispatch does not list.
#[inline(never)]
fn excluded(slot: *mut u8) -> u8 {
    unsafe { *slot = 9 };
    3
}

/// The comparison `core::ptr::fn_addr_eq` makes, without its `FnPtr` shim.
fn same_address(f: Target, candidate: Target) -> bool {
    f as *const () == candidate as *const ()
}

/// The code a guarded dispatch would put in place of `f(slot)`.
#[inline(never)]
fn dispatch(f: Target, slot: *mut u8) -> u8 {
    if same_address(f, initialize) {
        initialize(slot)
    } else if same_address(f, leave_uninitialized) {
        leave_uninitialized(slot)
    } else {
        f(slot)
    }
}

#[inline(never)]
fn read_slot(slot: *const u8) -> u8 {
    unsafe { *slot }
}

fn choose_target() -> Target {
    match kani::any::<u8>() {
        0 => initialize,
        1 => leave_uninitialized,
        _ => excluded,
    }
}

#[kani::proof]
fn direct_known() {
    let mut slot = MaybeUninit::<u8>::uninit();
    let slot = slot.as_mut_ptr();
    assert_eq!(dispatch(initialize, slot), 1);
    assert_eq!(read_slot(slot), 7);
    kani::cover!(true, "direct_known reaches the end");
}

#[kani::proof]
fn direct_assumed() {
    let f = choose_target();
    kani::assume(same_address(f, initialize));
    let mut slot = MaybeUninit::<u8>::uninit();
    let slot = slot.as_mut_ptr();
    assert_eq!(dispatch(f, slot), 1);
    assert_eq!(read_slot(slot), 7);
    kani::cover!(true, "direct_assumed reaches the end");
}

#[kani::proof]
fn direct_two_targets() {
    let f: Target = if kani::any() { initialize } else { leave_uninitialized };
    let mut slot = MaybeUninit::<u8>::uninit();
    let slot = slot.as_mut_ptr();
    let result = dispatch(f, slot);
    kani::cover!(result == 1, "direct_two_targets calls the first target");
    kani::cover!(result == 2, "direct_two_targets calls the second target");
    // Only the second target leaves the slot uninitialized for this load.
    kani::assume(read_slot(slot) == 7);
}

#[kani::proof]
fn direct_excluded() {
    let mut slot = MaybeUninit::<u8>::uninit();
    assert_eq!(dispatch(excluded, slot.as_mut_ptr()), 3);
}

/// The call shape of a sort: the comparator is reached through `&mut F` and `FnMut::call_mut`.
#[inline(never)]
fn invoke<F: FnMut(*mut u8) -> u8>(f: &mut F, slot: *mut u8) -> u8 {
    FnMut::call_mut(f, (slot,))
}

#[inline(never)]
fn through_closure(f: Target, slot: *mut u8) -> u8 {
    let mut guarded = move |slot| dispatch(f, slot);
    invoke(&mut guarded, slot)
}

#[kani::proof]
fn closure_known() {
    let f = choose_target();
    kani::assume(same_address(f, initialize));
    let mut slot = MaybeUninit::<u8>::uninit();
    let slot = slot.as_mut_ptr();
    assert_eq!(through_closure(f, slot), 1);
    assert_eq!(read_slot(slot), 7);
    kani::cover!(true, "closure_known reaches the end");
}

#[kani::proof]
fn closure_two_targets() {
    let f = choose_target();
    kani::assume(same_address(f, initialize) || same_address(f, leave_uninitialized));
    let mut slot = MaybeUninit::<u8>::uninit();
    let slot = slot.as_mut_ptr();
    let result = through_closure(f, slot);
    kani::cover!(result == 1, "closure_two_targets calls the first target");
    kani::cover!(result == 2, "closure_two_targets calls the second target");
    kani::assume(read_slot(slot) == 7);
}

#[kani::proof]
fn closure_excluded() {
    let f = choose_target();
    kani::assume(same_address(f, excluded));
    let mut slot = MaybeUninit::<u8>::uninit();
    assert_eq!(through_closure(f, slot.as_mut_ptr()), 3);
}

#[kani::proof]
fn fn_pointer_shim() {
    let mut f = choose_target();
    kani::assume(same_address(f, initialize));
    let mut slot = MaybeUninit::<u8>::uninit();
    let slot = slot.as_mut_ptr();
    // `F` is the function pointer type, so `FnMut::call_mut` resolves to the standard shim, whose
    // body calls through the pointer. The assumption does not turn that call into a direct one.
    assert_eq!(invoke(&mut f, slot), 1);
    assert_eq!(read_slot(slot), 7);
}
