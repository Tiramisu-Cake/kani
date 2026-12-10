// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks --output-format regular
// compile-flags: -D warnings -Zmir-opt-level=0 --emit=mir

//! Regression fixtures for harness-local guarded dispatch in the standard `FnMut::call_mut` shim.
//! The candidate-only cases are selected by `KANI_GUARDED_DISPATCH_HARNESS`; the baseline and
//! unsupported residual keep ordinary B behavior.

#![feature(fn_traits)]

use std::ptr;

type Target = fn(*mut u128) -> u8;

fn same_address(f: Target, candidate: Target) -> bool {
    f as *const () == candidate as *const ()
}

#[repr(C)]
struct Padded {
    first: u8,
    middle: u32,
    last: u64,
}

/// Copies a fully initialized aggregate whose C layout contains padding over the slot.
#[inline(never)]
fn copy_padded(slot: *mut u128) -> u8 {
    let source = Padded { first: 1, middle: 2, last: 3 };
    // Keep the bytewise copy in this ordinary address-taken function. The test observes the
    // delayed `CheckRef` on the caller's local `u128` after the call returns.
    unsafe {
        ptr::copy_nonoverlapping(&source, slot.cast::<Padded>(), 1);
    }
    1
}

/// A second ordinary target, with a distinct result, that leaves the slot untouched.
#[inline(never)]
fn leave_slot(_slot: *mut u128) -> u8 {
    2
}

/// A clean candidate for guarded dispatch and the copied-reify B control.
#[inline(never)]
fn initialize_slot(slot: *mut u128) -> u8 {
    unsafe { slot.write(0x1234) };
    3
}

/// The exact harness-local generic wrapper whose monomorphized body calls the fn-pointer shim.
#[inline(never)]
fn call_through_fn_mut(f: &mut Target, slot: *mut u128) -> u8 {
    FnMut::call_mut(f, (slot,))
}

#[kani::proof]
fn fnptr_guarded_two_targets() {
    let mut value = 0u128;
    let slot = &raw mut value;
    let mut f: Target = if kani::any() { copy_padded } else { leave_slot };
    let result = call_through_fn_mut(&mut f, slot);
    kani::cover!(result == 1, "guarded path calls padding-copy target");
    kani::cover!(result == 2, "guarded path calls untouched target");
    // Ordinary MIR Copy after the shim call; the padding-copy arm must be linked through
    // points-to's loading of the rewritten shim body.
    let observed: u128 = value;
    kani::cover!(observed == 0, "the untouched target leaves the initialized slot unchanged");
}

#[kani::proof]
fn fnptr_direct_baseline() {
    let mut value = 0u128;
    let slot = &raw mut value;
    let choose_padding_copy = kani::any();
    let _result = if choose_padding_copy { copy_padded(slot) } else { leave_slot(slot) };
    let observed: u128 = value;
    kani::cover!(observed == 0, "paired direct baseline untouched branch");
}

#[kani::proof]
fn fnptr_guarded_clean() {
    // Exercise a B-resolved indirect call in the same harness as the admitted shim.
    let mut b_value = 0u128;
    let b_target: Target = initialize_slot;
    let b_copy = b_target;
    kani::assert(b_copy(&raw mut b_value) == 3, "B target alongside guarded dispatch");
    kani::assert(b_value == 0x1234, "B target wrote the guarded harness's separate slot");

    let mut value = 0u128;
    let slot = &raw mut value;
    let mut f: Target = initialize_slot;
    kani::assert(call_through_fn_mut(&mut f, slot) == 3, "clean target returned");
    kani::assert(value == 0x1234, "clean target initialized the slot");
    kani::cover!(true, "clean guarded path reaches the end");
}

#[kani::proof]
fn fnptr_guarded_residual_closure() {
    let mut value = 0u128;
    let slot = &raw mut value;
    // The ordinary target is eligible; the closure reify is excluded. Select only the excluded
    // address so the guarded call's residual stays reachable and hits the standard shim barrier.
    let excluded: Target = |ptr| {
        unsafe { ptr.write(9) };
        4
    };
    let mut f: Target = if kani::any() { initialize_slot } else { excluded };
    kani::assume(same_address(f, excluded));
    let _ = call_through_fn_mut(&mut f, slot);
}

#[kani::proof]
fn fnptr_b_copied_reify() {
    let mut value = 0u128;
    let slot = &raw mut value;
    let source: Target = initialize_slot;
    let copied = source;
    // B's local resolver follows this Copy and proves the sole target. Keep the actual call
    // through the copied function-pointer local so the emitted MIR checks nit 5 directly.
    kani::assert(copied(slot) == 3, "B resolved the copied target");
    kani::assert(value == 0x1234, "B target initialized the slot");
}
