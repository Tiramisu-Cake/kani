// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for the pointer query hooks and the empty drop glue of closures in guarded dispatch.
//!
//! The U3 row reaches `kani::mem::pointer_object` and `kani::mem::pointer_offset` through
//! `can_dereference` and `offset_from` in its contract clauses, and drops closures whose upvars
//! are references to raw pointers in `kani::internal::apply_closure`. Each positive target here
//! has one of these shapes. Through `FnMut::call_mut` it must behave as the direct call.
//!
//! The negative targets must stay declined: a hook that reads its pointee
//! (`kani::internal::untracked_deref`), and a closure that owns a value with drop glue.
//!
//! The padding pair uses the result of `pointer_offset` as the offset of a write of a padded
//! tuple into a `u128` local of the harness, through a static pointer. The harness then reads
//! the local. The read must fail through the guarded call as through the direct one.

#![feature(fn_traits)]

type Target = fn(*mut u32, usize) -> u32;

/// The harness local that the padding target writes.
static mut P: *mut u128 = std::ptr::null_mut();

unsafe extern "C" {
    fn hooks_opaque_effect();
}

/// A value whose drop glue calls a foreign function.
struct Opaque;

impl Drop for Opaque {
    fn drop(&mut self) {
        unsafe { hooks_opaque_effect() }
    }
}

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

/// Takes the closure by value and drops it at its end, as `kani::internal::apply_closure`.
#[inline(never)]
fn apply<U: Fn(&u32) -> bool>(f: U, x: &u32) -> bool {
    f(x)
}

/// A precondition such as a `requires` clause: `can_dereference` checks the initialization of
/// the word through `pointer_object` and `pointer_offset` of a `*const u8`.
#[inline(never)]
fn readable(ptr: *const u32) -> bool {
    kani::mem::can_dereference(ptr)
}

#[inline(never)]
fn hooks_object(base: *mut u32, _choice: usize) -> u32 {
    kani::assert(readable(base as *const u32), "hooks precondition holds");
    unsafe { *base }
}

/// `offset_from` uses `pointer_offset` of both `*const u32` pointers.
#[inline(never)]
fn hooks_offset(base: *mut u32, _choice: usize) -> u32 {
    let start = base as *const u32;
    let end = start.wrapping_add(3);
    let distance = unsafe { end.offset_from(start) };
    kani::assert(distance == 3, "hooks distance computed");
    unsafe { *base }
}

/// The closure captures `ptr` by reference: its upvar is a `&*mut u32`, and its drop glue is
/// empty.
#[inline(never)]
fn hooks_closure(base: *mut u32, _choice: usize) -> u32 {
    let ptr = base;
    let five = 5u32;
    kani::assert(apply(|value: &u32| unsafe { *ptr } == *value, &five), "hooks closure applied");
    unsafe { *base }
}

/// A hook that reads its pointee stays opaque.
#[inline(never)]
fn hooks_untracked(base: *mut u32, _choice: usize) -> u32 {
    kani::internal::untracked_deref(unsafe { &*base })
}

/// The closure owns a value with drop glue, so its own drop glue is not empty.
#[inline(never)]
fn hooks_closure_opaque(_base: *mut u32, _choice: usize) -> u32 {
    let owned = Opaque;
    let five = 5u32;
    let _ = apply(
        move |value: &u32| {
            let _held = &owned;
            *value == 5
        },
        &five,
    );
    5
}

/// The offset of the write comes from `pointer_offset` through `offset_from`; its provenance
/// comes from the static pointer to the harness local.
#[inline(never)]
fn hooks_padding(_base: *mut u32, _choice: usize) -> u32 {
    // Load the pointer into a local first: the cast operand is the analysis target.
    let target: *mut u128 = unsafe { P };
    let bytes = target as *mut u8;
    let offset = unsafe { bytes.wrapping_add(4).offset_from(bytes) } as usize;
    let tuple = bytes.wrapping_add(offset - 4) as *mut (u8, u32, u64);
    unsafe { *tuple = (4, 4, 4) }
    7
}

fn guarded(target: Target, expected: u32) {
    let mut words = [5u32, 6, 7, 8];
    let mut f: Target = target;
    let result = call_through_fn_mut(&mut f, words.as_mut_ptr(), 0);
    kani::assert(result == expected, "hooks target result");
}

#[kani::proof]
fn hooks_object_direct() {
    let mut words = [5u32, 6, 7, 8];
    kani::assert(hooks_object(words.as_mut_ptr(), 0) == 5, "hooks target result");
}

#[kani::proof]
fn hooks_object_guarded() {
    guarded(hooks_object, 5);
}

#[kani::proof]
fn hooks_offset_direct() {
    let mut words = [5u32, 6, 7, 8];
    kani::assert(hooks_offset(words.as_mut_ptr(), 0) == 5, "hooks target result");
}

#[kani::proof]
fn hooks_offset_guarded() {
    guarded(hooks_offset, 5);
}

#[kani::proof]
fn hooks_closure_direct() {
    let mut words = [5u32, 6, 7, 8];
    kani::assert(hooks_closure(words.as_mut_ptr(), 0) == 5, "hooks target result");
}

#[kani::proof]
fn hooks_closure_guarded() {
    guarded(hooks_closure, 5);
}

#[kani::proof]
fn hooks_padding_direct() {
    let mut value = 1u128;
    unsafe { P = &raw mut value };
    let mut words = [5u32, 6, 7, 8];
    kani::assert(hooks_padding(words.as_mut_ptr(), 0) == 7, "hooks target result");
    kani::assert(value != 0, "padding value read");
}

#[kani::proof]
fn hooks_padding_guarded() {
    let mut value = 1u128;
    unsafe { P = &raw mut value };
    guarded(hooks_padding, 7);
    kani::assert(value != 0, "padding value read");
}

#[kani::proof]
fn hooks_untracked_guarded() {
    guarded(hooks_untracked, 5);
}

#[kani::proof]
fn hooks_closure_opaque_guarded() {
    guarded(hooks_closure_opaque, 5);
}
