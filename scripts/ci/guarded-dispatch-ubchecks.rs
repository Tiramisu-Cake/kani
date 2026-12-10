// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Paired controls for the UbChecks dead-branch rule of guarded dispatch.
//!
//! Each operation runs through a std wrapper whose precondition check sits behind
//! `check_language_ub()`: once directly and once through `FnMut::call_mut` on a function
//! pointer. The violated side must fail the operation's own property while the std panic
//! barriers on the precondition branch stay `SUCCESS`. The live controls keep a
//! `caller_location` call on a branch that goto does take, or behind a lookalike condition, and
//! must stay outside guarded dispatch.

#![feature(fn_traits)]

use std::panic::Location;
use std::ptr;

type Target = fn(*mut u32, usize) -> u32;

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

/// Copy the first two words of four over the words starting at `dst`.
#[inline(never)]
fn copy_words(base: *mut u32, dst: usize) -> u32 {
    kani::cover!(true, "copy target reaches the copy");
    unsafe { ptr::copy_nonoverlapping(base as *const u32, base.wrapping_add(dst), 2) };
    kani::cover!(true, "copy target returns after the copy");
    0
}

/// Read a word `offset` bytes after `base`.
#[inline(never)]
fn read_word(base: *mut u32, offset: usize) -> u32 {
    let src = base.cast::<u8>().wrapping_add(offset).cast::<u32>();
    kani::cover!(true, "volatile target reaches the read");
    let value = unsafe { ptr::read_volatile(src as *const u32) };
    kani::cover!(true, "volatile target returns after the read");
    value
}

/// Reach `caller_location` on a branch that goto takes for `flag == 7`.
#[inline(never)]
fn located_line(base: *mut u32, flag: usize) -> u32 {
    if flag == 7 { Location::caller().line() } else { unsafe { *base } }
}

/// The name of the std helper, but an ordinary constant result rather than the UB checks.
#[inline(never)]
fn check_language_ub() -> bool {
    false
}

/// A precondition-shaped branch that the rule must not recognize by the callee's name.
#[inline(never)]
fn lookalike_line(base: *mut u32, _flag: usize) -> u32 {
    if check_language_ub() { Location::caller().line() } else { unsafe { *base } }
}

fn copy_direct(dst: usize) {
    let mut words = [11u32, 22, 33, 44];
    let base = &raw mut words as *mut u32;
    copy_words(base, dst);
    if dst == 2 {
        kani::assert(words[2] == 11 && words[3] == 22, "copy wrote the tail");
    }
}

fn copy_guarded(dst: usize) {
    let mut words = [11u32, 22, 33, 44];
    let base = &raw mut words as *mut u32;
    let mut f: Target = copy_words;
    call_through_fn_mut(&mut f, base, dst);
    if dst == 2 {
        kani::assert(words[2] == 11 && words[3] == 22, "copy wrote the tail");
    }
}

fn volatile_direct(offset: usize) {
    let mut words = [0x1234_5678u32; 2];
    let base = &raw mut words as *mut u32;
    let value = read_word(base, offset);
    if offset == 0 {
        kani::assert(value == 0x1234_5678, "volatile read the word");
    }
}

fn volatile_guarded(offset: usize) {
    let mut words = [0x1234_5678u32; 2];
    let base = &raw mut words as *mut u32;
    let mut f: Target = read_word;
    let value = call_through_fn_mut(&mut f, base, offset);
    if offset == 0 {
        kani::assert(value == 0x1234_5678, "volatile read the word");
    }
}

#[kani::proof]
fn ubchecks_copy_direct_valid() {
    copy_direct(2);
}

#[kani::proof]
fn ubchecks_copy_direct_overlap() {
    copy_direct(1);
}

#[kani::proof]
fn ubchecks_copy_guarded_valid() {
    copy_guarded(2);
}

#[kani::proof]
fn ubchecks_copy_guarded_overlap() {
    copy_guarded(1);
}

#[kani::proof]
fn ubchecks_volatile_direct_aligned() {
    volatile_direct(0);
}

#[kani::proof]
fn ubchecks_volatile_direct_unaligned() {
    volatile_direct(1);
}

#[kani::proof]
fn ubchecks_volatile_guarded_aligned() {
    volatile_guarded(0);
}

#[kani::proof]
fn ubchecks_volatile_guarded_unaligned() {
    volatile_guarded(1);
}

#[kani::proof]
fn ubchecks_live_panic_direct() {
    let mut word = 5u32;
    let line = located_line(&raw mut word, 7);
    kani::cover!(line != 0, "live panic control returns a line");
}

#[kani::proof]
fn ubchecks_live_panic_guarded() {
    let mut word = 5u32;
    let mut f: Target = located_line;
    let line = call_through_fn_mut(&mut f, &raw mut word, 7);
    kani::cover!(line != 0, "live panic control returns a line");
}

#[kani::proof]
fn ubchecks_lookalike_guarded() {
    let mut word = 5u32;
    let mut f: Target = lookalike_line;
    let value = call_through_fn_mut(&mut f, &raw mut word, 0);
    kani::assert(value == 5, "lookalike control read the word");
}
