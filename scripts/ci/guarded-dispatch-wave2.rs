// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for the second wave of guarded dispatch admissions.
//!
//! - `params_contract_guarded`: the shape of the U3 merge rows. The check closure of the function
//!   under contract captures the slice `v` by copy, a pointer to an analysis target, and borrows
//!   the parameters `dst` and `cmp`. Points-to does not tell the upvars apart, so their reads in
//!   the precondition resolve to the target; no statement marks a parameter, and they fail.
//! - `params_value_{direct,guarded}`: a tuple passed by value and read through references in a
//!   callee that also reads a target, as `swap_transfer` reads the `old` snapshot.
//! - `params_padding_{direct,guarded}`: a padded tuple parameter read through a pointer that a
//!   transmute of a reference gives, without a raw borrow that the local checks would mark. Its
//!   data byte is initialized by the call, which only the mark on entry records; its padding is
//!   not, and its read must fail.
//! - `abort_{unreached,reached}_{direct,guarded}`: a call of `abort_immediate`, as in
//!   `insertion_sort_shift_left`, not reached and reached.
//! - `clone_{init,padding}_{direct,guarded}`: the clone shim of a tuple of scalars, as `old`
//!   clones a snapshot. The read in the shim is checked: it fails when the tuple has bytes left
//!   uninitialized by a write through a cast pointer.
//! - `clone_pointer_guarded`: the clone shim of a tuple of raw pointers stays refused.
//! - `copy_back_{init,uninit}_{direct,guarded}`: the drop of a struct with raw pointer fields
//!   whose `Drop` impl copies through them, as `CopyOnDrop` in the sort implementation. The read
//!   after the drop sees the state of the copied value.
//! - `copy_padding_{direct,guarded}`: the `Drop` impl copies a value with padding into a local
//!   through its pointer field. Only points-to modeling the drop makes the local an analysis
//!   target, so only the guarded call checks its plain read, which fails; B skips the drop.
//! - `ref_back_guarded`: the drop of a struct with a reference field stays refused.

#![feature(core_intrinsics, fn_traits)]
#![allow(internal_features)]

use std::mem::MaybeUninit;
use std::ptr;

type Target = fn(*mut u32, usize) -> u32;
type Cmp = fn(&u32, &u32) -> bool;

const RESULT: &str = "wave2 target result";

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

// The merge shape: a function under contract that calls `FnMut::call_mut` of its comparator.

/// The comparator that the guarded call reaches.
#[inline(never)]
fn lt(a: &u32, b: &u32) -> bool {
    *a < *b
}

/// The cast makes the harness array an analysis target, as `can_dereference` does in U3.
#[inline(never)]
fn regions(v: &[u32], dst: *mut u32) -> bool {
    let bytes = v.as_ptr() as *const u8;
    v.len() == 2 && !bytes.is_null() && !dst.is_null()
}

#[inline(never)]
fn accepts(cmp: Cmp) -> bool {
    let _ = cmp;
    true
}

/// Like `bidirectional_merge` for two elements: compares through `is_less`, then writes the
/// smaller element to `dst`.
#[inline(never)]
unsafe fn pick2<F: FnMut(&u32, &u32) -> bool>(v: &[u32], dst: *mut u32, is_less: &mut F) {
    let (a, b) = (&v[0], &v[1]);
    let first = if is_less(b, a) { b } else { a };
    unsafe { *dst = *first };
}

/// Like `merge_profile`: the precondition reads `dst` and `cmp` in the check closure.
#[kani::requires(regions(v, dst) && accepts(cmp))]
#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, v.len()))]
#[kani::ensures(|_| !dst.is_null())]
unsafe fn merge_pick(v: &[u32], dst: *mut u32, cmp: Cmp) {
    let mut is_less = cmp;
    unsafe { pick2(v, dst, &mut is_less) }
}

#[kani::proof_for_contract(merge_pick)]
fn params_contract_guarded() {
    let v = [7u32, 5];
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    unsafe { merge_pick(&v, dst.as_mut_ptr() as *mut u32, lt) };
    kani::cover!(true, "params contract returns");
}

// Guarded targets of type `Target`, each with a direct and a guarded harness.

macro_rules! target_harnesses {
    ($direct:ident, $guarded:ident, $target:ident, $choice:literal, $result:literal) => {
        #[kani::proof]
        fn $direct() {
            let mut dst = MaybeUninit::<[u32; 2]>::uninit();
            let result = $target(dst.as_mut_ptr() as *mut u32, $choice);
            kani::assert(result == $result, RESULT);
        }

        #[kani::proof]
        fn $guarded() {
            let mut dst = MaybeUninit::<[u32; 2]>::uninit();
            let mut f: Target = $target;
            let result = call_through_fn_mut(&mut f, dst.as_mut_ptr() as *mut u32, $choice);
            kani::assert(result == $result, RESULT);
        }
    };
}

/// Reads `*a` for the target slot and for the parameter of `transfer`.
#[inline(never)]
fn less(a: &u32, b: &u32) -> bool {
    let left = *a;
    let right = *b;
    left < right
}

/// Takes the pair by value and compares its fields through references.
#[inline(never)]
fn transfer(pre: (u32, u32)) -> bool {
    less(&pre.0, &pre.1)
}

#[inline(never)]
fn value_params(base: *mut u32, _choice: usize) -> u32 {
    unsafe { *base = 3 };
    let slot = unsafe { &*base };
    let pre = (unsafe { *base }, 4u32);
    let before = less(slot, &pre.1);
    let ordered = transfer(pre);
    (before && ordered) as u32 + 5
}

target_harnesses!(params_value_direct, params_value_guarded, value_params, 0, 6);

/// Byte 0 of `(u8, u32)` is a data byte in either field order; the tuple has padding. A raw
/// borrow, `&raw` or a cast of a reference, would mark the pointee by its layout in the local
/// checks; the transmute of a reference does not, and makes `pair` an analysis target.
#[inline(never)]
fn read_pair(pair: (u8, u32)) -> u32 {
    let view = &pair;
    let start = unsafe { std::mem::transmute::<&(u8, u32), *const u8>(view) };
    let first = unsafe { *start };
    let all = unsafe { *(start as *const [u8; 8]) };
    first as u32 * 0 + all.len() as u32
}

#[inline(never)]
fn padding_params(base: *mut u32, _choice: usize) -> u32 {
    let read = read_pair((7, 9));
    unsafe { *base = read };
    read
}

target_harnesses!(params_padding_direct, params_padding_guarded, padding_params, 0, 8);

#[inline(never)]
fn abort_gate(base: *mut u32, choice: usize) -> u32 {
    if choice > 1 {
        std::intrinsics::abort_immediate();
    }
    unsafe { *base = 6 };
    6
}

target_harnesses!(abort_unreached_direct, abort_unreached_guarded, abort_gate, 0, 6);
target_harnesses!(abort_reached_direct, abort_reached_guarded, abort_gate, 2, 6);

/// Clones `word`. With `choice == 1`, the write through a pointer to `(u8, u64)` leaves the bytes
/// after the `u8` uninitialized, and the clone reads them.
#[inline(never)]
fn clone_pair(base: *mut u32, choice: usize) -> u32 {
    let mut word: (u64, u64) = (0, 0);
    let narrow = &raw mut word as *mut (u8, u64);
    unsafe { *narrow = (1, 2) };
    if choice == 0 {
        word = (3, 4);
    }
    let copy = <(u64, u64) as Clone>::clone(&word);
    unsafe { *base = 5 };
    (copy.0 != copy.1) as u32 * 0 + 5
}

target_harnesses!(clone_init_direct, clone_init_guarded, clone_pair, 0, 5);
target_harnesses!(clone_padding_direct, clone_padding_guarded, clone_pair, 1, 5);

#[inline(never)]
fn clone_pointers(base: *mut u32, _choice: usize) -> u32 {
    let pair = (base as *const u32, base as *const u32);
    let copy = <(*const u32, *const u32) as Clone>::clone(&pair);
    unsafe { *base = 5 };
    (copy.0 == copy.1) as u32 + 4
}

#[kani::proof]
fn clone_pointer_guarded() {
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    let mut f: Target = clone_pointers;
    let result = call_through_fn_mut(&mut f, dst.as_mut_ptr() as *mut u32, 0);
    kani::assert(result == 5, RESULT);
}

/// Copies `*src` to `dst` when dropped, as `CopyOnDrop`.
struct CopyBack {
    src: *const u32,
    dst: *mut u32,
}

impl Drop for CopyBack {
    fn drop(&mut self) {
        unsafe { ptr::copy_nonoverlapping(self.src, self.dst, 1) };
    }
}

/// With `choice == 1`, the copied value is uninitialized.
#[inline(never)]
fn copy_back(base: *mut u32, choice: usize) -> u32 {
    let ready = 8u32;
    let pending = MaybeUninit::<u32>::uninit();
    let src = if choice == 0 { &raw const ready } else { pending.as_ptr() };
    {
        let _guard = CopyBack { src, dst: base };
    }
    let back = unsafe { *base };
    if choice == 0 { back } else { 8 }
}

target_harnesses!(copy_back_init_direct, copy_back_init_guarded, copy_back, 0, 8);
target_harnesses!(copy_back_uninit_direct, copy_back_uninit_guarded, copy_back, 1, 8);

/// A value whose bytes 1 to 7 are padding, aligned as `u128`.
#[allow(dead_code)]
#[repr(C, align(16))]
struct Padded {
    tag: u8,
    value: u64,
}

/// Copies `*src` to `dst` when dropped, as `CopyBack`, for a `u128`.
struct WideBack {
    src: *const u128,
    dst: *mut u128,
}

impl Drop for WideBack {
    fn drop(&mut self) {
        unsafe { ptr::copy_nonoverlapping(self.src, self.dst, 1) };
    }
}

/// The drop copies `pad`, padding included, into `word`. Only the copy in the `Drop` impl makes
/// `word` an analysis target: its pointer is never cast.
#[inline(never)]
fn copy_padding(base: *mut u32, _choice: usize) -> u32 {
    let pad = Padded { tag: 1, value: 2 };
    let mut word: u128 = 0;
    {
        let _guard = WideBack { src: &raw const pad as *const u128, dst: &raw mut word };
    }
    let read = word;
    unsafe { *base = 4 };
    (read != 0) as u32 * 0 + 4
}

target_harnesses!(copy_padding_direct, copy_padding_guarded, copy_padding, 0, 4);

/// A `Drop` impl with a reference field.
struct RefBack<'a> {
    src: &'a u32,
    dst: *mut u32,
}

impl Drop for RefBack<'_> {
    fn drop(&mut self) {
        unsafe { *self.dst = *self.src };
    }
}

#[inline(never)]
fn ref_back(base: *mut u32, _choice: usize) -> u32 {
    let ready = 9u32;
    {
        let _guard = RefBack { src: &ready, dst: base };
    }
    unsafe { *base }
}

#[kani::proof]
fn ref_back_guarded() {
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    let mut f: Target = ref_back;
    let result = call_through_fn_mut(&mut f, dst.as_mut_ptr() as *mut u32, 0);
    kani::assert(result == 9, RESULT);
}
