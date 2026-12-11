// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Controls for the third wave of guarded dispatch admissions.
//!
//! - `contract_{copy,direct,cast}_guarded`: the shape of the U3 merge rows. The check closure of
//!   the function under contract captures the slice `v` by copy and borrows the parameters `dst`
//!   and `cmp`. Points-to does not tell the upvars apart, so the reads of `dst` and `cmp` in the
//!   precondition resolve to the harness array as well. They are checked only when that array is
//!   an analysis target:
//!   - `copy`: as in `bidirectional_merge`, a helper returns the read and the write pointer in
//!     one tuple, so the write pointer that the body copies through also points to the array, and
//!     the copy makes it a target;
//!   - `direct`: the harness copies into the array before the call;
//!   - `cast`: only a cast of the array pointer to `*const u8`, as in the second wave fixture.
//!     This cast keeps the layout of the first byte, so it makes no target, and nothing is
//!     checked.
//! - `clone_{init,padding}_{direct,guarded}`: the clone shim of a tuple of scalars. rustc builds
//!   it field by field with calls of `<u64 as Clone>::clone`, so the read is in that callee, and
//!   its target is reached through the shim.
//! - `clone_pointer_guarded`: the clone shim of a tuple of raw pointers stays refused.
//! - `into_iter_{init,uninit}_{direct,guarded}`: the drop of the by-value iterator of a `for` loop
//!   over `[u32; 2]`.
//! - `from_fn_{init,uninit}_{direct,guarded}` and `from_fn_cell_{direct,guarded}`: the drop of the
//!   guard of `core::array::from_fn` for `u32` and for `Cell<u32>`.
//! - `offset_cell_{direct,guarded}`: `offset_from` of `*const Cell<u32>`, whose model queries
//!   the offset of a pointer to a cell.
//! - `into_iter_noisy_guarded`, `from_fn_noisy_guarded`, `offset_cell_pointer_guarded`: an
//!   element with drop glue and a cell of a pointer stay refused.

#![feature(fn_traits)]

use std::cell::Cell;
use std::mem::MaybeUninit;
use std::ptr;

type Target = fn(*mut u32, usize) -> u32;
type Cmp = fn(&u32, &u32) -> bool;

const RESULT: &str = "wave3 target result";

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, base: *mut u32, choice: usize) -> u32 {
    FnMut::call_mut(f, (base, choice))
}

// The merge shape: functions under contract that call `FnMut::call_mut` of their comparator.

/// The comparator that the guarded call reaches.
#[inline(never)]
fn lt(a: &u32, b: &u32) -> bool {
    *a < *b
}

/// The precondition of each contract. Its cast keeps the layout of the first byte of `u32`, so it
/// makes no analysis target (`tys_layout_equal_to_size`).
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

/// Like `merge_up`: copies the smaller element to `dst` and returns the remaining source and the
/// next destination in one tuple.
#[inline(never)]
unsafe fn step<F: FnMut(&u32, &u32) -> bool>(
    src: *const u32,
    dst: *mut u32,
    is_less: &mut F,
) -> (*const u32, *mut u32) {
    unsafe {
        let right = src.add(1);
        let take_right = is_less(&*right, &*src);
        let first = if take_right { right } else { src };
        ptr::copy_nonoverlapping(first, dst, 1);
        (if take_right { src } else { right }, dst.add(1))
    }
}

/// Like `bidirectional_merge` for two elements: the last copy writes through the pointer that the
/// tuple returned.
#[inline(never)]
unsafe fn merge2<F: FnMut(&u32, &u32) -> bool>(v: &[u32], dst: *mut u32, is_less: &mut F) {
    unsafe {
        let (rest, out) = step(v.as_ptr(), dst, is_less);
        ptr::copy_nonoverlapping(rest, out, 1);
    }
}

/// Like `bidirectional_merge` without copies: plain writes, as in the second wave fixture.
#[inline(never)]
unsafe fn pick2<F: FnMut(&u32, &u32) -> bool>(v: &[u32], dst: *mut u32, is_less: &mut F) {
    let (a, b) = (&v[0], &v[1]);
    let (first, second) = if is_less(b, a) { (b, a) } else { (a, b) };
    unsafe {
        *dst = *first;
        *dst.add(1) = *second;
    }
}

/// The merge shape with the tuple of `merge_up`.
#[kani::requires(regions(v, dst) && accepts(cmp) /* copy */)]
#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, v.len()))]
#[kani::ensures(|_| !dst.is_null())]
unsafe fn merge_copy(v: &[u32], dst: *mut u32, cmp: Cmp) {
    let mut is_less = cmp;
    unsafe { merge2(v, dst, &mut is_less) }
}

/// Plain writes; the harness makes its array a target.
#[kani::requires(regions(v, dst) && accepts(cmp) /* direct */)]
#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, v.len()))]
#[kani::ensures(|_| !dst.is_null())]
unsafe fn merge_direct(v: &[u32], dst: *mut u32, cmp: Cmp) {
    let mut is_less = cmp;
    unsafe { pick2(v, dst, &mut is_less) }
}

/// Plain writes and only the cast in `regions`.
#[kani::requires(regions(v, dst) && accepts(cmp) /* cast */)]
#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, v.len()))]
#[kani::ensures(|_| !dst.is_null())]
unsafe fn merge_cast(v: &[u32], dst: *mut u32, cmp: Cmp) {
    let mut is_less = cmp;
    unsafe { pick2(v, dst, &mut is_less) }
}

#[kani::proof_for_contract(merge_copy)]
fn contract_copy_guarded() {
    let v = [7u32, 5];
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    unsafe { merge_copy(&v, dst.as_mut_ptr() as *mut u32, lt) };
    kani::cover!(true, "copy contract returns");
}

#[kani::proof_for_contract(merge_direct)]
fn contract_direct_guarded() {
    let source = [7u32, 5];
    let mut v = [0u32; 2];
    // The copy makes `v` an analysis target.
    unsafe { ptr::copy_nonoverlapping(source.as_ptr(), v.as_mut_ptr(), 2) };
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    unsafe { merge_direct(&v, dst.as_mut_ptr() as *mut u32, lt) };
    kani::cover!(true, "direct contract returns");
}

#[kani::proof_for_contract(merge_cast)]
fn contract_cast_guarded() {
    let v = [7u32, 5];
    let mut dst = MaybeUninit::<[u32; 2]>::uninit();
    unsafe { merge_cast(&v, dst.as_mut_ptr() as *mut u32, lt) };
    kani::cover!(true, "cast contract returns");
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

macro_rules! refused_harness {
    ($guarded:ident, $target:ident, $result:literal) => {
        #[kani::proof]
        fn $guarded() {
            let mut dst = MaybeUninit::<[u32; 2]>::uninit();
            let mut f: Target = $target;
            let result = call_through_fn_mut(&mut f, dst.as_mut_ptr() as *mut u32, 0);
            kani::assert(result == $result, RESULT);
        }
    };
}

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

refused_harness!(clone_pointer_guarded, clone_pointers, 5);

/// Sums an array by value. With `choice == 1`, the second element is read from uninitialized
/// memory before the loop.
#[inline(never)]
fn into_iter_sum(base: *mut u32, choice: usize) -> u32 {
    let slot = MaybeUninit::<u32>::uninit();
    let second = if choice == 0 {
        4
    } else {
        unsafe { *slot.as_ptr() } /* into_iter */
    };
    let mut total = 0;
    for value in [3u32, second] {
        total += value % 8;
    }
    unsafe { *base = total };
    if choice == 0 { total } else { 7 }
}

target_harnesses!(into_iter_init_direct, into_iter_init_guarded, into_iter_sum, 0, 7);
target_harnesses!(into_iter_uninit_direct, into_iter_uninit_guarded, into_iter_sum, 1, 7);

/// Builds an array with `from_fn`. With `choice == 1`, the seed is read from uninitialized memory
/// before the call. The closure captures only the local `seed`, which its assignment marks: a
/// captured parameter would fail its read on B (see `params_value` in the second wave).
#[inline(never)]
fn from_fn_pair(base: *mut u32, choice: usize) -> u32 {
    let slot = MaybeUninit::<u32>::uninit();
    let seed = if choice == 0 {
        1
    } else {
        unsafe { *slot.as_ptr() } /* from_fn */
    };
    let pair: [u32; 2] = std::array::from_fn(|index| index as u32 + seed % 2);
    unsafe { *base = pair[0] % 8 };
    if choice == 0 { pair[0] + pair[1] } else { 3 }
}

target_harnesses!(from_fn_init_direct, from_fn_init_guarded, from_fn_pair, 0, 3);
target_harnesses!(from_fn_uninit_direct, from_fn_uninit_guarded, from_fn_pair, 1, 3);

#[inline(never)]
fn from_fn_cells(base: *mut u32, _choice: usize) -> u32 {
    let cells: [Cell<u32>; 2] = std::array::from_fn(|index| Cell::new(index as u32 + 1));
    cells[0].set(cells[1].get() + 1);
    unsafe { *base = cells[0].get() };
    cells[0].get()
}

target_harnesses!(from_fn_cell_direct, from_fn_cell_guarded, from_fn_cells, 0, 3);

#[inline(never)]
fn offset_cells(base: *mut u32, _choice: usize) -> u32 {
    let cells = [Cell::new(1u32), Cell::new(2)];
    let first = &raw const cells[0];
    let second = &raw const cells[1];
    let distance = unsafe { second.offset_from(first) };
    unsafe { *base = distance as u32 };
    distance as u32 + 4
}

target_harnesses!(offset_cell_direct, offset_cell_guarded, offset_cells, 0, 5);

/// An element with drop glue.
struct Noisy(u32);

impl Drop for Noisy {
    fn drop(&mut self) {
        self.0 = 0;
    }
}

#[inline(never)]
fn into_iter_noisy(base: *mut u32, _choice: usize) -> u32 {
    let mut total = 0;
    for value in [Noisy(3), Noisy(4)] {
        total += value.0;
    }
    unsafe { *base = total };
    total
}

refused_harness!(into_iter_noisy_guarded, into_iter_noisy, 7);

#[inline(never)]
fn from_fn_noisy(base: *mut u32, _choice: usize) -> u32 {
    let pair: [Noisy; 2] = std::array::from_fn(|index| Noisy(index as u32 + 1));
    let total = pair[0].0 + pair[1].0;
    std::mem::forget(pair);
    unsafe { *base = total };
    total
}

refused_harness!(from_fn_noisy_guarded, from_fn_noisy, 3);

#[inline(never)]
fn offset_cell_pointers(base: *mut u32, _choice: usize) -> u32 {
    let cells = [Cell::new(base as *const u32), Cell::new(base as *const u32)];
    let first = &raw const cells[0];
    let second = &raw const cells[1];
    let distance = unsafe { second.offset_from(first) };
    unsafe { *base = distance as u32 };
    distance as u32 + 4
}

refused_harness!(offset_cell_pointer_guarded, offset_cell_pointers, 5);
