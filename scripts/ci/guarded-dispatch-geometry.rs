// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Same-allocation control for the U3 guarded-dispatch CI job.
#![feature(fn_traits)]

type Comparator = fn(*const u8) -> bool;

#[inline(never)]
fn accept(_ptr: *const u8) -> bool {
    true
}

#[inline(never)]
fn call_comparator(cmp: &mut Comparator, ptr: *const u8) -> bool {
    FnMut::call_mut(cmp, (ptr,))
}

#[kani::proof]
fn fnptr_guarded_geometry() {
    let source = 1u8;
    let separate = 2u8;
    let src = &raw const source;
    let overlap: bool = kani::any();
    let dst = if overlap { src } else { &raw const separate };

    // Each region is exactly one live byte. It overlaps iff both pointers
    // designate the same allocation. Check the precondition before dispatch.
    let disjoint = !kani::mem::same_allocation(src, dst);
    // A havocked object number would also reach both outcomes below.
    kani::assert(disjoint != overlap, "geometry matches the chosen regions");
    kani::cover!(disjoint, "geometry reaches disjoint regions");
    kani::assert(disjoint, "geometry rejects overlapping regions");
    let mut cmp: Comparator = accept;
    let accepted = call_comparator(&mut cmp, dst);
    kani::cover!(disjoint && accepted, "geometry reaches comparator after the precondition");
}
