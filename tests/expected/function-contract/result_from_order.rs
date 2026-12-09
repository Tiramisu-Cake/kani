// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zmem-predicates -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

#[kani::result_from(p)]
#[kani::requires(kani::mem::can_dereference(dst))]
#[kani::modifies(dst)]
#[kani::ensures(|_| unsafe { *dst } == (old(unsafe { *dst }) ^ 1))]
unsafe fn outside(p: *const u32, dst: *mut u8) -> *const u32 {
    unsafe { *dst ^= 1 };
    p
}

#[kani::requires(kani::mem::can_dereference(dst))]
#[kani::modifies(dst)]
#[kani::ensures(|_| unsafe { *dst } == (old(unsafe { *dst }) ^ 1))]
#[kani::result_from(p)]
unsafe fn inside(p: *const u32, dst: *mut u8) -> *const u32 {
    unsafe { *dst ^= 1 };
    p
}

#[kani::proof_for_contract(outside)]
fn check_outer() {
    let values = [1, 2];
    let mut dst = 4;
    unsafe { outside(values.as_ptr(), &mut dst) };
}

#[kani::proof_for_contract(inside)]
fn check_inner() {
    let values = [1, 2];
    let mut dst = 4;
    unsafe { inside(values.as_ptr(), &mut dst) };
}

#[kani::proof]
#[kani::stub_verified(outside)]
#[kani::stub_verified(inside)]
fn replace_both() {
    let values = [1, 2];
    let other = [3, 4];
    let p = values.as_ptr();
    let mut dst = 4;
    let outer = unsafe { outside(p, &mut dst) };
    kani::assert(dst == 5, "Outer clause preserves modifies and old");
    let inner = unsafe { inside(p, &mut dst) };
    kani::assert(dst == 4, "Inner clause preserves modifies and old");
    kani::assert(outer != other.as_ptr(), "Outer clause excludes a different object");
    kani::assert(inner != other.as_ptr(), "Inner clause excludes a different object");
    kani::cover!(outer == p, "Outer clause can return p");
    kani::cover!(outer == p.wrapping_add(1), "Outer clause can return p.add(1)");
    kani::cover!(inner == p, "Inner clause can return p");
    kani::cover!(inner == p.wrapping_add(1), "Inner clause can return p.add(1)");
}
