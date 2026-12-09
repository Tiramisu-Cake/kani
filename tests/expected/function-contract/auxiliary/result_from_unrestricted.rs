// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

#[kani::result_from(p, _)]
#[kani::ensures(|r| r.0 == p.wrapping_add(1) && (r.1 == p.cast_const() || r.1 == other))]
fn pair(p: *mut u32, other: *const u32) -> (*mut u32, *const u32) {
    (p.wrapping_add(1), other)
}

#[kani::proof_for_contract(pair)]
fn check_pair() {
    let mut values = [0, 0];
    let other = [1];
    pair(values.as_mut_ptr(), other.as_ptr());
}

#[kani::proof]
#[kani::stub_verified(pair)]
fn replace_pair() {
    let mut values = [0, 0];
    let other = [1];
    let p = values.as_mut_ptr();
    let r = pair(p, other.as_ptr());
    kani::cover!(r.1 == p.cast_const(), "Unrestricted field can point into the selected input");
    kani::cover!(r.1 == other.as_ptr(), "Unrestricted field can point into another object");
    unsafe { r.0.write(9) };
    kani::assert(values == [0, 9], "Constrained mutable field can write into the selected input");
}

#[kani::result_from(p)]
fn before_begin(p: *const u32) -> *const u32 {
    p.wrapping_sub(1)
}

#[kani::proof_for_contract(before_begin)]
fn check_before_begin() {
    let values = [0, 0];
    before_begin(values.as_ptr());
}

#[kani::proof]
#[kani::stub_verified(before_begin)]
fn replace_before_begin() {
    let values = [0, 0];
    let p = values.as_ptr();
    let out = before_begin(p);
    kani::cover!(out == p.wrapping_sub(1), "Constrained field can point one element before begin");
    let largest_displacement = (1isize << (isize::BITS - OBJECT_BITS - 1)) - 1;
    kani::cover!(
        out == p.wrapping_byte_offset(largest_displacement),
        "Constrained field can reach the maximum positive encoded offset"
    );
}
