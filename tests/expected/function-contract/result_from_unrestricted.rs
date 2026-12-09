// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zmem-predicates -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

#[kani::requires(kani::mem::can_write(p.wrapping_add(1)))]
#[kani::result_from(p, _)]
#[kani::ensures(|r| {
    let next = p.wrapping_add(1);
    // CBMC pointer equality compares encoded offsets. Also constrain the bounds
    // used by the memory model when it expands a symbolic byte displacement.
    r.0 == next
        && kani::mem::same_allocation(next, r.0)
        && (r.1 == p.cast_const() || r.1 == other)
})]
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
    let (out, unrestricted) = pair(p, other.as_ptr());
    kani::cover!(
        unrestricted == p.cast_const(),
        "Unrestricted field can point into the selected input"
    );
    kani::cover!(
        unrestricted == other.as_ptr(),
        "Unrestricted field can point into another object"
    );
    unsafe { out.write(9) };
    kani::assert(values == [0, 9], "Constrained mutable field can write into the selected input");
}
