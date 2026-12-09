// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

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
