// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

#[kani::ensures(|r| *r == dst.wrapping_add(1))]
fn next(dst: *mut u64) -> *mut u64 {
    dst.wrapping_add(1)
}

#[kani::proof_for_contract(next)]
fn check_single_raw_return() {
    let mut output = [0, 0];
    let dst = output.as_mut_ptr();
    let result = next(dst);
    kani::assert(result == dst.wrapping_add(1), "Single pointer Check returns the next cursor");
}

#[kani::proof]
#[kani::stub_verified(next)]
fn replace_single_raw_return() {
    let mut output = [0, 0];
    let dst = output.as_mut_ptr();
    let result = next(dst);
    unsafe { result.write(9) };
    kani::assert(output == [0, 9], "Single pointer Replace writes through its returned cursor");
    kani::cover!(true, "Single pointer Replace reaches the next step");
}
