// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

#[kani::ensures(|r| r.0 == input && r.1 <= 1)]
fn pair(input: u64) -> (u64, u8) {
    (input, 0)
}

#[kani::proof_for_contract(pair)]
fn check_ordinary_return() {
    let input = kani::any();
    let result = pair(input);
    kani::assert(result == (input, 0), "Check returns the actual ordinary value");
}

#[kani::proof]
#[kani::stub_verified(pair)]
fn replace_ordinary_return() {
    let input = kani::any();
    let result = pair(input);
    kani::assert(result.0 == input && result.1 <= 1, "ordinary Replace preserves its post");
    kani::cover!(result.1 == 0, "ordinary Replace can return 0");
    kani::cover!(result.1 == 1, "ordinary Replace can return 1");
}
