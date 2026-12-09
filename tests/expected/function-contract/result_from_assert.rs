// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts

#[kani::result_from(p)]
fn maybe_reassign(mut p: *const u32, other: *const u32, reassign: bool) -> *const u32 {
    if reassign {
        p = other;
    }
    p
}

#[kani::proof]
fn assert_keeps_entry_object() {
    let first = [1];
    let second = [2];
    maybe_reassign(first.as_ptr(), second.as_ptr(), false);
}

#[kani::proof]
fn assert_rejects_reassigned_object() {
    let first = [1];
    let second = [2];
    maybe_reassign(first.as_ptr(), second.as_ptr(), true);
}
