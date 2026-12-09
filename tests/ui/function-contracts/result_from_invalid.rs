// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts

extern crate core;
extern crate kani;

use kani::result_from as origin;

#[kani::result_from(*p)]
fn expression(p: *const u8) -> *const u8 {
    p
}

#[kani::result_from(p)]
fn arity(p: *const u8) -> (*const u8, *const u8) {
    (p, p)
}

#[kani::result_from(missing)]
fn unknown_parameter(p: *const u8) -> *const u8 {
    p
}

#[kani::result_from(reference)]
fn reference_parameter(reference: &u8) -> *const u8 {
    reference
}

#[kani::result_from(p)]
fn reference_binding(ref p: *const u8) -> *const u8 {
    *p
}

#[kani::result_from(p)]
fn non_pointer_result(p: *const u8) -> usize {
    p as usize
}

#[kani::result_from(p)]
#[origin(p)]
#[kani::ensures(|_| true)]
fn duplicate(p: *const u8) -> *const u8 {
    p
}
