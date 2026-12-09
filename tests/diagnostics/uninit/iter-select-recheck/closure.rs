// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

extern crate core;

#[kani::proof]
fn from_fn_captured_ref() {
    let input: [u8; 2] = kani::any();
    let output: [u8; 2] = core::array::from_fn(|i| input[i]);
    assert!(output == input);
    kani::cover!(output == input, "captured ref from_fn returned");
}

#[kani::proof]
fn from_fn_no_capture() {
    let output: [u8; 2] = core::array::from_fn(|i| i as u8);
    assert!(output == [0, 1]);
    kani::cover!(output == [0, 1], "no capture from_fn returned");
}
