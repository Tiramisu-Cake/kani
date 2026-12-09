// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[kani::proof]
fn closure_clone_plain() {
    let value: u8 = kani::any();
    let read = move || value;
    let cloned = read.clone();
    assert!(cloned() == value);
}
