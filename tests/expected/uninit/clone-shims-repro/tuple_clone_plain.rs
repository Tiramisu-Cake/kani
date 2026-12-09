// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[kani::proof]
fn tuple_clone_plain() {
    let value: u8 = kani::any();
    let original = (value, 7u8);
    let cloned = original.clone();
    assert!(cloned.0 == value);
    assert!(cloned.1 == 7);
}
