// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Form 2 of issue 5104 (comment of 12 November): a byte read at offset 5 through element
//! pointers of a local `[[u8; 16]; 2]` made by `each_mut().map(..)`, chosen by a symbolic index.
//! `rows_each_mut` and `rows_raw` are `each_mut_pointers` and `raw_pointers` of that comment,
//! bodies unchanged. Every other harness changes exactly one factor of `rows_each_mut`.
//! Each harness is run alone with `--harness NAME --exact`.

/// Reported FAILED.
#[kani::proof]
fn rows_each_mut() {
    let tags: [u8; 2] = kani::any();
    let mut rows = [[0_u8; 16]; 2];
    rows[0][5] = tags[0];
    rows[1][5] = tags[1];
    let pointers = rows.each_mut().map(|row| core::ptr::from_mut(row).cast::<u8>());
    let index: usize = kani::any_where(|index| *index < 2);
    let value = unsafe { *pointers[index].add(5) };
    assert!(value == tags[index]);
}

/// Passing pair of form 2, reported SUCCESSFUL: literal `&raw mut rows[k]` pointers.
#[kani::proof]
fn rows_raw() {
    let tags: [u8; 2] = kani::any();
    let mut rows = [[0_u8; 16]; 2];
    rows[0][5] = tags[0];
    rows[1][5] = tags[1];
    let pointers = [(&raw mut rows[0]).cast::<u8>(), (&raw mut rows[1]).cast::<u8>()];
    let index: usize = kani::any_where(|index| *index < 2);
    let value = unsafe { *pointers[index].add(5) };
    assert!(value == tags[index]);
}

/// Factor: a typed read `(*p)[5]` through the `each_mut` pointers, without the cast to `u8`.
#[kani::proof]
fn rows_each_mut_typed() {
    let tags: [u8; 2] = kani::any();
    let mut rows = [[0_u8; 16]; 2];
    rows[0][5] = tags[0];
    rows[1][5] = tags[1];
    let pointers = rows.each_mut().map(|row| core::ptr::from_mut(row));
    let index: usize = kani::any_where(|index| *index < 2);
    let value = unsafe { (*pointers[index])[5] };
    assert!(value == tags[index]);
}

/// Factor: the index fixed to 1. This is `each_mut_fixed_index` of the comment, reported
/// SUCCESSFUL.
#[kani::proof]
fn rows_each_mut_fixed() {
    let tags: [u8; 2] = kani::any();
    let mut rows = [[0_u8; 16]; 2];
    rows[0][5] = tags[0];
    rows[1][5] = tags[1];
    let pointers = rows.each_mut().map(|row| core::ptr::from_mut(row).cast::<u8>());
    let value = unsafe { *pointers[1].add(5) };
    assert!(value == tags[1]);
}

/// Factor: the index restricted to 1 by an assumption; the index stays symbolic in the GOTO.
#[kani::proof]
fn rows_each_mut_assume1() {
    let tags: [u8; 2] = kani::any();
    let mut rows = [[0_u8; 16]; 2];
    rows[0][5] = tags[0];
    rows[1][5] = tags[1];
    let pointers = rows.each_mut().map(|row| core::ptr::from_mut(row).cast::<u8>());
    let index: usize = kani::any_where(|index| *index < 2);
    kani::assume(index == 1);
    let value = unsafe { *pointers[index].add(5) };
    assert!(value == tags[index]);
}

/// Factor: byte 0 of each row in place of byte 5.
#[kani::proof]
fn rows_each_mut_offset0() {
    let tags: [u8; 2] = kani::any();
    let mut rows = [[0_u8; 16]; 2];
    rows[0][0] = tags[0];
    rows[1][0] = tags[1];
    let pointers = rows.each_mut().map(|row| core::ptr::from_mut(row).cast::<u8>());
    let index: usize = kani::any_where(|index| *index < 2);
    let value = unsafe { *pointers[index] };
    assert!(value == tags[index]);
}

/// Factor: nondeterministic rows in place of zeroed rows and two stores.
#[kani::proof]
fn rows_each_mut_any_rows() {
    let mut rows: [[u8; 16]; 2] = kani::any();
    let tags = [rows[0][5], rows[1][5]];
    let pointers = rows.each_mut().map(|row| core::ptr::from_mut(row).cast::<u8>());
    let index: usize = kani::any_where(|index| *index < 2);
    let value = unsafe { *pointers[index].add(5) };
    assert!(value == tags[index]);
}
