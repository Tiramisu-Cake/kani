// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Form 3 of issue 5104 (comment of 21 November): safe Rust, a `&[u64]` to one row of a
//! `[[u64; 2]; 2]` chosen by a symbolic `bool`, then `row[1]`. `slice_if`, `slice_array_ref`
//! and `slice_entry0` are `fails_slice_of_concrete_rows_chosen_by_if`,
//! `passes_array_reference_chosen_by_if` and `passes_entry_0` of that comment, bodies unchanged.
//! Every other harness changes exactly one factor of `slice_if`. Each harness is run alone with
//! `--harness NAME --exact`.

/// Reported FAILED.
#[kani::proof]
fn slice_if() {
    let rows: [[u64; 2]; 2] = [[2, 1], [1, 2]];
    let c: bool = kani::any();
    let row: &[u64] = if c { &rows[0] } else { &rows[1] };
    let expected = if c { 1 } else { 2 };
    assert!(row[1] == expected, "entry 1 of the chosen row");
}

/// Passing pair of form 3, reported SUCCESSFUL: `&[u64; 2]` in place of `&[u64]`.
#[kani::proof]
fn slice_array_ref() {
    let rows: [[u64; 2]; 2] = [[2, 1], [1, 2]];
    let c: bool = kani::any();
    let row: &[u64; 2] = if c { &rows[0] } else { &rows[1] };
    let expected = if c { 1 } else { 2 };
    assert!(row[1] == expected, "entry 1 of the chosen row");
}

/// Factor: entry 0 in place of entry 1. Reported SUCCESSFUL.
#[kani::proof]
fn slice_entry0() {
    let rows: [[u64; 2]; 2] = [[2, 1], [1, 2]];
    let c: bool = kani::any();
    let row: &[u64] = if c { &rows[0] } else { &rows[1] };
    let expected = if c { 2 } else { 1 };
    assert!(row[0] == expected, "entry 0 of the chosen row");
}

/// Factor: the choice restricted to `c == false` by an assumption; `c` stays symbolic in the GOTO.
#[kani::proof]
fn slice_assume_false() {
    let rows: [[u64; 2]; 2] = [[2, 1], [1, 2]];
    let c: bool = kani::any();
    kani::assume(!c);
    let row: &[u64] = if c { &rows[0] } else { &rows[1] };
    let expected = if c { 1 } else { 2 };
    assert!(row[1] == expected, "entry 1 of the chosen row");
}

/// Factor: a thin `*const u64` from the chosen `&[u64; 2]`, read at `add(1)`, in place of the
/// slice.
#[kani::proof]
fn slice_elem_ptr() {
    let rows: [[u64; 2]; 2] = [[2, 1], [1, 2]];
    let c: bool = kani::any();
    let row: *const u64 = core::ptr::from_ref(if c { &rows[0] } else { &rows[1] }).cast::<u64>();
    let expected = if c { 1 } else { 2 };
    // SAFETY: entry 1 is in bounds of the chosen two-entry row.
    assert!(unsafe { *row.add(1) } == expected, "entry 1 of the chosen row");
}

/// Factor: `u8` entries in place of `u64`.
#[kani::proof]
fn slice_u8() {
    let rows: [[u8; 2]; 2] = [[2, 1], [1, 2]];
    let c: bool = kani::any();
    let row: &[u8] = if c { &rows[0] } else { &rows[1] };
    let expected = if c { 1 } else { 2 };
    assert!(row[1] == expected, "entry 1 of the chosen row");
}
