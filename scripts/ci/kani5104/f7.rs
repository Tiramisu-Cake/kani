// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Form 1 of issue 5104: `[[u8; 1]; 2]`, a symbolic choice between `base` and `base.add(1)`,
//! then `ptr::read`. `f7_exact` is the F7 harness of the issue description. `f7_min` keeps one
//! assertion and no covers; every other harness changes exactly one factor of `f7_min`.
//! Each harness is run alone with `--harness NAME --exact`.

use std::{hint, ptr};

/// The F7 harness of the issue description, body unchanged. Reported: only the `c == true`
/// assertion fails.
#[kani::proof]
#[kani::unwind(180)]
fn f7_exact() {
    let x: [u8; 1] = [1];
    let y: [u8; 1] = [2];
    let mut v = [x, y];
    let c: bool = kani::any();
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = hint::select_unpredictable(c, base, unsafe { base.add(1) });
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    let first_ok = got[0] == x[0];
    let second_ok = got[0] == y[0];
    kani::cover(c && x[0] != y[0], "arrayfactor F7: first selected, values differ");
    kani::cover(!c && x[0] != y[0], "arrayfactor F7: second selected, values differ");
    if c {
        kani::assert(first_ok, "arrayfactor F7: first selected value");
    } else {
        kani::assert(second_ok, "arrayfactor F7: second selected value");
    }
}

/// F7 with one assertion and no covers.
#[kani::proof]
fn f7_min() {
    let x: [u8; 1] = [1];
    let y: [u8; 1] = [2];
    let mut v = [x, y];
    let c: bool = kani::any();
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = hint::select_unpredictable(c, base, unsafe { base.add(1) });
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    kani::assert(got[0] == if c { x[0] } else { y[0] }, "f7: selected value");
}

/// Passing pair of form 1: `u8` elements in place of `[u8; 1]`.
#[kani::proof]
fn f7_u8() {
    let x: u8 = 1;
    let y: u8 = 2;
    let mut v = [x, y];
    let c: bool = kani::any();
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = hint::select_unpredictable(c, base, unsafe { base.add(1) });
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    kani::assert(got == if c { x } else { y }, "f7: selected value");
}

/// Factor: `if` in place of `select_unpredictable`.
#[kani::proof]
fn f7_if() {
    let x: [u8; 1] = [1];
    let y: [u8; 1] = [2];
    let mut v = [x, y];
    let c: bool = kani::any();
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = if c { base } else { unsafe { base.add(1) } };
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    kani::assert(got[0] == if c { x[0] } else { y[0] }, "f7: selected value");
}

/// Factor: nondeterministic element values in place of constants.
#[kani::proof]
fn f7_any() {
    let x: [u8; 1] = kani::any();
    let y: [u8; 1] = kani::any();
    let mut v = [x, y];
    let c: bool = kani::any();
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = hint::select_unpredictable(c, base, unsafe { base.add(1) });
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    kani::assert(got[0] == if c { x[0] } else { y[0] }, "f7: selected value");
}

/// Factor: literal element pointers `&raw mut v[k]` in place of `base` and `base.add(1)`.
#[kani::proof]
fn f7_literal() {
    let x: [u8; 1] = [1];
    let y: [u8; 1] = [2];
    let mut v = [x, y];
    let c: bool = kani::any();
    let s = hint::select_unpredictable(c, &raw mut v[0], &raw mut v[1]);
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    kani::assert(got[0] == if c { x[0] } else { y[0] }, "f7: selected value");
}

/// Factor: a byte read through the cast pointer in place of the typed `ptr::read`.
#[kani::proof]
fn f7_byte_read() {
    let x: [u8; 1] = [1];
    let y: [u8; 1] = [2];
    let mut v = [x, y];
    let c: bool = kani::any();
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = hint::select_unpredictable(c, base, unsafe { base.add(1) });
    // SAFETY: `s` points to the first byte of an initialized element of the live array.
    let got = unsafe { *s.cast::<u8>() };
    kani::assert(got == if c { x[0] } else { y[0] }, "f7: selected value");
}

/// Factor: the choice restricted to `c == true` by an assumption; `c` stays symbolic in the GOTO.
#[kani::proof]
fn f7_assume_true() {
    let x: [u8; 1] = [1];
    let y: [u8; 1] = [2];
    let mut v = [x, y];
    let c: bool = kani::any();
    kani::assume(c);
    let base = v.as_mut_ptr();
    // SAFETY: position 1 is in bounds of the two-element array.
    let s = hint::select_unpredictable(c, base, unsafe { base.add(1) });
    // SAFETY: `s` points to an initialized element of the live array.
    let got = unsafe { ptr::read(s) };
    kani::assert(got[0] == if c { x[0] } else { y[0] }, "f7: selected value");
}
