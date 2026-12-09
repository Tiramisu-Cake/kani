// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

//! Compile-time stress input for memory initialization checks. `big` has thousands of basic
//! blocks and `many_call_sites` calls it from 256 distinct call sites, so any per-call-site work
//! on the callee body scales with both. `delayed_ub_loop` adds a delayed UB target, so the
//! points-to analysis runs and revisits calls with union arguments inside a loop.

union Bits {
    word: u64,
    bytes: [u8; 8],
}

macro_rules! b1 {
    ($x:ident) => {
        if $x & 1 == 0 {
            $x = $x.wrapping_mul(31);
        } else {
            $x = $x.rotate_left(3) ^ 0x9e37;
        }
    };
}

macro_rules! b4 {
    ($x:ident) => {
        b1!($x);
        b1!($x);
        b1!($x);
        b1!($x);
    };
}

macro_rules! b16 {
    ($x:ident) => {
        b4!($x);
        b4!($x);
        b4!($x);
        b4!($x);
    };
}

macro_rules! b64 {
    ($x:ident) => {
        b16!($x);
        b16!($x);
        b16!($x);
        b16!($x);
    };
}

macro_rules! b256 {
    ($x:ident) => {
        b64!($x);
        b64!($x);
        b64!($x);
        b64!($x);
    };
}

macro_rules! b1024 {
    ($x:ident) => {
        b256!($x);
        b256!($x);
        b256!($x);
        b256!($x);
    };
}

macro_rules! c4 {
    ($acc:ident) => {
        $acc = big($acc);
        $acc = big($acc);
        $acc = big($acc);
        $acc = big($acc);
    };
}

macro_rules! c16 {
    ($acc:ident) => {
        c4!($acc);
        c4!($acc);
        c4!($acc);
        c4!($acc);
    };
}

macro_rules! c64 {
    ($acc:ident) => {
        c16!($acc);
        c16!($acc);
        c16!($acc);
        c16!($acc);
    };
}

#[inline(never)]
fn big(mut x: u64) -> u64 {
    b1024!(x);
    x
}

#[inline(never)]
fn mid(bits: Bits, salt: u64) -> u64 {
    let mut x = unsafe { bits.word } ^ salt;
    b64!(x);
    x
}

#[inline(never)]
fn helper(reference: &u128) -> bool {
    *reference == 42
}

#[kani::proof]
fn many_call_sites() {
    let mut acc: u64 = kani::any();
    c64!(acc);
    c64!(acc);
    c64!(acc);
    c64!(acc);
    assert!(acc != 1 || acc == 1);
}

#[kani::proof]
fn delayed_ub_loop() {
    let mut value: u128 = 0;
    let value_ref = &mut value;
    helper(value_ref);
    let ptr = value_ref as *mut u128 as *mut (u8, u32, u64);
    unsafe { *ptr = (4, 4, 4) };
    let mut acc: u64 = 0;
    for salt in 0..4u64 {
        let bits = Bits { bytes: [salt as u8; 8] };
        acc ^= mid(bits, salt);
        let fresh: u128 = acc as u128;
        helper(&fresh);
    }
    assert!(acc != 1 || acc == 1);
}
