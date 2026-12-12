// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks

#[inline(never)]
fn call_with<F: FnOnce(*mut u64) -> u64>(f: F, p: *mut u64) -> u64 {
    f(p)
}

#[inline(never)]
fn call<F: FnOnce() -> u64>(f: F) -> u64 {
    f()
}

/// The closure reads the parameter `x` and writes through its argument.
#[inline(never)]
fn store_param(p: *mut u64, x: u64) -> u64 {
    call_with(
        |dst: *mut u64| {
            let v = x; // initialized
            unsafe { *dst = v };
            v
        },
        p,
    )
}

/// The same closure, with the pointer captured instead of passed.
#[inline(never)]
fn store_param_captured(p: *mut u64, x: u64) -> u64 {
    call(|| {
        let v = x; // initialized
        unsafe { *p = v };
        v
    })
}

/// The closure reads a local of the enclosing function.
#[inline(never)]
fn store_local(p: *mut u64) -> u64 {
    let x: u64 = 7;
    call_with(
        |dst: *mut u64| {
            let v = x; // initialized
            unsafe { *dst = v };
            v
        },
        p,
    )
}

/// The closure reads a local whose padding bytes are uninitialized.
#[inline(never)]
fn store_padded(p: *mut u64) -> u64 {
    let mut x: u64 = 0;
    unsafe { *(&raw mut x as *mut (u8, u32)) = (1, 2) };
    call_with(
        |dst: *mut u64| {
            let v = x; // UB: reads padding
            unsafe { *dst = v };
            v
        },
        p,
    )
}

#[kani::proof]
fn param_passed_pointer() {
    let mut value: u64 = 0;
    // The cast through `(u8, u32)` makes `value` a delayed UB target.
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    assert!(store_param(p, 7) == 7);
}

#[kani::proof]
fn param_captured_pointer() {
    let mut value: u64 = 0;
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    assert!(store_param_captured(p, 7) == 7);
}

#[kani::proof]
fn local_passed_pointer() {
    let mut value: u64 = 0;
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    assert!(store_local(p) == 7);
}

#[kani::proof]
fn padded_passed_pointer() {
    let mut value: u64 = 0;
    let p = &raw mut value as *mut (u8, u32) as *mut u64;
    let _ = store_padded(p);
}
