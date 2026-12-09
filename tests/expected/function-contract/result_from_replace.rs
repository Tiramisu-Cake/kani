// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

#[kani::result_from(p)]
unsafe fn step(p: *const u32, ordinary: bool) -> *const u32 {
    if ordinary { unsafe { p.add(1) } } else { p.wrapping_sub(1) }
}

#[kani::result_from(p)]
#[kani::ensures(|r| *r == p.wrapping_byte_add(1))]
fn zst_step(p: *const ()) -> *const () {
    p.wrapping_byte_add(1)
}

#[kani::proof_for_contract(step)]
fn check_step() {
    let values = [1, 2];
    unsafe { step(values.as_ptr(), kani::any()) };
}

#[kani::proof_for_contract(zst_step)]
fn check_zst_step() {
    let byte = 0u8;
    zst_step(core::ptr::from_ref(&byte).cast());
}

#[kani::proof]
#[kani::stub_verified(step)]
fn replace_step() {
    let values = [1, 2];
    let other = [3, 4];
    let p = values.as_ptr();
    let r = unsafe { step(p, true) };
    let ordinary = r == p.wrapping_add(1);
    let before_begin = r == p.wrapping_sub(1);
    kani::assert(r != other.as_ptr(), "Replace excludes a different object");
    kani::cover!(ordinary, "Replace can return p.add(1)");
    kani::cover!(before_begin, "Replace can return p.wrapping_sub(1)");
    kani::assert(ordinary, "Replace must always return p.add(1)");
}

#[kani::proof]
#[kani::stub_verified(zst_step)]
fn replace_zst_step() {
    let byte = 0u8;
    let p = core::ptr::from_ref(&byte).cast::<()>();
    let r = zst_step(p);
    kani::cover!(
        r == p.wrapping_byte_add(1) && r != p,
        "Replace can shift a ZST pointer by one byte"
    );
}
