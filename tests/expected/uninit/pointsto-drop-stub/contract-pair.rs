// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Z uninit-checks -Z function-contracts -Z stubbing

//! Functions under contract, where the executed body is a contract closure rather than the
//! original body.
//!
//! The points-to analysis behind the delayed UB checks runs on the bodies before the contract
//! pass. There, the closures are only passed to `kani_register_contract`, whose body does not
//! call them, and the original body sits inline in the default match arm. So effects of the
//! original body on the arguments are tracked, and locals of the closures are not.
//!
//! The `.expected` file records the current result. The correct result for each harness is
//! stated above it.

/// Writes a `(u8, u32, u64)` over a local `u128` and reads it back: UB at the read.
fn pad_read_plain() -> u128 {
    let mut value: u128 = 0;
    unsafe { *(&mut value as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
    value
}

/// The same body under a trivial contract.
#[kani::requires(true)]
fn pad_read_contract() -> u128 {
    let mut value: u128 = 0;
    unsafe { *(&mut value as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
    value
}

/// Current: FAILURE at the read inside the callee. Correct: FAILURE.
#[kani::proof]
fn plain_inner_read() {
    let _ = pad_read_plain();
}

/// Current: SUCCESSFUL, the read inside the checked body is not checked. Correct: FAILURE, as in
/// `plain_inner_read`.
#[kani::proof_for_contract(pad_read_contract)]
fn contract_inner_read() {
    let _ = pad_read_contract();
}

/// Writes a `(u8, u32, u64)` over `*target`: no UB here, but a later read of `*target` is UB.
#[kani::modifies(target)]
fn pad_target(target: &mut u128) {
    unsafe { *(target as *mut u128 as *mut (u8, u32, u64)) = (4, 4, 4) };
}

/// The contract holds: the function only writes `*target`. Current: SUCCESSFUL. Correct:
/// SUCCESSFUL.
#[kani::proof_for_contract(pad_target)]
fn pad_target_check() {
    let mut value: u128 = 0;
    pad_target(&mut value);
}

/// The contract is asserted around the original body. Current: FAILURE at the late read. Correct:
/// FAILURE.
#[kani::proof]
fn asserted_pad_late_read() {
    let mut value: u128 = 0;
    pad_target(&mut value);
    let _read = value; // UB: reads padding
}

/// The call is replaced by the verified contract, which writes an arbitrary initialized `u128`.
/// Current: SUCCESSFUL. With the original body, the late read is UB, as in
/// `asserted_pad_late_read`; the contract does not say that the function leaves bytes
/// uninitialized, and its check (`pad_target_check`) passes.
#[kani::proof]
#[kani::stub_verified(pad_target)]
fn replaced_pad_late_read() {
    let mut value: u128 = 0;
    pad_target(&mut value);
    let _read = value; // UB with the original body
}
