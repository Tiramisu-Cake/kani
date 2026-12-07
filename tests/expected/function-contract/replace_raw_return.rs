// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zmem-predicates -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

type Cursors = (*const u64, *const u64, *mut u64);

// Equality of thin pointers in the GOTO model compares both object and offset.
fn is_ordinary(cursors: Cursors, left: *const u64, right: *const u64, dst: *mut u64) -> bool {
    cursors.0 == left && cursors.1 == right && cursors.2 == dst.wrapping_add(1)
}

fn is_boundary(cursors: Cursors, left: *const u64, right: *const u64, dst: *mut u64) -> bool {
    // Compare the reverse sentinel after recovery, where both CBMC paths agree on the offset.
    cursors.0.wrapping_add(1) == left
        && cursors.1 == right.wrapping_add(1)
        && cursors.2 == dst.wrapping_add(2)
}

#[kani::requires(allow_boundary || !take_boundary)]
#[kani::requires(kani::mem::can_dereference(dst))]
#[kani::modifies(dst)]
#[kani::ensures(|_| unsafe { *dst } == (old(unsafe { *dst }) ^ 1))]
#[kani::ensures(|r| is_ordinary(*r, left, right, dst)
    || (allow_boundary && is_boundary(*r, left, right, dst)))]
unsafe fn advance(
    left: *const u64,
    right: *const u64,
    dst: *mut u64,
    allow_boundary: bool,
    take_boundary: bool,
) -> (*const u64, *const u64, *mut u64) {
    unsafe { *dst ^= 1 };
    if take_boundary {
        (left.wrapping_sub(1), right.wrapping_add(1), dst.wrapping_add(2))
    } else {
        (left, right, dst.wrapping_add(1))
    }
}

unsafe fn modifies_write_is_visible(dst: *mut u64) -> bool {
    unsafe { *dst == 6 && *dst.wrapping_add(1) == 8 && *dst.wrapping_add(2) == 9 }
}

unsafe fn consume(
    cursors: Cursors,
    left: *const u64,
    right: *const u64,
    at_boundary: bool,
) -> bool {
    let (l, r, w) = cursors;
    // Put both boundary cursors back in bounds before using either to read.
    let previous_left = if at_boundary { l.wrapping_add(1) } else { l };
    let previous_right = if at_boundary { r.wrapping_sub(1) } else { r };
    if previous_left != left || previous_right != right {
        return false;
    }
    unsafe { w.write(*previous_left + *previous_right) };
    true
}

#[kani::proof_for_contract(advance)]
fn check_raw_tuple() {
    let data = [11, 22];
    let mut output = [7, 8, 9];
    let left = data.as_ptr();
    let right = left.wrapping_add(1);
    let dst = output.as_mut_ptr();
    let allow_boundary = kani::any();
    let take_boundary = kani::any();
    let cursors = unsafe { advance(left, right, dst, allow_boundary, take_boundary) };
    let ordinary = is_ordinary(cursors, left, right, dst);
    let boundary = is_boundary(cursors, left, right, dst);
    kani::assert(
        (ordinary || boundary) && unsafe { modifies_write_is_visible(dst) },
        "Check cursor positions and write through the modifies target",
    );
    let recovered = unsafe { consume(cursors, left, right, boundary) };
    let expected = if boundary { [6, 8, 33] } else { [6, 33, 9] };
    kani::assert(
        recovered && output == expected,
        "Check writes through the returned pointer into the original array",
    );
    kani::cover!(ordinary, "Check ordinary tuple after next step");
    kani::cover!(boundary, "Check boundary tuple after next step");
}

#[kani::proof]
#[kani::stub_verified(advance)]
fn replace_raw_tuple() {
    let data = [11, 22];
    let mut output = [7, 8, 9];
    let left = data.as_ptr();
    let right = left.wrapping_add(1);
    let dst = output.as_mut_ptr();
    // The body selects ordinary at this input. The summary allows both results.
    let cursors = unsafe { advance(left, right, dst, true, false) };
    let ordinary = is_ordinary(cursors, left, right, dst);
    let boundary = is_boundary(cursors, left, right, dst);
    kani::cover!(ordinary, "Replace ordinary tuple at return");
    kani::cover!(boundary, "Replace boundary tuple at return");
    kani::assert(
        (ordinary || boundary) && unsafe { modifies_write_is_visible(dst) },
        "Replace cursor positions and write through the modifies target",
    );
    let recovered = unsafe { consume(cursors, left, right, boundary) };
    let expected = if boundary { [6, 8, 33] } else { [6, 33, 9] };
    kani::assert(
        recovered && output == expected,
        "Replace writes through the returned pointer into the original array",
    );
    kani::cover!(ordinary, "Replace ordinary tuple after next step");
    kani::cover!(boundary, "Replace boundary tuple after next step");
}

#[kani::proof]
#[kani::stub_verified(advance)]
fn reject_only_ordinary() {
    let data = [11, 22];
    let mut output = [7, 8, 9];
    let left = data.as_ptr();
    let right = left.wrapping_add(1);
    let dst = output.as_mut_ptr();
    let cursors = unsafe { advance(left, right, dst, true, false) };
    let ordinary = is_ordinary(cursors, left, right, dst);
    let boundary = is_boundary(cursors, left, right, dst);
    // Record reachability before the assertion can cut off its failing branch.
    kani::cover!(ordinary, "Control ordinary tuple");
    kani::cover!(boundary, "Control boundary tuple");
    kani::assert(ordinary, "Replace can return the boundary tuple instead of the ordinary tuple");
}
