// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zmem-predicates -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

type Cursors = (*const u64, *const u64, *mut u64);

// Test-only access to the same CBMC observations as the contract model in core.
// In particular, neither hook imposes an in-bounds condition on a cursor.
#[kanitool::fn_marker = "PointerObjectHook"]
#[inline(never)]
fn object(_ptr: *const u64) -> usize {
    unreachable!()
}

#[kanitool::fn_marker = "PointerOffsetHook"]
#[inline(never)]
fn offset(_ptr: *const u64) -> usize {
    unreachable!()
}

fn same_position(p: *const u64, q: *const u64) -> bool {
    object(p) == object(q) && offset(p) == offset(q)
}

fn same_cursors(p: Cursors, q: Cursors) -> bool {
    same_position(p.0, q.0) && same_position(p.1, q.1) && same_position(p.2, q.2)
}

fn ordinary(left: *const u64, right: *const u64, dst: *mut u64) -> Cursors {
    (left, right, dst.wrapping_add(1))
}

fn boundary(left: *const u64, right: *const u64, dst: *mut u64) -> Cursors {
    (left.wrapping_sub(1), right.wrapping_add(1), dst.wrapping_add(2))
}

#[kani::requires(allow_boundary || !take_boundary)]
#[kani::requires(kani::mem::can_dereference(dst))]
#[kani::modifies(dst)]
#[kani::ensures(|_| unsafe { *dst } == (old(unsafe { *dst }) ^ 1))]
#[kani::ensures(|r| same_cursors(*r, ordinary(left, right, dst))
    || (allow_boundary && same_cursors(*r, boundary(left, right, dst))))]
unsafe fn advance(
    left: *const u64,
    right: *const u64,
    dst: *mut u64,
    allow_boundary: bool,
    take_boundary: bool,
) -> (*const u64, *const u64, *mut u64) {
    unsafe { *dst ^= 1 };
    if take_boundary { boundary(left, right, dst) } else { ordinary(left, right, dst) }
}

fn consume(cursors: Cursors, left: *const u64, right: *const u64, dst: *mut u64) {
    let (l, r, w) = cursors;
    let at_boundary = same_cursors(cursors, boundary(left, right, dst));
    kani::assert(object(left) != object(dst), "source and destination are different objects");
    kani::assert(
        (at_boundary || same_cursors(cursors, ordinary(left, right, dst)))
            && unsafe { *dst == 6 && *dst.wrapping_add(1) == 8 && *dst.wrapping_add(2) == 9 },
        "cursor contract and one-word write",
    );

    // CBMC's OB12 encoding uses the remaining bits for the byte offset.
    let reverse_offset = (1usize << (usize::BITS - 12)) - 8;
    let expected_offsets = if at_boundary { (reverse_offset, 16, 16) } else { (0, 8, 8) };
    kani::assert(
        object(l) == object(left)
            && object(r) == object(left)
            && object(w) == object(dst)
            && (offset(l), offset(r), offset(w)) == expected_offsets,
        "cursor object IDs and OB12 offsets",
    );

    // Put both boundary cursors back in bounds before using either to read.
    let previous_left = if at_boundary { l.wrapping_add(1) } else { l };
    let previous_right = if at_boundary { r.wrapping_sub(1) } else { r };
    kani::assert(
        same_position(previous_left, left) && same_position(previous_right, right),
        "boundary recovery preserves object and offset",
    );
    unsafe { w.write(*previous_left + *previous_right) };
    let (first, second) = if at_boundary { (8, 33) } else { (33, 9) };
    kani::assert(
        unsafe { *dst == 6 && *dst.wrapping_add(1) == first && *dst.wrapping_add(2) == second },
        "next step uses the returned destination",
    );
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
    consume(cursors, left, right, dst);
    kani::cover!(same_cursors(cursors, ordinary(left, right, dst)), "Check ordinary tuple");
    kani::cover!(same_cursors(cursors, boundary(left, right, dst)), "Check boundary tuple");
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
    let is_ordinary = same_cursors(cursors, ordinary(left, right, dst));
    let is_boundary = same_cursors(cursors, boundary(left, right, dst));
    kani::cover!(is_ordinary, "Replace ordinary tuple at return");
    kani::cover!(is_boundary, "Replace boundary tuple at return");
    consume(cursors, left, right, dst);
    kani::cover!(is_ordinary, "Replace ordinary tuple after next step");
    kani::cover!(is_boundary, "Replace boundary tuple after next step");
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
    let is_ordinary = same_cursors(cursors, ordinary(left, right, dst));
    let is_boundary = same_cursors(cursors, boundary(left, right, dst));
    // Record reachability before the assertion can cut off its failing branch.
    kani::cover!(is_ordinary, "Control ordinary tuple");
    kani::cover!(is_boundary, "Control boundary tuple");
    kani::assert(
        is_ordinary,
        "Replace can return the boundary tuple instead of the ordinary tuple",
    );
}
