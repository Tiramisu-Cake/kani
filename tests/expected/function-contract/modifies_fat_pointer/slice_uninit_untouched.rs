// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zuninit-checks --default-unwind 4

//! Replacing a function by its contract initializes only its raw slice `modifies` target.
//! Reading a word of the same allocation past the target is still reported.

use std::alloc::{Layout, alloc, dealloc};
use std::ptr;

const LAYOUT: Layout = Layout::new::<[u64; 4]>();

/// # Safety
/// `dst` must be valid for writes of `len` words.
#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, len))]
unsafe fn write_words(dst: *mut u64, len: usize) {
    for i in 0..len {
        unsafe { dst.add(i).write(42) };
    }
}

#[kani::proof]
#[kani::stub_verified(write_words)]
fn read_past_target() {
    unsafe {
        let base = alloc(LAYOUT).cast::<u64>();
        kani::assume(!base.is_null());
        // The target is words 1 and 2.
        write_words(base.add(1), 2);
        let written = *base.add(2);
        kani::cover!(true, "written word read");
        // Word 3 is in the allocation but past the target.
        let untouched = *base.add(3);
        kani::cover!(written != untouched || written == untouched, "untouched word read");
        dealloc(base.cast(), LAYOUT);
    }
}
