// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zuninit-checks --default-unwind 8

use std::alloc::{Layout, alloc, dealloc};
use std::ptr::{self, NonNull};

const LAYOUT: Layout = Layout::new::<[u64; 4]>();
const WRITTEN: usize = 2;
const FRAME: u64 = 17;

// The caller must provide a writable region of `len` words.
#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, len))]
unsafe fn write_words(dst: *mut u64, len: usize) {
    for i in 0..len {
        dst.add(i).write(42);
    }
}

unsafe fn backing() -> *mut u64 {
    let base = alloc(LAYOUT).cast::<u64>();
    kani::assume(!base.is_null());
    base.write(FRAME);
    base
}

unsafe fn observe_write(base: *mut u64) -> u64 {
    kani::assert(base.read() == FRAME, "slice write preserves the preceding word");
    base.add(WRITTEN).read_volatile()
}

#[kani::proof_for_contract(write_words)]
fn actual_writer() {
    unsafe {
        let base = backing();
        write_words(base.add(1), WRITTEN);
        kani::assert(observe_write(base) == 42, "writer stored the last word");
        kani::cover!(true, "actual writer returned and last word was read");
        dealloc(base.cast(), LAYOUT);
    }
}

#[kani::proof]
#[kani::stub_verified(write_words)]
fn replace_initialized() {
    unsafe {
        let base = backing();
        base.add(1).write(0);
        base.add(2).write(0);
        write_words(base.add(1), WRITTEN);
        let _ = observe_write(base);
        kani::cover!(true, "initialized Replace returned and last word was read");
        dealloc(base.cast(), LAYOUT);
    }
}

#[kani::proof]
#[kani::stub_verified(write_words)]
fn replace_uninitialized() {
    unsafe {
        let base = backing();
        write_words(base.add(1), WRITTEN);
        let _ = observe_write(base);
        kani::cover!(true, "uninitialized Replace returned and last word was read");
        dealloc(base.cast(), LAYOUT);
    }
}

#[kani::proof]
#[kani::stub_verified(write_words)]
fn read_untouched() {
    unsafe {
        let base = backing();
        write_words(base.add(1), WRITTEN);
        let _ = observe_write(base);
        kani::cover!(true, "Replace returned before untouched-word read");
        // Offset 3 is in the allocation and outside the write set [1, 3).
        let _ = base.add(3).read_volatile();
        dealloc(base.cast(), LAYOUT);
    }
}

#[kani::proof]
#[kani::stub_verified(write_words)]
fn reject_out_of_bounds() {
    unsafe {
        let base = backing();
        // Offsets 1 through 3 are addressable, but the fourth word would be out of bounds.
        write_words(base.add(1), 4);
        kani::cover!(true, "invalid Replace returned");
        dealloc(base.cast(), LAYOUT);
    }
}

#[kani::modifies(ptr::slice_from_raw_parts_mut(dst, 2))]
unsafe fn write_units(dst: *mut ()) {
    dst.write(());
    dst.add(1).write(());
}

#[kani::proof]
#[kani::stub_verified(write_words)]
#[kani::stub_verified(write_units)]
fn replace_empty_and_zst() {
    unsafe {
        // Both regions are empty in bytes. Aligned, non-null dangling pointers suffice.
        write_words(NonNull::<u64>::dangling().as_ptr(), 0);
        write_units(NonNull::<()>::dangling().as_ptr());
        kani::cover!(true, "empty and zero-sized Replace returned");
    }
}
