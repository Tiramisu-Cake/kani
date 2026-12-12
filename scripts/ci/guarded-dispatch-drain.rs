// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![feature(array_try_map, fn_traits)]

use std::mem::{MaybeUninit, forget};

type Target = fn(*mut u32, usize) -> u32;

#[inline(never)]
fn call_through_fn_mut(f: &mut Target, dst: *mut u32) -> u32 {
    FnMut::call_mut(f, (dst, 0))
}

#[inline(never)]
fn map_unit(dst: *mut u32, _: usize) -> u32 {
    let [first, second, third, fourth] = [(); 4].map(|()| [7u8; 16]);
    let result = (first[0] + second[0] + third[0] + fourth[0]) as u32;
    unsafe { *dst = result };
    result
}

#[kani::proof]
#[kani::unwind(8)]
fn drain_unit_direct() {
    let mut dst = MaybeUninit::<u32>::uninit();
    let result = map_unit(dst.as_mut_ptr(), 0);
    kani::assert(result == 28, "drain unit result");
    kani::cover!(true, "drain unit returned");
}

#[kani::proof]
#[kani::unwind(8)]
fn drain_unit_guarded() {
    let mut dst = MaybeUninit::<u32>::uninit();
    let mut f: Target = map_unit;
    let result = call_through_fn_mut(&mut f, dst.as_mut_ptr());
    kani::assert(result == 28, "drain unit result");
    kani::cover!(true, "drain unit returned");
}

// Like unit, Noisy has size zero. Its destructor makes its slice glue nonempty.
struct Noisy;

impl Drop for Noisy {
    fn drop(&mut self) {
        kani::cover!(true, "Noisy destructor reached");
    }
}

#[inline(never)]
fn map_noisy(dst: *mut u32, _: usize) -> u32 {
    let result = [Noisy, Noisy, Noisy, Noisy].try_map(|element| {
        forget(element);
        // The other three elements belong to the Drain when try_map returns early.
        Err::<u32, ()>(())
    });
    let value = result.is_err() as u32;
    unsafe { *dst = value };
    value
}

#[kani::proof]
#[kani::unwind(8)]
fn drain_noisy_guarded() {
    let mut dst = MaybeUninit::<u32>::uninit();
    let mut f: Target = map_noisy;
    let result = call_through_fn_mut(&mut f, dst.as_mut_ptr());
    kani::assert(result == 1, "drain noisy returned an error");
}
