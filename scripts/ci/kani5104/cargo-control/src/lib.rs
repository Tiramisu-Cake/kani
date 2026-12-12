// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! The fixtures of issue 5104, compiled as modules of one crate for `cargo kani`.

#[cfg(kani)]
#[path = "../../f7.rs"]
mod f7;

#[cfg(kani)]
#[path = "../../rows.rs"]
mod rows;

#[cfg(kani)]
#[path = "../../slice.rs"]
mod slice;
