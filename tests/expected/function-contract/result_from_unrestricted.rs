// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
// kani-flags: -Zfunction-contracts -Zstubbing -Zunstable-options --no-assert-contracts --cbmc-args --object-bits 12

const OBJECT_BITS: u32 = 12;

include!("auxiliary/result_from_unrestricted.rs");
