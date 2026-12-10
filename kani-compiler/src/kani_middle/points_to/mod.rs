// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! This module contains points-to analysis primitives, such as the graph and types representing its
//! nodes, and the analysis itself.

mod fn_ptr_target;
mod points_to_analysis;
mod points_to_graph;

pub(crate) use fn_ptr_target::{
    FnPtrTargets, fn_ptr_call_targets, fn_ptr_call_targets_excluding, fn_ptr_target,
    is_guarded_residual, receives_plain_arguments, reified_target,
};
pub(crate) use points_to_analysis::{
    AnalysisBodies, AnalysisBody, guarded_intrinsic_supported, resolve_callee,
    run_points_to_analysis, unsupported_call_reason,
};
pub use points_to_graph::{MemLoc, PointsToGraph};
