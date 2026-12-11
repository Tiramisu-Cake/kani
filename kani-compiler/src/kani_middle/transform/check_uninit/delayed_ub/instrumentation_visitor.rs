// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
//! Visitor that collects all instructions relevant to uninitialized memory access caused by delayed
//! UB. In practice, that means collecting all instructions where the place is featured.

use crate::kani_middle::{
    points_to::{MemLoc, PointsToGraph},
    transform::{
        body::{InsertPosition, MutableBody, SourceInstruction},
        check_uninit::{
            TargetFinder,
            relevant_instruction::{InitRelevantInstruction, MemoryInitOp},
        },
    },
};
use rustc_middle::ty::TyCtxt;
use rustc_public::mir::{
    MirVisitor, Operand, Place, Rvalue, Statement, Terminator,
    mono::Instance,
    visit::{Location, PlaceContext},
};
use rustc_public::ty::{RigidTy, Ty};
use std::collections::HashSet;

pub struct InstrumentationVisitor<'a, 'tcx> {
    /// All target instructions in the body.
    targets: Vec<InitRelevantInstruction>,
    /// Current analysis target, eventually needs to be added to a list of all targets.
    current_target: InitRelevantInstruction,
    /// Aliasing analysis data.
    points_to: &'a PointsToGraph<'tcx>,
    /// The list of places we should be looking for, ignoring others
    analysis_targets: &'a HashSet<MemLoc<'tcx>>,
    current_instance: Instance,
    /// Whether the call that enters the body initializes its parameters (see
    /// `entry_parameter_sets`). Only guarded dispatch sets it, for the bodies in its scope.
    initialized_parameters: bool,
    tcx: TyCtxt<'tcx>,
}

impl TargetFinder for InstrumentationVisitor<'_, '_> {
    fn find_all(mut self, body: &MutableBody) -> Vec<InitRelevantInstruction> {
        let entry =
            if self.initialized_parameters { self.entry_parameter_sets(body) } else { vec![] };
        for (bb_idx, bb) in body.blocks().iter().enumerate() {
            // A block without statements starts at its terminator, so that the entry operations
            // of such a first block are not lost.
            let source = if bb.statements.is_empty() {
                SourceInstruction::Terminator { bb: bb_idx }
            } else {
                SourceInstruction::Statement { idx: 0, bb: bb_idx }
            };
            self.current_target = InitRelevantInstruction {
                source,
                before_instruction: vec![],
                after_instruction: vec![],
            };
            if bb_idx == 0 {
                for operation in entry.iter().cloned() {
                    self.push_target(operation);
                }
            }
            self.visit_basic_block(bb);
        }
        self.targets
    }
}

impl<'a, 'tcx> InstrumentationVisitor<'a, 'tcx> {
    pub fn new(
        points_to: &'a PointsToGraph<'tcx>,
        analysis_targets: &'a HashSet<MemLoc<'tcx>>,
        current_instance: Instance,
        initialized_parameters: bool,
        tcx: TyCtxt<'tcx>,
    ) -> Self {
        Self {
            targets: vec![],
            current_target: InitRelevantInstruction {
                source: SourceInstruction::Statement { idx: 0, bb: 0 },
                before_instruction: vec![],
                after_instruction: vec![],
            },
            points_to,
            analysis_targets,
            current_instance,
            initialized_parameters,
            tcx,
        }
    }

    fn push_target(&mut self, source_op: MemoryInitOp) {
        self.current_target.push_operation(source_op);
    }

    /// Mark on entry the parameters that a write would mark (see `needs_set`), when their type
    /// has no union (see `entry_initialized`).
    ///
    /// The call writes each parameter with the value of its argument, a typed copy, just as an
    /// assignment writes its place, and the instrumentation marks a written place initialized
    /// after an assignment. Nothing marks a parameter, so a read that may resolve to an analysis
    /// target and actually reads a parameter fails although the call initialized it. The
    /// analysis does not tell fields apart: a closure whose upvars hold a pointer to a target
    /// and references to parameters of its parent resolves the read of each upvar to the target.
    /// The argument itself is read and checked at the call site, as the source of an assignment
    /// is, and the pointee of a pointer parameter keeps its state. Every data byte of a value of
    /// such a type is initialized, so the mark is exact.
    fn entry_parameter_sets(&self, body: &MutableBody) -> Vec<MemoryInitOp> {
        (1..=body.arg_count())
            .filter(|local| entry_initialized(body.locals()[*local].ty))
            .map(|local| Place { local, projection: vec![] })
            .filter(|place| self.needs_set(place))
            .map(|place| MemoryInitOp::SetRef {
                operand: Operand::Copy(place),
                value: true,
                position: InsertPosition::Before,
            })
            .collect()
    }

    /// Whether a write of `place` marks it initialized: it has a common ancestor of the same
    /// level with an analysis target.
    fn needs_set(&self, place: &Place) -> bool {
        // This is needed because instrumenting the place only if it resolves to the target could give
        // false positives in presence of some aliasing relations.
        //
        // Here is a simple example:
        // ```
        // fn foo(val_1: u32, val_2: u32, flag: bool) {
        //   let reference = if flag {
        //     &val_1
        //   } else {
        //     &val_2
        //   };
        //   let _ = *reference;
        // }
        // ```
        // It yields the following aliasing graph:
        //
        // `val_1 <-- reference --> val_2`
        //
        // If `val_1` is a legitimate instrumentation target, we would get-instrument an instruction
        // that reads from `*reference`, but that could mean that `val_2` is checked, too. Hence,
        // if we don't set-instrument `val_2` we will get a false-positive.
        //
        // See `tests/expected/uninit/delayed-ub-overapprox.rs` for a more specific example.
        let mut has_common_ancestor = false;
        let mut self_ancestors =
            self.points_to.resolve_place_stable(place.clone(), self.current_instance, self.tcx);
        let mut target_ancestors = self.analysis_targets.clone();

        // The points-to graph can contain cycles (the analysis is field- and
        // context-insensitive, so e.g. a `Vec` can end up "pointing to" itself), in which
        // case the ancestor sets never become empty and this walk used to loop forever. Each
        // iteration is a deterministic function of the current pair of sets, so once a pair
        // repeats, no new intersection can be found: stop and report no common ancestor,
        // which is the answer the walk gives on every graph where it terminates.
        let mut visited_pairs = Vec::new();
        while !self_ancestors.is_empty() || !target_ancestors.is_empty() {
            if self_ancestors.intersection(&target_ancestors).next().is_some() {
                has_common_ancestor = true;
                break;
            }
            let state = (self_ancestors, target_ancestors);
            if visited_pairs.contains(&state) {
                break;
            }
            self_ancestors = self.points_to.ancestors(&state.0);
            target_ancestors = self.points_to.ancestors(&state.1);
            visited_pairs.push(state);
        }

        has_common_ancestor
    }
}

/// Whether `ty` has no union: a scalar, a raw pointer, a reference or a function pointer, or a
/// tuple or an array of such types. Marking a value of such a type initialized marks its data
/// bytes and leaves its padding uninitialized, as a typed copy does.
fn entry_initialized(ty: Ty) -> bool {
    match ty.kind().rigid() {
        Some(
            RigidTy::Bool
            | RigidTy::Char
            | RigidTy::Int(_)
            | RigidTy::Uint(_)
            | RigidTy::Float(_)
            | RigidTy::RawPtr(..)
            | RigidTy::Ref(..)
            | RigidTy::FnPtr(_),
        ) => true,
        Some(RigidTy::Array(element, _)) => entry_initialized(*element),
        Some(RigidTy::Tuple(elements)) => elements.iter().copied().all(entry_initialized),
        _ => false,
    }
}

impl MirVisitor for InstrumentationVisitor<'_, '_> {
    fn visit_statement(&mut self, stmt: &Statement, location: Location) {
        self.super_statement(stmt, location);
        // Switch to the next statement.
        if let SourceInstruction::Statement { idx, bb } = self.current_target.source {
            self.targets.push(self.current_target.clone());
            self.current_target = InitRelevantInstruction {
                source: SourceInstruction::Statement { idx: idx + 1, bb },
                after_instruction: vec![],
                before_instruction: vec![],
            };
        } else {
            unreachable!()
        }
    }

    fn visit_terminator(&mut self, term: &Terminator, location: Location) {
        if let SourceInstruction::Statement { bb, .. } = self.current_target.source {
            // We don't have to push the previous target, since it already happened in the statement
            // handling code.
            self.current_target = InitRelevantInstruction {
                source: SourceInstruction::Terminator { bb },
                after_instruction: vec![],
                before_instruction: vec![],
            };
        } else {
            // The only instruction in this basic block is the terminator, which was already set.
        }
        // The local visitor checks call operands and reports unsupported calls.
        self.super_terminator(term, location);
        // Push the current target from the terminator onto the list.
        self.targets.push(self.current_target.clone());
    }

    fn visit_rvalue(&mut self, rvalue: &Rvalue, location: Location) {
        match rvalue {
            Rvalue::AddressOf(..) | Rvalue::Ref(..) => {
                // These operations are always legitimate for us.
            }
            _ => self.super_rvalue(rvalue, location),
        }
    }

    fn visit_place(&mut self, place: &Place, ptx: PlaceContext, location: Location) {
        // In order to check whether we should get-instrument the place, see if it resolves to the
        // analysis target.
        let needs_get = {
            self.points_to
                .resolve_place_stable(place.clone(), self.current_instance, self.tcx)
                .intersection(self.analysis_targets)
                .next()
                .is_some()
        };

        // In order to check whether we should set-instrument the place, we need to figure out if
        // the place has a common ancestor of the same level with the target (see `needs_set`).
        let needs_set = self.needs_set(place);

        // If we are mutating the place, initialize it.
        if ptx.is_mutating() && needs_set {
            self.push_target(MemoryInitOp::SetRef {
                operand: Operand::Copy(place.clone()),
                value: true,
                position: InsertPosition::After,
            });
        } else if !ptx.is_mutating() && needs_get {
            // Otherwise, check its initialization.
            self.push_target(MemoryInitOp::CheckRef { operand: Operand::Copy(place.clone()) });
        }
        self.super_place(place, ptx, location)
    }
}
