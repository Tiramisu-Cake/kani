// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Opt-in prototype for one `FnMut::call_mut` function pointer shim per harness.

use super::{
    body::{InsertPosition, MutableBody, SourceInstruction},
    instance_body,
};
use crate::kani_middle::{
    attributes::{KaniAttributes, fn_marker},
    kani_functions::{KaniFunction, KaniHook},
    points_to::{
        AnalysisBodies, AnalysisBody, fn_ptr_call_targets, fn_ptr_call_targets_excluding,
        fn_ptr_target, guarded_intrinsic_supported, is_guarded_residual, receives_plain_arguments,
        reified_target, resolve_callee,
    },
};
use rustc_middle::ty::{List, TyCtxt, TypingEnv};
use rustc_public::{
    CrateDefType,
    mir::{
        BasicBlock, BasicBlockIdx, BinOp, Body, CastKind, ConstOperand, Local, MirVisitor,
        Mutability, Operand, Place, PointerCoercion, ProjectionElem, RuntimeChecks, Rvalue,
        StatementKind, SwitchTargets, Terminator, TerminatorKind, UnwindAction, WithRetag,
        alloc::{AllocId, GlobalAlloc},
        mono::{Instance, InstanceKind, MonoItem},
        visit::Location,
    },
    rustc_internal,
    ty::{
        AdtKind, Allocation, ConstantKind, GenericArgKind, MirConst, RigidTy, Ty, TyKind, UintTy,
    },
};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};
use tracing::debug;

const HARNESS_ENV: &str = "KANI_GUARDED_DISPATCH_HARNESS";
/// With the value `1`, the planner of a selected harness lists every refusal on the executable
/// paths from the harness instead of stopping at the first one, and admits nothing.
const CENSUS_ENV: &str = "KANI_GUARDED_DISPATCH_CENSUS";
/// Census mode prints at most this many refusals, then a total line with the full count.
const CENSUS_LINES: usize = 64;
const MAX_TARGETS: usize = 4;

pub(super) fn requested() -> bool {
    std::env::var_os(HARNESS_ENV).is_some_and(|selectors| !selectors.is_empty())
}

fn census_requested() -> bool {
    std::env::var(CENSUS_ENV).is_ok_and(|value| value == "1")
}

pub(super) fn selected(root: Instance) -> bool {
    let name = root.name();
    std::env::var(HARNESS_ENV).is_ok_and(|selectors| {
        selectors.split(',').map(str::trim).any(|selector| {
            !selector.is_empty()
                && (name == selector
                    || name.strip_suffix(selector).is_some_and(|prefix| prefix.ends_with("::")))
        })
    })
}

#[derive(Clone, Debug)]
pub(super) struct EffectiveBody {
    pub body: Rc<Body>,
    pub source: Instance,
    pub changed_after_boundary: bool,
    pub loop_contract: bool,
}

#[derive(Clone, Debug)]
pub(super) struct GuardedDispatch {
    pub shim: Instance,
    pub rewritten: EffectiveBody,
    pub residual: Local,
    pub analysis: AnalysisBodies,
}

#[derive(Clone, Copy)]
struct Site {
    shim: Instance,
    block: BasicBlockIdx,
    ptr_ty: Ty,
    arg_count: usize,
}

pub(super) fn plan(
    tcx: TyCtxt,
    root: Instance,
    items: &[MonoItem],
    effective: &HashMap<Instance, EffectiveBody>,
    is_hook: impl Fn(Instance) -> bool,
    ub_checks: bool,
) -> Result<GuardedDispatch, String> {
    if !KaniAttributes::for_instance(tcx, root).interpret_stub_verified_attribute().is_empty() {
        return Err("verified stubs".into());
    }
    let functions: HashSet<_> = items
        .iter()
        .filter_map(|item| match item {
            MonoItem::Fn(instance) => Some(*instance),
            _ => None,
        })
        .collect();
    let mut shims = functions.iter().copied().filter(|instance| is_call_mut_shim(tcx, *instance));
    let Some(shim) = shims.next() else { return Err("no FnMut function pointer shim".into()) };
    if shims.next().is_some() {
        return Err("more than one FnMut function pointer shim".into());
    }
    let input = effective.get(&shim).ok_or("missing effective shim MIR")?;
    if input.source != shim || input.changed_after_boundary || is_hook(shim) {
        return Err("transformed shim or codegen hook".into());
    }
    let site = find_site(tcx, shim, &input.body).ok_or("shim shape or B priority")?;

    let mut addresses = AddressTaken {
        functions: HashSet::new(),
        visited: HashSet::new(),
        pointer_size: tcx.data_layout.pointer_size().bytes() as usize,
    };
    for item in items {
        match item {
            MonoItem::Fn(instance) => {
                if let Some(body) = effective.get(instance) {
                    addresses.visit_body(&body.body);
                }
            }
            MonoItem::Static(def) => {
                if let Ok(allocation) = def.eval_initializer() {
                    addresses.visit_allocation(&allocation);
                }
            }
            MonoItem::GlobalAsm(_) => return Err("global assembly".into()),
        }
    }

    let mut candidates: Vec<_> = addresses
        .functions
        .intersection(&functions)
        .copied()
        .filter(|target| {
            effective.get(target).is_some_and(|body| body.source == *target)
                && !is_hook(*target)
                && !has_replaced_target(tcx, *target)
                && reified_target(target.ty()) == Some(*target)
                && receives_plain_arguments(tcx, *target, site.ptr_ty, site.arg_count)
                && same_call_abi(tcx, *target, site.ptr_ty)
        })
        .collect();
    if candidates.is_empty() || candidates.len() > MAX_TARGETS {
        return Err(format!("{} eligible addresses (expected 1–{MAX_TARGETS})", candidates.len()));
    }
    candidates.sort_by_cached_key(|target| target.mangled_name());
    let (rewritten, residual) = rewrite(&input.body, site, &candidates);
    let rewritten = EffectiveBody { body: Rc::new(rewritten), ..input.clone() };

    // Traverse executable edges, including proposed branches and B's proven targets.
    // Before installing any plan, check for opaque effects and cycles.
    let mut scope = AnalysisScope {
        tcx,
        site,
        residual,
        effective,
        rewritten: &rewritten,
        is_hook: &is_hook,
        active: HashSet::new(),
        stack: Vec::new(),
        analysis: AnalysisBodies {
            root,
            bodies: HashMap::new(),
            hooks: HashSet::new(),
            drops: HashSet::new(),
        },
        ub_checks,
        ub_checks_returns: HashMap::new(),
        census: census_requested().then(Vec::new),
        refused: HashSet::new(),
    };
    let visited = scope.visit(root);
    if let Some(census) = &scope.census {
        for (index, (reason, path)) in census.iter().enumerate().take(CENSUS_LINES) {
            debug!(index, ?path, %reason, "guarded dispatch census refusal for {}", root.name());
        }
        debug!(
            refusals = census.len(),
            printed = census.len().min(CENSUS_LINES),
            limit = CENSUS_LINES,
            "guarded dispatch census total for {}",
            root.name()
        );
    }
    if let Err(reason) = visited {
        // A refusal leaves the bodies being visited on the stack, the innermost last.
        debug!(
            path = ?scope.stack.iter().map(|instance| instance.name()).collect::<Vec<_>>(),
            "guarded dispatch refusal path for {}", root.name()
        );
        return Err(reason);
    }
    if let Some(census) = &scope.census {
        return Err(format!("refusal census: {} refusals, nothing admitted", census.len()));
    }
    if !scope.analysis.bodies.contains_key(&shim) {
        return Err("shim has no executable path from the harness".into());
    }
    debug!(
        shim = %shim.name(), block = site.block, residual,
        targets = ?candidates.iter().map(|target| target.name()).collect::<Vec<_>>(),
        "guarded dispatch admitted for {}", root.name()
    );
    Ok(GuardedDispatch { shim, rewritten: rewritten.clone(), residual, analysis: scope.analysis })
}

fn is_call_mut_shim(tcx: TyCtxt, instance: Instance) -> bool {
    // Stable MIR groups generated shims together. Check the FnMut trait and its Self
    // argument here, then check the actual receiver and call shape in find_site.
    if instance.kind != InstanceKind::Shim {
        return false;
    }
    let TyKind::RigidTy(RigidTy::FnDef(_, args)) = instance.ty().kind() else { return false };
    let Some(GenericArgKind::Type(self_ty)) = args.0.first() else { return false };
    let internal = rustc_internal::internal(tcx, instance);
    self_ty.kind().is_fn_ptr()
        && tcx
            .lang_items()
            .fn_mut_trait()
            .is_some_and(|trait_id| tcx.trait_of_assoc(internal.def_id()) == Some(trait_id))
}

fn has_replaced_target(tcx: TyCtxt, instance: Instance) -> bool {
    let attributes = KaniAttributes::for_instance(tcx, instance);
    attributes.fn_marker().is_some() || attributes.has_contract()
}

fn find_site(tcx: TyCtxt, shim: Instance, body: &Body) -> Option<Site> {
    if body.arg_locals().len() != 2 {
        return None;
    }
    let mut calls = body
        .blocks
        .iter()
        .enumerate()
        .filter(|(_, block)| matches!(block.terminator.kind, TerminatorKind::Call { .. }));
    let (block, bb) = calls.next()?;
    if calls.next().is_some() {
        return None;
    }
    let TerminatorKind::Call { func, args, destination, unwind, .. } = &bb.terminator.kind else {
        return None;
    };
    let (Operand::Copy(receiver) | Operand::Move(receiver)) = func else { return None };
    if receiver.local != 1 || !matches!(receiver.projection.as_slice(), [ProjectionElem::Deref])
        || matches!(unwind, UnwindAction::Cleanup(_))
        || !args.iter().enumerate().all(|(i, arg)| {
            matches!(arg, Operand::Copy(place) | Operand::Move(place)
                if place.local == 2
                    && matches!(place.projection.as_slice(), [ProjectionElem::Field(field, _)] if *field == i))
        })
    {
        return None;
    }
    let ptr_ty = func.ty(body.locals()).ok()?;
    if !ptr_ty.kind().is_fn_ptr() {
        return None;
    }
    let sig = rustc_internal::internal(tcx, ptr_ty).fn_sig(tcx);
    let sig = tcx.normalize_erasing_late_bound_regions(TypingEnv::fully_monomorphized(), sig);
    let sig = rustc_internal::stable(sig);
    if sig.inputs().len() != args.len()
        || sig.output() != destination.ty(body.locals()).ok()?
        || !sig.inputs().iter().zip(args).all(|(ty, arg)| arg.ty(body.locals()).ok() == Some(*ty))
    {
        return None;
    }
    let targets = fn_ptr_call_targets(tcx, &body.blocks, body.locals(), body.arg_locals().len());
    if fn_ptr_target(&targets, ptr_ty, bb.terminator.source_info.span).is_some() {
        return None;
    }
    Some(Site { shim, block, ptr_ty, arg_count: args.len() })
}

/// The two ABI paths used in goto codegen must lower the same arguments and result.
fn same_call_abi(tcx: TyCtxt, target: Instance, ptr_ty: Ty) -> bool {
    let TyKind::RigidTy(RigidTy::FnPtr(ptr_sig)) = ptr_ty.kind() else { return false };
    let Some(item_sig) = target.ty().kind().fn_sig() else { return false };
    if ptr_sig.clone().skip_binder().safety != item_sig.skip_binder().safety {
        return false;
    }
    let ptr_sig = rustc_internal::internal(tcx, ptr_sig);
    let Ok(ptr_abi) = tcx.fn_abi_of_fn_ptr(
        TypingEnv::fully_monomorphized().as_query_input((ptr_sig, List::empty())),
    ) else {
        return false;
    };
    let ptr_abi: rustc_public::abi::FnAbi = rustc_internal::stable(ptr_abi);
    let Ok(item_abi) = target.fn_abi() else { return false };
    let same_arg = |a: &rustc_public::abi::ArgAbi, b: &rustc_public::abi::ArgAbi| {
        a.ty == b.ty && a.mode == b.mode
    };
    same_arg(&ptr_abi.ret, &item_abi.ret)
        && ptr_abi.args.len() == item_abi.args.len()
        && ptr_abi.args.iter().zip(&item_abi.args).all(|(a, b)| same_arg(a, b))
}

struct AddressTaken {
    functions: HashSet<Instance>,
    visited: HashSet<AllocId>,
    pointer_size: usize,
}

impl AddressTaken {
    fn visit_allocation(&mut self, allocation: &Allocation) {
        for &(offset, provenance) in &allocation.provenance.ptrs {
            match GlobalAlloc::from(provenance.0) {
                GlobalAlloc::Function(target) => {
                    if allocation
                        .bytes
                        .get(offset..offset + self.pointer_size)
                        .is_some_and(|bytes| bytes.iter().all(|byte| *byte == Some(0)))
                        && allocation.provenance.ptrs.iter().filter(|(at, _)| *at == offset).count()
                            == 1
                    {
                        self.functions.insert(target);
                    }
                }
                GlobalAlloc::Memory(inner) if self.visited.insert(provenance.0) => {
                    self.visit_allocation(&inner);
                }
                GlobalAlloc::Static(def) if self.visited.insert(provenance.0) => {
                    if let Ok(inner) = def.eval_initializer() {
                        self.visit_allocation(&inner);
                    }
                }
                _ => {}
            }
        }
    }
}

impl MirVisitor for AddressTaken {
    fn visit_rvalue(&mut self, rvalue: &Rvalue, location: Location) {
        if let Rvalue::Cast(
            CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(_)),
            Operand::Constant(item),
            _,
        ) = rvalue
            && let Some(target) = reified_target(item.ty())
        {
            self.functions.insert(target);
        }
        self.super_rvalue(rvalue, location);
    }

    fn visit_const_operand(&mut self, constant: &ConstOperand, _location: Location) {
        if let ConstantKind::Allocated(allocation) = constant.const_.kind() {
            self.visit_allocation(&allocation);
        }
    }
}

fn rewrite(body: &Body, site: Site, candidates: &[Instance]) -> (Body, Local) {
    let mut body = MutableBody::from(body.clone());
    let mut site_instruction = SourceInstruction::Terminator { bb: site.block };
    let original = body.blocks()[site.block].terminator.clone();
    let TerminatorKind::Call { func, .. } = &original.kind else { unreachable!() };
    let residual = body.insert_assignment(
        Rvalue::Use(func.clone(), WithRetag::No),
        &mut site_instruction,
        InsertPosition::Before,
    );
    let saved = Operand::Copy(Place::from(residual));
    let addr_ty = Ty::new_ptr(Ty::new_tuple(&[]), Mutability::Not);
    let addr = body.insert_assignment(
        Rvalue::Cast(CastKind::FnPtrToPtr, saved.clone(), addr_ty),
        &mut site_instruction,
        InsertPosition::Before,
    );
    let new_call = |new_func: Operand| {
        let mut call = original.clone();
        let TerminatorKind::Call { func, .. } = &mut call.kind else { unreachable!() };
        *func = new_func;
        call
    };
    let mut next = body.push_raw_bb(BasicBlock { statements: vec![], terminator: new_call(saved) });
    let safety = site.ptr_ty.kind().fn_sig().unwrap().skip_binder().safety;
    let span = original.source_info.span;
    for candidate in candidates.iter().rev() {
        let item = Operand::Constant(ConstOperand {
            span,
            user_ty: None,
            const_: MirConst::try_new_zero_sized(candidate.ty()).unwrap(),
        });
        let call =
            body.push_raw_bb(BasicBlock { statements: vec![], terminator: new_call(item.clone()) });
        let guard = body.push_raw_bb(BasicBlock {
            statements: vec![],
            terminator: Terminator {
                source_info: original.source_info.clone(),
                kind: TerminatorKind::Goto { target: next },
            },
        });
        let mut instruction = SourceInstruction::Terminator { bb: guard };
        let pointer = body.insert_assignment(
            Rvalue::Cast(
                CastKind::PointerCoercion(PointerCoercion::ReifyFnPointer(safety)),
                item,
                site.ptr_ty,
            ),
            &mut instruction,
            InsertPosition::Before,
        );
        let candidate_addr = body.insert_assignment(
            Rvalue::Cast(CastKind::FnPtrToPtr, Operand::Copy(Place::from(pointer)), addr_ty),
            &mut instruction,
            InsertPosition::Before,
        );
        let equal = body.insert_binary_op(
            BinOp::Eq,
            Operand::Copy(Place::from(addr)),
            Operand::Copy(Place::from(candidate_addr)),
            &mut instruction,
            InsertPosition::Before,
        );
        body.replace_terminator(
            &instruction,
            Terminator {
                source_info: original.source_info.clone(),
                kind: TerminatorKind::SwitchInt {
                    discr: Operand::Copy(Place::from(equal)),
                    targets: SwitchTargets::new(vec![(1, call)], next),
                },
            },
        );
        next = guard;
    }
    body.replace_terminator(
        &site_instruction,
        Terminator {
            kind: TerminatorKind::Goto { target: next },
            source_info: original.source_info,
        },
    );
    (body.into(), residual)
}

struct AnalysisScope<'a, 'tcx> {
    tcx: TyCtxt<'tcx>,
    site: Site,
    residual: Local,
    effective: &'a HashMap<Instance, EffectiveBody>,
    rewritten: &'a EffectiveBody,
    is_hook: &'a dyn Fn(Instance) -> bool,
    active: HashSet<Instance>,
    /// The bodies being visited, in call order.
    stack: Vec<Instance>,
    analysis: AnalysisBodies,
    /// The value that goto codegen gives `RuntimeChecks::UbChecks`.
    ub_checks: bool,
    /// Whether a function returns exactly the value of the UB checks, once checked. A function
    /// that is still being checked counts as not returning it.
    ub_checks_returns: HashMap<Instance, bool>,
    /// In census mode (`CENSUS_ENV`), each refusal with the bodies being visited, the innermost
    /// last. The traversal then records a refusal and goes on past it.
    census: Option<Vec<(String, Vec<String>)>>,
    /// The bodies that census mode refused to enter.
    refused: HashSet<Instance>,
}

impl AnalysisScope<'_, '_> {
    /// Refuse the plan, or in census mode record the refusal and go on.
    fn refuse(&mut self, reason: String) -> Result<(), String> {
        let path = self.stack.iter().map(|instance| instance.name()).collect();
        match &mut self.census {
            Some(census) => {
                census.push((reason, path));
                Ok(())
            }
            None => Err(reason),
        }
    }

    /// Refuse to enter `instance`, or in census mode record it once and go on without it.
    fn refuse_body(&mut self, instance: Instance, reason: String) -> Result<(), String> {
        if self.refused.insert(instance) { self.refuse(reason) } else { Ok(()) }
    }

    fn visit(&mut self, instance: Instance) -> Result<(), String> {
        if self.active.contains(&instance) {
            return self.refuse(format!("executable call cycle through {}", instance.name()));
        }
        if self.analysis.bodies.contains_key(&instance) || self.refused.contains(&instance) {
            return Ok(());
        }
        let effective = self.effective;
        let input = if instance == self.site.shim {
            self.rewritten
        } else {
            match effective.get(&instance) {
                Some(input) => input,
                None => {
                    let reason = format!("no pre-instrumentation MIR for {}", instance.name());
                    return self.refuse_body(instance, reason);
                }
            }
        };
        if input.source != instance || input.loop_contract {
            let reason = format!("replaced body or loop contract in {}", instance.name());
            return self.refuse_body(instance, reason);
        }
        let body = input.body.clone();
        let residual = (instance == self.site.shim).then_some(self.residual);
        let mut targets = fn_ptr_call_targets_excluding(
            self.tcx,
            &body.blocks,
            body.locals(),
            body.arg_locals().len(),
            residual,
        );
        if !targets.is_empty() {
            let Some(original) = instance_body(self.tcx, instance) else {
                let reason = format!("cannot check B's original MIR for {}", instance.name());
                return self.refuse_body(instance, reason);
            };
            let original = fn_ptr_call_targets(
                self.tcx,
                &original.blocks,
                original.locals(),
                original.arg_locals().len(),
            );
            targets.retain(|span, target| {
                target.is_some_and(|target| {
                    original.get(span) == Some(&Some(target))
                        && !has_replaced_target(self.tcx, target)
                })
            });
        }

        let (dead_blocks, ub_checks_switches, no_drop_switches) = self.dead_blocks(&body);
        if !dead_blocks.is_empty() {
            let mut blocks: Vec<_> = dead_blocks.iter().copied().collect();
            blocks.sort_unstable();
            if ub_checks_switches > 0 {
                debug!(
                    root = %self.analysis.root.name(), ?blocks,
                    "dead UbChecks branch in {}", instance.name()
                );
            }
            if !no_drop_switches.is_empty() {
                debug!(
                    root = %self.analysis.root.name(), switches = ?no_drop_switches, ?blocks,
                    "dead needs_drop branch in {}", instance.name()
                );
            }
        }

        self.active.insert(instance);
        self.stack.push(instance);
        for (index, block) in body.blocks.iter().enumerate() {
            if dead_blocks.contains(&index) {
                continue;
            }
            match &block.terminator.kind {
                TerminatorKind::Drop { place, unwind, .. } => {
                    let ty = place.ty(body.locals()).map_err(|_| "invalid drop place")?;
                    if skipped_drop(place, ty, unwind) {
                        debug!(
                            root = %self.analysis.root.name(), ?ty,
                            "empty drop glue in {}", instance.name()
                        );
                    } else if let Some(glue) = drop_impl_glue(place, ty, unwind) {
                        // Points-to treats this drop as a call (`AnalysisBodies::drops`).
                        debug!(
                            root = %self.analysis.root.name(), ?ty, glue = %glue.name(),
                            "drop impl glue in {}", instance.name()
                        );
                        self.analysis.drops.insert(glue);
                        self.visit(glue)?;
                    } else if let Some(glue) = array_drop_glue(self.tcx, place, ty, unwind) {
                        // As a drop through a `Drop` impl: points-to treats it as a call.
                        debug!(
                            root = %self.analysis.root.name(), ?ty, glue = %glue.name(),
                            "array drop glue in {}", instance.name()
                        );
                        self.analysis.drops.insert(glue);
                        self.visit(glue)?;
                    } else {
                        self.refuse(format!(
                            "opaque terminator in {}: drop of {ty:?}",
                            instance.name()
                        ))?;
                    }
                }
                TerminatorKind::InlineAsm { .. } => {
                    self.refuse(format!(
                        "opaque terminator in {}: inline assembly",
                        instance.name()
                    ))?;
                }
                TerminatorKind::Call { func, args, unwind, .. } => {
                    if matches!(unwind, UnwindAction::Cleanup(_)) {
                        // Census mode still follows the call.
                        self.refuse(format!("cleanup call in {}", instance.name()))?;
                    }
                    let func_ty = func.ty(body.locals()).map_err(|_| "invalid call operand")?;
                    let callee = if func_ty.kind().is_fn_ptr() {
                        if is_guarded_residual(func, residual) {
                            continue;
                        }
                        // Unresolved calls keep their instrumentation barrier.
                        let Some(target) =
                            fn_ptr_target(&targets, func_ty, block.terminator.source_info.span)
                        else {
                            continue;
                        };
                        if (self.is_hook)(target) {
                            self.refuse(format!("B target has a codegen hook: {}", target.name()))?;
                            continue;
                        }
                        target
                    } else {
                        match resolve_callee(self.tcx, func_ty) {
                            Ok(callee) => callee,
                            Err(reason) => {
                                self.refuse(format!(
                                    "{func_ty:?} in {}: {reason}",
                                    instance.name()
                                ))?;
                                continue;
                            }
                        }
                    };
                    self.visit_call(callee, args.len(), &body, &block.terminator.kind)?;
                }
                _ => {}
            }
        }
        self.active.remove(&instance);
        self.stack.pop();
        self.analysis
            .bodies
            .insert(instance, AnalysisBody { body, targets, residual, dead_blocks });
        Ok(())
    }

    /// The blocks of `body` that goto codegen never executes because only a switch on the UB
    /// checks leads to them, through an edge for a value other than `UB_CHECKS` in goto codegen
    /// (`codegen_cprover_gotoc::codegen::UB_CHECKS`). The switch operand must be
    /// `RuntimeChecks::UbChecks`, or a local that only ever holds it: copied from it, or returned
    /// by a function that returns exactly it. Any other condition, such as an unlowered
    /// `ub_checks()` call or a combination with another condition, keeps every edge. Blocks that
    /// no edge reaches keep their ordinary treatment.
    ///
    /// A switch on the result of `needs_drop::<T>()` for a type `T` without drop glue
    /// (`holds_no_drop`) is decided the same way: goto codegen evaluates the constant of that
    /// function, `false`, and takes the edge for `0`.
    ///
    /// Returns the dead blocks, the number of switches on the UB checks and the blocks of the
    /// switches on `needs_drop`.
    fn dead_blocks(&mut self, body: &Body) -> (HashSet<BasicBlockIdx>, usize, Vec<BasicBlockIdx>) {
        let definitions = Definitions::new(body);
        let mut taken = HashMap::new();
        let mut ub_checks_switches = 0;
        let mut no_drop_switches = Vec::new();
        for (index, block) in body.blocks.iter().enumerate() {
            let TerminatorKind::SwitchInt { discr, targets } = &block.terminator.kind else {
                continue;
            };
            if self.holds_ub_checks(body, &definitions, discr, &mut vec![]) {
                taken.insert(index, switch_target(targets, self.ub_checks.into()));
                ub_checks_switches += 1;
            } else if self.holds_no_drop(body, &definitions, discr) {
                taken.insert(index, switch_target(targets, 0));
                no_drop_switches.push(index);
            }
        }
        if taken.is_empty() {
            return (HashSet::new(), 0, Vec::new());
        }
        let all = reachable(body, |_| None);
        let live = reachable(body, |block| taken.get(&block).copied());
        (all.difference(&live).copied().collect(), ub_checks_switches, no_drop_switches)
    }

    /// Whether `operand` is a local whose every definition is a direct call of
    /// `core::mem::needs_drop::<T>` (diagnostic item `needs_drop`) for a type `T` without drop
    /// glue. That function returns the inline constant `intrinsics::needs_drop::<T>()`, which is
    /// `false` exactly when `T` has no drop glue: rustc resolves `drop_in_place::<T>` to the empty
    /// glue under the same `needs_drop` test, so an empty glue shim gives `false`. Its effective
    /// body is its own, without a hook or a contract, so goto codegen evaluates that constant.
    fn holds_no_drop(&self, body: &Body, definitions: &Definitions, operand: &Operand) -> bool {
        let (Operand::Copy(place) | Operand::Move(place)) = operand else { return false };
        if !place.projection.is_empty() {
            return false;
        }
        let Some(assignments) = &definitions.locals[place.local] else { return false };
        let Some(needs_drop) =
            self.tcx.get_diagnostic_item(rustc_span::Symbol::intern("needs_drop"))
        else {
            return false;
        };
        !assignments.is_empty()
            && assignments.iter().all(|assignment| {
                let Definition::Call(func) = assignment else { return false };
                let Some(callee) = func
                    .ty(body.locals())
                    .ok()
                    .filter(|func_ty| !func_ty.kind().is_fn_ptr())
                    .and_then(|func_ty| resolve_callee(self.tcx, func_ty).ok())
                else {
                    return false;
                };
                let no_glue =
                    callee.args().0.first().and_then(|arg| arg.ty().copied()).is_some_and(|ty| {
                        let glue = Instance::resolve_drop_in_place(ty);
                        glue.kind == InstanceKind::Shim && glue.is_empty_shim()
                    });
                callee.kind == InstanceKind::Item
                    && rustc_internal::internal(self.tcx, callee).def_id() == needs_drop
                    && no_glue
                    && !(self.is_hook)(callee)
                    && !has_replaced_target(self.tcx, callee)
                    && self.effective.get(&callee).is_some_and(|input| {
                        input.source == callee
                            && !input.changed_after_boundary
                            && !input.loop_contract
                    })
            })
    }

    /// Whether `operand` always evaluates to the UB checks. `visiting` holds the locals whose
    /// value is being checked, so that a cycle of copies does not count.
    fn holds_ub_checks(
        &mut self,
        body: &Body,
        definitions: &Definitions,
        operand: &Operand,
        visiting: &mut Vec<Local>,
    ) -> bool {
        let local = match operand {
            Operand::RuntimeChecks(RuntimeChecks::UbChecks) => return true,
            Operand::Copy(place) | Operand::Move(place) if place.projection.is_empty() => {
                place.local
            }
            Operand::RuntimeChecks(
                RuntimeChecks::ContractChecks | RuntimeChecks::OverflowChecks,
            )
            | Operand::Copy(_)
            | Operand::Move(_)
            | Operand::Constant(_) => return false,
        };
        let Some(assignments) = &definitions.locals[local] else { return false };
        if assignments.is_empty() || visiting.contains(&local) {
            return false;
        }
        visiting.push(local);
        let holds = assignments.iter().all(|assignment| match assignment {
            Definition::Use(operand) => self.holds_ub_checks(body, definitions, operand, visiting),
            Definition::Call(func) => func
                .ty(body.locals())
                .ok()
                .filter(|func_ty| !func_ty.kind().is_fn_ptr())
                .and_then(|func_ty| resolve_callee(self.tcx, func_ty).ok())
                .is_some_and(|callee| self.returns_ub_checks(callee)),
            Definition::Other => false,
        });
        visiting.pop();
        holds
    }

    /// Whether every return of `instance` in goto returns the UB checks. Its effective body is
    /// the one that codegen instruments, and no hook replaces its calls.
    fn returns_ub_checks(&mut self, instance: Instance) -> bool {
        if let Some(returns) = self.ub_checks_returns.get(&instance) {
            return *returns;
        }
        self.ub_checks_returns.insert(instance, false);
        let effective = self.effective;
        let returns = match effective.get(&instance) {
            Some(input)
                if instance.kind == InstanceKind::Item
                    && !instance.is_foreign_item()
                    && !(self.is_hook)(instance)
                    && !has_replaced_target(self.tcx, instance)
                    && input.source == instance
                    && !input.loop_contract =>
            {
                let body = input.body.clone();
                let definitions = Definitions::new(&body);
                self.holds_ub_checks(
                    &body,
                    &definitions,
                    &Operand::Move(Place::from(0)),
                    &mut vec![],
                )
            }
            _ => false,
        };
        self.ub_checks_returns.insert(instance, returns);
        returns
    }

    fn visit_call(
        &mut self,
        callee: Instance,
        arg_count: usize,
        body: &Body,
        call: &TerminatorKind,
    ) -> Result<(), String> {
        if callee.kind == InstanceKind::Intrinsic && crate::intrinsics::uses_kani_model(&callee) {
            if guarded_intrinsic_supported(callee) {
                return Ok(());
            }
            if terminal_abort(callee, call) {
                debug!(
                    root = %self.analysis.root.name(), intrinsic = %callee.name(),
                    "terminal abort in {}",
                    self.stack.last().map_or_else(String::new, |caller| caller.name())
                );
                return Ok(());
            }
            return self.refuse(format!("unmodeled intrinsic {}", callee.name()));
        }
        if callee.is_foreign_item() {
            return self.refuse(format!("foreign call {}", callee.name()));
        }
        if (self.is_hook)(callee) {
            if !transparent_hook(self.tcx, callee, body, call) {
                return self.refuse(format!("opaque codegen hook {}", callee.name()));
            }
            if matches!(
                KaniFunction::try_from(callee),
                Ok(KaniFunction::Hook(KaniHook::PointerObject | KaniHook::PointerOffset))
            ) {
                debug!(
                    root = %self.analysis.root.name(), hook = %callee.name(),
                    "pointer query hook in {}",
                    self.stack.last().map_or_else(String::new, |caller| caller.name())
                );
            }
            self.analysis.hooks.insert(callee);
            return Ok(());
        }
        let clone_shim = scalar_clone_shim(self.tcx, callee, body, call);
        if clone_shim {
            // An ordinary callee: the planner visits its body and points-to analyzes the call.
            debug!(
                root = %self.analysis.root.name(), shim = %callee.name(),
                "scalar clone shim in {}",
                self.stack.last().map_or_else(String::new, |caller| caller.name())
            );
        }
        if callee.kind == InstanceKind::Shim && callee != self.site.shim && !clone_shim {
            if !empty_drop_glue_call(self.tcx, callee, body, call) {
                return self.refuse(format!("additional shim {}", callee.name()));
            }
            // Codegen replaces the call with a jump, so points-to skips it as a hook.
            debug!(
                root = %self.analysis.root.name(),
                "empty drop glue call to {}", callee.name()
            );
            self.analysis.hooks.insert(callee);
            return Ok(());
        }
        let effective = self.effective;
        let Some(callee_body) = effective.get(&callee).map(|input| &input.body) else {
            let reason = format!("callee outside the effective body snapshot: {}", callee.name());
            return self.refuse_body(callee, reason);
        };
        let internal = rustc_internal::internal(self.tcx, callee);
        let valid_args = if self.tcx.is_closure_like(internal.def_id()) {
            arg_count == 2
        } else {
            arg_count == callee_body.arg_locals().len()
        };
        if !valid_args {
            return self.refuse(format!("unsupported argument lowering for {}", callee.name()));
        }
        self.visit(callee)
    }
}

fn transparent_hook(tcx: TyCtxt, callee: Instance, body: &Body, call: &TerminatorKind) -> bool {
    let TerminatorKind::Call { args, destination, target, .. } = call else { return false };
    let output = destination.ty(body.locals()).ok();
    match KaniFunction::try_from(callee) {
        Ok(KaniFunction::Hook(KaniHook::AnyRaw)) => output.is_some_and(pointer_free_scalar),
        Ok(KaniFunction::Hook(KaniHook::PointerObject | KaniHook::PointerOffset)) => {
            // Gotoc assigns `__CPROVER_pointer_object` or `__CPROVER_pointer_offset` of the
            // argument, cast to a void pointer, to the destination and jumps to the target
            // (`PointerObject` and `PointerOffset` in `overrides/hooks.rs`). Neither reads nor
            // writes memory, and the result is an integer without provenance. Restrict the
            // no-alias transfer to a thin `*const T` argument for the hook's own `T`, a
            // pointer-free scalar, `()` or a cell of a pointer-free scalar (`scalar_or_cell`), and
            // a plain `usize` destination. The hook does not depend on `T`: codegen casts the
            // argument to a void pointer.
            let [arg] = args.as_slice() else { return false };
            let Some(param) = callee.args().0.first().and_then(|arg| arg.ty().copied()) else {
                return false;
            };
            target.is_some()
                && destination.projection.is_empty()
                && output.is_some_and(|ty| {
                    matches!(ty.kind(), TyKind::RigidTy(RigidTy::Uint(UintTy::Usize)))
                })
                && scalar_or_cell(tcx, param)
                && arg.ty(body.locals()).is_ok_and(|ty| {
                    matches!(ty.kind(), TyKind::RigidTy(RigidTy::RawPtr(pointee, Mutability::Not))
                        if pointee == param)
                })
        }
        Ok(KaniFunction::Hook(
            KaniHook::Assert
            | KaniHook::Assume
            | KaniHook::Check
            | KaniHook::Cover
            | KaniHook::InitContracts
            | KaniHook::IsAllocated
            | KaniHook::Panic
            | KaniHook::PanicAssert
            | KaniHook::SafetyCheck
            | KaniHook::SafetyCheckNoAssume
            | KaniHook::UnsupportedCheck,
        )) => true,
        _ => {
            let def = rustc_internal::internal(tcx, callee).def_id();
            let lang = tcx.lang_items();
            [lang.panic_fn(), lang.panic_fmt(), lang.begin_panic_fn()].contains(&Some(def))
                || fn_marker(callee.def).is_some_and(|marker| marker == "PanicStub")
        }
    }
}

/// Whether `call` calls `abort_immediate`, without arguments and without a return target. Goto
/// codegen lowers it to a failing panic property and `assume(false)`
/// (`codegen_never_return_intrinsic`), so the path ends at the call, which reads and writes no
/// memory. Points-to gives the call no effect, as for any intrinsic it does not implement. The
/// memory initialization checks place their unsupported check before the call, as on B.
fn terminal_abort(callee: Instance, call: &TerminatorKind) -> bool {
    let TerminatorKind::Call { args, target, .. } = call else { return false };
    args.is_empty()
        && target.is_none()
        && callee.intrinsic_name().is_some_and(|name| name == "abort_immediate")
}

/// Whether goto codegen skips this drop: the empty drop glue of a whole local, without a
/// cleanup edge, of any type but a raw pointer. Codegen lowers an empty drop glue to a skip and
/// a jump to the target (`codegen_drop`), so the drop has no effect for points-to. A closure
/// whose upvars are references or raw pointers has such glue. The memory initialization checks
/// instrument this drop as on B: an ADT is marked initialized before the drop, and other types
/// get no state. A raw pointer drop clears the state of its pointee after the drop and stays
/// refused. The validity checks only instrument drops through a raw pointer.
fn skipped_drop(place: &Place, ty: Ty, unwind: &UnwindAction) -> bool {
    let glue = Instance::resolve_drop_in_place(ty);
    place.projection.is_empty()
        && !matches!(unwind, UnwindAction::Cleanup(_))
        && !ty.kind().is_raw_ptr()
        && glue.kind == InstanceKind::Shim
        && glue.is_empty_shim()
}

/// The drop glue of a `Drop` terminator that codegen lowers to a call of the glue and that only
/// calls the type's `Drop` impl: the drop of a whole local, without a cleanup edge, of a struct
/// whose fields are all pointer-free scalars or raw pointers and whose glue is not empty. No
/// field of such a struct has drop glue, so a non-empty glue means a `Drop` impl and is only the
/// call of `Drop::drop`. Codegen calls the glue with a pointer to the local (`codegen_drop`). The
/// planner visits the glue as an ordinary callee, so every terminator of the glue, of the impl
/// and of their callees has the usual checks, and points-to analyzes the same call, including
/// what the impl writes through the pointer fields, such as the copy of `CopyOnDrop` in the sort
/// implementation. The memory initialization checks treat this drop as on B: the local's state
/// is set before the drop, and the glue and its callees are instrumented as ordinary bodies.
/// Enums, unions, fields with references or drop glue, trait objects and drops through a pointer
/// stay refused.
fn drop_impl_glue(place: &Place, ty: Ty, unwind: &UnwindAction) -> Option<Instance> {
    let TyKind::RigidTy(RigidTy::Adt(def, args)) = ty.kind() else { return None };
    let glue = Instance::resolve_drop_in_place(ty);
    (place.projection.is_empty()
        && !matches!(unwind, UnwindAction::Cleanup(_))
        && def.kind() == AdtKind::Struct
        && def.variants_iter().all(|variant| {
            variant.fields().iter().all(|field| {
                let ty = field.ty_with_args(&args);
                pointer_free_scalar(ty) || ty.kind().is_raw_ptr()
            })
        })
        && glue.kind == InstanceKind::Shim
        && !glue.is_empty_shim())
    .then_some(glue)
}

/// The drop glue of a `Drop` terminator of a whole local, without a cleanup edge, of one of the
/// array helpers of `core` below that codegen lowers to a call of the glue (`codegen_drop`).
/// For `Guard` and `IntoIter`, `T` must pass `scalar_or_cell`:
/// - `core::array::Guard<'_, T>`, which `try_from_fn_erased` drops on the early return of `?`:
///   its `Drop` impl drops the initialized prefix of the array through
///   `<[MaybeUninit<T>]>::assume_init_drop` and `drop_in_place::<[T]>`, that is, a call of the
///   empty drop glue of `[T]` (`empty_drop_glue_call`);
/// - `core::array::iter::IntoIter<T, N>` (diagnostic item `ArrayIntoIter`), the by-value array
///   iterator of a `for` loop: its `Drop` impl drops the remaining elements only when
///   `needs_drop::<T>()` holds, which is false for `T` without drop glue (`holds_no_drop`);
/// - `core::array::drain::Drain<'_, '_, (), F>` in `try_map`: its `Drop` impl reads `ptr` and
///   the ZST length in `end_or_len`, constructs a raw slice and calls `drop_in_place::<[()]>`.
///   The glue for `[()]` is empty, and `f` is a borrowed closure, so the drop does not drop `F`.
///
/// The planner visits the glue as an ordinary callee, so every terminator of the glue, of the
/// impl and of their callees has the usual checks, and points-to analyzes the same call
/// (`AnalysisBodies::drops`). The memory initialization checks treat this drop as on B: the
/// local's state is set before the drop, and the glue and its callees are instrumented as
/// ordinary bodies. Element types with drop glue, pointers or references, other ADTs and drops
/// through a pointer stay refused.
fn array_drop_glue(tcx: TyCtxt, place: &Place, ty: Ty, unwind: &UnwindAction) -> Option<Instance> {
    let TyKind::RigidTy(RigidTy::Adt(def, args)) = ty.kind() else { return None };
    if def.kind() != AdtKind::Struct {
        return None;
    }
    let did = rustc_internal::internal(tcx, def).did();
    let into_iter = tcx.get_diagnostic_item(rustc_span::Symbol::intern("ArrayIntoIter"));
    // The first type argument is the element type. Drain's second is the borrowed closure type.
    let element = args.0.iter().find_map(|arg| arg.ty().copied())?;
    let supported = if into_iter == Some(did) {
        scalar_or_cell(tcx, element)
    } else if tcx.crate_name(did.krate) == rustc_span::sym::core {
        match tcx.item_name(did).as_str() {
            "Guard" => {
                tcx.item_name(tcx.parent(did)).as_str() == "array" && scalar_or_cell(tcx, element)
            }
            "Drain" => {
                let drain = tcx.parent(did);
                let array = tcx.opt_parent(drain)?;
                element.kind().is_unit()
                    && tcx.opt_item_name(drain).is_some_and(|name| name.as_str() == "drain")
                    && tcx.opt_item_name(array).is_some_and(|name| name.as_str() == "array")
                    && tcx.parent(array).is_crate_root()
            }
            _ => false,
        }
    } else {
        false
    };
    let glue = Instance::resolve_drop_in_place(ty);
    (place.projection.is_empty()
        && !matches!(unwind, UnwindAction::Cleanup(_))
        && supported
        && glue.kind == InstanceKind::Shim
        && !glue.is_empty_shim())
    .then_some(glue)
}

/// Whether `call` runs the empty drop glue of a pointer-free scalar or a raw pointer, as
/// `drop_in_place` does through the `drop_glue` lang item: one `&mut T` or `*mut T` argument,
/// a unit result and a normal target. `T` may also be a slice of pointer-free scalars or cells of
/// them (`scalar_or_cell`): `<[MaybeUninit<T>]>::assume_init_drop` drops the initialized prefix
/// of an array with `drop_in_place::<[T]>`, which calls the glue with a `&mut [T]`. Goto codegen
/// replaces a call to an empty shim with a jump to the target, whatever the pointer
/// (`codegen_funcall`). The memory initialization checks
/// add no state for such a call: the shim shadow test is false for a reference or a raw pointer
/// argument and for the unit result, so no barrier is placed, and neither argument nor result
/// holds a union. The pointee of the argument has shadow state, but the call does not change it;
/// only a `Drop` terminator of a raw pointer clears it.
fn empty_drop_glue_call(tcx: TyCtxt, callee: Instance, body: &Body, call: &TerminatorKind) -> bool {
    let TerminatorKind::Call { args, destination, target, .. } = call else { return false };
    let [arg] = args.as_slice() else { return false };
    let Ok(arg_ty) = arg.ty(body.locals()) else { return false };
    let pointee = match arg_ty.kind() {
        TyKind::RigidTy(
            RigidTy::Ref(_, pointee, Mutability::Mut) | RigidTy::RawPtr(pointee, Mutability::Mut),
        ) => pointee,
        _ => return false,
    };
    let scalar_slice = matches!(pointee.kind().rigid(),
        Some(RigidTy::Slice(element)) if scalar_or_cell(tcx, *element));
    target.is_some()
        && destination.ty(body.locals()).is_ok_and(|ty| ty.kind().is_unit())
        && (pointer_free_scalar(pointee) || pointee.kind().is_raw_ptr() || scalar_slice)
        && callee.is_empty_shim()
        && Instance::resolve_drop_in_place(pointee) == callee
}

/// Whether `call` runs the clone shim of a pointer-free scalar type (`pointer_free_scalar`), as
/// `old` in a contract clause clones its snapshot: a shim of `core::clone::Clone::clone` with
/// one `&T` argument, a `T` result and a normal target. Only a tuple of this kind gets a shim (an
/// array clones through the library impl). rustc builds the shim of a tuple field by field: it
/// calls `Clone::clone` of each field type on a reference to the field and assembles the result
/// (`build_clone_shim`, `tuple_like_shim`), so the reads of the fields are in those callees, such
/// as `<u64 as Clone>::clone`, and the shim reads no field itself. The planner visits the shim
/// and its callees as any callee, so every terminator has the usual checks, and points-to
/// analyzes the call as on B, which analyzes the shim body as an ordinary call. The memory
/// initialization checks add no state for the call: neither `&T` nor `T` holds a union. Other
/// shims stay refused.
fn scalar_clone_shim(tcx: TyCtxt, callee: Instance, body: &Body, call: &TerminatorKind) -> bool {
    let TerminatorKind::Call { args, destination, target, .. } = call else { return false };
    let [arg] = args.as_slice() else { return false };
    if callee.kind != InstanceKind::Shim {
        return false;
    }
    let TyKind::RigidTy(RigidTy::FnDef(_, generics)) = callee.ty().kind() else { return false };
    let Some(GenericArgKind::Type(self_ty)) = generics.0.first() else { return false };
    let self_ty = *self_ty;
    // Stable MIR groups generated shims together, as in `is_call_mut_shim`: select the method
    // `clone` of the `Clone` lang item.
    let def_id = rustc_internal::internal(tcx, callee).def_id();
    let clone_trait = tcx
        .lang_items()
        .clone_trait()
        .is_some_and(|trait_id| tcx.trait_of_assoc(def_id) == Some(trait_id));
    clone_trait
        && tcx.item_name(def_id).as_str() == "clone"
        && target.is_some()
        && pointer_free_scalar(self_ty)
        && destination.ty(body.locals()).is_ok_and(|ty| ty == self_ty)
        && arg.ty(body.locals()).is_ok_and(|ty| {
            matches!(ty.kind(), TyKind::RigidTy(RigidTy::Ref(_, pointee, Mutability::Not))
                if pointee == self_ty)
        })
}

fn pointer_free_scalar(ty: Ty) -> bool {
    match ty.kind().rigid() {
        Some(
            RigidTy::Bool | RigidTy::Char | RigidTy::Int(_) | RigidTy::Uint(_) | RigidTy::Float(_),
        ) => true,
        Some(RigidTy::Array(element, _)) => pointer_free_scalar(*element),
        Some(RigidTy::Tuple(elements)) => elements.iter().copied().all(pointer_free_scalar),
        _ => false,
    }
}

/// A pointer-free scalar (`pointer_free_scalar`), or a `core::cell::Cell` or `UnsafeCell` of one.
/// Both cells are `repr(transparent)` structs over their value and have no `Drop` impl, so a cell
/// of a pointer-free scalar has the layout of the scalar, no union byte, no pointer and no drop
/// glue. Interior mutability changes what the borrow rules allow, not what memory a value holds.
fn scalar_or_cell(tcx: TyCtxt, ty: Ty) -> bool {
    if pointer_free_scalar(ty) {
        return true;
    }
    let TyKind::RigidTy(RigidTy::Adt(def, args)) = ty.kind() else { return false };
    let adt = rustc_internal::internal(tcx, def);
    let cell = tcx.get_diagnostic_item(rustc_span::Symbol::intern("Cell"));
    (adt.is_unsafe_cell() || cell == Some(adt.did()))
        && args.0.first().and_then(|arg| arg.ty().copied()).is_some_and(pointer_free_scalar)
}

/// The edge that a switch takes for `value`, as goto codegen lowers it.
fn switch_target(targets: &SwitchTargets, value: u128) -> BasicBlockIdx {
    targets
        .branches()
        .find(|(case, _)| *case == value)
        .map_or_else(|| targets.otherwise(), |(_, target)| target)
}

/// The blocks reachable from the entry block. `taken` gives the only successor of a block whose
/// switch takes a known edge.
fn reachable(
    body: &Body,
    taken: impl Fn(BasicBlockIdx) -> Option<BasicBlockIdx>,
) -> HashSet<BasicBlockIdx> {
    let mut visited = HashSet::new();
    let mut pending = vec![0];
    while let Some(block) = pending.pop() {
        if visited.insert(block) {
            match taken(block) {
                Some(target) => pending.push(target),
                None => pending.extend(body.blocks[block].terminator.successors()),
            }
        }
    }
    visited
}

/// How a local gets a value.
enum Definition<'a> {
    /// A whole assignment of this operand.
    Use(&'a Operand),
    /// The result of a direct call through this operand.
    Call(&'a Operand),
    /// Any other whole assignment.
    Other,
}

/// The definitions of each local of a body, or `None` for a local that may get its value in any
/// other way: an argument, a local written in part, through a pointer, or by a callee that it is
/// moved into, and a local whose address is taken. A use of a local in MIR reads a value that
/// one of its definitions wrote.
struct Definitions<'a> {
    locals: Vec<Option<Vec<Definition<'a>>>>,
}

impl<'a> Definitions<'a> {
    fn new(body: &'a Body) -> Self {
        let arg_count = body.arg_locals().len();
        let mut locals: Vec<_> = (0..body.locals().len())
            .map(|local| (local == 0 || local > arg_count).then(Vec::new))
            .collect();
        let mut whole = Vec::new();
        let mut unknown = |local: Local| locals[local] = None;
        for block in &body.blocks {
            for statement in &block.statements {
                match &statement.kind {
                    StatementKind::Assign(place, rvalue) => {
                        if place.projection.is_empty() {
                            let definition = match rvalue {
                                Rvalue::Use(operand, _) => Definition::Use(operand),
                                _ => Definition::Other,
                            };
                            whole.push((place.local, definition));
                        } else {
                            unknown(place.local);
                        }
                        if let Rvalue::Ref(_, _, borrowed) | Rvalue::AddressOf(_, borrowed) = rvalue
                        {
                            unknown(borrowed.local);
                        }
                    }
                    StatementKind::SetDiscriminant { place, .. } => unknown(place.local),
                    StatementKind::FakeRead(..)
                    | StatementKind::StorageLive(..)
                    | StatementKind::StorageDead(..)
                    | StatementKind::PlaceMention(..)
                    | StatementKind::AscribeUserType { .. }
                    | StatementKind::Coverage(..)
                    | StatementKind::Intrinsic(..)
                    | StatementKind::ConstEvalCounter
                    | StatementKind::Nop => {}
                }
            }
            match &block.terminator.kind {
                TerminatorKind::Call { func, args, destination, .. } => {
                    if destination.projection.is_empty() {
                        whole.push((destination.local, Definition::Call(func)));
                    } else {
                        unknown(destination.local);
                    }
                    // The callee may reuse the memory of an argument that is moved into it.
                    for arg in args {
                        if let Operand::Move(place) = arg {
                            unknown(place.local);
                        }
                    }
                }
                TerminatorKind::Drop { place, .. } => unknown(place.local),
                TerminatorKind::InlineAsm { operands, .. } => {
                    for place in operands.iter().filter_map(|operand| operand.out_place.as_ref()) {
                        unknown(place.local);
                    }
                }
                TerminatorKind::Goto { .. }
                | TerminatorKind::SwitchInt { .. }
                | TerminatorKind::Resume
                | TerminatorKind::Abort
                | TerminatorKind::Return
                | TerminatorKind::Unreachable
                | TerminatorKind::Assert { .. } => {}
            }
        }
        for (local, definition) in whole {
            if let Some(definitions) = &mut locals[local] {
                definitions.push(definition);
            }
        }
        Definitions { locals }
    }
}
