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
    mir::{
        BasicBlock, BasicBlockIdx, BinOp, Body, CastKind, ConstOperand, Local, MirVisitor,
        Mutability, Operand, Place, PointerCoercion, ProjectionElem, Rvalue, SwitchTargets,
        Terminator, TerminatorKind, UnwindAction, WithRetag,
        alloc::{AllocId, GlobalAlloc},
        mono::{Instance, InstanceKind, MonoItem},
        visit::Location,
    },
    rustc_internal,
    ty::{Allocation, ConstantKind, GenericArgKind, MirConst, RigidTy, Ty, TyKind, UintTy},
};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};
use tracing::debug;

const HARNESS_ENV: &str = "KANI_GUARDED_DISPATCH_HARNESS";
const MAX_TARGETS: usize = 4;

pub(super) fn requested() -> bool {
    std::env::var_os(HARNESS_ENV).is_some_and(|selectors| !selectors.is_empty())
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
        analysis: AnalysisBodies { root, bodies: HashMap::new(), hooks: HashSet::new() },
    };
    scope.visit(root)?;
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
    analysis: AnalysisBodies,
}

impl AnalysisScope<'_, '_> {
    fn visit(&mut self, instance: Instance) -> Result<(), String> {
        if self.active.contains(&instance) {
            return Err(format!("executable call cycle through {}", instance.name()));
        }
        if self.analysis.bodies.contains_key(&instance) {
            return Ok(());
        }
        let input = if instance == self.site.shim {
            self.rewritten
        } else {
            self.effective
                .get(&instance)
                .ok_or_else(|| format!("no pre-instrumentation MIR for {}", instance.name()))?
        };
        if input.source != instance || input.loop_contract {
            return Err(format!("replaced body or loop contract in {}", instance.name()));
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
            let original = instance_body(self.tcx, instance)
                .ok_or_else(|| format!("cannot check B's original MIR for {}", instance.name()))?;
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

        self.active.insert(instance);
        for block in &body.blocks {
            match &block.terminator.kind {
                TerminatorKind::Drop { .. } | TerminatorKind::InlineAsm { .. } => {
                    return Err(format!("opaque terminator in {}", instance.name()));
                }
                TerminatorKind::Call { func, args, unwind, .. } => {
                    if matches!(unwind, UnwindAction::Cleanup(_)) {
                        return Err(format!("cleanup call in {}", instance.name()));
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
                            return Err(format!("B target has a codegen hook: {}", target.name()));
                        }
                        target
                    } else {
                        resolve_callee(self.tcx, func_ty).map_err(|reason| {
                            format!("{func_ty:?} in {}: {reason}", instance.name())
                        })?
                    };
                    self.visit_call(callee, args.len(), &body, &block.terminator.kind)?;
                }
                _ => {}
            }
        }
        self.active.remove(&instance);
        self.analysis.bodies.insert(instance, AnalysisBody { body, targets, residual });
        Ok(())
    }

    fn visit_call(
        &mut self,
        callee: Instance,
        arg_count: usize,
        body: &Body,
        call: &TerminatorKind,
    ) -> Result<(), String> {
        if callee.kind == InstanceKind::Intrinsic && crate::intrinsics::uses_kani_model(&callee) {
            return guarded_intrinsic_supported(callee)
                .then_some(())
                .ok_or_else(|| format!("unmodeled intrinsic {}", callee.name()));
        }
        if callee.is_foreign_item() {
            return Err(format!("foreign call {}", callee.name()));
        }
        if (self.is_hook)(callee) {
            if !transparent_hook(self.tcx, callee, body, call) {
                return Err(format!("opaque codegen hook {}", callee.name()));
            }
            self.analysis.hooks.insert(callee);
            return Ok(());
        }
        if callee.kind == InstanceKind::Shim && callee != self.site.shim {
            return Err(format!("additional shim {}", callee.name()));
        }
        let callee_body = &self
            .effective
            .get(&callee)
            .ok_or_else(|| {
                format!("callee outside the effective body snapshot: {}", callee.name())
            })?
            .body;
        let internal = rustc_internal::internal(self.tcx, callee);
        let valid_args = if self.tcx.is_closure_like(internal.def_id()) {
            arg_count == 2
        } else {
            arg_count == callee_body.arg_locals().len()
        };
        if !valid_args {
            return Err(format!("unsupported argument lowering for {}", callee.name()));
        }
        self.visit(callee)
    }
}

fn transparent_hook(tcx: TyCtxt, callee: Instance, body: &Body, call: &TerminatorKind) -> bool {
    let TerminatorKind::Call { args, destination, target, .. } = call else { return false };
    let output = destination.ty(body.locals()).ok();
    match KaniFunction::try_from(callee) {
        Ok(KaniFunction::Hook(KaniHook::AnyRaw)) => output.is_some_and(pointer_free_scalar),
        Ok(KaniFunction::Hook(KaniHook::PointerObject)) => {
            // Gotoc reads the pointer's object number and writes only the result.
            // Restrict the no-alias transfer to the thin pointer used by
            // same_allocation and a plain usize destination.
            let [arg] = args.as_slice() else { return false };
            target.is_some()
                && destination.projection.is_empty()
                && output.is_some_and(|ty| {
                    matches!(ty.kind(), TyKind::RigidTy(RigidTy::Uint(UintTy::Usize)))
                })
                && arg.ty(body.locals()).is_ok_and(|ty| {
                    matches!(ty.kind(), TyKind::RigidTy(RigidTy::RawPtr(pointee, Mutability::Not))
                        if matches!(pointee.kind(), TyKind::RigidTy(RigidTy::Tuple(fields)) if fields.is_empty()))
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
