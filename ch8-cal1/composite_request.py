# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen inputs for the N13–N16 composite insertion campaign."""

import dfcc_patch_request as dfcc
import fallback_request as prior
import rank_split_request as rank
import request as shared
import supervisor

HERE = dfcc.HERE
STATE_NAME = "ch8-insert-loop-composite"
TREE_VARIABLE = "CH8_INSERT_LOOP_COMPOSITE_TRIGGER_TREE"
REQUEST = "COMPOSITE-REQUEST.json"
BUNDLE = "composite-overlay.bundle"
BUNDLE_SHA256 = "7f33383e6f6f50915c76b0531c8672c0c132e46c170fbb42747136ea959ee714"
STDLIB = ("4a2bddb0a21ba4852ae30fc85d97ea3c7431d90d", "0092e047db03332ce362c4b60de9155cedc61d95")
STD_CHAIN = (
    ("d299e1f86cde9914a508cb09cb4e3abebe7eb1e9", "6ab2a967e0e4dd3d52c76910c7268c057a7b02f7"),
    ("ab3f7d31cd9996dc7589dfaf926101beafd2d727", "24d128aec788ec3da2c0fc4afb3f257c2e651149"),
    ("939120af71d9502b1b08fcda4c4eb2ec14e89040", "959120cb94af3ab6e5b09b94954b0d296cf41ee0"),
    ("48881171b38e51fc487b61499e8a63dc325e7f0e", "b8fde5d43595f54525e25ddf2331d7c4fbfeb20a"),
    STDLIB,
)
MODULE = rank.split.MODULE.replace("n10_cost_split.rs", "composite.rs")
PATHS = sorted((prior.MANIFEST, prior.MODULE, prior.ROOT + ".rs", MODULE, prior.ROOT + "/verify/fallback_n8.rs"))
PHASE_ARGV = rank.PHASE_ARGV
# Each phase window includes the supervisor's TERM and KILL grace periods.
PHASE_SECONDS = {"specialize": 16, "bind": 16, "dfcc_loop": 45, "inspect": 16, "add_library": 16,
                 "undefined_functions": 16, "rewrite_backedges": 16, "project": 16}
KANI_SETUP_SECONDS = 41 * 60
CODEGEN_SECONDS = 104
PREFLIGHT_SLOT = 110
ATTESTATION_RESERVE = 60
STEP_HEADROOM = 60
LIMITS = dfcc.LIMITS | {
    "job_seconds": 355 * 60, "build_seconds": 25 * 60, "cbmc_regressions_seconds": 5 * 60,
    "prepare_seconds": 104 * 60, "kani_regressions_seconds": 5 * 60, "measure_seconds": 142 * 60,
}
# Calibrated on runs 48938261769 and 48926440237, rounded up with room for N13–N16.
KANI_SETUP_FORECAST = 1210
CODEGEN_FORECAST = 47
CBMC_FORECAST = {"base": 8, "guard": 14, "exit": 16, "check": 65, "replace": 24}
DFCC_FORECAST = {"check": 16, "replace": 17}
OTHER_PHASE_FORECAST = 3
STEP_FORECAST = {"build": 610, "cbmc_regressions": 16, "kani_regressions": 46}
LENGTHS = (13, 14, 15, 16)
ORDER = tuple(f"n{n}" for n in LENGTHS)
MODE = "kani_smallsort_insert_composite"
BYTE_WIDTH = 8
BIND_DIAGNOSTIC_BYTES = 12 * 1024
MODIFIES_LINES = (701, 707)
BODY_LINES = (760, 795)
COMPOSITE_SOURCE = ("composite.rs", 1, 311)
REQUIRES_LINES = {"replaced_safety_requires": (668, 679), "replaced_n8_requires": (711, 716),
                  "replaced_n10_requires": (728, 741)}
ENSURES_LINES = (742, 759)
OFFSET_MODEL = "kani::rustc_intrinsics::offset::<u64, *mut u64, usize>"
INSERT_TAIL = "slice::sort::shared::smallsort::insert_tail::<u64, for<'a, 'b> fn(&'a u64, &'b u64) -> bool>"


def profile(n, kind, r=None):
    label = kind if r is None else f"r{r}-{kind}"
    name = "boundary" if r is None else f"rank_{r}_{kind}"
    row = rank.rank_profile(1)
    source = row["source_run"]
    selector = prior.PREFIX + "composite::" + name
    symbol = source["harness_symbol"].replace("14n10_cost_split10n10_rank_1", f"9composite{len(name)}{name}")
    cfg = [f"kani_smallsort_fallback_n{n}", MODE]
    covers = {}
    times = PHASE_SECONDS.copy()
    if r is None:
        cfg += ["kani_smallsort_insert_boundary", f'kani_smallsort_insert_boundary_case="{kind}"']
        names = ["SESSION", "POSITION", "POST"]
        if kind in ("base", "guard"):
            names += ["ENTERED", "ADVANCE"]
        if kind == "exit":
            names += ["EXITED"]
        covers["Composite boundary returns"] = "SATISFIED"
        if kind == "guard":
            covers.update({f"Composite guard k={k}": "SATISFIED" for k in range(1, n)})
        labels = [f"COMPOSITE_BOUNDARY_{key}" for key in names]
        budget, cbmc = 155, 45
    else:
        cfg += [f'kani_smallsort_insert_loop_rank="{r}"']
        labels = [f"COMPOSITE_RANK_{key}" for key in ("SESSION", "REGION", "POST")]
        covers["Composite rank returns"] = "SATISFIED"
        if kind == "check":
            covers["Composite Check shifts to begin"] = "SATISFIED"
            budget, cbmc = 310, 140
        else:
            budget, cbmc = 210, 58
    implementation = COMPOSITE_SOURCE
    anchors = [prior.anchor(label.lower(), implementation[0], implementation[1:], description=label)
               for label in labels]
    if kind == "replace":
        anchors += [a | {"lines": list(REQUIRES_LINES[a["name"]])} for a in prior.REPLACED_REQUIRES]
    if kind == "check":
        anchors.append(prior.anchor("checked_ensures", "smallsort.rs", ENSURES_LINES,
                                    marker=prior.N10_MARKER + "tail_post("))
    phases = ["specialize", "bind"]
    if r is not None:
        phases.append("dfcc_loop")
    if kind == "check":
        phases.append("inspect")
    phases.extend(dfcc.CHAIN)
    return {
        "id": f"n{n}-{label}", "n": n, "kind": kind, "rank": r,
        "stdlib": list(STDLIB), "cfg": cfg,
        "source_run": {"selector": selector, "harness_symbol": symbol, "file": MODULE},
        "env": row["env"] | {"RUSTFLAGS": " ".join(f"--cfg={flag}" for flag in cfg)},
        "codegen_argv": [selector if x == source["selector"] else x for x in row["codegen_argv"]],
        "expected_has_loop_contracts": False, "unwind": row["unwind"],
        "replace": [prior.REPLACE_TARGET] if kind == "replace" else [],
        "check": "insert_tail" if kind == "check" else None,
        "covers": covers, "cover_source": list(implementation), "anchors": anchors,
        "phase_order": phases, "phase_seconds": {key: cbmc if key == "cbmc" else times[key] for key in phases},
        "window_seconds": budget, "expected_verdict": "SUCCESS",
    } | ({"tail_offset": r, "modifies_len": r + 1} if r is not None else {})


def stages():
    return {f"n{n}": [profile(n, kind) for kind in ("base", "guard", "exit")]
            + [profile(n, kind, r) for r in range(1, n) for kind in ("check", "replace")]
            for n in LENGTHS}


def roster(request):
    return [row for stage in ORDER for row in request["stages"][stage]]


def boundaries():
    phases = ("init", "build", "cbmc_regressions", "prepare", "kani_regressions", "measure", "finalize")
    result, elapsed = {}, 0
    for phase in phases:
        elapsed += LIMITS[phase + "_seconds"]
        result[phase] = elapsed
    jobs = stages()
    rows = roster({"stages": jobs})
    shared.require(len({row["id"] for row in rows}) == len(rows) == 120, "incomplete or duplicate composite roster")
    shutdown = supervisor.TERM_GRACE + supervisor.KILL_GRACE
    for row in rows:
        kind = row["kind"]
        forecasts = {"cbmc": CBMC_FORECAST[kind], "dfcc_loop": DFCC_FORECAST.get(kind)}
        caps = row["phase_seconds"]
        shared.require(all(cap - shutdown >= max(5, 2 * forecasts.get(phase, OTHER_PHASE_FORECAST))
                           for phase, cap in caps.items()),
                       f"{row['id']} must leave twice the phase forecasts after supervisor shutdown")
        shared.require(sum(caps.values()) + 5 < row["window_seconds"],
                       f"{row['id']} phase caps exceed its root window")
    shared.require(CODEGEN_SECONDS - shutdown >= 2 * CODEGEN_FORECAST and CODEGEN_SECONDS < PREFLIGHT_SLOT - 4,
                   "invalid codegen window or retention reserve")
    shared.require(KANI_SETUP_SECONDS - shutdown >= 2 * KANI_SETUP_FORECAST, "Kani setup window too short")
    for step, forecast in STEP_FORECAST.items():
        shared.require(LIMITS[step + "_seconds"] - STEP_HEADROOM - shutdown >= 2 * forecast,
                       f"{step} must leave twice its forecast after step and supervisor reserves")
    for n in LENGTHS:
        job = f"n{n}"
        roots = jobs[job]
        shared.require(len(roots) == 2 * n + 1, f"{job} has an incomplete roster")
        shared.require(len(roots) * PREFLIGHT_SLOT + KANI_SETUP_SECONDS < LIMITS["prepare_seconds"] - STEP_HEADROOM,
                       f"{job} has no Kani build and preflight reserve")
        measure_required = sum(row["window_seconds"] for row in roots) + 2 * ATTESTATION_RESERVE + STEP_HEADROOM
        shared.require(measure_required < LIMITS["measure_seconds"],
                       f"{job} roots exceed the measure window ({measure_required} s with step and attestation reserves)")
    shared.require(LIMITS["finalize_seconds"] > LIMITS["upload_seconds"] > shutdown,
                   "no receipt finalization or upload window")
    shared.require(elapsed < LIMITS["job_seconds"] < 6 * 3600, "job wall budget has no reserve")
    return result


def frozen_request():
    return dfcc.frozen_request() | {
        "schema": "smallsort-n13-n16-composite-v1", "tree_variable": TREE_VARIABLE,
        "rank_overlay": rank.frozen_request()["rank_overlay"],
        "composite_overlay": {"file": BUNDLE, "sha256": BUNDLE_SHA256,
                              "prerequisite": list(rank.STDLIB), "stdlib": list(STDLIB),
                              "chain": [list(pin) for pin in STD_CHAIN], "changed_paths": PATHS},
        "offset_model": OFFSET_MODEL,
        "stages": stages(), "phase_argv": PHASE_ARGV,
        "preflight": {"kani_setup_seconds": KANI_SETUP_SECONDS, "codegen_seconds": CODEGEN_SECONDS,
                      "slot_seconds": PREFLIGHT_SLOT},
        "step_headroom_seconds": STEP_HEADROOM,
        "attestation_reserve_seconds": ATTESTATION_RESERVE,
        "limits": LIMITS, "boundaries": boundaries(),
    }


def load(here=HERE):
    rank.load(here)
    data = shared.read(here / REQUEST)
    shared.require(data == frozen_request(), "frozen composite request mismatch")
    shared.require(shared.sha256(here / BUNDLE) == BUNDLE_SHA256, "composite bundle digest mismatch")
    return data


def import_overlay(std, deadline):
    def git(*args):
        return shared.git(std, *args, deadline=deadline)

    first = rank.import_overlay(std, deadline)
    bundle = str(HERE / BUNDLE)
    refs, head = git("for-each-ref"), git("rev-parse", "HEAD")
    git("bundle", "verify", bundle)
    shared.require(git("bundle", "list-heads", bundle) == f"{STDLIB[0]} HEAD",
                   "composite bundle does not advertise the pinned Std HEAD")
    git("bundle", "unbundle", bundle)
    for parent, pin in zip((rank.STDLIB, *STD_CHAIN), STD_CHAIN):
        shared.require(git("rev-parse", f"{pin[0]}^{{tree}}") == pin[1]
                       and git("rev-list", "--parents", "-n", "1", pin[0]).split() == [pin[0], parent[0]],
                       "unexpected composite Std tree or parent")
    shared.require(sorted(git("diff", "--name-only", rank.STDLIB[0], STDLIB[0]).splitlines()) == PATHS,
                   "unexpected composite Std paths")
    shared.require(git("for-each-ref") == refs and git("rev-parse", "HEAD") == head,
                   "composite bundle changed refs or HEAD")
    return first, {"status": "APPLICABLE", **frozen_request()["composite_overlay"]}
