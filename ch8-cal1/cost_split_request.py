# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen request for the paired N10 cost measurement and the common-input DFCC diagnostic."""

import json
from pathlib import Path

import fallback_request as prior
import goto_binding_request as historical
import request as shared

HERE = Path(__file__).resolve().parent
REQUEST = "COST-SPLIT-REQUEST.json"
BUNDLE = "cost-split-overlay.bundle"
BUNDLE_SHA256 = "ca6fa9ac71ce3660b52aeb5283030fe91c4f782771cdf1e05a029749469ca808"
PREVIOUS_PAIR = ("9e393742492b326459a4230758f6a6e8e7a9913c", "814b62f4cf3ec28828fe8f258a4238d904194b54")
CANDIDATE = ("35a287b97f3ca618b47b5fba17af92f728e036e4", PREVIOUS_PAIR[1])
PAIR_PARENT = ("6cb8bce37377a6eb6867848c638fbd44472e22fb", "8d330eab53608b26cdfabb9ffabb15a88cbde858")
CBMC_SOURCE = "820ff0f555b43fb78e0cd9332e498461bd14244b"
PREVIOUS_ANNOTATED_INPUT = {
    "run_id": "48662736904",
    "sha256": "31a30b664719de5fa7ea1556a37a95c322d29d4dffdeb7b0ef006c295c06331e", "bytes": 5451431,
}
ANNOTATED_OUTPUT = "receipts/annotated/dfcc-loop.out"
COST_CFG = "kani_smallsort_insert_loop_cost_split"
PAIR_CFG = [prior.PROBE_CFG, COST_CFG]
MODULE = f"{prior.VERIFY}/fallback_n8/n9_n10/n10_cost_split.rs"
MODULE_BLOB = "274eb9b5d5b886067264ee9cd9d7961afa2f16c4"
RANKS = {"fixed": [9], "symbolic": list(range(1, 10))}
COVERS = [f"N10 cost split returns at rank {rank}" for rank in (1, 9)]
PAIR_ANCHORS = [
    prior.anchor("session", "n10_cost_split.rs", (26, 26), description="N10_COST_SPLIT_SESSION"),
    prior.anchor("region", "n10_cost_split.rs", (27, 27), description="N10_COST_SPLIT_REGION"),
    prior.anchor("post", "n10_cost_split.rs", (38, 48), description="N10_COST_SPLIT_POST"),
]
# Codegen has to retain a model on disk. There is no Kani verification or JSON export in this invocation.
PAIR_PHASES = ("codegen", "specialize", "bind", "dfcc_loop", "add_library",
               "undefined_functions", "rewrite_backedges", "cbmc", "project")
DIAGNOSTIC_PHASES = ("codegen", "specialize", "bind", "dfcc_plain", "dfcc_loop",
                     "inspect_plain", "inspect_loop")
DFCC_COMMON, *DFCC_LOOP = historical.DFCC_FLAGS
MIB = 1024 ** 2
LIMITS = {
    "job_seconds": 150 * 60, "setup_seconds": prior.LIMITS["setup_seconds"],
    "slot_seconds": 585, "cold_wall_seconds": 480, "measure_step_seconds": 23 * 60,
    "headroom_seconds": prior.LIMITS["launch_headroom_seconds"],
    "post_attestation_seconds": prior.LIMITS["post_attestation_seconds"],
    "diagnostic_seconds": 30 * 60, "diagnostic_step_reserve_seconds": 60,
    "upload_seconds": prior.UPLOAD_STEP_SECONDS, "finalize_seconds": prior.LIMITS["finalize_seconds"],
    "reserve_seconds": prior.LIMITS["reserve_seconds"],
    "setup_kib": prior.LIMITS["setup_kib"], "group_kib": prior.LIMITS["singleton_kib"],
    "diagnostic_dfcc_kib": 12 * 1024 ** 2, "reserve_kib": prior.LIMITS["reserve_kib"],
    "phase_seconds": {"codegen": 160, "specialize": 35, "bind": 40, "dfcc_plain": 120, "dfcc_loop": 120,
                      "add_library": 35, "undefined_functions": 35, "rewrite_backedges": 35, "cbmc": 360,
                      "project": 90, "inspect_plain": 45, "inspect_loop": 45},
    "diagnostic_loop_seconds": 20 * 60,
    "stdout_bytes": 16 * MIB, "cbmc_stdout_bytes": 1536 * MIB, "stderr_bytes": 4 * MIB,
    "cbmc_projected_bytes": 32 * MIB,
    "goto_bytes": historical.LIMITS["goto_bytes"], "member_bytes": 4 * MIB, "receipt_bytes": 32 * MIB,
}
# Driver checking flags and JSON transport. Verbosity 8 retains M_STATISTICS.
CBMC_ARGV = ["<cbmc>", "--no-malloc-may-fail", "--no-undefined-shift-check", "--no-signed-overflow-check",
             "--nan-check", "--no-self-loops-to-assumptions", "--no-pointer-primitive-check", "--unwind", "36",
             "--sat-solver", "cadical", "--slice-formula", "--object-bits", "12", "<cbmc-input>",
             "--verbosity", "8", "--json-ui"]
PHASE_ARGV = {
    "specialize": historical.tool_argv("specialize"),
    "dfcc_plain": ["<goto-instrument>", "--dfcc", "<harness>", DFCC_COMMON, "<before>", "<plain>"],
    "dfcc_loop": ["<goto-instrument>", "--dfcc", "<harness>", DFCC_COMMON, *DFCC_LOOP, "<before>", "<after>"],
    "add_library": ["<goto-instrument>", "--add-library", DFCC_COMMON, "<after>", "<library>"],
    "undefined_functions": ["<goto-instrument>", "--generate-function-body-options", "assert-false-assume-false",
                            "--generate-function-body", ".*", "--drop-unused-functions", "<library>", "<defined>"],
    "rewrite_backedges": ["<goto-instrument>", "--ensure-one-backedge-per-target", "<defined>", "<cbmc-input>"],
    "cbmc": CBMC_ARGV,
}


def profile(profile_id, *, annotated=False):
    parts = prior.PREFIX.rstrip(":").split("::")
    parts += [prior.ROOT_NAME] if annotated else ["n10_cost_split", f"n10_cost_split_{profile_id}"]
    selector = "::".join(parts)
    # The core crate disambiguator is assigned at codegen. All v0 path components, including the root, are frozen.
    symbol = "_RNv" + "Nt" * (len(parts) - 1) + "Cs<crate-disambiguator>_4core"
    symbol += "".join(f"{len(part)}{part}" for part in parts)
    cfg = prior.CFG_SETS["loop"] if annotated else PAIR_CFG
    argv = prior.argv_template({"selector": selector, "object_bits": 12})
    at = argv.index("export-json") - 1
    del argv[at:at + len(historical.DROPPED_FLAGS)]
    at = argv.index("<std>/library")
    argv[at:at] = historical.ADDED_FLAGS
    return {"id": profile_id, "stdlib": list(prior.CANDIDATE if annotated else CANDIDATE),
            "cfg": cfg[:], "source_run": {"selector": selector, "harness_symbol": symbol,
                                          "file": prior.MODULE if annotated else MODULE},
            "env": {"RUSTFLAGS": " ".join(f"--cfg={flag}" for flag in cfg), "KANI_JOBS": "1",
                    "CARGO_ENCODED_RUSTFLAGS": None, "KANI_FLAGS": None, "KANI_ARGS": None},
            "codegen_argv": argv, "expected_has_loop_contracts": annotated,
            "driver_contract_pass": "LOOP_CONTRACTS" if annotated else "SKIPPED",
            "phase_order": list(DIAGNOSTIC_PHASES if annotated else PAIR_PHASES),
            "replace": [prior.REPLACE_TARGET], "check": None, "unwind": 36,
            "contract_sha256": prior.CONTRACT_SHA256}


def frozen_request():
    return {
        "schema": "smallsort-n10-insert-loop-cost-split-v3", "status": "READY_FOR_REVIEW",
        "go": "NOT_GRANTED", "proof_credit": "NONE", "ledger": "Item 2",
        "fork": prior.FORK, "ref": prior.REF, "trigger_parent": prior.TRIGGER_PARENT,
        "base": list(prior.BASE), "stdlib": list(CANDIDATE), "pair_parent": list(PREVIOUS_PAIR),
        "annotated_stdlib": list(prior.CANDIDATE), "bundle": BUNDLE, "bundle_sha256": BUNDLE_SHA256,
        "stock_tool": list(prior.STOCK_TOOL), "tool": list(prior.TOOL),
        "kani_patch_sha256": prior.KANI_PATCH["sha256"], "cbmc": prior.CBMC_VERSION, "cbmc_source": CBMC_SOURCE,
        "verify_z": prior.VERIFY_Z[:], "solver": "cadical", "object_bits": 12, "jobs": 1,
        "uninit_checks": False, "validity_checks": False, "leaf_reference": prior.LEAF_REFERENCE,
        "historical": {"stock_run": "47762576246",
                       "dfcc_without_bound_loop": {"loop": {"wall_seconds": 10.53, "peak_rss_kib": 68556},
                                                   "reference": {"wall_seconds": 10.23, "peak_rss_kib": 79536}},
                       "annotated_input": PREVIOUS_ANNOTATED_INPUT,
                       "patched_run": "47777929708", "dfcc_with_bound_loop": {"wall_seconds": 32.559,
                                                                              "peak_rss_kib": 4226552}},
        "limits": LIMITS, "phase_argv": PHASE_ARGV,
        "slots": [profile(name) | {"ranks": ranks, "anchors": prior.REPLACED_REQUIRES + PAIR_ANCHORS,
                                   "covers": dict(zip(COVERS, ("UNSATISFIABLE" if name == "fixed" else "SATISFIED",
                                                               "SATISFIED")))}
                  for name, ranks in RANKS.items()],
        "diagnostic": profile("annotated", annotated=True) | {"retained_output": ANNOTATED_OUTPUT},
    }


def boundaries():
    setup = LIMITS["setup_seconds"]
    slots = setup + len(RANKS) * (LIMITS["slot_seconds"] + LIMITS["headroom_seconds"])
    attestation = slots + LIMITS["post_attestation_seconds"]
    diagnostic = attestation + LIMITS["diagnostic_seconds"]
    finalize = diagnostic + LIMITS["finalize_seconds"]
    shared.require(finalize + LIMITS["reserve_seconds"] <= LIMITS["job_seconds"], "job envelope exceeds cap")
    shared.require(attestation - setup <= LIMITS["measure_step_seconds"], "pair envelope exceeds measure step")
    shared.require(LIMITS["cold_wall_seconds"] + LIMITS["phase_seconds"]["project"] < LIMITS["slot_seconds"],
                   "CBMC projection exceeds the post-cold slot envelope")
    shared.require(LIMITS["diagnostic_loop_seconds"]
                   + sum(LIMITS["phase_seconds"][name] for name in DIAGNOSTIC_PHASES if name != "dfcc_loop")
                   <= LIMITS["diagnostic_seconds"] - LIMITS["diagnostic_step_reserve_seconds"],
                   "diagnostic phases exceed their step envelope")
    return {"setup": setup, "slots": slots, "attestation": attestation, "diagnostic": diagnostic,
            "finalize": finalize}


def load(here=HERE):
    data = shared.read(here / REQUEST)
    shared.require(data == frozen_request(), "frozen N10 cost split request mismatch")
    shared.require(shared.sha256(here / BUNDLE) == BUNDLE_SHA256, "cost split bundle digest mismatch")
    shared.require(shared.sha256(here / prior.KANI_PATCH["file"]) == prior.KANI_PATCH["sha256"],
                   "Kani patch digest mismatch")
    boundaries()
    return data


def import_overlay(std, request, deadline):
    bundle = HERE / BUNDLE

    def git(*args):
        return shared.git(std, *args, deadline=deadline)

    refs_before, head = git("for-each-ref"), git("rev-parse", "HEAD")
    git("bundle", "verify", str(bundle))
    shared.require(git("bundle", "list-heads", str(bundle)) == f"{CANDIDATE[0]} HEAD",
                   "cost split bundle must advertise only the pinned Std as HEAD")
    git("bundle", "unbundle", str(bundle))
    prior.check_candidate_layout(std, prior.CANDIDATE[0])
    for pin, parent in ((PAIR_PARENT, prior.CANDIDATE), (PREVIOUS_PAIR, PAIR_PARENT), (CANDIDATE, PREVIOUS_PAIR)):
        shared.require(git("rev-parse", f"{pin[0]}^{{tree}}") == pin[1]
                       and git("rev-list", "--parents", "-n", "1", pin[0]).split() == [pin[0], parent[0]],
                       "unexpected cost split Std tree or parent")
    changes = git("diff", "--name-only", prior.CANDIDATE[0], CANDIDATE[0]).splitlines()
    shared.require(sorted(changes) == sorted([MODULE, prior.MANIFEST, prior.MODULE]), "unexpected package paths")
    shared.require(git("diff", "--name-only", PAIR_PARENT[0], PREVIOUS_PAIR[0]) == MODULE
                   and git("rev-parse", f"{CANDIDATE[0]}:{MODULE}") == MODULE_BLOB,
                   "direct import delta or harness blob mismatch")
    runtime = shared.git_blob(std, CANDIDATE[0], prior.ROOT + ".rs").decode()
    module = shared.git_blob(std, CANDIDATE[0], MODULE).decode()
    for row in request["slots"]:
        shared.require(prior.insert_tail_contract(runtime, row["cfg"])["sha256"] == row["contract_sha256"],
                       "pair Replace and referenced Check contract differ")
    prior.check_anchor_sources({"smallsort.rs": runtime, "n10_cost_split.rs": module}, request["slots"])
    shared.require(git("for-each-ref") == refs_before and git("rev-parse", "HEAD") == head,
                   "bundle import unexpectedly changed refs or HEAD")
    return {"status": "APPLICABLE", "refs_unchanged": True, "bundle_sha256": BUNDLE_SHA256,
            "changes": changes, "candidate": list(CANDIDATE), "annotated": list(prior.CANDIDATE),
            "harness_blob": MODULE_BLOB, "leaf_reference": prior.leaf_reference_applicability()
            | {"slot_contracts": {row["id"]: row["contract_sha256"] for row in request["slots"]}}}
