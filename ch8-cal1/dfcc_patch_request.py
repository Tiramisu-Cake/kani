# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen N10 common-input comparison and regression request."""

import cost_split_request as base
import fallback_request as prior
import request as shared
import supervisor

HERE = base.HERE
REQUEST = "DFCC-PATCH-REQUEST.json"
TAG = "cbmc-6.11.0"
CBMC = (base.CBMC_SOURCE, "f0ad812df55d12ae6da4896a28b6476043308f7f")
PATCHES = {
    "timing": {
        "file": "cbmc-6.11.0-dfcc-timing.patch",
        "sha256": "f223d9b9d366d1ca53ea5e3ec31657e47553ec5915913d18e3d11deebde6c90f",
        "tree": "497f87fff25a967e4ea35bdc9397430726140b08",
    },
    "candidate": {
        "file": "cbmc-6.11.0-dfcc-inference.patch",
        "sha256": "1308e6363ebba1bf0ecbd4549daa6164dd0bdfa99cf8ecd8bee6017b2c663b43",
        "tree": "9fbbc9671e161431203935e7cc75c7053c9ae69e",
    },
}
MIB = base.MIB
MINUTE = 60
STATE_NAME = "ch8-insert-loop-n10-dfcc-patch"
TREE_VARIABLE = "CH8_INSERT_LOOP_N10_DFCC_PATCH_TRIGGER_TREE"
HISTORICAL_INPUT = base.PREVIOUS_ANNOTATED_INPUT | {"run_id": "48749135756"}
N10_EXPECTED_CBMC_VERDICT = "SUCCESS"
CBMC_CASES = (
    "loop_assigns-01", "loop_assigns-04", "loop_assigns-slice-upto-pass", "loop_assigns-slice-upto-fail",
    *(f"loop_assigns_inference-{i:02}" for i in range(1, 6)),
    "loop_assigns-fail", "invar_check_nested_loops", "variant_missing_invariant_warning",
    "loop_contracts_reject_inner_loops_without_contracts",
)
KANI_CASES = (
    "decreases_with_modifies", "loop_modifies_empty", "loop_modifies_empty_fail", "loop_modifies_nested",
    "decreases_nested_loops", "loop_in_generic_function_closure", "loop_in_generic_function_fn_item",
    "loop_in_generic_function_fn_ptr", "loop_in_generic_function_fn_ptr_fail",
)
CHAIN = ("add_library", "undefined_functions", "rewrite_backedges", "cbmc", "project")
N10_PHASES = ("codegen", "specialize", "bind", "dfcc_timing", "dfcc_candidate",
              "inspect_timing", "inspect_candidate", "compare", *CHAIN)
LIMITS = {
    "job_seconds": 345 * MINUTE,
    "init_seconds": 60 * MINUTE,
    "build_seconds": 70 * MINUTE,
    "prepare_seconds": 60 * MINUTE,
    "measure_seconds": 60 * MINUTE,
    "cbmc_regressions_seconds": 35 * MINUTE,
    "kani_regressions_seconds": 40 * MINUTE,
    "finalize_seconds": base.LIMITS["finalize_seconds"],
    "upload_seconds": base.LIMITS["upload_seconds"],
    "dfcc_seconds": base.LIMITS["diagnostic_loop_seconds"],
    "dfcc_kib": base.LIMITS["diagnostic_dfcc_kib"],
    "reserve_kib": base.LIMITS["reserve_kib"],
    "build_kib": base.LIMITS["setup_kib"],
    "group_kib": base.LIMITS["group_kib"],
    "sample_interval_seconds": supervisor.SAMPLE_INTERVAL,
    "chain_cold_seconds": base.LIMITS["cold_wall_seconds"],
    "chain_envelope_seconds": base.LIMITS["slot_seconds"],
    "inspect_seconds": 60,
    "compare_seconds": 120,
    "cbmc_regression_case_seconds": 35,
    "kani_regression_case_seconds": 120,
    "stdout_bytes": base.LIMITS["stdout_bytes"],
    "cbmc_stdout_bytes": base.LIMITS["cbmc_stdout_bytes"],
    "stderr_bytes": base.LIMITS["stderr_bytes"],
    "capture_disk_reserve_bytes": 512 * MIB,
    "goto_bytes": base.LIMITS["goto_bytes"],
    "member_bytes": base.LIMITS["member_bytes"],
    "receipt_bytes": base.LIMITS["receipt_bytes"],
}
CMAKE_FLAGS = ("-DCMAKE_BUILD_TYPE=Release", "-DWITH_JBMC=OFF", "-DWITH_MEMORY_ANALYZER=OFF",
               "-Denable_cbmc_tests=OFF", "-Dsat_impl=cadical")
BUILD_JOBS = 3


def boundaries():
    elapsed = 0
    result = {}
    for step in ("init", "build", "cbmc_regressions", "prepare", "kani_regressions", "measure", "finalize"):
        elapsed += LIMITS[step + "_seconds"]
        result[step] = elapsed
    phase_seconds = base.LIMITS["phase_seconds"]
    shared.require(elapsed < LIMITS["job_seconds"], "DFCC patch job has no reserve")
    shared.require(sum(phase_seconds[name] for name in N10_PHASES[:3])
                   + 2 * (LIMITS["dfcc_seconds"] + LIMITS["inspect_seconds"]) + LIMITS["compare_seconds"]
                   + LIMITS["chain_envelope_seconds"] < LIMITS["measure_seconds"] - 60,
                   "DFCC patch measurement has no shutdown reserve")
    shared.require(sum(phase_seconds[name] for name in CHAIN[:-1]) <= LIMITS["chain_cold_seconds"]
                   and LIMITS["chain_cold_seconds"] + phase_seconds["project"] < LIMITS["chain_envelope_seconds"],
                   "candidate chain exceeds the pair window")
    return result


def frozen_request():
    return {
        "schema": "smallsort-n10-dfcc-patch-v1", "status": "READY_FOR_REVIEW", "go": "NOT_GRANTED",
        "proof_credit": "NONE", "ledger": "Item 2", "fork": prior.FORK, "ref": prior.REF,
        "trigger_parent": prior.TRIGGER_PARENT, "tree_variable": TREE_VARIABLE,
        "std_base": list(prior.BASE), "bundle": "fallback-overlay.bundle", "bundle_sha256": prior.BUNDLE_SHA256,
        "stock_tool": list(prior.STOCK_TOOL), "tool": list(prior.TOOL),
        "kani_patch_sha256": prior.KANI_PATCH["sha256"], "verify_z": prior.VERIFY_Z[:],
        "cbmc_tag": TAG, "cbmc_source": list(CBMC), "cbmc_patches": PATCHES,
        "build": {"cmake_flags": list(CMAKE_FLAGS), "jobs": BUILD_JOBS, "target": "goto-instrument"},
        "diagnostic": base.profile("annotated", annotated=True) | {
            "phase_order": list(N10_PHASES), "expected_cbmc_verdict": N10_EXPECTED_CBMC_VERDICT},
        "historical": {"annotated_input": HISTORICAL_INPUT},
        "phase_argv": {name: base.PHASE_ARGV[name] for name in ("specialize", "dfcc_loop", *CHAIN[:-1])},
        "cbmc_regressions": list(CBMC_CASES), "cbmc_isolated_cases": ["explicit", "mixed", "inferred"],
        "kani_regressions": list(KANI_CASES),
        "limits": LIMITS, "boundaries": boundaries(),
    }


def load(here=HERE):
    data = shared.read(here / REQUEST)
    shared.require(data == frozen_request(), "frozen N10 DFCC patch request mismatch")
    for entry in [*PATCHES.values(), prior.KANI_PATCH, {"file": data["bundle"], "sha256": data["bundle_sha256"]}]:
        shared.require(shared.sha256(here / entry["file"]) == entry["sha256"], f"{entry['file']}: SHA-256 mismatch")
    return data
