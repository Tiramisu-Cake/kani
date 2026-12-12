# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen GOTO binding diagnostic of the loop slot inside the N10 rerun on the patched Kani; no SAT solve.

Run 47762576246 showed on stock Kani `87c87010ed` that `#spec_loop_invariant` and `#spec_assigns` sat on a forward
GOTO of `insertion_sort_shift_left::<u64, U64Cmp>`, `#spec_decreases` was missing and DFCC skipped the loop. The
fix `kani-loop-fnptr.patch` should put all three on the one actual back edge. After the four slots, the job repeats
that diagnostic for the loop cfg set of slot `N10-LOOP-INVARIANT` with its own patched Kani and package: Kani up to
the linked GOTO (`--only-codegen`), `goto-cc --function` of the driver, `goto-instrument` with the driver's DFCC
flags, and bounded observations of the GOTO before and after DFCC with the SHA-256 of every input and output.
"""

import json

import fallback_request as spec
import request as shared

SCHEMA = "smallsort-n10-goto-binding-patched-kani-v1"

# The harness symbol of the runs before the fix (47744638023, also 47762576246); recorded, not required.
SOURCE_RUN = {
    "run_id": "47744638023", "artifact": "ch8-insert-loop-n10-Linux-X64-47744638023-1",
    "index_sha256": "26a5da9698850b7263ee03f0329fb4be4ba49ac903c8b0f48c5d3b072c9560d1",
    "loop_receipt_sha256": "6e0c189502932c809852a8071d3f572d83f92aa47e5e7c83af33704aa4477f3a",
    "harness_symbol": "_RNvNtNtNtNtNtNtNtCsiJswguF8PHc_4core5slice4sort6shared9smallsort6verify11fallback_n86n9_n10"
                      "21n10_fallback_original",
}
# The diagnostic run on stock Kani whose observations the patched Kani should change.
STOCK_DIAGNOSTIC = {
    "run_id": "47762576246", "artifact": "ch8-insert-loop-goto-Linux-X64-47762576246-1",
    "q1_before_dfcc": "ONLY_ELSEWHERE_IN_CALLED_INSTANCE", "q2_after_dfcc": "LOOP_NOT_INSTRUMENTED",
    "q3_called_instance": "UNIQUE_DIRECT_INSTANCE",
    "before_sha256": "3917d72ca35ecf332edb09d768aa3461f35bf0034a3b628480a2aeb308988be2",
}
# The flags of the single `goto-instrument` contract pass of the driver for a Proof without a contract under
# `-Z loop-contracts` and `has_loop_contracts` (`instrument_contracts`; receipt of run 47744638023).
DFCC_FLAGS = ["--no-malloc-may-fail", "--apply-loop-contracts", "--loop-contracts-no-unwind",
              "--disable-loop-contracts-side-effect-check"]
# Removed from the slot argv: `--only-codegen` rejects `--export-json`, and nothing is verified.
DROPPED_FLAGS = ["-Z", "export-json", "--export-json", "<work>/export.json"]
ADDED_FLAGS = ["--only-codegen", "--keep-temps"]

PROFILES = [
    {"id": "loop", "slot": "n10_loop_invariant", "cfg": spec.CFG_SETS["loop"], "dfcc": "AS_IN_RUN",
     "expected_has_loop_contracts": True},
]
PHASES = ("codegen", "specialize", "show_before", "dfcc", "dfcc_verbose", "show_after", "analyze")

MIB = 1024 ** 2
GIB_KIB = 1024 ** 2
# Run 47762576246 took 31 s for code generation, 11 s for each DFCC pass and under 2 s for every other phase.
LIMITS = {
    "profile_seconds": spec.LIMITS["goto_seconds"],
    "phase_seconds": {"codegen": 300, "specialize": 60, "dfcc": 120, "dfcc_verbose": 120, "show_before": 90,
                      "show_after": 90, "analyze": 120},
    "phase_kib": {"codegen": 10 * GIB_KIB, "specialize": 4 * GIB_KIB, "dfcc": 4 * GIB_KIB,
                  "dfcc_verbose": 4 * GIB_KIB, "show_before": 4 * GIB_KIB, "show_after": 4 * GIB_KIB,
                  "analyze": 6 * GIB_KIB},
    "reserve_kib": 2 * GIB_KIB,
    "stdout_bytes": {"codegen": 16 * MIB, "specialize": MIB, "dfcc": 16 * MIB, "dfcc_verbose": 64 * MIB,
                     "show_before": 64 * MIB, "show_after": 64 * MIB, "analyze": 64 * 1024},
    "stderr_bytes": 4 * MIB, "tail_bytes": 4096, "metadata_bytes": 16 * MIB, "metadata_files": 64,
    "goto_bytes": 512 * MIB, "member_bytes": 4 * MIB, "profile_bytes": 12 * MIB,
}

# Written before the run; observations are compared with them, not judged.
EXPECTATIONS = {
    "loop": {
        "q1_before_dfcc": "ALL_THREE_ON_ACTUAL_LATCH",
        "q1_text": "With the fix, all three #spec_* comments on the one backward GOTO of the actual "
                   "`while tail != v_end` loop (smallsort.rs:812-825) in the insertion_sort_shift_left::<u64, U64Cmp> "
                   "instance that small_sort_fallback calls, and none on a forward GOTO.",
        "q2_after_dfcc": "LOOP_INSTRUMENTED",
        "q2_text": "loop_* assertions of that loop in that instance after DFCC: base, step, decreases, assigns "
                   "inclusion and step unwinding; no 'does not have a contract' warning for it.",
        "q3_called_instance": "UNIQUE_DIRECT_INSTANCE",
        "q3_text": "small_sort_fallback::<u64, U64Cmp> calls exactly one insertion_sort_shift_left instance by "
                   "symbol, the generic function itself rather than a contract closure, as in run 47762576246.",
        "confidence": "MEDIUM",
    },
}


def codegen_template(slot):
    """The slot argv of the measured run without the export and with code generation only."""
    argv = list(spec.ARGV[slot])
    for start in range(len(argv) - len(DROPPED_FLAGS) + 1):
        if argv[start:start + len(DROPPED_FLAGS)] == DROPPED_FLAGS:
            del argv[start:start + len(DROPPED_FLAGS)]
            break
    else:
        raise ValueError("the slot argv has no export to drop")
    at = argv.index("<std>/library")
    return argv[:at] + ADDED_FLAGS + argv[at:]


def tool_argv(phase):
    """The frozen argv shapes of the GOTO phases; `<...>` are substituted in the job."""
    return {
        "specialize": ["<goto-cc>", "<linked>", "--function", "<harness>", "-o", "<before>"],
        "dfcc": ["<goto-instrument>", "--dfcc", "<harness>", *DFCC_FLAGS, "<before>", "<after>"],
        "dfcc_verbose": ["<goto-instrument>", "--dfcc", "<harness>", *DFCC_FLAGS, "--verbosity", "10",
                         "<before>", "<after-verbose>"],
        "show_before": ["<goto-instrument>", "--show-goto-functions", "<before>"],
        "show_after": ["<goto-instrument>", "--show-goto-functions", "<after>"],
    }[phase]


def frozen_request():
    return {
        "schema": SCHEMA, "status": "READY_FOR_REVIEW", "go": "NOT_GRANTED", "proof_credit": "NONE",
        "ledger": "Item 2", "fork": spec.FORK, "ref": spec.REF, "trigger_parent": spec.TRIGGER_PARENT,
        "base": list(spec.BASE), "tool": list(spec.TOOL), "stock_tool": list(spec.STOCK_TOOL),
        "kani_patch_sha256": spec.KANI_PATCH["sha256"], "stock_diagnostic": dict(STOCK_DIAGNOSTIC),
        "cbmc": spec.CBMC_VERSION, "overlay": list(spec.CANDIDATE), "overlay_bundle_sha256": spec.BUNDLE_SHA256,
        "package_request": "FALLBACK-REQUEST.json", "selector": spec.SELECTOR, "source_run": dict(SOURCE_RUN),
        "profiles": [dict(row, cfg=list(row["cfg"]), env=dict(spec.SLOT_ENV[row["slot"]]),
                          codegen_argv=codegen_template(row["slot"])) for row in PROFILES],
        "tool_argv": {phase: tool_argv(phase) for phase in PHASES if phase not in ("codegen", "analyze")},
        "dfcc_flags": DFCC_FLAGS[:], "dropped_flags": DROPPED_FLAGS[:], "added_flags": ADDED_FLAGS[:],
        "loop_site": {"file": spec.ROOT + ".rs", "lines": [spec.LOOP_LINE, spec.LOOP_END_LINE],
                      "property_lines": list(spec.LOOP_PROPERTY_LINES), "call_line": spec.CALL_LINE},
        "limits": json.loads(json.dumps(LIMITS)), "expectations": json.loads(json.dumps(EXPECTATIONS)),
    }


def load(here=spec.HERE):
    request = shared.read(here / "GOTO-BINDING-REQUEST.json")
    shared.require(request == frozen_request(), "frozen GOTO binding request mismatch")
    shared.require(sum(LIMITS["phase_seconds"].values()) <= LIMITS["profile_seconds"]
                   and len(PROFILES) * LIMITS["profile_seconds"] == spec.LIMITS["goto_seconds"],
                   "phase windows exceed the GOTO window of the job")
    shared.require([row["slot"] for row in request["profiles"]] == ["n10_loop_invariant"]
                   and all(row["env"]["RUSTFLAGS"] == " ".join(f"--cfg={name}" for name in row["cfg"])
                           for row in request["profiles"]), "profile cfg and environment mismatch")
    return request
