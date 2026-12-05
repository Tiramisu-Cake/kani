"""Synthetic result projection tests; no Kani, Rust, CBMC, or CI invocations."""
import json
from pathlib import Path
import tempfile
import unittest

import results


SELECTOR_A = "slice::sort::shared::smallsort::verify::net::n08"
SELECTOR_B = "slice::sort::shared::smallsort::verify::net::n09"
FEATURES = sorted(results.EXPECTED_FEATURES)


def row(rid, selector, unwind=8):
    return {"id": rid, "selector": selector, "unwind": unwind, "check": None,
            "replace": [], "covers": ["cover-label"], "object_bits": 12}


def harness(selector, unwind=8, verdict="SUCCESS"):
    success = verdict == "SUCCESS"
    checks = {"total": 1, "success": int(success), "failure": [], "unreachable": [],
              "undetermined": [], "error": [], "unknown": [], "other": []}
    covers = {"total": 1, "satisfied": ["c1"], "unsatisfiable": [], "unreachable": [],
              "undetermined": [], "error": [], "unknown": [], "other": []}
    failed = [] if success else ["p1"]
    checks["failure"] = failed
    checks["success"] = int(success)
    return {"name": selector, "crate_name": "core", "file": "src/lib.rs", "line": 1,
            "contract": None, "is_automatically_generated": False, "has_loop_contracts": False,
            "is_bounded": False, "has_refcount_caveat": False,
            "attributes": {"kind": "Proof", "should_panic": False, "solver": None,
                           "unwind_value": unwind, "stubs": [], "verified_stubs": []},
            "outcome": {"kind": "COMPLETED", "verdict": verdict},
            "resolved_solver": "cadical", "resolved_unwind": unwind,
            "generated_concrete_test": False, "resources": {"verification_time_s": 1.5},
            "n_properties": 2, "n_failed": len(failed), "failure_kind": "NONE" if success else "OTHER",
            "failed_properties": ([] if success else [
                {"id": "p1", "description": "fail", "class": "assertion", "file": "src/lib.rs",
                 "line": "1", "trace_available": False, "status": "FAILURE"}]),
            "unsupported_constructs": [], "warnings": [], "warnings_truncated": 0,
            "checks": checks, "covers": covers}


def export_document(harnesses, *, state="COMPLETE", selectors=None):
    selectors = selectors or [h["name"] for h in harnesses]
    successful = sum(h["outcome"].get("verdict") == "SUCCESS" for h in harnesses)
    return {"schema_version": "0.1.0", "kani_commit": results.spec.TOOL[0], "kani_commit_dirty": False,
            "tools": {"kani": "0.68.0", "rustc": "1.99.0-nightly", "cbmc": "6.11.0"},
            "enabled_unstable_features": FEATURES,
            "harness_selection": {"requested_filters": selectors, "exact": True,
                                  "unmatched_filters": [], "matched_count": len(selectors)},
            "harness_timeout_s": None,
            "configuration": {"checks": {"memory_safety": True, "overflow": True, "unwinding": True,
                              "undefined_function": True, "assertion_reach_checks": True,
                              "ignore_global_asm": False, "extra_pointer_checks": False,
                              "assert_contracts": False, "prove_safety_only": False},
                              "cbmc_args": ["--object-bits", "12"], "coverage_enabled": False},
            "outcome": {"kind": "COMPLETED" if state == "COMPLETE" else "INTERRUPTED"},
            "run_state": state, "target": "x86_64-unknown-linux-gnu",
            "started_at": "2026-11-23T10:00:00Z", "wall_time_s": 5.0,
            "harnesses": harnesses,
            "summary": {"total": len(harnesses), "successful": successful,
                        "failed": len(harnesses) - successful, "checks_total": len(harnesses),
                        "checks_success": successful, "covers_total": len(harnesses),
                        "covers_satisfied": len(harnesses)}}


def regular(selector, verdict="SUCCESS", n=2):
    status = "SUCCESSFUL" if verdict == "SUCCESS" else "FAILED"
    lines = [f"Checking harness {selector}...", "RESULTS:"]
    for i in range(n):
        if i == 0:
            prop_id, desc, prop_status = "x.assertion.1", "assert ok", verdict
        else:
            prop_id, desc, prop_status = "x.cover.1", "cover-label", "SATISFIED"
        lines += [f"Check {i+1}: {prop_id}", f"\t - Status: {prop_status}",
                  f'\t - Description: "{desc}"', ""]
    lines += ["", "SUMMARY:", f" ** 0 of {n} failed", f" ** 1 of 1 cover properties satisfied",
              f"VERIFICATION:- {status}"]
    return ("\n".join(lines) + "\n").encode()


class ResultProjectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.child = {"stop_reason": "EXITED", "wall_seconds": 4.0, "peak_rss_kib": 1024,
                      "exit_code": 0, "signal": None, "reaped": True,
                      "sampler_valid": True, "max_verifier_children": 1,
                      "stdout_complete": True, "stderr_complete": True}

    def write(self, stdout, export, stderr=b""):
        (self.directory / "stdout.log").write_bytes(stdout)
        (self.directory / "stderr.log").write_bytes(stderr)
        (self.directory / "export.json").write_bytes(json.dumps(export).encode())

    def test_singleton_projects_native_stock_cover_and_timings(self):
        row_a = row("NET-U8-N08", SELECTOR_A)
        self.write(regular(SELECTOR_A) + b"Starting Bounded Model Checking\nRuntime Symex: 0.4s\n"
                   b"Runtime Convert SSA: 0.2s\nRuntime Solver: 0.1s\nVerification Time: 1.0s\n",
                   export_document([harness(SELECTOR_A)]), b"Solving with CaDiCaL 3.0.0\n")
        result = results.project(self.directory, [row_a], self.child, mode="singleton")
        self.assertEqual(result["outcome"], "VERIFIED", result)
        self.assertTrue(result["complete"])
        self.assertEqual(result["native_terminal"], "VERIFICATION:- SUCCESSFUL")
        self.assertEqual([p["class"] for p in result["native_checks"]], ["assertion", "cover"])
        self.assertEqual(result["covers"][0]["label"], "cover-label")
        self.assertEqual(result["covers"][0]["satisfied_count"], 1)
        self.assertEqual(result["timings"]["verification_seconds"], 1.5)
        self.assertEqual(result["timings"]["symex_seconds"], .4)
        self.assertEqual(result["solver_version"], "CaDiCaL 3.0.0")
        self.assertLessEqual(result["projection_bytes"], results.MAX_PROJECTION_BYTES)

    def test_failure_uses_native_terminal_and_stock_failure(self):
        row_a = row("NET-U8-N08", SELECTOR_A)
        self.write(regular(SELECTOR_A, "FAILURE") + b"", export_document(
            [harness(SELECTOR_A, verdict="FAILURE")]), b"error: synthetic\n")
        result = results.project(self.directory, [row_a], self.child | {"exit_code": 1}, mode="singleton")
        self.assertEqual(result["outcome"], "FAILED")
        self.assertIn("synthetic", result["diagnostic_excerpt"][0])

    def test_partial_timeout_is_censored_and_retains_stock_terminal(self):
        row_a = row("NET-U8-N08", SELECTOR_A)
        partial = export_document([harness(SELECTOR_A)], state="PARTIAL")
        partial["harnesses"][0]["outcome"] = {"kind": "TIMEOUT"}
        self.write(b"Checking harness " + SELECTOR_A.encode() + b"...\n", partial)
        result = results.project(self.directory, [row_a], self.child | {
            "stop_reason": "TIMEOUT", "exit_code": -9, "signal": 9}, mode="singleton")
        self.assertEqual(result["outcome"], "TIMEOUT")
        self.assertTrue(result["censored"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["stock"]["run_state"], "PARTIAL")

    def test_regular_timeout_retains_native_and_sampled_phase_witnesses(self):
        parsed = row("NET-U8-N08", SELECTOR_A)
        self.write(f"Checking harness {SELECTOR_A}...\nStarting Bounded Model Checking\n".encode(),
                   export_document([harness(SELECTOR_A)], state="PARTIAL"))
        child = self.child | {"stop_reason": "TIMEOUT", "exit_code": -9, "signal": 9,
                              "last_observed_phase": "cbmc", "last_phase_monotonic": 120.5}
        result = results.project(self.directory, [parsed], child, mode="singleton")
        self.assertEqual(result["outcome"], "TIMEOUT")
        self.assertEqual(result["last_phase_source"], "sampled_process_image")
        self.assertEqual(result["last_phase"], "cbmc")
        self.assertEqual(result["last_phase_monotonic"], 120.5)
        self.assertEqual(result["phase_observations"]["native_stdout"], {"phase": "symex", "timestamp": None})

    def test_cutoff_without_unambiguous_cbmc_command_keeps_unwind_unknown(self):
        target = row("NET-U8-N08", SELECTOR_A)
        selected = f"Checking harness {SELECTOR_A}...\n".encode()
        other = f"Checking harness {SELECTOR_B}...\n".encode()
        command = b"[Kani] Running: `cbmc --unwind 19 model.out --json-ui`\n"
        child = self.child | {"stop_reason": "RSS_LIMIT", "exit_code": -15}
        for stdout in (selected, command + selected, other + command, selected + command.rstrip(b"\n"),
                       selected + command + command, selected + command + other,
                       selected + command.replace(b"--unwind 19", b"--unwind 19 --unwind 20"),
                       selected + command.replace(b"--unwind 19", b'"model --unwind 19.out"')):
            with self.subTest(stdout=stdout):
                self.write(stdout, None)
                result = results.project(self.directory, [target], child, mode="singleton")
                self.assertEqual(result["resolved"], [])

    def test_cutoff_prefers_stock_unwind_and_binds_missing_unwind_in_sequential_batch(self):
        rows = [row("NET-U8-N08", SELECTOR_A), row("NET-U8-N09", SELECTOR_B)]
        stdout = (f"Checking harness {SELECTOR_A}...\n[Kani] Running: `cbmc --unwind 19 model-a.out`\n"
                  f"Checking harness {SELECTOR_B}...\n[Kani] Running: `cbmc --unwind 23 model-b.out`\n").encode()
        child = self.child | {"stop_reason": "TIMEOUT", "exit_code": -15}
        self.write(stdout, export_document([harness(SELECTOR_A)], state="PARTIAL",
                                           selectors=[SELECTOR_A, SELECTOR_B]))
        result = results.project(self.directory, rows, child, mode="batch-jobs1")
        self.assertEqual([(item["selector"], item["resolved_unwind"]) for item in result["resolved"]],
                         [(SELECTOR_A, 8), (SELECTOR_B, 23)])
        self.assertEqual(result["resolved"][1]["resolved_unwind_source"]["line"], 4)
        self.assertEqual(result["outcome"], "TIMEOUT")
        self.assertFalse(result["complete"])
        parallel = results.project(self.directory, rows, child, mode="batch-auto")
        self.assertEqual([item["selector"] for item in parallel["resolved"]], [SELECTOR_A])

    def test_terse_jobs1_batch_timeout_keeps_cbmc_timestamp(self):
        rows = [row("NET-U8-N08", SELECTOR_A), row("NET-U8-N09", SELECTOR_B)]
        self.write(f"Checking harness {SELECTOR_A}...\n".encode(),
                   export_document([harness(SELECTOR_A)], state="PARTIAL", selectors=[SELECTOR_A, SELECTOR_B]))
        child = self.child | {"stop_reason": "TIMEOUT", "exit_code": -9, "signal": 9,
                              "last_observed_phase": "cbmc", "last_phase_monotonic": 120.5}
        result = results.project(self.directory, rows, child, mode="batch-jobs1")
        self.assertEqual(result["outcome"], "TIMEOUT")
        self.assertEqual(result["last_phase"], "cbmc")
        self.assertEqual(result["last_phase_monotonic"], 120.5)
        self.assertEqual(result["phase_observations"]["native_stdout"]["phase"], "harness-selected")

    def test_batch_validates_ordered_roster_and_emits_stock_counts_ids_only(self):
        rows = [row("NET-U8-N08", SELECTOR_A), row("NET-U8-N09", SELECTOR_B)]
        doc = export_document([harness(SELECTOR_B), harness(SELECTOR_A)],
                              selectors=[SELECTOR_A, SELECTOR_B])
        self.write(b"multi-root output omitted from native property projection\n", doc)
        result = results.project(self.directory, rows, self.child, mode="batch")
        self.assertEqual(result["outcome"], "VERIFIED")
        self.assertTrue(result["complete"])
        self.assertEqual(result["native_checks"], [])
        self.assertEqual(result["stock"]["state"], "COMPLETE", result["stock"])
        self.assertEqual(result["stock"]["terminals"][0]["verdict"], "SUCCESS")
        self.assertIn("checks.success", result["stock"]["property_ids"]["NET-U8-N08"])
        self.assertEqual(result["timings"]["verification_seconds"], 3.0)
        self.assertEqual(result["cover_summary"]["stock_reached"], 2)

    def test_exact_selector_and_effective_unwind_mismatch_fail_closed(self):
        row_a = row("NET-U8-N08", SELECTOR_A, unwind=9)
        doc = export_document([harness(SELECTOR_A, unwind=8)])
        self.write(regular(SELECTOR_A), doc)
        result = results.project(self.directory, [row_a], self.child, mode="singleton")
        self.assertEqual(result["outcome"], "INCOMPLETE")
        self.assertIn("resolved unwind mismatch", result["stock"]["reason"])

    def test_stock_check_symbol_and_pin_are_bound(self):
        row_a = row("S13-N13", SELECTOR_A) | {"check": "sort13_optimal"}
        binding = harness(SELECTOR_A)
        binding["attributes"]["kind"] = {"ProofForContract": {"target_fn": "a::sort13_optimal"}}
        binding["contract"] = {"contracted_function_name": "native_check_symbol", "recursion_tracker": None}
        stock = export_document([binding])
        self.write(regular(SELECTOR_A), stock)
        self.assertEqual(results.project(self.directory, [row_a], self.child, mode="singleton")["outcome"], "VERIFIED")
        stock["kani_commit"] = "f" * 40
        binding["contract"] = None
        self.write(regular(SELECTOR_A), stock)
        projected = results.project(self.directory, [row_a], self.child, mode="singleton")
        self.assertEqual(projected["outcome"], "INCOMPLETE")
        self.assertIn("tool identity mismatch", projected["stock"]["reason"])
        self.assertIn("Check symbol missing", projected["stock"]["reason"])

    def test_admission_without_process_retains_distinct_status(self):
        projected = results.project(self.directory, [row("NET-U8-N08", SELECTOR_A)], self.child | {
            "status": "NOT_STARTED", "stop_reason": "ADMISSION_MEMORY_PRESSURE", "reaped": False,
        }, mode="singleton")
        self.assertEqual(projected["outcome"], "NOT_STARTED")
        self.assertFalse(projected["complete"])

    def test_stock_export_missing_or_wrong_type_has_incomplete_receipt(self):
        rows = [row("NET-U8-N08", SELECTOR_A)]
        for stock in (None, [], 33, "unparsed"):
            self.write(regular(SELECTOR_A), stock)
            projected = results.project(self.directory, rows, self.child, mode="singleton")
            self.assertEqual(projected["outcome"], "INCOMPLETE")
            self.assertEqual(projected["native_terminal"], "VERIFICATION:- SUCCESSFUL")

    def test_projection_has_hard_cap_and_marks_truncation(self):
        row_a = row("NET-U8-N08", SELECTOR_A)
        doc = export_document([harness(SELECTOR_A)])
        huge = "z" * 9000
        lines = [f"Checking harness {SELECTOR_A}...", "RESULTS:"]
        for i in range(1, 800):
            lines += [f"Check {i}: p.assertion.{i}", "\t - Status: SUCCESS",
                      f'\t - Description: "{huge}"', ""]
        lines += ["", "SUMMARY:", " ** 0 of 1 failed", "VERIFICATION:- SUCCESSFUL"]
        self.write(("\n".join(lines) + "\n").encode(), doc)
        result = results.project(self.directory, [row_a], self.child, mode="singleton")
        self.assertLessEqual(result["projection_bytes"], results.MAX_PROJECTION_BYTES)
        self.assertFalse(result["complete"])
        self.assertTrue(result.get("projection_truncated"))

    def test_cnf_markers_on_terminal_and_cutoff_keep_stream_coordinates(self):
        target = row("S13-N13-OB12", SELECTOR_A)
        prefix = (b"Starting Bounded Model Checking\nGenerated 93 VCC(s), 24 remaining after simplification\n"
                  b"converting SSA\n[2026-11-24T10:05:06Z] 120 variables, 300 clauses\n"
                  b"Covering goals\n11 variables, 34 clauses\n")
        for stop in ("EXITED", "RSS_LIMIT", "TIMEOUT", "LIVE_MEMORY_PRESSURE"):
            with self.subTest(stop=stop):
                ended = stop == "EXITED"
                suffix = regular(SELECTOR_A) if ended else b"100 variables, 21 claus"
                stock = export_document([harness(SELECTOR_A)], state="COMPLETE" if ended else "PARTIAL")
                self.write(prefix + suffix, stock, b"Solving with CaDiCaL 3.0.0\n")
                child = self.child | {"stop_reason": stop, "stdout_complete": ended, "stdout_truncated": not ended}
                projected = results.project(self.directory, [target], child, mode="singleton")
                self.assertEqual(projected["outcome"], "VERIFIED" if ended else stop)
                metrics = projected["native_metrics"]
                stdout, stderr = (metrics["streams"][name] for name in ("stdout", "stderr"))
                first = stdout["first_cnf"]
                self.assertIsNone(metrics["cross_stream_order"])
                self.assertEqual((first["variables"], first["clauses"], first["phase"]), (120, 300, "SAT"))
                self.assertEqual((first["line"], first["byte_start"], first["native_timestamp"]),
                                 (4, prefix.index(b"[2026"), "2026-11-24T10:05:06Z"))
                self.assertEqual(first, metrics["initial_solve_cnf"])
                self.assertEqual(len(stdout["subsequent_cnf"]), 1)
                self.assertEqual(stdout["subsequent_cnf"][0]["solve_context"], "COVER_OR_REACHABILITY")
                self.assertEqual(stdout["first_marker_by_kind"]["vcc"]["generated"], 93)
                self.assertEqual(stdout["last_terminal"] is not None, ended)
                self.assertEqual(stdout["incomplete_tail"] is None, ended)
                self.assertEqual(stdout["capture_truncated"], not ended)
                self.assertIsNone(stderr["first_cnf"])
                self.assertEqual(stderr["cnf_status"], "ABSENT_IN_COMPLETE_CAPTURE")

    def test_cnf_with_only_cover_or_incomplete_line_cannot_supply_initial_solve(self):
        target = row("MERGE-N32-MASK-OB12", SELECTOR_A)
        for stdout in (b"Starting Bounded Model Checking\nCovering goals\n14 variables, 22 clauses\n",
                       b"Starting Bounded Model Checking\nconverting SSA\n14 variables, 22 clauses"):
            self.write(stdout, None, b"terminal text\n")
            projected = results.project(self.directory, [target], self.child, mode="singleton")
            self.assertIsNone(projected["native_metrics"]["initial_solve_cnf"])
        stream = projected["native_metrics"]["streams"]["stdout"]
        self.assertIsNone(stream["first_cnf"])
        self.assertEqual(stream["cnf_status"], "UNOBSERVED_IN_PREFIX")
        self.assertTrue(stream["incomplete_tail"])

    def test_object_bits_11_validation_and_diagnostic_exit(self):
        target = row("S13-N13-OB11", SELECTOR_A) | {"object_bits": 11}
        stock = export_document([harness(SELECTOR_A)])
        self.write(regular(SELECTOR_A), stock)
        self.assertIn("CBMC argument configuration mismatch",
                      results.project(self.directory, [target], self.child, mode="singleton")["stock"]["reason"])
        stock["configuration"]["cbmc_args"] = ["--object-bits", "11"]
        self.write(regular(SELECTOR_A), stock)
        self.assertEqual(results.project(self.directory, [target], self.child, mode="singleton")["outcome"], "VERIFIED")
        self.write(b"", None, b"error: too many addressed objects\n")
        child = self.child | {"exit_code": 1}
        diagnostic = results.project(self.directory, [target], child, mode="singleton")
        self.assertEqual((diagnostic["outcome"], diagnostic["reason"]),
                         ("OBJECT_BITS_EXHAUSTED", "CBMC_TOO_MANY_ADDRESSED_OBJECTS"))
        cutoff = results.project(self.directory, [target], child | {"stop_reason": "RSS_LIMIT"}, mode="singleton")
        self.assertEqual(cutoff["outcome"], "RSS_LIMIT")


if __name__ == "__main__":
    unittest.main()
