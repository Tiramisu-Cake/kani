# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Offline tests for fallback setup, slot boundaries, and bounded publication."""

import copy
import hashlib
from itertools import chain, repeat
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import fallback_inspection
import fallback_projection
import fallback_report as report
import fallback_request as spec
import fallback_run as run
import results
from test_fallback_native import CONTRACT, ROOT, command, goto_text
from test_fallback_binding import FALLBACK_CHECK, PATHS, TAIL, properties
from test_fallback_request import SLOT_PROFILES
import test_results as fixtures

SLOT_SECONDS = 205
STEP = SLOT_SECONDS + 10
# `contract.contracted_function_name` of the rel7 Check in run 47534722252: a closure of
# `core::slice::sort::shared::smallsort::insert_tail::<u64, fn(&u64, &u64) -> bool>`.
CHECKED_SYMBOL = ("_RNCNCINvNtNtNtNtCsiJswguF8PHc_4core5slice4sort6shared9smallsort11insert_tail"
                  "yFG0_RL1_yRL0_yEbEs0_0s_0Be_")


def real_monotonic():
    """The clock of spawned workers, which a shifted self-test clock does not reach."""
    return time.clock_gettime(time.CLOCK_MONOTONIC)


class FallbackTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.state = Path(scratch.name)
        self.std = self.state / "std"
        self.tool = self.state / "tool"
        self.request = spec.load()
        self.slots = run.expected_slots(self.request)
        self.boundaries = {"epoch": 1000, "setup_deadline": 4000, "slots_deadline": 5935,
                           "verify_deadline": 6055, "finalize_deadline": 6775,
                           "reserved_until": 7315, "job_deadline": 8200}
        (self.state / "epoch").write_text("1000")
        # The GOTO inspector is disabled for every row; its reviewed path is exercised on a copy whose first row,
        # the r = 7 leaf, requests it.
        self.inspect_request = copy.deepcopy(self.request)
        self.inspect_request["roster"][0] = copy.deepcopy(TAIL) | {"inspect_write_set": True}
        self.inspect_slots = run.expected_slots(self.inspect_request)
        # Slot launches select the overlay of their row; no real std checkout exists here.
        git = patch.object(spec, "git", return_value="")
        self.git = git.start()
        self.addCleanup(git.stop)

    def list_entries(self, profile="lean"):
        return [
            {"kind": kind, "selector": spec.PREFIX + name, "file": "verify/fallback_n8.rs"}
            for kind, names in (("contract-harnesses", spec.PROFILES[profile]["contract"]),
                                ("standard-harnesses", spec.PROFILES[profile]["ordinary"]))
            for name in sorted(names)
        ]

    def child(self, reason="EXITED", **overrides):
        return {"status": "COMPLETED", "stop_reason": reason, "reaped": True, "remaining_processes": [],
                "sampler_valid": True, "effective_cap_kib": 5 * 1024**2, "peak_rss_kib": 10240,
                "wall_seconds": 1.0, "exit_code": 0, "signal": None, "max_verifier_children": 0,
                "stdout_complete": True, "stderr_complete": True} | overrides

    def test_budget_order_caps_and_exact_argv(self):
        with patch.object(run.time, "monotonic", return_value=1050):
            clocks = run.clocks(self.state, self.request)
        self.assertEqual(clocks, self.boundaries)
        self.assertEqual([(key, mode, seconds) for key, mode, _, seconds in self.slots], [
            (key, "singleton", SLOT_SECONDS) for key, _ in SLOT_PROFILES
        ])
        self.assertEqual(spec.LIMITS["singleton_kib"], 4194304)
        self.assertEqual(spec.LIMITS["setup_kib"], 10485760)
        self.assertEqual(spec.LIMITS["reserve_kib"], 2097152)
        with patch.dict(os.environ, {"RUSTFLAGS": "--cfg=wrong", "CARGO_ENCODED_RUSTFLAGS": "--cfg=wrong",
                                     "KANI_JOBS": "complete"}):
            for slot, (expected_key, object_bits) in zip(self.slots, SLOT_PROFILES, strict=True):
                with patch.object(run.time, "monotonic", return_value=2000), \
                        patch.object(run.supervisor, "run", return_value=self.child("RSS_LIMIT")) as invoke, \
                        patch.object(run, "project_before_deadline", side_effect=TimeoutError), \
                        patch.object(run, "remove_scratch"):
                    record = run.measure_slot(self.state, self.std, self.tool, self.request, slot, 2000)
                key, _, (row,), _ = slot
                self.assertEqual(key, expected_key)
                self.assertEqual(record["object_bits"], object_bits)
                directory = self.state / "work" / key
                self.assertEqual(invoke.call_args.args[0], [
                    str(self.tool / "scripts/kani"), "verify-std",
                    "-Z", "unstable-options", "-Z", "function-contracts", "-Z", "mem-predicates",
                    "-Z", "float-lib", "-Z", "c-ffi", "-Z", "loop-contracts", "-Z", "quantifiers",
                    "-Z", "stubbing", "--no-assert-contracts", "--harness", row["selector"], "--exact",
                    "--jobs=1", "--output-format=regular", "-Z", "export-json", "--export-json",
                    str(directory / "export.json"), "--verbose", "--target-dir", str(directory / "kani-target"),
                    str(self.std / "library"), "--cbmc-args", "--object-bits", str(object_bits),
                ])
                actual = invoke.call_args.kwargs
                self.assertEqual(actual["cwd"], directory)
                self.assertEqual(actual["directory"], directory)
                self.assertEqual(actual["env"]["CARGO_TARGET_DIR"], str(directory / "cargo-target"))
                self.assertEqual(actual["env"]["TMPDIR"], str(directory / "tmp"))
                self.assertEqual(actual["env"]["RUSTFLAGS"], " ".join(f"--cfg={name}" for name in row["cfg"]))
                self.assertEqual(actual["env"]["RUSTFLAGS"],
                                 "--cfg=kani_smallsort_fallback_n8 --cfg=kani_smallsort_insert_tail_lenform")
                self.assertEqual(record["env"]["RUSTFLAGS"], actual["env"]["RUSTFLAGS"])
                self.assertEqual(record["overlay"], row["overlay"])
                self.assertEqual((record["contract"], record["gate"]), (row["contract"], row["gate"]))
                self.assertIn("error", record["observed_contract"])
                self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", actual["env"])
                self.assertEqual(actual["env"]["KANI_JOBS"], "1")
                self.assertEqual((actual["deadline"], actual["nominal_kib"], actual["reserve_kib"]),
                                 (2180, 4194304, 2097152))
                self.assertEqual(record["slot_deadline_monotonic"], 2205)
                self.assertEqual(record["outcome"], "RSS_LIMIT")
                self.assertEqual(record["effective_cap_kib"], 5 * 1024**2)
                self.assertIsNone(record["projection"])
                self.assertIn("projection_error", record)

    def test_discovery_checks_the_lean_inventory_and_selected(self):
        entries = self.list_entries()
        rows = self.request["roster"]
        result = run.validate_discovery(entries, rows)
        self.assertEqual((result["check_count"], result["ordinary_count"]), (10, 9))
        self.assertEqual(len(result["module_registrations"]), 19)
        self.assertEqual(result["selected"], [spec.PREFIX + key for key, _ in SLOT_PROFILES])
        unmeasured = ["n8_insert_tail_check", "n8_rel7_check", "n8_fallback_corrupt_low_bit", "n8_rel7_replace",
                      "n8_rel7_replace_corrupt_low_bit", "n8_rel7_replace_lenform", "n8_rel7_replace_lenform_corrupt_low_bit",
                      "n8_fallback_check", "n8_fallback_original_lenform", "n8_fallback_lenform_corrupt_low_bit"]
        self.assertEqual(sorted(result["unmeasured"]), sorted(spec.PREFIX + name for name in unmeasured))
        self.assertEqual((result["overlay"], result["cfg"]), (rows[0]["overlay"], rows[0]["cfg"]))
        wrong_kind = copy.deepcopy(entries)
        wrong_kind[1]["kind"] = "standard-harnesses"
        wrong_selector = copy.deepcopy(entries)
        wrong_selector[1]["selector"] += "_copy"
        wrong_file = copy.deepcopy(entries)
        wrong_file[1]["file"] = "wrong.rs"
        # The lenform inventory lacks the leaves and the composition roots; the compose one lacks the lean roots.
        lenform = [item for item in entries if item["selector"].removeprefix(spec.PREFIX)
                   not in spec.LEAF_HARNESSES | spec.COMPOSE_HARNESSES | spec.LEAN_HARNESSES]
        compose = [item for item in entries if item["selector"].removeprefix(spec.PREFIX) not in spec.LEAN_HARNESSES]
        for invalid in (entries[1:], entries + [entries[-1]], wrong_kind, wrong_selector, wrong_file, lenform,
                        compose):
            with self.assertRaises(ValueError):
                run.validate_discovery(invalid, rows)
        with self.assertRaisesRegex(ValueError, "another overlay or cfg"):
            run.validate_discovery(entries, [dict(rows[0], cfg=spec.CFG)])

    def test_single_prepare_build_preflight_and_cfg_on_discovery(self):
        run.cal2.dump(self.state / "source.json", {"bundle": {"refs_unchanged": True}})
        entries = self.list_entries()
        child = self.child()

        def compile_mock(*args, **kwargs):
            args[-1]["child"] = child

        def list_mock(*args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            return self.list_entries()

        with patch.object(run.time, "monotonic", return_value=1100), \
                patch.object(spec, "identity", return_value={}), patch.object(spec, "git") as git, \
                patch.object(run.cal2, "setup_child", return_value=child) as build, \
                patch.object(run.tool_attestation, "attest", return_value={
                    "dependency_versions": {"cbmc": "6.11.0"},
                }) as attest, patch.object(run.cal2, "compile_overlay", side_effect=compile_mock) as compile_, \
                patch.object(run.cal2, "list_one", side_effect=list_mock) as discover, \
                patch.object(run, "remove_scratch") as cleanup:
            run.prepare(self.state, self.std, self.tool, self.request, self.boundaries)
        scratch = self.state / "setup"
        self.assertEqual([call.args[0] for call in cleanup.call_args_list], [
            scratch / "lean-compile", scratch / "lean-list", scratch])
        build.assert_called_once()
        self.assertEqual(build.call_args.args[0], ["cargo", "build-dev", "--release"])
        self.assertEqual(build.call_args.args[1], {"singleton_kib": 10485760, "reserve_kib": 2097152})
        attest.assert_called_once()
        self.assertEqual(attest.call_args.kwargs["expected_tool"], spec.TOOL)
        self.assertEqual([call.args for call in git.call_args_list], [
            (self.std, "checkout", "--detach", spec.LEAN_OVERLAY[0])])
        self.assertEqual([call.kwargs for call in git.call_args_list], [{"deadline": 4000}])
        self.assertEqual([call.kwargs for call in compile_.call_args_list], [
            {"cfg": spec.LENFORM_CFG, "compile_seconds": 180}])
        self.assertEqual([call.args[2].name for call in compile_.call_args_list], ["lean-compile"])
        self.assertEqual([call.args[3] for call in discover.call_args_list], [spec.LENFORM_CFG])
        self.assertEqual([call.kwargs["expected_rows"] for call in discover.call_args_list], [self.request["roster"]])
        setup = spec.read(self.state / "setup.json")
        self.assertEqual(setup["status"], "READY")
        self.assertEqual({name: item["status"] for name, item in setup["discovery"].items()}, {"overlay": "COMPLETE"})
        self.assertIn("overlay_compile", setup)
        discovery = spec.read(self.state / "discovery.json")
        self.assertEqual(discovery["status"], "COMPLETE")
        self.assertEqual([(item["check_count"], item["ordinary_count"]) for item in discovery["profiles"].values()],
                         [(10, 9)])

    def prepare_with(self, list_mock, compile_mock=None, *, state=None):
        state = state or self.state
        run.cal2.dump(state / "source.json", {"bundle": {"refs_unchanged": True}})
        child = self.child()

        def default_compile(*args, **kwargs):
            args[-1]["child"] = child

        with patch.object(run.time, "monotonic", return_value=1100), \
                patch.object(spec, "identity", return_value={}), patch.object(spec, "git"), \
                patch.object(run.cal2, "setup_child", return_value=child), \
                patch.object(run.tool_attestation, "attest", return_value={"dependency_versions": {"cbmc": "6.11.0"}}), \
                patch.object(run.cal2, "compile_overlay", side_effect=compile_mock or default_compile), \
                patch.object(run.cal2, "list_one", side_effect=list_mock), patch.object(run, "remove_scratch"):
            run.prepare(state, self.std, self.tool, self.request, self.boundaries)

    def test_setup_failure_or_unverified_cleanup_is_fatal_and_named(self):
        child = self.child()

        def lenform_inventory(*args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            # The discovery of the compose overlay misses the lean roots.
            return [item for item in self.list_entries() if item["selector"].removeprefix(spec.PREFIX)
                    not in spec.LEAN_HARNESSES]

        with self.assertRaisesRegex(ValueError, "cfg-on lean registrations"):
            self.prepare_with(lenform_inventory)
        failure = spec.read(self.state / "error.json")
        self.assertEqual((failure["phase"], failure["receipt"]), ("OVERLAY_DISCOVERY", "setup.json#/discovery/overlay"))
        setup = spec.read(self.state / "setup.json")
        self.assertEqual((setup["status"], setup["discovery"]["overlay"]["status"]), ("SETUP_ERROR", "FAILED"))

        def compile_unreaped(*args, **kwargs):
            args[-1]["child"] = child | {"reaped": False, "remaining_processes": [7]}

        def list_ok(*args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            return self.list_entries()

        with tempfile.TemporaryDirectory(dir=self.state) as temp:
            (Path(temp) / "epoch").write_text("1000")
            with self.assertRaisesRegex(ValueError, "setup cleanup could not be verified"):
                self.prepare_with(list_ok, compile_unreaped, state=Path(temp))
            failure = spec.read(Path(temp) / "error.json")
            self.assertEqual(failure["phase"], "OVERLAY_COMPILE_PREFLIGHT")

    def test_attestation_rejects_the_previous_kani_pin_and_cbmc_drift(self):
        previous = ("9834c96ce90ff57d8495416530b080dc3d52ce25", "938e9932cb2127239afb4f093f6302652c053398")
        self.assertNotEqual(previous, spec.TOOL)
        self.assertEqual((run.tool_attestation.TOOL_SHA, run.tool_attestation.TOOL_TREE), previous)
        for actual, expected in ((previous, spec.TOOL), (spec.TOOL, previous)):
            with self.subTest(actual=actual[0]), \
                    patch.object(run.tool_attestation, "_git", side_effect=list(actual)):
                with self.assertRaisesRegex(run.tool_attestation.AttestationError, "tool identity mismatch"):
                    run.tool_attestation.attest(self.state, time.monotonic() + 30, expected_tool=expected)
        run.cal2.dump(self.state / "source.json", {"bundle": {"refs_unchanged": True}})
        child = self.child()
        with patch.object(run.time, "monotonic", return_value=1100), \
                patch.object(spec, "identity", return_value={}), patch.object(spec, "git"), \
                patch.object(run.cal2, "setup_child", return_value=child), \
                patch.object(run.tool_attestation, "attest", return_value={
                    "dependency_versions": {"cbmc": "6.12.0"}}), \
                patch.object(run.cal2, "compile_overlay") as compile_:
            with self.assertRaisesRegex(ValueError, "stock CBMC version drift"):
                run.prepare(self.state, self.std, self.tool, self.request, self.boundaries)
        compile_.assert_not_called()
        failure = spec.read(self.state / "error.json")
        self.assertEqual((failure["stage"], failure["phase"]), ("prepare", "TOOL_ATTESTATION"))

    def test_latest_start_and_remaining_named_slots(self):
        run.cal2.dump(self.state / "setup.json", {"status": "READY"})
        for child, launches, tail in (
            (self.child("TIMEOUT"), 7, None),
            (self.child("RSS_LIMIT"), 7, None),
            (self.child("REAP_UNVERIFIED", reaped=False, remaining_processes=None, primary_stop_reason="TIMEOUT"),
             1, "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"),
            (self.child("SAMPLER_ERROR", sampler_valid=False), 1, "RESOURCE_SUPERVISION_FAILED"),
        ):
            with self.subTest(child=child["stop_reason"]), tempfile.TemporaryDirectory(dir=self.state) as path:
                state = Path(path)
                run.cal2.dump(state / "setup.json", {"status": "READY"})
                with patch.object(run.time, "monotonic", return_value=3000), patch.object(spec, "identity") as identity, \
                        patch.object(run.supervisor, "run", return_value=child) as invoke, \
                        patch.object(run, "project_before_deadline", side_effect=TimeoutError), \
                        patch.object(run, "close_measurements") as post, patch.object(run, "remove_scratch"):
                    if tail is None:
                        run.measure(state, self.std, self.tool, self.request, self.boundaries)
                        post.assert_called_once()
                    else:
                        with self.assertRaisesRegex(run.cal2.RunError, tail):
                            run.measure(state, self.std, self.tool, self.request, self.boundaries)
                        post.assert_not_called()
                self.assertEqual(invoke.call_count, launches)
                self.assertEqual([call.kwargs["deadline"] for call in identity.call_args_list[::2]],
                                 [4000 + n * STEP for n in range(launches)])
                # Each launch checks out and attests the overlay of its own row.
                self.assertEqual([call.args[1] for call in identity.call_args_list[::2]],
                                 [slot[2][0]["overlay"] for slot in self.slots][:launches])
                for slot in self.slots[launches:]:
                    record = spec.read(state / "artifact" / "slots" / slot[0] / "receipt.json")
                    if tail is None:
                        # Censored leaves close the gate: the compositions are receipted, never launched.
                        self.assertEqual(record["outcome"], "NOT_STARTED")
                        self.assertTrue(record["reason"].startswith("LEAF_GATE_CLOSED: 0/7 leaves; "
                                                                    "N8-LEAF-R7-CHECK-LENFORM: outcome "))
                    else:
                        self.assertEqual((record["outcome"], record["reason"]), ("NOT_STARTED", tail))
                self.assertEqual((state / "gate.json").is_file(), tail is None)
        with patch.object(run.time, "monotonic", return_value=3700.001), patch.object(run.supervisor, "run") as invoke:
            record = run.measure_slot(self.state, self.std, self.tool, self.request, self.slots[0], 3700)
            invoke.assert_not_called()
        self.assertEqual(record["outcome"], "NOT_STARTED")
        self.assertEqual(record["latest_start_monotonic"], 3700)

    def test_wrong_pin_stops_all_before_launch(self):
        run.cal2.dump(self.state / "setup.json", {"status": "READY"})
        with patch.object(run.time, "monotonic", return_value=3000), \
                patch.object(spec, "identity", side_effect=ValueError("checkout mismatch")), \
                patch.object(run.supervisor, "run") as invoke:
            with self.assertRaisesRegex(run.cal2.RunError, "PIN_CHECK_FAILED"):
                run.measure(self.state, self.std, self.tool, self.request, self.boundaries)
            invoke.assert_not_called()
        for key, _, _, _ in self.slots:
            row = spec.read(self.state / "artifact" / "slots" / key / "receipt.json")
            self.assertEqual(row["outcome"], "NOT_STARTED")
            self.assertIn("checkout mismatch", row["reason"])

    def test_expected_failed_control_preserves_terminal_and_continues(self):
        self.check_failed_control(self.state)

    def test_failed_control_rejects_analysis_errors_and_inconsistent_summary(self):
        diagnostic = "error: the solver backend does not support quantifiers with non-constant bounds"
        for options in (
            {"failure_kind": "ERROR", "diagnostic": diagnostic, "issue": "failure_kind=ERROR"},
            {"failure_kind": "ERROR", "issue": "failure_kind=ERROR"},
            {"diagnostic": diagnostic, "issue": "regular output reports an analysis error"},
            {"failure_kind": None, "issue": "failure_kind is missing"},
            {"failure_kind": "UNKNOWN_KIND", "issue": "failure_kind: unsupported value"},
            {"bad_summary": True, "issue": "stock singleton summary disagrees"},
        ):
            with self.subTest(options=options), tempfile.TemporaryDirectory(dir=self.state) as directory:
                self.check_failed_control(Path(directory), **options)

    def check_failed_control(self, state, *, failure_kind="OTHER", diagnostic=None,
                             bad_summary=False, issue=None, index=8):
        _, _, (row,), _ = self.slots[index]
        failure_line = next(item["lines"][0] for item in row["anchors"] if item["name"] == "multiplicity_failure")
        prefix = "../../std/"
        props = properties(row)
        props.append({"id": f"{row['id']}.overflow.1", "class": "overflow", "status": "SUCCESS",
                      "description": "arithmetic overflow", "location": f"{PATHS['fallback_n8.rs']}:470:13"})
        checks = [(item["id"], item["status"], item["description"], prefix + item["location"]) for item in props]
        failed_id = next(pid for pid, status, _, _ in checks if status == "FAILURE")
        cover_ids = ["test.cover.1"]
        observations = checks + [(cover_ids[0], "SATISFIED", row["covers"][0], prefix + PATHS["fallback_n8.rs"] + ":458:5")]
        regular = [f"Checking harness {row['selector']}...", "RESULTS:"]
        for ordinal, (pid, status, label, location) in enumerate(observations, 1):
            regular.extend([f"Check {ordinal}: {pid}", f"\t - Status: {status}",
                            f'\t - Description: "{label}"', f"\t - Location: {location}", ""])
        regular.extend(["SUMMARY:", f" ** 1 of {len(checks)} failed", " ** 1 of 1 cover properties satisfied"])
        if diagnostic:
            regular.append(diagnostic)
        regular.extend(["VERIFICATION:- FAILED", "Verification Time: 1.5s", ""])
        harness = fixtures.harness(row["selector"], row["unwind"], "FAILURE")
        harness["attributes"]["verified_stubs"] = ["core::slice::sort::shared::smallsort::insert_tail"]
        if failure_kind is None:
            harness.pop("failure_kind")
        else:
            harness["failure_kind"] = failure_kind
        harness["checks"].update(total=len(checks), success=len(checks) - 1, failure=[failed_id])
        harness["covers"].update(total=1, satisfied=cover_ids)
        harness["n_properties"] = len(observations)
        harness["failed_properties"][0].update(id=failed_id, description=row["assertion_label"],
                                                file=os.path.normpath(state / "work" / row["id"] / prefix
                                                                      / PATHS["fallback_n8.rs"]),
                                                line=str(failure_line))
        stock = fixtures.export_document([harness])
        stock["kani_commit"] = spec.TOOL[0]
        stock["summary"].update(checks_total=len(checks), checks_success=len(checks) - 1, covers_total=1,
                                covers_satisfied=1)
        if bad_summary:
            stock["summary"].update(successful=1, failed=0)

        def supervise(*args, directory, **kwargs):
            if directory.name != row["id"]:
                return self.child("TIMEOUT")
            (directory / "stdout.log").write_text("\n".join(regular))
            (directory / "stderr.log").write_text("")
            (directory / "export.json").write_text(json.dumps(stock))
            return self.child(exit_code=1)

        # The job epoch is taken from the live clock, so fresh runners with a small uptime pass too.
        (state / "epoch").write_text(str(time.monotonic()))
        run.cal2.dump(state / "setup.json", {"status": "READY"})
        boundaries = run.clocks(state, self.request)
        # The leaves of this synthetic run are censored; the gate is opened here to reach the control.
        with patch.object(spec, "identity"), patch.object(run.supervisor, "run", side_effect=supervise) as invoke, \
                patch.object(run, "close_measurements") as close, \
                patch.object(run, "leaf_gate", return_value={"state": "OPEN", "passed": 7, "required": 7,
                                                              "reasons": [], "contract_sha256": "x"}):
            run.measure(state, self.std, self.tool, self.request, boundaries | {
                "slots_deadline": time.monotonic() + len(self.slots) * STEP + 30,
            })
        self.assertEqual([call.kwargs["directory"].name for call in invoke.call_args_list],
                         [name for name, _ in SLOT_PROFILES])
        close.assert_called_once()
        report.finish(state, self.request)
        artifact = state / "artifact"
        summary = spec.read(artifact / "SUMMARY.json")
        control = summary["controls"][0]
        self.assertEqual([item["id"] for item in summary["controls"]], [SLOT_PROFILES[8][0]])
        self.assertEqual(summary["leaf_gate"]["state"], "OPEN")
        slot = summary["slots"][index]
        # The driver peaks are published for every started slot, also when the sampler saw no CBMC process.
        self.assertTrue(all({"driver_peak_while_cbmc_kib", "driver_peak_after_cbmc_kib", "driver_after_cbmc_samples"}
                            <= set(row) for row in summary["slots"]))
        self.assertEqual(spec.read(artifact / slot["receipt"])["memory_telemetry"]["driver_peaks"]["image"], "kani")
        outcome = "INCOMPLETE" if failure_kind == "UNKNOWN_KIND" else "FAILED"
        actual = None if outcome == "INCOMPLETE" else "FAILED"
        self.assertEqual((control["outcome"], control["actual_verdict"], control["expected_verdict"]),
                         (outcome, actual, "FAILED"))
        self.assertEqual(control["expectation_matches"], issue is None)
        if issue:
            self.assertIn(issue, slot["reason"])
        receipt = spec.read(artifact / slot["receipt"])
        self.assertEqual(receipt["stock_terminal"]["failure_kind"], failure_kind)
        self.assertEqual(receipt.get("regular_analysis_diagnostic"), diagnostic)
        projected = spec.read(artifact / slot["projection"])
        self.assertEqual(projected["stock"]["property_ids"]["checks.failure"], [failed_id])
        self.assertEqual(projected["native_checks"][0]["location"], observations[0][3])
        self.assertEqual([item["outcome"] for i, item in enumerate(summary["slots"]) if i != index], ["TIMEOUT"] * 8)
        if issue is None:
            anchors = receipt["binding"]["native_property_anchors"]
            self.assertEqual(anchors["state"], "COMPLETE")
            self.assertEqual(anchors["anchors"]["multiplicity_failure"]["matches"][0]["id"], failed_id)
            self.assertEqual(receipt["binding"]["call_site"]["static"]["line"], 791)
            # The synthetic log carries no verbose commands, so the absence of a havoc unwind is not counted.
            self.assertEqual(receipt["properties"]["unwind_observations"]["havoc_fill"], 0)
            self.assertEqual(slot["havoc_unwind"], "UNKNOWN")

    def test_receipt_deadline_keeps_rss_outcome_and_marks_late_atomic_commit(self):
        self.check_receipt_deadline()

    def test_after_child_staging_timeout_preserves_rss_cutoff_and_reap(self):
        self.check_receipt_deadline(timeout_phase="AFTER_CHILD")

    def test_final_staging_timeout_preserves_verified_projection_and_covers(self):
        self.check_receipt_deadline(timeout_phase="FINAL")

    def check_receipt_deadline(self, *, timeout_phase=None):
        run.cal2.dump(self.state / "setup.json", {"status": "READY"})
        clock = 1000.0
        commits = 0
        receipt_stages = 0
        replace = Path.replace
        key, _, (row,), _ = self.slots[0]
        receipt_path = self.state / "artifact" / "slots" / key / "receipt.json"
        final_projection = timeout_phase == "FINAL"
        outcome = "VERIFIED" if final_projection else "RSS_LIMIT"
        stop_reason = "EXITED" if final_projection else "RSS_LIMIT"
        child = self.child(stop_reason, peak_rss_kib=4194304 if final_projection else 6291500,
                           effective_cap_kib=6291456,
                           rss_scope="DEDICATED_PROCESS_GROUP_PLUS_OBSERVED_DESCENDANTS; POLLED_NONATOMIC_SUM",
                           last_observed_phase="cbmc", last_phase_monotonic=1199.9)
        last_stage = 2 if timeout_phase == "AFTER_CHILD" else 3
        if final_projection:
            self.write_projection_input(row)

        def supervise(*args, **kwargs):
            nonlocal clock
            if timeout_phase == "AFTER_CHILD":
                clock = 1204.8
            return child

        def stage(argv, *, input, timeout, check):
            nonlocal clock, receipt_stages
            pending = Path(argv[-1])
            if pending == receipt_path.with_suffix(".tmp"):
                receipt_stages += 1
                if receipt_stages == last_stage:
                    self.assertAlmostEqual(timeout, 0.8 if final_projection else 0.2)
                    if timeout_phase:
                        self.assertEqual(spec.read(receipt_path)["outcome"], "INCOMPLETE")
                        pending.write_bytes(b"partial payload")
                        clock = 1205.1
                        raise subprocess.TimeoutExpired(argv, timeout)
            pending.write_bytes(input)

        def atomic_commit(path, target):
            nonlocal clock, commits
            result = replace(path, target)
            if target == receipt_path:
                commits += 1
                if commits == last_stage:
                    clock = 1205.2 if timeout_phase else 1205.1
            return result

        def projection(*args):
            nonlocal clock
            if final_projection:
                clock = 1204.2
                return self.projection(row, child)
            clock = 1204.8
            raise TimeoutError("synthetic projection cutoff")

        with patch.object(run.time, "monotonic", side_effect=lambda: clock), patch.object(spec, "identity"), \
                patch.object(run.supervisor, "run", side_effect=supervise) as invoke, \
                patch.object(run, "project_before_deadline", side_effect=projection) as project, \
                patch.object(run.subprocess, "run", side_effect=stage), patch.object(Path, "replace", atomic_commit), \
                patch.object(run, "remove_scratch") as cleanup, patch.object(run, "close_measurements") as post:
            with self.assertRaisesRegex(run.cal2.RunError, "SLOT_RECEIPT_DEADLINE_EXHAUSTED"):
                run.measure(self.state, self.std, self.tool, self.request, self.boundaries)
            invoke.assert_called_once()
            self.assertEqual(project.call_count, 0 if timeout_phase == "AFTER_CHILD" else 1)
            cleanup.assert_not_called()
            post.assert_not_called()
        report.finish(self.state, self.request)
        kept = spec.read(receipt_path)
        self.assertEqual((kept["outcome"], kept["reason"]), (outcome, stop_reason))
        self.assertEqual(kept["censored"], not final_projection)
        self.assertEqual(kept["child"], child)
        self.assertEqual(kept["effective_cap_kib"], child["effective_cap_kib"])
        self.assertEqual(kept["last_phase"], "complete" if final_projection else "cbmc")
        self.assertEqual(kept["receipt_deadline"], {
            "phase": timeout_phase or "FINAL", "deadline_monotonic": 1205.0, "slot_window_exceeded": True,
            "receipt_write_completed_monotonic": 1205.2 if timeout_phase else 1205.1,
            "observed_monotonic": 1205.1,
            "recovered_after_timed_write_timeout": bool(timeout_phase),
        })
        artifact = self.state / "artifact"
        rows = spec.read(artifact / "SUMMARY.json")["slots"]
        self.assertEqual([(item["id"], item["outcome"]) for item in rows], [
            (key, outcome), *((remaining, "NOT_STARTED") for remaining, _ in SLOT_PROFILES[1:]),
        ])
        self.assertEqual(rows[0]["receipt_deadline"], kept["receipt_deadline"])
        for item in rows[1:]:
            self.assertEqual(item["reason"], "SLOT_RECEIPT_DEADLINE_EXHAUSTED")
            self.assertEqual(spec.read(artifact / item["receipt"])["outcome"], "NOT_STARTED")
        members = spec.read(artifact / "index.json")["members"]
        self.assertEqual(members[rows[0]["receipt"]]["sha256"], spec.sha256(receipt_path))
        if final_projection:
            self.assertTrue(kept["projection_complete"])
            self.assertEqual(kept["timings"]["verification_seconds"], 1.5)
            self.assertEqual(kept["timings"]["verification_seconds_source"], "STOCK_EXPORT")
            self.assertEqual(kept["covers"]["expected_reached_labels"], row["covers"])
            projected = artifact / kept["projection"]
            self.assertEqual(spec.read(projected)["outcome"], "VERIFIED")
            self.assertEqual(members[kept["projection"]]["sha256"], spec.sha256(projected))
        self.assertEqual((receipt_stages, commits), (last_stage, last_stage))

    def write_projection_input(self, row, *, missing_cover=False, target="default", change=None):
        """Synthetic regular/export pair carrying every frozen anchor of the row."""
        selector = row["selector"]
        covers = row["covers"][:-1] if missing_cover else row["covers"]
        checks = properties(row) + [{"id": "n8_count.pointer_dereference.1", "class": "pointer_dereference",
                                     "status": "SUCCESS", "description": "dereference failure: pointer NULL",
                                     "location": f"{PATHS['fallback_n8.rs']}:150:31 in function n8_count"}]
        lines = [f"Checking harness {selector}...", "Starting Bounded Model Checking", "converting SSA",
                 "Solving with CaDiCaL 3.0.0", "123 variables, 456 clauses", "RESULTS:"]
        for i, item in enumerate(checks, 1):
            lines += [f"Check {i}: {item['id']}", f"\t - Status: {item['status']}",
                      f'\t - Description: "{item["description"]}"', f"\t - Location: {item['location']}", ""]
        ids = []
        for i, label in enumerate(covers, 1):
            ids.append(f"x.cover.{i}")
            lines += [f"Check {len(checks) + i}: x.cover.{i}", "\t - Status: SATISFIED", f'\t - Description: "{label}"',
                      f"\t - Location: {PATHS['fallback_n8.rs']}:21", ""]
        failed = [item["id"] for item in checks if item["status"] == "FAILURE"]
        lines += ["SUMMARY:", f" ** {len(failed)} of {len(checks)} failed",
                  f" ** {len(covers)} of {len(covers)} cover properties satisfied",
                  "VERIFICATION:- FAILED" if failed else "VERIFICATION:- SUCCESSFUL", "Verification Time: 1.5s"]
        obs = fixtures.harness(selector, row["unwind"], "FAILURE" if failed else "SUCCESS")
        obs["checks"].update(total=len(checks), success=len(checks) - len(failed), failure=failed)
        obs["covers"].update(total=len(ids), satisfied=ids)
        obs["n_properties"] = len(checks) + len(ids)
        if failed:
            failure = next(item for item in checks if item["status"] == "FAILURE")
            file, line = failure["location"].split(" in function ")[0].rsplit(":", 2)[:2]
            obs["failed_properties"][0].update(id=failure["id"], description=failure["description"],
                                               file=os.path.normpath(self.state / file), line=line)
            obs["failure_kind"] = "OTHER"
        if target == "default":
            target = row["check"]
        if target:
            obs["attributes"]["kind"] = {"ProofForContract": {"target_fn": target}}
            obs["contract"] = {"contracted_function_name": "insert_tail_symbol", "recursion_tracker": None}
        obs["attributes"]["stubs"] = copy.deepcopy(row["stubs"])
        obs["attributes"]["verified_stubs"] = list(row["replace"])
        if change:
            change(obs)
        stock = fixtures.export_document([obs])
        stock["kani_commit"] = spec.TOOL[0]
        stock["summary"].update(checks_total=len(checks), checks_success=len(checks) - len(failed),
                                covers_total=len(ids), covers_satisfied=len(ids))
        (self.state / "stdout.log").write_text("\n".join(lines) + "\n")
        (self.state / "stderr.log").write_text("")
        (self.state / "export.json").write_text(json.dumps(stock))

    def projection(self, row, child=None):
        return results.project(self.state, [row], child or self.child(), mode="singleton", fallback_root=self.state)

    def test_inspection_preserves_check_and_keeps_all_phases_under_supervisor(self):
        # Inspector stages run as real child processes against deadlines passed in argv.
        with patch.object(time, "monotonic", real_monotonic):
            self.check_inspection_phases()

    def check_inspection_phases(self):
        slot = self.inspect_slots[0]
        key, _, (row,), _ = slot
        self.write_projection_input(row, change=lambda entry: entry["contract"].update(contracted_function_name=CONTRACT))
        regular = b"".join([
            command(f"goto-cc --function {ROOT} model.c -o prepared.out"),
            command(f"goto-instrument --dfcc {ROOT} --enforce-contract {CONTRACT} prepared.out prepared.out"),
            command("cbmc --object-bits 12 prepared.out --verbosity 9 --json-ui"),
            (self.state / "stdout.log").read_bytes(),
        ])
        outputs = {"stdout.log": regular, "stderr.log": b"", "export.json": (self.state / "export.json").read_bytes()}
        for scenario, reason, stop in (
            ("complete", "MANUAL_REVIEW_REQUIRED", None),
            ("missing_assigns", "required_function_block_missing_or_incomplete:assigns", None),
            ("scan_deadline", "source_incomplete", None),
            ("extraction_timeout", "INSPECTOR_EXTRACT_TIMEOUT", None),
            ("extraction_cap", None, None),
            ("native_cap", "INSPECTOR_SHOW_GOTO_CAPTURE_TRUNCATED", None),
            ("changed", "PREPARED_GOTO_CHANGED_DURING_INSPECTION", None),
            ("unreaped", "INSPECTOR_REAP_UNCONFIRMED", "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"),
            ("unreaped_timeout", "INSPECTOR_REAP_UNCONFIRMED", "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"),
        ):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(dir=self.state) as temp:
                state = Path(temp)
                receipt_path = state / "artifact" / "slots" / key / "receipt.json"
                binary = "/opt/pinned/goto-instrument"
                goto = goto_text().encode()
                if scenario == "missing_assigns":
                    goto = goto.replace(f"/* contract::{CONTRACT}::assigns */".encode(),
                                        b"/* unrelated_assigns */")
                if scenario == "extraction_cap":
                    goto = goto.replace(b"  999: END_FUNCTION",
                                        b"  100: ASSIGN x = x\n" * 60000 + b"  999: END_FUNCTION", 1)
                deadlines, stream_caps = [], []
                phases = []

                def supervise(argv, *, cwd, directory, **kwargs):
                    if argv[0] not in {binary, sys.executable}:
                        for name, data in outputs.items():
                            (directory / name).write_bytes(data)
                        (directory / "prepared.out").write_bytes(b"synthetic GOTO identity")
                        return self.child(peak_rss_kib=111)
                    prior = spec.read(receipt_path)
                    self.assertEqual(prior["outcome"], "VERIFIED")
                    self.assertEqual(prior["native_write_set"]["reason"], "INSPECTION_NOT_STARTED")
                    self.assertEqual(prior["native_write_set"]["state"], "UNKNOWN")
                    self.assertTrue(prior["projection_complete"])
                    self.assertEqual((kwargs["nominal_kib"], kwargs["reserve_kib"]), (4194304, 2097152))
                    self.assertLessEqual(kwargs["deadline"] - time.monotonic(), 45)
                    self.assertLessEqual(kwargs["deadline"], prior["slot_deadline_monotonic"] - 2)
                    deadlines.append(kwargs["deadline"])
                    stream_caps.append((kwargs["stdout_cap_bytes"], kwargs["stderr_cap_bytes"]))
                    if argv[0] == binary:
                        phases.append("show_goto")
                        self.assertEqual(argv, [binary, "--show-goto-functions", str(cwd / "prepared.out")])
                        directory.mkdir()
                        (directory / "stdout.log").write_bytes(goto)
                        (directory / "stderr.log").write_bytes(b"")
                        if scenario == "changed":
                            (cwd / "prepared.out").write_bytes(b"changed GOTO identity")
                        return self.child(peak_rss_kib=222, stdout_bytes=len(goto), stderr_bytes=0,
                                          stdout_complete=scenario != "native_cap")
                    stage = argv[3]
                    phases.append(stage)
                    if stage == "extract" and scenario == "extraction_timeout":
                        return self.child("TIMEOUT", peak_rss_kib=333)
                    if stage == "extract" and scenario in {"unreaped", "unreaped_timeout"}:
                        primary = "TIMEOUT" if scenario == "unreaped_timeout" else None
                        return self.child("REAP_UNVERIFIED", primary_stop_reason=primary,
                                          reaped=False, remaining_processes=[1])
                    if stage == "extract" and scenario == "scan_deadline":
                        native = fallback_inspection.fallback_native
                        collect = native.collect_excerpt
                        lines_scanned = next(number for number, line in enumerate(goto.splitlines(), 1)
                                             if b"ASSIGN active = _1" in line)

                        def expire_scan(path, commands, deadline, **options):
                            clock = chain(repeat(deadline - 1, lines_scanned), repeat(deadline))
                            with patch.object(native, "time", SimpleNamespace(monotonic=lambda: next(clock))):
                                return collect(path, commands, deadline, **options)

                        with patch.object(native, "collect_excerpt", side_effect=expire_scan), \
                                patch.object(sys, "argv", argv[2:]):
                            fallback_inspection.main()
                        phase = spec.read(Path(argv[-1]))
                        self.assertEqual(phase["captures"]["stdout"]["bytes"],
                                         sum(len(line) for line in goto.splitlines(keepends=True)[:lines_scanned]))
                        return self.child(peak_rss_kib=333)
                    completed = subprocess.run(argv, cwd=cwd, timeout=8, capture_output=True, check=True)
                    self.assertEqual((completed.stdout, completed.stderr), (b"", b""))
                    return self.child(peak_rss_kib=333 if stage == "extract" else 123)

                tool_setup = {"binaries": {"goto_instrument": {"path": binary}}}
                with patch.object(run.supervisor, "run", side_effect=supervise) as invoke:
                    if scenario == "unreaped_timeout":
                        run.cal2.dump(state / "setup.json", {"status": "READY", "tool": tool_setup})
                        boundaries = self.boundaries | {"slots_deadline": time.monotonic() + len(self.slots) * STEP + 30}
                        with patch.object(spec, "identity"), self.assertRaisesRegex(run.cal2.RunError, stop):
                            run.measure(state, self.std, self.tool, self.inspect_request, boundaries)
                        receipt = spec.read(receipt_path)
                    else:
                        receipt = run.measure_slot(state, self.std, self.tool, self.request, slot,
                                                   time.monotonic() + 5, tool_setup=tool_setup)
                self.assertEqual(invoke.call_count, 4)
                self.assertEqual(phases, ["prepare", "show_goto", "extract"])
                self.assertEqual(len(set(deadlines)), 1)
                self.assertEqual([sum(caps) for caps in zip(*stream_caps)], [64 * 1024**2, 1024**2])
                self.assertEqual(receipt, spec.read(receipt_path))
                self.assertEqual(receipt["outcome"], "VERIFIED")
                self.assertEqual(receipt["child"]["peak_rss_kib"], 111)
                inspection = receipt["native_write_set"]
                self.assertEqual((inspection["state"], inspection["mode"]), ("UNKNOWN", "MANUAL_REVIEW"))
                self.assertEqual(receipt["binding"]["projection_state"], "COMPLETE", receipt["binding"]["gaps"])
                self.assertEqual(receipt["binding"]["state"], "UNKNOWN")
                self.assertEqual([item["role"] for item in receipt["binding"]["unbound_roles"]], ["call_edge"])
                self.assertEqual(receipt["binding"]["anchors"]["goto_instrument_dfcc"]["contract_symbol"], CONTRACT)
                if scenario == "extraction_cap":
                    self.assertIn("cap", inspection["reason"].lower())
                else:
                    self.assertEqual(inspection["reason"], reason)
                self.assertEqual(inspection["referenced_observations"], receipt["observation_sources"])
                self.assertEqual(inspection["slot_projection"], receipt["projection"])
                self.assertEqual(receipt.get("stop_campaign"), stop)
                unreaped = scenario in {"unreaped", "unreaped_timeout"}
                self.assertEqual(inspection["reap_confirmed"], not unreaped)
                self.assertEqual((state / "work" / key).exists(), unreaped)
                if not unreaped:
                    self.assertEqual(inspection["peak_rss_kib"], 333)
                if scenario == "native_cap":
                    self.assertTrue(inspection["captures"]["stdout"]["truncated"])
                    self.assertFalse(inspection["fragment"]["complete"])
                if scenario == "missing_assigns":
                    self.assertEqual(inspection["missing_function_blocks"], ["assigns"])
                    self.assertIn({"kind": "assigns", "reason": "FUNCTION_HEADER_NOT_FOUND"},
                                  inspection["function_block_gaps"])
                if scenario in {"scan_deadline", "extraction_timeout", "unreaped_timeout", "changed", "unreaped"}:
                    roles = ("root", "dispatcher", "check_closure", "wrapper", "assigns")
                    gap_reason = reason if scenario in {"changed", "unreaped"} else "FUNCTION_BLOCK_DEADLINE"
                    self.assertCountEqual(inspection["missing_function_blocks"], roles)
                    self.assertCountEqual(inspection["function_block_gaps"], [
                        {"kind": role, "reason": gap_reason} for role in roles
                    ])
                    self.assertIsNone(inspection["member"])
                report.finish(state, self.inspect_request)
                artifact = state / "artifact"
                summary_rows = spec.read(artifact / "SUMMARY.json")["slots"]
                summary_row = summary_rows[0]
                self.assertEqual(summary_row["native_write_set_state"], "UNKNOWN")
                self.assertEqual(summary_row["native_write_set_mode"], "MANUAL_REVIEW")
                self.assertEqual(summary_row["outcome"], "VERIFIED")
                if scenario == "unreaped_timeout":
                    kept = spec.read(artifact / summary_row["receipt"])["native_write_set"]
                    self.assertEqual(kept["function_block_gaps"], inspection["function_block_gaps"])
                    self.assertEqual(kept["phases"]["extract"]["primary_stop_reason"], "TIMEOUT")
                    self.assertEqual(kept["phases"]["extract"]["stop_reason"], "REAP_UNVERIFIED")
                    self.assertTrue((state / "work" / key / "inspector" / "show_goto" / "stdout.log").is_file())
                    self.assertEqual([(row["outcome"], row["reason"]) for row in summary_rows[1:]],
                                     [("NOT_STARTED", stop)] * 8)
                if scenario == "complete":
                    self.assertEqual(inspection["prepared_goto_before"], inspection["prepared_goto_after"])
                    member = artifact / inspection["member"]
                    excerpt = spec.read(member)
                    self.assertIn("insert_object_upto", "".join(line["text"] for line in excerpt["selection"]["lines"]))
                    for line in excerpt["selection"]["lines"]:
                        self.assertEqual(line["text"].encode(), goto[line["byte_start"]:line["byte_end"]])
                    self.assertEqual(excerpt["capture"]["stdout"]["sha256"], hashlib.sha256(goto).hexdigest())
                    index = spec.read(artifact / "index.json")["members"]
                    self.assertEqual(index[inspection["member"]]["sha256"], spec.sha256(member))
                    regular_member = spec.read(artifact / receipt["projection"])
                    first = properties(row)[0]
                    self.assertEqual(regular_member["native_checks"][0],
                                     {key: first[key] for key in ("id", "class", "status", "description", "location")})

    def test_fragment_publication_caps_keep_primary_receipt_and_regular_inventory(self):
        key = self.slots[0][0]
        for limits, reason in (({"projection_bytes": 48 * 1024}, "FRAGMENT_SLOT_CAP"),
                               ({"artifact_bytes": 200 * 1024}, "FRAGMENT_JOB_CAP")):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory(dir=self.state) as temp:
                state = Path(temp)
                record = run.receipt(self.slots[0], "VERIFIED", "EXITED")
                run.cal2.save_receipt(state, record)
                artifact = state / "artifact"
                folder = artifact / "slots" / key
                projection = folder / "projection.json"
                projection.write_text('{"native_checks": []}')
                record["projection"] = str(projection.relative_to(artifact))
                fragment = folder / fallback_inspection.EXCERPT_NAME
                fragment.write_text(json.dumps({"excerpts": "x" * 64 * 1024}))
                record["native_write_set"].update(
                    reason="MANUAL_REVIEW_REQUIRED", member=str(fragment.relative_to(artifact)),
                    fragment={"bytes": fragment.stat().st_size, "sha256": spec.sha256(fragment), "complete": True},
                )
                run.cal2.save_receipt(state, record)
                with patch.dict(spec.LIMITS, limits):
                    report.finish(state, self.request)
                kept = spec.read(folder / "receipt.json")
                self.assertEqual(kept["outcome"], "VERIFIED")
                self.assertTrue(projection.is_file())
                self.assertFalse(fragment.exists())
                self.assertEqual(kept["native_write_set"]["state"], "UNKNOWN")
                self.assertEqual(kept["native_write_set"]["reason"], reason)
                self.assertIsNone(kept["native_write_set"]["member"])
                self.assertCountEqual(kept["native_write_set"]["function_block_gaps"], [
                    {"kind": role, "reason": reason}
                    for role in ("root", "dispatcher", "check_closure", "wrapper", "assigns")
                ])

    def test_slot_cap_trims_goto_gaps_before_regular_export_projection(self):
        slot = self.inspect_slots[0]
        key, _, (row,), _ = slot
        self.write_projection_input(row)
        projection = self.projection(row)
        projection["diagnostic_excerpt"] = [""]
        cap = 4 * 1024**2
        self.assertEqual(spec.LIMITS["projection_bytes"], cap)
        artifact = self.state / "artifact"
        folder = artifact / "slots" / key
        path = folder / "projection.json"
        receipt_path = folder / "receipt.json"

        with patch.object(run.time, "monotonic", return_value=2000), \
                patch.object(run.supervisor, "run", return_value=self.child()), \
                patch.object(run, "project_before_deadline", side_effect=lambda *args: copy.deepcopy(projection)), \
                patch.object(fallback_inspection, "inspect", return_value=(
                    fallback_inspection.manual_write_set("INSPECTOR_RECEIPT_SLOT_CAP"), None)) as inspect:
            base = run.measure_slot(self.state, self.std, self.tool, self.request, slot, 2000)
            inspect.assert_called_once()
            primary_size = path.stat().st_size + receipt_path.stat().st_size
            for slack in (150, 0):
                with self.subTest(slack=slack):
                    projection["diagnostic_excerpt"] = ["x" * (cap - primary_size - slack)]
                    inspect.reset_mock()
                    record = run.measure_slot(self.state, self.std, self.tool, self.request, slot, 2000)
                    inspect.assert_not_called()
                    self.assertEqual(record["native_write_set"]["reason"], "INSPECTOR_RECEIPT_SLOT_CAP")
                    self.assertGreater(receipt_path.stat().st_size + path.stat().st_size, cap)
                    before = spec.sha256(path)

                    report.finish(self.state, self.inspect_request)
                    self.assertTrue(path.is_file(), "GOTO diagnostics displaced the regular/export projection")
                    self.assertEqual(spec.sha256(path), before)
                    self.assertLessEqual(receipt_path.stat().st_size + path.stat().st_size, cap)
                    kept = spec.read(receipt_path)
                    self.assertTrue(kept["expectation_matches"])
                    for field in ("outcome", "properties", "covers", "timings", "native_metrics", "resolved"):
                        self.assertEqual(kept[field], base[field])
                    native = kept["native_write_set"]
                    self.assertEqual((native["reason"], native["gaps_omitted"]), ("GOTO_TRUNCATED", 5))
                    self.assertEqual((native["state"], native["mode"]), ("UNKNOWN", "MANUAL_REVIEW"))
                    index = spec.read(artifact / "index.json")["members"]
                    self.assertEqual(index[kept["projection"]]["sha256"], before)

    def test_havoc_unwind_counts_absence_only_for_a_complete_slot(self):
        prop = {"id": "slice::<impl [u64]>::fill_with::<fn() -> u64 {<u64 as kani::Arbitrary>::any}>.unwind.0",
                "class": "unwind", "status": "SUCCESS", "description": "unwinding assertion loop 0",
                "location": "core/src/slice/mod.rs:4255:9", "source_coordinate": None}
        other = dict(prop, id="__CPROVER_contracts_write_set_check_assignment.unwind.1")
        observed = fallback_projection.unwind_observations([prop, other])
        self.assertEqual((observed["count"], observed["havoc_fill"]), (2, 1))
        complete = {"projection_complete": True, "binding": {"projection_state": "COMPLETE"}}
        for havoc, row, expected in ((1, {}, "PRESENT"), (1, complete, "PRESENT"), (0, complete, "ABSENT"),
                                     (0, {"projection_complete": True, "binding": {"projection_state": "UNKNOWN"}},
                                      "UNKNOWN"), (0, {}, "UNKNOWN"), (None, complete, "UNKNOWN")):
            with self.subTest(havoc=havoc, row=row):
                record = row | {"properties": {"unwind_observations": {"havoc_fill": havoc}}}
                self.assertEqual(report.havoc_unwind(record), expected)

    def test_function_block_gaps_contain_one_reason_code_per_role(self):
        evidence = {"function_block_gaps": [
            {"kind": "root", "reason": "FUNCTION_BLOCK_DEADLINE", "text": "discard this text"},
            {"kind": "root", "reason": "SOURCE_UNAVAILABLE"},
        ]}
        fallback_inspection.note_unpublished_blocks(evidence, "INSPECTOR_PREPARE_FAILED: " + "x" * 512)
        self.assertEqual(evidence["function_block_gaps"], [
            {"kind": role, "reason": "FUNCTION_BLOCK_DEADLINE" if role == "root" else "INSPECTOR_PREPARE_FAILED"}
            for role in ("root", "dispatcher", "check_closure", "wrapper", "assigns")
        ])

    def test_inspection_window_keeps_room_for_final_receipt(self):
        with patch.object(fallback_inspection.supervisor, "run") as invoke:
            evidence, stop = fallback_inspection.inspect({"outcome": "VERIFIED"}, self.state, {},
                                                         time.monotonic() - 1, {}, receipt_path=None)
        invoke.assert_not_called()
        self.assertEqual(evidence["reason"], "NO_INSPECTION_WINDOW")
        self.assertEqual(evidence["state"], "UNKNOWN")
        self.assertCountEqual(evidence["function_block_gaps"], [
            {"kind": role, "reason": "NO_INSPECTION_WINDOW"}
            for role in ("root", "dispatcher", "check_closure", "wrapper", "assigns")
        ])
        self.assertIsNone(stop)

    def test_stock_pin_drift_keeps_campaign_stop_and_cleans_only_after_reap(self):
        key, _, (row,), _ = self.slots[0]
        self.write_projection_input(row)
        export = spec.read(self.state / "export.json")
        export["kani_commit"] = "1" * 40
        outputs = {"stdout.log": (self.state / "stdout.log").read_bytes(),
                   "stderr.log": b"", "export.json": json.dumps(export).encode()}
        for reaped in (True, False):
            with self.subTest(reaped=reaped), tempfile.TemporaryDirectory(dir=self.state) as temp:
                state = Path(temp)
                run.cal2.dump(state / "setup.json", {"status": "READY"})
                child = self.child(reaped=reaped, remaining_processes=[] if reaped else [12])

                def supervise(*args, directory, **kwargs):
                    for name, data in outputs.items():
                        (directory / name).write_bytes(data)
                    return child

                boundaries = self.boundaries | {"slots_deadline": time.monotonic() + len(self.slots) * STEP + 30}
                with patch.object(spec, "identity"), patch.object(run.supervisor, "run", side_effect=supervise) as invoke:
                    with self.assertRaisesRegex(run.cal2.RunError, "STOCK_EXPORT_TOOL_PIN_DRIFT"):
                        run.measure(state, self.std, self.tool, self.request, boundaries)
                invoke.assert_called_once()
                receipts = state / "artifact" / "slots"
                first = spec.read(receipts / key / "receipt.json")
                self.assertTrue(first["pin_drift"])
                self.assertEqual(first["stop_campaign"], "STOCK_EXPORT_TOOL_PIN_DRIFT")
                self.assertEqual((state / "work" / key).exists(), not reaped)
                for slot in self.slots[1:]:
                    stopped = spec.read(receipts / slot[0] / "receipt.json")
                    self.assertEqual(stopped["outcome"], "NOT_STARTED")
                    self.assertEqual(stopped["reason"], "STOCK_EXPORT_TOOL_PIN_DRIFT")

    def test_technical_outcome_requires_all_native_covers_anchors_and_exact_profile(self):
        for row in self.request["roster"]:
            with self.subTest(row=row["id"]):
                self.write_projection_input(row, target=f" {row['check']} " if row["check"] else None)
                observed = self.projection(row, self.child(exit_code=int(row["expected_verdict"] == "FAILED")))
                expected = "FAILED" if row["expected_verdict"] == "FAILED" else "VERIFIED"
                self.assertEqual(observed["outcome"], expected, observed.get("reason"))
                self.assertTrue(observed["expectation_matches"], observed.get("reason"))
                self.assertEqual(observed["native_metrics"]["initial_solve_cnf"]["variables"], 123)
                self.assertEqual(observed["resolved"][0]["resolved_unwind_source"]["value_origin"], "HARNESS_ATTRIBUTE")
        # The DFCC Check of the whole fallback is no longer measured; its compose row stays the consumer fixture.
        check, replace, consumer = TAIL, self.request["roster"][7], FALLBACK_CHECK
        for row in (check, replace, consumer):
            self.write_projection_input(row)
            fully_observed = self.projection(row)
            self.assertEqual(fully_observed["receipt_evidence"]["binding"]["native_property_anchors"]["state"],
                             "COMPLETE")
            self.assertEqual(fully_observed["receipt_evidence"]["binding"]["state"], "UNKNOWN")
            self.assertEqual(fully_observed["receipt_evidence"]["binding"]["unbound_roles"][0]["role"], "call_edge")
            self.assertEqual(fully_observed["receipt_evidence"]["properties"]["unwind_observations"]["count"], 0)
            self.assertEqual(self.projection(row, self.child(stdout_complete=False, stdout_truncated=True))["outcome"],
                             "INCOMPLETE")
            self.write_projection_input(row, missing_cover=True)
            self.assertIn("required cover", self.projection(row)["reason"])
        bad = (
            (check, None, None, "Check target mismatch"),
            (check, "insertion_sort_shift_left", None, "Check target mismatch"),
            (check, "default", lambda obs: obs.update(resolved_unwind=34), "resolved unwind mismatch"),
            (check, "default", lambda obs: obs["attributes"].update(verified_stubs=["insert_tail"]), "Replace"),
            (check, "default", lambda obs: obs["resources"].update(verification_time_s=120.5), "120 s acceptance limit"),
            (replace, "default", lambda obs: obs["attributes"].update(verified_stubs=[]), "Replace"),
            (replace, "default", lambda obs: obs["attributes"].update(verified_stubs=["insert_tail"]), "Replace"),
            (consumer, "default", lambda obs: obs["attributes"].update(
                verified_stubs=["core::slice::sort::shared::pivot::insert_tail"]), "Replace"),
            (consumer, "insert_tail", None, "Check target mismatch"),
            (replace, "insert_tail", None, "expected ordinary proof"),
            (replace, "default", lambda obs: obs["resources"].update(verification_time_s=120.5), "120 s acceptance limit"),
        )
        for row, wrong_target, change, error in bad:
            with self.subTest(row=row["id"], error=error):
                self.write_projection_input(row, target=wrong_target, change=change)
                self.assertIn(error, self.projection(row)["reason"])
        original = self.request["roster"][7]
        self.write_projection_input(original, change=lambda obs: obs["attributes"].update(verified_stubs=["stub"]))
        self.assertIn("Replace", self.projection(original)["reason"])

    def test_partial_cutoff_and_projection_does_not_erase_critical_receipt(self):
        row = self.request["roster"][2]
        (self.state / "stdout.log").write_text(
            f"Checking harness {row['selector']}...\n"
            "[Kani] Running: `cbmc --object-bits 12 --unwind 36 model.out --verbosity 9 --json-ui`\n"
            "Starting Bounded Model Checking\nconverting SSA\nSolving with CaDiCaL\n987 variables, 4321 clauses\n"
            "partial marker with no newline")
        (self.state / "stderr.log").write_bytes(b"")
        child = self.child("TIMEOUT", stdout_complete=False, stdout_truncated=True)
        projection = self.projection(row, child)
        evidence = projection["receipt_evidence"]
        self.assertEqual(projection["outcome"], "TIMEOUT")
        self.assertFalse(evidence["capture_complete"])
        self.assertEqual(projection["resolved"][0]["resolved_unwind"], 36)
        self.assertEqual(projection["native_metrics"]["initial_solve_cnf"]["clauses"], 4321)
        self.assertEqual(evidence["binding"]["state"], "UNKNOWN")

        slot = self.slots[2]
        member = self.state / "artifact" / "slots" / row["id"] / "projection.json"
        member.parent.mkdir(parents=True)
        member.write_text(json.dumps({"optional": "x" * 120000}))
        record = run.receipt(slot, "TIMEOUT", "TIMEOUT") | evidence | {
            "projection": f"slots/{row['id']}/projection.json", "native_metrics": projection["native_metrics"],
            "resolved": projection["resolved"], "child": child,
        }
        run.cal2.save_receipt(self.state, record)
        # Ten mandatory receipts and the request take about 180 KB; the 120 KB projection does not fit.
        with patch.dict(spec.LIMITS, {"artifact_bytes": 260000}):
            report.finish(self.state, self.request)
        index = spec.read(self.state / "artifact" / "index.json")
        for name, metadata in index["members"].items():
            path = self.state / "artifact" / name
            self.assertEqual(metadata, {"bytes": path.stat().st_size, "sha256": spec.sha256(path)})
        self.assertFalse(member.exists())
        self.assertEqual(index["dropped_optional_members"], [record["projection"]])
        kept = spec.read(member.parent / "receipt.json")
        self.assertEqual(kept["properties"], evidence["properties"])
        self.assertEqual(kept["resolved"], projection["resolved"])
        self.assertTrue(kept["publication_truncated"])
        summary = spec.read(self.state / "artifact" / "SUMMARY.json")
        self.assertEqual([item["outcome"] for item in summary["slots"]], ["NOT_STARTED"] * 2 + ["TIMEOUT"] + ["NOT_STARTED"] * 6)
        self.assertEqual(summary["references"]["acceptance_verification_seconds"], 120)
        self.assertEqual(summary["references"]["cold_wall_seconds"], 180)

    def test_object_exhaustion_at_ob12_does_not_change_cutoff_classification(self):
        line = "error: too many addressed objects for object bits 12"
        (self.state / "stdout.log").write_text("Starting Bounded Model Checking\n")
        (self.state / "stderr.log").write_text(line + "\n")
        row = self.request["roster"][2]
        projected = self.projection(row, self.child(exit_code=1, last_observed_phase="cbmc"))
        self.assertEqual(projected["outcome"], "INCOMPLETE")
        self.assertIsNone(projected["receipt_evidence"]["profile_rejection"])

    def test_ordinary_stub_or_changed_replace_is_never_accepted(self):
        stub = {"original": "crate::a", "replacement": "crate::b"}
        for row in self.request["roster"]:
            for change in (lambda obs: obs["attributes"].update(stubs=[stub]),
                           lambda obs: obs["attributes"].update(verified_stubs=row["replace"] + ["insert_tail"])):
                with self.subTest(row=row["id"]):
                    self.write_projection_input(row, change=change)
                    projected = self.projection(row)
                    self.assertEqual(projected["outcome"], "INCOMPLETE")
                    self.assertFalse(projected["expectation_matches"])
                    self.assertEqual(projected["receipt_evidence"]["stub_comparison"]["state"], "GAP")

    def test_receipt_preserves_cbmc_memory_stage_and_first_cnf_after_rss_cutoff(self):
        class Probe:
            def submit(self, pid, start_id):
                self.observed_pid = (pid, start_id)
                reply = Queue()
                reply.put_nowait((2000.1, 2000.2, 180, None))
                return reply, None

        timeline = [{"at": 2000.0, "event": "PHASE", "phase": "cbmc"}]
        probe = Probe()

        def supervise(argv, *, directory, diagnostics, **kwargs):
            diagnostics.observe({
                "verifier_pids": [123], "records": [{"pid": 123, "start_id": 20, "rss": 240}],
                "rss_kib": 440, "phase": "cbmc",
            }, 2000.0)
            diagnostics.finish(2000.3)
            (directory / "stdout.log").write_text(
                "Starting Bounded Model Checking\nconverting SSA\nSolving with CaDiCaL\n987 variables, 4321 clauses\n")
            (directory / "stderr.log").write_text("")
            return self.child("RSS_LIMIT", peak_rss_kib=440, last_observed_phase="cbmc", timeline=timeline)

        with patch.object(run.supervisor, "run", side_effect=supervise):
            run.measure_slot(self.state, self.std, self.tool, self.request, self.slots[0],
                             time.monotonic() + 5, pss_probe=probe)
        self.assertEqual(probe.observed_pid, (123, 20))
        report.finish(self.state, self.request)
        artifact = self.state / "artifact"
        summary = spec.read(artifact / "SUMMARY.json")["slots"][0]
        receipt = spec.read(artifact / summary["receipt"])
        self.assertEqual(receipt["child"]["timeline"], timeline)
        self.assertEqual(receipt["outcome"], "RSS_LIMIT")
        self.assertEqual((summary["peak_rss_kib"], summary["cbmc_peak_rss_kib"]), (440, 240))
        self.assertEqual(summary["nearest_pss_to_cbmc_peak"]["pss_kib"], 180)
        cnf = summary["first_cnf_by_stream"]["stdout"]
        self.assertEqual((cnf["variables"], cnf["clauses"], cnf["phase"]), (987, 4321, "SAT"))
        self.assertEqual(cnf, receipt["native_metrics"]["streams"]["stdout"]["first_cnf"])

    def test_projection_worker_uses_saved_child_receipt(self):
        row = self.request["roster"][0]
        self.write_projection_input(row)
        record = run.receipt(self.slots[0], "INCOMPLETE", "EXITED") | {"child": self.child()}
        run.cal2.save_receipt(self.state, record)
        projection = run.project_before_deadline(self.state, self.state, record, time.monotonic() + 5)
        self.assertEqual(projection["outcome"], "VERIFIED")
        self.assertEqual(projection["receipt_evidence"]["properties"]["checks_observed"], len(row["anchors"]) + 2)

    def leaf_receipt(self, slot, **changes):
        """A leaf receipt as a complete VERIFIED Check of the frozen lenform contract publishes it."""
        row = slot[2][0]
        record = run.receipt(slot, "VERIFIED", "EXITED") | {
            "actual_verdict": "VERIFIED", "expectation_matches": True, "projection_complete": True,
            "observed_contract": copy.deepcopy(row["contract"]),
            "binding": {"state": "UNKNOWN", "projection_state": "COMPLETE",
                        "anchors": {"target_fn": "insert_tail", "contracted_function_name": CHECKED_SYMBOL},
                        "native_property_anchors": {"state": "COMPLETE",
                                                    "anchors": {"active_ensures": {"state": "OBSERVED"}},
                                                    "write_set": {"state": "OBSERVED"}}}}
        for path, value in changes.items():
            *parents, name = path.split("__")
            target = record
            for parent in parents:
                target = target[parent]
            target[name] = value
        return record

    def save_leaves(self, state, changed=None, missing=()):
        for slot in self.slots[:7]:
            if slot[0] not in missing:
                run.cal2.save_receipt(state, (changed or {}).get(slot[0]) or self.leaf_receipt(slot))

    def test_contracted_symbol_decodes_the_instantiated_function(self):
        self.assertEqual(run.contracted_path(CHECKED_SYMBOL),
                         {"path": spec.REPLACE_TARGET, "first_type_argument": "y"})
        pivot = CHECKED_SYMBOL.replace("6shared9smallsort11insert_tail", "6shared5pivot11insert_tail")
        self.assertEqual(run.contracted_path(pivot)["path"], "core::slice::sort::shared::pivot::insert_tail")
        self.assertEqual(run.contracted_path(CHECKED_SYMBOL.replace("insert_taily", "insert_tailm"))["first_type_argument"],
                         "m")
        for symbol in (None, "", "insert_tail", "_RNvCs1_4core", CHECKED_SYMBOL[:40]):
            with self.subTest(symbol=symbol):
                self.assertNotEqual((run.contracted_path(symbol) or {}).get("path"), spec.REPLACE_TARGET)

    def test_leaf_gate_requires_seven_verified_leaves_of_the_replaced_contract(self):
        self.save_leaves(self.state)
        gate = run.leaf_gate(self.state, self.request)
        self.assertEqual((gate["state"], gate["passed"], gate["required"], gate["reasons"]), ("OPEN", 7, 7, []))
        self.assertEqual([item["rel"] for item in gate["leaves"]], [7, 1, 2, 3, 4, 5, 6])
        self.assertEqual(gate["gated"], [slot[0] for slot in self.slots[7:]])
        r3 = self.slots[3]
        self.assertEqual(r3[0], "n8_leaf_r3_check_lenform")
        # The N8 cfg alone activates the published modifies: another contract, although every clause is green.
        n8 = copy.deepcopy(spec.INSERT_TAIL_CONTRACT) | {"cfg": spec.CFG[:]}
        n8["clauses"][1]["lines"] = [698, 704]
        n8["sha256"] = "6c34d100f5defd5e602149c8f8518f56c81856efcd006190156898781fe35a9f"
        pivot = CHECKED_SYMBOL.replace("6shared9smallsort11insert_tail", "6shared5pivot11insert_tail")
        for name, changes, reason in (
                ("rss", {"outcome": "RSS_LIMIT", "actual_verdict": None}, "outcome RSS_LIMIT"),
                ("over time", {"outcome": "INCOMPLETE", "expectation_matches": False}, "outcome INCOMPLETE"),
                ("projection", {"binding__projection_state": "UNKNOWN"}, "projection_state UNKNOWN"),
                ("expectation", {"expectation_matches": False}, "expectation or projection incomplete"),
                ("write set", {"binding__native_property_anchors__write_set": {"state": "UNKNOWN"}}, "write set"),
                ("other cfg", {"cfg": spec.CFG[:], "observed_contract": n8}, "cfg set or overlay differs"),
                ("other contract", {"observed_contract": n8}, "contract differs from the frozen lenform contract"),
                ("edited clause", {"observed_contract": dict(spec.INSERT_TAIL_CONTRACT, sha256="0" * 64)},
                 "contract differs"),
                ("unobserved contract", {"observed_contract": {"error": "OSError"}}, "contract differs"),
                ("other target", {"binding__anchors__contracted_function_name": pivot}, "contracted function"),
                ("other instance", {"binding__anchors__contracted_function_name":
                                    CHECKED_SYMBOL.replace("insert_taily", "insert_tailm")}, "contracted function"),
                ("target_fn", {"binding__anchors__target_fn": "insertion_sort_shift_left"}, "target_fn"),
                ("other r", {"geometry__rel": [4, 4]}, "frozen Check leaf of its r"),
                ("original", {"role": "Original"}, "frozen Check leaf of its r"),
                ("overlay", {"overlay": list(spec.LENFORM_OVERLAY)}, "cfg set or overlay differs")):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.state) as temp:
                self.save_leaves(Path(temp), {r3[0]: self.leaf_receipt(r3, **changes)})
                gate = run.leaf_gate(Path(temp), self.request)
                self.assertEqual((gate["state"], gate["passed"]), ("CLOSED", 6))
                self.assertTrue(all(item.startswith("N8-LEAF-R3-CHECK-LENFORM: ") for item in gate["reasons"]))
                self.assertTrue(any(reason in item for item in gate["reasons"]), gate["reasons"])
        # Six of seven green leaves do not open the gate.
        with tempfile.TemporaryDirectory(dir=self.state) as temp:
            self.save_leaves(Path(temp), missing={r3[0]})
            gate = run.leaf_gate(Path(temp), self.request)
            self.assertEqual((gate["state"], gate["passed"], gate["reasons"]),
                             ("CLOSED", 6, ["N8-LEAF-R3-CHECK-LENFORM: receipt missing"]))
        # The composition must replace exactly that contract, path and call site; the leaves must cover r = 1..7.
        for name, mutate, reason in (
                ("replace", lambda rows: rows[8].update(replace=["core::slice::sort::shared::pivot::insert_tail"]),
                 "N8-FALLBACK-LEAN-CORRUPT-LOW-BIT replaces another contract"),
                ("contract", lambda rows: rows[7].update(contract=n8), "N8-FALLBACK-ORIGINAL-LENFORM-LEAN replaces another"),
                ("call site", lambda rows: rows[8].update(call_site=spec.CALL_SITE), "LOW-BIT replaces another"),
                ("cfg", lambda rows: rows[8].update(cfg=spec.CFG[:]), "LOW-BIT replaces another"),
                ("overlay", lambda rows: rows[7].update(overlay=list(spec.COMPOSE_OVERLAY)),
                 "N8-FALLBACK-ORIGINAL-LENFORM-LEAN replaces another"),
                ("rels", lambda rows: rows[1]["gate"].update(rel=2), "do not cover r = 1..7")):
            with self.subTest(request=name):
                request = copy.deepcopy(self.request)
                mutate(request["roster"])
                gate = run.leaf_gate(self.state, request)
                self.assertEqual(gate["state"], "CLOSED")
                self.assertTrue(any(reason in item for item in gate["reasons"]), gate["reasons"])

    def test_measure_starts_compositions_only_behind_an_open_gate(self):
        r3 = self.slots[3]
        n8 = copy.deepcopy(spec.INSERT_TAIL_CONTRACT) | {"cfg": spec.CFG[:], "sha256": "1" * 64}
        for name, failing, expected in (
                ("open", {}, "OPEN"),
                ("rss leaf", {r3[0]: {"outcome": "RSS_LIMIT", "actual_verdict": None}}, "CLOSED"),
                ("other cfg", {slot[0]: {"cfg": spec.CFG[:], "observed_contract": n8} for slot in self.slots[:7]},
                 "CLOSED")):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.state) as temp:
                state = Path(temp)
                run.cal2.dump(state / "setup.json", {"status": "READY"})
                (state / "epoch").write_text("1000")
                launched = []

                def fake_slot(state, std, tool, request, slot, latest, **kwargs):
                    launched.append(slot[0])
                    if slot[2][0]["gate"]["role"] == "leaf":
                        record = self.leaf_receipt(slot, **failing.get(slot[0], {}))
                    else:
                        record = run.receipt(slot, "VERIFIED", "EXITED")
                    run.cal2.save_receipt(state, record)
                    return record

                with patch.object(run.time, "monotonic", return_value=3000), patch.object(spec, "identity"), \
                        patch.object(run, "measure_slot", side_effect=fake_slot), \
                        patch.object(run, "close_measurements") as post:
                    run.measure(state, self.std, self.tool, self.request, self.boundaries)
                post.assert_called_once()
                gate = spec.read(state / "gate.json")
                self.assertEqual(gate["state"], expected)
                if expected == "OPEN":
                    self.assertEqual(launched, [slot[0] for slot in self.slots])
                else:
                    self.assertEqual(launched, [slot[0] for slot in self.slots[:7]])
                    for slot in self.slots[7:]:
                        record = spec.read(state / "artifact" / "slots" / slot[0] / "receipt.json")
                        self.assertEqual(record["outcome"], "NOT_STARTED")
                        self.assertTrue(record["reason"].startswith("LEAF_GATE_CLOSED: "), record["reason"])
                    passed = 6 if name == "rss leaf" else 0
                    self.assertTrue(record["reason"].startswith(f"LEAF_GATE_CLOSED: {passed}/7 leaves; "))
                    self.assertIn("outcome RSS_LIMIT" if name == "rss leaf" else "cfg set or overlay differs",
                                  record["reason"])
                report.finish(state, self.request)
                summary = spec.read(state / "artifact" / "SUMMARY.json")
                self.assertEqual(summary["leaf_gate"]["state"], expected)
                self.assertIn("gate.json", spec.read(state / "artifact" / "index.json")["members"])
                self.assertEqual([row["gate"]["role"] for row in summary["slots"]], ["leaf"] * 7 + ["after_leaves"] * 2)
                self.assertEqual([row["contract_matches"] for row in summary["slots"][:7]],
                                 [name != "other cfg"] * 7)

    def test_workflow_gate_and_shell_steps(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is required for local workflow validation")
        workflow = yaml.safe_load((spec.REPO / ".github/workflows/ch8-q-pilot.yml").read_text())
        self.assertEqual(workflow["on"], {"push": {"branches": [spec.REF.removeprefix("refs/heads/")]}})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(workflow["concurrency"], {"group": "ch8-rev2-fallback-n8-lean-${{ github.run_id }}",
                                                   "cancel-in-progress": False})
        self.assertEqual(workflow["defaults"]["run"]["shell"], "bash")
        self.assertEqual(list(workflow["jobs"]), ["ubuntu"])
        job = workflow["jobs"]["ubuntu"]
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertEqual(job["timeout-minutes"], 120)
        self.assertEqual(job["env"], {"REV2_FALLBACK_N8_LEAN_TRIGGER_TREE":
                                      "${{ vars.CH8_REV2_FALLBACK_N8_LEAN_TRIGGER_TREE }}"})
        self.assertEqual(job["if"], "${{ github.repository == 'Tiramisu-Cake/kani' && github.event_name == 'push' && "
                         "github.ref == 'refs/heads/uninit-ci/ch8-q-pilot-v1' && github.run_attempt == '1' }}")
        self.assertEqual(job["steps"][1]["with"]["ref"], "${{ github.sha }}")
        self.assertEqual(job["steps"][1]["with"]["fetch-depth"], 2)
        self.assertTrue(job["steps"][-1]["with"]["name"].startswith("ch8-rev2-fallback-n8-lean-"))
        self.assertEqual(job["steps"][0]["run"].splitlines()[0], 'state="$RUNNER_TEMP/ch8-rev2-fallback-n8-lean"')
        pins, finish, upload = job["steps"][2], job["steps"][-2], job["steps"][-1]
        self.assertEqual(pins["id"], "pins")
        self.assertEqual(pins["working-directory"], "control/ch8-cal1")
        self.assertIn("python3 fallback_run.py pins", pins["run"])
        self.assertIn('selftest_groups.py union "$scale" "$groups"', pins["run"])
        self.assertEqual(pins["run"].count('|| selftest_failed "$scale" "$?"'), 2)
        self.assertIn('python3 selftest_groups.py record-failure "$1" "$groups" "$2"', pins["run"])
        prepare = next(step for step in job["steps"] if step.get("run", "").endswith("fallback_run.py prepare"))
        self.assertEqual(prepare["timeout-minutes"], 50)
        measure = next(step for step in job["steps"] if step.get("run", "").endswith("fallback_run.py measure"))
        # Nine slot windows with launch headroom plus the post-attestation fit the measure step.
        self.assertGreaterEqual(measure["timeout-minutes"] * 60, sum(
            row["seconds"] + spec.LIMITS["launch_headroom_seconds"] for row in spec.ROSTER)
            + spec.LIMITS["post_attestation_seconds"])
        self.assertEqual(measure["timeout-minutes"], 40)
        self.assertEqual(spec.LIMITS["setup_seconds"], prepare["timeout-minutes"] * 60)
        self.assertEqual(spec.LIMITS["job_seconds"], job["timeout-minutes"] * 60)
        self.assertNotIn("continue-on-error", pins)
        self.assertTrue(all("if" not in step for step in job["steps"][3:-2]))
        admitted = "always() && steps.pins.outputs.trigger_admitted == 'true'"
        self.assertEqual(finish["if"], admitted)
        self.assertEqual(upload["if"], admitted + " && steps.finish.outcome == 'success'")
        for step in job["steps"]:
            if "run" in step:
                subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)
