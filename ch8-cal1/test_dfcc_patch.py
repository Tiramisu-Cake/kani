# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Synthetic checks for the N10 patch runner, evidence and dispatch contract."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import cost_split_run as split
import dfcc_patch_evidence as evidence
import dfcc_patch_regressions as regression
import dfcc_patch_request as spec
import dfcc_patch_run as job
import fallback_request as prior
import goto_binary
import goto_binding_run as goto
import composite_request as active
import run


def native_result(properties=None, status="success"):
    if properties is None:
        properties = [{"property": f"insert.{name}.1", "description": name, "status": "SUCCESS"}
                      for name in prior.LOOP_HEAD_CLASSES]
    return json.dumps([{"messageText": "Runtime Symex: 0.5s"}, {"result": properties},
                       {"cProverStatus": status}], indent=2).encode()


class DfccPatchTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="dfcc-patch-test-")
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.deadline = time.monotonic() + 90
        self.receipt = self.work / "receipt.json"
        self.request = spec.load()

    def test_single_ubuntu_workflow_uses_frozen_trigger_and_windows(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is required for workflow validation")
        workflow = yaml.safe_load((active.HERE.parent / ".github/workflows/ch8-q-pilot.yml").read_text())
        self.assertEqual(workflow["on"], {"push": {"branches": ["uninit-ci/ch8-q-pilot-v1"]}})
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(workflow["concurrency"], {"group": active.STATE_NAME + "-${{ github.run_id }}",
                                                   "cancel-in-progress": False})
        self.assertEqual(list(workflow["jobs"]), ["ubuntu"])
        config = workflow["jobs"]["ubuntu"]
        self.assertEqual(config["runs-on"], "ubuntu-24.04")
        self.assertEqual(config["timeout-minutes"] * 60, active.LIMITS["job_seconds"])
        self.assertLess(config["timeout-minutes"], 360)
        self.assertEqual(config["env"][active.TREE_VARIABLE], "${{ vars." + active.TREE_VARIABLE + " }}")
        self.assertEqual(config["if"], "${{ github.repository == 'Tiramisu-Cake/kani' && "
                         "github.event_name == 'push' && github.ref == 'refs/heads/uninit-ci/ch8-q-pilot-v1' && "
                         "github.run_attempt == '1' }}")
        steps = config["steps"]
        self.assertEqual(steps[1]["with"]["ref"], "${{ github.sha }}")
        self.assertEqual([steps[i]["with"]["fetch-depth"] for i in (1, 3, 4, 5)], [2, 2, 2, 1])
        self.assertEqual(steps[5]["with"]["ref"], "refs/tags/${{ steps.pins.outputs.cbmc }}")
        self.assertIn("selftest_groups.py union", steps[2]["run"])
        self.assertNotIn("slots", self.request)
        self.assertEqual([step["run"].split()[-1] for step in steps if "composite_run.py " in step.get("run", "")
                          and step.get("id") != "pins"],
                         ["sources", "build", "cbmc-regressions", "prepare", "kani-regressions", "measure", "finish"])
        windows = active.boundaries()
        self.assertLess(sum(step["timeout-minutes"] for step in steps), config["timeout-minutes"])
        self.assertLessEqual(sum(step["timeout-minutes"] * 60 for step in steps[:8]), windows["init"])
        for step, name in zip(steps[8:13], ("build", "cbmc_regressions", "prepare", "kani_regressions", "measure")):
            self.assertEqual(step["timeout-minutes"] * 60, active.LIMITS[name + "_seconds"])
        self.assertEqual(steps[9]["if"], "${{ !cancelled() && steps.build.outcome == 'success' }}")
        self.assertEqual(steps[11]["if"], "${{ !cancelled() && steps.build.outcome == 'success' "
                         "&& steps.prepare.outputs.kani_ready == 'true' "
                         "&& steps.prepare.outputs.composite_preflight_cleanup_unsafe != 'true' }}")
        self.assertEqual(sum(step["timeout-minutes"] * 60 for step in steps[-2:]), active.LIMITS["finalize_seconds"])
        admitted = "always() && steps.pins.outputs.trigger_admitted == 'true'"
        self.assertEqual(steps[-2]["if"], admitted)
        self.assertEqual(steps[-1]["if"], admitted + " && steps.finish.outcome == 'success'")
        self.assertTrue(steps[-1]["with"]["path"].endswith("/artifact/"))
        for step in steps:
            if "run" in step:
                subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)

    def test_disk_admission_exact_threshold_and_path(self):
        target = self.work / "phases/cbmc/stdout.log"
        need = spec.LIMITS["cbmc_stdout_bytes"] + spec.LIMITS["stderr_bytes"] + spec.LIMITS["capture_disk_reserve_bytes"]
        self.assertEqual(need, 2052 * spec.MIB)
        for available, admitted in ((need - 1, False), (need, True)):
            with patch.object(job, "disk_snapshot", return_value={"available_bytes": available}) as probe:
                result = job.admit_capture(target, self.deadline)
            probe.assert_called_once_with(target.parent, self.deadline)
            self.assertEqual(result["capture_path"], str(target))
            self.assertEqual(result["required_bytes"], need)
            self.assertIs(result["admitted"], admitted)

    def test_disk_refusal_is_a_not_started_phase(self):
        record = job.new_record(("cbmc",))
        with patch.object(split.supervisor, "run") as supervisor:
            with self.assertRaisesRegex(split.PhaseStopped, "insufficient capture disk"):
                split.phase(record, self.receipt, "cbmc", ["synthetic"], self.work, {}, self.deadline,
                            disk_guard=lambda path: {"admitted": False, "path": str(path)})
        supervisor.assert_not_called()
        self.assertTrue(record["cleanup_safe"])
        phase = split.read_object(self.receipt)["phases"]["cbmc"]
        self.assertEqual((phase["status"], phase["stop_reason"], phase["exit_code"]),
                         ("NOT_STARTED", "DISK_ADMISSION_REFUSED", None))

    def test_capture_race_keeps_error_and_real_log_length(self):
        def child(argv, *, directory, **kwargs):
            directory.mkdir(parents=True)
            (directory / "stdout.log").write_bytes(b"partial")
            return {"status": "COMPLETED", "stop_reason": "EXITED", "exit_code": 0, "reaped": True,
                    "remaining_processes": [], "sampler_valid": True, "stdout_bytes": 13,
                    "stdout_total_bytes": 29, "stdout_eof": True, "stdout_complete": False, "stderr_complete": True,
                    "stdout_capture_error": "OSError: [Errno 28] No space left on device"}

        record = job.new_record(("cbmc",))
        with patch.object(split.supervisor, "run", side_effect=child):
            with self.assertRaises(split.PhaseStopped):
                split.phase(record, self.receipt, "cbmc", ["synthetic"], self.work, {}, self.deadline)
        observed = record["phases"]["cbmc"]
        self.assertEqual((observed["stdout_bytes"], observed["stdout_disk_bytes"], observed["stdout_total_bytes"]),
                         (13, 7, 29))
        self.assertIn("Errno 28", observed["stdout_capture_error"])
        self.assertFalse(observed["accepted_exit"])
        self.assertTrue(record["cleanup_safe"])

    def test_built_goto_instrument_accepts_pinned_tag_and_dirty_describe(self):
        binary = self.work / "goto-instrument"
        binary.write_bytes(b"synthetic binary")
        binary.chmod(0o755)
        for line in ("6.11.0 (cbmc-6.11.0)", "6.11.0 (cbmc-6.11.0-dirty)"):
            with self.subTest(line=line), patch.object(job.tool_attestation, "_run", return_value=line + "\n") as probe:
                observed = job.executable_identity(binary, self.deadline, source_tag=spec.TAG)
            probe.assert_called_once_with([str(binary), "--version"], self.deadline, strip=False)
            self.assertEqual(observed, goto.file_identity(binary) | {"version": line})
        for line in ("6.11.1 (cbmc-6.11.0-dirty)", "6.11.0-rc1 (cbmc-6.11.0-dirty)",
                     "6.11.0 (cbmc-6.10.0-dirty)", "6.11.0 (cbmc-6.11.0-1-g820ff0f-dirty)",
                     "6.11.0 (n/a)", "6.11.0 (cbmc-6.11.0~rc1)", "\n6.11.0 (cbmc-6.11.0-dirty)"):
            with self.subTest(line=line), patch.object(job.tool_attestation, "_run", return_value=line + "\n"):
                with self.assertRaisesRegex(job.tool_attestation.AttestationError, "goto-instrument version mismatch"):
                    job.executable_identity(binary, self.deadline, source_tag=spec.TAG)

    def test_native_inventory_scopes_absence_and_preserves_metrics(self):
        log = self.work / "stdout.log"
        log.write_bytes(native_result())
        full = evidence.cbmc_evidence(log, "insert", 0, True, self.deadline)
        self.assertEqual((full["verdict"], full["inventory_status"], full["missing_loop_classes"]),
                         ("SUCCESS", "COMPLETE", []))
        self.assertIn("symex_seconds", full["progress"]["metrics"]["first_marker_by_kind"])
        other = evidence.cbmc_evidence(log, "elsewhere", 0, True, self.deadline)
        self.assertIsNone(other["missing_loop_classes"])
        log.write_bytes(native_result([{"property": "insert.loop_assigns.1", "description": "write",
                                        "status": "FAILURE"}], "failure"))
        result = evidence.cbmc_evidence(log, "insert", 10, True, self.deadline)
        self.assertEqual(result["verdict"], "FAILURE")
        self.assertEqual(result["missing_loop_classes"], sorted(set(prior.LOOP_HEAD_CLASSES) - {"loop_assigns"}))

    def test_native_inventory_errors_preserve_unknown(self):
        output = self.work / "stdout.log"
        scenarios = (
            (None, True, "NO_CAPTURE"), (native_result(), False, "INCOMPLETE_CAPTURE"),
            (b"{", True, "INVENTORY_ERROR"), (native_result(None, "failure"), True, "INVENTORY_ERROR"),
            (b'    "messageText": "Runtime Symex: 0.5s",\n' + b"x" * 65536, True, "SCAN_ERROR"),
            (native_result([{"status": None}]), True, "INVENTORY_ERROR"),
        )
        for content, complete, expected in scenarios:
            with self.subTest(expected=expected):
                if content is not None:
                    output.write_bytes(content)
                result = evidence.cbmc_evidence(output, "insert", 0, complete, self.deadline)
                self.assertEqual((result["verdict"], result["inventory_status"]), ("UNKNOWN", expected))
                self.assertIsNone(result["inventory"])
                self.assertIsNone(result["missing_loop_classes"])
                if expected == "SCAN_ERROR":
                    self.assertIn("symex_seconds", result["progress"]["metrics"]["first_marker_by_kind"])

    def test_complete_goto_scope_and_model_comparison(self):
        nil = ("nil", [], {})
        target = self.work / "target.out"
        reference = self.work / "reference.out"

        def model(path, names, target_number, *, guard="true"):
            writer = goto_binary.Writer()
            writer.symbols([{"name": name} for name in names])
            writer.functions([("insert", [
                {"kind": 3, "location": ("", [], {"property_class": ("loop_assigns", [], {}),
                                                  "line": ("81", [], {})}), "code": nil,
                 "condition": (guard, [], {}), "target_number": target_number},
                {"kind": 1, "targets": [target_number]},
            ])])
            path.write_bytes(writer.out)

        model(reference, ("a", "b"), 17)
        model(target, ("b", "a"), 27)
        data = evidence.compare(reference, target, self.deadline)
        self.assertEqual(data["status"], "DECODED_MODEL_IDENTICAL")
        self.assertNotEqual(data["timing"]["sha256"], data["candidate"]["sha256"])
        model(target, ("b", "a"), 27, guard="false")
        data = evidence.compare(reference, target, self.deadline)
        self.assertEqual(data["status"], "STRUCTURAL_DIFFERENCE")
        self.assertEqual(list(data["examples"][0]["changed"]), ["condition"])
        inspected = evidence.inspect(target, "insert", self.deadline)
        self.assertEqual(inspected["body"]["assert_classes"], {"loop_assigns": 1})
        self.assertEqual(inspected["coverage"], "COMPLETE_EXACT_BODY")
        self.assertIsNone(evidence.inspect(target, "other", self.deadline)["missing_loop_classes"])

    def test_censored_timing_and_candidate_share_identical_argv_and_input(self):
        before, output, binary_path = (self.work / name for name in ("before.out", "after.out", "goto-instrument"))
        before.write_bytes(b"annotated input")
        record = job.new_record(spec.N10_PHASES) | {"binding": {"called": ["insert"]}, "variants": {}}
        split.snapshot(before, record, "before", True)
        variants = {}
        for name in job.VARIANTS:
            path = self.work / name
            path.write_text(name)
            variants[name] = goto.file_identity(path) | {"version": "6.11.0", "source_tree": name}
        invocations = []

        def phase(record, receipt, name, argv, work, env, deadline, **kwargs):
            invocations.append((argv, work, env, binary_path.read_text(), kwargs))
            stages = {"startup": {"at_seconds": 0, "samples": 0, "peak_rss_kib": None}}
            stages["inference_begin" if name == "dfcc_timing" else "loop_transform_end"] = {
                "at_seconds": 1, "samples": 2, "peak_rss_kib": 12,
                "first_sample": {"at_seconds": 1.1, "rss_kib": 4}, "last_sample": {"at_seconds": 2, "rss_kib": 10}}
            outcome = {"dfcc_progress": {"stages": stages, "stdout_complete": True, "observer_error": None,
                                         "memory_observer_error": None}, "wall_seconds": 2, "sampler_valid": True}
            record["phases"][name] = outcome
            if name == "dfcc_timing":
                output.write_bytes(b"partial")
                outcome.update(accepted_exit=False, stop_reason="RSS_LIMIT", exit_code=-15)
                raise split.PhaseStopped("RSS_LIMIT")
            self.assertFalse(output.exists())
            output.write_bytes(b"candidate")
            outcome.update(accepted_exit=True, exit_code=0)

        values = {"<harness>": "entry", "<before>": str(before), "<after>": str(output),
                  "<goto-instrument>": str(binary_path)}
        with patch.object(split, "phase", side_effect=phase):
            for name in job.VARIANTS:
                job.dfcc_pass(record, self.receipt, name, self.work, {}, self.deadline, values, self.request, variants[name])
        self.assertEqual(invocations[0][:3], invocations[1][:3])
        self.assertEqual([args[3] for args in invocations], ["timing", "candidate"])
        self.assertEqual(invocations[0][4], invocations[1][4])
        self.assertTrue(all(row["unchanged"] for row in record["variants"].values()))
        self.assertEqual(record["variants"]["timing"]["largest_sampled_rise"]["growth_to_peak_kib"], 8)
        self.assertEqual(record["variants"]["candidate"]["output"]["bytes"], 9)
        self.assertNotIn("timing", record["files"])

    def test_changed_input_stops_after_current_pass(self):
        before = self.work / "before"
        before.write_bytes(b"original")
        record = job.new_record(spec.N10_PHASES) | {"variants": {}}
        split.snapshot(before, record, "before", True)
        binary = self.work / "candidate"
        binary.write_text("synthetic")
        tool = goto.file_identity(binary) | {"version": "6.11.0", "source_tree": "tree"}
        values = {"<before>": str(before), "<after>": str(self.work / "after"),
                  "<goto-instrument>": str(self.work / "goto-instrument"), "<harness>": "entry"}

        def phase(*args, **kwargs):
            before.write_bytes(b"changed")
            raise split.PhaseStopped("timeout")

        with patch.object(split, "phase", side_effect=phase):
            with self.assertRaisesRegex(ValueError, "input or binary changed"):
                job.dfcc_pass(record, self.receipt, "timing", self.work, {}, self.deadline, values, self.request, tool)
        self.assertFalse(record["variants"]["timing"]["unchanged"])

    def test_candidate_output_reaches_stock_chain_with_prior_windows(self):
        record = job.new_record(spec.N10_PHASES)
        stock = record["stock_tools"] = {}
        for name in ("goto_instrument", "cbmc"):
            exe = self.work / name
            exe.write_text(name)
            stock[name] = goto.file_identity(exe)
        after = self.work / "candidate.out"
        after.write_text("candidate")
        split.snapshot(after, record, "candidate", True)
        values = {f"<{name}>": str(self.work / name) for name in ("library", "defined", "cbmc-input")}
        values.update({"<goto-instrument>": stock["goto_instrument"]["path"], "<cbmc>": stock["cbmc"]["path"]})
        phases = []

        def phase(record, receipt, name, argv, work, env, deadline, **kwargs):
            phases.append(name)
            if name == "add_library":
                self.assertEqual(argv[-2], str(after))
            if name in spec.CHAIN[:3]:
                Path(argv[-1]).write_text(name)
            if name == "cbmc":
                self.assertEqual(kwargs["allowed"], (0, 10))
                self.assertTrue(callable(kwargs["disk_guard"]))
                out = work / "phases/cbmc"
                out.mkdir(parents=True)
                (out / "stdout.log").write_bytes(native_result())
                record["phases"]["cbmc"] = {"exit_code": 0, "accepted_exit": True,
                                             "stdout_sha256": goto.file_identity(out / "stdout.log")["sha256"]}

        def project(record, receipt, name, work, env, deadline, action, args, seconds):
            phases.append(name)
            return evidence.cbmc_evidence(args[0], args[1], args[2], args[3], deadline)

        with patch.object(split, "phase", side_effect=phase), patch.object(job, "evidence_phase", side_effect=project):
            job.chain(record, self.receipt, self.work, {}, time.monotonic() + 700, values, self.request, "insert")
        self.assertEqual(phases, list(spec.CHAIN))
        self.assertEqual(record["cbmc"]["verdict"], "SUCCESS")
        window = record["chain_window"]
        self.assertAlmostEqual(window["cold_deadline"] - window["start_monotonic"], 480, delta=1e-6)
        self.assertAlmostEqual(window["envelope_deadline"] - window["start_monotonic"], 585, delta=1e-6)

    def test_regression_properties_and_terminal_are_distinct(self):
        path = self.work / "test.out"
        path.write_text("[main.assigns.1] line 21 write: FAILURE\n** 1 of 1 failed (2 iterations)\n"
                        "VERIFICATION FAILED\n\nEXIT=10\nSIGNAL=0\n")
        result = regression.regression_result(path)
        self.assertEqual(result["terminal"], "FAILED")
        self.assertEqual(result["failures"][0][0], "main.assigns.1")
        path.write_text("Found loop without contract\n\nEXIT=6\nSIGNAL=0\n")
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            regression.regression_result(path)
        self.assertIsNone(regression.regression_result(path, allow_empty=True)["property_sha256"])

    def test_cbmc_regressions_admit_only_a_completed_safe_build_without_kani_or_measurement(self):
        build_path = self.work / "cbmc-build.json"
        stock = {"cbmc": {"bytes": 1, "sha256": "solver"}, "goto_cc": {"bytes": 2, "sha256": "frontend"}}
        build = {"outcome": "COMPLETE", "cleanup_safe": True, "stock_tools": stock,
                 "binaries": {"timing": {}, "candidate": {}}}
        run.dump(build_path, build)
        with patch.object(regression, "cbmc_regressions", return_value=True) as invoke:
            regression.run_group(self.work, self.work / "missing-kani", self.work / "cbmc",
                                 "cbmc-regressions", self.deadline)
        self.assertEqual(invoke.call_args.args[-2:], (stock, build["binaries"]))
        self.assertEqual(split.read_object(self.work / "cbmc-regressions.json")["outcome"], "COMPLETE")
        self.assertFalse((self.work / "setup.json").exists())
        self.assertFalse((self.work / "measurement.json").exists())
        for change in ({"outcome": "ERROR"}, {"cleanup_safe": False}):
            run.dump(build_path, build | change)
            with patch.object(regression, "cbmc_regressions") as invoke:
                with self.assertRaisesRegex(ValueError, "CBMC builds unavailable"):
                    regression.run_group(self.work, self.work, self.work, "cbmc-regressions", self.deadline)
                invoke.assert_not_called()

    def test_kani_slice_admitted_after_attested_build_even_if_discovery_fails(self):
        stock = {"cbmc": {"bytes": 1, "sha256": "solver"}, "goto_cc": {"bytes": 2, "sha256": "frontend"}}
        run.dump(self.work / "cbmc-build.json", {"outcome": "COMPLETE", "cleanup_safe": True,
                                                 "stock_tools": stock, "binaries": {"candidate": {}}})
        run.dump(self.work / "cbmc-regressions.json", {"outcome": "ERROR", "cleanup_safe": True})
        setup = {"status": "SETUP_ERROR", "tool": {"status": "COMPLETE", "binaries": stock},
                 "tool_after_build": {"commit": prior.TOOL[0]},
                 "profiles": {"annotated": {"status": "FAILED", "cleanup_safe": True}}}

        def discovery_failure(state, *_args, **_kwargs):
            run.dump(state / "setup.json", setup)
            raise run.RunError("synthetic discovery failure")

        with patch.object(split, "prepare", side_effect=discovery_failure), patch.object(run, "output") as output:
            with self.assertRaisesRegex(run.RunError, "synthetic discovery failure"):
                job.prepare(self.work, self.work, self.work, self.request, self.deadline)
        output.assert_called_once_with("kani_ready", "true")
        with patch.object(regression, "kani_regressions", return_value=True) as invoke:
            regression.run_group(self.work, self.work, self.work, "kani-regressions", self.deadline)
        self.assertEqual(invoke.call_args.args[-2], stock)
        self.assertFalse((self.work / "measurement.json").exists())

        setup["profiles"]["annotated"]["cleanup_safe"] = False
        run.dump(self.work / "setup.json", setup)
        with patch.object(regression, "kani_regressions") as invoke:
            with self.assertRaisesRegex(ValueError, "annotated setup cleanup unavailable"):
                regression.run_group(self.work, self.work, self.work, "kani-regressions", self.deadline)
            invoke.assert_not_called()

    def test_n10_cbmc_verdict_must_match_success_and_summary_keeps_observed_verdict(self):
        trigger = {"tree": "tree", "commit": "commit"}
        run.dump(self.work / "trigger.json", trigger)
        self.assertEqual(self.request["diagnostic"]["expected_cbmc_verdict"], "SUCCESS")
        record = {
            "variants": {
                "timing": {"status": "STOPPED", "reason": "RSS_LIMIT", "markers_usable": True},
                "candidate": {"status": "COMPLETE", "markers_usable": True},
            },
            "phases": {
                "dfcc_timing": {"dfcc_progress": {"stages": {"inference_begin": {}}}},
                "dfcc_candidate": {"dfcc_progress": {"stages": {"loop_transform_end": {}}}},
            },
            "files": {"candidate": {}}, "inspection": {"candidate": {"missing_loop_classes": []}},
            "comparison": {"status": "NOT_RUN"},
        }
        for verdict, outcome, expectation in (
                ("SUCCESS", "COMPLETE", "MATCHED"), ("FAILURE", "CBMC_EXPECTATION_MISMATCH", "MISMATCH"),
                ("UNKNOWN", "CBMC_INCOMPLETE", "UNKNOWN"), ("NOT_RUN", "CBMC_INCOMPLETE", "NOT_RUN")):
            with self.subTest(verdict=verdict):
                receipt = record | {"cbmc": {"verdict": verdict}}
                self.assertEqual(job.measurement_outcome(receipt), outcome)
                run.dump(self.work / "measurement.json", receipt | {"outcome": outcome})
                job.finish(self.work, trigger, time.monotonic() + 300)
                summary = split.read_object(self.work / "artifact/SUMMARY.json")
                self.assertEqual(summary["stages"]["measurement"], outcome)
                self.assertEqual(summary["cbmc_verdict"], verdict)
                self.assertEqual(summary["cbmc_expected_verdict"], "SUCCESS")
                self.assertEqual(summary["cbmc_expectation"], expectation)

    def test_finish_indexes_partial_and_explicit_not_run(self):
        trigger = {"tree": "tree", "commit": "commit"}
        run.dump(self.work / "trigger.json", trigger)
        run.dump(self.work / "measurement.json", {"outcome": "RUNNING", "cbmc": {"verdict": "NOT_RUN"}})
        with patch.dict(os.environ, {"REV2_FALLBACK_JOB_STATUS": "failure"}):
            job.finish(self.work, trigger, time.monotonic() + 300)
        artifact = self.work / "artifact"
        summary = split.read_object(artifact / "SUMMARY.json")
        self.assertEqual(summary["stages"]["measurement"], "PARTIAL")
        self.assertEqual(summary["stages"]["cbmc-regressions"], "NOT_RUN")
        self.assertEqual(summary["pair"], "NOT_RUN")
        for name, expected in split.read_object(artifact / "index.json")["members"].items():
            self.assertTrue(split.same_identity(expected, goto.file_identity(artifact / name)))
