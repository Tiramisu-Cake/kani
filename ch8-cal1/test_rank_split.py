# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Exercise rank scheduling, native evidence and partial artifact publication."""

import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import cost_split_run as base
import goto_binding_run as goto
import rank_split_evidence as evidence
import rank_split_request as spec
import rank_split_run as job
import run
import test_cost_split as fixture


class RankSplitTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="rank-split-test-")
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.request = spec.load()
        self.pilot = self.request["ranks"][:3]
        self.full = self.request["diagnostic"]

    def test_roster_and_exact_metadata(self):
        self.assertEqual([row["rank"] for row in self.pilot], [1, 5, 9])
        for row in self.request["ranks"]:
            self.assertEqual(row["modifies_len"], row["tail_offset"] + 1)
            self.assertEqual(base.validate_metadata(fixture.metadata(row), row),
                             fixture.metadata(row)["mangled_name"])
            self.assertFalse(row["expected_has_loop_contracts"])
            call = row["codegen_argv"]
            self.assertEqual(call[call.index("--harness") + 1], row["source_run"]["selector"])
        with self.assertRaisesRegex(ValueError, "harness_symbol"):
            base.validate_metadata(fixture.metadata(self.pilot[1]), self.pilot[0])

    def test_full_runs_last_through_failed_gate_and_later_rank_failure(self):
        all_ids = [row["id"] for row in self.request["ranks"]]
        for failing, wanted in ((None, all_ids), ("r5", all_ids[:3]), ("r3", all_ids)):
            with self.subTest(failing=failing):
                calls = []

                def execute(row):
                    name = row["id"]
                    calls.append(name)
                    result = job.new_root(row)
                    result.update(outcome="ERROR" if name == failing else "COMPLETE")
                    result["cbmc"]["verdict"] = "FAILURE" if name == failing else "SUCCESS"
                    return result

                self.assertEqual(job.schedule(self.work, self.request, execute, preflight_ready=True), failing is None)
                self.assertEqual(calls, [*wanted, "annotated"])
                if failing == "r5":
                    skipped = base.read_object(self.work / "r2.json")
                    self.assertEqual((skipped["outcome"], skipped["cbmc"]["verdict"]), ("NOT_RUN", "NOT_RUN"))

    def test_unconfirmed_cleanup_blocks_all_following_roots(self):
        def execute(row):
            self.assertEqual(row["id"], "r1")
            return job.new_root(row) | {"outcome": "ERROR", "cleanup_safe": False}

        self.assertFalse(job.schedule(self.work, self.request, execute, preflight_ready=True))
        full = base.read_object(self.work / "annotated.json")
        self.assertEqual(full["reason"], "PREVIOUS_CLEANUP_UNCONFIRMED")

    def test_prepare_runs_r1_only_codegen_and_gates_measure_independently_of_kani_ready(self):
        row = self.pilot[0]
        setup = {"status": "READY", "profiles": {"annotated": {"status": "READY", "cleanup_safe": True}},
                 "tool": {"status": "COMPLETE"}, "tool_after_build": {}}
        for exit_code, reaped in ((0, True), (1, True), (15, True), (1, False)):
            with self.subTest(exit_code=exit_code, reaped=reaped):
                state = self.work / f"{exit_code}-{reaped}"
                state.mkdir()
                output = state / "github-output"
                run.dump(state / "cbmc-regressions.json", {"outcome": "COMPLETE", "cleanup_safe": True})
                deadline = time.monotonic() + spec.LIMITS["prepare_seconds"]
                std, tool = state / "std", state / "tool"
                argv_seen = []

                def annotated_prepare(state, _std, _tool, _request, end, *, annotated_only):
                    self.assertTrue(annotated_only)
                    self.assertEqual(end, deadline - spec.RANK_PREFLIGHT["window_seconds"])
                    run.dump(state / "setup.json", setup)

                def supervisor(argv, *, cwd, env, directory, deadline, **_kwargs):
                    argv_seen.append(argv)
                    self.assertEqual(argv, job.prior.concrete_argv(row["codegen_argv"], tool=tool, std=std, work=cwd))
                    self.assertEqual(argv.count("--only-codegen"), 1)
                    self.assertEqual(env["RUSTFLAGS"], row["env"]["RUSTFLAGS"])
                    self.assertTrue(cwd.is_relative_to(state / "setup" / "rank-preflight"))
                    self.assertLess(deadline - time.monotonic(), row["phase_seconds"]["codegen"] + 1)
                    directory.mkdir(parents=True)
                    (directory / "stderr.log").write_text("synthetic failure details" if exit_code else "")
                    if exit_code == 0:
                        symtab = cwd / "core.symtab.out"
                        symtab.write_bytes(b"symtab")
                        (cwd / "core.out").write_bytes(b"linked goto")
                        metadata = fixture.metadata(row) | {"goto_file": str(symtab)}
                        run.dump(cwd / "core.kani-metadata.json", {"proof_harnesses": [metadata]})
                    return {"status": "COMPLETED", "exit_code": exit_code,
                            "stop_reason": "TIMEOUT" if exit_code == 15 else "EXITED",
                            "reaped": reaped, "remaining_processes": [] if reaped else [1234],
                            "sampler_valid": True, "stdout_complete": True, "stderr_complete": True}

                with (patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}),
                      patch.object(base, "prepare", side_effect=annotated_prepare),
                      patch.object(base, "checkout", side_effect=lambda _std, pin, _end: {"commit": pin[0]}),
                      patch.object(job.shared, "identity", return_value={"commit": row["stdlib"][0]}),
                      patch.object(base.supervisor, "run", side_effect=supervisor)):
                    if reaped:
                        job.prepare(state, std, tool, self.request, deadline)
                    else:
                        with self.assertRaisesRegex(run.RunError, "cleanup was not confirmed"):
                            job.prepare(state, std, tool, self.request, deadline)
                self.assertEqual(len(argv_seen), 1)
                self.assertIn("kani_ready=true\n", output.read_text())
                self.assertEqual("rank_preflight_cleanup_unsafe=true\n" in output.read_text(), not reaped)
                preflight = base.read_object(state / job.PREFLIGHT_RECEIPT)
                self.assertEqual(preflight["phases"]["codegen"]["exit_code"], exit_code)
                self.assertEqual(preflight["std_before"]["commit"], row["stdlib"][0])
                if reaped:
                    self.assertEqual(preflight["std_restored"]["commit"], self.full["stdlib"][0])
                    self.assertFalse((state / "setup/rank-preflight").exists())
                if exit_code != 0:
                    self.assertEqual(preflight["outcome"], "ERROR")
                    self.assertIn("synthetic failure details", preflight["phases"]["codegen"]["stderr_tail"])
                    for rank_row in self.request["ranks"]:
                        rank = base.read_object(state / (rank_row["id"] + ".json"))
                        self.assertEqual((rank["outcome"], rank["reason"]), ("ERROR", "RANK_PREFLIGHT_FAILED"))
                        self.assertEqual(rank["cbmc"]["verdict"], "NOT_RUN")
                    self.assertFalse((state / "annotated.json").exists())
                if not reaped:
                    with self.assertRaisesRegex(ValueError, "cleanup was not confirmed"):
                        job.rank_preflight_ready(state, self.request)
                    continue

                ready = job.rank_preflight_ready(state, self.request)
                self.assertEqual(ready, exit_code == 0)
                if ready:
                    self.assertEqual(preflight["outcome"], "COMPLETE")
                    self.assertFalse(any((state / (rank["id"] + ".json")).exists()
                                         for rank in self.request["ranks"]))
                calls = []

                def execute(_state, _std, _tool, row, _request, _setup, _binary, _end):
                    calls.append(row["id"])
                    result = job.new_root(row) | {"outcome": "COMPLETE"}
                    result["cbmc"]["verdict"] = "SUCCESS"
                    run.dump(state / (row["id"] + ".json"), result)
                    return result

                run.dump(state / "kani-regressions.json", {"outcome": "COMPLETE", "cleanup_safe": True})
                run.dump(state / "cbmc-build.json", {"outcome": "COMPLETE", "cleanup_safe": True,
                                                    "binaries": {"candidate": {}}})
                with (patch.object(base, "attest", return_value={"binaries": {}}),
                      patch.object(job.tool_attestation, "_runtime_identity", return_value={}),
                      patch.object(job, "execute", side_effect=execute)):
                    if ready:
                        job.measure(state, std, tool, deadline, self.request)
                    else:
                        with self.assertRaisesRegex(ValueError, "did not match every expected SUCCESS"):
                            job.measure(state, std, tool, deadline, self.request)
                expected = [rank["id"] for rank in self.request["ranks"]] if ready else []
                self.assertEqual(calls, [*expected, "annotated"])
                trigger = {"synthetic": True}
                run.dump(state / "trigger.json", trigger)
                job.finish(state, trigger, deadline)
                summary = base.read_object(state / "artifact/SUMMARY.json")
                self.assertEqual(summary["stages"]["rank-preflight"], "COMPLETE" if ready else "ERROR")
                self.assertIn(job.PREFLIGHT_RECEIPT, base.read_object(state / "artifact/index.json")["members"])

    def test_missing_partial_or_wrong_preflight_receipt_does_not_admit_ranks(self):
        path = self.work / job.PREFLIGHT_RECEIPT
        self.assertFalse(job.rank_preflight_ready(self.work, self.request))
        match = {key: self.pilot[0][key] for key in ("id", "source_run", "cfg", "stdlib")}
        match.update(outcome="COMPLETE", cleanup_safe=True, phases={"codegen": {"accepted_exit": True}})
        for bad in (None, [], match | {"outcome": "RUNNING"}, match | {"phases": None},
                    match | {"cfg": self.pilot[1]["cfg"]}, match | {"stdlib": self.full["stdlib"]},
                    match | {"phases": {"codegen": {"accepted_exit": 1}}}):
            with self.subTest(bad=bad):
                run.dump(path, bad)
                self.assertFalse(job.rank_preflight_ready(self.work, self.request))

    def test_verdict_distinguishes_native_reachability_from_failures_and_partial_capture(self):
        row = self.pilot[0]
        native = fixture.native_output(row)
        native.insert(1, {"messageText": "Starting Bounded Model Checking"})
        native.insert(2, {"messageText": "Runtime Symex: 0.5s"})
        capture = self.work / "stdout"
        deadline = time.monotonic() + 5

        def project(complete=True):
            capture.write_text(json.dumps(native, indent=2))
            return evidence.cbmc(capture, row, None, 10, complete, deadline)

        result = project()
        self.assertEqual((result["native_verdict"], result["verdict"]), ("FAILURE", "SUCCESS"))
        self.assertEqual(result["progress"]["metrics"]["first_marker_by_kind"]["symex_seconds"]["text"], "Runtime Symex: 0.5s")
        self.assertEqual(project(complete=False)["inventory_status"], "INCOMPLETE_CAPTURE")
        native[-2]["result"][1]["status"] = "FAILURE"
        self.assertEqual(project()["verdict"], "FAILURE")
        native[-2]["result"][1]["status"] = "SUCCESS"
        native[-2]["result"][0]["status"] = "SUCCESS"
        self.assertEqual(project()["verdict"], "UNKNOWN")
        native[-2]["result"] = None
        self.assertEqual(project()["inventory_status"], "INVENTORY_ERROR")

    def test_full_uses_one_1200_second_cbmc_and_projects_timeout(self):
        row = self.full
        record = job.new_root(row)
        stock = record["stock_tools"] = {}
        for name in ("goto_instrument", "cbmc"):
            path = self.work / name
            path.write_text(name)
            stock[name] = goto.file_identity(path)
        values = {f"<{name}>": str(self.work / name) for name in ("after", "library", "defined", "cbmc-input")}
        values.update({"<goto-instrument>": stock["goto_instrument"]["path"], "<cbmc>": stock["cbmc"]["path"]})
        after = Path(values["<after>"])
        after.write_text("candidate")
        base.snapshot(after, record, "after", True)
        phases = []

        def phase(record, path, name, argv, work, env, deadline, **kwargs):
            phases.append(name)
            if name != "cbmc":
                Path(argv[-1]).write_text(name)
                return
            self.assertEqual(kwargs["seconds"], 1200)
            capture = work / "phases/cbmc/stdout.log"
            capture.parent.mkdir(parents=True)
            capture.write_text('[\n  {\n    "messageText": "Starting Bounded Model Checking"\n  },\n')
            record["phases"][name].update(accepted_exit=False, exit_code=15, primary_stop_reason="TIMEOUT",
                                         wall_seconds=1200, peak_rss_kib=12345,
                                         stdout_sha256=goto.file_identity(capture)["sha256"])
            raise base.PhaseStopped("TIMEOUT")

        def project(record, path, name, work, env, deadline, action, args, seconds, **_kwargs):
            phases.append(name)
            source, profile, scope, code, complete = args
            self.assertEqual((profile, scope, code, complete), ("annotated", "bound", 15, False))
            return evidence.cbmc(source, row, scope, code, complete, deadline)

        with patch.object(base, "phase", side_effect=phase), patch.object(job.patch, "evidence_phase", side_effect=project):
            job.solve(record, self.work / "root.json", row, self.request, self.work, {},
                      time.monotonic() + 1800, values, "bound")
        self.assertEqual(phases, ["add_library", "undefined_functions", "rewrite_backedges", "cbmc", "project"])
        result = job.summarize(record)
        self.assertEqual((result["verdict"], result["cbmc_stop_reason"], result["progress"]),
                         ("UNKNOWN", "TIMEOUT", "SYMEX"))
        self.assertEqual(result["cbmc_peak_rss_kib"], 12345)

    def test_finish_keeps_rank_result_if_full_is_interrupted(self):
        trigger = {"synthetic": True}
        run.dump(self.work / "trigger.json", trigger)
        rank, full = job.new_root(self.pilot[0]), job.new_root(self.full)
        rank.update(outcome="COMPLETE")
        rank["cbmc"]["verdict"] = "SUCCESS"
        run.dump(self.work / "r1.json", rank)
        run.dump(self.work / "annotated.json", full)
        job.finish(self.work, trigger, time.monotonic() + 600)
        reports = base.read_object(self.work / "artifact/SUMMARY.json")["roots"]
        self.assertEqual((reports[0]["verdict"], reports[1]["outcome"], reports[-1]["outcome"]),
                         ("SUCCESS", "NOT_RUN", "PARTIAL"))
        self.assertIn("r1.json", base.read_object(self.work / "artifact/index.json")["members"])
