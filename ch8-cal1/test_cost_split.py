# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Synthetic checks for the cost split schema, binding, phase receipts and job wiring."""

from contextlib import ExitStack
import copy
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import cost_split_evidence as evidence
import cost_split_request as spec
import cost_split_run as job
import fallback_request as prior
import run


def metadata(row):
    source = row["source_run"]
    return {"mangled_name": source["harness_symbol"].replace("<crate-disambiguator>", "iJswguF8PHc"),
            "pretty_name": "core::" + source["selector"], "original_file": "/checkout/std/" + source["file"],
            "contract": None, "has_loop_contracts": row["expected_has_loop_contracts"],
            "attributes": {"kind": "Proof", "unwind_value": 36, "stubs": [], "verified_stubs": row["replace"]}}


def native_output(row):
    props = []
    for i, anchor in enumerate(row["anchors"]):
        binding = f"KANI_CHECK_ID_synthetic_{i}"
        loc = {"file": f"/src/{anchor['file']}", "line": str(anchor["lines"][0])}
        props.extend([{"property": f"helper.reachability_check.{i}", "description": binding,
                       "status": "FAILURE", "sourceLocation": loc},
                      {"property": f"helper.assertion.{i}", "description": f"[{binding}] " +
                       (anchor["description"] or anchor["marker"]), "status": "SUCCESS", "sourceLocation": loc}])
    for i, (name, expected) in enumerate(row["covers"].items()):
        props.append({"property": f"helper.cover.{i}", "description": name,
                      "status": "FAILURE" if expected == "SATISFIED" else "SUCCESS",
                      "sourceLocation": {"file": "n10_cost_split.rs", "line": str(49 + i)}})
    return [{"program": "CBMC 6.11.0"}, {"result": props}, {"cProverStatus": "failure"}]


class CostSplitTests(unittest.TestCase):
    def setUp(self):
        self.request = spec.load()
        self.fixed, self.symbolic = self.request["slots"]

    def test_source_run_is_bound_to_each_exact_root(self):
        for row in (self.fixed, self.symbolic, self.request["diagnostic"]):
            meta = metadata(row)
            self.assertEqual(job.validate_metadata(meta, row), meta["mangled_name"])
        for bad in (metadata(self.symbolic), metadata(self.request["diagnostic"]),
                    metadata(self.fixed) | {"mangled_name": None}):
            with self.assertRaisesRegex(ValueError, "source_run.harness_symbol"):
                job.validate_metadata(bad, self.fixed)

    def test_missing_or_wrong_replace_does_not_pass(self):
        for value in (None, [], ["insert_tail"], ["core::different::insert_tail"], "insert_tail"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "Replace"):
                meta = metadata(self.fixed)
                meta["attributes"]["verified_stubs"] = value
                job.validate_metadata(meta, self.fixed)

    def test_frozen_argv_and_phase_order(self):
        for row in self.request["slots"]:
            argv = row["codegen_argv"]
            self.assertEqual(argv[argv.index("--harness") + 1], row["source_run"]["selector"])
            self.assertIn("--only-codegen", argv)
            self.assertIn("--keep-temps", argv)
            self.assertNotIn("--export-json", argv)
            self.assertEqual(row["phase_order"], list(spec.PAIR_PHASES))
        plain, loop = (self.request["phase_argv"][name] for name in ("dfcc_plain", "dfcc_loop"))
        self.assertEqual([token for token in loop[:-1] if token not in spec.DFCC_LOOP], plain[:-1])
        self.assertEqual((plain[-2], loop[-2]), ("<before>", "<before>"))
        self.assertNotEqual(plain[-1], loop[-1])
        self.assertEqual(spec.LIMITS["group_kib"], 4194304)
        self.assertEqual(spec.LIMITS["cold_wall_seconds"], 480)
        self.assertEqual(spec.LIMITS["diagnostic_dfcc_kib"], 12 * 1024 ** 2)
        self.assertEqual(spec.LIMITS["reserve_kib"], 2 * 1024 ** 2)
        self.assertEqual(spec.CBMC_ARGV[-3:], ["--verbosity", "8", "--json-ui"])
        self.assertEqual(spec.LIMITS["cbmc_stdout_bytes"], 1536 * spec.MIB)

    def test_success_and_covers_use_native_statuses(self):
        for row in (self.fixed, self.symbolic):
            result = evidence.property_inventory(native_output(row), 10, row)
            self.assertTrue(result["matched"])
            self.assertEqual(result["assertion_failure_count"], 0)
            self.assertEqual(result["exit_code"], 10)
        native = native_output(self.fixed)
        native[1]["result"][-2]["status"] = "UNREACHABLE"
        self.assertTrue(evidence.property_inventory(native, 10, self.fixed)["matched"])

    def test_cbmc_exit_10_requires_complete_capture_through_pair(self):
        for complete, expected in ((True, "MATCHED"), (False, "PHASE_FAILED")):
            with self.subTest(complete=complete), tempfile.TemporaryDirectory() as temp:
                work = Path(temp)
                record = {"files": {}, "phases": {}, "started_monotonic": time.monotonic(), "cleanup_safe": True}
                values = {f"<{name}>": str(work / name) for name in
                          ("library", "defined", "cbmc-input", "cbmc", "goto-instrument")}
                messages = [{"messageText": text} for text in
                            ("Runtime Symex: 1.5s", "size of program expression: 12 steps",
                             "Generated 9 VCC(s), 4 remaining after simplification", "converting SSA",
                             "Runtime Convert SSA: 0.5s", "50 variables, 80 clauses")]
                native = native_output(self.fixed)
                for prop in native[1]["result"]:
                    if prop["status"] == "FAILURE":
                        prop["trace"] = [{"stepType": "assignment", "value": {"data": "trace data"}}]
                stdout = json.dumps(messages + native, indent=2).encode()

                def child(argv, *, directory, stdout_cap_bytes, **_kw):
                    directory.mkdir(parents=True)
                    name = directory.name
                    if name == "cbmc":
                        self.assertEqual(stdout_cap_bytes, 1536 * spec.MIB)
                        (directory / "stdout.log").write_bytes(stdout)
                    elif name == "project":
                        exit_code, accepted = argv[-3].split(":")
                        data = evidence.project(Path(argv[-5]), argv[-4], int(exit_code), accepted == "True",
                                                time.monotonic() + 3)
                        job.run.dump(Path(argv[-1]), data)
                    else:
                        Path(argv[-1]).write_bytes(b"goto fixture")
                    return {"status": "COMPLETED", "stop_reason": "EXITED",
                            "exit_code": 10 if name == "cbmc" else 0,
                            "reaped": True, "remaining_processes": [], "sampler_valid": True,
                            "stdout_complete": complete or name != "cbmc", "stderr_complete": True,
                            "stdout_eof": True, "stdout_bytes": len(stdout),
                            "stdout_total_bytes": len(stdout) + (0 if complete else 4096)}

                deadline = time.monotonic() + 15
                with patch.object(job, "dfcc"), patch.object(job.supervisor, "run", side_effect=child):
                    args = (record, work / "receipt.json", work, {}, deadline, deadline, self.fixed, values, self.request)
                    if complete:
                        self.assertEqual(job.pair(*args), expected)
                    else:
                        with self.assertRaisesRegex(job.PhaseStopped, "exit 10"):
                            job.pair(*args)
                projected = record["cbmc_evidence"]
                self.assertGreater(projected["trace_projection"]["arrays_skipped"], 1)
                self.assertEqual(projected["progress"]["unobserved_cost_metrics"], [])
                self.assertEqual(projected["progress"]["metrics"]["first_cnf"]["clauses"], 80)
                self.assertEqual(projected["inventory"] is not None, complete)
                self.assertEqual(record["phases"]["cbmc"]["stdout_bytes"], len(stdout))
                self.assertEqual(record["phases"]["cbmc"]["stdout_total_bytes"], len(stdout) + (0 if complete else 4096))

    def test_malformed_or_nonterminal_cbmc_is_rejected(self):
        data = native_output(self.fixed)
        for bad in (None, {}, data[:-1], [None, *data], data[:1] + [{"result": None}, data[-1]],
                    [data[0], data[1], data[1], data[-1]]):
            with self.subTest(bad=type(bad)), self.assertRaises(ValueError):
                evidence.property_inventory(bad, 10, self.fixed)
        with self.assertRaises(ValueError):
            evidence.property_inventory(data, 0, self.fixed)

    def test_native_failures_and_wrong_targets_do_not_match(self):
        for mutation in ("FAILURE", "UNKNOWN", "WRONG_SOURCE", "UNREACHED", "MISSING_REACH", "WRONG_COVER"):
            with self.subTest(mutation=mutation):
                data = copy.deepcopy(native_output(self.fixed))
                props = data[1]["result"]
                if mutation in ("FAILURE", "UNKNOWN"):
                    props[1]["status"] = mutation
                elif mutation == "WRONG_SOURCE":
                    props[1]["sourceLocation"]["file"] = "n10_loop.rs"
                elif mutation == "UNREACHED":
                    props[0]["status"] = "SUCCESS"
                elif mutation == "MISSING_REACH":
                    del props[0]
                else:
                    props[-1]["status"] = "SUCCESS"
                self.assertFalse(evidence.property_inventory(data, 10, self.fixed)["matched"])

    def test_partial_cbmc_projection_preserves_observed_progress(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "stdout.log"
            self.assertIsNone(evidence.project(raw, "fixed", -15, False, time.monotonic() + 3)["progress"])
            raw.write_bytes(b'[\n  {\n    "messageText": "Runtime Symex: 1.5s",\n    "messageText": "5 variables')
            result = evidence.project(raw, "fixed", -15, False, time.monotonic() + 3)
            self.assertIsNone(result["inventory"])
            self.assertEqual(result["progress"]["last_phase"], "SYMEX")
            marker = result["progress"]["metrics"]["first_marker_by_kind"]["symex_seconds"]
            self.assertEqual(marker["source_json_line"], 3)
            malformed = evidence.project(raw, "fixed", 10, True, time.monotonic() + 3)
            self.assertIsNone(malformed["inventory"])
            self.assertIn("inventory_error", malformed)

    def test_trace_larger_than_projection_cap_is_skipped_in_bounded_chunks(self):
        native = native_output(self.symbolic)
        failure = native[1]["result"][0]
        failure["trace"] = [
            {"value": {"data": "x" * (evidence.CBMC_BUFFER_BYTES * 2) + '\n        ]\n'}},
            {"messageText": "warning: ignoring forall inside the discarded trace"},
        ]
        native.insert(-1, {"messageText": "Runtime Symex: 2.5s"})
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "stdout.log"
            document = json.dumps(native, indent=2)
            raw.write_text(document)
            with patch.dict(spec.LIMITS, cbmc_projected_bytes=16 * 1024):
                result = evidence.project(raw, "symbolic", 10, True, time.monotonic() + 3)
            self.assertTrue(result["inventory"]["matched"])
            self.assertGreater(result["trace_projection"]["bytes_skipped"], 2 * evidence.CBMC_BUFFER_BYTES)
            self.assertEqual(result["trace_projection"]["arrays_skipped"], 1)
            self.assertFalse(result["progress"]["ignored_quantifier"])
            marker = result["progress"]["metrics"]["first_marker_by_kind"]["symex_seconds"]
            self.assertEqual(marker["source_json_line"], document[:document.index('"messageText": "Runtime')].count("\n") + 1)

    def test_incomplete_trace_or_wrong_boundary_keeps_metrics_and_rejects_inventory(self):
        message = {"messageText": "Runtime Symex: 1.5s"}
        native = native_output(self.fixed)
        native[1]["result"][0]["trace"] = [{"value": 9}]
        raw_json = json.dumps([message] + native, indent=2)
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "stdout.log"
            for contents, error in ((raw_json.split('            "value": 9\n')[0], "unterminated"),
                                    (raw_json.replace("        ]\n", "      ]\n", 1), "boundary")):
                with self.subTest(error=error):
                    raw.write_text(contents)
                    result = evidence.project(raw, "fixed", 10, True, time.monotonic() + 3)
                    self.assertIsNone(result["inventory"])
                    self.assertIn(error, result["scan_error"])
                    self.assertEqual(result["progress"]["last_phase"], "SYMEX")
                    self.assertEqual(result["trace_projection"]["arrays_skipped"], 0)

    def test_dfcc_same_input_and_censored_second_variant(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            receipt = work / "receipt.json"
            before = work / "before.out"
            before.write_bytes(b"same binary")
            plain, after = work / "plain.out", work / "after.out"
            record = {"files": {"before": job.goto.file_identity(before)}, "cleanup_safe": True,
                      "binding": {"called": ["loop"]}, "phases": {}}
            values = {"<before>": str(before), "<plain>": str(plain), "<after>": str(after), "<harness>": "annotated"}
            deadline = time.monotonic() + 10

            def phase(record, _receipt, name, argv, *_args):
                self.assertEqual(Path(argv[-2]).read_bytes(), b"same binary")
                record["phases"][name] = {"stop_reason": "EXITED" if name == "dfcc_plain" else "RSS_LIMIT",
                                           "exit_code": 0 if name == "dfcc_plain" else -15}
                if name == "dfcc_loop":
                    raise job.PhaseStopped("RSS_LIMIT")
                plain.write_bytes(b"transformed")

            observed = {"input": {"sha256": "", "bytes": 11}, "functions": []}

            def analyze(*_args):
                return observed | {"input": job.goto.file_identity(plain)}

            with patch.object(job, "phase", side_effect=phase), patch.object(job, "analyze", side_effect=analyze):
                output = work / spec.ANNOTATED_OUTPUT
                result = job.annotated(record, receipt, work, {}, deadline, self.request["diagnostic"],
                                       values, self.request, output)
            self.assertEqual(result, "DIAGNOSTIC_CENSORED")
            self.assertEqual(record["dfcc_inputs"]["dfcc_plain"], record["dfcc_inputs"]["dfcc_loop"])
            self.assertEqual(record["phases"]["dfcc_loop"]["exit_code"], -15)
            self.assertNotIn("after", record["files"])
            self.assertFalse(output.exists())

    def test_dfcc_timeline_keeps_target_boundaries_and_samples_swap_separately(self):
        telemetry = job.DfccTelemetry("target", 100)
        sample = {"rss_kib": 401, "records": [{"pid": 7, "start_id": 1, "rss": 401, "swap_kib": 11}],
                  "verifier_pids": [], "phase": "goto-instrument"}
        telemetry.stdout_line(b"Instrumenting 'target_closure'\n", 101)
        telemetry.observe(sample, 102)
        telemetry.stdout_line(b"Instrumenting 'target'\n", 103)
        telemetry.stdout_line(b"N10 DFCC inference_begin unrelated\n", 104)
        telemetry.stdout_line(b"N10 DFCC inference_begin target\n", 105)
        telemetry.observe(sample | {"rss_kib": 500}, 106)
        telemetry.observe(sample | {"pid_records_skipped": 1, "rss_kib": 501}, 107)
        telemetry.stdout_line(b"N10 DFCC inference_end target\n", 108)
        telemetry.stdout_line(b"Instrumenting 'next'\n", 109)
        data = telemetry.dfcc_publication()
        self.assertEqual(data["stages"]["startup"]["peak_rss_kib"], 401)
        self.assertEqual(data["stages"]["target_function"]["at_seconds"], 3)
        self.assertEqual(data["stages"]["inference_begin"],
                         {"at_seconds": 5, "samples": 2, "peak_rss_kib": 501})
        self.assertEqual(data["stages"]["inference_end"]["at_seconds"], 8)
        self.assertEqual(data["private_group_swap_kib"],
                         {"peak_kib": 11, "complete_samples": 2, "incomplete_samples": 1})

    def test_completed_dfcc_retains_and_indexes_output_at_bound_instance(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            work = state / "work"
            work.mkdir()
            row = self.request["diagnostic"]
            receipt = state / "receipts/annotated/receipt.json"
            output = state / "retained" / row["retained_output"]
            values = {f"<{name}>": str(work / name) for name in ("before", "plain", "after")}
            values["<harness>"] = "annotated"
            before = Path(values["<before>"])
            before.write_bytes(b"annotated")
            record = {"id": "annotated", "files": {"before": job.goto.file_identity(before)},
                      "cleanup_safe": True, "binding": {"called": ["loop"]}, "phases": {}}

            def phase(_record, _receipt, name, argv, *_args):
                Path(argv[-1]).write_bytes(name.encode())

            def analyze(_record, _receipt, name, _work, _env, _deadline, binary, *_args):
                props = [{"class": cls} for cls in prior.LOOP_HEAD_CLASSES] if name == "inspect_loop" else []
                return {"input": job.goto.file_identity(binary),
                        "functions": [{"function": "loop", "loop_properties": props}]}

            deadline = time.monotonic() + 300
            with patch.object(job, "phase", side_effect=phase), patch.object(job, "analyze", side_effect=analyze):
                record["outcome"] = job.annotated(record, receipt, work, {}, deadline, row, values, self.request, output)
            self.assertEqual(record["outcome"], "DIAGNOSTIC_COMPLETE")
            self.assertEqual(output.read_bytes(), b"dfcc_loop")
            job.cleanup(work, deadline)
            trigger = {"commit": "test"}
            job.run.dump(state / "trigger.json", trigger)
            job.run.dump(receipt, {"id": "annotated", "outcome": "RUNNING"})
            job.finish(state, trigger, self.request, deadline)
            binary = state / "artifact" / row["retained_output"]
            self.assertFalse(binary.exists())
            job.run.dump(receipt, record)
            job.finish(state, trigger, self.request, deadline)
            members = job.read_object(state / "artifact/index.json")["members"]
            self.assertEqual(members[row["retained_output"]]["sha256"], record["files"]["after"]["sha256"])
            binary.write_bytes(b"wrong output")
            with self.assertRaisesRegex(ValueError, "retained DFCC output identity mismatch"):
                job.finish(state, trigger, self.request, deadline)

    def test_dfcc_rejects_mutated_input(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            before = work / "before.out"
            before.write_bytes(b"original")
            record = {"files": {"before": job.goto.file_identity(before)}}
            values = {"<before>": str(before), "<plain>": str(work / "plain.out")}
            with patch.object(job, "phase", side_effect=lambda *_args: before.write_bytes(b"modified")):
                with self.assertRaisesRegex(ValueError, "modified its input"):
                    job.dfcc(record, work / "receipt.json", "dfcc_plain", work, {}, time.monotonic() + 3,
                             values, self.request, "plain")

    def test_finish_preserves_interrupted_and_not_run(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            trigger = {"commit": "test"}
            run.dump(state / "trigger.json", trigger)
            run.dump(state / "receipts/fixed/receipt.json",
                     {"id": "fixed", "outcome": "RUNNING", "phases": {"codegen": {"exit_code": None}}})
            job.finish(state, trigger, self.request, time.monotonic() + 300)
            artifact = state / "artifact"
            summary = json.loads((artifact / "SUMMARY.json").read_text())
            self.assertEqual([row["outcome"] for row in summary["slots"]], ["PARTIAL", "NOT_RUN"])
            self.assertEqual(summary["diagnostic"]["outcome"], "NOT_RUN")
            manifest = json.loads((artifact / "index.json").read_text())
            for name, pin in manifest["members"].items():
                self.assertEqual(job.goto.file_identity(artifact / name)["sha256"], pin["sha256"])

    def test_diagnostic_admission_after_pair_setup_failure(self):
        clean = {"status": "COMPLETED", "stop_reason": "EXITED", "exit_code": 0,
                 "reaped": True, "remaining_processes": []}
        tool = {"binaries": {name: {"path": name} for name in ("goto_cc", "goto_instrument", "cbmc")}}
        cases = (("PAIR_COMPILE", clean | {"exit_code": 1}, True),
                 ("PAIR_DISCOVERY", clean, True),
                 ("PAIR_COMPILE", clean | {"stop_reason": "TIMEOUT", "exit_code": -15}, True),
                 ("PAIR_COMPILE", clean | {"reaped": False, "remaining_processes": [123]}, False),
                 ("PAIR_COMPILE", None, False),
                 ("ANNOTATED_COMPILE", clean | {"exit_code": 1}, False))
        for stage, failed_child, admitted in cases:
            with self.subTest(stage=stage, child=failed_child), tempfile.TemporaryDirectory() as temp, ExitStack() as patches:
                state = Path(temp)
                run.dump(state / "source.json", {"status": "COMPLETE",
                                                 "overlay": {"status": "APPLICABLE", "leaf_reference": {}}})
                events = []
                deadline = time.monotonic() + 120

                def compile_profile(_std, _tool, _directory, _request, _deadline, _opts, journal, *, cfg, **_kw):
                    phase = "PAIR_COMPILE" if cfg == spec.PAIR_CFG else "ANNOTATED_COMPILE"
                    events.append(phase)
                    if phase == stage:
                        if failed_child is not None:
                            journal["child"] = failed_child
                        raise run.RunError(f"{phase} failed")
                    journal["child"] = clean

                def discover(_std, _tool, _directory, cfg, _deadline, _opts, journal, *, expected_rows):
                    pair = cfg == spec.PAIR_CFG
                    events.append("PAIR_DISCOVERY" if pair else "ANNOTATED_DISCOVERY")
                    journal["child"] = clean
                    if pair:
                        return []  # Reaped discovery with a mismatched exact roster.
                    return [{"kind": kind, "selector": prior.PREFIX + name}
                            for kind, names in (("standard-harnesses", prior.PROFILES["loop"]["ordinary"]),
                                                ("contract-harnesses", prior.PROFILES["loop"]["contract"]))
                            for name in sorted(names)]

                for module, name, kwargs in (
                    (job.shared, "identity", {"return_value": {"sha": "synthetic"}}),
                    (job, "checkout", {"return_value": {"sha": "synthetic"}}),
                    (job, "attest", {"return_value": tool}),
                    (job.tool_attestation, "_runtime_identity", {"side_effect": lambda record: record}),
                    (job.fallback_run, "smallsort_counts", {"return_value": prior.EXPECTED_PROBE_SMALLSORT}),
                    (run, "setup_child", {"return_value": clean}),
                    (run, "require_setup_child", {}),
                    (run, "compile_overlay", {"side_effect": compile_profile}),
                    (run, "list_one", {"side_effect": discover}),
                ):
                    patches.enter_context(patch.object(module, name, **kwargs))
                out = patches.enter_context(patch.object(run, "output"))
                execute = patches.enter_context(patch.object(
                    job, "execute", return_value={"cleanup_safe": True, "outcome": "DIAGNOSTIC_COMPLETE"}))
                with self.assertRaisesRegex(run.RunError if "COMPILE" in stage else ValueError,
                                            "failed|registrations differ"):
                    job.prepare(state, state, state, self.request, deadline)
                setup = job.read_object(state / "setup.json")
                self.assertEqual(setup["status"], "SETUP_ERROR")
                self.assertEqual(setup["phase"], stage)
                self.assertEqual(events[:2], ["ANNOTATED_COMPILE", "ANNOTATED_DISCOVERY"]
                                 if stage.startswith("PAIR") else ["ANNOTATED_COMPILE"])
                with self.assertRaisesRegex(ValueError, "setup did not reach READY"):
                    job.measure(state, state, state, self.request, {})
                execute.assert_not_called()
                if admitted:
                    out.assert_called_once_with("annotated_ready", "true")
                    self.assertEqual(setup["profiles"]["annotated"]["status"], "READY")
                    self.assertEqual(setup["profiles"]["pair"]["status"], "FAILED")
                    self.assertFalse((state / "attestation.json").exists())
                    job.diagnostic(state, state, state, self.request, deadline)
                    self.assertEqual(execute.call_args.args[3]["id"], "annotated")
                    replay = job.read_object(state / "diagnostic-attestation.json")
                    self.assertEqual(replay["status"], "COMPLETE")
                    self.assertIn("tool_before", replay)
                else:
                    out.assert_not_called()
                    with self.assertRaisesRegex(ValueError, "cleanup unavailable"):
                        job.diagnostic(state, state, state, self.request, deadline)
                    execute.assert_not_called()
                    receipt = job.read_object(state / "receipts/annotated/receipt.json")
                    self.assertEqual(receipt["outcome"], "NOT_RUN")

    def test_diagnostic_requires_terminal_attestation_when_pair_was_admitted(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(job, "execute") as execute:
            state = Path(temp)
            readiness = {"status": "READY", "cleanup_safe": True}
            run.dump(state / "setup.json", {"status": "READY", "profiles": {"annotated": readiness, "pair": readiness}})
            for receipt in (None, {"status": None}, {"status": "FAILED"}, {"status": "RUNNING"}):
                with self.subTest(receipt=receipt):
                    run.dump(state / "attestation.json", receipt)
                    with self.assertRaises(ValueError):
                        job.diagnostic(state, state, state, self.request, time.monotonic() + 120)
                    self.assertEqual(job.read_object(state / "receipts/annotated/receipt.json")["outcome"], "NOT_RUN")
            execute.assert_not_called()

    def test_diagnostic_rejects_runtime_drift_after_failed_pair_setup(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(job, "execute") as execute, patch.object(
                job, "attest", return_value={"pin": "different"}), patch.object(
                job.tool_attestation, "_runtime_identity", side_effect=lambda record: record):
            state = Path(temp)
            run.dump(state / "setup.json",
                     {"profiles": {"annotated": {"status": "READY", "cleanup_safe": True},
                                   "pair": {"status": "FAILED", "cleanup_safe": True}},
                      "tool": {"pin": "frozen"}})
            with self.assertRaisesRegex(ValueError, "tool identity drift after failed pair setup"):
                job.diagnostic(state, state, state, self.request, time.monotonic() + 120)
            execute.assert_not_called()
            receipt = job.read_object(state / "receipts/annotated/receipt.json")
            self.assertEqual(receipt["outcome"], "NOT_RUN")

    def test_historical_job_windows(self):
        limits = spec.LIMITS
        self.assertEqual(limits["phase_seconds"]["cbmc"], 360)
        self.assertEqual(limits["phase_seconds"]["project"], 90)
        self.assertEqual(limits["diagnostic_loop_seconds"], 1200)
        self.assertLessEqual(spec.boundaries()["finalize"] + limits["reserve_seconds"], limits["job_seconds"])
