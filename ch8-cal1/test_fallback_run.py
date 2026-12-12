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
from test_fallback_binding import LOOP_FN, PATHS, properties
from test_fallback_request import SLOT_PROFILES
import test_results as fixtures

SLOT_SECONDS = 205
STEP = SLOT_SECONDS + 10
# Setup receipt of a ready job: discovery and the leaf reference both passed.
READY = {"status": "READY", "leaf_reference": {"state": "APPLICABLE"}}
# The write-set inspector serves Check rows only, which this package does not run; its reviewed path is exercised
# on a synthetic Check of `insert_tail` in place of the first slot.
ASSIGNS = {"id": "insert_tail.assigns.1", "class": "assigns", "status": "SUCCESS",
           "description": "Check that *sift is assignable",
           "location": f"{PATHS['smallsort.rs']}:742:13 in function insert_tail",
           "source_coordinate": {"byte_start": 900, "byte_end": 901}}
CHECK_ROW = copy.deepcopy(spec.ROSTER[3]) | {
    "id": "synthetic_insert_tail_check", "slot": "SYNTHETIC-CHECK", "role": "Check", "check": "insert_tail",
    "replace": [], "require_assigns": True, "loop_contract": None, "inspect_write_set": True,
    "selector": spec.PREFIX + "n9n10_leaf_r9_check", "covers": [spec.FALLBACK_INPUT_COVERS[0]]}


def row_properties(row):
    """The frozen anchors and loop properties of a row; a Check also reports its write set."""
    return properties(row) + ([ASSIGNS] if row["role"] == "Check" else [])


def verbose_commands(row):
    """The verbose Kani commands of one Original root: goto-cc, the loop contract pass when the row has one, CBMC."""
    lines = ["[Kani] Running: `goto-cc --function root_fn model.c -o work/root.out`"]
    if (row.get("loop_contract") or {}).get("mode", "absent") != "absent":
        lines.append("[Kani] Running: `goto-instrument --dfcc root_fn --no-malloc-may-fail --apply-loop-contracts "
                     "--loop-contracts-no-unwind --disable-loop-contracts-side-effect-check work/root.out "
                     "work/root.out`")
    return lines + ["[Kani] Running: `cbmc --object-bits 12 work/root.out --verbosity 9 --json-ui`"]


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
        self.boundaries = {"epoch": 1000, "setup_deadline": 4600, "slots_deadline": 5460,
                           "verify_deadline": 5580, "goto_deadline": 6480, "finalize_deadline": 6840,
                           "reserved_until": 6960, "job_deadline": 8200}
        (self.state / "epoch").write_text("1000")
        # The GOTO inspector is disabled for every row; its reviewed path is exercised on a copy whose first row,
        # the r = 9 leaf, requests it.
        self.inspect_request = copy.deepcopy(self.request)
        self.inspect_request["roster"][0] = copy.deepcopy(CHECK_ROW)
        self.inspect_request["argv"][CHECK_ROW["id"]] = spec.argv_template(CHECK_ROW)
        self.inspect_request["slot_env"][CHECK_ROW["id"]] = self.request["slot_env"][spec.ROSTER[3]["id"]]
        self.inspect_slots = run.expected_slots(self.inspect_request)
        # No real std checkout exists here; each slot observes the contract that its cfg set activates.
        observe = patch.object(run, "observe_contract", side_effect=lambda std, cfg: spec.contract_for(cfg))
        observe.start()
        self.addCleanup(observe.stop)
        # Slot launches select the overlay of their row; no real std checkout exists here.
        git = patch.object(spec, "git", return_value="")
        self.git = git.start()
        self.addCleanup(git.stop)

    def list_entries(self, profile="loop", *, filler=True):
        """The module registrations of the profile and, with `filler`, other SmallSort harnesses up to the
        expected counts; the filler is the same under both cfg sets."""
        frozen = spec.PROFILES[profile]
        entries = [
            {"kind": kind, "selector": spec.PREFIX + name, "file": "verify/fallback_n8/n9_n10.rs"}
            for kind, names in (("contract-harnesses", frozen["contract"]), ("standard-harnesses", frozen["ordinary"]))
            for name in sorted(names)
        ]
        if filler:
            for kind, expected in spec.EXPECTED_SMALLSORT.items():
                entries += [{"kind": kind, "selector": f"{spec.VERIFY_PREFIX}other::{kind[:8]}_{n}",
                             "file": "verify/other.rs"} for n in range(expected)]
        return entries + [{"kind": "standard-harnesses", "selector": "ptr::verify::unrelated", "file": "ptr.rs"}]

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
                                     "KANI_JOBS": "complete", "KANI_FLAGS": "--cbmc-args --unwind 1",
                                     "KANI_ARGS": "--no-default-checks"}):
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
                self.assertEqual(invoke.call_args.args[0], spec.concrete_argv(
                    self.request["argv"][key], tool=self.tool, std=self.std, work=directory))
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
                # Each slot builds with its own cfg set: the probe cfg, plus the loop cfgs of its kind.
                flags = actual["env"].get("RUSTFLAGS")
                self.assertEqual(flags, " ".join(f"--cfg={name}" for name in row["cfg"]))
                self.assertEqual(flags, self.request["slot_env"][key]["RUSTFLAGS"])
                self.assertTrue(flags.startswith("--cfg=kani_smallsort_fallback_n9_n10"))
                self.assertEqual({name: actual["env"].get(name) for name in self.request["slot_env"][key]},
                                 self.request["slot_env"][key])
                # Every frozen key is recorded, an absent one as `None`.
                self.assertEqual(set(record["env"]), set(spec.ENV_KEYS))
                self.assertEqual((record["env"]["RUSTFLAGS"], record["env"]["KANI_FLAGS"], record["env"]["KANI_ARGS"]),
                                 (flags, None, None))
                self.assertEqual(record["overlay"], row["overlay"])
                self.assertEqual((record["contract"], record["gate"]), (row["contract"], row["gate"]))
                self.assertEqual(record["observed_contract"], row["contract"])
                self.assertEqual(record["leaf_reference"]["state"], "APPLICABLE")
                self.assertEqual(record["loop_contract_expected"], row["loop_contract"])
                self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", actual["env"])
                self.assertEqual(actual["env"]["KANI_JOBS"], "1")
                self.assertEqual((actual["deadline"], actual["nominal_kib"], actual["reserve_kib"]),
                                 (2180, 4194304, 2097152))
                self.assertEqual(record["slot_deadline_monotonic"], 2205)
                self.assertEqual(record["outcome"], "RSS_LIMIT")
                self.assertEqual(record["effective_cap_kib"], 5 * 1024**2)
                self.assertIsNone(record["projection"])
                self.assertIn("projection_error", record)

    def test_argv_or_environment_off_the_frozen_request_stops_before_launch(self):
        run.cal2.dump(self.state / "setup.json", READY)
        first = self.slots[0][0]
        for name, change in (("argv", lambda request: request["argv"][first].append("--no-slice-formula")),
                             ("selector", lambda request: request["argv"][first].__setitem__(
                                 20, spec.PREFIX + "n9_fallback_original")),
                             ("env", lambda request: request["slot_env"][first].update(KANI_JOBS="2")),
                             ("cfg", lambda request: request["slot_env"][first].update(
                                 RUSTFLAGS=request["slot_env"]["n10_original_reference"]["RUSTFLAGS"])),
                             ("present flag", lambda request: request["slot_env"][first].update(KANI_FLAGS="")),
                             ("no frozen env", lambda request: request["slot_env"].pop(first))):
            with self.subTest(name=name), tempfile.TemporaryDirectory(dir=self.state) as temp:
                state = Path(temp)
                run.cal2.dump(state / "setup.json", READY)
                request = copy.deepcopy(self.request)
                change(request)
                with patch.object(run.time, "monotonic", return_value=3000), patch.object(spec, "identity"), \
                        patch.object(run.supervisor, "run") as invoke, patch.object(run, "close_measurements") as post:
                    with self.assertRaisesRegex(run.cal2.RunError, "ARGV_OR_ENV_DIFFERS"):
                        run.measure(state, self.std, self.tool, request, self.boundaries)
                invoke.assert_not_called()
                post.assert_not_called()
                for slot in self.slots:
                    record = spec.read(state / "artifact" / "slots" / slot[0] / "receipt.json")
                    self.assertEqual(record["outcome"], "NOT_STARTED")
                    self.assertIn("ARGV_OR_ENV_DIFFERS_FROM_THE_FROZEN_REQUEST", record["reason"])
                self.assertTrue(spec.read(state / "artifact" / "slots" / first / "receipt.json")["mismatch"])

    def test_discovery_checks_both_inventories_selected_and_smallsort_counts(self):
        rows = spec.profile_rows(self.request["roster"], "loop")
        self.assertEqual(rows, self.request["roster"])
        entries = self.list_entries()
        result = run.validate_discovery(entries, rows)
        self.assertEqual((result["check_count"], result["ordinary_count"]), (9, 4))
        self.assertEqual(len(result["module_registrations"]), 13)
        self.assertEqual(result["selected"], [spec.SELECTOR] * 4)
        self.assertEqual((result["overlay"], result["cfg"]), (list(spec.CANDIDATE), spec.CFG_SETS["loop"]))
        self.assertEqual(result["smallsort_registrations"], {"contract-harnesses": 77, "standard-harnesses": 191})
        self.assertEqual((result["smallsort_total"], result["smallsort_matches_expectation"]), (268, True))
        base = run.validate_discovery(self.list_entries("base"), [], "base")
        self.assertEqual((base["check_count"], base["ordinary_count"], base["module_registrations"]), (0, 0, []))
        self.assertEqual(base["smallsort_registrations"], {"contract-harnesses": 68, "standard-harnesses": 187})
        self.assertEqual((base["smallsort_total"], base["smallsort_matches_expectation"], base["cfg"]), (255, True, []))
        # The 255 ordinary registrations are the same with and without the cfg.
        self.assertEqual((result["standard_registrations"], result["standard_sha256"]),
                         (base["standard_registrations"], base["standard_sha256"]))
        self.assertEqual(run.reconcile({"loop": result, "base": base}), {
            "standard_registrations_unchanged": True, "probe_standard_registrations": 255,
            "base_standard_registrations": 255, "base_matches_published_count": True})
        # Another total or another ordinary set is recorded, not fatal: the numbers are what discovery reports.
        fewer = run.validate_discovery(self.list_entries("base", filler=False), [], "base")
        self.assertFalse(fewer["smallsort_matches_expectation"])
        self.assertFalse(run.reconcile({"loop": result, "base": fewer})["standard_registrations_unchanged"])
        wrong_kind = copy.deepcopy(entries)
        wrong_kind[1]["kind"] = "standard-harnesses"
        wrong_selector = copy.deepcopy(entries)
        wrong_selector[1]["selector"] += "_copy"
        wrong_file = copy.deepcopy(entries)
        wrong_file[1]["file"] = "wrong.rs"
        without_original = [item for item in entries if not item["selector"].endswith(spec.ROOT_NAME)]
        for invalid in (entries[1:], entries + [entries[0]], wrong_kind, wrong_selector, wrong_file, without_original):
            with self.assertRaises(ValueError):
                run.validate_discovery(invalid, rows)
        # Without the cfg no probe harness may be registered: a leak of the module is fatal.
        for leaked in (self.list_entries("base") + entries[:1],
                       self.list_entries("base") + [{"kind": "standard-harnesses", "selector": "x::y",
                                                     "file": "verify/fallback_n8/n9_n10.rs"}]):
            with self.assertRaisesRegex(ValueError, "base registrations"):
                run.validate_discovery(leaked, [], "base")
        for invalid_rows in ([dict(rows[0], cfg=[]), *rows[1:]], rows[1:], [dict(rows[0], overlay=list(spec.PROBE)),
                                                                            *rows[1:]]):
            with self.assertRaisesRegex(ValueError, "another overlay, cfg or selector"):
                run.validate_discovery(entries, invalid_rows)

    def test_single_prepare_build_early_preflights_and_both_discoveries(self):
        run.cal2.dump(self.state / "source.json", {"bundle": {"refs_unchanged": True,
                                                              "leaf_reference": spec.leaf_reference_applicability()}})
        child = self.child()

        def compile_mock(*args, **kwargs):
            args[-1]["child"] = child

        def list_mock(std, tool, directory, cfg, *args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            return self.list_entries("loop" if cfg else "base")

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
        # All five compile preflights first, the loop cfg set leading; then the two discoveries.
        self.assertEqual([call.args[0] for call in cleanup.call_args_list], [
            *(scratch / f"{name}-compile" for name in ("loop", "step", "no_suffix", "probe", "base")),
            scratch / "loop-list", scratch / "base-list", scratch])
        build.assert_called_once()
        self.assertEqual(build.call_args.args[0], ["cargo", "build-dev", "--release"])
        self.assertEqual(build.call_args.args[1], {"singleton_kib": 10485760, "reserve_kib": 2097152})
        attest.assert_called_once()
        self.assertEqual(attest.call_args.kwargs["expected_tool"], spec.TOOL)
        self.assertEqual([call.args for call in git.call_args_list],
                         [(self.std, "checkout", "--detach", spec.CANDIDATE[0])] * 7)
        self.assertEqual([call.kwargs for call in git.call_args_list], [{"deadline": 4600}] * 7)
        self.assertEqual([call.kwargs for call in compile_.call_args_list], [
            {"cfg": spec.CFG_SETS[name], "compile_seconds": 180} for name in ("loop", "step", "no_suffix", "probe",
                                                                             "base")])
        self.assertEqual([call.args[2].name for call in compile_.call_args_list],
                         ["loop-compile", "step-compile", "no_suffix-compile", "probe-compile", "base-compile"])
        self.assertEqual([call.args[3] for call in discover.call_args_list], [spec.CFG_SETS["loop"], []])
        self.assertEqual([call.kwargs["expected_rows"] for call in discover.call_args_list],
                         [self.request["roster"], []])
        setup = spec.read(self.state / "setup.json")
        self.assertEqual(setup["status"], "READY")
        self.assertEqual({name: item["status"] for name, item in setup["discovery"].items()},
                         {"loop": "COMPLETE", "base": "COMPLETE"})
        self.assertTrue(all(f"{name}_compile" in setup for name in spec.PROFILES))
        self.assertEqual(setup["leaf_reference"]["state"], "APPLICABLE")
        discovery = spec.read(self.state / "discovery.json")
        self.assertEqual(discovery["status"], "COMPLETE")
        profiles = discovery["profiles"]
        self.assertEqual(set(profiles), {"loop", "base"})
        self.assertEqual((profiles["loop"]["check_count"], profiles["loop"]["ordinary_count"],
                          profiles["loop"]["smallsort_total"]), (9, 4, 268))
        self.assertEqual((profiles["base"]["smallsort_total"], profiles["base"]["selected"]), (255, []))
        self.assertTrue(discovery["reconciliation"]["standard_registrations_unchanged"])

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

        def without_original(std, tool, directory, cfg, *args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            # A probe discovery that misses the ten-element Original composition.
            return [item for item in self.list_entries() if item["selector"] != spec.SELECTOR]

        with self.assertRaisesRegex(ValueError, "loop registrations"):
            self.prepare_with(without_original)
        failure = spec.read(self.state / "error.json")
        self.assertEqual((failure["phase"], failure["receipt"]), ("LOOP_DISCOVERY", "setup.json#/discovery/loop"))
        setup = spec.read(self.state / "setup.json")
        self.assertEqual((setup["status"], setup["discovery"]["loop"]["status"], setup["discovery"]["base"]["status"]),
                         ("SETUP_ERROR", "FAILED", "NOT_STARTED"))

        def base_leak(std, tool, directory, cfg, *args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            # Without the cfg a probe harness is still registered.
            return self.list_entries() if not cfg else self.list_entries("loop")

        with tempfile.TemporaryDirectory(dir=self.state) as temp:
            (Path(temp) / "epoch").write_text("1000")
            with self.assertRaisesRegex(ValueError, "base registrations"):
                self.prepare_with(base_leak, state=Path(temp))
            failure = spec.read(Path(temp) / "error.json")
            self.assertEqual((failure["phase"], failure["receipt"]), ("BASE_DISCOVERY", "setup.json#/discovery/base"))

        def compile_unreaped(*args, **kwargs):
            args[-1]["child"] = child | {"reaped": False, "remaining_processes": [7]}

        def list_ok(std, tool, directory, cfg, *args, **kwargs):
            args[-1].update(child=child, status="COMPLETE")
            return self.list_entries("loop" if cfg else "base")

        with tempfile.TemporaryDirectory(dir=self.state) as temp:
            (Path(temp) / "epoch").write_text("1000")
            with self.assertRaisesRegex(ValueError, "setup cleanup could not be verified"):
                self.prepare_with(list_ok, compile_unreaped, state=Path(temp))
            failure = spec.read(Path(temp) / "error.json")
            self.assertEqual((failure["phase"], failure["receipt"]), ("LOOP_COMPILE_PREFLIGHT", "setup.json#/loop_compile"))

        def step_compile_fails(*args, **kwargs):
            args[-1]["child"] = child
            if kwargs["cfg"] == spec.CFG_SETS["step"]:
                raise run.cal2.RunError("overlay compile preflight failed")

        with tempfile.TemporaryDirectory(dir=self.state) as temp:
            (Path(temp) / "epoch").write_text("1000")
            with self.assertRaisesRegex(run.cal2.RunError, "compile preflight"):
                self.prepare_with(list_ok, step_compile_fails, state=Path(temp))
            failure = spec.read(Path(temp) / "error.json")
            self.assertEqual((failure["phase"], failure["receipt"]), ("STEP_COMPILE_PREFLIGHT", "setup.json#/step_compile"))
            setup = spec.read(Path(temp) / "setup.json")
            self.assertEqual({name: item["status"] for name, item in setup["discovery"].items()},
                             {"loop": "NOT_STARTED", "base": "NOT_STARTED"})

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
        run.cal2.dump(self.state / "setup.json", READY)
        # No slot waits for another: a censored slot leaves the next ones to run; a supervision failure stops all.
        for child, launches, tail in (
            (self.child("TIMEOUT"), 4, None),
            (self.child("RSS_LIMIT"), 4, None),
            (self.child("REAP_UNVERIFIED", reaped=False, remaining_processes=None, primary_stop_reason="TIMEOUT"),
             1, "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"),
            (self.child("SAMPLER_ERROR", sampler_valid=False), 1, "RESOURCE_SUPERVISION_FAILED"),
        ):
            with self.subTest(child=child["stop_reason"]), tempfile.TemporaryDirectory(dir=self.state) as path:
                state = Path(path)
                run.cal2.dump(state / "setup.json", READY)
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
                started = list(range(4)) if tail is None else [0]
                self.assertEqual([call.kwargs["deadline"] for call in identity.call_args_list[::2]],
                                 [4600 + n * STEP for n in started])
                # Each launch checks out and attests the overlay of its own row.
                self.assertEqual([call.args[1] for call in identity.call_args_list[::2]],
                                 [self.slots[n][2][0]["overlay"] for n in started])
                for index, slot in enumerate(self.slots):
                    record = spec.read(state / "artifact" / "slots" / slot[0] / "receipt.json")
                    if index in started:
                        if tail is None:
                            self.assertEqual(record["outcome"], child["stop_reason"])
                        continue
                    self.assertEqual((record["outcome"], record["reason"]), ("NOT_STARTED", tail))
                # The leaf reference of the setup is recorded before any slot.
                gate = spec.read(state / "gate.json")
                self.assertEqual((gate["state"], gate["leaf_reference"]["run_id"], gate["leaf_reference"]["passed"]),
                                 ("LEAF_REFERENCE", "47727523556", 9))
        with patch.object(run.time, "monotonic", return_value=3700.001), patch.object(run.supervisor, "run") as invoke:
            record = run.measure_slot(self.state, self.std, self.tool, self.request, self.slots[0], 3700)
            invoke.assert_not_called()
        self.assertEqual(record["outcome"], "NOT_STARTED")
        self.assertEqual(record["latest_start_monotonic"], 3700)

    def test_wrong_pin_stops_all_before_launch(self):
        run.cal2.dump(self.state / "setup.json", READY)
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
                self.check_failed_control(Path(directory), fast_others=True, **options)

    def check_failed_control(self, state, *, failure_kind="OTHER", diagnostic=None,
                             bad_summary=False, issue=None, index=1, fast_others=False):
        _, _, (row,), _ = self.slots[index]
        self.assertEqual(row["id"], "n10_loop_step_control")
        prefix = "../../std/"
        props = properties(row)
        props.append({"id": f"{row['id']}.overflow.1", "class": "overflow", "status": "SUCCESS",
                      "description": "arithmetic overflow", "location": f"{PATHS['smallsort.rs']}:826:13"})
        checks = [(item["id"], item["status"], item["description"], prefix + item["location"]) for item in props]
        failed_id, failed_location = next((pid, location) for pid, status, _, location in checks if status == "FAILURE")
        failed_file, failed_line = failed_location.split(" in function ")[0].rsplit(":", 2)[:2]
        # The four input covers are reached; the return cover behind the failing step is not.
        cover_ids = [f"test.cover.{n}" for n in range(1, 5)]
        covers = [(pid, "SATISFIED", label, prefix + PATHS["n9_n10.rs"] + ":453:5")
                  for pid, label in zip(cover_ids, row["covers"], strict=True)]
        covers.append(("test.cover.5", "UNSATISFIABLE", spec.RETURN_COVER, prefix + PATHS["n9_n10.rs"] + ":466:5"))
        observations = checks + covers
        regular = [*verbose_commands(row), f"Checking harness {row['selector']}...", "RESULTS:"]
        for ordinal, (pid, status, label, location) in enumerate(observations, 1):
            regular.extend([f"Check {ordinal}: {pid}", f"\t - Status: {status}",
                            f'\t - Description: "{label}"', f"\t - Location: {location}", ""])
        regular.extend(["SUMMARY:", f" ** 1 of {len(checks)} failed", " ** 4 of 5 cover properties satisfied"])
        if diagnostic:
            regular.append(diagnostic)
        regular.extend(["VERIFICATION:- FAILED", "Verification Time: 1.5s", ""])
        harness = fixtures.harness(row["selector"], row["unwind"], "FAILURE")
        harness["attributes"]["verified_stubs"] = ["core::slice::sort::shared::smallsort::insert_tail"]
        harness["has_loop_contracts"] = True
        if failure_kind is None:
            harness.pop("failure_kind")
        else:
            harness["failure_kind"] = failure_kind
        harness["checks"].update(total=len(checks), success=len(checks) - 1, failure=[failed_id])
        harness["covers"].update(total=5, satisfied=cover_ids, unsatisfiable=["test.cover.5"])
        harness["n_properties"] = len(observations)
        harness["failed_properties"][0].update({
            "id": failed_id, "class": "loop_invariant_step",
            "description": next(label for pid, _, label, _ in checks if pid == failed_id),
            "file": os.path.normpath(state / "work" / row["id"] / failed_file), "line": failed_line})
        stock = fixtures.export_document([harness])
        stock["kani_commit"] = spec.TOOL[0]
        stock["summary"].update(checks_total=len(checks), checks_success=len(checks) - 1, covers_total=5,
                                covers_satisfied=4)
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
        run.cal2.dump(state / "setup.json", READY)
        boundaries = run.clocks(state, self.request)
        project = run.project_before_deadline

        def project_control(state, directory, record, deadline):
            # The variants keep the projection worker for the control and skip it for the censored slots, which
            # the first run already projects; this keeps the pins self-test group well inside its window.
            if fast_others and record["id"] != row["id"]:
                raise TimeoutError("synthetic projection skip")
            return project(state, directory, record, deadline)

        with patch.object(spec, "identity"), patch.object(run.supervisor, "run", side_effect=supervise) as invoke, \
                patch.object(run, "project_before_deadline", side_effect=project_control), \
                patch.object(run, "close_measurements") as close:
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
        self.assertEqual([item["id"] for item in summary["controls"]], ["n10_loop_step_control"])
        self.assertEqual(summary["leaf_reference"]["run_id"], "47727523556")
        self.assertFalse(summary["leaf_reference"]["rerun"])
        slot = summary["slots"][index]
        # The driver peaks are published for every started slot, also when the sampler saw no CBMC process.
        self.assertTrue(all({"driver_peak_while_cbmc_kib", "driver_peak_after_cbmc_kib", "driver_after_cbmc_samples",
                             "driver_after_cbmc_reason", "driver_hwm_kib", "driver_processes", "loop_contract",
                             "symex_steps", "leaf_reference"} <= set(row) for row in summary["slots"]))
        self.assertEqual(set(summary["smallsort_discovery"]), {"loop", "base"})
        self.assertIn("discovery_reconciliation", summary)
        self.assertEqual([item["id"] for item in summary["comparison"]["slots"]], spec.SLOT_IDS)
        self.assertFalse(summary["comparison"]["job_reference_usable"])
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
        self.assertEqual(receipt["stock_terminal"]["has_loop_contracts"], True)
        self.assertEqual(receipt.get("regular_analysis_diagnostic"), diagnostic)
        projected = spec.read(artifact / slot["projection"])
        self.assertEqual(projected["stock"]["property_ids"]["checks.failure"], [failed_id])
        self.assertEqual(projected["native_checks"][0]["location"], observations[0][3])
        self.assertEqual([item["outcome"] for i, item in enumerate(summary["slots"]) if i != index], ["TIMEOUT"] * 3)
        if issue is None:
            anchors = receipt["binding"]["native_property_anchors"]
            self.assertEqual(anchors["state"], "COMPLETE")
            self.assertEqual(anchors["anchors"]["expected_failure"]["matches"][0]["id"], failed_id)
            self.assertEqual(anchors["loop_contract"]["state"], "OBSERVED")
            self.assertEqual(slot["loop_contract"]["state"], "OBSERVED")
            self.assertEqual((receipt["binding"]["contract_pass"], slot["loop_contract"]["contract_pass"]),
                             ("LOOP_CONTRACTS", "LOOP_CONTRACTS"))
            self.assertEqual(receipt["binding"]["call_site"]["static"]["line"], 815)
            # The synthetic log binds the commands and reports no havoc unwind, so its absence is counted.
            self.assertEqual(receipt["properties"]["unwind_observations"]["havoc_fill"], 0)
            self.assertEqual(receipt["binding"]["projection_state"], "COMPLETE", receipt["binding"]["gaps"])
            self.assertEqual(slot["havoc_unwind"], "ABSENT")

    def test_receipt_deadline_keeps_rss_outcome_and_marks_late_atomic_commit(self):
        self.check_receipt_deadline()

    def test_after_child_staging_timeout_preserves_rss_cutoff_and_reap(self):
        self.check_receipt_deadline(timeout_phase="AFTER_CHILD")

    def test_final_staging_timeout_preserves_verified_projection_and_covers(self):
        self.check_receipt_deadline(timeout_phase="FINAL")

    def check_receipt_deadline(self, *, timeout_phase=None):
        run.cal2.dump(self.state / "setup.json", READY)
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

    def write_projection_input(self, row, *, missing_cover=False, target="default", change=None, checks=None):
        """Synthetic regular/export pair carrying every frozen anchor of the row, or the given checks instead."""
        selector = row["selector"]
        covers = row["covers"][:-1] if missing_cover else row["covers"]
        checks = (row_properties(row) if checks is None else checks) + [{"id": "n10_count.pointer_dereference.1", "class": "pointer_dereference",
                                         "status": "SUCCESS", "description": "dereference failure: pointer NULL",
                                         "location": f"{PATHS['n9_n10.rs']}:150:31 in function "
                                                     f"{spec.PREFIX}n10_count"}]
        commands = verbose_commands(row) if row.get("loop_contract") else []
        lines = [*commands, f"Checking harness {selector}...", "Starting Bounded Model Checking", "converting SSA",
                 "Solving with CaDiCaL 3.0.0", "123 variables, 456 clauses", "RESULTS:"]
        for i, item in enumerate(checks, 1):
            lines += [f"Check {i}: {item['id']}", f"\t - Status: {item['status']}",
                      f'\t - Description: "{item["description"]}"', f"\t - Location: {item['location']}", ""]
        ids, unsatisfiable, total = [], [], 0
        bypassed = row.get("unsatisfied_covers", [])
        for i, label in enumerate([*covers, *bypassed], 1):
            total += 1
            # Run 47584685289: covers behind a verified stub are reported UNREACHABLE.
            status = "SATISFIED" if label in covers else "UNREACHABLE"
            (ids if status == "SATISFIED" else unsatisfiable).append(f"x.cover.{i}")
            lines += [f"Check {len(checks) + i}: x.cover.{i}", f"\t - Status: {status}", f'\t - Description: "{label}"',
                      f"\t - Location: {PATHS['n9_n10.rs']}:21", ""]
        failed = [item["id"] for item in checks if item["status"] == "FAILURE"]
        lines += ["SUMMARY:", f" ** {len(failed)} of {len(checks)} failed",
                  f" ** {len(ids)} of {total} cover properties satisfied"
                  + (f" ({len(unsatisfiable)} unreachable)" if unsatisfiable else ""),
                  "VERIFICATION:- FAILED" if failed else "VERIFICATION:- SUCCESSFUL", "Verification Time: 1.5s"]
        obs = fixtures.harness(selector, row["unwind"], "FAILURE" if failed else "SUCCESS")
        obs["checks"].update(total=len(checks), success=len(checks) - len(failed), failure=failed)
        obs["covers"].update(total=total, satisfied=ids, unreachable=unsatisfiable)
        obs["n_properties"] = len(checks) + total
        if failed:
            failure = next(item for item in checks if item["status"] == "FAILURE")
            file, line = failure["location"].split(" in function ")[0].rsplit(":", 2)[:2]
            obs["failed_properties"][0].update({"id": failure["id"], "description": failure["description"],
                                                "class": failure["class"],
                                                "file": os.path.normpath(self.state / file), "line": line})
            obs["failure_kind"] = "OTHER"
        if target == "default":
            target = row["check"]
        if target:
            obs["attributes"]["kind"] = {"ProofForContract": {"target_fn": target}}
            obs["contract"] = {"contracted_function_name": "insert_tail_symbol", "recursion_tracker": None}
        obs["attributes"]["stubs"] = copy.deepcopy(row["stubs"])
        obs["attributes"]["verified_stubs"] = list(row["replace"])
        obs["has_loop_contracts"] = (row.get("loop_contract") or {}).get("has_loop_contracts", False)
        if change:
            change(obs)
        stock = fixtures.export_document([obs])
        stock["kani_commit"] = spec.TOOL[0]
        stock["summary"].update(checks_total=len(checks), checks_success=len(checks) - len(failed),
                                covers_total=total, covers_satisfied=len(ids))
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
                        run.cal2.dump(state / "setup.json", READY | {"tool": tool_setup})
                        boundaries = self.boundaries | {"slots_deadline": time.monotonic() + len(self.slots) * STEP + 30}
                        with patch.object(spec, "identity"), self.assertRaisesRegex(run.cal2.RunError, stop):
                            run.measure(state, self.std, self.tool, self.inspect_request, boundaries)
                        receipt = spec.read(receipt_path)
                    else:
                        receipt = run.measure_slot(state, self.std, self.tool, self.inspect_request, slot,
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
                                     [("NOT_STARTED", stop)] * 3)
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
                    first = row_properties(row)[0]
                    self.assertEqual(regular_member["native_checks"][0],
                                     {key: first[key] for key in ("id", "class", "status", "description", "location")})

    def test_fragment_publication_caps_keep_primary_receipt_and_regular_inventory(self):
        key = self.slots[0][0]
        for limits, reason in (({"projection_bytes": 48 * 1024}, "FRAGMENT_SLOT_CAP"),
                               ({"artifact_bytes": 128 * 1024}, "FRAGMENT_JOB_CAP")):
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
            base = run.measure_slot(self.state, self.std, self.tool, self.inspect_request, slot, 2000)
            inspect.assert_called_once()
            primary_size = path.stat().st_size + receipt_path.stat().st_size
            for slack in (150, 0):
                with self.subTest(slack=slack):
                    projection["diagnostic_excerpt"] = ["x" * (cap - primary_size - slack)]
                    inspect.reset_mock()
                    record = run.measure_slot(self.state, self.std, self.tool, self.inspect_request, slot, 2000)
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
                run.cal2.dump(state / "setup.json", READY)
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
        # The synthetic Check, the loop contract and the plain N10 keep the loop call edge unbound.
        check, replace, consumer = CHECK_ROW, self.request["roster"][0], self.request["roster"][3]
        for row in (check, replace, consumer):
            self.write_projection_input(row)
            fully_observed = self.projection(row)
            self.assertEqual(fully_observed["receipt_evidence"]["binding"]["native_property_anchors"]["state"],
                             "COMPLETE")
            # The synthetic log has no verbose commands, so the command binding stays UNKNOWN for all three.
            unbound = fully_observed["receipt_evidence"]["binding"]["unbound_roles"]
            self.assertEqual(fully_observed["receipt_evidence"]["binding"]["state"], "UNKNOWN")
            self.assertEqual([item["role"] for item in unbound], ["call_edge"])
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
            (consumer, "insert_tail", None, "expected ordinary proof"),
            (replace, "default", lambda obs: obs.update(has_loop_contracts=False), "has_loop_contracts"),
            (consumer, "default", lambda obs: obs.update(has_loop_contracts=True), "has_loop_contracts"),
            (self.request["roster"][1], "default", lambda obs: obs.pop("has_loop_contracts"), "has_loop_contracts"),
            (replace, "insert_tail", None, "expected ordinary proof"),
            (replace, "default", lambda obs: obs["resources"].update(verification_time_s=120.5), "120 s acceptance limit"),
        )
        for row, wrong_target, change, error in bad:
            with self.subTest(row=row["id"], error=error):
                self.write_projection_input(row, target=wrong_target, change=change)
                self.assertIn(error, self.projection(row)["reason"])
        original = self.request["roster"][2]
        self.write_projection_input(original, change=lambda obs: obs["attributes"].update(verified_stubs=["stub"]))
        self.assertIn("Replace", self.projection(original)["reason"])

    def test_loop_slot_without_its_one_head_is_rejected_not_judged_on_its_post(self):
        loop, step, no_suffix, reference = self.request["roster"]

        def without(row, *classes, post="SUCCESS"):
            checks = [dict(item) for item in row_properties(row) if item["class"] not in classes]
            for item in checks:
                if item["description"] == "N10_FALLBACK_ORIGINAL_POST":
                    item["status"] = post
            return checks

        every = tuple(spec.LOOP_CLASSES)
        # Run 47744638023: no loop_* property at all and a failed post; then one head class missing each.
        cases = [(loop, without(loop, *every, post="FAILURE"), "FAILED"),
                 (no_suffix, without(no_suffix, *every), "VERIFIED"),
                 (step, without(step, *every), "VERIFIED"),
                 *((loop, without(loop, cls), "VERIFIED") for cls in spec.LOOP_HEAD_CLASSES)]
        for row, checks, native in cases:
            present = sorted({item["class"] for item in checks if item["class"].startswith("loop_")})
            with self.subTest(row=row["id"], present=present):
                self.write_projection_input(row, checks=checks)
                observed = self.projection(row, self.child(exit_code=int(native == "FAILED")))
                self.assertEqual(observed["outcome"], "REJECTED", observed.get("reason"))
                self.assertTrue(observed["reason"].startswith("LOOP_CONTRACT_HEAD_NOT_BOUND"), observed["reason"])
                self.assertFalse(observed["expectation_matches"])
                rejection = observed["receipt_evidence"]["loop_head_rejection"]
                self.assertEqual((rejection["native_verdict"], rejection["head"]["state"]), (native, "NOT_BOUND"))
        # The head at another instance or in a closure copy of the body does not bind either.
        for function in (LOOP_FN.replace("<u64,", "<u32,"), LOOP_FN + "::{closure#2}"):
            checks = [dict(item, id=item["id"].replace(LOOP_FN, function),
                           location=item["location"].replace(LOOP_FN, function))
                      if item["class"].startswith("loop_") else item for item in row_properties(loop)]
            with self.subTest(function=function):
                self.write_projection_input(loop, checks=checks)
                self.assertEqual(self.projection(loop)["outcome"], "REJECTED")
        # With the head bound, a failed step of the positive slot stays FAILED, judged on the loop contract.
        checks = row_properties(loop)
        next(item for item in checks if item["class"] == "loop_invariant_step")["status"] = "FAILURE"
        self.write_projection_input(loop, checks=checks)
        observed = self.projection(loop, self.child(exit_code=1))
        self.assertEqual((observed["outcome"], observed["expectation_matches"]), ("FAILED", False))
        self.assertIsNone(observed["receipt_evidence"]["loop_head_rejection"])
        # An inventory that disagrees with the export proves no missing head: that error stands, no REJECTED.
        self.write_projection_input(loop, checks=without(loop, *every),
                                    change=lambda obs: obs["checks"].update(
                                        success=obs["checks"]["total"] - 1,
                                        unreachable=["n10_count.pointer_dereference.1"]))
        observed = self.projection(loop)
        self.assertNotEqual(observed["outcome"], "REJECTED")
        self.assertIn("disagree", observed["reason"])
        self.assertIsNone(observed["receipt_evidence"]["loop_head_rejection"])
        # The bound head among other annotated loops is REJECTED with its own reason.
        checks = row_properties(loop) + [dict(item, id=item["id"].replace(LOOP_FN, LOOP_FN + "::{closure#2}"),
                                              description=item["description"][:-2] + ".7")
                                         for item in row_properties(loop) if item["class"].startswith("loop_")]
        self.write_projection_input(loop, checks=checks)
        observed = self.projection(loop)
        self.assertEqual(observed["outcome"], "REJECTED")
        self.assertTrue(observed["reason"].startswith("LOOP_CONTRACT_HEADS_NOT_UNIQUE"), observed["reason"])
        # The plain reference has no head to bind; a censored loop slot keeps its technical outcome.
        self.write_projection_input(reference)
        self.assertEqual(self.projection(reference)["outcome"], "VERIFIED")
        self.write_projection_input(loop, checks=without(loop, *every))
        self.assertEqual(self.projection(loop, self.child("TIMEOUT"))["outcome"], "TIMEOUT")

    def test_finish_indexes_the_goto_profile_and_reports_the_patched_kani(self):
        folder = self.state / "artifact" / "profiles" / "loop"
        folder.mkdir(parents=True)
        members = ("binary-before.json", "binary-after.json", "text-before.json", "text-after.json", "dfcc-log.json")
        for name in members:
            (folder / name).write_text("{}\n")
        observed = {"q1_before_dfcc": "ALL_THREE_ON_ACTUAL_LATCH", "q2_after_dfcc": "LOOP_INSTRUMENTED",
                    "q3_called_instance": "UNIQUE_DIRECT_INSTANCE", "q1_reader_check": {"state": "CONSISTENT"},
                    "q1_detail": {"actual_latches_with_all_three": 1}, "q2_detail": {"called_instances": []}}
        run.cal2.dump(folder / "receipt.json", {"status": "COMPLETE", "observations": observed,
                                                "metadata": {"has_loop_contracts": True},
                                                "files": {"before": {"sha256": "a" * 64, "bytes": 1, "path": "x"}}})
        run.cal2.dump(self.state / "goto.json", {"status": "COMPLETE", "profiles": {"loop": "COMPLETE"}})
        run.cal2.dump(self.state / "source.json", {"kani_patch": {"commit": spec.TOOL[0], "tree": spec.TOOL[1],
                                                                  "loop_contracts_blob": "b" * 40}})
        report.finish(self.state, self.request)
        artifact = self.state / "artifact"
        summary = spec.read(artifact / "SUMMARY.json")
        goto = summary["goto_binding"]
        self.assertEqual((goto["status"], goto["gates_slots"], goto["profiles"][0]["status"]),
                         ("COMPLETE", False, "COMPLETE"))
        self.assertTrue(all(value["matches"] for value in goto["profiles"][0]["expectations"].values()))
        self.assertEqual(goto["profiles"][0]["files"], {"before": {"sha256": "a" * 64, "bytes": 1}})
        self.assertEqual(summary["kani"]["applied"], {"commit": spec.TOOL[0], "tree": spec.TOOL[1],
                                                      "loop_contracts_blob": "b" * 40})
        self.assertEqual((summary["kani"]["stock"], summary["kani"]["patched"]),
                         (list(spec.STOCK_TOOL), list(spec.TOOL)))
        index = spec.read(artifact / "index.json")
        self.assertEqual(sorted(name for name in index["members"] if name.startswith("profiles/")),
                         sorted(f"profiles/loop/{name}" for name in (*members, "receipt.json")))
        self.assertIn("goto.json", index["members"])
        self.assertEqual((index["tool"], index["stock_tool"]), (list(spec.TOOL), list(spec.STOCK_TOOL)))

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
        # Four mandatory receipts and the request take about 110 KB; the 120 KB projection does not fit.
        with patch.dict(spec.LIMITS, {"artifact_bytes": 200000}):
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
        self.assertEqual([item["outcome"] for item in summary["slots"]], ["NOT_STARTED"] * 2 + ["TIMEOUT"] + ["NOT_STARTED"])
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
        # Every anchor, the five loop contract properties and the extra dereference check.
        self.assertEqual(projection["receipt_evidence"]["properties"]["checks_observed"], len(row["anchors"]) + 6)
        self.assertEqual(projection["receipt_evidence"]["binding"]["native_property_anchors"]["loop_contract"]
                         ["state"], "OBSERVED")

    def test_leaf_reference_applies_only_to_the_leaves_contract_and_profile(self):
        request = self.request
        for row in request["roster"]:
            record = {"observed_contract": copy.deepcopy(row["contract"])}
            state = run.leaf_reference_state(record, row, request)
            self.assertEqual((state["state"], state["problems"], state["run_id"]), ("APPLICABLE", [], "47727523556"))
            self.assertEqual(state["added_cfg"], sorted(set(row["cfg"]) - {spec.PROBE_CFG}))
        loop = request["roster"][0]
        published = copy.deepcopy(spec.STANDARD_CONTRACT)
        for name, record, row, reason in (
                ("published contract", {"observed_contract": published}, loop, "not the leaves' contract"),
                ("edited clause", {"observed_contract": dict(loop["contract"], sha256="0" * 64)}, loop,
                 "not the leaves' contract"),
                ("unobserved", {"observed_contract": {"error": "OSError"}}, loop, "not the leaves' contract"),
                ("missing", {}, loop, "not the leaves' contract"),
                ("other replace", None, dict(loop, replace=["core::slice::sort::shared::pivot::insert_tail"]),
                 "another target"),
                ("other unwind", None, dict(loop, unwind=40), "another target"),
                ("other object bits", None, dict(loop, object_bits=11), "another target"),
                ("controls cfg", None, dict(loop, cfg=[*loop["cfg"], "kani_smallsort_controls"]), "loop cfgs"),
                ("no probe cfg", None, dict(loop, cfg=["kani_smallsort_insert_loop_invariant"]), "loop cfgs")):
            with self.subTest(name=name):
                record = record if record is not None else {"observed_contract": copy.deepcopy(row["contract"])}
                state = run.leaf_reference_state(record, row, request)
                self.assertEqual(state["state"], "PROBLEM")
                self.assertTrue(any(reason in item for item in state["problems"]), state["problems"])
        for name, change in (("closed gate", lambda ref: ref["gate"].update(state="CLOSED")),
                             ("eight leaves", lambda ref: ref["leaves"].pop()),
                             ("failed leaf", lambda ref: ref["leaves"][3].update(outcome="FAILED")),
                             ("mismatched leaf", lambda ref: ref["leaves"][0].update(expectation_matches=False))):
            with self.subTest(name=name):
                changed = copy.deepcopy(request)
                change(changed["leaf_reference"])
                state = run.leaf_reference_state({"observed_contract": copy.deepcopy(loop["contract"])}, loop, changed)
                self.assertIn("the referenced leaf gate is not open on r = 1..9", state["problems"])
        self.assertEqual(run.leaf_reference_state({}, CHECK_ROW, request)["state"], "NOT_REQUIRED")

    def test_slot_off_the_leaf_reference_is_not_started_and_the_others_run(self):
        run.cal2.dump(self.state / "setup.json", READY)
        published = copy.deepcopy(spec.STANDARD_CONTRACT)

        def observe(std, cfg):
            # The step control's checkout activates another contract than the leaves checked.
            return published if spec.STEP_CFG in cfg else spec.contract_for(cfg)

        with patch.object(run.time, "monotonic", return_value=3000), patch.object(spec, "identity"), \
                patch.object(run, "observe_contract", side_effect=observe), \
                patch.object(run.supervisor, "run", return_value=self.child("TIMEOUT")) as invoke, \
                patch.object(run, "project_before_deadline", side_effect=TimeoutError), \
                patch.object(run, "close_measurements") as post, patch.object(run, "remove_scratch"):
            run.measure(self.state, self.std, self.tool, self.request, self.boundaries)
        post.assert_called_once()
        self.assertEqual([call.kwargs["directory"].name for call in invoke.call_args_list],
                         ["n10_loop_invariant", "n10_loop_no_suffix", "n10_original_reference"])
        record = spec.read(self.state / "artifact" / "slots" / "n10_loop_step_control" / "receipt.json")
        self.assertEqual(record["outcome"], "NOT_STARTED")
        self.assertTrue(record["reason"].startswith("LEAF_REFERENCE_NOT_APPLICABLE: "), record["reason"])
        self.assertEqual(record["leaf_reference"]["state"], "PROBLEM")
        self.assertNotIn("stop_campaign", record)
        report.finish(self.state, self.request)
        summary = spec.read(self.state / "artifact" / "SUMMARY.json")
        self.assertEqual([row["leaf_reference"] for row in summary["slots"]],
                         ["APPLICABLE", "PROBLEM", "APPLICABLE", "APPLICABLE"])
        self.assertIn("gate.json", spec.read(self.state / "artifact" / "index.json")["members"])

    def test_measure_requires_the_setup_leaf_reference(self):
        for setup in ({"status": "READY"}, {"status": "READY", "leaf_reference": {"state": "PROBLEM"}},
                      {"status": "SETUP_ERROR", "leaf_reference": {"state": "APPLICABLE"}}):
            with self.subTest(setup=setup), tempfile.TemporaryDirectory(dir=self.state) as temp:
                run.cal2.dump(Path(temp) / "setup.json", setup)
                with patch.object(run.supervisor, "run") as invoke, \
                        self.assertRaisesRegex(ValueError, "leaf reference"):
                    run.measure(Path(temp), self.std, self.tool, self.request, self.boundaries)
                invoke.assert_not_called()

    def test_comparison_uses_the_job_reference_when_it_completed(self):
        baseline = self.request["baseline"]
        slots = [{"id": row["id"], "outcome": "VERIFIED", "expectation_matches": True,
                  "loop_contract": {"expected": row["loop_contract"]["mode"], "state": "OBSERVED"},
                  "verification_seconds": 10.0 * (index + 1), "wall_seconds": 60.0, "peak_rss_kib": 2000000,
                  "cbmc_peak_rss_kib": 1000000, "driver_hwm_kib": 1500000, "symex_seconds": 4.0,
                  "symex_steps": 100000 * (index + 1), "ssa_seconds": 0.5, "compile_seconds": 30.0,
                  "first_cnf_by_stream": {"stdout": {"variables": 400000 * (index + 1), "clauses": 900000}}}
                 for index, row in enumerate(self.request["roster"])]
        stock, unbound = self.request["stock_reference"], self.request["unbound_loop_run"]
        compared = report.comparison(slots, baseline, stock, unbound)
        self.assertEqual((compared["job_reference"], compared["job_reference_usable"]),
                         ("n10_original_reference", True))
        # Patched against stock Kani on the plain N10 of the same package, and every slot against the unbound loop.
        self.assertEqual(compared["patched_reference_against_stock"]["ratio"]["symex_steps"],
                         round(400000 / stock["symex_steps"], 4))
        self.assertEqual(compared["slots"][0]["ratio_to_unbound_loop_run_47744638023"]["first_cnf"],
                         round(400000 / unbound["first_cnf"][0], 4))
        self.assertEqual(compared["slots"][0]["against"], "JOB_REFERENCE")
        self.assertEqual(compared["slots"][0]["ratio"]["verification_seconds"], 0.25)
        self.assertEqual(compared["slots"][0]["ratio"]["first_cnf"], 0.25)
        self.assertEqual(compared["slots"][3]["ratio"]["symex_steps"], 1.0)
        # Without a completed reference in the job, the same plain N10 on stock Kani (run 47744638023) is the base.
        slots[3].update(outcome="TIMEOUT", expectation_matches=False)
        fallback = report.comparison(slots, baseline, stock, unbound)
        self.assertEqual((fallback["job_reference_usable"], fallback["slots"][0]["against"]),
                         (False, "STOCK_RUN_47744638023"))
        self.assertEqual(fallback["slots"][0]["ratio"]["symex_steps"], round(100000 / stock["symex_steps"], 4))
        self.assertEqual(fallback["slots"][0]["ratio"]["first_cnf"], round(400000 / stock["first_cnf"][0], 4))
        self.assertEqual(fallback["patched_reference_against_stock"]["usable"], False)
        slots[0].update(verification_seconds=None, first_cnf_by_stream={})
        missing = report.comparison(slots, baseline, stock, unbound)["slots"][0]
        self.assertEqual((missing["ratio"]["verification_seconds"], missing["ratio"]["first_cnf"]), (None, None))
        self.assertEqual(report.marker_numbers({"streams": {"stdout": {"first_marker_by_kind": {"vcc": {
            "text": "Generated 21861 VCC(s), 3644 remaining after simplification"}}}}}, "vcc"), [21861, 3644])
        self.assertIsNone(report.marker_numbers({}, "symex_steps"))
