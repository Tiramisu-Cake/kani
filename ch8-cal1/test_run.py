"""Offline CAL1 request, trigger, argv, partition and fallback tests."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

import report
import request as spec
import results
import run
import setup_diagnostics
import tool_attestation as tool


DARWIN_SLOTS = {
    "NET-U8-N08": 300, "NET-U8-N09": 300, "batch-auto": 600, "batch-jobs1": 600,
    "NET-N25": 480, "NET-U64-N13": 720, "MERGE-N32": 780, "GEN-N16-SMALL": 720,
}
DARWIN_EXCLUDED = ["S13-N13", "S13-N17", "S13-N32-R", "NET-U64-N32", "GEN-N16-WIDE"]


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.frozen = spec.load()

    def test_pins_and_all_slot_windows(self):
        self.assertEqual(self.frozen["tool"], list(spec.TOOL))
        self.assertEqual(sum(spec.WINDOWS["Darwin"].values()), 55 * 60)
        self.assertEqual(len(run.expected_slots(self.frozen, "Linux")), 6)
        self.assertEqual(sum(row[3] for row in run.expected_slots(self.frozen, "Linux")), 72 * 60)
        darwin_slots = run.expected_slots(self.frozen, "Darwin")
        self.assertEqual([(key, seconds) for key, _, _, seconds in darwin_slots], list(DARWIN_SLOTS.items()))
        self.assertEqual(sum(row[3] for row in darwin_slots), 75 * 60)
        self.assertEqual([row["id"] for row in self.frozen["darwin_excluded"]], DARWIN_EXCLUDED)

    def test_frozen_ab_profiles_differ_only_in_declared_dimension(self):
        slots = run.expected_slots(self.frozen, "Linux")
        self.assertEqual([slot[0] for slot in slots], list(spec.WINDOWS["Linux"]))
        self.assertEqual(len({slot[0] for slot in slots}), 6)
        darwin = {row["id"]: row for row in spec.darwin_registrations(self.frozen)}
        for key, mode, rows, seconds in slots:
            self.assertEqual(mode, "singleton")
            self.assertEqual(len(rows), 1)
            self.assertEqual(seconds, rows[0]["seconds"])
            if key in spec.BATCH_ROOTS:
                self.assertEqual(rows[0], darwin[key])
        for offset, varying, original in ((2, "object_bits", "S13-N13"), (4, "cfg", "MERGE-N32")):
            arms = slots[offset:offset + 2]
            rows = [arm[2][0] for arm in arms]
            self.assertEqual(rows[0] | {"id": original}, darwin[original])
            self.assertEqual({key for key in rows[0] if rows[0][key] != rows[1][key]}, {"id", varying})
            argvs = []
            for key, mode, roots, _ in arms:
                directory = Path("/runner/work") / key
                argv = run.verify_argv(Path("/root/std"), Path("/root/tool"), directory, roots, self.frozen, mode)
                self.assertIn("--jobs=1", argv)
                self.assertIn("--exact", argv)
                self.assertIn("--no-assert-contracts", argv)
                self.assertNotIn("uninit-checks", argv)
                self.assertNotIn("validity-checks", argv)
                argvs.append([value.replace(str(directory), "SLOT") for value in argv])
            delta = [(a, b) for a, b in zip(*argvs) if a != b]
            self.assertEqual(delta, [("12", "11")] if varying == "object_bits" else [])
        darwin_slots = run.expected_slots(self.frozen, "Darwin")
        for key, mode, rows, _ in darwin_slots:
            self.assertEqual(rows, [darwin[name] for name in (spec.BATCH_ROOTS if mode == key else [key])])
        self.assertTrue(all(row["cfg"] == spec.CFG and row["object_bits"] == 12
                            for _, _, rows, _ in darwin_slots for row in rows))

    def test_altered_pin_and_selector_rejected(self):
        for key, value in (("tool", ["1" * 40, "2" * 40]), ("base", ["3" * 40, "4" * 40]),
                           ("overlay", [spec.OVERLAY[0], "4" * 40]), ("cal1_overlay", [spec.CAL1_OVERLAY[0], "4" * 40]),
                           ("overlay_bundle_sha256", "4" * 64)):
            with tempfile.TemporaryDirectory() as test_path:
                here = Path(test_path)
                run.dump(here / "CI-REQUEST.json", self.frozen | {key: value})
                with self.assertRaisesRegex(ValueError, "frozen request mismatch"):
                    spec.load(here, verify_bundle=False)
        for field, invalid in (("selector", spec.PREFIX + "cal1::unexpected"), ("id", "EXTRA-SLOT"),
                               ("cfg", [*spec.CFG, "unexpected"]), ("object_bits", 10), ("unwind", 99)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as test_path:
                here = Path(test_path)
                bad = deepcopy(self.frozen)
                bad["roster"]["Linux"][2][field] = invalid
                run.dump(here / "CI-REQUEST.json", bad)
                with self.assertRaisesRegex(ValueError, "frozen roster mismatch"):
                    spec.load(here, verify_bundle=False)
        with tempfile.TemporaryDirectory() as test_path:
            here = Path(test_path)
            bad = deepcopy(self.frozen)
            bad["roster"]["Darwin"][2:4] = reversed(bad["roster"]["Darwin"][2:4])
            run.dump(here / "CI-REQUEST.json", bad)
            with self.assertRaisesRegex(ValueError, "frozen roster mismatch for Darwin"):
                spec.load(here, verify_bundle=False)
            bad = deepcopy(self.frozen)
            bad["darwin_excluded"][0]["selector"] = spec.PREFIX + "cal1::unexpected"
            run.dump(here / "CI-REQUEST.json", bad)
            with self.assertRaisesRegex(ValueError, "frozen Darwin exclusions mismatch"):
                spec.load(here, verify_bundle=False)
        with tempfile.TemporaryDirectory() as test_path:
            here = Path(test_path)
            run.dump(here / "CI-REQUEST.json", self.frozen)
            (here / "std-overlay.bundle").write_bytes(b"other bundle")
            with self.assertRaisesRegex(ValueError, "bundle digest mismatch"):
                spec.load(here)

    def test_full_event_and_sole_parent_guard(self):
        with tempfile.TemporaryDirectory() as test_path:
            event_path = Path(test_path) / "event.json"
            sha = "4" * 40
            env = {"GITHUB_REPOSITORY": spec.FORK, "GITHUB_EVENT_NAME": "push", "GITHUB_REF": spec.REF,
                   "GITHUB_SHA": sha, "GITHUB_EVENT_PATH": str(event_path), "GITHUB_RUN_ID": "1",
                   "GITHUB_RUN_ATTEMPT": "1"}
            run.dump(event_path, {"after": sha, "ref": spec.REF, "before": spec.TRIGGER_PARENT,
                                  "repository": {"full_name": spec.FORK}, "deleted": False})
            with patch.object(spec, "git", side_effect=[f"{sha} {spec.TRIGGER_PARENT}", "5" * 40]), \
                    patch.object(spec, "identity", return_value={"commit": sha}):
                self.assertEqual(spec.check_trigger(env=env)["parent"], spec.TRIGGER_PARENT)
            for update in ({"GITHUB_REF": "refs/heads/uninit-ci/ch8-q-pilot-v11"},
                           {"GITHUB_EVENT_NAME": "workflow_dispatch"}, {"GITHUB_REPOSITORY": "model-checking/kani"}):
                with self.assertRaisesRegex(ValueError, "exact-ref guard"):
                    spec.check_trigger(env=env | update)
            with self.assertRaisesRegex(ValueError, "first run attempt"):
                spec.check_trigger(env=env | {"GITHUB_RUN_ATTEMPT": "2"})
            with patch.object(spec, "git", return_value=f"{sha} {spec.TRIGGER_PARENT}"):
                with self.assertRaisesRegex(ValueError, "trigger SHA"):
                    spec.check_trigger(env=env | {"GITHUB_SHA": "6" * 40})
            with patch.object(spec, "git", return_value=f"{sha} {spec.TRIGGER_PARENT} {'a' * 40}"):
                with self.assertRaisesRegex(ValueError, "sole commit parent"):
                    spec.check_trigger(env=env)

    def test_identical_batch_argv_except_jobs_and_isolated_paths(self):
        pair = self.frozen["roster"]["Darwin"][:2]
        base = Path("/runner-temp/slot")
        arguments = []
        for mode in ("batch-auto", "batch-jobs1"):
            argv = run.verify_argv(Path("/repo/std"), Path("/repo/tool"), base, pair, self.frozen, mode)
            self.assertEqual(argv[-3:], ["--cbmc-args", "--object-bits", "12"])
            self.assertIn("--output-format=terse", argv)
            self.assertEqual([argv[i + 1] for i, item in enumerate(argv) if item == "--harness"],
                             [row["selector"] for row in pair])
            arguments.append([x for x in argv if x != "-j" and not x.startswith("--jobs=")])
        self.assertEqual(arguments[0], arguments[1])
        with patch.dict(os.environ, {"RUSTFLAGS": "BAD", "CARGO_ENCODED_RUSTFLAGS": "BAD", "KANI_JOBS": "8"}):
            bare = run.frozen_env(base, spec.CFG)
            serial = run.frozen_env(base, spec.CFG, 1)
            self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", bare)
            self.assertNotIn("KANI_JOBS", bare)
            self.assertEqual(bare["RUSTFLAGS"], "--cfg=kani_smallsort_cal1")
            self.assertEqual(serial["KANI_JOBS"], "1")
            with patch.object(run.supervisor, "run") as supervised:
                run.invoke(["synthetic"], spec.LIMITS["Linux"], cwd=base, directory=base, deadline=1200,
                           cfg=spec.CFG, cargo_verbose=True)
                self.assertEqual(supervised.call_args.kwargs["env"], bare | {"CARGO_TERM_VERBOSE": "true"})

    def test_ordered_scenario_is_organizer_ceiling_partition(self):
        roster = spec.darwin_registrations(self.frozen)
        base = [{"kind": "standard-harnesses", "selector": f"old_{i}", "file": "a"} for i in range(13)]
        fresh = [{"kind": "contract-harnesses" if row["check"] else "standard-harnesses",
                  "selector": row["selector"], "file": "b"} for row in roster]
        extra = {"kind": "contract-harnesses", "selector": "provider_only", "file": "c"}
        overlay = base[:3] + fresh + base[3:] + [extra]
        included, excluded = run.scenario(base, overlay, roster)
        self.assertEqual(excluded, [extra])
        self.assertEqual(len(included), 24)
        self.assertEqual(list(report.placements(included).values()), [index // 6 + 1 for index in range(24)])
        with self.assertRaisesRegex(ValueError, "exact selector missing, ambiguous or wrong kind"):
            run.scenario(base, overlay + [fresh[0]], roster)
        with self.assertRaisesRegex(ValueError, "removed"):
            run.scenario(base, overlay[1:], roster)

    def test_deadline_and_batch_admission(self):
        self.assertTrue(run.can_start(400, 300, now=90))
        self.assertFalse(run.can_start(400, 300, now=90.1))
        picks = {key: {"outcome": "VERIFIED", "projection_complete": True,
                       "child": {"wall_seconds": 10, "peak_rss_kib": spec.GIB_KIB}}
                 for key in spec.BATCH_ROOTS}
        memory = {"available_kib": 7 * spec.GIB_KIB, "pressure": "CLEAR"}
        self.assertIsNone(run.batch_admission(picks, spec.LIMITS["Darwin"], self.frozen, memory))
        memory["available_kib"] //= 2
        self.assertIsNotNone(run.batch_admission(picks, spec.LIMITS["Darwin"], self.frozen, memory))
        picks[spec.BATCH_ROOTS[0]]["outcome"] = "TIMEOUT"
        self.assertIn("Fewer than two", run.batch_admission(picks, spec.LIMITS["Darwin"], self.frozen, memory))

    def test_darwin_plan_fits_after_full_setup_with_latest_start_headroom(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            epoch = 1000
            (state / "epoch").write_text(str(epoch))
            run.dump(state / "setup.json", {"status": "READY"})
            now = epoch + 65 * 60
            launched = []
            measure_slot = run.measure_slot

            def invoke(argv, opts, *, directory, deadline, **kwargs):
                nonlocal now
                key = directory.name
                launched.append(key)
                self.assertEqual(deadline, now + DARWIN_SLOTS[key] - 5)
                now += DARWIN_SLOTS[key]
                return {"status": "COMPLETED", "stop_reason": "EXITED", "reaped": True, "sampler_valid": True,
                        "wall_seconds": 10, "peak_rss_kib": spec.GIB_KIB}

            def measure_with_launch_delay(*args, **kwargs):
                nonlocal now
                record = measure_slot(*args, **kwargs)
                self.assertEqual(record["outcome"], "VERIFIED")
                self.assertEqual(record["latest_start_monotonic"],
                                 boundaries["slots_deadline"] - record["window_seconds"] - 10)
                now += 10
                return record

            with (patch.object(run.time, "monotonic", side_effect=lambda: now),
                  patch.object(run, "platform_name", return_value="Darwin"), patch.object(spec, "identity"),
                  patch.object(run.supervisor, "memory_snapshot", return_value={
                      "available_kib": 7 * spec.GIB_KIB, "pressure": "CLEAR"}) as memory,
                  patch.object(run, "invoke", side_effect=invoke),
                  patch.object(results, "project", return_value={"outcome": "VERIFIED", "complete": True}),
                  patch.object(run, "measure_slot", side_effect=measure_with_launch_delay),
                  patch.object(run, "close_measurements") as close):
                boundaries = run.clocks(state, "Darwin")
                self.assertEqual(boundaries["setup_deadline"], now)
                run.measure(state, state / "std", state / "tool", self.frozen, boundaries)
                memory.assert_called_once()
                close.assert_called_once_with(state, state / "std", state / "tool", self.frozen,
                                              {"status": "READY"}, boundaries["verify_deadline"])
            self.assertEqual(launched, list(DARWIN_SLOTS))
            self.assertEqual(now, boundaries["slots_deadline"])
            last = spec.read(state / "artifact/slots/GEN-N16-SMALL/receipt.json")
            self.assertEqual(last["started_monotonic"], last["latest_start_monotonic"])
            self.assertFalse(run.can_start(boundaries["slots_deadline"], last["window_seconds"],
                                           last["latest_start_monotonic"] + 0.01))
            self.assertEqual(boundaries["verify_deadline"] - now, 2 * 60)
            self.assertEqual(boundaries["finalize_deadline"] - boundaries["verify_deadline"], 12 * 60)
            self.assertEqual(boundaries["finalize_deadline"] + 9 * 60 - epoch, 163 * 60 + 80)
            self.assertEqual(boundaries["job_deadline"] - epoch, 225 * 60)
            self.assertLessEqual(boundaries["finalize_deadline"] + 9 * 60, boundaries["job_deadline"])

    def test_first_line_release_values(self):
        for banner in ("gcc (goto-cc 6.11.0 (cbmc-6.11.0)) 13.3.0",
                       "clang version 17.0.0 (goto-cc 6.11.0 (cbmc-6.11.0))"):
            tool._require_release("goto-cc", banner, "6.11.0")
        for banner in ("gcc (goto-cc 6.11.0~rc1 (cbmc-6.11.0)) 13.3.0",
                       "gcc (goto-cc x6.11.1 (cbmc-6.11.0)) 13.3.0",
                       "gcc (goto-cc 6.11.0 (cbmc-7.0.0))", "other\ngoto-cc 6.11.0"):
            with self.assertRaises(tool.AttestationError):
                tool._require_release("goto-cc", banner, "6.11.0")
        tool._require_release("CBMC", "6.11.0 (cbmc-6.11.0)", "6.11.0")
        with self.assertRaises(tool.AttestationError):
            tool._require_release("CBMC", "6.11.0 (cbmc-6.11.0~rc1)", "6.11.0")

    def test_incomplete_setup_still_indexes_all_receipts(self):
        for request_error, request in ((None, self.frozen), ("bad request", report.fallback_request())):
            with self.subTest(request_error=request_error), tempfile.TemporaryDirectory() as test_path:
                state = Path(test_path)
                run.dump(state / "error.json", {"stage": "prepare", "message": "synthetic setup failure"})
                report.finish(state, request, "Darwin", request_error)
                artifact = state / "artifact"
                index = spec.read(artifact / "index.json")
                self.assertEqual(index["calibration_status"], "INCOMPLETE")
                self.assertEqual([row["id"] for row in index["slots"]], list(DARWIN_SLOTS) + DARWIN_EXCLUDED)
                for row in index["slots"][:len(DARWIN_SLOTS)]:
                    self.assertEqual(row["outcome"], "NOT_STARTED")
                    self.assertEqual(row["reason"], request_error or "synthetic setup failure")
                for row in index["slots"][len(DARWIN_SLOTS):]:
                    record = spec.read(artifact / row["receipt"])
                    self.assertEqual((record["id"], record["outcome"], record["reason"]),
                                     (row["id"], "NOT_RUN", "EXCLUDED_BY_PLAN"))
                    self.assertNotIn("argv", record)
                coverage = spec.read(artifact / "SUMMARY.json")["partitions"]["unmeasured_singleton_roots"]
                self.assertEqual(len(coverage), 11)
                self.assertTrue(all(row["status"] == "UNKNOWN" for row in coverage))
                for rel, record in index["members"].items():
                    self.assertEqual(record["sha256"], spec.sha256(artifact / rel))
                    self.assertEqual(record["bytes"], (artifact / rel).stat().st_size)

    def test_darwin_finish_distinguishes_interrupted_and_unstarted_slots(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            self.exercise_prepare(state, system="Darwin")
            first, second, *_ = run.expected_slots(self.frozen, "Darwin")
            deadline = run.time.monotonic() + first[3] + 20
            with patch.object(run, "invoke", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                run.measure_slot(state, state / "std", state / "tool", self.frozen, first,
                                 spec.LIMITS["Darwin"], deadline)
            report.finish(state, self.frozen, "Darwin")
            artifact = state / "artifact"
            index = spec.read(artifact / "index.json")
            self.assertEqual([row["outcome"] for row in index["slots"]],
                             ["INCOMPLETE"] + ["NOT_STARTED"] * 7 + ["NOT_RUN"] * 5)
            entered = spec.read(artifact / "slots" / first[0] / "receipt.json")
            unstarted = spec.read(artifact / "slots" / second[0] / "receipt.json")
            self.assertEqual(entered["reason"], "INTERRUPTED_BEFORE_RECEIPT")
            self.assertAlmostEqual(entered["slot_deadline_monotonic"] - entered["started_monotonic"], first[3])
            self.assertEqual(unstarted["reason"], "MEASUREMENT_INTERRUPTED")
            self.assertNotIn("started_monotonic", unstarted)
            for row in (entered, unstarted):
                self.assertNotIn("child", row)

    def test_darwin_receipt_preserves_census_failure_and_blocks_later_slots(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            run.dump(state / "setup.json", {"status": "READY"})
            first, *rest = run.expected_slots(self.frozen, "Darwin")
            census = {"ps_timeout_seconds": 1, "rss_gap_limit_seconds": 2, "ps_timeouts": 1, "ps_missing_child": 1,
                      "recoveries": 0, "max_gap_seconds": 2,
                      "last_timeout": {"at": 2, "timeout_seconds": 1, "reason": "PS_CENSUS_TIMEOUT"}}
            child = {"status": "INCOMPLETE", "reaped": False, "sampler_valid": False,
                     "stop_reason": "REAP_UNVERIFIED", "primary_stop_reason": "SAMPLER_ERROR",
                     "darwin_census": census, "timeline": [{"event": "PS_CENSUS_TIMEOUT"}]}
            boundaries = {"slots_deadline": run.time.monotonic() + first[3] + 20, "verify_deadline": 0}
            with (patch.object(run, "platform_name", return_value="Darwin"), patch.object(spec, "identity"),
                  patch.object(run, "invoke", return_value=child) as invoke,
                  patch.object(run, "close_measurements") as close,
                  self.assertRaisesRegex(run.RunError, "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED")):
                run.measure(state, state / "std", state / "tool", self.frozen, boundaries)
            invoke.assert_called_once()
            close.assert_not_called()
            path = state / "artifact" / "slots"
            record = spec.read(path / first[0] / "receipt.json")
            self.assertEqual(record["outcome"], "REAP_UNVERIFIED")
            self.assertEqual(record["child"]["primary_stop_reason"], "SAMPLER_ERROR")
            self.assertEqual(record["child"]["darwin_census"], census)
            self.assertNotIn("timeline", record["child"])
            for key, *_ in rest:
                record = spec.read(path / key / "receipt.json")
                self.assertEqual(record["outcome"], "NOT_STARTED")
                self.assertEqual(record["reason"], "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED")

    def test_overlay_manifest_and_core_feature_gate_must_recover_base_blobs_exactly(self):
        root = "library/core/src/slice/sort/shared/smallsort"
        core = "library/core/src/lib.rs"
        cargo = "library/core/Cargo.toml"
        gate = b"#![cfg_attr(all(kani, kani_smallsort_cal1), feature(fn_traits))]\n"
        base_core = b"#![feature(unboxed_closures)]\r\n// trailing spaces and no newline  "
        with tempfile.TemporaryDirectory() as test_path:
            std = Path(test_path)
            files = {core: base_core, root + ".rs": b"// base body\n",
                     root + "/verify.rs": b"// base verification\n", cargo: b"check-cfg = [\n]\n"}
            for name, blob in files.items():
                path = std / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(blob)
            spec.git(std, "init", "-q")
            spec.git(std, "-c", "core.autocrlf=false", "add", ".")
            base = spec.git(std, "write-tree")
            additions = {cargo: b"check-cfg = [\n    'cfg(kani_smallsort_cal1)',\n]\n",
                         root + "/verify.rs": b"#[cfg(kani_smallsort_cal1)]\nmod cal1;\n"
                         b"#[cfg(kani_smallsort_cal1)]\nmod cal1_direct;\n"
                         b"#[cfg(kani_smallsort_cal1)]\nmod cal1_q_merge_model;\n" + files[root + "/verify.rs"]}
            for name in ("cal1", "cal1_direct"):
                additions[root + f"/verify/{name}.rs"] = b"// fixture\n"
            for name, blob in additions.items():
                path = std / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(blob)
            observer = root + "/verify/cal1_q_merge_model.rs"
            (std / observer).write_text("        let target = if len == 32 {\n")
            (std / core).write_bytes(gate + base_core)
            spec.git(std, "-c", "core.autocrlf=false", "add", ".")
            prior = spec.git(std, "write-tree")
            (std / observer).write_text(f"        let target = if len == 32 && !cfg!({spec.MASK_CFG}) {{\n")
            manifest = additions[cargo].replace(b"]", b"    'cfg(kani_smallsort_cal2_merge_mask)',\n]")
            (std / cargo).write_bytes(manifest)
            spec.git(std, "-c", "core.autocrlf=false", "add", ".")
            with patch.object(spec, "BASE", (base, base)), patch.object(spec, "CAL1_OVERLAY", (prior, prior)):
                for mutated in (manifest + b"\n", manifest.removesuffix(b"\n")):
                    with self.subTest(manifest=mutated):
                        (std / cargo).write_bytes(mutated)
                        spec.git(std, "add", "--", cargo)
                        tree = spec.git(std, "write-tree")
                        with self.assertRaisesRegex(ValueError, "core Cargo manifest changed outside"):
                            spec.check_overlay_layout(std, tree)
                (std / cargo).write_bytes(manifest)
                for blob, accepted in ((gate + base_core, True), (gate + base_core + b"\n", False),
                                       (gate + gate + base_core, False), (base_core, False)):
                    with self.subTest(blob=blob):
                        (std / core).write_bytes(blob)
                        spec.git(std, "-c", "core.autocrlf=false", "add", ".")
                        tree = spec.git(std, "write-tree")
                        if accepted:
                            self.assertIn(f"M\t{core}", spec.check_overlay_layout(std, tree))
                        else:
                            with self.assertRaisesRegex(ValueError, "core lib.rs changed outside"):
                                spec.check_overlay_layout(std, tree)

    def exercise_prepare(self, state, fail_at=None, reason="EXITED", stdout=b"", stderr=b"", *,
                         stdout_complete=True, setup_deadline=None, system="Linux"):
        std, tool_path = state / "std", state / "tool"
        active = list(spec.BASE)
        phases = []
        target_dirs = set()
        base_selector = "base::proof"
        old = {"standard-harnesses": {"base.rs": [base_selector]}, "contract-harnesses": {}}
        overlay = {kind: {name: list(entries) for name, entries in old[kind].items()} for kind in old}
        for row in spec.darwin_registrations(self.frozen):
            kind = "contract-harnesses" if row["check"] else "standard-harnesses"
            overlay[kind].setdefault("overlay.rs", []).append(row["selector"])
        overlay["contract-harnesses"]["overlay.rs"].extend(self.frozen["unmeasured_providers"])

        def checkout(path, verb, flag, sha, *, deadline):
            self.assertEqual((path, verb, flag, deadline), (std, "checkout", "--detach", setup_deadline))
            active[:] = spec.BASE if sha == spec.BASE[0] else self.frozen["overlay"]
            self.assertEqual(active[0], sha)

        def identity(path, expected, **kwargs):
            self.assertEqual(list(expected), list(spec.TOOL) if path == tool_path else active)
            return {"commit": expected[0], "tree": expected[1], "clean": True}

        def supervise(argv, *, cwd, directory, deadline, env, nominal_kib, reserve_kib, diagnostics):
            phase = directory.name
            phases.append(phase)
            build = phase == "build"
            limits = spec.LIMITS[system]
            nominal = limits["discovery_kib"] if system == "Darwin" and phase.endswith("-list") else limits["singleton_kib"]
            self.assertEqual(nominal_kib, nominal)
            self.assertEqual(reserve_kib, limits["reserve_kib"])
            self.assertIsNone(diagnostics)
            self.assertEqual(env.get("CARGO_TERM_VERBOSE") == "true", phase == "overlay-compile")
            self.assertEqual(env.get("RUSTFLAGS"), "--cfg=kani_smallsort_cal1" if phase.startswith("overlay-") else None)
            self.assertEqual(active, self.frozen["overlay"] if phase.startswith("overlay-") else list(spec.BASE))
            disk = spec.read(state / "setup.json")
            self.assertEqual(disk["status"], "SETUP_ERROR")
            self.assertFalse((state / "discovery.json").exists())
            directory.mkdir(exist_ok=True)
            if not build:
                self.assertEqual(cwd, directory)
                target = env["CARGO_TARGET_DIR"]
                self.assertNotIn(target, target_dirs)
                target_dirs.add(target)
            child = {"status": "COMPLETED", "stop_reason": "EXITED", "exit_code": 0, "reaped": True,
                     "sampler_valid": True, "stdout_complete": True, "stderr_complete": True,
                     "max_verifier_children": 0, "wall_seconds": 4, "peak_rss_kib": 32,
                     "nominal_cap_kib": nominal_kib,
                     "effective_cap_kib": min(nominal_kib, 6 * spec.GIB_KIB - reserve_kib),
                     "admission_memory": {"physical_kib": 8 * spec.GIB_KIB, "available_kib": 6 * spec.GIB_KIB,
                                          "pressure": "CLEAR"}}
            if phase == "overlay-compile":
                self.assertEqual(deadline, min(setup_deadline, 1180))
                self.assertEqual(argv[1:4], ["verify-std", "-Z", "unstable-options"])
                self.assertTrue({"--no-codegen", "--only-codegen", "--no-assert-contracts", "--quiet"} <= set(argv))
                self.assertEqual(argv[-3:], ["--target-dir", str(directory / "kani-target"), str(std / "library")])
                self.assertNotIn("--export-json", argv)
                (directory / "stderr.log").write_text(
                    '   Running `/tool/target/kani/bin/kani-compiler --crate-name core '
                    '-Z no-codegen --cfg=kani --cfg=kani_smallsort_cal1`\n')
                if reason == "MISSING_WITNESS":
                    (directory / "stderr.log").write_text("   Finished\n")
                if reason == "VERIFIER_CHILD":
                    child["max_verifier_children"] = 1
            else:
                self.assertEqual(deadline, setup_deadline)
            if phase == fail_at and reason not in {"INVALID_ROSTER", "MISSING_WITNESS", "VERIFIER_CHILD"}:
                (directory / "stdout.log").write_bytes(stdout)
                (directory / "stderr.log").write_bytes(stderr)
                child.update(exit_code=1 if reason == "EXITED" else -15, stop_reason=reason,
                             stdout_complete=stdout_complete)
            elif phase.endswith("-list"):
                buckets = overlay if phase == "overlay-list" else old
                if reason == "INVALID_ROSTER" and phase == fail_at:
                    buckets["standard-harnesses"]["overlay.rs"].pop()
                run.dump(directory / "kani-list.json", {"file-version": "0.1", **buckets})
            return child

        with (patch.object(run, "platform_name", return_value=system),
              patch.object(run.time, "monotonic", return_value=1000),
              patch.object(tool, "attest", return_value={}) as attest,
              patch.object(spec, "git", side_effect=checkout) as git,
              patch.object(spec, "identity", side_effect=identity),
              patch.object(run.supervisor, "run", side_effect=supervise)):
            (state / "epoch").write_text("990")
            boundaries = run.clocks(state, system)
            if setup_deadline is None:
                setup_deadline = boundaries["setup_deadline"]
                self.assertEqual(setup_deadline, 990 + (65 if system == "Darwin" else 45) * 60)
            else:
                boundaries["setup_deadline"] = setup_deadline
            if fail_at:
                with self.assertRaises(run.RunError):
                    run.prepare(state, std, tool_path, self.frozen, boundaries)
                self.assertFalse((state / "discovery.json").exists())
            else:
                run.prepare(state, std, tool_path, self.frozen, boundaries)
                self.assertEqual(active, self.frozen["overlay"])
                self.assertEqual(spec.read(state / "setup.json")["status"], "READY")
                self.assertTrue((state / "discovery.json").is_file())
                self.assertEqual(git.call_args_list, [
                    call(std, "checkout", "--detach", sha, deadline=setup_deadline)
                    for sha in (self.frozen["overlay"][0], spec.BASE[0], self.frozen["overlay"][0])])
            self.assertEqual(attest.call_count, int(fail_at != "build"))
            (state / "epoch").unlink()
        return phases

    def test_compile_failure_publishes_first_stdout_error_and_cargo_tail(self):
        diagnostic = (b"progress\n\x1b[31merror[E0183]\x1b[0m: manual implementations of `FnOnce` are experimental\n"
                      b"  --> library/core/src/slice/sort/shared/smallsort/verify/cal1_model.rs:17:1\n"
                      b"   |\n17 | impl FnOnce<()> for KeyLess<u8> {\n   | ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n"
                      b"   = note: this is a note\n   = help: add feature(fn_traits)\n")
        cascade = b"error[E0658]: secondary error\n" * 5000
        cargo = b"error: could not compile `core` (lib) due to 8817 previous errors\n"
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            phases = self.exercise_prepare(state, "overlay-compile", stdout=diagnostic + cascade,
                                           stderr=b"   Compiling core\n" + cargo)
            self.assertEqual(phases, ["build", "overlay-compile"])
            report.finish(state, self.frozen, "Linux")
            artifact = state / "artifact"
            setup = spec.read(artifact / "setup.json")
            stage = setup["overlay_compile"]
            self.assertEqual((setup["status"], setup["phase"]), ("SETUP_ERROR", "OVERLAY_COMPILE_PREFLIGHT"))
            self.assertEqual(stage["compilation_status"], "FAILED")
            self.assertEqual((stage["child"]["exit_code"], stage["child"]["peak_rss_kib"]), (1, 32))
            self.assertEqual(stage["env"]["RUSTFLAGS"], "--cfg=kani_smallsort_cal1")
            excerpt = stage["diagnostics"]["stdout"]
            self.assertEqual((excerpt["code"], excerpt["start_line"], excerpt["end_line"], excerpt["start_byte"]),
                             ("E0183", 2, 81, 9))
            for part in ("cal1_model.rs:17:1", "^^^^^^^^", "note:", "help:"):
                self.assertIn(part, excerpt["text"])
            self.assertNotIn("\x1b", excerpt["text"])
            self.assertEqual(excerpt["text_bytes"], len(excerpt["text"].encode()))
            self.assertLessEqual(excerpt["text_bytes"], 16 * 1024)
            self.assertEqual(excerpt["captured_bytes"], len(diagnostic + cascade))
            self.assertLess(excerpt["scanned_bytes"], excerpt["captured_bytes"])
            self.assertTrue(excerpt["capture_complete"])
            self.assertTrue(excerpt["truncated"])
            self.assertFalse(excerpt["line_truncated"])
            self.assertEqual(stage["diagnostics"]["stderr"]["mode"], "prefix_fallback")
            self.assertEqual(stage["cargo_tail"]["summary"], cargo.decode().strip())
            error = spec.read(artifact / "error.json")
            self.assertEqual(error["receipt"], "setup.json#/overlay_compile")
            self.assertEqual(error["primary_diagnostic"]["code"], "E0183")
            index = spec.read(artifact / "index.json")
            self.assertEqual(index["proof_credit"], "NONE")
            for row in index["slots"]:
                self.assertEqual(row["outcome"], "NOT_STARTED")
                self.assertTrue(all(row[key] is None for key in ("wall_seconds", "compile_seconds",
                                                                "verification_seconds", "covers")))
                self.assertIsNone(spec.read(artifact / row["receipt"])["projection"])
            self.assertEqual(index["members"]["setup.json"]["sha256"], spec.sha256(artifact / "setup.json"))

    def test_setup_stops_at_failed_build_or_discovery_with_stderr_diagnostic(self):
        stages = ("build", "overlay-compile", "overlay-list", "base-list")
        for phase, key, receipt in (("build", "KANI_BUILD", "build"),
                                    ("overlay-list", "OVERLAY_DISCOVERY", "discovery/overlay"),
                                    ("base-list", "BASE_DISCOVERY", "discovery/base")):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as test_path:
                state = Path(test_path)
                phases = self.exercise_prepare(state, phase, stderr=b"update\nerror: process failed\n  = note: details\n")
                self.assertEqual(phases, list(stages[:stages.index(phase) + 1]))
                error = spec.read(state / "error.json")
                self.assertEqual((error["phase"], error["receipt"]), (key, f"setup.json#/{receipt}"))
                self.assertEqual(error["primary_diagnostic"], {"message": "error: process failed", "code": None,
                                                               "stream": "stderr", "line": 2})
                stage = spec.read(state / "setup.json")
                for part in receipt.split("/"):
                    stage = stage[part]
                self.assertIn("note: details", stage["diagnostics"]["stderr"]["text"])

    def test_cutoffs_keep_compile_status_unknown_and_use_bounded_fallback(self):
        for cutoff in ("TIMEOUT", "RSS_LIMIT"):
            with self.subTest(cutoff=cutoff), tempfile.TemporaryDirectory() as test_path:
                state = Path(test_path)
                phases = self.exercise_prepare(state, "overlay-compile", reason=cutoff,
                                               stdout=b"building\n" * 30, setup_deadline=1090)
                self.assertEqual(phases, ["build", "overlay-compile"])
                gate = spec.read(state / "setup.json")["overlay_compile"]
                self.assertEqual(gate["compilation_status"], "UNKNOWN")
                self.assertEqual(gate["deadline_monotonic"], 1090)
                self.assertEqual(gate["child"]["stop_reason"], cutoff)
                excerpt = gate["diagnostics"]["stdout"]
                self.assertEqual(excerpt["mode"], "prefix_fallback")
                self.assertEqual(excerpt["end_line"], 8)
                self.assertEqual(excerpt["scanned_bytes"], 270)
                self.assertTrue(excerpt["truncated"])
                self.assertNotIn("primary_diagnostic", spec.read(state / "error.json"))

    def test_diagnostic_byte_cap_and_capture_truncation(self):
        with tempfile.TemporaryDirectory() as test_path:
            directory = Path(test_path)
            body = "error[E0183]: " + "é" * (16 * 1024)
            (directory / "stdout.log").write_text(body)
            excerpt = setup_diagnostics.first_diagnostic(directory, "stdout", {"stdout_complete": False})
            self.assertEqual(excerpt["end_line"], 1)
            self.assertEqual(excerpt["scanned_bytes"], len(body.encode()))
            self.assertLessEqual(excerpt["text_bytes"], 16 * 1024)
            self.assertEqual(excerpt["text_bytes"], len(excerpt["text"].encode()))
            self.assertTrue(excerpt["line_truncated"])
            self.assertTrue(excerpt["truncated"])
            self.assertFalse(excerpt["capture_complete"])

    def test_overlay_roster_mismatch_blocks_base_discovery(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            self.assertEqual(self.exercise_prepare(state, "overlay-list", reason="INVALID_ROSTER"),
                             ["build", "overlay-compile", "overlay-list"])
            self.assertIn("exact selector missing", spec.read(state / "error.json")["message"])
            self.assertIn(self.frozen["darwin_excluded"][-1]["selector"], spec.read(state / "error.json")["message"])

    def test_compile_pass_requires_witness_and_no_verifier_children(self):
        for reason in ("MISSING_WITNESS", "VERIFIER_CHILD"):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as test_path:
                state = Path(test_path)
                self.assertEqual(self.exercise_prepare(state, "overlay-compile", reason=reason),
                                 ["build", "overlay-compile"])
                gate = spec.read(state / "setup.json")["overlay_compile"]
                self.assertEqual(gate["child"]["exit_code"], 0)
                self.assertEqual(gate["compilation_status"], "UNKNOWN")

    def test_successful_preflight_and_discovery_restore_exact_overlay(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            self.assertEqual(self.exercise_prepare(state), ["build", "overlay-compile", "overlay-list", "base-list"])
            setup = spec.read(state / "setup.json")
            gate = setup["overlay_compile"]
            self.assertEqual(gate["compilation_status"], "PASS")
            self.assertEqual(gate["env"]["CARGO_TERM_VERBOSE"], "true")
            self.assertEqual(gate["core_compile_witness"]["cfg_flags"], ["--cfg=kani", "--cfg=kani_smallsort_cal1"])
            self.assertEqual(setup["overlay_restored"]["commit"], self.frozen["overlay"][0])
            discovery = spec.read(state / "discovery.json")
            self.assertEqual(len(discovery["base_ordered"]), 1)
            self.assertEqual(len(discovery["cfg_on_ordered"]), 14)
            self.assertEqual(len(discovery["scenario_ordered"]), 12)
            self.assertEqual(len(discovery["unmeasured_registrations"]), 2)
            self.assertFalse((state / "setup").exists())

    def test_cal2_stage_local_caps(self):
        with tempfile.TemporaryDirectory() as test_path:
            root = Path(test_path)
            for cutoff in ("RSS_LIMIT", "EXITED"):
                linux, mac = root / f"linux-{cutoff}", root / f"mac-{cutoff}"
                linux.mkdir()
                mac.mkdir()
                self.exercise_prepare(linux, "overlay-list", reason=cutoff)
                report.finish(linux, self.frozen, "Linux")
                self.assertEqual(spec.read(linux / "artifact/index.json")["calibration_status"], "INCOMPLETE")
                self.assertEqual(self.exercise_prepare(mac, system="Darwin"),
                                 ["build", "overlay-compile", "overlay-list", "base-list"])
                journal = spec.read(mac / "setup.json")
                for name, stage in journal["discovery"].items():
                    self.assertEqual(stage["phase"], name.upper() + "_DISCOVERY")
                    self.assertEqual(stage["status"], "COMPLETE")
                    self.assertEqual(stage["nominal_cap_kib"], 7340032)
                    self.assertEqual(stage["effective_cap_kib"], 6 * spec.GIB_KIB - 1310720)
                    self.assertEqual(stage["physical_kib"], 8 * spec.GIB_KIB)
                for stage in (journal["build"], journal["overlay_compile"]):
                    self.assertEqual(stage["child"]["nominal_cap_kib"], 5767168)
                for slot in run.expected_slots(self.frozen, "Darwin"):
                    with patch.object(run.supervisor, "run", return_value={"status": "NOT_STARTED"}) as supervise:
                        run.measure_slot(mac, mac / "std", mac / "tool", self.frozen, slot, spec.LIMITS["Darwin"],
                                         run.time.monotonic() + slot[3] + 20)
                    self.assertEqual(supervise.call_args.kwargs["nominal_kib"], 5767168)
                    self.assertIsNone(supervise.call_args.kwargs["diagnostics"])

    def test_continue_linux_after_control_cutoff_but_never_launch_after_untrusted_cleanup(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            run.dump(state / "setup.json", {"status": "READY"})
            launched = []

            def measured(state, std, tool_path, request, slot, opts, deadline, pss_probe, *, pss_failure):
                key = slot[0]
                launched.append(key)
                reason = "RSS_LIMIT" if len(launched) == 1 else "REAP_UNVERIFIED"
                record = run.receipt(slot, reason, reason)
                record["child"] = {"status": "COMPLETED", "reaped": len(launched) == 1, "stop_reason": reason}
                run.save_receipt(state, record)
                return record

            with (patch.object(run, "platform_name", return_value="Linux"), patch.object(spec, "identity"),
                  patch.object(run, "measure_slot", side_effect=measured),
                  patch.object(run, "close_measurements") as close,
                  self.assertRaisesRegex(run.RunError, "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED")):
                run.measure(state, state / "std", state / "tool", self.frozen,
                            {"slots_deadline": 10, "verify_deadline": 20})
            close.assert_not_called()
            self.assertEqual(launched, spec.BATCH_ROOTS)
            for slot_id in spec.AB_SLOTS:
                record = spec.read(state / "artifact" / "slots" / slot_id / "receipt.json")
                self.assertEqual(record["outcome"], "NOT_STARTED")
                self.assertEqual(record["reason"], "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED")

    def test_linux_measure_continues_all_slots_when_pss_thread_cannot_start(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            run.dump(state / "setup.json", {"status": "READY"})
            launched = []

            def supervise(argv, *, directory, nominal_kib, reserve_kib, diagnostics, **kwargs):
                launched.append(directory.name)
                self.assertEqual(nominal_kib, 10 * spec.GIB_KIB)
                self.assertEqual(reserve_kib, 2 * spec.GIB_KIB)
                if directory.name in spec.AB_SLOTS:
                    diagnostics.observe({"verifier_pids": [101], "records": [
                        {"pid": 101, "start_id": 300, "rss": 73}], "phase": "cbmc", "rss_kib": 99}, 42)
                else:
                    self.assertIsNone(diagnostics)
                return {"stop_reason": "RSS_LIMIT", "reaped": True, "sampler_valid": True}

            deadline = run.time.monotonic() + 2000
            with (patch.object(run, "platform_name", return_value="Linux"), patch.object(spec, "identity"),
                  patch("telemetry.Thread.start", side_effect=RuntimeError("can't start new thread")) as start,
                  patch.object(run.supervisor, "run", side_effect=supervise),
                  patch.object(run, "close_measurements") as close):
                run.measure(state, state / "std", state / "tool", self.frozen,
                            {"slots_deadline": deadline, "verify_deadline": deadline + 120})
            start.assert_called_once()
            close.assert_called_once()
            self.assertEqual(launched, list(spec.WINDOWS["Linux"]))
            for slot_id in launched:
                record = spec.read(state / "artifact" / "slots" / slot_id / "receipt.json")
                self.assertEqual(record["outcome"], "RSS_LIMIT")
                self.assertEqual(record["pss"], {"pss_kib": None, "reason": "PROBE_START_FAILED",
                                                 "error": "RuntimeError: can't start new thread"})
                if slot_id in spec.AB_SLOTS:
                    metrics = record["memory_telemetry"]
                    self.assertEqual(metrics["group_peak"]["group_rss_kib"], 99)
                    self.assertEqual(metrics["cbmc_peak"]["cbmc_rss_kib"], 73)
                    self.assertEqual(metrics["cbmc_peak"]["pss"],
                                     {"pss_kib": None, "reason": "PROBE_START_FAILED"})
                    self.assertEqual(metrics["pss_attempts"], 0)

    def test_partition_estimate_accounts_once_for_each_ab_selector(self):
        records = [run.receipt(slot, "VERIFIED", "EXITED") | {"timings": {"verification_seconds": i + 1}}
                   for i, slot in enumerate(run.expected_slots(self.frozen, "Linux"))]
        discovery = {"base_ordered": [], "unmeasured_registrations": [], "scenario_ordered": [
            {"kind": "contract-harnesses" if row["check"] else "standard-harnesses", "selector": row["selector"]}
            for row in spec.darwin_registrations(self.frozen)
        ]}
        partitions = report.partition_report(discovery, records, self.frozen, "Linux", None)
        counted = [slot for part in partitions["partitions"] for slot in part["selected_roots"]]
        self.assertEqual(len(counted), 4)
        self.assertIn("S13-N13-OB12", counted)
        self.assertIn("MERGE-N32-BELOW-OB12", counted)
        self.assertNotIn("S13-N13-OB11", counted)
        self.assertNotIn("MERGE-N32-MASK-OB12", counted)
        self.assertEqual(len(partitions["scenario_roots_without_singleton_measurement"]), 7)

    def test_darwin_partitions_use_observed_roots_and_mark_others_unknown(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            self.exercise_prepare(state, system="Darwin")
            slots = run.expected_slots(self.frozen, "Darwin")
            measured = {"wall_seconds": 25, "sampler_valid": True, "reaped": True}
            records = [
                run.receipt(slots[0], "VERIFIED", "EXITED") | {
                    "child": measured, "timings": {"verification_seconds": 5, "compile_seconds": 20}},
                run.receipt(slots[1], "NOT_STARTED", "MEMORY_ADMISSION") | {
                    "child": {"wall_seconds": 1, "sampler_valid": False, "reaped": True}},
                run.receipt(slots[4], "TIMEOUT", "TIMEOUT") | {
                    "child": measured, "censored": True, "timings": {"verification_seconds": 100}},
            ]
            for record in records:
                run.save_receipt(state, record)
            report.finish(state, self.frozen, "Darwin")
            artifact = state / "artifact"
            summary = spec.read(artifact / "SUMMARY.json")
            scenario = summary["partitions"]
            parts = scenario["partitions"]
            self.assertCountEqual([key for part in parts for key in part["selected_roots"]],
                                  ["NET-U8-N08", "NET-N25"])
            self.assertCountEqual([row["id"] for row in scenario["unmeasured_singleton_roots"]],
                                  [*DARWIN_EXCLUDED, "NET-U8-N09", "NET-U64-N13", "MERGE-N32", "GEN-N16-SMALL"])
            self.assertTrue(all(row["status"] == "UNKNOWN" for row in scenario["unmeasured_singleton_roots"]))
            self.assertCountEqual([part["verification_by_mode"]["batch-jobs1"]["completed_work_seconds"]
                                   for part in parts], [5, "UNKNOWN", "UNKNOWN", "UNKNOWN"])
            self.assertIn("Singleton measurements UNKNOWN", (artifact / "SUMMARY.md").read_text())
            for key in DARWIN_EXCLUDED:
                record = spec.read(artifact / "slots" / key / "receipt.json")
                self.assertEqual((record["id"], record["outcome"], record["reason"]),
                                 (key, "NOT_RUN", "EXCLUDED_BY_PLAN"))

    def test_attestation_timeout_leaves_publication_window_and_written_slots(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            (state / "epoch").write_text("1000")
            run.dump(state / "setup.json", {"status": "READY", "tool": {}})
            slot = run.expected_slots(self.frozen, "Linux")[0]
            now = 2000.0

            def measured_slot(state, std, tool_path, request, selected, opts, deadline, pss_probe, *, pss_failure):
                nonlocal now
                self.assertEqual(deadline, boundaries["slots_deadline"])
                record = run.receipt(selected, "VERIFIED", "EXITED")
                record["child"] = {"sampler_valid": True, "wall_seconds": 40}
                run.save_receipt(state, record)
                now = deadline
                return record

            def exhausted(tool_path, deadline, *, include_goto_cc, version_first_lines):
                nonlocal now
                self.assertEqual(deadline, boundaries["verify_deadline"])
                self.assertEqual(deadline - now, 120)
                version_first_lines["launcher"] = "synthetic launcher"
                now = deadline
                raise tool.AttestationTimeout("synthetic probe deadline")

            with patch.object(run.time, "monotonic", side_effect=lambda: now):
                boundaries = run.clocks(state, "Linux")
                with (patch.object(run, "platform_name", return_value="Linux"),
                      patch.object(run, "expected_slots", return_value=[slot]),
                      patch.object(run, "measure_slot", side_effect=measured_slot),
                      patch.object(spec, "identity"), patch.object(tool, "attest", side_effect=exhausted)):
                    with self.assertRaises(tool.AttestationTimeout):
                        run.measure(state, state / "std", state / "tool", self.frozen, boundaries)
                self.assertEqual(boundaries["finalize_deadline"] - now, 12 * 60)
                self.assertEqual(boundaries["job_deadline"] - boundaries["finalize_deadline"], 9 * 60)
                report.finish(state, self.frozen, "Linux")

            artifact = state / "artifact"
            index = spec.read(artifact / "index.json")
            self.assertEqual(index["final_attestation_status"], "TIMEOUT")
            self.assertEqual(index["calibration_status"], "INCOMPLETE")
            self.assertEqual(index["slots"][0]["outcome"], "VERIFIED")
            self.assertEqual(len(index["slots"]), 6)
            attestation = spec.read(artifact / "attestation.json")
            self.assertEqual(attestation["version_first_lines"], {"launcher": "synthetic launcher"})
            self.assertEqual(index["members"]["attestation.json"]["sha256"], spec.sha256(artifact / "attestation.json"))
            self.assertTrue((artifact / "SUMMARY.md").is_file())

    def test_checkout_identity_rechecks_share_attestation_deadline(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            tool_path, std_path = state / "tool", state / "std"
            with (patch.object(run.time, "monotonic", return_value=990),
                  patch.object(tool, "attest", return_value={}) as attest,
                  patch.object(tool, "_runtime_identity", return_value={}),
                  patch.object(spec, "identity", side_effect=[{}, TimeoutError("checkout deadline")]) as identity):
                with self.assertRaises(TimeoutError):
                    run.close_measurements(state, std_path, tool_path, self.frozen, {"tool": {}}, 1000)
            self.assertEqual(attest.call_args.args[1], 1000)
            self.assertEqual([call.kwargs["deadline"] for call in identity.call_args_list], [1000, 1000])
            self.assertEqual(spec.read(state / "attestation.json")["status"], "TIMEOUT")
            self.assertFalse((state / "end.json").exists())

    def test_timed_out_slots_publish_both_phase_witnesses_in_receipt(self):
        slots = run.expected_slots(self.frozen, "Darwin")
        for slot, observe_symex in ((slots[0], True), (slots[-1], False)):
            with self.subTest(mode=slot[1]), tempfile.TemporaryDirectory() as test_path:
                state = Path(test_path)

                def timed_out(argv, opts, *, directory, **kwargs):
                    selector = slot[2][0]["selector"]
                    stdout = f"Checking harness {selector}...\n"
                    if observe_symex:
                        stdout += "Starting Bounded Model Checking\n"
                    (directory / "stdout.log").write_text(stdout)
                    (directory / "stderr.log").write_text("")
                    return {"stop_reason": "TIMEOUT", "reaped": True, "sampler_valid": True, "signal": 9,
                            "last_observed_phase": "cbmc", "last_phase_monotonic": 120.5}

                with patch.object(run, "invoke", side_effect=timed_out):
                    run.measure_slot(state, state / "std", state / "tool", self.frozen, slot,
                                     spec.LIMITS["Darwin"], run.time.monotonic() + slot[3] + 20)
                record = spec.read(state / "artifact" / "slots" / slot[0] / "receipt.json")
                self.assertEqual(record["outcome"], "TIMEOUT")
                self.assertEqual(record["last_phase_monotonic"], 120.5)
                self.assertEqual(record["last_phase_source"], "sampled_process_image")
                self.assertEqual(record["phase_observations"]["native_stdout"]["phase"],
                                 "symex" if observe_symex else "harness-selected")

    def test_publication_trims_optional_payload_but_keeps_core_records(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            slot = run.expected_slots(self.frozen, "Linux")[0]
            record = run.receipt(slot, "INCOMPLETE", "synthetic cap")
            record["projection"] = f"slots/{slot[0]}/projection.json"
            run.save_receipt(state, record)
            path = state / "artifact" / record["projection"]
            path.write_bytes(b"x" * spec.MIB)
            with patch.dict(spec.LIMITS, {"artifact_bytes": spec.MIB * 2}):
                report.finish(state, self.frozen, "Linux")
            index = spec.read(state / "artifact" / "index.json")
            self.assertEqual(index["dropped_optional_members"], [record["projection"]])
            self.assertFalse(path.exists())
            saved = spec.read(state / "artifact" / f"slots/{slot[0]}/receipt.json")
            self.assertTrue(saved["publication_truncated"])
            self.assertTrue((state / "artifact" / "SUMMARY.md").is_file())

    def test_cutoff_receipts_keep_unwind_observed_in_stock_cbmc_command(self):
        slot = run.expected_slots(self.frozen, "Linux")[2]
        selector = slot[2][0]["selector"]

        for stop in ("TIMEOUT", "RSS_LIMIT"):
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as test_path:
                state = Path(test_path)

                def cutoff(argv, opts, *, directory, **kwargs):
                    (directory / "stdout.log").write_text(
                        f"Checking harness {selector}...\n"
                        '[Kani] Running: `cbmc --object-bits 12 --unwind 36 --slice-formula '
                        '"/tmp/path with spaces/core.out" --verbosity 9 --json-ui`\n'
                        "Starting Bounded Model Checking\npartial output")
                    (directory / "stderr.log").write_bytes(b"")
                    if stop == "TIMEOUT":
                        run.dump(directory / "export.json", {"run_state": "INCOMPLETE", "harnesses": []})
                    return {"stop_reason": stop, "stdout_complete": False, "stderr_complete": True,
                            "reaped": True, "sampler_valid": True}

                with patch.object(run, "invoke", side_effect=cutoff):
                    run.measure_slot(state, state / "std", state / "tool", self.frozen, slot,
                                     spec.LIMITS["Linux"], run.time.monotonic() + slot[3] + 20)
                record = spec.read(state / "artifact" / "slots" / slot[0] / "receipt.json")
                self.assertEqual(record["outcome"], stop)
                self.assertTrue(record["censored"])
                self.assertFalse(record["projection_complete"])
                self.assertEqual(len(record["resolved"]), 1)
                observed = record["resolved"][0]
                self.assertEqual(observed["selector"], selector)
                self.assertEqual(observed["resolved_unwind"], 36)
                self.assertEqual(observed["resolved_unwind_source"],
                                 {"kind": "NATIVE_CBMC_COMMAND", "stream": "stdout", "line": 2})
                self.assertIsNone(observed["resolved_solver"])
                self.assertIsNone(observed["verdict"])

    def test_ab_metrics_survive_projection_and_timeline_removal(self):
        with tempfile.TemporaryDirectory() as test_path:
            state = Path(test_path)
            slot = run.expected_slots(self.frozen, "Linux")[2]

            def cutoff(argv, opts, *, directory, diagnostics, **kwargs):
                (directory / "stdout.log").write_text(
                    "Starting Bounded Model Checking\nconverting SSA\n13 variables, 26 clauses\n")
                (directory / "stderr.log").write_text("")
                diagnostics.observe({"verifier_pids": [], "records": [], "phase": "kani-compiler", "rss_kib": 99}, 42)
                return {"stop_reason": "RSS_LIMIT", "wall_seconds": 12, "stdout_complete": True,
                        "stderr_complete": True, "reaped": True, "sampler_valid": True}

            with patch.object(run, "invoke", side_effect=cutoff):
                record = run.measure_slot(state, state / "std", state / "tool", self.frozen, slot,
                                          spec.LIMITS["Linux"], run.time.monotonic() + slot[3] + 20, object())
            artifact = state / "artifact"
            self.assertTrue(record["projection"] and record["timeline"])
            for key in ("projection", "timeline"):
                (artifact / record[key]).write_bytes(b"x" * spec.MIB)
            with patch.dict(spec.LIMITS, {"artifact_bytes": spec.MIB * 2}):
                report.finish(state, self.frozen, "Linux")
            kept = spec.read(artifact / f"slots/{slot[0]}/receipt.json")
            self.assertEqual(kept["memory_telemetry"]["group_peak"]["group_rss_kib"], 99)
            self.assertEqual(kept["native_metrics"]["initial_solve_cnf"]["variables"], 13)
            self.assertTrue(kept["publication_truncated"])
            self.assertIsNone(kept["projection"])
            self.assertIsNone(kept["timeline"])
            arm = spec.read(artifact / "SUMMARY.json")["ab_pairs"][0]["arms"][0]
            self.assertEqual(arm["memory_telemetry"]["group_peak"]["cbmc_count"], 0)
            self.assertEqual(arm["native_metrics"]["initial_solve_cnf"]["clauses"], 26)
            self.assertEqual(arm["outcome"], "RSS_LIMIT")
            self.assertIn("initial 13 / 26", (artifact / "SUMMARY.md").read_text())

    def test_censored_wall_is_not_a_completed_sample(self):
        record = {"id": "X", "outcome": "TIMEOUT", "censored": True, "reason": "TIMEOUT",
                  "child": {"wall_seconds": 295, "peak_rss_kib": 30}}
        result = report.rollup([record], "slot_wall", 2)
        self.assertEqual(result["complete_values"], 0)
        self.assertEqual(result["censored"][0]["observed_slot_wall_seconds"], 295)

    def test_partition_summary_distinguishes_unknown_and_partial_work(self):
        unavailable = {"id": "NET-U8-N08", "outcome": "NOT_STARTED"}
        complete = {"id": "NET-U8-N09", "outcome": "VERIFIED", "timings": {"verification_seconds": 4.5}}
        censored = {"id": "S13-N13", "outcome": "TIMEOUT", "censored": True, "reason": "TIMEOUT",
                    "timings": {"verification_seconds": 200}, "child": {"wall_seconds": 280}}
        for record in (unavailable, censored):
            summary = report.rollup([record], "verification_seconds", 2)
            for key in ("completed_work_seconds", "sequential_indicator_seconds", "parallel_work_span_indicator_seconds"):
                self.assertEqual(summary[key], "UNKNOWN")
            self.assertEqual(summary["complete_values"], 0)

        absent = report.rollup([unavailable], "verification_seconds", 2)
        partial = report.rollup([unavailable, complete, censored], "verification_seconds", 2)
        self.assertEqual(partial["completed_work_seconds"], 4.5)
        self.assertEqual(partial["censored"][0]["observed_slot_wall_seconds"], 280)
        absent_part, partial_part = ({
            "partition": number, "base_count": 0, "scenario_count": value["selected_values"], "selected_roots": [],
            "verification_by_mode": {"batch-jobs2": value}, "fresh_singleton_compile_observations": value,
            "fresh_singleton_wall_observations": value, "absolute_projection": "UNKNOWN",
        } for number, value in enumerate((absent, partial), 1))
        data = {"run_id": "1", "attempt": "1", "arch": "synthetic", "platform": "Linux", "rows": [],
                "partitions": {"status": "SCENARIO", "partitions": [absent_part, partial_part],
                               "batch_comparison": [], "assumptions": [], "existing_harness_movements": []}}
        with tempfile.TemporaryDirectory() as test_path:
            artifact = Path(test_path)
            report.write_summary(artifact, data)
            rendered = (artifact / "SUMMARY.md").read_text()
            self.assertIn("UNKNOWN (0/1 measured, unavailable NET-U8-N08)", rendered)
            self.assertIn("4.500 (1/3 measured, unavailable NET-U8-N08, censored S13-N13)", rendered)


if __name__ == "__main__":
    unittest.main()
