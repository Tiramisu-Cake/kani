# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import fallback_request as spec
import goto_binding_request as gspec
import goto_binding_run as job
import run as cal2
import test_goto_binding as fixture

FAKE_TOOL = r'''#!PYTHON
import json, os, shutil, sys, hashlib
from pathlib import Path
fake = Path(os.environ["FAKE_GOTO_DIR"])
role = Path(sys.argv[0]).name
args = sys.argv[1:]
def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
if role == "kani":
    work = Path.cwd()
    profile = "loop" if "kani_smallsort_insert_loop_invariant" in os.environ.get("RUSTFLAGS", "") else "reference"
    assert "--only-codegen" in args and "--export-json" not in args, args
    out = work / "cargo-target" / "x86_64-unknown-linux-gnu" / "debug" / "build" / "core" / "h" / "out"
    out.mkdir(parents=True)
    model = out / "core-h__HARNESS.symtab.out"
    model.write_bytes(b"symtab")
    shutil.copy(fake / f"linked-{profile}.out", out / "core-h__HARNESS.out")
    harness = {"pretty_name": "SELECTOR", "mangled_name": "MANGLED", "goto_file": str(model),
               "has_loop_contracts": profile == "loop", "contract": None,
               "attributes": {"kind": "Proof", "unwind_value": 36, "stubs": [], "verified_stubs": ["insert_tail"]}}
    (out.parent / "core-h.kani-metadata.json").write_text(json.dumps({"proof_harnesses": [harness]}))
    (out.parent / "alloc-h.kani-metadata.json").write_text(json.dumps({"proof_harnesses": []}))
    print("compiled")
elif role == "goto-cc":
    assert args[1:4] == ["--function", "MANGLED", "-o"], args
    shutil.copy(args[0], args[4])
else:
    table = json.loads((fake / "table.json").read_text())
    if args[0] == "--show-goto-functions":
        if (fake / "fail-show").exists():
            sys.exit(2)
        sys.stdout.write((fake / table[digest(args[1])]["show"]).read_text())
    else:
        assert args[:2] == ["--dfcc", "MANGLED"], args
        if (fake / "fail-dfcc").exists():
            print("dfcc exploded", file=sys.stderr)
            sys.exit(1)
        entry = table[digest(args[-2])]
        print("Instrumenting harness function 'MANGLED'")
        for name in entry["instrumented"]:
            print(f"Instrumenting '{name}'")
        if "--verbosity" in args:
            print("No decrease clause provided for loop")
        shutil.copy(fake / entry["after"], args[-1])
'''


def memory():
    return {"physical_kib": 64 * 1024 ** 2, "available_kib": 60 * 1024 ** 2, "pressure": "CLEAR"}


class Request(unittest.TestCase):
    def test_frozen_request_and_codegen_argv(self):
        request = gspec.load()
        self.assertEqual(gspec.frozen_request(), request)
        for row in request["profiles"]:
            slot = spec.ARGV[row["slot"]]
            argv = row["codegen_argv"]
            self.assertNotIn("--export-json", argv)
            self.assertNotIn("export-json", argv)
            start = next(i for i in range(len(slot)) if slot[i:i + 4] == gspec.DROPPED_FLAGS)
            self.assertEqual([token for token in argv if token not in gspec.ADDED_FLAGS],
                             slot[:start] + slot[start + 4:])
            self.assertEqual(argv[argv.index("--only-codegen") + 2], "<std>/library")
            self.assertEqual(row["env"], spec.SLOT_ENV[row["slot"]])
        # Only the loop slot: the GOTO step confirms the binding the slots rely on.
        self.assertEqual([(row["id"], row["slot"], row["cfg"]) for row in request["profiles"]],
                         [("loop", "n10_loop_invariant", spec.CFG_SETS["loop"])])
        self.assertEqual((request["tool"], request["stock_tool"], request["kani_patch_sha256"]),
                         (list(spec.TOOL), list(spec.STOCK_TOOL), spec.KANI_PATCH["sha256"]))
        # The DFCC flags of the measured run's receipt (`binding.anchors.goto_instrument_dfcc.argv`).
        self.assertEqual(request["tool_argv"]["dfcc"][1:-2],
                         ["--dfcc", "<harness>", "--no-malloc-may-fail", "--apply-loop-contracts",
                          "--loop-contracts-no-unwind", "--disable-loop-contracts-side-effect-check"])
        self.assertEqual(request["tool_argv"]["dfcc_verbose"][:-2], request["tool_argv"]["dfcc"][:-2]
                         + ["--verbosity", "10"])
        self.assertEqual(set(request["expectations"]), {"loop"})
        loop = request["expectations"]["loop"]
        self.assertEqual((loop["q1_before_dfcc"], loop["q2_after_dfcc"], loop["q3_called_instance"]),
                         ("ALL_THREE_ON_ACTUAL_LATCH", "LOOP_INSTRUMENTED", "UNIQUE_DIRECT_INSTANCE"))
        self.assertEqual((request["stock_diagnostic"]["run_id"], request["stock_diagnostic"]["q1_before_dfcc"]),
                         ("47762576246", "ONLY_ELSEWHERE_IN_CALLED_INSTANCE"))
        # The phase windows fill at most the GOTO window of the job.
        self.assertLessEqual(sum(gspec.LIMITS["phase_seconds"].values()), spec.LIMITS["goto_seconds"])
        self.assertEqual(gspec.LIMITS["profile_seconds"], spec.LIMITS["goto_seconds"])

    def test_tampered_request_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            data = gspec.frozen_request()
            data["dfcc_flags"] = data["dfcc_flags"][1:]
            Path(folder, "GOTO-BINDING-REQUEST.json").write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "request mismatch"):
                gspec.load(Path(folder))
        with patch.object(spec, "ARGV", {"x": ["<std>/library"]}), self.assertRaisesRegex(ValueError, "no export"):
            gspec.codegen_template("x")


class Capture(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state = self.root / "ch8-insert-loop-n10-patched"
        self.state.mkdir()
        (self.state / "epoch").write_text(repr(time.monotonic()))
        self.fake = self.root / "fake"
        self.fake.mkdir()
        self.tool = self.root / "tool"
        (self.tool / "scripts").mkdir(parents=True)
        source = FAKE_TOOL.replace("#!PYTHON", "#!" + sys.executable).replace("SELECTOR", spec.SELECTOR).replace(
            "MANGLED", fixture.HARNESS)
        self.bins = {}
        for name, path in (("kani", self.tool / "scripts" / "kani"), ("goto-cc", self.root / "bin" / "goto-cc"),
                           ("goto-instrument", self.root / "bin" / "goto-instrument")):
            path.parent.mkdir(exist_ok=True)
            path.write_text(source)
            path.chmod(0o755)
            self.bins[name] = str(path)
        table = {}
        for profile, keys in (("loop", fixture.ALL), ("reference", ())):
            before, functions, pretty = fixture.program(keys=keys)
            after, after_functions, _ = fixture.program(keys=(), after=True)
            data = self.binary(keys=keys)
            (self.fake / f"linked-{profile}.out").write_bytes(data)
            (self.fake / f"after-{profile}.out").write_bytes(self.binary(keys=(), after=True))
            (self.fake / f"show-before-{profile}.txt").write_bytes(fixture.render(functions, pretty))
            (self.fake / f"show-after-{profile}.txt").write_bytes(fixture.render(after_functions, pretty))
            table[hashlib.sha256(data).hexdigest()] = {
                "show": f"show-before-{profile}.txt", "after": f"after-{profile}.out",
                "instrumented": [fixture.FALLBACK, fixture.LOOP]}
            after_sha = hashlib.sha256((self.fake / f"after-{profile}.out").read_bytes()).hexdigest()
            table[after_sha] = {"show": f"show-after-{profile}.txt"}
        (self.fake / "table.json").write_text(json.dumps(table))
        original = job.supervisor.run
        limits = json.loads(json.dumps(gspec.LIMITS))
        limits["phase_kib"] = {key: 1024 ** 2 for key in limits["phase_kib"]}
        for patcher in (patch.dict(os.environ, {"FAKE_GOTO_DIR": str(self.fake)}),
                        patch.object(gspec, "LIMITS", limits),
                        patch.object(job.supervisor, "run",
                                     lambda *a, **k: original(*a, memory_probe=memory, **k))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.request = gspec.frozen_request()
        self.tools = {"goto_cc": self.bins["goto-cc"], "goto_instrument": self.bins["goto-instrument"]}

    @staticmethod
    def binary(**kwargs):
        return fixture_bytes(**kwargs)

    def row(self, index):
        """The frozen loop profile, or for index 1 the same diagnostic under the probe cfg set alone."""
        loop = self.request["profiles"][0]
        if index == 0:
            return loop
        slot = "n10_original_reference"
        return dict(loop, id="reference", slot=slot, cfg=list(spec.CFG_SETS["probe"]), env=dict(spec.SLOT_ENV[slot]),
                    expected_has_loop_contracts=False, codegen_argv=gspec.codegen_template(slot))

    def profile(self, index):
        return job.capture_profile(self.state, self.root / "std", self.tool, self.request, self.row(index),
                                   self.tools, time.monotonic() + 600)

    def test_loop_profile_end_to_end(self):
        record = self.profile(0)
        self.assertEqual(record["status"], "COMPLETE", record.get("error"))
        self.assertEqual(list(record["phases"]), list(gspec.PHASES))
        self.assertEqual(record["phases"]["codegen"]["argv"][-6:-4], ["--only-codegen", "--keep-temps"])
        self.assertLessEqual(float(record["phases"]["analyze"]["argv"][-1]), gspec.LIMITS["phase_seconds"]["analyze"])
        self.assertEqual(record["metadata"]["has_loop_contracts"], True)
        self.assertEqual(record["has_loop_contracts_as_expected"], True)
        self.assertFalse(record["harness_matches_source_run"])
        self.assertEqual(record["env"]["RUSTFLAGS"], self.request["profiles"][0]["env"]["RUSTFLAGS"])
        self.assertTrue(record["before_unchanged_by_dfcc"] and record["linked_unchanged"]
                        and record["verbose_output_identical"])
        self.assertEqual(record["files"]["before"]["sha256"], record["files"]["linked"]["sha256"])
        observed = record["observations"]
        self.assertEqual((observed["q1_before_dfcc"], observed["q2_after_dfcc"], observed["q3_called_instance"]),
                         ("ALL_THREE_ON_ACTUAL_LATCH", "LOOP_INSTRUMENTED", "UNIQUE_DIRECT_INSTANCE"))
        instance = observed["q2_detail"]["called_instances"][0]
        self.assertEqual((instance["dfcc_instrumented"], instance["loop_assertions"]),
                         (True, {"loop_invariant_base": 1}))
        self.assertTrue(all(row["state"] in ("MATCH", "NO_TEXT_BLOCK") for row in observed["cross_check"]))
        self.assertEqual(observed["q1_reader_check"]["state"], "CONSISTENT")
        self.assertEqual(observed["q3_detail"]["called"][0]["u64_generic_function"], True)
        self.assertEqual(record["dfcc_error"], None)
        folder = self.state / "artifact" / "profiles" / "loop"
        self.assertEqual(sorted(path.name for path in folder.iterdir()), sorted([*job.MEMBERS, "receipt.json"]))
        log = json.loads((folder / "dfcc-log.json").read_text())
        self.assertEqual([row["text"] for row in log["verbose"]["lines"]],
                         [f"Instrumenting harness function '{fixture.HARNESS}'",
                          "No decrease clause provided for loop"])
        self.assertEqual(log["exact"]["instrumented_functions"], 2)
        self.assertEqual((log["exact"]["phase_passed"], log["verbose"]["phase_passed"]), (True, True))
        self.assertEqual(json.loads((folder / "receipt.json").read_text())["status"], "COMPLETE")

    def test_failed_text_view_keeps_the_binary_observations(self):
        (self.fake / "fail-show").touch()
        record = self.profile(1)
        self.assertEqual(record["status"], "COMPLETE", record.get("error"))
        self.assertEqual(sorted(record["optional_failures"]), ["show_after", "show_before"])
        self.assertEqual(record["observations"]["q1_before_dfcc"], "NOT_FOUND")
        self.assertEqual(record["observations"]["text_sources"]["before"]["complete"], False)
        text = json.loads((self.state / "artifact/profiles/reference/text-after.json").read_text())
        self.assertEqual((text["reason"], text["parser_reason"], text["missing"]), ("TEXT_PHASE_FAILED", None, []))
        self.assertEqual(len(text["not_reached"]), len(text["requested"]))
        self.assertEqual(record["phases"]["show_before"]["exit_code"], 2)

    def test_question_two_needs_the_called_instance_after_dfcc(self):
        record = self.profile(0)
        folder = self.state / "artifact" / "profiles" / "loop"
        before = json.loads((folder / "binary-before.json").read_text())
        for called, rows in (([], None), (before["called_from_small_sort_fallback"], [])):
            data = dict(before, called_from_small_sort_fallback=called)
            (folder / "binary-before.json").write_text(json.dumps(data))
            if rows is not None:
                after = json.loads((folder / "binary-after.json").read_text())
                (folder / "binary-after.json").write_text(json.dumps(dict(after, functions=rows)))
            with self.subTest(called=called):
                self.assertEqual(job.observations(folder, record)["q2_after_dfcc"], "NOT_DETERMINED")

    def test_job_step_records_a_failed_dfcc_and_keeps_questions_one_and_three(self):
        import fallback_report
        import fallback_run

        (self.fake / "fail-dfcc").touch()
        setup = {"status": "READY", "tool": {"binaries": {"goto_cc": {"path": self.bins["goto-cc"]},
                                                          "goto_instrument": {"path": self.bins["goto-instrument"]}}}}
        cal2.dump(self.state / "setup.json", setup)
        checks = []

        def identity(path, expected, **kwargs):
            checks.append((Path(path).name, tuple(expected)))
            return {"commit": expected[0]}

        # The test limits shrink the phase memory, so the request on disk differs from the in-memory one.
        with patch.object(fallback_run.spec, "identity", identity), \
                patch.object(fallback_run.spec, "git", return_value=spec.CANDIDATE[0]), \
                patch.object(gspec, "load", return_value=self.request), \
                self.assertRaisesRegex(cal2.RunError, "PROFILE_FAILED: loop"):
            fallback_run.goto(self.state, self.root / "std", self.tool, None,
                              {"goto_deadline": time.monotonic() + 600})
        # The job's own package and patched Kani, before and after the profile.
        self.assertEqual(checks, [("std", spec.CANDIDATE), ("tool", spec.TOOL), ("tool", spec.TOOL)])
        journal = json.loads((self.state / "goto.json").read_text())
        self.assertEqual((journal["status"], journal["profiles"]), ("PROFILE_FAILED", {"loop": "DFCC_FAILED"}))
        failed = json.loads((self.state / "artifact/profiles/loop/receipt.json").read_text())
        self.assertEqual(failed["status"], "DFCC_FAILED")
        self.assertIn("dfcc failed", failed["error"])
        self.assertIn("dfcc exploded", failed["phases"]["dfcc"]["stderr_tail"])
        self.assertNotIn("dfcc_verbose", failed["phases"])
        self.assertEqual(failed["phases"]["show_before"]["exit_code"], 0)
        self.assertEqual(failed["optional_failures"], {"dfcc_verbose": "SKIPPED_AFTER_DFCC_FAILURE",
                                                       "show_after": "SKIPPED_AFTER_DFCC_FAILURE"})
        self.assertEqual(failed["files"]["before"]["sha256"], failed["files"]["linked"]["sha256"])
        self.assertNotIn("after", failed["files"])
        # Questions 1 and 3 keep their answers from the GOTO before DFCC.
        observed = failed["observations"]
        self.assertEqual((observed["q1_before_dfcc"], observed["q2_after_dfcc"], observed["q3_called_instance"]),
                         ("ALL_THREE_ON_ACTUAL_LATCH", "NOT_DETERMINED", "UNIQUE_DIRECT_INSTANCE"))
        self.assertEqual(observed["q2_detail"]["after_available"], False)
        folder = self.state / "artifact/profiles/loop"
        self.assertEqual(json.loads((folder / "binary-after.json").read_text())["state"], "NOT_AVAILABLE")
        self.assertEqual(json.loads((folder / "text-after.json").read_text())["reason"], "TEXT_PHASE_NOT_RUN")
        self.assertEqual(len(json.loads((folder / "text-before.json").read_text())["blocks"]), 4)
        summary = fallback_report.goto_summary(self.state / "artifact", journal)
        self.assertEqual((summary["status"], summary["gates_slots"]), ("PROFILE_FAILED", False))
        self.assertEqual({key: value["matches"] for key, value in summary["profiles"][0]["expectations"].items()},
                         {"q1_before_dfcc": True, "q2_after_dfcc": False, "q3_called_instance": True})
        self.assertEqual(summary["profiles"][0]["q1_reader_check"]["state"], "CONSISTENT")

    def test_job_step_passes_and_refuses_without_setup_or_window(self):
        import fallback_report
        import fallback_run

        setup = {"status": "READY", "tool": {"binaries": {"goto_cc": {"path": self.bins["goto-cc"]},
                                                          "goto_instrument": {"path": self.bins["goto-instrument"]}}}}
        with patch.object(fallback_run.spec, "identity", return_value={"commit": "c"}), \
                patch.object(fallback_run.spec, "git", return_value=spec.CANDIDATE[0]), \
                patch.object(gspec, "load", return_value=self.request):
            for name, data, window, message in (
                    ("setup failed", dict(setup, status="SETUP_ERROR"), 600, "setup failed"),
                    ("no window", setup, 30, "no GOTO window left")):
                with self.subTest(case=name):
                    cal2.dump(self.state / "setup.json", data)
                    with self.assertRaisesRegex(cal2.RunError, "GOTO binding diagnostic FAILED"):
                        fallback_run.goto(self.state, self.root / "std", self.tool, None,
                                          {"goto_deadline": time.monotonic() + window})
                    journal = json.loads((self.state / "goto.json").read_text())
                    self.assertEqual(journal["status"], "FAILED")
                    self.assertIn(message, journal["error"])
            self.assertEqual(fallback_report.goto_summary(self.state / "artifact", journal)["profiles"],
                             [{"profile": "loop", "slot": "n10_loop_invariant", "status": "NOT_STARTED"}])
            cal2.dump(self.state / "setup.json", setup)
            fallback_run.goto(self.state, self.root / "std", self.tool, None,
                              {"goto_deadline": time.monotonic() + 600})
        journal = json.loads((self.state / "goto.json").read_text())
        self.assertEqual((journal["status"], journal["profiles"]), ("COMPLETE", {"loop": "COMPLETE"}))
        # The step's own timeout bounds the window even when the job schedule leaves more.
        self.assertLessEqual(journal["deadline_monotonic"] - journal["started_monotonic"],
                             spec.LIMITS["goto_seconds"] - 60)
        summary = fallback_report.goto_summary(self.state / "artifact", journal)
        self.assertTrue(all(value["matches"] for value in summary["profiles"][0]["expectations"].values()))
        self.assertEqual(summary["profiles"][0]["has_loop_contracts"], True)

    def test_metadata_must_name_the_exact_root_once(self):
        work = self.root / "work"
        work.mkdir()
        with self.assertRaisesRegex(ValueError, "0 Kani metadata files"):
            job.harness_metadata(work)
        model = work / "m.symtab.out"
        row = {"pretty_name": spec.SELECTOR, "mangled_name": "m", "goto_file": "m.symtab.out"}
        (work / "a.kani-metadata.json").write_text(json.dumps({"proof_harnesses": [row]}))
        self.assertEqual(job.harness_metadata(work)["linked"], str((work / "m.out").resolve()))
        (work / "b.kani-metadata.json").write_text(json.dumps({"proof_harnesses": [row]}))
        with self.assertRaisesRegex(ValueError, "2 metadata entries"):
            job.harness_metadata(work)
        (work / "b.kani-metadata.json").write_text(json.dumps({"proof_harnesses": [
            dict(row, pretty_name="other")]}))
        self.assertEqual(job.harness_metadata(work)["mangled_name"], "m")
        (work / "a.kani-metadata.json").write_text(json.dumps({"proof_harnesses": [
            dict(row, goto_file="/elsewhere/m.symtab.out")]}))
        with self.assertRaisesRegex(ValueError, "of this profile"):
            job.harness_metadata(work)
        del model


def fixture_bytes(**kwargs):
    """The serialized fixture program, deterministic for the same arguments."""
    captured = {}
    original = fixture.gb.parse

    def keep(data, **_):
        captured["data"] = bytes(data)
        return original(data)

    with patch.object(fixture.gb, "parse", keep):
        fixture.program(**kwargs)
    return captured["data"]


if __name__ == "__main__":
    unittest.main()
