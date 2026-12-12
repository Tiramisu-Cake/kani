# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen N10 loop contract package input, trigger, shallow bundle and package layout checks."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import fallback_request as spec

SLOT_IDS = ["n10_loop_invariant", "n10_loop_step_control", "n10_loop_no_suffix", "n10_original_reference"]
SLOT_PROFILES = [(name, 12) for name in SLOT_IDS]
STD_SOURCE = Path("/root/verify-rust-std-insert-loop-n10-p11")
# os.path.isdir returns False on any OSError; Path.is_dir raises PermissionError for an unreadable /root
# on Python 3.12, which made this module fail to import for the non-root CI user.
STD_SOURCE_AVAILABLE = os.path.isdir(STD_SOURCE)
# A local Kani clone with the stock pin; absent on the runner, where the source step applies the patch for real.
KANI_SOURCE = Path("/root/kani-loop-fnptr-sketch-20261207")
KANI_SOURCE_AVAILABLE = os.path.isdir(KANI_SOURCE)
FULL = "core::slice::sort::shared::smallsort::insert_tail"
PROBE_CFG = "kani_smallsort_fallback_n9_n10"
LOOP_CFG = "kani_smallsort_insert_loop_invariant"
SELECTOR = "slice::sort::shared::smallsort::verify::fallback_n8::n9_n10::n10_fallback_original"


def git(path, *args, **kwargs):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True, **kwargs).strip()


class KaniPatchTests(unittest.TestCase):
    """The source step's patch application on a real checkout of the stock pin, without submodules."""

    def checkout(self, root):
        path = Path(root) / "tool"
        path.mkdir()
        git(path, "init", "-q")
        git(path, "fetch", "-q", "--depth=1", str(KANI_SOURCE), spec.STOCK_TOOL[0])
        git(path, "checkout", "-q", "--detach", "FETCH_HEAD")
        return path

    @staticmethod
    def identity(path, expected, *, check_submodules=True, deadline=None):
        return original_identity(path, expected, check_submodules=False, deadline=deadline)

    @unittest.skipUnless(KANI_SOURCE_AVAILABLE, "local Kani clone with the stock pin unavailable")
    def test_patch_yields_the_frozen_tree_and_commit(self):
        with tempfile.TemporaryDirectory() as root, \
                patch.object(spec.shared, "identity", self.identity), \
                patch.dict(os.environ, {"GIT_AUTHOR_NAME": "someone", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z"}):
            path = self.checkout(root)
            record = spec.apply_kani_patch(path, deadline=time.monotonic() + 120)
            self.assertEqual((record["commit"], record["tree"]), spec.TOOL)
            self.assertEqual(record["stock"]["commit"], spec.STOCK_TOOL[0])
            self.assertEqual((record["patched"]["commit"], record["patched"]["clean"]), (spec.TOOL[0], True))
            self.assertEqual(record["patch"]["files"], sorted(spec.KANI_PATCH["files"]))
            self.assertEqual(git(path, "rev-parse", "HEAD^"), spec.STOCK_TOOL[0])
            self.assertEqual(git(path, "branch", "--show-current"), "")
            self.assertEqual(git(path, "log", "-1", "--format=%an <%ae> %ad|%cn %cd|%s", "--date=iso-strict"),
                             "CH8 patched Kani <ch8-patched-kani@invalid> 2026-12-07T00:00:00+00:00|"
                             "CH8 patched Kani 2026-12-07T00:00:00+00:00|" + spec.PATCH_COMMIT_MESSAGE)
            # A second application finds the patched checkout, not the stock pin.
            with self.assertRaisesRegex(ValueError, "checkout mismatch"):
                spec.apply_kani_patch(path)

    @unittest.skipUnless(KANI_SOURCE_AVAILABLE, "local Kani clone with the stock pin unavailable")
    def test_changed_patch_or_checkout_is_refused_before_any_change(self):
        with tempfile.TemporaryDirectory() as root, patch.object(spec.shared, "identity", self.identity):
            path = self.checkout(root)
            changed = Path(root) / "changed.patch"
            changed.write_bytes((spec.HERE / spec.KANI_PATCH["file"]).read_bytes().replace(b"remaining <= 4",
                                                                                           b"remaining <= 5", 1))
            with self.assertRaisesRegex(ValueError, "Kani patch digest mismatch"):
                spec.apply_kani_patch(path, changed)
            # Even with its digest frozen, a patch of other content gives another tree.
            with patch.dict(spec.KANI_PATCH, sha256=spec.sha256(changed)), \
                    self.assertRaisesRegex(ValueError, "is not the frozen tree"):
                spec.apply_kani_patch(path, changed)
            git(path, "reset", "-q", "--hard", spec.STOCK_TOOL[0])
            extra = Path(root) / "extra.patch"
            extra.write_bytes((spec.HERE / spec.KANI_PATCH["file"]).read_bytes() + (
                b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n"
                b"@@ -1 +1,2 @@\n " + git(path, "show", "HEAD:README.md").splitlines()[0].encode() + b"\n+extra\n"))
            with patch.dict(spec.KANI_PATCH, sha256=spec.sha256(extra)), \
                    self.assertRaisesRegex(ValueError, "touches other files"):
                spec.apply_kani_patch(path, extra)
            self.assertEqual(git(path, "status", "--porcelain"), "")
            (path / "README.md").write_text("dirty\n")
            with self.assertRaisesRegex(ValueError, "dirty checkout"):
                spec.apply_kani_patch(path)


original_identity = spec.shared.identity


class FallbackRequestTests(unittest.TestCase):
    def test_frozen_request_roster_and_budget(self):
        request = spec.load()
        self.assertEqual(request, spec.frozen_request())
        rows = request["roster"]
        self.assertEqual([(row["id"], row["object_bits"]) for row in rows], SLOT_PROFILES)
        self.assertEqual([row["slot"] for row in rows], [
            "N10-LOOP-INVARIANT", "N10-LOOP-STEP-CONTROL", "N10-LOOP-NO-SUFFIX", "N10-ORIGINAL-REFERENCE"])
        loop, step, no_suffix, reference = rows
        # One exact root, the probe's N10 Original, in every slot; only the cfg set differs.
        self.assertTrue(all(row["selector"] == SELECTOR for row in rows))
        self.assertEqual([row["cfg"] for row in rows], [
            [PROBE_CFG, LOOP_CFG], [PROBE_CFG, LOOP_CFG, "kani_smallsort_insert_loop_step_control"],
            [PROBE_CFG, LOOP_CFG, "kani_smallsort_insert_loop_no_suffix"], [PROBE_CFG]])
        self.assertEqual([row["kind"] for row in rows], ["loop", "step", "no_suffix", "probe"])
        self.assertTrue(all(row["role"] == "Original" and row["check"] is None and row["replace"] == [FULL]
                            and row["stubs"] == [] and row["seconds"] == 205 and not row["inspect_write_set"]
                            and row["unwind"] == 36 and row["require_reached_safety"] and not row["require_assigns"]
                            and row["n10_model"] is None and row["gate"] == {"role": "leaf_reference"}
                            for row in rows))
        self.assertEqual(request["replace_target"], FULL)
        self.assertEqual(request["cfg_sets"], spec.CFG_SETS)
        self.assertEqual(request["new_cfgs"], ["kani_smallsort_insert_loop_invariant",
                                               "kani_smallsort_insert_loop_step_control",
                                               "kani_smallsort_insert_loop_no_suffix"])
        self.assertEqual(request["overlay"], list(spec.CANDIDATE))
        self.assertEqual(request["overlay_chain"], [["7c48aa1e579ec6897361eb4d631ab4f80b472595",
                                                     "754e36ed2051c2110f7fd2890054a730d2ea320f"]])
        self.assertEqual(request["base"], ["ba127f03ae0e850257ffa8f280a82c53b784b289",
                                           "d86ab26b91860be1619448d8189dd031469f7d06"])
        self.assertEqual(request["base_parents"], ["791b83df97499363218aac418cc6055f3856a812"])
        self.assertTrue(all(row["overlay"] == request["overlay"] for row in rows))
        self.assertTrue(all(row["call_site"]["line"] == 815 and row["call_site"]["loop_lines"] == [812, 825]
                            and row["call_site"]["probe_line"] == 786 and row["call_site"]["base_line"] == 767
                            for row in rows))
        self.assertEqual([row["expected_verdict"] for row in rows], ["VERIFIED", "FAILED", "VERIFIED", "VERIFIED"])
        self.assertEqual([row["assertion_label"] for row in rows], [None, "Checkinvariantafterstepforloop", None, None])
        self.assertEqual(spec.CONTROL_LABELS, {"n10_loop_step_control": "Checkinvariantafterstepforloop"})
        self.assertEqual([row["loop_contract"]["mode"] for row in rows],
                         ["positive", "step_control", "positive", "absent"])
        self.assertEqual(loop["loop_contract"], {
            "mode": "positive", "has_loop_contracts": True, "file": "smallsort.rs", "lines": [788, 825],
            "function": "insertion_sort_shift_left",
            "instance": {"pretty": "slice::sort::shared::smallsort::insertion_sort_shift_left::<u64, for<'a, 'b> "
                                   "fn(&'a u64, &'b u64) -> bool>",
                         "v0": r"_RINv(?:Nt)+Cs[0-9A-Za-z]+_4core5slice4sort6shared9smallsort25insertion_sort_shift_"
                               r"leftyFG0_RL1_yRL0_yEbE[0-9A-Za-z_]*"},
            "head_classes": ["loop_invariant_base", "loop_invariant_step", "loop_decreases", "loop_assigns"],
            "heads": 1, "dfcc": "--apply-loop-contracts"})
        self.assertEqual([row["loop_contract"] for row in (step, no_suffix)],
                         [dict(loop["loop_contract"], mode="step_control"), loop["loop_contract"]])
        self.assertEqual(reference["loop_contract"], {"mode": "absent", "has_loop_contracts": False})
        self.assertTrue(all(row["geometry"] == {"backing": 12, "base": 1, "length": 10, "rel": [1, 9], "offset": 1,
                                                "frame": [0, 11]} for row in rows))
        # One contract identity: what the referenced leaves checked is what every slot replaces.
        contract = request["insert_tail_contract"]
        self.assertEqual([row["contract"]["sha256"] for row in rows], [contract["sha256"]] * 4)
        self.assertEqual([row["contract"]["cfg"] for row in rows], [sorted(row["cfg"]) for row in rows])
        self.assertEqual([(item["kind"], item["lines"]) for item in contract["clauses"]], [
            ("requires", [668, 679]), ("modifies", [680, 686]), ("requires", [690, 695]), ("ensures", [696, 703]),
            ("requires", [707, 712]), ("ensures", [713, 722])])
        self.assertEqual((contract["target"], contract["cfg"], contract["header_line"]), (FULL, [PROBE_CFG], 723))
        self.assertEqual(contract["sha256"], "7f4d23024b2c4dd42b9bff651df43e8158d32ee91d81fb4a7ff9c8043203d0e1")
        standard = request["standard_contract"]
        self.assertEqual(standard["clauses"], contract["clauses"][:4])
        self.assertEqual((standard["cfg"], standard["header_line"], standard["sha256"]),
                         ([], 723, "5b18d14c40724fadb090f91d9bba78cd50ce3efb83eba62c8a017e622e635446"))
        # The leaves of run 47727523556, one per r, on this contract and the probe profile.
        reference_run = request["leaf_reference"]
        self.assertEqual((reference_run["run_id"], reference_run["contract_sha256"], reference_run["cfg"],
                          reference_run["rustflags"], reference_run["kani_jobs"], reference_run["object_bits"],
                          reference_run["unwind"]),
                         ("47727523556", contract["sha256"], [PROBE_CFG], "--cfg=kani_smallsort_fallback_n9_n10",
                          "1", 12, 36))
        self.assertEqual(reference_run["contract"], contract)
        self.assertEqual([leaf["rel"] for leaf in reference_run["leaves"]], [9, 1, 2, 3, 4, 5, 6, 7, 8])
        self.assertTrue(all(leaf["outcome"] == "VERIFIED" and leaf["expectation_matches"]
                            and len(leaf["receipt_sha256"]) == 64 for leaf in reference_run["leaves"]))
        self.assertEqual(reference_run["gate"], {"state": "OPEN", "passed": 9, "required": 9,
                                                 "contract_sha256": contract["sha256"]})
        self.assertEqual(reference_run["std"], request["overlay_chain"][0])
        self.assertEqual(request["baseline"]["verification_seconds"], 48.515720372)
        self.assertEqual(request["baseline"]["first_cnf"], [1083443, 1502962])
        self.assertEqual(request["baseline"]["symex_steps"], 345236)
        self.assertEqual([row["covers"] for row in rows], [
            ["N10 fallback original returns", *spec.FALLBACK_INPUT_COVERS], spec.FALLBACK_INPUT_COVERS,
            ["N10 fallback original returns", *spec.FALLBACK_INPUT_COVERS],
            ["N10 fallback original returns", *spec.FALLBACK_INPUT_COVERS]])
        self.assertEqual([row["unsatisfied_covers"] for row in rows],
                         [[], ["N10 fallback original returns"], [], []])
        failing = [(row["id"], item["name"], item["class"], item["marker"], item["lines"], item["select_status"])
                   for row in rows for item in row["anchors"] if item["status"] == "FAILURE"]
        self.assertEqual(failing, [("n10_loop_step_control", "expected_failure", "loop_invariant_step",
                                    "Checkinvariantafterstepforloop", [788, 825], True)])
        positive = {"replaced_safety_requires": [668, 679], "replaced_n8_requires": [690, 695],
                    "replaced_n10_requires": [707, 712], "session": [451, 451], "regions": [452, 452],
                    "post": [456, 464]}
        for row in (loop, no_suffix, reference):
            self.assertEqual({item["name"]: item["lines"] for item in row["anchors"]}, positive)
        self.assertEqual({item["name"]: item["lines"] for item in step["anchors"]},
                         {"expected_failure": [788, 825]} | {name: lines for name, lines in positive.items()
                                                             if name != "post"})
        self.assertEqual(request["schema"], "smallsort-n10-loop-invariant-patched-kani-v1")
        # Stock pin plus the frozen fix; the patched tree and commit the source step must reproduce.
        self.assertEqual(request["stock_tool"], ["87c87010eda7797d7fa14033ca68bcbe17184a63",
                                                 "dc193aee93e8b6f2764ae49705337d62e5611540"])
        self.assertEqual(request["tool"], ["d55088a7481dac83002739f5cafc4aa4214d0c11",
                                           "fee7a80e8e0893449fd685ce0772f9f7b100278e"])
        self.assertEqual(request["kani_patch"]["sha256"],
                         "bffe9c66af1c31bd9828a1c6242d74d3f0c67b31a313959a4b0b48befe5796a6")
        self.assertEqual(spec.sha256(spec.HERE / request["kani_patch"]["file"]), request["kani_patch"]["sha256"])
        self.assertEqual(len(request["kani_patch"]["files"]), 9)
        stock = request["stock_reference"]
        self.assertEqual((stock["run_id"], stock["std"], stock["cfg"], stock["tool"], stock["outcome"]),
                         ("47744638023", request["overlay"], [PROBE_CFG], request["stock_tool"], "VERIFIED"))
        self.assertEqual((stock["verification_seconds"], stock["first_cnf"], stock["symex_steps"]),
                         (54.440564287, [1083443, 1502962], 345236))
        unbound = request["unbound_loop_run"]
        self.assertEqual((unbound["run_id"], unbound["id"], unbound["loop_contract_properties"],
                          unbound["first_cnf"]), ("47744638023", "n10_loop_invariant", 0, [1123179, 1573667]))
        self.assertEqual(request["expected_smallsort"], {"contract-harnesses": 68, "standard-harnesses": 187})
        self.assertEqual(request["expected_probe_smallsort"], {"contract-harnesses": 77, "standard-harnesses": 191})
        self.assertEqual((request["proof_credit"], request["go"], request["ledger"]), ("NONE", "NOT_GRANTED", "Item 2"))
        self.assertEqual(request["flags"], ["--exact", "--jobs=1", "--no-assert-contracts"])
        self.assertEqual((request["solver"], request["uninit_checks"], request["validity_checks"]),
                         ("cadical", False, False))
        limits = request["limits"]
        self.assertEqual((limits["job_seconds"], limits["setup_seconds"]), (7200, 3600))
        self.assertEqual((limits["cold_wall_seconds"], limits["acceptance_vt_seconds"]), (180, 120))
        self.assertEqual((limits["singleton_kib"], limits["reserve_kib"]), (4 * 1024 ** 2, 2 * 1024 ** 2))
        # Four windows of 205 s and 10 s headroom: 14:20; post-attestation and publication: 8 minutes.
        self.assertEqual(4 * (limits["singleton_seconds"] + limits["launch_headroom_seconds"]), 14 * 60 + 20)
        self.assertEqual(limits["post_attestation_seconds"] + limits["finalize_seconds"], 8 * 60)
        # The GOTO step of the loop slot after the slots: 15 minutes; 20:40 of the 120-minute cap remain.
        self.assertEqual(limits["goto_seconds"], 15 * 60)
        self.assertEqual(spec.JOB_REMAINDER_SECONDS, 20 * 60 + 40)
        # The published argv form, frozen per slot; the four slots differ only by their environment.
        self.assertEqual(list(request["argv"]), SLOT_IDS)
        for row in rows:
            argv = request["argv"][row["id"]]
            self.assertEqual(argv, [
                "<tool>/scripts/kani", "verify-std", "-Z", "unstable-options", "-Z", "function-contracts",
                "-Z", "mem-predicates", "-Z", "float-lib", "-Z", "c-ffi", "-Z", "loop-contracts", "-Z", "quantifiers",
                "-Z", "stubbing", "--no-assert-contracts", "--harness", SELECTOR, "--exact", "--jobs=1",
                "--output-format=regular", "-Z", "export-json", "--export-json", "<work>/export.json", "--verbose",
                "--target-dir", "<work>/kani-target", "<std>/library", "--cbmc-args", "--object-bits", "12"])
        self.assertEqual(request["slot_env"], {row["id"]: {
            "RUSTFLAGS": " ".join(f"--cfg={name}" for name in row["cfg"]), "KANI_JOBS": "1",
            "CARGO_ENCODED_RUSTFLAGS": None, "KANI_FLAGS": None, "KANI_ARGS": None} for row in rows})
        self.assertEqual(request["slot_env"]["n10_original_reference"]["RUSTFLAGS"], reference_run["rustflags"])
        self.assertEqual(spec.profile_rows(rows, "loop"), rows)
        self.assertEqual(spec.profile_rows(rows, "base"), [])
        self.assertEqual([name for name, frozen in spec.PROFILES.items() if frozen["discover"]], ["loop", "base"])

    def test_request_mutations_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            request = spec.frozen_request()
            for field in ("selector", "cfg", "check", "role", "unwind", "object_bits", "replace", "kind",
                          "stubs", "inspect_write_set", "expected_verdict", "assertion_label", "anchors",
                          "require_assigns", "call_site", "slot", "overlay", "contract", "gate", "geometry",
                          "n10_model", "unsatisfied_covers", "require_reached_safety", "loop_contract", "covers"):
                for index in (0, -1):
                    mutated = copy.deepcopy(request)
                    mutated["roster"][index][field] = "unexpected"
                    (path / "FALLBACK-REQUEST.json").write_text(json.dumps(mutated))
                    with self.subTest(field=field, index=index), self.assertRaisesRegex(ValueError, "request mismatch"):
                        spec.load(path, verify_bundle=False)
            for field in ("base", "base_parents", "smallsort_blob", "overlay", "tool", "cbmc",
                          "trigger_parent", "overlay_bundle_sha256", "flags", "solver", "overlay_chain",
                          "insert_tail_contract", "standard_contract", "leaf_reference", "baseline", "replace_target",
                          "cfg_sets", "new_cfgs", "expected_smallsort", "expected_probe_smallsort", "limits", "argv",
                          "slot_env"):
                mutated = request | {field: "0" * 40}
                (path / "FALLBACK-REQUEST.json").write_text(json.dumps(mutated))
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "request mismatch"):
                    spec.load(path, verify_bundle=False)
            (path / "FALLBACK-REQUEST.json").write_text(json.dumps(request))
            (path / "fallback-overlay.bundle").write_bytes(b"wrong bundle")
            with self.assertRaisesRegex(ValueError, "bundle digest mismatch"):
                spec.load(path)
            # A roster with another order, a second reference, another cfg, root or contract is refused.
            other_cfg = copy.deepcopy(spec.ROSTER)
            other_cfg[1]["cfg"] = [PROBE_CFG, LOOP_CFG]
            other_root = copy.deepcopy(spec.ROSTER)
            other_root[0]["selector"] = SELECTOR.replace("n10_", "n9_")
            other_contract = copy.deepcopy(spec.ROSTER)
            other_contract[2]["contract"]["sha256"] = "0" * 64
            two_references = copy.deepcopy(spec.ROSTER)
            two_references[2]["loop_contract"] = spec.loop_expectation("absent")
            no_probe = copy.deepcopy(spec.ROSTER)
            no_probe[3]["cfg"] = []
            no_probe[3]["kind"] = "base"
            for name, roster, message in (("reordered", [spec.ROSTER[1], spec.ROSTER[0], *spec.ROSTER[2:]],
                                           "another root, cfg set"),
                                          ("other cfg", other_cfg, "another root, cfg set"),
                                          ("other root", other_root, "another root, cfg set"),
                                          ("other contract", other_contract, "another root, cfg set"),
                                          ("two references", two_references, "one plain reference"),
                                          ("reference without the probe cfg", no_probe, "probe cfg in every slot")):
                with self.subTest(roster=name), patch.object(spec, "ROSTER", roster):
                    (path / "FALLBACK-REQUEST.json").write_text(json.dumps(spec.frozen_request()))
                    with self.assertRaisesRegex(ValueError, message):
                        spec.load(path, verify_bundle=False)
            # The budget must decompose into the 120-minute job and keep 8 minutes for attestation and publication.
            for limits, message in (({"setup_seconds": 61 * 60}, "budget decomposition"),
                                    ({"finalize_seconds": 7 * 60, "reserve_seconds": 60}, "budget decomposition"),
                                    ({"singleton_seconds": 210}, "singleton budget")):
                with self.subTest(limits=limits), patch.dict(spec.LIMITS, limits):
                    (path / "FALLBACK-REQUEST.json").write_text(json.dumps(spec.frozen_request()))
                    with self.assertRaisesRegex(ValueError, message):
                        spec.load(path, verify_bundle=False)

    def _trigger_repo(self, tmp, *, two_parents=False):
        path = Path(tmp) / "trigger"
        path.mkdir()
        subprocess.check_call(["git", "init", "-q", str(path)])
        subprocess.check_call(["git", "-C", str(path), "fetch", "--depth=1", str(spec.REPO),
                               spec.TRIGGER_PARENT], stdout=subprocess.DEVNULL)
        empty_tree = git(path, "hash-object", "-t", "tree", "-w", "--stdin", input="")
        secondary_parent = None
        if two_parents:
            secondary_parent = git(path, "-c", "user.name=Fallback Test", "-c",
                                   "user.email=fallback@example.invalid", "commit-tree", empty_tree,
                                   input="REV2 synthetic second parent [skip ci]\n")
        args = ["-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                "commit-tree", empty_tree, "-p", spec.TRIGGER_PARENT]
        if two_parents:
            args += ["-p", secondary_parent]
        sha = git(path, *args, input="REV2 synthetic trigger [skip ci]\n")
        git(path, "update-ref", "refs/heads/main", sha)
        git(path, "checkout", "-q", "--detach", sha)
        return path, sha, git(path, "rev-parse", "HEAD^{tree}")

    def _event_env(self, tmp, path, sha):
        event_path = Path(tmp) / "event.json"
        event_path.write_text(json.dumps({"after": sha, "before": "0" * 40,
                                          "ref": spec.REF, "deleted": False,
                                          "forced": False,
                                          "repository": {"full_name": spec.FORK}}))
        return {"GITHUB_REPOSITORY": spec.FORK, "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF": spec.REF, "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_RUN_ID": "12345", "GITHUB_SHA": sha,
                "GITHUB_EVENT_PATH": str(event_path)}

    def _entry_point(self, path, sha, approved_tree):
        workspace = path.parent
        runner = Path(tempfile.mkdtemp(dir=workspace))
        state = runner / "ch8-insert-loop-n10-patched"
        state.mkdir()
        # Child processes read the real clock, also when the self-test shifts this process's clock.
        (state / "epoch").write_text(str(time.clock_gettime(time.CLOCK_MONOTONIC)))
        output = runner / "output"
        env = os.environ | self._event_env(runner, path, sha) | {
            "GITHUB_WORKSPACE": str(workspace), "RUNNER_TEMP": str(runner), "RUNNER_OS": "Linux",
            "REV2_FALLBACK_STATE": str(state), "GITHUB_OUTPUT": str(output),
            "INSERT_LOOP_N10_PATCHED_TRIGGER_TREE": approved_tree,
        }
        return state, output, env

    def _control_checkout(self, workspace):
        path = workspace / "control"
        path.mkdir()
        git(path, "init", "-q")
        git(path, "fetch", "--depth=1", str(spec.REPO), spec.TRIGGER_PARENT)
        package = path / "ch8-cal1"
        package.mkdir()
        sources = [*spec.HERE.glob("*.py"), spec.HERE / "FALLBACK-REQUEST.json", spec.HERE / "fallback-overlay.bundle",
                   spec.HERE / "GOTO-BINDING-REQUEST.json", spec.HERE / spec.KANI_PATCH["file"]]
        for source in sources:
            shutil.copyfile(source, package / source.name)
        git(path, "add", "ch8-cal1")
        return path

    def _checkout_trigger_tree(self, path):
        tree = git(path, "write-tree")
        sha = git(path, "-c", "user.name=Tiramisu-Cake", "-c", "user.email=igkharin@gmail.com",
                  "commit-tree", tree, "-p", spec.TRIGGER_PARENT, input="REV2 synthetic trigger [skip ci]\n")
        git(path, "checkout", "-q", "--detach", sha)
        self.assertEqual(git(path, "rev-list", "--parents", "-n", "1", "HEAD"), f"{sha} {spec.TRIGGER_PARENT}")
        return sha, tree

    def _run_command(self, path, command, env):
        return subprocess.run([sys.executable, "-B", str(path / "ch8-cal1/fallback_run.py"), command],
                              cwd=path.parent, env=env, capture_output=True, text=True)

    def test_synthetic_exact_trigger_and_guard_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, sha, tree = self._trigger_repo(tmp)
            env = self._event_env(tmp, path, sha)
            self.assertEqual(spec.check_trigger(path, env, expected_tree=tree)["parent"],
                             spec.TRIGGER_PARENT)
            with self.assertRaises(TypeError):
                spec.check_trigger(path, env)
            for invalid_tree in (None, "", "unknown"):
                with self.assertRaisesRegex(ValueError, "approved trigger tree is missing or malformed"):
                    spec.check_trigger(path, env, expected_tree=invalid_tree)
            for key, value in (("GITHUB_REPOSITORY", "wrong/repo"),
                               ("GITHUB_EVENT_NAME", "workflow_dispatch"),
                               ("GITHUB_REF", "refs/heads/other"),
                               ("GITHUB_RUN_ATTEMPT", "2"),
                               ("GITHUB_SHA", "0" * 40)):
                invalid = dict(env, **{key: value})
                with self.subTest(key=key), self.assertRaises(ValueError):
                    spec.check_trigger(path, invalid, expected_tree=tree)
            with self.assertRaisesRegex(ValueError, "tree mismatch"):
                spec.check_trigger(path, env, expected_tree="0" * 40)
            event = Path(env["GITHUB_EVENT_PATH"])
            expected = json.loads(event.read_text())
            for field, value in (("after", "0" * 40), ("deleted", True), ("ref", "refs/heads/other"),
                                 ("repository", {"full_name": "wrong/repo"})):
                event.write_text(json.dumps(expected | {field: value}))
                with self.subTest(event_field=field), self.assertRaises(ValueError):
                    spec.check_trigger(path, env, expected_tree=tree)

    def test_synthetic_multi_parent_trigger_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, sha, tree = self._trigger_repo(tmp, two_parents=True)
            with self.assertRaisesRegex(ValueError, "sole commit parent"):
                spec.check_trigger(path, self._event_env(tmp, path, sha), expected_tree=tree)

    def test_production_pins_requires_approved_tree_and_rejects_one_added_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._control_checkout(Path(tmp))
            sha, approved_tree = self._checkout_trigger_tree(path)
            state, output, env = self._entry_point(path, sha, approved_tree)
            accepted = self._run_command(path, "pins", env)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(output.read_text().splitlines(), ["trigger_admitted=true",
                             f"std={spec.BASE[0]}", f"tool={spec.STOCK_TOOL[0]}"])
            self.assertEqual(spec.read(state / "trigger.json")["approved_tree"], approved_tree)

            state, output, env = self._entry_point(path, sha, "")
            rejected = self._run_command(path, "pins", env)
            self.assertEqual(rejected.returncode, 1, rejected.stderr)
            self.assertIn("approved trigger tree is missing or malformed", rejected.stderr)
            self.assertFalse(output.exists())

            (path / "unexpected.txt").write_text("different trigger tree\n")
            git(path, "add", "unexpected.txt")
            changed_sha, changed_tree = self._checkout_trigger_tree(path)
            self.assertNotEqual(changed_tree, approved_tree)
            self.assertEqual(git(path, "diff", "--name-status", approved_tree, changed_tree), "A\tunexpected.txt")
            state, output, env = self._entry_point(path, changed_sha, approved_tree)
            for command in ("pins", "sources", "prepare", "measure", "finish"):
                rejected = self._run_command(path, command, env)
                self.assertEqual(rejected.returncode, 1, rejected.stderr)
                self.assertIn("trigger tree mismatch", rejected.stderr)
            self.assertFalse(output.exists())
            self.assertFalse((state / "trigger.json").exists())
            self.assertFalse((state / "artifact").exists())

    def test_selftest_failure_finishes_with_its_named_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._control_checkout(Path(tmp))
            sha, tree = self._checkout_trigger_tree(path)
            state, output, env = self._entry_point(path, sha, tree)
            self.assertEqual(self._run_command(path, "pins", env).returncode, 0)
            records = Path(tmp) / "groups"
            records.mkdir()
            (records / "scale-native-group-2.diagnostic").write_text(
                "test modules failed to import: test_x: PermissionError: [Errno 13] Permission denied\n")
            recorded = subprocess.run([sys.executable, "-B", str(path / "ch8-cal1/selftest_groups.py"),
                                       "record-failure", "native", str(records), "2"],
                                      cwd=path / "ch8-cal1", env=env, capture_output=True, text=True)
            self.assertEqual(recorded.returncode, 1, recorded.stderr)
            finish = self._run_command(path, "finish", env)
            self.assertEqual(finish.returncode, 0, finish.stderr)
            artifact = state / "artifact"
            error = spec.read(artifact / "error.json")
            self.assertEqual(error["stage"], "selftest")
            self.assertIn("SELFTEST_FAILED at monotonic scale native, exit 2: group-2: test modules failed to import",
                          error["message"])
            index = spec.read(artifact / "index.json")
            self.assertIsNone(index["request_error"])
            self.assertIsNotNone(index["frozen_request_sha256"])
            for slot in spec.read(artifact / "SUMMARY.json")["slots"]:
                receipt = spec.read(artifact / slot["receipt"])
                self.assertEqual(receipt["outcome"], "NOT_STARTED")
                self.assertEqual(receipt["reason"], error["message"])

    def test_unreadable_std_source_does_not_break_import(self):
        with patch("os.stat", side_effect=PermissionError(13, "Permission denied")):
            self.assertFalse(os.path.isdir(STD_SOURCE))
            with self.assertRaises(PermissionError):
                STD_SOURCE.is_dir()

    def test_admitted_input_rejection_finishes_and_preserves_frozen_roster(self):
        for name, message in (("FALLBACK-REQUEST.json", "frozen N10 loop invariant request mismatch"),
                              ("fallback-overlay.bundle", "fallback overlay bundle digest mismatch")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                path = self._control_checkout(Path(tmp))
                (path / "ch8-cal1" / name).write_text("{}\n")
                git(path, "add", f"ch8-cal1/{name}")
                sha, tree = self._checkout_trigger_tree(path)
                state, output, env = self._entry_point(path, sha, tree)
                pins = self._run_command(path, "pins", env)
                self.assertEqual(pins.returncode, 1, pins.stderr)
                self.assertIn(message, pins.stderr)
                self.assertEqual(output.read_text(), "trigger_admitted=true\n")
                self.assertEqual(spec.read(state / "error.json")["stage"], "pins")

                finish = self._run_command(path, "finish", env)
                self.assertEqual(finish.returncode, 0, finish.stderr)
                artifact = state / "artifact"
                self.assertIn(message, spec.read(artifact / "error.json")["message"])
                index = spec.read(artifact / "index.json")
                self.assertIn("error.json", index["members"])
                self.assertIn(message, index["request_error"])
                self.assertEqual(index["trigger"]["tree"], tree)
                self.assertEqual(spec.read(artifact / "request.json"), spec.frozen_request())
                slots = spec.read(artifact / "SUMMARY.json")["slots"]
                self.assertEqual([(row["id"], row["object_bits"], row["outcome"]) for row in slots], [
                    (key, object_bits, "NOT_STARTED") for key, object_bits in SLOT_PROFILES
                ])
                for slot, row in zip(slots, spec.ROSTER, strict=True):
                    receipt = spec.read(artifact / slot["receipt"])
                    self.assertEqual(receipt["selector"], row["selector"])
                    self.assertEqual(receipt["object_bits"], slot["object_bits"])
                    self.assertIn(message, receipt["reason"])
                    self.assertIsNone(receipt["argv"])
                self.assertFalse((state / "setup").exists())
                self.assertFalse((state / "work").exists())

    def _shallow_base(self, tmp):
        clone = Path(tmp) / "std"
        subprocess.check_call(["git", "init", "-q", str(clone)])
        subprocess.check_call(["git", "-C", str(clone), "fetch", "-q", "--depth=1", str(STD_SOURCE), spec.BASE[0]])
        git(clone, "checkout", "-q", "--detach", "FETCH_HEAD")
        return clone

    def _mutated_candidate(self, clone, path, text):
        """A synthetic package commit on the probe with one file replaced; returns its commit and tree."""
        git(clone, "checkout", "-q", "--detach", spec.CANDIDATE[0])
        (clone / path).write_text(text)
        git(clone, "add", path)
        sha = git(clone, "-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                  "commit-tree", git(clone, "write-tree"), "-p", spec.PROBE[0], input="synthetic package [skip ci]\n")
        tree = git(clone, "rev-parse", f"{sha}^{{tree}}")
        git(clone, "checkout", "-q", "-f", "--detach", spec.BASE[0])
        return sha, tree

    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned package is absent")
    def test_shallow_bundle_import_has_no_ref_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            clone = self._shallow_base(tmp)
            self.assertEqual(git(clone, "rev-parse", "--is-shallow-repository"), "true")
            refs_before = subprocess.run(["git", "-C", str(clone), "show-ref", "--head"],
                                         text=True, stdout=subprocess.PIPE).stdout
            evidence = spec.check_bundle(clone)
            refs_after = subprocess.run(["git", "-C", str(clone), "show-ref", "--head"],
                                        text=True, stdout=subprocess.PIPE).stdout
            self.assertEqual(refs_after, refs_before)
            self.assertEqual(evidence["candidate"], {"commit": spec.CANDIDATE[0], "tree": spec.CANDIDATE[1],
                                                     "files": sorted(spec.CANDIDATE_FILES),
                                                     "loop_module_blob": spec.LOOP_MODULE_BLOB})
            self.assertEqual(evidence["probe"]["commit"], spec.PROBE[0])
            self.assertEqual(evidence["base"]["smallsort_blob"], spec.SMALLSORT_BLOB)
            self.assertEqual(evidence["call_site"]["line"], 815)
            self.assertEqual(evidence["insert_tail_contract"], spec.INSERT_TAIL_CONTRACT)
            self.assertEqual(evidence["standard_contract"], spec.STANDARD_CONTRACT)
            self.assertEqual(evidence["leaf_reference"]["state"], "APPLICABLE")
            self.assertEqual(set(evidence["leaf_reference"]["slot_contracts"].values()), {spec.CONTRACT_SHA256})
            # A different base, probe or tree pin must fail even though the imported objects remain valid.
            with patch.object(spec, "BASE", (spec.BASE[0], spec.CANDIDATE[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_candidate_layout(clone)
            with patch.object(spec, "PROBE", (spec.PROBE[0], spec.BASE[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_candidate_layout(clone)
            with patch.object(spec, "SMALLSORT_BLOB", "0" * 40):
                with self.assertRaisesRegex(ValueError, "blob differs"):
                    spec.check_candidate_layout(clone)
            with patch.dict(spec.PROBE_BLOBS, {spec.MODULE: "0" * 40}):
                with self.assertRaisesRegex(ValueError, "probe blob differs"):
                    spec.check_candidate_layout(clone)
            with patch.object(spec, "CANDIDATE", (spec.CANDIDATE[0], spec.BASE[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_candidate_layout(clone, spec.CANDIDATE[0])
            self.check_candidate_mutations(clone)

    def check_candidate_mutations(self, clone):
        """A package that changes the runtime, the annotation, the counter, a cfg entry, the module declaration, the
        loop model, the probe root or an anchor coordinate, or touches another file, is rejected."""
        show = {name: git(clone, "show", f"{spec.CANDIDATE[0]}:{name}") + "\n"
                for name in (spec.ROOT + ".rs", spec.MODULE, spec.LOOP_MODULE, spec.MANIFEST, spec.PARENT_MODULE)}
        runtime, module, model, cargo, parent = (show[name] for name in (
            spec.ROOT + ".rs", spec.MODULE, spec.LOOP_MODULE, spec.MANIFEST, spec.PARENT_MODULE))
        guard = "all(kani, kani_smallsort_fallback_n9_n10, kani_smallsort_insert_loop_invariant)"
        cases = (
            ("body", spec.ROOT + ".rs", runtime.replace("        if !is_less(&*tail, &*sift) {",
                                                        "        if !is_less(&*sift, &*tail) {", 1), "changed outside"),
            ("annotation without the probe cfg", spec.ROOT + ".rs", runtime.replace(
                "            " + guard + ",\n            kani::loop_invariant(",
                "            all(kani, kani_smallsort_insert_loop_invariant),\n            kani::loop_invariant(", 1),
             "loop contract blocks"),
            ("no loop modifies", spec.ROOT + ".rs", runtime.replace(
                "                &raw mut remaining,\n", "", 1), "loop contract blocks"),
            ("no measure", spec.ROOT + ".rs", runtime.replace(
                "            kani::loop_decreases(remaining)\n", "", 1), "loop contract blocks"),
            ("ungated counter", spec.ROOT + ".rs", runtime.replace(
                "            #[cfg(all(kani, kani_smallsort_fallback_n9_n10, kani_smallsort_insert_loop_invariant))]\n"
                "            {\n                remaining -= 1;\n            }\n",
                "            {\n                remaining -= 1;\n            }\n", 1), "loop contract blocks"),
            ("attribute on the operand", spec.ROOT + ".rs", runtime.replace(
                "            {\n                remaining -= 1;\n            }\n", "            remaining -= 1;\n", 1),
             "loop contract blocks"),
            ("counter outside", spec.ROOT + ".rs", runtime.replace(
                "    let len = v.len();\n    if offset == 0 || offset > len {",
                "    let len = v.len();\n    // remaining\n    if offset == 0 || offset > len {", 1),
             "outside its frozen blocks"),
            ("published length", spec.ROOT + ".rs", runtime.replace(
                "        insert_tail_modifies_len(begin, tail)\n    ))\n)]\n",
                "        insert_tail_contract_len(begin, tail)\n    ))\n)]\n", 1), "changed outside"),
            ("manifest", spec.MANIFEST, cargo.replace(
                "    'cfg(kani_smallsort_insert_loop_no_suffix)',\n",
                "    'cfg(kani_smallsort_insert_loop_no_suffix)',\n    'cfg(kani_smallsort_insert_loop_n12)',\n", 1),
             "Cargo.toml changed"),
            ("missing cfg entry", spec.MANIFEST, cargo.replace(
                "    'cfg(kani_smallsort_insert_loop_step_control)',\n", "", 1), "Cargo.toml loop cfg"),
            ("ungated child", spec.MODULE, module.replace(
                "#[cfg(kani_smallsort_insert_loop_invariant)]\npub(in super::super::super) mod n10_loop;\n",
                "pub(in super::super::super) mod n10_loop;\n", 1), "loop module declaration"),
            ("probe root changed", spec.MODULE, module.replace(
                "    kani::cover(true, \"N10 fallback original returns\");",
                "    kani::cover(v[1] <= v[2], \"N10 fallback original returns\");", 1), "changed outside"),
            ("other file", spec.PARENT_MODULE, parent + "// unrelated\n", "path statuses"),
            ("ready only", spec.LOOP_MODULE, model.replace(
                "        let LoopEntry::Ready(saved) = entry else {\n            return false;\n",
                "        let LoopEntry::Ready(saved) = entry else {\n            return true;\n", 1),
             "loop model blob|fail closed"),
            ("default false", spec.LOOP_MODULE, model.replace(
                "        _entry: &LoopEntry,\n    ) -> bool {\n        true\n", "        _entry: &LoopEntry,\n"
                "    ) -> bool {\n        false\n", 1), "loop model blob|answer `true`"),
            ("open capture", spec.LOOP_MODULE, model.replace("            || offset != 1\n", "", 1),
             "loop model blob|fail closed"),
            ("no step conjunct", spec.LOOP_MODULE, model.replace(" || k == 1)", " || k <= 9)", 1),
             "loop model blob|fail closed"),
            ("no suffix by default", spec.LOOP_MODULE, model.replace(
                "cfg!(kani_smallsort_insert_loop_no_suffix)", "true", 1), "loop model blob|fail closed"),
            ("a write", spec.LOOP_MODULE, model.replace(
                "    unsafe { base.add(I).read() }", "    unsafe { base.add(I).write(0) };\n    0", 1),
             "loop model blob|only read"),
        )
        for name, path, text, message in cases:
            with self.subTest(candidate_mutation=name):
                self.assertNotEqual(text, show[path])
                sha, tree = self._mutated_candidate(clone, path, text)
                with patch.object(spec, "CANDIDATE", (sha, tree)):
                    with self.assertRaisesRegex(ValueError, message):
                        spec.check_candidate_layout(clone, sha)
        # The model checks, with the frozen blob set aside, still reject each model mutation.
        for name, path, text, message in cases:
            if path == spec.LOOP_MODULE:
                with self.subTest(model_shape=name), self.assertRaisesRegex(ValueError, message.split("|")[1]):
                    spec.check_loop_module(text)
        spec.check_loop_module(model)
        for text, message in ((model.replace("    let probe = LtU64::probe();\n",
                                             "    let probe = LtU64::probe();\n    kani::assume(probe > 0);\n", 1),
                               "only read"),
                              (model + "\nfn spin() {\n    while true {}\n}\n", "only read"),
                              (model + "\nimpl<F> N10Loop<u64, F> for () {}\n", "answer `true`")):
            with self.subTest(model_text=text[-40:]), self.assertRaisesRegex(ValueError, message):
                spec.check_loop_module(text)
        # A commit on another parent is not the package.
        sha = git(clone, "-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                  "commit-tree", spec.CANDIDATE[1], "-p", spec.BASE[0], input="synthetic child [skip ci]\n")
        with patch.object(spec, "CANDIDATE", (sha, spec.CANDIDATE[1])), \
                self.assertRaisesRegex(ValueError, "sole parent mismatch"):
            spec.check_candidate_layout(clone, sha)

    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned package is absent")
    def test_package_undoes_to_the_probe_and_keeps_the_leaf_code(self):
        def show(revision, name):
            return git(STD_SOURCE, "show", f"{revision}:{name}") + "\n"

        runtime, probe = show(spec.CANDIDATE[0], spec.ROOT + ".rs"), show(spec.PROBE[0], spec.ROOT + ".rs")
        self.assertEqual(spec.probe_runtime_of(runtime), probe)
        self.assertEqual(spec.probe_module_of(show(spec.CANDIDATE[0], spec.MODULE)), show(spec.PROBE[0], spec.MODULE))
        self.assertEqual(spec.probe_manifest_of(show(spec.CANDIDATE[0], spec.MANIFEST)),
                         show(spec.PROBE[0], spec.MANIFEST))
        lines = runtime.splitlines()
        self.assertEqual(lines[814], "            insert_tail(v_base, tail, is_less);")
        self.assertEqual(lines[811], "        while tail != v_end {")
        self.assertEqual(probe.splitlines()[785], "            insert_tail(v_base, tail, is_less);")
        # The leaves' code: insert_tail with its contract and the probe module are byte for byte the probe's; the
        # caller differs only by the cfg-gated blocks, which the leaves build without.
        cut = runtime.index("/// Sort `v` assuming")
        self.assertEqual(runtime[:cut], probe[:probe.index("/// Sort `v` assuming")])
        for name in (spec.PARENT_MODULE, spec.VERIFY + ".rs", spec.VERIFY + "/insert_tail_contracts.rs"):
            self.assertEqual(show(spec.CANDIDATE[0], name), show(spec.PROBE[0], name))
        self.assertEqual(git(STD_SOURCE, "diff", "--name-only", spec.PROBE[0], spec.CANDIDATE[0]).splitlines(),
                         sorted(spec.CANDIDATE_FILES))
        module = show(spec.CANDIDATE[0], spec.MODULE)
        spec.check_anchor_sources({"smallsort.rs": runtime, "n9_n10.rs": module}, spec.ROSTER)
        for shifted in ({"n9_n10.rs": "\n" + module}, {"smallsort.rs": probe}):
            with self.assertRaisesRegex(ValueError, "not at its pinned source lines"):
                spec.check_anchor_sources({"smallsort.rs": runtime, "n9_n10.rs": module} | shifted, spec.ROSTER)

    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned package is absent")
    def test_insert_tail_contract_identity_is_the_leaves_one_under_every_slot_cfg(self):
        runtime = git(STD_SOURCE, "show", f"{spec.CANDIDATE[0]}:{spec.ROOT}.rs") + "\n"
        probe = git(STD_SOURCE, "show", f"{spec.PROBE[0]}:{spec.ROOT}.rs") + "\n"
        for row in spec.ROSTER:
            with self.subTest(row=row["id"]):
                observed = spec.insert_tail_contract(runtime, row["cfg"])
                self.assertEqual(observed, row["contract"])
                self.assertEqual(spec.contract_core(observed), spec.contract_core(spec.insert_tail_contract(
                    probe, [PROBE_CFG])))
        self.assertEqual(spec.insert_tail_contract(runtime, []), spec.STANDARD_CONTRACT)
        # A loop cfg without the probe cfg leaves the probe clauses out.
        self.assertEqual(spec.insert_tail_contract(runtime, [LOOP_CFG])["sha256"], spec.STANDARD_CONTRACT_SHA256)
        changed = runtime.replace("N10Model<T, F>>::tail_pre(\n        begin, tail, is_less,",
                                  "N10Model<T, F>>::tail_pre(\n        tail, begin, is_less,", 1)
        self.assertNotEqual(spec.insert_tail_contract(changed, [PROBE_CFG, LOOP_CFG])["sha256"], spec.CONTRACT_SHA256)
        for old_text, new_text, message in (
                ("#[cfg_attr(\n    kani,\n    crate::kani::modifies(", "#[cfg_attr(\n    kani,\n    crate::kani::assigns(",
                 "requires, modifies or ensures"),
                ("#[cfg_attr(\n    kani,\n    crate::kani::modifies(", "#[cfg_attr(\n    feature = \"x\",\n"
                 "    crate::kani::modifies(", "unsupported cfg predicate"),
                ("unsafe fn insert_tail<T, F: FnMut(&T, &T) -> bool>(",
                 "#[inline]\nunsafe fn insert_tail<T, F: FnMut(&T, &T) -> bool>(", "not a guarded contract clause"),
                ("unsafe fn insert_tail<T, F", "unsafe fn insert_tail2<T, F", "header is missing")):
            with self.subTest(error=message), self.assertRaisesRegex(ValueError, message):
                spec.insert_tail_contract(runtime.replace(old_text, new_text, 1), [PROBE_CFG])


if __name__ == "__main__":
    unittest.main()
