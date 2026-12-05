# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen REV2 N8 lenform leaves, gate and lean composition input, trigger, and shallow bundle checks."""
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

import fallback_request as spec

SLOT_PROFILES = [(name, 12) for name in (
    *(f"n8_leaf_r{rel}_check_lenform" for rel in (7, 1, 2, 3, 4, 5, 6)),
    "n8_fallback_original_lenform_lean", "n8_fallback_lean_corrupt_low_bit",
)]
STD_SOURCE = Path("/root/verify-rust-std-rev2-fallback-n8-lean-w11")
# os.path.isdir returns False on any OSError; Path.is_dir raises PermissionError for an unreadable /root
# on Python 3.12, which made this module fail to import for the non-root CI user.
STD_SOURCE_AVAILABLE = os.path.isdir(STD_SOURCE)


def git(path, *args, **kwargs):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True, **kwargs).strip()


class FallbackRequestTests(unittest.TestCase):
    def test_frozen_request_roster_and_budget(self):
        request = spec.load()
        self.assertEqual(request, spec.frozen_request())
        rows = request["roster"]
        self.assertEqual([(row["id"], row["object_bits"]) for row in rows], SLOT_PROFILES)
        self.assertEqual([row["slot"] for row in rows], [
            *(f"N8-LEAF-R{rel}-CHECK-LENFORM" for rel in (7, 1, 2, 3, 4, 5, 6)),
            "N8-FALLBACK-ORIGINAL-LENFORM-LEAN", "N8-FALLBACK-LEAN-CORRUPT-LOW-BIT"])
        leaves, (original, control) = rows[:7], rows[7:]
        self.assertEqual([row["role"] for row in rows], ["Check"] * 7 + ["Original", "Original"])
        self.assertEqual([row["check"] for row in rows], ["insert_tail"] * 7 + [None, None])
        full = "core::slice::sort::shared::smallsort::insert_tail"
        self.assertEqual([row["replace"] for row in rows], [[]] * 7 + [[full]] * 2)
        self.assertEqual(request["replace_target"], full)
        self.assertEqual(spec.profile_rows(rows, "lean"), rows)
        self.assertEqual(request["overlay"], ["9171f0ebd4ca2dab034a90557f4a25a9c40184fd",
                                              "5458ea4372169b2533471db8c0715011fb18c198"])
        self.assertEqual(request["overlay_chain"], [list(spec.PRIOR_OVERLAY), list(spec.OVERLAY),
                                                    list(spec.LENFORM_OVERLAY), list(spec.COMPOSE_OVERLAY)])
        cfg = ["kani_smallsort_fallback_n8", "kani_smallsort_insert_tail_lenform"]
        self.assertEqual(request["cfg"], cfg)
        self.assertTrue(all(row["overlay"] == request["overlay"] and row["cfg"] == cfg
                            and row["call_site"]["line"] == 791 and row["call_site"]["loop_lines"] == [788, 794]
                            and row["call_site"]["base_line"] == 724 for row in rows))
        self.assertTrue(all(row["unwind"] == 36 and row["stubs"] == [] and row["seconds"] == 205
                            and not row["inspect_write_set"] for row in rows))
        self.assertEqual([row["require_assigns"] for row in rows], [True] * 7 + [False, False])
        self.assertEqual([row["expected_verdict"] for row in rows], ["VERIFIED"] * 8 + ["FAILED"])
        self.assertEqual([row["assertion_label"] for row in rows], [None] * 8 + ["REV2_N8_FALLBACK_LEAN_FULL_MULTIPLICITY"])
        # Every leaf checks one call geometry; together they cover the seven calls of the fallback loop.
        self.assertEqual([row["gate"] for row in leaves], [{"role": "leaf", "rel": rel} for rel in (7, 1, 2, 3, 4, 5, 6)])
        self.assertEqual([row["geometry"] for row in leaves], [
            {"backing": 10, "base": 1, "length": rel + 1, "rel": [rel, rel], "offset": rel} for rel in (7, 1, 2, 3, 4, 5, 6)])
        self.assertTrue(all(row["gate"] == {"role": "after_leaves"} and row["geometry"]["rel"] == [1, 7]
                            for row in (original, control)))
        self.assertEqual(request["leaf_gate"], {
            "leaves": [row["id"] for row in leaves], "rels": [1, 2, 3, 4, 5, 6, 7], "target": full,
            "contract_sha256": request["insert_tail_contract"]["sha256"], "cfg": cfg, "overlay": request["overlay"]})
        # One frozen contract identity: what every leaf checks is what every composition replaces.
        contract = request["insert_tail_contract"]
        self.assertTrue(all(row["contract"] == contract for row in rows))
        self.assertEqual([(item["kind"], item["lines"]) for item in contract["clauses"]], [
            ("requires", [686, 697]), ("modifies", [706, 712]), ("requires", [714, 719]), ("ensures", [720, 727])])
        self.assertEqual((contract["target"], contract["cfg"], contract["header_line"]), (full, cfg, 728))
        self.assertTrue(all(row["covers"] == spec.LEAF_COVERS for row in leaves))
        self.assertEqual(original["covers"], ["REV2_N8 fallback original lean returns", *spec.FALLBACK_INPUT_COVERS])
        self.assertEqual(control["covers"], ["REV2_N8 fallback lean control returns"])
        failing = [item for row in rows for item in row["anchors"] if item["status"] == "FAILURE"]
        self.assertEqual([(item["name"], item["description"], item["lines"]) for item in failing],
                         [("multiplicity_failure", "REV2_N8_FALLBACK_LEAN_FULL_MULTIPLICITY", [894, 894])])
        self.assertEqual(spec.CONTROL_LABELS, {control["selector"]: control["assertion_label"]})
        for row in leaves:
            lines = {item["name"]: item["lines"] for item in row["anchors"]}
            self.assertEqual((lines["active_ensures"], lines["region"]), ([720, 727], [630, 630]))
        for row in (original, control):
            lines = {item["name"]: item["lines"] for item in row["anchors"]}
            self.assertEqual((lines["replaced_safety_requires"], lines["replaced_n8_requires"]), ([686, 697], [714, 719]))
        # The lean roots keep one combined post anchor instead of the per-label frame, order and multiplicity.
        self.assertEqual({item["name"]: item["lines"] for item in original["anchors"]}, {
            "replaced_safety_requires": [686, 697], "replaced_n8_requires": [714, 719], "activation": [815, 815],
            "regions": [816, 816], "post": [820, 828]})
        self.assertEqual({item["name"]: item["lines"] for item in control["anchors"]}, {
            "multiplicity_failure": [894, 894], "replaced_safety_requires": [686, 697],
            "replaced_n8_requires": [714, 719], "input_premise": [849, 852], "activation": [857, 857],
            "before_corruption": [861, 869], "corruption_keeps_frame": [886, 893]})
        self.assertEqual([len(row["anchors"]) for row in rows], [8] * 7 + [5, 7])
        self.assertFalse(any(item["class"] == "unwind" for row in rows for item in row["anchors"]))
        self.assertEqual(request["schema"], "smallsort-rev2-fallback-n8-lenform-lean-v1")
        self.assertEqual(request["tool"], ["87c87010eda7797d7fa14033ca68bcbe17184a63",
                                           "dc193aee93e8b6f2764ae49705337d62e5611540"])
        self.assertEqual(request["base"], ["791b83df97499363218aac418cc6055f3856a812",
                                           "ee5ae2e4d5d2166943cb3b50957faad7e2b4a7b6"])
        self.assertEqual(request["proof_credit"], "NONE")
        self.assertEqual(request["flags"], ["--exact", "--jobs=1", "--no-assert-contracts"])
        limits = request["limits"]
        self.assertEqual((limits["job_seconds"], limits["setup_seconds"]), (7200, 3000))
        self.assertEqual((limits["cold_wall_seconds"], limits["acceptance_vt_seconds"]), (180, 120))
        self.assertEqual((limits["singleton_kib"], limits["reserve_kib"]), (4 * 1024 ** 2, 2 * 1024 ** 2))
        self.assertEqual(spec.JOB_REMAINDER_SECONDS, 885)

    def test_request_mutations_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            request = spec.frozen_request()
            for field in ("selector", "cfg", "check", "role", "unwind", "object_bits", "replace",
                          "stubs", "inspect_write_set", "expected_verdict", "assertion_label", "anchors",
                          "require_assigns", "call_site", "slot", "overlay", "contract", "gate", "geometry"):
                mutated = copy.deepcopy(request)
                mutated["roster"][0][field] = "unexpected"
                (path / "FALLBACK-REQUEST.json").write_text(json.dumps(mutated))
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "request mismatch"):
                    spec.load(path, verify_bundle=False)
            for field in ("base", "base_parents", "smallsort_blob", "overlay", "tool", "cbmc",
                          "trigger_parent", "overlay_bundle_sha256", "flags", "solver", "overlay_chain",
                          "insert_tail_contract", "leaf_gate", "replace_target"):
                mutated = request | {field: "0" * 40}
                (path / "FALLBACK-REQUEST.json").write_text(json.dumps(mutated))
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "request mismatch"):
                    spec.load(path, verify_bundle=False)
            (path / "FALLBACK-REQUEST.json").write_text(json.dumps(request))
            (path / "fallback-overlay.bundle").write_bytes(b"wrong bundle")
            with self.assertRaisesRegex(ValueError, "bundle digest mismatch"):
                spec.load(path)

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
        state = runner / "ch8-rev2-fallback-n8-lean"
        state.mkdir()
        # Child processes read the real clock, also when the self-test shifts this process's clock.
        (state / "epoch").write_text(str(time.clock_gettime(time.CLOCK_MONOTONIC)))
        output = runner / "output"
        env = os.environ | self._event_env(runner, path, sha) | {
            "GITHUB_WORKSPACE": str(workspace), "RUNNER_TEMP": str(runner), "RUNNER_OS": "Linux",
            "REV2_FALLBACK_STATE": str(state), "GITHUB_OUTPUT": str(output),
            "REV2_FALLBACK_N8_LEAN_TRIGGER_TREE": approved_tree,
        }
        return state, output, env

    def _control_checkout(self, workspace):
        path = workspace / "control"
        path.mkdir()
        git(path, "init", "-q")
        git(path, "fetch", "--depth=1", str(spec.REPO), spec.TRIGGER_PARENT)
        package = path / "ch8-cal1"
        package.mkdir()
        sources = [*spec.HERE.glob("*.py"), spec.HERE / "FALLBACK-REQUEST.json", spec.HERE / "fallback-overlay.bundle"]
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
                             f"std={spec.BASE[0]}", f"tool={spec.TOOL[0]}"])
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
        from unittest.mock import patch
        with patch("os.stat", side_effect=PermissionError(13, "Permission denied")):
            self.assertFalse(os.path.isdir(STD_SOURCE))
            with self.assertRaises(PermissionError):
                STD_SOURCE.is_dir()

    def test_admitted_input_rejection_finishes_and_preserves_frozen_roster(self):
        for name, message in (("FALLBACK-REQUEST.json", "frozen REV2 fallback request mismatch"),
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
                for slot in slots:
                    receipt = spec.read(artifact / slot["receipt"])
                    self.assertEqual(receipt["selector"], spec.PREFIX + slot["id"])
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

    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned overlay is absent")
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
            self.assertEqual(evidence["overlay"]["commit"], spec.OVERLAY[0])
            self.assertEqual(len(evidence["overlay"]["files"]), 4)
            self.assertEqual(evidence["base"]["smallsort_blob"], spec.SMALLSORT_BLOB)
            self.assertEqual(evidence["call_site"]["line"], 791)
            self.assertEqual(evidence["lenform_overlay"]["commit"], spec.LENFORM_OVERLAY[0])
            self.assertEqual(len(evidence["lenform_overlay"]["files"]), 3)
            self.assertEqual(evidence["compose_overlay"]["commit"], spec.COMPOSE_OVERLAY[0])
            self.assertEqual(evidence["compose_overlay"]["files"], [spec.MODULE])
            self.assertEqual(evidence["lean_overlay"], {"commit": spec.LEAN_OVERLAY[0], "tree": spec.LEAN_OVERLAY[1],
                                                        "files": [spec.MODULE]})
            self.assertEqual(evidence["insert_tail_contract"], spec.INSERT_TAIL_CONTRACT)

            # A different base or tree pin must fail even though the imported objects remain valid.
            from unittest.mock import patch
            with patch.object(spec, "BASE", (spec.BASE[0], spec.OVERLAY[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_overlay_layout(clone)
            with patch.object(spec, "SMALLSORT_BLOB", "0" * 40):
                with self.assertRaisesRegex(ValueError, "blob differs"):
                    spec.check_overlay_layout(clone)
            with patch.object(spec, "OVERLAY", (spec.OVERLAY[0], spec.BASE[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_overlay_layout(clone, spec.OVERLAY[0])
            with patch.object(spec, "PRIOR_OVERLAY", (spec.PRIOR_OVERLAY[0], spec.OVERLAY[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_overlay_layout(clone)

            # A rel7 commit that edits a published line of the module or touches another file is rejected.
            module = git(clone, "show", f"{spec.OVERLAY[0]}:{spec.MODULE}") + "\n"
            for name, path, text in (
                    ("edited", spec.MODULE, module.replace("const MAX_REL: usize = ACTIVE_LEN - 1;",
                                                           "const MAX_REL: usize = ACTIVE_LEN - 2;", 1)),
                    ("other file", spec.ROOT + ".rs", None)):
                with self.subTest(mutation=name):
                    git(clone, "checkout", "-q", "--detach", spec.OVERLAY[0])
                    target = clone / path
                    target.write_text(text if text is not None else target.read_text() + "// extra\n")
                    git(clone, "add", path)
                    sha = git(clone, "-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                              "commit-tree", git(clone, "write-tree"), "-p", spec.PRIOR_OVERLAY[0],
                              input="synthetic rel7 [skip ci]\n")
                    with patch.object(spec, "OVERLAY", (sha, git(clone, "rev-parse", f"{sha}^{{tree}}"))):
                        with self.assertRaisesRegex(ValueError, "only append|change only the N8 module|outside"):
                            spec.check_overlay_layout(clone, sha)
                    git(clone, "checkout", "-q", "-f", "--detach", spec.BASE[0])

            # A lenform commit that changes code outside the cfg, the published contract, or the roots fails.
            runtime = git(clone, "show", f"{spec.LENFORM_OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
            roots = git(clone, "show", f"{spec.LENFORM_OVERLAY[0]}:{spec.MODULE}") + "\n"
            cargo = git(clone, "show", f"{spec.LENFORM_OVERLAY[0]}:library/core/Cargo.toml") + "\n"
            verify = git(clone, "show", f"{spec.LENFORM_OVERLAY[0]}:{spec.VERIFY}.rs") + "\n"
            for name, path, text, message in (
                    ("body", spec.ROOT + ".rs", runtime.replace("        if !is_less(&*tail, &*sift) {",
                                                                "        if !is_less(&*sift, &*tail) {", 1),
                     "differs from the rel7 overlay"),
                    ("published modifies kept", spec.ROOT + ".rs",
                     runtime.replace("    all(kani, not(kani_smallsort_insert_tail_lenform)),\n", "    kani,\n", 1),
                     "blocks are missing"),
                    ("length form", spec.ROOT + ".rs", runtime.replace("    (bytes / elem_size).saturating_add(1)\n}\n\n"
                                                                       "/// Sorts range", "    (bytes / elem_size)"
                                                                       ".saturating_add(2)\n}\n\n/// Sorts range", 1),
                     "blocks are missing"),
                    ("requires", spec.ROOT + ".rs", runtime.replace("        && insert_tail_contract_len(begin, tail) > 1",
                                                                    "        && insert_tail_modifies_len(begin, tail) > 1",
                                                                    1), "differs from the rel7 overlay"),
                    ("unguarded root", spec.MODULE, roots.replace(
                        "#[cfg(kani_smallsort_insert_tail_lenform)]\n#[kani::proof]\n#[kani::stub_verified(insert_tail)]\n"
                        "#[kani::unwind(36)]\nfn n8_rel7_replace_lenform()",
                        "#[kani::proof]\n#[kani::stub_verified(insert_tail)]\n#[kani::unwind(36)]\n"
                        "fn n8_rel7_replace_lenform()", 1), "cfg-gated lenform functions"),
                    ("root differs from B", spec.MODULE, roots.replace(
                        '        "REV2_N8_REL7_LENFORM_ORDER");', '        "REV2_N8_REL7_LENFORM_ORDER");\n'
                        '    kani::cover(true, "extra");', 1).replace(
                        'kani::assert(n8_sorted(v[1..].as_ptr(), ACTIVE_LEN), "REV2_N8_REL7_LENFORM_ORDER");',
                        'kani::assert(n8_sorted(v[2..].as_ptr(), MAX_REL), "REV2_N8_REL7_LENFORM_ORDER");', 1),
                     "plus the region assertion"),
                    ("region after the step", spec.MODULE, roots.replace(
                        '        "REV2_N8_REL7_LENFORM_REGION_EIGHT_WORDS",\n    );\n'
                        '    super::super::insertion_sort_shift_left(active_slice, REL7_OFFSET, &mut cmp);\n',
                        '        "REV2_N8_REL7_LENFORM_REGION_EIGHT_WORDS",\n    );\n    kani::cover(true, "x");\n'
                        '    super::super::insertion_sort_shift_left(active_slice, REL7_OFFSET, &mut cmp);\n', 1),
                     "region once, right before the step|anchor order is not at its pinned source lines"),
                    ("published root", spec.MODULE, roots.replace("const MAX_REL: usize = ACTIVE_LEN - 1;",
                                                                  "const MAX_REL: usize = ACTIVE_LEN - 2;", 1),
                     "only append"),
                    ("manifest", "library/core/Cargo.toml", cargo.replace(
                        "    'cfg(kani_smallsort_insert_tail_lenform)',\n", "    'cfg(kani_smallsort_lenform)',\n", 1),
                     "lint declaration"),
                    ("other file", spec.VERIFY + ".rs", verify + "// extra\n", "path statuses")):
                with self.subTest(lenform_mutation=name):
                    git(clone, "checkout", "-q", "--detach", spec.LENFORM_OVERLAY[0])
                    (clone / path).write_text(text)
                    git(clone, "add", path)
                    sha = git(clone, "-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                              "commit-tree", git(clone, "write-tree"), "-p", spec.OVERLAY[0],
                              input="synthetic lenform [skip ci]\n")
                    tree = git(clone, "rev-parse", f"{sha}^{{tree}}")
                    pins = spec.SOURCE_PINS[spec.LENFORM_OVERLAY[0]]
                    with patch.object(spec, "LENFORM_OVERLAY", (sha, tree)), patch.dict(spec.SOURCE_PINS, {sha: pins}):
                        with self.assertRaisesRegex(ValueError, message):
                            spec.check_lenform_layout(clone, sha)
                    git(clone, "checkout", "-q", "-f", "--detach", spec.BASE[0])
            with patch.object(spec, "LENFORM_OVERLAY", (spec.LENFORM_OVERLAY[0], spec.OVERLAY[1])):
                with self.assertRaisesRegex(ValueError, "tree mismatch"):
                    spec.check_lenform_layout(clone, spec.LENFORM_OVERLAY[0])
            self.check_compose_mutations(clone)
            self.check_lean_mutations(clone)

    def check_compose_mutations(self, clone):
        """A compose commit that leaves the cfg, the leaf shape, the lean control or the module tail fails."""
        from unittest.mock import patch
        roots = git(clone, "show", f"{spec.COMPOSE_OVERLAY[0]}:{spec.MODULE}") + "\n"
        runtime = git(clone, "show", f"{spec.COMPOSE_OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        leaf4 = "fn n8_leaf_r4_check_lenform() {\n    n8_leaf_lenform::<4>();\n}\n"
        step = "    super::super::insertion_sort_shift_left(active_slice, R, &mut cmp);\n"
        guard = "#[cfg(kani_smallsort_insert_tail_lenform)]\n#[kani::proof_for_contract(insert_tail)]\n"
        final = '    kani::assert(\n        n8_count(v[1..].as_ptr(), ACTIVE_LEN) == 1,\n        "REV2_N8_FALLBACK_LENFORM_FULL'
        for name, path, text, message in (
                ("leaf r", spec.MODULE, roots.replace(leaf4, leaf4.replace("::<4>", "::<3>"), 1), "shared leaf at r=4"),
                ("unguarded leaf", spec.MODULE, roots.replace(guard + "#[kani::unwind(36)]\nfn n8_leaf_r2",
                                                              "#[kani::proof_for_contract(insert_tail)]\n"
                                                              "#[kani::unwind(36)]\nfn n8_leaf_r2", 1),
                 "cfg-gated compose functions"),
                ("direct call", spec.MODULE, roots.replace(
                    step, "    unsafe { super::super::insert_tail(begin, begin.add(R), &mut cmp) };\n", 1),
                 "one real loop step"),
                ("other slice", spec.MODULE, roots.replace("&mut v[1..2 + R];", "&mut v[1..1 + ACTIVE_LEN];", 1),
                 "one real loop step"),
                ("extra premise", spec.MODULE, roots.replace(
                    "    let mut v: [u64; BACKING_LEN] = kani::any();\n    let pre = v;\n    let active_slice = &mut "
                    "v[1..1 + ACTIVE_LEN];\n    let begin = active_slice.as_mut_ptr();\n    arm(begin);\n    let mut "
                    "cmp: U64Cmp = LtU64::CMP;\n    kani::assert(active(&cmp), \"REV2_N8_FALLBACK_ORIGINAL",
                    "    let mut v: [u64; BACKING_LEN] = kani::any_where(|_: &[u64; BACKING_LEN]| true);\n    let pre "
                    "= v;\n    let active_slice = &mut v[1..1 + ACTIVE_LEN];\n    let begin = active_slice.as_mut_ptr"
                    "();\n    arm(begin);\n    let mut cmp: U64Cmp = LtU64::CMP;\n    kani::assert(active(&cmp), "
                    "\"REV2_N8_FALLBACK_ORIGINAL", 1), "another premise"),
                ("fat control", spec.MODULE, roots.replace(final, '    kani::assert(true, "x");\n' + final, 1),
                 "at most ten assertions"),
                ("leaf unwind", spec.MODULE, roots.replace(guard + "#[kani::unwind(36)]\nfn n8_leaf_r5",
                                                           guard + "#[kani::unwind(35)]\nfn n8_leaf_r5", 1),
                 "registration inventory"),
                ("published line", spec.MODULE, roots.replace("const MAX_REL: usize = ACTIVE_LEN - 1;",
                                                              "const MAX_REL: usize = ACTIVE_LEN - 2;", 1),
                 "only append"),
                ("contract", spec.ROOT + ".rs", runtime.replace("insert_tail_modifies_len(begin, tail)\n",
                                                                "insert_tail_contract_len(begin, tail)\n", 1),
                 "path statuses")):
            with self.subTest(compose_mutation=name):
                self.assertNotEqual(text, roots if path == spec.MODULE else runtime)
                git(clone, "checkout", "-q", "--detach", spec.COMPOSE_OVERLAY[0])
                (clone / path).write_text(text)
                git(clone, "add", path)
                sha = git(clone, "-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                          "commit-tree", git(clone, "write-tree"), "-p", spec.LENFORM_OVERLAY[0],
                          input="synthetic compose [skip ci]\n")
                tree = git(clone, "rev-parse", f"{sha}^{{tree}}")
                pins = spec.SOURCE_PINS[spec.COMPOSE_OVERLAY[0]]
                with patch.object(spec, "COMPOSE_OVERLAY", (sha, tree)), patch.dict(spec.SOURCE_PINS, {sha: pins}):
                    with self.assertRaisesRegex(ValueError, message):
                        spec.check_compose_layout(clone, sha)
                git(clone, "checkout", "-q", "-f", "--detach", spec.BASE[0])
        for pin, message in (((spec.COMPOSE_OVERLAY[0], spec.LENFORM_OVERLAY[1]), "tree mismatch"),):
            with patch.object(spec, "COMPOSE_OVERLAY", pin), self.assertRaisesRegex(ValueError, message):
                spec.check_compose_layout(clone, spec.COMPOSE_OVERLAY[0])
        # The lenform commit itself is not a compose commit: its parent is rel7.
        with patch.object(spec, "COMPOSE_OVERLAY", spec.LENFORM_OVERLAY), \
                self.assertRaisesRegex(ValueError, "sole parent mismatch"):
            spec.check_compose_layout(clone, spec.LENFORM_OVERLAY[0])

    def check_lean_mutations(self, clone):
        """A lean commit that adds a post-call index, loop, call or property, or leaves the cfg or tail, fails."""
        from unittest.mock import patch
        roots = git(clone, "show", f"{spec.LEAN_OVERLAY[0]}:{spec.MODULE}") + "\n"
        runtime = git(clone, "show", f"{spec.LEAN_OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        call = "    small_sort_fallback(active_slice, &mut cmp);\n"
        covers = "    cover_fallback_inputs(&pre[1..1 + ACTIVE_LEN]);\n"
        original = "#[kani::proof]\n#[kani::stub_verified(insert_tail)]\n#[kani::unwind(36)]\nfn n8_fallback_original_lenform_lean"
        post = "        n8_sorted(begin, ACTIVE_LEN)\n            && n8_count(begin, ACTIVE_LEN) == pre_count\n"
        returns = '    kani::cover(true, "REV2_N8 fallback original lean returns");\n'
        final = '    kani::assert(n8_count(begin, ACTIVE_LEN) == 1, "REV2_N8_FALLBACK_LEAN_FULL_MULTIPLICITY");\n'
        find = "    find!(0 1 2 3 4 5 6 7);\n"
        scan = ("    let mut j = 0;\n    while j < ACTIVE_LEN {\n        if unsafe { *begin.add(j) } == PROBE {\n"
                "            at = unsafe { begin.add(j) };\n        }\n        j += 1;\n    }\n")
        self.assertEqual(roots.count(covers + call), 1)
        for name, path, text, message in (
                ("unguarded root", spec.MODULE, roots.replace("#[cfg(kani_smallsort_insert_tail_lenform)]\n" + original,
                                                              original, 1), "two cfg-gated lean roots"),
                ("checked root", spec.MODULE, roots.replace(original, original.replace(
                    "#[kani::proof]", "#[kani::proof_for_contract(small_sort_fallback)]"), 1), "registration inventory"),
                ("covers after the call", spec.MODULE, roots.replace(covers + call, call + covers, 1),
                 "without a loop, an index"),
                ("sliced post", spec.MODULE, roots.replace(post, post.replace(
                    "n8_sorted(begin, ACTIVE_LEN)", "n8_sorted(v[1..].as_ptr(), ACTIVE_LEN)"), 1),
                 "without a loop, an index"),
                ("arithmetic offset", spec.MODULE, roots.replace("*words.add(LAST) == pre_last }\n            && LtU64",
                                                                 "*words.add(BACKING_LEN - 1) == pre_last }\n"
                                                                 "            && LtU64", 1), "arithmetic"),
                ("split post", spec.MODULE, roots.replace(returns, '    kani::assert(true, "x");\n' + returns, 1),
                 "property layout"),
                ("frame helper", spec.MODULE, roots.replace(returns, returns + "    assert_frame(&v, &pre, ACTIVE_LEN, probe);\n",
                                                            1), "per-label frame"),
                ("fresh function", spec.MODULE, roots.replace("        !LtU64::model_less(&flipped, &word)\n"
                                                              "            && !LtU64::model_less(&word, &flipped)\n",
                                                              "        key(&flipped) == key(&word)\n", 1),
                 "calls \\['key'\\] after the call"),
                ("loop search", spec.MODULE, roots.replace(find, scan, 1), "without a loop"),
                ("second call", spec.MODULE, roots.replace(call + '    kani::cover(true, "REV2_N8 fallback lean control',
                                                           call + call + '    kani::cover(true, "REV2_N8 fallback lean '
                                                           'control', 1), "real fallback once"),
                ("control literal", spec.MODULE, roots.replace("[kani::any(), 14, 2, 3, 4, 7, 6, 11, 16, kani::any()];\n"
                                                               "    let pre = v;\n    let (pre_first",
                                                               "[kani::any(), 14, 2, 3, 4, 7, 6, 11, 15, kani::any()];\n"
                                                               "    let pre = v;\n    let (pre_first", 1),
                 "keep the literal input"),
                ("not final", spec.MODULE, roots.replace(final, final + '    kani::cover(true, "x");\n', 1),
                 "property layout"),
                ("premise", spec.MODULE, roots.replace("    let mut v: [u64; BACKING_LEN] = kani::any();\n    let pre = v;\n"
                                                       "    let pre_count",
                                                       "    let mut v = kani::any_where(|_: &[u64; BACKING_LEN]| true);\n"
                                                       "    let pre = v;\n    let pre_count", 1), "premise"),
                ("moved anchor", spec.MODULE, roots.replace("\n// `N8-FALLBACK-LEAN-CORRUPT-LOW-BIT`",
                                                            "\n\n// `N8-FALLBACK-LEAN-CORRUPT-LOW-BIT`", 1),
                 "not at its pinned source lines"),
                ("published line", spec.MODULE, roots.replace("const MAX_REL: usize = ACTIVE_LEN - 1;",
                                                              "const MAX_REL: usize = ACTIVE_LEN - 2;", 1), "only append"),
                ("contract", spec.ROOT + ".rs", runtime.replace("insert_tail_modifies_len(begin, tail)\n",
                                                                "insert_tail_contract_len(begin, tail)\n", 1),
                 "path statuses")):
            with self.subTest(lean_mutation=name):
                self.assertNotEqual(text, roots if path == spec.MODULE else runtime)
                git(clone, "checkout", "-q", "--detach", spec.LEAN_OVERLAY[0])
                (clone / path).write_text(text)
                git(clone, "add", path)
                sha = git(clone, "-c", "user.name=Fallback Test", "-c", "user.email=fallback@example.invalid",
                          "commit-tree", git(clone, "write-tree"), "-p", spec.COMPOSE_OVERLAY[0],
                          input="synthetic lean [skip ci]\n")
                tree = git(clone, "rev-parse", f"{sha}^{{tree}}")
                pins = spec.SOURCE_PINS[spec.LEAN_OVERLAY[0]]
                with patch.object(spec, "LEAN_OVERLAY", (sha, tree)), patch.dict(spec.SOURCE_PINS, {sha: pins}):
                    with self.assertRaisesRegex(ValueError, message):
                        spec.check_lean_layout(clone, sha)
                git(clone, "checkout", "-q", "-f", "--detach", spec.BASE[0])
        with patch.object(spec, "LEAN_OVERLAY", (spec.LEAN_OVERLAY[0], spec.COMPOSE_OVERLAY[1])), \
                self.assertRaisesRegex(ValueError, "tree mismatch"):
            spec.check_lean_layout(clone, spec.LEAN_OVERLAY[0])
        # The compose commit itself is not a lean commit: its parent is lenform.
        with patch.object(spec, "LEAN_OVERLAY", spec.COMPOSE_OVERLAY), \
                self.assertRaisesRegex(ValueError, "sole parent mismatch"):
            spec.check_lean_layout(clone, spec.COMPOSE_OVERLAY[0])

    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned overlay is absent")
    def test_layout_rejects_unguarded_runtime_and_moved_anchor_sources(self):
        runtime = git(STD_SOURCE, "show", f"{spec.OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        roots = git(STD_SOURCE, "show", f"{spec.OVERLAY[0]}:{spec.MODULE}") + "\n"
        base = git(STD_SOURCE, "show", f"{spec.BASE[0]}:{spec.ROOT}.rs") + "\n"
        self.assertEqual(spec.GUARDED_BLOCK.subn("", runtime), (base, 2))
        unguarded = runtime.replace("all(kani, kani_smallsort_fallback_n8),\n    crate::kani::ensures(|_| <() as verify::fallback_n8::N8Model<T, F>>::tail_post(",
                                    "kani,\n    crate::kani::ensures(|_| <() as verify::fallback_n8::N8Model<T, F>>::tail_post(", 1)
        self.assertNotEqual(spec.GUARDED_BLOCK.subn("", unguarded)[0], base)
        body = runtime.replace("        if !is_less(&*tail, &*sift) {", "        if !is_less(&*sift, &*tail) {", 1)
        self.assertNotEqual(spec.GUARDED_BLOCK.subn("", body)[0], base)
        # Anchors are pinned on the lean overlay only; rel7 coordinates, the compose module (without the lean
        # roots) or a shifted module do not match.
        lean = {"smallsort.rs": git(STD_SOURCE, "show", f"{spec.LEAN_OVERLAY[0]}:{spec.ROOT}.rs") + "\n",
                "fallback_n8.rs": git(STD_SOURCE, "show", f"{spec.LEAN_OVERLAY[0]}:{spec.MODULE}") + "\n"}
        spec.check_anchor_sources(lean, spec.ROSTER)
        compose = git(STD_SOURCE, "show", f"{spec.COMPOSE_OVERLAY[0]}:{spec.MODULE}") + "\n"
        for sources in (lean | {"fallback_n8.rs": "\n" + lean["fallback_n8.rs"]},
                        lean | {"smallsort.rs": runtime}, lean | {"fallback_n8.rs": compose}):
            with self.assertRaisesRegex(ValueError, "not at its pinned source lines"):
                spec.check_anchor_sources(sources, spec.ROSTER)
        spec.check_source_registrations(roots)
        for old, new in (("#[kani::stub_verified(insert_tail)]\n#[kani::unwind(36)]\nfn n8_rel7_replace()",
                          "#[kani::unwind(36)]\nfn n8_rel7_replace()"),
                         ("#[kani::proof_for_contract(insert_tail)]\n#[kani::unwind(36)]\nfn n8_rel7_check",
                          "#[kani::proof]\n#[kani::unwind(36)]\nfn n8_rel7_check"),
                         ("#[kani::unwind(36)]\nfn n8_rel7_replace_corrupt_low_bit",
                          "#[kani::unwind(35)]\nfn n8_rel7_replace_corrupt_low_bit"),
                         ("#[kani::stub_verified(insert_tail)]\n#[kani::unwind(36)]\nfn n8_fallback_check",
                          "#[kani::unwind(36)]\nfn n8_fallback_check")):
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "registration inventory"):
                spec.check_source_registrations(roots.replace(old, new, 1))
        with self.assertRaisesRegex(ValueError, "must not assume"):
            spec.check_source_registrations(roots + "\nfn helper() { kani::assume(true); }\n")
        with self.assertRaisesRegex(ValueError, "input premise"):
            spec.check_source_registrations(roots + "\nfn helper() -> u8 { kani::any_where(|_: &u8| true) }\n")
        with self.assertRaisesRegex(ValueError, "input premise"):
            spec.check_source_registrations(roots.replace("rel7_prefix_sorted(v))", "true)", 1))
        # The rel7 anchors pin the appended roots; the published lines are unchanged.
        self.assertEqual(roots.splitlines()[398], '    kani::assert(active(&cmp), "REV2_N8_REL7_CHECK_CONTRACT_ACTIVE");')
        self.assertEqual(roots.splitlines()[485], '        "REV2_N8_REL7_REPLACE_FULL_MULTIPLICITY",')


    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned overlay is absent")
    def test_lenform_cfg_off_equals_rel7_and_roots_repeat_b_and_c(self):
        runtime = git(STD_SOURCE, "show", f"{spec.LENFORM_OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        rel7 = git(STD_SOURCE, "show", f"{spec.OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        roots = git(STD_SOURCE, "show", f"{spec.LENFORM_OVERLAY[0]}:{spec.MODULE}") + "\n"
        self.assertEqual(spec.cfg_off_runtime(runtime), rel7)
        # The published contract text keeps the old length in requires; only modifies is switched.
        self.assertEqual(runtime.count("insert_tail_modifies_len(begin, tail)"), 1)
        self.assertEqual(runtime.count("insert_tail_contract_len(begin, tail)"), rel7.count(
            "insert_tail_contract_len(begin, tail)"))
        spec.check_source_registrations(roots, spec.LENFORM_REGISTRATIONS)
        with self.assertRaisesRegex(ValueError, "registration inventory"):
            spec.check_source_registrations(roots)
        spec.check_lenform_roots_repeat_rel7(roots)
        call = "    super::super::insertion_sort_shift_left(active_slice, REL7_OFFSET, &mut cmp);\n"
        region = ('    kani::assert(\n        rel7_region_lens(begin) == (ACTIVE_LEN, ACTIVE_LEN),\n'
                  '        "REV2_N8_REL7_LENFORM_REGION_EIGHT_WORDS",\n    );\n')
        self.assertEqual(roots.count(region + call), 1)
        for name, mutated, message in (
                ("after the step", roots.replace(region + call, call + region, 1), "right before the step"),
                ("missing", roots.replace(region, "", 1), "right before the step"),
                ("twice", roots.replace(region, region + region, 1), "plus the region assertion"),
                ("other premise", roots.replace("    let mut v = rel7_input();\n    let pre = v;\n    let active_slice"
                                                " = &mut v[1..1 + ACTIVE_LEN];\n    let begin = active_slice."
                                                "as_mut_ptr();\n    arm(begin);\n    let mut cmp: U64Cmp = LtU64::CMP;\n"
                                                "    kani::assert(active(&cmp), \"REV2_N8_REL7_LENFORM_CONTRACT",
                                                "    let mut v: [u64; BACKING_LEN] = kani::any();\n    let pre = v;\n"
                                                "    let active_slice = &mut v[1..1 + ACTIVE_LEN];\n    let begin = "
                                                "active_slice.as_mut_ptr();\n    arm(begin);\n    let mut cmp: U64Cmp"
                                                " = LtU64::CMP;\n    kani::assert(active(&cmp), \"REV2_N8_REL7_"
                                                "LENFORM_CONTRACT", 1), "plus the region assertion"),
                ("control literal", roots.replace("[kani::any(), 2, 4, 6, 7, 11, 14, 16, 3, kani::any()];\n    let pre = v;\n"
                                                  "    kani::assert(\n        rel7_prefix_sorted(&pre) && n8_count(pre[1..]"
                                                  ".as_ptr(), ACTIVE_LEN) == 1,\n        \"REV2_N8 rel7 lenform",
                                                  "[kani::any(), 2, 4, 6, 7, 11, 14, 16, 5, kani::any()];\n    let pre = v;\n"
                                                  "    kani::assert(\n        rel7_prefix_sorted(&pre) && n8_count(pre[1..]"
                                                  ".as_ptr(), ACTIVE_LEN) == 1,\n        \"REV2_N8 rel7 lenform", 1),
                 "plus the region assertion")):
            with self.subTest(roots_mutation=name):
                self.assertNotEqual(mutated, roots)
                with self.assertRaisesRegex(ValueError, message):
                    spec.check_lenform_roots_repeat_rel7(mutated)
        lines = runtime.splitlines()
        self.assertEqual(lines[790], "            insert_tail(v_base, tail, is_less);")
        self.assertEqual(lines[787], "        while tail != v_end {")
        self.assertEqual(roots.splitlines()[518], '        "REV2_N8_REL7_LENFORM_REGION_EIGHT_WORDS",')
        self.assertEqual(roots.splitlines()[586], '        "REV2_N8_REL7_LENFORM_REPLACE_FULL_MULTIPLICITY",')
        self.assertEqual(len(spec.LENFORM_REGISTRATIONS), 8)
        self.assertEqual(len(spec.COMPOSE_REGISTRATIONS), 17)
        self.assertEqual(len(spec.LEAN_REGISTRATIONS), 19)
        self.assertTrue(spec.COMPOSE_REGISTRATIONS.items() >= spec.LENFORM_REGISTRATIONS.items())
        self.assertTrue(spec.LEAN_REGISTRATIONS.items() >= spec.COMPOSE_REGISTRATIONS.items())
        self.assertEqual(list(spec.PROFILES), ["lean"])

    @unittest.skipUnless(STD_SOURCE_AVAILABLE, "local std worktree with the pinned overlay is absent")
    def test_insert_tail_contract_identity_follows_cfg_and_clause_text(self):
        compose = git(STD_SOURCE, "show", f"{spec.COMPOSE_OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        lenform = git(STD_SOURCE, "show", f"{spec.LENFORM_OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        rel7 = git(STD_SOURCE, "show", f"{spec.OVERLAY[0]}:{spec.ROOT}.rs") + "\n"
        frozen = spec.INSERT_TAIL_CONTRACT
        self.assertEqual(spec.insert_tail_contract(compose, spec.LENFORM_CFG), frozen)
        self.assertEqual(spec.insert_tail_contract(lenform, list(reversed(spec.LENFORM_CFG))), frozen)
        # The N8 cfg alone keeps the published modifies; without it the N8 clauses are inactive.
        n8 = spec.insert_tail_contract(compose, spec.CFG)
        self.assertEqual([(item["kind"], item["lines"]) for item in n8["clauses"]],
                         [("requires", [686, 697]), ("modifies", [698, 704]), ("requires", [714, 719]),
                          ("ensures", [720, 727])])
        bare = spec.insert_tail_contract(compose, [spec.LENFORM_CFG_NAME])
        self.assertEqual([item["kind"] for item in bare["clauses"]], ["requires", "modifies"])
        old = spec.insert_tail_contract(rel7, spec.CFG)
        self.assertEqual([item["lines"] for item in old["clauses"]], [[664, 675], [676, 682], [684, 689], [690, 697]])
        self.assertEqual(len({frozen["sha256"], n8["sha256"], bare["sha256"], old["sha256"]}), 4)
        # Any change of an active clause text changes the identity; an inactive one does not.
        for old_text, new_text, same in (
                ("        insert_tail_modifies_len(begin, tail)\n", "        insert_tail_contract_len(begin, tail)\n", False),
                ("        tail,\n    ))\n)]\nunsafe fn insert_tail", "        begin,\n    ))\n)]\nunsafe fn insert_tail", False),
                ("    all(kani, not(kani_smallsort_insert_tail_lenform)),\n    crate::kani::modifies(ptr::slice_from_raw_parts_mut(\n"
                 "        begin,\n        insert_tail_contract_len(begin, tail)\n",
                 "    all(kani, not(kani_smallsort_insert_tail_lenform)),\n    crate::kani::modifies(ptr::slice_from_raw_parts_mut(\n"
                 "        begin,\n        insert_tail_contract_len(tail, begin)\n", True)):
            with self.subTest(change=new_text[:60]):
                self.assertEqual(compose.count(old_text), 1)
                changed = spec.insert_tail_contract(compose.replace(old_text, new_text, 1), spec.LENFORM_CFG)
                self.assertEqual(changed == frozen, same)
        for old_text, new_text, message in (
                ("#[cfg_attr(\n    all(kani, kani_smallsort_insert_tail_lenform),\n    crate::kani::modifies(",
                 "#[cfg_attr(\n    all(kani, kani_smallsort_insert_tail_lenform),\n    crate::kani::assigns(",
                 "requires, modifies or ensures"),
                ("#[cfg_attr(\n    all(kani, kani_smallsort_insert_tail_lenform),\n    crate::kani::modifies(",
                 "#[cfg_attr(\n    feature = \"x\",\n    crate::kani::modifies(", "unsupported cfg predicate"),
                ("unsafe fn insert_tail<T, F: FnMut(&T, &T) -> bool>(",
                 "#[inline]\nunsafe fn insert_tail<T, F: FnMut(&T, &T) -> bool>(", "not a guarded contract clause"),
                ("unsafe fn insert_tail<T, F", "unsafe fn insert_tail2<T, F", "header is missing")):
            with self.subTest(error=message), self.assertRaisesRegex(ValueError, message):
                spec.insert_tail_contract(compose.replace(old_text, new_text, 1), spec.LENFORM_CFG)


if __name__ == "__main__":
    unittest.main()
