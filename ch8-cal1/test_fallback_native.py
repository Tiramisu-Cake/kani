# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
from pathlib import Path
from itertools import chain, repeat
import tempfile
import time
import unittest
from unittest.mock import patch
import hashlib
import json

import fallback_native


SELECTOR = "slice::sort::shared::smallsort::verify::fallback_rev2::cell_unstable_n08"
CONTRACT = "core::slice::sort::shared::smallsort::contracted_small_sort"
ROOT = "fallback_root_symbol"


def command(text):
    return f"[Kani] Running: `{text}`\n".encode()


def native_function(name, rows, display=None):
    lines = ["^" * 44, "", f"{display or name} /* {name} */"]
    lines.extend(rows)
    lines.extend(["        // END no location", "  999: END_FUNCTION", ""])
    return "\n".join(lines)


def sample_goto(*, duplicate_check_closure=False):
    root = native_function(ROOT, [
        "        // 1 file test.rs:10 function root",
        "  1: DECL backing: Cell<u8>[34]",
        "        // 2 file test.rs:11 function root",
        "  2: ASSIGN v.data = &backing[1]",
        "        // 3 file test.rs:12 function root",
        "  3: ASSIGN v.len = 8",
        f"        // 4 file test.rs:13 function root\n  4: CALL {CONTRACT}(v, cmp)",
    ], SELECTOR)
    wrapper = native_function(CONTRACT, [
        "        // 10 file contracts.rs:20 function wrapper",
        "  10: GOTO 11",
        "        // 11 file contracts.rs:21 function wrapper",
        "  11: CALL __CPROVER_contracts_write_set_insert_assignable(ws, 0, v.data, v.len * sizeof(Cell<u8>))",
        "        // 12 file contracts.rs:22 function wrapper",
        "  12: CALL __CPROVER_contracts_write_set_insert_object_upto(ws, v.data, v.len)",
        "        // 13 file contracts.rs:23 function wrapper",
        "  13: CALL slice::sort::shared::smallsort::small_sort_fallback(v, cmp)",
    ])
    dispatcher_name = "<cell::Cell<u8> as slice::sort::shared::smallsort::UnstableSmallSortTypeImpl>::small_sort"
    dispatcher = native_function(dispatcher_name, [
        "  20: ASSIGN active = _1",
        "  21: CALL slice::sort::shared::smallsort::small_sort_fallback(active, cmp)",
    ])
    postcondition_name = dispatcher_name + "::<for<'a, 'b> fn(&'a Cell<u8>, &'b Cell<u8>) -> bool>::{closure#2}"
    postcondition_closure = native_function(postcondition_name, [
        "  30: IF !old(enabled) GOTO 33",
        "  31: CALL sort_postcondition(old(snapshot), active)",
        "  32: GOTO 34",
    ])
    check_closure = native_function(
        dispatcher_name + "::{closure#4}", [f"  35: CALL {CONTRACT}(active, cmp)"])
    second_check_closure = (native_function(
        dispatcher_name + "::{closure#5}", [f"  36: CALL {CONTRACT}(active, cmp)"])
                            if duplicate_check_closure else "")
    assigns = native_function(f"contract::{CONTRACT}::assigns", [
        "  40: CALL __CPROVER_contracts_write_set_insert_object_upto(__write_set_to_fill, v.data, v.len * 1)",
    ])
    unrelated = native_function("other_owner", [
        "        // 1 no location", "  1: CALL __CPROVER_contracts_write_set_insert_assignable(x)",
    ], "unrelated_builtin_owner")
    return (root + "\n" + dispatcher + "\n" + postcondition_closure + "\n" +
            check_closure + "\n" + second_check_closure + "\n" + wrapper + "\n" +
            assigns + "\n" + unrelated + "\n").encode()


def goto_text():
    """Small GOTO sample used by orchestration tests; text is navigation evidence only."""
    return sample_goto().decode("utf-8")


class NativeExcerptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.work = Path(self.temp.name)
        (self.work / "prepared.out").write_bytes(b"pinned goto placeholder")

    def tearDown(self):
        self.temp.cleanup()

    def selected(self, *, cbmc="prepared.out", root=ROOT, dfcc_root=ROOT,
                 contract=CONTRACT, dfcc_input="prepared.out"):
        stdout = b"".join([
            f"Checking harness {SELECTOR}...\n".encode(),
            command(f"goto-cc --function {root} model.c -o prepared.out"),
            command(f"goto-instrument --dfcc {dfcc_root} --enforce-contract {contract} {dfcc_input} {dfcc_input}"),
            command(f"cbmc {cbmc} --verbosity 9 --json-ui"),
        ])
        return fallback_native.select_prepared_goto(stdout, b"", self.work, SELECTOR, CONTRACT)

    def test_command_and_prepared_goto_selection_remains_exact(self):
        selected = self.selected()
        self.assertEqual(selected["state"], "EXACT", selected)
        self.assertEqual(selected["path"], str(self.work / "prepared.out"))
        self.assertEqual(selected["command_coordinates"]["dfcc"]["line"], 3)

    def test_collects_five_continuous_function_blocks_with_exact_offsets(self):
        source = sample_goto().replace(b"\n", b"\r\n")
        path = self.work / "show-goto.out"
        path.write_bytes(source)
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() + 5)
        self.assertTrue(result["complete"], result)
        self.assertIsNone(result["reason"])
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(result["source"]["bytes"], len(source))
        excerpts = result["lines"]
        joined = "".join(row["text"] for row in excerpts)
        self.assertIn("fallback_root_symbol", joined)
        self.assertIn(CONTRACT, joined)
        self.assertIn("insert_object_upto", joined)
        self.assertIn("GOTO 11", joined)
        self.assertNotIn("CALL sort_postcondition", joined)
        self.assertIn(f"CALL {CONTRACT}", joined)
        self.assertIn("END_FUNCTION", joined)
        self.assertNotIn("project_write_set", dir(fallback_native))
        for row in excerpts:
            raw = row["text"].encode("utf-8")
            self.assertEqual(source[row["byte_start"]:row["byte_end"]], raw)
            self.assertIn(raw[-1:], (b"\n", b"\r"))
        self.assertEqual(result["anchors"]["missing_required"], [])
        self.assertEqual({kind for block in result["blocks"] for kind in block["kinds"]},
                         {"root", "dispatcher", "check_closure", "wrapper", "assigns"})
        for block in result["blocks"]:
            lines = [row for row in excerpts if block["start_line"] <= row["line"] <= block["end_line"]]
            self.assertEqual(lines[0]["byte_start"], block["byte_start"])
            self.assertEqual(lines[-1]["byte_end"], block["byte_end"])
            self.assertEqual([row["line"] for row in lines],
                             list(range(block["start_line"], block["end_line"] + 1)))

    def test_missing_required_navigation_anchor_is_explicit(self):
        path = self.work / "show-goto.out"
        path.write_text(native_function("other", ["  1: END_FUNCTION"]), encoding="utf-8")
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() + 5)
        self.assertFalse(result["complete"])
        self.assertTrue(result["reason"].startswith("required_function_block_missing_or_incomplete:"))
        self.assertEqual(set(result["anchors"]["missing_required"]),
                         {"root", "dispatcher", "check_closure", "wrapper", "assigns"})

    def test_multiple_wrapper_calling_check_closures_are_ambiguous(self):
        path = self.work / "show-goto.out"
        path.write_bytes(sample_goto(duplicate_check_closure=True))
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() + 5)
        self.assertFalse(result["complete"])
        self.assertIn("check_closure", result["anchors"]["ambiguous_required"])
        self.assertIn("required_function_block_ambiguous", result["reason"])

    def test_excerpt_cap_is_bounded_and_reported(self):
        path = self.work / "show-goto.out"
        # The first required block exceeds the budget. The other four still fit.
        huge_root = native_function(ROOT, [f"  {i}: ASSIGN x = {'x' * 72}" for i in range(12000)],
                                    SELECTOR)
        remainder = sample_goto().split(b"\n" + b"^" * 44 + b"\n", 1)[1]
        path.write_bytes((huge_root + "\n" + "^" * 44 + "\n").encode("utf-8") + remainder)
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() + 10)
        self.assertLessEqual(len(str(result).encode("utf-8")), 1024 * 1024)
        self.assertLessEqual(len((json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n").encode()),
                             1024 * 1024)
        self.assertTrue(result["truncated"])
        self.assertTrue(any("CAP" in row.get("reason", "") for row in result["omissions"]))
        self.assertFalse(result["complete"])
        self.assertEqual(result["anchors"]["missing_required"], ["root"])
        self.assertTrue(all(result["anchors"][name] for name in
                            ("dispatcher", "check_closure", "wrapper", "assigns")))

    def test_overlong_instruction_is_reported_for_its_block(self):
        path = self.work / "show-goto.out"
        path.write_bytes(sample_goto().replace(b"  999: END_FUNCTION",
                                             b"  1: ASSIGN " + b"x" * (2 * 1024 * 1024)
                                             + b"\n  999: END_FUNCTION", 1))
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() + 5)
        self.assertFalse(result["complete"], result)
        self.assertEqual(result["reason"], "excerpt_cap")
        self.assertTrue(result["truncated"])
        self.assertIn({"kind": "root", "function": ROOT, "reason": "FUNCTION_BLOCK_EXCERPT_CAP"},
                      result["omissions"])
        self.assertTrue(all(row["byte_start"] > 2 * 1024 * 1024 for row in result["lines"]))

    def test_supervisor_truncated_capture_drops_partial_tail(self):
        path = self.work / "show-goto.out"
        source = sample_goto().split(b"  999: END_FUNCTION", 1)[0] + b"  999: PARTIAL"
        path.write_bytes(source)
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() + 5,
                                                capture_truncated=True)
        self.assertFalse(result["complete"])
        self.assertIn("cap", result["reason"])
        self.assertNotIn("PARTIAL", "".join(row["text"] for row in result["lines"]))
        self.assertTrue(any(row["reason"] == "CAPTURE_TRUNCATED_BEFORE_END_FUNCTION"
                            for row in result["omissions"]))
        self.assertIn("source_cap_truncated", result["reason"])

    def test_deadline_inside_function_marks_block_as_a_gap(self):
        path = self.work / "show-goto.out"
        path.write_bytes(sample_goto())
        result = fallback_native.collect_excerpt(path, self.selected(), time.monotonic() - 1)
        self.assertFalse(result["complete"])
        self.assertIn("source_incomplete", result["reason"])
        self.assertTrue(any(row.get("reason") == "deadline_expired" for row in result["omissions"]))

    def test_replay_deadline_preserves_root_and_marks_remaining_unpublished_blocks(self):
        path = self.work / "show-goto.out"
        source = sample_goto()
        path.write_bytes(source)
        lines = source.splitlines()
        root_end_line = next(number for number, line in enumerate(lines, 1) if b"END_FUNCTION" in line)
        scan_and_root_replay = len(lines) + 1 + root_end_line + 1
        commands = self.selected()
        clock = chain(repeat(0, scan_and_root_replay), repeat(1))
        with patch.object(fallback_native.time, "monotonic", side_effect=clock):
            result = fallback_native.collect_excerpt(path, commands, 1)
        self.assertEqual(result["reason"], "excerpt_deadline")
        self.assertTrue(result["anchors"]["root"])
        self.assertFalse(result["source"]["truncated"])
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual({item["kind"]: item["reason"] for item in result["omissions"]}, {
            role: "FUNCTION_BLOCK_DEADLINE" for role in ("dispatcher", "check_closure", "wrapper", "assigns")
        })

    def test_inspector_file_hashing_and_deadline(self):
        info = fallback_native.read_inspector_file(self.work / "prepared.out", self.work,
                                                   time.monotonic() + 5)
        self.assertEqual(info["bytes"], len(b"pinned goto placeholder"))
        with self.assertRaises(TimeoutError):
            fallback_native.read_inspector_file(self.work / "prepared.out", self.work,
                                                 time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
