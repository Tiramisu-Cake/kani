# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cbmc_json_phase_receipt import MAX_RECORDS, SCHEMA, attach_to_receipt, make_receipt_fragment


def record(kind="root", **fields):
    values = {
        "schema": SCHEMA,
        "kind": kind,
        "pid": 123,
        "mono_ns": 9,
        "utc_ns": 100,
        "utc_ns_caveat": "sampled_at_emit; wall_clock_can_jump",
        **fields,
    }
    return json.dumps(values).encode() + b"\n"


STARTED = record(complete=False, last_root_line=None, state="STARTED")
ROOT_OPEN = record(complete=False, last_root_line="[", state="ROOT_OPEN")
ROOT_CLOSED = record(complete=True, last_root_line="]", state="ROOT_CLOSED")
EOF = record(complete=True, last_root_line="]", state="EOF")
CHILD = record("child", process_status=10, prover_status="failure")


class ReceiptTests(unittest.TestCase):
    def inspect(self, raw, pid=123):
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = Path(tmp) / "phases.ndjson"
            if raw is not None:
                sidecar.write_bytes(raw)
            return make_receipt_fragment(sidecar, pid)

    def test_complete_report_and_measurements(self):
        detail = record("detail", phase="property_before_decode", fields={"len": 120}, rss_kib=80)
        outcome = self.inspect(STARTED + ROOT_OPEN + detail + ROOT_CLOSED + EOF + CHILD)
        self.assertTrue(outcome["complete"])
        self.assertTrue(outcome["terminal_snapshot"])
        self.assertEqual(outcome["last_root_line"], "]")
        self.assertEqual(outcome["diagnostic_state"], "EOF")
        self.assertEqual(outcome["process_status"], 10)
        self.assertEqual(outcome["prover_status"], "failure")
        self.assertEqual(outcome["phases"]["property_before_decode"]["largest_sampled_len"], 120)
        self.assertEqual(outcome["phases"]["property_before_decode"]["max_rss_kib"], 80)

    def test_missing_torn_and_malformed_sidecars_preserve_diagnostics(self):
        missing = self.inspect(None)
        self.assertIsNone(missing["complete"])
        self.assertIsNone(missing["last_root_line"])
        self.assertIn("sidecar_missing", missing["reasons"])
        torn = self.inspect(STARTED + ROOT_OPEN + b'{"kind":"root"')
        self.assertFalse(torn["terminal_snapshot"])
        self.assertFalse(torn["complete"])
        self.assertEqual(torn["last_root_line"], "[")
        self.assertIn("truncated_final_line", torn["reasons"])
        bad = self.inspect(STARTED + ROOT_OPEN + ROOT_CLOSED + EOF + CHILD + b"{bad json}\n")
        self.assertTrue(bad["complete"])
        self.assertFalse(bad["terminal_snapshot"])
        self.assertEqual(bad["last_root_line"], "]")
        self.assertIn("malformed_record", bad["reasons"])

    def test_read_error_after_root_close(self):
        error = record(complete=True, last_root_line="]", state="READ_ERROR")
        report = self.inspect(STARTED + ROOT_OPEN + ROOT_CLOSED + error)
        self.assertTrue(report["complete"])
        self.assertFalse(report["terminal_snapshot"])
        self.assertEqual(report["diagnostic_state"], "READ_ERROR")

    def test_stale_sidecar_cannot_supply_report_fields_for_another_pid(self):
        detail = record("detail", phase="after_render", fields={})
        report = self.inspect(STARTED + ROOT_OPEN + ROOT_CLOSED + EOF + CHILD + detail, pid=456)
        self.assertFalse(report["terminal_snapshot"])
        self.assertIsNone(report["complete"])
        self.assertIsNone(report["last_root_line"])
        self.assertIsNone(report["process_status"])
        self.assertEqual(report["phases"], {})
        self.assertIn("driver_pid_mismatch", report["reasons"])

    def test_cli_requires_positive_driver_pid(self):
        script = Path(__file__).with_name("cbmc_json_phase_receipt.py")
        for args in ([], ["--driver-pid", "0"]):
            with self.subTest(args=args):
                outcome = subprocess.run(
                    [sys.executable, "-B", str(script), "unused.ndjson", *args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(outcome.returncode, 2)
                self.assertIn("--driver-pid", outcome.stderr)

    def test_record_limit_and_receipt_merge_keep_supervisor_outcome(self):
        detail = record("detail", phase="after_render", fields={})
        outcome = self.inspect(STARTED + ROOT_OPEN + detail * MAX_RECORDS + ROOT_CLOSED + EOF)
        self.assertIn("record_limit", outcome["reasons"])
        self.assertLessEqual(outcome["records"], MAX_RECORDS)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "phases.ndjson"
            path.write_bytes(STARTED + ROOT_OPEN)
            source = {"id": "n12_fallback_original", "outcome": "RSS_LIMIT", "censored": True}
            augmented = attach_to_receipt(source, path, 123)
            self.assertEqual(augmented["outcome"], "RSS_LIMIT")
            self.assertEqual(augmented["cbmc_json"]["last_root_line"], "[")
            self.assertNotIn("cbmc_json", source)
            with self.assertRaises(ValueError):
                attach_to_receipt(augmented, path, 123)


if __name__ == "__main__":
    unittest.main()
