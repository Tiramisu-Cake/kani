# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Test the frozen N8 lenform leaf and composition outcomes with synthetic regular and export observations."""
import copy
import unittest

import fallback_binding
import fallback_projection as projection
import fallback_request as spec
from test_fallback_binding import CONTROL, FALLBACK_CHECK, PATHS, REPLACE, TAIL, properties

LABEL = spec.LEAN_MULTIPLICITY_LABEL
FAILURE_LINE = next(item["lines"][0] for item in CONTROL["anchors"] if item["name"] == "multiplicity_failure")


def evidence(row, *, extra_failure=False, failure_id=None, stock_failure_ids=None, unreachable=()):
    checks = []
    for item in properties(row):
        item = dict(item, stock_export_id=item["id"])
        if failure_id and item["description"] == LABEL:
            item["id"] = item["stock_export_id"] = failure_id
        if item["description"] in unreachable:
            item["status"] = "UNREACHABLE"
        checks.append(item)
    checks.append({"id": "p.safety_check.8", "stock_export_id": "p.safety_check.8", "class": "safety_check",
                   "status": "SUCCESS", "description": "memory safety",
                   "location": "fallback_n8.rs:466:5 in function n8_rel7_replace_corrupt_low_bit",
                   "source_coordinate": {"byte_start": 1, "byte_end": 2}})
    if extra_failure:
        checks.append({"id": "p.assertion.9", "stock_export_id": "p.assertion.9", "class": "assertion",
                       "status": "FAILURE", "description": "other assertion",
                       "location": "fallback_n8.rs:484:5 in function n8_rel7_replace_corrupt_low_bit",
                       "source_coordinate": {"byte_start": 1, "byte_end": 2}})
    covers = [{"id": f"cover.{index}", "stock_export_id": f"cover.{index}", "class": "cover",
               "status": "SATISFIED", "description": label, "location": "fallback_n8.rs:303:5",
               "source_coordinate": {"byte_start": 1, "byte_end": 2}} for index, label in enumerate(row["covers"])]
    failures = [item for item in checks if item["status"] == "FAILURE"]
    regular = {"state": "COMPLETE", "observations": checks + covers,
               "terminal": {"verification": "VERIFICATION:- FAILED" if failures else "VERIFICATION:- SUCCESSFUL",
                            "summary_lines": [{"text": f" ** {len(failures)} of {len(checks)} failed"},
                                              {"text": f" ** {len(covers)} of {len(covers)} cover properties satisfied"}]}}
    failed = stock_failure_ids if stock_failure_ids is not None else [item["id"] for item in failures]
    success = sum(item["status"] == "SUCCESS" for item in checks)
    stock = {"state": "COMPLETE", "totals": {"checks.total": len(checks), "checks.success": success,
                                             "covers.total": len(covers)},
             "failure_kind": "OTHER",
             "summary": {"total": 1, "successful": 0, "failed": 1, "checks_total": len(checks),
                         "checks_success": success, "covers_total": len(covers), "covers_satisfied": len(covers)},
             "property_ids": {"checks.failure": failed,
                              "checks.unreachable": [item["id"] for item in checks if item["status"] == "UNREACHABLE"],
                              "covers.satisfied": [item["id"] for item in covers]},
             "terminal": [{"selector": row["selector"], "kind": "COMPLETED",
                           "verdict": "FAILURE" if failures else "SUCCESS"}]}
    return regular, stock, row


class FallbackProjectionTests(unittest.TestCase):
    def accept(self, regular, stock, row, **options):
        anchors = fallback_binding.property_anchors(regular["observations"], row)
        failed = [item for item in regular["observations"] if item["status"] == "FAILURE"]
        params = {"binding_anchors": anchors, "verification_seconds": 42.5, "capture_complete": True}
        if row["expected_verdict"] == "FAILED":
            params |= {"actual_verdict": "FAILED", "native_terminal": "VERIFICATION:- FAILED",
                       "child": {"exit_code": 1, "reaped": True},
                       "stock_failed_properties": [{"id": failed[0]["id"] if failed else None, "class": "assertion",
                                                    "description": LABEL, "status": "FAILURE",
                                                    "file": PATHS["fallback_n8.rs"], "line": str(FAILURE_LINE)}]}
        else:
            params |= {"actual_verdict": "VERIFIED"}
        return projection.acceptance_error(regular, stock, row, **(params | options))

    def test_both_checks_and_the_exact_failed_control_are_accepted(self):
        for row in (TAIL, REPLACE, FALLBACK_CHECK, CONTROL):
            with self.subTest(row=row["id"]):
                self.assertIsNone(self.accept(*evidence(row)))

    def test_verification_time_must_complete_within_the_acceptance_limit(self):
        for seconds in (None, 120.01, float("nan"), -1):
            for row in (REPLACE, CONTROL):
                with self.subTest(seconds=seconds, row=row["id"]):
                    self.assertIn("120 s acceptance limit", self.accept(*evidence(row), verification_seconds=seconds))
        self.assertIsNone(self.accept(*evidence(TAIL), verification_seconds=120))

    def test_verified_rows_require_every_anchor_and_the_write_set(self):
        regular, stock, row = evidence(REPLACE, unreachable=("REV2_N8_FALLBACK_ORIGINAL_LEAN_POST",))
        self.assertIn("anchors", self.accept(regular, stock, row))
        regular, stock, row = evidence(TAIL)
        regular["observations"] = [item for item in regular["observations"] if item["class"] != "assigns"]
        stock["totals"]["checks.total"] -= 1
        stock["totals"]["checks.success"] -= 1
        self.assertIn("write set", self.accept(regular, stock, row))
        self.assertIn("anchors", self.accept(*evidence(TAIL), binding_anchors=None))

    def test_verified_is_not_accepted_for_failed_expectation(self):
        regular, stock, row = evidence(CONTROL)
        self.assertIn("actual terminal", self.accept(
            regular, stock, row, actual_verdict="VERIFIED", native_terminal="VERIFICATION:- SUCCESSFUL",
            child={"exit_code": 0, "reaped": True}))

    def test_foreign_or_additional_failure_is_rejected(self):
        wrong_label = evidence(CONTROL)
        failure = next(item for item in wrong_label[0]["observations"] if item["status"] == "FAILURE")
        failure["description"] = "other assertion"
        for regular, stock, row in (evidence(CONTROL, failure_id="foreign.assertion.1"),
                                    evidence(CONTROL, extra_failure=True), wrong_label):
            with self.subTest(failure=[item["id"] for item in regular["observations"] if item["status"] == "FAILURE"]):
                error = self.accept(regular, stock, row)
                self.assertIsNotNone(error)
                self.assertTrue("sole failure" in error or "failed property metadata" in error, error)

    def test_control_pre_corruption_anchor_must_succeed(self):
        regular, stock, row = evidence(CONTROL, unreachable=("REV2_N8 fallback lean control post before corruption",))
        self.assertIn("pre-corruption", self.accept(regular, stock, row))

    def test_failure_kind_and_export_failure_id_must_match(self):
        regular, stock, row = evidence(CONTROL)
        for kind, issue in (("ERROR", "failure_kind=ERROR"), (None, "failure_kind is missing")):
            changed = copy.deepcopy(stock) | {"failure_kind": kind}
            self.assertIn(issue, self.accept(regular, changed, row))
        self.assertIsNone(self.accept(regular, copy.deepcopy(stock) | {"failure_kind": "PANICS_ONLY"}, row))
        regular, stock, row = evidence(CONTROL, stock_failure_ids=["other.assertion.3"])
        self.assertIn("failure property ID sets", self.accept(regular, stock, row))

    def test_truncated_capture_wrong_terminal_exit_and_counts_are_rejected(self):
        regular, stock, row = evidence(CONTROL)
        self.assertEqual("native capture incomplete", self.accept(regular, stock, row, capture_complete=False))
        self.assertIn("regular output lacks",
                      self.accept(regular, stock, row, native_terminal="VERIFICATION:- SUCCESSFUL"))
        for child in ({"exit_code": 2, "reaped": True}, {"exit_code": 1, "reaped": False}):
            self.assertIn("exit with status 1 and confirmed reap", self.accept(regular, stock, row, child=child))
        self.assertIn("failed property metadata", self.accept(regular, stock, row, stock_failed_properties=[]))
        regular["observations"].pop()
        self.assertIn("complete property counts", self.accept(regular, stock, row))

    def test_wrong_row_cannot_claim_the_control_expectation(self):
        for name in ("n8_rel7_replace", "n8_fallback_corrupt_low_bit"):
            regular, stock, row = evidence(CONTROL)
            foreign = row | {"selector": spec.PREFIX + name}
            stock["terminal"][0]["selector"] = foreign["selector"]
            with self.subTest(selector=name):
                self.assertIn("frozen low-bit multiplicity control", self.accept(regular, stock, foreign))
        regular, stock, row = evidence(CONTROL)
        self.assertIn("frozen low-bit multiplicity control",
                      self.accept(regular, stock, row | {"assertion_label": "REV2_N8_FALLBACK_FULL_MULTIPLICITY"}))

    def test_control_requires_an_unwind_success_only_where_an_anchor_pins_it(self):
        self.assertFalse(any(item["class"] == "unwind" for item in CONTROL["anchors"]))
        self.assertIsNone(self.accept(*evidence(CONTROL)))
        pinned = copy.deepcopy(CONTROL)
        pinned["anchors"].append(spec.anchor("loop_unwind", "smallsort.rs", (758, 758), cls="unwind",
                                             function="insertion_sort_shift_left"))
        regular, stock, row = evidence(pinned)
        self.assertIsNone(self.accept(regular, stock, row))
        regular["observations"] = [item for item in regular["observations"] if item["class"] != "unwind"]
        stock["totals"]["checks.total"] -= 1
        stock["totals"]["checks.success"] -= 1
        stock["summary"].update(checks_total=stock["summary"]["checks_total"] - 1,
                                checks_success=stock["summary"]["checks_success"] - 1)
        for line in regular["terminal"]["summary_lines"]:
            line["text"] = line["text"].replace(f"of {stock['totals']['checks.total'] + 1} failed",
                                                f"of {stock['totals']['checks.total']} failed")
        self.assertIsNotNone(self.accept(regular, stock, row))

    def test_unwind_observations_are_retained_without_gating(self):
        regular, _, row = evidence(REPLACE)
        havoc = {"id": "core::slice::<impl [T]>::fill_with.unwind.0", "stock_export_id": "x", "class": "unwind",
                 "status": "SUCCESS", "description": "unwinding assertion loop 0",
                 "location": "library/core/src/slice/mod.rs:3900:9 in function core::slice::<impl [T]>::fill_with",
                 "source_coordinate": {"byte_start": 1, "byte_end": 2}}
        regular["observations"].append(havoc)
        observed = projection.property_evidence(regular, row["covers"], row)["unwind_observations"]
        self.assertEqual((observed["count"], observed["statuses"], observed["omitted"]), (1, ["SUCCESS"], 0))
        self.assertEqual(observed["properties"][0]["id"], havoc["id"])
        regular["observations"] += [dict(havoc, id=f"loop.unwind.{n}") for n in range(20)]
        observed = projection.property_evidence(regular, row["covers"], row)["unwind_observations"]
        self.assertEqual((observed["count"], len(observed["properties"]), observed["omitted"]), (21, 16, 5))


if __name__ == "__main__":
    unittest.main()
