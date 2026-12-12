# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Test the frozen N10 loop contract package outcomes with synthetic regular and export observations."""
import copy
import unittest

import fallback_binding
import fallback_projection as projection
import fallback_request as spec
from test_fallback_binding import LOOP, NO_SUFFIX, PATHS, REFERENCE, STEP, properties

LABEL = spec.STEP_MARKER
# The step control with two more covers that its unreachable exit bypasses: the cover summary carries a tail.
BYPASSING = STEP | {"unsatisfied_covers": [*STEP["unsatisfied_covers"], "bypassed comparator true"]}
UNSATISFIABLE = "UNSATISFIABLE"


def failing_anchor(row):
    return next(item for item in row["anchors"] if item["status"] == "FAILURE")


def evidence(row, *, extra_failure=False, failure_id=None, stock_failure_ids=None, unreachable=(), safety=True,
             satisfied=(), bypassed=UNSATISFIABLE, cover_line=None, check_line=None, unreachable_extra=0,
             has_loop_contracts=None):
    checks = []
    for item in properties(row):
        item = dict(item, stock_export_id=item["id"])
        if failure_id and item["status"] == "FAILURE":
            item["id"] = item["stock_export_id"] = failure_id
        if item["description"] in unreachable:
            item["status"] = "UNREACHABLE"
        checks.append(item)
    if safety:
        checks.append({"id": "p.safety_check.8", "stock_export_id": "p.safety_check.8", "class": "safety_check",
                       "status": "SUCCESS", "description": "memory safety",
                       "location": "smallsort.rs:815:13 in function insertion_sort_shift_left",
                       "source_coordinate": {"byte_start": 1, "byte_end": 2}})
    for number in range(unreachable_extra):
        checks.append({"id": f"p.panic.{20 + number}", "stock_export_id": f"p.panic.{20 + number}", "class": "panic",
                       "status": "UNREACHABLE", "description": "attempt to subtract with overflow",
                       "location": "library/core/src/num/uint_macros.rs:3293:21 in function abs_diff",
                       "source_coordinate": {"byte_start": 1, "byte_end": 2}})
    if extra_failure:
        checks.append({"id": "p.assertion.9", "stock_export_id": "p.assertion.9", "class": "assertion",
                       "status": "FAILURE", "description": "other assertion",
                       "location": "n9_n10.rs:456:5 in function n10_fallback_original",
                       "source_coordinate": {"byte_start": 1, "byte_end": 2}})
    labels = [*row["covers"], *row.get("unsatisfied_covers", [])]
    covers = [{"id": f"cover.{index}", "stock_export_id": f"cover.{index}", "class": "cover",
               "status": "SATISFIED" if label in row["covers"] or label in satisfied else bypassed,
               "description": label, "location": "n9_n10.rs:466:5",
               "source_coordinate": {"byte_start": 1, "byte_end": 2}} for index, label in enumerate(labels)]
    failures = [item for item in checks if item["status"] == "FAILURE"]
    reached = sum(item["status"] == "SATISFIED" for item in covers)
    # As Kani renders it: undetermined, then unreachable, comma-joined, only when nonzero.
    tail = ",".join(f"{count} {name}" for name, count in (
        ("undetermined", sum(item["status"] == "UNDETERMINED" for item in covers)),
        ("unreachable", sum(item["status"] == "UNREACHABLE" for item in covers))) if count)
    if cover_line is None:
        cover_line = f" ** {reached} of {len(covers)} cover properties satisfied" + (f" ({tail})" if tail else "")
    check_tail = ",".join(f"{count} {name}" for name, count in (
        ("undetermined", sum(item["status"] == "UNDETERMINED" for item in checks)),
        ("unreachable", sum(item["status"] == "UNREACHABLE" for item in checks))) if count)
    if check_line is None:
        check_line = f" ** {len(failures)} of {len(checks)} failed" + (f" ({check_tail})" if check_tail else "")
    regular = {"state": "COMPLETE", "observations": checks + covers,
               "terminal": {"verification": "VERIFICATION:- FAILED" if failures else "VERIFICATION:- SUCCESSFUL",
                            "summary_lines": [{"text": check_line}, {"text": cover_line}]}}
    failed = stock_failure_ids if stock_failure_ids is not None else [item["id"] for item in failures]
    success = sum(item["status"] == "SUCCESS" for item in checks)
    loops = row["loop_contract"]["has_loop_contracts"] if has_loop_contracts is None else has_loop_contracts
    stock = {"state": "COMPLETE", "totals": {"checks.total": len(checks), "checks.success": success,
                                             "covers.total": len(covers)},
             "failure_kind": "OTHER",
             "summary": {"total": 1, "successful": 0, "failed": 1, "checks_total": len(checks),
                         "checks_success": success, "covers_total": len(covers), "covers_satisfied": reached},
             "property_ids": {"checks.failure": failed,
                              "checks.unreachable": [item["id"] for item in checks if item["status"] == "UNREACHABLE"],
                              "covers.satisfied": [item["id"] for item in covers if item["status"] == "SATISFIED"]},
             "terminal": [{"selector": row["selector"], "kind": "COMPLETED",
                           "verdict": "FAILURE" if failures else "SUCCESS", "has_loop_contracts": loops}]}
    return regular, stock, row


class FallbackProjectionTests(unittest.TestCase):
    def accept(self, regular, stock, row, **options):
        anchors = fallback_binding.property_anchors(regular["observations"], row)
        failed = [item for item in regular["observations"] if item["status"] == "FAILURE"]
        params = {"binding_anchors": anchors, "verification_seconds": 42.5, "capture_complete": True,
                  "contract_pass": "SKIPPED" if row["loop_contract"]["mode"] == "absent" else "LOOP_CONTRACTS"}
        if row["expected_verdict"] == "FAILED":
            frozen = failing_anchor(row)
            params |= {"actual_verdict": "FAILED", "native_terminal": "VERIFICATION:- FAILED",
                       "child": {"exit_code": 1, "reaped": True},
                       "stock_failed_properties": [{"id": failed[0]["id"] if failed else None,
                                                    "class": failed[0]["class"] if failed else None,
                                                    "description": failed[0]["description"] if failed else None,
                                                    "status": "FAILURE", "file": PATHS[frozen["file"]],
                                                    "line": failed[0]["location"].split(":")[1] if failed else None}]}
        else:
            params |= {"actual_verdict": "VERIFIED"}
        return projection.acceptance_error(regular, stock, row, **(params | options))

    def test_every_slot_is_accepted_on_its_frozen_evidence(self):
        for row in spec.ROSTER:
            with self.subTest(row=row["id"]):
                self.assertIsNone(self.accept(*evidence(row)))

    def test_verification_time_must_complete_within_the_acceptance_limit(self):
        for seconds in (None, 120.01, float("nan"), -1):
            for row in (LOOP, STEP, REFERENCE):
                with self.subTest(seconds=seconds, row=row["id"]):
                    self.assertIn("120 s acceptance limit", self.accept(*evidence(row), verification_seconds=seconds))
        self.assertIsNone(self.accept(*evidence(LOOP), verification_seconds=120))

    def test_stock_loop_contract_flag_must_match_the_slot(self):
        for row, flag in ((LOOP, False), (STEP, False), (NO_SUFFIX, None), (REFERENCE, True), (REFERENCE, None)):
            regular, stock, row = evidence(row)
            stock["terminal"][0]["has_loop_contracts"] = flag
            with self.subTest(row=row["id"], flag=flag):
                self.assertIn("has_loop_contracts", self.accept(regular, stock, row))
        regular, stock, row = evidence(LOOP)
        stock["terminal"] = []
        self.assertIn("has_loop_contracts", self.accept(regular, stock, row))

    def test_contract_pass_must_match_the_slot(self):
        for row, value in ((LOOP, "SKIPPED"), (LOOP, "UNKNOWN"), (LOOP, None), (STEP, "SKIPPED"),
                           (NO_SUFFIX, "UNEXPECTED"), (REFERENCE, "LOOP_CONTRACTS"), (REFERENCE, "UNEXPECTED"),
                           (REFERENCE, None)):
            with self.subTest(row=row["id"], value=value):
                self.assertIn("contract pass", self.accept(*evidence(row), contract_pass=value))

    def test_verified_rows_require_every_anchor_and_the_loop_properties(self):
        regular, stock, row = evidence(LOOP, unreachable=("N10_FALLBACK_ORIGINAL_POST",))
        self.assertIn("anchors", self.accept(regular, stock, row))
        for cls in ("loop_decreases", "loop_invariant_base"):
            regular, stock, row = evidence(LOOP)
            regular["observations"] = [item for item in regular["observations"] if item["class"] != cls]
            stock["totals"]["checks.total"] -= 1
            stock["totals"]["checks.success"] -= 1
            with self.subTest(missing=cls):
                self.assertIn("anchors", self.accept(regular, stock, row))
        # Loop properties in the plain reference mean the annotation was compiled in.
        regular, stock, row = evidence(REFERENCE)
        extra = [dict(item, stock_export_id=item["id"]) for item in properties(LOOP)
                 if item["class"].startswith("loop_")]
        regular["observations"][:0] = extra
        stock["totals"]["checks.total"] += len(extra)
        stock["totals"]["checks.success"] += len(extra)
        self.assertIn("anchors", self.accept(regular, stock, row))
        self.assertIn("anchors", self.accept(*evidence(LOOP), binding_anchors=None))

    def test_verified_is_not_accepted_for_failed_expectation(self):
        regular, stock, row = evidence(STEP)
        self.assertIn("actual terminal", self.accept(
            regular, stock, row, actual_verdict="VERIFIED", native_terminal="VERIFICATION:- SUCCESSFUL",
            child={"exit_code": 0, "reaped": True}))
        regular, stock, row = evidence(LOOP)
        self.assertIn("actual terminal", self.accept(regular, stock, row, actual_verdict="FAILED"))

    def test_foreign_or_additional_failure_is_rejected(self):
        wrong_label = evidence(STEP)
        failure = next(item for item in wrong_label[0]["observations"] if item["status"] == "FAILURE")
        failure["description"] = "Check invariant before entry for loop f.0"
        for regular, stock, row in (evidence(STEP, failure_id="foreign.loop_invariant_step.1"),
                                    evidence(STEP, extra_failure=True), wrong_label):
            with self.subTest(failure=[item["id"] for item in regular["observations"] if item["status"] == "FAILURE"]):
                error = self.accept(regular, stock, row)
                self.assertIsNotNone(error)
                self.assertTrue("sole failure" in error or "failed property metadata" in error, error)

    def test_control_pre_step_anchors_must_succeed(self):
        for label in ("N10_FALLBACK_ORIGINAL_SESSION", "N10_FALLBACK_ORIGINAL_REGIONS"):
            with self.subTest(label=label):
                regular, stock, row = evidence(STEP, unreachable=(label,))
                self.assertIn("pre-failure", self.accept(regular, stock, row))
        # A base that fails as well is a second failure, whatever its order.
        regular, stock, row = evidence(STEP)
        next(item for item in regular["observations"] if item["class"] == "loop_invariant_base")["status"] = "FAILURE"
        self.assertIsNotNone(self.accept(regular, stock, row))

    def test_failure_kind_and_export_failure_id_must_match(self):
        regular, stock, row = evidence(STEP)
        for kind, issue in (("ERROR", "failure_kind=ERROR"), (None, "failure_kind is missing")):
            changed = copy.deepcopy(stock) | {"failure_kind": kind}
            self.assertIn(issue, self.accept(regular, changed, row))
        self.assertIsNone(self.accept(regular, copy.deepcopy(stock) | {"failure_kind": "PANICS_ONLY"}, row))
        regular, stock, row = evidence(STEP, stock_failure_ids=["other.assertion.3"])
        self.assertIn("failure property ID sets", self.accept(regular, stock, row))

    def test_truncated_capture_wrong_terminal_exit_and_counts_are_rejected(self):
        regular, stock, row = evidence(STEP)
        self.assertEqual("native capture incomplete", self.accept(regular, stock, row, capture_complete=False))
        self.assertIn("regular output lacks",
                      self.accept(regular, stock, row, native_terminal="VERIFICATION:- SUCCESSFUL"))
        for child in ({"exit_code": 2, "reaped": True}, {"exit_code": 1, "reaped": False}):
            self.assertIn("exit with status 1 and confirmed reap", self.accept(regular, stock, row, child=child))
        self.assertIn("failed property metadata", self.accept(regular, stock, row, stock_failed_properties=[]))
        regular["observations"].pop()
        self.assertIn("complete property counts", self.accept(regular, stock, row))

    def test_wrong_row_cannot_claim_the_control_expectation(self):
        for slot_id in ("n10_loop_invariant", "n10_original_reference", "n10_loop_step_control_x"):
            regular, stock, row = evidence(STEP)
            with self.subTest(slot=slot_id):
                self.assertIn("one of the frozen controls", self.accept(regular, stock, row | {"id": slot_id}))
        regular, stock, row = evidence(STEP)
        self.assertIn("one of the frozen controls",
                      self.accept(regular, stock, row | {"assertion_label": "Checkinvariantbeforeentryforloop"}))
        self.assertEqual(spec.CONTROL_LABELS, {"n10_loop_step_control": LABEL})

    def test_cover_summary_tail_must_match_the_inventory(self):
        # Kani 87c87010ed renders unreachable covers in a tail: ` ** 4 of 6 cover properties satisfied (2 unreachable)`.
        regular, stock, row = evidence(BYPASSING, bypassed="UNREACHABLE")
        self.assertEqual(regular["terminal"]["summary_lines"][1]["text"],
                         " ** 4 of 6 cover properties satisfied (2 unreachable)")
        self.assertIsNone(self.accept(regular, stock, row))
        self.assertIsNone(self.accept(*evidence(BYPASSING)))
        regular, _, _ = evidence(STEP)
        self.assertEqual(regular["terminal"]["summary_lines"][1]["text"], " ** 4 of 5 cover properties satisfied")
        for line in (" ** 4 of 6 cover properties satisfied",
                     " ** 4 of 6 cover properties satisfied (1 unreachable)",
                     " ** 4 of 6 cover properties satisfied (3 unreachable)",
                     " ** 4 of 6 cover properties satisfied (2 undetermined)",
                     " ** 4 of 6 cover properties satisfied (0 undetermined,2 unreachable)",
                     " ** 4 of 6 cover properties satisfied (2 unreachable,0 undetermined)",
                     " ** 4 of 6 cover properties satisfied (2 unreachable) extra",
                     " ** 5 of 6 cover properties satisfied (1 unreachable)",
                     " ** 4 of 5 cover properties satisfied (2 unreachable)"):
            with self.subTest(line=line):
                self.assertIn("cover summary", self.accept(*evidence(BYPASSING, bypassed="UNREACHABLE",
                                                                     cover_line=line)))
        self.assertIn("cover summary", self.accept(*evidence(
            STEP, cover_line=" ** 4 of 5 cover properties satisfied (1 unreachable)")))
        regular, stock, row = evidence(BYPASSING, bypassed="UNREACHABLE")
        regular["terminal"]["summary_lines"].append(dict(regular["terminal"]["summary_lines"][1]))
        self.assertIn("cover summary", self.accept(regular, stock, row))
        # The return cover of the step control is bypassed; satisfied, or not listed, it is another inventory.
        self.assertIsNotNone(self.accept(*evidence(STEP, satisfied=(spec.RETURN_COVER,))))
        regular, stock, row = evidence(STEP)
        self.assertIn("cover inventory", self.accept(regular, stock, row | {"unsatisfied_covers": []}))

    def test_check_summary_line_must_match_the_inventory(self):
        regular, stock, row = evidence(STEP, unreachable_extra=1)
        checks = [item for item in regular["observations"] if item["class"] != "cover"]
        total = len(checks)
        self.assertEqual(regular["terminal"]["summary_lines"][0]["text"], f" ** 1 of {total} failed (1 unreachable)")
        self.assertIsNone(self.accept(regular, stock, row))
        for line in (f" ** 1 of {total} failed",
                     f" ** 1 of {total} failed (2 unreachable)",
                     f" ** 1 of {total} failed (1 undetermined)",
                     f" ** 1 of {total} failed (0 undetermined,1 unreachable)",
                     f" ** 1 of {total} failed (1 unreachable) extra",
                     f" ** 01 of {total} failed (1 unreachable)",
                     f" ** 2 of {total} failed (1 unreachable)",
                     f" ** 1 of {total + 1} failed (1 unreachable)"):
            with self.subTest(line=line):
                self.assertIn("summary disagrees", self.accept(*evidence(STEP, unreachable_extra=1,
                                                                         check_line=line)))
        regular, stock, row = evidence(STEP)
        self.assertEqual(regular["terminal"]["summary_lines"][0]["text"], f" ** 1 of {total - 1} failed")
        regular["terminal"]["summary_lines"].append(dict(regular["terminal"]["summary_lines"][0]))
        self.assertIn("summary disagrees", self.accept(regular, stock, row))

    def test_control_must_reach_safety_checks_and_fail_only_on_its_step(self):
        self.assertIn("reached safety", self.accept(*evidence(STEP, safety=False)))
        # A failure of the replaced N10 requires instead of the step is not the control.
        moved = evidence(STEP)
        for item in moved[0]["observations"]:
            if item["status"] == "FAILURE":
                item["status"] = "SUCCESS"
            elif "N10Model" in (item["description"] or ""):
                item["status"] = "FAILURE"
        moved[1]["property_ids"]["checks.failure"] = [
            item["id"] for item in moved[0]["observations"] if item["status"] == "FAILURE"]
        self.assertIsNotNone(self.accept(*moved))

    def test_unwind_observations_are_retained_without_gating(self):
        regular, _, row = evidence(REFERENCE)
        havoc = {"id": "core::slice::<impl [T]>::fill_with.unwind.0", "stock_export_id": "x", "class": "unwind",
                 "status": "SUCCESS", "description": "unwinding assertion loop 0",
                 "location": "library/core/src/slice/mod.rs:3900:9 in function core::slice::<impl [T]>::fill_with",
                 "source_coordinate": {"byte_start": 1, "byte_end": 2}}
        regular["observations"].append(havoc)
        observed = projection.property_evidence(regular, row["covers"], row)["unwind_observations"]
        self.assertEqual((observed["count"], observed["statuses"], observed["omitted"]), (1, ["SUCCESS"], 0))
        regular["observations"] += [dict(havoc, id=f"loop.unwind.{n}") for n in range(20)]
        observed = projection.property_evidence(regular, row["covers"], row)["unwind_observations"]
        self.assertEqual((observed["count"], len(observed["properties"]), observed["omitted"]), (21, 16, 5))


if __name__ == "__main__":
    unittest.main()
