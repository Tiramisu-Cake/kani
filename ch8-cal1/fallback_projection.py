# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Extend the CAL2 singleton projection with bounded N10 loop contract package receipt evidence."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys

import fallback_binding
import fallback_request as spec
import native_metrics
import setup_diagnostics


def compact_property(prop):
    return {key: setup_diagnostics.clip(prop[key], size) if isinstance(prop.get(key), str) else None
            for key, size in (("id", 512), ("class", 64), ("status", 64),
                              ("description", 512), ("location", 768))} | {
        "source_coordinate": prop["source_coordinate"],
    }


def property_evidence(regular, labels, row):
    props = regular["observations"]
    covers = []
    for label in [*labels, *row.get("unsatisfied_covers", [])]:
        matched = [prop for prop in props if prop["class"] == "cover" and prop["description"] == label]
        covers.append({"label": label, "observed": len(matched), "properties": [
            compact_property(prop) for prop in matched[:2]
        ]})
    checks = [prop for prop in props if prop["class"] != "cover"]
    labelled = {item["description"] for item in row["anchors"] if item["description"] is not None}
    # Prefer failures and the frozen harness labels when retaining a compact sample.
    checks.sort(key=lambda prop: (prop["status"] == "SUCCESS", prop["description"] not in labelled))
    return {"assigned_covers": covers, "checks_observed": len(checks),
            "representative_checks": [compact_property(prop) for prop in checks[:24]],
            "checks_omitted": max(0, len(checks) - 24),
            "unwind_observations": unwind_observations(checks),
            "terminal": regular.get("terminal", {}).get("verification_coordinate")}


# The Replace havoc of a slice write set fills it through `<[T]>::fill_with`; run 47534722252 saw its
# loop as `slice::<impl [u64]>::fill_with::<...>.unwind.0`.
HAVOC_FILL = re.compile(r"(?:^|::)fill_with::<.*\.unwind\.\d+$")


def unwind_observations(checks):
    """Every emitted unwinding property, non-gating. CBMC emits one only where symex reached the
    unwind bound, so a rel7 entry outside the harness marks a loop whose bound did not fold.
    ``havoc_fill`` counts the unwinding properties of the havoc fill loop among all of them."""
    unwinds = [prop for prop in checks if prop["class"] == "unwind"]
    havoc = [prop for prop in unwinds if isinstance(prop.get("id"), str) and HAVOC_FILL.search(prop["id"])]
    return {"count": len(unwinds), "statuses": sorted({prop["status"] for prop in unwinds}),
            "havoc_fill": len(havoc),
            "properties": [compact_property(prop) for prop in unwinds[:16]],
            "omitted": max(0, len(unwinds) - 16)}


# Kani 87c87010ed `cbmc_property_renderer.rs:363-400`: the check summary line ` ** F of N failed` and the cover
# summary line ` ** S of N cover properties satisfied`, each followed by ` (U undetermined,R unreachable)` when
# either count is nonzero, undetermined first, joined by a bare comma. Counts are decimal without leading zeros.
COUNT = r"(0|[1-9][0-9]*)"
CHECK_SUMMARY = re.compile(rf" \*\* {COUNT} of {COUNT} failed(?: \(([^()]*)\))?")
COVER_SUMMARY = re.compile(rf" \*\* {COUNT} of {COUNT} cover properties satisfied(?: \(([^()]*)\))?")


def _summary_matches(pattern, summary, properties, status, count):
    """Exactly one summary line of `pattern` whose leading count is `count` of `status` properties, whose total is
    the inventory, and whose tail is the one Kani renders from the undetermined and unreachable statuses."""
    matched = [found for line in summary if (found := pattern.fullmatch(line)) is not None]
    if len(matched) != 1:
        return False
    found = matched[0]
    statuses = [prop["status"] for prop in properties]
    if (int(found[1]), int(found[2])) != (count, len(properties)) or statuses.count(status) != count:
        return False
    tail = [f"{statuses.count(other)} {name}" for name, other in (("undetermined", "UNDETERMINED"),
                                                                  ("unreachable", "UNREACHABLE"))
            if statuses.count(other)]
    return (found[3].split(",") if found[3] is not None else []) == tail


def cover_summary_matches(summary, covers, satisfied_count):
    """The cover summary line agrees with the cover inventory."""
    return _summary_matches(COVER_SUMMARY, summary, covers, "SATISFIED", satisfied_count)


def check_summary_matches(summary, checks, failed_count):
    """The check summary line agrees with the check inventory."""
    return _summary_matches(CHECK_SUMMARY, summary, checks, "FAILURE", failed_count)


def analysis_diagnostic(stdout):
    for line in setup_diagnostics.clean(stdout).splitlines():
        line = line.lstrip()
        if setup_diagnostics.ERROR.match(line) or line.startswith((
                "CBMC failed", "CBMC did not finish reporting its results",
                "warning: ignoring forall", "warning: ignoring exists")):
            return setup_diagnostics.clip(line, 512)
    return None


def acceptance_error(regular, stock, row, *, actual_verdict=None, native_terminal=None,
                     child=None, capture_complete=True, stock_failed_properties=(),
                     regular_diagnostic=None, cwd=Path("."), binding_anchors=None,
                     verification_seconds=None, contract_pass=None):
    props = regular["observations"]
    checks = [prop for prop in props if prop["class"] != "cover"]
    covers = [prop for prop in props if prop["class"] == "cover"]
    expected = row.get("expected_verdict", "VERIFIED")
    if not capture_complete:
        return "native capture incomplete"
    totals = stock["totals"]
    stock_ids = stock["property_ids"]
    if (not checks or any(not isinstance(prop.get("stock_export_id"), str) for prop in props)
            or len({prop["stock_export_id"] for prop in props}) != len(props)
            or len(checks) != totals.get("checks.total") or len(covers) != totals.get("covers.total")):
        return "native property identities or complete property counts disagree with stock export"
    success_count = sum(prop["status"] == "SUCCESS" for prop in checks)
    failed = [prop for prop in checks if prop["status"] == "FAILURE"]
    if success_count != totals.get("checks.success"):
        return "native check success count disagrees with stock export"
    for status in ("FAILURE", "UNREACHABLE"):
        ids = sorted(prop["stock_export_id"] for prop in checks if prop["status"] == status)
        if ids != sorted(stock_ids.get("checks." + status.lower(), [])):
            return f"regular and export {status.lower()} property ID sets disagree"
    # The stock export says whether the driver applied loop contracts to this root; it must be the frozen mode.
    loop = row.get("loop_contract")
    terminals = stock.get("terminal", [])
    if loop is not None and (len(terminals) != 1 or terminals[0].get("has_loop_contracts")
                             is not loop["has_loop_contracts"]):
        return "stock export has_loop_contracts disagrees with the frozen loop contract mode"
    # The driver's goto-instrument pass: one `--dfcc` loop contract pass on the root, or none for the plain N10.
    if loop is not None and contract_pass != ("SKIPPED" if loop["mode"] == "absent" else "LOOP_CONTRACTS"):
        return "the goto-instrument contract pass is not the frozen one for this loop contract mode"
    if expected == "VERIFIED":
        if actual_verdict not in (None, "VERIFIED"):
            return "actual terminal does not match the frozen VERIFIED expectation"
        if failed or any(prop["status"] not in {"SUCCESS", "UNREACHABLE"} for prop in checks):
            return "native property identities, statuses or counts disagree with the stock success"
        if binding_anchors is None or binding_anchors.get("state") != "COMPLETE":
            return "the frozen located anchors, ensures, Replace requires or write set were not all bound"
    elif expected == "FAILED":
        if actual_verdict != "FAILED":
            return "actual terminal does not match the frozen FAILED expectation"
        if native_terminal != "VERIFICATION:- FAILED":
            return "regular output lacks the exact stock FAILED terminal"
        terminals = stock.get("terminal", [])
        if (len(terminals) != 1 or terminals[0].get("selector") != row["selector"]
                or terminals[0].get("kind") != "COMPLETED" or terminals[0].get("verdict") != "FAILURE"):
            return "stock export does not contain the exact FAILED terminal for this selector"
        failure_kind = stock.get("failure_kind")
        if failure_kind == "ERROR":
            return "stock failure_kind=ERROR reports an analysis error"
        if failure_kind not in ("PANICS_ONLY", "OTHER"):
            return "stock failure_kind is missing, unknown or inconsistent with a failed property"
        if regular_diagnostic is not None:
            return f"regular output reports an analysis error: {regular_diagnostic}"
        if stock.get("summary") != {
                "total": 1, "successful": 0, "failed": 1, "checks_total": len(checks),
                "checks_success": success_count, "covers_total": len(covers),
                "covers_satisfied": sum(prop["status"] == "SATISFIED" for prop in covers)}:
            return "stock singleton summary disagrees with the FAILED verdict or property inventory"
        if (not isinstance(child, dict) or child.get("exit_code") != 1
                or child.get("signal") is not None or child.get("reaped") is not True):
            return "failed control did not exit with status 1 and confirmed reap"
        label = spec.CONTROL_LABELS.get(row["id"])
        if label is None or row.get("assertion_label") != label:
            return "FAILED expectation is not one of the frozen controls"
        frozen = [item for item in row["anchors"] if item["status"] == "FAILURE"]
        frozen = frozen[0] if len(frozen) == 1 else None
        anchor = (binding_anchors or {}).get("anchors", {}).get(frozen["name"] if frozen else None, {})
        described = anchor.get("matches", [{}])[0].get("description") if anchor.get("matches") else None
        if (frozen is None or len(failed) != 1 or anchor.get("state") != "OBSERVED"
                or anchor["matches"][0]["id"] != failed[0]["id"] or not isinstance(described, str)
                or not (described == label if frozen["description"] is not None
                        else frozen["marker"] == label and label in re.sub(r"\s+", "", described))):
            return "the sole failure does not match the pinned failing assertion ID, label, and location"
        if binding_anchors.get("state") != "COMPLETE":
            return "the control's frozen pre-failure, frame or Replace anchors were not all bound"
        source = anchor["matches"][0]["parsed_location"]
        exported = stock_failed_properties[0] if len(stock_failed_properties) == 1 else {}
        # Regular renders file paths relative to Kani's cwd. Export keeps the
        # path stored in CBMC's source location.
        exported_file = exported.get("file")
        if (any(exported.get(key) != failed[0][key] for key in ("class", "status", "description"))
                or exported.get("id") != failed[0]["stock_export_id"]
                or not isinstance(exported_file, str)
                or os.path.normpath(cwd / exported_file) != os.path.normpath(cwd / source["file"])
                or exported.get("line") != str(source["line"])):
            return "stock failed property metadata disagrees with regular"
        summary = [entry["text"] for entry in regular["terminal"].get("summary_lines", [])]
        satisfied_count = len(row["covers"])
        if (not check_summary_matches(summary, checks, 1)
                or not cover_summary_matches(summary, covers, satisfied_count)):
            return "regular failure and cover summary disagrees with the complete singleton inventory"
        if any(prop["status"] not in {"SUCCESS", "UNREACHABLE", "FAILURE"} for prop in checks):
            return "native property set contains an incomplete or unexpected status"
        successful_classes = {prop["class"] for prop in checks if prop["status"] == "SUCCESS"}
        # Loops that exit on constant bounds emit no unwinding property; require one only where a
        # frozen anchor pins it.
        unwind_required = any(item["class"] == "unwind" for item in row["anchors"])
        # A control that fails after the call must also show safety checks reached on the way; one that fails the
        # replaced requires at the call is not required to reach any.
        safety_required = row.get("require_reached_safety", True)
        if (unwind_required and "unwind" not in successful_classes) or (safety_required and not successful_classes & {
                "safety_check", "precondition_instance", "pointer_dereference", "overflow", "array_bounds"}):
            return "required reached safety and unwind properties did not report SUCCESS"
    else:
        return "frozen expected verdict is invalid"
    limit = spec.LIMITS["acceptance_vt_seconds"]
    if type(verification_seconds) not in (int, float) or not 0 <= verification_seconds <= limit:
        return f"completed verification time is missing or exceeds the {limit} s acceptance limit"
    satisfied = [prop["stock_export_id"] for prop in covers if prop["status"] == "SATISFIED"]
    unsatisfied = row.get("unsatisfied_covers", [])
    if len(covers) != len(row["covers"]) + len(unsatisfied):
        return "required cover inventory does not match the frozen labels"
    if sorted(satisfied) != sorted(stock_ids.get("covers.satisfied", [])):
        return "native cover outcomes disagree with stock export"
    for label in row["covers"]:
        matches = [prop for prop in covers if prop["description"] == label]
        if len(matches) != 1 or matches[0]["status"] != "SATISFIED":
            return f"required cover not uniquely satisfied: {label}"
    # Covers that a replaced call bypasses, such as the comparator covers behind a verified stub.
    for label in unsatisfied:
        matches = [prop for prop in covers if prop["description"] == label]
        if len(matches) != 1 or matches[0]["status"] not in ("UNSATISFIABLE", "UNREACHABLE"):
            return f"bypassed cover not uniquely unsatisfied: {label}"
    return None


# Acceptance errors that leave the native inventory itself in doubt: a head missing from it proves nothing.
INVENTORY_ERRORS = ("native capture incomplete", "native property identities or complete property counts",
                    "native check success count", "regular and export ")


def inventory_error(issue):
    return isinstance(issue, str) and issue.startswith(INVENTORY_ERRORS)


def loop_head_rejection(row, binding, outcome, actual_verdict):
    """A loop slot with a complete native verdict but without the one bound head of its loop contract is REJECTED:
    the contract was not applied, so neither VERIFIED nor a FAILED post judges it. Censored or incomplete runs keep
    their outcome; the plain reference has no head to bind."""
    loop = row.get("loop_contract")
    if loop is None or loop.get("mode") == "absent" or actual_verdict not in ("VERIFIED", "FAILED") \
            or outcome not in ("VERIFIED", "FAILED", "INCOMPLETE"):
        return None
    located = (binding.get("native_property_anchors") or {}).get("loop_contract") or {}
    head = located.get("head") or {"state": "NOT_BOUND", "problems": ["no loop contract head was evaluated"]}
    if head.get("state") == "BOUND":
        return None
    label = "LOOP_CONTRACT_HEADS_NOT_UNIQUE" if head.get("state") == "SEVERAL_HEADS" else "LOOP_CONTRACT_HEAD_NOT_BOUND"
    return {"reason": label + ": " + "; ".join(head.get("problems") or [])[:900],
            "native_verdict": actual_verdict, "native_outcome": outcome, "head": head}


def enrich(result, row, child, directory, root_temp, stdout, stderr, stock, parsed, terminals, regular,
           read_complete, export, export_complete):
    captures_complete = read_complete and all(
        child.get(stream + "_complete") is True and not child.get(stream + "_truncated")
        for stream in ("stdout", "stderr")
    )
    result["schema"] = "smallsort-n10-loop-invariant-projection-v1"
    result["capture_complete"] = captures_complete
    profile_rejection = None
    if result["outcome"] == "OBJECT_BITS_EXHAUSTED":
        diagnostics = []
        for name, captured in (("stdout", stdout), ("stderr", stderr)):
            observation = result["native_metrics"]["streams"][name]["addressed_objects"]
            if observation:
                raw_line = captured[observation["byte_start"]:observation["byte_end"]]
                diagnostics.append(observation | {"raw_line": raw_line.decode("utf-8", errors="replace")})
        profile_rejection = {
            "status": "INADMISSIBLE_PROFILE", "object_bits": row["object_bits"],
            "reason": result["reason"], "diagnostics": diagnostics,
        }
    binding = fallback_binding.project(stdout, stderr, parsed or {}, row, root_temp, directory,
                                       capture_complete=captures_complete,
                                       native_properties=regular["observations"])
    resolved = result["resolved"]
    terminal = terminals[0] if len(terminals) == 1 else {}
    attributes = terminal.get("attributes")
    exported = terminal.get("resolved_unwind")
    if type(exported) is int:
        source = {"kind": "STOCK_EXPORT", "pointer": "/harnesses/0/resolved_unwind"}
        if isinstance(attributes, dict) and attributes.get("unwind_value") == exported:
            source["value_origin"] = "HARNESS_ATTRIBUTE"
            source["attribute_pointer"] = "/harnesses/0/attributes/unwind_value"
        unwind = exported
    else:
        observation = native_metrics.sequential_cbmc_unwinds(stdout, [row["selector"]]).get(row["selector"], {})
        unwind = observation.get("resolved_unwind")
        source = observation.get("resolved_unwind_source")
        if source is not None:
            source["capture_complete"] = captures_complete
    result["resolved"] = [{
        "selector": row["selector"], "resolved_unwind": unwind, "resolved_unwind_source": source,
        "resolved_solver": resolved[0].get("resolved_solver") if resolved else None,
        "kind": resolved[0].get("kind") if resolved else "UNKNOWN",
        "verdict": resolved[0].get("verdict") if resolved else None,
    }]
    pin_drift = isinstance(stock, dict) and (
        (isinstance(stock.get("kani_commit"), str) and stock["kani_commit"] != spec.TOOL[0])
        or stock.get("kani_commit_dirty") is True
    )
    actual_verdict = result.get("outcome") if result.get("outcome") in {"VERIFIED", "FAILED"} else None
    expected_verdict = row.get("expected_verdict", "VERIFIED")
    result["actual_verdict"] = actual_verdict
    result["expected_verdict"] = expected_verdict
    result["verdict_matches_expectation"] = actual_verdict == expected_verdict
    issue = None
    observations = (parsed or {}).get("observations", [])
    fields = observations[0].get("fields", {}) if len(observations) == 1 else {}
    stock_failed = fields.get("failed_properties", [])
    stock_terminal = {key: terminal.get(key) for key in ("selector", "kind", "verdict", "has_loop_contracts")}
    diagnostic = None
    if expected_verdict == "FAILED":
        failure_kind = fields.get("failure_kind")
        stock_terminal["failure_kind"] = setup_diagnostics.clip(failure_kind, 64) if isinstance(failure_kind, str) else None
        summary = (parsed or {}).get("metadata", {}).get("summary", {})
        result["stock"].update(failure_kind=stock_terminal["failure_kind"],
                               summary={key: value for key, value in summary.items() if type(value) is int})
        diagnostic = analysis_diagnostic(stdout)
    if result["outcome"] in {"VERIFIED", "FAILED"}:
        issue = acceptance_error(regular, result["stock"], row, actual_verdict=actual_verdict,
                                 native_terminal=result.get("native_terminal"), child=child,
                                 capture_complete=captures_complete, stock_failed_properties=stock_failed,
                                 regular_diagnostic=diagnostic, cwd=directory,
                                 binding_anchors=binding.get("native_property_anchors"),
                                 contract_pass=binding.get("contract_pass"),
                                 verification_seconds=(result.get("timings") or {}).get("verification_seconds"))
        if issue:
            result.update(complete=False, reason=issue)
            if result["outcome"] == "VERIFIED" and expected_verdict == "VERIFIED":
                result["outcome"] = "INCOMPLETE"
    rejection = None if inventory_error(issue) else loop_head_rejection(row, binding, result.get("outcome"),
                                                                         actual_verdict)
    if rejection is not None:
        # No loop contract head: the native verdict, a failed post included, is not a verdict on the contract.
        result.update(outcome="REJECTED", complete=False, reason=rejection["reason"])
        issue = issue or rejection["reason"]
    result["loop_head_rejection"] = rejection
    result["expectation_matches"] = bool(result["verdict_matches_expectation"] and issue is None
                                         and result.get("complete") is True and rejection is None)
    observed_sources = {name: {"captured_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                               "complete": complete}
                        for name, data, complete in (("regular_stdout", stdout, captures_complete),
                                                     ("regular_stderr", stderr, captures_complete),
                                                     ("stock_export", export, export_complete))}
    result["receipt_evidence"] = {
        "binding": binding, "stub_comparison": binding["stubs"], "observation_sources": observed_sources,
        "stock_terminal": stock_terminal,
        "properties": property_evidence(regular, row["covers"], row),
        "capture_complete": captures_complete, "pin_drift": pin_drift,
        "profile_rejection": profile_rejection,
        "native_terminal": setup_diagnostics.clip(result["native_terminal"], 512) if result["native_terminal"] else None,
        "stock_state": result["stock"].get("state"),
        "stock_reason": setup_diagnostics.clip(result["stock"]["reason"], 1024) if result["stock"].get("reason") else None,
        "stock_failed_properties": [
            {key: setup_diagnostics.clip(value, 512) if isinstance(value, str) else value
             for key, value in item.items()}
            for item in stock_failed[:2]
        ],
        "cover_acceptance_error": issue,
        "actual_verdict": result.get("actual_verdict"),
        "expected_verdict": expected_verdict,
        "verdict_matches_expectation": result.get("verdict_matches_expectation"),
        "expectation_matches": result.get("expectation_matches"),
        "loop_head_rejection": result.get("loop_head_rejection"),
    }
    if diagnostic is not None:
        result["receipt_evidence"]["regular_analysis_diagnostic"] = diagnostic


def main():
    import results
    from run import dump

    receipt_path, directory, root_temp, output = map(Path, sys.argv[1:])
    record = json.loads(receipt_path.read_text(encoding="utf-8"))
    projection = results.project(directory, record["roots"], record["child"], mode="singleton", fallback_root=root_temp)
    dump(output, projection)


if __name__ == "__main__":
    main()
