"""Bounded projection of one CAL2 singleton or native multi-root batch.

All fields are observations from regular stdout, stock JSON, and the resource
supervisor. This module never assigns proof credit.
"""
from __future__ import annotations

from collections import Counter
from importlib.util import module_from_spec, spec_from_file_location
import json
import math
from pathlib import Path
import re

import native_metrics
import request as spec

HERE = Path(__file__).resolve().parent
PARSER = spec_from_file_location("cal1_native_evidence", HERE.parent / "ch8-kani5196-control" / "evidence.py")
evidence = module_from_spec(PARSER)
PARSER.loader.exec_module(evidence)

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_PROJECTION_BYTES = 4 * 1024 * 1024
STDOUT_LIMIT = 16 * 1024 * 1024
STDERR_LIMIT = 4 * 1024 * 1024
EXPECTED_FEATURES = {"unstable-options", "export-json", *spec.STOCK_Z}
NUMBER = r"(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)"
TIMINGS = {
    "native_vt_seconds": re.compile(r"^Verification Time: " + NUMBER + r"s$"),
    "symex_seconds": re.compile(r"^Runtime Symex: " + NUMBER + r"s$"),
    "ssa_seconds": re.compile(r"^Runtime Convert SSA: " + NUMBER + r"s$"),
    "sat_seconds": re.compile(r"^Runtime Solver: " + NUMBER + r"s$"),
    "decision_procedure_seconds": re.compile(r"^Runtime decision procedure: " + NUMBER + r"s$"),
}
CARGO_TIME = re.compile(r"^Finished .+ profile .+ in (?:(\d+)m\s+)?" + NUMBER + r"s$")
PHASE_MARKERS = (
    ("harness-selected", re.compile(r"^Checking harness .+\.\.\.$")),
    ("symex", re.compile(r"^Starting Bounded Model Checking$")),
    ("ssa", re.compile(r"^converting SSA.*$")),
    ("sat", re.compile(r"^(?:Solving with|Running (?:propositional reduction|.*CaDiCaL)).*$")),
    ("complete", re.compile(r"^Verification Time: " + NUMBER + r"s$")),
)


def _read(path: Path, cap: int):
    try:
        with path.open("rb") as stream:
            data = stream.read(cap + 1)
        if len(data) > cap:
            return data[:cap], False, f"{path.name} exceeds {cap} bytes"
        return data, True, None
    except FileNotFoundError:
        return b"", False, f"{path.name} is missing"
    except OSError as exc:
        return b"", False, f"{path.name} unreadable: {type(exc).__name__}: {str(exc)[:200]}"


def _validate_rows(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("rows must be a non-empty list")
    selectors, ids = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("row is not an object")
        rid, selector = row.get("id"), row.get("selector")
        if not isinstance(rid, str) or not rid or rid in ids:
            raise ValueError("row IDs must be unique non-empty strings")
        if not isinstance(selector, str) or not selector or selector in selectors:
            raise ValueError("selectors must be unique non-empty strings")
        if type(row.get("unwind")) is not int or row["unwind"] < 1:
            raise ValueError(f"invalid unwind for {rid}")
        if type(row.get("check")) not in (str, type(None)):
            raise ValueError(f"invalid Check role for {rid}")
        if (not isinstance(row.get("replace"), list) or
                any(not isinstance(x, str) for x in row["replace"]) or
                not isinstance(row.get("covers"), list) or
                any(not isinstance(x, str) or not x for x in row["covers"]) or
                len(row["covers"]) != len(set(row["covers"]))):
            raise ValueError(f"invalid role or cover list for {rid}")
        ids.add(rid); selectors.append(selector)
    return selectors


def _native(data: bytes, selector: str):
    parsed = evidence.regular(data, selector)
    checks = [{key: p.get(key) for key in ("id", "class", "status", "description", "location")}
              for p in parsed.get("observations", [])]
    counts = Counter((p["class"], p["status"]) for p in checks)
    return parsed, checks, {f"{cls}.{status}": n for (cls, status), n in sorted(counts.items())}


def _expected_config(doc, rows, *, fallback=False):
    errors = []
    if not isinstance(doc, dict):
        return ["stock root is not an object"], {}
    metadata = doc
    features = metadata.get("enabled_unstable_features")
    if (not isinstance(features, list) or not all(isinstance(value, str) for value in features)
            or set(features) != EXPECTED_FEATURES or len(features) != len(EXPECTED_FEATURES)):
        errors.append("unstable feature set mismatch")
    if fallback:
        from fallback_request import TOOL as expected_tool
    else:
        expected_tool = spec.TOOL
    if metadata.get("kani_commit") != expected_tool[0] or metadata.get("kani_commit_dirty") is not False:
        errors.append("stock export tool identity mismatch")
    config = metadata.get("configuration")
    if not isinstance(config, dict):
        errors.append("configuration missing")
        config = {}
    checks = config.get("checks")
    if not isinstance(checks, dict):
        errors.append("configuration checks missing")
        checks = {}
    for key in ("memory_safety", "overflow", "unwinding", "undefined_function", "assertion_reach_checks"):
        if checks.get(key) is not True:
            errors.append(f"configuration {key} is not enabled")
    if checks.get("assert_contracts") is not False:
        errors.append("assert-contracts configuration mismatch")
    if config.get("coverage_enabled") is not False:
        errors.append("coverage configuration mismatch")
    cbmc_args = config.get("cbmc_args")
    if cbmc_args != ["--object-bits", str(rows[0]["object_bits"])]:
        errors.append("CBMC argument configuration mismatch")
    selected = [row["selector"] for row in rows]
    selection = metadata.get("harness_selection")
    if (not isinstance(selection, dict) or selection.get("requested_filters") != selected
            or selection.get("exact") is not True or selection.get("matched_count") != len(selected)
            or selection.get("unmatched_filters") != []):
        errors.append("exact selector selection mismatch")
    harnesses = metadata.get("harnesses")
    by_name = {h["name"]: h for h in harnesses if isinstance(h, dict) and isinstance(h.get("name"), str)} \
        if isinstance(harnesses, list) else {}
    # Stock sorts result rows by source location, separately from the frozen request order.
    if not isinstance(harnesses, list) or len(harnesses) != len(selected) or set(by_name) != set(selected):
        errors.append("exported selector roster mismatch")
    if metadata.get("run_state") not in ("COMPLETE", "PARTIAL", "INCOMPLETE", "NO_HARNESSES_SELECTED"):
        errors.append("unsupported stock terminal state")
    elif metadata.get("run_state") != "COMPLETE":
        errors.append("stock run is partial or has no selected harnesses")
    if metadata.get("schema_version") != "0.1.0":
        errors.append("stock schema version mismatch")
    if not isinstance(metadata.get("outcome"), dict):
        errors.append("run outcome missing")
    elif metadata["outcome"].get("kind") != "COMPLETED":
        errors.append("stock run outcome is not completed")
    terminals, totals, ids, verification_times = [], {}, {}, {}
    for row in rows:
        selector = row["selector"]
        harness = by_name.get(selector)
        if harness is None:
            continue
        if harness.get("resolved_unwind") != row["unwind"]:
            errors.append(f"resolved unwind mismatch for {selector}")
        if harness.get("resolved_solver") != "cadical":
            errors.append(f"resolved solver mismatch for {selector}")
        attributes = harness.get("attributes", {})
        kind = attributes.get("kind") if isinstance(attributes, dict) else None
        check = kind.get("ProofForContract") if isinstance(kind, dict) else None
        if row["check"]:
            target = check.get("target_fn") if isinstance(check, dict) else None
            if fallback:
                from fallback_binding import check_target_matches

                matches = check_target_matches(target, row["check"])
            else:
                matches = isinstance(target, str) and target.rsplit("::", 1)[-1] == row["check"]
            if not matches:
                errors.append(f"Check target mismatch for {selector}")
            contract = harness.get("contract")
            if not fallback and (not isinstance(contract, dict) or not contract.get("contracted_function_name")):
                errors.append(f"bound Check symbol missing for {selector}")
        elif kind != "Proof":
            errors.append(f"expected ordinary proof for {selector}")
        if fallback and (not isinstance(attributes, dict) or attributes.get("should_panic") is not False
                         or (not row["check"] and harness.get("contract") is not None)):
            errors.append(f"unexpected contract or should-panic mode for {selector}")
        if fallback and isinstance(attributes, dict) and attributes.get("unwind_value") != row["unwind"]:
            errors.append(f"harness attribute unwind mismatch for {selector}")
        replace = attributes.get("verified_stubs") if isinstance(attributes, dict) else None
        actual_stubs = attributes.get("stubs") if isinstance(attributes, dict) else None
        expected_stubs = row.get("stubs", []) if fallback else []
        if fallback:
            from fallback_binding import replace_paths_match, stub_paths_match

            stubs_ok = stub_paths_match(actual_stubs, expected_stubs)
            # Fallback rows freeze the full resolved Replace path; a same-named function elsewhere fails.
            replace_ok = replace_paths_match(replace, row["replace"])
        else:
            stubs_ok = actual_stubs == []
            replace_ok = (isinstance(replace, list) and all(isinstance(name, str) for name in replace)
                          and Counter(name.rsplit("::", 1)[-1] for name in replace) == Counter(row["replace"]))
        if not replace_ok or not stubs_ok:
            errors.append(f"Replace or ordinary stubs mismatch for {selector}")
        outcome = harness.get("outcome")
        term = outcome.get("kind") if isinstance(outcome, dict) else "UNKNOWN"
        verdict = outcome.get("verdict") if isinstance(outcome, dict) else None
        terminals.append({"selector": selector, "kind": term, "verdict": verdict,
                          "resolved_unwind": harness.get("resolved_unwind"),
                          "resolved_solver": harness.get("resolved_solver"),
                          "attributes": attributes, "contract": harness.get("contract"),
                          "has_loop_contracts": harness.get("has_loop_contracts")})
        resources = harness.get("resources")
        verification_times[selector] = (resources.get("verification_time_s")
                                        if isinstance(resources, dict) and
                                        type(resources.get("verification_time_s")) in (int, float)
                                        else None)
        row_totals, row_ids = {}, {}
        for group in ("checks", "covers"):
            bucket = harness.get(group)
            if not isinstance(bucket, dict):
                errors.append(f"{group} totals missing for {selector}")
                continue
            row_totals[f"{group}_total"] = bucket.get("total")
            names = ("unreachable", "undetermined", "error", "unknown", "other")
            names = ("failure", *names) if group == "checks" else ("satisfied", "unsatisfiable", *names)
            if group == "checks":
                row_totals["checks_success"] = bucket.get("success")
                row_ids["checks.success"] = []
            for name in names:
                value = bucket.get(name)
                row_ids[f"{group}.{name}"] = ([item.get("id") for item in value if isinstance(item, dict)]
                                                 if name == "other" and isinstance(value, list)
                                                 else list(value) if isinstance(value, list) else [])
        totals[row["id"]] = row_totals
        ids[row["id"]] = row_ids
    return errors, {"run_state": metadata.get("run_state"), "run_outcome": metadata.get("outcome"),
                    "terminals": terminals, "totals": totals, "property_ids": ids,
                    "verification_seconds_by_selector": verification_times,
                    "run_totals": metadata.get("summary")}


def _diagnostics(data):
    lines = data.decode("utf-8", errors="backslashreplace").splitlines()
    matched = [line[:500] for line in lines if re.search(
        r"(?i)(^error(?::|\[)|failed to|could not|panic|fatal|signal|killed|timed? ?out)", line)]
    return matched[-4:]


def _native_observations(stdout, stderr):
    text = stdout.decode("utf-8", errors="replace")
    values = {key: None for key in TIMINGS}
    values["compile_seconds"] = None
    combined = text + "\n" + stderr.decode("utf-8", errors="replace")
    for line in combined.splitlines():
        compile_time = CARGO_TIME.fullmatch(line.strip())
        if compile_time:
            seconds = 60 * int(compile_time[1] or 0) + float(compile_time[2])
            if math.isfinite(seconds):
                values["compile_seconds"] = seconds
        for key, pattern in TIMINGS.items():
            match = pattern.fullmatch(line.strip())
            if match:
                try:
                    number = float(match.group(1))
                    if math.isfinite(number) and number >= 0:
                        values[key] = (values[key] or 0) + number if key == "sat_seconds" else number
                except (ValueError, OverflowError):
                    pass
    phase, phase_timestamp = "UNKNOWN", None
    timestamp_re = re.compile(r"^(?:\[(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\]|(\d{2}:\d{2}:\d{2}(?:\.\d+)?))\s*(.*)$")
    for line in text.splitlines():
        timestamp = None
        body = line
        stamp = timestamp_re.fullmatch(line)
        if stamp:
            timestamp = stamp.group(1) or stamp.group(2)
            body = stamp.group(3)
        for name, pattern in PHASE_MARKERS:
            if pattern.fullmatch(body.strip()):
                phase, phase_timestamp = name, timestamp
    solver = None
    m = re.search(r"(?im)^.*\bCaDiCaL[ \t]+v?([0-9][A-Za-z0-9.+_~-]*)\b", combined)
    if m:
        solver = "CaDiCaL" + (" " + m.group(1) if m.group(1) else "")
    return values, {"phase": phase, "timestamp": phase_timestamp}, solver


def _outcome(child, regular_state, terminal, stock):
    reason = child.get("stop_reason") or child.get("termination_reason")
    if child.get("status") == "NOT_STARTED":
        return "NOT_STARTED"
    if reason and reason not in ("EXITED", "COMPLETED"):
        if reason == "TIMEOUT" or "TIMEOUT" in reason:
            return "TIMEOUT"
        return reason
    if child.get("signal") is not None:
        return "INTERRUPTED"
    if stock.get("state") != "COMPLETE":
        return "INCOMPLETE"
    terminals = stock.get("terminal") or stock.get("terminals") or []
    kinds = {item.get("kind") for item in terminals if isinstance(item, dict)}
    for kind in ("OUT_OF_MEMORY", "TIMEOUT", "CRASHED"):
        if kind in kinds:
            return kind
    if regular_state != "COMPLETE":
        return "INCOMPLETE"
    if terminals:
        verdicts = [item.get("verdict") for item in terminals if isinstance(item, dict)]
        if len(verdicts) == len(terminals) and kinds == {"COMPLETED"}:
            if all(v == "SUCCESS" for v in verdicts):
                return "VERIFIED"
            if all(v in ("SUCCESS", "FAILURE") for v in verdicts) and "FAILURE" in verdicts:
                return "FAILED"
            return "INCOMPLETE"
    if terminal == "VERIFICATION:- SUCCESSFUL":
        return "VERIFIED"
    if terminal and terminal.startswith("VERIFICATION:- FAILED"):
        return "FAILED"
    return "INCOMPLETE"


def project(directory: Path, rows: list[dict], child: dict, *, mode: str, fallback_root: Path | None = None) -> dict:
    """Project a slot's bounded logs/export into a compact observation receipt."""
    try:
        if mode == "batch" or (isinstance(mode, str) and mode.startswith("batch-")):
            kind = "batch"
        elif mode == "singleton" or (isinstance(mode, str) and mode.startswith("single")):
            kind = "singleton"
        else:
            raise ValueError("mode must identify singleton or batch")
        selectors = _validate_rows(rows)
        if fallback_root is not None and (mode != "singleton" or len(rows) != 1):
            raise ValueError("fallback requires exactly one singleton")
        if not isinstance(child, dict):
            raise ValueError("child must be an object")
    except (TypeError, ValueError) as exc:
        return {"schema": "cal2-slot-projection-v1", "outcome": "INCOMPLETE",
                "complete": False, "reason": str(exc)[:512], "mode": mode}

    directory = Path(directory)
    stdout, stdout_complete, stdout_error = _read(directory / "stdout.log", STDOUT_LIMIT)
    stderr, stderr_complete, stderr_error = _read(directory / "stderr.log", STDERR_LIMIT)
    metrics = None
    fallback = fallback_root is not None
    if fallback or rows[0]["id"] in spec.AB_SLOTS:
        metrics = native_metrics.collect({"stdout": (stdout, stdout_complete, stdout_error),
                                          "stderr": (stderr, stderr_complete, stderr_error)}, child)
    export, export_complete, export_error = _read(directory / "export.json", MAX_INPUT_BYTES)
    input_errors = [x for x in (stdout_error, stderr_error, export_error) if x]
    regular_result = None
    native_checks, native_counts, covers, expected_cover_counts = [], {}, [], {}
    terminal = None
    if kind == "singleton" and rows:
        regular_result, native_checks, native_counts = _native(stdout, rows[0]["selector"])
        terminal = regular_result.get("terminal", {}).get("verification")
        cover_props = [p for p in regular_result.get("observations", []) if p.get("class") == "cover"]
        for label in rows[0]["covers"]:
            matched = [p for p in cover_props if p.get("description") == label]
            cover_status = [p.get("status") for p in matched]
            reached = sum(s == "SATISFIED" for s in cover_status)
            state = "OBSERVED" if matched else "NOT_OBSERVED"
            covers.append({"label": label, "state": state, "property_ids": [p.get("id") for p in matched],
                           "statuses": cover_status, "satisfied_count": reached})
            expected_cover_counts[label] = {"observed": len(matched), "satisfied": reached}
    # Batch terminal/properties are taken from the stock export only; regular text
    # does not identify a particular root reliably in a multi-root invocation.
    stock_doc = None
    stock_error = None
    parsed = None
    try:
        stock_doc = json.loads(export.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        stock_error = f"stock export malformed: {str(exc)[:250]}"
    if not isinstance(stock_doc, dict):
        stock = {"state": "INCOMPLETE", "reason": stock_error or "stock export root is not an object"}
    elif kind == "singleton":
        parsed = evidence.stock_export(export, rows[0]["selector"])
        projection = parsed.get("observations", [{}])[0] if parsed.get("observations") else {}
        fields = projection.get("fields", {})
        if parsed.get("state") == "COMPLETE":
            errors, compact = _expected_config(stock_doc, rows, fallback=fallback)
            parsed["state"] = "INCOMPLETE" if errors else "COMPLETE"
            parsed["reason"] = "; ".join(errors) if errors else parsed.get("reason")
        else:
            errors, compact = _expected_config(stock_doc, rows, fallback=fallback)
        stock = {"state": parsed.get("state"), "reason": parsed.get("reason"),
                 "run_state": stock_doc.get("run_state"),
                 "terminal": compact.get("terminals", []),
                 "totals": projection.get("totals", compact.get("totals", {})),
                 "property_ids": projection.get("property_buckets", compact.get("property_ids", {})),
                 "effective": {"solver": fields.get("resolved_solver"),
                               "unwind": fields.get("resolved_unwind"),
                               "checks": parsed.get("metadata", {}).get("configuration_checks"),
                               "cbmc_args": parsed.get("metadata", {}).get("cbmc_args")}}
    else:
        errors, compact = _expected_config(stock_doc, rows)
        stock = {"state": "INCOMPLETE" if errors else "COMPLETE",
                 "reason": "; ".join(errors) if errors else None, **compact}

    timing_values, phase, solver_version = _native_observations(stdout, stderr)
    if kind == "singleton" and isinstance(stock_doc, dict):
        hs = stock_doc.get("harnesses", [])
        if isinstance(hs, list) and len(hs) == 1 and isinstance(hs[0], dict):
            resources = hs[0].get("resources")
            if isinstance(resources, dict) and type(resources.get("verification_time_s")) in (int, float):
                timing_values["verification_seconds"] = resources["verification_time_s"]
            else:
                timing_values["verification_seconds"] = None
        else:
            timing_values["verification_seconds"] = None
    else:
        timing_values["verification_seconds"] = None
    if kind == "singleton" and timing_values["verification_seconds"] is None and timing_values["native_vt_seconds"] is not None:
        timing_values["verification_seconds"] = timing_values["native_vt_seconds"]
        timing_values["verification_seconds_source"] = "NATIVE_VERIFICATION_TIME"
    elif timing_values["verification_seconds"] is not None:
        timing_values["verification_seconds_source"] = "STOCK_EXPORT"
    compact_stock = stock.get("terminal") or stock.get("terminals") or []
    if kind == "singleton" and compact_stock and terminal and compact_stock[0].get("kind") == "COMPLETED":
        native_verdict = "SUCCESS" if terminal.startswith("VERIFICATION:- SUCCESSFUL") else (
            "FAILURE" if terminal.startswith("VERIFICATION:- FAILED") else None)
        exported = compact_stock[0]
        if (native_verdict is None or exported.get("verdict") != native_verdict
                or child.get("exit_code") != int(native_verdict == "FAILURE")):
            stock["state"] = "INCOMPLETE"
            stock["reason"] = ((stock.get("reason") + "; ") if stock.get("reason") else "") + \
                               "native/export terminal or exit-code disagreement"
    elif kind == "batch":
        timing_values["verification_seconds_by_selector"] = stock.get("verification_seconds_by_selector", {})
        values = list(timing_values["verification_seconds_by_selector"].values())
        if len(values) == len(rows) and all(type(value) in (int, float) and math.isfinite(value) for value in values):
            timing_values["verification_seconds"] = sum(values)
            timing_values["verification_seconds_source"] = "STOCK_EXPORT"
        terminals = stock.get("terminals", [])
        expected_exit = int(any(result.get("verdict") == "FAILURE" for result in terminals))
        if stock["state"] == "COMPLETE" and child.get("exit_code") != expected_exit:
            stock.update(state="INCOMPLETE", reason="export terminal and exit code disagree")

    outcome = _outcome(child, regular_result.get("state") if regular_result else "COMPLETE",
                       terminal, stock)
    supervisor_ok = (child.get("reaped") is True and child.get("sampler_valid") is True
                     and child.get("stdout_complete") is not False and child.get("stderr_complete") is not False)
    complete = (not input_errors and export_complete and stdout_complete and stderr_complete
                and stock.get("state") == "COMPLETE" and supervisor_ok
                and outcome in {"VERIFIED", "FAILED"})
    # A fully observed terminal result and a complete stock receipt are required
    # before labeling a result VERIFIED/FAILED.
    if outcome in ("VERIFIED", "FAILED") and not complete:
        outcome = "INCOMPLETE"
    resolved = {item["selector"]: {key: item[key] for key in (
        "selector", "resolved_solver", "resolved_unwind", "kind", "verdict")} for item in compact_stock}
    if (outcome in {"TIMEOUT", "RSS_LIMIT"} and (stock["state"] != "COMPLETE" or not export_complete)
            and (kind == "singleton" or mode == "batch-jobs1")):
        # Stock launch lines have no worker ID. Only sequential slots can bind them to a harness.
        for selector, observation in native_metrics.sequential_cbmc_unwinds(stdout, selectors).items():
            item = resolved.setdefault(selector, {"selector": selector, "resolved_solver": None,
                                                  "resolved_unwind": None, "kind": "UNKNOWN", "verdict": None})
            if type(item["resolved_unwind"]) is not int:
                item.update(observation)
    diagnostics = _diagnostics(stderr) or _diagnostics(stdout)
    reason = child.get("stop_reason")
    if (metrics and rows[0]["object_bits"] == 11 and reason == "EXITED" and child.get("exit_code", 0)
            and any(stream["addressed_objects"] for stream in metrics["streams"].values())):
        outcome = "OBJECT_BITS_EXHAUSTED"
        reason = "CBMC_TOO_MANY_ADDRESSED_OBJECTS"
        complete = False
    if outcome == "INCOMPLETE":
        issues = [stock.get("reason"), regular_result.get("reason") if regular_result else None, *input_errors]
        reason = "; ".join(issue for issue in issues if issue)[:1024] or "terminal or sample incomplete"
    sampled_phase = child.get("last_observed_phase") or "UNKNOWN"
    sampled_at = child.get("last_phase_monotonic")
    # An untimed output marker cannot establish ordering against a timed process sample.
    phase_observations = {
        "native_stdout": phase,
        "sampled_process_image": {"phase": sampled_phase, "monotonic": sampled_at},
    }
    prefer_sampled = sampled_phase != "UNKNOWN" and (
        phase["phase"] in {"UNKNOWN", "harness-selected"}
        or (not complete and phase["timestamp"] is None and sampled_at is not None)
    )
    phase_source = "sampled_process_image" if prefer_sampled or phase["phase"] == "UNKNOWN" else "native_stdout"
    result = {
        "schema": "cal2-slot-projection-v1", "mode": mode, "outcome": outcome,
        "complete": complete, "reason": reason, "censored": outcome in {
            "TIMEOUT", "RSS_LIMIT", "LIVE_MEMORY_PRESSURE", "LIVE_MEMORY_RESERVE", "OUT_OF_MEMORY",
        },
        "supervisor": {key: child.get(key) for key in (
            "stop_reason", "wall_seconds", "peak_rss_kib", "exit_code", "signal",
            "reaped", "max_verifier_children", "last_observed_phase", "last_phase_monotonic")},
        "selectors": selectors,
        "rows": [{"id": row["id"], "selector": row["selector"],
                  "check": row["check"], "replace": row["replace"]} for row in rows],
        "timings": timing_values,
        "last_phase": phase_observations[phase_source]["phase"],
        "last_phase_timestamp": phase["timestamp"] if phase_source == "native_stdout" else None,
        "last_phase_source": phase_source,
        "last_phase_monotonic": sampled_at if phase_source == "sampled_process_image" else None,
        "phase_observations": phase_observations,
        "native_checks": native_checks if kind == "singleton" else [],
        "native_check_counts": native_counts if kind == "singleton" else {},
        "native_terminal": terminal if kind == "singleton" else None,
        "covers": covers if kind == "singleton" else [],
        "cover_counts": expected_cover_counts if kind == "singleton" else {},
        "cover_summary": ({
            "native_reached": sum(p.get("status") == "SATISFIED" and p.get("class") == "cover" for p in native_checks),
            "native_total": sum(p.get("class") == "cover" for p in native_checks),
            "expected_reached_labels": [c["label"] for c in covers if c["satisfied_count"]],
            "expected_labels_total": len(covers),
            "native_projection_complete": regular_result.get("state") == "COMPLETE",
        } if kind == "singleton" else {
            "stock_total": (stock.get("run_totals") or {}).get("covers_total"),
            "stock_reached": (stock.get("run_totals") or {}).get("covers_satisfied"),
            "label_attribution": "UNKNOWN",
        }),
        "stock": stock, "solver_version": solver_version,
        "resolved": [resolved[selector] for selector in selectors if selector in resolved],
        "native_metrics": metrics,
        "diagnostic_excerpt": diagnostics,
        "input_errors": input_errors,
        "source": {"regular": "singleton only", "stock": "Kani RFC 0015 export",
                   "proof_credit": "NONE"},
    }
    if fallback:
        import fallback_projection

        fallback_projection.enrich(result, rows[0], child, directory, fallback_root,
                                   stdout, stderr, stock_doc, parsed, compact_stock, regular_result,
                                   stdout_complete and stderr_complete, export, export_complete)
    _fit_projection(result)
    return result


def _fit_projection(result):
    def encode():
        return json.dumps(result, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8")
    data = encode()
    if len(data) > MAX_PROJECTION_BYTES:
        result["complete"] = False
        result["projection_truncated"] = True
        if "expectation_matches" in result:
            result["expectation_matches"] = False
            result["receipt_evidence"]["expectation_matches"] = False
        result["native_checks"] = []
        result["native_checks_truncated"] = True
        result["diagnostic_excerpt"] = [s[:160] for s in result.get("diagnostic_excerpt", [])[:2]]
        stock = result.get("stock", {})
        if isinstance(stock, dict):
            ids = stock.get("property_ids")
            if isinstance(ids, dict):
                stock["property_ids"] = {k: (v[:512] if isinstance(v, list) else v)
                                          for k, v in ids.items()}
                stock["property_ids_truncated"] = True
        result["covers"] = result.get("covers", [])[:64]
        result["cover_counts_truncated"] = True
        data = encode()
    if len(data) > MAX_PROJECTION_BYTES:
        result["stock"] = {"state": "INCOMPLETE", "reason": "projection size cap",
                            "run_state": result.get("stock", {}).get("run_state"),
                            "totals": result.get("stock", {}).get("totals"),
                            "property_ids": {}}
        result["covers"] = []
        result["cover_counts"] = {}
        result["diagnostic_excerpt"] = []
        result["projection_truncated"] = True
        data = encode()
    if len(data) > MAX_PROJECTION_BYTES:
        # Roster summary and supervisor status are retained even for pathological input.
        keep = {key: result.get(key) for key in ("schema", "mode", "outcome", "complete", "censored",
               "selectors", "supervisor", "timings", "last_phase", "last_phase_source", "last_phase_timestamp",
               "last_phase_monotonic", "phase_observations", "source", "native_metrics", "resolved",
               "reason", "cover_summary", "receipt_evidence") if key in result}
        keep["complete"] = False
        keep["projection_truncated"] = True
        result.clear(); result.update(keep)
        data = encode()
    result["projection_bytes"] = len(data)
    data = encode()
    result["projection_bytes"] = len(data)
