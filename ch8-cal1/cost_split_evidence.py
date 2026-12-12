# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bounded workers for the N10 cost split GOTO and CBMC evidence."""

from collections import Counter
import json
import re
import sys
import time
from pathlib import Path

import cost_split_request as spec
import fallback_request as prior
import goto_binary
import goto_binding as binding
import native_metrics
import run


def in_source(location, filename, low, high):
    file = location.get("file") or ""
    line = str(location.get("line", ""))
    return (isinstance(file, str) and (file == filename or file.replace("\\", "/").endswith("/" + filename))
            and line.isascii() and line.isdecimal() and low <= int(line) <= high)


def instruction_call(model, caller, instructions, index, target):
    statement = instructions[index]
    args = model.subs(statement.code)
    operands = model.subs(args[2]) if len(args) == 3 else []
    return {"caller": caller, "callee": target, "index": index, "pretty": model.pretty_name(target),
            "location": model.location(statement.location),
            "arguments": [{"kind": model.ident(arg), "value": model.named_value(arg, "value"),
                           "identifier": model.named_value(arg, "identifier")} for arg in operands[:4]]}


def inspect_pair(model, harness, deadline):
    bodies = dict(model.functions)
    path, edges = binding.call_graph(model, harness, deadline)
    helpers = [instruction_call(model, caller, bodies[caller], index, target)
               for caller, index, target in edges if caller == harness and target
               and model.pretty_name(target).endswith("::n10_cost_split::one_step")]
    helper = helpers[0]["callee"] if len(helpers) == 1 else None
    calls = [instruction_call(model, caller, bodies[caller], index, target)
             for caller, index, target in edges if caller == helper and target
             and in_source(model.location(bodies[caller][index].location), "n10_cost_split.rs", 30, 30)
             and re.fullmatch(prior.LOOP_INSTANCE["v0"], target)]
    called = calls[0]["callee"] if len(calls) == 1 else None
    targets = [instruction_call(model, caller, bodies[caller], index, target)
               for caller, index, target in edges if caller == called and target
               and in_source(model.location(bodies[caller][index].location), "smallsort.rs",
                             prior.CALL_LINE, prior.CALL_LINE)
               and "smallsort::insert_tail::<u64," in model.pretty_name(target)]
    anchors, ensures, havoc, old = {}, [], [], []
    if len(targets) == 1:
        target = targets[0]["callee"]
        subtree, replace_edges = binding.call_graph(model, target, deadline)
        # Contract macro statements may be in the dispatcher or a generated closure in its subtree.
        for symbol in subtree:
            pretty = model.pretty_name(symbol)
            if symbol != target and "smallsort::insert_tail::<u64," not in pretty:
                continue
            for index, instr in enumerate(bodies.get(symbol, ())):
                loc = model.location(instr.location)
                item = {"function": symbol, "index": index, "location": loc}
                if instr.kind == goto_binary.ASSERT:
                    for anchor in prior.REPLACED_REQUIRES:
                        if (in_source(loc, anchor["file"], *anchor["lines"])
                                and anchor["marker"] in re.sub(r"\s+", "", loc.get("comment", ""))):
                            anchors.setdefault(anchor["name"], item)
                if instr.type_name == "ASSUME" and in_source(loc, "smallsort.rs", 696, prior.HEADER_LINE):
                    ensures.append(item)
        for caller, index, callee in replace_edges:
            if callee is None:
                continue
            pretty = model.pretty_name(callee)
            if "write_any_slice::<u64>" in pretty or "::fill_with::<" in pretty:
                havoc.append(instruction_call(model, caller, bodies[caller], index, callee))
            if "::n10_count" in pretty:
                old.append(instruction_call(model, caller, bodies[caller], index, callee))
    sites = binding.spec_sites(model, deadline)
    return {"harness_has_body": harness in bodies, "helper_calls": helpers, "insertion_calls": calls,
            "replace_calls": targets, "requires": anchors, "havoc_calls": havoc[:16], "count_calls": old[:16],
            "ensures_assumes": ensures[:16], "reachable_spec_sites": sum(site["function"] in path for site in sites),
            "replace_bound": len(targets) == 1 and len(anchors) == len(prior.REPLACED_REQUIRES)
            and bool(havoc) and bool(ensures)}


def inspect_goto(path, harness, profile, deadline):
    model = goto_binary.read(path, deadline=deadline, max_bytes=spec.LIMITS["goto_bytes"])
    description = {"sha256": model.sha256, "bytes": model.bytes, "functions": len(model.functions),
                   "symbols": len(model.symbols), "instructions": sum(len(body) for _, body in model.functions)}
    if profile != "annotated":
        return {"input": description, "binding": inspect_pair(model, harness, deadline)}
    observed = binding.analyze(model, harness, deadline)
    return {"input": description, "classification": observed["classification"],
            "called": observed["called_from_small_sort_fallback"], "harness": observed["harness"],
            "reader_check": binding.reader_check(model, path, observed, deadline),
            "functions_truncated": observed["functions_truncated"],
            "functions": [{key: row[key] for key in ("function", "role", "instructions", "back_edges",
                                                     "assert_classes", "loop_properties", "loop_properties_truncated")}
                          for row in observed["functions"]],
            "spec_sites": observed["spec_sites"], "spec_sites_truncated": observed["spec_sites_truncated"]}


CBMC_LINE_BYTES = 64 * 1024
CBMC_BUFFER_BYTES = 256 * 1024
CBMC_MESSAGE_BYTES = spec.MIB
CBMC_MESSAGE = re.compile(rb'^    "messageText": ("(?:\\.|[^"\\])*"),?\s*$')
TRACE_INDENT = b"          "
TRACE_SHALLOW_LINE = re.compile(rb"\n(?! {10})")


def skip_cbmc_trace(stream, deadline, line_number, trace):
    """Consume the trace through its aligned closing line, in bounded blocks."""
    while chunk := stream.peek():
        if time.monotonic() >= deadline:
            raise TimeoutError("CBMC projection deadline while skipping a trace")
        last = chunk.rfind(b"\n")
        if last == -1:
            # readline can cross the buffer boundary. Stream long values in pieces.
            line = stream.readline(CBMC_LINE_BYTES)
            trace["bytes_skipped"] += len(line)
            line_number += 1
            if line.startswith(TRACE_INDENT):
                while not line.endswith(b"\n"):
                    if time.monotonic() >= deadline:
                        raise TimeoutError("CBMC projection deadline while skipping a trace")
                    line = stream.readline(CBMC_LINE_BYTES)
                    if not line:
                        raise ValueError("unterminated CBMC trace array")
                    trace["bytes_skipped"] += len(line)
                continue
        else:
            # The final newline bounds the search so an incomplete indentation
            # prefix on the next line never looks like a shallow line.
            shallow = TRACE_SHALLOW_LINE.search(chunk, 0, last)
            if chunk.startswith(TRACE_INDENT) and shallow is None:
                trace["bytes_skipped"] += last + 1
                line_number += chunk.count(b"\n", 0, last + 1)
                stream.read(last + 1)
                continue
            start = shallow.end() if chunk.startswith(TRACE_INDENT) else 0
            end = chunk.index(b"\n", start, last + 1) + 1
            line = chunk[start:end]
            trace["bytes_skipped"] += end
            line_number += chunk.count(b"\n", 0, end)
            stream.read(end)
        if line != b"        ]\n":
            raise ValueError(f"unexpected CBMC trace boundary at line {line_number}")
        trace["arrays_skipped"] += 1
        return line_number
    raise ValueError("unterminated CBMC trace array")


def cbmc_lines(path, deadline, trace):
    """Elide property trace arrays using the pinned json_streamt indentation."""
    in_results = False
    line_number = 0
    with path.open("rb", buffering=CBMC_BUFFER_BYTES) as stream:
        for line in iter(lambda: stream.readline(CBMC_LINE_BYTES), b""):
            if time.monotonic() >= deadline:
                raise TimeoutError("CBMC projection deadline")
            line_number += 1
            if len(line) == CBMC_LINE_BYTES and not line.endswith(b"\n"):
                raise ValueError(f"oversized CBMC line outside a trace at line {line_number}")
            if line == b'    "result": [\n':
                in_results = True
            elif line in (b"    ]\n", b"    ],\n"):
                in_results = False
            elif in_results and line == b'        "trace": [\n':
                trace["bytes_skipped"] += len(line)
                line_number = skip_cbmc_trace(stream, deadline, line_number, trace)
                line = b'        "trace": []\n'
            yield line_number, line


def cbmc_progress(messages, line_numbers, dropped_quantifier, omitted):
    metrics = native_metrics.stream_metrics(bytes(messages), "projected-messageText", False)
    for item in [*metrics["first_marker_by_kind"].values(), *metrics["markers"],
                 *(entry for entry in [metrics["first_cnf"], *metrics["subsequent_cnf"]] if entry)]:
        item["source_json_line"] = line_numbers[item["line"] - 1]
    missing = sorted({"symex_seconds", "symex_steps", "vcc", "ssa_start", "ssa_seconds"}
                     - metrics["first_marker_by_kind"].keys())
    if metrics["first_cnf"] is None:
        missing.append("first_cnf")
    return {"last_phase": metrics["markers"][-1]["phase"] if metrics["markers"] else None,
            "message_count": len(line_numbers) + omitted, "messages_omitted": omitted,
            "ignored_quantifier": dropped_quantifier,
            "unobserved_cost_metrics": missing, "metrics": metrics}


ID = re.compile(r"\[KANI_CHECK_ID_([^\]]+)\]")
CLASS = re.compile(r"(?:^|\.)(NaN|[a-z_-]+)\.[0-9]+$")


def property_class(key):
    # Match CBMC recursion and missing-definition IDs the same way as Kani's PropertyId parser.
    if key.endswith(".recursion"):
        return "recursion"
    normal = CLASS.search(key)
    if normal:
        return normal[1]
    if re.fullmatch(r".+\.[0-9]+", key):
        return "missing_definition"
    return None


def property_inventory(data, exit_code, row, *, scope=None):
    prior.require(isinstance(data, list) and all(isinstance(item, dict) for item in data),
                  "CBMC JSON top-level shape mismatch")
    result = [item["result"] for item in data if "result" in item]
    terminal = [(i, item["cProverStatus"]) for i, item in enumerate(data) if "cProverStatus" in item]
    prior.require(len(result) == 1 and isinstance(result[0], list) and bool(result[0])
                  and terminal == [(len(data) - 1, {0: "success", 10: "failure"}.get(exit_code))]
                  and exit_code in (0, 10) and "cProverStatus" not in next(item for item in data if "result" in item),
                  "missing or inconsistent native result array, terminal status or process exit")
    rows, reach = {}, {}
    for raw in result[0]:
        prior.require(isinstance(raw, dict), "non-object CBMC property")
        prior.require(raw.get("trace", []) == [], "CBMC trace did not use the pinned array framing")
        key, desc, status, loc = (raw.get(field) for field in ("property", "description", "status", "sourceLocation"))
        cls = property_class(key) if isinstance(key, str) else None
        prior.require(cls and key not in rows and isinstance(desc, str) and isinstance(status, str)
                      and (loc is None or isinstance(loc, dict)), "malformed or duplicate CBMC property")
        rows[key] = (desc, status, loc or {}, cls)
        if cls == "reachability_check":
            prior.require(desc.startswith("KANI_CHECK_ID_") and desc not in reach, "ambiguous Kani reachability ID")
            reach[desc] = status
    prior.require((exit_code == 10) == any(status == "FAILURE" for _, status, _, _ in rows.values()),
                  "CBMC property statuses and process exit disagree")
    counts, scope_counts = Counter(), Counter()
    failures, unknown, hits, covers = [], [], {}, {}
    for key, (desc, status, loc, cls) in rows.items():
        counts[cls, status] += 1
        if scope is not None and (key.rsplit(".", 2)[0] == scope or key == scope + ".recursion"):
            scope_counts[cls, status] += 1
        item = {"property": key, "class": cls, "status": status, "location": loc, "description": desc[:512]}
        if status not in ("SUCCESS", "FAILURE") and (cls, status) != ("cover", "UNREACHABLE"):
            unknown.append(item)
        elif status == "FAILURE" and cls not in ("cover", "reachability_check"):
            failures.append(item)
        if cls == "reachability_check":
            continue
        mark = ID.search(desc)
        reach_status = reach.get("KANI_CHECK_ID_" + mark[1]) if mark else None
        plain = ID.sub("", desc).strip()
        if cls == "cover":
            for label in row["covers"]:
                if plain == label and in_source(loc, *row.get("cover_source", ("n10_cost_split.rs", 49, 50))):
                    state = {"SUCCESS": "UNSATISFIABLE", "FAILURE": "SATISFIED",
                             "UNREACHABLE": "UNREACHABLE"}.get(status, "UNKNOWN")
                    if status == "SUCCESS" and reach_status == "SUCCESS":
                        state = "UNREACHABLE"
                    covers.setdefault(label, []).append(item | {"cover_status": state})
        for anchor in row["anchors"]:
            label, marker = anchor["description"], anchor["marker"]
            if (cls == anchor["class"] and in_source(loc, anchor["file"], *anchor["lines"])
                    and (plain == label if label is not None else marker in re.sub(r"\s+", "", plain))):
                hits.setdefault(anchor["name"], []).append(item | {"reachability_status": reach_status})
    mandatory = [anchor["name"] for anchor in row["anchors"]
                 if not any(item["status"] == "SUCCESS" and item["reachability_status"] == "FAILURE"
                            for item in hits.get(anchor["name"], ()))]
    mismatches = []
    for label, expected in row["covers"].items():
        states = [item["cover_status"] for item in covers.get(label, ())]
        permitted = {"UNSATISFIABLE", "UNREACHABLE"} if expected == "UNSATISFIABLE" else {expected}
        if len(states) != 1 or states[0] not in permitted:
            mismatches.append(label)
    loops = sum(count for (cls, _), count in counts.items() if cls.startswith("loop_"))
    return {"properties": len(rows), "counts": {f"{cls}/{status}": count for (cls, status), count in sorted(counts.items())},
            "terminal": terminal[0][1], "exit_code": exit_code,
            "assertion_failures": failures[:16], "assertion_failure_count": len(failures),
            "unknown": unknown[:16], "unknown_count": len(unknown), "required_anchors_missing": mandatory,
            "anchors": {name: items[:8] for name, items in hits.items()},
            "covers": {name: items[:8] for name, items in covers.items()}, "cover_mismatches": mismatches,
            "loop_property_count": loops, "matched": not (failures or unknown or mandatory or mismatches or loops)} | (
                {"scope": scope, "scope_properties": sum(scope_counts.values()),
                 "scope_counts": {f"{cls}/{status}": count for (cls, status), count in sorted(scope_counts.items())}}
                if scope is not None else {})


def project(path, profile, exit_code, complete, deadline, *, inventory_parser=None):
    trace = {"arrays_skipped": 0, "bytes_skipped": 0}
    evidence = {"progress": None, "inventory": None, "trace_projection": trace}
    if not path.is_file():
        return evidence

    compact = bytearray() if complete else None
    messages, line_numbers, omitted, dropped_quantifier = bytearray(), [], 0, False
    try:
        for line_number, line in cbmc_lines(path, deadline, trace):
            if compact is not None:
                if len(compact) + len(line) > spec.LIMITS["cbmc_projected_bytes"]:
                    evidence["inventory_error"] = "CBMC inventory projection exceeds its byte cap"
                    compact = None
                else:
                    compact.extend(line)
            match = CBMC_MESSAGE.fullmatch(line) if len(line) <= 8192 and line.endswith(b"\n") else None
            if match is None:
                continue
            try:
                message = json.loads(match[1])
            except (UnicodeError, ValueError):
                continue
            dropped_quantifier |= bool(re.match(r"warning: ignoring (?:forall|exists)", message))
            if "\n" not in message and "\r" not in message:
                data = message.encode("utf-8", errors="replace") + b"\n"
                if len(messages) + len(data) <= CBMC_MESSAGE_BYTES:
                    messages.extend(data)
                    line_numbers.append(line_number)
                else:
                    omitted += 1
    except (ValueError, OSError) as exc:
        evidence["scan_error"] = f"{type(exc).__name__}: {exc}"[:1024]
        compact = None

    evidence["progress"] = cbmc_progress(messages, line_numbers, dropped_quantifier, omitted)
    if compact is not None:
        try:
            if inventory_parser is None:
                row = next(row for row in spec.frozen_request()["slots"] if row["id"] == profile)
                evidence["inventory"] = property_inventory(json.loads(compact), exit_code, row)
            else:
                evidence["inventory"] = inventory_parser(json.loads(compact), exit_code)
        except (ValueError, TypeError, KeyError, OSError) as exc:
            evidence["inventory_error"] = f"{type(exc).__name__}: {exc}"[:1024]
    return evidence


def main():
    action, path, profile, arg, seconds, output = sys.argv[1:]
    deadline = time.monotonic() + float(seconds)
    if action == "goto":
        evidence = inspect_goto(Path(path), arg, profile, deadline)
    elif action == "cbmc":
        exit_code, complete = arg.split(":")
        evidence = project(Path(path), profile, int(exit_code), complete == "True", deadline)
    else:
        raise ValueError(f"unknown evidence worker action: {action}")
    run.dump(Path(output), evidence)


if __name__ == "__main__":
    main()
