# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bounded projection of the fallback singleton's stock/native binding.

This is a read-only parser for the verbose commands emitted by the one Kani
invocation.  It never runs a native tool or assigns proof credit.  The command
record framing and argv interpretation follow the reviewed ``native.commands``
parser used by the pr752 binding control.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex



_RUNNING = b"[Kani] Running: `"
_MAX_COMMANDS = 32
_MAX_ARGS = 64
_MAX_TEXT = 512
_MAX_RESULT_BYTES = 64 * 1024


def _absolute(path: Path) -> Path:
    """Normalize ``..`` without resolving symlinks, matching native.commands."""
    return Path(os.path.abspath(os.fspath(path)))


def _command_records(stdout: bytes, stderr: bytes) -> tuple[list[dict], int]:
    records: list[dict] = []
    dropped = 0
    for stream_name, raw in (("stdout", stdout), ("stderr", stderr)):
        offset = 0
        for line_number, line in enumerate(raw.splitlines(keepends=True), 1):
            content = line.rstrip(b"\r\n")
            marker = content.find(_RUNNING)
            if marker >= 0:
                start = marker + len(_RUNNING)
                end = content.find(b"`", start)
                rendered = content[start:end if end >= 0 else len(content)]
                try:
                    if end < 0 or not line.endswith(b"\n"):
                        raise ValueError("incomplete verbose command line or marker")
                    argv = shlex.split(rendered.decode("utf-8", "replace"), posix=True)
                    while argv and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", argv[0]):
                        argv.pop(0)
                    error = None
                except ValueError as exc:
                    argv, error = [], str(exc)[:256]
                if len(records) < _MAX_COMMANDS:
                    records.append({
                        "source": {"stream": stream_name, "line": line_number,
                                   "byte_start": offset + marker,
                                   "byte_end": offset + (end + 1 if end >= 0 else len(content))},
                        "argv": [str(value)[:_MAX_TEXT] for value in argv[:_MAX_ARGS]],
                        "argv_truncated": len(argv) > _MAX_ARGS or any(len(token) > _MAX_TEXT for token in argv),
                        "parse_error": error,
                    })
                else:
                    dropped += 1
            offset += len(line)
    return records, dropped


def _path_arg(value: str, cwd: Path) -> str:
    candidate = Path(value)
    return str(_absolute(candidate if candidate.is_absolute() else cwd / candidate))


def _stock_observation(stock: dict, selector: str) -> tuple[dict | None, list[str]]:
    gaps: list[str] = []
    if not isinstance(stock, dict):
        gaps.append("stock export projection is unavailable or incomplete")
        return None, gaps
    direct = stock.get("name") == selector and isinstance(stock.get("fields"), dict)
    if stock.get("state") not in (None, "COMPLETE") or (stock.get("state") is None and not direct):
        gaps.append("stock export projection is unavailable or incomplete")
    observations = [stock] if direct else stock.get("observations")
    matches = [item for item in observations or []
               if isinstance(item, dict) and item.get("name") == selector]
    if len(matches) != 1:
        gaps.append("stock export does not identify exactly one literal selector")
        return None, gaps
    item = matches[0]
    fields = item.get("fields") if isinstance(item.get("fields"), dict) else {}
    kind = fields.get("attributes.kind")
    metadata = {
        "name": item.get("name"),
        "json_pointer": item.get("json_pointer"),
        "kind": kind,
        "target_fn": fields.get("attributes.kind.ProofForContract.target_fn"),
        "contracted_function_name": fields.get("contract.contracted_function_name"),
        "stubs": fields.get("attributes.stubs"),
        "verified_stubs": fields.get("attributes.verified_stubs"),
    }
    return metadata, gaps


def check_target_matches(value: object, check: str | None) -> bool:
    """Match a frozen Check target by its literal attribute path, tolerating stringify whitespace."""
    if not isinstance(value, str) or not isinstance(check, str) or not check:
        return False
    compact = re.sub(r"\s+", "", value)
    return compact == check or compact.endswith("::" + check)


def _commands(stdout: bytes, stderr: bytes, root_temp: Path, cwd: Path) -> dict:
    records, dropped = _command_records(stdout, stderr)
    root = _absolute(Path(root_temp))
    work = _absolute(Path(cwd))
    gaps = []
    roots, dfcc, cbmc = [], [], []
    for record in records:
        argv = record["argv"]
        if not argv:
            continue
        executable = Path(argv[0]).name
        if executable == "goto-cc" and "--function" in argv:
            if argv.count("--function") != 1 or argv.count("-o") != 1:
                gaps.append("goto-cc has duplicate critical --function/-o flags")
                continue
            pos = argv.index("--function")
            if pos + 1 < len(argv) and "-o" in argv:
                out_pos = argv.index("-o")
                if out_pos + 1 < len(argv):
                    roots.append({"symbol": argv[pos + 1],
                                  "output_path": _path_arg(argv[out_pos + 1], work),
                                  "command_source": record["source"], "argv": argv})
        elif executable == "goto-instrument" and ("--dfcc" in argv or "--enforce-contract" in argv):
            if argv.count("--dfcc") != 1 or argv.count("--enforce-contract") > 1:
                gaps.append("goto-instrument has an invalid count of --dfcc/--enforce-contract flags")
                continue
            at = argv.index("--dfcc")
            contract = None
            if "--enforce-contract" in argv:
                index = argv.index("--enforce-contract")
                if index + 1 < len(argv):
                    contract = argv[index + 1]
            dfcc.append({"harness_symbol": argv[at + 1] if at + 1 < len(argv) else None,
                         "contract_symbol": contract,
                         "command_source": record["source"], "argv": argv,
                         "goto_paths": [_path_arg(token, work) for token in argv
                                        if token.endswith(".out")]})
        elif executable == "cbmc":
            if argv.count("--verbosity") != 1 or argv.count("--json-ui") != 1:
                gaps.append("CBMC has duplicate or missing critical verbosity/JSON flags")
                cbmc.append({"path": None, "argv_index": None, "suffix": [], "argv": argv,
                             "command_source": record["source"],
                             "parse_error": "duplicate or missing critical flags"})
                continue
            suffix = argv[-4:] if len(argv) >= 5 else []
            if (len(suffix) == 4 and suffix[1:] == ["--verbosity", "9", "--json-ui"]
                    and suffix[0].endswith(".out")):
                cbmc.append({"path": _path_arg(suffix[0], work),
                             "argv_index": len(argv) - 4, "suffix": suffix, "argv": argv,
                             "command_source": record["source"]})
            else:
                cbmc.append({"path": None, "argv_index": None, "suffix": suffix,
                             "argv": argv,
                             "command_source": record["source"],
                             "parse_error": "CBMC argv does not have the pinned singleton GOTO/verbosity/json suffix"})
    if dropped:
        gaps.append("verbose command record cap exceeded")
    if any(record.get("argv_truncated") or record.get("parse_error") for record in records):
        gaps.append("verbose command argv cap exceeded")
    if not cbmc:
        gaps.append("no verbose CBMC command record found")
    elif len(cbmc) != 1 or cbmc[0].get("path") is None:
        gaps.append("CBMC command count or exact pinned argv suffix is not unique")
    cbmc_path = cbmc[0].get("path") if len(cbmc) == 1 else None
    path_state = "exact"
    if cbmc_path is None:
        path_state = "unknown"
    elif not Path(cbmc_path).is_relative_to(root):
        path_state = "outside_root_temp"
        gaps.append("CBMC input path is outside this root's temporary directory")
    elif not Path(cbmc_path).is_relative_to(work):
        path_state = "outside_work_directory"
        gaps.append("CBMC input path is outside this singleton's isolated work directory")
    rooted = [item for item in roots if item["output_path"] == cbmc_path]
    root_symbol = rooted[0]["symbol"] if len(rooted) == 1 else None
    if len(rooted) != 1:
        gaps.append("no unique goto-cc --function root is tied to the CBMC input path")
    prepared_dfcc = [item for item in dfcc if cbmc_path and
                     item["goto_paths"] == [cbmc_path, cbmc_path]]
    return {"records": records, "dropped_records": dropped,
            "cbmc_inputs": cbmc, "root_candidates": roots,
            "root_symbol": root_symbol, "dfcc_commands": dfcc,
            "prepared_dfcc_commands": prepared_dfcc,
            "prepared_input": cbmc_path, "prepared_input_state": path_state,
            "gaps": gaps, "root_temp": str(root), "cwd": str(work)}


def stub_paths_match(actual, expected):
    if not isinstance(actual, list) or len(actual) != len(expected):
        return False
    for seen, pair in zip(actual, expected):
        if not isinstance(seen, dict) or seen.keys() != pair.keys():
            return False
        for name, path in pair.items():
            text = seen[name]
            if not isinstance(text, str) or re.sub(r"\s*::\s*", "::", text.strip()) != path:
                return False
    return True


def replace_paths_match(actual, expected):
    """The exported Replace list has the frozen length and each entry is the frozen full path.

    Only stringify whitespace is ignored. A bare name or another module's function of the same name
    does not match: the roster freezes the resolved path that the stock export writes."""
    if not isinstance(actual, list) or not isinstance(expected, list) or len(actual) != len(expected):
        return False
    return all(isinstance(seen, str) and isinstance(path, str) and "::" in path
               and re.sub(r"\s+", "", seen) == path for seen, path in zip(actual, expected))


def _location(value, filename):
    if not isinstance(value, str):
        return None
    match = re.fullmatch(
        r"(?:file )?(?P<file>(?:[^\n]*/)?"
        + re.escape(filename)
        + r")(?::(?P<line>[0-9]+)(?::(?P<column>[0-9]+))?| line (?P<old_line>[0-9]+)"
          r"(?: column (?P<old_column>[0-9]+))?)(?:(?: in)? function (?P<function>.+))?",
        value,
    )
    if match is None:
        return None
    column = match["column"] or match["old_column"]
    return {"file": match["file"], "line": int(match["line"] or match["old_line"]),
            "column": int(column) if column else None, "function": match["function"]}


def _retain_property(item):
    return {key: item.get(key) for key in ("id", "class", "status", "description", "location",
                                           "source_coordinate")}


def _property_anchor(properties, predicate, filename):
    matches = []
    for item in properties:
        location = _location(item.get("location"), filename)
        if location and predicate(item, location):
            matches.append(_retain_property(item) | {"parsed_location": location})
    return {"state": "OBSERVED" if len(matches) == 1 else "UNKNOWN", "matches": matches[:2],
            "count": len(matches), "reason": None if len(matches) == 1 else
            "required native property at the bound location is missing or ambiguous"}


def _function_matches(location, expected):
    function = location["function"]
    return expected is None or function is None or expected in function


def _anchor(native_properties, spec_anchor):
    """Locate one frozen anchor: file, line range, class, exact label or whitespace-free marker. A `select_status`
    anchor binds the one property of its status among the located ones, as the one failing step of a loop."""
    lo, hi = spec_anchor["lines"]

    def predicate(item, location):
        description = item.get("description")
        if not isinstance(description, str):
            return False
        if spec_anchor["description"] is not None:
            text_matches = description == spec_anchor["description"]
        elif spec_anchor["marker"] is not None:
            text_matches = spec_anchor["marker"] in re.sub(r"\s+", "", description)
        else:
            text_matches = True
        identifier = item.get("id") or ""
        owner = identifier.rsplit(".", 2)[0] if identifier.count(".") >= 2 else ""
        return (lo <= location["line"] <= hi and item.get("class") == spec_anchor["class"]
                and text_matches and _function_matches(location, spec_anchor["function"])
                and identifier.endswith(f".{spec_anchor['class']}." + identifier.rsplit(".", 1)[-1])
                and (spec_anchor["function"] is None or spec_anchor["function"] in owner))

    if spec_anchor.get("select_status"):
        located = _property_anchor(native_properties, predicate, spec_anchor["file"])
        found = _property_anchor(native_properties, lambda item, location: predicate(item, location)
                                 and item.get("status") == spec_anchor["status"], spec_anchor["file"])
        found["located_count"] = located["count"]
    else:
        found = _property_anchor(native_properties, predicate, spec_anchor["file"])
    found.update(name=spec_anchor["name"], expected_status=spec_anchor["status"],
                 source={"file": spec_anchor["file"], "lines": spec_anchor["lines"]})
    if found["state"] == "OBSERVED" and found["matches"][0].get("status") != spec_anchor["status"]:
        found.update(state="STATUS_MISMATCH",
                     reason=f"bound property status is not {spec_anchor['status']}")
    return found


# The specialized N9/N10 model: these functions run only behind `active`, which reads both session starts first.
# The blanket impl and the `N10Snapshot` derive live in the same file, so a run may still locate properties
# there; only these functions mark the specialized path.
MODEL_FILE = "n9_n10.rs"
MODEL_FUNCTIONS = tuple(f"fallback_n8::n9_n10::{name}" for name in (
    "active", "session_begin", "tail_geometry", "tail_len", "n10_sorted", "n10_count"))
MODEL_PROBE = "fallback_n8::n9_n10::n10_count"


def _function_named(function, name):
    """`name` ends the path or is followed by a generic or impl separator, so `active` is not `active_x`."""
    return re.search(re.escape(name) + r"(?:$|::|<|>|\s)", function or "") is not None


def n10_model_binding(native_properties, expected):
    """Whether the run reached the specialized N9/N10 model: `active` needs a located property of its counter,
    which only the contract snapshot and post call in a leaf."""
    if expected is None:
        return {"state": "NOT_REQUIRED", "expected": None}
    if expected != "active":
        raise ValueError("n10_model must be active or None")
    module, specialized, probe = 0, [], 0
    for item in native_properties:
        location = _location(item.get("location"), MODEL_FILE)
        if location:
            module += 1
            if any(_function_named(location["function"], name) for name in MODEL_FUNCTIONS):
                specialized.append(_retain_property(item) | {"parsed_location": location})
            probe += _function_named(location["function"], MODEL_PROBE)
    observed = probe > 0
    return {"state": "OBSERVED" if observed else "UNKNOWN", "expected": expected, "module_properties": module,
            "specialized_properties": len(specialized), "counter_properties": probe, "sample": specialized[:2],
            "reason": None if observed else f"the N9/N10 model was not {expected} as frozen"}


# CBMC 6.11 `dfcc_instrument_loop.cpp` names each loop contract property `<description> <function>.<loop>`.
LOOP_DESCRIPTIONS = {
    "loop_invariant_base": "Check invariant before entry for loop ",
    "loop_assigns": "Check assigns clause inclusion for loop ",
    "loop_invariant_step": "Check invariant after step for loop ",
    "loop_decreases": "Check variant decreases after step for loop ",
    "loop_step_unwinding": "Check step was unwound for loop ",
}
_MAX_LOOP_SAMPLE = 12


def _loop_function(function, name):
    """`name` as a path segment of a pretty function name, or as a length-prefixed identifier of a mangled one."""
    return _function_named(function, name) or re.search(
        rf"(?<![0-9]){len(name)}{re.escape(name)}", function or "") is not None


def _loop_instance(function, instance):
    """`function` is the frozen instance itself: its pretty name, possibly crate-qualified, or its v0 symbol. A
    closure or item nested in it, or another instance of the generic function, does not match."""
    if not isinstance(function, str) or not instance:
        return False
    return (function == instance["pretty"] or function.endswith("::" + instance["pretty"])
            or re.fullmatch(instance["v0"], function) is not None)


def loop_head(loops, expected):
    """Whether the run applied the loop contract at all: exactly one CBMC loop with a parsed description and every
    frozen head class at least once, every property in the frozen lines of the frozen instance. Statuses do not
    count here; without this head the slot's verdict says nothing about the loop contract."""
    classes = expected.get("head_classes") or []
    lo, hi = expected["lines"]
    problems = []
    if len(loops) != 1 or "UNKNOWN" in loops:
        problems.append(f"{len(loops)} parsed loop contract heads instead of exactly one")
    for key, items in loops.items():
        present = {item.get("class") for item in items}
        missing = [cls for cls in classes if cls not in present]
        if missing:
            problems.append(f"loop {key} lacks {', '.join(missing)}")
        for item in items:
            location = item["parsed_location"]
            identifier = item.get("id") if isinstance(item.get("id"), str) else ""
            owner = identifier.rsplit(".", 2)[0] if identifier.count(".") >= 2 else ""
            if (location is None or not lo <= location["line"] <= hi
                    or not any(_loop_instance(name, expected.get("instance"))
                               for name in (location["function"], owner))):
                problems.append(f"loop property {item.get('id')} is not at the loop of the frozen instance")
                break
    # The frozen head bound among other annotated loops (a closure copy of the body, say) is not "not applied".
    bound = [key for key, items in loops.items() if key != "UNKNOWN" and loop_head({key: items}, expected)["state"]
             == "BOUND"] if len(loops) > 1 else []
    state = "BOUND" if not problems else "SEVERAL_HEADS" if bound else "NOT_BOUND"
    return {"state": state, "classes": list(classes), "problems": problems[:6]}


def loop_contract_binding(native_properties, expected):
    """The loop contract properties of the run, grouped by CBMC loop, against the row's expectation.

    `absent`: no property of a loop contract class. Otherwise exactly one loop, located in the frozen function and
    source range, with one base, at least one step, one decreases, one assigns inclusion (CBMC emits it for every
    instrumented loop) and at least one exit unwinding property, and nothing else of a `loop_` class. `positive` needs every one of them
    `SUCCESS`, the inclusion check, skipped under a null parent write set, also `UNREACHABLE`; `step_control`
    needs exactly one `FAILURE`, on a step property, and its base `SUCCESS`."""
    if expected is None:
        return {"state": "NOT_REQUIRED"}
    loops, problems = {}, []
    for item in native_properties:
        cls = item.get("class")
        if not isinstance(cls, str) or not cls.startswith("loop_"):
            continue
        description = item.get("description") if isinstance(item.get("description"), str) else ""
        prefix = LOOP_DESCRIPTIONS.get(cls)
        key = description[len(prefix):] if prefix and description.startswith(prefix) else None
        if key is None:
            problems.append(f"unexpected loop property class or description: {cls}")
            key = "UNKNOWN"
        location = _location(item.get("location"), "smallsort.rs") if expected.get("file") else None
        loops.setdefault(key, []).append(_retain_property(item) | {"parsed_location": location})
    summary = {key: {cls: sorted(item.get("status") for item in items if item.get("class") == cls)
                     for cls in sorted({item.get("class") for item in items})} for key, items in loops.items()}
    result = {"expected": expected["mode"], "loops": len(loops), "classes": summary,
              "sample": [item for items in loops.values() for item in items][:_MAX_LOOP_SAMPLE]}
    if expected["mode"] == "absent":
        if loops:
            problems.append("a run without loop contract reports loop contract properties")
        return result | {"state": "ABSENT" if not problems else "UNKNOWN", "problems": problems[:8]}
    result["head"] = loop_head(loops, expected)
    if result["head"]["state"] != "BOUND":
        problems.extend(result["head"]["problems"])
    if len(loops) != expected["heads"]:
        problems.append(f"{len(loops)} loop contract heads instead of {expected['heads']}")
    lo, hi = expected["lines"]
    for items in loops.values():
        for item in items:
            location = item["parsed_location"]
            identifier = item.get("id") if isinstance(item.get("id"), str) else ""
            owner = identifier.rsplit(".", 2)[0] if identifier.count(".") >= 2 else ""
            if (location is None or not lo <= location["line"] <= hi
                    or not any(_loop_function(name, expected["function"]) for name in (location["function"], owner))):
                problems.append(f"loop property {item.get('id')} is not at the frozen loop of {expected['function']}")
                break
        statuses = {cls: [item.get("status") for item in items if item.get("class") == cls]
                    for cls in LOOP_DESCRIPTIONS}
        counts = {cls: len(values) for cls, values in statuses.items()}
        if (counts["loop_invariant_base"], counts["loop_decreases"]) != (1, 1) or counts["loop_invariant_step"] < 1 \
                or counts["loop_step_unwinding"] < 1 or counts["loop_assigns"] != 1:
            problems.append(f"loop contract property counts {counts} differ from one instrumented head")
        if statuses["loop_invariant_base"] != ["SUCCESS"]:
            problems.append("the loop invariant base did not report SUCCESS")
        if expected["mode"] == "positive":
            # The parent inclusion check sits behind a null-parent skip, so it alone may be unreachable.
            if any(status != "SUCCESS" for cls, values in statuses.items() for status in values
                   if not (cls == "loop_assigns" and status == "UNREACHABLE")):
                problems.append("a loop contract property of the positive run did not report SUCCESS")
        elif expected["mode"] == "step_control":
            failures = [cls for cls, values in statuses.items() for status in values if status == "FAILURE"]
            if failures != ["loop_invariant_step"]:
                problems.append(f"the step control failed {failures} instead of exactly one step property")
        else:
            problems.append(f"unknown loop expectation {expected['mode']}")
    state = "OBSERVED" if not problems else "UNKNOWN"
    return result | {"state": state, "problems": list(dict.fromkeys(problems))[:8]}


def property_anchors(native_properties, row):
    """Bind every frozen anchor of the row, the DFCC write-set properties of a Check, the N9/N10 model reach and
    the loop contract properties."""
    anchors = {item["name"]: _anchor(native_properties, item) for item in row["anchors"]}
    n10_model = n10_model_binding(native_properties, row.get("n10_model"))
    loop_contract = loop_contract_binding(native_properties, row.get("loop_contract"))
    assigns = [item for item in native_properties if item.get("class") == "assigns"]
    write_set = {"required": bool(row.get("require_assigns")), "count": len(assigns),
                 "statuses": sorted({item.get("status") for item in assigns}),
                 "sample": [_retain_property(item) for item in assigns[:4]]}
    write_set["state"] = ("OBSERVED" if assigns and all(item.get("status") == "SUCCESS" for item in assigns)
                          else "NOT_REQUIRED" if not write_set["required"] else "UNKNOWN")
    complete = (all(item["state"] == "OBSERVED" for item in anchors.values())
                and write_set["state"] in ("OBSERVED", "NOT_REQUIRED")
                and n10_model["state"] in ("OBSERVED", "NOT_REQUIRED")
                and loop_contract["state"] in ("OBSERVED", "ABSENT", "NOT_REQUIRED"))
    return {"state": "COMPLETE" if complete else "UNKNOWN", "anchors": anchors, "write_set": write_set,
            "n10_model": n10_model, "loop_contract": loop_contract,
            "claim_scope": "located regular property records joined with the stock export inventory"}


def call_site_binding(row, observed):
    """The loop call edge has no own native property; keep the manual-review sources."""
    if not row.get("call_site"):
        return None
    cbmc = observed["cbmc_inputs"][0] if len(observed["cbmc_inputs"]) == 1 else {}
    return {"state": "UNKNOWN", "static": row["call_site"],
            "reason": "the bounded projection has no native record of the call instruction; the checked "
                      "ensures or the replaced requires properties are bound separately",
            "manual_sources": {"prepared_goto": observed.get("prepared_input"),
                               "goto_cc_function": observed.get("root_symbol"),
                               "cbmc_command": cbmc.get("command_source"),
                               "function": row["call_site"]["function"],
                               "inspection": "goto-instrument --show-goto-functions on the prepared GOTO"}}


def project(stdout: bytes, stderr: bytes, stock: dict, row: dict,
            root_temp: Path, cwd: Path, *, capture_complete: bool = True,
            native_properties=()) -> dict:
    """Return bounded same-run binding evidence for one fallback singleton.

    ``row`` is the frozen roster row: ``Check`` rows name their contract target, every row names its
    exact Replace list and located anchors. Missing, ambiguous, or incomplete evidence remains UNKNOWN.
    """
    role, selector = row["role"], row["selector"]
    if role not in ("Check", "Original"):
        raise ValueError("role must be Check or Original")
    stock_item, gaps = _stock_observation(stock, selector)
    observed = _commands(stdout, stderr, Path(root_temp), Path(cwd))
    gaps.extend(observed["gaps"])
    if not capture_complete:
        gaps.append("verbose command capture is incomplete or truncated")
    anchors = {"target_fn": None, "contracted_function_name": None,
               "goto_cc_function": observed.get("root_symbol"),
               "goto_cc_argv": None, "goto_instrument_dfcc": None,
               "cbmc_prepared_input": observed.get("prepared_input"), "cbmc_argv": None}
    root_command = next((item for item in observed["root_candidates"]
                         if item.get("symbol") == observed.get("root_symbol")), None)
    if root_command:
        anchors["goto_cc_argv"] = root_command.get("argv")
    if len(observed["cbmc_inputs"]) == 1:
        anchors["cbmc_argv"] = observed["cbmc_inputs"][0].get("argv")
    stock_state = "UNKNOWN"
    actual_stubs = actual_verified = None
    enforce = [record for record in observed["records"] if record["argv"]
               and Path(record["argv"][0]).name == "goto-instrument" and "--enforce-contract" in record["argv"]]
    if stock_item:
        anchors["target_fn"] = stock_item.get("target_fn")
        anchors["contracted_function_name"] = stock_item.get("contracted_function_name")
        actual_stubs = stock_item.get("stubs")
        actual_verified = stock_item.get("verified_stubs")
        if role == "Check":
            if not isinstance(stock_item.get("kind"), dict) or "ProofForContract" not in stock_item["kind"]:
                gaps.append("Check roster row is not a stock ProofForContract Check")
            if not isinstance(anchors["target_fn"], str) or not anchors["target_fn"]:
                gaps.append("stock Check target_fn is missing")
            elif not check_target_matches(anchors["target_fn"], row["check"]):
                gaps.append(f"stock Check target_fn does not identify the frozen {row['check']}")
            if not isinstance(anchors["contracted_function_name"], str) or not anchors["contracted_function_name"]:
                gaps.append("stock contracted_function_name is missing")
        else:
            if stock_item.get("kind") != "Proof":
                gaps.append("Original roster row is not an ordinary stock Proof")
            if enforce:
                gaps.append("ordinary Original row unexpectedly has an enforce-contract command")
        direct_stock = (stock.get("name") == selector and isinstance(stock.get("fields"), dict)
                        and stock.get("state") in (None, "COMPLETE"))
        stock_state = "COMPLETE" if stock.get("state") == "COMPLETE" or direct_stock else "UNKNOWN"

    expected_verified = list(row["replace"])
    verified_match = replace_paths_match(actual_verified, expected_verified)
    stub_match = stub_paths_match(actual_stubs, list(row["stubs"])) and verified_match
    if not stub_match:
        gaps.append("stock ordinary stubs or exact Replace list do not match the frozen selector profile")
    stubs = {"state": "MATCH" if stub_match else "GAP", "expected": list(row["stubs"]),
             "actual": actual_stubs, "expected_verified": expected_verified, "actual_verified": actual_verified}

    kind = stock_item.get("kind") if stock_item else None
    stock_kind = ("ProofForContract" if isinstance(kind, dict) and "ProofForContract" in kind
                  else kind if isinstance(kind, str) else "UNKNOWN")
    stock_projection = None
    if stock_item:
        raw_stubs = stock_item.get("stubs")
        raw_verified = stock_item.get("verified_stubs")
        stock_projection = {
            "json_pointer": (stock_item.get("json_pointer")[:512]
                              if isinstance(stock_item.get("json_pointer"), str) else None),
            "kind": stock_kind,
            "stubs_count": len(raw_stubs) if isinstance(raw_stubs, list) else None,
            "verified_stubs_count": len(raw_verified) if isinstance(raw_verified, list) else None,
            "no_stubs": raw_stubs == [],
            "verified_stubs": raw_verified[:4] if isinstance(raw_verified, list) else None,
        }

    prepared_dfcc = observed["prepared_dfcc_commands"]
    matching_dfcc = [item for item in prepared_dfcc
                     if item.get("harness_symbol") == observed.get("root_symbol")
                     and role == "Check"
                     and item.get("contract_symbol") == anchors.get("contracted_function_name")]
    if role == "Check":
        if len(matching_dfcc) != 1:
            gaps.append("no unique goto-instrument --dfcc/--enforce-contract command joins stock contract, root, and CBMC prepared input")
        else:
            anchors["goto_instrument_dfcc"] = {
                "harness_symbol": matching_dfcc[0].get("harness_symbol"),
                "contract_symbol": matching_dfcc[0].get("contract_symbol"),
                "command_source": matching_dfcc[0].get("command_source"),
                "prepared_input_paths": matching_dfcc[0].get("goto_paths"),
                "argv": matching_dfcc[0].get("argv"),
            }
    # The goto-instrument contract pass of an Original root: absent without loop contract (the driver returns before
    # it), one `--dfcc` loop contract pass on the root's prepared GOTO with one.
    loop = row.get("loop_contract")
    contract_pass = None
    if role == "Original" and loop is not None:
        if loop["mode"] == "absent":
            contract_pass = "SKIPPED" if not observed["dfcc_commands"] else "UNEXPECTED"
            if observed["dfcc_commands"]:
                gaps.append("a root without loop contract ran a goto-instrument contract pass")
        else:
            loop_pass = [item for item in prepared_dfcc
                         if item.get("harness_symbol") == observed.get("root_symbol")
                         and item.get("contract_symbol") is None and loop["dfcc"] in item.get("argv", [])
                         and "--loop-contracts-no-unwind" in item.get("argv", [])]
            if len(loop_pass) != 1 or len(observed["dfcc_commands"]) != 1:
                contract_pass = "UNKNOWN"
                gaps.append("no unique goto-instrument --dfcc loop contract pass joins the root and the CBMC "
                            "prepared input")
            else:
                contract_pass = "LOOP_CONTRACTS"
                anchors["goto_instrument_dfcc"] = {
                    "harness_symbol": loop_pass[0].get("harness_symbol"), "contract_symbol": None,
                    "command_source": loop_pass[0].get("command_source"),
                    "prepared_input_paths": loop_pass[0].get("goto_paths"), "argv": loop_pass[0].get("argv")}
    command_binding_complete = (capture_complete and stock_state == "COMPLETE"
                                and observed.get("prepared_input_state") == "exact"
                                and observed.get("root_symbol") is not None
                                and (role == "Original" or len(matching_dfcc) == 1)
                                and not gaps)
    located = property_anchors(native_properties, row)
    if located["state"] != "COMPLETE":
        gaps.append("one or more frozen located property anchors are missing, ambiguous or have another status")
    call_site = call_site_binding(row, observed)
    projection_state = "COMPLETE" if command_binding_complete and located["state"] == "COMPLETE" else "UNKNOWN"
    unbound = [{"role": "call_edge", "source": call_site["static"]}] if call_site else []
    result = {"schema": "fallback-n10-loop-native-binding-v1",
              "state": "COMPLETE" if projection_state == "COMPLETE" and not unbound else "UNKNOWN",
              "projection_state": projection_state, "unbound_roles": unbound,
              "role": role, "selector": selector, "capture_complete": bool(capture_complete),
              "stock_state": stock_state,
              "stock": stock_projection, "stubs": stubs,
              "anchors": anchors, "contract_pass": contract_pass,
              "command_binding_state": "COMPLETE" if command_binding_complete else "UNKNOWN",
              "command_coordinates": {
                  "root": root_command["command_source"] if root_command else None,
                  "dfcc": (anchors.get("goto_instrument_dfcc") or {}).get("command_source"),
                  "cbmc": (observed["cbmc_inputs"][0].get("command_source")
                           if len(observed["cbmc_inputs"]) == 1 else None),
              },
              "native_property_anchors": located,
              "call_site": call_site,
              "gaps": list(dict.fromkeys(gaps))[:16]}
    # Guard the receipt footprint even if callers pass unexpectedly long metadata.
    encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _MAX_RESULT_BYTES:
        result["anchors"] = {key: (value if value is None else str(value)[:_MAX_TEXT])
                             for key, value in anchors.items()}
        result["native_property_anchors"] = {
            "state": located["state"], "reason": "bounded receipt size",
            "anchors": {name: {key: item.get(key) for key in ("state", "count", "expected_status")}
                        for name, item in located["anchors"].items()},
            "write_set": {key: located["write_set"][key] for key in ("state", "count", "required")},
            "n10_model": {key: located["n10_model"].get(key) for key in ("state", "expected")},
            "loop_contract": {key: located["loop_contract"].get(key) for key in ("state", "expected", "loops",
                                                                                 "problems", "head")}}
        if len(json.dumps(result["stubs"], ensure_ascii=False).encode()) > 4096:
            result["stubs"].update(actual=None, actual_verified=None, actual_truncated=True)
        result["gaps"] = result["gaps"][:4] + ["binding projection exceeded its bounded receipt size"]
    return result
