# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bounded observations of the N10 loop contract in one GOTO program, before or after DFCC.

From the binary (`goto_binary`): every instruction anywhere that carries a `#spec_*` comment, the call path from the
harness to `small_sort_fallback` and the `insertion_sort_shift_left` instances it calls, the back edges of those
instances with their source lines and comments, the loop properties that DFCC added, and its loop write set symbols,
which DFCC creates for every loop of a function it processes under `--apply-loop-contracts`, with or without a
contract (`gen_dfcc_loop_info`). From the text of `goto-instrument --show-goto-functions`: the blocks of the same
functions with exact line and byte coordinates. The text parser accepts the blank line that CBMC 6.11.0 prints
between the caret line and the function header (`show_goto_functions.cpp:63`), the defect of the N14
`collect_excerpt()`. Nothing here judges correctness.
"""

from collections import deque
import hashlib
import json
import re
import time

import fallback_request as spec
import goto_binary

SPEC_KEYS = ("#spec_loop_invariant", "#spec_assigns", "#spec_decreases")
LOOP_FILE = spec.ROOT + ".rs"
# From the first cfg-gated statement before `while tail != v_end {` (:812) to its closing brace in the package
# `4188c1dbf7`, the span that the N10 binder accepts for loop properties (`LOOP_PROPERTY_LINES`); the latch of a
# Kani loop contract may carry the span of the generated register call.
LOOP_LINES = tuple(spec.LOOP_PROPERTY_LINES)
CALL_LINE = spec.CALL_LINE
LOOP_NAME = "insertion_sort_shift_left"
FALLBACK_NAME = "small_sort_fallback"
LOOP_PROPERTY_CLASSES = ("loop_invariant_base", "loop_invariant_step", "loop_assigns", "loop_decreases",
                         "loop_step_unwinding")
CAPS = {"spec_sites": 64, "functions": 24, "calls": 48, "callers": 64, "properties": 48, "symbols": 32,
        "identifiers": 16, "path": 24, "graph_nodes": 200000, "text_symbols": 16, "text_block_bytes": 192 * 1024,
        "text_total_bytes": 1536 * 1024, "text_source_lines": 4096, "log_lines": 400, "log_bytes": 64 * 1024}


def _bounded(items, cap):
    items = list(items)
    return items[:cap], len(items) > cap


def _in_loop_lines(location):
    try:
        line = int(location.get("line", ""))
    except ValueError:
        return False
    return (location.get("file", "").replace("\\", "/").endswith(LOOP_FILE)
            and LOOP_LINES[0] <= line <= LOOP_LINES[1])


def callee(model, instruction):
    """The called symbol of a FUNCTION_CALL, or None for an indirect call."""
    subs = model.subs(instruction.code)
    if len(subs) < 2:
        return None
    function = subs[1]
    return model.named_value(function, "identifier") if model.ident(function) == "symbol" else None


def clause_summary(model, ref):
    """The irep id, operand ids and the first referenced symbols of one `#spec_*` value."""
    identifiers = []
    for node in model.walk(ref, limit=20000):
        if model.ident(node) == "symbol":
            name = model.named_value(node, "identifier")
            if name and name not in identifiers:
                identifiers.append(name)
                if len(identifiers) == CAPS["identifiers"]:
                    break
    return {"id": model.ident(ref), "operands": [model.ident(sub) for sub in model.subs(ref)][:16],
            "operand_count": len(model.subs(ref)),
            "symbols": [{"name": name, "pretty": model.pretty_name(name), "function": is_function(model, name)}
                        for name in identifiers]}


def is_function(model, name):
    symbol = model.symbol_index.get(name)
    return symbol is not None and model.ident(symbol["type"]) == "code"


def spec_keys(model, ref):
    named = model.named(ref)
    return {key: named[key] for key in SPEC_KEYS if key in named}


def function_backedges(model, name, instructions):
    rows = []
    for index, number, head in goto_binary.backward_gotos(instructions):
        latch = instructions[index]
        keys = spec_keys(model, latch.condition)
        rows.append({"index": index, "loop_number": number, "loop_id": f"{name}.{number}",
                     "latch_location": model.location(latch.location), "head_index": head,
                     "head_location": model.location(instructions[head].location),
                     "spec": sorted(keys), "on_actual_loop_lines": _in_loop_lines(model.location(latch.location))
                     or _in_loop_lines(model.location(instructions[head].location))})
    return rows


def spec_sites(model, deadline):
    """Every instruction whose guard or code carries a loop contract comment, wherever it is."""
    sites = []
    for name, instructions in model.functions:
        if time.monotonic() >= deadline:
            raise TimeoutError("spec site scan deadline")
        back = {index: (number, head) for index, number, head in goto_binary.backward_gotos(instructions)}
        targets = goto_binary.target_indices(instructions)
        for index, instruction in enumerate(instructions):
            for where, ref in (("condition", instruction.condition), ("code", instruction.code)):
                keys = spec_keys(model, ref)
                if not keys:
                    continue
                number, head = back.get(index, (None, None))
                target = [targets[t] for t in instruction.targets if t in targets]
                sites.append({
                    "function": name, "pretty": model.pretty_name(name), "index": index,
                    "instruction": instruction.type_name, "on": where, "location": model.location(instruction.location),
                    "backward": number is not None, "loop_number": number,
                    "loop_id": None if number is None else f"{name}.{number}",
                    "target_index": target[0] if target else None,
                    "target_location": model.location(instructions[target[0]].location) if target else None,
                    "keys": sorted(keys), "clauses": {key: clause_summary(model, value) for key, value in keys.items()},
                })
    return sites


def call_graph(model, root, deadline):
    """Direct calls by symbol from `root`, breadth first: parent of every reached function and the call edges."""
    bodies = {name: instructions for name, instructions in model.functions}
    parent, queue, edges = {root: None}, deque([root]), []
    while queue:
        if time.monotonic() >= deadline:
            raise TimeoutError("call graph deadline")
        caller = queue.popleft()
        for index, instruction in enumerate(bodies.get(caller, ())):
            if instruction.kind != goto_binary.FUNCTION_CALL:
                continue
            target = callee(model, instruction)
            edges.append((caller, index, target))
            if target is not None and target not in parent and len(parent) < CAPS["graph_nodes"]:
                parent[target] = (caller, index)
                queue.append(target)
    return parent, edges


def path_to(model, parent, name):
    steps = []
    while name is not None and len(steps) < CAPS["path"]:
        link = parent.get(name)
        steps.append({"function": name, "pretty": model.pretty_name(name),
                      "via_call_index": None if link is None else link[1]})
        name = None if link is None else link[0]
    return list(reversed(steps))


def function_record(model, name, instructions, role):
    calls = []
    for index, item in enumerate(instructions):
        if item.kind == goto_binary.FUNCTION_CALL:
            target = callee(model, item)
            calls.append({"index": index, "location": model.location(item.location), "callee": target,
                          "callee_pretty": model.pretty_name(target) if target else None})
    classes, properties = {}, []
    for index, item in enumerate(instructions):
        if item.kind != goto_binary.ASSERT:
            continue
        location = model.location(item.location)
        cls = location.get("property_class", "")
        classes[cls] = classes.get(cls, 0) + 1
        if cls.startswith("loop_") or "loop" in location.get("comment", ""):
            properties.append({"index": index, "class": cls, "comment": location.get("comment"),
                               "line": location.get("line")})
    prefix = name + "::"
    write_sets = sorted(symbol["name"] for symbol in model.symbols
                        if symbol["name"].startswith(prefix) and "__write_set_loop_" in symbol["name"])
    calls, calls_cut = _bounded(calls, CAPS["calls"])
    properties, properties_cut = _bounded(properties, CAPS["properties"])
    write_sets, write_sets_cut = _bounded(write_sets, CAPS["symbols"])
    return {"role": role, "function": name, "pretty": model.pretty_name(name), "instructions": len(instructions),
            "back_edges": function_backedges(model, name, instructions), "calls": calls, "calls_truncated": calls_cut,
            "assert_classes": dict(sorted(classes.items())), "loop_properties": properties,
            "loop_properties_truncated": properties_cut, "loop_write_set_symbols": write_sets,
            "loop_write_set_symbols_truncated": write_sets_cut,
            "source_lines": [model.location(item.location).get("line")
                             for item in instructions[:CAPS["text_source_lines"]]]}


def analyze(model, harness, deadline):
    """All binary observations of one program. `harness` is the mangled harness symbol from the Kani metadata."""
    bodies = {name: instructions for name, instructions in model.functions}
    sites = spec_sites(model, deadline)
    parent, edges = call_graph(model, harness, deadline)
    pretty = {name: model.pretty_name(name) for name in bodies}
    for site in sites:
        site["reachable_from_harness"] = site["function"] in parent
    fallbacks = sorted(name for name in parent if name in bodies and FALLBACK_NAME in pretty[name])
    callers = [{"caller": caller, "caller_pretty": model.pretty_name(caller), "index": index,
                "location": model.location(bodies[caller][index].location),
                "callee": target, "callee_pretty": model.pretty_name(target),
                "from_small_sort_fallback": caller in fallbacks}
               for caller, index, target in edges if target and LOOP_NAME in model.pretty_name(target)]
    called = sorted({row["callee"] for row in callers if row["from_small_sort_fallback"]})
    callees = {target for caller, _, target in edges if caller in called}
    for site in sites:
        site["called_by_called_instance"] = site["function"] in callees
    selected = []
    for name in fallbacks:
        selected.append((name, "small_sort_fallback"))
    for name in called:
        selected.append((name, "called_insertion_sort_shift_left"))
    for name in sorted(bodies):
        if LOOP_NAME in pretty[name] and name not in called:
            selected.append((name, "other_insertion_sort_shift_left"))
    for site in sites:
        if all(site["function"] != name for name, _ in selected):
            selected.append((site["function"], "spec_site"))
    functions, functions_cut = _bounded(
        (function_record(model, name, bodies[name], role) for name, role in selected), CAPS["functions"])
    sites_kept, sites_cut = _bounded(sites, CAPS["spec_sites"])
    callers_kept, callers_cut = _bounded(callers, CAPS["callers"])
    return {
        "schema": "smallsort-n10-goto-binding-binary-v1",
        "binary": {"sha256": model.sha256, "bytes": model.bytes, "symbols": len(model.symbols),
                   "functions": len(model.functions), "ireps": len(model.ireps), "read_to_end": True},
        "harness": {"function": harness, "pretty": model.pretty_name(harness), "has_body": harness in bodies},
        "reachable_functions": len(parent),
        "spec_site_count": len(sites), "spec_sites": sites_kept, "spec_sites_truncated": sites_cut,
        "small_sort_fallback": [{"function": name, "pretty": pretty[name], "path": path_to(model, parent, name)}
                                for name in fallbacks],
        "insertion_sort_callers": callers_kept, "insertion_sort_callers_truncated": callers_cut,
        "called_from_small_sort_fallback": called,
        "functions": functions, "functions_truncated": functions_cut,
        "classification": classify(functions, sites, called),
    }


def classify(functions, sites, called):
    """Mechanical place of the three comments relative to the latch of the actual loop in the called instance."""
    actual = [edge | {"function": record["function"]} for record in functions
              if record["function"] in called for edge in record["back_edges"] if edge["on_actual_loop_lines"]]
    complete = [edge for edge in actual if edge["spec"] == sorted(SPEC_KEYS)]
    partial = [edge for edge in actual if edge["spec"] and edge not in complete]
    if len(called) != 1:
        state = "CALLED_INSTANCE_NOT_UNIQUE"
    elif len(complete) == 1 and not partial:
        # Further back edges without any comment on the same lines are counted in the detail.
        state = "ALL_THREE_ON_ACTUAL_LATCH"
    elif complete or partial:
        state = "PARTIAL_OR_SEVERAL_ON_ACTUAL_LATCHES"
    elif any(site["function"] in called for site in sites):
        state = "ONLY_ELSEWHERE_IN_CALLED_INSTANCE"
    elif sites:
        state = "ONLY_OUTSIDE_CALLED_INSTANCE"
    else:
        state = "NOT_FOUND"
    return {"state": state, "called_instances": len(called), "actual_back_edges": len(actual),
            "actual_latches_with_all_three": len(complete), "actual_latches_partial": len(partial),
            "sites_reachable_from_harness": sum(site["reachable_from_harness"] for site in sites),
            "sites_outside_called_instance": sum(site["function"] not in called for site in sites),
            "backward_sites": sum(site["backward"] for site in sites), "sites": len(sites)}


def raw_key_counts(path, deadline, *, chunk=8 * 1024 * 1024):
    """Occurrences of each key with its string terminator in the raw bytes, read independently of the parser."""
    needles = {key: key.encode() + b"\x00" for key in SPEC_KEYS}
    counts = dict.fromkeys(SPEC_KEYS, 0)
    keep = max(len(needle) for needle in needles.values()) - 1
    tail = b""
    with open(path, "rb") as stream:
        while block := stream.read(chunk):
            if time.monotonic() >= deadline:
                raise TimeoutError("raw key count deadline")
            data = tail + block
            for key, needle in needles.items():
                # A match must end in the new block; one wholly inside the carried tail was counted before.
                start = 0
                while (found := data.find(needle, start)) >= 0:
                    if found + len(needle) > len(tail):
                        counts[key] += 1
                    start = found + 1
            tail = data[-keep:]
    return counts


def reader_check(model, path, record, deadline):
    """Whether the reader saw the comments that the bytes contain: the raw key strings, the string table, the named
    subs of all ireps (symbol table included) and the instruction sites. Bytes without named subs mean a reader
    defect; named subs without instruction sites mean the comments sit outside the goto functions."""
    raw = raw_key_counts(path, deadline)
    numbers = {key: [index for index, text in enumerate(model.strings) if text == key] for key in SPEC_KEYS}
    wanted = {number: key for key, found in numbers.items() for number in found}
    named = dict.fromkeys(SPEC_KEYS, 0)
    for _, _, flat in model.ireps:
        for index in range(0, len(flat), 2):
            key = wanted.get(flat[index])
            if key is not None:
                named[key] += 1
    sites = {key: sum(key in site["keys"] for site in record["spec_sites"]) for key in SPEC_KEYS}
    if any(raw[key] and not numbers[key] for key in SPEC_KEYS):
        state = "BYTES_WITHOUT_STRINGS"
    elif any(numbers[key] and not named[key] for key in SPEC_KEYS):
        state = "STRINGS_WITHOUT_NAMED_SUBS"
    elif any(named[key] and not record["spec_site_count"] for key in SPEC_KEYS):
        state = "NAMED_SUBS_WITHOUT_INSTRUCTION_SITES"
    else:
        state = "CONSISTENT"
    # Only the first two states contradict the parser; the third places the comments outside the functions.
    return {"state": state, "reader_defect": state in ("BYTES_WITHOUT_STRINGS", "STRINGS_WITHOUT_NAMED_SUBS"),
            "raw_bytes": raw, "string_table": {key: bool(found) for key, found in numbers.items()},
            "named_subs": named, "instruction_sites": sites}


def text_symbols(binary):
    """The functions whose text blocks are kept: the fallback instances, every instance of the loop function, the
    functions with a spec site and the symbols referenced by an invariant clause."""
    names = [record["function"] for record in binary["functions"]]
    for site in binary["spec_sites"]:
        for clause in site["clauses"].values():
            names.extend(symbol["name"] for symbol in clause["symbols"] if symbol["function"])
    kept = []
    for name in names:
        if name not in kept:
            kept.append(name)
    return kept[:CAPS["text_symbols"]]


ANSI = re.compile(rb"\x1b\[[0-9;]*m")
CARET = re.compile(rb"\^{20,}\r?\n")
HEADER = re.compile(rb"(.*?) /\* (.+?)(?:, body not available)? \*/\r?\n")
INSTRUCTION_HEAD = re.compile(rb"        // (\d+) (.*)\r?\n")
LINE_FIELD = re.compile(rb"\bline (\d{1,7})\b")


def collect_blocks(path, symbols, deadline, *, block_bytes=None, total_bytes=None, max_source=64 * 1024 * 1024):
    """Text blocks of exactly the named symbols. After a caret line only blank lines may precede the header."""
    block_bytes = block_bytes or CAPS["text_block_bytes"]
    total_bytes = total_bytes or CAPS["text_total_bytes"]
    wanted = set(symbols)
    digest = hashlib.sha256()
    blocks, counts = {}, {}
    total = number = kept = long_lines = 0
    after_caret = False
    active = None
    reason = None

    def close(end_line, end_byte):
        nonlocal active
        if active is not None:
            active.update(end_line=end_line, end_byte=end_byte)
            counts[active["symbol"]] = counts.get(active["symbol"], 0) + 1
            if counts[active["symbol"]] == 1:
                blocks[active["symbol"]] = active
            else:
                blocks.pop(active["symbol"], None)
        active = None

    with open(path, "rb") as stream:
        while True:
            if time.monotonic() >= deadline:
                reason = "TEXT_DEADLINE"
                break
            raw = stream.readline(65536)
            if not raw:
                break
            start = total
            total += len(raw)
            number += 1
            digest.update(raw)
            if not raw.endswith(b"\n"):
                # A line over 64 KiB: consume it to its end so line numbers stay exact; only the head is matched.
                extended = False
                while (piece := stream.readline(65536)):
                    extended = True
                    total += len(piece)
                    digest.update(piece)
                    if piece.endswith(b"\n") or total > max_source:
                        break
                long_lines += extended
                raw = raw + b"\n"
            if total > max_source:
                reason = "TEXT_SOURCE_CAP"
                break
            if CARET.fullmatch(raw):
                close(number - 1, start)
                after_caret = True
                continue
            if after_caret and not raw.strip():
                continue
            if after_caret and (header := HEADER.fullmatch(ANSI.sub(b"", raw))):
                after_caret = False
                display, symbol = (part.decode("utf-8", errors="replace") for part in header.groups())
                if symbol in wanted:
                    active = {"symbol": symbol, "display": display, "start_line": number, "start_byte": start,
                              "instructions": 0, "source_lines": [], "lines": [], "excerpt_bytes": 0,
                              "truncated": False}
                continue
            after_caret = False
            if active is None:
                continue
            if head := INSTRUCTION_HEAD.fullmatch(raw):
                active["instructions"] += 1
                field = LINE_FIELD.search(head[2])
                if len(active["source_lines"]) < CAPS["text_source_lines"]:
                    active["source_lines"].append(field[1].decode() if field else None)
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            size = len(text) + 16
            if active["excerpt_bytes"] + size > block_bytes or kept + size > total_bytes:
                active["truncated"] = True
            else:
                active["lines"].append([number, start, text])
                active["excerpt_bytes"] += size
                kept += size
    if reason is None:
        close(number, total)
    else:
        active = None
    found = [blocks[name] for name in symbols if name in blocks]
    return {"schema": "smallsort-n10-goto-binding-text-v1",
            "source": {"sha256": digest.hexdigest(), "bytes": total, "lines": number, "long_lines": long_lines,
                       "complete": reason is None},
            "reason": reason, "requested": list(symbols), "blocks": found,
            "missing": [name for name in symbols if name not in blocks and counts.get(name, 0) == 0],
            "ambiguous": [name for name in symbols if counts.get(name, 0) > 1]}


def cross_check(binary_record, text):
    """Instruction count and source line sequence of every kept function, binary against text."""
    rows = []
    blocks = {block["symbol"]: block for block in text["blocks"]}
    for record in binary_record["functions"]:
        block = blocks.get(record["function"])
        if block is None:
            rows.append({"function": record["function"], "state": "NO_TEXT_BLOCK"})
            continue
        binary_lines = record["source_lines"]
        same = (block["instructions"] == record["instructions"] and block["source_lines"] == binary_lines)
        rows.append({"function": record["function"], "state": "MATCH" if same else "MISMATCH",
                     "binary_instructions": record["instructions"], "text_instructions": block["instructions"]})
    return rows


DFCC_LINE = re.compile(r"loop|insertion_sort_shift_left|small_sort_fallback|warning|error|"
                       r"Instrumenting harness|Wrapping|Specializing|does not have a contract", re.IGNORECASE)
INSTRUMENTING = re.compile(r"^Instrumenting '(.+)'$")


def dfcc_log(paths, focus):
    """Bounded DFCC messages: the loop related lines, and whether each focus symbol was instrumented."""
    lines, size, cut = [], 0, False
    instrumented, total = set(), 0
    skipped = {}
    for stream, path in paths.items():
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for number, raw in enumerate(data.splitlines(), 1):
            text = raw.decode("utf-8", errors="replace")
            plain = re.sub(r"\x1b\[[0-9;]*m", "", text).strip()
            if match := INSTRUMENTING.match(plain):
                total += 1
                instrumented.add(match[1])
            for name in focus:
                if f"loop {name}." in plain and "does not have a contract" in plain:
                    skipped.setdefault(name, []).append(plain[:512])
            if DFCC_LINE.search(plain) and not INSTRUMENTING.match(plain):
                if len(lines) < CAPS["log_lines"] and size + len(plain) <= CAPS["log_bytes"]:
                    lines.append({"stream": stream, "line": number, "text": plain[:1024]})
                    size += len(plain)
                else:
                    cut = True
    return {"instrumented_functions": total, "lines": lines, "lines_truncated": cut,
            "focus": {name: {"instrumented": name in instrumented, "skipped_loop_warnings": skipped.get(name, [])[:8]}
                      for name in focus}}


def dump(data):
    return (json.dumps(data, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode()
