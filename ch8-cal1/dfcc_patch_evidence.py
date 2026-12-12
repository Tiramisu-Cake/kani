# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bounded evidence workers for the DFCC patch experiment."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import time

import cost_split_evidence as base
import dfcc_patch_request as spec
import fallback_request as prior
import goto_binary
import goto_binding
import run


def identity(model):
    return {"sha256": model.sha256, "bytes": model.bytes}


def inspect(path, scope, deadline):
    model = goto_binary.read(path, deadline=deadline, max_bytes=spec.LIMITS["goto_bytes"])
    bodies = [body for name, body in model.functions if name == scope]
    data = {"input": identity(model), "scope": scope, "read_to_end": True, "matching_bodies": len(bodies)}
    if len(bodies) != 1:
        return data | {"coverage": "SCOPE_UNAVAILABLE", "missing_loop_classes": None}
    body = goto_binding.function_record(model, scope, bodies[0], "bound_insertion_instance")
    return data | {"coverage": "COMPLETE_EXACT_BODY",
                   "missing_loop_classes": sorted(set(prior.LOOP_HEAD_CLASSES) - body["assert_classes"].keys()),
                   "body": body}


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def irep_digests(model, deadline):
    """Hash the decoded DAG by content, independent of serialization IDs or sharing."""
    hashes = {}
    for root in range(len(model.ireps)):
        if root % 4096 == 0 and time.monotonic() >= deadline:
            raise TimeoutError("GOTO irep comparison deadline")
        if root in hashes:
            continue
        stack, active = [(root, False)], set()
        while stack:
            index, expanded = stack.pop()
            if index in hashes:
                continue
            name, children, named = model.ireps[index]
            pairs = list(zip(named[::2], named[1::2]))
            if expanded:
                fields = sorted((model.strings[key], hashes[child]) for key, child in pairs)
                if len({key for key, _ in fields}) != len(fields):
                    raise ValueError("duplicate named GOTO irep child")
                hashes[index] = digest((model.strings[name], [hashes[child] for child in children], fields))
                active.remove(index)
            else:
                if index in active:
                    raise ValueError("cyclic GOTO irep")
                active.add(index)
                stack.append((index, True))
                stack.extend((child, False) for child in (*children, *named[1::2]) if child not in hashes)
    return hashes


def symbol_content(symbol, refs):
    return {key: refs[value] if key in ("type", "value", "location") else value
            for key, value in symbol.items()}


def instruction_content(ins, refs, targets):
    return (ins.kind, refs[ins.code], refs[ins.condition], refs[ins.location],
            tuple(targets[target] for target in ins.targets), ins.labels)


def compare(left, right, deadline):
    """Compare every decoded symbol and instruction, including target edges and full expression ireps."""
    left, right = (goto_binary.read(path, deadline=deadline, max_bytes=spec.LIMITS["goto_bytes"])
                   for path in (left, right))
    left_refs, right_refs = (irep_digests(model, deadline) for model in (left, right))
    counts, examples = Counter(), []

    def difference(kind, name, detail):
        counts[kind] += 1
        if len(examples) < 32:
            examples.append({"kind": kind, "name": name, **detail})

    def keys(a, b, kind):
        for name in sorted(a.keys() ^ b.keys()):
            difference(kind, name, {"present_in": "timing" if name in a else "candidate"})
        return sorted(a.keys() & b.keys())

    a_fn, b_fn = dict(left.functions), dict(right.functions)
    a_sym, b_sym = left.symbol_index, right.symbol_index
    if (len(a_fn), len(b_fn), len(a_sym), len(b_sym)) != (
            len(left.functions), len(right.functions), len(left.symbols), len(right.symbols)):
        raise ValueError("duplicate GOTO symbol or function")
    for name in keys(a_fn, b_fn, "function_presence"):
        a, b = a_fn[name], b_fn[name]
        if len(a) != len(b):
            difference("body_length", name, {"timing": len(a), "candidate": len(b)})
        a_targets, b_targets = goto_binary.target_indices(a), goto_binary.target_indices(b)
        for index, (a_ins, b_ins) in enumerate(zip(a, b)):
            if index % 4096 == 0 and time.monotonic() >= deadline:
                raise TimeoutError("GOTO body comparison deadline")
            old = instruction_content(a_ins, left_refs, a_targets)
            new = instruction_content(b_ins, right_refs, b_targets)
            if old != new:
                fields = ("kind", "code", "condition", "location", "edges", "labels")
                difference("instruction", name, {"index": index, "changed": {
                    key: {"timing": x, "candidate": y} for key, x, y in zip(fields, old, new) if x != y},
                    "timing_location": left.location(a_ins.location), "candidate_location": right.location(b_ins.location),
                    "timing_code": left.ident(a_ins.code), "candidate_code": right.ident(b_ins.code)})
        # Validate all decoded edges even where one body has additional instructions.
        for ins in a[len(b):]:
            instruction_content(ins, left_refs, a_targets)
        for ins in b[len(a):]:
            instruction_content(ins, right_refs, b_targets)
    for index, name in enumerate(keys(a_sym, b_sym, "symbol_presence")):
        if index % 4096 == 0 and time.monotonic() >= deadline:
            raise TimeoutError("GOTO symbol comparison deadline")
        a = symbol_content(a_sym[name], left_refs)
        b = symbol_content(b_sym[name], right_refs)
        if a != b:
            difference("symbol", name, {"changed": {key: {"timing": a[key], "candidate": b[key]}
                                                    for key in a if a[key] != b[key]}})
    return {"status": "STRUCTURAL_DIFFERENCE" if counts else "DECODED_MODEL_IDENTICAL",
            "timing": identity(left), "candidate": identity(right),
            "difference_counts": dict(counts), "examples": examples,
            "examples_omitted": sum(counts.values()) - len(examples)}


def cbmc_evidence(path, scope, exit_code, complete, deadline):
    def inventory(data, code):
        return base.property_inventory(data, code, {"anchors": [], "covers": {}}, scope=scope)

    data = base.project(path, None, exit_code, complete, deadline, inventory_parser=inventory)
    record = data["inventory"]
    data.update(verdict="UNKNOWN", missing_loop_classes=None)
    if data.get("scan_error"):
        data["inventory_status"] = "SCAN_ERROR"
    elif data.get("inventory_error"):
        data["inventory_status"] = "INVENTORY_ERROR"
    elif not path.is_file():
        data["inventory_status"] = "NO_CAPTURE"
    elif not complete:
        data["inventory_status"] = "INCOMPLETE_CAPTURE"
    elif record is None:
        data["inventory_status"] = "INVENTORY_UNAVAILABLE"
    else:
        record.pop("matched")
        data.update(inventory_status="COMPLETE", terminal=record["terminal"])
        if not record["unknown_count"] and data["progress"]["ignored_quantifier"] is False:
            data["verdict"] = record["terminal"].upper()
        if record["scope_properties"]:
            classes = {key.split("/", 1)[0] for key in record["scope_counts"]}
            data["missing_loop_classes"] = sorted(set(prior.LOOP_HEAD_CLASSES) - classes)
    return data


def main():
    action, output, seconds, *args = sys.argv[1:]
    deadline = time.monotonic() + float(seconds)
    if action == "inspect":
        result = inspect(Path(args[0]), args[1], deadline)
    elif action == "compare":
        result = compare(Path(args[0]), Path(args[1]), deadline)
    elif action == "cbmc":
        result = cbmc_evidence(Path(args[0]), args[1], int(args[2]), args[3] == "True", deadline)
    else:
        raise ValueError(f"unknown DFCC evidence worker action: {action}")
    run.dump(Path(output), result)


if __name__ == "__main__":
    main()
