# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bounded GOTO binding and CBMC result projection for the rank roster."""

from pathlib import Path
import sys
import time

import cost_split_evidence as split
import fallback_request as prior
import goto_binary
import goto_binding
import rank_split_request as spec
import request as shared
import run


def bind_rank(source, harness, deadline):
    model = goto_binary.read(source, deadline=deadline, max_bytes=spec.LIMITS["goto_bytes"])
    bodies = dict(model.functions)
    graph, edges = goto_binding.call_graph(model, harness, deadline)
    targets = [(index, target) for caller, index, target in edges if caller == harness and target
               and "smallsort::insert_tail::<u64," in model.pretty_name(target)]
    reachable_sites = sum(site["function"] in graph for site in goto_binding.spec_sites(model, deadline))
    shared.require(harness in bodies and len(targets) == 1 and reachable_sites == 0,
                   "rank root does not reach one direct u64 insertion without loop clauses")
    index, target = targets[0]
    _, replace_edges = goto_binding.call_graph(model, target, deadline)
    havoc, frame = [], []
    for caller, index_in_body, callee in replace_edges:
        if callee is None:
            continue
        pretty = model.pretty_name(callee)
        if "write_any_slice::<u64>" in pretty or "::fill_with::<" in pretty:
            havoc.append(split.instruction_call(model, caller, bodies[caller], index_in_body, callee))
        if "slice_from_raw_parts_mut::<u64>" in pretty and "smallsort::insert_tail::<u64," in model.pretty_name(caller):
            frame.append(split.instruction_call(model, caller, bodies[caller], index_in_body, callee))
    shared.require(havoc, "no reachable write-any slice in the selected Replace")
    return {"input": {"sha256": model.sha256, "bytes": model.bytes}, "loop_spec_sites": reachable_sites,
            "insertion_call": split.instruction_call(model, harness, bodies[harness], index, target),
            "havoc_calls": havoc[:16], "raw_slice_calls_in_replace": frame[:16]}


def cbmc(source, row, scope, exit_code, complete, deadline, *, inventory_parser=None):
    def inventory(items, code):
        return split.property_inventory(items, code, row, scope=scope)

    data = split.project(source, None, exit_code, complete, deadline, inventory_parser=inventory_parser or inventory)
    record = data["inventory"]
    data.update(verdict="UNKNOWN", native_verdict="UNKNOWN", inventory_status="INCOMPLETE_CAPTURE",
                missing_loop_classes=None)
    if record is None:
        if data.get("scan_error"):
            data["inventory_status"] = "SCAN_ERROR"
        elif data.get("inventory_error"):
            data["inventory_status"] = "INVENTORY_ERROR"
        elif complete:
            data["inventory_status"] = "INVENTORY_UNAVAILABLE"
        return data
    record.pop("matched")
    data.update(native_verdict=record["terminal"].upper(), inventory_status="COMPLETE")
    if scope is not None:
        classes = {key.split("/", 1)[0] for key in record["scope_counts"]}
        data["missing_loop_classes"] = sorted(set(prior.LOOP_HEAD_CLASSES) - classes)
        loop_matches = data["missing_loop_classes"] == []
    else:
        loop_matches = record["loop_property_count"] == 0
    if record["assertion_failure_count"]:
        data["verdict"] = "FAILURE"
    elif (not record["unknown_count"] and not record["required_anchors_missing"] and not record["cover_mismatches"]
          and data["progress"]["ignored_quantifier"] is False and loop_matches):
        # Kani encodes reached assertions and satisfied covers as intentional native failures.
        data["verdict"] = "SUCCESS"
    return data


def main():
    action, output, seconds, *args = sys.argv[1:]
    deadline = time.monotonic() + float(seconds)
    if action == "bind":
        data = bind_rank(Path(args[0]), args[1], deadline)
    elif action == "cbmc":
        source, profile, scope, code, complete = args
        request = spec.frozen_request()
        row = next(row for row in [*request["ranks"], request["diagnostic"]] if row["id"] == profile)
        data = cbmc(Path(source), row, None if scope == "-" else scope, int(code), complete == "True", deadline)
    else:
        raise ValueError(f"unknown rank split evidence action: {action}")
    run.dump(Path(output), data)


if __name__ == "__main__":
    main()
