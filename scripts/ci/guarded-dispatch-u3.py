#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bind one guarded-dispatch invocation to its planner trace, model and CBMC result."""

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

BARRIER = "Kani does not support memory initialization checks across calls through function pointers."
READ = "Undefined Behavior: Reading from an uninitialized pointer"
METRICS = re.compile(r"Runtime (?:Symex|decision procedure)|size of program expression|VCCs", re.I)
GEOMETRY = {
    "geometry rejects overlapping regions": "assertion",
    "geometry reaches disjoint regions": "cover",
    "geometry reaches comparator after the precondition": "cover",
}
GEOMETRY_EXACT = "geometry matches the chosen regions"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def read_json(path):
    return json.loads(path.read_text())


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def exactly_one(items, label):
    require(len(items) == 1, f"expected exactly one {label}, found {len(items)}")
    return items[0]


def trace_for(out, harness):
    root = rf"(?:[\w]+::)*{re.escape(harness)}(?![\w:])"
    plan = re.compile(rf"guarded dispatch (admitted|declined) for {root}")
    load = re.compile(rf"points-to loads rewritten shim for {root}")
    lines = []
    for stream in ("stdout.txt", "stderr.txt"):
        # Cargo can wrap a rustc message in a multi-line diagnostic.
        lines.extend((out / stream).read_text(errors="replace").splitlines())
    decisions = [(match[1], line.strip()) for line in lines if (match := plan.search(line))]
    loads = [line.strip() for line in lines if load.search(line)]
    return decisions, loads


def diagnostics_for(out, harness):
    """Planner diagnostics that do not decide: dead UbChecks and needs_drop branches, admitted
    empty drops, empty drop glue calls, drops through a Drop impl and of the array helpers,
    admitted pointer query hooks, the refusal path, and in census mode every refusal with its
    path."""
    root = rf"(?:[\w]+::)*{re.escape(harness)}(?![\w:])"
    dead = re.compile(rf"dead UbChecks branch in .*, root={root}")
    path = re.compile(rf"guarded dispatch refusal path for {root}")
    drop = re.compile(rf"empty drop glue in .*, root={root}")
    drop_call = re.compile(rf"empty drop glue call to .*, root={root}")
    drop_impl = re.compile(rf"drop impl glue in .*, root={root}")
    array_drop = re.compile(rf"array drop glue in .*, root={root}")
    no_drop_dead = re.compile(rf"dead needs_drop branch in .*, root={root}")
    pointer_hook = re.compile(rf"pointer query hook in .*, root={root}, hook=")
    census = re.compile(
        rf"guarded dispatch census refusal for {root}, index=(\d+), path=(\[.*\]), reason=(.*)$"
    )
    total = re.compile(
        rf"guarded dispatch census total for {root}, refusals=(\d+), printed=(\d+), limit=(\d+)$"
    )
    lines = []
    for stream in ("stdout.txt", "stderr.txt"):
        lines.extend((out / stream).read_text(errors="replace").splitlines())
    return {
        "ub_checks_dead": [line.strip() for line in lines if dead.search(line)],
        "refusal_path": [line.strip() for line in lines if path.search(line)],
        "empty_drops": [line.strip() for line in lines if drop.search(line)],
        "empty_drop_calls": [line.strip() for line in lines if drop_call.search(line)],
        "drop_impl_glue": [line.strip() for line in lines if drop_impl.search(line)],
        "array_drop_glue": [line.strip() for line in lines if array_drop.search(line)],
        "needs_drop_dead": [line.strip() for line in lines if no_drop_dead.search(line)],
        "pointer_hooks": [line.strip() for line in lines if pointer_hook.search(line)],
        "census": [{"index": int(match[1]), "path": match[2], "reason": match[3]}
                   for line in lines if (match := census.search(line.strip()))],
        "census_lines": sum("guarded dispatch census refusal for" in line for line in lines),
        "census_total": [{"refusals": int(match[1]), "printed": int(match[2]),
                          "limit": int(match[3])}
                         for line in lines if (match := total.search(line.strip()))],
        "census_total_lines": sum("guarded dispatch census total for" in line for line in lines),
    }


def harness_model(target, harness):
    matches = []
    for metadata in target.rglob("*.kani-metadata.json"):
        matches.extend(
            item for item in read_json(metadata)["proof_harnesses"]
            if item["pretty_name"] == harness and item["goto_file"] is not None
        )
    item = exactly_one(matches, "matching proof harness with a model")
    symtab = Path(item["goto_file"]).resolve()
    require(symtab.is_relative_to(target.resolve()) and symtab.name.endswith(".symtab.out"),
            "model outside the invocation target directory or wrong artifact type")
    model = symtab.with_name(symtab.name.removesuffix(".symtab.out") + ".out")
    require(model.is_file(), "missing linked Goto model")
    with model.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    return model, {
        "harness": harness, "symbol": item["mangled_name"], "file": item["original_file"],
        "line": item["original_start_line"], "goto": model.name, "goto_sha256": digest,
        # A harness with stubs gets a codegen unit with stubs, where the planner does not run.
        "stubs": [f"{stub['original']} -> {stub['replacement']}"
                  for stub in item["attributes"]["stubs"]],
    }


def decision_reason(line):
    """The planner's reason in a `declined` line; reasons may contain commas."""
    _, separator, reason = line.partition(", reason=")
    require(separator and reason, "decline line lacks a reason")
    return reason


def read_export(out, revision, harness, unwind):
    export = read_json(out / "export.json")
    require(export["schema_version"] == "0.1.0" and export["run_state"] == "COMPLETE",
            "incomplete or incompatible Kani export")
    require(export["kani_commit"] == revision and export["kani_commit_dirty"] is False,
            "wrong Kani binary")
    require(re.match(r"^6\.11\.0(?:\s|$)", export["tools"]["cbmc"]), "wrong CBMC release")
    require(export["harness_selection"] == {
        "requested_filters": [harness], "exact": True, "unmatched_filters": [], "matched_count": 1,
    }, "wrong harness selection")
    result = exactly_one(export["harnesses"], "exported harness")
    require(result["name"] == harness, "wrong exported harness")
    require(export["harness_timeout_s"] == 600 and "uninit-checks" in export["enabled_unstable_features"]
            and export["configuration"]["cbmc_args"] == ["--object-bits", "12"], "wrong U3 flags")
    if harness != "fnptr_guarded_geometry":
        # The row's own unwind attribute; `None` for a harness without one.
        require(result["resolved_unwind"] == unwind, "wrong unwind")
    return result


def failed_properties(failed, properties):
    """Kani's failed properties with description and place. The column and the function come
    from CBMC's result for the same property, when it has one."""
    locations = {prop["property"]: prop.get("sourceLocation", {}) for prop in properties}
    return [{
        "id": prop["id"], "description": prop["description"], "class": prop["class"],
        "file": prop["file"], "line": prop["line"],
        "column": locations.get(prop["id"], {}).get("column"),
        "function": locations.get(prop["id"], {}).get("function"),
    } for prop in failed]


def native_evidence(scratch, outcome, geometry, failed):
    path = scratch / "cbmc.json"
    try:
        items = read_json(path)
    except (FileNotFoundError, json.JSONDecodeError):
        require(outcome != "COMPLETED", "completed Kani result lacks complete CBMC JSON")
        return {"native_barrier": None, "messages": [], "uninit_reads": None,
                "failed_properties": failed_properties(failed, [])}
    results = [item["result"] for item in items if "result" in item]
    messages = [item["messageText"] for item in items if METRICS.search(item.get("messageText", ""))]
    if outcome != "COMPLETED":
        return {"native_barrier": None, "messages": messages, "uninit_reads": None,
                "failed_properties": failed_properties(failed, [])}
    properties = exactly_one(results, "native CBMC result table")
    barrier = exactly_one([
        prop for prop in properties
        if re.search(r"call_mut.*\.unsupported_construct\.\d+$", prop["property"])
        and BARRIER in prop["description"]
    ], "native FnMut barrier")
    require(barrier["status"] in ("SUCCESS", "FAILURE"), "indeterminate native FnMut barrier")
    read_checks = [prop for prop in properties if READ in prop["description"] and
                   re.search(r"\.safety_check\.\d+$", prop["property"])]
    if geometry:
        require(barrier["status"] == "SUCCESS", "geometry reaches the residual")
        for message, kind in GEOMETRY.items():
            prop = exactly_one([
                item for item in properties if message in item["description"] and
                re.search(rf"\.{kind}\.\d+$", item["property"])
            ], message)
            # Kani encodes cover(cond) as an assertion of !cond.
            require(prop["status"] == "FAILURE", f"geometry did not distinguish {message}")
        exact = exactly_one([
            item for item in properties if GEOMETRY_EXACT in item["description"] and
            re.search(r"\.assertion\.\d+$", item["property"])
        ], GEOMETRY_EXACT)
        require(exact["status"] == "SUCCESS", "geometry object numbers disagree with the choice")
    return {
        "native_barrier": {key: barrier[key]
                           for key in ("property", "description", "sourceLocation", "status")},
        "messages": messages,
        "uninit_reads": {
            "total": len(read_checks),
            "by_status": {status: sum(prop["status"] == status for prop in read_checks)
                          for status in sorted({prop["status"] for prop in read_checks})},
        },
        "failed_properties": failed_properties(failed, properties),
    }


def record(args):
    out, scratch, harness = args.out, args.scratch, args.harness
    decisions, loads = trace_for(out, harness)
    run_exit = int((out / "run.exit").read_text())
    summary = {
        "stage": args.phase, "kani": args.revision, "harness": harness, "run_exit": run_exit,
        "planner": decisions, "rewritten_shim_loads": loads, **diagnostics_for(out, harness),
        "solver": "NOT_RUN" if args.phase == "probe" else "UNAVAILABLE",
    }
    try:
        events_path = out / "cbmc-rss.jsonl"
        events = (
            [json.loads(line) for line in events_path.read_text().splitlines()]
            if events_path.exists() else []
        )
        if args.phase == "probe":
            require(not (out / "probe-used-cbmc").exists() and not any(e.get("goto") for e in events),
                    "solver invocation during codegen probe")
            require(run_exit == 0, "codegen probe failed")
        elif events:
            summary["solver"] = "INVOKED" if any(e.get("goto") for e in events) else "UNAVAILABLE"

        model, identity = harness_model(scratch / "target", harness)
        summary.update(identity)
        admission = "inactive"
        if args.selected in ("yes", "census") and not decisions and summary["stubs"]:
            # `BodyTransformation::new` keeps no effective bodies for a codegen unit with stubs,
            # so the planner neither admits nor declines, and the census does not run.
            require(not loads and summary["census_lines"] == 0
                    and summary["census_total_lines"] == 0, "stubbed unit ran the planner")
            summary["decision_reason"] = "planner inactive: unit stubs"
            admission = "stubbed"
        elif args.selected == "census" and not re.search(
            r"reason=refusal census: \d+ refusals, nothing admitted$",
            exactly_one(decisions, "planner decision for the selected harness")[1],
        ):
            # A refusal before the traversal (shim count, addresses, verified stubs): the
            # planner returns before the census starts, so there is no refusal list or total.
            decision, line = decisions[0]
            require(decision == "declined" and not loads, "census admitted or loaded")
            require(summary["census_lines"] == 0 and summary["census_total_lines"] == 0,
                    "census lines without a census decision")
            summary["decision_reason"] = decision_reason(line)
            admission = "census-precheck"
        elif args.selected == "census":
            decision, line = exactly_one(decisions, "planner decision for the selected harness")
            match = re.search(r"reason=refusal census: (\d+) refusals, nothing admitted$", line)
            require(decision == "declined" and match and not loads, "census admitted or loaded")
            # The planner prints at most `limit` refusals, then a total with the full count.
            require(summary["census_total_lines"] == 1, "census lacks exactly one total line")
            total = exactly_one(summary["census_total"], "parsed census total")
            refusals = int(match[1])
            require(total["refusals"] == refusals, "census total differs from the decision")
            require(total["printed"] == min(refusals, total["limit"])
                    == len(summary["census"]) == summary["census_lines"],
                    "census count differs from its lines")
            require([entry["index"] for entry in summary["census"]]
                    == list(range(total["printed"])), "census indices out of order")
            summary["census_omitted"] = refusals - total["printed"]
            admission = "census"
        elif args.selected == "yes":
            decision, line = exactly_one(decisions, "planner decision for the selected harness")
            if decision == "admitted":
                require("targets=" in line and loads, "admission lacks targets or rewritten shim load")
                admission = "admitted"
            else:
                require("reason=" in line and not loads, "refusal lacks a reason or loaded a rewrite")
                summary["decision_reason"] = decision_reason(line)
                admission = "pointer-object" if re.search(
                    r"opaque codegen hook (?:[\w]+::)*pointer_object(?=[\s:<,]|$)", line
                ) else "declined"
        else:
            require(not decisions and not loads, "baseline ran guarded dispatch")
        summary["admission"] = admission
        if args.phase == "probe":
            (out / "admission").write_text(admission + "\n")
            return

        require(admission in ("admitted", "inactive"), "solver run lacked expected admission")
        require(not (out / "memguard.dead").exists() and (out / "memavailable.tsv").is_file(),
                "memory guard was unavailable")
        start = exactly_one([e for e in events if e["event"] == "start" and e.get("goto")],
                            "CBMC solver start")
        require(Path(start["goto"]).resolve() == model, "CBMC ran a different Goto model")
        result = read_export(out, args.revision, harness, args.unwind)
        outcome = result["outcome"]
        summary["solver"] = outcome
        expected_exit = 0 if outcome == {"kind": "COMPLETED", "verdict": "SUCCESS"} else 1
        require(run_exit == expected_exit, "Kani exit and structured outcome disagree")
        require(outcome["kind"] in ("COMPLETED", "TIMEOUT", "OUT_OF_MEMORY"), "solver crashed")
        summary["kani_unsupported_constructs"] = result["unsupported_constructs"]
        failed = result.get("failed_properties") or []
        summary.update(native_evidence(scratch, outcome["kind"], harness == "fnptr_guarded_geometry",
                                       failed))
        require(len(failed) == result.get("n_failed", len(failed)),
                "failed property list differs from the failure count")
        # The failed properties in the job log, without opening the raw results.
        for prop in summary["failed_properties"]:
            column = f":{prop['column']}" if prop["column"] else ""
            print(f"{args.phase} {args.revision[:10]} FAILURE {prop['id']} | {prop['description']}"
                  f" | {prop['file']}:{prop['line']}{column} in {prop['function']}")
        summary["resources"] = result["resources"]
        if outcome["kind"] == "COMPLETED":
            end = exactly_one([e for e in events if e["event"] == "end" and e["pid"] == start["pid"]],
                              "CBMC solver end")
            require(end["goto"] == start["goto"] and end["cap_kib"] == 13631488 and not end["capped"],
                    "mismatched CBMC accounting")
            summary["cbmc_resources"] = end
        if harness == "fnptr_guarded_geometry":
            require(outcome == {"kind": "COMPLETED", "verdict": "FAILURE"},
                    "geometry did not reach the expected assertion failure")
            failed = exactly_one(result["failed_properties"], "failed geometry check")
            require(failed["class"] == "assertion" and
                    "geometry rejects overlapping regions" in failed["description"],
                    "wrong failing geometry check")
        regular = scratch / "target" / "result_output_dir" / harness
        if regular.is_file():
            shutil.copyfile(regular, out / "harness-result.txt")
        if admission == "admitted":
            shutil.copyfile(model, out / "goto.out")
        (out / "complete").touch()
    except (ValueError, OSError, KeyError, TypeError) as error:
        summary["error"] = str(error)
        raise
    finally:
        write_json(out / "summary.json", summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("phase", choices=("probe", "solve"))
    parser.add_argument("harness")
    parser.add_argument("revision")
    parser.add_argument("selected", choices=("yes", "no", "census"))
    # The first U3 row has `#[kani::unwind(34)]`; `none` is a harness without the attribute.
    parser.add_argument("--unwind", default=34,
                        type=lambda value: None if value == "none" else int(value))
    try:
        record(parser.parse_args())
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(1, f"{error}\n")
