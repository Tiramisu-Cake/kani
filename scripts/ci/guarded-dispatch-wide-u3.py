#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Wide U3 guarded dispatch run: the row list, one row record per harness, shard and run tables.

`rows LIST SHARD` checks the whole list and prints the rows of one shard for the runner.
`shard LIST SHARD OUT HEAD B` turns the invocation summaries of `guarded-dispatch-u3.py` under
OUT/rows into OUT/rows.json, OUT/rows.csv and OUT/SUMMARY.md. A row whose invocations are missing
or rejected becomes an ERROR row with the reasons; the shard itself does not fail on it.
`aggregate LIST OUT DIR...` joins the shard records of a run and requires every listed row once.
`compare OLD NEW [OUT]` lists the rows whose label changed between two aggregates (`rows.json`).
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

HEADER = ["shard", "set", "harness", "unwind", "b_solve", "family"]
SETS = ("barrier", "cutoff")
# B solves of earlier runs on the same B binary and Std: the first wide run solved every barrier
# row on B but the one that run 48805779607 (job u3-row, B-solve) had solved.
B_EARLIER = {
    "slice::sort::shared::smallsort::verify::merge::sort4_contract_u64_n4": "run 48805779607",
}
B_EARLIER_WIDE = "run 48823842621"
# Refusals that the planner makes before its traversal; the census has no list for them.
PRECHECK = (
    "verified stubs",
    "no FnMut function pointer shim",
    "more than one FnMut function pointer shim",
    "missing effective shim MIR",
    "transformed shim or codegen hook",
    "shim shape or B priority",
    "global assembly",
)
# Refusals that the planner makes after a traversal without refusals; in census mode the census
# decision comes first.
AFTER_TRAVERSAL = ("shim has no executable path from the harness",)
STUBBED = "planner inactive: unit stubs"
PRECHECK_ADDRESSES = re.compile(r"^\d+ eligible addresses \(expected 1–\d+\)$")
NO_SHIM = "no FnMut function pointer shim"
# Refusal reasons of the traversal (`guarded_dispatch.rs`), in match order: class and named item.
CLASSES = [
    ("intrinsic", re.compile(r"^unmodeled intrinsic (?P<key>.+)$")),
    ("foreign", re.compile(r"^foreign call (?P<key>.+)$")),
    ("hook", re.compile(r"^opaque codegen hook (?P<key>.+)$")),
    ("hook", re.compile(r"^B target has a codegen hook: (?P<key>.+)$")),
    ("drop", re.compile(r"^opaque terminator in .+: drop of (?P<key>.+)$")),
    ("asm", re.compile(r"^opaque terminator in .+: inline assembly$")),
    ("shim", re.compile(r"^additional shim (?P<key>.+)$")),
    ("cleanup", re.compile(r"^cleanup call in (?P<key>.+)$")),
    ("cycle", re.compile(r"^executable call cycle through (?P<key>.+)$")),
    ("mir", re.compile(r"^no pre-instrumentation MIR for (?P<key>.+)$")),
    ("mir", re.compile(r"^callee outside the effective body snapshot: (?P<key>.+)$")),
    ("mir", re.compile(r"^cannot check B's original MIR for (?P<key>.+)$")),
    ("contract", re.compile(r"^replaced body or loop contract in (?P<key>.+)$")),
    ("abi", re.compile(r"^unsupported argument lowering for (?P<key>.+)$")),
    ("dispatch", re.compile(r"^(?P<key>.+) in .+: .+$")),
]


# The ids in a stable-MIR debug print (`Ty { id: 8998, ..`, `DefId { id: .. }`, `TyConstId(7, ..`)
# are interned by each compiler process: the probe and the census of one row can print the same
# type with different ids (run 48886753938, `Ty { id: 8998` and `Ty { id: 8999` for the same
# `IntoIter<usize, 2>`). Reasons are compared without them; the printed names stay.
STABLE_IDS = re.compile(r"\b(id: |TyConstId\()\d+")


def comparable(reason):
    return STABLE_IDS.sub(lambda match: match[1] + "_", reason)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def strip_generics(name):
    """`a::b::<T, U>::c` → `a::b::c`; nested brackets and `{closure@...}` are dropped."""
    out, depth = [], 0
    for index, char in enumerate(name):
        arrow = char == ">" and index > 0 and name[index - 1] == "-"
        if char == "<":
            depth += 1
        elif char == ">" and depth and not arrow:
            depth -= 1
        elif not depth:
            out.append(char)
    return re.sub(r"::(?=::|$)", "", "".join(out))


def drop_key(ty):
    """The kind and the first named definition of a stable-MIR `Ty` debug print."""
    kind = re.match(r"Ty \{ id: \d+, kind: RigidTy\((\w+)", ty)
    name = re.search(r'name: "([^"]*)"', ty)
    return f"{kind[1] if kind else '?'}({strip_generics(name[1]) if name else ''})"


def classify(reason):
    if reason in PRECHECK or PRECHECK_ADDRESSES.match(reason):
        return "precheck", reason
    if reason in AFTER_TRAVERSAL:
        return "no-path", reason
    if reason == STUBBED:
        return "stubs", reason
    for name, pattern in CLASSES:
        if match := pattern.match(reason):
            key = match.groupdict().get("key") or ""
            # Drops and unresolved calls name a stable-MIR `Ty` debug print.
            return name, drop_key(key) if key.startswith("Ty {") else strip_generics(key)
    return "other", reason


def slug(harness):
    return harness.rsplit("::", 1)[-1]


def read_list(path):
    lines = Path(path).read_text().splitlines()
    require(lines and lines[0] == "# " + "\t".join(HEADER), "row list header")
    rows, seen = [], set()
    for number, line in enumerate(lines[1:], 2):
        fields = line.split("\t")
        require(len(fields) == len(HEADER), f"row list line {number}: field count")
        row = dict(zip(HEADER, fields))
        require(re.fullmatch(r"[bc][0-9]+", row["shard"]), f"line {number}: shard")
        require(row["set"] in SETS, f"line {number}: set")
        require((row["set"] == "barrier") == row["shard"].startswith("b"), f"line {number}: shard set")
        require(re.fullmatch(r"(?:\w+::)+\w+", row["harness"]), f"line {number}: harness")
        require(row["harness"] not in seen, f"line {number}: duplicate harness")
        require(slug(row["harness"]) not in {slug(name) for name in seen},
                f"line {number}: duplicate row name")
        seen.add(row["harness"])
        if row["set"] == "barrier":
            require(re.fullmatch(r"none|[1-9][0-9]*", row["unwind"]), f"line {number}: unwind")
            require(row["b_solve"] in ("yes", "no"), f"line {number}: B solve")
        else:
            require(row["unwind"] == "-" and row["b_solve"] == "no", f"line {number}: cutoff row")
        rows.append(row)
    return rows


def command_rows(args):
    rows = [row for row in read_list(args.list) if row["shard"] == args.shard]
    require(rows, f"no rows in shard {args.shard}")
    for row in rows:
        # A probe does not read the unwind; cutoff rows are only probed.
        unwind = "none" if row["unwind"] == "-" else row["unwind"]
        print("\t".join([slug(row["harness"]), row["set"], row["harness"], unwind, row["b_solve"],
                         row["family"]]))


def load(directory):
    path = directory / "summary.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text())


def solve_record(summary):
    """Verdict, time, peak memory and failed properties of one solve invocation."""
    solver = summary.get("solver")
    verdict = (f"{solver['kind']}/{solver['verdict']}" if solver.get("verdict") else solver["kind"]) \
        if isinstance(solver, dict) else solver
    cbmc = summary.get("cbmc_resources") or {}
    barrier = summary.get("native_barrier") or {}
    return {
        "verdict": verdict,
        "time_s": (summary.get("resources") or {}).get("verification_time_s"),
        "peak_rss_kib": cbmc.get("group_peak_kib"),
        "barrier": barrier.get("status"),
        "uninit_reads": summary.get("uninit_reads"),
        "failed_properties": [
            {key: prop.get(key) for key in ("id", "class", "description", "file", "line", "column",
                                            "function")}
            for prop in summary.get("failed_properties") or []
        ],
        "error": summary.get("error"),
    }


def row_record(row, out, head, b):
    base = out / "rows" / slug(row["harness"])
    record = {**{key: row[key] for key in ("shard", "set", "harness", "family")}, "errors": []}
    errors = record["errors"]

    def phase(name):
        """The invocation summary; a rejected one is kept for its fields and makes an error."""
        summary = load(base / name)
        if summary is None:
            errors.append(f"{name}: no summary")
            return None
        if summary.get("error"):
            errors.append(f"{name}: {summary['error']}")
        revision = b if name == "B-solve" else head
        if summary.get("harness") != row["harness"] or summary.get("kani") != revision:
            errors.append(f"{name}: summary of another harness or Kani")
        return summary

    probe = phase("probe")
    if probe is not None:
        admission = probe.get("admission")
        record["planner"] = {
            "admitted": "admitted", "declined": "declined", "pointer-object": "declined",
            "stubbed": "inactive",
        }.get(admission, "unknown")
        reason = probe.get("decision_reason")
        record["decision_reason"] = reason
        record["decision_class"] = classify(reason) if reason else None
        if admission == "admitted":
            line = probe["planner"][0][1]
            targets = re.search(r"targets=(\[.*\])$", line)
            record["targets"] = json.loads(targets[1]) if targets else None
        record["fnmut_shim"] = None if admission in (None, "stubbed") else reason != NO_SHIM
    if row["set"] == "barrier":
        census = phase("census")
        if census is not None and census.get("admission") == "stubbed":
            record["census"] = {"precheck": STUBBED, "refusals": 0, "omitted": 0, "classes": {},
                                "keys": {}}
            if probe is not None and probe.get("admission") != "stubbed":
                errors.append("probe/census: stubbed census but the probe planned")
        elif census is not None and census.get("admission") in ("census", "census-precheck"):
            refusals = census.get("census") or []
            classes = Counter(classify(entry["reason"])[0] for entry in refusals)
            keys = Counter("{}: {}".format(*classify(entry["reason"])) for entry in refusals)
            record["census"] = {
                "precheck": census.get("decision_reason"),
                "refusals": (census.get("census_total") or [{}])[0].get("refusals", 0),
                "omitted": census.get("census_omitted", 0),
                "classes": dict(sorted(classes.items())),
                "keys": dict(sorted(keys.items())),
            }
            if probe is not None and probe.get("admission") is not None:
                check_probe_census(record, probe, census, refusals, errors)
        if probe is not None and probe.get("admission") == "admitted":
            solve = phase("solve")
            record["solve"] = solve_record(solve) if solve is not None else None
        else:
            record["solve"] = "NOT_RUN"
            if (base / "solve").exists():
                errors.append("solve: ran without an admission")
        if row["b_solve"] == "yes":
            b_solve = phase("B-solve")
            record["b_solve"] = solve_record(b_solve) if b_solve is not None else None
        else:
            record["b_solve"] = f"MEASURED_EARLIER: {B_EARLIER.get(row['harness'], B_EARLIER_WIDE)}"
    record["status"] = "ERROR" if errors else "OK"
    return record


def check_probe_census(record, probe, census, refusals, errors):
    """The probe stops at the first refusal; the census lists all and admits nothing."""
    admission, precheck = probe.get("admission"), census.get("decision_reason")
    reason = probe.get("decision_reason")
    if census.get("admission") == "census-precheck":
        if reason != precheck:
            errors.append(f"probe/census: precheck {precheck!r} but probe {reason!r}")
    elif admission == "stubbed":
        errors.append("probe/census: stubbed probe but the census planned")
    elif reason in AFTER_TRAVERSAL:
        if refusals or record["census"]["refusals"]:
            errors.append(f"probe/census: probe {reason!r} after census refusals")
    elif admission == "admitted":
        if refusals or record["census"]["refusals"]:
            errors.append("probe/census: admitted with census refusals")
    elif reason is not None and classify(reason)[0] == "precheck":
        errors.append(f"probe/census: probe precheck {reason!r} but the census traversed")
    elif not record["census"]["omitted"] and comparable(reason) not in {
            comparable(entry["reason"]) for entry in refusals}:
        errors.append(f"probe/census: probe refusal {reason!r} not in the census")


def solve_cell(solve):
    if not isinstance(solve, dict):
        return solve or "MISSING"
    parts = [solve["verdict"] or "?"]
    if solve["time_s"] is not None:
        parts.append(f"{solve['time_s']:.1f} s")
    if solve["peak_rss_kib"] is not None:
        parts.append(f"{solve['peak_rss_kib'] / 1048576:.2f} GiB")
    parts.append(f"failed={len(solve['failed_properties'])}")
    if solve["barrier"]:
        parts.append(f"barrier {solve['barrier']}")
    return ", ".join(parts)


def failed_cell(solve):
    if not isinstance(solve, dict):
        return ""
    return "; ".join(
        f"{prop['id']} ({prop['file']}:{prop['line']}"
        f"{':' + str(prop['column']) if prop['column'] else ''})"
        for prop in solve["failed_properties"]
    )


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def markdown(records, title, identity):
    lines = [f"# {title}", "", "Diagnostic, `proof_credit=NONE`.", ""]
    lines += [f"- {key}: `{value}`" for key, value in identity.items()]
    status = Counter(record["status"] for record in records)
    lines += ["", f"Rows: {len(records)}; OK {status['OK']}; ERROR {status['ERROR']}.", ""]
    barrier = [record for record in records if record["set"] == "barrier"]
    if barrier:
        lines += ["## Barrier rows", "",
                  "| Row | Family | Planner | Census refusals by class | HEAD solve | B solve |",
                  "| --- | --- | --- | --- | --- | --- |"]
        for record in barrier:
            census = record.get("census") or {}
            classes = ", ".join(f"{key} {value}" for key, value in census.get("classes", {}).items())
            if census.get("precheck"):
                classes = f"precheck: {census['precheck']}"
            planner = record.get("planner", "?")
            if record.get("decision_reason"):
                planner += f": {record['decision_reason'][:120]}"
            lines.append(
                f"| `{slug(record['harness'])}` | {record['family']} | {cell(planner)} | "
                f"{census.get('refusals', '?')}{cell(' (' + classes + ')') if classes else ''} | "
                f"{cell(solve_cell(record.get('solve')))} | "
                f"{cell(solve_cell(record.get('b_solve')))} |"
            )
        failed = [record for record in barrier
                  if isinstance(record.get("solve"), dict) and record["solve"]["failed_properties"]]
        if failed:
            lines += ["", "### Failed properties of HEAD solves", ""]
            lines += [f"- `{slug(record['harness'])}`: {failed_cell(record['solve'])}"
                      for record in failed]
        keys = Counter()
        for record in barrier:
            keys.update((record.get("census") or {}).get("keys", {}))
        if keys:
            lines += ["", "### Census refusals by class and item (all barrier rows)", "",
                      "| Count | Class: item |", "| ---: | --- |"]
            lines += [f"| {count} | {cell(key)} |" for key, count in keys.most_common()]
    cutoff = [record for record in records if record["set"] == "cutoff"]
    if cutoff:
        lines += ["", "## Resource-cutoff rows (probe only)", "",
                  "| Row | U3 outcome | Planner | Class |", "| --- | --- | --- | --- |"]
        for record in cutoff:
            decision = record.get("decision_class") or ("", "")
            planner = f"{record.get('planner', '?')}: {record.get('decision_reason') or ''}"
            lines.append(f"| `{slug(record['harness'])}` | {record['family']} | "
                         f"{cell(planner)} | {decision[0]} |")
    errors = [record for record in records if record["errors"]]
    if errors:
        lines += ["", "## ERROR rows", ""]
        lines += [f"- `{slug(record['harness'])}`: {' | '.join(record['errors'])}"
                  for record in errors]
    return "\n".join(lines) + "\n"


CSV_FIELDS = ["shard", "set", "family", "harness", "status", "planner", "decision_class",
              "decision_reason", "census_refusals", "census_classes", "solve_verdict",
              "solve_time_s", "solve_peak_rss_kib", "solve_failed", "solve_failed_ids",
              "b_verdict", "b_time_s", "b_peak_rss_kib", "b_failed_ids", "errors"]


def csv_row(record):
    census = record.get("census") or {}

    def solve(name, key):
        value = record.get(name)
        return value.get(key) if isinstance(value, dict) else (value if key == "verdict" else "")

    def ids(name):
        value = record.get(name)
        return " ; ".join(prop["id"] for prop in value["failed_properties"]) \
            if isinstance(value, dict) else ""

    return {
        "shard": record["shard"], "set": record["set"], "family": record["family"],
        "harness": record["harness"], "status": record["status"],
        "planner": record.get("planner", ""),
        "decision_class": (record.get("decision_class") or [""])[0],
        "decision_reason": record.get("decision_reason") or "",
        "census_refusals": census.get("refusals", ""),
        "census_classes": json.dumps(census.get("classes", {})) if census else "",
        "solve_verdict": solve("solve", "verdict"), "solve_time_s": solve("solve", "time_s"),
        "solve_peak_rss_kib": solve("solve", "peak_rss_kib"),
        "solve_failed": len(record["solve"]["failed_properties"])
        if isinstance(record.get("solve"), dict) else "",
        "solve_failed_ids": ids("solve"),
        "b_verdict": solve("b_solve", "verdict"), "b_time_s": solve("b_solve", "time_s"),
        "b_peak_rss_kib": solve("b_solve", "peak_rss_kib"), "b_failed_ids": ids("b_solve"),
        "errors": " | ".join(record["errors"]),
    }


def write_tables(out, records, title, identity):
    (out / "rows.json").write_text(json.dumps({"identity": identity, "rows": records}, indent=2)
                                   + "\n")
    with (out / "rows.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(csv_row(record) for record in records)
    text = markdown(records, title, identity)
    (out / "SUMMARY.md").write_text(text)
    return text


def command_shard(args):
    rows = [row for row in read_list(args.list) if row["shard"] == args.shard]
    require(rows, f"no rows in shard {args.shard}")
    records = []
    for row in rows:
        try:
            records.append(row_record(row, args.out, args.head, args.b))
        except (ValueError, KeyError, TypeError, IndexError, json.JSONDecodeError) as error:
            records.append({**{key: row[key] for key in ("shard", "set", "harness", "family")},
                            "status": "ERROR", "errors": [f"report: {error!r}"]})
    identity = {"shard": args.shard, "head": args.head, "b": args.b, "rows": len(records)}
    text = write_tables(args.out, records, f"Wide U3 guarded dispatch, shard {args.shard}", identity)
    print(text)
    for record in records:
        if record["status"] == "ERROR":
            print(f"ERROR {record['harness']} | {' | '.join(record['errors'])}")


def command_aggregate(args):
    listed = {row["harness"]: row for row in read_list(args.list)}
    records, heads = {}, set()
    for directory in args.dirs:
        for path in sorted(Path(directory).rglob("rows.json")):
            data = json.loads(path.read_text())
            heads.add((data["identity"]["head"], data["identity"]["b"]))
            for record in data["rows"]:
                require(record["harness"] in listed, f"{path}: unlisted row {record['harness']}")
                require(record["harness"] not in records, f"{path}: row twice {record['harness']}")
                require(record["shard"] == listed[record["harness"]]["shard"], f"{path}: shard")
                records[record["harness"]] = record
    require(len(heads) == 1, f"shards of different builds: {sorted(heads)}")
    missing = sorted(set(listed) - set(records))
    for harness in missing:
        row = listed[harness]
        records[harness] = {**{key: row[key] for key in ("shard", "set", "harness", "family")},
                            "status": "ERROR", "errors": ["aggregate: shard record missing"]}
    ordered = [records[harness] for harness in listed]
    head, b = heads.pop()
    identity = {"head": head, "b": b, "rows": len(ordered), "missing_rows": len(missing)}
    args.out.mkdir(parents=True, exist_ok=True)
    print(write_tables(args.out, ordered, "Wide U3 guarded dispatch", identity))


def row_status(record):
    """One label per row: VERIFIED, FAILED (n), another solve verdict, NOT_RUN with the planner
    decision and its class, the probe decision of a cutoff row, or ERROR."""
    if record.get("status") == "ERROR":
        return "ERROR"
    solve = record.get("solve")
    if isinstance(solve, dict):
        failed = len(solve["failed_properties"])
        if solve["verdict"] == "COMPLETED/SUCCESS" and not failed:
            return "VERIFIED"
        return f"FAILED ({failed})" if failed else str(solve["verdict"])
    decision = record.get("decision_class") or ["", ""]
    prefix = "probe" if record.get("set") == "cutoff" else "NOT_RUN"
    return f"{prefix}: {record.get('planner', '?')}, {decision[0]}: {decision[1]}"


def command_compare(args):
    """The rows of two aggregates (`rows.json` of `aggregate`) whose label changed."""

    def load_rows(path):
        data = json.loads(Path(path).read_text())
        return data["identity"], {record["harness"]: record for record in data["rows"]}

    old_identity, old = load_rows(args.old)
    new_identity, new = load_rows(args.new)
    common = [harness for harness in new if harness in old]
    changed = [(harness, row_status(old[harness]), row_status(new[harness]))
               for harness in common if row_status(old[harness]) != row_status(new[harness])]
    lines = ["# Guarded dispatch: row changes", "", "Diagnostic, `proof_credit=NONE`.", "",
             f"- before: head `{old_identity['head']}`, rows {len(old)}",
             f"- after: head `{new_identity['head']}`, rows {len(new)}",
             f"- common rows: {len(common)}, changed: {len(changed)}", ""]
    if changed:
        lines += ["| Row | Set | Family | Before | After |", "| --- | --- | --- | --- | --- |"]
        lines += [f"| `{slug(harness)}` | {new[harness]['set']} | {new[harness]['family']} | "
                  f"{cell(before)} | {cell(after)} |" for harness, before, after in changed]
        lines.append("")
    for title, records in (("Before", [old[harness] for harness in common]),
                           ("After", [new[harness] for harness in common])):
        counts = Counter(row_status(record) for record in records)
        lines += [f"## {title}, common rows by label", "", "| Count | Label |", "| ---: | --- |"]
        lines += [f"| {count} | {cell(label)} |" for label, count in counts.most_common()]
        lines.append("")
    for title, names in (("Only before", [harness for harness in old if harness not in new]),
                         ("Only after", [harness for harness in new if harness not in old])):
        if names:
            lines += [f"## {title}", ""] + [f"- `{slug(harness)}`" for harness in names] + [""]
    text = "\n".join(lines)
    if args.out:
        args.out.write_text(text)
    print(text, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    rows = commands.add_parser("rows")
    rows.add_argument("list")
    rows.add_argument("shard")
    shard = commands.add_parser("shard")
    shard.add_argument("list")
    shard.add_argument("shard")
    shard.add_argument("out", type=Path)
    shard.add_argument("head")
    shard.add_argument("b")
    aggregate = commands.add_parser("aggregate")
    aggregate.add_argument("list")
    aggregate.add_argument("out", type=Path)
    aggregate.add_argument("dirs", nargs="+", type=Path)
    compare = commands.add_parser("compare")
    compare.add_argument("old", type=Path)
    compare.add_argument("new", type=Path)
    compare.add_argument("out", type=Path, nargs="?")
    args = parser.parse_args()
    try:
        {"rows": command_rows, "shard": command_shard, "aggregate": command_aggregate,
         "compare": command_compare}[args.command](args)
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    sys.exit(main())
