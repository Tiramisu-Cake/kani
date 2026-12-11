#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the controls for reads of closure upvars after guarded dispatch admits a harness.

Arms: `parent-candidate` (package parent, selector set), `head-candidate` (HEAD, selector set),
`head-b` (HEAD, selector unset) and `head-census` (HEAD, selector and refusal census set,
codegen only). Each arm directory holds `stdout.txt`, `stderr.txt` and `run.exit`. The fixture
gives the source lines of the upvar reads. The result goes to `summary.json`; the exit status is
non-zero when any required outcome is missing.

Names are matched with an optional crate path: the compiler prints
`guarded_dispatch_captures::consume::<...>`, the checks `captures_params::{closure#0}`.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
RESULT = "captures target result"
READ = "Undefined Behavior: Reading from an uninitialized pointer of type `"
CENSUS_DECISION = re.compile(r"reason=refusal census: (\d+) refusals, nothing admitted$")
PATH = r"(?:\w+::)*"
FIXTURE = "guarded-dispatch-captures.rs"
CMP = "for<'a, 'b> fn(&'a u32, &'b u32) -> bool"

# Upvar reads: the source line (a marker in the fixture), the place type and the function.
CONTRACT_FN = re.compile(rf"{PATH}pick_profile::\{{closure#\d+\}}::\{{closure#\d+\}}")
CONTRACT_READS = (
    ("    let mut is_less = cmp;", CMP),
    ("    unsafe { pick(src, dst, &mut is_less) }", "*const u32"),
    ("    unsafe { pick(src, dst, &mut is_less) }", "*mut u32"),
)
CLOSURE_FN = re.compile(rf"{PATH}captures_params::\{{closure#0\}}")
CLOSURE_READS = (
    ("            let kept = value as u32;", "usize"),
    ("            let same = slot == dst;", "*mut u32"),
)
PADDING_FN = re.compile(rf"{PATH}captures_padding::\{{closure#0\}}")
PADDING_READS = (("            let read: u128 = value;", "u128"),)
DROPPED = ("Holder", "ManuallyDrop", "MaybeUninit")


def sections(text):
    """Map each harness to its checks (name, status, description, location) and verdict."""
    result = {}
    current = None
    check = None
    for line in text.splitlines():
        if match := re.fullmatch(r"Checking harness (\S+)\.\.\.", line):
            current = result.setdefault(match[1], {"checks": [], "verdict": None})
            check = None
        elif current is None:
            continue
        elif match := re.fullmatch(r"Check \d+: (.+)", line):
            check = {"name": match[1], "status": None, "description": None, "file": None,
                     "line": None, "column": None, "function": None}
            current["checks"].append(check)
        elif check and (match := re.fullmatch(r"\s+- Status: (\S+)", line)):
            check["status"] = match[1]
        elif check and (match := re.fullmatch(r'\s+- Description: "(.*)"?', line)):
            check["description"] = match[1].removesuffix('"')
        elif check and (match := re.fullmatch(
                r"\s+- Location: (\S+?):(\d+)(?::(\d+))? in function (.+)", line)):
            check["file"] = match[1]
            check["line"] = int(match[2])
            check["column"] = int(match[3]) if match[3] else None
            check["function"] = match[4]
        elif match := re.fullmatch(r"VERIFICATION:- (\S+)", line):
            current["verdict"] = match[1]
    return result


def root(harness):
    return rf"{PATH}{re.escape(harness)}(?![\w:])"


def planner(text, harness):
    lines = text.splitlines()
    decisions = [(m[1], m[2]) for line in lines
                 if (m := re.search(rf"guarded dispatch (admitted|declined) for {root(harness)}(.*)",
                                    line))]
    loads = [line for line in lines
             if re.search(rf"points-to loads rewritten shim for {root(harness)}", line)]
    dropped = [m[1] for line in lines
               if (m := re.search(rf"empty drop glue in {PATH}consume::<.*>, root={root(harness)}, "
                                  r"ty=Ty \{ id: \d+, kind: RigidTy\(Adt\(AdtDef\(DefId \{ id: \d+, "
                                  rf'name: "{PATH}(\w+)" \}}\)', line))]
    census = []
    totals = [{"refusals": int(m[1]), "printed": int(m[2]), "limit": int(m[3])}
              for line in lines
              if (m := re.search(rf"guarded dispatch census total for {root(harness)}, "
                                 r"refusals=(\d+), printed=(\d+), limit=(\d+)$", line))]
    for line in lines:
        if m := re.search(rf"guarded dispatch census refusal for {root(harness)}(.*)$", line):
            fields = re.fullmatch(r", index=(\d+), path=(\[.*\]), reason=(.*)", m[1])
            census.append({"index": int(fields[1]), "path": fields[2], "reason": fields[3]}
                          if fields else {"raw": line})
    return {"decisions": decisions, "loads": len(loads), "dropped": sorted(dropped),
            "census": census, "totals": totals,
            "total_lines": sum("guarded dispatch census total for" in line
                               and re.search(root(harness), line) is not None
                               for line in lines)}


def statuses(checks, pattern=None, description=None, contains=None):
    return [
        check["status"] for check in checks
        if (pattern is None or pattern.search(check["name"]))
        and (description is None or check["description"] == description)
        and (contains is None or contains in (check["description"] or ""))
    ]


def marker_lines(fixture):
    """The 1-based line of each marker in the fixture, which must occur exactly once."""
    lines = fixture.read_text().splitlines()
    markers = {marker for reads in (CONTRACT_READS, CLOSURE_READS, PADDING_READS)
               for marker, _ in reads}
    found = {}
    for marker in markers:
        hits = [index + 1 for index, line in enumerate(lines) if line == marker]
        if len(hits) != 1:
            raise ValueError(f"fixture marker {marker.strip()!r} found {len(hits)} times")
        found[marker] = hits[0]
    return found


def reads_at(checks, lines):
    """The reads of uninitialized memory at the given fixture lines."""
    return [
        {key: check[key] for key in ("name", "status", "description", "line", "column",
                                     "function")}
        for check in checks
        if (check["description"] or "").startswith(READ)
        and (check["file"] or "").endswith(FIXTURE) and check["line"] in lines
    ]


def main():
    out = Path(sys.argv[1])
    lines = marker_lines(Path(sys.argv[2]))
    guarded = sys.argv[3:]
    failures = []
    rows = {}

    def require(condition, arm, harness, reason):
        if not condition:
            failures.append(f"{arm}/{harness}: {reason}")
        return condition

    arms = {}
    for arm in ("parent-candidate", "head-candidate", "head-b", "head-census"):
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        arms[arm] = {
            "exit": int((path / "run.exit").read_text()),
            "trace": stdout + "\n" + stderr,
            "sections": sections(stdout),
        }

    def outcome(arm, harness, reads):
        section = arms[arm]["sections"].get(harness)
        if not require(section is not None, arm, harness, "missing section"):
            return None
        checks = section["checks"]
        return {
            "verdict": section["verdict"],
            "result": statuses(checks, description=RESULT),
            "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
            "reads": reads_at(checks, {lines[marker] for marker, _ in reads}),
        }

    def failing_reads(arm, harness, row, reads, function):
        """Each expected read fails once at its line, in `function`, and nothing else is read
        there."""
        if not row:
            return
        found = row["reads"]
        require(len(found) == len(reads), arm, harness,
                f"expected {len(reads)} upvar reads, found {len(found)}")
        for marker, ty in reads:
            matches = [read for read in found if read["line"] == lines[marker]
                       and read["description"] == f"{READ}{ty}`"]
            require(len(matches) == 1 and matches[0]["status"] == "FAILURE"
                    and function.fullmatch(matches[0]["function"] or ""), arm, harness,
                    f"the read of `{ty}` at line {lines[marker]} must fail once in the closure")

    def no_reads(arm, harness, row):
        if row:
            require(not row["reads"], arm, harness, "an upvar read is still checked")

    def admitted(arm, harness, dropped=()):
        plan = planner(arms[arm]["trace"], harness)
        rows.setdefault(harness, {})[f"{arm}-plan"] = plan
        require([kind for kind, _ in plan["decisions"]] == ["admitted"], arm, harness,
                "guarded target not admitted")
        require(plan["loads"] > 0, arm, harness, "rewritten shim not loaded")
        require(sorted(set(plan["dropped"])) == sorted(dropped), arm, harness,
                "empty drop glue of the dropped types differs")

    def barrier(arm, harness, row, status):
        if row:
            if status == "SUCCESS":
                require(row["shim"] and set(row["shim"]) == {"SUCCESS"}, arm, harness,
                        "shim barrier must hold")
            else:
                require("FAILURE" in row["shim"], arm, harness, "B shim barrier must fail")

    def record(harness, arm, row):
        rows.setdefault(harness, {})[arm] = row
        return row

    for arm in ("parent-candidate", "head-candidate", "head-b"):
        require(arms[arm]["exit"] == 1, arm, "*", "expected failing harnesses")
        for harness in (*guarded, "captures_closure_direct", "captures_padding_direct",
                        "drops_adt_direct"):
            if arm == "head-b" or not harness.endswith("_guarded"):
                require(not planner(arms[arm]["trace"], harness)["decisions"], arm, harness,
                        "planner ran without the selector")

    # The U3 shape. The parent connects the `modifies` tuple to `_1`, so the three upvar reads
    # are checked and fail; HEAD does not, and the harness verifies. B does not reach the
    # contract closures.
    harness = "captures_contract_guarded"
    for arm in ("parent-candidate", "head-candidate"):
        admitted(arm, harness)
        row = record(harness, arm, outcome(arm, harness, CONTRACT_READS))
        barrier(arm, harness, row, "SUCCESS")
        if arm == "parent-candidate":
            failing_reads(arm, harness, row, CONTRACT_READS, CONTRACT_FN)
            if row:
                require(row["verdict"] == "FAILED", arm, harness, "the upvar reads must fail")
        else:
            no_reads(arm, harness, row)
            if row:
                require(row["verdict"] == "SUCCESSFUL", arm, harness, "contract must verify")
    row = record(harness, "head-b", outcome("head-b", harness, CONTRACT_READS))
    barrier("head-b", harness, row, "FAILURE")
    no_reads("head-b", harness, row)

    # The same reads without a contract. B analyzes the direct call and fails on every arm;
    # the guarded call fails on the parent only.
    for arm in ("parent-candidate", "head-candidate", "head-b"):
        direct = "captures_closure_direct"
        row = record(direct, arm, outcome(arm, direct, CLOSURE_READS))
        failing_reads(arm, direct, row, CLOSURE_READS, CLOSURE_FN)
        if row:
            require(row["result"] == ["SUCCESS"], arm, direct, "target result differs")
            require(row["verdict"] == "FAILED", arm, direct, "B must fail on the upvar reads")
    harness = "captures_closure_guarded"
    for arm in ("parent-candidate", "head-candidate"):
        admitted(arm, harness)
        row = record(harness, arm, outcome(arm, harness, CLOSURE_READS))
        barrier(arm, harness, row, "SUCCESS")
        if row:
            require(row["result"] == ["SUCCESS"], arm, harness, "target result differs")
        if arm == "parent-candidate":
            failing_reads(arm, harness, row, CLOSURE_READS, CLOSURE_FN)
            if row:
                require(row["verdict"] == "FAILED", arm, harness, "the upvar reads must fail")
        else:
            no_reads(arm, harness, row)
            if row:
                require(row["verdict"] == "SUCCESSFUL", arm, harness, "target must verify")
    row = record(harness, "head-b", outcome("head-b", harness, CLOSURE_READS))
    barrier("head-b", harness, row, "FAILURE")
    no_reads("head-b", harness, row)

    # An upvar that borrows a padded local: the read fails through the guarded call as through
    # the direct one, on both builds.
    for arm in ("parent-candidate", "head-candidate", "head-b"):
        for harness in ("captures_padding_direct", "captures_padding_guarded"):
            row = record(harness, arm, outcome(arm, harness, PADDING_READS))
            if harness.endswith("_guarded"):
                if arm == "head-b":
                    barrier(arm, harness, row, "FAILURE")
                    continue
                admitted(arm, harness)
                barrier(arm, harness, row, "SUCCESS")
            failing_reads(arm, harness, row, PADDING_READS, PADDING_FN)
            if row:
                require(row["result"] == ["SUCCESS"], arm, harness, "target result differs")
                require(row["verdict"] == "FAILED", arm, harness, "the padded read must fail")

    # Drops with empty glue of a struct with a reference and of two wrappers of a raw pointer,
    # one a union: admitted by the parent's rule, the guarded call equals the direct one.
    for arm in ("parent-candidate", "head-candidate", "head-b"):
        for harness in ("drops_adt_direct", "drops_adt_guarded"):
            row = record(harness, arm, outcome(arm, harness, ()))
            if harness.endswith("_guarded"):
                if arm == "head-b":
                    barrier(arm, harness, row, "FAILURE")
                    continue
                admitted(arm, harness, DROPPED)
                barrier(arm, harness, row, "SUCCESS")
            if row:
                require(row["result"] == ["SUCCESS"], arm, harness, "target result differs")
                require(row["verdict"] == "SUCCESSFUL", arm, harness, "target must verify")

    # The HEAD census admits nothing and leaves no refusal on any guarded harness.
    require(arms["head-census"]["exit"] == 0, "head-census", "*", "codegen-only census failed")
    for harness in guarded:
        plan = planner(arms["head-census"]["trace"], harness)
        rows.setdefault(harness, {})["head-census"] = plan
        decisions = plan["decisions"]
        count = None
        if require(len(decisions) == 1 and decisions[0][0] == "declined", "head-census", harness,
                   "census must decline"):
            match = CENSUS_DECISION.search(decisions[0][1])
            if require(match, "head-census", harness, "decision is not a census"):
                count = int(match[1])
        require(not plan["loads"], "head-census", harness, "census loaded a rewrite")
        require(count == 0 and not plan["census"] and plan["total_lines"] == 1
                and len(plan["totals"]) == 1 and plan["totals"][0]["refusals"] == 0
                and plan["totals"][0]["printed"] == 0, "head-census", harness,
                "expected no refusal")

    summary = {
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "exits": {arm: data["exit"] for arm, data in arms.items()},
        "markers": {marker.strip(): line for marker, line in sorted(lines.items())},
        "harnesses": rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
