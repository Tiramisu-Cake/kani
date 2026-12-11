#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the controls for drops that only call a Drop impl in guarded dispatch.

The padding pair adds a `Drop` impl that writes a padded tuple into a harness local through a
static pointer. Points-to models the drop only in guarded dispatch, so the guarded call must
fail the later `u128` read while the direct call, like B, does not check it: the guarded call
is stricter than the direct one.

Arms: `parent-probe` (planner without the drop admission, codegen only), `head-candidate`
(planner with it, selector set), `head-b` (same build, selector unset) and `head-census` (same
build, selector and refusal census set, codegen only). Each arm directory holds `stdout.txt`,
`stderr.txt` and `run.exit`. The result goes to `summary.json`; the exit status is non-zero
when any required outcome is missing.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
RESULT = "clauseguard target result"
# Admitted targets: the dropped type, the cover after the drop and the depth checks.
ADMITTED = {
    "kani": ("ContractClauseGuard", "kani guard dropped",
             ("clause depth raised", "clause depth restored")),
    "user": ("Guard", "user guard dropped", ("user depth raised", "user depth restored")),
}
OUTER = "clauseguard_outer_guarded"
OPAQUE = "clauseguard_opaque_guarded"
CENSUS = "clauseguard_census_guarded"
# The compiler prints the foreign function with its crate path, for example
# `foreign call guarded_dispatch_clauseguard::clauseguard_opaque_effect`.
FOREIGN = re.compile(r"foreign call (?:\w+::)*clauseguard_opaque_effect(?![\w:])")
PADDING = "padding"
READ = "Undefined Behavior: Reading from an uninitialized pointer of type `u128`"
CENSUS_DECISION = re.compile(r"reason=refusal census: (\d+) refusals, nothing admitted$")


def sections(text):
    """Map each harness to its checks (name, status, description) and verdict."""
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
            check = {"name": match[1], "status": None, "description": None}
            current["checks"].append(check)
        elif check and (match := re.fullmatch(r"\s+- Status: (\S+)", line)):
            check["status"] = match[1]
        elif check and (match := re.fullmatch(r'\s+- Description: "(.*)"?', line)):
            check["description"] = match[1].removesuffix('"')
        elif match := re.fullmatch(r"VERIFICATION:- (\S+)", line):
            current["verdict"] = match[1]
    return result


def root(harness):
    return rf"(?:\w+::)*{re.escape(harness)}(?![\w:])"


def drop_of(name):
    """A refusal at a drop of the ADT `name`, as the planner prints its type."""
    return re.compile(rf'opaque terminator in .*: drop of .*name: "(?:\w+::)*{name}"')


def planner(text, harness):
    lines = text.splitlines()
    decisions = [(m[1], m[2]) for line in lines
                 if (m := re.search(rf"guarded dispatch (admitted|declined) for {root(harness)}(.*)",
                                    line))]
    loads = [line for line in lines
             if re.search(rf"points-to loads rewritten shim for {root(harness)}", line)]
    glue = [m[1] for line in lines
            if (m := re.search(rf"drop impl glue in .+?, root={root(harness)}, .*glue=(.+)$", line))]
    paths = [line for line in lines
             if re.search(rf"guarded dispatch refusal path for {root(harness)}", line)]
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
    return {"decisions": decisions, "loads": len(loads), "glue": sorted(set(glue)),
            "paths": paths, "census": census, "totals": totals,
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


def main():
    out = Path(sys.argv[1])
    guarded = sys.argv[2:]
    failures = []
    rows = {}

    def require(condition, arm, harness, reason):
        if not condition:
            failures.append(f"{arm}/{harness}: {reason}")
        return condition

    arms = {}
    for arm in ("parent-probe", "head-candidate", "head-b", "head-census"):
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        arms[arm] = {
            "exit": int((path / "run.exit").read_text()),
            "trace": stdout + "\n" + stderr,
            "sections": sections(stdout),
        }

    def outcome(arm, harness, cover=None, depth=()):
        section = arms[arm]["sections"].get(harness)
        if not require(section is not None, arm, harness, "missing section"):
            return None
        checks = section["checks"]
        return {
            "verdict": section["verdict"],
            "result": statuses(checks, description=RESULT),
            "cover": statuses(checks, description=cover) if cover else [],
            "depth": {name: statuses(checks, description=name) for name in depth},
            "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
            "read": statuses(checks, contains=READ),
        }

    def declined(plan, arm, harness, reason_ok, what):
        decisions = plan["decisions"]
        return require(len(decisions) == 1 and decisions[0][0] == "declined"
                       and reason_ok(decisions[0][1]), arm, harness, what)

    # The parent planner declines every guarded target at a drop of an ADT. Codegen only.
    parent = arms["parent-probe"]
    require(parent["exit"] == 0, "parent-probe", "*", "codegen-only probe failed")
    parent_types = {f"clauseguard_{name}_guarded": ty for name, (ty, _, _) in ADMITTED.items()}
    parent_types.update({OUTER: "Outer", OPAQUE: "Opaque", CENSUS: "(?:Outer|Opaque)"})
    parent_types[f"clauseguard_{PADDING}_guarded"] = "Spill"
    for harness in guarded:
        plan = planner(parent["trace"], harness)
        rows.setdefault(harness, {})["parent"] = plan
        declined(plan, "parent-probe", harness,
                 lambda reason: drop_of(parent_types[harness]).search(reason),
                 "parent must decline at the drop")
        require(not plan["loads"] and not plan["glue"] and not plan["census"]
                and not plan["totals"], "parent-probe",
                harness, "parent has no drop admission and no census")

    candidate = arms["head-candidate"]
    baseline = arms["head-b"]
    require(candidate["exit"] == 1, "head-candidate", "*", "expected failing harnesses")
    require(baseline["exit"] == 1, "head-b", "*", "expected failing harnesses")

    # A guard that only calls its Drop impl: the guarded call behaves as the direct call, and the
    # drop runs.
    for name, (ty, cover, depth) in ADMITTED.items():
        direct = f"clauseguard_{name}_direct"
        guided = f"clauseguard_{name}_guarded"
        pair = [outcome("head-candidate", direct, cover, depth),
                outcome("head-candidate", guided, cover, depth)]
        b_pair = [outcome("head-b", direct, cover, depth), outcome("head-b", guided, cover, depth)]
        rows.setdefault(direct, {}).update({"head-candidate": pair[0], "head-b": b_pair[0]})
        rows.setdefault(guided, {}).update({"head-candidate": pair[1], "head-b": b_pair[1]})
        for harness, row in zip((direct, guided), pair):
            if row:
                require(row["verdict"] == "SUCCESSFUL", "head-candidate", harness,
                        "target must verify")
                require(row["result"] == ["SUCCESS"], "head-candidate", harness,
                        "target result differs")
                require(row["cover"] == ["SATISFIED"], "head-candidate", harness,
                        "the drop did not return")
                require(all(found == ["SUCCESS"] for found in row["depth"].values()),
                        "head-candidate", harness, "the depth was not raised and restored")
        if pair[1]:
            require(pair[1]["shim"] and set(pair[1]["shim"]) == {"SUCCESS"}, "head-candidate",
                    guided, "shim barrier must hold")
        plan = planner(candidate["trace"], guided)
        rows[guided]["head"] = plan
        require([kind for kind, _ in plan["decisions"]] == ["admitted"], "head-candidate",
                guided, "guarded target not admitted")
        require(plan["loads"] > 0, "head-candidate", guided, "rewritten shim not loaded")
        require(any(re.search(rf"drop_glue::<(?:\w+::)*{ty}>$", glue) for glue in plan["glue"]),
                "head-candidate", guided, "the drop impl glue was not logged")
        if b_pair[1]:
            require("FAILURE" in b_pair[1]["shim"], "head-b", guided, "B shim barrier must fail")
        if b_pair[0] and pair[0]:
            require(b_pair[0]["verdict"] == pair[0]["verdict"], "head-b", direct,
                    "direct verdict differs between the arms")
        for harness in (direct, guided):
            require(not planner(baseline["trace"], harness)["decisions"], "head-b", harness,
                    "planner ran without the selector")

    # A Drop impl that writes a padded tuple into a harness local through a static pointer.
    # Points-to models the drop only in guarded dispatch: the guarded call must fail the later
    # `u128` read, while the direct call, on HEAD as on B, leaves it unchecked or passing. The
    # guarded call is stricter than the direct one.
    direct = f"clauseguard_{PADDING}_direct"
    guided = f"clauseguard_{PADDING}_guarded"
    pair = [outcome("head-candidate", direct), outcome("head-candidate", guided)]
    b_pair = [outcome("head-b", direct), outcome("head-b", guided)]
    rows.setdefault(direct, {}).update({"head-candidate": pair[0], "head-b": b_pair[0]})
    rows.setdefault(guided, {}).update({"head-candidate": pair[1], "head-b": b_pair[1]})
    for arm, row in (("head-candidate", pair[0]), ("head-b", b_pair[0])):
        if row:
            require(row["result"] == ["SUCCESS"], arm, direct, "target result differs")
            require("FAILURE" not in row["read"], arm, direct,
                    "direct call checked the drop's padding write")
            require(row["verdict"] == "SUCCESSFUL", arm, direct, "direct call must verify")
    if pair[1]:
        require(pair[1]["result"] == ["SUCCESS"], "head-candidate", guided,
                "target result differs")
        require("FAILURE" in pair[1]["read"], "head-candidate", guided,
                "guarded call missed the padding written by the Drop impl")
        require(pair[1]["shim"] and set(pair[1]["shim"]) == {"SUCCESS"}, "head-candidate",
                guided, "shim barrier must hold")
        require(pair[1]["verdict"] == "FAILED", "head-candidate", guided,
                "guarded call must fail the read")
    if b_pair[1]:
        require("FAILURE" in b_pair[1]["shim"], "head-b", guided, "B shim barrier must fail")
    plan = planner(candidate["trace"], guided)
    rows[guided]["head"] = plan
    require([kind for kind, _ in plan["decisions"]] == ["admitted"], "head-candidate", guided,
            "guarded target not admitted")
    require(plan["loads"] > 0, "head-candidate", guided, "rewritten shim not loaded")
    require(any(re.search(r"drop_glue::<(?:\w+::)*Spill>$", glue) for glue in plan["glue"]),
            "head-candidate", guided, "the drop impl glue was not logged")
    for harness in (direct, guided):
        require(not planner(baseline["trace"], harness)["decisions"], "head-b", harness,
                "planner ran without the selector")

    # A field with drop glue stays refused at the drop. A Drop impl with a foreign call is
    # entered and refused inside it.
    outer = planner(candidate["trace"], OUTER)
    rows.setdefault(OUTER, {})["head"] = outer
    declined(outer, "head-candidate", OUTER,
             lambda reason: drop_of("Outer").search(reason) and "drop_outer" in reason,
             "must decline at the drop of Outer")
    require(not outer["glue"], "head-candidate", OUTER, "Outer drop was admitted")
    opaque = planner(candidate["trace"], OPAQUE)
    rows.setdefault(OPAQUE, {})["head"] = opaque
    declined(opaque, "head-candidate", OPAQUE, lambda reason: FOREIGN.search(reason),
             "must decline at the foreign call in the Drop impl")
    require(any(re.search(r"drop_glue::<(?:\w+::)*Opaque>$", glue) for glue in opaque["glue"]),
            "head-candidate", OPAQUE, "the Opaque glue was not entered")
    require(len(opaque["paths"]) == 1
            and re.search(r"drop_glue::<(?:\w+::)*Opaque>", opaque["paths"][0])
            and re.search(r"<(?:\w+::)*Opaque as (?:\w+::)*Drop>::drop", opaque["paths"][0]),
            "head-candidate", OPAQUE, "refusal path lacks the glue and the Drop impl")
    census_first = planner(candidate["trace"], CENSUS)
    rows.setdefault(CENSUS, {})["head"] = census_first
    declined(census_first, "head-candidate", CENSUS,
             lambda reason: FOREIGN.search(reason) or drop_of("Outer").search(reason),
             "must decline at its first refusal")
    for harness in (OUTER, OPAQUE, CENSUS):
        plan = rows[harness]["head"]
        require(not plan["loads"] and not plan["census"], "head-candidate", harness,
                "declined target was admitted or listed")
        row = outcome("head-candidate", harness)
        rows[harness]["head-candidate"] = row
        if row:
            require("FAILURE" in row["shim"], "head-candidate", harness,
                    "B shim barrier must fail")

    # The census admits nothing and lists every refusal with its path.
    census = arms["head-census"]
    require(census["exit"] == 0, "head-census", "*", "codegen-only census failed")
    expected = {
        "clauseguard_kani_guarded": [],
        "clauseguard_user_guarded": [],
        f"clauseguard_{PADDING}_guarded": [],
        OUTER: [lambda reason: drop_of("Outer").search(reason)],
        OPAQUE: [lambda reason: FOREIGN.search(reason)],
        CENSUS: [lambda reason: drop_of("Outer").search(reason),
                 lambda reason: FOREIGN.search(reason)],
    }
    for harness in guarded:
        plan = planner(census["trace"], harness)
        rows.setdefault(harness, {})["census"] = plan
        decisions = plan["decisions"]
        count = None
        if require(len(decisions) == 1 and decisions[0][0] == "declined", "head-census", harness,
                   "census must decline"):
            match = CENSUS_DECISION.search(decisions[0][1])
            if require(match, "head-census", harness, "decision is not a census"):
                count = int(match[1])
        require(not plan["loads"], "head-census", harness, "census loaded a rewrite")
        entries = plan["census"]
        require(all("reason" in entry for entry in entries), "head-census", harness,
                "unparsed census line")
        require(count == len(entries) == len(expected[harness]), "head-census", harness,
                f"expected {len(expected[harness])} refusals")
        # Below the line limit every refusal is printed, then one total with the full count.
        require(plan["total_lines"] == 1 and len(plan["totals"]) == 1
                and plan["totals"][0]["refusals"] == count
                and plan["totals"][0]["printed"] == len(entries) < plan["totals"][0]["limit"],
                "head-census", harness, "census total differs from its lines")
        reasons = [entry.get("reason", "") for entry in entries]
        require(all(any(test(reason) for reason in reasons) for test in expected[harness]),
                "head-census", harness, "a refusal is missing from the census")
        require([entry.get("index") for entry in entries] == list(range(len(entries))),
                "head-census", harness, "census indices out of order")
        if harness in (OPAQUE, CENSUS):
            require(any(FOREIGN.search(entry.get("reason", ""))
                        and re.search(r"<(?:\w+::)*Opaque as (?:\w+::)*Drop>::drop",
                                      entry.get("path", ""))
                        for entry in entries), "head-census", harness,
                    "the foreign call lacks the Drop impl in its path")

    summary = {
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "exits": {arm: data["exit"] for arm, data in arms.items()},
        "harnesses": rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
