#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the empty scalar drop controls of guarded dispatch.

Arms: `parent-probe` (planner without the drop admission, codegen only), `head-candidate`
(planner with it, selector set) and `head-b` (same build, selector unset). Each arm directory
holds `stdout.txt`, `stderr.txt` and `run.exit`. The result goes to `summary.json`; the exit
status is non-zero when any required outcome is missing.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
RESULT = "scalar target result"
ENTERED = "scalar target entered"
OPAQUE = "opaque terminator in "
# The generic instance that holds the drop, by harness.
DROPPING = {
    "drop_scalar_guarded_early": "early_return::<usize>",
    "drop_scalar_guarded_late": "early_return::<usize>",
    "drop_raw_guarded": "early_return::<*const u32>",
    "drop_glue_guarded": "Glue",
}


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


def planner(text, harness):
    decisions = re.findall(rf"guarded dispatch (admitted|declined) for {root(harness)}(.*)", text)
    loads = re.findall(rf"points-to loads rewritten shim for {root(harness)}", text)
    drops = re.findall(rf"empty drop glue in (\S+?), root={root(harness)}", text)
    return decisions, len(loads), sorted(set(drops))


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
    for arm in ("parent-probe", "head-candidate", "head-b"):
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        arms[arm] = {
            "exit": int((path / "run.exit").read_text()),
            "trace": stdout + "\n" + stderr,
            "sections": sections(stdout),
        }

    def outcome(arm, harness):
        section = arms[arm]["sections"].get(harness)
        if not require(section is not None, arm, harness, "missing section"):
            return None
        checks = section["checks"]
        return {
            "verdict": section["verdict"],
            "result": statuses(checks, description=RESULT),
            "entered": statuses(checks, description=ENTERED),
            "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
        }

    # The parent planner declines every guarded call at the drop. Codegen only.
    parent = arms["parent-probe"]
    require(parent["exit"] == 0, "parent-probe", "*", "codegen-only probe failed")
    for harness in guarded:
        decisions, loads, drops = planner(parent["trace"], harness)
        rows.setdefault(harness, {})["parent"] = [f"{kind}{rest}" for kind, rest in decisions]
        require(len(decisions) == 1 and decisions[0][0] == "declined"
                and OPAQUE in decisions[0][1] and DROPPING[harness] in decisions[0][1],
                "parent-probe", harness, "parent must decline at the drop")
        require(not drops, "parent-probe", harness, "parent has no drop admission")

    candidate = arms["head-candidate"]
    baseline = arms["head-b"]
    require(candidate["exit"] == 1, "head-candidate", "*", "expected failing harnesses")
    require(baseline["exit"] == 1, "head-b", "*", "expected failing harnesses")

    # The empty scalar drop: the guarded call behaves as the direct call on both paths.
    for side in ("early", "late"):
        direct = f"drop_scalar_direct_{side}"
        guided = f"drop_scalar_guarded_{side}"
        pair = [outcome("head-candidate", direct), outcome("head-candidate", guided)]
        b_pair = [outcome("head-b", direct), outcome("head-b", guided)]
        rows.setdefault(direct, {}).update({"head-candidate": pair[0], "head-b": b_pair[0]})
        rows.setdefault(guided, {}).update({"head-candidate": pair[1], "head-b": b_pair[1]})
        for harness, row in zip((direct, guided), pair):
            if row:
                require(row["verdict"] == "SUCCESSFUL", "head-candidate", harness,
                        "scalar target must verify")
                require(row["result"] == ["SUCCESS"], "head-candidate", harness,
                        "scalar result differs")
                require(row["entered"] == ["SATISFIED"], "head-candidate", harness,
                        "scalar target not entered")
        if pair[1]:
            require(pair[1]["shim"] and set(pair[1]["shim"]) == {"SUCCESS"}, "head-candidate",
                    guided, "shim barrier must hold")
        decisions, loads, drops = planner(candidate["trace"], guided)
        rows[guided]["head"] = {
            "decisions": [f"{kind}{rest}" for kind, rest in decisions],
            "drops": drops, "loads": loads,
        }
        require([kind for kind, _ in decisions] == ["admitted"], "head-candidate", guided,
                "guarded call not admitted")
        require(loads > 0, "head-candidate", guided, "rewritten shim not loaded")
        require(any(name.endswith(DROPPING[guided]) for name in drops), "head-candidate",
                guided, "the empty scalar drop was not logged")
        if b_pair[1]:
            require("FAILURE" in b_pair[1]["shim"], "head-b", guided, "B shim barrier must fail")
        if b_pair[0] and pair[0]:
            require(b_pair[0]["verdict"] == pair[0]["verdict"], "head-b", direct,
                    "direct verdict differs between the arms")
        for harness in (direct, guided):
            require(not planner(baseline["trace"], harness)[0], "head-b", harness,
                    "planner ran without the selector")

    # A raw pointer drop and a drop with glue stay outside guarded dispatch.
    for harness in ("drop_raw_guarded", "drop_glue_guarded"):
        decisions, loads, drops = planner(candidate["trace"], harness)
        row = outcome("head-candidate", harness)
        rows.setdefault(harness, {})["head"] = {
            "decisions": [f"{kind}{rest}" for kind, rest in decisions],
            "drops": drops, "loads": loads, "outcome": row,
        }
        require(len(decisions) == 1 and decisions[0][0] == "declined"
                and OPAQUE in decisions[0][1] and ": drop of " in decisions[0][1]
                and DROPPING[harness] in decisions[0][1],
                "head-candidate", harness, "must decline at the drop and name its type")
        require(not loads, "head-candidate", harness, "declined plan loaded a shim")
        if row:
            require("FAILURE" in row["shim"], "head-candidate", harness,
                    "B shim barrier must fail")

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
