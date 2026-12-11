#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the empty drop glue call controls of guarded dispatch.

Arms: `parent-probe` (planner without the call admission, codegen only), `head-candidate`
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
RESULT = "drop glue target result"
SHIM_REFUSAL = "additional shim "
# Admitted targets: the drop glue type and the cover after the call.
ADMITTED = {
    "raw": ("drop_glue::<*const u32>", "raw drop glue returned"),
    "scalar": ("drop_glue::<usize>", "scalar drop glue returned"),
    "select": ("drop_glue::<*const u32>", "select returned"),
}
# Declined targets: the drop glue type named in the refusal.
DECLINED = {
    "dropglue_glue_guarded": "Glue>",
    "dropglue_plain_guarded": "Plain>",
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
    calls = re.findall(rf"empty drop glue call to (.+?), root={root(harness)}", text)
    return decisions, len(loads), sorted(set(calls))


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

    def outcome(arm, harness, cover=None):
        section = arms[arm]["sections"].get(harness)
        if not require(section is not None, arm, harness, "missing section"):
            return None
        checks = section["checks"]
        return {
            "verdict": section["verdict"],
            "result": statuses(checks, description=RESULT),
            "cover": statuses(checks, description=cover) if cover else [],
            "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
        }

    def glue_of(harness):
        for name, (glue, _) in ADMITTED.items():
            if harness == f"dropglue_{name}_guarded":
                return glue
        return DECLINED[harness]

    # The parent planner declines every guarded call at the drop glue shim. Codegen only.
    parent = arms["parent-probe"]
    require(parent["exit"] == 0, "parent-probe", "*", "codegen-only probe failed")
    for harness in guarded:
        decisions, loads, calls = planner(parent["trace"], harness)
        rows.setdefault(harness, {})["parent"] = [f"{kind}{rest}" for kind, rest in decisions]
        require(len(decisions) == 1 and decisions[0][0] == "declined"
                and SHIM_REFUSAL in decisions[0][1] and glue_of(harness) in decisions[0][1],
                "parent-probe", harness, "parent must decline at the drop glue shim")
        require(not calls, "parent-probe", harness, "parent has no call admission")

    candidate = arms["head-candidate"]
    baseline = arms["head-b"]
    require(candidate["exit"] == 1, "head-candidate", "*", "expected failing harnesses")
    require(baseline["exit"] == 1, "head-b", "*", "expected failing harnesses")

    # Empty drop glue of a raw pointer or a scalar: the guarded call behaves as the direct call.
    for name, (glue, cover) in ADMITTED.items():
        direct = f"dropglue_{name}_direct"
        guided = f"dropglue_{name}_guarded"
        pair = [outcome("head-candidate", direct, cover), outcome("head-candidate", guided, cover)]
        b_pair = [outcome("head-b", direct, cover), outcome("head-b", guided, cover)]
        rows.setdefault(direct, {}).update({"head-candidate": pair[0], "head-b": b_pair[0]})
        rows.setdefault(guided, {}).update({"head-candidate": pair[1], "head-b": b_pair[1]})
        for harness, row in zip((direct, guided), pair):
            if row:
                require(row["verdict"] == "SUCCESSFUL", "head-candidate", harness,
                        "target must verify")
                require(row["result"] == ["SUCCESS"], "head-candidate", harness,
                        "target result differs")
                require(row["cover"] == ["SATISFIED"], "head-candidate", harness,
                        "drop glue call did not return")
        if pair[1]:
            require(pair[1]["shim"] and set(pair[1]["shim"]) == {"SUCCESS"}, "head-candidate",
                    guided, "shim barrier must hold")
        decisions, loads, calls = planner(candidate["trace"], guided)
        rows[guided]["head"] = {
            "decisions": [f"{kind}{rest}" for kind, rest in decisions],
            "calls": calls, "loads": loads,
        }
        require([kind for kind, _ in decisions] == ["admitted"], "head-candidate", guided,
                "guarded call not admitted")
        require(loads > 0, "head-candidate", guided, "rewritten shim not loaded")
        require(any(call.endswith(glue) for call in calls), "head-candidate", guided,
                "the empty drop glue call was not logged")
        if b_pair[1]:
            require("FAILURE" in b_pair[1]["shim"], "head-b", guided, "B shim barrier must fail")
        if b_pair[0] and pair[0]:
            require(b_pair[0]["verdict"] == pair[0]["verdict"], "head-b", direct,
                    "direct verdict differs between the arms")
        for harness in (direct, guided):
            require(not planner(baseline["trace"], harness)[0], "head-b", harness,
                    "planner ran without the selector")

    # Drop glue of an ADT, with a Drop impl or empty, stays outside guarded dispatch.
    for harness, glue in DECLINED.items():
        decisions, loads, calls = planner(candidate["trace"], harness)
        row = outcome("head-candidate", harness)
        rows.setdefault(harness, {})["head"] = {
            "decisions": [f"{kind}{rest}" for kind, rest in decisions],
            "calls": calls, "loads": loads, "outcome": row,
        }
        require(len(decisions) == 1 and decisions[0][0] == "declined"
                and SHIM_REFUSAL in decisions[0][1] and glue in decisions[0][1],
                "head-candidate", harness, "must decline at the drop glue shim")
        require(not loads and not calls, "head-candidate", harness, "declined call was admitted")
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
