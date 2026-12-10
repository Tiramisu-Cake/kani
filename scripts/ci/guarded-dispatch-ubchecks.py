#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the paired UbChecks dead-branch controls of guarded dispatch.

Arms: `parent-probe` (planner without the rule, codegen only), `head-candidate` (planner with
the rule, selector set) and `head-b` (same build, selector unset). Each arm directory holds
`stdout.txt`, `stderr.txt` and `run.exit`. The result goes to `summary.json`; the exit status
is non-zero when any required outcome is missing.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
CALLER = re.compile(r"Location::<'_>::caller\.unsupported_construct\.\d+$")
NOUNWIND = re.compile(r"panic_nounwind_fmt::runtime\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
OVERLAP = "memcpy src/dst overlap"
ALIGNED = "`src` must be properly aligned"
UNREACHED = ("UNSATISFIABLE", "UNREACHABLE")
# The toolchain std names the intrinsic `std::intrinsics::caller_location`.
CALLER_REASON = "intrinsics::caller_location"

# Operation, valid or violated side, and the wrapper instance whose UbChecks branch is dead.
PAIRS = {
    "copy": ("std::ptr::copy_nonoverlapping::<u32>", OVERLAP,
             "copy target reaches the copy", "copy target returns after the copy",
             "copy wrote the tail", ("valid", "overlap")),
    "volatile": ("std::ptr::read_volatile::<u32>", ALIGNED,
                 "volatile target reaches the read", "volatile target returns after the read",
                 "volatile read the word", ("aligned", "unaligned")),
}
LIVE = {
    "ubchecks_live_panic_guarded": "located_line",
    "ubchecks_lookalike_guarded": "lookalike_line",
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
    dead = re.findall(rf"dead UbChecks branch in (\S+?), root={root(harness)}", text)
    return decisions, len(loads), sorted(set(dead))


class Report:
    def __init__(self):
        self.failures = []
        self.rows = {}

    def require(self, condition, arm, harness, reason):
        if not condition:
            self.failures.append(f"{arm}/{harness}: {reason}")
        return condition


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
    report = Report()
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

    # The parent planner, before the rule. Codegen only: the solver never runs.
    parent = arms["parent-probe"]
    report.require(parent["exit"] == 0, "parent-probe", "*", "codegen-only probe failed")
    for harness in guarded:
        decisions, loads, dead = planner(parent["trace"], harness)
        row = report.rows.setdefault(harness, {})
        row["parent"] = [f"{kind}{rest}" for kind, rest in decisions]
        report.require(len(decisions) == 1, "parent-probe", harness, "expected one decision")
        report.require(not dead, "parent-probe", harness, "parent has no UbChecks rule")
        if harness.startswith("ubchecks_copy_") or harness in LIVE:
            report.require(
                len(decisions) == 1 and decisions[0][0] == "declined"
                and CALLER_REASON in decisions[0][1],
                "parent-probe", harness, "parent must decline at caller_location")

    candidate = arms["head-candidate"]
    baseline = arms["head-b"]
    report.require(candidate["exit"] == 1, "head-candidate", "*", "expected failing harnesses")
    report.require(baseline["exit"] == 1, "head-b", "*", "expected failing harnesses")
    trace = candidate["trace"]

    for operation, (wrapper, prop, enter, leave, value, sides) in PAIRS.items():
        valid, violated = sides
        for side in sides:
            direct = f"ubchecks_{operation}_direct_{side}"
            guided = f"ubchecks_{operation}_guarded_{side}"
            rows = {}
            for arm, harness in (("head-candidate", direct), ("head-candidate", guided),
                                 ("head-b", direct), ("head-b", guided)):
                section = arms[arm]["sections"].get(harness)
                if not report.require(section is not None, arm, harness, "missing section"):
                    continue
                checks = section["checks"]
                rows[(arm, harness)] = {
                    "verdict": section["verdict"],
                    "operation": statuses(checks, description=prop),
                    "enter": statuses(checks, description=enter),
                    "leave": statuses(checks, description=leave),
                    "value": statuses(checks, description=value),
                    "caller_location": statuses(checks, CALLER),
                    "panic_nounwind_fmt": statuses(checks, NOUNWIND),
                    "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
                }
            for (arm, harness), row in rows.items():
                report.rows.setdefault(harness, {})[arm] = row
            # Native outcomes on the candidate arm, for both the direct and the guarded call.
            for harness in (direct, guided):
                row = rows.get(("head-candidate", harness))
                if row is None:
                    continue
                need = lambda ok, why: report.require(ok, "head-candidate", harness, why)
                need(row["enter"] == ["SATISFIED"], "operation entry not reached")
                if side == valid:
                    need(row["operation"] and set(row["operation"]) == {"SUCCESS"},
                         f"{prop} must hold")
                    need(row["leave"] == ["SATISFIED"], "operation exit not reached")
                    need(row["value"] == ["SUCCESS"], "operation result differs")
                else:
                    # The criterion: the operation's own property fails while the std panic
                    # barriers on the precondition branch are present and hold.
                    need("FAILURE" in row["operation"], f"{prop} must fail")
                    need(row["caller_location"] and set(row["caller_location"]) == {"SUCCESS"},
                         "Location::caller barriers must be present and SUCCESS")
                    need(row["panic_nounwind_fmt"]
                         and set(row["panic_nounwind_fmt"]) == {"SUCCESS"},
                         "panic_nounwind_fmt::runtime barriers must be present and SUCCESS")
                    if operation == "volatile":
                        need(len(row["leave"]) == 1 and row["leave"][0] in UNREACHED,
                             "the alignment assume must cut the exit")
            pair = [rows.get(("head-candidate", direct)), rows.get(("head-candidate", guided))]
            if all(pair):
                for key in ("verdict", "operation", "enter", "leave", "value",
                            "caller_location", "panic_nounwind_fmt"):
                    report.require(pair[0][key] == pair[1][key], "head-candidate", guided,
                                   f"{key} differs from the direct call")
            # The planner admits the guarded call through the dead branch only.
            decisions, loads, dead = planner(trace, guided)
            report.rows.setdefault(guided, {})["head"] = {
                "decisions": [f"{kind}{rest}" for kind, rest in decisions],
                "dead": dead, "loads": loads,
            }
            report.require([kind for kind, _ in decisions] == ["admitted"], "head-candidate",
                           guided, "guarded call not admitted")
            report.require(loads > 0, "head-candidate", guided, "rewritten shim not loaded")
            guarded_row = rows.get(("head-candidate", guided))
            if guarded_row:
                report.require(guarded_row["shim"] and set(guarded_row["shim"]) == {"SUCCESS"},
                               "head-candidate", guided, "shim barrier must hold")
            parent_declined = any(
                CALLER_REASON in entry for entry in report.rows[guided].get("parent", []))
            if operation == "copy" or parent_declined:
                report.require(wrapper in dead, "head-candidate", guided,
                               f"no dead UbChecks branch in {wrapper}")
            # B keeps its barrier on the same build without the selector.
            b_row = rows.get(("head-b", guided))
            if b_row:
                report.require("FAILURE" in b_row["shim"], "head-b", guided,
                               "B shim barrier must fail")
            for harness in (direct, guided):
                report.require(not planner(baseline["trace"], harness)[0], "head-b", harness,
                               "planner ran without the selector")
            b_direct = rows.get(("head-b", direct))
            if b_direct and pair[0]:
                report.require(b_direct["verdict"] == pair[0]["verdict"], "head-b", direct,
                               "direct verdict differs between the arms")

    # Live controls: the caller_location call stays on a branch the rule must keep.
    section = candidate["sections"].get("ubchecks_live_panic_direct")
    if report.require(section is not None, "head-candidate", "ubchecks_live_panic_direct",
                      "missing section"):
        caller = statuses(section["checks"], CALLER)
        report.rows["ubchecks_live_panic_direct"] = {"caller_location": caller}
        report.require("FAILURE" in caller, "head-candidate", "ubchecks_live_panic_direct",
                       "a live Location::caller barrier must fail")
    for harness, target in LIVE.items():
        decisions, loads, dead = planner(trace, harness)
        section = candidate["sections"].get(harness)
        shim = statuses(section["checks"], SHIM, contains=FN_PTR_BARRIER) if section else []
        report.rows.setdefault(harness, {})["head"] = {
            "decisions": [f"{kind}{rest}" for kind, rest in decisions],
            "dead": dead, "loads": loads, "shim": shim,
        }
        report.require(len(decisions) == 1 and decisions[0][0] == "declined"
                       and CALLER_REASON in decisions[0][1], "head-candidate", harness,
                       "must decline at caller_location")
        report.require(not loads, "head-candidate", harness, "declined plan loaded a shim")
        report.require(not any(target in name for name in dead), "head-candidate", harness,
                       "live branch treated as dead")
        report.require("FAILURE" in shim, "head-candidate", harness, "B shim barrier must fail")

    summary = {
        "result": "PASS" if not report.failures else "FAIL",
        "failures": report.failures,
        "exits": {arm: data["exit"] for arm, data in arms.items()},
        "harnesses": report.rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not report.failures else 1


if __name__ == "__main__":
    sys.exit(main())
