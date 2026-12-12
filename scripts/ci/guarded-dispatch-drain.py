#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the parent probe, paired HEAD harnesses, selector-off arm and refusal census."""

import json
import re
import runpy
import sys
from pathlib import Path

DIRECT = "drain_unit_direct"
UNIT = "drain_unit_guarded"
NOISY = "drain_noisy_guarded"
ARMS = {"parent-probe": 0, "head-candidate": 1, "head-b": 1, "head-census": 0}
TRY_MAP = r"(?:std|core)::array::<impl .*>::try_map::<.*>"
DRAIN = r'"(?:std|core)::array::drain::Drain"'
REFUSAL = rf"opaque terminator in {TRY_MAP}: drop of .*{DRAIN}"
UNIT_TRY_MAP = TRY_MAP.replace("impl .*", r"impl \[\(\); 4\]")
UNIT_REFUSAL = re.compile(rf", reason=opaque terminator in {UNIT_TRY_MAP}: drop of .*{DRAIN}")
NOISY_REFUSAL = re.compile(rf"^{REFUSAL}.*\bNoisy\b")
ARRAY_DROP = (rf"array drop glue in {TRY_MAP}, root={{root}}, ty=.*{DRAIN}.*"
              r", glue=(?:std|core)::ptr::drop_glue::<.*>$")
UNIT_SLICE = r"empty drop glue call to (?:std|core)::ptr::drop_glue::<\[\(\)\]>, root={root}$"


def check(out):
    # Reuse the wave 3 parsers for regular Kani output and debug traces, including census totals.
    wave3 = runpy.run_path(str(Path(__file__).with_name("guarded-dispatch-wave3.py")))
    sections, planner, statuses = (wave3[key] for key in ("sections", "planner", "statuses"))
    failures, arms = [], {}

    def require(condition, arm, harness, reason):
        if not condition:
            failures.append(f"{arm}/{harness}: {reason}")

    for arm, expected_exit in ARMS.items():
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        exit_code = int((path / "run.exit").read_text())
        require(exit_code == expected_exit, arm, "*", f"exit {exit_code}, expected {expected_exit}")
        lines = [line.strip() for line in (stdout + "\n" + stderr).splitlines()
                 if "DEBUG kani_compiler" in line]
        harnesses = sections(stdout)
        expected_harnesses = {DIRECT, UNIT, NOISY} if arm in ("head-b", "head-candidate") else set()
        require(set(harnesses) == expected_harnesses, arm, "*", "unexpected harness results")

        outcomes = {}
        for harness in (DIRECT, UNIT, NOISY):
            trace = planner(lines, harness, (ARRAY_DROP, UNIT_SLICE))
            section = harnesses.get(harness, {"verdict": None, "checks": []})
            checks = section["checks"]
            outcomes[harness] = {
                "trace": trace,
                "verdict": section["verdict"],
                "result": statuses(checks, description="drain unit result"),
                "cover": statuses(checks, description="drain unit returned"),
                "barrier": statuses(checks, wave3["SHIM"], contains=wave3["FN_PTR_BARRIER"]),
            }
        arms[arm] = {"exit": exit_code, "harnesses": outcomes}

    parent = arms["parent-probe"]["harnesses"][UNIT]["trace"]
    decisions = parent["decisions"]
    require(len(decisions) == 1 and decisions[0][0] == "declined"
            and UNIT_REFUSAL.search(decisions[0][1]) and parent["loads"] == 0,
            "parent-probe", UNIT, "expected refusal at the unit Drain drop")

    candidate = arms["head-candidate"]["harnesses"]
    baseline = arms["head-b"]["harnesses"]
    for arm, results, harnesses in (("head-candidate", candidate, (DIRECT, UNIT)),
                                    ("head-b", baseline, (DIRECT,))):
        for harness in harnesses:
            result = results[harness]
            require((result["verdict"], result["result"], result["cover"])
                    == ("SUCCESSFUL", ["SUCCESS"], ["SATISFIED"]),
                    arm, harness, "expected the same successful result and reachable return")
    trace = candidate[UNIT]["trace"]
    require([decision for decision, _ in trace["decisions"]] == ["admitted"]
            and trace["loads"] > 0 and all(trace["admissions"].values()),
            "head-candidate", UNIT, "missing admission, rewritten shim or unit Drain/slice glue")
    require(set(candidate[UNIT]["barrier"]) == {"SUCCESS"},
            "head-candidate", UNIT, "expected successful guarded barrier")
    trace = candidate[NOISY]["trace"]
    decisions = trace["decisions"]
    require(len(decisions) == 1 and decisions[0][0] == "declined"
            and trace["loads"] == 0 and not trace["admissions"][ARRAY_DROP],
            "head-candidate", NOISY, "expected no admission for Drain with element glue")

    for arm, results, harness in (("head-candidate", candidate, NOISY),
                                  ("head-b", baseline, UNIT), ("head-b", baseline, NOISY)):
        result = results[harness]
        require(result["verdict"] == "FAILED" and "FAILURE" in result["barrier"],
                arm, harness, "expected failing function pointer barrier")
    for harness, result in baseline.items():
        require(not result["trace"]["decisions"] and result["trace"]["loads"] == 0,
                "head-b", harness, "planner active without selector")

    census = arms["head-census"]["harnesses"]
    for harness in (UNIT, NOISY):
        trace = census[harness]["trace"]
        totals = trace["totals"]
        require(len(totals) == trace["total_lines"] == 1 and trace["loads"] == 0
                and trace["decisions"] == [("declined", f", reason=refusal census: "
                                                       f"{totals[0]['refusals']} refusals, nothing admitted")]
                and totals[0]["printed"] == len(trace["census"])
                and all("reason" in entry for entry in trace["census"]),
                "head-census", harness, "invalid refusal census")
    require(census[UNIT]["trace"]["totals"] == [{"refusals": 0, "printed": 0, "limit": 64}],
            "head-census", UNIT, "expected zero refusals")
    require(any(NOISY_REFUSAL.search(entry.get("reason", ""))
                for entry in census[NOISY]["trace"]["census"])
            and not census[NOISY]["trace"]["admissions"][ARRAY_DROP],
            "head-census", NOISY, "expected Noisy Drain drop refusal")
    return {"proof_credit": "NONE", "status": "FAIL" if failures else "PASS",
            "failures": failures, "arms": arms}


if __name__ == "__main__":
    out = Path(sys.argv[1])
    try:
        summary = check(out)
    except (OSError, ValueError) as error:
        summary = {"proof_credit": "NONE", "status": "FAIL", "failures": [str(error)]}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    for failure in summary["failures"]:
        print(failure, file=sys.stderr)
    print(summary["status"])
    sys.exit(summary["status"] != "PASS")
