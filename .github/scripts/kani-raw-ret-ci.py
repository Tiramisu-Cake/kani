# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

"""Classify the whole expected suite and check the seven isolated raw-return probes."""

import argparse
from itertools import islice
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
from tempfile import TemporaryDirectory

FIXTURES = Path("tests/expected/function-contract")
TUPLE = "replace_raw_return"
SINGLE = "replace_single_raw_return"
INT_TUPLE = "replace_int_tuple_return"
CONTROL = "replace_may_return_boundary"
DIAGNOSTICS = {
    TUPLE: "`(*const u64, *const u64, *mut u64)` doesn't implement `kani::Arbitrary`",
    SINGLE: "`*mut u64` doesn't implement `kani::Arbitrary`",
}
PROBES = {
    TUPLE: ("check_raw_tuple", "replace_raw_tuple", CONTROL),
    SINGLE: ("check_single_raw_return", SINGLE),
    INT_TUPLE: ("check_int_tuple_return", INT_TUPLE),
}
ICE_OR_SIGNAL = re.compile(
    r"internal compiler error|unexpectedly panicked|\bcompiler panic(?:ked)?\b"
    r"|thread .* panicked at|\bsignal:\s*\d+",
    re.IGNORECASE,
)
COMPILER_EXIT = re.compile(r"kani-compiler exited with status exit status: 101\s*$")
PROPERTY = re.compile(r'^\s*(?:- )?Status: (\w+)\\?\n\s*(?:- )?Description: "([^"\n]+)"', re.M)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def excerpts(output, patterns, limit=10):
    matches = (line[:500] for line in output.splitlines() if any(p.search(line) for p in patterns))
    return "\n".join(islice(matches, limit))


def record(name, lines, report_dir):
    report = "\n".join(lines)
    print(report, flush=True)
    (report_dir / f"{name}.txt").write_text(report + "\n", encoding="utf-8")
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as summary:
        summary.write(f"### {name}\n\n```text\n{report}\n```\n")


def compiler_rejection(fixture, output):
    expected = DIAGNOSTICS[fixture]
    error_lines = [
        line.strip()
        for line in output.splitlines()
        if re.match(r"\s*error(?:\[E\d+\])?:", line)
    ]
    require(any(expected in line for line in error_lines), f"Missing diagnostic: {expected}")
    require(any(COMPILER_EXIT.search(line) for line in output.splitlines()),
            "Missing normal kani-compiler exit 101")
    require("Checking harness " not in output and "VERIFICATION:" not in output,
            "The harness reached verification after the compiler diagnostic")
    unexpected = [
        line for line in error_lines
        if expected not in line
        and not line.startswith("error: aborting due to ")
        and not COMPILER_EXIT.search(line)
    ]
    require(not unexpected, f"Additional compiler errors: {unexpected}")
    return excerpts(output, [
        re.compile(re.escape(expected)),
        re.compile(r"^\s*--> "),
        re.compile(r"AnyModifiesPass::any_body failed"),
        COMPILER_EXIT,
    ])


def expected_suite(lane, report_dir):
    command = [
        "cargo", "run", "-p", "compiletest", "--quiet", "--", "--suite", "expected",
        "--mode", "expected", "function-contract/", "--no-fail-fast", "--timeout", "2400",
    ]
    print(f"+ {shlex.join(command)}", flush=True)
    run = subprocess.run(command, text=True, errors="replace", stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    print(run.stdout, end="", flush=True)
    results = dict(re.findall(
        r"^test \[expected\] expected/(\S+) \.\.\. (ok|FAILED|ignored)\b",
        run.stdout, re.M,
    ))
    failed = sorted(path for path, result in results.items() if result == "FAILED")
    wanted_failed = (
        sorted(f"function-contract/{name}.rs" for name in DIAGNOSTICS) if lane == "base" else []
    )
    lines = [f"compiletest exit={run.returncode}", f"FAILED: {', '.join(failed) or '(empty)'}"]

    try:
        require("Process timed out" not in run.stdout, "A compiletest child timed out")
        require(run.returncode == (1 if wanted_failed else 0), "Unexpected suite exit status")
        result = "FAILED" if wanted_failed else "ok"
        require(re.search(rf"^test result: {result}\. .*?\b{len(wanted_failed)} failed\b",
                          run.stdout, re.M), "Missing or inconsistent compiletest result summary")
        require(failed == wanted_failed, "Unexpected FAILED set")
        for fixture in PROBES:
            name = f"function-contract/{fixture}.rs"
            wanted = "FAILED" if name in wanted_failed else "ok"
            require(results.get(name) == wanted, f"Missing {wanted} result for {name}")
            base = Path("build/tests/expected/function-contract") / fixture / fixture
            output = "\n".join(
                base.with_suffix(suffix).read_text(encoding="utf-8", errors="replace")
                for suffix in (".err", ".out")
            )
            require(not ICE_OR_SIGNAL.search(output), f"ICE, panic or signal in {name}")
            if wanted == "FAILED":
                lines.extend([f"{name} | AnyModifiesPass::any_body | compiler exit 101, before CBMC",
                              compiler_rejection(fixture, output)])
        lines.append("EXPECTED_BASE_FAILURE" if wanted_failed else "PASS")
    except (ValueError, OSError) as error:
        lines.append(f"UNEXPECTED: {error}")
        record("expected function-contract", lines, report_dir)
        return 1
    record("expected function-contract", lines, report_dir)
    return run.returncode


def expected_properties(fixture, selector):
    text = (FIXTURES / f"{fixture}.expected").read_text(encoding="utf-8")
    sections = re.split(r"^Checking harness (\w+)\.\.\.\s*$", text, flags=re.M)
    matches = PROPERTY.findall(dict(zip(sections[1::2], sections[2::2]))[selector])
    require(matches, f"No expected properties for {selector}")
    return matches


def check_verification(output, report, selector, properties, returncode, cbmc_flags):
    data = json.loads(report.read_text(encoding="utf-8"))
    require(data["run_state"] == "COMPLETE", f"JSON run state {data['run_state']}")
    selection = data["harness_selection"]
    require(selection["exact"] and selection["requested_filters"] == [selector]
            and selection["matched_count"] == 1, f"Unexpected harness selection: {selection}")
    require(data["kani_commit"] == os.environ["GITHUB_SHA"] and data["kani_commit_dirty"] is False,
            "JSON Kani build commit differs from clean CI checkout")
    require(data["configuration"]["cbmc_args"] == cbmc_flags, "Unexpected CBMC flags")
    [harness] = data["harnesses"]
    require(harness["name"] == selector and harness["resolved_solver"] == "cadical",
            f"Unexpected harness or solver: {harness['name']}, {harness['resolved_solver']}")
    verdict = "FAILURE" if selector == CONTROL else "SUCCESS"
    require(harness["outcome"] == {"kind": "COMPLETED", "verdict": verdict},
            f"Unexpected verification outcome: {harness['outcome']}")
    require(returncode == (1 if verdict == "FAILURE" else 0), f"Unexpected exit {returncode}")
    observed = set(PROPERTY.findall(output))
    missing = [prop for prop in properties if prop not in observed]
    require(not missing, f"Missing property results: {missing}")

    failures = harness["failed_properties"]
    if selector == CONTROL:
        [failure] = failures
        [description] = [desc for status, desc in properties if status == "FAILURE"]
        require(harness["n_failed"] == 1 and failure["class"] == "assertion"
                and failure["status"] == "FAILURE" and failure["description"] == description
                and failure["trace_available"], f"Unexpected assertion or missing trace: {failure}")
        require(re.search(rf"^\s*\*\* 1 of {harness['checks']['total']} failed\b", output, re.M),
                "Missing 1-of-N non-cover property summary")
        return (
            f"FAILURE {failure['id']} at {failure['file']}:{failure['line']} (trace available)\n"
            f"1 of {harness['checks']['total']} failed\n"
            "The cover for the out-of-bounds tuple is SATISFIED. The failing assertion "
            "requires the in-bounds tuple."
        )
    require(harness["n_failed"] == 0 and not failures, f"Unexpected failed properties: {failures}")
    return verdict


def exact_probes(lane, report_dir):
    lines = []
    all_passed = True
    for fixture, selectors in PROBES.items():
        for selector in selectors:
            output = ""
            try:
                with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
                    report = report_dir / f"{selector}.json"
                    cbmc_flags = ["--object-bits", "12"] if fixture != INT_TUPLE else []
                    if selector == CONTROL and lane == "fix":
                        cbmc_flags.append("--trace")
                    command = [
                        "timeout", "--kill-after=10s", "2400s", "kani", str(FIXTURES / f"{fixture}.rs"),
                        "--harness", selector, "--exact", "-j", "1", "--solver", "cadical",
                        "--output-format", "regular", "--target-dir", temp, "-Zfunction-contracts",
                        "-Zstubbing", "-Zunstable-options", "--no-assert-contracts",
                        "-Z", "export-json", "--export-json", str(report),
                    ]
                    if fixture == TUPLE:
                        command.append("-Zmem-predicates")
                    if cbmc_flags:
                        command.extend(["--cbmc-args", *cbmc_flags])
                    print(f"+ {shlex.join(command)}", flush=True)
                    run = subprocess.run(command, text=True, errors="replace",
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                output = run.stdout
                lines.append(f"{fixture}.rs | {selector} | exit={run.returncode}")
                require(not ICE_OR_SIGNAL.search(output), "ICE, panic or signal")
                require(0 <= run.returncode < 124, f"Timeout/signal/runner error, exit {run.returncode}")
                if lane == "base" and fixture in DIAGNOSTICS and not selector.startswith("check_"):
                    require(run.returncode == 1 and not report.exists(),
                            "Expected Kani driver exit 1 before any verification JSON")
                    lines.extend(["EXPECTED COMPILER REJECTION | AnyModifiesPass::any_body | before CBMC",
                                  compiler_rejection(fixture, output)])
                else:
                    properties = expected_properties(fixture, selector)
                    lines.append(check_verification(output, report, selector, properties,
                                                    run.returncode, cbmc_flags))
                    lines.extend(f"  {status}: {desc}" for status, desc in properties)
            except (ValueError, OSError, KeyError) as error:
                all_passed = False
                lines.append(f"{selector} | UNEXPECTED: {error}")
                detail = excerpts(output, [ICE_OR_SIGNAL, re.compile(r"error|Failed Checks|VERIFICATION", re.I)])
                if detail:
                    lines.append(detail)
    lines.append("PASS" if all_passed else "UNEXPECTED")
    record("exact probes", lines, report_dir)
    return 0 if all_passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("expected", "exact"))
    parser.add_argument("lane", choices=("base", "fix"))
    args = parser.parse_args()
    report_dir = Path(os.environ["RUNNER_TEMP"]) / "kani-raw-ret-report"
    report_dir.mkdir(exist_ok=True)
    check = expected_suite if args.phase == "expected" else exact_probes
    return check(args.lane, report_dir)


if __name__ == "__main__":
    raise SystemExit(main())
