# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

"""Check the result_from expected and parser UI suites for the selected CI lane."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

EXPECTED = (
    "function-contract/result_from_check.rs",
    "function-contract/result_from_replace.rs",
    "function-contract/result_from_unrestricted.rs",
    "function-contract/result_from_order.rs",
    "function-contract/result_from_assert.rs",
)
RAW_RETURN_TESTS = (
    "function-contract/replace_int_tuple_return.rs",
    "function-contract/replace_raw_return.rs",
    "function-contract/replace_single_raw_return.rs",
)
UI_TEST = "function-contracts/result_from_invalid.rs"
TEST_LINE = re.compile(r"^test \[(?:expected|ui)\] (\S+) \.\.\. (ok|FAILED|ignored)\b", re.M)
COMPILER_101 = re.compile(
    r"kani-compiler.*exited with status exit status: 101\s*$", re.M
)
UNKNOWN_MACRO = re.compile(r"could not find `result_from` in `kani`")
COMPILER_CRASH = re.compile(r"internal compiler error|thread .* panicked|stack overflow", re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run_compiletest(suite, selector, build_base):
    command = [
        "cargo", "run", "-p", "compiletest", "--quiet", "--", "--suite", suite,
        "--mode", "expected", selector, "--force-rerun", "--no-fail-fast",
        "--color", "never", "--build-base", str(build_base / suite), "--timeout", "2400",
    ]
    print(f"+ {shlex.join(command)}", flush=True)
    run = subprocess.run(command, text=True, errors="replace", stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    print(run.stdout, end="", flush=True)
    results = {
        path.removeprefix("expected/").removeprefix("ui/"): result
        for path, result in TEST_LINE.findall(run.stdout)
    }
    return run.returncode, run.stdout, results


def fixture_output_path(build_base, suite, name):
    directory = build_base / suite / Path(name).with_suffix("")
    return directory / directory.name


def require_compiler_error(build_base, suite, name):
    artifact = fixture_output_path(build_base, suite, name)
    stdout = artifact.with_suffix(".out").read_text(encoding="utf-8")
    stderr = artifact.with_suffix(".err").read_text(encoding="utf-8")
    captures = stdout + "\n" + stderr
    require(COMPILER_101.search(captures), f"missing native kani-compiler exit 101 in {name}")
    require("Checking harness " not in captures, f"verification unexpectedly started in {name}")
    require(not COMPILER_CRASH.search(captures), f"compiler crashed in {name}")
    return captures


def require_verification_failures(build_base, name, failure):
    artifact = fixture_output_path(build_base, "expected", name)
    output = artifact.with_suffix(".out").read_text(encoding="utf-8")
    failures = re.findall(r"^Failed Checks: (.+)$", output, re.M)
    require(failures == [failure], f"{name} failed checks {failures}; wanted [{failure}]")


def expected_suite(lane, build_base):
    returncode, output, results = run_compiletest(
        "expected", "function-contract/", build_base
    )
    failed = sorted(path for path, result in results.items() if result == "FAILED")
    wanted = sorted(EXPECTED) if lane == "base" else []
    require(returncode == (1 if wanted else 0),
            f"expected suite exit {returncode}; wanted {1 if wanted else 0}")
    require(failed == wanted, f"expected FAILED set {failed}; wanted {wanted}")
    expected_result = "FAILED" if lane == "base" else "ok"
    for name in EXPECTED:
        require(results.get(name) == expected_result,
                f"{name} result {results.get(name)}; wanted {expected_result}")
    for name in RAW_RETURN_TESTS:
        require(results.get(name) == "ok", f"existing raw return regression did not pass: {name}")
    summary = "FAILED" if wanted else "ok"
    require(re.search(rf"^test result: {summary}\. .*?\b{len(wanted)} failed\b", output, re.M),
            "missing/inconsistent expected suite summary")

    if lane == "fix":
        provenance = "result_from: result must have the same object as p"
        require_verification_failures(build_base, "function-contract/result_from_check.rs", provenance)
        require_verification_failures(build_base, "function-contract/result_from_assert.rs", provenance)
        require_verification_failures(
            build_base, "function-contract/result_from_replace.rs", "Replace must always return p.add(1)"
        )
        order_output = fixture_output_path(
            build_base, "expected", "function-contract/result_from_order.rs"
        ).with_suffix(".out")
        fixture_output = order_output.read_text(encoding="utf-8")
        sections = re.split(r"^Checking harness (\w+)\.\.\.\s*$", fixture_output, flags=re.M)
        harness_output = dict(zip(sections[1::2], sections[2::2]))
        description = f'Description: "{provenance}"'
        for harness in ("check_outer", "check_inner"):
            require(harness in harness_output, f"missing {harness} in result_from_order output")
            require(harness_output[harness].count(description) == 1,
                    f"{harness} must report exactly one result_from provenance assertion")
        require("replace_both" in harness_output, "missing replace_both in result_from_order output")
        require(description not in harness_output["replace_both"],
                "Replace must not emit a result_from Check assertion")

    if lane == "base":
        for name in EXPECTED:
            captures = require_compiler_error(build_base, "expected", name)
            require(UNKNOWN_MACRO.search(captures),
                    f"missing unknown result_from macro diagnostic in {name}")
    return {
        "status": "EXPECTED_BASE_FAILURE" if wanted else "PASS",
        "compiletest_exit": returncode,
        "failed_tests": failed,
        **({"kani_compiler_exit": 101} if wanted else {"provenance_asserts_per_check": 1}),
    }


def ui_suite(lane, build_base):
    returncode, output, results = run_compiletest(
        "ui", "function-contracts/result_from_", build_base
    )
    wanted = "FAILED" if lane == "base" else "ok"
    require(returncode == (1 if lane == "base" else 0), f"UI suite exit {returncode}")
    require(results == {UI_TEST: wanted}, f"UI result set {results}; wanted only {UI_TEST}: {wanted}")
    summary = "FAILED" if lane == "base" else "ok"
    require(re.search(rf"^test result: {summary}\. .*?\b{int(lane == 'base')} failed\b", output, re.M),
            "missing/inconsistent UI suite summary")
    captures = require_compiler_error(build_base, "ui", UI_TEST)
    if lane == "base":
        require(UNKNOWN_MACRO.search(captures), "missing unknown result_from macro diagnostic in UI test")
    else:
        require(not UNKNOWN_MACRO.search(captures), "fix UI test reported an unknown result_from macro")
    return {
        "status": "EXPECTED_BASE_FAILURE" if lane == "base" else "PASS",
        "compiletest_exit": returncode,
        "failed_tests": [UI_TEST] if lane == "base" else [],
        "kani_compiler_exit": 101,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=("base", "fix"))
    args = parser.parse_args()
    build_base = Path(os.environ["RUNNER_TEMP"]) / f"kani-result-from-{args.lane}"
    build_base.mkdir(parents=True, exist_ok=True)
    report = Path(os.environ["GITHUB_STEP_SUMMARY"])
    results = {}
    for label, check in (("expected function-contract", expected_suite), ("result_from UI", ui_suite)):
        try:
            results[label] = check(args.lane, build_base)
        except (OSError, ValueError) as error:
            print(f"{label}: UNEXPECTED: {error}", file=sys.stderr, flush=True)
            results[label] = {"status": "UNEXPECTED", "error": str(error)}
    build_base.with_suffix(".json").write_text(
        json.dumps({"lane": args.lane, "suites": results}, indent=2) + "\n", encoding="utf-8"
    )
    with report.open("a", encoding="utf-8") as summary:
        summary.write("## result_from CI checks\n\n")
        for label, result in results.items():
            summary.write(f"- {label}: {result['status']}\n")
    return int(any(result["status"] != "PASS" for result in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
