# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

"""Check the function-contract regression suites for the selected CI lane."""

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
    "function-contract/result_from_unrestricted_object_bits_16.rs",
    "function-contract/result_from_order.rs",
    "function-contract/result_from_assert.rs",
    "function-contract/result_from_recursion.rs",
)
RAW_RETURN_TESTS = (
    "function-contract/replace_int_tuple_return.rs",
    "function-contract/replace_raw_return.rs",
    "function-contract/replace_single_raw_return.rs",
)
UI_TEST = "function-contracts/result_from_invalid.rs"
TEST_LINE = re.compile(r"^test \[(expected|kani)\] (\S+) \.\.\. (ok|FAILED|ignored)\b", re.M)
COMPILER_101 = re.compile(
    r"kani-compiler.*exited with status exit status: 101\s*$", re.M
)
UNKNOWN_MACRO = re.compile(
    r"^error(?:\[E0433\])?: (?:could not|cannot) find `result_from` in `kani`$", re.M
)
UNRESOLVED_RESULT_FROM_IMPORT = re.compile(
    r"^error\[E0432\]: unresolved import `kani::result_from`$", re.M
)
UNRESOLVED_UI_CRATE = re.compile(
    r"^error\[E0432\]: unresolved import `kani`$"
    r"|^error\[E0433\]: (?:could not|cannot) find `core` in the crate root$",
    re.M,
)
COMPILER_CRASH = re.compile(r"internal compiler error|thread .* panicked|stack overflow", re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run_compiletest(suite, selector, build_base, mode="expected"):
    command = [
        "cargo", "run", "-p", "compiletest", "--quiet", "--", "--suite", suite,
        "--mode", mode, selector, "--force-rerun", "--no-fail-fast",
        "--color", "never", "--build-base", str(build_base / suite), "--timeout", "2400",
    ]
    print(f"+ {shlex.join(command)}", flush=True)
    run = subprocess.run(command, text=True, errors="replace", stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    print(run.stdout, end="", flush=True)
    prefix = f"{suite}/"
    results = {
        path.removeprefix(prefix): result
        for test_mode, path, result in TEST_LINE.findall(run.stdout)
        if test_mode == mode and path.startswith(prefix)
    }
    return run.returncode, run.stdout, results


def source_inventory(directory):
    return {
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*.rs")
        if path.is_file()
        and path.name[0] not in ".#~"
        and "auxiliary" not in path.relative_to(directory).parts
    }


def require_inventory(results, expected, label):
    observed = set(results)
    require(observed == expected,
            f"{label} inventory mismatch: missing={sorted(expected - observed)}, "
            f"unexpected={sorted(observed - expected)}")


def regular_test_status(relative_path):
    # Keep this in sync with compiletest/src/header.rs::make_test_description.
    return "ignored" if "fixme" in relative_path or "ignore" in relative_path else "ok"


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
    source_dir = Path(__file__).resolve().parents[2] / "tests/expected/function-contract"
    inventory = {f"function-contract/{name}" for name in source_inventory(source_dir)}
    require(set(EXPECTED).issubset(inventory),
            f"expected function-contract inventory is missing required fixtures: "
            f"{sorted(set(EXPECTED) - inventory)}")
    require_inventory(results, inventory, "expected function-contract")
    failed = sorted(path for path, result in results.items() if result == "FAILED")
    wanted = sorted(EXPECTED) if lane == "base" else []
    require(returncode == (1 if wanted else 0),
            f"expected suite exit {returncode}; wanted {1 if wanted else 0}; observed FAILED={failed}")
    require(failed == wanted, f"expected FAILED set {failed}; wanted {wanted}")
    for name in sorted(inventory):
        expected_result = "FAILED" if name in wanted else regular_test_status(name)
        require(results[name] == expected_result,
                f"expected function-contract result for {name}: {results[name]}; wanted {expected_result}")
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
        require_verification_failures(
            build_base, "function-contract/result_from_recursion.rs",
            "result_from: result must have the same object as p",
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
        "ui", "function-contracts/", build_base
    )
    source_dir = Path(__file__).resolve().parents[2] / "tests/ui/function-contracts"
    inventory = {f"function-contracts/{name}" for name in source_inventory(source_dir)}
    require_inventory(results, inventory, "function-contracts UI")
    failed = sorted(name for name, result in results.items() if result == "FAILED")
    wanted_failed = [UI_TEST] if lane == "base" else []
    require(returncode == (1 if wanted_failed else 0),
            f"UI suite exit {returncode}; observed FAILED={failed}")
    require(failed == wanted_failed, f"UI FAILED set {failed}; wanted {wanted_failed}")
    require(results.get(UI_TEST) == ("FAILED" if lane == "base" else "ok"),
            f"{UI_TEST} result {results.get(UI_TEST)}; wanted base failure/fix pass")
    for name in sorted(inventory - {UI_TEST}):
        require(results[name] == "ok", f"unexpected UI result for {name}: {results[name]}")
    summary = "FAILED" if wanted_failed else "ok"
    require(re.search(rf"^test result: {summary}\. .*?\b{len(wanted_failed)} failed\b", output, re.M),
            f"missing/inconsistent UI summary; observed FAILED={failed}")
    captures = require_compiler_error(build_base, "ui", UI_TEST)
    require(not UNRESOLVED_UI_CRATE.search(captures),
            "UI test failed to resolve kani or core in its Rust 2015 crate root")
    if lane == "base":
        require(UNKNOWN_MACRO.search(captures), "missing unknown result_from macro diagnostic in UI test")
        require(UNRESOLVED_RESULT_FROM_IMPORT.search(captures),
                "missing unresolved kani::result_from import diagnostic in UI test")
    else:
        require(not UNKNOWN_MACRO.search(captures), "fix UI test reported an unknown result_from macro")
        require(not UNRESOLVED_RESULT_FROM_IMPORT.search(captures),
                "fix UI test reported an unresolved kani::result_from import")
    return {
        "status": "EXPECTED_BASE_FAILURE" if lane == "base" else "PASS",
        "compiletest_exit": returncode,
        "failed_tests": [UI_TEST] if lane == "base" else [],
        "kani_compiler_exit": 101,
    }


def kani_suite(_lane, build_base):
    returncode, output, results = run_compiletest(
        "kani", "FunctionContracts/", build_base, mode="kani"
    )
    source_dir = Path(__file__).resolve().parents[2] / "tests/kani/FunctionContracts"
    inventory = {f"FunctionContracts/{name}" for name in source_inventory(source_dir)}
    require(any(regular_test_status(name) == "ok" for name in inventory),
            "FunctionContracts source inventory has no active tests")
    require_inventory(results, inventory, "FunctionContracts kani")
    failed = sorted(name for name, result in results.items() if result == "FAILED")
    require(returncode == 0 and not failed,
            f"FunctionContracts kani suite exit {returncode}; observed FAILED={failed}")
    for name in sorted(inventory):
        wanted = regular_test_status(name)
        require(results[name] == wanted,
                f"FunctionContracts kani result for {name}: {results[name]}; wanted {wanted}")
    require(re.search(r"^test result: ok\. .*?\b0 failed\b", output, re.M),
            f"missing/inconsistent FunctionContracts kani summary; observed FAILED={failed}")
    return {
        "status": "PASS",
        "compiletest_exit": returncode,
        "inventory_count": len(inventory),
        "ignored_tests": sorted(name for name, result in results.items() if result == "ignored"),
        "failed_tests": failed,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=("base", "fix"))
    args = parser.parse_args()
    build_base = Path(os.environ["RUNNER_TEMP"]) / f"kani-result-from-{args.lane}"
    build_base.mkdir(parents=True, exist_ok=True)
    report = Path(os.environ["GITHUB_STEP_SUMMARY"])
    results = {}
    for label, check in (
        ("expected function-contract", expected_suite),
        ("function-contract UI", ui_suite),
        ("FunctionContracts kani", kani_suite),
    ):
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
