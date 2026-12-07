#!/usr/bin/env python3
"""Validate the bounded expected-failure contract for kani-driver lib tests."""
import json
import os
import re
import sys
from pathlib import Path

EXPECTED = {
    "cbmc_output_parser::contract_tests::malformed_result_is_a_read_error",
    "cbmc_output_parser::contract_tests::incomplete_root_or_early_status_is_a_failed_verification",
    "cbmc_output_parser::contract_tests::junk_outside_root_is_a_read_error",
}


def fail(message: str) -> int:
    print(f"CLASSIFICATION=UNEXPECTED: {message}", file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) != 4:
        return fail("usage: classify-libtest.py LANE CARGO_EXIT OUTPUT_FILE")
    lane, exit_text, output_name = sys.argv[1:]
    if lane not in {"base", "fix", "diag"}:
        return fail(f"unknown lane {lane!r}")
    try:
        cargo_exit = int(exit_text)
        output = Path(output_name).read_text(errors="replace")
    except (ValueError, OSError) as exc:
        return fail(str(exc))

    # libtest's final summary must be present and internally coherent.
    summaries = re.findall(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out", output)
    if len(summaries) != 1:
        return fail(f"expected one complete libtest summary, found {len(summaries)}")
    state, passed_s, failed_s, ignored_s, measured_s, filtered_s = summaries[0]
    passed, failed = int(passed_s), int(failed_s)
    if not passed or int(filtered_s):
        return fail("unit suite must run the full test selection with passing tests")

    # Match libtest failure records, not diagnostic text or names in the test listing.
    failed_names = set(re.findall(r"^test (\S+) \.\.\. FAILED$", output, re.MULTILINE))
    if len(failed_names) != failed:
        return fail(f"summary says {failed} failed but found {len(failed_names)} FAILED records")

    report_dir = Path(os.environ.get("REPORT_DIR", "."))
    report_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "lane": lane,
        "cargo_exit": cargo_exit,
        "libtest_summary": {
            "status": state,
            "passed": passed,
            "failed": failed,
            "ignored": int(ignored_s),
            "measured": int(measured_s),
            "filtered_out": int(filtered_s),
        },
        "failed_tests": sorted(failed_names),
        "classification": "UNEXPECTED",
    }

    passed_names = set(re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE))
    if lane in {"fix", "diag"}:
        accepted = cargo_exit == 0 and state == "ok" and failed == 0 and EXPECTED <= passed_names
    else:
        # Cargo exits 101 when a test binary reports failures. No other nonzero
        # status (compile error, signal, invocation failure) is an accepted base result.
        accepted = cargo_exit == 101 and state == "FAILED" and failed_names == EXPECTED
    if not accepted:
        (report_dir / "unit-classification.json").write_text(json.dumps(report, indent=2) + "\n")
        return fail(f"lane={lane}, cargo_exit={cargo_exit}, summary={state}/{failed}, failed={sorted(failed_names)}")

    report["classification"] = "EXPECTED_BASE_FAILURE" if lane == "base" else "PASS"
    (report_dir / "unit-classification.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"CLASSIFICATION={report['classification']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
