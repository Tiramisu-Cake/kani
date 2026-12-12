# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the frozen CBMC descriptor roster and the Kani loop-contract slice."""

import os
from pathlib import Path
import re
import shlex
import shutil
import time

import cost_split_run as base
from dfcc_patch_evidence import digest
import dfcc_patch_request as spec
from dfcc_patch_run import (VARIANTS, checked_binary, evidence_phase, kani_ready, new_record, require_file,
                            require_regression_cleanup)
import fallback_request as pins
import request as shared
import run

LIMITS = spec.LIMITS
PROPERTY = re.compile(r"^\[([^\s\]]+)\] (.*): (SUCCESS|FAILURE|UNREACHABLE|UNKNOWN|NOT CHECKED|ERROR)$", re.M)


def regression_result(output, allow_empty=False):
    # Upstream chain.sh uses plain CBMC UI. Keep its raw verdict and every property
    # in a single comparison digest, independent of ANSI and elapsed-time text.
    with output.open("rb") as stream:
        raw = stream.read(LIMITS["stdout_bytes"] + 1)
    shared.require(len(raw) <= LIMITS["stdout_bytes"], f"{output.name}: CBMC regression output exceeds cap")
    text = raw.decode("utf-8")
    props = sorted(PROPERTY.findall(text))
    failures = [row for row in props if row[2] == "FAILURE"]
    counts = re.findall(r"^\*\* (\d+) of (\d+) failed \(\d+ iterations\)$", text, re.M)
    terminal = re.findall(r"^VERIFICATION (SUCCESSFUL|FAILED)$", text, re.M)
    exits = re.findall(r"^EXIT=(\d+)$", text, re.M)
    signals = re.findall(r"^SIGNAL=(\d+)$", text, re.M)
    shared.require(len(exits) == 1 and signals == ["0"] and "TIMEOUT=1" not in text,
                   "regression lacks a clean upstream process exit")
    expected = {"0": ["SUCCESSFUL"], "10": ["FAILED"]}.get(exits[0])
    shared.require((len(props) == len({row[0] for row in props}) and props and terminal == expected
                    and counts == [(str(len(failures)), str(len(props)))])
                   or (allow_empty and not props and not counts and not terminal),
                   "missing, inconsistent or duplicate CBMC regression properties")
    return {"exit": int(exits[0]), "terminal": terminal[0] if terminal else None, "properties": len(props),
            "failures": failures[:16],
            "property_sha256": digest(props) if props else None}


def cbmc_regressions(record, receipt, work, source, env, deadline, stock, binaries):
    def check_source():
        def git(*args):
            return shared.git(source, *args, deadline=deadline)

        shared.require(git("rev-parse", "HEAD") == spec.CBMC[0]
                       and git("write-tree") == spec.PATCHES["candidate"]["tree"]
                       and not git("diff", "--name-only"), "CBMC regression source changed")

    check_source()
    suite = source / "regression/contracts-dfcc"
    goto_cc, cbmc = (require_file(stock[name], deadline) for name in ("goto_cc", "cbmc"))
    record["stock"] = {name: stock[name] for name in ("goto_cc", "cbmc")}
    paths = {name: checked_binary(binaries[name], deadline) for name in VARIANTS}
    env = env | {"TESTPL_JOBS": "1", "TESTPL_COLOR_OUTPUT": "0"}
    record["descriptors"] = results = {}
    for case in spec.CBMC_CASES:
        descriptors = list((suite / case).glob("*.desc"))
        shared.require(len(descriptors) == 1 and descriptors[0].name == "test.desc" and
                       descriptors[0].read_text().splitlines()[0].split()[0] == "CORE",
                       f"{case}: expected one CORE test.desc")
        tests = results[case] = {"descriptor_sha256": shared.sha256(descriptors[0])}
        for variant, binary in paths.items():
            phase = f"{case}-{variant}"
            tests[variant] = {"status": "NOT_RUN"}
            command = shlex.join([str(suite / "chain.sh"), str(goto_cc), str(binary), str(cbmc), "false", "true"])
            argv = ["perl", str(suite.parent / "test.pl"), "-C", "-e", "-p", "-j", "1", "-t",
                    str(LIMITS["cbmc_regression_case_seconds"]), "-s", variant, "-c", command, case]
            try:
                out = base.phase(record, receipt, phase, argv, work, env, deadline, cwd=suite,
                                 seconds=LIMITS["cbmc_regression_case_seconds"] + 15)
                summary = (out / "stdout.log").read_text(errors="replace")
                shared.require(re.findall(r"^  Running .*? \[(OK|FAILED|SKIPPED)\]", summary, re.M) == ["OK"],
                               f"{case}: CORE descriptor did not record exactly one passing test")
                observed = regression_result(suite / case / f"test-{variant}.out",
                                             allow_empty=case == "loop_contracts_reject_inner_loops_without_contracts")
                tests[variant] = {"status": "MATCHED", **observed}
            except (OSError, ValueError, base.PhaseStopped) as exc:
                tests[variant] = {"status": "ERROR", "reason": base.error_text(exc)}
                shared.require(record["cleanup_safe"], f"{phase}: cleanup unverified")
            run.dump(receipt, record)
        a, b = (tests[name] for name in VARIANTS)
        if a.get("properties") and b.get("properties"):
            tests["same_properties"] = a == b
        else:
            tests["same_properties"] = None
    record["isolated"] = isolated_cases(record, receipt, work, suite, env, deadline, goto_cc, paths)
    for name in VARIANTS:
        checked_binary(binaries[name], deadline)
    for name in ("goto_cc", "cbmc"):
        require_file(stock[name], deadline)
    check_source()
    return all(case["timing"]["status"] == case["candidate"]["status"] == "MATCHED"
               and case["same_properties"] is not False for case in results.values())


def isolated_cases(record, receipt, work, suite, env, deadline, goto_cc, paths):
    """Compare models and trigger markers on one common C GOTO per gate case."""
    results = {}
    explicit = (suite / "loop_assigns-04/main.c").read_text()
    inferred = (suite / "invar_check_nested_loops/main.c").read_text()
    latch = "for(int i = 0; i < n; ++i)\n    // clang-format off"
    shared.require(inferred.count(latch) == 1, "mixed fixture construction lost the outer latch")
    mixed = inferred.replace(latch, latch + "\n    __CPROVER_assigns(i, s)")
    for label, source in (("explicit", explicit), ("mixed", mixed), ("inferred", inferred)):
        directory = work / label
        directory.mkdir()
        (directory / "main.c").write_text(source)
        base.phase(record, receipt, f"{label}-goto-cc", [str(goto_cc), "-o", "before.out", "main.c"],
                   work, env, deadline, cwd=directory, seconds=40)
        original = base.snapshot(directory / "before.out", record, f"{label}-before", True)
        models, markers = {}, {}
        for variant, instrument in paths.items():
            output = directory / "after.out"
            out = base.phase(record, receipt, f"{label}-{variant}",
                             [str(instrument), "--dfcc", "main", "--apply-loop-contracts", "before.out", "after.out"],
                             work, env, deadline, cwd=directory, seconds=60)
            require_file(original, deadline)
            saved = directory / f"{variant}.out"
            output.rename(saved)
            models[variant] = base.snapshot(saved, record, f"{label}-{variant}", True)
            lines = (out / "stdout.log").read_text(errors="replace").splitlines()
            markers[variant] = [line.split()[2] for line in lines
                                if re.fullmatch(r"N10 DFCC \w+ main", line)]
        if base.same_identity(*models.values()):
            comparison = {"status": "BYTE_IDENTICAL"}
        else:
            comparison = evidence_phase(record, receipt, f"{label}-compare", work, env, deadline, "compare",
                                        [models[v]["path"] for v in VARIANTS], 60)
            shared.require(all(base.same_identity(models[name], comparison[name]) for name in VARIANTS),
                           f"{label}: regression comparison input changed")
        results[label] = {"input": original, "outputs": models, "markers": markers, "comparison": comparison}
        record["isolated"] = results
        run.dump(receipt, record)
        shared.require(comparison["status"] in ("BYTE_IDENTICAL", "DECODED_MODEL_IDENTICAL")
                       and "inference_begin" in markers["timing"]
                       and all("loop_transform_end" in marks for marks in markers.values())
                       and ("inference_begin" in markers["candidate"]) == (label != "explicit")
                       and ("inference_end" in markers["candidate"]) == (label != "explicit"),
                       f"{label}: DFCC inference gate or model expectation mismatch")
    return results


def kani_regressions(record, receipt, work, tool, env, deadline, stock, binaries):
    record["source_before"] = shared.identity(tool, pins.TOOL, deadline=deadline)
    instrument = checked_binary(binaries["candidate"], deadline)
    runtime_path = os.pathsep.join([str(tool / "scripts"), str(tool / "target/debug"),
                                   str(instrument.parent), env["PATH"]])
    for name, expected in (("goto-instrument", instrument), ("cbmc", require_file(stock["cbmc"], deadline)),
                           ("kani", require_file(stock["launcher"], deadline))):
        actual = shutil.which(name, path=runtime_path)
        shared.require(actual and Path(actual).resolve() == expected.resolve(), f"Kani regression {name} lookup differs")
    record["runtime"] = {"goto_instrument": binaries["candidate"], "cbmc": stock["cbmc"],
                         "kani": {name: stock[name] for name in ("launcher", "kani_driver", "kani_compiler")}}
    src = tool / "tests/expected/loop-contract"
    record["fixtures"] = {name: {ext: shared.sha256(src / (name + "." + ext)) for ext in ("rs", "expected")}
                          for name in spec.KANI_CASES}
    args = [f"[expected] loop-contract/{name}.rs" for name in spec.KANI_CASES]
    # Compiletest is a standalone helper. Its Kani invocations use the existing
    # release build and sysroot via scripts/kani in this same checkout.
    out = base.phase(record, receipt, "compiletest",
                     ["cargo", "run", "--locked", "--release", "-p", "compiletest", "--",
                      "--suite", "expected", "--mode", "expected", "--src-base", str(src),
                      "--build-base", str(work / "tests"), "--timeout", str(LIMITS["kani_regression_case_seconds"]),
                      "--kani-flag=--target-dir", "--kani-flag=" + str(work / "kani-target"),
                      "--no-fail-fast", "--force-rerun", "--color", "never", "--exact", *args],
                     work, env | {"PATH": runtime_path, "RUST_TEST_THREADS": "1", "CARGO_BUILD_JOBS": "2",
                                  "KANI_JOBS": "1"}, deadline, cwd=tool, seconds=LIMITS["kani_regressions_seconds"] - 60,
                     nominal_kib=LIMITS["build_kib"])
    text = (out / "stdout.log").read_text(errors="replace")
    record["run_cases"] = re.findall(r"^test (\[expected\] loop-contract/\S+) \.\.\. ok$", text, re.M)
    checked_binary(binaries["candidate"], deadline)
    for name in ("cbmc", "launcher", "kani_driver", "kani_compiler"):
        require_file(stock[name], deadline)
    record["source_after"] = shared.identity(tool, pins.TOOL, deadline=deadline)
    return sorted(record["run_cases"]) == sorted(args)


def run_group(state, tool, source, command, deadline):
    path = state / (command + ".json")
    record = new_record(())
    work = state / command
    work.mkdir()
    deadline = min(deadline, time.monotonic() + LIMITS[command.replace("-", "_") + "_seconds"] - 60)
    env = run.frozen_env(work, jobs=1)
    run.dump(path, record)
    try:
        build = base.read_object(state / "cbmc-build.json")
        shared.require(build.get("outcome") == "COMPLETE" and build.get("cleanup_safe") is True,
                       "CBMC builds unavailable")
        binaries = build["binaries"]
        if command == "cbmc-regressions":
            result = cbmc_regressions(record, path, work, source, env, deadline, build["stock_tools"], binaries)
        else:
            require_regression_cleanup(state, "cbmc-regressions")
            setup = base.read_object(state / "setup.json")
            shared.require(kani_ready(setup), "attested Kani build or annotated setup cleanup unavailable")
            stock = setup["tool"]["binaries"]
            shared.require(all(base.same_identity(stock[name], build["stock_tools"][name])
                               for name in ("cbmc", "goto_cc")), "stock CBMC tools drifted after the CBMC build")
            result = kani_regressions(record, path, work, tool, env, deadline, stock, binaries)
        shared.require(result, f"{command}: frozen regression expectations were not met")
        record["outcome"] = "COMPLETE"
    except Exception as exc:
        record.update(outcome="ERROR", error=base.error_text(exc))
        raise
    finally:
        run.dump(path, record)
        if record["cleanup_safe"] is True:
            base.cleanup(work, deadline)
