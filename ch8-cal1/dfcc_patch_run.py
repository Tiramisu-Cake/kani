# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the single-job N10 DFCC patch experiment and publish bounded receipts."""

import argparse
import json
import math
import os
from pathlib import Path
import shutil
import sys
import time

import cost_split_request as split
import cost_split_run as base
import dfcc_patch_evidence as evidence
import dfcc_patch_request as spec
import fallback_request as prior
import goto_binding_run as goto
import request as shared
import run
import tool_attestation

LIMITS = spec.LIMITS
VARIANTS = tuple(spec.PATCHES)
WORKER = Path(__file__).with_name("dfcc_patch_evidence.py").resolve()
SCHEMA = "smallsort-n10-dfcc-patch-receipts-v1"


def disk_snapshot(path, deadline):
    # findmnt reports the mount visible to this job, including a separate runner temp mount.
    output = tool_attestation._run(["findmnt", "--json", "--target", str(path),
                                    "--output", "TARGET,SOURCE,MAJ:MIN"], deadline)
    filesystems = json.loads(output)["filesystems"]
    shared.require(len(filesystems) == 1, "could not bind capture path to a single mount")
    fs = os.statvfs(path)
    return {"path": str(path), "mount": filesystems[0], "device": path.stat().st_dev,
            "available_bytes": fs.f_bavail * fs.f_frsize, "at_monotonic": time.monotonic()}


def admit_capture(path, deadline):
    data = disk_snapshot(path.parent, deadline)
    caps = {"stdout_bytes": LIMITS["cbmc_stdout_bytes"], "stderr_bytes": LIMITS["stderr_bytes"],
            "reserve_bytes": LIMITS["capture_disk_reserve_bytes"]}
    required = sum(caps.values())
    return data | {"capture_path": str(path), "required_bytes": required, "caps": caps,
                   "admitted": data["available_bytes"] >= required}


def new_record(names):
    return {"outcome": "RUNNING", "cleanup_safe": True, "proof_credit": "NONE",
            "phases": {name: {"status": "NOT_RUN"} for name in names}, "files": {}}


def sources(state, std, tool, trigger, deadline):
    path = state / "source.json"
    record = {"trigger": trigger, "machine": run.machine(), "status": "RUNNING"}
    run.dump(path, record)
    try:
        record["std_base"] = shared.identity(std, prior.BASE, deadline=deadline)
        record["kani_patch"] = prior.apply_kani_patch(tool, deadline=deadline)
        record["overlay"] = prior.check_bundle(std, deadline=deadline) | {"status": "APPLICABLE"}
        record["status"] = "COMPLETE"
    except Exception as exc:
        record.update(status="ERROR", error=base.error_text(exc))
        raise
    finally:
        run.dump(path, record)


def executable_identity(path, deadline, *, label="goto-instrument", source_tag=None):
    tool_attestation._executable(path, label)
    before = tool_attestation._hash_file(path, deadline)
    version = tool_attestation._run([str(path), "--version"], deadline, strip=False)
    if source_tag is None:
        tool_attestation._require_release(label, version, prior.CBMC_VERSION)
    else:
        # CMake prints the release and git describe separately. Patches change
        # the index while HEAD stays at the pinned tag.
        release = prior.CBMC_VERSION
        line = tool_attestation._first_line(version)
        if line not in (f"{release} ({source_tag})", f"{release} ({source_tag}-dirty)"):
            raise tool_attestation.AttestationError(f"{label} version mismatch: pin {release}, first line {line[:400]!r}")
    shared.require(tool_attestation._hash_file(path, deadline) == before, "binary changed during version check")
    return before | {"path": str(path), "version": version.strip()}


def build_tools(state, source, deadline):
    path = state / "cbmc-build.json"
    record = new_record(("configure", *VARIANTS))
    record["binaries"] = binaries = {}
    work = state / "build"
    build = work / "cmake"
    env = run.frozen_env(work)
    env["CC"], env["CXX"] = "gcc", "g++"
    deadline = min(deadline, time.monotonic() + LIMITS["build_seconds"] - 60)
    run.dump(path, record)
    try:
        record["source"] = shared.identity(source, spec.CBMC, deadline=deadline, check_submodules=False)
        shared.require(shared.git(source, "rev-parse", f"refs/tags/{spec.TAG}^{{commit}}", deadline=deadline)
                       == spec.CBMC[0], "CBMC tag does not resolve to the pinned commit")
        record["stock_tools"] = {
            label.replace("-", "_"): executable_identity(tool_attestation._binary(label), deadline, label=label)
            for label in ("cbmc", "goto-cc")
        }
        record["compiler"] = {name: tool_attestation._run([env[name], "--version"], deadline).splitlines()[0]
                              for name in ("CC", "CXX")}
        for name, patch in spec.PATCHES.items():
            patch_path = spec.HERE / patch["file"]
            shared.git(source, "apply", "--index", "--check", str(patch_path), deadline=deadline)
            shared.git(source, "apply", "--index", str(patch_path), deadline=deadline)
            shared.require(shared.git(source, "write-tree", deadline=deadline) == patch["tree"]
                           and not shared.git(source, "diff", "--name-only", deadline=deadline),
                           f"{name}: CBMC source differs from the pinned patched tree")
            if name == "timing":
                base.phase(record, path, "configure", ["cmake", "-S", str(source), "-B", str(build),
                           *spec.CMAKE_FLAGS], work, env, deadline, seconds=10 * 60, nominal_kib=LIMITS["build_kib"])
            base.phase(record, path, name, ["cmake", "--build", str(build), "--target", "goto-instrument",
                       "--parallel", str(spec.BUILD_JOBS)], work, env, deadline,
                       seconds=LIMITS["build_seconds"], nominal_kib=LIMITS["build_kib"])
            destination = state / "binaries" / name / "goto-instrument"
            destination.parent.mkdir(parents=True)
            shutil.copy2(build / "bin/goto-instrument", destination)
            binaries[name] = executable_identity(destination, deadline, source_tag=spec.TAG) | {
                "source_tree": patch["tree"], "patch_sha256": patch["sha256"]}
            run.dump(path, record)
        shared.require(binaries["timing"]["sha256"] != binaries["candidate"]["sha256"],
                       "CBMC builds produced the same binary")
        base.cleanup(build, deadline)
        shared.require(not build.exists(), "CBMC build intermediates still occupy runner disk")
        record["outcome"] = "COMPLETE"
    except Exception as exc:
        record.update(outcome="ERROR", error=base.error_text(exc))
        raise
    finally:
        run.dump(path, record)


def checked_binary(binary, deadline):
    path = Path(binary["path"])
    shared.require(base.same_identity(binary, tool_attestation._hash_file(path, deadline)),
                   f"{path}: attested binary changed")
    return path


def measured_intervals(progress, wall_seconds):
    rows = sorted(progress["stages"].items(), key=lambda pair: pair[1]["at_seconds"])
    result = []
    for index, (name, stage) in enumerate(rows):
        next_name, next_stage = rows[index + 1] if index + 1 < len(rows) else (None, None)
        row = {"from": name, "to": next_name, "received_at_seconds": stage["at_seconds"],
               "end_seconds": next_stage["at_seconds"] if next_stage else wall_seconds,
               "samples": stage["samples"], "peak_rss_kib": stage["peak_rss_kib"]}
        if stage["samples"]:
            row.update(first_sample=stage["first_sample"], last_sample=stage["last_sample"],
                       growth_to_peak_kib=stage["peak_rss_kib"] - stage["first_sample"]["rss_kib"])
        result.append(row)
    return result


def dfcc_pass(record, path, name, work, env, deadline, values, request, binary):
    before, output = (Path(values[key]) for key in ("<before>", "<after>"))
    tool = Path(values["<goto-instrument>"])
    shared.require(not output.exists(), "DFCC output path is not empty before launch")
    source = checked_binary(binary, deadline)
    temp = tool.with_name("goto-instrument.next")
    os.link(source, temp)
    os.replace(temp, tool)
    initial_tool = tool_attestation._hash_file(tool, deadline)
    shared.require(base.same_identity(binary, initial_tool), "DFCC executable differs from its build receipt")
    entry = record["variants"][name] = {"status": "RUNNING", "binary": initial_tool | {"path": str(tool),
                                         "version": binary["version"], "source_tree": binary["source_tree"]}}
    entry["at_start"] = goto.file_identity(before, cap=LIMITS["goto_bytes"])
    shared.require(base.same_identity(record["files"]["before"], entry["at_start"]), "DFCC input changed before launch")
    phase_name = "dfcc_" + name
    argv = goto.substitute(request["phase_argv"]["dfcc_loop"], values)
    entry["argv"] = argv
    entry["cwd"] = str(work)
    entry["env_sha256"] = evidence.digest(sorted(env.items()))
    if name == "candidate":
        reference = record["variants"]["timing"]
        shared.require(all(entry[key] == reference[key] for key in ("argv", "cwd", "env_sha256")),
                       "DFCC variants do not share one argv, cwd and environment")
    try:
        base.phase(record, path, phase_name, argv, work, env, deadline, dfcc_observer=True,
                   seconds=LIMITS["dfcc_seconds"], nominal_kib=LIMITS["dfcc_kib"])
    except base.PhaseStopped as exc:
        phase = record["phases"][phase_name]
        entry.update(status="STOPPED", reason=phase.get("primary_stop_reason") or phase.get("stop_reason"),
                     error=base.error_text(exc))
        shared.require(record["cleanup_safe"], "DFCC cleanup was not confirmed")
    finally:
        entry["at_end"] = goto.file_identity(before, cap=LIMITS["goto_bytes"])
        entry["unchanged"] = base.same_identity(entry["at_start"], entry["at_end"])
        entry["binary_unchanged"] = base.same_identity(initial_tool, tool_attestation._hash_file(tool, deadline))
        run.dump(path, record)
        shared.require(entry["unchanged"] and entry["binary_unchanged"], "DFCC input or binary changed")

    phase = record["phases"][phase_name]
    progress = phase.get("dfcc_progress")
    if progress:
        entry["rss_intervals"] = intervals = measured_intervals(progress, phase.get("wall_seconds"))
        sampled = [interval for interval in intervals if interval.get("growth_to_peak_kib", 0) > 0]
        entry["largest_sampled_rise"] = max(sampled, key=lambda interval: interval["growth_to_peak_kib"], default=None)
        entry["markers_usable"] = (progress["stdout_complete"] is True and progress["observer_error"] is None
                                   and progress["memory_observer_error"] is None and phase["sampler_valid"] is True)
    if phase.get("accepted_exit") is True:
        saved = work / (name + ".out")
        os.replace(output, saved)
        entry.update(status="COMPLETE", output=base.snapshot(saved, record, name, True))
    elif output.exists():
        if phase.get("exit_code") == 0:
            entry["unaccepted_output"] = goto.file_identity(output, cap=LIMITS["goto_bytes"])
        else:
            entry["partial_output_bytes"] = output.stat().st_size
        output.unlink()
    run.dump(path, record)


def evidence_phase(record, path, name, work, env, deadline, action, args, seconds, *, worker=WORKER):
    output = work / (name + ".json")
    budget = min(seconds, deadline - time.monotonic()) - 2
    base.phase(record, path, name, [sys.executable, "-B", str(worker), action, str(output), str(budget),
                                   *map(str, args)], work, env, deadline, seconds=seconds)
    base.snapshot(output, record, name, False)
    return base.read_object(output)


def require_file(identity, deadline):
    path = Path(identity["path"])
    shared.require(base.same_identity(identity, tool_attestation._hash_file(path, deadline)),
                   f"{path}: phase input changed")
    return path


def require_regression_cleanup(state, command):
    receipt = base.read_object(state / (command + ".json"))
    shared.require(receipt.get("cleanup_safe") is True and receipt.get("outcome") in ("COMPLETE", "ERROR"),
                   f"{command}: cleanup was not confirmed")


def kani_ready(setup):
    tool = setup.get("tool")
    profiles = setup.get("profiles")
    annotated = profiles.get("annotated") if isinstance(profiles, dict) else None
    return (isinstance(tool, dict) and tool.get("status") == "COMPLETE"
            and isinstance(setup.get("tool_after_build"), dict)
            and isinstance(annotated, dict) and annotated.get("status") in ("READY", "FAILED")
            and annotated.get("cleanup_safe") is True)


def prepare(state, std, tool, request, deadline):
    require_regression_cleanup(state, "cbmc-regressions")
    try:
        base.prepare(state, std, tool, request, deadline, annotated_only=True)
    finally:
        path = state / "setup.json"
        if path.is_file() and kani_ready(base.read_object(path)):
            run.output("kani_ready", "true")


def chain(record, path, work, env, deadline, values, request, scope):
    started = time.monotonic()
    cold = min(deadline, started + LIMITS["chain_cold_seconds"])
    envelope = min(deadline, started + LIMITS["chain_envelope_seconds"])
    record["chain_window"] = {"start_monotonic": started, "cold_deadline": cold, "envelope_deadline": envelope}
    before_tools = record["stock_tools"]
    for name in ("goto_instrument", "cbmc"):
        require_file(before_tools[name], cold)
    candidate = require_file(record["files"]["candidate"], cold)
    values = values | {"<after>": str(candidate)}
    cbmc_error = None
    try:
        for name, output in zip(spec.CHAIN[:3], ("library", "defined", "cbmc-input")):
            base.phase(record, path, name, goto.substitute(request["phase_argv"][name], values), work, env, cold)
            base.snapshot(Path(values[f"<{output}>"]), record, output.replace("-", "_"), True)
        try:
            base.phase(record, path, "cbmc", goto.substitute(request["phase_argv"]["cbmc"], values), work, env, cold,
                       allowed=(0, 10), disk_guard=lambda target: admit_capture(target, cold))
        except base.PhaseStopped as exc:
            cbmc_error = base.error_text(exc)
    finally:
        record["chain_window"]["cold_wall_seconds"] = time.monotonic() - started
    phase = record["phases"]["cbmc"]
    record["cbmc"] = {"verdict": "UNKNOWN", "inventory_status": "NO_CAPTURE", "missing_loop_classes": None,
                      "input": record["files"]["cbmc_input"], "error": cbmc_error}
    shared.require(record["cleanup_safe"], "candidate CBMC cleanup was not confirmed")
    require_file(record["files"]["cbmc_input"], envelope)
    for name in ("goto_instrument", "cbmc"):
        require_file(before_tools[name], envelope)
    source = work / "phases/cbmc/stdout.log"
    if source.is_file():
        code = phase.get("exit_code")
        record["cbmc"]["inventory_status"] = "PROJECTION_PHASE_ERROR"
        run.dump(path, record)
        data = evidence_phase(record, path, "project", work, env, envelope, "cbmc",
                              (source, scope, code if type(code) is int else -1, phase.get("accepted_exit") is True),
                              split.LIMITS["phase_seconds"]["project"])
        record["cbmc"].update(data, stdout_sha256=phase["stdout_sha256"])
    run.dump(path, record)


def measure(state, std, tool, deadline, request):
    path = state / "measurement.json"
    row = request["diagnostic"]
    work = state / "work" / row["id"]
    record = new_record(spec.N10_PHASES) | {"id": row["id"], "source_run": row["source_run"], "cfg": row["cfg"],
                                          "stdlib": row["stdlib"], "variants": {}, "inspection": {},
                                          "comparison": {"status": "NOT_RUN"}, "cbmc": {"verdict": "NOT_RUN"}}
    deadline = min(deadline, time.monotonic() + LIMITS["measure_seconds"] - 60)
    run.dump(path, record)
    try:
        require_regression_cleanup(state, "kani-regressions")
        setup = base.read_object(state / "setup.json")
        shared.require(setup["status"] == "READY" and setup["profiles"]["annotated"]["status"] == "READY"
                       and setup["profiles"]["annotated"]["cleanup_safe"] is True, "annotated setup unavailable")
        built = base.read_object(state / "cbmc-build.json")
        shared.require(built["outcome"] == "COMPLETE" and built["cleanup_safe"] is True, "CBMC builds unavailable")
        binaries = built["binaries"]
        actual = base.attest(tool, deadline, record)
        shared.require(tool_attestation._runtime_identity(actual) == tool_attestation._runtime_identity(setup["tool"]),
                       "stock tools changed after setup")
        record["stock_tools"] = actual["binaries"]
        record["std_before"] = shared.identity(std, row["stdlib"], deadline=deadline)
        (work / "tmp").mkdir(parents=True)
        env = run.frozen_env(work, row["cfg"], jobs=1) | {"TMPDIR": str(work / "tmp")}
        record["env"] = {name: env.get(name) for name in prior.ENV_KEYS}
        shared.require(all(record["env"][k] == v for k, v in row["env"].items()), "annotated environment mismatch")
        base.phase(record, path, "codegen", prior.concrete_argv(row["codegen_argv"], tool=tool, std=std, work=work),
                   work, env, deadline)
        metadata = record["metadata"] = goto.harness_metadata(work, row["source_run"]["selector"])
        harness = record["source_run_resolved_symbol"] = base.validate_metadata(metadata, row)
        base.snapshot(Path(metadata["goto_file"]), record, "symtab", True)
        base.snapshot(Path(metadata["linked"]), record, "linked", True)
        stock = base.tool_paths(setup) | {"<harness>": harness, "<linked>": metadata["linked"]}
        stock.update({f"<{name}>": str(work / (name + ".out"))
                      for name in ("before", "after", "library", "defined", "cbmc-input")})
        base.bind_input(record, path, work, env, deadline, row, stock, request)
        scope = record["binding"]["called"][0]
        sites = record["binding"]["spec_sites"]
        shared.require(len(sites) == 1 and sites[0]["function"] == scope and sites[0]["backward"] is True
                       and sites[0]["on"] == "condition" and sites[0]["clauses"]["#spec_assigns"]["operand_count"] > 0,
                       "the actual N10 latch does not have explicit assigns operands")
        values = stock | {"<goto-instrument>": str(work / "goto-instrument")}
        for name in VARIANTS:
            dfcc_pass(record, path, name, work, env, deadline, values, request, binaries[name])
        if "candidate" in record["files"]:
            try:
                chain(record, path, work, env, deadline, stock, request, scope)
            except Exception as exc:
                record["chain_error"] = base.error_text(exc)
                shared.require(record["cleanup_safe"], "downstream cleanup was not confirmed")
        inspect_outputs(record, path, work, env, deadline, scope)
        attested = base.attest(tool, deadline, record)
        shared.require(tool_attestation._runtime_identity(actual) == tool_attestation._runtime_identity(attested),
                       "stock tools changed during measurement")
        record["std_after"] = shared.identity(std, row["stdlib"], deadline=deadline)
        record["outcome"] = measurement_outcome(record)
        if record["outcome"] != "COMPLETE":
            raise run.RunError("N10 DFCC comparison outcome: " + record["outcome"])
    except Exception as exc:
        if record["outcome"] == "RUNNING":
            record["outcome"] = "ERROR"
        record["error"] = base.error_text(exc)
        raise
    finally:
        run.dump(path, record)
        if record["cleanup_safe"] is True:
            base.cleanup(work, deadline)


def inspect_outputs(record, path, work, env, deadline, scope):
    files = record["files"]
    for name in VARIANTS:
        if name not in files:
            record["inspection"][name] = {"coverage": "NOT_RUN", "missing_loop_classes": None}
            continue
        output = require_file(files[name], deadline)
        try:
            data = evidence_phase(record, path, "inspect_" + name, work, env, deadline,
                                  "inspect", (output, scope), LIMITS["inspect_seconds"])
            shared.require(base.same_identity(files[name], data["input"]), "GOTO inspection input changed")
            record["inspection"][name] = data
        except Exception as exc:
            record["inspection"][name] = {"coverage": "INSPECTION_ERROR", "error": base.error_text(exc),
                                          "missing_loop_classes": None}
            shared.require(record["cleanup_safe"], "GOTO inspection cleanup was not confirmed")
    if not all(name in files for name in VARIANTS):
        record["comparison"] = {"status": "NOT_RUN", "reason": "BOTH_DFCC_OUTPUTS_REQUIRED"}
        return
    pair = {name: files[name] for name in VARIANTS}
    if base.same_identity(*pair.values()):
        record["comparison"] = {"status": "BYTE_IDENTICAL", **pair}
    else:
        data = evidence_phase(record, path, "compare", work, env, deadline, "compare",
                              tuple(pair[name]["path"] for name in VARIANTS), LIMITS["compare_seconds"])
        shared.require(all(base.same_identity(pair[name], data[name]) for name in VARIANTS),
                       "GOTO comparison read a different model")
        record["comparison"] = data


def cbmc_expectation(verdict):
    if verdict in ("SUCCESS", "FAILURE"):
        return "MATCHED" if verdict == spec.N10_EXPECTED_CBMC_VERDICT else "MISMATCH"
    return "NOT_RUN" if verdict == "NOT_RUN" else "UNKNOWN"


def measurement_outcome(record):
    timing, candidate = (record["variants"][name] for name in VARIANTS)
    if timing["status"] != "COMPLETE" and timing.get("reason") not in base.CENSORED:
        return "TIMING_INCOMPLETE"
    if candidate["status"] != "COMPLETE":
        return "CANDIDATE_INCOMPLETE"
    if not all(row.get("markers_usable") is True for row in (timing, candidate)):
        return "TELEMETRY_INCOMPLETE"
    phases = record["phases"]
    before, after = (phases["dfcc_" + name]["dfcc_progress"]["stages"] for name in VARIANTS)
    if ("inference_begin" not in before or "inference_begin" in after or "loop_transform_end" not in after):
        return "MARKER_EXPECTATION_MISMATCH"
    if any(record["inspection"][name]["missing_loop_classes"] != [] for name in VARIANTS if name in record["files"]):
        return "GOTO_SCOPE_OR_PROPERTY_EXPECTATION_MISMATCH"
    if record["comparison"]["status"] == "STRUCTURAL_DIFFERENCE":
        return "GOTO_STRUCTURAL_DIFFERENCE"
    expectation = cbmc_expectation(record["cbmc"]["verdict"])
    if record.get("chain_error") or expectation in ("UNKNOWN", "NOT_RUN"):
        return "CBMC_INCOMPLETE"
    if expectation == "MISMATCH":
        return "CBMC_EXPECTATION_MISMATCH"
    return "COMPLETE"


def terminal_record(source, missing):
    data = base.read_object(source) if source.is_file() else missing
    if data.get("outcome") == "RUNNING":
        data.update(outcome="PARTIAL", reason="INTERRUPTED_BEFORE_TERMINAL_RECEIPT")
    if data.get("status") == "RUNNING":
        data["status"] = "PARTIAL"
    return data


SETUP_RECEIPTS = ("disk", "source", "setup", "cbmc-build", "cbmc-regressions", "kani-regressions", "error")


def finish(state, trigger, deadline):
    records = {"trigger.json": trigger, spec.REQUEST: spec.frozen_request()}
    summaries = {}
    for name in (*SETUP_RECEIPTS, "measurement"):
        member = f"{name}.json"
        records[member] = data = terminal_record(state / member, {"outcome": "NOT_RUN"})
        summaries[name] = data.get("outcome", data.get("status", "ERROR"))
    verdict = records["measurement.json"].get("cbmc", {}).get("verdict", "NOT_RUN")
    records["SUMMARY.json"] = {"schema": SCHEMA, "job_status": os.environ.get("REV2_FALLBACK_JOB_STATUS", "UNKNOWN"),
                               "proof_credit": "NONE", "stages": summaries, "pair": "NOT_RUN",
                               "cbmc_verdict": verdict, "cbmc_expected_verdict": spec.N10_EXPECTED_CBMC_VERDICT,
                               "cbmc_expectation": cbmc_expectation(verdict)}
    publish(state, trigger, deadline, SCHEMA, records)


def publish(state, trigger, deadline, schema, records):
    shared.require(base.read_object(state / "trigger.json") == trigger, "trigger differs from pins receipt")
    artifact = state / "artifact"
    members = {}
    for name, value in records.items():
        target = artifact / name
        run.dump(target, value)
        identity = goto.file_identity(target, cap=LIMITS["member_bytes"])
        members[name] = {key: identity[key] for key in ("sha256", "bytes")}
    shared.require(sum(item["bytes"] for item in members.values()) <= LIMITS["receipt_bytes"],
                   "structured DFCC patch receipts exceed frozen cap")
    run.dump(artifact / "index.json", {"schema": schema, "trigger": trigger, "members": members})
    shared.require(time.monotonic() + LIMITS["upload_seconds"] <= deadline, "no artifact upload window left")


def main(*, package=spec, source_stage=sources, prepare_stage=prepare, measure_stage=measure, finish_stage=finish,
         stage_headroom=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pins", "sources", "prepare", "build", "measure",
                                            "cbmc-regressions", "kani-regressions", "finish"))
    command = parser.parse_args().command
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    state = Path(os.environ[base.STATE_ENV]).resolve(strict=True)
    std, tool, cbmc = (workspace / name for name in ("std", "tool", "cbmc-src"))
    shared.require(state == temp / package.STATE_NAME and package.HERE.parent == workspace / "control"
                   and all(checkout.resolve() == checkout for checkout in (std, tool, cbmc)),
                   "unexpected runner paths")
    shared.require(run.platform_name() == "Linux" and os.environ.get("RUNNER_OS") == "Linux", "Ubuntu is required")
    trigger = prior.check_trigger(expected_tree=os.environ.get(package.TREE_VARIABLE))
    now = time.monotonic()
    epoch = float((state / "epoch").read_text())
    shared.require(math.isfinite(epoch) and 0 < epoch <= now, "invalid job epoch")
    deadlines = {key: epoch + elapsed for key, elapsed in package.boundaries().items()}
    stage = command.replace("-", "_")
    if stage_headroom is not None and stage in ("build", "cbmc_regressions", "kani_regressions"):
        deadlines[stage] = min(deadlines[stage], now + package.LIMITS[stage + "_seconds"] - stage_headroom)
    if command == "pins":
        run.dump(state / "trigger.json", trigger)
        run.output("trigger_admitted", "true")
    try:
        if command == "finish":
            finish_stage(state, trigger, deadlines["finalize"])
            return
        request = package.load()
        if command == "pins":
            captures = state / "work"
            captures.mkdir()
            run.dump(state / "disk.json", {"status": "COMPLETE",
                                          "runner_temp": disk_snapshot(temp, deadlines["init"]),
                                          "capture_root": disk_snapshot(captures, deadlines["init"]),
                                          "workspace": disk_snapshot(workspace, deadlines["init"])})
            run.output("std", prior.BASE[0])
            run.output("tool", prior.STOCK_TOOL[0])
            run.output("cbmc", spec.TAG)
        elif command == "sources":
            source_stage(state, std, tool, trigger, deadlines["init"])
        elif command == "prepare":
            deadline = min(deadlines["prepare"], time.monotonic() + package.LIMITS["prepare_seconds"] - 60)
            prepare_stage(state, std, tool, request, deadline)
        elif command == "build":
            build_tools(state, cbmc, deadlines["build"])
        elif command == "measure":
            measure_stage(state, std, tool, deadlines["measure"], request)
        else:
            import dfcc_patch_regressions as regressions
            regressions.run_group(state, tool, cbmc, command, deadlines[command.replace("-", "_")])
    except Exception as exc:
        error = state / "error.json"
        if not error.is_file():
            run.dump(error, {"stage": command, "message": base.error_text(exc)})
        raise


if __name__ == "__main__":
    main()
