# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the N10 rank gate and full candidate with separately retained receipts."""

import os
from pathlib import Path
import time

import cost_split_run as base
import dfcc_patch_run as patch
import fallback_request as prior
import goto_binding_run as goto
import rank_split_request as spec
import request as shared
import run
import tool_attestation

SCHEMA = "smallsort-n10-rank-split-receipts-v1"
WORKER = Path(__file__).with_name("rank_split_evidence.py").resolve()
PREFLIGHT_RECEIPT = "rank-preflight.json"
PREFLIGHT_FAILURE = "RANK_PREFLIGHT_FAILED"


def sources(state, std, tool, trigger, deadline):
    patch.sources(state, std, tool, trigger, deadline)
    path = state / "source.json"
    record = base.read_object(path)
    try:
        record["rank_overlay"] = spec.import_overlay(std, deadline)
    except Exception as exc:
        record.update(status="ERROR", error=base.error_text(exc))
        raise
    finally:
        run.dump(path, record)


def new_root(row):
    return patch.new_record(row["phase_order"]) | {
        "id": row["id"], "source_run": row["source_run"], "cfg": row["cfg"], "stdlib": row["stdlib"],
        "geometry": {key: row[key] for key in ("rank", "tail_offset", "modifies_len") if key in row},
        "cbmc": {"verdict": "NOT_RUN", "native_verdict": "NOT_RUN", "inventory_status": "NO_CAPTURE"},
        "expected_verdict": row["expected_verdict"],
    }


def skipped(row, reason):
    return new_root(row) | {"outcome": "NOT_RUN", "reason": reason}


def root_environment(record, row, work):
    (work / "tmp").mkdir(parents=True)
    env = run.frozen_env(work, row["cfg"], jobs=1) | {"TMPDIR": str(work / "tmp")}
    record["env"] = {name: env.get(name) for name in prior.ENV_KEYS}
    shared.require(all(record["env"][key] == val for key, val in row["env"].items()), "root environment mismatch")
    return env


def generate_model(record, path, row, std, tool, work, env, deadline):
    base.phase(record, path, "codegen", prior.concrete_argv(row["codegen_argv"], tool=tool, std=std, work=work),
               work, env, deadline, seconds=row["phase_seconds"]["codegen"])
    metadata = record["metadata"] = goto.harness_metadata(work, row["source_run"]["selector"])
    harness = record["source_run_resolved_symbol"] = base.validate_metadata(metadata, row)
    for key in ("goto_file", "linked"):
        base.snapshot(Path(metadata[key]), record, key, True)
    return harness, metadata["linked"]


def preflight_row(request):
    return next(row for row in request["ranks"] if row["id"] == request["rank_preflight"]["id"])


def mark_rank_preflight_failure(state, request):
    for row in request["ranks"]:
        record = new_root(row) | {"outcome": "ERROR", "reason": PREFLIGHT_FAILURE,
                                  "preflight_receipt": PREFLIGHT_RECEIPT}
        run.dump(state / (row["id"] + ".json"), record)


def prepare(state, std, tool, request, deadline):
    limits = request["rank_preflight"]
    patch.prepare(state, std, tool, request, deadline - limits["window_seconds"])
    row = preflight_row(request)
    path = state / PREFLIGHT_RECEIPT
    work = state / "setup" / "rank-preflight"
    record = patch.new_record(("codegen",)) | {key: row[key] for key in ("id", "source_run", "cfg", "stdlib")}
    started = time.monotonic()
    deadline = min(deadline, started + limits["window_seconds"])
    codegen_deadline = deadline - limits["restore_reserve_seconds"]
    run.dump(path, record)
    try:
        record["std_before"] = base.checkout(std, row["stdlib"], codegen_deadline)
        env = root_environment(record, row, work)
        generate_model(record, path, row, std, tool, work, env, codegen_deadline)
        record["std_after"] = shared.identity(std, row["stdlib"], deadline=codegen_deadline)
        record["outcome"] = "COMPLETE"
    except Exception as exc:
        record.update(outcome="ERROR", error=base.error_text(exc))
    if record["cleanup_safe"] is True:
        try:
            record["std_restored"] = base.checkout(std, request["diagnostic"]["stdlib"], deadline)
        except Exception as exc:
            record.update(outcome="ERROR", restore_error=base.error_text(exc))
        base.cleanup(work, deadline)
    record["wall_seconds"] = time.monotonic() - started
    run.dump(path, record)
    if record["outcome"] != "COMPLETE":
        mark_rank_preflight_failure(state, request)
    if record["cleanup_safe"] is not True:
        run.output("rank_preflight_cleanup_unsafe", "true")
        raise run.RunError("rank preflight process cleanup was not confirmed")


def codegen(record, path, row, std, tool, request, work, env, deadline, setup):
    harness, linked = generate_model(record, path, row, std, tool, work, env, deadline)
    values = base.tool_paths(setup) | {"<harness>": harness, "<linked>": linked}
    values.update({f"<{name}>": str(work / (name + ".out"))
                   for name in ("before", "after", "library", "defined", "cbmc-input")})
    if row["expected_has_loop_contracts"]:
        base.bind_input(record, path, work, env, deadline, row, values, request)
        bound = record["binding"]
        scope, = bound["called"]
        sites = bound["spec_sites"]
        shared.require(len(sites) == 1 and sites[0]["function"] == scope and sites[0]["backward"] is True
                       and sites[0]["on"] == "condition" and sites[0]["clauses"]["#spec_assigns"]["operand_count"] > 0,
                       "the actual N10 latch does not have explicit assigns operands")
    else:
        base.phase(record, path, "specialize", goto.substitute(request["phase_argv"]["specialize"], values),
                   work, env, deadline, seconds=row["phase_seconds"]["specialize"])
        before = Path(values["<before>"])
        source = base.snapshot(before, record, "before", True)
        binding = patch.evidence_phase(record, path, "bind", work, env, deadline, "bind", (before, harness),
                                       row["phase_seconds"]["bind"], worker=WORKER)
        shared.require(base.same_identity(source, binding["input"]), "rank binding used a different GOTO input")
        record["binding"] = binding
        scope = None
    return values, scope


def candidate_dfcc(record, path, row, request, work, env, deadline, values, binary, scope):
    tool = patch.checked_binary(binary, deadline)
    source = patch.require_file(record["files"]["before"], deadline)
    shared.require(Path(values["<before>"]) == source, "DFCC input path differs from the binding")
    argv = goto.substitute(request["phase_argv"]["dfcc_loop"], values | {"<goto-instrument>": str(tool)})
    record["dfcc_binary"] = binary
    try:
        base.phase(record, path, "dfcc_loop", argv, work, env, deadline, seconds=row["phase_seconds"]["dfcc_loop"],
                   nominal_kib=spec.LIMITS["dfcc_kib"], dfcc_observer=scope is not None)
    finally:
        patch.require_file(record["files"]["before"], deadline)
        patch.checked_binary(binary, deadline)
    output = Path(values["<after>"])
    receipt = base.snapshot(output, record, "after", True)
    if scope is not None:
        phase = record["phases"]["dfcc_loop"]
        telemetry = phase["dfcc_progress"]
        record["dfcc_intervals"] = patch.measured_intervals(telemetry, phase["wall_seconds"])
        stages = telemetry["stages"]
        shared.require(telemetry["stdout_complete"] is True and telemetry["observer_error"] is None
                       and telemetry["memory_observer_error"] is None and phase["sampler_valid"] is True
                       and "inference_begin" not in stages and "loop_transform_end" in stages,
                       "the candidate did not confirm transformation with explicit assigns")
        data = patch.evidence_phase(record, path, "inspect", work, env, deadline, "inspect", (output, scope),
                                    row["phase_seconds"]["inspect"])
        shared.require(base.same_identity(receipt, data["input"]) and data["missing_loop_classes"] == [],
                       "candidate output lacks the bound loop's required properties")
        record["inspection"] = data


def solve(record, path, row, request, work, env, deadline, values, scope, *, worker=WORKER, project_context=None):
    times = row["phase_seconds"]
    cbmc_deadline = deadline - times["project"] - 5
    for name in ("goto_instrument", "cbmc"):
        patch.require_file(record["stock_tools"][name], cbmc_deadline)
    patch.require_file(record["files"]["after"], cbmc_deadline)
    for name, output in zip(patch.spec.CHAIN[:3], ("library", "defined", "cbmc-input")):
        base.phase(record, path, name, goto.substitute(request["phase_argv"][name], values),
                   work, env, cbmc_deadline, seconds=times[name])
        base.snapshot(Path(values[f"<{output}>"]), record, output.replace("-", "_"), True)
    if scope is not None:
        shared.require(time.monotonic() + times["cbmc"] < cbmc_deadline, "full N10 lacks its 1200 s CBMC window")
    source = work / "phases/cbmc/stdout.log"
    result = record["cbmc"]
    result.update(verdict="UNKNOWN", native_verdict="UNKNOWN", input=record["files"]["cbmc_input"])
    try:
        base.phase(record, path, "cbmc", goto.substitute(request["phase_argv"]["cbmc"], values), work, env,
                   cbmc_deadline, allowed=(0, 10), seconds=times["cbmc"], nominal_kib=spec.LIMITS["dfcc_kib"],
                   disk_guard=lambda target: patch.admit_capture(target, cbmc_deadline))
    except base.PhaseStopped as exc:
        result["error"] = base.error_text(exc)
    phase = record["phases"]["cbmc"]
    run.dump(path, record)
    shared.require(record["cleanup_safe"], "CBMC process cleanup was not confirmed")
    patch.require_file(result["input"], deadline)
    for name in ("goto_instrument", "cbmc"):
        patch.require_file(record["stock_tools"][name], deadline)
    if source.is_file():
        code = phase.get("exit_code")
        result["inventory_status"] = "PROJECTION_PHASE_ERROR"
        run.dump(path, record)
        data = patch.evidence_phase(record, path, "project", work, env, deadline, "cbmc",
                                    (source, row["id"], project_context or scope or "-", code if type(code) is int else -1,
                                     phase.get("accepted_exit") is True), times["project"], worker=worker)
        result.update(data, stdout_sha256=phase["stdout_sha256"])


def execute(state, std, tool, row, request, setup, binary, deadline):
    path = state / (row["id"] + ".json")
    work = state / "work" / row["id"]
    record = new_root(row)
    started = time.monotonic()
    deadline = min(deadline, started + row["window_seconds"])
    run.dump(path, record)
    try:
        record["std_before"] = base.checkout(std, row["stdlib"], deadline)
        env = root_environment(record, row, work)
        record["stock_tools"] = setup["tool"]["binaries"]
        values, scope = codegen(record, path, row, std, tool, request, work, env, deadline, setup)
        candidate_dfcc(record, path, row, request, work, env, deadline, values, binary, scope)
        solve(record, path, row, request, work, env, deadline, values, scope)
        record["std_after"] = shared.identity(std, row["stdlib"], deadline=deadline)
        record["outcome"] = {"SUCCESS": "COMPLETE", "FAILURE": "EXPECTATION_MISMATCH"}.get(
            record["cbmc"]["verdict"], "INCOMPLETE")
    except Exception as exc:
        record.update(outcome="ERROR", error=base.error_text(exc))
    finally:
        record["wall_seconds"] = time.monotonic() - started
        run.dump(path, record)
        if record["cleanup_safe"] is True:
            base.cleanup(work, deadline)
    return record


def schedule(state, request, run_root, *, preflight_ready):
    if not preflight_ready:
        mark_rank_preflight_failure(state, request)
        run_root(request["diagnostic"])
        return False
    roots = request["ranks"]
    pilot_length = len(request["pilot"])
    pilot_ok, safe = True, True
    results = []
    for index, row in enumerate([*roots, request["diagnostic"]]):
        reason = None
        if not safe:
            reason = "PREVIOUS_CLEANUP_UNCONFIRMED"
        elif pilot_length <= index < len(roots) and not pilot_ok:
            reason = "PILOT_DID_NOT_HAVE_THREE_SUCCESSES"
        if reason:
            record = skipped(row, reason)
            run.dump(state / (row["id"] + ".json"), record)
        else:
            record = run_root(row)
        complete = record["outcome"] == "COMPLETE" and record["cbmc"]["verdict"] == "SUCCESS"
        safe = safe and record["cleanup_safe"] is True
        if index < pilot_length:
            pilot_ok = pilot_ok and complete
        results.append(complete)
    return all(results)


def rank_preflight_ready(state, request):
    try:
        record = base.read_object(state / PREFLIGHT_RECEIPT)
    except (OSError, ValueError):
        return False
    shared.require(record.get("cleanup_safe") is not False, "rank preflight process cleanup was not confirmed")
    row = preflight_row(request)
    phases = record.get("phases")
    codegen = phases.get("codegen") if isinstance(phases, dict) else None
    return (record.get("outcome") == "COMPLETE" and record.get("cleanup_safe") is True
            and isinstance(codegen, dict) and codegen.get("accepted_exit") is True
            and all(record.get(key) == row[key] for key in ("id", "source_run", "cfg", "stdlib")))


def measure(state, std, tool, deadline, request):
    deadline = min(deadline, time.monotonic() + spec.LIMITS["measure_seconds"] - spec.ATTESTATION_RESERVE)
    preflight_ready = rank_preflight_ready(state, request)
    patch.require_regression_cleanup(state, "kani-regressions")
    setup = base.read_object(state / "setup.json")
    shared.require(setup["status"] == "READY" and setup["profiles"]["annotated"]["status"] == "READY"
                   and setup["profiles"]["annotated"]["cleanup_safe"] is True, "annotated setup unavailable")
    built = base.read_object(state / "cbmc-build.json")
    shared.require(built["outcome"] == "COMPLETE" and built["cleanup_safe"] is True, "CBMC builds unavailable")
    attestation = {}
    actual = base.attest(tool, deadline, attestation)
    shared.require(tool_attestation._runtime_identity(actual) == tool_attestation._runtime_identity(setup["tool"]),
                   "stock tools changed after setup")
    attestation.update(status="COMPLETE", binaries=actual["binaries"])
    run.dump(state / "measurement-attestation.json", attestation)
    binary = built["binaries"]["candidate"]

    def run_root(row):
        return execute(state, std, tool, row, request, setup, binary, deadline)

    shared.require(schedule(state, request, run_root, preflight_ready=preflight_ready),
                   "N10 roster did not match every expected SUCCESS")


def summarize(record):
    phase, cbmc = record["phases"]["cbmc"], record["cbmc"]
    verdict = cbmc["verdict"]
    return {"id": record["id"], "outcome": record["outcome"], "reason": record.get("reason"),
            "verdict": verdict, "native_verdict": cbmc["native_verdict"],
            "expected_verdict": record["expected_verdict"], "expectation": patch.cbmc_expectation(verdict),
            "cbmc_stop_reason": phase.get("primary_stop_reason") or phase.get("stop_reason"),
            "cbmc_wall_seconds": phase.get("wall_seconds"), "root_wall_seconds": record.get("wall_seconds"),
            "cbmc_peak_rss_kib": phase.get("peak_rss_kib"),
            "root_peak_rss_kib": max((p["peak_rss_kib"] for p in record["phases"].values()
                                     if p.get("peak_rss_kib") is not None), default=None),
            "progress": (cbmc.get("progress") or {}).get("last_phase")}


def finish(state, trigger, deadline):
    request = spec.frozen_request()
    records = {"trigger.json": trigger, spec.REQUEST: request}
    stages = {}
    members = [f"{name}.json" for name in (*patch.SETUP_RECEIPTS, "measurement-attestation")]
    for member in (*members, PREFLIGHT_RECEIPT):
        records[member] = data = patch.terminal_record(state / member, {"outcome": "NOT_RUN"})
        stages[member.removesuffix(".json")] = data.get("outcome", data.get("status", "ERROR"))
    reports = []
    for row in (*request["ranks"], request["diagnostic"]):
        member = row["id"] + ".json"
        records[member] = result = patch.terminal_record(state / member, skipped(row, "ROOT_NOT_STARTED"))
        reports.append(summarize(result))
    records["SUMMARY.json"] = {"schema": SCHEMA, "job_status": os.environ.get("REV2_FALLBACK_JOB_STATUS", "UNKNOWN"),
                               "proof_credit": "NONE", "stages": stages,
                               "pilot": request["pilot"], "roots": reports}
    patch.publish(state, trigger, deadline, SCHEMA, records)


if __name__ == "__main__":
    patch.main(package=spec, source_stage=sources, prepare_stage=prepare, measure_stage=measure, finish_stage=finish)
