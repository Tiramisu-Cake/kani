# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Preflight and run the ordered composite roots with binary-bound receipts."""

from functools import partial
from math import fsum
import os
from pathlib import Path
import time

import composite_request as spec
import cost_split_run as base
import dfcc_patch_run as patch
import fallback_request as prior
import goto_binding_run as goto
import rank_split_run as rank
import request as shared
import run
import tool_attestation

SCHEMA = "smallsort-n13-n16-composite-receipts-v1"
WORKER = Path(__file__).with_name("composite_evidence.py").resolve()
MODEL_KEYS = ("id", "source_run", "cfg", "stdlib")


def sources(state, std, tool, trigger, deadline):
    patch.sources(state, std, tool, trigger, deadline)
    path = state / "source.json"
    receipt = base.read_object(path)
    try:
        receipt["rank_overlay"], receipt["composite_overlay"] = spec.import_overlay(std, deadline)
    except Exception as exc:
        receipt.update(status="ERROR", error=base.error_text(exc))
        raise
    finally:
        run.dump(path, receipt)


def validate_metadata(metadata, row):
    attrs, contract = metadata["attributes"], metadata["contract"]
    if row["kind"] == "check":
        shared.require(attrs["kind"] == {"ProofForContract": {"target_fn": row["check"]}}
                       and attrs["verified_stubs"] == [] and attrs["stubs"] == [],
                       "metadata does not identify the exact Check target")
        shared.require(isinstance(contract, dict) and set(contract) == {"contracted_function_name", "recursion_tracker"}
                       and isinstance(contract["contracted_function_name"], str)
                       and bool(contract["contracted_function_name"]) and contract["recursion_tracker"] is None,
                       "Kani did not attach a nonrecursive modifies wrapper")
        # Reuse the metadata selector, path, unwind and symbol validation for ordinary roots.
        metadata = metadata | {"contract": None, "attributes": attrs | {"kind": "Proof"}}
    return base.validate_metadata(metadata, row)


def model_path(state, row):
    return state / "models" / (row["id"] + ".out")


def receipt_path(state, row):
    return state / "preflight" / (row["id"] + ".json")


def preflight(state, std, tool, row, deadline):
    work = state / "setup" / row["id"]
    path = receipt_path(state, row)
    record = patch.new_record(("codegen",)) | {key: row[key] for key in MODEL_KEYS}
    started = time.monotonic()
    deadline = min(deadline, started + spec.PREFLIGHT_SLOT)
    run.dump(path, record)
    try:
        record["std_before"] = shared.identity(std, row["stdlib"], deadline=deadline)
        env = rank.root_environment(record, row, work)
        argv = prior.concrete_argv(row["codegen_argv"], tool=tool, std=std, work=work)
        base.phase(record, path, "codegen", argv, work, env, deadline - 4, seconds=spec.CODEGEN_SECONDS)
        meta = record["metadata"] = goto.harness_metadata(work, row["source_run"]["selector"])
        record["source_run_resolved_symbol"] = validate_metadata(meta, row)
        base.snapshot(Path(meta["goto_file"]), record, "goto_file", True)
        original = base.snapshot(Path(meta["linked"]), record, "linked", True)
        record["std_after"] = shared.identity(std, row["stdlib"], deadline=deadline)
        retained = model_path(state, row)
        Path(meta["linked"]).rename(retained)
        bound = base.snapshot(retained, record, "retained_model", True)
        shared.require(base.same_identity(original, bound), "retained model differs from codegen output")
        record["outcome"] = "COMPLETE"
    except Exception as exc:
        record.update(outcome="ERROR", error=base.error_text(exc))
    finally:
        record["wall_seconds"] = time.monotonic() - started
        run.dump(path, record)
        if record["cleanup_safe"] is True:
            base.cleanup(work, deadline)
    return record


def prepare(state, std, tool, request, deadline, *, stage):
    setup_deadline = min(deadline, time.monotonic() + request["preflight"]["kani_setup_seconds"])
    patch.prepare(state, std, tool, request, setup_deadline)
    journal = state / "composite-preflight.json"
    rows = request["stages"][stage]
    statuses = dict.fromkeys((row["id"] for row in rows), "NOT_RUN")
    (state / "models").mkdir()
    base.checkout(std, spec.STDLIB, deadline)
    safe = True
    try:
        for row in rows:
            result = preflight(state, std, tool, row, deadline)
            statuses[row["id"]] = result["outcome"]
            safe = result["cleanup_safe"] is True
            if not safe:
                run.output("composite_preflight_cleanup_unsafe", "true")
                break
    finally:
        run.dump(journal, {"outcome": "COMPLETE" if all(s == "COMPLETE" for s in statuses.values()) else "ERROR",
                           "cleanup_safe": safe, "roots": statuses})
    shared.require(safe, "composite codegen cleanup was not confirmed")


def load_model(state, row, deadline):
    receipt = base.read_object(receipt_path(state, row))
    shared.require(receipt.get("outcome") == "COMPLETE" and receipt.get("cleanup_safe") is True
                   and all(receipt.get(key) == row[key] for key in MODEL_KEYS),
                   "missing, incomplete or foreign preflight model")
    codegen = receipt["phases"]["codegen"]
    shared.require(codegen.get("accepted_exit") is True and type(codegen.get("exit_code")) is int
                   and codegen["exit_code"] == 0, "preflight codegen did not succeed")
    metadata = receipt["metadata"]
    harness = validate_metadata(metadata, row)
    shared.require(harness == receipt["source_run_resolved_symbol"], "preflight harness identity changed")
    identities = receipt["files"]
    retained = identities["retained_model"]
    shared.require(base.same_identity(identities["linked"], retained) and retained["path"] == str(model_path(state, row)),
                   "preflight model is not the same retained codegen output")
    return receipt, harness, patch.require_file(retained, deadline)


def bind(record, path, row, request, work, env, deadline, values, harness, contracted):
    times = row["phase_seconds"]
    base.phase(record, path, "specialize", goto.substitute(request["phase_argv"]["specialize"], values),
               work, env, deadline, seconds=times["specialize"])
    before = Path(values["<before>"])
    source = base.snapshot(before, record, "before", True)
    try:
        data = patch.evidence_phase(record, path, "bind", work, env, deadline, "bind",
                                    (before, harness, row["id"], contracted), times["bind"], worker=WORKER)
    except base.PhaseStopped:
        output = work / "bind.json"
        if output.is_file():
            try:
                identity = goto.file_identity(output, cap=spec.BIND_DIAGNOSTIC_BYTES)
                diagnostic = base.read_object(output)
                observed = diagnostic.get("input")
                shared.require(diagnostic.get("status") == "REJECTED" and isinstance(observed, dict)
                               and base.same_identity(source, observed), "bind diagnostic has another GOTO input")
                record["files"]["bind_diagnostic"] = identity
                record["binding_diagnostic"] = diagnostic
            except Exception as exc:
                record["binding_diagnostic_error"] = base.error_text(exc)
        raise
    shared.require(base.same_identity(source, data["input"]), "GOTO binding used another specialized model")
    record["binding"] = data


def instrument(record, path, row, request, work, env, deadline, values, binary, harness, contracted):
    times = row["phase_seconds"]
    before = patch.require_file(record["files"]["before"], deadline)
    if row["rank"] is None:
        record["files"]["after"] = record["files"]["before"]
        return
    tool = patch.checked_binary(binary, deadline)
    record["dfcc_binary"] = binary
    after = Path(values["<after>"])
    if row["kind"] == "check":
        argv = [str(tool), "--dfcc", harness, "--no-malloc-may-fail",
                "--enforce-contract", contracted, str(before), str(after)]
    else:
        argv = goto.substitute(request["phase_argv"]["dfcc_loop"], values | {"<goto-instrument>": str(tool)})
    try:
        base.phase(record, path, "dfcc_loop", argv, work, env, deadline, seconds=times["dfcc_loop"],
                   nominal_kib=spec.LIMITS["dfcc_kib"])
    finally:
        patch.require_file(record["files"]["before"], deadline)
        patch.checked_binary(binary, deadline)
    source = base.snapshot(after, record, "after", True)
    if row["kind"] == "check":
        data = patch.evidence_phase(record, path, "inspect", work, env, deadline, "frame",
                                    (after, harness, contracted), times["inspect"], worker=WORKER)
        shared.require(base.same_identity(source, data["input"]), "frame inspection used another DFCC output")
        record["check_frame"] = data


def execute(state, row, request, setup, binary, deadline):
    path = state / (row["id"] + ".json")
    work = state / "work" / row["id"]
    record = rank.new_root(row)
    started = time.monotonic()
    deadline = min(deadline, started + row["window_seconds"])
    run.dump(path, record)
    try:
        preflight_receipt, harness, linked = load_model(state, row, deadline)
        record["preflight"] = goto.file_identity(receipt_path(state, row))
        record["source_run_resolved_symbol"] = harness
        record["files"]["linked"] = preflight_receipt["files"]["retained_model"]
        contract = preflight_receipt["metadata"]["contract"]
        contracted = contract["contracted_function_name"] if contract else "-"
        record["contract"] = contract
        env = rank.root_environment(record, row, work)
        record["stock_tools"] = setup["tool"]["binaries"]
        values = base.tool_paths(setup) | {"<harness>": harness, "<linked>": str(linked)}
        values.update({f"<{name}>": str(work / (name + ".out"))
                       for name in ("before", "after", "library", "defined", "cbmc-input")})
        bind(record, path, row, request, work, env, deadline, values, harness, contracted)
        patch.require_file(record["files"]["linked"], deadline)
        instrument(record, path, row, request, work, env, deadline, values, binary, harness, contracted)
        if row["rank"] is None:
            values["<after>"] = values["<before>"]
        rank.solve(record, path, row, request, work, env, deadline, values, None, worker=WORKER,
                   project_context=str(work / "inspect.json") if row["kind"] == "check" else "-")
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


def successful(record):
    return (record.get("outcome") == "COMPLETE" and record.get("cleanup_safe") is True
            and isinstance(record.get("cbmc"), dict) and record["cbmc"].get("verdict") == "SUCCESS")


def schedule(state, rows, execute_root):
    safe = True
    results = {}
    for row in rows:
        reason = None
        check_id = row["id"].removesuffix("-replace") + "-check"
        if not safe:
            reason = "PREVIOUS_CLEANUP_UNCONFIRMED"
        elif row["kind"] == "replace" and not successful(results[check_id]):
            reason = "LITERAL_CHECK_DID_NOT_SUCCEED"
        if reason:
            record = rank.skipped(row, reason)
            run.dump(state / (row["id"] + ".json"), record)
        else:
            record = execute_root(row)
            if row["kind"] == "replace":
                check_receipt = state / (check_id + ".json")
                record["paired_check"] = goto.file_identity(check_receipt)
                run.dump(state / (row["id"] + ".json"), record)
        results[row["id"]] = record
        safe = safe and record.get("cleanup_safe") is True
    return all(map(successful, results.values()))


def measure(state, std, tool, deadline, request, *, stage):
    started = time.monotonic()
    deadline = min(deadline, started + spec.LIMITS["measure_seconds"] - spec.STEP_HEADROOM)
    pre_attestation = min(deadline, started + spec.ATTESTATION_RESERVE)
    roots_deadline = deadline - spec.ATTESTATION_RESERVE
    rows = request["stages"][stage]
    prepared = base.read_object(state / "composite-preflight.json")
    statuses = prepared.get("roots")
    shared.require(prepared.get("cleanup_safe") is True and prepared.get("outcome") in ("COMPLETE", "ERROR")
                   and isinstance(statuses, dict) and set(statuses) == {row["id"] for row in rows}
                   and all(s in ("COMPLETE", "ERROR") for s in statuses.values()),
                   "composite preflight did not terminate safely")
    patch.require_regression_cleanup(state, "kani-regressions")
    shared.identity(std, spec.STDLIB, deadline=pre_attestation)
    setup = base.read_object(state / "setup.json")
    shared.require(setup["status"] == "READY" and patch.kani_ready(setup), "pinned Kani setup unavailable")
    built = base.read_object(state / "cbmc-build.json")
    shared.require(built["outcome"] == "COMPLETE" and built["cleanup_safe"] is True, "CBMC builds unavailable")
    attestation = {}
    actual = base.attest(tool, pre_attestation, attestation)
    shared.require(tool_attestation._runtime_identity(actual) == tool_attestation._runtime_identity(setup["tool"]),
                   "stock tools changed after setup")
    run.dump(state / "measurement-attestation.json", attestation | {"status": "COMPLETE", "binaries": actual["binaries"]})
    def execute_prepared(row):
        if statuses[row["id"]] == "COMPLETE":
            return execute(state, row, request, setup, built["binaries"]["candidate"], roots_deadline)
        result = rank.new_root(row) | {"outcome": "ERROR", "reason": "PREFLIGHT_CODEGEN_FAILED",
                                      "preflight": goto.file_identity(receipt_path(state, row))}
        run.dump(state / (row["id"] + ".json"), result)
        return result

    ok = schedule(state, rows, execute_prepared)
    shared.identity(std, spec.STDLIB, deadline=min(deadline, time.monotonic() + spec.ATTESTATION_RESERVE))
    shared.require(ok, "composite roster did not match every expected SUCCESS")


def started_wall(phase):
    return phase.get("wall_seconds") if phase.get("status") in ("COMPLETED", "INCOMPLETE") else None


def finish(state, trigger, deadline, *, stage):
    request = spec.frozen_request()
    records = {"trigger.json": trigger, spec.REQUEST: request}
    stages = {}
    for name in (*patch.SETUP_RECEIPTS, "composite-preflight", "measurement-attestation"):
        member = name + ".json"
        records[member] = data = patch.terminal_record(state / member, {"outcome": "NOT_RUN"})
        stages[name] = data.get("outcome", data.get("status", "ERROR"))
    roots, successes = [], 0
    for row in request["stages"][stage]:
        member = row["id"] + ".json"
        records["preflight-" + member] = patch.terminal_record(receipt_path(state, row), {"outcome": "NOT_RUN"})
        records[member] = receipt = patch.terminal_record(state / member, rank.skipped(row, "ROOT_NOT_STARTED"))
        summary = rank.summarize(receipt)
        summary["cbmc_wall_seconds"] = started_wall(receipt["phases"]["cbmc"])
        summary["dfcc_wall_seconds"] = started_wall(receipt["phases"].get("dfcc_loop", {}))
        roots.append(summary)
        successes += successful(receipt)
    cbmc = [row["cbmc_wall_seconds"] for row in roots if row["cbmc_wall_seconds"] is not None]
    metrics = {"planned_roots": len(roots), "successful_roots": successes,
               "success_fraction": successes / len(roots),
               "cbmc_timed_roots": len(cbmc), "cbmc_total_wall_seconds": fsum(cbmc) if cbmc else None}
    for field in ("cbmc_wall_seconds", "dfcc_wall_seconds", "root_wall_seconds",
                  "cbmc_peak_rss_kib", "root_peak_rss_kib"):
        metrics[field + "_max"] = max((row[field] for row in roots if row[field] is not None), default=None)
    records["SUMMARY.json"] = {"schema": SCHEMA, "job_status": os.environ.get("REV2_FALLBACK_JOB_STATUS", "UNKNOWN"),
                               "proof_credit": "NONE", "stages": stages,
                               "roots": {stage: roots}, "by_length": {stage: metrics}}
    patch.publish(state, trigger, deadline, SCHEMA, records)


if __name__ == "__main__":
    stage = os.environ.get("CH8_COMPOSITE_STAGE")
    shared.require(stage in spec.ORDER, "CH8_COMPOSITE_STAGE must identify one frozen matrix job")
    patch.main(package=spec, source_stage=sources, prepare_stage=partial(prepare, stage=stage),
               measure_stage=partial(measure, stage=stage), finish_stage=partial(finish, stage=stage),
               stage_headroom=spec.STEP_HEADROOM)
