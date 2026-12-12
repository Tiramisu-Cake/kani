# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the gated N10 cost split package and publish bounded, phase-specific receipts."""

import argparse
import math
import os
from pathlib import Path
import re
import sys
from threading import Lock
import time

import cost_split_request as spec
import fallback_inspection
import fallback_request as prior
import fallback_run
import goto_binding_run as goto
import request as shared
import run
import supervisor
from telemetry import MemoryTelemetry
import tool_attestation

STATE_NAME = "ch8-insert-loop-n10-cost-split"
STATE_ENV = "REV2_FALLBACK_STATE"
TRIGGER_ENV = "INSERT_LOOP_N10_COST_SPLIT_TRIGGER_TREE"
ARTIFACT_SCHEMA = "smallsort-n10-insert-loop-cost-split-receipts-v3"
CENSORED = {"TIMEOUT", "RSS_LIMIT", "LIVE_MEMORY_PRESSURE", "LIVE_MEMORY_RESERVE"}
ADMISSION_STOPS = {"ADMISSION_MEMORY_PRESSURE", "ADMISSION_RESERVE_UNAVAILABLE"}
EXPECTED_STOPS = CENSORED | ADMISSION_STOPS | {"EXITED"}
WORKER = Path(__file__).resolve().with_name("cost_split_evidence.py")


class PhaseStopped(run.RunError):
    """A phase failed, preserving its supervisor outcome in the receipt."""


class DfccTelemetry(MemoryTelemetry):
    """Correlate native status lines with sampled RSS and private swap."""

    def __init__(self, instance, started, *, interval_rss=False):
        super().__init__(None)
        self.instance = instance.encode()
        self.started = started
        self.interval_rss = interval_rss
        self.lock = Lock()
        self.stages = {"startup": {"at_seconds": 0.0, "samples": 0, "peak_rss_kib": None}}
        self.swap = {"peak_kib": None, "complete_samples": 0, "incomplete_samples": 0}

    def stdout_line(self, line, at):
        line = line.rstrip(b"\r\n")
        with self.lock:
            stage = None
            if line == b"Instrumenting '" + self.instance + b"'":
                stage = "target_function"
            elif line.startswith(b"N10 DFCC ") and line.endswith(b" " + self.instance):
                marker = line[len(b"N10 DFCC "):-len(self.instance) - 1]
                if marker in (b"inference_begin", b"copy_done", b"inline_begin", b"inline_done", b"alias_begin",
                              b"alias_done", b"inference_end", b"loop_transform_begin", b"loop_transform_end"):
                    stage = marker.decode("ascii")
            elif line.startswith(b"Instrumenting '") and "target_function" in self.stages:
                stage = "next_function"
            elif line.startswith(b"Specializing cprover_contracts functions"):
                stage = "specialize_library"
            elif line.startswith(b"Writing GOTO program to "):
                stage = "write_goto"
            if stage is not None:
                self.stages.setdefault(stage, {"at_seconds": at - self.started, "samples": 0, "peak_rss_kib": None})

    def observe(self, sample, at):
        super().observe(sample, at)
        records = sample["records"]
        if not records:
            return
        with self.lock:
            elapsed = at - self.started
            stage = next(row for row in reversed(self.stages.values()) if row["at_seconds"] <= elapsed)
            stage["samples"] += 1
            stage["peak_rss_kib"] = max(stage["peak_rss_kib"] or 0, sample["rss_kib"])
            if self.interval_rss:
                point = {"at_seconds": elapsed, "rss_kib": sample["rss_kib"]}
                stage.setdefault("first_sample", point)
                stage["last_sample"] = point
            values = [row.get("swap_kib") for row in records]
            if all(value is not None for value in values) and sample.get("pid_records_skipped", 0) == 0:
                self.swap["complete_samples"] += 1
                self.swap["peak_kib"] = max(self.swap["peak_kib"] or 0, sum(values))
            else:
                self.swap["incomplete_samples"] += 1

    def dfcc_publication(self):
        with self.lock:
            return {"clock": "stdout arrival in the supervisor; seconds since phase start",
                    "instance": self.instance.decode(), "stages": dict(self.stages),
                    "private_group_swap_kib": dict(self.swap)}


def clocks(state):
    epoch = float((state / "epoch").read_text())
    shared.require(math.isfinite(epoch) and 0 < epoch <= time.monotonic(), "invalid job epoch")
    return {key: epoch + elapsed for key, elapsed in spec.boundaries().items()}


def sources(state, std, tool, request, trigger, deadline):
    record = {"trigger": trigger, "machine": run.machine(),
              "std_base": shared.identity(std, prior.BASE, deadline=deadline)}
    run.dump(state / "source.json", record)
    record["kani_patch"] = prior.apply_kani_patch(tool, deadline=deadline)
    record["overlay"] = spec.import_overlay(std, request, deadline)
    record["status"] = "COMPLETE"
    run.dump(state / "source.json", record)


def checkout(std, pin, deadline):
    if shared.git(std, "rev-parse", "HEAD", deadline=deadline) != pin[0]:
        shared.git(std, "checkout", "--detach", pin[0], deadline=deadline)
    return shared.identity(std, pin, deadline=deadline)


def attest(tool, deadline, record):
    observed = tool_attestation.attest(tool, deadline, include_goto_cc=True, expected_tool=prior.TOOL,
                                       version_first_lines=record.setdefault("version_first_lines", {}))
    shared.require(observed["dependency_versions"]["cbmc"] == prior.CBMC_VERSION, "CBMC pin changed")
    return observed


def prepare(state, std, tool, request, deadline, *, annotated_only=False):
    path = state / "setup.json"
    opts = {"singleton_kib": spec.LIMITS["setup_kib"], "reserve_kib": spec.LIMITS["reserve_kib"]}
    scratch = state / "setup"
    labels = ("annotated",) if annotated_only else ("annotated", "pair")
    journal = {"status": "SETUP_ERROR", "phase": "SOURCE_CHECK", "preflight": {}, "discovery": {},
               "profiles": {label: {"status": "NOT_RUN"} for label in labels}}
    try:
        source = shared.read(state / "source.json")
        shared.require(source["status"] == "COMPLETE" and source["overlay"]["status"] == "APPLICABLE",
                       "source or Check reference applicability receipt unavailable")
        journal["leaf_reference"] = source["overlay"]["leaf_reference"]
        journal["tool_before_build"] = shared.identity(tool, prior.TOOL, deadline=deadline)
        journal["phase"] = "KANI_BUILD"
        run.dump(path, journal)
        build = journal.setdefault("build", {})
        child = run.setup_child(["cargo", "build-dev", "--release"], opts, cwd=tool, build=True,
                                directory=scratch / "build", deadline=deadline, journal=build)
        run.require_setup_child(child, scratch / "build", build, "pinned Kani build")
        fallback_run.require_setup_cleanup(child)
        journal["phase"] = "TOOL_ATTESTATION"
        journal["tool"] = attest(tool, deadline, journal)
        journal["tool_after_build"] = shared.identity(tool, prior.TOOL, deadline=deadline)

        ordinary = {prior.PREFIX + name for name in prior.PROFILES["loop"]["ordinary"]}
        leaves = {prior.PREFIX + name for name in prior.PROFILES["loop"]["contract"]}
        prepare_profile(path, journal, std, tool, request, deadline, opts, scratch,
                        "annotated", [request["diagnostic"]], ordinary, leaves)
        if not annotated_only:
            pair_selectors = {row["source_run"]["selector"] for row in request["slots"]}
            prepare_profile(path, journal, std, tool, request, deadline, opts, scratch,
                            "pair", request["slots"], ordinary | pair_selectors, leaves)
        journal.update(status="READY", phase="COMPLETE")
    except Exception as exc:
        journal["error"] = error_text(exc)
        raise
    finally:
        run.dump(path, journal)
        if not annotated_only and diagnostic_admitted(journal):
            run.output("annotated_ready", "true")


def prepare_profile(path, journal, std, tool, request, deadline, opts, scratch, label, rows, expected, leaves):
    pin, cfg = rows[0]["stdlib"], rows[0]["cfg"]
    profile = journal["profiles"][label]
    profile["status"] = "RUNNING"
    child_receipt = None
    try:
        journal["phase"] = f"{label.upper()}_CHECKOUT"
        run.dump(path, journal)
        journal[label + "_std"] = checkout(std, pin, deadline)
        journal["phase"] = f"{label.upper()}_COMPILE"
        preflight = child_receipt = journal["preflight"].setdefault(label, {})
        compile_dir = scratch / f"{label}-compile"
        run.compile_overlay(std, tool, compile_dir, request, deadline, opts, preflight, cfg=cfg,
                            compile_seconds=prior.LIMITS["overlay_compile_seconds"])
        fallback_run.require_setup_cleanup(preflight["child"])
        child_receipt = None
        cleanup(compile_dir, deadline)

        journal["phase"] = f"{label.upper()}_DISCOVERY"
        run.dump(path, journal)
        discovery = child_receipt = journal["discovery"].setdefault(label, {})
        list_dir = scratch / f"{label}-list"
        entries = run.list_one(std, tool, list_dir, cfg, deadline, opts, discovery,
                               expected_rows=[{"selector": row["source_run"]["selector"], "check": None}
                                              for row in rows])
        fallback_run.require_setup_cleanup(discovery["child"])
        child_receipt = None
        registrations = [(entry["kind"], entry["selector"]) for entry in entries
                         if entry["selector"].startswith(prior.PREFIX)]
        wanted = {("standard-harnesses", key) for key in expected} | {("contract-harnesses", key) for key in leaves}
        shared.require(len(registrations) == len(wanted) and set(registrations) == wanted,
                       f"{label} N9/N10 registrations differ from the frozen set")
        counts = prior.EXPECTED_PROBE_SMALLSORT | {
            "standard-harnesses": prior.EXPECTED_PROBE_SMALLSORT["standard-harnesses"]
            + (len(rows) if label == "pair" else 0)}
        shared.require(fallback_run.smallsort_counts(entries) == counts, f"{label} SmallSort counts differ")
        discovery["exact_registrations"] = sorted(registrations)
        shared.identity(std, pin, deadline=deadline)
        cleanup(list_dir, deadline)
        profile.update(status="READY", cleanup_safe=True)
    except Exception as exc:
        child = (child_receipt or {}).get("child")
        safe = child_receipt is None or (isinstance(child, dict) and (
            fallback_inspection.reap_confirmed(child)
            or (child.get("status") == "NOT_STARTED" and child.get("exit_code") is None
                and child.get("stop_reason") in ADMISSION_STOPS | {"DEADLINE_BEFORE_START"})))
        profile.update(status="FAILED", cleanup_safe=safe, phase=journal["phase"], error=error_text(exc))
        raise


def diagnostic_admitted(setup):
    profiles = setup.get("profiles")
    if not isinstance(profiles, dict):
        return False
    annotated, pair = profiles.get("annotated"), profiles.get("pair")
    return (isinstance(annotated, dict) and annotated.get("status") == "READY"
            and annotated.get("cleanup_safe") is True
            and isinstance(pair, dict) and pair.get("status") in ("READY", "FAILED")
            and pair.get("cleanup_safe") is True)


def error_text(exc):
    return f"{type(exc).__name__}: {exc}"[:2048]


def cleanup(directory, deadline):
    if directory.is_dir() and time.monotonic() + 1 < deadline:
        fallback_run.remove_scratch(directory, min(deadline, time.monotonic() + 10))


def validate_metadata(metadata, row):
    source = row["source_run"]
    template = source["harness_symbol"]
    mangled = metadata.get("mangled_name")
    prefix, suffix = template.split("<crate-disambiguator>")
    match = (re.fullmatch(re.escape(prefix) + r"([0-9A-Za-z]+)" + re.escape(suffix), mangled)
             if isinstance(mangled, str) else None)
    shared.require(match is not None, "harness differs from source_run.harness_symbol")
    shared.require(metadata.get("pretty_name") in (source["selector"], "core::" + source["selector"]),
                   "metadata selector mismatch")
    file = metadata.get("original_file")
    shared.require(isinstance(file, str) and (file.endswith("/" + source["file"]) or file == source["file"]),
                   "metadata source file mismatch")
    attr = metadata.get("attributes") or {}
    shared.require(attr.get("kind") == "Proof" and attr.get("unwind_value") == row["unwind"]
                   and attr.get("stubs") == [] and metadata.get("contract") is None,
                   "unexpected contract Check, stub, harness kind or unwind")
    shared.require(attr.get("verified_stubs") == row["replace"], "metadata has no exact Replace for insert_tail")
    shared.require(metadata.get("has_loop_contracts") is row["expected_has_loop_contracts"],
                   "metadata has unexpected loop contract mode")
    return template.replace("<crate-disambiguator>", match[1])


def snapshot(path, record, name, binary):
    identity = goto.file_identity(path, cap=spec.LIMITS["goto_bytes"] if binary else spec.LIMITS["member_bytes"])
    shared.require(identity["bytes"] > 0, f"{name}: empty output")
    record["files"][name] = identity
    return identity


def phase(record, path, name, argv, work, env, deadline, *, allowed=(0,), seconds=None,
          nominal_kib=None, cwd=None, dfcc_observer=False, disk_guard=None):
    started = time.monotonic()
    annotated_dfcc = dfcc_observer or (record.get("id") == "annotated" and name in ("dfcc_plain", "dfcc_loop"))
    if seconds is None:
        seconds = (spec.LIMITS["diagnostic_loop_seconds"] if annotated_dfcc and name == "dfcc_loop"
                   else spec.LIMITS["phase_seconds"][name])
    window = min(deadline, started + seconds)
    current = record["phases"][name] = {"status": "NOT_STARTED", "argv": argv, "deadline_monotonic": window}
    record["last_phase"] = name
    run.dump(path, record)
    if window <= started + 1:
        current["stop_reason"] = "TIMEOUT"
        raise PhaseStopped(f"{name}: no phase window left")
    directory = work / "phases" / name
    if disk_guard is not None:
        directory.mkdir(parents=True, exist_ok=True)
        current["disk_admission"] = disk_guard(directory / "stdout.log")
        if current["disk_admission"]["admitted"] is not True:
            current.update(stop_reason="DISK_ADMISSION_REFUSED", exit_code=None)
            run.dump(path, record)
            raise PhaseStopped(f"{name}: insufficient capture disk")
    diagnostics = (DfccTelemetry(record["binding"]["called"][0], started, interval_rss=dfcc_observer)
                   if annotated_dfcc else MemoryTelemetry(None))
    record["cleanup_safe"] = False
    run.dump(path, record)
    child = supervisor.run(argv, cwd=cwd or work, env=env, directory=directory, deadline=window,
                           nominal_kib=nominal_kib or spec.LIMITS["diagnostic_dfcc_kib" if annotated_dfcc else "group_kib"],
                           reserve_kib=spec.LIMITS["reserve_kib"],
                           stdout_cap_bytes=spec.LIMITS["cbmc_stdout_bytes" if name == "cbmc" else "stdout_bytes"],
                           stderr_cap_bytes=spec.LIMITS["stderr_bytes"], diagnostics=diagnostics,
                           **({"stdout_observer": diagnostics.stdout_line} if annotated_dfcc else {}))
    current.update({key: child.get(key) for key in (*goto.RESOURCE_FIELDS, "nominal_cap_kib", "reserve_kib",
                                                    "last_observed_phase", "max_verifier_children",
                                                    "stdout_truncated", "stderr_truncated", "supervisor_error",
                                                    "stdout_total_bytes", "stdout_eof", "stderr_total_bytes", "stderr_eof",
                                                    "stdout_capture_error", "stderr_capture_error",
                                                    "sampling_interval_target_seconds", "sampling_cadence_seconds",
                                                    "samples_succeeded", "samples_missed", "minimum_available_kib",
                                                    "admission_memory")})
    _, memory = diagnostics.publication()
    current["memory"] = memory
    if annotated_dfcc:
        current["dfcc_progress"] = diagnostics.dfcc_publication() | {
            "stdout_complete": child.get("stdout_complete"), "observer_error": child.get("stdout_observer_error"),
            "memory_observer_error": child.get("diagnostic_error")}
    if child.get("status") == "NOT_STARTED":
        record["cleanup_safe"] = (child.get("stop_reason") in ADMISSION_STOPS | {"DEADLINE_BEFORE_START"}
                                  and child.get("exit_code") is None)
    else:
        record["cleanup_safe"] = fallback_inspection.reap_confirmed(child)
    for stream in ("stdout", "stderr"):
        log = directory / (stream + ".log")
        identity = goto.file_identity(log) if log.is_file() else {}
        current[stream + "_sha256"] = identity.get("sha256")
        current[stream + "_disk_bytes"] = identity.get("bytes")
        current[stream + "_tail"] = goto.tail(log, 2048) if name != "cbmc" or stream == "stderr" else None
    current["accepted_exit"] = (run.child_ok(child | {"exit_code": 0}) and record["cleanup_safe"]
                                and type(child.get("exit_code")) is int and child["exit_code"] in allowed)
    run.dump(path, record)
    if not current["accepted_exit"]:
        raise PhaseStopped(f"{name}: {current['stop_reason']}, exit {current['exit_code']}")
    return directory


def analyze(record, receipt, name, work, env, deadline, binary, config, harness):
    output = work / f"{name}.json"
    budget = min(spec.LIMITS["phase_seconds"][name], deadline - time.monotonic()) - 2
    phase(record, receipt, name, [sys.executable, "-B", str(WORKER), "goto", str(binary),
                                  config["id"], harness, str(budget), str(output)], work, env, deadline)
    snapshot(output, record, name, False)
    return shared.read(output)


def project(record, receipt, work, env, slot_deadline, config):
    cbmc = record["phases"].get("cbmc", {})
    exit_code = cbmc.get("exit_code")
    output = work / "cbmc-evidence.json"
    source = work / "phases" / "cbmc" / "stdout.log"
    if not source.is_file():
        return
    budget = min(spec.LIMITS["phase_seconds"]["project"], slot_deadline - time.monotonic()) - 2
    phase(record, receipt, "project",
          [sys.executable, "-B", str(WORKER), "cbmc", str(source), config["id"],
           f"{exit_code if type(exit_code) is int else -1}:{cbmc.get('accepted_exit') is True}",
           str(budget), str(output)], work, env, slot_deadline)
    snapshot(output, record, "project", False)
    record["cbmc_evidence"] = shared.read(output) | {
        "input": record["files"]["cbmc_input"], "stdout_sha256": cbmc["stdout_sha256"]}


def same_identity(original, observed):
    return all(original[key] == observed[key] for key in ("sha256", "bytes"))


def bind_input(record, receipt, work, env, deadline, row, values, request):
    phase(record, receipt, "specialize", goto.substitute(request["phase_argv"]["specialize"], values),
          work, env, deadline)
    before = Path(values["<before>"])
    identity = snapshot(before, record, "before", True)
    record["binding"] = result = analyze(record, receipt, "bind", work, env, deadline, before, row, values["<harness>"])
    shared.require(same_identity(identity, result["input"]), "GOTO binding read a different DFCC input")
    if row["expected_has_loop_contracts"]:
        shared.require(result["harness"]["has_body"] and len(result["called"]) == 1
                       and re.fullmatch(prior.LOOP_INSTANCE["v0"], result["called"][0])
                       and result["reader_check"]["state"] == "CONSISTENT"
                       and not result["spec_sites_truncated"] and result["classification"]["sites"] == 1
                       and result["classification"]["actual_back_edges"] == 1
                       and result["classification"]["state"] == "ALL_THREE_ON_ACTUAL_LATCH",
                       "diagnostic input misses the actual annotated latch")
        historical = request["historical"]["annotated_input"]
        record["historical_input"] = {"reference": historical, "matched": same_identity(historical, identity)}
    else:
        binding = result["binding"]
        shared.require(binding["harness_has_body"] and binding["replace_bound"]
                       and binding["reachable_spec_sites"] == 0
                       and len(binding["helper_calls"]) == len(binding["insertion_calls"]) == 1,
                       "GOTO has no bound Replace for insert_tail at smallsort.rs:815 or unexpectedly has loop clauses")


def dfcc(record, receipt, name, work, env, deadline, values, request, output):
    before = Path(values["<before>"])
    entry = record.setdefault("dfcc_inputs", {}).setdefault(name, {})
    entry["at_start"] = goto.file_identity(before, cap=spec.LIMITS["goto_bytes"])
    shared.require(same_identity(record["files"]["before"], entry["at_start"]), "DFCC input changed before launch")
    try:
        phase(record, receipt, name, goto.substitute(request["phase_argv"][name], values), work, env, deadline)
    finally:
        entry["at_end"] = goto.file_identity(before, cap=spec.LIMITS["goto_bytes"])
        entry["unchanged"] = same_identity(entry["at_start"], entry["at_end"])
        shared.require(entry["unchanged"], "DFCC modified its input")
    return snapshot(Path(values["<" + output + ">"]), record, output, True)


def pair(record, receipt, work, env, deadline, envelope, row, values, request):
    dfcc(record, receipt, "dfcc_loop", work, env, deadline, values, request, "after")
    for name, output in (("add_library", "library"), ("undefined_functions", "defined"),
                         ("rewrite_backedges", "cbmc-input")):
        phase(record, receipt, name, goto.substitute(request["phase_argv"][name], values), work, env, deadline)
        snapshot(Path(values["<" + output + ">"]), record, output.replace("-", "_"), True)
    cbmc_input = Path(values["<cbmc-input>"])
    try:
        phase(record, receipt, "cbmc", goto.substitute(request["phase_argv"]["cbmc"], values), work, env,
              deadline, allowed=(0, 10))
    except PhaseStopped:
        record["cold_wall_seconds"] = time.monotonic() - record["started_monotonic"]
        if record["cleanup_safe"]:
            try:
                project(record, receipt, work, env, envelope, row)
            except Exception as projection_error:
                record["projection_error"] = error_text(projection_error)
        record["last_phase"] = "cbmc"
        raise
    record["cold_wall_seconds"] = time.monotonic() - record["started_monotonic"]
    shared.require(same_identity(record["files"]["cbmc_input"], goto.file_identity(cbmc_input)),
                   "native CBMC input changed")
    project(record, receipt, work, env, envelope, row)
    evidence = record.get("cbmc_evidence") or {}
    inventory = evidence.get("inventory")
    progress = evidence.get("progress")
    shared.require(isinstance(inventory, dict) and isinstance(progress, dict),
                   "CBMC inventory or progress absent, malformed or partial")
    if inventory["assertion_failure_count"]:
        return "CBMC_FAILED"
    if not (inventory["matched"] and progress["ignored_quantifier"] is False):
        return "EXPECTATION_MISMATCH"
    return "MATCHED"


def annotated(record, receipt, work, env, deadline, row, values, request, retained_output):
    outputs = (("dfcc_plain", "plain"), ("dfcc_loop", "after"))
    record["variant_stops"] = {}
    for name, output in outputs:
        try:
            dfcc(record, receipt, name, work, env, deadline, values, request, output)
        except PhaseStopped as exc:
            failure = record["phases"][name]
            record["variant_stops"][name] = error_text(exc)
            if not record["cleanup_safe"] or failure.get("stop_reason") not in EXPECTED_STOPS:
                raise
    if "after" in record["files"]:
        retained_output.parent.mkdir(parents=True, exist_ok=True)
        os.link(values["<after>"], retained_output)
        record["retained_output"] = {"member": row["retained_output"],
                                     **{key: record["files"]["after"][key] for key in ("sha256", "bytes")}}
        run.dump(receipt, record)
    record["variant_observations"] = {"inspect_plain": None, "inspect_loop": None}
    for name, output in zip(("inspect_plain", "inspect_loop"), ("plain", "after")):
        if output not in record["files"]:
            continue
        data = analyze(record, receipt, name, work, env, deadline, Path(values[f"<{output}>"]), row, values["<harness>"])
        shared.require(same_identity(record["files"][output], data["input"]), "DFCC output identity mismatch")
        called = set(record["binding"]["called"])
        data["properties_at_bound_instance"] = sorted({prop["class"] for fn in data["functions"]
                                                       if fn["function"] in called for prop in fn["loop_properties"]
                                                       if prop["class"].startswith("loop_")})
        record["variant_observations"][name] = data
    stops = record["variant_stops"]
    if stops:
        if all(record["phases"][name].get("primary_stop_reason") in CENSORED
               or record["phases"][name].get("stop_reason") in CENSORED for name in stops):
            return "DIAGNOSTIC_CENSORED"
        return "DIAGNOSTIC_INCOMPLETE"
    plain, loop = (record["variant_observations"][name]["properties_at_bound_instance"]
                   for name in ("inspect_plain", "inspect_loop"))
    if plain or not set(prior.LOOP_HEAD_CLASSES) <= set(loop):
        return "DIAGNOSTIC_EXPECTATION_MISMATCH"
    return "DIAGNOSTIC_COMPLETE"


def pending_phases(row):
    return {name: {"status": "NOT_RUN", "reason": "PREREQUISITE_NOT_REACHED"} for name in row["phase_order"]}


def execute(state, std, tool, row, request, tools, deadline, envelope):
    work = state / "work" / row["id"]
    path = state / "receipts" / row["id"] / "receipt.json"
    started = time.monotonic()
    record = {"id": row["id"], "outcome": "RUNNING", "source_run": row["source_run"],
              "cfg": row["cfg"], "tool": list(prior.TOOL), "stdlib": row["stdlib"], "phases": pending_phases(row), "files": {},
              "started_monotonic": started, "cold_deadline": deadline, "envelope_deadline": envelope,
              "cleanup_safe": True, "last_phase": "source_binding",
              "driver_contract_pass": row["driver_contract_pass"], "proof_credit": "NONE"}
    run.dump(path, record)
    try:
        record["overlay"] = checkout(std, row["stdlib"], deadline)
        record["tool_checkout"] = shared.identity(tool, prior.TOOL, deadline=deadline)
        (work / "tmp").mkdir(parents=True)
        env = run.frozen_env(work, row["cfg"], jobs=1) | {"TMPDIR": str(work / "tmp")}
        record["env"] = {key: env.get(key) for key in prior.ENV_KEYS}
        shared.require(all(record["env"][key] == value for key, value in row["env"].items()), "slot env mismatch")
        phase(record, path, "codegen", prior.concrete_argv(row["codegen_argv"], tool=tool, std=std, work=work),
              work, env, deadline)
        record["last_phase"] = "metadata"
        metadata = record["metadata"] = goto.harness_metadata(work, row["source_run"]["selector"])
        harness = validate_metadata(metadata, row)
        record["source_run_resolved_symbol"] = harness
        snapshot(Path(metadata["goto_file"]), record, "symtab", True)
        snapshot(Path(metadata["linked"]), record, "linked", True)
        values = tools | {"<harness>": harness, "<linked>": metadata["linked"]}
        values.update({f"<{name}>": str(work / (name + ".out"))
                       for name in ("before", "after", "plain", "library", "defined", "cbmc-input")})
        bind_input(record, path, work, env, deadline, row, values, request)
        if row["expected_has_loop_contracts"]:
            record["outcome"] = annotated(record, path, work, env, deadline, row, values, request,
                                          state / "retained" / row["retained_output"])
        else:
            record["outcome"] = pair(record, path, work, env, deadline, envelope, row, values, request)
    except PhaseStopped as exc:
        last = record["phases"][record["last_phase"]]
        primary = last.get("primary_stop_reason") or last.get("stop_reason")
        record.update(outcome=primary if primary in CENSORED else "PHASE_FAILED", reason=error_text(exc))
    except Exception as exc:
        record.update(outcome="REJECTED", reason=error_text(exc))
    finally:
        record["wall_seconds"] = time.monotonic() - started
        record.setdefault("cold_wall_seconds", record["wall_seconds"] if not row["expected_has_loop_contracts"] else None)
        record["peak_group_kib"] = max((item.get("peak_rss_kib") or 0 for item in record["phases"].values()),
                                       default=0) or None
        run.dump(path, record)
    if record["cleanup_safe"]:
        cleanup(work, envelope)
    return record


def tool_paths(setup):
    return {token: setup["tool"]["binaries"][name]["path"]
            for token, name in (("<goto-cc>", "goto_cc"), ("<goto-instrument>", "goto_instrument"),
                                ("<cbmc>", "cbmc"))}


def read_object(path):
    value = shared.read(path)
    shared.require(isinstance(value, dict), f"{path.name} is not an object")
    return value


def not_started(state, row, reason):
    run.dump(state / "receipts" / row["id"] / "receipt.json",
             {"id": row["id"], "outcome": "NOT_RUN", "reason": reason,
              "phases": pending_phases(row), "source_run": row["source_run"], "cleanup_safe": True, "proof_credit": "NONE"})


def measure(state, std, tool, request, boundaries):
    setup = read_object(state / "setup.json")
    shared.require(setup["status"] == "READY", "setup did not reach READY")
    latest = boundaries["slots"] - len(request["slots"]) * (spec.LIMITS["slot_seconds"] + spec.LIMITS["headroom_seconds"])
    failed, blocked = [], None
    for row in request["slots"]:
        now = time.monotonic()
        if blocked or now > latest + spec.LIMITS["headroom_seconds"]:
            not_started(state, row, blocked or "SLOT_WINDOW_EXHAUSTED")
            failed.append(row["id"])
        else:
            record = execute(state, std, tool, row, request, tool_paths(setup),
                             now + spec.LIMITS["cold_wall_seconds"], now + spec.LIMITS["slot_seconds"])
            if record["outcome"] != "MATCHED":
                failed.append(row["id"])
                if (not record["cleanup_safe"] or record["outcome"] not in CENSORED
                        or record["last_phase"] not in ("dfcc_loop", "cbmc")):
                    blocked = f"STOP_AFTER_{row['id']}: {record['outcome']} at {record['last_phase']}"
        latest += spec.LIMITS["slot_seconds"] + spec.LIMITS["headroom_seconds"]
    # Either slot may have failed, but the diagnostic can proceed on its own Std if cleanup and tool pins hold.
    if not all(read_object(state / "receipts" / row["id"] / "receipt.json")["cleanup_safe"]
               for row in request["slots"]):
        raise run.RunError("slot cleanup unverified")
    fallback_run.close_measurements(state, std, tool, request | {"overlay": request["stdlib"]}, setup,
                                    boundaries["attestation"])
    if failed:
        raise run.RunError("pair measurement incomplete: " + ", ".join(failed))


def diagnostic(state, std, tool, request, deadline):
    row = request["diagnostic"]
    deadline = min(deadline, time.monotonic() + spec.LIMITS["diagnostic_seconds"]
                   - spec.LIMITS["diagnostic_step_reserve_seconds"])
    replay = {"status": "FAILED"}
    started = False
    try:
        setup = read_object(state / "setup.json")
        shared.require(diagnostic_admitted(setup), "annotated setup or pair setup cleanup unavailable")
        if setup["profiles"]["pair"]["status"] == "READY":
            post = read_object(state / "attestation.json")
            shared.require(post.get("status") == "COMPLETE", "pair cleanup or tool attestation unavailable")
        else:
            before = attest(tool, min(deadline, time.monotonic() + 45), replay)
            shared.require(tool_attestation._runtime_identity(before) ==
                           tool_attestation._runtime_identity(setup["tool"]),
                           "tool identity drift after failed pair setup")
            replay["tool_before"] = before
        tools = tool_paths(setup)
        started = True
        record = execute(state, std, tool, row, request, tools, deadline, deadline)
        shared.require(record["cleanup_safe"], "diagnostic cleanup unverified")
        check_by = min(deadline + 45, time.monotonic() + 45)
        tool_after = attest(tool, check_by, replay)
        shared.require(tool_attestation._runtime_identity(tool_after) ==
                       tool_attestation._runtime_identity(setup["tool"]), "tool identity drift after the diagnostic")
        replay.update(status="COMPLETE", tool=tool_after, std=shared.identity(std, row["stdlib"], deadline=check_by))
    except Exception as exc:
        replay["error"] = error_text(exc)
        if not started:
            not_started(state, row, replay["error"])
        raise
    finally:
        run.dump(state / "diagnostic-attestation.json", replay)
    if record["outcome"] not in ("DIAGNOSTIC_COMPLETE", "DIAGNOSTIC_CENSORED"):
        raise run.RunError("incomplete common-input DFCC diagnostic: " + record["outcome"])


def finish(state, trigger, request, deadline):
    shared.require(read_object(state / "trigger.json") == trigger, "trigger differs from the pins receipt")
    artifact = state / "artifact"
    rows, members = [], {}
    records = {"trigger.json": trigger, spec.REQUEST: request}
    for name in ("source.json", "setup.json", "attestation.json", "diagnostic-attestation.json", "error.json"):
        if (state / name).is_file():
            records[name] = read_object(state / name)
    for config in [*request["slots"], request["diagnostic"]]:
        ident = config["id"]
        relative = f"receipts/{ident}/receipt.json"
        path = state / relative
        record = read_object(path) if path.is_file() else {
            "id": ident, "outcome": "NOT_RUN", "reason": "NO_RECEIPT", "source_run": config["source_run"], "phases": pending_phases(config)}
        if record.get("outcome") == "RUNNING":
            record.update(outcome="PARTIAL", reason="INTERRUPTED_BEFORE_TERMINAL_RECEIPT")
        records[relative] = record
        rows.append({key: record.get(key) for key in ("id", "outcome", "reason", "last_phase", "wall_seconds",
                                                      "cold_wall_seconds", "peak_group_kib")} | {"receipt": relative})
    records["SUMMARY.json"] = {"schema": ARTIFACT_SCHEMA, "status": os.environ.get("REV2_FALLBACK_JOB_STATUS", "UNKNOWN"),
                               "proof_credit": "NONE", "slots": rows[:2], "diagnostic": rows[2],
                               "setup_profiles": (records.get("setup.json") or {}).get("profiles"),
                               "attestation": (records.get("attestation.json") or {}).get("status"),
                               "diagnostic_attestation": (records.get("diagnostic-attestation.json") or {}).get("status")}
    for name, value in records.items():
        path = artifact / name
        run.dump(path, value)
        file = goto.file_identity(path, cap=spec.LIMITS["member_bytes"])
        members[name] = {key: file[key] for key in ("sha256", "bytes")}
    shared.require(sum(item["bytes"] for item in members.values()) <= spec.LIMITS["receipt_bytes"],
                   "structured receipts exceed frozen cap")
    binary_member = request["diagnostic"]["retained_output"]
    binary = artifact / binary_member
    retained = records["receipts/annotated/receipt.json"].get("retained_output")
    shared.require(retained is not None or not binary.exists(), "retained DFCC output has no receipt")
    if retained is not None:
        staged = binary if binary.exists() else state / "retained" / binary_member
        identity = goto.file_identity(staged, cap=spec.LIMITS["goto_bytes"])
        expected = {key: identity[key] for key in ("sha256", "bytes")}
        shared.require(retained == {"member": binary_member, **expected}, "retained DFCC output identity mismatch")
        if staged != binary:
            os.replace(staged, binary)
        members[binary_member] = expected
    run.dump(artifact / "index.json", {"schema": ARTIFACT_SCHEMA, "trigger": trigger, "members": members})
    shared.require(time.monotonic() + spec.LIMITS["upload_seconds"] <= deadline, "no artifact upload window left")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pins", "sources", "prepare", "measure", "diagnostic", "finish"))
    command = parser.parse_args().command
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    state = Path(os.environ[STATE_ENV]).resolve(strict=True)
    std, tool = (workspace / "std").resolve(), (workspace / "tool").resolve()
    shared.require(state == temp / STATE_NAME and spec.HERE.parent == workspace / "control"
                   and std == workspace / "std" and tool == workspace / "tool", "unexpected runner paths")
    shared.require(run.platform_name() == "Linux" and os.environ.get("RUNNER_OS") == "Linux", "Ubuntu is required")
    trigger = prior.check_trigger(expected_tree=os.environ.get(TRIGGER_ENV))
    boundaries = clocks(state)
    if command == "pins":
        run.dump(state / "trigger.json", trigger)
        run.output("trigger_admitted", "true")
    try:
        if command == "finish":
            finish(state, trigger, spec.frozen_request(), boundaries["finalize"])
            return
        request = spec.load()
        if command == "pins":
            run.output("std", prior.BASE[0])
            run.output("tool", prior.STOCK_TOOL[0])
        elif command == "sources":
            sources(state, std, tool, request, trigger, boundaries["setup"])
        elif command == "prepare":
            prepare(state, std, tool, request, boundaries["setup"])
        elif command == "measure":
            measure(state, std, tool, request, boundaries)
        else:
            diagnostic(state, std, tool, request, boundaries["diagnostic"])
    except Exception as exc:
        error = state / "error.json"
        if not error.is_file():
            run.dump(error, {"stage": command, "message": error_text(exc)})
        raise


if __name__ == "__main__":
    main()
