# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run the nine frozen REV2 N8 lenform slots in the shared Ubuntu lane: seven leaves, the gate, two lean roots."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import fallback_inspection
import fallback_request as spec
import run as cal2
import setup_diagnostics
import supervisor
from telemetry import MemoryTelemetry, PssProbe
import tool_attestation

STATE_NAME = "ch8-rev2-fallback-n8-lean"
STATE_ENV = "REV2_FALLBACK_STATE"
TRIGGER_TREE_ENV = "REV2_FALLBACK_N8_LEAN_TRIGGER_TREE"
RECEIPT_SECONDS = 5
INSPECTOR_RECEIPT_SECONDS = 2
UNKNOWN = "UNKNOWN"


def workspace():
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    state = Path(os.environ[STATE_ENV]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    std, tool = (workspace / "std").resolve(), (workspace / "tool").resolve()
    spec.require(state == temp / STATE_NAME and spec.REPO == workspace / "control"
                 and std == workspace / "std" and tool == workspace / "tool", "unexpected runner paths")
    return state, std, tool


def expected_slots(request):
    return cal2.singleton_slots(request["roster"])


def clocks(state, request):
    epoch = float((state / "epoch").read_text())
    spec.require(math.isfinite(epoch) and 0 < epoch <= time.monotonic(), "invalid job epoch")
    limits = spec.LIMITS
    setup = epoch + limits["setup_seconds"]
    slots = setup + sum(seconds + limits["launch_headroom_seconds"]
                        for _, _, _, seconds in expected_slots(request))
    verify = slots + limits["post_attestation_seconds"]
    finalize = verify + limits["finalize_seconds"]
    job = epoch + limits["job_seconds"]
    spec.require(finalize + limits["reserve_seconds"] <= job, "fallback schedule exceeds job cap")
    return {"epoch": epoch, "setup_deadline": setup, "slots_deadline": slots, "verify_deadline": verify,
            "finalize_deadline": finalize, "reserved_until": finalize + limits["reserve_seconds"],
            "job_deadline": job}


def sources(state, std, tool, request, trigger):
    deadline = clocks(state, request)["setup_deadline"]
    stage = {"trigger": trigger, "machine": cal2.machine(),
             "stdlib_base": spec.identity(std, spec.BASE, deadline=deadline),
             "tool_before_setup": spec.identity(tool, spec.TOOL, deadline=deadline)}
    cal2.dump(state / "source.json", stage)
    stage["bundle"] = spec.check_bundle(std, deadline=deadline)
    cal2.dump(state / "source.json", stage)


def validate_discovery(entries, rows, profile="lean"):
    """The lean overlay's cfg-on module inventory: 10 Check roots (3 earlier, 7 leaves) and 9 Original roots."""
    frozen = spec.PROFILES[profile]
    registrations = [item for item in entries if item["selector"].startswith(spec.PREFIX)
                     or Path(item["file"]).name == "fallback_n8.rs"]
    expected = {("contract-harnesses", spec.PREFIX + name) for name in frozen["contract"]} | {
        ("standard-harnesses", spec.PREFIX + name) for name in frozen["ordinary"]
    }
    counts = cal2.inventory_counts(registrations)
    spec.require(len(registrations) == len(frozen["registrations"]) and set(counts) == expected
                 and all(count == 1 for count in counts.values())
                 and all(Path(item["file"]).name == "fallback_n8.rs" for item in registrations),
                 f"cfg-on {profile} registrations must be {len(frozen['contract'])} exact Check and "
                 f"{len(frozen['ordinary'])} exact Original entries")
    spec.require(rows and all(row["overlay"] == list(frozen["overlay"]) and row["cfg"] == frozen["cfg"]
                              for row in rows), f"{profile} discovery rows use another overlay or cfg")
    cal2.check_overlay_roster(cal2.inventory_counts(entries), rows)
    selected = {row["selector"] for row in rows}
    return {"status": "COMPLETE", "profile": profile, "overlay": list(frozen["overlay"]), "cfg": frozen["cfg"][:],
            "module_registrations": registrations,
            "check_count": len(frozen["contract"]), "ordinary_count": len(frozen["ordinary"]),
            "selected": [row["selector"] for row in rows],
            "unmeasured": [item["selector"] for item in registrations if item["selector"] not in selected]}


# Setup phases of the single measured overlay and the journal keys of their records (CAL2 names).
SETUP_STAGES = {
    "lean": {"compile_phase": "OVERLAY_COMPILE_PREFLIGHT", "discovery_phase": "OVERLAY_DISCOVERY",
                "compile_key": "overlay_compile", "discovery_key": "overlay"},
}
setup_failure = cal2.setup_failure


def prepare(state, std, tool, request, boundaries):
    deadline = boundaries["setup_deadline"]
    opts = {"singleton_kib": spec.LIMITS["setup_kib"], "reserve_kib": spec.LIMITS["reserve_kib"]}
    setup_path = state / "setup.json"
    journal = {"status": "SETUP_ERROR", "phase": "SOURCE_CHECK", "version_first_lines": {},
               "clocks": boundaries, "discovery": {"overlay": {"status": "NOT_STARTED"}}}
    scratch = state / "setup"
    scratch.mkdir()
    started = time.monotonic()
    try:
        spec.require(started + 15 <= deadline, "setup budget already exhausted")
        source_record = spec.read(state / "source.json")
        spec.require("bundle" in source_record, "validated bundle receipt is missing")
        journal["tool_before_build"] = spec.identity(tool, spec.TOOL, deadline=deadline)
        journal["stdlib_base_before_list"] = spec.identity(std, spec.BASE, deadline=deadline)
        journal["phase"] = "KANI_BUILD"
        cal2.dump(setup_path, journal)
        build = journal.setdefault("build", {})
        child = cal2.setup_child(["cargo", "build-dev", "--release"], opts, cwd=tool, build=True,
                                 directory=scratch / "build", deadline=deadline, journal=build)
        cal2.require_setup_child(child, scratch / "build", build, "stock build")
        require_setup_cleanup(child)
        journal["phase"] = "TOOL_ATTESTATION"
        cal2.dump(setup_path, journal)
        journal["tool"] = tool_attestation.attest(tool, deadline, include_goto_cc=True,
                                                 version_first_lines=journal["version_first_lines"],
                                                 expected_tool=spec.TOOL)
        spec.require(journal["tool"]["dependency_versions"]["cbmc"] == spec.CBMC_VERSION, "stock CBMC version drift")
        journal["tool_after_build"] = spec.identity(tool, spec.TOOL, deadline=deadline)
        discoveries = {}
        # The single overlay gets its compile preflight and cfg-on discovery under the cfg of its slots; any
        # failure is fatal.
        for profile in SETUP_STAGES:
            try:
                discoveries[profile] = prepare_profile(state, std, tool, request, journal, profile, opts, deadline)
            finally:
                for name in ("compile", "list"):
                    remove_scratch(scratch / f"{profile}-{name}", min(deadline, time.monotonic() + 30))
        journal["ready_profiles"] = sorted(discoveries)
        cal2.dump(state / "discovery.json", {"status": "COMPLETE", "profiles": discoveries, "failed_profiles": []})
        journal.update(status="READY", phase="DISCOVERY_COMPLETE")
    except Exception as exc:
        journal["error"] = f"{type(exc).__name__}: {exc}"[:2048]
        for record in journal["discovery"].values():
            if record["status"] != "COMPLETE":
                record["reason"] = journal["error"]
        cal2.dump(state / "error.json", setup_failure(journal))
        raise
    finally:
        journal["prepare_seconds"] = time.monotonic() - started
        journal["first_step_elapsed_seconds"] = time.monotonic() - boundaries["epoch"]
        cal2.dump(setup_path, journal)
    remove_scratch(scratch, min(deadline, time.monotonic() + 3))


CLEANUP_UNVERIFIED = "setup cleanup could not be verified"


def prepare_profile(state, std, tool, request, journal, profile, opts, deadline):
    """Check out one overlay, preflight its cfg-on core compile and discover its registrations."""
    setup_path = state / "setup.json"
    scratch = state / "setup"
    stage, frozen = SETUP_STAGES[profile], spec.PROFILES[profile]
    overlay_pin = list(frozen["overlay"])
    rows = spec.profile_rows(request["roster"], profile)
    journal["phase"] = "OVERLAY_CHECKOUT"
    cal2.dump(setup_path, journal)
    spec.git(std, "checkout", "--detach", overlay_pin[0], deadline=deadline)
    journal["overlay"] = spec.identity(std, overlay_pin, deadline=deadline)
    journal["phase"] = stage["compile_phase"]
    cal2.dump(setup_path, journal)
    compile_record = journal.setdefault(stage["compile_key"], {})
    cal2.compile_overlay(std, tool, scratch / f"{profile}-compile", request, deadline, opts, compile_record,
                         cfg=frozen["cfg"], compile_seconds=spec.LIMITS["overlay_compile_seconds"])
    require_setup_cleanup(compile_record["child"])
    journal["phase"] = stage["discovery_phase"]
    cal2.dump(setup_path, journal)
    list_record = journal["discovery"][stage["discovery_key"]]
    entries = cal2.list_one(std, tool, scratch / f"{profile}-list", frozen["cfg"], deadline, opts,
                            list_record, expected_rows=rows)
    try:
        require_setup_cleanup(list_record["child"])
        discovery = validate_discovery(entries, rows, profile)
    except (ValueError, cal2.RunError):
        list_record["status"] = "FAILED"
        raise
    spec.identity(std, overlay_pin, deadline=deadline)
    spec.require(time.monotonic() <= deadline, "setup deadline exceeded")
    return discovery


def require_setup_cleanup(child):
    if child.get("status") != "NOT_STARTED":
        spec.require(child.get("reaped") is True and child.get("remaining_processes") == []
                     and child.get("stop_reason") != "SURVIVING_DESCENDANT", CLEANUP_UNVERIFIED)


def remove_scratch(path, deadline):
    budget = deadline - time.monotonic()
    if budget > 0 and path.is_dir():
        try:
            subprocess.run(["rm", "-rf", "--", str(path)], check=True, timeout=budget,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            # Work remains private in the runner scratch area until job teardown.
            pass


def receipt(slot, outcome, reason):
    record = cal2.receipt(slot, outcome, reason)
    row = slot[2][0]
    return record | {
        "slot": row["slot"], "selector": row["selector"], "role": row["role"], "argv": None, "cfg": row["cfg"], "jobs": 1,
        "overlay": row["overlay"],
        "env": None, "nominal_cap_kib": spec.LIMITS["singleton_kib"],
        "expected_unwind": row["unwind"], "resolved": None, "timings": {"verification_seconds": None,
        "compile_seconds": None}, "last_phase": UNKNOWN, "native_metrics": None, "properties": None,
        "binding": {"state": UNKNOWN, "role": row["role"]}, "covers": None, "child": None,
        "projection_complete": False, "effective_cap_kib": None, "memory_telemetry": None,
        "profile_rejection": None, "obligation": row["obligation"], "counter_encoding": row["counter_encoding"],
        "expected_verdict": row["expected_verdict"], "assertion_label": row["assertion_label"],
        "actual_verdict": None, "verdict_matches_expectation": False, "expectation_matches": False,
        "geometry": row["geometry"], "expected_stubs": row["stubs"], "expected_verified_stubs": row["replace"],
        "check_target": row["check"], "acceptance_vt_seconds": spec.LIMITS["acceptance_vt_seconds"],
        "call_site": row["call_site"], "gate": row["gate"], "contract": row["contract"], "observed_contract": None,
        "native_write_set": fallback_inspection.manual_write_set(
            "INSPECTION_NOT_STARTED" if row["inspect_write_set"] else "INSPECTION_NOT_REQUESTED"),
    }


def project_before_deadline(state, directory, record, deadline):
    path = state / "artifact" / "slots" / record["id"]
    payload = directory / "projection.tmp.json"
    budget = deadline - time.monotonic()
    if budget <= 0:
        raise TimeoutError("projection budget exhausted")
    subprocess.run([sys.executable, "-B", str(spec.HERE / "fallback_projection.py"),
                    str(path / "receipt.json"), str(directory), str(state.parent), str(payload)],
                   check=True, timeout=budget, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return spec.read(payload)


def stopped_outcome(child):
    if child.get("status") == "NOT_STARTED":
        return "NOT_STARTED"
    primary = child.get("primary_stop_reason") or child.get("stop_reason")
    if primary in ("RSS_LIMIT", "TIMEOUT", "LIVE_MEMORY_PRESSURE", "LIVE_MEMORY_RESERVE"):
        return primary
    return "INCOMPLETE"


def publish_before_deadline(path, content, deadline):
    """Stage the bounded write in a timed process and time the atomic commit."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".tmp")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("publication deadline exhausted before staging")
    try:
        subprocess.run([sys.executable, "-B", "-c",
                        "import sys; from pathlib import Path; Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())",
                        str(pending)], input=content, timeout=remaining, check=True)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("publication staging crossed the deadline") from exc
    if time.monotonic() >= deadline:
        raise TimeoutError("publication deadline exhausted before atomic commit")
    pending.replace(path)
    return time.monotonic()


def receipt_content(record):
    return (json.dumps(record, allow_nan=False, indent=2, ensure_ascii=False) + "\n").encode()


def checkpoint_slot(state, record, deadline, phase):
    path = state / "artifact" / "slots" / record["id"] / "receipt.json"
    content = receipt_content(record)
    recovered = False
    try:
        completed = publish_before_deadline(path, content, deadline)
    except TimeoutError:
        observed = time.monotonic()
        if phase != "AFTER_INSPECTOR":
            record["expectation_matches"] = False
        # The timed staging worker has exited. Commit the latest receipt before stopping the campaign.
        cal2.save_receipt(state, record)
        completed = time.monotonic()
        recovered = True
    else:
        if completed <= deadline:
            return True
        observed = completed
    record.setdefault("stop_campaign", "SLOT_RECEIPT_DEADLINE_EXHAUSTED")
    if phase != "AFTER_INSPECTOR":
        record["expectation_matches"] = False
    # The job finalizer adds the deadline observation to the committed receipt.
    cal2.dump(state / "receipt-deadlines" / f"{record['id']}.json", {
        "phase": phase, "deadline_monotonic": deadline, "receipt_write_completed_monotonic": completed,
        "observed_monotonic": observed, "slot_window_exceeded": True,
        "recovered_after_timed_write_timeout": recovered,
    })
    return False


def publish_native_excerpt(state, directory, record, deadline):
    """Add the already bounded worker output, keeping the primary slot evidence first."""
    evidence = record["native_write_set"]
    fragment = evidence.get("fragment")
    if fragment is None:
        return
    folder = state / "artifact" / "slots" / record["id"]
    member = folder / fallback_inspection.EXCERPT_NAME
    candidate = directory / "inspector" / member.name
    evidence["member"] = str(member.relative_to(state / "artifact"))
    prior_reason = evidence["reason"]
    try:
        if candidate.stat().st_size != fragment["bytes"]:
            raise ValueError("native excerpt size differs from the worker receipt")
        projection_size = (folder / "projection.json").stat().st_size if record["projection"] else 0
        receipt_size = len(receipt_content(record))
        if fragment["bytes"] > spec.LIMITS["inspector_excerpt_bytes"]:
            reason = "FRAGMENT_EXCERPT_CAP"
        elif receipt_size + fragment["bytes"] + projection_size > spec.LIMITS["projection_bytes"]:
            reason = "FRAGMENT_SLOT_CAP"
        elif time.monotonic() >= deadline:
            reason = "FRAGMENT_PUBLICATION_DEADLINE"
        else:
            candidate.replace(member)
            return
    except (OSError, ValueError):
        reason = "FRAGMENT_PUBLICATION_FAILED"
    evidence.update(member=None, reason=reason, inspection_reason=prior_reason)
    fallback_inspection.note_unpublished_blocks(evidence, reason)


def measure_slot(state, std, tool, request, slot, latest, *, pss_probe=None, pss_unavailable=None, tool_setup=None):
    key, mode, rows, seconds = slot
    started = time.monotonic()
    if started > latest:
        record = receipt(slot, "NOT_STARTED", "INSUFFICIENT_LATEST_START_WINDOW")
        record["latest_start_monotonic"] = latest
        cal2.save_receipt(state, record)
        return record

    directory = state / "work" / key
    tmp = directory / "tmp"
    tmp.mkdir(parents=True)
    argv = cal2.verify_argv(std, tool, directory, rows, request, mode)
    env = cal2.frozen_env(directory, rows[0]["cfg"], jobs=1)
    env["TMPDIR"] = str(tmp)
    finished_by = started + seconds
    record = receipt(slot, "INCOMPLETE", "INTERRUPTED_BEFORE_CHILD_RECEIPT")
    record["observed_contract"] = observe_contract(std, rows[0]["cfg"])
    record.update(argv=argv, cwd=str(directory), env={key: env.get(key) for key in (
        "KANI_JOBS", "CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "TMPDIR")},
        started_monotonic=started, latest_start_monotonic=latest,
        slot_deadline_monotonic=finished_by,
        supervisor_deadline_monotonic=min(started + spec.LIMITS["cold_wall_seconds"], finished_by - RECEIPT_SECONDS))
    if not checkpoint_slot(state, record, finished_by, "BEFORE_CHILD"):
        return record
    diagnostics = MemoryTelemetry(pss_probe, pss_unavailable=pss_unavailable)
    try:
        child = supervisor.run(argv, cwd=directory, env=env, directory=directory,
                               deadline=record["supervisor_deadline_monotonic"],
                               nominal_kib=spec.LIMITS["singleton_kib"], reserve_kib=spec.LIMITS["reserve_kib"],
                               diagnostics=diagnostics)
    except Exception as exc:
        record.update(reason=f"SUPERVISOR_ERROR: {type(exc).__name__}: {exc}"[:1024],
                      stop_campaign="RESOURCE_SUPERVISION_FAILED")
        checkpoint_slot(state, record, finished_by, "SUPERVISOR_ERROR")
        return record

    technical = stopped_outcome(child)
    _, memory_telemetry = diagnostics.publication()
    memory_telemetry.update(error=child.get("diagnostic_error"), pss_unavailable=pss_unavailable)
    record.update(child=child, memory_telemetry=memory_telemetry,
                  outcome=technical, reason=child.get("stop_reason"),
                  effective_cap_kib=child.get("effective_cap_kib"),
                  last_phase=child.get("last_observed_phase") or UNKNOWN,
                  censored=technical in {"RSS_LIMIT", "TIMEOUT", "LIVE_MEMORY_PRESSURE", "LIVE_MEMORY_RESERVE"})
    if child.get("stop_reason") in {"SAMPLER_ERROR", "PRESSURE_SAMPLER_ERROR", "SUPERVISOR_ERROR"}:
        record["stop_campaign"] = "RESOURCE_SUPERVISION_FAILED"
    elif child.get("status") != "NOT_STARTED":
        if not fallback_inspection.reap_confirmed(child):
            record["stop_campaign"] = "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"
        elif child.get("sampler_valid") is not True:
            record["stop_campaign"] = "RESOURCE_SUPERVISION_FAILED"
    if not checkpoint_slot(state, record, finished_by, "AFTER_CHILD"):
        return record

    inspector_receipt_room = True
    try:
        projection = project_before_deadline(state, directory, record, finished_by - 1)
        evidence = projection.pop("receipt_evidence")
        record.update(evidence)
        record.update(outcome=projection["outcome"], reason=projection.get("reason") or child.get("stop_reason"),
                      projection_complete=projection.get("complete"), covers=projection.get("cover_summary"),
                      projection_truncated=projection.get("projection_truncated", False))
        for field in ("timings", "last_phase", "last_phase_source", "last_phase_monotonic", "last_phase_timestamp",
                      "phase_observations", "solver_version", "resolved", "native_metrics"):
            record[field] = projection.get(field)
        if record["pin_drift"]:
            record["stop_campaign"] = "STOCK_EXPORT_TOOL_PIN_DRIFT"
        content = json.dumps(projection, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        receipt_bytes = len(receipt_content(record))
        slot_bytes_remaining = spec.LIMITS["projection_bytes"] - len(content) - receipt_bytes
        inspector_receipt_room = slot_bytes_remaining >= 128 * 1024
        if (slot_bytes_remaining >= 0
                and time.monotonic() < finished_by - 0.5):
            path = state / "artifact" / "slots" / key / "projection.json"
            if publish_before_deadline(path, content, finished_by - 0.5) <= finished_by - 0.5:
                record["projection"] = str(path.relative_to(state / "artifact"))
            else:
                record["publication_truncated"] = True
        else:
            record["publication_truncated"] = True
    except (OSError, ValueError, TimeoutError, subprocess.SubprocessError, KeyError) as exc:
        record["projection_error"] = f"{type(exc).__name__}: {exc}"[:1024]
    if record.get("stop_campaign") or record["projection"] is None or record.get("projection_truncated"):
        record["expectation_matches"] = False
    if record.get("stop_campaign") and record["outcome"] == "VERIFIED":
        record.update(outcome="INCOMPLETE", projection_complete=False, reason=record["stop_campaign"])
    if rows[0]["inspect_write_set"] and not inspector_receipt_room:
        reason = "INSPECTOR_RECEIPT_SLOT_CAP"
        record["native_write_set"] = fallback_inspection.manual_write_set(reason)
        fallback_inspection.note_unpublished_blocks(record["native_write_set"], reason)
    record["slot_elapsed_before_receipt_seconds"] = time.monotonic() - started
    in_window = checkpoint_slot(state, record, finished_by, "FINAL")
    if rows[0]["inspect_write_set"] and inspector_receipt_room and in_window and not record.get("stop_campaign"):
        receipt_path = state / "artifact" / "slots" / record["id"] / "receipt.json"
        inspector_deadline = finished_by - INSPECTOR_RECEIPT_SECONDS
        native, stop = fallback_inspection.inspect(record, directory, tool_setup, inspector_deadline,
                                                   env, receipt_path=receipt_path)
        record["native_write_set"] = native
        if stop:
            record["stop_campaign"] = stop
        publish_native_excerpt(state, directory, record, inspector_deadline)
        in_window = checkpoint_slot(state, record, finished_by, "AFTER_INSPECTOR")
    if (in_window and fallback_inspection.reap_confirmed(child)
            and record["native_write_set"].get("reap_confirmed", True)):
        remove_scratch(directory, finished_by)
    return record


def observe_contract(std, cfg):
    """The active `insert_tail` contract in this slot's checkout under its cfg; an error is recorded, not raised."""
    try:
        source = (std / spec.ROOT).with_suffix(".rs").read_text(encoding="utf-8")
        return spec.insert_tail_contract(source, cfg)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return {"error": f"{type(exc).__name__}: {exc}"[:512]}


# A v0 symbol of a closure inside an instantiation: `_R` (`NC` closure)* `I` (`N` namespace)+ crate root, then the
# crate and the nested identifiers with decimal lengths, then the generic arguments (`y` is `u64`).
V0_INSTANCE = re.compile(r"_R(?:NC)*I((?:N[a-zA-Z])+)C(?:s[0-9A-Za-z]*_)?")


def contracted_path(symbol):
    """Decode the instantiated function path and first type argument of a mangled contract symbol."""
    match = V0_INSTANCE.match(symbol) if isinstance(symbol, str) else None
    if match is None:
        return None
    at, names = match.end(), []
    for _ in range(len(match[1]) // 2 + 1):
        length = re.match(r"[1-9][0-9]*", symbol[at:])
        if length is None:
            return None
        at += length.end()
        at += symbol[at:at + 1] == "_"
        names.append(symbol[at:at + int(length[0])])
        at += int(length[0])
    return {"path": "::".join(names), "first_type_argument": symbol[at:at + 1] or None}


def leaf_problems(record, row, gated_rows, frozen):
    """Why one leaf receipt does not open the gate; empty when it checked the frozen contract at its `r`."""
    problems = []
    binding = record.get("binding") or {}
    located = binding.get("native_property_anchors") or {}
    if (record.get("outcome"), record.get("actual_verdict")) != ("VERIFIED", "VERIFIED"):
        # A censored or failed leaf has no binding to compare; its outcome is the reason.
        return [f"outcome {record.get('outcome')}: {str(record.get('reason'))[:96]}"]
    if record.get("expectation_matches") is not True or record.get("projection_complete") is not True:
        problems.append("expectation or projection incomplete")
    if binding.get("projection_state") != "COMPLETE":
        problems.append(f"projection_state {binding.get('projection_state', UNKNOWN)}")
    if ((located.get("anchors") or {}).get("active_ensures") or {}).get("state") != "OBSERVED" \
            or (located.get("write_set") or {}).get("state") != "OBSERVED":
        problems.append("checked ensures or write set not observed")
    rel = row["gate"]["rel"]
    if (record.get("id"), record.get("role"), record.get("check_target")) != (row["id"], "Check", "insert_tail") \
            or record.get("geometry", {}).get("rel") != [rel, rel] or record.get("gate") != row["gate"]:
        problems.append("receipt is not the frozen Check leaf of its r")
    anchors = binding.get("anchors") or {}
    target = anchors.get("target_fn")
    if not (isinstance(target, str) and re.sub(r"\s+", "", target) in ("insert_tail", frozen["target"])):
        problems.append(f"target_fn {target!r}")
    decoded = contracted_path(anchors.get("contracted_function_name"))
    if decoded != {"path": frozen["target"], "first_type_argument": "y"}:
        problems.append(f"contracted function {decoded and decoded['path']!r} is not {frozen['target']}::<u64, ..>")
    if record.get("cfg") != frozen["cfg"] or record.get("overlay") != frozen["overlay"]:
        problems.append("cfg set or overlay differs from the composition")
    observed = record.get("observed_contract")
    if record.get("contract") != row["contract"] or observed != row["contract"] \
            or (observed or {}).get("sha256") != frozen["contract_sha256"]:
        problems.append("checked insert_tail contract differs from the frozen lenform contract")
    for gated in gated_rows:
        if (gated["cfg"], gated["overlay"], gated["contract"], gated["replace"], gated["call_site"]) != (
                record.get("cfg"), record.get("overlay"), observed, [frozen["target"]], record.get("call_site")):
            problems.append(f"{gated['slot']} replaces another contract, cfg, overlay or call site")
    return problems


def leaf_gate(state, request):
    """Open only if the seven frozen leaves cover r = 1..7 with the same contract that the composition replaces."""
    frozen = request["leaf_gate"]
    roster = request["roster"]
    leaves = {row["id"]: row for row in roster if row["gate"]["role"] == "leaf"}
    gated = [row for row in roster if row["gate"]["role"] == "after_leaves"]
    reasons, summary = [], []
    if list(leaves) != frozen["leaves"] or sorted(row["gate"]["rel"] for row in leaves.values()) != frozen["rels"]:
        reasons.append("leaf rows do not cover r = 1..7 exactly once")
    for key, row in leaves.items():
        record = read_receipt(state / "artifact" / "slots" / key / "receipt.json")
        problems = ["receipt missing"] if record is None else leaf_problems(record, row, gated, frozen)
        reasons.extend(f"{row['slot']}: {problem}" for problem in problems)
        summary.append({"id": key, "slot": row["slot"], "rel": row["gate"]["rel"], "passed": not problems,
                        "outcome": (record or {}).get("outcome"),
                        "projection_state": ((record or {}).get("binding") or {}).get("projection_state"),
                        "contract_sha256": ((record or {}).get("observed_contract") or {}).get("sha256")})
    return {"state": "CLOSED" if reasons else "OPEN", "reasons": reasons[:32],
            "reasons_omitted": max(0, len(reasons) - 32),
            "passed": sum(item["passed"] for item in summary), "required": len(frozen["rels"]),
            "contract_sha256": frozen["contract_sha256"], "leaves": summary,
            "gated": [row["id"] for row in gated]}


def read_receipt(path):
    try:
        return spec.read(path)
    except (OSError, ValueError):
        return None


def measure(state, std, tool, request, boundaries):
    setup = spec.read(state / "setup.json")
    spec.require(setup["status"] == "READY", "setup or exact discovery failed")
    slots = expected_slots(request)
    stop = gate = None
    pss_probe = pss_unavailable = None
    try:
        pss_probe = PssProbe()
    except Exception as exc:
        pss_unavailable = f"PROBE_START_FAILED: {type(exc).__name__}: {exc}"[:300]
    latest = boundaries["slots_deadline"] - sum(
        slot[3] + spec.LIMITS["launch_headroom_seconds"] for slot in slots)
    for slot in slots:
        if stop is None and slot[2][0]["gate"]["role"] == "after_leaves":
            if gate is None:
                gate = leaf_gate(state, request)
                cal2.dump(state / "gate.json", gate)
            if gate["state"] != "OPEN":
                reason = f"LEAF_GATE_CLOSED: {gate['passed']}/{gate['required']} leaves; " + "; ".join(gate["reasons"])
                cal2.save_receipt(state, receipt(slot, "NOT_STARTED", reason[:1024]))
                latest += slot[3] + spec.LIMITS["launch_headroom_seconds"]
                continue
        if stop is None and time.monotonic() <= latest:
            try:
                overlay = slot[2][0]["overlay"]
                if spec.git(std, "rev-parse", "HEAD", deadline=latest) != overlay[0]:
                    spec.git(std, "checkout", "--detach", overlay[0], deadline=latest)
                spec.identity(std, overlay, deadline=latest)
                spec.identity(tool, spec.TOOL, deadline=latest)
            except Exception as exc:
                stop = f"PIN_CHECK_FAILED: {type(exc).__name__}: {exc}"[:1024]
        if stop is not None:
            cal2.save_receipt(state, receipt(slot, "NOT_STARTED", stop))
        else:
            record = measure_slot(state, std, tool, request, slot, latest,
                                  pss_probe=pss_probe, pss_unavailable=pss_unavailable, tool_setup=setup.get("tool"))
            stop = record.get("stop_campaign")
        latest += slot[3] + spec.LIMITS["launch_headroom_seconds"]
    if stop:
        raise cal2.RunError(stop)
    close_measurements(state, std, tool, request, setup, boundaries["verify_deadline"])


def close_measurements(state, std, tool, request, setup, verify_deadline):
    """Re-attest the stock tool at the fallback pin and record the final source identities."""
    started = time.monotonic()
    deadline = min(verify_deadline, started + spec.LIMITS["post_attestation_seconds"])
    record = {"status": "RUNNING", "started_monotonic": started, "deadline_monotonic": deadline,
              "version_first_lines": {}}
    path = state / "attestation.json"
    cal2.dump(path, record)
    try:
        tool_attestation._remaining(deadline)
        replay = tool_attestation.attest(tool, deadline, include_goto_cc=True,
                                        version_first_lines=record["version_first_lines"], expected_tool=spec.TOOL)
        spec.require(tool_attestation._runtime_identity(replay) == tool_attestation._runtime_identity(setup["tool"]),
                     "tool runtime identity changed between setup and final check")
        record["tool"] = spec.identity(tool, spec.TOOL, deadline=deadline)
        head = spec.git(std, "rev-parse", "HEAD", deadline=deadline)
        spec.require(head == request["overlay"][0], "final std checkout is not the lean overlay")
        record["overlay"] = spec.identity(std, request["overlay"], deadline=deadline)
        tool_attestation._remaining(deadline)
        cal2.dump(state / "end.json", {"tool": record["tool"], "overlay": record["overlay"],
                                      "tool_runtime_identity_rechecked": True,
                                      "measurements_finished_monotonic": time.monotonic()})
        record["status"] = "COMPLETE"
    except Exception as exc:
        timeout = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, tool_attestation.AttestationTimeout))
        record.update(status="TIMEOUT" if timeout else "FAILED", error=f"{type(exc).__name__}: {exc}"[:1024])
        raise
    finally:
        record["finished_monotonic"] = time.monotonic()
        cal2.dump(path, record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pins", "sources", "prepare", "measure", "finish"))
    args = parser.parse_args()
    state, std, tool = workspace()
    spec.require(cal2.platform_name() == "Linux" and os.environ.get("RUNNER_OS") == "Linux", "Ubuntu job is required")
    trigger = spec.check_trigger(expected_tree=os.environ.get(TRIGGER_TREE_ENV))
    if args.command == "pins":
        cal2.dump(state / "trigger.json", trigger)
        cal2.output("trigger_admitted", "true")
    if args.command == "finish":
        import fallback_report

        spec.require(spec.read(state / "trigger.json") == trigger, "pins admission receipt mismatch")
        pin_error = fallback_report.read_optional(state / "error.json") or {}
        request = spec.frozen_request()
        request_error = None
        if pin_error.get("stage") == "pins":
            request_error = pin_error["message"]
        else:
            try:
                request = spec.load()
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
                request_error = f"{type(exc).__name__}: {exc}"[:1024]
        fallback_report.finish(state, request, trigger=trigger, request_error=request_error)
        boundary = clocks(state, request)["finalize_deadline"]
        spec.require(time.monotonic() + 7 * 60 <= boundary, "latest artifact upload window exhausted")
        return
    request = spec.load()
    if args.command == "pins":
        cal2.output("std", spec.BASE[0])
        cal2.output("tool", spec.TOOL[0])
    elif args.command == "sources":
        sources(state, std, tool, request, trigger)
    elif args.command == "prepare":
        prepare(state, std, tool, request, clocks(state, request))
    else:
        measure(state, std, tool, request, clocks(state, request))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"[:2048]
        if os.environ.get(STATE_ENV):
            path = Path(os.environ[STATE_ENV]) / "error.json"
            if path.parent.is_dir() and not path.is_file():
                cal2.dump(path, {"stage": sys.argv[1], "message": message})
        print(f"REV2 fallback N8: {message}", file=sys.stderr)
        raise SystemExit(1)
