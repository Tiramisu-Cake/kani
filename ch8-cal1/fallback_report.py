# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Finalize bounded structured receipts for the N10 insertion loop contract job."""

import datetime
import os
import re

from fallback_inspection import EXCERPT_NAME, note_unpublished_blocks, truncate_goto_diagnostics
import fallback_request as spec
from fallback_run import UNKNOWN, clocks, expected_slots, receipt, receipt_content
from report import read_optional
from run import dump, save_receipt

REFERENCES = {"acceptance_verification_seconds": spec.LIMITS["acceptance_vt_seconds"],
              "cold_wall_seconds": spec.LIMITS["cold_wall_seconds"], "group_rss_kib": spec.LIMITS["singleton_kib"],
              "reserve_kib": spec.LIMITS["reserve_kib"]}
STAGES = ("trigger", "source", "setup", "discovery", "gate", "attestation", "end", "goto", "error")


def havoc_unwind(row):
    """PRESENT when a havoc fill unwinding property was reported; ABSENT only for a complete slot."""
    count = (((row.get("properties") or {}).get("unwind_observations") or {}).get("havoc_fill"))
    if isinstance(count, int) and count > 0:
        return "PRESENT"
    complete = (row.get("projection_complete") is True
                and (row.get("binding") or {}).get("projection_state") == "COMPLETE")
    return "ABSENT" if count == 0 and complete else UNKNOWN


def marker_numbers(metrics, kind):
    """The integers of the first native marker of `kind` on stdout, such as the symex steps or the VCC counts."""
    marker = ((((metrics.get("streams") or {}).get("stdout") or {}).get("first_marker_by_kind") or {}).get(kind)
              or {})
    text = marker.get("text")
    return [int(value) for value in re.findall(r"[0-9]+", text)] if isinstance(text, str) else None


def loop_summary(row):
    binding = row.get("binding") or {}
    located = (binding.get("native_property_anchors") or {}).get("loop_contract") or {}
    terminal = ((row.get("stock_terminal") or {}).get("has_loop_contracts"))
    return {"expected": (row.get("loop_contract_expected") or {}).get("mode"), "state": located.get("state", UNKNOWN),
            "loops": located.get("loops"), "classes": located.get("classes"), "problems": located.get("problems"),
            "head": (located.get("head") or {}).get("state"),
            "contract_pass": binding.get("contract_pass"), "has_loop_contracts": terminal,
            "rejection": row.get("loop_head_rejection")}


def slot_summary(row):
    child = row.get("child") or {}
    timing = row.get("timings") or {}
    metrics = row.get("native_metrics") or {}
    memory = row.get("memory_telemetry") or {}
    symex_steps = marker_numbers(metrics, "symex_steps")
    return {field: row.get(field) for field in (
        "id", "slot", "selector", "role", "overlay", "cfg", "gate", "object_bits", "outcome", "reason", "censored", "last_phase", "covers", "resolved",
        "profile_rejection", "obligation", "counter_encoding", "stub_comparison",
        "effective_cap_kib", "projection", "projection_complete", "publication_truncated", "receipt_deadline",
        "actual_verdict", "expected_verdict", "verdict_matches_expectation", "expectation_matches", "assertion_label",
    )} | {
        "wall_seconds": child.get("wall_seconds"), "peak_rss_kib": child.get("peak_rss_kib"),
        "cbmc_peak_rss_kib": (memory.get("cbmc_peak") or {}).get("cbmc_rss_kib"),
        "nearest_pss_to_cbmc_peak": memory.get("nearest_pss_to_cbmc_peak"),
        "driver_peak_while_cbmc_kib": ((memory.get("driver_peaks") or {}).get("while_verifier") or {}).get(
            "driver_rss_kib"),
        "driver_peak_after_cbmc_kib": ((memory.get("driver_peaks") or {}).get("after_verifier") or {}).get(
            "driver_rss_kib"),
        "driver_after_cbmc_samples": (memory.get("driver_peaks") or {}).get("after_verifier_samples"),
        "driver_after_cbmc_reason": (memory.get("driver_peaks") or {}).get("after_verifier_reason"),
        "driver_hwm_kib": (((memory.get("driver_peaks") or {}).get("hwm")) or {}).get("max_kib"),
        "driver_processes": (((memory.get("driver_peaks") or {}).get("hwm")) or {}).get("driver_processes"),
        "first_cnf_by_stream": {name: stream["first_cnf"] for name, stream in metrics.get("streams", {}).items()},
        "reaped": child.get("reaped"), "sampler_valid": child.get("sampler_valid"),
        "compile_seconds": timing.get("compile_seconds"), "verification_seconds": timing.get("verification_seconds"),
        "symex_seconds": timing.get("symex_seconds"), "ssa_seconds": timing.get("ssa_seconds"),
        "sat_seconds": timing.get("sat_seconds"), "symex_steps": symex_steps[0] if symex_steps else None,
        "vcc": marker_numbers(metrics, "vcc"), "loop_contract": loop_summary(row),
        "leaf_reference": (row.get("leaf_reference") or {}).get("state", UNKNOWN),
        "unwind_observations": ((row.get("properties") or {}).get("unwind_observations") or {}).get("count"),
        "havoc_unwind": havoc_unwind(row),
        "observed_contract_sha256": (row.get("observed_contract") or {}).get("sha256"),
        "contract_matches": row.get("observed_contract") == row.get("contract"),
        "binding_state": (row.get("binding") or {}).get("state", UNKNOWN),
        "binding_projection_state": (row.get("binding") or {}).get("projection_state", UNKNOWN),
        "n10_model": (((row.get("binding") or {}).get("native_property_anchors") or {}).get("n10_model") or {}).get(
            "state", UNKNOWN),
        "unbound_roles": (row.get("binding") or {}).get("unbound_roles"),
        "acceptance_vt_seconds": spec.LIMITS["acceptance_vt_seconds"],
        "native_write_set_state": (row.get("native_write_set") or {}).get("state", UNKNOWN),
        "native_write_set_mode": (row.get("native_write_set") or {}).get("mode"),
        "native_write_set_reason": (row.get("native_write_set") or {}).get("reason"),
        "inspector_wall_seconds": (row.get("native_write_set") or {}).get("elapsed_seconds"),
        "inspector_peak_rss_kib": (row.get("native_write_set") or {}).get("peak_rss_kib"),
        "native_excerpt": (row.get("native_write_set") or {}).get("member"),
        "receipt": f"slots/{row['id']}/receipt.json",
    }


COMPARED = ("verification_seconds", "wall_seconds", "peak_rss_kib", "cbmc_peak_rss_kib", "driver_hwm_kib",
            "symex_seconds", "symex_steps", "ssa_seconds", "compile_seconds")


def first_cnf(slot):
    cnf = (slot.get("first_cnf_by_stream") or {}).get("stdout") or {}
    return [cnf.get("variables"), cnf.get("clauses")] if cnf else None


def _ratios(values, base):
    def ratio(name):
        value, against = values.get(name), base.get(name)
        if name == "first_cnf":
            value, against = (value or [None])[0], (against or [None])[0]
        if type(value) in (int, float) and type(against) in (int, float) and against > 0:
            return round(value / against, 4)
        return None

    return {name: ratio(name) for name in (*COMPARED, "first_cnf")}


def comparison(slots, baseline, stock_reference, unbound_loop):
    """Each slot's measured values next to the plain N10 of this job, or when it did not complete, the same plain
    N10 on the same package under stock Kani (run 47744638023). Separately: this job's plain N10 against that stock
    run (patched against stock Kani, another runner), and every slot against the unbound loop slot of that run
    (whole-program DFCC with the loop unwound). `null` ratios mark missing values."""
    reference = next((slot for slot in slots if (slot.get("loop_contract") or {}).get("expected") == "absent"), {})
    usable = reference.get("outcome") == "VERIFIED" and reference.get("expectation_matches") is True
    stock = {name: stock_reference.get(name) for name in COMPARED} | {"first_cnf": stock_reference.get("first_cnf")}
    unbound = {name: unbound_loop.get(name) for name in COMPARED} | {"first_cnf": unbound_loop.get("first_cnf")}
    rows = []
    for slot in slots:
        values = {name: slot.get(name) for name in COMPARED} | {"first_cnf": first_cnf(slot)}
        base = stock
        if usable:
            base = {name: reference.get(name) for name in COMPARED} | {"first_cnf": first_cnf(reference)}
        rows.append({"id": slot["id"], "outcome": slot.get("outcome"),
                     "expectation_matches": slot.get("expectation_matches"),
                     "loop_contract": (slot.get("loop_contract") or {}).get("state"),
                     "loop_head": (slot.get("loop_contract") or {}).get("head"),
                     "values": values, "against": "JOB_REFERENCE" if usable else "STOCK_RUN_47744638023",
                     "ratio": _ratios(values, base),
                     "ratio_to_unbound_loop_run_47744638023": _ratios(values, unbound)})
    stock_row = None
    if reference:
        values = {name: reference.get(name) for name in COMPARED} | {"first_cnf": first_cnf(reference)}
        stock_row = {"id": reference.get("id"), "outcome": reference.get("outcome"), "usable": usable,
                     "ratio": _ratios(values, stock)}
    return {"baseline": baseline, "stock_reference": stock_reference, "unbound_loop_run": unbound_loop,
            "job_reference": reference.get("id"), "job_reference_usable": usable, "slots": rows,
            "patched_reference_against_stock": stock_row,
            "scope": "induction, decreases check and whole-program DFCC against the bounded N10 without DFCC; "
                     "not the isolated cost of the invariant"}


def goto_summary(artifact, stage):
    """The GOTO binding of the loop slot with its pre-run expectations; NOT_STARTED without a profile receipt."""
    import goto_binding_request as gspec
    from goto_binding_run import compare

    profiles = []
    for row in gspec.PROFILES:
        record = read_optional(artifact / "profiles" / row["id"] / "receipt.json")
        if record is None:
            profiles.append({"profile": row["id"], "slot": row["slot"], "status": "NOT_STARTED"})
            continue
        observed = record.get("observations")
        profiles.append({
            "profile": row["id"], "slot": row["slot"], "status": record.get("status"), "error": record.get("error"),
            "has_loop_contracts": (record.get("metadata") or {}).get("has_loop_contracts"),
            "harness_matches_source_run": record.get("harness_matches_source_run"),
            "files": {key: {"sha256": value.get("sha256"), "bytes": value.get("bytes")}
                      for key, value in (record.get("files") or {}).items()},
            "q1_reader_check": (observed or {}).get("q1_reader_check"),
            "q1_detail": (observed or {}).get("q1_detail"),
            "q2_called_instances": ((observed or {}).get("q2_detail") or {}).get("called_instances"),
            "expectations": compare(gspec.EXPECTATIONS[row["id"]], observed),
            "receipt": f"profiles/{row['id']}/receipt.json"})
    return {"status": (stage or {}).get("status", "NOT_STARTED"), "error": (stage or {}).get("error"),
            "stock_diagnostic": gspec.STOCK_DIAGNOSTIC, "profiles": profiles, "gates_slots": False}


def file_inventory(artifact, names):
    return {name: {"bytes": (artifact / name).stat().st_size, "sha256": spec.sha256(artifact / name)}
            for name in sorted(names)}


def omit_excerpt(native, reason):
    native.update(member=None, inspection_reason=native["reason"], reason=reason)
    note_unpublished_blocks(native, reason)


def fit_slot_receipt(record, projection_size):
    """Reclaim GOTO receipt space before applying the slot's usual cap rules."""
    if len(receipt_content(record)) + projection_size > spec.LIMITS["projection_bytes"]:
        return truncate_goto_diagnostics(record["native_write_set"])
    return False


def finish(state, request, *, trigger=None, request_error=None):
    artifact = state / "artifact"
    artifact.mkdir(exist_ok=True)
    stages = {name: read_optional(state / f"{name}.json") for name in STAGES}
    if request_error and stages["error"] is None:
        stages["error"] = {"stage": "frozen_inputs", "message": request_error}
    rows = []
    names = {"request.json", "SUMMARY.json"}
    error, setup = stages["error"] or {}, stages["setup"] or {}
    reason = request_error or error.get("message") or setup.get("error") or "SETUP_OR_MEASUREMENT_INTERRUPTED"
    for slot in expected_slots(request):
        folder = artifact / "slots" / slot[0]
        record = read_optional(folder / "receipt.json")
        if record is None:
            record = receipt(slot, "NOT_STARTED", reason)
            save_receipt(state, record)
        deadline = read_optional(state / "receipt-deadlines" / f"{slot[0]}.json")
        if deadline is not None:
            record["receipt_deadline"] = deadline
            if deadline["phase"] != "AFTER_INSPECTOR":
                record["expectation_matches"] = False
            save_receipt(state, record)
        receipt_path = folder / "receipt.json"
        projection = folder / "projection.json"
        name = str(projection.relative_to(artifact))
        has_projection = record.get("projection") == name and projection.is_file()
        projection_size = projection.stat().st_size if has_projection else 0
        if fit_slot_receipt(record, projection_size):
            save_receipt(state, record)
        receipt_size = receipt_path.stat().st_size
        spec.require(receipt_size <= spec.LIMITS["projection_bytes"], "fallback receipt exceeds the slot cap")
        pending_size = receipt_size
        if has_projection and projection_size + pending_size <= spec.LIMITS["projection_bytes"]:
            names.add(name)
            pending_size += projection_size
        elif record.get("projection") is not None:
            record.update(projection=None, publication_truncated=True, expectation_matches=False)
            save_receipt(state, record)
            pending_size = receipt_path.stat().st_size
        if name not in names:
            projection.unlink(missing_ok=True)

        native = record["native_write_set"]
        excerpt = folder / EXCERPT_NAME
        name = str(excerpt.relative_to(artifact))
        if native.get("member") is not None:
            member = native.get("fragment") or {}
            if (native["member"] != name or not excerpt.is_file()
                    or excerpt.stat().st_size != member.get("bytes")
                    or spec.sha256(excerpt) != member.get("sha256")):
                omit_excerpt(native, "FRAGMENT_MEMBER_MISSING_OR_CHANGED")
            elif excerpt.stat().st_size > spec.LIMITS["inspector_excerpt_bytes"]:
                omit_excerpt(native, "FRAGMENT_EXCERPT_CAP")
            elif excerpt.stat().st_size + pending_size > spec.LIMITS["projection_bytes"]:
                omit_excerpt(native, "FRAGMENT_SLOT_CAP")
            else:
                names.add(name)
            if name not in names:
                fit_slot_receipt(record, projection_size if record.get("projection") is not None else 0)
                save_receipt(state, record)
        if name not in names:
            excerpt.unlink(missing_ok=True)
        names.add(str(receipt_path.relative_to(artifact)))
        rows.append(record)

    for name, data in stages.items():
        if data is not None:
            dump(artifact / f"{name}.json", data)
            names.add(f"{name}.json")
    # The GOTO step publishes only its bounded members (each within 4 MiB, the profile within 12 MiB).
    for path in sorted((artifact / "profiles").rglob("*")) if (artifact / "profiles").is_dir() else []:
        if path.is_file() and path.suffix == ".json":
            names.add(str(path.relative_to(artifact)))
    dump(artifact / "request.json", request)
    try:
        boundaries = clocks(state, request)
    except (OSError, ValueError):
        boundaries = None
    measured = bool(stages["end"] and any((row.get("child") or {}).get("sampler_valid") for row in rows))
    summary = {
        "platform": "Linux", "calibration_status": "MEASURED" if measured else "INCOMPLETE",
        "go": request["go"], "proof_credit": request["proof_credit"], "references": REFERENCES,
        "discovery_status": (stages["discovery"] or {}).get("status", UNKNOWN),
        "smallsort_discovery": {
            profile: {key: ((stages["discovery"] or {}).get("profiles", {}).get(profile) or {}).get(key)
                      for key in ("cfg", "smallsort_registrations", "smallsort_total", "expected_smallsort",
                                  "smallsort_matches_expectation", "standard_registrations", "standard_sha256")}
            for profile, frozen in spec.PROFILES.items() if frozen["discover"]},
        "discovery_reconciliation": (stages["discovery"] or {}).get("reconciliation"),
        "leaf_reference": {"run_id": request["leaf_reference"]["run_id"], "gate": request["leaf_reference"]["gate"],
                           "applicability": (stages["setup"] or {}).get("leaf_reference", {"state": "NOT_EVALUATED"}),
                           "rerun": False},
        "kani": {"stock": request["stock_tool"], "patched": request["tool"],
                 "patch": request["kani_patch"]["sha256"],
                 "applied": {key: ((stages["source"] or {}).get("kani_patch") or {}).get(key)
                             for key in ("commit", "tree", "loop_contracts_blob")}},
        "goto_binding": goto_summary(artifact, stages["goto"]),
    }
    index = {
        "schema": "smallsort-n10-loop-invariant-patched-kani-artifact-v1",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "job_status": os.environ.get("REV2_FALLBACK_JOB_STATUS", UNKNOWN),
        "trigger": trigger or stages["trigger"], "run_id": os.environ.get("GITHUB_RUN_ID"),
        "attempt": os.environ.get("GITHUB_RUN_ATTEMPT"), "arch": os.environ.get("RUNNER_ARCH"),
        "base": request["base"], "base_parents": request["base_parents"],
        "smallsort_blob": request["smallsort_blob"], "overlay": request["overlay"],
        "overlay_chain": request["overlay_chain"], "cfg_sets": request["cfg_sets"], "new_cfgs": request["new_cfgs"],
        "replace_target": request["replace_target"], "insert_tail_contract": request["insert_tail_contract"],
        "standard_contract": request["standard_contract"],
        "leaf_reference": request["leaf_reference"], "baseline": request["baseline"], "cbmc": request["cbmc"],
        "tool": request["tool"], "stock_tool": request["stock_tool"], "kani_patch": request["kani_patch"],
        "overlay_bundle_sha256": request["overlay_bundle_sha256"],
        "frozen_request_sha256": spec.sha256(spec.HERE / "FALLBACK-REQUEST.json") if request_error is None else None,
        "request_error": request_error, "clocks": boundaries, "references": REFERENCES,
        "final_attestation_status": (stages["attestation"] or {}).get("status", "NOT_STARTED"),
        "summary": "SUMMARY.json", "go": request["go"], "proof_credit": request["proof_credit"],
        "dropped_optional_members": [],
    }
    while True:
        summary["slots"] = [slot_summary(row) for row in rows]
        summary["controls"] = [
            {key: row[key] for key in ("id", "outcome", "actual_verdict", "expected_verdict",
                                       "verdict_matches_expectation", "expectation_matches", "assertion_label")}
            for row in summary["slots"] if row["expected_verdict"] == "FAILED"
        ]
        summary["comparison"] = comparison(summary["slots"], request["baseline"], request["stock_reference"],
                                           request["unbound_loop_run"])
        dump(artifact / "SUMMARY.json", summary)
        members = file_inventory(artifact, names)
        dump(artifact / "index.json", index | {"members": members})
        total = sum(member["bytes"] for member in members.values()) + (artifact / "index.json").stat().st_size
        if total <= spec.LIMITS["artifact_bytes"]:
            break
        native = next((row for row in rows if row["native_write_set"].get("member") in members), None)
        if native:
            write_set = native["native_write_set"]
            name = write_set["member"]
            omit_excerpt(write_set, "FRAGMENT_JOB_CAP")
            row = native
            fit_slot_receipt(row, members.get(row.get("projection"), {}).get("bytes", 0))
        else:
            compacted = [row for row in rows if truncate_goto_diagnostics(row["native_write_set"])]
            if compacted:
                for row in compacted:
                    save_receipt(state, row)
                continue
            optional = [row for row in rows if row.get("projection") in members]
            spec.require(optional, "mandatory fallback receipts exceed the publication cap")
            row = max(optional, key=lambda item: members[item["projection"]]["bytes"])
            name = row["projection"]
            row.update(projection=None, publication_truncated=True, expectation_matches=False)
        (artifact / name).unlink()
        names.remove(name)
        index["dropped_optional_members"].append(name)
        save_receipt(state, row)
    for path in artifact.rglob("*.tmp"):
        path.unlink()
    published = {str(path.relative_to(artifact)) for path in artifact.rglob("*") if path.is_file()}
    spec.require(published == names | {"index.json"}, "unindexed file in fallback artifact")
