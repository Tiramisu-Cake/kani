#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Read a bounded phase sidecar for the exact native N12 parser receipt."""

import argparse
import json
from pathlib import Path

MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_LINE_BYTES = 8192
MAX_RECORDS = 512
SCHEMA = "kani-cbmc-json-phase-v1"
STATES = ("STARTED", "ROOT_OPEN", "ROOT_CLOSED", "EOF", "READ_ERROR")
PHASES = {
    "parser_stop", "result_array_open", "result_array_closed", "result_object_closed",
    "property_before_decode", "property_after_raw_drop", "before_result_postprocess",
    "after_result_postprocess", "cbmc_reaped", "before_render", "after_render",
    "after_playback", "before_export_projection", "before_export_write", "after_export_write",
}


def natural(value):
    return type(value) is int and value >= 0


def valid_record(row):
    if not isinstance(row, dict) or row.get("schema") != SCHEMA:
        return False
    if not all(natural(row.get(key)) for key in ("pid", "mono_ns", "utc_ns")):
        return False
    if row["pid"] == 0 or row.get("utc_ns_caveat") != "sampled_at_emit; wall_clock_can_jump":
        return False
    if row.get("kind") == "root":
        line = row.get("last_root_line")
        state = row.get("state")
        return (
            state in STATES
            and line in (None, "[", "]")
            and row.get("complete") is (line == "]")
            and (state != "STARTED" or line is None)
            and (state != "ROOT_OPEN" or line == "[")
            and (state != "ROOT_CLOSED" or line == "]")
        )
    if row.get("kind") == "detail":
        phase = row.get("phase")
        return (
            isinstance(phase, str)
            and phase in PHASES
            and isinstance(row.get("fields"), dict)
            and all(row.get(key) is None or natural(row[key]) for key in ("rss_kib", "hwm_kib"))
        )
    if row.get("kind") == "child":
        status = row.get("prover_status")
        return natural(row.get("process_status")) and (
            status is None or (isinstance(status, str) and len(status.encode("utf-8", "surrogatepass")) <= 64)
        )
    return False


def make_receipt_fragment(path, driver_pid):
    if not natural(driver_pid) or driver_pid == 0:
        raise ValueError("expected a positive driver PID from the slot supervisor")

    reasons = set()
    metrics = {}
    pids = set()
    previous_mono = 0
    last_root = None
    root_states = []
    child_status = None
    seen = 0
    valid = 0
    malformed = 0

    try:
        with Path(path).open("rb") as sidecar:
            raw = sidecar.read(MAX_SNAPSHOT_BYTES + 1)
    except FileNotFoundError:
        raw = b""
        reasons.add("sidecar_missing")
    except OSError:
        raw = b""
        reasons.add("sidecar_unreadable")

    if len(raw) > MAX_SNAPSHOT_BYTES:
        raw = raw[:MAX_SNAPSHOT_BYTES]
        reasons.add("snapshot_byte_limit")
    if raw and not raw.endswith(b"\n"):
        reasons.add("truncated_final_line")
    if not raw and not reasons:
        reasons.add("sidecar_empty")

    for line in raw.split(b"\n")[:-1]:
        if seen >= MAX_RECORDS:
            reasons.add("record_limit")
            break
        seen += 1
        if len(line) + 1 > MAX_LINE_BYTES:
            malformed += 1
            reasons.add("line_byte_limit")
            continue
        try:
            row = json.loads(line)
        except (UnicodeError, ValueError, RecursionError):
            malformed += 1
            reasons.add("malformed_record")
            continue
        if not valid_record(row):
            malformed += 1
            reasons.add("invalid_record_shape")
            continue
        pids.add(row["pid"])
        if row["pid"] != driver_pid:
            reasons.add("driver_pid_mismatch")
            continue
        valid += 1
        if row["mono_ns"] < previous_mono:
            reasons.add("non_monotonic_records")
        previous_mono = row["mono_ns"]
        if row["kind"] == "root":
            last_root = row
            root_states.append(row["state"])
            continue
        if row["kind"] == "child":
            if child_status is not None or root_states[-1:] != ["EOF"]:
                reasons.add("unexpected_child_status")
            child_status = row
            continue

        phase = row["phase"]
        metric = metrics.setdefault(phase, {"count": 0, "first_mono_ns": row["mono_ns"]})
        metric["count"] += 1
        metric.update(last_mono_ns=row["mono_ns"], last_utc_ns=row["utc_ns"], last_fields=row["fields"])
        for key in ("rss_kib", "hwm_kib"):
            value = row.get(key)
            if value is not None:
                metric[f"max_{key}"] = max(metric.get(f"max_{key}", 0), value)
        if phase == "property_before_decode" and natural(row["fields"].get("len")):
            if row["fields"]["len"] > metric.get("largest_sampled_len", 0):
                metric["largest_sampled_len"] = row["fields"]["len"]
                metric["largest_sampled_property"] = row["fields"]

    if last_root is None:
        reasons.add("root_snapshot_missing")
    elif root_states != ["STARTED", "ROOT_OPEN", "ROOT_CLOSED", "EOF"]:
        reasons.add("complete_root_sequence_missing")
    if child_status is None:
        reasons.add("child_status_missing")

    return {
        "parser": "cbmc_json",
        "complete": last_root["complete"] if last_root else None,
        "last_root_line": last_root["last_root_line"] if last_root else None,
        "diagnostic_state": last_root["state"] if last_root else "UNKNOWN",
        "terminal_snapshot": not reasons,
        "process_status": child_status["process_status"] if child_status else None,
        "prover_status": child_status.get("prover_status") if child_status else None,
        "reasons": sorted(reasons),
        "driver_pids": sorted(pids),
        "records": valid,
        "malformed_records": malformed,
        "phases": metrics,
    }


def attach_to_receipt(slot_receipt, sidecar, driver_pid):
    """Called by slot supervision after reap and before cleanup/publication."""
    if slot_receipt.get("id") != "n12_fallback_original" or "cbmc_json" in slot_receipt:
        raise ValueError("expected an exact N12-ORIGINAL receipt without parser diagnostics")
    return {**slot_receipt, "cbmc_json": make_receipt_fragment(sidecar, driver_pid)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sidecar", type=Path)
    parser.add_argument("--driver-pid", type=int, required=True)
    parser.add_argument("--slot-receipt", type=Path)
    args = parser.parse_args()
    if args.driver_pid <= 0:
        parser.error("--driver-pid must be positive")
    if args.slot_receipt is None:
        result = make_receipt_fragment(args.sidecar, args.driver_pid)
    else:
        with args.slot_receipt.open(encoding="utf-8") as source:
            slot_receipt = json.load(source)
        result = attach_to_receipt(slot_receipt, args.sidecar, args.driver_pid)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
