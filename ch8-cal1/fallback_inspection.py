# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Capture bounded GOTO excerpts for manual review after the Cell N8 Check."""

import hashlib
import json
from pathlib import Path
import re
import sys
import time

import fallback_native
import fallback_request as spec
import supervisor

EXCERPT_NAME = "native-excerpt.json"
WORKER_CAPTURE_BYTES = 4096
MAX_PHASE_RECEIPT_BYTES = 256 * 1024
CHUNK_BYTES = 64 * 1024
BLOCK_REASON_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")

RESOURCE_FIELDS = (
    "status", "stop_reason", "primary_stop_reason", "exit_code", "wall_seconds", "peak_rss_kib",
    "effective_cap_kib", "rss_scope", "reaped", "remaining_processes", "sampler_valid", "memory",
)


def manual_write_set(reason):
    return {"state": "UNKNOWN", "mode": "MANUAL_REVIEW", "reason": reason, "member": None}


def function_block_gaps(items, default=None):
    reasons = {}
    for item in items:
        if item.get("kind") in fallback_native.FUNCTION_ROLES:
            reasons.setdefault(item["kind"], item["reason"])
    gaps = []
    for role in fallback_native.FUNCTION_ROLES:
        reason = reasons.get(role, default)
        if reason is not None:
            code = reason.partition(":")[0]
            gaps.append({"kind": role, "reason": code if BLOCK_REASON_CODE.fullmatch(code) else "INSPECTION_FAILED"})
    return gaps


def note_unpublished_blocks(evidence, reason):
    evidence["function_block_gaps"] = function_block_gaps(evidence.get("function_block_gaps", []), reason)
    evidence["missing_function_blocks"] = list(fallback_native.FUNCTION_ROLES)


def truncate_goto_diagnostics(evidence):
    if "function_block_gaps" not in evidence and evidence.get("member") is None:
        return False
    omitted = (len(fallback_native.FUNCTION_ROLES) if evidence.get("member") is not None
               else len(evidence["function_block_gaps"]))
    # Keep this smaller than the initial manual-write-set entry, even with the count.
    compact = {"state": evidence["state"], "mode": evidence["mode"],
               "reason": "GOTO_TRUNCATED", "gaps_omitted": omitted}
    evidence.clear()
    evidence.update(compact)
    return True


def reap_confirmed(child):
    return (child.get("reaped") is True and child.get("remaining_processes") == []
            and child.get("stop_reason") != "SURVIVING_DESCENDANT")


def _json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode()


def _write_record(path, data):
    path.write_bytes(_json_bytes(data))


def _read_phase(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_PHASE_RECEIPT_BYTES + 1)
    if len(data) > MAX_PHASE_RECEIPT_BYTES:
        raise ValueError("inspection phase receipt exceeds its byte cap")
    return json.loads(data)


def _hash_capture(path, limit, deadline, *, collected=None):
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("inspection deadline while hashing capture")
            block = stream.read(min(CHUNK_BYTES, limit - total + 1))
            if not block:
                return {"sha256": digest.hexdigest(), "bytes": total}
            total += len(block)
            if total > limit:
                raise ValueError(f"{path.name} exceeds the capture cap")
            digest.update(block)
            if collected is not None:
                collected.extend(block)


def _same_source(data, expected):
    return (expected["complete"] is True and data["bytes"] == expected["captured_bytes"]
            and data["sha256"] == expected["sha256"])


def prepare(input_path, directory, deadline):
    import results

    record = spec.read(input_path)
    expected = record["observation_sources"]
    streams = {"regular_stdout": bytearray(), "regular_stderr": bytearray()}
    for source, name, limit in (("regular_stdout", "stdout.log", results.STDOUT_LIMIT),
                                ("regular_stderr", "stderr.log", results.STDERR_LIMIT),
                                ("stock_export", "export.json", results.MAX_INPUT_BYTES)):
        actual = _hash_capture(directory / name, limit, deadline, collected=streams.get(source))
        if not _same_source(actual, expected[source]):
            return {"reason": "REGULAR_OR_EXPORT_SOURCE_CHANGED"}

    # The unchanged command parser consumes bounded byte captures.
    stdout, stderr = map(bytes, streams.values())
    contract = record["binding"]["anchors"].get("contracted_function_name")
    commands = fallback_native.select_prepared_goto(stdout, stderr, directory, record["selector"], contract)
    if not commands.get("path"):
        return {"reason": "PREPARED_GOTO_NOT_IDENTIFIED", "commands": commands}
    before = fallback_native.read_inspector_file(Path(commands["path"]), directory, deadline)
    return {"reason": None, "commands": commands, "prepared_goto_before": before}


def extract(input_path, directory, deadline):
    private = input_path.parent
    prepared = _read_phase(private / "prepare.json")
    commands = prepared["commands"]
    after = fallback_native.read_inspector_file(Path(commands["path"]), directory, deadline)
    out = {"prepared_goto_after": after}
    if after != prepared["prepared_goto_before"]:
        return out | {"reason": "PREPARED_GOTO_CHANGED_DURING_INSPECTION"}

    native = spec.read(input_path)
    capture_dir = private / "show_goto"
    artifact_limit = spec.LIMITS["inspector_excerpt_bytes"]
    # Finish stderr hashing before a stdout scan can consume the deadline.
    stderr = _hash_capture(capture_dir / "stderr.log", spec.LIMITS["inspector_stderr_bytes"], deadline)
    excerpt = fallback_native.collect_excerpt(
        capture_dir / "stdout.log", commands, deadline, capture_truncated=native["stdout"]["truncated"],
        output_limit=artifact_limit - 1024)
    captures = {
        "stdout": native["stdout"] | excerpt["source"],
        "stderr": stderr | native["stderr"],
    }
    out["captures"] = captures
    out["missing_function_blocks"] = excerpt["anchors"]["missing_required"]
    out["function_block_gaps"] = function_block_gaps(excerpt["omissions"])
    artifact = {"schema": "smallsort-fallback-manual-goto-excerpt-v2", "selector": commands["selector"],
                "scope": "MANUAL_REVIEW", "capture": captures, "selection": excerpt}
    payload = _json_bytes(artifact)
    if len(payload) > artifact_limit:
        return out | {"reason": "EXTRACTION_OUTPUT_CAP"}
    if not excerpt["lines"]:
        return out | {"reason": native["reason"] or excerpt["reason"] or "EXTRACTION_NO_FRAGMENT"}
    (private / EXCERPT_NAME).write_bytes(payload)
    out["fragment"] = {"bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                       "complete": excerpt["complete"] and native["reason"] is None,
                       "truncated": excerpt["truncated"] or any(c["truncated"] for c in captures.values())}
    return out | {"reason": native["reason"] or excerpt["reason"]}


def inspect(record, directory, tool_setup, deadline, env, *, receipt_path):
    """Supervise preparation, native capture and extraction within one deadline."""
    limits = spec.LIMITS
    started = time.monotonic()
    deadline = min(deadline, started + limits["inspector_seconds"])
    evidence = manual_write_set("INSPECTION_NOT_STARTED") | {
        "selector": record.get("selector"), "referenced_observations": record.get("observation_sources"),
        "regular_and_export_outcome": record["outcome"], "budget_seconds": max(0, deadline - started),
        "slot_projection": record.get("projection"),
        "phases": {}, "reap_confirmed": True,
    }

    def finish(reason, stop=None):
        if evidence.get("fragment") is None:
            timed_out = reason.endswith(("_TIMEOUT", "_DEADLINE_EXHAUSTED")) or any(
                "TIMEOUT" in (phase["primary_stop_reason"], phase["stop_reason"])
                for phase in evidence["phases"].values()
            )
            note_unpublished_blocks(evidence, fallback_native.BLOCK_DEADLINE if timed_out else reason)
        peaks = [phase["peak_rss_kib"] for phase in evidence["phases"].values()
                 if phase.get("peak_rss_kib") is not None]
        return evidence | {"reason": reason, "elapsed_seconds": time.monotonic() - started,
                           "peak_rss_kib": max(peaks, default=None)}, stop

    if deadline <= started:
        return finish("NO_INSPECTION_WINDOW")
    child = record["child"]
    if (record.get("stop_campaign") or child.get("stop_reason") != "EXITED"
            or not reap_confirmed(child) or child.get("sampler_valid") is not True
            or record.get("capture_complete") is not True or record["outcome"] not in {"VERIFIED", "FAILED"}):
        return finish("INCOMPLETE_REGULAR_OR_STOCK_CHECK")
    binary = (tool_setup or {}).get("binaries", {}).get("goto_instrument")
    if not isinstance(binary, dict) or not isinstance(binary.get("path"), str):
        return finish("ATTESTED_INSPECTOR_MISSING")

    private = directory / "inspector"
    try:
        private.mkdir()
    except OSError as exc:
        return finish(f"INSPECTOR_SCRATCH_UNAVAILABLE: {exc}"[:512])
    evidence["limits"] = {"nominal_kib": limits["singleton_kib"], "reserve_kib": limits["reserve_kib"],
                          "stdout_bytes": limits["inspector_stdout_bytes"],
                          "stderr_bytes": limits["inspector_stderr_bytes"],
                          "excerpt_bytes": limits["inspector_excerpt_bytes"]}
    stop = None

    def run_phase(name, args, *, worker=False):
        nonlocal stop
        if time.monotonic() >= deadline:
            return None, f"INSPECTOR_{name.upper()}_DEADLINE_EXHAUSTED"
        caps = {stream: (WORKER_CAPTURE_BYTES if worker
                         else limits[f"inspector_{stream}_bytes"] - 2 * WORKER_CAPTURE_BYTES)
                for stream in ("stdout", "stderr")}
        try:
            phase = supervisor.run(
                args, cwd=directory, env=env, directory=private / name, deadline=deadline,
                nominal_kib=limits["singleton_kib"], reserve_kib=limits["reserve_kib"],
                stdout_cap_bytes=caps["stdout"], stderr_cap_bytes=caps["stderr"],
            )
        except Exception as exc:
            stop = "RESOURCE_SUPERVISION_FAILED"
            evidence["reap_confirmed"] = False
            return None, f"INSPECTOR_{name.upper()}_SUPERVISOR_ERROR: {exc}"[:512]
        evidence["phases"][name] = {key: phase.get(key) for key in RESOURCE_FIELDS} | {
            "argv": args, "capture_caps": caps,
        }
        if phase.get("status") != "NOT_STARTED":
            if not reap_confirmed(phase):
                stop = "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"
                evidence["reap_confirmed"] = False
                return phase, "INSPECTOR_REAP_UNCONFIRMED"
            if phase.get("sampler_valid") is not True:
                stop = "RESOURCE_SUPERVISION_FAILED"
                return phase, "INSPECTOR_MEMORY_TELEMETRY_INVALID"
        if phase.get("stop_reason") in {"SAMPLER_ERROR", "PRESSURE_SAMPLER_ERROR", "SUPERVISOR_ERROR"}:
            stop = "RESOURCE_SUPERVISION_FAILED"
        if phase.get("stop_reason") != "EXITED" or phase.get("exit_code") != 0:
            why = phase.get("stop_reason")
            suffix = why if why and why != "EXITED" else "FAILED"
            return phase, f"INSPECTOR_{name.upper()}_{suffix}"
        if any(phase.get(f"{stream}_complete") is not True for stream in caps):
            return phase, f"INSPECTOR_{name.upper()}_CAPTURE_TRUNCATED"
        return phase, None

    def worker_phase(name, input_path):
        output = private / f"{name}.json"
        argv = [sys.executable, "-B", str(Path(__file__).resolve()), name, str(input_path),
                str(directory), str(deadline), str(output)]
        _, failure = run_phase(name, argv, worker=True)
        if failure:
            return {}, failure
        try:
            data = _read_phase(output)
            reason = data.pop("reason")
        except (OSError, ValueError, KeyError) as exc:
            return {}, f"INSPECTOR_{name.upper()}_RECEIPT_FAILED: {exc}"[:512]
        return data, reason

    prepared, failure = worker_phase("prepare", receipt_path)
    evidence.update(prepared)
    if failure:
        return finish(failure, stop)

    argv = [binary["path"], "--show-goto-functions", prepared["prepared_goto_before"]["path"]]
    evidence.update(argv=argv, tool=binary)
    phase, failure = run_phase("show_goto", argv)
    if phase is None or stop or phase.get("status") == "NOT_STARTED":
        return finish(failure, stop)
    native = {stream: {"observed_bytes": phase.get(f"{stream}_bytes"),
                       "truncated": phase.get(f"{stream}_complete") is not True}
              for stream in ("stdout", "stderr")}
    evidence["captures"] = native
    try:
        _write_record(private / "capture.json", native | {"reason": failure})
    except OSError as exc:
        return finish(f"INSPECTOR_CAPTURE_RECEIPT_FAILED: {exc}"[:512])
    extracted, gap = worker_phase("extract", private / "capture.json")
    evidence.update(extracted)
    if failure and gap and gap != failure:
        evidence["capture_reason"] = failure
    return finish(gap or failure or "MANUAL_REVIEW_REQUIRED", stop)


def main():
    phase, source, work, deadline, dest = sys.argv[1:]
    operation = {"prepare": prepare, "extract": extract}[phase]
    try:
        result = operation(Path(source), Path(work), float(deadline))
    except TimeoutError:
        result = {"reason": f"INSPECTOR_{phase.upper()}_TIMEOUT"}
    except (OSError, ValueError, KeyError) as exc:
        result = {"reason": f"INSPECTOR_{phase.upper()}_FAILED: {exc}"[:512]}
    _write_record(Path(dest), result)


if __name__ == "__main__":
    main()
