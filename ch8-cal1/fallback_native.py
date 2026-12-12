# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Select a prepared GOTO and collect bounded native text excerpts."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

import fallback_binding


_MAX_SOURCE_BYTES = 64 * 1024 * 1024
_MAX_RESULT_BYTES = 1024 * 1024
_FUNCTION = re.compile(r"^\s*(.*?)\s*/\*\s*(.*?)\s*\*/\s*$")
_CARET = re.compile(r"^\^{20,}$")
_END_FUNCTION = re.compile(r"^\s*(?:[0-9]+:\s*)?END_FUNCTION\s*$")
FUNCTION_ROLES = ("root", "dispatcher", "check_closure", "wrapper", "assigns")
BLOCK_DEADLINE = "FUNCTION_BLOCK_DEADLINE"


def _json_bytes(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def _source(record: dict | None) -> dict | None:
    if not isinstance(record, dict):
        return None
    return record.get("command_source") or record.get("source")


def select_prepared_goto(stdout: bytes, stderr: bytes, work: Path, selector: str,
                         contracted_function_name: str) -> dict:
    """Select the unique regular GOTO used by this Check's exact DFCC command."""
    work = Path(os.path.abspath(os.fspath(work)))
    if not isinstance(contracted_function_name, str) or not contracted_function_name:
        return {"state": "UNKNOWN", "path": None, "selector": selector,
                "gaps": ["stock contracted_function_name is missing"]}
    expected = f"Checking harness {selector}...".encode()
    if [line for line in stdout.splitlines() if line.startswith(b"Checking harness ")] != [expected]:
        return {"state": "UNKNOWN", "path": None, "selector": selector,
                "gaps": ["regular capture has no unique exact selected harness"]}
    try:
        observed = fallback_binding._commands(stdout, stderr, work, work)
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        return {"state": "UNKNOWN", "path": None, "selector": selector,
                "gaps": [f"verbose command projection failed: {type(exc).__name__}"]}
    gaps = list(observed.get("gaps", []))
    if observed.get("prepared_input_state") != "exact":
        gaps.append("prepared GOTO path is not an exact regular file under the slot work directory")
    path = observed.get("prepared_input")
    try:
        prepared = Path(path) if isinstance(path, str) else None
        if prepared is None or not prepared.is_relative_to(work) or not prepared.is_file():
            gaps.append("prepared GOTO is missing, non-regular, or outside the slot work directory")
    except (OSError, ValueError):
        gaps.append("prepared GOTO path could not be validated")

    root_candidates = [item for item in observed.get("root_candidates", [])
                       if item.get("output_path") == path]
    root_symbol = root_candidates[0].get("symbol") if len(root_candidates) == 1 else None
    if len(root_candidates) != 1 or root_symbol != observed.get("root_symbol"):
        gaps.append("no unique goto-cc root is tied to the prepared CBMC input")
    dfcc = [item for item in observed.get("prepared_dfcc_commands", [])
            if item.get("goto_paths") == [path, path]
            and item.get("harness_symbol") == root_symbol
            and item.get("contract_symbol") == contracted_function_name]
    if len(dfcc) != 1:
        gaps.append("no unique --dfcc/--enforce-contract command joins this root, stock contract, and prepared input")

    cbmc = observed.get("cbmc_inputs", [])
    if len(cbmc) != 1 or cbmc[0].get("path") != path:
        gaps.append("prepared GOTO is not tied to exactly one CBMC argv")
    dfcc_commands = observed.get("dfcc_commands", [])
    if len(dfcc_commands) != 1 or (dfcc and dfcc_commands[0] != dfcc[0]):
        gaps.append("DFCC command count or identity is ambiguous")
    if len(root_candidates) == len(dfcc) == len(cbmc) == 1:
        ordered = [_source(group[0]) for group in (root_candidates, dfcc, cbmc)]
        if len({part["stream"] for part in ordered}) == 1 and not (
                ordered[0]["byte_start"] < ordered[1]["byte_start"] < ordered[2]["byte_start"]):
            gaps.append("same-stream command order does not support GOTO preparation")
    gaps = list(dict.fromkeys(gaps))
    complete = not gaps
    return {
        "state": "EXACT" if complete else "UNKNOWN",
        "path": path if complete else None,
        "selector": selector,
        "root_symbol": root_symbol,
        "contract_symbol": contracted_function_name,
        "dfcc_command": dfcc[0].get("argv") if len(dfcc) == 1 else None,
        "command_coordinates": {
            "root": _source(root_candidates[0]) if len(root_candidates) == 1 else None,
            "dfcc": _source(dfcc[0]) if len(dfcc) == 1 else None,
            "cbmc": _source(cbmc[0]) if len(cbmc) == 1 else None,
        },
        "root_command": root_candidates[0]["argv"] if len(root_candidates) == 1 else None,
        "cbmc_command": cbmc[0]["argv"] if len(cbmc) == 1 else None,
        "gaps": gaps[:12],
    }


def read_inspector_file(path: Path, work: Path, deadline: float) -> dict:
    """Hash an unchanged regular prepared GOTO file beneath the private slot."""
    path, work = Path(path), Path(work)
    resolved = path.resolve(strict=True)
    root = work.resolve(strict=True)
    if path != resolved or not resolved.is_relative_to(root):
        raise ValueError("prepared GOTO path is non-canonical or escapes the slot work directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("prepared GOTO input is not a regular file")
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError("prepared GOTO hashing deadline expired")
                block = stream.read(1024 * 1024)
                if not block:
                    break
                total += len(block)
                digest.update(block)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, field) != getattr(after, field) for field in fields):
            raise ValueError("prepared GOTO input changed while hashing")
        return {"path": str(path), "bytes": total, "sha256": digest.hexdigest(),
                "device": after.st_dev, "inode": after.st_ino,
                "mtime_ns": after.st_mtime_ns, "ctime_ns": after.st_ctime_ns}
    finally:
        os.close(fd)


def collect_excerpt(path: Path, commands: dict, deadline: float, *,
                    capture_truncated: bool = False, output_limit: int = _MAX_RESULT_BYTES) -> dict:
    """Index original function ranges, then publish whole blocks within the JSON cap."""
    roles = FUNCTION_ROLES
    root = commands["root_symbol"]
    wrapper = commands["contract_symbol"]
    assigns = f"contract::{wrapper}::assigns"
    wrapper_call = re.compile(r"^\s*(?:\d+:\s*)?CALL (?:.* := )?" + re.escape(wrapper) + r"\s*\(")
    cell = re.compile(r"\b(?:cell::)?Cell\s*<\s*u8\s*>")
    default_method = re.compile(r"\bUnstableSmallSortTypeImpl\s*>\s*::\s*small_sort(?:$|::)")
    digest = hashlib.sha256()
    total = line_number = 0
    source_reason = None
    source_capped = False
    replay_expired = False
    delimiter = None
    active = None
    candidates = {role: [] for role in roles}

    def close(reason=None, line=None, end=None):
        nonlocal active
        if active is None:
            return
        role = active.pop("role")
        called_wrapper = active.pop("called_wrapper")
        if role == "check_closure" and not called_wrapper:
            active = None
            return
        active.update(source_end_line=line, source_byte_end=end, gap=reason)
        # Two candidates suffice to report ambiguity without buffering the file.
        if len(candidates[role]) < 2:
            candidates[role].append(active)
        active = None

    def begin(display, symbol, line, offset):
        # The wrapper and assigns names come from the enforced command, not a
        # guess at their mangled names. The Cell trait names are display names.
        if symbol == root:
            role = "root"
        elif symbol == wrapper:
            role = "wrapper"
        elif symbol == assigns:
            role = "assigns"
        elif cell.search(display) and default_method.search(display) and "::{closure#" not in display:
            role = "dispatcher"
        elif "::{closure#" in display:
            # The chosen wrapper is nested in Check. The exact CALL spelling
            # identifies its enclosing block without evaluating any GOTO path.
            role = "check_closure"
        else:
            return None
        return {"role": role, "kinds": [role], "function": symbol, "display": display,
                "start_line": line, "byte_start": offset, "complete": False, "called_wrapper": False}

    def read_source(stream):
        nonlocal total, line_number, source_capped, delimiter, active
        while total < _MAX_SOURCE_BYTES:
            if time.monotonic() >= deadline:
                raise TimeoutError("native stdout scan deadline expired")
            start = total
            remaining = _MAX_SOURCE_BYTES - total
            raw = stream.readline(min(remaining, _MAX_RESULT_BYTES + 1))
            if not raw:
                break
            total += len(raw)
            digest.update(raw)
            line_number += 1
            oversized = len(raw) > _MAX_RESULT_BYTES
            while oversized and not raw.endswith(b"\n") and total < _MAX_SOURCE_BYTES:
                if time.monotonic() >= deadline:
                    raise TimeoutError("native stdout scan deadline expired")
                raw = stream.readline(min(_MAX_SOURCE_BYTES - total, 64 * 1024))
                total += len(raw)
                digest.update(raw)
                if not raw:
                    break
            if oversized:
                if active:
                    active.setdefault("input_gap", "FUNCTION_BLOCK_EXCERPT_CAP")
                delimiter = None
                continue
            if not raw.endswith(b"\n") and (capture_truncated or total == _MAX_SOURCE_BYTES):
                close("CAPTURE_TRUNCATED_BEFORE_END_FUNCTION")
                break
            text = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if _CARET.fullmatch(text):
                close("NEXT_FUNCTION_HEADER_BEFORE_END_FUNCTION")
                delimiter = (line_number, start)
            elif delimiter and (header := _FUNCTION.fullmatch(text)):
                active = begin(*header.groups(), *delimiter)
                delimiter = None
            elif text.strip():
                delimiter = None
                if active:
                    if active["role"] == "check_closure" and wrapper_call.match(text):
                        active["called_wrapper"] = True
                    if _END_FUNCTION.fullmatch(text):
                        close(active.pop("input_gap", None), line_number, total)
        source_capped = total == _MAX_SOURCE_BYTES and bool(stream.read(1))
        if active:
            close("CAPTURE_TRUNCATED_BEFORE_END_FUNCTION" if capture_truncated or source_capped
                  else "SOURCE_ENDED_BEFORE_END_FUNCTION")

    def replay(stream, block, budget):
        if time.monotonic() >= deadline:
            return None, BLOCK_DEADLINE
        start, end = block["byte_start"], block["source_byte_end"]
        if end - start > budget:
            return None, "FUNCTION_BLOCK_EXCERPT_CAP"
        stream.seek(start)
        rows, size = [], 0
        for number in range(block["start_line"], block["source_end_line"] + 1):
            if time.monotonic() >= deadline:
                return None, BLOCK_DEADLINE
            raw = stream.readline(end - start)
            if not raw:
                return None, "FUNCTION_BLOCK_SOURCE_CHANGED"
            try:
                text = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return None, "FUNCTION_BLOCK_INVALID_UTF8"
            row = {"line": number, "byte_start": start, "byte_end": start + len(raw), "text": text}
            size += len(_json_bytes(row)) + 1
            if size > budget:
                return None, "FUNCTION_BLOCK_EXCERPT_CAP"
            rows.append(row)
            start += len(raw)
        if start != end:
            return None, "FUNCTION_BLOCK_SOURCE_CHANGED"
        return (rows, size), None

    lines = []
    # Leave space for selected-block metadata and the top-level selection index.
    budget = output_limit - 2048
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("native stdout is not a regular file")
            read_source(stream)
            for role in roles:
                found = candidates[role]
                for block in found:
                    budget -= len(_json_bytes(block)) + 128
                if len(found) != 1:
                    for block in found:
                        block["gap"] = block["gap"] or "AMBIGUOUS_FUNCTION_HEADER"
                    continue
                block = found[0]
                if block["gap"] is None:
                    material, block["gap"] = replay(stream, block, budget)
                    if block["gap"] == BLOCK_DEADLINE:
                        replay_expired = True
                        break
                    if material is not None:
                        rows, size = material
                        lines.extend(rows)
                        budget -= size
                        block.update(complete=True, end_line=block["source_end_line"],
                                     byte_end=block["source_byte_end"])
            after = os.fstat(fd)
            if any(getattr(before, field) != getattr(after, field) for field in (
                    "st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")):
                source_reason = "source_changed_while_reading"
                lines.clear()
                for found in candidates.values():
                    for block in found:
                        block.update(complete=False, gap="FUNCTION_BLOCK_SOURCE_CHANGED")
                        block.pop("end_line", None)
                        block.pop("byte_end", None)
    except TimeoutError:
        source_reason = "deadline_expired"
        close(BLOCK_DEADLINE)
    except (OSError, ValueError):
        source_reason = "source_unavailable"
        close("FUNCTION_BLOCK_SOURCE_CHANGED")

    blocks = sorted((block for found in candidates.values() for block in found), key=lambda block: block["start_line"])
    lines.sort(key=lambda row: row["line"])
    observed = {role: any(block["complete"] for block in candidates[role]) for role in roles}
    missing = [role for role in roles if not candidates[role]]
    ambiguous = [role for role in roles if len(candidates[role]) > 1]
    if source_reason == "deadline_expired":
        missing_reason = BLOCK_DEADLINE
    elif source_reason:
        missing_reason = "FUNCTION_BLOCK_SOURCE_UNAVAILABLE"
    elif source_capped or capture_truncated:
        missing_reason = "CAPTURE_TRUNCATED_BEFORE_HEADER"
    else:
        missing_reason = "FUNCTION_HEADER_NOT_FOUND"
    for block in blocks:
        if not block["complete"] and block["gap"] is None:
            block["gap"] = BLOCK_DEADLINE if replay_expired else missing_reason
    omissions = [{"kind": role, "reason": missing_reason} for role in missing]
    omissions.extend({"kind": block["kinds"][0], "function": block["function"], "reason": block["gap"]}
                     for block in blocks if not block["complete"])
    reason = None
    if source_reason:
        omissions.append({"reason": source_reason})
        reason = "source_incomplete"
    elif source_capped or capture_truncated:
        reason = "source_cap_truncated"
    elif replay_expired:
        reason = "excerpt_deadline"
    elif any("CAP" in item["reason"] for item in omissions):
        reason = "excerpt_cap"
    elif ambiguous:
        reason = "required_function_block_ambiguous:" + ",".join(ambiguous)
    elif not all(observed.values()):
        reason = "required_function_block_missing_or_incomplete:" + ",".join(
            role for role in roles if not observed[role])
    return {"schema": "fallback-native-excerpt-v2", "complete": reason is None, "reason": reason,
            "source": {"sha256": digest.hexdigest(), "bytes": total,
                       "truncated": bool(source_reason or source_capped or capture_truncated)},
            "anchors": observed | {"missing_required": [role for role in roles if not observed[role]],
                                   "ambiguous_required": ambiguous},
            "blocks": blocks, "lines": lines, "omissions": omissions,
            "truncated": reason in {"source_incomplete", "source_cap_truncated", "excerpt_cap", "excerpt_deadline"}
                         or any(item["reason"] in {BLOCK_DEADLINE, "CAPTURE_TRUNCATED_BEFORE_END_FUNCTION"}
                                for item in omissions)}
