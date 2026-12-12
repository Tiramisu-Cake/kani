# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""The GOTO binding diagnostic of the loop slot: one profile and its bounded analysis worker.

`fallback_run.py goto` calls `capture_profile` after the slots, with the job's patched Kani and package: Kani code
generation under the slot's cfg, `goto-cc --function`, the driver's DFCC pass and its verbose twin,
`--show-goto-functions` before and after DFCC, and `analyze`, the worker that reads both GOTO binaries.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

import fallback_request as spec
import goto_binding_request as gspec
import run as cal2
import supervisor

RESOURCE_FIELDS = ("status", "stop_reason", "primary_stop_reason", "exit_code", "wall_seconds", "peak_rss_kib",
                   "effective_cap_kib", "reaped", "remaining_processes", "sampler_valid", "stdout_bytes",
                   "stdout_complete", "stderr_bytes", "stderr_complete")
OPTIONAL_PHASES = ("dfcc_verbose", "show_before", "show_after")
AFTER_DFCC_PHASES = ("dfcc_verbose", "show_after")
MEMBERS = ("binary-before.json", "binary-after.json", "text-before.json", "text-after.json", "dfcc-log.json")


def file_identity(path, *, cap=None):
    """SHA-256 and size of a regular file, streamed."""
    path = Path(path)
    spec.require(path.is_file() and not path.is_symlink(), f"{path.name} is not a regular file")
    digest, total = hashlib.sha256(), 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            total += len(block)
            if cap is not None and total > cap:
                raise ValueError(f"{path.name} exceeds its byte cap")
            digest.update(block)
    return {"path": str(path), "sha256": digest.hexdigest(), "bytes": total}


def substitute(template, values):
    return [values.get(token, token) for token in template]


def tail(path, limit):
    try:
        with Path(path).open("rb") as stream:
            stream.seek(max(0, Path(path).stat().st_size - limit))
            return stream.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return None


def run_phase(record, name, argv, *, cwd, env, work, deadline):
    """One supervised child within its phase window; the receipt keeps resources, stream hashes and a tail."""
    limits = gspec.LIMITS
    started = time.monotonic()
    window = min(deadline, started + limits["phase_seconds"][name])
    spec.require(window > started + 1, f"no window left for {name}")
    directory = work / "phases" / name
    phase = {"argv": argv, "window_seconds": window - started}
    record["phases"][name] = phase
    child = supervisor.run(argv, cwd=cwd, env=env, directory=directory, deadline=window,
                           nominal_kib=limits["phase_kib"][name], reserve_kib=limits["reserve_kib"],
                           stdout_cap_bytes=limits["stdout_bytes"][name], stderr_cap_bytes=limits["stderr_bytes"])
    phase.update({key: child.get(key) for key in RESOURCE_FIELDS})
    for stream in ("stdout", "stderr"):
        path = directory / f"{stream}.log"
        if path.is_file():
            phase[f"{stream}_sha256"] = file_identity(path)["sha256"]
    phase["stderr_tail"] = tail(directory / "stderr.log", limits["tail_bytes"])
    if not cal2.child_ok(child):
        phase["stdout_tail"] = tail(directory / "stdout.log", limits["tail_bytes"])
        raise cal2.RunError(f"{name} failed: {child.get('stop_reason')}, exit code {child.get('exit_code')}")
    return directory


def harness_metadata(work, selector=spec.SELECTOR):
    """The unique metadata entry of the exact root among the Kani metadata files of this profile."""
    limits = gspec.LIMITS
    files = sorted(Path(work).rglob("*.kani-metadata.json"))
    spec.require(0 < len(files) <= limits["metadata_files"], f"{len(files)} Kani metadata files")
    found = []
    for path in files:
        spec.require(path.stat().st_size <= limits["metadata_bytes"], "oversized Kani metadata")
        data = json.loads(path.read_text(encoding="utf-8"))
        for harness in data.get("proof_harnesses", []):
            name = harness.get("pretty_name", "")
            if name == selector or name == "core::" + selector:
                found.append((path, harness))
    spec.require(len(found) == 1, f"{len(found)} metadata entries of the exact root")
    path, harness = found[0]
    goto_file = Path(harness["goto_file"])
    if not goto_file.is_absolute():
        goto_file = Path(work) / goto_file
    goto_file = goto_file.resolve()
    spec.require(goto_file.name.endswith(".symtab.out") and goto_file.is_relative_to(Path(work).resolve()),
                 "the harness model is not a .symtab.out file of this profile")
    linked = goto_file.with_name(goto_file.name[:-len(".symtab.out")] + ".out")
    attributes = harness.get("attributes") or {}
    return {"metadata_file": file_identity(path), "mangled_name": harness["mangled_name"],
            "pretty_name": harness["pretty_name"], "has_loop_contracts": harness.get("has_loop_contracts"),
            "contract": harness.get("contract"), "goto_file": str(goto_file), "linked": str(linked),
            "original_file": harness.get("original_file"), "original_start_line": harness.get("original_start_line"),
            "attributes": {key: attributes.get(key) for key in ("kind", "unwind_value", "stubs", "verified_stubs")
                           if key in attributes}}


def capture_profile(state, std, tool, request, row, tools, deadline):
    limits = gspec.LIMITS
    work = state / "work" / row["id"]
    record = {"profile": row["id"], "slot": row["slot"], "cfg": row["cfg"], "dfcc": row["dfcc"],
              "status": "RUNNING", "phases": {}, "files": {}, "deadline_monotonic": deadline}
    path = state / "artifact" / "profiles" / row["id"] / "receipt.json"
    try:
        (work / "tmp").mkdir(parents=True)
        env = cal2.frozen_env(work, row["cfg"], jobs=1)
        env["TMPDIR"] = str(work / "tmp")
        for key, value in row["env"].items():
            spec.require(env.get(key) == value, f"environment {key} differs from the frozen profile")
        record["env"] = {key: env.get(key) for key in spec.ENV_KEYS}
        argv = spec.concrete_argv(row["codegen_argv"], tool=tool, std=std, work=work)
        run_phase(record, "codegen", argv, cwd=work, env=env, work=work, deadline=deadline)
        meta = harness_metadata(work)
        record["metadata"] = meta
        harness = meta["mangled_name"]
        record["harness_matches_source_run"] = harness == request["source_run"]["harness_symbol"]
        record["has_loop_contracts_as_expected"] = meta["has_loop_contracts"] is row["expected_has_loop_contracts"]
        record["files"]["symtab"] = file_identity(meta["goto_file"], cap=limits["goto_bytes"])
        record["files"]["linked"] = file_identity(meta["linked"], cap=limits["goto_bytes"])
        goto = work / "goto"
        goto.mkdir()
        values = {"<goto-cc>": tools["goto_cc"], "<goto-instrument>": tools["goto_instrument"],
                  "<linked>": meta["linked"], "<harness>": harness, "<before>": str(goto / "before.out"),
                  "<after>": str(goto / "after.out"), "<after-verbose>": str(goto / "after-verbose.out")}
        tool_env = dict(env)
        record["optional_failures"] = {}
        record["dfcc_error"] = None
        # The text before DFCC comes first and a DFCC failure stops only the phases that need its output: the
        # GOTO before DFCC is still analyzed, so questions 1 and 3 keep their answers.
        for phase in ("specialize", "show_before", "dfcc", "dfcc_verbose", "show_after"):
            argv = substitute(request["tool_argv"][phase], values)
            if record["dfcc_error"] is not None and phase in AFTER_DFCC_PHASES:
                record["optional_failures"][phase] = "SKIPPED_AFTER_DFCC_FAILURE"
            elif phase == "dfcc":
                try:
                    run_phase(record, phase, argv, cwd=work, env=tool_env, work=work, deadline=deadline)
                except (cal2.RunError, supervisor.SupervisorError, ValueError) as exc:
                    record["dfcc_error"] = f"{type(exc).__name__}: {exc}"[:1024]
            elif phase in OPTIONAL_PHASES:
                # The verbose twin and the text views add evidence; an output cap there must not cost the binary.
                try:
                    run_phase(record, phase, argv, cwd=work, env=tool_env, work=work, deadline=deadline)
                except (cal2.RunError, supervisor.SupervisorError, ValueError) as exc:
                    record["optional_failures"][phase] = f"{type(exc).__name__}: {exc}"[:512]
            else:
                run_phase(record, phase, argv, cwd=work, env=tool_env, work=work, deadline=deadline)
            if phase == "specialize":
                # The DFCC input before DFCC runs; it is hashed again after all GOTO phases.
                record["files"]["before"] = file_identity(goto / "before.out", cap=limits["goto_bytes"])
        for name, phase in (("after", "dfcc"), ("after_verbose", "dfcc_verbose")):
            target = goto / f"{name.replace('_', '-')}.out"
            if record["dfcc_error"] is None and phase not in record["optional_failures"]:
                record["files"][name] = file_identity(target, cap=limits["goto_bytes"])
        record["files"]["before_after_dfcc"] = file_identity(goto / "before.out")
        record["files"]["linked_after_specialize"] = file_identity(meta["linked"])
        record["before_unchanged_by_dfcc"] = (record["files"]["before_after_dfcc"]["sha256"]
                                              == record["files"]["before"]["sha256"])
        record["linked_unchanged"] = (record["files"]["linked_after_specialize"]["sha256"]
                                      == record["files"]["linked"]["sha256"])
        record["verbose_output_identical"] = (record["dfcc_error"] is None and
                                              record["files"].get("after_verbose", {}).get("sha256")
                                              == record["files"]["after"]["sha256"])
        output = work / "analysis"
        output.mkdir()
        cal2.dump(output / "phases.json", {name: name not in record["optional_failures"] for name in OPTIONAL_PHASES}
                  | {"dfcc": record["dfcc_error"] is None})
        # A relative budget: the worker reads its own monotonic clock, as the self-test scales do in-process.
        now = time.monotonic()
        budget = min(deadline, now + limits["phase_seconds"]["analyze"]) - now - 10
        run_phase(record, "analyze", [sys.executable, "-B", str(Path(__file__).resolve()), "analyze", str(work),
                                      harness, str(output), repr(budget)],
                  cwd=work, env=tool_env, work=work, deadline=deadline)
        folder = path.parent
        folder.mkdir(parents=True, exist_ok=True)
        total = 0
        record["members"] = {}
        for name in MEMBERS:
            source = output / name
            size = source.stat().st_size
            total += size
            spec.require(size <= limits["member_bytes"] and total <= limits["profile_bytes"],
                         f"{name} exceeds the artifact caps")
            source.replace(folder / name)
            record["members"][name] = file_identity(folder / name)
        record["observations"] = observations(folder, record)
        if record["dfcc_error"] is not None:
            record.update(status="DFCC_FAILED", error=record["dfcc_error"])
        else:
            record["status"] = "COMPLETE"
    except Exception as exc:
        record.update(status="FAILED", error=f"{type(exc).__name__}: {exc}"[:2048])
    finally:
        record["finished_monotonic"] = time.monotonic()
        cal2.dump(path, record)
    return record


def observations(folder, record):
    """The three questions from the published members, mechanically; expectations stay separate."""
    before = json.loads((folder / "binary-before.json").read_text())
    after = json.loads((folder / "binary-after.json").read_text())
    available = after.get("state") != "NOT_AVAILABLE"
    log = json.loads((folder / "dfcc-log.json").read_text())
    called = before["called_from_small_sort_fallback"]
    after_rows = {item["function"]: item for item in after.get("functions", [])}
    instance, unrecorded = [], []
    for name in called:
        item = after_rows.get(name)
        if item is None:
            unrecorded.append(name)
        classes = (item or {}).get("assert_classes", {})
        instance.append({
            "function": name,
            "loop_assertions": {cls: count for cls, count in classes.items() if cls.startswith("loop_")},
            "loop_write_set_symbols": (item or {}).get("loop_write_set_symbols"),
            "dfcc_instrumented": log["exact"]["focus"].get(name, {}).get("instrumented"),
            "skipped_loop_warnings": log["exact"]["focus"].get(name, {}).get("skipped_loop_warnings"),
        })
    # DFCC creates a `__write_set_loop_<n>` symbol for every loop of a function it processes with loop contracts,
    # with or without a contract (`gen_dfcc_loop_info`); only the loop assertions show an applied contract.
    instrumented = [row for row in instance if row["loop_assertions"]]
    return {
        "q1_before_dfcc": before["classification"]["state"], "q1_detail": before["classification"],
        "q2_after_dfcc": ("NOT_DETERMINED" if not available or not called or unrecorded else
                          "LOOP_INSTRUMENTED" if instrumented else "LOOP_NOT_INSTRUMENTED"),
        "q2_detail": {"after_available": available, "dfcc_error": record.get("dfcc_error"),
                      "called_instances": instance, "without_after_record": unrecorded,
                      "after_spec_site_count": after.get("spec_site_count"),
                      "after_classification": after.get("classification")},
        "q1_reader_check": before["reader_check"],
        "q3_called_instance": ("UNIQUE_DIRECT_INSTANCE" if len(called) == 1 else
                               "NO_DIRECT_INSTANCE" if not called else "SEVERAL_INSTANCES"),
        "q3_detail": {"small_sort_fallback": before["small_sort_fallback"],
                      "called": [called_instance(name, before) for name in called]},
        "cross_check": json.loads((folder / "text-before.json").read_text()).get("cross_check"),
        "text_sources": {name: json.loads((folder / f"text-{name}.json").read_text()).get("source")
                         for name in ("before", "after")},
        "optional_failures": record.get("optional_failures"),
    }


def called_instance(name, before):
    """The called symbol with its pretty name and whether that name is the generic function at `u64`, not a closure."""
    pretty = next((row["callee_pretty"] for row in before["insertion_sort_callers"] if row["callee"] == name), None)
    return {"function": name, "pretty": pretty,
            "u64_generic_function": bool(pretty) and "insertion_sort_shift_left::<u64," in pretty
            and "{closure" not in pretty}


def analyze(work, harness, output, deadline):
    """Worker: read both binaries, keep the bounded binary and text observations and the DFCC messages."""
    import goto_binary
    import goto_binding

    goto, phases = work / "goto", work / "phases"
    passed = json.loads((output / "phases.json").read_text())
    records = {}
    for name in ("before", "after"):
        if name == "after" and not passed["dfcc"]:
            records[name] = {"schema": "smallsort-n10-goto-binding-binary-v1", "state": "NOT_AVAILABLE",
                             "reason": "DFCC_FAILED", "functions": [], "spec_sites": [],
                             "called_from_small_sort_fallback": []}
            continue
        path = goto / f"{name}.out"
        model = goto_binary.read(path, deadline=deadline, max_bytes=gspec.LIMITS["goto_bytes"])
        records[name] = goto_binding.analyze(model, harness, deadline)
        records[name]["reader_check"] = goto_binding.reader_check(model, path, records[name], deadline)
        del model
    focus = sorted(set(records["before"]["called_from_small_sort_fallback"])
                   | set(records["after"]["called_from_small_sort_fallback"]))
    symbols = goto_binding.text_symbols(records["before"])
    symbols += [name for name in goto_binding.text_symbols(records["after"]) if name not in symbols]
    for name, phase in (("before", "show_before"), ("after", "show_after")):
        source = phases / phase / "stdout.log"
        if source.is_file() and (name == "before" or passed["dfcc"]):
            text = goto_binding.collect_blocks(source, symbols, deadline)
            if not passed[phase]:
                # A failed or capped phase leaves a partial log: its blocks are kept, never as complete.
                text["parser_reason"] = text["reason"]
                text["reason"] = "TEXT_PHASE_FAILED"
                text["source"]["complete"] = False
                # Symbols after the cut are not known to be absent.
                text["not_reached"], text["missing"] = text["missing"], []
        else:
            text = {"schema": "smallsort-n10-goto-binding-text-v1", "reason": "TEXT_PHASE_NOT_RUN", "blocks": [],
                    "requested": symbols, "missing": symbols, "ambiguous": [], "source": None}
        text["cross_check"] = goto_binding.cross_check(records[name], text) if records[name].get("functions") else []
        (output / f"text-{name}.json").write_bytes(goto_binding.dump(text))
        (output / f"binary-{name}.json").write_bytes(goto_binding.dump(records[name]))
    log = {key: goto_binding.dfcc_log({stream: phases / phase / f"{stream}.log" for stream in ("stdout", "stderr")},
                                      focus) | {"phase_passed": passed[phase]}
           for key, phase in (("exact", "dfcc"), ("verbose", "dfcc_verbose"))}
    (output / "dfcc-log.json").write_bytes(goto_binding.dump(log))


def compare(expected, observed):
    if observed is None:
        return None
    return {key: {"expected": expected[key], "observed": observed.get(key),
                  "matches": expected[key] == observed.get(key)}
            for key in ("q1_before_dfcc", "q2_after_dfcc", "q3_called_instance")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("analyze",))
    parser.add_argument("args", nargs=4)
    args = parser.parse_args()
    work, harness, output, budget = args.args
    analyze(Path(work), harness, Path(output), time.monotonic() + float(budget))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"N10 GOTO binding worker: {type(exc).__name__}: {exc}"[:2048], file=sys.stderr)
        raise SystemExit(1)
