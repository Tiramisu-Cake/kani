#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compile-time comparison of two Kani builds under `-Z uninit-checks`.

Subcommands:
  run        compile every input with both builds, alternating them, and append one JSON line per
             compilation to runs.jsonl
  ui-record  record the outcome of the explicit tail call UI suite for one build
  summarize  turn runs.jsonl, the run metadata and the UI records into summary.json

Only numbers are reported; nothing here decides whether a difference matters.
"""

import argparse
import datetime
import hashlib
import json
import math
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

BUILDS = ("main", "fix")
METRICS = ("wall_s", "cpu_s", "maxrss_kib")
OUTPUT_TAIL_BYTES = 4000


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def read_inputs(path):
    inputs = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                inputs.append(line)
    if len(set(inputs)) != len(inputs):
        raise SystemExit("duplicate inputs in " + path)
    return inputs


def headers(path):
    """`kani-flags` and `compile-flags` headers, split as compiletest does."""
    kani_flags, compile_flags = [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            for name, dest in (("// kani-flags:", kani_flags), ("// compile-flags:", compile_flags)):
                if line.startswith(name):
                    dest.extend(line[len(name):].split())
    return kani_flags, compile_flags


def command_for(root, input_path, target_dir):
    kani_flags, compile_flags = headers(input_path)
    if "uninit-checks" not in kani_flags:
        raise SystemExit(f"{input_path}: no -Z uninit-checks in kani-flags")
    args = [os.path.join(root, "scripts", "kani"), input_path, *kani_flags]
    if "--only-codegen" not in args:
        args.append("--only-codegen")
    args += ["--target-dir", target_dir]
    return args, compile_flags


def run_one(root, input_path, timeout_s, scratch):
    """Compile one input. Wall time from a monotonic clock; CPU time and peak RSS from the
    rusage that wait4 returns for the driver, which includes the compiler it waited for."""
    work = tempfile.mkdtemp(prefix="run-", dir=scratch)
    target_dir = os.path.join(work, "target")
    os.mkdir(target_dir)
    args, compile_flags = command_for(root, input_path, target_dir)
    env = dict(os.environ)
    env.pop("RUSTFLAGS", None)
    if compile_flags:
        env["RUSTFLAGS"] = " ".join(compile_flags)
    log_path = os.path.join(work, "output.txt")
    timed_out = threading.Event()
    with open(log_path, "wb") as log:
        start = time.perf_counter()
        proc = subprocess.Popen(
            args, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log,
            stderr=subprocess.STDOUT, start_new_session=True,
        )

        def kill():
            timed_out.set()
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        timer = threading.Timer(timeout_s, kill)
        timer.start()
        _, status, usage = os.wait4(proc.pid, 0)
        wall = time.perf_counter() - start
        timer.cancel()
        proc.returncode = os.waitstatus_to_exitcode(status)
    with open(log_path, "rb") as f:
        output = f.read()
    shutil.rmtree(work, ignore_errors=True)
    record = {
        "exit_code": proc.returncode,
        "timed_out": timed_out.is_set(),
        "wall_s": round(wall, 4),
        "cpu_s": round(usage.ru_utime + usage.ru_stime, 4),
        "maxrss_kib": usage.ru_maxrss,
        "output_bytes": len(output),
        "args": args[1:],
        "rustflags": " ".join(compile_flags) or None,
    }
    if record["exit_code"] != 0 or record["timed_out"]:
        record["output_tail"] = output[-OUTPUT_TAIL_BYTES:].decode("utf-8", "replace")
    return record


def host_info():
    """CPU and memory of the runner, recorded with the measurements."""
    info = {"nproc": os.cpu_count(), "affinity_cpus": len(os.sched_getaffinity(0)),
            "uname": " ".join(os.uname())}
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            models = [l.split(":", 1)[1].strip() for l in f if l.startswith("model name")]
        info["cpu_model"] = sorted(set(models))
    except OSError:
        info["cpu_model"] = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            info["mem_total"] = next((l.split(":", 1)[1].strip() for l in f
                                      if l.startswith("MemTotal")), None)
    except OSError:
        info["mem_total"] = None
    return info


def cmd_run(opts):
    roots = {"main": os.path.abspath(opts.main_root), "fix": os.path.abspath(opts.fix_root)}
    input_root = os.path.abspath(opts.input_root)
    inputs = read_inputs(opts.inputs)
    os.makedirs(opts.out, exist_ok=True)
    scratch = tempfile.mkdtemp(prefix="kani5172-measure-")
    files = {}
    for rel in inputs:
        path = os.path.join(input_root, rel)
        entry = {"path": rel, "sha256": sha256(path)}
        # Every input is compiled from the same file. Report whether the fix tree has the same bytes.
        fix_copy = os.path.join(roots["fix"], rel)
        entry["fix_tree_sha256"] = sha256(fix_copy) if os.path.exists(fix_copy) else None
        entry["kani_flags"], entry["compile_flags"] = headers(path)
        files[rel] = entry
    meta = {
        "started_at": now(),
        "roots": roots,
        "input_root": input_root,
        "inputs": [files[rel] for rel in inputs],
        "rounds_min": opts.rounds_min,
        "rounds_max": opts.rounds_max,
        "budget_s": opts.budget_s,
        "step_limit_s": opts.step_limit_s,
        "host": host_info(),
        "loadavg_start": list(os.getloadavg()),
        "per_run_timeout_s": opts.timeout_s,
        "schedule": "round 0 is a warm-up (main then fix); odd rounds run main then fix, even "
                    "rounds fix then main, input by input",
        "rounds_completed": 0,
        "stop_reason": None,
    }
    meta_path = os.path.join(opts.out, "meta.json")
    runs_path = os.path.join(opts.out, "runs.jsonl")

    def write_meta():
        with open(meta_path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2, allow_nan=False)
        os.replace(meta_path + ".tmp", meta_path)

    write_meta()
    begin = time.monotonic()
    last_round = None
    with open(runs_path, "a", encoding="utf-8") as runs:
        for rnd in range(0, opts.rounds_max + 1):
            elapsed = time.monotonic() - begin
            if last_round is not None and elapsed + last_round > opts.step_limit_s:
                # Stop before the step timeout would kill the run mid-round.
                below = " (below rounds_min)" if rnd <= opts.rounds_min else ""
                meta["stop_reason"] = (
                    f"step limit: elapsed {elapsed:.0f}s + last round {last_round:.0f}s > "
                    f"{opts.step_limit_s}s after {meta['rounds_completed']} measured rounds{below}"
                )
                break
            if rnd > opts.rounds_min and last_round is not None and elapsed + last_round > opts.budget_s:
                meta["stop_reason"] = (
                    f"budget: elapsed {elapsed:.0f}s + last round {last_round:.0f}s > {opts.budget_s}s"
                )
                break
            order = BUILDS if rnd % 2 == 1 or rnd == 0 else tuple(reversed(BUILDS))
            round_start = time.monotonic()
            for rel in inputs:
                for position, build in enumerate(order):
                    record = run_one(roots[build], os.path.join(input_root, rel),
                                     opts.timeout_s, scratch)
                    record = {"input": rel, "build": build, "round": rnd,
                              "warmup": rnd == 0, "position": position, **record}
                    runs.write(json.dumps(record, allow_nan=False) + "\n")
                    runs.flush()
                    print(f"round {rnd} {build:4} exit={record['exit_code']} "
                          f"wall={record['wall_s']:.2f}s rss={record['maxrss_kib']}KiB {rel}",
                          flush=True)
            last_round = time.monotonic() - round_start
            if rnd > 0:
                meta["rounds_completed"] = rnd
            meta.setdefault("round_seconds", []).append(round(last_round, 1))
            if rnd == 0:
                # The warm-up compiles every input once per build, like a measured round.
                projected = (time.monotonic() - begin) + opts.rounds_min * last_round
                meta["warmup_estimate"] = {
                    "round0_s": round(last_round, 1),
                    "projected_end_after_rounds_min_s": round(projected, 1),
                    "step_limit_s": opts.step_limit_s,
                    "at_risk": projected > opts.step_limit_s,
                }
                if projected > opts.step_limit_s:
                    print(f"WARNING: {opts.rounds_min} rounds projected to end at {projected:.0f}s, "
                          f"after the step limit {opts.step_limit_s}s", flush=True)
            write_meta()
        else:
            meta["stop_reason"] = "rounds_max"
    if meta.get("warmup_estimate", {}).get("at_risk"):
        meta["stop_reason"] = "warm-up projected the step limit to be exceeded; " + meta["stop_reason"]
    meta["loadavg_end"] = list(os.getloadavg())
    meta["finished_at"] = now()
    write_meta()
    shutil.rmtree(scratch, ignore_errors=True)
    print(f"rounds completed: {meta['rounds_completed']} ({meta['stop_reason']})")
    return 0


UI_LINE = re.compile(r"^test (\[[^\]]+\] \S+) \.\.\. (ok|FAILED|ignored)\b")
COMPILER_EXIT = re.compile(r"kani-compiler exited with status exit status: (\d+)\s*$", re.M)
ICE = re.compile(r"Kani unexpectedly panicked|internal compiler error:|panicked at", re.I)


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return None


def cmd_ui_record(opts):
    log = read_text(opts.compiletest_log) or ""
    tests = {}
    for line in log.splitlines():
        m = UI_LINE.match(line)
        if m:
            tests[m.group(1)] = m.group(2)
    out = read_text(opts.fixture_prefix + ".out")
    err = read_text(opts.fixture_prefix + ".err")
    fixture_output = (out or "") + (err or "")
    expected_lines = [l for l in (read_text(opts.expected_file) or "").splitlines() if l.strip()]
    compiler_exits = [int(c) for c in COMPILER_EXIT.findall(fixture_output)]
    fixture_status = tests.get(opts.test_name)
    record = {
        "build": opts.build,
        "compiletest_exit": opts.compiletest_exit,
        "tests": tests,
        "fixture": opts.test_name,
        "fixture_status": fixture_status,
        "fixture_output_found": out is not None or err is not None,
        "kani_compiler_exit_codes": compiler_exits,
        "expected_lines_present": bool(expected_lines)
        and all(l in fixture_output for l in expected_lines),
        "ice_or_panic": bool(ICE.search(fixture_output)),
        "fixture_output_tail": fixture_output[-OUTPUT_TAIL_BYTES:],
    }
    record["expectation"] = "compiletest exit 0, fixture ok, expected diagnostic, no panic"
    record["expectation_met"] = (
        opts.compiletest_exit == 0
        and fixture_status == "ok"
        and record["expected_lines_present"]
        and not record["ice_or_panic"]
    )
    with open(opts.out, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, allow_nan=False)
    print(json.dumps({k: v for k, v in record.items() if k != "fixture_output_tail"}, indent=2))
    return 0


def finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def stats(values):
    good = [v for v in values if finite(v)]
    result = {"n": len(good), "non_finite": len(values) - len(good)}
    if good:
        result.update(median=statistics.median(good), min=min(good), max=max(good))
    else:
        result.update(median=None, min=None, max=None)
    return result


def ratio(fix, main):
    if finite(fix) and finite(main) and main > 0:
        return round(fix / main, 4)
    return None


def load_runs(path):
    runs, bad_lines = [], 0
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    runs.append(json.loads(line))
                except json.JSONDecodeError:
                    bad_lines += 1
    except FileNotFoundError:
        pass
    return runs, bad_lines


def cmd_summarize(opts):
    meta = json.loads(read_text(opts.meta) or "null") if opts.meta else None
    runs, bad_lines = load_runs(opts.runs)
    inputs = read_inputs(opts.inputs)
    meta_inputs = {e["path"]: e for e in (meta or {}).get("inputs", [])}
    per_input = []
    sums = {group: {b: {m: 0.0 for m in ("wall_s", "cpu_s")} for b in BUILDS}
            for group in ("tests", "stress")}
    comparable_counts = {"tests": 0, "stress": 0}
    for rel in inputs:
        entry = {"path": rel, "sha256": meta_inputs.get(rel, {}).get("sha256")}
        entry["fix_tree_sha256"] = meta_inputs.get(rel, {}).get("fix_tree_sha256")
        measured = [r for r in runs if r.get("input") == rel and not r.get("warmup")]
        rounds = {}
        for build in BUILDS:
            rows = sorted((r for r in measured if r.get("build") == build),
                          key=lambda r: r.get("round", 0))
            for r in rows:
                rounds.setdefault(r.get("round"), set()).add(build)
            entry[build] = {
                "rounds": [r.get("round") for r in rows],
                "exit_codes": [r.get("exit_code") for r in rows],
                "timed_out": sum(1 for r in rows if r.get("timed_out")),
                "series": {m: [r.get(m) if finite(r.get(m)) else None for r in rows]
                           for m in METRICS},
                "stats": {m: stats([r.get(m) for r in rows]) for m in METRICS},
            }
        entry["pairs"] = sum(1 for builds in rounds.values() if set(BUILDS) <= builds)
        reasons = []
        for build in BUILDS:
            data = entry[build]
            if not data["rounds"]:
                reasons.append(f"no measured runs for {build}")
            elif any(code != 0 for code in data["exit_codes"]):
                reasons.append(f"nonzero exit for {build}")
            if data["timed_out"]:
                reasons.append(f"timeout for {build}")
            if any(data["stats"][m]["non_finite"] for m in METRICS):
                reasons.append(f"non-finite values for {build}")
        if entry["fix_tree_sha256"] is not None and entry["fix_tree_sha256"] != entry["sha256"]:
            reasons.append("input differs between trees")
        main_codes, fix_codes = set(entry["main"]["exit_codes"]), set(entry["fix"]["exit_codes"])
        entry["exit_mismatch"] = bool(main_codes and fix_codes and main_codes != fix_codes)
        if entry["exit_mismatch"]:
            reasons.append(f"exit codes differ: main {sorted(main_codes)}, fix {sorted(fix_codes)}")
        entry["comparable"] = not reasons
        entry["excluded_reasons"] = reasons
        entry["median_ratio_fix_over_main"] = {
            m: ratio(entry["fix"]["stats"][m]["median"], entry["main"]["stats"][m]["median"])
            if entry["comparable"] else None
            for m in METRICS
        }
        group = "stress" if rel.startswith(".github/") else "tests"
        if entry["comparable"]:
            comparable_counts[group] += 1
            for build in BUILDS:
                for m in ("wall_s", "cpu_s"):
                    sums[group][build][m] += entry[build]["stats"][m]["median"]
        per_input.append(entry)
    aggregate = {}
    for group, by_build in sums.items():
        aggregate[group] = {
            "comparable_inputs": comparable_counts[group],
            "sum_of_medians": {b: {m: round(v, 4) for m, v in by_build[b].items()} for b in BUILDS},
            "ratio_fix_over_main": {
                m: ratio(by_build["fix"][m], by_build["main"][m]) for m in ("wall_s", "cpu_s")
            },
        }
    ui = {}
    for build, path in (("main", opts.ui_main), ("fix", opts.ui_fix)):
        text = read_text(path) if path else None
        ui[build] = json.loads(text) if text else None
    builds = json.loads(read_text(opts.builds) or "null") if opts.builds else None
    run_info = {k: v for k, v in (meta or {}).items() if k != "inputs"} if meta else None
    if run_info is not None and "finished_at" not in run_info:
        # The run never reached its end: the step was killed or the runner failed.
        run_info["stop_reason"] = "incomplete: run killed"
    if run_info is not None:
        run_info["incomplete"] = "finished_at" not in run_info
    summary = {
        "schema": "kani5172-followup-measure/1",
        "generated_at": now(),
        "builds": builds,
        "run": run_info,
        "runs_recorded": len(runs),
        "unparsable_run_lines": bad_lines,
        "min_pairs": min((e["pairs"] for e in per_input), default=0),
        "inputs": per_input,
        "exit_mismatch": [e["path"] for e in per_input if e["exit_mismatch"]],
        "noncomparable": [{"path": e["path"], "reasons": e["excluded_reasons"]}
                          for e in per_input if not e["comparable"]],
        "aggregate": aggregate,
        "ui": ui,
    }
    with open(opts.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, allow_nan=False)
    print(f"inputs={len(per_input)} comparable="
          f"{sum(1 for e in per_input if e['comparable'])} min_pairs={summary['min_pairs']}")
    for e in per_input:
        r = e["median_ratio_fix_over_main"]
        print(f"{e['path']}: pairs={e['pairs']} wall={r['wall_s']} cpu={r['cpu_s']} "
              f"rss={r['maxrss_kib']} {'; '.join(e['excluded_reasons'])}")
    print(json.dumps(aggregate, indent=2))
    return 0


def main(argv):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run")
    run.add_argument("--main-root", required=True)
    run.add_argument("--fix-root", required=True)
    run.add_argument("--input-root", required=True)
    run.add_argument("--inputs", required=True)
    run.add_argument("--out", required=True)
    run.add_argument("--rounds-min", type=int, default=5)
    run.add_argument("--rounds-max", type=int, default=7)
    run.add_argument("--budget-s", type=int, default=2700)
    run.add_argument("--timeout-s", type=int, default=600)
    run.add_argument("--step-limit-s", type=int, default=3180)

    ui = sub.add_parser("ui-record")
    ui.add_argument("--build", required=True, choices=BUILDS)
    ui.add_argument("--compiletest-exit", type=int, required=True)
    ui.add_argument("--compiletest-log", required=True)
    ui.add_argument("--fixture-prefix", required=True)
    ui.add_argument("--expected-file", required=True)
    ui.add_argument("--test-name", required=True)
    ui.add_argument("--out", required=True)

    summ = sub.add_parser("summarize")
    summ.add_argument("--inputs", required=True)
    summ.add_argument("--runs", required=True)
    summ.add_argument("--meta")
    summ.add_argument("--builds")
    summ.add_argument("--ui-main")
    summ.add_argument("--ui-fix")
    summ.add_argument("--out", required=True)

    opts = parser.parse_args(argv)
    if opts.command == "run":
        if not 1 <= opts.rounds_min <= opts.rounds_max:
            parser.error("need 1 <= rounds-min <= rounds-max")
        return cmd_run(opts)
    if opts.command == "ui-record":
        return cmd_ui_record(opts)
    return cmd_summarize(opts)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
