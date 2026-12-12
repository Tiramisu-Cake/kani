"""Execute exactly the frozen CAL2 discovery and measurement slots."""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

import request as spec
import setup_diagnostics
import supervisor


class RunError(RuntimeError):
    pass


def dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, allow_nan=False, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


def output(key, value):
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        print(f"{key}={value}", file=stream)


def frozen_env(directory, cfg=(), jobs=None):
    env = {key: value for key, value in os.environ.items()
           if key not in {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN",
                          "CARGO_BUILD_RUSTFLAGS", "KANI_FLAGS", "KANI_ARGS", "KANI_JOBS"}}
    env["CARGO_TARGET_DIR"] = str(directory / "cargo-target")
    env["CARGO_TERM_COLOR"] = "never"
    env["NO_COLOR"] = "1"
    if cfg:
        env["RUSTFLAGS"] = " ".join(f"--cfg={flag}" for flag in cfg)
    if jobs is not None:
        env["KANI_JOBS"] = str(jobs)
    return env


def workspace():
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    state = Path(os.environ["CAL2_STATE"]).resolve(strict=True)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    spec.require(state == temp / "ch8-cal2", "state is outside the frozen runner path")
    std, tool = (workspace / "std").resolve(), (workspace / "tool").resolve()
    spec.require(std == workspace / "std" and tool == workspace / "tool"
                 and spec.REPO == workspace / "control", "source paths must be separate checkouts")
    return state, std, tool


def clocks(state, system):
    epoch = float((state / "epoch").read_text())
    spec.require(math.isfinite(epoch) and 0 < epoch <= time.monotonic(), "invalid job epoch")
    limits = spec.LIMITS
    setup_seconds = limits[system].get("setup_seconds", limits["setup_seconds"])
    slots_seconds = (limits["job_seconds"] - limits["reserve_seconds"] - limits["finalize_seconds"]
                     - limits["post_attestation_seconds"])
    if system == "Darwin":
        batch_count = len(spec.MODES[system])
        slot_count = len(spec.WINDOWS[system]) + batch_count
        planned_slots_end = (setup_seconds + limits[system]["singletons_seconds"]
                             + batch_count * limits["batch_seconds"] + slot_count * limits["launch_headroom_seconds"])
        spec.require(planned_slots_end <= slots_seconds, "Darwin plan exceeds job budget")
        slots_seconds = planned_slots_end
    verify_seconds = slots_seconds + limits["post_attestation_seconds"]
    return {"epoch": epoch, "setup_deadline": epoch + setup_seconds,
            "slots_deadline": epoch + slots_seconds,
            "verify_deadline": epoch + verify_seconds,
            "finalize_deadline": epoch + verify_seconds + limits["finalize_seconds"],
            "job_deadline": epoch + limits["job_seconds"]}


def platform_name():
    name = platform.system()
    spec.require(name in spec.MODES, f"unsupported platform {name}")
    return name


def machine():
    name = platform_name()
    memory = supervisor.memory_snapshot()
    cpu = platform.processor()
    if name == "Darwin":
        cmd = ["sysctl", "-n", "machdep.cpu.brand_string"]
        probe = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        cpu = probe.stdout.strip() or cpu
    else:
        cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name") and ":" in line), cpu)
    return {"os": name, "release": platform.platform(), "arch": platform.machine(),
            "runner_image": os.environ.get("ImageOS"), "runner_image_version": os.environ.get("ImageVersion"),
            "runner_arch": os.environ.get("RUNNER_ARCH"), "cpu": cpu or "UNKNOWN",
            "logical_cpus": os.cpu_count(), "memory": memory}


def sources(state, std, tool, request, trigger):
    stage = {"trigger": trigger, "machine": machine(), "stdlib_base": spec.identity(std, spec.BASE),
             "tool_before_setup": spec.identity(tool, spec.TOOL)}
    dump(state / "source.json", stage)
    bundle = spec.HERE / "std-overlay.bundle"
    spec.git(std, "bundle", "verify", str(bundle))
    heads = spec.git(std, "bundle", "list-heads", str(bundle)).splitlines()
    spec.require(heads == [request["overlay"][0] + " HEAD"], "overlay bundle advertised unexpected refs")
    spec.git(std, "bundle", "unbundle", str(bundle))
    # Read objects without creating any checkout branch or remote ref.
    overlay, tree = request["overlay"]
    for (commit, expected_tree), parent in ((spec.CAL1_OVERLAY, spec.BASE[0]), ((overlay, tree), spec.CAL1_OVERLAY[0])):
        spec.require(spec.git(std, "show", "-s", "--format=%T%n%P", commit).splitlines() ==
                     [expected_tree, parent], "unpacked overlay tree/parent mismatch")
    stage["overlay_delta"] = spec.check_overlay_layout(std, overlay)
    dump(state / "source.json", stage)


def can_start(deadline, seconds, now=None):
    now = time.monotonic() if now is None else now
    return now + seconds + spec.LIMITS["launch_headroom_seconds"] <= deadline


def invoke(argv, opts, *, cwd, directory, deadline, batch=False, jobs=None, cfg=(), build=False,
           cargo_verbose=False, discovery=False, diagnostics=None):
    # Bind the command to a fresh, isolated working/output directory and to the published limits.
    env = frozen_env(directory, cfg, jobs)
    if cargo_verbose:
        env["CARGO_TERM_VERBOSE"] = "true"
    if build:
        # Leave the stock scripts/kani build output in the tool worktree.
        env.pop("CARGO_TARGET_DIR")
        env["CARGO_BUILD_JOBS"] = "2"
    nominal = opts["batch_kib"] if batch else opts["singleton_kib"]
    if discovery:
        nominal = opts.get("discovery_kib", nominal)
    return supervisor.run(argv, cwd=cwd, env=env, directory=directory, deadline=deadline,
                          nominal_kib=nominal, reserve_kib=opts["reserve_kib"], diagnostics=diagnostics)


def child_ok(child):
    return (child.get("status") == "COMPLETED" and child.get("stop_reason") == "EXITED"
            and child.get("exit_code") == 0 and child.get("reaped") is True
            and child.get("sampler_valid") is True and child.get("stdout_complete") is True
            and child.get("stderr_complete") is True)


def read_list(path):
    spec.require(path.is_file() and 0 < path.stat().st_size <= 4 * spec.MIB, "missing or oversized Kani list")
    doc = spec.read(path)
    spec.require(isinstance(doc, dict) and doc.get("file-version") == "0.1", "unsupported Kani list file-version")
    result = []
    for kind in ("standard-harnesses", "contract-harnesses"):
        bucket = doc.get(kind)
        spec.require(isinstance(bucket, dict), f"missing Kani list {kind}")
        for file, names in bucket.items():
            spec.require(isinstance(file, str) and isinstance(names, list) and
                         all(isinstance(name, str) and name for name in names), "malformed Kani list entries")
            result.extend({"selector": name, "kind": kind, "file": file} for name in names)
    spec.require(len(result) > 0, "Kani list contained no harnesses")
    return result


def check_overlay_roster(available, rows):
    for row in rows:
        name = row["selector"]
        kind = "contract-harnesses" if row["check"] else "standard-harnesses"
        spec.require(available[(kind, name)] == 1 and
                     sum(count for (_, key), count in available.items() if key == name) == 1,
                     f"exact selector missing, ambiguous or wrong kind: {name}")


def inventory_counts(items):
    from collections import Counter

    return Counter((item["kind"], item["selector"]) for item in items)


def scenario(base, overlay, rows):
    selectors = {row["selector"] for row in rows}
    old = inventory_counts(base)
    available = inventory_counts(overlay)
    spec.require(all(available[key] == count for key, count in old.items()),
                 "overlay removed, reclassified or duplicated a baseline harness")
    old_selectors = {name for _, name in old}
    spec.require(selectors.isdisjoint(old_selectors), "a CAL1 selector is already present in the baseline")
    check_overlay_roster(available, rows)
    included = [item for item in overlay if item["selector"] in old_selectors or item["selector"] in selectors]
    extra = [item for item in overlay if item["selector"] not in old_selectors and item["selector"] not in selectors]
    return included, extra


def setup_child(argv, opts, *, cwd, directory, deadline, journal, cfg=(), build=False, cargo_verbose=False,
                discovery=False):
    env = frozen_env(directory, cfg)
    journal.update({"argv": argv, "cwd": str(cwd), "cfg": list(cfg), "deadline_monotonic": deadline,
                    "env": {key: env.get(key) for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}})
    if not build:
        journal["env"]["CARGO_TARGET_DIR"] = env["CARGO_TARGET_DIR"]
    if cargo_verbose:
        journal["env"]["CARGO_TERM_VERBOSE"] = "true"
    journal["child"] = invoke(argv, opts, cwd=cwd, directory=directory, deadline=deadline, cfg=cfg,
                              build=build, cargo_verbose=cargo_verbose, discovery=discovery)
    return journal["child"]


def require_setup_child(child, directory, journal, action):
    if not child_ok(child):
        journal.update(setup_diagnostics.failure_details(directory, child))
        raise RunError(f"{action} failed: {child.get('stop_reason')}, exit code {child.get('exit_code')}")


def compile_overlay(std, tool, directory, request, setup_deadline, opts, journal,
                    *, cfg=spec.CFG, compile_seconds=spec.LIMITS["overlay_compile_seconds"]):
    directory.mkdir(parents=True)
    flags = [flag for name in request["verify_z"] for flag in ("-Z", name)]
    # Kani's normal banner probes CBMC. Enable Cargo's command trace separately.
    argv = [str(tool / "scripts/kani"), "verify-std", *flags, "--no-assert-contracts",
            "--no-codegen", "--only-codegen", "--quiet", "--target-dir", str(directory / "kani-target"),
            str(std / "library")]
    deadline = min(setup_deadline, time.monotonic() + compile_seconds)
    journal["compilation_status"] = "UNKNOWN"
    child = setup_child(argv, opts, cwd=directory, directory=directory, deadline=deadline, cfg=cfg,
                        journal=journal, cargo_verbose=True)
    witness = setup_diagnostics.core_compile_witness(directory, cfg)
    journal["core_compile_witness"] = witness
    try:
        require_setup_child(child, directory, journal, "overlay compile preflight")
    except RunError:
        cargo_summary = (journal["cargo_tail"] or {}).get("summary")
        if child.get("stop_reason") == "EXITED" and (child.get("exit_code") or 0) > 0 and cargo_summary:
            journal["compilation_status"] = "FAILED"
        raise
    if not witness or child.get("max_verifier_children") != 0:
        journal.update(setup_diagnostics.failure_details(directory, child))
        raise RunError("overlay compile preflight did not establish cfg-on core compilation without verifier children")
    journal["compilation_status"] = "PASS"


def list_one(std, tool, directory, cfg, deadline, opts, journal, *, expected_rows=()):
    directory.mkdir(parents=True)
    flags = [flag for name in spec.STOCK_Z for flag in ("-Z", name)]
    argv = [str(tool / "scripts/kani"), "list", *flags, str(std / "library"), "--std", "--format", "json"]
    journal["status"] = "FAILED"
    journal["requested_nominal_cap_kib"] = opts.get("discovery_kib", opts["singleton_kib"])
    try:
        child = setup_child(argv, opts, cwd=directory, directory=directory, deadline=deadline,
                            cfg=cfg, journal=journal, discovery=True)
        require_setup_child(child, directory, journal, "discovery")
        entries = read_list(directory / "kani-list.json")
        check_overlay_roster(inventory_counts(entries), expected_rows)
        journal["status"] = "COMPLETE"
        return entries
    except (OSError, ValueError) as exc:
        if "child" in journal:
            journal.update(setup_diagnostics.failure_details(directory, journal["child"]))
        raise RunError(f"invalid discovery output: {exc}") from exc
    finally:
        child = journal.get("child", {})
        journal.update({field: child.get(field) for field in ("nominal_cap_kib", "effective_cap_kib", "admission_memory")})
        journal["stop_reason"] = child.get("stop_reason")
        journal["primary_stop_reason"] = child.get("primary_stop_reason") or child.get("stop_reason")
        journal["last_observed_phase"] = child.get("last_observed_phase")
        memory = child.get("admission_memory") or {}
        journal["physical_kib"] = memory.get("physical_kib")
        journal["initial_available_kib"] = memory.get("available_kib")


def setup_failure(journal):
    phase = journal["phase"]
    path = {"KANI_BUILD": ("build",), "OVERLAY_COMPILE_PREFLIGHT": ("overlay_compile",),
            "OVERLAY_DISCOVERY": ("discovery", "overlay"), "BASE_DISCOVERY": ("discovery", "base")}.get(phase, ())
    stage = journal
    for name in path:
        stage = stage.get(name, {})
    failure = {"stage": "prepare", "phase": phase, "message": journal["error"],
               "receipt": "setup.json" + ("#/" + "/".join(path) if path else "")}
    diagnostics = stage.get("diagnostics", {})
    headers = [diagnostics[stream] for stream in ("stdout", "stderr")
               if diagnostics.get(stream, {}).get("header")]
    if headers:
        first = next((record for record in headers if record["code"]), headers[0])
        failure["primary_diagnostic"] = {"message": first["header"], "code": first["code"],
                                         "stream": first["stream"], "line": first["start_line"]}
    return failure


def prepare(state, std, tool, request, boundaries):
    import tool_attestation

    journal = {"status": "SETUP_ERROR", "phase": "SOURCE_CHECK", "version_first_lines": {},
               "clocks": boundaries, "discovery": {
                   name: {"status": "NOT_STARTED", "phase": phase}
                   for name, phase in (("overlay", "OVERLAY_DISCOVERY"), ("base", "BASE_DISCOVERY"))
               }}
    started = time.monotonic()
    deadline = boundaries["setup_deadline"]
    opts = spec.LIMITS[platform_name()]
    scratch = state / "setup"
    scratch.mkdir(exist_ok=True)
    try:
        spec.require(can_start(deadline, 15), "setup budget already exhausted")
        journal["tool_before_build"] = spec.identity(tool, spec.TOOL)
        journal["stdlib_base_before_list"] = spec.identity(std, spec.BASE)
        journal["phase"] = "KANI_BUILD"
        dump(state / "setup.json", journal)
        build = journal.setdefault("build", {})
        child = setup_child(["cargo", "build-dev", "--release"], opts, cwd=tool, build=True,
                            directory=scratch / "build", deadline=deadline, journal=build)
        require_setup_child(child, scratch / "build", build, "stock build")
        journal["phase"] = "TOOL_ATTESTATION"
        dump(state / "setup.json", journal)
        journal["tool"] = tool_attestation.attest(tool, deadline, include_goto_cc=True,
                                                version_first_lines=journal["version_first_lines"])
        journal["tool_after_build"] = spec.identity(tool, spec.TOOL)
        journal["phase"] = "OVERLAY_CHECKOUT"
        spec.git(std, "checkout", "--detach", request["overlay"][0], deadline=deadline)
        journal["overlay"] = spec.identity(std, request["overlay"], deadline=deadline)
        journal["phase"] = "OVERLAY_COMPILE_PREFLIGHT"
        gate = journal.setdefault("overlay_compile", {})
        dump(state / "setup.json", journal)
        compile_overlay(std, tool, scratch / "overlay-compile", request, deadline, opts, gate)
        journal["phase"] = "OVERLAY_DISCOVERY"
        dump(state / "setup.json", journal)
        providers = [{"selector": name, "check": True} for name in request["unmeasured_providers"]]
        # Discovery inventories registrations. Linux's alternate measurements add no selectors.
        registrations = spec.darwin_registrations(request)
        overlay = list_one(std, tool, scratch / "overlay-list", spec.CFG, deadline, opts,
                           journal["discovery"]["overlay"], expected_rows=registrations + providers)
        spec.identity(std, request["overlay"], deadline=deadline)
        journal["phase"] = "BASE_DISCOVERY"
        base_record = journal["discovery"]["base"]
        dump(state / "setup.json", journal)
        spec.git(std, "checkout", "--detach", spec.BASE[0], deadline=deadline)
        spec.identity(std, spec.BASE, deadline=deadline)
        base = list_one(std, tool, scratch / "base-list", [], deadline, opts, base_record)
        spec.identity(std, spec.BASE, deadline=deadline)
        journal["phase"] = "DISCOVERY_RECONCILIATION"
        included, extra = scenario(base, overlay, registrations)
        spec.require(sorted((item["kind"], item["selector"]) for item in extra) ==
                     sorted(("contract-harnesses", name) for name in request["unmeasured_providers"]),
                     "cfg-on discovery has an unrecognized provider registration")
        journal["phase"] = "OVERLAY_RESTORE"
        spec.git(std, "checkout", "--detach", request["overlay"][0], deadline=deadline)
        journal["overlay_restored"] = spec.identity(std, request["overlay"], deadline=deadline)
        spec.require(time.monotonic() <= deadline, "setup and discovery exceeded their deadline")
        dump(state / "discovery.json", {"base_ordered": base, "cfg_on_ordered": overlay,
                                        "scenario_ordered": included, "unmeasured_registrations": extra})
        journal["phase"] = "DISCOVERY_COMPLETE"
        journal["status"] = "READY"
    except Exception as exc:
        journal["error"] = f"{type(exc).__name__}: {exc}"[:2048]
        for discovery in journal["discovery"].values():
            if discovery["status"] != "COMPLETE":
                discovery["reason"] = journal["error"]
        dump(state / "error.json", setup_failure(journal))
        raise
    finally:
        journal["prepare_seconds"] = time.monotonic() - started
        journal["first_step_elapsed_seconds"] = time.monotonic() - boundaries["epoch"]
        dump(state / "setup.json", journal)
        if journal["status"] == "READY":
            shutil.rmtree(scratch)


def verify_argv(std, tool, directory, rows, request, mode):
    flags = [flag for name in request["verify_z"] for flag in ("-Z", name)]
    selectors = [arg for row in rows for arg in ("--harness", row["selector"])]
    jobs = {"singleton": "--jobs=1", "batch-auto": "-j", "batch-jobs1": "--jobs=1"}[mode]
    profiles = {(tuple(row["cfg"]), row["object_bits"]) for row in rows}
    spec.require(len(profiles) == 1, "inconsistent cfg or object bits in slot")
    _, object_bits = profiles.pop()
    return [str(tool / "scripts/kani"), "verify-std", *flags, "--no-assert-contracts",
            *selectors, "--exact", jobs, "--output-format=" + ("regular" if mode == "singleton" else "terse"),
            "-Z", "export-json", "--export-json", str(directory / "export.json"), "--verbose",
            "--target-dir", str(directory / "kani-target"), str(std / "library"),
            "--cbmc-args", "--object-bits", str(object_bits)]


def singleton_slots(rows):
    return [(row["id"], "singleton", [row], row["seconds"]) for row in rows]


def expected_slots(request, system):
    roster = request["roster"][system]
    singletons = singleton_slots(roster)
    if not spec.MODES[system]:
        return singletons
    by_id = {row["id"]: row for row in roster}
    pair = [by_id[key] for key in request["batch_roots"]]
    batches = [(mode, mode, pair, spec.LIMITS["batch_seconds"]) for mode in spec.MODES[system]]
    return singletons[:len(pair)] + batches + singletons[len(pair):]


def receipt(slot, outcome, reason, *, pss_failure=None):
    key, mode, rows, seconds = slot
    record = {"id": key, "mode": mode, "roots": rows, "window_seconds": seconds,
              "object_bits": rows[0].get("object_bits"),
              "outcome": outcome, "reason": reason, "censored": False, "projection": None}
    if pss_failure is not None:
        record["pss"] = pss_failure
    return record


def save_receipt(state, record):
    dump(state / "artifact" / "slots" / record["id"] / "receipt.json", record)


def measure_slot(state, std, tool, request, slot, opts, deadline, pss_probe=None, *, pss_failure=None):
    import results

    key, mode, rows, seconds = slot
    now = time.monotonic()
    if not can_start(deadline, seconds, now):
        record = receipt(slot, "NOT_STARTED", "INSUFFICIENT_LATEST_START_WINDOW", pss_failure=pss_failure)
        record["latest_start_monotonic"] = deadline - seconds - spec.LIMITS["launch_headroom_seconds"]
        save_receipt(state, record)
        return record

    directory = state / "work" / key
    directory.mkdir(parents=True)
    argv = verify_argv(std, tool, directory, rows, request, mode)
    jobs = {"singleton": 1, "batch-auto": None, "batch-jobs1": 1}[mode]
    record = receipt(slot, "INCOMPLETE", "INTERRUPTED_BEFORE_RECEIPT", pss_failure=pss_failure)
    record.update({"argv": argv, "cwd": str(directory), "cfg": rows[0]["cfg"], "jobs": jobs,
                   "env": {"KANI_JOBS": jobs, "CARGO_TARGET_DIR": str(directory / "cargo-target"),
                           "RUSTFLAGS": frozen_env(directory, rows[0]["cfg"])["RUSTFLAGS"],
                           "CARGO_ENCODED_RUSTFLAGS": None},
                   "started_monotonic": now, "latest_start_monotonic":
                       deadline - seconds - spec.LIMITS["launch_headroom_seconds"],
                   "slot_deadline_monotonic": now + seconds})
    save_receipt(state, record)
    diagnostics = None
    if key in spec.AB_SLOTS and (pss_probe is not None or pss_failure is not None):
        from telemetry import MemoryTelemetry
        diagnostics = MemoryTelemetry(pss_probe, pss_unavailable=pss_failure["reason"] if pss_failure else None)
    child = invoke(argv, opts, cwd=directory, directory=directory, deadline=now + seconds - 5,
                   batch=mode != "singleton", jobs=jobs, cfg=rows[0]["cfg"], diagnostics=diagnostics)
    record["child"] = {key: value for key, value in child.items() if key != "timeline"}
    target = state / "artifact" / "slots" / record["id"]
    if diagnostics is not None:
        series, compact = diagnostics.publication()
        compact["error"] = child.get("diagnostic_error")
        compact["supervisor_sampling"] = {field: child.get(field) for field in (
            "sampler_valid", "samples_attempted", "samples_succeeded", "samples_missed",
            "sample_pid_records_skipped", "sampling_cadence_seconds", "sampling_interval_target_seconds",
        )}
        record["memory_telemetry"] = compact
        timeline_path = target / "timeline.json"
        dump(timeline_path, series)
        record["timeline"] = str(timeline_path.relative_to(state / "artifact"))
    if mode != "singleton":
        dump(target / "timeline.json", child.get("timeline", []))
        record["timeline"] = str((target / "timeline.json").relative_to(state / "artifact"))
    try:
        projection = results.project(directory, rows, child, mode=mode)
        record["outcome"] = projection["outcome"]
        record["reason"] = projection.get("reason") or child.get("stop_reason")
        record["timings"] = projection.get("timings", {})
        record["covers"] = projection.get("cover_summary", projection.get("covers_summary", {}))
        record["last_phase"] = projection.get("last_phase") or child.get("last_observed_phase", "UNKNOWN")
        record["last_phase_source"] = projection.get("last_phase_source")
        record["last_phase_monotonic"] = projection.get("last_phase_monotonic")
        record["last_phase_timestamp"] = projection.get("last_phase_timestamp")
        record["phase_observations"] = projection.get("phase_observations")
        record["solver_version"] = projection.get("solver_version")
        record["projection_complete"] = projection.get("complete")
        record["projection_truncated"] = projection.get("projection_truncated", False)
        record["resolved"] = projection.get("resolved")
        if key in spec.AB_SLOTS:
            record["native_metrics"] = projection.get("native_metrics")
        if key in spec.BATCH_ROOTS:
            covers = record["covers"] or {}
            record["cal1_control_match"] = (record["outcome"] == "VERIFIED" and
                                            covers.get("native_reached") == covers.get("native_total") == 5 and
                                            len(covers.get("expected_reached_labels", ())) == 5)
    except Exception as exc:
        record["outcome"] = "INCOMPLETE"
        record["reason"] = f"PROJECTION_ERROR: {type(exc).__name__}: {exc}"[:1024]
    else:
        content = json.dumps(projection, allow_nan=False, ensure_ascii=False, separators=(",", ":")).encode()
        if len(content) <= spec.LIMITS["projection_bytes"]:
            projection_path = target / "projection.json"
            projection_path.write_bytes(content)
            record["projection"] = str(projection_path.relative_to(state / "artifact"))
        else:
            record["publication_truncated"] = True
    record["censored"] = child.get("stop_reason") in {"TIMEOUT", "RSS_LIMIT", "LIVE_MEMORY_PRESSURE",
                                                     "LIVE_MEMORY_RESERVE"} or record["outcome"] in {
                                                         "TIMEOUT", "OUT_OF_MEMORY",
                                                     }
    record["slot_elapsed_seconds"] = time.monotonic() - now
    if child.get("reaped") is True:
        shutil.rmtree(directory)
    save_receipt(state, record)
    return record


def batch_admission(records, opts, request, memory):
    chosen = [records[key] for key in request["batch_roots"]]
    if any(row["outcome"] not in {"VERIFIED", "FAILED"} or row.get("projection_complete") is not True
           or row.get("censored") for row in chosen):
        return "Fewer than two fixed roots have complete singleton terminals on this platform"
    peaks = [row.get("child", {}).get("peak_rss_kib") for row in chosen]
    walls = [row.get("child", {}).get("wall_seconds") for row in chosen]
    if any(type(value) not in (int, float) for value in peaks + walls):
        return "Fewer than two fixed roots have measured singleton wall and RSS"
    # Require conservative summed peak and cold-singleton wall headroom on either platform.
    effective = min(opts["batch_kib"], memory["available_kib"] - opts["reserve_kib"])
    if (memory["pressure"] != "CLEAR" or sum(peaks) > effective * 0.8
            or sum(walls) + 30 > spec.LIMITS["batch_seconds"]):
        return "Fixed pair exceeds the frozen conservative singleton projection for batch admission"
    return None


def close_measurements(state, std, tool, request, setup, verify_deadline):
    import tool_attestation

    started = time.monotonic()
    deadline = min(verify_deadline, started + spec.LIMITS["post_attestation_seconds"])
    record = {"status": "RUNNING", "started_monotonic": started, "deadline_monotonic": deadline,
              "version_first_lines": {}}
    path = state / "attestation.json"
    dump(path, record)
    try:
        tool_attestation._remaining(deadline)
        replay = tool_attestation.attest(tool, deadline, include_goto_cc=True,
                                        version_first_lines=record["version_first_lines"])
        spec.require(tool_attestation._runtime_identity(replay) == tool_attestation._runtime_identity(setup["tool"]),
                     "tool runtime identity changed between setup and final check")
        record["tool"] = spec.identity(tool, spec.TOOL, deadline=deadline)
        record["overlay"] = spec.identity(std, request["overlay"], deadline=deadline)
        tool_attestation._remaining(deadline)
        dump(state / "end.json", {"tool": record["tool"], "overlay": record["overlay"],
                                 "tool_runtime_identity_rechecked": True,
                                 "measurements_finished_monotonic": time.monotonic()})
        record["status"] = "COMPLETE"
    except Exception as exc:
        timeout = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, tool_attestation.AttestationTimeout))
        record.update(status="TIMEOUT" if timeout else "FAILED", error=f"{type(exc).__name__}: {exc}"[:1024])
        raise
    finally:
        record["finished_monotonic"] = time.monotonic()
        dump(path, record)


def measure(state, std, tool, request, boundaries):
    setup = spec.read(state / "setup.json")
    spec.require(setup["status"] == "READY", "setup or exact discovery failed")
    deadline = boundaries["slots_deadline"]
    spec.identity(std, request["overlay"], deadline=deadline)
    spec.identity(tool, spec.TOOL, deadline=deadline)
    system = platform_name()
    opts = spec.LIMITS[system]
    slots = expected_slots(request, system)
    stop_reason = None
    batch_reason = None
    records = {}
    pss_probe = pss_failure = None
    if system == "Linux":
        from telemetry import PssProbe
        try:
            pss_probe = PssProbe()
        except Exception as exc:
            pss_failure = {"pss_kib": None, "reason": "PROBE_START_FAILED",
                           "error": f"{type(exc).__name__}: {exc}"[:300]}
    for slot in slots:
        key, mode, _, seconds = slot
        if (mode == "batch-auto"
                and stop_reason is None and can_start(deadline, seconds)):
            batch_reason = batch_admission(records, opts, request, supervisor.memory_snapshot())
        # Batch admission is frozen before the first mode. Both Darwin variants retain the same roots.
        if stop_reason is not None:
            record = receipt(slot, "NOT_STARTED", stop_reason, pss_failure=pss_failure)
            save_receipt(state, record)
        elif mode != "singleton" and batch_reason is not None:
            record = receipt(slot, "NOT_RUN", batch_reason)
            save_receipt(state, record)
        else:
            record = measure_slot(state, std, tool, request, slot, opts, deadline, pss_probe, pss_failure=pss_failure)
            child = record.get("child", {})
            if child.get("reaped") is False and child.get("status") != "NOT_STARTED":
                stop_reason = "PROCESS_CLEANUP_COULD_NOT_BE_VERIFIED"
            elif child.get("stop_reason") in {"SAMPLER_ERROR", "PRESSURE_SAMPLER_ERROR", "SUPERVISOR_ERROR"}:
                stop_reason = "RESOURCE_SUPERVISION_FAILED"
        records[key] = record
    if stop_reason is not None:
        raise RunError(stop_reason)
    close_measurements(state, std, tool, request, setup, boundaries["verify_deadline"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pins", "sources", "prepare", "measure", "finish"))
    args = parser.parse_args()
    if args.command == "finish":
        import report
        state, _, _ = workspace()
        try:
            request = spec.load()
        except (OSError, ValueError, TypeError, KeyError) as exc:
            report.finish(state, report.fallback_request(), platform_name(), str(exc)[:1024])
        else:
            report.finish(state, request, platform_name())
        return
    request = spec.load()
    if args.command == "pins":
        trigger = spec.check_trigger()
        state, _, _ = workspace()
        dump(state / "trigger.json", trigger)
        output("std", spec.BASE[0])
        output("tool", spec.TOOL[0])
        return
    state, std, tool = workspace()
    trigger = spec.check_trigger()
    if args.command == "sources":
        sources(state, std, tool, request, trigger)
        return
    boundaries = clocks(state, platform_name())
    if args.command == "prepare":
        prepare(state, std, tool, request, boundaries)
    else:
        measure(state, std, tool, request, boundaries)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"[:2048]
        state = os.environ.get("CAL2_STATE")
        if state and Path(state).is_dir():
            path = Path(state) / "error.json"
            if sys.argv[1] != "prepare" or not path.is_file():
                dump(path, {"stage": sys.argv[1], "message": message})
        print(f"CAL2: {message}", file=sys.stderr)
        raise SystemExit(1)
