"""Generate bounded CAL2 summaries and four-partition integration scenarios."""
import datetime
from collections import defaultdict
from math import ceil
import os

import request as spec
from run import clocks, dump, expected_slots, receipt, save_receipt, singleton_slots
from supervisor import REAP_SCOPE, RSS_CAVEAT

UNKNOWN = "UNKNOWN"
REFERENCE = {
    "status": "ADVISORY",
    "native_vt_seconds": 120,
    "cold_singleton_wall_seconds": 180,
    "singleton_group_rss_kib": 4 * spec.GIB_KIB,
    "Linux": {"jobs2_group_rss_kib": 10 * spec.GIB_KIB, "reserve_kib": 2 * spec.GIB_KIB},
    "Darwin": {"jobs1_group_rss_kib": 5 * spec.GIB_KIB, "reserve_kib": 5 * spec.GIB_KIB // 4},
}


def fallback_request():
    return {"status": "REQUEST_UNREADABLE", "base": list(spec.BASE), "tool": list(spec.TOOL),
            "overlay": None, "baseline": spec.STOCK_BASELINE, "batch_roots": spec.BATCH_ROOTS,
            "roster": {system: [{"id": key, "seconds": seconds, "selector": UNKNOWN}
                                for key, seconds in windows.items()] for system, windows in spec.WINDOWS.items()},
            "darwin_excluded": [{"id": key, "seconds": seconds, "selector": UNKNOWN}
                                for key, seconds in spec.DARWIN_EXCLUDED_WINDOWS.items()]}


def read_optional(path):
    try:
        return spec.read(path)
    except (OSError, ValueError):
        return None


def placements(ordered):
    chunk = ceil(len(ordered) / 4)
    seen = defaultdict(int)
    result = {}
    for index, item in enumerate(ordered):
        key = (item["kind"], item["selector"])
        seen[key] += 1
        result[key + (seen[key],)] = index // chunk + 1
    return result


def rollup(records, field, jobs, *, has_unmeasured_roots=False):
    completed, censored, unavailable = [], [], []
    for row in records:
        if field == "slot_wall":
            value = row.get("child", {}).get("wall_seconds")
        else:
            value = row.get("timings", {}).get(field)
        if type(value) not in (int, float):
            value = None
        if row.get("censored"):
            censored.append({"id": row["id"], "reason": row["reason"],
                             "observed_slot_wall_seconds": row.get("child", {}).get("wall_seconds"),
                             "sampled_peak_kib": row.get("child", {}).get("peak_rss_kib")})
        elif row["outcome"] not in {"VERIFIED", "FAILED"} or value is None:
            unavailable.append(row["id"])
        else:
            completed.append(value)
    total = sum(completed) if completed or (not records and not has_unmeasured_roots) else UNKNOWN
    return {"selected_values": len(records), "complete_values": len(completed), "completed_work_seconds": total,
            "sequential_indicator_seconds": total,
            "parallel_work_span_indicator_seconds": (
                max(max(completed, default=0), total / jobs) if jobs and total != UNKNOWN else UNKNOWN
            ), "censored": censored, "unavailable": unavailable}


def partition_report(discovery, records, request, system, machine):
    # The first measurement for each selector is the baseline profile.
    rows = {}
    if discovery:
        for item in records:
            if item["mode"] != "singleton":
                continue
            child = item.get("child", {})
            if system == "Darwin" and (child.get("sampler_valid") is not True or child.get("reaped") is not True
                                       or type(child.get("wall_seconds")) not in (int, float)):
                continue
            rows.setdefault(item["roots"][0]["selector"], item)
    registrations = spec.darwin_registrations(request) if discovery or system == "Darwin" else []
    unmeasured = [row for row in registrations if row["selector"] not in rows]
    coverage = {}
    if system == "Darwin":
        coverage["unmeasured_singleton_roots"] = [
            {"id": row["id"], "selector": row["selector"], "status": UNKNOWN} for row in unmeasured
        ]
    if not discovery:
        return {"status": UNKNOWN, "reason": "Ordered discovery is unavailable",
                "baseline": request["baseline"]} | coverage
    base = placements(discovery["base_ordered"])
    integrated = placements(discovery["scenario_ordered"])
    relocated = [{"kind": kind, "selector": selector, "instance": occurrence, "from": old,
                  "to": integrated[(kind, selector, occurrence)]}
                 for (kind, selector, occurrence), old in base.items()
                 if integrated.get((kind, selector, occurrence)) != old]
    by_partition = defaultdict(list)
    unknown_selectors = {row["selector"] for row in unmeasured} if system == "Darwin" else set()
    unmeasured_partitions = set()
    for key, part in integrated.items():
        if key[1] in rows:
            by_partition[part].append(rows[key[1]])
        elif key[1] in unknown_selectors:
            unmeasured_partitions.add(part)
    by_id = {item["id"]: item for item in records}
    modes = ({"batch-auto": (machine or {}).get("logical_cpus"), "batch-jobs1": 1}
             if system == "Darwin" else {"singleton": 1})
    batch_rows = [by_id[name] for name in spec.MODES[system]]
    pairs = []
    for row in batch_rows:
        slot_roots = [rows[record["selector"]] for record in row["roots"] if record["selector"] in rows]
        missing_roots = any(record["selector"] in unknown_selectors for record in row["roots"])
        pairs.append({
            "mode": row["mode"], "ordered_root_ids": [record["id"] for record in row["roots"]],
            "outcome": row["outcome"], "censored": row["censored"], "reason": row["reason"],
            "wall_seconds": row.get("child", {}).get("wall_seconds"),
            "group_peak_rss_kib": row.get("child", {}).get("peak_rss_kib"),
            "observed_concurrent_cbmc_children": row.get("child", {}).get("max_verifier_children"),
            "native_verification_work_seconds": row.get("timings", {}).get("verification_seconds"),
            "compile_seconds": row.get("timings", {}).get("compile_seconds"),
            "timeline": row.get("timeline"),
            "singleton_verification_indicator": rollup(slot_roots, "verification_seconds", modes[row["mode"]],
                                                       has_unmeasured_roots=missing_roots),
            "separate_cold_singleton_wall": rollup(slot_roots, "slot_wall", 1, has_unmeasured_roots=missing_roots),
        })
    parts = []
    for partition in range(1, 5):
        part = by_partition[partition]
        missing_roots = partition in unmeasured_partitions
        parts.append({
            "partition": partition,
            "base_count": sum(value == partition for value in base.values()),
            "scenario_count": sum(value == partition for value in integrated.values()),
            "selected_roots": [item["id"] for item in part],
            "verification_by_mode": {
                mode: rollup(part, "verification_seconds", jobs, has_unmeasured_roots=missing_roots)
                for mode, jobs in modes.items()
            },
            "fresh_singleton_compile_observations": rollup(part, "compile_seconds", 1, has_unmeasured_roots=missing_roots),
            "fresh_singleton_wall_observations": rollup(part, "slot_wall", 1, has_unmeasured_roots=missing_roots),
            "shared_partition_compile_seconds": UNKNOWN, "absolute_projection": UNKNOWN,
        })
    return {
        "status": "SCENARIO", "baseline": request["baseline"], "partitions": parts,
        "existing_harness_movements": relocated, "excluded_unmeasured_registrations": discovery["unmeasured_registrations"],
        "batch_comparison": pairs,
        "scenario_roots_without_singleton_measurement": [row["selector"] for row in unmeasured],
        "assumptions": [
            "Stock partitioning joins standard + contract lists in native order and uses ceil(total/4).",
            "The cfg-on list is an integration scenario. Registered-only providers are kept in discovery and excluded here.",
            "Work/span benchmarks use completed singleton native verifier time. Bare -j uses logical CPU count as a scenario parameter.",
            "Fresh singleton compilation and wall are observations of cold isolated runs. Shared partition compilation is unknown.",
            "Observed batch parallelism is sampled. Only group RSS is attributed in batch mode.",
            "Censored slot wall is observed elapsed time and never treated as a completed duration.",
            "Run 45173593629 supplies the stock baseline. Its macOS jobs=1 baseline is unavailable.",
            ("Darwin placement uses the full registration order. Timing aggregates use observed singleton roots."
             if system == "Darwin" else
             "Ubuntu contributes the OB12 and Below profiles to this scenario, once per measured selector."),
        ],
    } | coverage


def cell(value):
    if value is None or value == "":
        return UNKNOWN
    if isinstance(value, float):
        return f"{value:.3f}"
    if isinstance(value, (dict, list)):
        value = ", ".join(map(str, value)) if isinstance(value, list) else ", ".join(f"{k}={v}" for k, v in value.items())
    return str(value).replace("|", "\\|").replace("\n", " ")


def aggregation(value, key):
    metric = cell(value[key])
    if not value["selected_values"]:
        return metric
    details = [f"{value['complete_values']}/{value['selected_values']} measured"]
    if value["unavailable"]:
        details.append("unavailable " + ", ".join(value["unavailable"]))
    if value["censored"]:
        details.append("censored " + ", ".join(row["id"] for row in value["censored"]))
    return f"{metric} ({', '.join(details)})"


def pair_report(records):
    by_id = {row["id"]: row for row in records}
    pairs = []
    for group, ids in zip(("S13", "MERGE-N32"), spec.PAIRS):
        arms = []
        for key in ids:
            record = by_id[key]
            arm = slot_summary(record)
            child = record.get("child", {})
            memory = child.get("admission_memory") or {}
            arm.update(
                admission={"effective_cap_kib": child.get("effective_cap_kib"),
                           "initial_available_kib": memory.get("available_kib"), "pressure": memory.get("pressure")},
                memory_telemetry=record.get("memory_telemetry"), native_metrics=record.get("native_metrics"),
            )
            arms.append(arm)
        a, b = (arm["admission"] for arm in arms)
        unknown = [key for key in a if a[key] is None or b[key] is None]
        differences = [key for key in a if key not in unknown and a[key] != b[key]]
        pairs.append({"pair": group, "arms": arms, "admission_differences": differences,
                      "admission_unknown": unknown})
    return pairs


def memory_text(telemetry, key):
    peak = telemetry.get(key) or {}
    return f"{cell(peak.get('group_rss_kib'))} / {cell(peak.get('cbmc_rss_kib'))} ({cell(peak.get('cbmc_count'))} PID)"


def pss_text(telemetry, peak_key, nearest_key):
    peak = telemetry.get(peak_key) or {}
    pss = peak.get("pss") or {}
    if pss.get("pss_kib") is not None:
        return f"{pss['pss_kib']} PID {pss['pid']} at RSS t={cell(pss['monotonic'])}"
    neighbor = telemetry.get(nearest_key)
    absent = pss.get("reason", UNKNOWN)
    if neighbor:
        return (f"{absent}. Nearest {neighbor['pss_kib']} PID {neighbor['pid']} at "
                f"RSS t={cell(neighbor['monotonic'])}")
    return absent


def cnf_text(metrics):
    def size(item):
        return f"{item['variables']} / {item['clauses']}"

    fields = []
    initial = metrics.get("initial_solve_cnf")
    if initial:
        fields.append("initial " + size(initial))
    for name, stream in metrics.get("streams", {}).items():
        cnf = stream["first_cnf"]
        first = (f"{size(cnf)} line {cnf['line']} {cnf['solve_context']}" if cnf else stream["cnf_status"])
        coverage = "complete capture" if stream["capture_complete"] else "prefix"
        if stream["capture_truncated"]:
            coverage += ", truncated"
        if stream["incomplete_tail"]:
            coverage += ", incomplete last line"
        if stream["cnf_omitted"]:
            coverage += f", {stream['cnf_omitted']} later CNF markers omitted"
        fields.append(f"{name} {first} ({coverage})")
    return ". ".join(fields) or UNKNOWN


def write_summary(artifact, data):
    rows = [
        "# CAL2 SmallSort calibration",
        "",
        f"Run {data['run_id']}, attempt {data['attempt']}. Platform {data['platform']}/{data['arch']}.",
        "",
        "Diagnostic proof credit is NONE.",
        "",
        RSS_CAVEAT,
        "",
        REAP_SCOPE,
        "",
        "Advisory references from CAL1 are 120 s native VT, 180 s cold singleton wall, and 4 GiB singleton group RSS.",
        "The working group RSS references are 10 GiB for Linux jobs=2 and 5 GiB for Darwin jobs=1.",
        "",
        "| Slot | Jobs | Selector | Check / Replace | Outcome | Wall s | VT s | RSS KiB | RSS scope | Last phase | Covers | Receipt |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: | --- | --- | --- | --- |",
    ]
    for record in data["rows"]:
        values = (record["id"], record["mode"], record["selectors"], record["roles"], record["outcome"],
                  record["wall_seconds"], record["verification_seconds"], record["peak_rss_kib"],
                  record["rss_scope"], record["last_phase"], record["covers"], record["receipt"])
        rows.append("| " + " | ".join(map(cell, values)) + " |")
    if data.get("ab_pairs"):
        rows += ["", "## Ubuntu diagnostic pairs", ""]
        for pair in data["ab_pairs"]:
            rows += [f"### {pair['pair']}", "",
                     "| Slot | Outcome | Reason | Wall s | VT s | Group peak / same-sample CBMC KiB | CBMC peak KiB | CBMC PSS at group peak or nearest, KiB | CBMC PSS at CBMC peak or nearest, KiB | CNF variables / clauses |",
                     "| --- | --- | --- | ---: | ---: | --- | ---: | --- | --- | --- |"]
            for arm in pair["arms"]:
                telemetry = arm["memory_telemetry"] or {}
                values = (arm["id"], arm["outcome"], arm["reason"], arm["wall_seconds"],
                          arm["verification_seconds"], memory_text(telemetry, "group_peak"),
                          (telemetry.get("cbmc_peak") or {}).get("cbmc_rss_kib"),
                          pss_text(telemetry, "group_peak", "nearest_pss_to_group_peak"),
                          pss_text(telemetry, "cbmc_peak", "nearest_pss_to_cbmc_peak"),
                          cnf_text(arm["native_metrics"] or {}))
                rows.append("| " + " | ".join(map(cell, values)) + " |")
            rows.append("")
            for arm in pair["arms"]:
                admission = arm["admission"]
                rows.append(f"- {arm['id']} admission. Effective cap {cell(admission['effective_cap_kib'])} KiB, "
                            f"initial available {cell(admission['initial_available_kib'])} KiB, "
                            f"pressure {cell(admission['pressure'])}.")
            if pair["admission_differences"] or pair["admission_unknown"]:
                rows.extend(["", "Admission differences or unknowns limit comparison."])
        rows.extend(["", "PSS is for one identified CBMC PID per probe. Capture completeness describes the "
                         "observed stream; a cutoff can end before the verifier emits a marker."])
    deviations = [row["id"] for row in data["rows"] if row["cal1_control_match"] is False]
    if deviations:
        rows.extend(["", f"CAL1 control deviations from VERIFIED with 5/5 covers — {', '.join(deviations)}."])
    scenario = data["partitions"]
    rows += ["", "## Four-partition scenario", "",
             "Organizer run 45173593629, std dab03cf510. macOS p2 observed 85 min 28 s job and 85 min 06 s verification step.",
             "macOS jobs=1 stock baseline: UNKNOWN.", ""]
    if scenario["status"] != "SCENARIO":
        rows.append(f"{UNKNOWN} — {scenario['reason']}")
    else:
        rows += [
            "| Partition | Base count | Scenario count | Selected roots | Completed verifier work s | Work/span indicator s | Cold compile work s | Cold wall s | Absolute projection |",
            "| --- | ---: | ---: | --- | --- | --- | ---: | ---: | --- |",
        ]
        for item in scenario["partitions"]:
            modes = item["verification_by_mode"]
            values = (
                item["partition"], item["base_count"], item["scenario_count"], item["selected_roots"],
                {k: aggregation(v, "completed_work_seconds") for k, v in modes.items()},
                {k: aggregation(v, "parallel_work_span_indicator_seconds") for k, v in modes.items()},
                aggregation(item["fresh_singleton_compile_observations"], "completed_work_seconds"),
                aggregation(item["fresh_singleton_wall_observations"], "completed_work_seconds"), item["absolute_projection"],
            )
            rows.append("| " + " | ".join(map(cell, values)) + " |")
        rows += ["", f"Existing harness moves: {len(scenario['existing_harness_movements'])}. Exact names and censored rows are in SUMMARY.json."]
        if scenario["batch_comparison"]:
            rows += ["", "### Observed batch and singleton indicators", ""]
        for item in scenario["batch_comparison"]:
            indicator = aggregation(item["singleton_verification_indicator"], "parallel_work_span_indicator_seconds")
            rows.append(
                f"- {item['mode']}, {', '.join(item['ordered_root_ids'])}. Outcome {item['outcome']}; "
                f"wall {cell(item['wall_seconds'])} s; native work {cell(item['native_verification_work_seconds'])} s; "
                f"observed child peak {cell(item['observed_concurrent_cbmc_children'])}; "
                f"singleton work/span indicator {cell(indicator)} s."
            )
        rows += ["", *("- " + assumption for assumption in scenario["assumptions"])]
    if scenario.get("unmeasured_singleton_roots"):
        names = ", ".join(row["id"] for row in scenario["unmeasured_singleton_roots"])
        rows.extend(["", f"Singleton measurements {UNKNOWN} — {names}."])
    (artifact / "SUMMARY.md").write_text("\n".join(rows) + "\n", encoding="utf-8")
    dump(artifact / "SUMMARY.json", data | {"rss_caveat": RSS_CAVEAT, "reap_scope": REAP_SCOPE})


def slot_summary(row):
    child = row.get("child", {})
    timings = row.get("timings", {})
    return {
        "id": row["id"], "mode": row["mode"], "selectors": [r["selector"] for r in row["roots"]],
        "roles": [r.get("check") or r.get("replace") or "actual body" for r in row["roots"]],
        "object_bits": row.get("object_bits"), "resolved": row.get("resolved"),
        "outcome": row["outcome"], "reason": row["reason"], "censored": row["censored"],
        "wall_seconds": child.get("wall_seconds"), "verification_seconds": timings.get("verification_seconds"),
        "compile_seconds": timings.get("compile_seconds"), "peak_rss_kib": child.get("peak_rss_kib"),
        "rss_scope": child.get("rss_scope"), "last_phase": row.get("last_phase", UNKNOWN),
        "last_phase_monotonic": row.get("last_phase_monotonic"), "last_phase_timestamp": row.get("last_phase_timestamp"),
        "last_phase_source": row.get("last_phase_source"), "phase_observations": row.get("phase_observations"),
        "covers": row.get("covers"), "solver_version": row.get("solver_version"),
        "cal1_control_match": row.get("cal1_control_match"), "projection_complete": row.get("projection_complete"),
        "publication_truncated": row.get("publication_truncated", False),
        "receipt": f"slots/{row['id']}/receipt.json",
    }


def finish(state, request, system, request_error=None):
    artifact = state / "artifact"
    artifact.mkdir(exist_ok=True)
    source = read_optional(state / "source.json")
    setup = read_optional(state / "setup.json")
    end = read_optional(state / "end.json")
    attestation = read_optional(state / "attestation.json")
    discovery = None if request_error else read_optional(state / "discovery.json")
    failure = read_optional(state / "error.json")
    records = []
    reason = request_error or (failure or {}).get("message") or (attestation or {}).get("error") or (
        (setup or {}).get("error") or ("SETUP_OR_DISCOVERY_FAILED" if not discovery else "MEASUREMENT_INTERRUPTED")
    )
    for slot in expected_slots(request, system):
        key = slot[0]
        record = read_optional(artifact / "slots" / key / "receipt.json")
        if record is None:
            record = receipt(slot, "NOT_STARTED", reason)
            save_receipt(state, record)
        records.append(record)
    if system == "Darwin":
        for slot in singleton_slots(request["darwin_excluded"]):
            record = receipt(slot, "NOT_RUN", "EXCLUDED_BY_PLAN")
            save_receipt(state, record)
            records.append(record)

    ids = {label: os.environ.get(variable, UNKNOWN) for label, variable in (
        ("run_id", "GITHUB_RUN_ID"), ("attempt", "GITHUB_RUN_ATTEMPT"), ("run_sha", "GITHUB_SHA"),
        ("arch", "RUNNER_ARCH"),
    )}
    def summary():
        return ids | {
            "platform": system, "proof_credit": "NONE", "references": REFERENCE,
            "rows": [slot_summary(record) for record in records],
            "ab_pairs": pair_report(records) if system == "Linux" else [],
            "partitions": partition_report(discovery, records, request, system, (source or {}).get("machine")),
        }
    # Tool identity reports and ordered discovery are bounded, named evidence members.
    for name, data in (("source", source), ("setup", setup), ("end", end), ("attestation", attestation),
                       ("discovery", discovery), ("error", failure)):
        if data is not None:
            dump(artifact / f"{name}.json", data)
    dump(artifact / "request.json", request)
    write_summary(artifact, summary())
    def inventory():
        return {str(path.relative_to(artifact)): {"bytes": path.stat().st_size, "sha256": spec.sha256(path)}
                for path in sorted(artifact.rglob("*")) if path.is_file() and path.name != "index.json"}
    members = inventory()
    dropped = []
    while sum(v["bytes"] for v in members.values()) > spec.LIMITS["artifact_bytes"] - spec.MIB:
        largest = max((p for p in members if p.endswith("/projection.json") or p.endswith("/timeline.json")),
                      key=lambda p: members[p]["bytes"], default=None)
        spec.require(largest is not None, "mandatory summaries and receipts exceed artifact limit")
        (artifact / largest).unlink()
        dropped.append(largest)
        record = next(row for row in records if row["id"] == largest.split("/")[1])
        record["projection" if largest.endswith("/projection.json") else "timeline"] = None
        record["publication_truncated"] = True
        save_receipt(state, record)
        write_summary(artifact, summary())
        members = inventory()
    measured = bool(end and any(record.get("child", {}).get("sampler_valid") for record in records))
    index = ids | {
        "schema": "smallsort-cal2-artifact-v1", "platform": system,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "calibration_status": "MEASURED" if measured else "INCOMPLETE",
        "job_status": os.environ.get("CAL2_JOB_STATUS", UNKNOWN), "proof_credit": "NONE",
        "trigger": (source or {}).get("trigger") or read_optional(state / "trigger.json"),
        "stdlib_base": request["base"], "overlay": request["overlay"], "tool": request["tool"],
        "cal1_overlay": request.get("cal1_overlay"), "overlay_bundle_sha256": request.get("overlay_bundle_sha256"),
        "frozen_request_sha256": spec.sha256(spec.HERE / "CI-REQUEST.json") if request_error is None else None,
        "machine": (source or {}).get("machine"), "version_first_lines": (setup or {}).get("version_first_lines"),
        "solver_versions_observed": sorted({r["solver_version"] for r in records if isinstance(r.get("solver_version"), str)}),
        "clocks": clocks(state, system) if (state / "epoch").is_file() else None,
        "final_attestation_status": (attestation or {}).get("status", "NOT_STARTED"),
        "request_error": request_error, "members": members, "dropped_optional_members": dropped,
        "summary": "SUMMARY.json", "slots": [slot_summary(row) for row in records],
    }
    dump(artifact / "index.json", index)
    spec.require(sum(v["bytes"] for v in members.values()) + (artifact / "index.json").stat().st_size
                 <= spec.LIMITS["artifact_bytes"], "artifact publication cap exceeded")
