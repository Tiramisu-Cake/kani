// Copyright Kani Contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Opt-in measurements for a single exact harness. The controller gives the process
//! a fresh sidecar path. Root snapshots are sparse and have their own record budget.
//! Detailed records use process-relative monotonic time and a wall time for alignment.

use crate::cbmc_output_parser::{CheckStatus, Property};
use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_LINE_BYTES: usize = 8192;
const DETAIL_RECORDS: usize = 448;
const ROOT_RECORDS: usize = 64;

struct Log {
    file: File,
    start: Instant,
    detail_records: usize,
    root_records: usize,
}

static LOG: OnceLock<Option<Mutex<Log>>> = OnceLock::new();
static DETAILED: OnceLock<bool> = OnceLock::new();

fn log() -> Option<&'static Mutex<Log>> {
    LOG.get_or_init(|| {
        let path = std::env::var_os("KANI_CBMC_JSON_PHASE_LOG")?;
        let file = match OpenOptions::new().append(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(error) => {
                eprintln!("Could not create CBMC JSON phase sidecar {path:?}: {error}");
                return None;
            }
        };
        Some(Mutex::new(Log { file, start: Instant::now(), detail_records: 0, root_records: 0 }))
    })
    .as_ref()
}

pub(crate) fn detailed() -> bool {
    *DETAILED.get_or_init(|| {
        std::env::var_os("KANI_CBMC_JSON_PHASE_DETAIL").as_deref()
            == Some(std::ffi::OsStr::new("1"))
            && log().is_some()
    })
}

fn emit(root: bool, make_record: impl FnOnce() -> Value) {
    let Some(log) = log() else { return };
    let Ok(mut log) = log.lock() else { return };
    let (count, limit): (&mut usize, usize) = if root {
        (&mut log.root_records, ROOT_RECORDS)
    } else {
        (&mut log.detail_records, DETAIL_RECORDS)
    };
    if *count >= limit {
        return;
    }
    *count += 1;

    let mono_ns: u128 = log.start.elapsed().as_nanos();
    let utc_ns: u128 = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut record = make_record();
    record["pid"] = json!(std::process::id());
    record["mono_ns"] = json!(mono_ns);
    record["utc_ns"] = json!(utc_ns);
    record["utc_ns_caveat"] = json!("sampled_at_emit; wall_clock_can_jump");
    record["schema"] = json!("kani-cbmc-json-phase-v1");
    let Ok(mut bytes) = serde_json::to_vec(&record) else { return };
    if bytes.len() < MAX_LINE_BYTES {
        bytes.push(b'\n');
        // A short write or external kill may leave a torn last line. The receipt reader
        // identifies it, and diagnostics do not influence Kani's report or verdict.
        let _ = log.file.write_all(&bytes);
    }
}

pub(crate) fn root(complete: bool, last_root_line: Option<&'static str>, state: &'static str) {
    emit(
        true,
        || json!({"kind": "root", "complete": complete, "last_root_line": last_root_line, "state": state}),
    );
}

pub(crate) fn detail(phase: &'static str, fields: impl FnOnce() -> Value) {
    if detailed() {
        emit(false, || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let kib = |key| {
                status.lines().find_map(|line| {
                    line.strip_prefix(key)?.split_whitespace().next()?.parse::<u64>().ok()
                })
            };
            json!({
                "kind": "detail", "phase": phase, "fields": fields(),
                "rss_kib": kib("VmRSS:"), "hwm_kib": kib("VmHWM:")
            })
        });
    }
}

pub(crate) fn properties(phase: &'static str, properties: &[Property], capacity: usize) {
    detail(phase, || {
        let mut statuses: [usize; 10] = [0; 10];
        let mut covers: usize = 0;
        let mut traces: usize = 0;
        let mut steps: usize = 0;
        let mut step_capacity: usize = 0;
        for property in properties {
            let index: usize = match property.status {
                CheckStatus::Failure => 0,
                CheckStatus::Covered => 1,
                CheckStatus::Satisfied => 2,
                CheckStatus::Success => 3,
                CheckStatus::Undetermined => 4,
                CheckStatus::Unknown => 5,
                CheckStatus::Unreachable => 6,
                CheckStatus::Uncovered => 7,
                CheckStatus::Unsatisfiable => 8,
                CheckStatus::Error => 9,
            };
            statuses[index] += 1;
            covers += usize::from(property.is_cover_property());
            if let Some(trace) = &property.trace {
                traces += 1;
                steps += trace.len();
                step_capacity += trace.capacity();
            }
        }
        json!({
            "properties": properties.len(), "property_capacity": capacity, "covers": covers,
            "traces": traces, "trace_steps": steps, "trace_step_capacity": step_capacity,
            "statuses": {
                "FAILURE": statuses[0], "COVERED": statuses[1], "SATISFIED": statuses[2],
                "SUCCESS": statuses[3], "UNDETERMINED": statuses[4], "UNKNOWN": statuses[5],
                "UNREACHABLE": statuses[6], "UNCOVERED": statuses[7],
                "UNSATISFIABLE": statuses[8], "ERROR": statuses[9]
            }
        })
    });
}

pub(crate) fn child(process_status: i32, prover_status: Option<&str>) {
    emit(true, || {
        json!({
            "kind": "child", "process_status": process_status,
            "prover_status": prover_status.filter(|status| status.len() <= 64)
        })
    });
}
