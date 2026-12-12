# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bounded, advisory Linux RSS and CBMC PSS observations for CAL2."""
from collections import Counter, deque
import errno
from functools import partial
import os
from pathlib import Path
from queue import Empty, Queue
import re
from threading import BoundedSemaphore, Thread
import time


PSS_INTERVAL = 1.0
PSS_MAX_AGE = 1.0
SERIES_ROWS = 128
FIRST_ROWS = 16
PID_ROWS = 64
CENSUS_ROWS = 64
CENSUS_SCOPE = ("Each key sample keeps up to 64 processes of the same group census, largest RSS first. "
                "Linux VmRSS counts shared pages in every process and a sampled TID turnover can report zero. "
                "Omitted or skipped rows make that sample's attribution incomplete.")
# The Kani driver process image. It reads the verifier output and parses it after the verifier exits.
DRIVER_IMAGE = "kani"
DRIVER_SCOPE = ("Summed VmRSS of the group processes whose image is `kani` (the driver), outside the verifier PIDs: "
                "the peak sample while a CBMC process is alive and the peak sample after the last one exited. "
                "Sampled at the RSS cadence; a sample without a live driver does not count, so a driver that exits "
                "within one interval after the verifier leaves the after-verifier peak null with a reason. "
                "`hwm` is the kernel VmHWM of each driver PID at its last successful read: the lifetime peak RSS "
                "of that process up to at most one interval before its exit, child processes excluded.")
DRIVER_HWM_PIDS = 8
DRIVER_EXITED = "DRIVER_EXITED_WITHIN_ONE_INTERVAL"
RELAY_PHASES = {"STARTED": "before_wait_done", "CBMC_RUNNING": "before_wait_done", "WAIT_DONE": "replay",
                "REPLAYING": "replay", "REPLAY_DONE": "after_replay"}


def read_hwm(pid, start_id, proc=Path("/proc")):
    """VmHWM of one process (KiB), with the census identity checked before and after the read."""
    from supervisor import _linux_stat

    try:
        fd = os.open(proc / str(pid), os.O_RDONLY | os.O_DIRECTORY)
        try:
            opener = partial(os.open, dir_fd=fd)
            if int(_linux_stat(opener)[19]) != start_id:
                return None, "PID_IDENTITY_CHANGED"
            with open("status", opener=opener) as stream:
                data = stream.read(65537)
            if int(_linux_stat(opener)[19]) != start_id:
                return None, "PID_IDENTITY_CHANGED"
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno in (errno.ESRCH, errno.ENOENT):
            return None, "PROCESS_GONE"
        if exc.errno in (errno.EACCES, errno.EPERM):
            return None, "ACCESS_DENIED"
        return None, "READ_ERROR"
    except (IndexError, ValueError):
        return None, "INVALID_PROC_DATA"
    matches = re.findall(r"^VmHWM:[ \t]+([0-9]+)[ \t]+kB[ \t]*$", data, re.M)
    if len(data) > 65536 or len(matches) != 1 or len(matches[0]) > 20:
        return None, "HWM_MISSING_OR_INVALID"
    return int(matches[0]), None


def read_pss(pid, start_id, proc=Path("/proc")):
    # Open relative to the procfs PID directory so PID reuse cannot redirect
    # the smaps read. Check the census identity both before and after the read.
    from supervisor import _linux_stat

    try:
        fd = os.open(proc / str(pid), os.O_RDONLY | os.O_DIRECTORY)
        try:
            opener = partial(os.open, dir_fd=fd)
            if int(_linux_stat(opener)[19]) != start_id:
                return None, "PID_IDENTITY_CHANGED"
            with open("smaps_rollup", opener=opener) as stream:
                data = stream.read(16385)
            if int(_linux_stat(opener)[19]) != start_id:
                return None, "PID_IDENTITY_CHANGED"
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return None, "ESRCH"
        if exc.errno in (errno.EACCES, errno.EPERM):
            return None, "ACCESS_DENIED"
        if exc.errno == errno.ENOENT:
            return None, "PROCESS_OR_ROLLUP_GONE"
        return None, "READ_ERROR"
    except (IndexError, ValueError):
        return None, "INVALID_PROC_DATA"
    matches = re.findall(r"^Pss:[ \t]+([0-9]+)[ \t]+kB[ \t]*$", data, re.M)
    if len(data) > 16384:
        return None, "ROLLUP_TOO_LARGE"
    if len(matches) != 1 or len(matches[0]) > 20:
        return None, "PSS_MISSING_OR_INVALID"
    return int(matches[0]), None


class PssProbe:
    """One daemon reader per job, at most one outstanding procfs read."""

    def __init__(self, read=read_pss):
        self._read = read
        self._inbox = Queue(maxsize=1)
        self._available = BoundedSemaphore(1)
        self._next_read = 0.0
        Thread(target=self._worker, daemon=True, name="cal2-pss").start()

    def _worker(self):
        while True:
            pid, start_id, reply = self._inbox.get()
            started_at = time.monotonic()
            try:
                pss, reason = self._read(pid, start_id)
            except Exception:
                pss, reason = None, "PROBE_ERROR"
            finished_at = time.monotonic()
            reply.put_nowait((started_at, finished_at, pss, reason))
            self._next_read = started_at + PSS_INTERVAL
            self._available.release()

    def submit(self, pid, start_id):
        if not self._available.acquire(blocking=False):
            return None, "READ_IN_FLIGHT"
        if time.monotonic() < self._next_read:
            self._available.release()
            return None, "RATE_LIMIT"
        reply = Queue(maxsize=1)
        self._inbox.put_nowait((pid, start_id, reply))
        return reply, None


class MemoryTelemetry:
    """Keep peaks and nearest valid PSS online, plus a bounded sample series."""

    def __init__(self, probe, *, pss_unavailable=None, relay_phase=None, hwm_reader=read_hwm):
        self.probe = probe
        self.hwm_reader = hwm_reader
        self.hwm = {}
        self.hwm_reads = 0
        self.hwm_reasons = Counter()
        self.hwm_pids_omitted = 0
        self.after_verifier_without_driver = 0
        self.pss_unavailable = pss_unavailable
        self.relay_phase = relay_phase
        self.census = {}
        self.relay_phase_errors = 0
        self.samples = 0
        self.attempts = 0
        self.successes = 0
        self.reasons = Counter()
        self.first = []
        self.tail = deque(maxlen=SERIES_ROWS - FIRST_ROWS)
        self.group_peak = self.cbmc_peak = self.last = None
        self.group_nearest = self.cbmc_nearest = self.last_pss = None
        self.pending = None
        self.verifier_seen = False
        self.after_verifier_samples = 0
        self.driver = {"while_verifier": None, "after_verifier": None}

    @staticmethod
    def _nearest(peak, nearest, observation):
        if peak is None:
            return None
        at = peak["monotonic"]
        if nearest is None or abs(at - observation["monotonic"]) < abs(at - nearest["monotonic"]):
            return observation
        return nearest

    def _collect(self, stop_at=None):
        if self.pending is None:
            return
        reply, sample, pid = self.pending
        try:
            started, ended, value, reason = reply.get_nowait()
        except Empty:
            if stop_at is None:
                return
            started = ended = value = None
            reason = "PENDING_AT_STOP"
        self.pending = None
        age = None if ended is None else ended - sample["monotonic"]
        if age is not None and age > PSS_MAX_AGE:
            value, reason = None, "LATE_RESPONSE"
        elif ended is not None and stop_at is not None and ended > stop_at:
            value, reason = None, "AFTER_STOP"
        observation = {
            "sample": sample["sample"], "monotonic": sample["monotonic"], "phase": sample["phase"],
            "group_rss_kib": sample["group_rss_kib"], "cbmc_count": sample["cbmc_count"],
            "cbmc_rss_kib": sample["cbmc_rss_kib"], **pid,
            "pss_kib": value, "reason": reason, "read_started_monotonic": started,
            "read_finished_monotonic": ended, "read_latency_seconds": None if ended is None else ended - started,
            "rss_to_pss_seconds": age,
        }
        sample["pss"] = observation
        if value is None:
            self.reasons[reason] += 1
        else:
            self.successes += 1
            self.last_pss = observation
            self.group_nearest = self._nearest(self.group_peak, self.group_nearest, observation)
            self.cbmc_nearest = self._nearest(self.cbmc_peak, self.cbmc_nearest, observation)

    def observe(self, sample, at):
        self._collect()
        pids = set(sample["verifier_pids"])
        backend = sorted(
            ({"pid": row["pid"], "start_id": row["start_id"], "rss_kib": row["rss"]}
             for row in sample["records"] if row["pid"] in pids),
            key=lambda row: row["pid"],
        )
        self.samples += 1
        row = {
            "sample": self.samples, "monotonic": at, "phase": sample["phase"], "group_rss_kib": sample["rss_kib"],
            "cbmc_count": len(backend), "cbmc_rss_kib": sum(pid["rss_kib"] for pid in backend),
            "cbmc": backend[:PID_ROWS], "cbmc_pid_rows_omitted": max(0, len(backend) - PID_ROWS),
            "pss": {"pss_kib": None, "reason": self.pss_unavailable or "NO_CBMC"},
        }
        self.last = row
        self._observe_driver(sample, row, pids)
        self._census(sample, row, pids)
        if self.group_peak is None or row["group_rss_kib"] > self.group_peak["group_rss_kib"]:
            self.group_peak, self.group_nearest = row, self.last_pss
        if backend and (self.cbmc_peak is None or row["cbmc_rss_kib"] > self.cbmc_peak["cbmc_rss_kib"]):
            self.cbmc_peak, self.cbmc_nearest = row, self.last_pss
        if len(self.first) < FIRST_ROWS:
            self.first.append(row)
        else:
            self.tail.append(row)
        if not backend or self.probe is None:
            return
        # One PID per eligible sample. Rotate if the census sees several CBMCs.
        pid = backend[self.attempts % len(backend)]
        reply, reason = (None, "READ_IN_FLIGHT") if self.pending else self.probe.submit(pid["pid"], pid["start_id"])
        row["pss"] = {"pss_kib": None, "reason": reason or "PENDING"}
        if reply is not None:
            self.attempts += 1
            self.pending = (reply, row, pid)
        else:
            self.reasons[reason] += 1

    def _read_driver_hwm(self, driver, row):
        """Refresh the VmHWM of each live driver PID; a failed read keeps the last good value."""
        if self.hwm_reader is None:
            return
        for item in driver:
            key = (item["pid"], item["start_id"])
            if key not in self.hwm and len(self.hwm) >= DRIVER_HWM_PIDS:
                self.hwm_pids_omitted += 1
                continue
            try:
                value, reason = self.hwm_reader(item["pid"], item["start_id"])
            except Exception:
                value, reason = None, "HWM_READER_ERROR"
            self.hwm_reads += 1
            if value is None:
                self.hwm_reasons[reason] += 1
                continue
            current = self.hwm.get(key)
            if current is None or value >= current["hwm_kib"]:
                self.hwm[key] = {"pid": item["pid"], "start_id": item["start_id"], "hwm_kib": value,
                                 "sample": row["sample"], "monotonic": row["monotonic"], "phase": row["phase"],
                                 "cbmc_alive": bool(row["cbmc_count"])}

    def _observe_driver(self, sample, row, verifier_pids):
        """Keep the driver RSS peak while CBMC runs and after the last CBMC exit, and the driver VmHWM."""
        driver = [item for item in sample["records"]
                  if item.get("image") == DRIVER_IMAGE and item["pid"] not in verifier_pids]
        self._read_driver_hwm(driver, row)
        if row["cbmc_count"]:
            self.verifier_seen, key = True, "while_verifier"
        elif self.verifier_seen:
            if not driver:
                # The driver already exited: this sample says nothing about its peak after the verifier.
                self.after_verifier_without_driver += 1
                return
            self.after_verifier_samples += 1
            key = "after_verifier"
        else:
            return
        driver_kib = sum(item["rss"] for item in driver)
        current = self.driver[key]
        if current is None or driver_kib > current["driver_rss_kib"]:
            self.driver[key] = {"sample": row["sample"], "monotonic": row["monotonic"], "phase": row["phase"],
                                "group_rss_kib": row["group_rss_kib"], "cbmc_rss_kib": row["cbmc_rss_kib"],
                                "driver_rss_kib": driver_kib, "driver_processes": len(driver)}

    def _census(self, sample, row, verifier_pids):
        """Keep bounded whole-group attributions for the peak, last and relay-phase peaks."""
        phase = None
        if self.relay_phase is not None:
            try:
                phase = self.relay_phase()
            except Exception:
                self.relay_phase_errors += 1
                phase = "UNKNOWN"
        records = sorted(sample["records"], key=lambda item: (-item["rss"], item["pid"]))
        processes = [{"pid": item["pid"], "ppid": item.get("ppid"), "start_id": item["start_id"],
                      "image": item.get("image", "UNKNOWN"), "rss_kib": item["rss"],
                      "cbmc": item["pid"] in verifier_pids} for item in records[:CENSUS_ROWS]]
        skipped = sample.get("pid_records_skipped", 0)
        entry = {"row": row, "relay_phase": phase, "processes": processes,
                 "processes_omitted": len(records) - len(processes), "pid_records_skipped": skipped,
                 "attribution_complete": len(records) <= CENSUS_ROWS and skipped == 0}
        keys = ["group_peak", "last"]
        if self.verifier_seen and not row["cbmc_count"]:
            keys.append("group_peak_after_verifier")
        segment = RELAY_PHASES.get(phase) if phase is not None else None
        if segment:
            keys.append(f"group_peak_{segment}")
        for key in keys:
            current = self.census.get(key)
            if key == "last" or current is None or row["group_rss_kib"] > current["row"]["group_rss_kib"]:
                self.census[key] = entry

    def after_verifier_reason(self):
        if self.driver["after_verifier"] is not None:
            return None
        if not self.verifier_seen:
            return "NO_VERIFIER_OBSERVED"
        return DRIVER_EXITED if self.after_verifier_without_driver else "NO_SAMPLE_AFTER_VERIFIER"

    def hwm_publication(self):
        rows = sorted(self.hwm.values(), key=lambda item: (-item["hwm_kib"], item["pid"]))
        return {"max_kib": rows[0]["hwm_kib"] if rows else None, "driver_processes": len(rows),
                "pids": rows, "pids_omitted": self.hwm_pids_omitted, "reads": self.hwm_reads,
                "read_failures": dict(self.hwm_reasons), "reader": self.hwm_reader is not None}

    def census_publication(self):
        published = {}
        for key, entry in self.census.items():
            row = entry["row"]
            published[key] = {
                "sample": row["sample"], "monotonic": row["monotonic"], "phase": row["phase"],
                "group_rss_kib": row["group_rss_kib"], "cbmc_rss_kib": row["cbmc_rss_kib"],
                "cbmc_count": row["cbmc_count"], "cbmc_pss": row["pss"], "relay_phase": entry["relay_phase"],
                "processes": entry["processes"], "processes_omitted": entry["processes_omitted"],
                "pid_records_skipped": entry["pid_records_skipped"],
                "attribution_complete": entry["attribution_complete"],
            }
        return {"scope": CENSUS_SCOPE, "rows_per_sample_limit": CENSUS_ROWS, "relay_phase_probe":
                self.relay_phase is not None, "relay_phase_errors": self.relay_phase_errors,
                "samples": published}

    def finish(self, stop_at):
        self._collect(stop_at)

    def publication(self):
        retained = self.first + list(self.tail)
        compact = {
            "rss_samples": self.samples, "series_rows_omitted": self.samples - len(retained),
            "group_peak": self.group_peak, "cbmc_peak": self.cbmc_peak, "last_rss_sample": self.last,
            "nearest_pss_to_group_peak": self.group_nearest, "nearest_pss_to_cbmc_peak": self.cbmc_nearest,
            "pss_attempts": self.attempts, "pss_successes": self.successes, "pss_reasons": dict(self.reasons),
            "pss_min_interval_seconds": PSS_INTERVAL, "pss_max_rss_age_seconds": PSS_MAX_AGE,
            "pss_scope": "Selected CBMC PID from RSS census, one PID per probe. Group PSS is unknown.",
            "group_census": self.census_publication(),
            "driver_peaks": {"image": DRIVER_IMAGE, "scope": DRIVER_SCOPE, "verifier_seen": self.verifier_seen,
                             "after_verifier_samples": self.after_verifier_samples,
                             "after_verifier_samples_without_driver": self.after_verifier_without_driver,
                             "after_verifier_reason": self.after_verifier_reason(), **self.driver,
                             "hwm": self.hwm_publication()},
        }
        return retained, compact
