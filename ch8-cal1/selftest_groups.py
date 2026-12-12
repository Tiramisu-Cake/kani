"""Run the pins-step self-test as two disjoint module groups and check their union against discovery.

``run GROUP SCALE DIR`` discovers the whole suite exactly as ``python3 -m unittest discover -v`` does, refuses a
module that no group or both groups name, runs only the modules of GROUP and records the discovered, selected and
started test IDs in DIR. ``union SCALE DIR`` reads both records of SCALE and requires that the two fresh processes saw
the same discovery, that the groups are disjoint, that their union is that discovery and that every selected test was
started and passed. SCALE is ``native`` or the initial monotonic reading in seconds; the clock is shifted before
discovery imports any test module, as in the former single-process scales.

A test module that fails to import is reported by name with the last line of its import error. Every refusal is
also written to DIR as ``scale-SCALE-group-GROUP.diagnostic`` (``union`` for the union check).
``record-failure SCALE DIR CODE`` turns the diagnostics of SCALE into ``$REV2_FALLBACK_STATE/error.json`` with stage
``selftest``, so the finalizer names the failed self-test instead of a generic interruption.
"""

import json
import os
import sys
import time
import unittest
from pathlib import Path

GROUPS = {
    "1": ("test_darwin_supervisor", "test_results", "test_run", "test_supervisor", "test_telemetry"),
    "2": ("test_composite", "test_cost_split", "test_dfcc_patch", "test_fallback_binding", "test_fallback_native", "test_fallback_projection", "test_fallback_request",
          "test_fallback_run", "test_goto_binary", "test_goto_binding", "test_goto_binding_run",
          "test_rank_split", "test_selftest_groups"),
}
SCALES = ("native", "1", "5", "60")


DIAGNOSTIC_BYTES = 2048
diagnostic_path = None


def note(message):
    """Keep the first bounded diagnostic of this process for the failure receipt."""
    try:
        if diagnostic_path is not None and not diagnostic_path.exists():
            diagnostic_path.write_text(message[:DIAGNOSTIC_BYTES] + "\n")
    except OSError:
        pass


def fail(message):
    print(f"self-test groups: {message}", file=sys.stderr)
    note(message)
    raise SystemExit(2)


def install_clock(scale):
    if scale not in SCALES:
        fail(f"unknown scale {scale!r}")
    if scale == "native":
        return
    initial_seconds = int(scale)
    native_clock = time.monotonic
    started = native_clock()
    time.monotonic = lambda: initial_seconds + (native_clock() - started)


def flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test


def discover():
    tests = list(flatten(unittest.defaultTestLoader.discover(".")))
    broken = []
    for test in tests:
        if type(test).__module__ == "unittest.loader":
            exception = getattr(test, "_exception", None)
            lines = [line.strip() for line in str(exception or "").splitlines() if line.strip()]
            broken.append(f"{test.id().rsplit('.', 1)[-1]}: {lines[-1] if lines else type(exception).__name__}")
    if broken:
        fail("test modules failed to import: " + "; ".join(broken))
    ids = [test.id() for test in tests]
    if len(set(ids)) != len(ids):
        fail("discovery has duplicate test IDs")
    named = [module for modules in GROUPS.values() for module in modules]
    if len(set(named)) != len(named):
        fail("a module is named by both groups")
    modules = {type(test).__module__ for test in tests}
    unassigned = sorted(modules - set(named))
    if unassigned:
        fail(f"discovered modules outside both groups: {unassigned}")
    absent = sorted(set(named) - modules)
    if absent:
        fail(f"group modules missing from discovery: {absent}")
    return tests


def record_path(directory, scale, group):
    return Path(directory) / f"scale-{scale}-group-{group}.json"


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started_ids = []

    def startTest(self, test):
        self.started_ids.append(test.id())
        super().startTest(test)


def run(group, scale, directory):
    global diagnostic_path
    if group not in GROUPS:
        fail(f"unknown group {group!r}")
    if scale in SCALES:
        diagnostic_path = Path(directory) / f"scale-{scale}-group-{group}.diagnostic"
    install_clock(scale)
    tests = discover()
    selected = [test for test in tests if type(test).__module__ in GROUPS[group]]
    path = record_path(directory, scale, group)
    if path.exists():
        fail(f"{path.name} already exists")
    print(f"Self-test group {group} at scale {scale}: {len(selected)} of {len(tests)} discovered tests")
    runner = unittest.TextTestRunner(verbosity=2, warnings="default", resultclass=RecordingResult)
    result = runner.run(unittest.TestSuite(selected))
    path.write_text(json.dumps({
        "scale": scale,
        "group": group,
        "discovered": sorted(test.id() for test in tests),
        "selected": sorted(test.id() for test in selected),
        "started": sorted(result.started_ids),
        "tests_run": result.testsRun,
        "successful": result.wasSuccessful(),
    }, indent=1) + "\n")
    complete = sorted(result.started_ids) == sorted(test.id() for test in selected)
    if not (result.wasSuccessful() and complete):
        failed = [test.id() for test, _ in result.failures + result.errors]
        note(f"group {group} failed tests: {failed[:8]}" + (f" and {len(failed) - 8} more" if len(failed) > 8 else "")
             + ("" if complete else "; not every selected test started"))
        return 1
    return 0


def union(scale, directory):
    global diagnostic_path
    if scale not in SCALES:
        fail(f"unknown scale {scale!r}")
    diagnostic_path = Path(directory) / f"scale-{scale}-union.diagnostic"
    records = {}
    for group in GROUPS:
        path = record_path(directory, scale, group)
        try:
            records[group] = json.loads(path.read_text())
        except (OSError, ValueError) as error:
            fail(f"unreadable record {path.name}: {error}")
    discovered = records["1"].get("discovered")
    if not isinstance(discovered, list) or not discovered or discovered != sorted(set(discovered)):
        fail("group 1 recorded no sorted discovery")
    for group, record in records.items():
        if record.get("scale") != scale or record.get("group") != group:
            fail(f"group {group} record names another scale or group")
        if record.get("discovered") != discovered:
            fail("the two groups saw different discoveries")
        if (record.get("started") != record.get("selected") or record.get("tests_run") != len(record["selected"])
                or record.get("successful") is not True):
            fail(f"group {group} did not start and pass every selected test")
    selected = [set(record["selected"]) for record in records.values()]
    if set.intersection(*selected):
        fail("the groups overlap")
    if sorted(set.union(*selected)) != discovered:
        fail("the union of the groups differs from discovery")
    sizes = " + ".join(f"group {group} {len(record['selected'])}" for group, record in records.items())
    print(f"Self-test scale {scale}: {sizes} = discovery {len(discovered)}, disjoint")
    return 0


def record_failure(scale, directory, code):
    """Write the self-test stop reason for the finalizer; an earlier stage error is kept."""
    state = os.environ.get("REV2_FALLBACK_STATE")
    if not state:
        fail("REV2_FALLBACK_STATE is not set")
    details = []
    for path in sorted(Path(directory).glob(f"scale-{scale}-*.diagnostic")):
        details.append(f"{path.stem.removeprefix(f'scale-{scale}-')}: {path.read_text().strip()}")
    reason = "timeout" if code == "124" else "; ".join(details) or "no diagnostic recorded"
    message = f"SELFTEST_FAILED at monotonic scale {scale}, exit {code}: {reason}"[:DIAGNOSTIC_BYTES]
    target = Path(state) / "error.json"
    if not target.exists():
        pending = target.with_suffix(".tmp")
        pending.write_text(json.dumps({"stage": "selftest", "message": message}, indent=2) + "\n")
        pending.replace(target)
    print(f"self-test groups: {message}", file=sys.stderr)
    return 1


def main(argv):
    if len(argv) == 4 and argv[0] == "run":
        return run(*argv[1:])
    if len(argv) == 3 and argv[0] == "union":
        return union(*argv[1:])
    if len(argv) == 4 and argv[0] == "record-failure":
        return record_failure(*argv[1:])
    fail("usage: selftest_groups.py run GROUP SCALE DIR | union SCALE DIR | record-failure SCALE DIR CODE")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
