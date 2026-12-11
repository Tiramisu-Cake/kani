#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the controls for the third wave of guarded dispatch admissions.

Arms: `base-candidate` (compiler of the first wide U3 run, selector set), `parent-candidate`
(package parent, the compiler of the second wave, selector set), `head-candidate` (HEAD, selector
set), `head-b` (HEAD, selector unset) and `head-census` (HEAD, selector and refusal census set,
codegen only). Each arm directory holds `stdout.txt`, `stderr.txt` and `run.exit`. The fixture
gives the source lines of the checked reads. The result goes to `summary.json`; the exit status is
non-zero when any required outcome is missing.

Names are matched with an optional crate path: the compiler prints
`guarded_dispatch_wave3::into_iter_sum`, the checks `merge_copy::{closure#2}`.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
RESULT = "wave3 target result"
READ = "Undefined Behavior: Reading from an uninitialized pointer of type `"
CENSUS_DECISION = re.compile(r"reason=refusal census: (\d+) refusals, nothing admitted$")
PATH = r"(?:\w+::)*"
CMP = "for<'a, 'b> fn(&'a u32, &'b u32) -> bool"
CANDIDATES = ("base-candidate", "parent-candidate", "head-candidate")
RUNS = (*CANDIDATES, "head-b")

# Reads by fixture line (a marker that occurs once), place type and function.
REQUIRES = {
    shape: f"#[kani::requires(regions(v, dst) && accepts(cmp) /* {shape} */)]"
    for shape in ("copy", "direct", "cast")
}
CONTRACT_FN = {shape: re.compile(rf"{PATH}merge_{shape}::\{{closure#\d+\}}")
               for shape in ("copy", "direct", "cast")}
INTO_ITER_READ = "        unsafe { *slot.as_ptr() } /* into_iter */"
INTO_ITER_FN = re.compile(rf"{PATH}into_iter_sum")
FROM_FN_READ = "        unsafe { *slot.as_ptr() } /* from_fn */"
FROM_FN_FN = re.compile(rf"{PATH}from_fn_pair")
MARKERS = (*REQUIRES.values(), INTO_ITER_READ, FROM_FN_READ)
# The clone shim of a tuple calls the clone of each field: the read is in `<u64 as Clone>::clone`,
# whose span is in the library, and the shim itself has no read.
U64_CLONE_FN = re.compile(rf"{PATH}<impl {PATH}Clone for u64>::clone")
SHIM_FN = re.compile(rf"<\(u64, u64\) as {PATH}Clone>::clone")

# Refusals.
CLONE_SCALAR = rf"additional shim <\(u64, u64\) as {PATH}Clone>::clone"
CLONE_POINTER = rf"additional shim <\(\*const u32, \*const u32\) as {PATH}Clone>::clone"
INTO_ITER = rf"opaque terminator in {PATH}into_iter_sum: drop of .*\"{PATH}IntoIter\".*"
GUARD_U32 = (rf"opaque terminator in {PATH}try_from_fn_erased::<.*>: drop of "
             rf".*\"{PATH}Guard\".*Uint\(U32\).*")
GUARD_CELL = (rf"opaque terminator in {PATH}try_from_fn_erased::<.*>: drop of "
              rf".*\"{PATH}Guard\".*\"{PATH}Cell\".*")
CELL_HOOK = rf"opaque codegen hook {PATH}pointer_offset::<{PATH}Cell<u32>>"
NOISY_INTO_ITER = rf"opaque terminator in {PATH}into_iter_noisy: drop of .*\"{PATH}IntoIter\".*Noisy.*"
NOISY_GUARD = (rf"opaque terminator in {PATH}try_from_fn_erased::<.*>: drop of "
               rf".*\"{PATH}Guard\".*Noisy.*")
CELL_POINTER_HOOK = rf"opaque codegen hook {PATH}pointer_offset::<{PATH}Cell<\*const u32>>"

# The admissions of HEAD that the package parent refuses: the parent's refusal and the planner
# lines that HEAD must print for the harness (`guarded_dispatch.rs`).
ARRAY_DROP = r"array drop glue in {where}, root={{root}}, ty=.*\"{ty}\".*, glue=.*$"
NEW = {
    "into_iter_init_guarded": (INTO_ITER, [
        ARRAY_DROP.format(where=f"{PATH}into_iter_sum", ty=f"{PATH}IntoIter"),
        rf"dead needs_drop branch in <{PATH}IntoIter<u32, 2> as {PATH}Drop>::drop, "
        r"root={root}, switches=\[\d+\], blocks=\[.*\]$",
    ]),
    "into_iter_uninit_guarded": (INTO_ITER, [
        ARRAY_DROP.format(where=f"{PATH}into_iter_sum", ty=f"{PATH}IntoIter"),
    ]),
    "from_fn_init_guarded": (GUARD_U32, [
        ARRAY_DROP.format(where=f"{PATH}try_from_fn_erased::<.*>", ty=f"{PATH}Guard"),
        rf"empty drop glue call to {PATH}drop_glue::<\[u32\]>, root={{root}}$",
    ]),
    "from_fn_uninit_guarded": (GUARD_U32, [
        ARRAY_DROP.format(where=f"{PATH}try_from_fn_erased::<.*>", ty=f"{PATH}Guard"),
    ]),
    "from_fn_cell_guarded": (GUARD_CELL, [
        ARRAY_DROP.format(where=f"{PATH}try_from_fn_erased::<.*>", ty=f"{PATH}Guard"),
        rf"empty drop glue call to {PATH}drop_glue::<\[{PATH}Cell<u32>\]>, root={{root}}$",
    ]),
    "offset_cell_guarded": (CELL_HOOK, [
        rf"pointer query hook in .+, root={{root}}, hook={PATH}pointer_offset::<{PATH}Cell<u32>>$",
    ]),
}
# Controls that stay refused on HEAD: a refusal that the census must list.
REFUSED = {
    "clone_pointer_guarded": CLONE_POINTER,
    "into_iter_noisy_guarded": NOISY_INTO_ITER,
    "from_fn_noisy_guarded": NOISY_GUARD,
    "offset_cell_pointer_guarded": CELL_POINTER_HOOK,
}
SCALAR_CLONE_LINE = (rf"scalar clone shim in {PATH}clone_pair, root={{root}}, "
                     rf"shim=<\(u64, u64\) as {PATH}Clone>::clone$")


def sections(text):
    """Map each harness to its checks (name, status, description, location) and verdict."""
    result = {}
    current = None
    check = None
    for line in text.splitlines():
        if match := re.fullmatch(r"Checking harness (\S+)\.\.\.", line):
            current = result.setdefault(match[1], {"checks": [], "verdict": None})
            check = None
        elif current is None:
            continue
        elif match := re.fullmatch(r"Check \d+: (.+)", line):
            check = {"name": match[1], "status": None, "description": None, "file": None,
                     "line": None, "column": None, "function": None}
            current["checks"].append(check)
        elif check and (match := re.fullmatch(r"\s+- Status: (\S+)", line)):
            check["status"] = match[1]
        elif check and (match := re.fullmatch(r'\s+- Description: "(.*)"?', line)):
            check["description"] = match[1].removesuffix('"')
        elif check and (match := re.fullmatch(
                r"\s+- Location: (\S+?):(\d+)(?::(\d+))? in function (.+)", line)):
            check["file"] = match[1]
            check["line"] = int(match[2])
            check["column"] = int(match[3]) if match[3] else None
            check["function"] = match[4]
        elif match := re.fullmatch(r"VERIFICATION:- (\S+)", line):
            current["verdict"] = match[1]
    return result


def root(harness):
    return rf"{PATH}{re.escape(harness)}(?![\w:])"


def planner(lines, harness, admission_lines=()):
    """The planner lines of `harness` in the stripped compiler log `lines` of one arm."""
    name = root(harness)
    decision = re.compile(rf"guarded dispatch (admitted|declined) for {name}(.*)")
    load = re.compile(rf"points-to loads rewritten shim for {name}")
    total = re.compile(rf"guarded dispatch census total for {name}, "
                       r"refusals=(\d+), printed=(\d+), limit=(\d+)$")
    refusal = re.compile(rf"guarded dispatch census refusal for {name}(.*)$")
    named = re.compile(name)
    patterns = {pattern: re.compile(pattern.replace("{root}", name)) for pattern in admission_lines}
    decisions = [(m[1], m[2]) for line in lines if (m := decision.search(line))]
    loads = [line for line in lines if load.search(line)]
    admissions = {pattern: [line for line in lines if compiled.search(line)]
                  for pattern, compiled in patterns.items()}
    totals = [{"refusals": int(m[1]), "printed": int(m[2]), "limit": int(m[3])}
              for line in lines if (m := total.search(line))]
    census = []
    for line in lines:
        if m := refusal.search(line):
            fields = re.fullmatch(r", index=(\d+), path=(\[.*\]), reason=(.*)", m[1])
            census.append({"index": int(fields[1]), "path": fields[2], "reason": fields[3]}
                          if fields else {"raw": line})
    return {"decisions": decisions, "loads": len(loads), "admissions": admissions,
            "census": census, "totals": totals,
            "total_lines": sum("guarded dispatch census total for" in line
                               and named.search(line) is not None for line in lines)}


def statuses(checks, pattern=None, description=None, contains=None):
    return [
        check["status"] for check in checks
        if (pattern is None or pattern.search(check["name"]))
        and (description is None or check["description"] == description)
        and (contains is None or contains in (check["description"] or ""))
    ]


def marker_lines(fixture):
    """The 1-based line of each marker in the fixture, which must occur exactly once."""
    lines = fixture.read_text().splitlines()
    found = {}
    for marker in MARKERS:
        hits = [index + 1 for index, line in enumerate(lines) if line == marker]
        if len(hits) != 1:
            raise ValueError(f"fixture marker {marker.strip()!r} found {len(hits)} times")
        found[marker] = hits[0]
    return found


def project(check):
    return {key: check[key] for key in ("name", "status", "description", "line", "column",
                                        "function")}


def check_arms(out, lines, guarded):
    failures = []
    rows = {}

    def require(condition, arm, harness, reason):
        if not condition:
            failures.append(f"{arm}/{harness}: {reason}")
        return condition

    arms = {}
    for arm in (*RUNS, "head-census"):
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        arms[arm] = {
            "exit": int((path / "run.exit").read_text()),
            # The compiler log lines, where the planner prints its decisions.
            "lines": [line.strip() for line in (stdout + "\n" + stderr).splitlines()
                      if "DEBUG kani_compiler" in line],
            "sections": sections(stdout),
        }

    def outcome(arm, harness):
        """Verdict, result, barrier and every read of uninitialized memory of one harness."""
        section = arms[arm]["sections"].get(harness)
        if not require(section is not None, arm, harness, "missing section"):
            return None
        checks = section["checks"]
        row = {
            "verdict": section["verdict"],
            "result": statuses(checks, description=RESULT),
            "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
            "reads": [project(check) for check in checks
                      if (check["description"] or "").startswith(READ)],
        }
        rows.setdefault(harness, {})[arm] = row
        return row

    def reads(row, marker, ty, function):
        """The reads of a place of type `ty` (any type for `None`) in `function` (any function
        for `None`), at the fixture line of `marker` or, without a marker, anywhere."""
        return [read for read in row["reads"]
                if (ty is None or read["description"] == f"{READ}{ty}`")
                and (function is None or function.fullmatch(read["function"] or ""))
                and (marker is None or read["line"] == lines[marker])]

    def read_statuses(arm, harness, row, marker, ty, function, status, count=None):
        """The reads exist (exactly `count` of them, if given) and all have `status`."""
        if not row:
            return
        found = reads(row, marker, ty, function)
        where = f"line {lines[marker]}" if marker else function.pattern
        if count is not None:
            require(len(found) == count, arm, harness,
                    f"expected {count} reads of `{ty}` at {where}, found {len(found)}")
        else:
            require(found, arm, harness, f"no read of `{ty}` at {where}")
        require(all(read["status"] == status for read in found), arm, harness,
                f"the reads of `{ty}` at {where} must be {status}")

    def failing_read(arm, harness, row, marker, ty, function):
        if row:
            require("FAILURE" in [read["status"] for read in reads(row, marker, ty, function)],
                    arm, harness, f"no failing read of `{ty}` at {marker or function.pattern}")

    def verdict(arm, harness, row, expected, result=True):
        if row:
            require(row["verdict"] == expected, arm, harness, f"verdict must be {expected}")
            if result:
                require(row["result"] == ["SUCCESS"], arm, harness, "target result differs")

    def barrier(arm, harness, row, status):
        if row:
            if status == "SUCCESS":
                require(row["shim"] and set(row["shim"]) == {"SUCCESS"}, arm, harness,
                        "shim barrier must hold")
            else:
                require("FAILURE" in row["shim"], arm, harness, "B shim barrier must fail")

    def decided(arm, harness, admission_lines=()):
        plan = planner(arms[arm]["lines"], harness, admission_lines)
        rows.setdefault(harness, {})[f"{arm}-plan"] = plan
        return plan

    def admitted(arm, harness, admission_lines=()):
        plan = decided(arm, harness, admission_lines)
        require([kind for kind, _ in plan["decisions"]] == ["admitted"], arm, harness,
                "guarded target not admitted")
        require(plan["loads"] > 0, arm, harness, "rewritten shim not loaded")
        for pattern, found in plan["admissions"].items():
            require(found, arm, harness, f"no planner line {pattern}")

    def declined(arm, harness, reason=None):
        plan = decided(arm, harness)
        decisions = plan["decisions"]
        if require(len(decisions) == 1 and decisions[0][0] == "declined", arm, harness,
                   "guarded target not declined") and reason is not None:
            require(re.fullmatch(rf", reason={reason}", decisions[0][1]), arm, harness,
                    f"refusal differs: {decisions[0][1]}")
        require(not plan["loads"], arm, harness, "declined plan loaded a rewrite")

    direct = sorted({name for arm in RUNS for name in arms[arm]["sections"]
                     if name.endswith("_direct")})
    for arm in RUNS:
        require(arms[arm]["exit"] == 1, arm, "*", "expected failing harnesses")
        for harness in (*guarded, *direct):
            if arm == "head-b" or not harness.endswith("_guarded"):
                require(not planner(arms[arm]["lines"], harness)["decisions"], arm, harness,
                        "planner ran without the selector")

    # 1. The merge shape. The base fails the reads of the parameters `dst` and `cmp` in the
    # precondition when the harness array is an analysis target (copy through the pointer of the
    # tuple, or a copy into the array); the parent and HEAD mark the parameters on entry. A cast
    # that keeps the layout makes no target, and nothing is checked on any arm.
    for shape in ("copy", "direct", "cast"):
        harness = f"contract_{shape}_guarded"
        marker = REQUIRES[shape]
        for arm in CANDIDATES:
            admitted(arm, harness)
            row = outcome(arm, harness)
            barrier(arm, harness, row, "SUCCESS")
            if shape == "cast":
                read_statuses(arm, harness, row, marker, None, None, "SUCCESS", 0)
                verdict(arm, harness, row, "SUCCESSFUL", result=False)
                continue
            status = "FAILURE" if arm == "base-candidate" else "SUCCESS"
            for ty in ("*mut u32", CMP):
                read_statuses(arm, harness, row, marker, ty, CONTRACT_FN[shape], status, 1)
            if row:
                require(len(reads(row, marker, None, None)) == 2, arm, harness,
                        "expected exactly the reads of `dst` and `cmp` in the clause")
            verdict(arm, harness, row, "FAILED" if arm == "base-candidate" else "SUCCESSFUL",
                    result=False)
        row = outcome("head-b", harness)
        barrier("head-b", harness, row, "FAILURE")
        if row:
            require(not reads(row, marker, None, None), "head-b", harness,
                    "B checks a read in the contract closure")

    # 2. The clone shim of `(u64, u64)` calls `<u64 as Clone>::clone`, where the read is
    # checked, through the shim's pointer; the shim has no read. The guarded call gives the
    # direct verdict wherever the shim is admitted (the base refuses it).
    def clone_reads(arm, harness, row, padding):
        if not row:
            return
        require(not [read for read in row["reads"] if SHIM_FN.fullmatch(read["function"] or "")],
                arm, harness, "a read in the clone shim itself")
        if padding:
            verdict(arm, harness, row, "FAILED")
            failing_read(arm, harness, row, None, "u64", U64_CLONE_FN)
        else:
            verdict(arm, harness, row, "SUCCESSFUL")
            read_statuses(arm, harness, row, None, "u64", U64_CLONE_FN, "SUCCESS")

    for padding, base in ((False, "clone_init"), (True, "clone_padding")):
        for arm in RUNS:
            clone_reads(arm, f"{base}_direct", outcome(arm, f"{base}_direct"), padding)
        declined("base-candidate", f"{base}_guarded", CLONE_SCALAR)
        for arm in ("parent-candidate", "head-candidate"):
            admitted(arm, f"{base}_guarded", (SCALAR_CLONE_LINE,))
            row = outcome(arm, f"{base}_guarded")
            barrier(arm, f"{base}_guarded", row, "SUCCESS")
            clone_reads(arm, f"{base}_guarded", row, padding)

    # 3–4. The array helpers and the cell hook: the parent refuses them, HEAD admits them with
    # their planner lines, and the guarded call gives the direct verdict.
    uninit = {"into_iter_uninit": (INTO_ITER_READ, INTO_ITER_FN),
              "from_fn_uninit": (FROM_FN_READ, FROM_FN_FN)}
    for harness, (parent_reason, head_lines) in NEW.items():
        base = harness.removesuffix("_guarded")
        declined("base-candidate", harness)
        declined("parent-candidate", harness, parent_reason)
        admitted("head-candidate", harness, head_lines)
        cases = [(arm, f"{base}_direct") for arm in RUNS]
        cases.append(("head-candidate", harness))
        for arm, name in cases:
            row = outcome(arm, name)
            if name == harness:
                barrier(arm, name, row, "SUCCESS")
            if base in uninit:
                verdict(arm, name, row, "FAILED")
                failing_read(arm, name, row, uninit[base][0], "u32", uninit[base][1])
            else:
                verdict(arm, name, row, "SUCCESSFUL")
                if row:
                    require(not [read for read in row["reads"] if read["status"] == "FAILURE"],
                            arm, name, "a read fails")

    # Negative controls stay refused on the parent and on HEAD.
    for harness in REFUSED:
        for arm in ("parent-candidate", "head-candidate"):
            declined(arm, harness)
        declined("base-candidate", harness)
    declined("parent-candidate", "clone_pointer_guarded", CLONE_POINTER)
    declined("head-candidate", "clone_pointer_guarded", CLONE_POINTER)
    for harness in ("into_iter_noisy_guarded", "from_fn_noisy_guarded"):
        plan = decided("head-candidate", harness, (ARRAY_DROP.format(where=".+", ty=".+"),))
        require(not any(plan["admissions"].values()), "head-candidate", harness,
                "an element with drop glue got the array drop rule")

    # Without the selector the guarded calls keep B's barrier.
    for harness in guarded:
        if not harness.startswith("contract_"):
            barrier("head-b", harness, outcome("head-b", harness), "FAILURE")

    # The HEAD census admits nothing; the admitted controls have no refusal, and the negative
    # controls list their refusal (the noisy element may have more refusals than its array drop).
    require(arms["head-census"]["exit"] == 0, "head-census", "*", "codegen-only census failed")
    for harness in guarded:
        plan = planner(arms["head-census"]["lines"], harness)
        rows.setdefault(harness, {})["head-census"] = plan
        decisions = plan["decisions"]
        count = None
        if require(len(decisions) == 1 and decisions[0][0] == "declined", "head-census", harness,
                   "census must decline"):
            match = CENSUS_DECISION.search(decisions[0][1])
            if require(match, "head-census", harness, "decision is not a census"):
                count = int(match[1])
        require(not plan["loads"], "head-census", harness, "census loaded a rewrite")
        require(plan["total_lines"] == 1 and len(plan["totals"]) == 1
                and plan["totals"][0]["refusals"] == count
                and len(plan["census"]) == plan["totals"][0]["printed"],
                "head-census", harness, "census total differs from its lines")
        if harness in REFUSED:
            reasons = [entry.get("reason", "") for entry in plan["census"]]
            require(any(re.fullmatch(REFUSED[harness], reason) for reason in reasons),
                    "head-census", harness, f"the census does not list {REFUSED[harness]}")
            if harness == "clone_pointer_guarded":
                require(count == 1, "head-census", harness, "expected exactly one refusal")
        else:
            require(count == 0, "head-census", harness, "expected no refusal")

    return failures, rows, {arm: data["exit"] for arm, data in arms.items()}


def main():
    out = Path(sys.argv[1])
    lines = marker_lines(Path(sys.argv[2]))
    guarded = sys.argv[3:]
    failures, rows, exits = check_arms(out, lines, guarded)
    summary = {
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "exits": exits,
        "markers": {marker.strip(): line for marker, line in sorted(lines.items())},
        "harnesses": rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
