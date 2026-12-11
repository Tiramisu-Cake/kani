#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the controls for the second wave of guarded dispatch admissions.

Arms: `parent-candidate` (package parent, selector set), `head-candidate` (HEAD, selector set),
`head-b` (HEAD, selector unset) and `head-census` (HEAD, selector and refusal census set,
codegen only). Each arm directory holds `stdout.txt`, `stderr.txt` and `run.exit`. The fixture
gives the source lines of the checked reads. The result goes to `summary.json`; the exit status is
non-zero when any required outcome is missing.

Names are matched with an optional crate path: the compiler prints
`guarded_dispatch_wave2::copy_back`, the checks `merge_pick::{closure#2}`.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
RESULT = "wave2 target result"
READ = "Undefined Behavior: Reading from an uninitialized pointer of type `"
CENSUS_DECISION = re.compile(r"reason=refusal census: (\d+) refusals, nothing admitted$")
PATH = r"(?:\w+::)*"
FIXTURE = "guarded-dispatch-wave2.rs"
CMP = "for<'a, 'b> fn(&'a u32, &'b u32) -> bool"

# Reads by fixture line (a marker that occurs once), place type and function.
REQUIRES = "#[kani::requires(regions(v, dst) && accepts(cmp))]"
CONTRACT_FN = re.compile(rf"{PATH}merge_pick::\{{closure#\d+\}}")
LEFT = "    let left = *a;"
LESS_FN = re.compile(rf"{PATH}less")
FIRST = "    let first = unsafe { *start };"
ALL = "    let all = unsafe { *(start as *const [u8; 8]) };"
PAIR_FN = re.compile(rf"{PATH}read_pair")
BACK = "    let back = unsafe { *base };"
BACK_FN = re.compile(rf"{PATH}copy_back")
WORD = "    let read = word;"
WORD_FN = re.compile(rf"{PATH}copy_padding")
MARKERS = (REQUIRES, LEFT, FIRST, ALL, BACK, WORD)
# The read of the clone shim, whose span is in the library.
CLONE_FN = re.compile(rf"<\(u64, u64\) as {PATH}Clone>::clone")
CLONE_TY = "(u64, u64)"

# Refusals of the parent, and of HEAD for the controls that stay refused.
ABORT = rf"unmodeled intrinsic {PATH}abort_immediate"
CLONE_SCALAR = rf"additional shim <\(u64, u64\) as {PATH}Clone>::clone"
CLONE_POINTER = rf"additional shim <\(\*const u32, \*const u32\) as {PATH}Clone>::clone"
COPY_BACK = rf"opaque terminator in {PATH}copy_back: drop of .*\"{PATH}CopyBack\".*"
REF_BACK = rf"opaque terminator in {PATH}ref_back: drop of .*\"{PATH}RefBack\".*"
WIDE_BACK = rf"opaque terminator in {PATH}copy_padding: drop of .*\"{PATH}WideBack\".*"
PARENT_DECLINED = {
    "abort_unreached_guarded": ABORT,
    "abort_reached_guarded": ABORT,
    "clone_init_guarded": CLONE_SCALAR,
    "clone_padding_guarded": CLONE_SCALAR,
    "clone_pointer_guarded": CLONE_POINTER,
    "copy_back_init_guarded": COPY_BACK,
    "copy_back_uninit_guarded": COPY_BACK,
    "copy_padding_guarded": WIDE_BACK,
    "ref_back_guarded": REF_BACK,
}
HEAD_DECLINED = {
    "clone_pointer_guarded": CLONE_POINTER,
    "ref_back_guarded": REF_BACK,
}
# The planner line of each new admission on HEAD (`guarded_dispatch.rs`).
HEAD_ADMISSION_LINES = {
    "abort_unreached_guarded": rf"terminal abort in {PATH}abort_gate, root={{root}}, "
                               rf"intrinsic={PATH}abort_immediate$",
    "abort_reached_guarded": rf"terminal abort in {PATH}abort_gate, root={{root}}, "
                             rf"intrinsic={PATH}abort_immediate$",
    "clone_init_guarded": rf"scalar clone shim in {PATH}clone_pair, root={{root}}, "
                          rf"shim=<\(u64, u64\) as {PATH}Clone>::clone$",
    "clone_padding_guarded": rf"scalar clone shim in {PATH}clone_pair, root={{root}}, "
                             rf"shim=<\(u64, u64\) as {PATH}Clone>::clone$",
    "copy_back_init_guarded": rf"drop impl glue in {PATH}copy_back, root={{root}}, "
                              rf"ty=.*\"{PATH}CopyBack\".*, glue=.*$",
    "copy_back_uninit_guarded": rf"drop impl glue in {PATH}copy_back, root={{root}}, "
                                rf"ty=.*\"{PATH}CopyBack\".*, glue=.*$",
    "copy_padding_guarded": rf"drop impl glue in {PATH}copy_padding, root={{root}}, "
                            rf"ty=.*\"{PATH}WideBack\".*, glue=.*$",
}
DIRECT = (
    "params_value_direct", "params_padding_direct", "abort_unreached_direct",
    "abort_reached_direct", "clone_init_direct", "clone_padding_direct",
    "copy_back_init_direct", "copy_back_uninit_direct", "copy_padding_direct",
)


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


def planner(text, harness):
    lines = text.splitlines()
    decisions = [(m[1], m[2]) for line in lines
                 if (m := re.search(rf"guarded dispatch (admitted|declined) for {root(harness)}(.*)",
                                    line))]
    loads = [line for line in lines
             if re.search(rf"points-to loads rewritten shim for {root(harness)}", line)]
    admission_line = HEAD_ADMISSION_LINES.get(harness)
    admissions = [line.strip() for line in lines if admission_line and re.search(
        admission_line.replace("{root}", root(harness)), line.strip())]
    census = []
    totals = [{"refusals": int(m[1]), "printed": int(m[2]), "limit": int(m[3])}
              for line in lines
              if (m := re.search(rf"guarded dispatch census total for {root(harness)}, "
                                 r"refusals=(\d+), printed=(\d+), limit=(\d+)$", line))]
    for line in lines:
        if m := re.search(rf"guarded dispatch census refusal for {root(harness)}(.*)$", line):
            fields = re.fullmatch(r", index=(\d+), path=(\[.*\]), reason=(.*)", m[1])
            census.append({"index": int(fields[1]), "path": fields[2], "reason": fields[3]}
                          if fields else {"raw": line})
    return {"decisions": decisions, "loads": len(loads), "admissions": admissions,
            "census": census, "totals": totals,
            "total_lines": sum("guarded dispatch census total for" in line
                               and re.search(root(harness), line) is not None
                               for line in lines)}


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


def main():
    out = Path(sys.argv[1])
    lines = marker_lines(Path(sys.argv[2]))
    guarded = sys.argv[3:]
    failures = []
    rows = {}

    def require(condition, arm, harness, reason):
        if not condition:
            failures.append(f"{arm}/{harness}: {reason}")
        return condition

    arms = {}
    for arm in ("parent-candidate", "head-candidate", "head-b", "head-census"):
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        arms[arm] = {
            "exit": int((path / "run.exit").read_text()),
            "trace": stdout + "\n" + stderr,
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
            "abort": [project(check) for check in checks
                      if "abort_immediate" in (check["description"] or "")],
        }
        rows.setdefault(harness, {})[arm] = row
        return row

    def reads(row, marker, ty, function):
        """The reads of a place of type `ty` in `function`, at the fixture line of `marker` or,
        without a marker, anywhere."""
        return [read for read in row["reads"]
                if read["description"] == f"{READ}{ty}`"
                and function.fullmatch(read["function"] or "")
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

    def decided(arm, harness):
        plan = planner(arms[arm]["trace"], harness)
        rows.setdefault(harness, {})[f"{arm}-plan"] = plan
        return plan

    def admitted(arm, harness, new_rule):
        plan = decided(arm, harness)
        require([kind for kind, _ in plan["decisions"]] == ["admitted"], arm, harness,
                "guarded target not admitted")
        require(plan["loads"] > 0, arm, harness, "rewritten shim not loaded")
        if new_rule:
            require(plan["admissions"], arm, harness, "no planner line of the new admission")

    def declined(arm, harness, reason):
        plan = decided(arm, harness)
        decisions = plan["decisions"]
        if require(len(decisions) == 1 and decisions[0][0] == "declined", arm, harness,
                   "guarded target not declined"):
            require(re.fullmatch(rf", reason={reason}", decisions[0][1]), arm, harness,
                    f"refusal differs: {decisions[0][1]}")
        require(not plan["loads"], arm, harness, "declined plan loaded a rewrite")

    for arm in ("parent-candidate", "head-candidate", "head-b"):
        require(arms[arm]["exit"] == 1, arm, "*", "expected failing harnesses")
        for harness in (*guarded, *DIRECT):
            if arm == "head-b" or not harness.endswith("_guarded"):
                require(not planner(arms[arm]["trace"], harness)["decisions"], arm, harness,
                        "planner ran without the selector")

    # Planner decisions with the selector. HEAD admits the new shapes; the parent refuses them.
    for harness in guarded:
        if harness in PARENT_DECLINED:
            declined("parent-candidate", harness, PARENT_DECLINED[harness])
        else:
            admitted("parent-candidate", harness, False)
        if harness in HEAD_DECLINED:
            declined("head-candidate", harness, HEAD_DECLINED[harness])
        else:
            admitted("head-candidate", harness, harness in HEAD_ADMISSION_LINES)

    # The merge shape: the parent fails the reads of the parameters `dst` and `cmp` in the
    # precondition; HEAD marks the parameters on entry and verifies. B does not reach the closure.
    harness = "params_contract_guarded"
    for arm in ("parent-candidate", "head-candidate"):
        row = outcome(arm, harness)
        barrier(arm, harness, row, "SUCCESS")
        status = "FAILURE" if arm == "parent-candidate" else "SUCCESS"
        for ty in ("*mut u32", CMP):
            read_statuses(arm, harness, row, REQUIRES, ty, CONTRACT_FN, status, 1)
        if row:
            require(len([read for read in row["reads"] if read["line"] == lines[REQUIRES]]) == 2,
                    arm, harness, "expected exactly the reads of `dst` and `cmp` in the clause")
        verdict(arm, harness, row, "FAILED" if arm == "parent-candidate" else "SUCCESSFUL",
                result=False)
    row = outcome("head-b", harness)
    barrier("head-b", harness, row, "FAILURE")
    if row:
        require(not [read for read in row["reads"] if read["line"] == lines[REQUIRES]], "head-b",
                harness, "B checks a read in the contract closure")

    # A tuple parameter read through a reference: B fails it everywhere, guarded dispatch on the
    # parent only.
    for arm in ("parent-candidate", "head-candidate", "head-b"):
        row = outcome(arm, "params_value_direct")
        read_statuses(arm, "params_value_direct", row, LEFT, "u32", LESS_FN, "FAILURE", 1)
        verdict(arm, "params_value_direct", row, "FAILED")
    for arm in ("parent-candidate", "head-candidate"):
        row = outcome(arm, "params_value_guarded")
        barrier(arm, "params_value_guarded", row, "SUCCESS")
        status = "FAILURE" if arm == "parent-candidate" else "SUCCESS"
        read_statuses(arm, "params_value_guarded", row, LEFT, "u32", LESS_FN, status, 1)
        verdict(arm, "params_value_guarded", row,
                "FAILED" if arm == "parent-candidate" else "SUCCESSFUL")

    # The mask of the entry mark: only HEAD's guarded call marks the data byte of a parameter,
    # and the padding stays uninitialized everywhere.
    for arm in ("parent-candidate", "head-candidate", "head-b"):
        for harness in ("params_padding_direct", "params_padding_guarded"):
            if harness.endswith("_guarded") and arm == "head-b":
                continue
            row = outcome(arm, harness)
            if harness.endswith("_guarded"):
                barrier(arm, harness, row, "SUCCESS")
            marked = arm == "head-candidate" and harness.endswith("_guarded")
            read_statuses(arm, harness, row, FIRST, "u8", PAIR_FN,
                          "SUCCESS" if marked else "FAILURE")
            read_statuses(arm, harness, row, ALL, "[u8; 8]", PAIR_FN, "FAILURE")
            verdict(arm, harness, row, "FAILED")

    # Points-to models the drop: the copy through the pointer field makes `word` a target, and
    # its plain read of the copied padding fails. B skips the drop and does not check the read.
    for arm in ("parent-candidate", "head-candidate", "head-b"):
        row = outcome(arm, "copy_padding_direct")
        verdict(arm, "copy_padding_direct", row, "SUCCESSFUL")
        if row:
            require(not reads(row, WORD, "u128", WORD_FN), arm, "copy_padding_direct",
                    "B checks the read of the copied local")
    row = outcome("head-candidate", "copy_padding_guarded")
    barrier("head-candidate", "copy_padding_guarded", row, "SUCCESS")
    verdict("head-candidate", "copy_padding_guarded", row, "FAILED")
    if row:
        require("FAILURE" in [read["status"] for read in reads(row, WORD, "u128", WORD_FN)],
                "head-candidate", "copy_padding_guarded",
                "the read of the copied padding is not checked or passes")

    # Each new admission on HEAD gives the direct call's verdict, and its negative control fails.
    def same_as_direct(harness_base, expect):
        for arm in ("parent-candidate", "head-candidate", "head-b"):
            direct = f"{harness_base}_direct"
            expect(arm, direct, outcome(arm, direct))
        guarded_name = f"{harness_base}_guarded"
        row = outcome("head-candidate", guarded_name)
        barrier("head-candidate", guarded_name, row, "SUCCESS")
        expect("head-candidate", guarded_name, row)

    def abort_unreached(arm, harness, row):
        verdict(arm, harness, row, "SUCCESSFUL")
        if row:
            require("FAILURE" not in [check["status"] for check in row["abort"]], arm, harness,
                    "an unreached abort fails")

    def abort_reached(arm, harness, row):
        verdict(arm, harness, row, "FAILED", result=False)
        if row:
            require("FAILURE" in [check["status"] for check in row["abort"]], arm, harness,
                    "the reached abort is not reported")

    def clone_init(arm, harness, row):
        verdict(arm, harness, row, "SUCCESSFUL")
        read_statuses(arm, harness, row, None, CLONE_TY, CLONE_FN, "SUCCESS")

    def clone_padding(arm, harness, row):
        verdict(arm, harness, row, "FAILED")
        if row:
            require("FAILURE" in [read["status"] for read in reads(row, None, CLONE_TY, CLONE_FN)],
                    arm, harness, "the read of the uninitialized bytes in the clone shim passes")

    def copy_back_init(arm, harness, row):
        verdict(arm, harness, row, "SUCCESSFUL")
        read_statuses(arm, harness, row, BACK, "u32", BACK_FN, "SUCCESS")

    def copy_back_uninit(arm, harness, row):
        verdict(arm, harness, row, "FAILED")
        if row:
            require("FAILURE" in [read["status"] for read in reads(row, BACK, "u32", BACK_FN)],
                    arm, harness, "the read of the copied uninitialized value passes")

    same_as_direct("abort_unreached", abort_unreached)
    same_as_direct("abort_reached", abort_reached)
    same_as_direct("clone_init", clone_init)
    same_as_direct("clone_padding", clone_padding)
    same_as_direct("copy_back_init", copy_back_init)
    same_as_direct("copy_back_uninit", copy_back_uninit)

    # Without the selector the guarded calls keep B's barrier.
    for harness in guarded:
        if harness != "params_contract_guarded":
            barrier("head-b", harness, outcome("head-b", harness), "FAILURE")

    # The HEAD census admits nothing; the controls that stay refused list their refusal only.
    require(arms["head-census"]["exit"] == 0, "head-census", "*", "codegen-only census failed")
    for harness in guarded:
        plan = planner(arms["head-census"]["trace"], harness)
        rows.setdefault(harness, {})["head-census"] = plan
        decisions = plan["decisions"]
        count = None
        if require(len(decisions) == 1 and decisions[0][0] == "declined", "head-census", harness,
                   "census must decline"):
            match = CENSUS_DECISION.search(decisions[0][1])
            if require(match, "head-census", harness, "decision is not a census"):
                count = int(match[1])
        require(not plan["loads"], "head-census", harness, "census loaded a rewrite")
        expected = [HEAD_DECLINED[harness]] if harness in HEAD_DECLINED else []
        require(count == len(expected) and plan["total_lines"] == 1 and len(plan["totals"]) == 1
                and plan["totals"][0]["refusals"] == len(expected)
                and plan["totals"][0]["printed"] == len(expected)
                and len(plan["census"]) == len(expected)
                and all(re.fullmatch(reason, entry.get("reason", ""))
                        for reason, entry in zip(expected, plan["census"])),
                "head-census", harness, f"expected the refusals {expected}")

    summary = {
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "exits": {arm: data["exit"] for arm, data in arms.items()},
        "markers": {marker.strip(): line for marker, line in sorted(lines.items())},
        "harnesses": rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
