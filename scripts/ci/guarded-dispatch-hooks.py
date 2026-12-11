#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check the controls for the pointer query hooks and the empty drop glue of closures.

Arms: `parent-probe` and `parent-census` (planner without the rules, codegen only, the census
lists every refusal), `head-candidate` (planner with them, selector set), `head-b` (same build,
selector unset) and `head-census` (same build, selector and refusal census set, codegen only).
Each arm directory holds `stdout.txt`, `stderr.txt` and `run.exit`. The result goes to
`summary.json`; the exit status is non-zero when any required outcome is missing.

Names are matched with an optional crate path: the compiler prints
`guarded_dispatch_hooks::apply::<...>` and `kani::mem::pointer_offset::<u8>`.
"""

import json
import re
import sys
from pathlib import Path

SHIM = re.compile(r"call_mut\.unsupported_construct\.\d+$")
FN_PTR_BARRIER = "calls through function pointers"
RESULT = "hooks target result"
READ = "Undefined Behavior: Reading from an uninitialized pointer of type `u128`"
CENSUS_DECISION = re.compile(r"reason=refusal census: (\d+) refusals, nothing admitted$")
PATH = r"(?:\w+::)*"


def hook(name, ty):
    """A pointer query hook instance, as the planner prints it."""
    return rf"{PATH}pointer_{name}::<{ty}>(?![\w:])"


def opaque_hook(pattern):
    return re.compile(rf"opaque codegen hook {pattern}")


def closure_drop(owner):
    """A refusal at the drop of the closure defined in `owner`, inside `apply`."""
    return re.compile(rf"opaque terminator in {PATH}apply::<.*>: drop of Ty \{{ id: \d+, "
                      rf'kind: RigidTy\(Closure\(ClosureDef\(DefId \{{ id: \d+, '
                      rf'name: "{PATH}{owner}::\{{closure#0\}}"')


UNTRACKED = opaque_hook(rf"{PATH}untracked_deref::<u32>(?![\w:])")
# Positive targets: the check that must hold, the pointer query hooks that HEAD admits with a
# planner line, whether an empty closure drop is logged, and the refusals of the parent.
POSITIVE = {
    "object": ("hooks precondition holds", (hook("object", "u8"), hook("offset", "u8")), False,
               (opaque_hook(hook("object", "u8")), opaque_hook(hook("offset", "u8")))),
    "offset": ("hooks distance computed", (hook("offset", "u32"),), False,
               (opaque_hook(hook("offset", "u32")),)),
    "closure": ("hooks closure applied", (), True, (closure_drop("hooks_closure"),)),
}
PADDING = "hooks_padding"
PADDING_HOOKS = (hook("offset", "u8"),)
PADDING_PARENT = (opaque_hook(hook("offset", "u8")),)
# Negative targets: declined on both builds at the same refusal, alone in the census.
NEGATIVE = {
    "hooks_untracked_guarded": UNTRACKED,
    "hooks_closure_opaque_guarded": closure_drop("hooks_closure_opaque"),
}


def sections(text):
    """Map each harness to its checks (name, status, description) and verdict."""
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
            check = {"name": match[1], "status": None, "description": None}
            current["checks"].append(check)
        elif check and (match := re.fullmatch(r"\s+- Status: (\S+)", line)):
            check["status"] = match[1]
        elif check and (match := re.fullmatch(r'\s+- Description: "(.*)"?', line)):
            check["description"] = match[1].removesuffix('"')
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
    hooks = [m[1] for line in lines
             if (m := re.search(rf"pointer query hook in .+?, root={root(harness)}, hook=(.+)$",
                                line))]
    closures = [line for line in lines
                if re.search(rf"empty drop glue in {PATH}apply::<.*, root={root(harness)}, "
                             r"ty=Ty \{ id: \d+, kind: RigidTy\(Closure\(", line)]
    paths = [line for line in lines
             if re.search(rf"guarded dispatch refusal path for {root(harness)}", line)]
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
    return {"decisions": decisions, "loads": len(loads), "hooks": sorted(set(hooks)),
            "closure_drops": len(closures), "paths": paths, "census": census, "totals": totals,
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


def main():
    out = Path(sys.argv[1])
    guarded = sys.argv[2:]
    failures = []
    rows = {}

    def require(condition, arm, harness, reason):
        if not condition:
            failures.append(f"{arm}/{harness}: {reason}")
        return condition

    arms = {}
    for arm in ("parent-probe", "parent-census", "head-candidate", "head-b", "head-census"):
        path = out / arm
        stdout = (path / "stdout.txt").read_text(errors="replace")
        stderr = (path / "stderr.txt").read_text(errors="replace")
        arms[arm] = {
            "exit": int((path / "run.exit").read_text()),
            "trace": stdout + "\n" + stderr,
            "sections": sections(stdout),
        }

    def outcome(arm, harness, check=None):
        section = arms[arm]["sections"].get(harness)
        if not require(section is not None, arm, harness, "missing section"):
            return None
        checks = section["checks"]
        return {
            "verdict": section["verdict"],
            "result": statuses(checks, description=RESULT),
            "check": statuses(checks, description=check) if check else [],
            "shim": statuses(checks, SHIM, contains=FN_PTR_BARRIER),
            "read": statuses(checks, contains=READ),
        }

    def declined(plan, arm, harness, refusal, what):
        decisions = plan["decisions"]
        return require(len(decisions) == 1 and decisions[0][0] == "declined"
                       and refusal.search(decisions[0][1]), arm, harness, what)

    def census_of(arm, harness):
        """The census refusals of `harness`, after checking the decision and the total."""
        plan = planner(arms[arm]["trace"], harness)
        rows.setdefault(harness, {})[arm] = plan
        decisions = plan["decisions"]
        count = None
        if require(len(decisions) == 1 and decisions[0][0] == "declined", arm, harness,
                   "census must decline"):
            match = CENSUS_DECISION.search(decisions[0][1])
            if require(match, arm, harness, "decision is not a census"):
                count = int(match[1])
        require(not plan["loads"], arm, harness, "census loaded a rewrite")
        entries = plan["census"]
        require(all("reason" in entry for entry in entries), arm, harness, "unparsed census line")
        require(count == len(entries), arm, harness, "census count differs from its lines")
        require(plan["total_lines"] == 1 and len(plan["totals"]) == 1
                and plan["totals"][0]["refusals"] == count
                and plan["totals"][0]["printed"] == len(entries) < plan["totals"][0]["limit"],
                arm, harness, "census total differs from its lines")
        require([entry.get("index") for entry in entries] == list(range(len(entries))),
                arm, harness, "census indices out of order")
        return [entry.get("reason", "") for entry in entries]

    # The parent declines every guarded target, and its census holds only the refusals that
    # the new rules admit, each of them, or the refusal of a negative target.
    parent_refusals = {f"hooks_{name}_guarded": refusals
                       for name, (_, _, _, refusals) in POSITIVE.items()}
    parent_refusals[f"{PADDING}_guarded"] = PADDING_PARENT
    parent_refusals.update({harness: (refusal,) for harness, refusal in NEGATIVE.items()})
    for arm in ("parent-probe", "parent-census"):
        require(arms[arm]["exit"] == 0, arm, "*", "codegen-only run failed")
    for harness in guarded:
        expected = parent_refusals[harness]
        plan = planner(arms["parent-probe"]["trace"], harness)
        rows.setdefault(harness, {})["parent-probe"] = plan
        require(len(plan["decisions"]) == 1 and plan["decisions"][0][0] == "declined"
                and any(refusal.search(plan["decisions"][0][1]) for refusal in expected),
                "parent-probe", harness, "parent must decline at a refusal of this round")
        require(not plan["loads"] and not plan["hooks"] and not plan["census"]
                and not plan["closure_drops"], "parent-probe", harness,
                "parent admitted or logged a rule of this round")
        reasons = census_of("parent-census", harness)
        require(reasons and all(any(refusal.search(reason) for refusal in expected)
                                for reason in reasons),
                "parent-census", harness, "a parent refusal is outside this round")
        require(all(any(refusal.search(reason) for reason in reasons) for refusal in expected),
                "parent-census", harness, "an expected parent refusal is missing")

    candidate = arms["head-candidate"]
    baseline = arms["head-b"]
    require(candidate["exit"] == 1, "head-candidate", "*", "expected failing harnesses")
    require(baseline["exit"] == 1, "head-b", "*", "expected failing harnesses")

    def admitted(harness, hooks, closure):
        plan = planner(candidate["trace"], harness)
        rows.setdefault(harness, {})["head"] = plan
        require([kind for kind, _ in plan["decisions"]] == ["admitted"], "head-candidate",
                harness, "guarded target not admitted")
        require(plan["loads"] > 0, "head-candidate", harness, "rewritten shim not loaded")
        # `offset_from` also reaches `pointer_object::<()>` through `same_allocation`, which
        # the parent already admits. Require the hooks of this round; the rest is recorded.
        require(all(any(re.fullmatch(pattern, logged) for logged in plan["hooks"])
                    for pattern in hooks), "head-candidate", harness,
                "a pointer query hook of this round was not logged")
        require(bool(plan["closure_drops"]) == closure, "head-candidate", harness,
                "empty closure drop log differs")
        for other in (harness, harness.removesuffix("_guarded") + "_direct"):
            require(not planner(baseline["trace"], other)["decisions"], "head-b", other,
                    "planner ran without the selector")

    # The new rules admit each positive target, which behaves as the direct call.
    for name, (check, hooks, closure, _) in POSITIVE.items():
        direct = f"hooks_{name}_direct"
        guided = f"hooks_{name}_guarded"
        pair = [outcome("head-candidate", direct, check), outcome("head-candidate", guided, check)]
        b_pair = [outcome("head-b", direct, check), outcome("head-b", guided, check)]
        rows.setdefault(direct, {}).update({"head-candidate": pair[0], "head-b": b_pair[0]})
        rows.setdefault(guided, {}).update({"head-candidate": pair[1], "head-b": b_pair[1]})
        for harness, row in zip((direct, guided), pair):
            if row:
                require(row["verdict"] == "SUCCESSFUL", "head-candidate", harness,
                        "target must verify")
                require(row["result"] == ["SUCCESS"], "head-candidate", harness,
                        "target result differs")
                require(row["check"] == ["SUCCESS"], "head-candidate", harness,
                        f"check '{check}' differs")
        if pair[1]:
            require(pair[1]["shim"] and set(pair[1]["shim"]) == {"SUCCESS"}, "head-candidate",
                    guided, "shim barrier must hold")
        admitted(guided, hooks, closure)
        if b_pair[1]:
            require("FAILURE" in b_pair[1]["shim"], "head-b", guided, "B shim barrier must fail")
        if b_pair[0] and pair[0]:
            require(b_pair[0]["verdict"] == pair[0]["verdict"], "head-b", direct,
                    "direct verdict differs between the arms")

    # The offset of a padded write comes from `pointer_offset`. The read of the harness local
    # must fail through the guarded call as through the direct one.
    direct = f"{PADDING}_direct"
    guided = f"{PADDING}_guarded"
    pair = [outcome("head-candidate", direct), outcome("head-candidate", guided)]
    b_pair = [outcome("head-b", direct), outcome("head-b", guided)]
    rows.setdefault(direct, {}).update({"head-candidate": pair[0], "head-b": b_pair[0]})
    rows.setdefault(guided, {}).update({"head-candidate": pair[1], "head-b": b_pair[1]})
    for arm, harness, row in (("head-candidate", direct, pair[0]), ("head-b", direct, b_pair[0]),
                              ("head-candidate", guided, pair[1])):
        if row:
            require(row["result"] == ["SUCCESS"], arm, harness, "target result differs")
            require("FAILURE" in row["read"], arm, harness,
                    "the read of the padded local was not caught")
            require(row["verdict"] == "FAILED", arm, harness, "the read must fail")
    if pair[1]:
        require(pair[1]["shim"] and set(pair[1]["shim"]) == {"SUCCESS"}, "head-candidate",
                guided, "shim barrier must hold")
    if b_pair[1]:
        require("FAILURE" in b_pair[1]["shim"], "head-b", guided, "B shim barrier must fail")
    admitted(guided, PADDING_HOOKS, False)

    # A hook that reads its pointee and a closure with drop glue stay declined on HEAD.
    for harness, refusal in NEGATIVE.items():
        plan = planner(candidate["trace"], harness)
        rows.setdefault(harness, {})["head"] = plan
        declined(plan, "head-candidate", harness, refusal, "must decline at the same refusal")
        require(not plan["loads"] and not plan["census"] and not plan["closure_drops"],
                "head-candidate", harness, "declined target was admitted or listed")
        row = outcome("head-candidate", harness)
        rows[harness]["head-candidate"] = row
        if row:
            require("FAILURE" in row["shim"], "head-candidate", harness,
                    "B shim barrier must fail")

    # The HEAD census admits nothing: no refusal is left on a positive target, and each negative
    # target keeps exactly its refusal.
    require(arms["head-census"]["exit"] == 0, "head-census", "*", "codegen-only census failed")
    for harness in guarded:
        reasons = census_of("head-census", harness)
        if harness in NEGATIVE:
            require(len(reasons) == 1 and NEGATIVE[harness].search(reasons[0]), "head-census",
                    harness, "expected exactly the negative refusal")
        else:
            require(not reasons, "head-census", harness, "expected no refusal")

    summary = {
        "result": "PASS" if not failures else "FAIL",
        "failures": failures,
        "exits": {arm: data["exit"] for arm, data in arms.items()},
        "harnesses": rows,
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
