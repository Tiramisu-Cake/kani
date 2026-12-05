# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen REV2 N8 lenform leaves, gate and lean composition inputs, trigger gate, and shallow source import checks."""
import hashlib
import json
import os
from pathlib import Path
import re

import request as shared
from request import git, identity, read, require, sha256

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FORK = "Tiramisu-Cake/kani"
REF = "refs/heads/uninit-ci/ch8-q-pilot-v1"
TRIGGER_PARENT = "467af9cb8dba0e3be78a8d7d07672a1943c4806b"
# Published pr752 head: N7 plus the upstream merge, nightly-2026-11-21 and Kani 87c87010ed.
BASE = ("791b83df97499363218aac418cc6055f3856a812", "ee5ae2e4d5d2166943cb3b50957faad7e2b4a7b6")
BASE_PARENTS = ("7c81693d8c9574436c98766edce57ac51d26a1d1", "f94155ef2983580c9c012740b75793df2922d2e5")
SMALLSORT_BLOB = "73e28985803ad6999e76395819df29fda6300c26"
TOOL = ("87c87010eda7797d7fa14033ca68bcbe17184a63", "dc193aee93e8b6f2764ae49705337d62e5611540")
CBMC_VERSION = "6.11.0"
# The published first N8 overlay; the rel7 overlay appends three roots to its module only.
PRIOR_OVERLAY = ("c66fd4f3cbc1c570f74511e78ec0e4e842ce7777", "59041df53b22eaea23ba85ed148dd179e1efdf2f")
OVERLAY = ("1bf4ab1e439f9cc08eb4a2381205a1f5ca0d5abf", "c70116fffe6d691cada81889f893db1f1b51b272")
# The lenform overlay on top of rel7: the experimental modifies length of `insert_tail` and two roots,
# all under `cfg(kani_smallsort_insert_tail_lenform)`.
LENFORM_OVERLAY = ("7268a1a0ed0274fa0607a342c93c874c9fd3c438", "1664bd88eab73ef5b8d0ce74b428b1a06dab11b6")
# The compose overlay on top of lenform: seven Check leaves, the Original composition root and its control,
# all appended to the module under `cfg(kani_smallsort_insert_tail_lenform)`.
COMPOSE_OVERLAY = ("1c20bfe6b012b554f347e8eaacc6971e3de0def8", "874d72877eb5a109c0a0163d32af6955cca49c64")
# The measured overlay on top of compose: the lean Original composition root and its lean control, appended
# under the same cfg. The leaves run from this checkout unchanged.
LEAN_OVERLAY = ("9171f0ebd4ca2dab034a90557f4a25a9c40184fd", "5458ea4372169b2533471db8c0715011fb18c198")
BUNDLE_SHA256 = "f5f957cedd2845d585dd83e85ec5fd330759331277e885661fe4dad400d89d3c"
CFG = ["kani_smallsort_fallback_n8"]
LENFORM_CFG_NAME = "kani_smallsort_insert_tail_lenform"
LENFORM_CFG = [*CFG, LENFORM_CFG_NAME]
PREFIX = "slice::sort::shared::smallsort::verify::fallback_n8::"
# Stock export resolves `stub_verified(insert_tail)` to this full path; compare it exactly.
REPLACE_TARGET = "core::slice::sort::shared::smallsort::insert_tail"
MULTIPLICITY_LABEL = "REV2_N8_FALLBACK_LENFORM_FULL_MULTIPLICITY"
LEAN_MULTIPLICITY_LABEL = "REV2_N8_FALLBACK_LEAN_FULL_MULTIPLICITY"
VERIFY_Z = ["unstable-options", "function-contracts", "mem-predicates", "float-lib",
            "c-ffi", "loop-contracts", "quantifiers", "stubbing"]
MIB = 1024 ** 2
GIB_KIB = 1024 ** 2
LIMITS = {
    "job_seconds": 120 * 60, "setup_seconds": 50 * 60,
    "overlay_compile_seconds": 180, "post_attestation_seconds": 2 * 60,
    "finalize_seconds": 12 * 60, "reserve_seconds": 9 * 60,
    "launch_headroom_seconds": 10, "projection_bytes": 4 * MIB,
    "artifact_bytes": 96 * MIB, "singleton_kib": 4 * GIB_KIB,
    "setup_kib": 10 * GIB_KIB, "reserve_kib": 2 * GIB_KIB,
    "singleton_seconds": 205, "cold_wall_seconds": 180, "acceptance_vt_seconds": 120, "inspector_seconds": 45,
    "inspector_stdout_bytes": 64 * MIB, "inspector_stderr_bytes": MIB, "inspector_excerpt_bytes": MIB,
}
# Each slot window is the 180 s cold wall of the supervised Kani child plus 25 s for reap, projection
# and receipt. Remainder of the 120-minute job cap after the planned schedule of nine slots.
JOB_REMAINDER_SECONDS = 14 * 60 + 45

ROOT = "library/core/src/slice/sort/shared/smallsort"
VERIFY = ROOT + "/verify"
MODULE = VERIFY + "/fallback_n8.rs"
OVERLAY_FILES = ("library/core/Cargo.toml", ROOT + ".rs", VERIFY + ".rs", MODULE)
# Overlay coordinates of `smallsort.rs`. The base call `insert_tail(v_base, tail, is_less)` at
# :724 (loop :721-727) moves by the 37 inserted contract lines to :761 (loop :758-764).
LOOP_LINE = 758
CALL_LINE = 761
BASE_CALL_LINE = 724
# The lenform overlay adds 22 lines of the length function and 8 lines of the guarded modifies block above.
LENFORM_SHIFT = 30
LOOP_TEXT = "        while tail != v_end {"
CALL_TEXT = "            insert_tail(v_base, tail, is_less);"


def call_site(shift=0):
    return {"file": ROOT + ".rs", "line": CALL_LINE + shift, "base_line": BASE_CALL_LINE,
            "loop_lines": [LOOP_LINE + shift, LOOP_LINE + shift + 6], "base_loop_lines": [721, 727],
            "function": "insertion_sort_shift_left"}


CALL_SITE = call_site()
LENFORM_CALL_SITE = call_site(LENFORM_SHIFT)
# The compose and lean commits change only the module, so their `smallsort.rs` and coordinates are the
# lenform ones.
SOURCE_PINS = {
    OVERLAY[0]: {LOOP_LINE: LOOP_TEXT, CALL_LINE: CALL_TEXT},
    LENFORM_OVERLAY[0]: {LOOP_LINE + LENFORM_SHIFT: LOOP_TEXT, CALL_LINE + LENFORM_SHIFT: CALL_TEXT},
    COMPOSE_OVERLAY[0]: {LOOP_LINE + LENFORM_SHIFT: LOOP_TEXT, CALL_LINE + LENFORM_SHIFT: CALL_TEXT},
    LEAN_OVERLAY[0]: {LOOP_LINE + LENFORM_SHIFT: LOOP_TEXT, CALL_LINE + LENFORM_SHIFT: CALL_TEXT},
}


def anchor(name, file, lines, *, description=None, marker=None, cls="assertion", status="SUCCESS",
           function=None):
    """A located native property; `marker` is matched in the whitespace-free description."""
    return {"name": name, "file": file, "lines": list(lines), "class": cls, "description": description,
            "marker": marker, "function": function, "status": status}


def harness(name, line, label, *, function=None, last=None, status="SUCCESS"):
    return anchor(name, "fallback_n8.rs", (line, last or line), description=label, function=function,
                  status=status)


FRAME_ANCHORS = [
    harness("canary_before", 219, "REV2_N8_CANARY_BEFORE_UNCHANGED", function="assert_frame"),
    harness("remainder_after_tail", 224, "REV2_N8_REMAINDER_AFTER_TAIL_UNCHANGED", function="assert_frame"),
    harness("canary_after", 225, "REV2_N8_CANARY_AFTER_UNCHANGED", function="assert_frame"),
    harness("probe_unchanged", 226, "REV2_N8_PROBE_UNCHANGED", function="assert_frame"),
]


def replaced_requires(safety_shift=0, n8_shift=0):
    return [anchor("replaced_safety_requires", "smallsort.rs", (664 + safety_shift, 675 + safety_shift),
                   marker="insert_tail_contract_len(begin,tail)>1"),
            anchor("replaced_n8_requires", "smallsort.rs", (684 + n8_shift, 689 + n8_shift),
                   marker="fallback_n8::N8Model<T,F>>::tail_pre(")]


# The 22-line length function precedes the safety requires; the 8-line modifies block precedes the N8 requires.
LENFORM_REPLACED_REQUIRES = replaced_requires(22, LENFORM_SHIFT)
# Loops on constant pointer offsets exit before unwind 36 and emit no unwinding property (batch4 control,
# run 47534722252), so no unwind anchor is frozen. Every emitted unwind property is retained as an observation.


# --- The `insert_tail` contract that the leaves check and the composition replaces -------------------------
INSERT_TAIL_HEADER = "unsafe fn insert_tail<T, F: FnMut(&T, &T) -> bool>(begin: *mut T, tail: *mut T, is_less: &mut F) {"
CONTRACT_BLOCK_START = "// The Kani callback frame and domain restrictions above swap_if_less also apply here."
CLAUSE_KINDS = ("requires", "modifies", "ensures")


def _cfg_holds(predicate, names):
    """Evaluate a whitespace-free `cfg` predicate of identifiers, `all`, `any` and `not`."""
    def parse(at):
        match = re.match(r"(all|any|not)\(|([A-Za-z_][A-Za-z0-9_]*)", predicate[at:])
        shared.require(match is not None, f"unsupported cfg predicate: {predicate}")
        if match[2]:
            return match[2] in names, at + match.end()
        values, at = [], at + match.end()
        while predicate[at] != ")":
            value, at = parse(at)
            values.append(value)
            if predicate[at] == ",":
                at += 1
        shared.require(match[1] != "not" or len(values) == 1, f"unsupported cfg predicate: {predicate}")
        result = {"all": all(values), "any": any(values), "not": not values[0]}[match[1]]
        return result, at + 1

    value, end = parse(0)
    shared.require(end == len(predicate), f"unsupported cfg predicate: {predicate}")
    return value


def _top_level_comma(text):
    depth = 0
    for at, char in enumerate(text):
        depth += char in "([{<"
        depth -= char in ")]}>"
        if char == "," and depth == 0:
            return at
    return -1


def insert_tail_contract(runtime, cfg):
    """The contract clauses of `insert_tail` that are active under `kani` and `cfg`, with their source lines.

    Every attribute between the shared Kani comment and the header must be `safety::requires` or a `cfg_attr`
    around one `crate::kani::requires/modifies/ensures`; anything else fails. The identity covers the target
    path, the file, the cfg set, and the active clauses with their exact text and lines."""
    lines = runtime.splitlines()
    shared.require(lines.count(INSERT_TAIL_HEADER) == 1, "insert_tail header is missing or duplicated")
    header = lines.index(INSERT_TAIL_HEADER)
    starts = [index for index in range(header) if lines[index] == CONTRACT_BLOCK_START]
    shared.require(starts, "insert_tail contract block is missing")
    names = {"kani", *cfg}
    clauses, attribute = [], None
    for number in range(starts[-1] + 2, header + 1):
        line = lines[number - 1]
        if attribute is None:
            if line.startswith("//"):
                continue
            shared.require(line.startswith("#["), f"smallsort.rs:{number} is not a contract attribute")
            attribute = (number, [])
        attribute[1].append(line)
        text = "".join(attribute[1])
        compact = re.sub(r"\s+", "", text)
        if compact.count("[") - compact.count("]") or compact.count("(") - compact.count(")"):
            continue
        first, body = attribute[0], compact
        attribute = None
        if body.startswith("#[safety::requires("):
            kind, predicate, clause = "requires", "kani", body[len("#[safety::"):-1]
        else:
            shared.require(body.startswith("#[cfg_attr(") and body.endswith(")]"),
                           f"smallsort.rs:{first} is not a guarded contract clause")
            inner = body[len("#[cfg_attr("):-2]
            comma = _top_level_comma(inner)
            shared.require(comma > 0, f"smallsort.rs:{first} cfg_attr has no clause")
            predicate, clause = inner[:comma], inner[comma + 1:].removeprefix("crate::kani::")
            kind = clause.split("(", 1)[0]
        shared.require(kind in CLAUSE_KINDS and clause.startswith(kind + "("),
                       f"smallsort.rs:{first} is not a requires, modifies or ensures clause")
        if _cfg_holds(predicate, names):
            clauses.append({"kind": kind, "lines": [first, number], "clause": clause})
    shared.require(attribute is None and clauses, "insert_tail contract block is incomplete")
    payload = json.dumps(clauses, sort_keys=True, separators=(",", ":")).encode()
    return {"target": REPLACE_TARGET, "file": ROOT + ".rs", "cfg": sorted(cfg), "header_line": header + 1,
            "clauses": [{key: item[key] for key in ("kind", "lines")} for item in clauses],
            "sha256": hashlib.sha256(payload).hexdigest()}


# The four clauses active with both cfg on the lean (= compose = lenform) `smallsort.rs`: the safety requires, the
# lenform modifies, the N8 requires and the N8 ensures. The published modifies `:698-704` is inactive.
INSERT_TAIL_CONTRACT = {
    "target": REPLACE_TARGET, "file": ROOT + ".rs", "cfg": sorted(LENFORM_CFG), "header_line": 728,
    "clauses": [{"kind": "requires", "lines": [686, 697]}, {"kind": "modifies", "lines": [706, 712]},
                {"kind": "requires", "lines": [714, 719]}, {"kind": "ensures", "lines": [720, 727]}],
    "sha256": "ab46b0609867fdcfe224a0ac5ac28c4f6d99ccbb8584604221f32f12ebac174c",
}

# --- Roster ---------------------------------------------------------------------------------------------
LEAF_ORDER = (7, 1, 2, 3, 4, 5, 6)
LEAF_HELPER = "n8_leaf_lenform"
LEAF_COVERS = ["REV2_N8 leaf lenform checked insert_tail returns", "REV2_N8 leaf lenform early return",
               "REV2_N8 leaf lenform shifts tail to begin", "REV2_N8 leaf lenform equal keys with different words"]
FALLBACK_INPUT_COVERS = ["REV2_N8 fallback sorted input returns", "REV2_N8 fallback strictly descending input returns",
                         "REV2_N8 fallback duplicate input returns",
                         "REV2_N8 fallback equal keys with different words return"]
ORIGINAL = "n8_fallback_original_lenform"
FALLBACK_CHECK = "n8_fallback_check"
CONTROL = "n8_fallback_lenform_corrupt_low_bit"
ORIGINAL_LEAN = "n8_fallback_original_lenform_lean"
CONTROL_LEAN = "n8_fallback_lean_corrupt_low_bit"


def leaf_id(rel):
    return f"n8_leaf_r{rel}_check_lenform"


def slot(slot_name, harness_name, *, role, check, replace, covers, obligation, anchors, geometry, gate,
         expected_verdict="VERIFIED", assertion_label=None, assigns=False):
    """One measured row: the lean overlay, both cfg and the frozen `insert_tail` contract identity."""
    return {"id": harness_name, "slot": slot_name, "selector": PREFIX + harness_name, "role": role,
            "check": check, "replace": list(replace), "stubs": [], "covers": list(covers),
            "overlay": list(LEAN_OVERLAY), "cfg": LENFORM_CFG[:], "object_bits": 12,
            "seconds": LIMITS["singleton_seconds"], "unwind": 36,
            "obligation": obligation, "counter_encoding": "u8", "inspect_write_set": False,
            "expected_verdict": expected_verdict, "assertion_label": assertion_label,
            "geometry": dict(geometry), "anchors": json.loads(json.dumps(anchors)),
            "require_assigns": assigns, "call_site": dict(LENFORM_CALL_SITE),
            "contract": json.loads(json.dumps(INSERT_TAIL_CONTRACT)), "gate": dict(gate)}


def leaf_row(rel):
    """`N8-LEAF-R{r}-CHECK-LENFORM`: the real `insert_tail` checked once at `tail = begin + r`."""
    return slot(f"N8-LEAF-R{rel}-CHECK-LENFORM", leaf_id(rel), role="Check", check="insert_tail", replace=[],
                covers=LEAF_COVERS, obligation="leaf_lenform_check", assigns=True,
                geometry={"backing": 10, "base": 1, "length": rel + 1, "rel": [rel, rel], "offset": rel},
                gate={"role": "leaf", "rel": rel}, anchors=[
                    anchor("active_ensures", "smallsort.rs", (720, 727),
                           marker="fallback_n8::N8Model<T,F>>::tail_post("),
                    harness("activation", 629, "REV2_N8_LEAF_LENFORM_CONTRACT_ACTIVE", function=LEAF_HELPER),
                    harness("region", 630, "REV2_N8_LEAF_LENFORM_REGION", function=LEAF_HELPER),
                    *FRAME_ANCHORS,
                    harness("registered_begin", 634, "REV2_N8_LEAF_LENFORM_REGISTERED_BEGIN_UNCHANGED",
                            function=LEAF_HELPER),
                ])


FALLBACK_GEOMETRY = {"backing": 10, "base": 1, "length": 8, "rel": [1, 7], "offset": 1}
AFTER_LEAVES = {"role": "after_leaves"}
# Leaves first, `r = 7` (the costliest) leading; then, behind the gate, the lean Original composition and its
# lean control. The DFCC Check of the whole fallback is not measured. The lean roots state the post after the
# call in one combined assertion, so their anchors are the combined labels.
ROSTER = [
    *(leaf_row(rel) for rel in LEAF_ORDER),
    slot("N8-FALLBACK-ORIGINAL-LENFORM-LEAN", ORIGINAL_LEAN, role="Original", check=None, replace=[REPLACE_TARGET],
         covers=["REV2_N8 fallback original lean returns", *FALLBACK_INPUT_COVERS],
         obligation="fallback_lenform_original_lean", geometry=FALLBACK_GEOMETRY, gate=AFTER_LEAVES, anchors=[
             *LENFORM_REPLACED_REQUIRES,
             harness("activation", 815, "REV2_N8_FALLBACK_ORIGINAL_LEAN_CONTRACT_ACTIVE", function=ORIGINAL_LEAN),
             harness("regions", 816, "REV2_N8_FALLBACK_ORIGINAL_LEAN_REGIONS", function=ORIGINAL_LEAN),
             harness("post", 820, "REV2_N8_FALLBACK_ORIGINAL_LEAN_POST", last=828, function=ORIGINAL_LEAN),
         ]),
    slot("N8-FALLBACK-LEAN-CORRUPT-LOW-BIT", CONTROL_LEAN, role="Original", check=None, replace=[REPLACE_TARGET],
         covers=["REV2_N8 fallback lean control returns"], obligation="fallback_lenform_lean_multiplicity_control",
         geometry=FALLBACK_GEOMETRY, gate=AFTER_LEAVES, expected_verdict="FAILED",
         assertion_label=LEAN_MULTIPLICITY_LABEL, anchors=[
             harness("multiplicity_failure", 894, LEAN_MULTIPLICITY_LABEL, function=CONTROL_LEAN, status="FAILURE"),
             *LENFORM_REPLACED_REQUIRES,
             harness("input_premise", 849, "REV2_N8 fallback lean control input premise", last=852,
                     function=CONTROL_LEAN),
             harness("activation", 857, "REV2_N8 fallback lean control contract active", function=CONTROL_LEAN),
             harness("before_corruption", 861, "REV2_N8 fallback lean control post before corruption", last=869,
                     function=CONTROL_LEAN),
             harness("corruption_keeps_frame", 886,
                     "REV2_N8 fallback lean control corruption keeps key, order and canaries", last=893,
                     function=CONTROL_LEAN),
         ]),
]
# The single frozen FAILED expectation and its assertion label.
CONTROL_LABELS = {PREFIX + CONTROL_LEAN: LEAN_MULTIPLICITY_LABEL}
# The machine gate: every later slot starts only after the seven leaves at `r = 1..7` checked this contract.
LEAF_GATE = {"leaves": [leaf_id(rel) for rel in LEAF_ORDER], "rels": list(range(1, 8)),
             "target": REPLACE_TARGET, "contract_sha256": INSERT_TAIL_CONTRACT["sha256"],
             "cfg": LENFORM_CFG[:], "overlay": list(LEAN_OVERLAY)}
# Every cfg-on registration of the module. Published and earlier diagnostic roots stay unmeasured.
REL7_CONTRACT_HARNESSES = {"n8_insert_tail_check", "n8_fallback_check", "n8_rel7_check"}
REL7_CONTROL = "n8_rel7_replace_corrupt_low_bit"
ORDINARY_HARNESSES = {"n8_fallback_corrupt_low_bit", "n8_rel7_replace", REL7_CONTROL}
LENFORM_HARNESSES = {"n8_rel7_replace_lenform", "n8_rel7_replace_lenform_corrupt_low_bit"}
LEAF_HARNESSES = {leaf_id(rel) for rel in range(1, 8)}
COMPOSE_HARNESSES = {ORIGINAL, CONTROL}
LEAN_HARNESSES = {ORIGINAL_LEAN, CONTROL_LEAN}
CONTRACT_HARNESSES = REL7_CONTRACT_HARNESSES | LEAF_HARNESSES
REPLACE_ATTRIBUTES = ("#[kani::proof]", "#[kani::stub_verified(insert_tail)]", "#[kani::unwind(36)]")
REGISTRATIONS = {
    "n8_insert_tail_check": ("#[kani::proof_for_contract(insert_tail)]", "#[kani::unwind(36)]"),
    "n8_fallback_check": ("#[kani::proof_for_contract(small_sort_fallback)]",
                          "#[kani::stub_verified(insert_tail)]", "#[kani::unwind(36)]"),
    "n8_fallback_corrupt_low_bit": REPLACE_ATTRIBUTES,
    "n8_rel7_check": ("#[kani::proof_for_contract(insert_tail)]", "#[kani::unwind(36)]"),
    "n8_rel7_replace": REPLACE_ATTRIBUTES,
    REL7_CONTROL: REPLACE_ATTRIBUTES,
}
LENFORM_REGISTRATIONS = REGISTRATIONS | {name: REPLACE_ATTRIBUTES for name in sorted(LENFORM_HARNESSES)}
COMPOSE_REGISTRATIONS = LENFORM_REGISTRATIONS | {
    name: ("#[kani::proof_for_contract(insert_tail)]", "#[kani::unwind(36)]") for name in sorted(LEAF_HARNESSES)
} | {name: REPLACE_ATTRIBUTES for name in sorted(COMPOSE_HARNESSES)}
LEAN_REGISTRATIONS = COMPOSE_REGISTRATIONS | {name: REPLACE_ATTRIBUTES for name in sorted(LEAN_HARNESSES)}
# The only measured overlay: its cfg, discovery inventory and roster rows.
PROFILES = {
    "lean": {"overlay": LEAN_OVERLAY, "cfg": LENFORM_CFG, "registrations": LEAN_REGISTRATIONS,
             "contract": CONTRACT_HARNESSES,
             "ordinary": ORDINARY_HARNESSES | LENFORM_HARNESSES | COMPOSE_HARNESSES | LEAN_HARNESSES},
}


def profile_rows(roster, name):
    return [row for row in roster if row["overlay"] == list(PROFILES[name]["overlay"])]


def frozen_request():
    """Build trusted expected data afresh, even when the on-disk request is bad."""
    return {
        "schema": "smallsort-rev2-fallback-n8-lenform-lean-v1", "status": "READY_FOR_REVIEW",
        "go": "NOT_GRANTED", "proof_credit": "NONE", "ledger": "Item 2", "fork": FORK, "ref": REF,
        "trigger_parent": TRIGGER_PARENT, "base": list(BASE), "base_parents": list(BASE_PARENTS),
        "smallsort_blob": SMALLSORT_BLOB, "tool": list(TOOL), "cbmc": CBMC_VERSION,
        "overlay": list(LEAN_OVERLAY),
        "overlay_chain": [list(PRIOR_OVERLAY), list(OVERLAY), list(LENFORM_OVERLAY), list(COMPOSE_OVERLAY)],
        "overlay_bundle_sha256": BUNDLE_SHA256, "cfg": LENFORM_CFG[:],
        "replace_target": REPLACE_TARGET, "insert_tail_contract": json.loads(json.dumps(INSERT_TAIL_CONTRACT)),
        "leaf_gate": json.loads(json.dumps(LEAF_GATE)),
        "verify_z": VERIFY_Z[:], "flags": ["--exact", "--jobs=1", "--no-assert-contracts"],
        "solver": "cadical", "uninit_checks": False, "validity_checks": False,
        "limits": dict(LIMITS), "roster": json.loads(json.dumps(ROSTER)),
    }


def load(here=HERE, *, verify_bundle=True):
    request = shared.read(here / "FALLBACK-REQUEST.json")
    expected = frozen_request()
    shared.require(request == expected, "frozen REV2 fallback request mismatch")
    if verify_bundle:
        shared.require(shared.sha256(here / "fallback-overlay.bundle") == BUNDLE_SHA256,
                       "fallback overlay bundle digest mismatch")
    slots = request["roster"]
    singleton_seconds = sum(row["seconds"] for row in slots)
    shared.require(len(slots) == 9 and singleton_seconds == 1845
                   and all(row["seconds"] == LIMITS["singleton_seconds"] for row in slots)
                   and LIMITS["acceptance_vt_seconds"] < LIMITS["cold_wall_seconds"]
                   and LIMITS["cold_wall_seconds"] + 25 == LIMITS["singleton_seconds"],
                   "fallback singleton budget mismatch")
    shared.require(LIMITS["job_seconds"] == (
        LIMITS["setup_seconds"] + singleton_seconds +
        len(slots) * LIMITS["launch_headroom_seconds"] + LIMITS["post_attestation_seconds"] +
        LIMITS["finalize_seconds"] + LIMITS["reserve_seconds"] + JOB_REMAINDER_SECONDS),
        "job wall budget decomposition mismatch")
    # Leaves precede every gated slot; the gate names exactly the leaf rows.
    roles = [row["gate"]["role"] for row in slots]
    shared.require(roles == ["leaf"] * len(LEAF_ORDER) + ["after_leaves"] * (len(slots) - len(LEAF_ORDER))
                   and [row["id"] for row in slots if row["gate"]["role"] == "leaf"] == LEAF_GATE["leaves"],
                   "leaf gate order mismatch")
    return request


def check_trigger(path=REPO, env=os.environ, *, expected_tree):
    shared.require(isinstance(expected_tree, str) and re.fullmatch(r"[0-9a-f]{40}", expected_tree),
                   "approved trigger tree is missing or malformed")
    shared.require(env.get("GITHUB_REPOSITORY") == FORK and
                   env.get("GITHUB_EVENT_NAME") == "push" and env.get("GITHUB_REF") == REF,
                   "fork/push/exact-ref guard rejected the run")
    shared.require(env.get("GITHUB_RUN_ATTEMPT") == "1", "fallback admits only run attempt 1")
    sha, *parents = shared.git(path, "rev-list", "--parents", "-n", "1", "HEAD").split()
    event_path = env.get("GITHUB_EVENT_PATH")
    shared.require(event_path, "GitHub event path is missing")
    event = shared.read(Path(event_path))
    shared.require(sha == env.get("GITHUB_SHA") == event.get("after") and
                   event.get("ref") == REF and event.get("deleted") is False and
                   event.get("repository", {}).get("full_name") == FORK and
                   parents == [TRIGGER_PARENT], "trigger SHA or sole commit parent mismatch")
    shared.require(shared.git(path, "rev-parse", "HEAD^{tree}") == expected_tree, "trigger tree mismatch")
    data = shared.identity(path, (sha, expected_tree), check_submodules=False)
    return data | {"parent": parents[0], "repository": FORK, "ref": REF,
                   "approved_tree": expected_tree,
                   "event": "push", "push_before": event.get("before"),
                   "push_forced": event.get("forced"), "run_id": env["GITHUB_RUN_ID"],
                   "attempt": env["GITHUB_RUN_ATTEMPT"]}


# Every overlay line of `smallsort.rs` lies in one of these guarded blocks; removing them restores the base blob.
GUARDED_BLOCK = re.compile(
    r"^// Opt-in REV2 N8 contract; inactive outside `verify::fallback_n8`'s exact u64 session\.\n"
    r"(?:#\[cfg_attr\(all\(kani, kani_smallsort_fallback_n8\), crate::kani::modifies\(v\)\)\]\n"
    r"|#\[cfg_attr\(\n    all\(kani, kani_smallsort_fallback_n8\),\n"
    r"    crate::kani::(?:requires|ensures)\((?:.|\n)*?\n\)\]\n)+", re.M)
VERIFY_INSERT = (b"//! `cfg(kani_smallsort_fallback_n8)` adds the opt-in `fallback_n8` roots and guarded contracts on\n"
                 b"//! `insert_tail` and `small_sort_fallback` for one exact u64 N8 session; elsewhere they are\n"
                 b"//! inactive. Ordinary CI leaves it unset.\n//!\n")
MODULE_GATE = b"mod comparators;\n#[cfg(kani_smallsort_fallback_n8)]\npub(super) mod fallback_n8;\n"
CARGO_INSERT = (b"    # Opt-in REV2 N8 fallback composition roots and contracts; never set by CI.\n"
                b"    'cfg(kani_smallsort_fallback_n8)',\n")


def check_overlay_layout(std, overlay=OVERLAY[0]):
    """Check the overlay chain, the complete four-file base diff, cfg isolation, and pinned coordinates."""
    shared.require(overlay == OVERLAY[0], "unexpected overlay commit")
    shared.require(shared.git(std, "rev-parse", f"{BASE[0]}^{{tree}}") == BASE[1], f"tree mismatch for {BASE[0]}")
    shared.require(shared.git(std, "rev-parse", f"{overlay}^{{tree}}") == OVERLAY[1], f"tree mismatch for {overlay}")
    shared.require(shared.git(std, "rev-parse", f"{PRIOR_OVERLAY[0]}^{{tree}}") == PRIOR_OVERLAY[1],
                   f"tree mismatch for {PRIOR_OVERLAY[0]}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", overlay).split() == [overlay, PRIOR_OVERLAY[0]],
                   f"sole parent mismatch for {overlay}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", PRIOR_OVERLAY[0]).split()
                   == [PRIOR_OVERLAY[0], BASE[0]], f"sole parent mismatch for {PRIOR_OVERLAY[0]}")
    shared.require(shared.git(std, "diff", "--name-status", PRIOR_OVERLAY[0], overlay).splitlines() == [f"M\t{MODULE}"],
                   "the rel7 commit must change only the N8 module")
    prior_module = shared.git_blob(std, PRIOR_OVERLAY[0], MODULE)
    rel7_module = shared.git_blob(std, overlay, MODULE)
    shared.require(len(rel7_module) > len(prior_module) and rel7_module.startswith(prior_module),
                   "the rel7 commit must only append roots to the published N8 module")
    shared.require(shared.git(std, "rev-parse", f"{BASE[0]}:{ROOT}.rs") == SMALLSORT_BLOB,
                   "base smallsort.rs blob differs from the N7 pin")
    statuses = shared.git(std, "diff", "--name-status", BASE[0], overlay).splitlines()
    expected = [f"{'A' if name == MODULE else 'M'}\t{name}" for name in sorted(OVERLAY_FILES)]
    shared.require(statuses == expected, f"fallback overlay path statuses mismatch: {statuses}")
    for name in OVERLAY_FILES:
        base_mode = shared.git(std, "ls-tree", "--format=%(objectmode)", BASE[0], "--", name)
        overlay_mode = shared.git(std, "ls-tree", "--format=%(objectmode)", overlay, "--", name)
        shared.require(overlay_mode == "100644" and (name == MODULE or base_mode == overlay_mode),
                       f"fallback overlay file mode changed: {name}")

    def blobs(name):
        return shared.git_blob(std, overlay, name), shared.git_blob(std, BASE[0], name)

    cargo, base_cargo = blobs("library/core/Cargo.toml")
    shared.require(cargo.count(CARGO_INSERT) == 1 and cargo.replace(CARGO_INSERT, b"", 1) == base_cargo,
                   "core manifest changed outside the fallback cfg lint declaration")
    module, base_module = blobs(VERIFY + ".rs")
    shared.require(module.count(VERIFY_INSERT) == 1 and module.count(MODULE_GATE) == 1 and
                   module.replace(VERIFY_INSERT, b"", 1).replace(MODULE_GATE, b"mod comparators;\n", 1)
                   == base_module, "fallback module cfg or unrelated verification registration changed")
    runtime, base_runtime = (blob.decode("utf-8") for blob in blobs(ROOT + ".rs"))
    blocks = GUARDED_BLOCK.findall(runtime)
    stripped, removed = GUARDED_BLOCK.subn("", runtime)
    attributes = sum(block.count("#[cfg_attr(") for block in blocks)
    shared.require(removed == 2 and attributes == 5 and stripped == base_runtime,
                   "smallsort.rs changed outside the two guarded N8 contract blocks")
    lines = runtime.splitlines()
    for line, text in SOURCE_PINS[overlay].items():
        shared.require(lines[line - 1] == text, f"smallsort.rs:{line} coordinate pin mismatch")
    shared.require(runtime.count("insert_tail(v_base, tail, is_less);") == 1,
                   "insertion_sort_shift_left must contain the single insert_tail call site")
    roots = shared.git_blob(std, overlay, MODULE).decode("utf-8")
    # Anchors are pinned only on the measured compose overlay; earlier links keep their structural checks.
    check_source_registrations(roots)
    shared.require(LENFORM_CFG_NAME not in runtime and LENFORM_CFG_NAME not in roots,
                   "the rel7 overlay must not mention the lenform cfg")
    return sorted(OVERLAY_FILES)


# The lenform commit changes three files of rel7. In `smallsort.rs` it adds these two exact blocks and
# narrows the published modifies attribute to `not(lenform)`; with the cfg off the source equals rel7.
LENFORM_FILES = ("library/core/Cargo.toml", ROOT + ".rs", MODULE)
LENFORM_CARGO_INSERT = (b"    # Opt-in experimental REV2 modifies length form of insert_tail; never set by CI.\n"
                        b"    'cfg(kani_smallsort_insert_tail_lenform)',\n")
LENFORM_CARGO_AFTER = b"    'cfg(kani_smallsort_fallback_n8)',\n"
LENFORM_FUNCTION = """// Experimental REV2 modifies length; inactive unless `cfg(kani_smallsort_insert_tail_lenform)`.
// Under Kani's object model it equals `insert_tail_contract_len` whenever that is nonzero, as the
// requires demand. It reads the object id and in-object offsets instead of integer addresses and
// has no allocation test, so symex can fold it when `tail = begin + k` within one object.
#[cfg(all(kani, kani_smallsort_insert_tail_lenform))]
fn insert_tail_modifies_len<T>(begin: *mut T, tail: *mut T) -> usize {
    use crate::kani::mem::{pointer_object, pointer_offset};
    let elem_size = size_of::<T>();
    if elem_size == 0 || pointer_object(begin as *const T) != pointer_object(tail as *const T) {
        return 0;
    }
    let (start, end) = (pointer_offset(begin as *const T), pointer_offset(tail as *const T));
    if end <= start {
        return 0;
    }
    let bytes = end - start;
    if bytes > isize::MAX as usize || bytes % elem_size != 0 {
        return 0;
    }
    (bytes / elem_size).saturating_add(1)
}

"""
LENFORM_FUNCTION_BEFORE = "/// Sorts range [begin, tail] assuming [begin, tail) is already sorted.\n"
PUBLISHED_MODIFIES = """#[cfg_attr(
    kani,
    crate::kani::modifies(ptr::slice_from_raw_parts_mut(
        begin,
        insert_tail_contract_len(begin, tail)
    ))
)]
"""
NARROWED_MODIFIES = PUBLISHED_MODIFIES.replace("    kani,\n", "    all(kani, not(kani_smallsort_insert_tail_lenform)),\n", 1)
LENFORM_MODIFIES = """// Experimental REV2 modifies length; replaces only the length form of the modifies clause above.
#[cfg_attr(
    all(kani, kani_smallsort_insert_tail_lenform),
    crate::kani::modifies(ptr::slice_from_raw_parts_mut(
        begin,
        insert_tail_modifies_len(begin, tail)
    ))
)]
"""
# Each lenform root is its rel7 root plus this one region assertion right before the step, with renamed labels.
REGION_ASSERT = re.compile(r'    kani::assert\(\n        rel7_region_lens\(begin\) == \(ACTIVE_LEN, ACTIVE_LEN\),\n'
                           r'        "[^"\n]+",\n    \);\n(?=    super::super::insertion_sort_shift_left\()')
LENFORM_LABELS = (("REV2_N8_REL7_LENFORM_REPLACE_", "REV2_N8_REL7_REPLACE_"),
                  ("REV2_N8_REL7_LENFORM_", "REV2_N8_REL7_REPLACE_"), ("REV2_N8 rel7 lenform ", "REV2_N8 rel7 "))
LENFORM_ROOTS = (("n8_rel7_replace_lenform", "n8_rel7_replace"),
                 ("n8_rel7_replace_lenform_corrupt_low_bit", "n8_rel7_replace_corrupt_low_bit"))


def function_text(source, name):
    found = re.findall(rf"^fn {name}\(\) \{{\n.*?^\}}\n", source, re.M | re.S)
    shared.require(len(found) == 1, f"function {name} is missing or duplicated")
    return found[0]


def check_lenform_roots_repeat_rel7(roots):
    """Without the region assertion and with rel7 labels, each lenform root is its rel7 root byte for byte."""
    for lenform, rel7 in LENFORM_ROOTS:
        text, count = REGION_ASSERT.subn("", function_text(roots, lenform))
        shared.require(count == 1, f"{lenform} must assert the eight-word region once, right before the step")
        for new, old in LENFORM_LABELS:
            text = text.replace(new, old)
        text = text.replace(f"fn {lenform}() {{\n", f"fn {rel7}() {{\n", 1)
        shared.require(text == function_text(roots, rel7), f"{lenform} is not {rel7} plus the region assertion")


LENFORM_ITEM = re.compile(r"^#\[cfg\(kani_smallsort_insert_tail_lenform\)\]\n(?:#\[kani::[^\n]*\]\n)*fn (\w+)\(", re.M)


def cfg_off_runtime(runtime):
    """Undo exactly the lenform edits of `smallsort.rs`; anything else stays and fails the comparison."""
    shared.require(runtime.count(LENFORM_FUNCTION + LENFORM_FUNCTION_BEFORE) == 1
                   and runtime.count(NARROWED_MODIFIES + LENFORM_MODIFIES) == 1
                   and runtime.count(LENFORM_CFG_NAME) == 4,
                   "smallsort.rs lenform blocks are missing, duplicated or changed")
    return (runtime.replace(LENFORM_FUNCTION, "", 1)
            .replace(NARROWED_MODIFIES + LENFORM_MODIFIES, PUBLISHED_MODIFIES, 1))


def check_lenform_layout(std, overlay=LENFORM_OVERLAY[0]):
    """The lenform commit on rel7: guarded additions only, and with the cfg off the rel7 sources."""
    shared.require(overlay == LENFORM_OVERLAY[0], "unexpected lenform overlay commit")
    shared.require(shared.git(std, "rev-parse", f"{overlay}^{{tree}}") == LENFORM_OVERLAY[1],
                   f"tree mismatch for {overlay}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", overlay).split() == [overlay, OVERLAY[0]],
                   f"sole parent mismatch for {overlay}")
    statuses = shared.git(std, "diff", "--name-status", OVERLAY[0], overlay).splitlines()
    shared.require(statuses == [f"M\t{name}" for name in sorted(LENFORM_FILES)],
                   f"lenform commit path statuses mismatch: {statuses}")
    for name in LENFORM_FILES:
        shared.require(shared.git(std, "ls-tree", "--format=%(objectmode)", overlay, "--", name) == "100644",
                       f"lenform file mode changed: {name}")

    def blobs(name):
        return shared.git_blob(std, overlay, name), shared.git_blob(std, OVERLAY[0], name)

    cargo, rel7_cargo = blobs("library/core/Cargo.toml")
    shared.require(rel7_cargo.count(LENFORM_CARGO_AFTER) == 1 and cargo == rel7_cargo.replace(
        LENFORM_CARGO_AFTER, LENFORM_CARGO_AFTER + LENFORM_CARGO_INSERT, 1),
                   "core manifest changed outside the lenform cfg lint declaration")
    runtime, rel7_runtime = (blob.decode("utf-8") for blob in blobs(ROOT + ".rs"))
    shared.require(cfg_off_runtime(runtime) == rel7_runtime,
                   "smallsort.rs with the lenform cfg off differs from the rel7 overlay")
    roots, rel7_roots = (blob.decode("utf-8") for blob in blobs(MODULE))
    shared.require(len(roots) > len(rel7_roots) and roots.startswith(rel7_roots),
                   "the lenform commit must only append to the rel7 module")
    appended = roots[len(rel7_roots):]
    items = re.findall(r"^(?:fn|pub|const|static|impl|use|mod|struct|enum|trait|type|macro_rules)\b", appended, re.M)
    shared.require(LENFORM_ITEM.findall(appended) == ["rel7_region_lens", *sorted(LENFORM_HARNESSES)]
                   and len(items) == 3 and appended.count("#[cfg(") == 3,
                   "every appended item must be one of the three cfg-gated lenform functions")
    shared.require("kani::any_where(" not in appended and "kani::assume" not in appended
                   and "kani::stub(" not in appended, "the lenform roots must not add a premise or an ordinary stub")
    lines = runtime.splitlines()
    for line, text in SOURCE_PINS[overlay].items():
        shared.require(lines[line - 1] == text, f"smallsort.rs:{line} lenform coordinate pin mismatch")
    check_source_registrations(roots, LENFORM_REGISTRATIONS)
    check_lenform_roots_repeat_rel7(roots)
    return sorted(LENFORM_FILES)


# The compose commit appends exactly these cfg-gated items to the lenform module, in this order.
COMPOSE_ITEMS = ["lenform_region_lens", "lenform_regions_match", LEAF_HELPER,
                 *(leaf_id(rel) for rel in range(1, 8)), ORIGINAL, CONTROL]
COMPOSE_ITEM = re.compile(r"^#\[cfg\(kani_smallsort_insert_tail_lenform\)\]\n(?:#\[kani::[^\n]*\]\n)*"
                          r"fn (\w+)(?:<const R: usize>)?\(", re.M)
LEAF_STEP = "    super::super::insertion_sort_shift_left(active_slice, R, &mut cmp);\n"
LEAF_SLICE = "    let active_slice = &mut v[1..2 + R];\n"
CONTROL_INPUT = "[kani::any(), 14, 2, 3, 4, 7, 6, 11, 16, kani::any()]"
FRAME_ASSERTIONS = 4
CONTROL_ASSERTIONS = 10


def item_text(source, name):
    """The full text of one top-level function, generic or not."""
    found = re.findall(rf"^fn {name}(?:<[^>\n]*>)?\([^\n]*\{{\n.*?^\}}\n", source, re.M | re.S)
    shared.require(len(found) == 1, f"function {name} is missing or duplicated")
    return found[0]


def check_compose_roots(appended):
    """Leaves call one helper with their literal `r`; the helper makes one real step; the control stays lean."""
    for rel in range(1, 8):
        shared.require(item_text(appended, leaf_id(rel)) ==
                       f"fn {leaf_id(rel)}() {{\n    {LEAF_HELPER}::<{rel}>();\n}}\n",
                       f"{leaf_id(rel)} must only run the shared leaf at r={rel}")
    helper = item_text(appended, LEAF_HELPER)
    shared.require(helper.count(LEAF_PREMISE) == 1 and helper.count(LEAF_SLICE) == 1
                   and helper.count(LEAF_STEP) == 1 and helper.count("insert_tail(") == 0
                   and helper.index(LEAF_PREMISE) < helper.index(LEAF_SLICE) < helper.index(LEAF_STEP),
                   "the shared leaf must draw the sorted prefix and make one real loop step on v[1..2 + R]")
    for name in (ORIGINAL, CONTROL):
        text = item_text(appended, name)
        shared.require(text.count("    small_sort_fallback(active_slice, &mut cmp);\n") == 1
                       and "insert_tail(" not in text and "insertion_sort_shift_left" not in text,
                       f"{name} must call the real fallback once")
    control = item_text(appended, CONTROL)
    shared.require(control.count(CONTROL_INPUT) == 1
                   and control.count("kani::assert(") + FRAME_ASSERTIONS <= CONTROL_ASSERTIONS
                   and control.count("assert_frame(") == 1 and control.count(f'"{MULTIPLICITY_LABEL}"') == 1,
                   "the lenform control must keep the literal input and at most ten assertions")


def check_compose_layout(std, overlay=COMPOSE_OVERLAY[0]):
    """The compose commit on lenform: cfg-gated appended roots only, the lenform contract unchanged."""
    shared.require(overlay == COMPOSE_OVERLAY[0], "unexpected compose overlay commit")
    shared.require(shared.git(std, "rev-parse", f"{overlay}^{{tree}}") == COMPOSE_OVERLAY[1],
                   f"tree mismatch for {overlay}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", overlay).split()
                   == [overlay, LENFORM_OVERLAY[0]], f"sole parent mismatch for {overlay}")
    statuses = shared.git(std, "diff", "--name-status", LENFORM_OVERLAY[0], overlay).splitlines()
    shared.require(statuses == [f"M\t{MODULE}"], f"compose commit path statuses mismatch: {statuses}")
    shared.require(shared.git(std, "ls-tree", "--format=%(objectmode)", overlay, "--", MODULE) == "100644",
                   "compose module file mode changed")
    roots, lenform_roots = (shared.git_blob(std, commit, MODULE).decode("utf-8")
                            for commit in (overlay, LENFORM_OVERLAY[0]))
    shared.require(len(roots) > len(lenform_roots) and roots.startswith(lenform_roots),
                   "the compose commit must only append to the lenform module")
    appended = roots[len(lenform_roots):]
    items = re.findall(r"^(?:fn|pub|const|static|impl|use|mod|struct|enum|trait|type|macro_rules)\b", appended, re.M)
    shared.require(COMPOSE_ITEM.findall(appended) == COMPOSE_ITEMS and len(items) == len(COMPOSE_ITEMS)
                   and appended.count("#[cfg(") == len(COMPOSE_ITEMS),
                   "every appended item must be one of the cfg-gated compose functions")
    shared.require("kani::assume" not in appended and "kani::stub(" not in appended
                   and appended.count("kani::any_where(") == 1,
                   "the compose roots must not add an assumption, an ordinary stub or another premise")
    check_compose_roots(appended)
    runtime = shared.git_blob(std, overlay, ROOT + ".rs").decode("utf-8")
    lines = runtime.splitlines()
    for line, text in SOURCE_PINS[overlay].items():
        shared.require(lines[line - 1] == text, f"smallsort.rs:{line} compose coordinate pin mismatch")
    shared.require(insert_tail_contract(runtime, LENFORM_CFG) == INSERT_TAIL_CONTRACT,
                   "the active insert_tail contract differs from the frozen lenform contract")
    shared.require(insert_tail_contract(runtime, CFG) != INSERT_TAIL_CONTRACT,
                   "the lenform cfg must change the active insert_tail contract")
    # Anchors are pinned on the measured lean overlay only; this link keeps its structural checks.
    check_source_registrations(roots, COMPOSE_REGISTRATIONS, COMPOSE_PREMISES)
    return [MODULE]


# The lean commit appends exactly these two cfg-gated roots to the compose module, in this order.
LEAN_ITEMS = [ORIGINAL_LEAN, CONTROL_LEAN]
LEAN_CALL = "    small_sort_fallback(active_slice, &mut cmp);\n"
LEAN_INPUT_COVERS = "    cover_fallback_inputs(&pre[1..1 + ACTIVE_LEN]);\n"
LEAN_FIND = "    find!(0 1 2 3 4 5 6 7);\n"
# After the call a lean root calls only these: the assertion and cover hooks, raw pointer construction, the
# constant-offset `add` and functions that every replaced `insert_tail` call or the activation runs first.
LEAN_AFTER_CALLS = {"kani::assert", "kani::cover", "ptr::addr_of!", "ptr::null_mut", "add", "n8_sorted",
                    "n8_count", "LtU64::probe", "LtU64::model_less", "registered_begin", "find!"}
LEAN_PROPERTY_CALLS = {ORIGINAL_LEAN: (2, 0, 1, 1), CONTROL_LEAN: (2, 0, 3, 1)}


def _code(text):
    """The text without line comments, which hold SAFETY notes only."""
    return re.sub(r"[ \t]*//[^\n]*", "", text)


def check_lean_roots(appended):
    """Each lean root calls the real fallback once; after the call it has only the combined properties."""
    for name in LEAN_ITEMS:
        text = item_text(appended, name)
        shared.require(text.count(LEAN_CALL) == 1 and "insert_tail(" not in text
                       and "insertion_sort_shift_left" not in text and "assert_frame(" not in text,
                       f"{name} must call the real fallback once and keep no per-label frame")
        before, after = text.split(LEAN_CALL)
        code = _code(after)
        shared.require(re.search(r"\b(?:while|for|loop)\b", code) is None and "[" not in code
                       and "+" not in code and re.search(r"[^-]-[^>]", code.replace("->", "")) is None,
                       f"{name} must read the post without a loop, an index, a slice or arithmetic")
        calls = set(re.findall(r"([A-Za-z_][A-Za-z0-9_:]*!?)\s*\(", code)) - {"macro_rules!"}
        shared.require(calls <= LEAN_AFTER_CALLS, f"{name} calls {sorted(calls - LEAN_AFTER_CALLS)} after the call")
        counts = (before.count("kani::assert("), before.count("kani::cover("),
                  after.count("kani::assert("), after.count("kani::cover("))
        shared.require(counts == LEAN_PROPERTY_CALLS[name], f"{name} property layout {counts} changed")
    original = item_text(appended, ORIGINAL_LEAN)
    shared.require(original.split(LEAN_CALL)[0].count(LEAN_INPUT_COVERS) == 1
                   and original.count("cover_fallback_inputs(") == 1
                   and original.count("lenform_regions_match(begin)") == 1,
                   "the lean Original root must cover the input classes and assert the regions before the call")
    control = item_text(appended, CONTROL_LEAN)
    after = control.split(LEAN_CALL)[1]
    shared.require(control.count(CONTROL_INPUT) == 1 and after.count(LEAN_FIND) == 1
                   and after.count("word ^ 1") == 1
                   and control.count(f'"{LEAN_MULTIPLICITY_LABEL}"') == 1
                   and after.rstrip().endswith(f'"{LEAN_MULTIPLICITY_LABEL}");\n}}'),
                   "the lean control must keep the literal input, find the word without a loop and end on the "
                   "multiplicity check")


def check_lean_layout(std, overlay=LEAN_OVERLAY[0]):
    """The lean commit on compose: two cfg-gated appended roots only, the lenform contract unchanged."""
    shared.require(overlay == LEAN_OVERLAY[0], "unexpected lean overlay commit")
    shared.require(shared.git(std, "rev-parse", f"{overlay}^{{tree}}") == LEAN_OVERLAY[1],
                   f"tree mismatch for {overlay}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", overlay).split()
                   == [overlay, COMPOSE_OVERLAY[0]], f"sole parent mismatch for {overlay}")
    statuses = shared.git(std, "diff", "--name-status", COMPOSE_OVERLAY[0], overlay).splitlines()
    shared.require(statuses == [f"M\t{MODULE}"], f"lean commit path statuses mismatch: {statuses}")
    shared.require(shared.git(std, "ls-tree", "--format=%(objectmode)", overlay, "--", MODULE) == "100644",
                   "lean module file mode changed")
    roots, compose_roots = (shared.git_blob(std, commit, MODULE).decode("utf-8")
                            for commit in (overlay, COMPOSE_OVERLAY[0]))
    shared.require(len(roots) > len(compose_roots) and roots.startswith(compose_roots),
                   "the lean commit must only append to the compose module")
    appended = roots[len(compose_roots):]
    items = re.findall(r"^(?:fn|pub|const|static|impl|use|mod|struct|enum|trait|type|macro_rules)\b", appended, re.M)
    shared.require(COMPOSE_ITEM.findall(appended) == LEAN_ITEMS and len(items) == len(LEAN_ITEMS)
                   and appended.count("#[cfg(") == len(LEAN_ITEMS),
                   "every appended item must be one of the two cfg-gated lean roots")
    shared.require("kani::assume" not in appended and "kani::stub(" not in appended
                   and "kani::any_where(" not in appended,
                   "the lean roots must not add an assumption, an ordinary stub or a premise")
    check_lean_roots(appended)
    runtime = shared.git_blob(std, overlay, ROOT + ".rs").decode("utf-8")
    shared.require(runtime == shared.git_blob(std, COMPOSE_OVERLAY[0], ROOT + ".rs").decode("utf-8"),
                   "the lean commit must not change smallsort.rs")
    lines = runtime.splitlines()
    for line, text in SOURCE_PINS[overlay].items():
        shared.require(lines[line - 1] == text, f"smallsort.rs:{line} lean coordinate pin mismatch")
    shared.require(insert_tail_contract(runtime, LENFORM_CFG) == INSERT_TAIL_CONTRACT,
                   "the active insert_tail contract differs from the frozen lenform contract")
    check_anchor_sources({"smallsort.rs": runtime, "fallback_n8.rs": roots}, profile_rows(ROSTER, "lean"))
    check_source_registrations(roots, LEAN_REGISTRATIONS, COMPOSE_PREMISES)
    return [MODULE]


def _compact(text):
    return re.sub(r"\s+", "", text)


def check_anchor_sources(sources, roster):
    """Each pinned anchor range must contain its label or marker in the overlay source."""
    for row in roster:
        for item in row["anchors"]:
            if item["class"] == "unwind":
                text = sources[item["file"]].splitlines()[item["lines"][0] - 1]
                shared.require(re.match(r"\s*(?:while|loop)\b", text) is not None,
                               f"{row['id']} {item['name']} does not pin a loop header")
                continue
            lo, hi = item["lines"]
            window = "\n".join(sources[item["file"]].splitlines()[lo - 1:hi])
            needle = item["description"] if item["description"] is not None else item["marker"]
            haystack = window if item["description"] is not None else _compact(window)
            shared.require(needle in haystack and (item["description"] is None
                                                   or f'"{item["description"]}"' in window),
                           f"{row['id']} anchor {item['name']} is not at its pinned source lines")


# Input premises: the published leaf's `r` range and the shared rel7 key-sorted prefix; the compose leaves add one.
REL7_PREMISE = "kani::any_where(|v: &[u64; BACKING_LEN]| rel7_prefix_sorted(v))"
LEAF_PREMISE = "kani::any_where(|v: &[u64; BACKING_LEN]| n8_sorted(v[1..].as_ptr(), R))"
PREMISES = {"kani::any_where(|&r: &usize| 1 <= r && r <= MAX_REL)": 1, REL7_PREMISE: 1}
COMPOSE_PREMISES = PREMISES | {LEAF_PREMISE: 1}


def check_source_registrations(roots, registrations=REGISTRATIONS, premises=PREMISES):
    """Validate the frozen source registrations of one overlay before its cfg-on discovery."""
    found = re.findall(r"((?:^#\[kani::[^\n]*\]\n)+)^fn (\w+)\(\)", roots, re.M)
    shared.require(len(found) == len(registrations) and
                   all(tuple(attrs.splitlines()) == registrations.get(name) for attrs, name in found),
                   "fallback source registration inventory, roles, Replace, or unwind changed")
    shared.require(roots.count("#[kani::") == sum(map(len, registrations.values())),
                   "unexpected Kani attribute in the fallback module")
    shared.require("kani::assume" not in roots and "kani::stub(" not in roots,
                   "the fallback module must not assume a summary or use an ordinary stub")
    shared.require(roots.count("kani::any_where(") == sum(premises.values())
                   and all(roots.count(text) == count for text, count in premises.items()),
                   "unexpected input premise in the fallback module")


def check_bundle(std, bundle_path=HERE / "fallback-overlay.bundle", *, deadline=None):
    """Verify and unbundle the shallow overlay without creating refs."""
    shared.require(shared.sha256(Path(bundle_path)) == BUNDLE_SHA256,
                   "fallback overlay bundle digest mismatch")
    shared.git(std, "bundle", "verify", str(bundle_path), deadline=deadline)
    heads = shared.git(std, "bundle", "list-heads", str(bundle_path), deadline=deadline).splitlines()
    shared.require(heads == [f"{LEAN_OVERLAY[0]} HEAD"],
                   "fallback bundle must advertise only the pinned lean overlay as HEAD")
    refs_before = shared.git(std, "for-each-ref", deadline=deadline)
    head_before = shared.git(std, "rev-parse", "HEAD", deadline=deadline)
    shared.git(std, "bundle", "unbundle", str(bundle_path), deadline=deadline)
    paths = check_overlay_layout(std, OVERLAY[0])
    lenform_paths = check_lenform_layout(std, LENFORM_OVERLAY[0])
    compose_paths = check_compose_layout(std, COMPOSE_OVERLAY[0])
    lean_paths = check_lean_layout(std, LEAN_OVERLAY[0])
    shared.require(shared.git(std, "for-each-ref", deadline=deadline) == refs_before
                   and shared.git(std, "rev-parse", "HEAD", deadline=deadline) == head_before,
                   "bundle import unexpectedly created or changed refs")
    return {"base": {"commit": BASE[0], "tree": BASE[1], "parents": list(BASE_PARENTS),
                     "smallsort_blob": SMALLSORT_BLOB},
            "overlay": {"commit": OVERLAY[0], "tree": OVERLAY[1], "files": paths},
            "lenform_overlay": {"commit": LENFORM_OVERLAY[0], "tree": LENFORM_OVERLAY[1], "files": lenform_paths},
            "compose_overlay": {"commit": COMPOSE_OVERLAY[0], "tree": COMPOSE_OVERLAY[1], "files": compose_paths},
            "lean_overlay": {"commit": LEAN_OVERLAY[0], "tree": LEAN_OVERLAY[1], "files": lean_paths},
            "call_site": dict(LENFORM_CALL_SITE), "insert_tail_contract": dict(INSERT_TAIL_CONTRACT),
            "bundle_sha256": BUNDLE_SHA256, "refs_unchanged": True}
