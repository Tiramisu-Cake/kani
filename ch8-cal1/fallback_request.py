# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen N10 insertion loop contract package: inputs, trigger gate, and shallow source import checks.

One experimental Std commit on the N9/N10 probe `7c48aa1e57`, itself one commit on the published pr752 head
`ba127f03ae`, adds the opt-in cfg `kani_smallsort_insert_loop_invariant`. Under it and the probe cfg, the real loop
of `insertion_sort_shift_left` carries a Kani loop invariant, a loop modifies clause and a decreases measure; the
model is the child module `fallback_n8::n9_n10::n10_loop`. `kani_smallsort_insert_loop_step_control` adds `k == 1`,
which the first inductive step must break; `kani_smallsort_insert_loop_no_suffix` drops the suffix check. Four slots
run the same exact root `n10_fallback_original` of the probe under four cfg sets: the loop contract, its step control,
the variant without the suffix check and the plain bounded N10 as the reference of this job. The nine `insert_tail`
leaves are not rerun: the package refers to their receipts in run 47727523556 and checks in the job that every slot
replaces the contract they checked, with the probe's leaf code unchanged.

This rerun keeps the Std package `4188c1dbf7` and the four slots of run 47744638023 but builds Kani from the pin
`87c87010ed` plus the loop contract fix `kani-loop-fnptr.patch` (g0 `86b6dde54f`). On the pin the pass that moves
the clauses to the new latch stopped at the parent generic `F = fn(&u64, &u64) -> bool` and the loop reached DFCC
without a contract (GOTO run 47762576246). The source step checks the patch digest, applies it to the stock checkout
and commits the result with fixed metadata, so the built tree and commit are frozen here and the Kani export names
that commit. A loop slot whose inventory lacks the one head of the frozen loop is `REJECTED`, not judged on its post.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

import request as shared
from request import git, identity, read, require, sha256

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FORK = "Tiramisu-Cake/kani"
REF = "refs/heads/uninit-ci/ch8-q-pilot-v1"
TRIGGER_PARENT = "467af9cb8dba0e3be78a8d7d07672a1943c4806b"
# Published pr752 head: the N8 candidate on the upstream merge, nightly-2026-11-21 and Kani 87c87010ed.
BASE = ("ba127f03ae0e850257ffa8f280a82c53b784b289", "d86ab26b91860be1619448d8189dd031469f7d06")
BASE_PARENTS = ("791b83df97499363218aac418cc6055f3856a812",)
SMALLSORT_BLOB = "71d72d7cc12499faffbf8ba8e42876f6c6235271"
# The stock pin the runner checks out, and the patched Kani the job builds and attests: the pin plus the fix, committed
# in the runner with the fixed metadata below. Every tool identity check of the job uses `TOOL`.
STOCK_TOOL = ("87c87010eda7797d7fa14033ca68bcbe17184a63", "dc193aee93e8b6f2764ae49705337d62e5611540")
TOOL = ("d55088a7481dac83002739f5cafc4aa4214d0c11", "fee7a80e8e0893449fd685ce0772f9f7b100278e")
CBMC_VERSION = "6.11.0"
KANI_PATCH = {
    "file": "kani-loop-fnptr.patch",
    "sha256": "bffe9c66af1c31bd9828a1c6242d74d3f0c67b31a313959a4b0b48befe5796a6",
    "handoff": "g0 86b6dde54f KANI-LOOP-FNPTR-SKETCH-HANDOFF.md",
    "fix_commit": "9229fd5b312f288097fd17db592ca0879663c51f", "fork_ci_run": "47769334542",
    "upstream_base": "8bb99527a3e70c153f409e174a738e29a0faa1c4",
    "loop_contracts_blob": "74a08edadba8c71190bf44a30e29b767afbe2eba",
    "files": ["kani-compiler/src/kani_middle/transform/loop_contracts.rs"] + [
        f"tests/expected/loop-contract/loop_in_generic_function_{name}.{ext}"
        for name in ("closure", "fn_item", "fn_ptr", "fn_ptr_fail") for ext in ("expected", "rs")],
}
# `git commit-tree <TOOL tree> -p <STOCK_TOOL commit>` under exactly this environment yields `TOOL[0]`.
PATCH_COMMIT_ENV = {"GIT_AUTHOR_NAME": "CH8 patched Kani", "GIT_AUTHOR_EMAIL": "ch8-patched-kani@invalid",
                    "GIT_AUTHOR_DATE": "2026-12-07T00:00:00+0000", "GIT_COMMITTER_NAME": "CH8 patched Kani",
                    "GIT_COMMITTER_EMAIL": "ch8-patched-kani@invalid",
                    "GIT_COMMITTER_DATE": "2026-12-07T00:00:00+0000"}
PATCH_COMMIT_MESSAGE = "Apply kani-loop-fnptr.patch to Kani 87c87010ed"
# The N9/N10 probe measured in run 47727523556 and the loop contract package on it.
PROBE = ("7c48aa1e579ec6897361eb4d631ab4f80b472595", "754e36ed2051c2110f7fd2890054a730d2ea320f")
CANDIDATE = ("4188c1dbf767ac4e7603218c017c14cdd01bb05f", "a637b4b85d61e87f317496aad881753d8f75e65d")
OVERLAY_CHAIN = [list(PROBE)]
BUNDLE_SHA256 = "ff043ff23158a853be3ce8ca3272bd3eec3f51be56d7f7e7d334f4965d7c8c01"
PROBE_CFG = "kani_smallsort_fallback_n9_n10"
LOOP_CFG = "kani_smallsort_insert_loop_invariant"
STEP_CFG = "kani_smallsort_insert_loop_step_control"
NO_SUFFIX_CFG = "kani_smallsort_insert_loop_no_suffix"
NEW_CFGS = (LOOP_CFG, STEP_CFG, NO_SUFFIX_CFG)
# The cfg set of each slot kind; the reference runs the probe cfg alone, the base discovery none.
CFG_SETS = {"loop": [PROBE_CFG, LOOP_CFG], "step": [PROBE_CFG, LOOP_CFG, STEP_CFG],
            "no_suffix": [PROBE_CFG, LOOP_CFG, NO_SUFFIX_CFG], "probe": [PROBE_CFG], "base": []}
VERIFY_PREFIX = "slice::sort::shared::smallsort::verify::"
PREFIX = VERIFY_PREFIX + "fallback_n8::n9_n10::"
SMALLSORT_PREFIX = "slice::sort::shared::smallsort::"
ROOT_NAME = "n10_fallback_original"
SELECTOR = PREFIX + ROOT_NAME
# Stock export resolves `stub_verified(insert_tail)` to this full path; compare it exactly.
REPLACE_TARGET = "core::slice::sort::shared::smallsort::insert_tail"
VERIFY_Z = ["unstable-options", "function-contracts", "mem-predicates", "float-lib",
            "c-ffi", "loop-contracts", "quantifiers", "stubbing"]
MIB = 1024 ** 2
GIB_KIB = 1024 ** 2
LIMITS = {
    "job_seconds": 120 * 60, "setup_seconds": 60 * 60,
    "overlay_compile_seconds": 180, "post_attestation_seconds": 2 * 60,
    "finalize_seconds": 6 * 60, "reserve_seconds": 2 * 60,
    "launch_headroom_seconds": 10, "projection_bytes": 4 * MIB,
    "artifact_bytes": 96 * MIB, "singleton_kib": 4 * GIB_KIB,
    "setup_kib": 10 * GIB_KIB, "reserve_kib": 2 * GIB_KIB,
    "singleton_seconds": 205, "cold_wall_seconds": 180, "acceptance_vt_seconds": 120, "inspector_seconds": 45,
    "inspector_stdout_bytes": 64 * MIB, "inspector_stderr_bytes": MIB, "inspector_excerpt_bytes": MIB,
    "goto_seconds": 15 * 60,
}
# Each slot window is the 180 s cold wall of the supervised Kani child plus 25 s for reap, projection and receipt.
# Remainder of the 120-minute job cap after the planned schedule of four slots and the GOTO step of the loop slot.
JOB_REMAINDER_SECONDS = 20 * 60 + 40
# The finish step writes the bounded artifact; the upload step publishes it. Together the finalize budget.
FINISH_STEP_SECONDS, UPLOAD_STEP_SECONDS = 2 * 60, 4 * 60
# SmallSort registrations: 255 on the published head without a cfg, plus the probe's nine Checks and four Originals
# under the probe cfg. The loop cfgs register nothing. The exact numbers are what discovery reports.
EXPECTED_SMALLSORT = {"contract-harnesses": 68, "standard-harnesses": 187}
EXPECTED_PROBE_SMALLSORT = {"contract-harnesses": 68 + 9, "standard-harnesses": 187 + 4}

ROOT = "library/core/src/slice/sort/shared/smallsort"
VERIFY = ROOT + "/verify"
PARENT_MODULE = VERIFY + "/fallback_n8.rs"
MODULE = VERIFY + "/fallback_n8/n9_n10.rs"
LOOP_MODULE = VERIFY + "/fallback_n8/n9_n10/n10_loop.rs"
MANIFEST = "library/core/Cargo.toml"
CANDIDATE_FILES = (MANIFEST, ROOT + ".rs", MODULE, LOOP_MODULE)
# Probe blobs that the package changes only by its insertions, and the leaf dependencies it leaves untouched.
PROBE_BLOBS = {MANIFEST: "f03d2c1da4b4882fbfce32ceb5b6a5be9ee719af",
               ROOT + ".rs": "61e75a107c4590d34c9238158fb1bc8433fa1255",
               MODULE: "68501d63649aacb7a4477824bf68670e6b492e45"}
LOOP_MODULE_BLOB = "bd955a6a4e53e805457d48899f78318ae9e13cef"
# Coordinates of `smallsort.rs`. The base call `insert_tail(v_base, tail, is_less)` at :767 (loop :764-770) moved by
# the 19 lines of the probe clauses to :786 and moves by the 29 annotation lines before the loop to :815. The loop
# keeps its `while` at :812 and ends at :825 after the 6 lines of the cfg-gated counter block.
SHIFT = 19 + 29
LOOP_LINE = 764 + SHIFT
CALL_LINE = 767 + SHIFT
LOOP_END_LINE = 825
ANNOTATION_LINES = (783, 811)
LOOP_TEXT = "        while tail != v_end {"
CALL_TEXT = "            insert_tail(v_base, tail, is_less);"
CALL_SITE = {"file": ROOT + ".rs", "line": CALL_LINE, "probe_line": 786, "base_line": 767,
             "loop_lines": [LOOP_LINE, LOOP_END_LINE], "base_loop_lines": [764, 770],
             "function": "insertion_sort_shift_left"}
SOURCE_PINS = {LOOP_LINE: LOOP_TEXT, CALL_LINE: CALL_TEXT, LOOP_END_LINE: "        }",
               ANNOTATION_LINES[1]: "        )]"}
MODULE_FILE = "n9_n10.rs"
# Every loop contract property lies at the loop head of `insertion_sort_shift_left`: between the first cfg-gated
# statement before the loop and its closing brace.
LOOP_PROPERTY_LINES = (788, LOOP_END_LINE)
LOOP_FUNCTION = "insertion_sort_shift_left"
# The one instance whose loop the slots annotate: `insertion_sort_shift_left::<u64, U64Cmp>`, `U64Cmp` being
# `fn(&u64, &u64) -> bool`. Kani names it by this pretty name; the v0 symbol of run 47762576246 is
# `_RINvNtNtNtNtCsiJswguF8PHc_4core5slice4sort6shared9smallsort25insertion_sort_shift_leftyFG0_RL1_yRL0_yEbEBa_`,
# matched without the crate hash. Closures and items nested in the function do not match either form.
LOOP_INSTANCE = {
    "pretty": "slice::sort::shared::smallsort::insertion_sort_shift_left::<u64, for<'a, 'b> fn(&'a u64, &'b u64) -> bool>",
    "v0": r"_RINv(?:Nt)+Cs[0-9A-Za-z]+_4core5slice4sort6shared9smallsort25insertion_sort_shift_leftyFG0_RL1_yRL0_yEbE"
          r"[0-9A-Za-z_]*",
}
# Without all four classes on the one head of that instance the loop contract did not apply: the slot is REJECTED.
LOOP_HEAD_CLASSES = ("loop_invariant_base", "loop_invariant_step", "loop_decreases", "loop_assigns")


def anchor(name, file, lines, *, description=None, marker=None, cls="assertion", status="SUCCESS",
           function=None, select_status=False):
    """A located native property; `marker` is matched in the whitespace-free description. With `select_status`,
    the anchor binds the one match of its status among several properties at the location."""
    return {"name": name, "file": file, "lines": list(lines), "class": cls, "description": description,
            "marker": marker, "function": function, "status": status, "select_status": select_status}


def harness(name, line, label, *, function=None, last=None, status="SUCCESS"):
    return anchor(name, MODULE_FILE, (line, last or line), description=label, function=function, status=status)


SAFETY_REQUIRES_LINES = (668, 679)
MODIFIES_LINES = (680, 686)
N8_REQUIRES_LINES = (690, 695)
N8_ENSURES_LINES = (696, 703)
N10_REQUIRES_LINES = (707, 712)
N10_ENSURES_LINES = (713, 722)
HEADER_LINE = 723
N8_MARKER = "fallback_n8::N8Model<T,F>>::"
N10_MARKER = "fallback_n8::n9_n10::N10Model<T,F>>::"
REPLACED_REQUIRES = [anchor("replaced_safety_requires", "smallsort.rs", SAFETY_REQUIRES_LINES,
                            marker="insert_tail_contract_len(begin,tail)>1"),
                     anchor("replaced_n8_requires", "smallsort.rs", N8_REQUIRES_LINES,
                            marker=N8_MARKER + "tail_pre("),
                     anchor("replaced_n10_requires", "smallsort.rs", N10_REQUIRES_LINES,
                            marker=N10_MARKER + "tail_pre(")]
# CBMC 6.11 `dfcc_instrument_loop.cpp`: the property classes of one loop contract and their descriptions, each
# followed by `<goto function>.<loop number>`.
LOOP_CLASSES = {
    "loop_invariant_base": "Check invariant before entry for loop ",
    "loop_assigns": "Check assigns clause inclusion for loop ",
    "loop_invariant_step": "Check invariant after step for loop ",
    "loop_decreases": "Check variant decreases after step for loop ",
    "loop_step_unwinding": "Check step was unwound for loop ",
}
STEP_MARKER = re.sub(r"\s+", "", LOOP_CLASSES["loop_invariant_step"])


# --- The `insert_tail` contract that the referenced leaves checked and every slot replaces ---------------------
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
    around one `crate::kani::requires/modifies/ensures`; line comments between them are skipped and anything
    else fails. The digest covers the active clauses with their exact text and lines; the record also names the
    target path, the file, the header line and the cfg set."""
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


def contract_core(contract):
    """The contract identity without the cfg set."""
    return {key: value for key, value in (contract or {}).items() if key != "cfg"}


# The six clauses of the probe contract under the probe cfg: the safety requires, the object/offset modifies, the
# N8 requires and ensures, the N9/N10 requires and ensures. The loop cfgs change no clause, so every slot replaces
# this identity, which the nine leaves of run 47727523556 checked.
CONTRACT_SHA256 = "7f4d23024b2c4dd42b9bff651df43e8158d32ee91d81fb4a7ff9c8043203d0e1"
INSERT_TAIL_CONTRACT = {
    "target": REPLACE_TARGET, "file": ROOT + ".rs", "cfg": [PROBE_CFG], "header_line": HEADER_LINE,
    "clauses": [{"kind": "requires", "lines": list(SAFETY_REQUIRES_LINES)},
                {"kind": "modifies", "lines": list(MODIFIES_LINES)},
                {"kind": "requires", "lines": list(N8_REQUIRES_LINES)},
                {"kind": "ensures", "lines": list(N8_ENSURES_LINES)},
                {"kind": "requires", "lines": list(N10_REQUIRES_LINES)},
                {"kind": "ensures", "lines": list(N10_ENSURES_LINES)}],
    "sha256": CONTRACT_SHA256,
}
# Without a cfg the package has the published contract: the same four clauses at the same lines.
STANDARD_CONTRACT_SHA256 = "5b18d14c40724fadb090f91d9bba78cd50ce3efb83eba62c8a017e622e635446"
STANDARD_CONTRACT = {
    "target": REPLACE_TARGET, "file": ROOT + ".rs", "cfg": [], "header_line": HEADER_LINE,
    "clauses": INSERT_TAIL_CONTRACT["clauses"][:4], "sha256": STANDARD_CONTRACT_SHA256,
}


def contract_for(cfg):
    return contract_core(INSERT_TAIL_CONTRACT) | {"cfg": sorted(cfg)}


# --- The referenced leaves and the bounded N10 of run 47727523556 ------------------------------------------------
LEAF_ORDER = (9, 1, 2, 3, 4, 5, 6, 7, 8)
RELS = list(range(1, 10))
# SHA-256 of each leaf receipt in the run's artifact `ch8-n9n10-probe-Linux-X64-47727523556-1`, with its VT in s.
LEAF_RECEIPTS = {
    9: ("0c7567fbc310f78240cc647b3e2a0ba9544b0a3c8be4acc8e87cbd4cbc31ee1d", 63.540588682),
    1: ("7d6c04ea05fa860a8a60d5c8cdfa03cd519f0f35f6177b3399eeb0660c9968b6", 13.677666653),
    2: ("67f55b1b15333ec60309863f3182900663a16988cacbc711870d44812d0b6019", 18.006705765),
    3: ("c70bf561098789edb39d1e7ddf5d5c7dbe5ededc57f21f7dfecadc0e7e0be657", 15.636145579),
    4: ("7a94b2e513ff9f741f5784bcc6016254006305593f04283e37322fc9232383f2", 17.939956835),
    5: ("a71e51c0ed1b163969332ea6fa7067db4f5bba2e0284a23ecc74e2b0e1fc5c21", 38.746816356),
    6: ("b35ef14e564ad8bc979ac0d5fba12235ed3cf4c59549dfc659efcd2d17bd2f8b", 23.279642382),
    7: ("ce695e1c8a66570d3cc701a674312c9f0e85b452176ccbb48bfe0fd4af30d8f1", 51.300035813),
    8: ("2cccc6bbeda6862f46ff46b92a2c79a341a71cbcacebbf8cc861b017466d8cf1", 27.697586457),
}
LEAF_REFERENCE = {
    "run_id": "47727523556", "workflow": "ch8-q-pilot.yml",
    "artifact": "ch8-n9n10-probe-Linux-X64-47727523556-1",
    "trigger": ["6e9889f7c730de67f89406abb33e9503c46edaa0", "09d15ad2dd24583b4f29021d6658d8aff94df2db"],
    "control": "171ecf46cfe9d0e73b58127ba152a2c2f1641f6b", "std": list(PROBE),
    "request_sha256": "899e9e6f57cb6449b0e73140a810badcc1244c106d0965c0e84b2178e9a24f1a",
    "argv_sha256": "8a32056de708f9449e60b81da6372c245e5379f76fad3f54a26a4ba1de0ea0e4",
    "summary_sha256": "df00c9a18147a3c1a5dd3284702ef14b8002cd013207f752a5c8f7c8d12842ad",
    "gate_sha256": "5135c6f8acdd8db631025c2b912c9fd7561c4b2e85e819f0174621aa6d1097f2",
    "gate": {"state": "OPEN", "passed": 9, "required": 9, "contract_sha256": CONTRACT_SHA256},
    "leaves": [{"id": f"n9n10_leaf_r{rel}_check", "rel": rel, "outcome": "VERIFIED", "expectation_matches": True,
                "receipt_sha256": LEAF_RECEIPTS[rel][0], "verification_seconds": LEAF_RECEIPTS[rel][1]}
               for rel in LEAF_ORDER],
    "rels": RELS[:], "target": REPLACE_TARGET, "contract_sha256": CONTRACT_SHA256,
    "contract": json.loads(json.dumps(INSERT_TAIL_CONTRACT)), "cfg": [PROBE_CFG], "object_bits": 12, "unwind": 36,
    "rustflags": f"--cfg={PROBE_CFG}", "kani_jobs": "1",
    # The leaves' own code is unchanged here: the package undoes to the probe, and the loop cfgs are OFF in them.
    "probe_blobs": dict(PROBE_BLOBS),
}
# N10-ORIGINAL of the same run: the bounded N10 without loop contract, the reference of the design comparison.
BASELINE = {
    "run_id": "47727523556", "id": ROOT_NAME, "slot": "N10-ORIGINAL", "std": list(PROBE), "cfg": [PROBE_CFG],
    "receipt_sha256": "143568764092a0bf0daa841e80143468c1b83e4c78d4b27464584a41cde055f0",
    "outcome": "VERIFIED", "verification_seconds": 48.515720372, "wall_seconds": 80.1526548060001,
    "compile_seconds": 29.14, "peak_rss_kib": 2928616, "cbmc_peak_rss_kib": 1225112, "driver_hwm_kib": 2263932,
    "symex_seconds": 12.2679, "symex_steps": 345236, "vcc": [21861, 3644], "ssa_seconds": 0.968612,
    "first_cnf": [1083443, 1502962], "covers": [5, 5],
}
# The same plain N10 on the same package `4188c1dbf7` under stock Kani `87c87010ed`: slot N10-ORIGINAL-REFERENCE of
# run 47744638023. Stock against patched Kani on one root without a loop contract; another runner.
STOCK_REFERENCE = {
    "run_id": "47744638023", "id": "n10_original_reference", "slot": "N10-ORIGINAL-REFERENCE",
    "std": list(CANDIDATE), "cfg": [PROBE_CFG], "tool": list(STOCK_TOOL),
    "index_sha256": "26a5da9698850b7263ee03f0329fb4be4ba49ac903c8b0f48c5d3b072c9560d1",
    "receipt_sha256": "0d676cdcc3b2025599c50cc3aee770cb2f4a3ded84b975ab7b8c4b0b2561e73f",
    "outcome": "VERIFIED", "verification_seconds": 54.440564287, "wall_seconds": 87.05916255000011,
    "compile_seconds": 30.05, "peak_rss_kib": 3072100, "cbmc_peak_rss_kib": 1232140, "driver_hwm_kib": 2264772,
    "symex_seconds": 12.7434, "symex_steps": 345236, "vcc": [21861, 3644], "ssa_seconds": 1.21073,
    "first_cnf": [1083443, 1502962], "covers": [5, 5],
}
# Slot N10-LOOP-INVARIANT of run 47744638023 under stock Kani: the same code and whole-program DFCC, but the loop
# reached DFCC without a contract and was unwound. A size reference for the bound loop, not a measurement of it.
UNBOUND_LOOP_RUN = {
    "run_id": "47744638023", "id": "n10_loop_invariant", "slot": "N10-LOOP-INVARIANT", "tool": list(STOCK_TOOL),
    "receipt_sha256": "6e0c189502932c809852a8071d3f572d83f92aa47e5e7c83af33704aa4477f3a",
    "outcome": "FAILED", "loop_contract_properties": 0, "verification_seconds": 59.077614645,
    "wall_seconds": 99.66011297599971, "compile_seconds": 28.93, "peak_rss_kib": 3088636,
    "cbmc_peak_rss_kib": 1567848, "driver_hwm_kib": 1848444, "symex_seconds": 14.455, "symex_steps": 429088,
    "vcc": [22177, 3700], "ssa_seconds": 1.35458, "first_cnf": [1123179, 1573667],
}


# --- Roster -----------------------------------------------------------------------------------------------
FALLBACK_INPUT_COVERS = ["N9N10 fallback sorted input", "N9N10 fallback strictly descending input",
                         "N9N10 fallback duplicate input", "N9N10 fallback equal keys with different words"]
RETURN_COVER = "N10 fallback original returns"
# Session, regions and post (first, last) of `n10_fallback_original` in the unchanged probe module.
ORIGINAL_LINES = (451, 452, (456, 464))
GEOMETRY = {"backing": 12, "base": 1, "length": 10, "rel": [1, 9], "offset": 1, "frame": [0, 11]}
BEFORE_CALL = [*REPLACED_REQUIRES,
               harness("session", ORIGINAL_LINES[0], "N10_FALLBACK_ORIGINAL_SESSION", function=ROOT_NAME),
               harness("regions", ORIGINAL_LINES[1], "N10_FALLBACK_ORIGINAL_REGIONS", function=ROOT_NAME)]
POST = harness("post", ORIGINAL_LINES[2][0], "N10_FALLBACK_ORIGINAL_POST", last=ORIGINAL_LINES[2][1],
               function=ROOT_NAME)
STEP_FAILURE = anchor("expected_failure", "smallsort.rs", LOOP_PROPERTY_LINES, marker=STEP_MARKER,
                      cls="loop_invariant_step", function=LOOP_FUNCTION, status="FAILURE", select_status=True)


def loop_expectation(mode):
    """What the native inventory must show of the loop contract: `absent` for the plain N10, else one head with
    its base, step, measure and exit properties; the step control fails exactly one step property."""
    if mode == "absent":
        return {"mode": mode, "has_loop_contracts": False}
    return {"mode": mode, "has_loop_contracts": True, "file": "smallsort.rs", "lines": list(LOOP_PROPERTY_LINES),
            "function": LOOP_FUNCTION, "instance": dict(LOOP_INSTANCE), "head_classes": list(LOOP_HEAD_CLASSES),
            "heads": 1, "dfcc": "--apply-loop-contracts"}


def slot(slot_name, slot_id, kind, *, loop, anchors, covers, unsatisfied_covers=(), expected_verdict="VERIFIED",
         assertion_label=None):
    """One measured row: the exact probe root under the cfg set of its kind, Replacing the leaves' contract."""
    cfg = CFG_SETS[kind]
    return {"id": slot_id, "slot": slot_name, "kind": kind, "selector": SELECTOR,
            "role": "Original", "check": None, "replace": [REPLACE_TARGET], "stubs": [], "covers": list(covers),
            "unsatisfied_covers": list(unsatisfied_covers),
            "overlay": list(CANDIDATE), "cfg": cfg[:], "object_bits": 12,
            "seconds": LIMITS["singleton_seconds"], "unwind": 36,
            "obligation": "n10_loop_" + kind if kind != "probe" else "n10_bounded_reference",
            "counter_encoding": "u8", "inspect_write_set": False,
            "expected_verdict": expected_verdict, "assertion_label": assertion_label,
            "geometry": dict(GEOMETRY), "anchors": json.loads(json.dumps(anchors)),
            "require_assigns": False, "call_site": dict(CALL_SITE),
            "n10_model": None, "require_reached_safety": True, "loop_contract": loop_expectation(loop),
            "contract": contract_for(cfg), "gate": {"role": "leaf_reference"}}


ALL_COVERS = [RETURN_COVER, *FALLBACK_INPUT_COVERS]
# The loop contract first, then its step control, the variant without the suffix check and the plain N10.
ROSTER = [
    slot("N10-LOOP-INVARIANT", "n10_loop_invariant", "loop", loop="positive",
         anchors=[*BEFORE_CALL, POST], covers=ALL_COVERS),
    slot("N10-LOOP-STEP-CONTROL", "n10_loop_step_control", "step", loop="step_control",
         anchors=[STEP_FAILURE, *BEFORE_CALL], covers=FALLBACK_INPUT_COVERS, unsatisfied_covers=[RETURN_COVER],
         expected_verdict="FAILED", assertion_label=STEP_MARKER),
    slot("N10-LOOP-NO-SUFFIX", "n10_loop_no_suffix", "no_suffix", loop="positive",
         anchors=[*BEFORE_CALL, POST], covers=ALL_COVERS),
    slot("N10-ORIGINAL-REFERENCE", "n10_original_reference", "probe", loop="absent",
         anchors=[*BEFORE_CALL, POST], covers=ALL_COVERS),
]


def argv_template(row):
    """The frozen argv of one slot in the published form; `<tool>`, `<std>` and `<work>` stand for the stock Kani
    checkout, the Std checkout and the slot's own work directory."""
    return ["<tool>/scripts/kani", "verify-std", *(flag for name in VERIFY_Z for flag in ("-Z", name)),
            "--no-assert-contracts", "--harness", row["selector"], "--exact", "--jobs=1", "--output-format=regular",
            "-Z", "export-json", "--export-json", "<work>/export.json", "--verbose", "--target-dir",
            "<work>/kani-target", "<std>/library", "--cbmc-args", "--object-bits", str(row["object_bits"])]


def concrete_argv(template, *, tool, std, work):
    """The template with the three runner paths substituted."""
    paths = {"<tool>": str(tool), "<std>": str(std), "<work>": str(work)}
    return [next((paths[key] + token[len(key):] for key in paths if token.startswith(key + "/")), token)
            for token in template]


ARGV = {row["id"]: argv_template(row) for row in ROSTER}
# The environment every slot sets; a `None` key must be absent. Nothing else of RUSTFLAGS or KANI_* is inherited.
SLOT_ENV = {row["id"]: {"RUSTFLAGS": " ".join(f"--cfg={name}" for name in row["cfg"]), "KANI_JOBS": "1",
                        "CARGO_ENCODED_RUSTFLAGS": None, "KANI_FLAGS": None, "KANI_ARGS": None}
            for row in ROSTER}
ENV_KEYS = ("KANI_JOBS", "CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "KANI_FLAGS", "KANI_ARGS",
            "TMPDIR")
# The frozen FAILED expectation and its whitespace-free property marker, by slot.
CONTROL_LABELS = {row["id"]: row["assertion_label"] for row in ROSTER if row["expected_verdict"] == "FAILED"}
SLOT_IDS = [row["id"] for row in ROSTER]
REPLACE_ATTRIBUTES = ("#[kani::proof]", "#[kani::stub_verified(insert_tail)]", "#[kani::unwind(36)]")
# Compile preflight of every cfg set before any discovery; the loop and the base cfg are then discovered. The
# loop discovery establishes the exact selector of every slot: the loop cfgs gate no registration.
PROFILES = {
    "loop": {"overlay": CANDIDATE, "cfg": CFG_SETS["loop"], "discover": True,
             "contract": {f"n9n10_leaf_r{rel}_check" for rel in RELS},
             "ordinary": {"n9_fallback_original", "n9_fallback_corrupt_low_bit", ROOT_NAME,
                          "n10_fallback_corrupt_low_bit"},
             "expected_smallsort": EXPECTED_PROBE_SMALLSORT, "rows": SLOT_IDS},
    "step": {"overlay": CANDIDATE, "cfg": CFG_SETS["step"], "discover": False},
    "no_suffix": {"overlay": CANDIDATE, "cfg": CFG_SETS["no_suffix"], "discover": False},
    "probe": {"overlay": CANDIDATE, "cfg": CFG_SETS["probe"], "discover": False},
    "base": {"overlay": CANDIDATE, "cfg": CFG_SETS["base"], "discover": True, "contract": set(), "ordinary": set(),
             "expected_smallsort": EXPECTED_SMALLSORT, "rows": []},
}


def profile_rows(roster, name):
    """The rows whose exact selector the profile's discovery establishes."""
    return [row for row in roster if row["id"] in PROFILES[name].get("rows", [])]


def frozen_request():
    """Build trusted expected data afresh, even when the on-disk request is bad."""
    return {
        "schema": "smallsort-n10-loop-invariant-patched-kani-v1", "status": "READY_FOR_REVIEW",
        "go": "NOT_GRANTED", "proof_credit": "NONE", "ledger": "Item 2", "fork": FORK, "ref": REF,
        "trigger_parent": TRIGGER_PARENT, "base": list(BASE), "base_parents": list(BASE_PARENTS),
        "smallsort_blob": SMALLSORT_BLOB, "tool": list(TOOL), "stock_tool": list(STOCK_TOOL),
        "kani_patch": json.loads(json.dumps(KANI_PATCH)), "patch_commit_env": dict(PATCH_COMMIT_ENV),
        "patch_commit_message": PATCH_COMMIT_MESSAGE, "cbmc": CBMC_VERSION,
        "overlay": list(CANDIDATE), "overlay_chain": json.loads(json.dumps(OVERLAY_CHAIN)),
        "overlay_bundle_sha256": BUNDLE_SHA256, "cfg_sets": json.loads(json.dumps(CFG_SETS)),
        "new_cfgs": list(NEW_CFGS),
        "replace_target": REPLACE_TARGET, "insert_tail_contract": json.loads(json.dumps(INSERT_TAIL_CONTRACT)),
        "standard_contract": json.loads(json.dumps(STANDARD_CONTRACT)),
        "leaf_reference": json.loads(json.dumps(LEAF_REFERENCE)), "baseline": json.loads(json.dumps(BASELINE)),
        "stock_reference": json.loads(json.dumps(STOCK_REFERENCE)),
        "unbound_loop_run": json.loads(json.dumps(UNBOUND_LOOP_RUN)),
        "expected_smallsort": dict(EXPECTED_SMALLSORT), "expected_probe_smallsort": dict(EXPECTED_PROBE_SMALLSORT),
        "verify_z": VERIFY_Z[:], "flags": ["--exact", "--jobs=1", "--no-assert-contracts"],
        "solver": "cadical", "uninit_checks": False, "validity_checks": False,
        "limits": dict(LIMITS), "roster": json.loads(json.dumps(ROSTER)),
        "argv": json.loads(json.dumps(ARGV)), "slot_env": json.loads(json.dumps(SLOT_ENV)),
    }


def load(here=HERE, *, verify_bundle=True):
    request = shared.read(here / "FALLBACK-REQUEST.json")
    expected = frozen_request()
    shared.require(request == expected, "frozen N10 loop invariant request mismatch")
    if verify_bundle:
        shared.require(shared.sha256(here / "fallback-overlay.bundle") == BUNDLE_SHA256,
                       "fallback overlay bundle digest mismatch")
        shared.require(shared.sha256(here / KANI_PATCH["file"]) == KANI_PATCH["sha256"], "Kani patch digest mismatch")
    slots = request["roster"]
    singleton_seconds = sum(row["seconds"] for row in slots)
    shared.require(len(slots) == 4 and singleton_seconds == 820
                   and all(row["seconds"] == LIMITS["singleton_seconds"] for row in slots)
                   and LIMITS["acceptance_vt_seconds"] < LIMITS["cold_wall_seconds"]
                   and LIMITS["cold_wall_seconds"] + 25 == LIMITS["singleton_seconds"],
                   "fallback singleton budget mismatch")
    shared.require(LIMITS["job_seconds"] == (
        LIMITS["setup_seconds"] + singleton_seconds +
        len(slots) * LIMITS["launch_headroom_seconds"] + LIMITS["post_attestation_seconds"] +
        LIMITS["goto_seconds"] + LIMITS["finalize_seconds"] + LIMITS["reserve_seconds"] + JOB_REMAINDER_SECONDS)
        and LIMITS["finalize_seconds"] == FINISH_STEP_SECONDS + UPLOAD_STEP_SECONDS
        and LIMITS["post_attestation_seconds"] + LIMITS["finalize_seconds"] <= 8 * 60,
        "job wall budget decomposition mismatch")
    # Four distinct slots of the one exact root, each under its own frozen cfg set and the leaves' contract.
    shared.require([row["id"] for row in slots] == SLOT_IDS and len(set(SLOT_IDS)) == len(SLOT_IDS)
                   and all(row["selector"] == SELECTOR and row["cfg"] == CFG_SETS[row["kind"]]
                           and row["contract"]["sha256"] == LEAF_REFERENCE["contract_sha256"]
                           and row["replace"] == [LEAF_REFERENCE["target"]] for row in slots),
                   "a roster row has another root, cfg set or Replace contract than the package")
    shared.require(sorted(PROBE_CFG in row["cfg"] for row in slots) == [True] * len(slots)
                   and [row["loop_contract"]["mode"] for row in slots].count("absent") == 1,
                   "the package needs the probe cfg in every slot and one plain reference")
    return request


def _patch_git(tool, *args, deadline=None):
    """Git in the Kani checkout with the frozen commit identity and no signing or encoding from the runner config."""
    timeout = 60
    if deadline is not None:
        timeout = min(timeout, deadline - time.monotonic())
        shared.require(timeout > 0, "Kani patch deadline exhausted")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")} | PATCH_COMMIT_ENV
    return subprocess.check_output(["git", "-c", "commit.gpgSign=false", "-c", "i18n.commitEncoding=UTF-8",
                                    "-C", str(tool), *args], text=True, timeout=timeout, env=env).strip()


def apply_kani_patch(tool, patch=None, *, deadline=None):
    """Make the stock checkout the frozen patched Kani before the build. The patch must have its digest and touch
    exactly its frozen files; it is applied to index and worktree, the tree must be `TOOL[1]`, the commit with the
    fixed metadata on the stock pin must be `TOOL[0]`, and HEAD moves there detached with a clean checkout. The Kani
    driver records this commit at build time, so its export names it."""
    patch = Path(patch or HERE / KANI_PATCH["file"]).resolve(strict=True)
    shared.require(shared.sha256(patch) == KANI_PATCH["sha256"], "Kani patch digest mismatch")
    stock = shared.identity(tool, STOCK_TOOL, deadline=deadline)
    numstat = _patch_git(tool, "apply", "--numstat", str(patch), deadline=deadline)
    files = sorted(line.split("\t", 2)[2] for line in numstat.splitlines())
    shared.require(files == sorted(KANI_PATCH["files"]), "the Kani patch touches other files than the frozen ones")
    _patch_git(tool, "apply", "--index", "--whitespace=nowarn", str(patch), deadline=deadline)
    tree = _patch_git(tool, "write-tree", deadline=deadline)
    shared.require(tree == TOOL[1], f"patched Kani tree {tree} is not the frozen tree")
    commit = _patch_git(tool, "commit-tree", tree, "-p", STOCK_TOOL[0], "-m", PATCH_COMMIT_MESSAGE,
                        deadline=deadline)
    shared.require(commit == TOOL[0], f"patched Kani commit {commit} is not the frozen commit")
    _patch_git(tool, "update-ref", "--no-deref", "-m", "ch8: patched Kani", "HEAD", commit, STOCK_TOOL[0],
               deadline=deadline)
    patched = shared.identity(tool, TOOL, deadline=deadline)
    blob = _patch_git(tool, "rev-parse", f"HEAD:{KANI_PATCH['files'][0]}", deadline=deadline)
    shared.require(blob == KANI_PATCH["loop_contracts_blob"], "patched loop contract pass blob mismatch")
    return {"stock": stock, "patched": patched, "patch": {"file": KANI_PATCH["file"], "sha256": KANI_PATCH["sha256"],
                                                          "files": files},
            "tree": tree, "commit": commit, "loop_contracts_blob": blob}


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


# --- The package commit -----------------------------------------------------------------------------------
# Each changed probe file is the probe with exactly its frozen insertions; removing them must restore the probe blob.
MANIFEST_INSERT = (f"    'cfg({PROBE_CFG})',\n",
                   "    # Opt-in N10 insertion loop contract on top of the N9/N10 probe: the annotation, its step\n"
                   "    # control and the variant without the suffix check; never set by CI.\n"
                   f"    'cfg({LOOP_CFG})',\n    'cfg({STEP_CFG})',\n    'cfg({NO_SUFFIX_CFG})',\n")
LOOP_GUARD = "all(kani, kani_smallsort_fallback_n9_n10, kani_smallsort_insert_loop_invariant)"
ANNOTATION = f"""        // Experimental N10 loop contract of `verify::fallback_n8::n9_n10::n10_loop`, only under
        // `kani_smallsort_insert_loop_invariant` with the N9/N10 cfg: the entry snapshot, a
        // counter of the remaining iterations, the invariant, the write set and the measure. The
        // invariant is `true` for other element or comparator types; for `u64` it fails its base
        // unless the exact session enters with ten words at offset one.
        #[cfg({LOOP_GUARD})]
        let loop_entry = <() as verify::fallback_n8::n9_n10::n10_loop::N10Loop<T, F>>::capture(
            v_base, len, offset, is_less,
        );
        #[cfg({LOOP_GUARD})]
        let mut remaining = len - offset;
        #[cfg_attr(
            {LOOP_GUARD},
            kani::loop_invariant(
                <() as verify::fallback_n8::n9_n10::n10_loop::N10Loop<T, F>>::holds(
                    v_base,
                    v_end,
                    tail,
                    remaining,
                    &loop_entry,
                )
            ),
            kani::loop_modifies(
                &raw mut tail,
                &raw mut remaining,
                ptr::slice_from_raw_parts_mut(v_base, len),
            ),
            kani::loop_decreases(remaining)
        )]
"""
DECREMENT = """            // The invariant ties `remaining` to the words between `tail` and `v_end`, so the
            // guard leaves at least one iteration here.
            #[cfg(all(kani, kani_smallsort_fallback_n9_n10, kani_smallsort_insert_loop_invariant))]
            {
                remaining -= 1;
            }
"""
RUNTIME_INSERTS = (("        let mut tail = v_base.add(offset);\n", ANNOTATION, LOOP_TEXT + "\n"),
                   ("            tail = tail.add(1);\n", DECREMENT, "        }\n    }\n}\n"))
MODULE_INSERT = """
// The experimental N10 loop contract of `insertion_sort_shift_left`; a child module, so that it
// can read the session start and activation of this probe.
#[cfg(kani_smallsort_insert_loop_invariant)]
pub(in super::super::super) mod n10_loop;
"""


def probe_manifest_of(manifest):
    after, inserted = MANIFEST_INSERT
    shared.require(manifest.count(after + inserted) == 1
                   and all(manifest.count(f"'cfg({name})'") == 1 for name in NEW_CFGS),
                   "Cargo.toml loop cfg entries are missing, duplicated or changed")
    return manifest.replace(after + inserted, after, 1)


def probe_runtime_of(runtime):
    """Undo exactly the two loop contract blocks of `smallsort.rs`; anything else stays and fails the comparison."""
    for before, inserted, after in RUNTIME_INSERTS:
        shared.require(runtime.count(before + inserted + after) == 1,
                       "smallsort.rs loop contract blocks are missing, duplicated or changed")
        runtime = runtime.replace(before + inserted + after, before + after, 1)
    shared.require(all(name not in runtime for name in (*NEW_CFGS, "n10_loop", "N10Loop", "loop_entry", "remaining")),
                   "smallsort.rs uses the loop contract outside its frozen blocks")
    return runtime


def probe_module_of(module):
    shared.require(module.endswith("}\n" + MODULE_INSERT) and module.count("n10_loop") == MODULE_INSERT.count("n10_loop")
                   and module.count("#[cfg(") == 1, "n9_n10.rs loop module declaration is missing or changed")
    return module[:-len(MODULE_INSERT)]


# The loop model: one blanket impl that answers `true`, one specialization for the exact u64 session, no Kani
# registration, assumption, nondeterminism or write, and reads only through `word` at literal offsets.
LOOP_DEFAULTS = ("    default fn capture(_base: *mut T, _len: usize, _offset: usize, _cmp: &F) -> LoopEntry {\n"
                 "        LoopEntry::Outside\n    }\n",
                 "        _entry: &LoopEntry,\n    ) -> bool {\n        true\n    }\n")
LOOP_SPECIALIZATION = "impl N10Loop<u64, U64Cmp> for () {\n"
LOOP_CAPTURE_GUARD = ("        if !super::active(cmp)\n            || len != N10\n            || offset != 1\n"
                      "            || base != super::session_begin()\n            || !active_region(base)\n"
                      "        {\n            return LoopEntry::Invalid;\n        }\n")
LOOP_HOLDS = ("        let LoopEntry::Ready(saved) = entry else {\n            return false;\n        };\n",
              "        let Some(k) = cursor(base, end, tail) else {\n            return false;\n        };\n"
              "        if remaining != N10 - k || !active_region(base) {\n            return false;\n        }\n",
              "        per_position!(1, 2, 3, 4, 5, 6, 7, 8, 9)\n"
              "            && count10!(base, saved.probe) == saved.count\n"
              "            && (!cfg!(kani_smallsort_insert_loop_step_control) || k == 1)\n")
LOOP_SUFFIX = ("                    cfg!(kani_smallsort_insert_loop_no_suffix)\n"
               "                        // SAFETY: a literal offset below ten in the checked active region.\n"
               "                        || unsafe { word::<$i>(base) } == saved.suffix[$i - 1]\n")
LOOP_FORBIDDEN = ("#[kani::", "kani::any", "kani::assume", "kani::assert", "kani::cover", "static", "addr_of_mut",
                  ".write(", "ptr::write", "copy_nonoverlapping", "set_probe", "arm(", "offset_from")
LOOP_KEYWORDS = re.compile(r"\bwhile\b|\bloop\s*\{|\bfor\s+[A-Za-z_(][^\n]*\bin\b")


def check_loop_module(model):
    """The frozen shape of the loop model; its digest is pinned by the candidate tree."""
    code = re.sub(r"[ \t]*//[^\n]*", "", model)
    shared.require(model.count("impl<") == 1 and model.count("impl<T, F> N10Loop<T, F> for () {\n") == 1
                   and all(model.count(text) == 1 for text in LOOP_DEFAULTS)
                   and len(re.findall(r"^impl N10Loop<", model, re.M)) == 1 and model.count(LOOP_SPECIALIZATION) == 1,
                   "the loop model must answer `true` outside the exact u64 session")
    shared.require(model.count(LOOP_CAPTURE_GUARD) == 1 and all(model.count(text) == 1 for text in LOOP_HOLDS)
                   and model.count(LOOP_SUFFIX) == 1 and model.count("cfg!(") == 2,
                   "the loop model must fail closed, check the frozen conjuncts and gate only the two variants")
    shared.require(not any(text in code for text in LOOP_FORBIDDEN) and LOOP_KEYWORDS.search(code) is None
                   and code.count(".read()") == 1
                   and code.count("unsafe { base.add(I).read() }") == 1,
                   "the loop model must only read the active words at literal offsets")


def item_text(source, name):
    """The full text of one top-level function, generic or not."""
    found = re.findall(rf"^fn {name}(?:<[^>\n]*>)?\([^\n]*\{{\n.*?^\}}\n", source, re.M | re.S)
    shared.require(len(found) == 1, f"function {name} is missing or duplicated")
    return found[0]


def check_anchor_sources(sources, roster):
    """Each pinned anchor range must contain its label or marker in the package source; a loop property range must
    span the cfg-gated loop."""
    for row in roster:
        for item in row["anchors"]:
            lo, hi = item["lines"]
            window = "\n".join(sources[item["file"]].splitlines()[lo - 1:hi])
            if item["class"] in LOOP_CLASSES:
                shared.require((lo, hi) == LOOP_PROPERTY_LINES and LOOP_TEXT in window
                               and window.count("kani::loop_invariant(") == 1,
                               f"{row['id']} anchor {item['name']} is not at its pinned source lines")
                continue
            needle = item["description"] if item["description"] is not None else item["marker"]
            haystack = window if item["description"] is not None else re.sub(r"\s+", "", window)
            shared.require(needle in haystack and (item["description"] is None
                                                   or f'"{item["description"]}"' in window),
                           f"{row['id']} anchor {item['name']} is not at its pinned source lines")
            # A multi-line assertion is pinned from its `kani::assert(` line, where Kani locates the property.
            if item["description"] is not None and item["class"] == "assertion":
                first = sources[item["file"]].splitlines()[lo - 1]
                shared.require(first.lstrip().startswith("kani::assert("),
                               f"{row['id']} anchor {item['name']} does not start at its assertion")


def check_candidate_layout(std, candidate=CANDIDATE[0]):
    """The package on the probe on the published head: four files, the probe blobs after undoing the frozen
    insertions, the frozen loop model, coordinates, anchors and the contract identity of every slot."""
    shared.require(candidate == CANDIDATE[0], "unexpected package commit")
    for pin in (BASE, PROBE, CANDIDATE):
        shared.require(shared.git(std, "rev-parse", f"{pin[0]}^{{tree}}") == pin[1], f"tree mismatch for {pin[0]}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", PROBE[0]).split() == [PROBE[0], BASE[0]],
                   f"sole parent mismatch for {PROBE[0]}")
    shared.require(shared.git(std, "rev-list", "--parents", "-n", "1", candidate).split() == [candidate, PROBE[0]],
                   f"sole parent mismatch for {candidate}")
    shared.require(shared.git(std, "rev-parse", f"{BASE[0]}:{ROOT}.rs") == SMALLSORT_BLOB,
                   "base smallsort.rs blob differs from the published head pin")
    for name, blob in PROBE_BLOBS.items():
        shared.require(shared.git(std, "rev-parse", f"{PROBE[0]}:{name}") == blob, f"probe blob differs: {name}")
    statuses = shared.git(std, "diff", "--name-status", PROBE[0], candidate).splitlines()
    expected = [f"{'A' if name == LOOP_MODULE else 'M'}\t{name}" for name in sorted(CANDIDATE_FILES)]
    shared.require(statuses == expected, f"package path statuses mismatch: {statuses}")
    for name in CANDIDATE_FILES:
        probe_mode = shared.git(std, "ls-tree", "--format=%(objectmode)", PROBE[0], "--", name)
        mode = shared.git(std, "ls-tree", "--format=%(objectmode)", candidate, "--", name)
        shared.require(mode == "100644" and (name == LOOP_MODULE or probe_mode == mode),
                       f"package file mode changed: {name}")
    shared.require(shared.git(std, "rev-parse", f"{candidate}:{LOOP_MODULE}") == LOOP_MODULE_BLOB,
                   "the loop model blob differs from the frozen one")

    def text(revision, name):
        return shared.git_blob(std, revision, name).decode("utf-8")

    runtime = text(candidate, ROOT + ".rs")
    shared.require(probe_runtime_of(runtime) == text(PROBE[0], ROOT + ".rs"),
                   "smallsort.rs changed outside the loop contract blocks")
    module = text(candidate, MODULE)
    shared.require(probe_module_of(module) == text(PROBE[0], MODULE),
                   "n9_n10.rs changed outside the loop module declaration")
    shared.require(probe_manifest_of(text(candidate, MANIFEST)) == text(PROBE[0], MANIFEST),
                   "Cargo.toml changed outside the loop cfg entries")
    lines = runtime.splitlines()
    for line, pinned in SOURCE_PINS.items():
        shared.require(lines[line - 1] == pinned, f"smallsort.rs:{line} coordinate pin mismatch")
    shared.require(runtime.count("insert_tail(v_base, tail, is_less);") == 1
                   and runtime.count("kani::loop_invariant(") == 1,
                   "insertion_sort_shift_left must contain the single insert_tail call site and loop invariant")
    for row in ROSTER:
        shared.require(insert_tail_contract(runtime, row["cfg"]) == row["contract"],
                       f"{row['id']}: the active insert_tail contract differs from the leaves' contract")
    shared.require(insert_tail_contract(runtime, CFG_SETS["base"]) == STANDARD_CONTRACT,
                   "without a cfg the insert_tail contract differs from the published contract")
    check_loop_module(text(candidate, LOOP_MODULE))
    # The probe root of every slot, unchanged in the probe blob above, with its registration.
    root = item_text(module, ROOT_NAME)
    shared.require(module.count("".join(f"{line}\n" for line in REPLACE_ATTRIBUTES) + f"fn {ROOT_NAME}()") == 1
                   and root.count("    small_sort_fallback(active_slice, &mut cmp);\n") == 1,
                   "the N10 Original root or its registration changed")
    check_anchor_sources({"smallsort.rs": runtime, MODULE_FILE: module}, ROSTER)
    return sorted(CANDIDATE_FILES)


def check_bundle(std, bundle_path=HERE / "fallback-overlay.bundle", *, deadline=None):
    """Verify and unbundle the shallow probe and package without creating refs."""
    shared.require(shared.sha256(Path(bundle_path)) == BUNDLE_SHA256,
                   "fallback overlay bundle digest mismatch")
    shared.git(std, "bundle", "verify", str(bundle_path), deadline=deadline)
    heads = shared.git(std, "bundle", "list-heads", str(bundle_path), deadline=deadline).splitlines()
    shared.require(heads == [f"{CANDIDATE[0]} HEAD"],
                   "fallback bundle must advertise only the pinned package as HEAD")
    refs_before = shared.git(std, "for-each-ref", deadline=deadline)
    head_before = shared.git(std, "rev-parse", "HEAD", deadline=deadline)
    shared.git(std, "bundle", "unbundle", str(bundle_path), deadline=deadline)
    paths = check_candidate_layout(std, CANDIDATE[0])
    shared.require(shared.git(std, "for-each-ref", deadline=deadline) == refs_before
                   and shared.git(std, "rev-parse", "HEAD", deadline=deadline) == head_before,
                   "bundle import unexpectedly created or changed refs")
    return {"base": {"commit": BASE[0], "tree": BASE[1], "parents": list(BASE_PARENTS),
                     "smallsort_blob": SMALLSORT_BLOB},
            "probe": {"commit": PROBE[0], "tree": PROBE[1], "blobs": dict(PROBE_BLOBS)},
            "candidate": {"commit": CANDIDATE[0], "tree": CANDIDATE[1], "files": paths,
                          "loop_module_blob": LOOP_MODULE_BLOB},
            "call_site": dict(CALL_SITE), "insert_tail_contract": dict(INSERT_TAIL_CONTRACT),
            "standard_contract": dict(STANDARD_CONTRACT),
            "leaf_reference": leaf_reference_applicability(),
            "bundle_sha256": BUNDLE_SHA256, "refs_unchanged": True}


def leaf_reference_applicability():
    """The static reasons that the referenced leaves apply here, all checked by `check_candidate_layout` before this
    receipt is written: one contract identity under every slot cfg, the leaves' code in the unchanged probe blobs,
    and one Replace target, object bits and unwind."""
    return {"state": "APPLICABLE", "run_id": LEAF_REFERENCE["run_id"], "contract_sha256": CONTRACT_SHA256,
            "slot_contracts": {row["id"]: row["contract"]["sha256"] for row in ROSTER},
            "probe_blobs_restored": sorted(PROBE_BLOBS), "replace_target": REPLACE_TARGET,
            "object_bits": 12, "unwind": 36}
