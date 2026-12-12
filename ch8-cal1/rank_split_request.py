# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Frozen roster and limits for the N10 rank-split experiment."""

import cost_split_request as split
import dfcc_patch_request as dfcc
import fallback_request as prior
import request as shared

HERE = dfcc.HERE
STATE_NAME = "ch8-insert-loop-n10-rank-split"
TREE_VARIABLE = "CH8_INSERT_LOOP_N10_RANK_SPLIT_TRIGGER_TREE"
REQUEST = "RANK-SPLIT-REQUEST.json"
BUNDLE = "rank-split-overlay.bundle"
BUNDLE_SHA256 = "4c4a656d9b34d4e0cfad66185372877f34affff1b260f1faa0004ea5d16219a0"
STDLIB = ("ef0a606db70bac54480b3ffc4adfec6130f3d88f", "bea185491a423cbab651cf0a53991c42d2565c0e")
STD_CHAIN = (split.PAIR_PARENT, split.PREVIOUS_PAIR, split.CANDIDATE, STDLIB)
CHANGED_PATHS = sorted((prior.MANIFEST, prior.MODULE, prior.ROOT + ".rs", split.MODULE))
PILOT = (1, 5, 9)
REMAINDER = (2, 3, 4, 6, 7, 8)
PHASES = ("codegen", "specialize", "bind", "dfcc_loop", "inspect", *dfcc.CHAIN)
RANK_PREFLIGHT = {"id": "r1", "window_seconds": 180, "restore_reserve_seconds": 30}
LIMITS = dfcc.LIMITS | {
    "job_seconds": dfcc.LIMITS["job_seconds"] + RANK_PREFLIGHT["window_seconds"],
    "prepare_seconds": dfcc.LIMITS["prepare_seconds"] + RANK_PREFLIGHT["window_seconds"],
    "measure_seconds": 70 * 60,
}
RANK_PHASE_SECONDS = {"codegen": 110, "specialize": 20, "bind": 20, "dfcc_loop": 45,
                      "add_library": 20, "undefined_functions": 20, "rewrite_backedges": 20,
                      "cbmc": 70, "project": 35}
FULL_PHASE_SECONDS = {name: split.LIMITS["phase_seconds"][name]
                      for name in PHASES if name != "inspect"}
FULL_PHASE_SECONDS.update(dfcc_loop=120, inspect=60, cbmc=1200)
RANK_SECONDS = 225
FULL_SECONDS = 32 * 60
ATTESTATION_RESERVE = 60
PHASE_ARGV = {name: split.PHASE_ARGV[name] for name in PHASES if name in split.PHASE_ARGV}


def boundaries():
    elapsed = 0
    result = {}
    for key in ("init", "build", "cbmc_regressions", "prepare", "kani_regressions", "measure", "finalize"):
        elapsed += LIMITS[key + "_seconds"]
        result[key] = elapsed
    ranks = PILOT + REMAINDER
    shared.require(sorted(ranks) == list(range(1, 10)), "rank roster is not the complete disjoint partition")
    shared.require(elapsed < LIMITS["job_seconds"] < 6 * 3600, "job wall budget has no reserve")
    shared.require(RANK_PHASE_SECONDS["codegen"] + RANK_PREFLIGHT["restore_reserve_seconds"]
                   < RANK_PREFLIGHT["window_seconds"], "rank preflight has no checkout and codegen reserve")
    shared.require(sum(FULL_PHASE_SECONDS.values()) < FULL_SECONDS, "full N10 phases exceed the root window")
    shared.require(len(ranks) * RANK_SECONDS + FULL_SECONDS + 2 * ATTESTATION_RESERVE < LIMITS["measure_seconds"],
                   "root windows exceed the measurement envelope")
    return result


def rank_profile(rank):
    name = f"n10_rank_{rank}"
    selector = prior.PREFIX + "n10_cost_split::" + name
    parts = selector.split("::")
    symbol = "_RNv" + "Nt" * (len(parts) - 1) + "Cs<crate-disambiguator>_4core"
    symbol += "".join(f"{len(part)}{part}" for part in parts)
    cfg = [prior.PROBE_CFG, "kani_smallsort_insert_loop_rank_split", f'kani_smallsort_insert_loop_rank="{rank}"']
    row = split.profile("fixed")
    contract_sha256 = row.pop("contract_sha256")
    argv = [selector if token == row["source_run"]["selector"] else token for token in row["codegen_argv"]]
    anchors = [prior.anchor(anchor["name"], "smallsort.rs", (668, 730), marker=anchor["marker"])
               for anchor in prior.REPLACED_REQUIRES]
    anchors += [prior.anchor(key, "n10_cost_split.rs", (1, 123), description=f"N10_COST_SPLIT_{label}")
                for key, label in (("session", "SESSION"), ("regions", "REGION"), ("post", "POST"))]
    return row | {
        "id": f"r{rank}", "rank": rank, "tail_offset": rank, "modifies_len": rank + 1,
        "stdlib": list(STDLIB), "cfg": cfg,
        "source_run": {"selector": selector, "harness_symbol": symbol, "file": split.MODULE},
        "env": row["env"] | {"RUSTFLAGS": " ".join(f"--cfg={flag}" for flag in cfg)},
        "codegen_argv": argv, "phase_order": [name for name in PHASES if name != "inspect"],
        "phase_seconds": RANK_PHASE_SECONDS, "window_seconds": RANK_SECONDS,
        "anchors": anchors, "covers": {label: "SATISFIED" for label, r in zip(split.COVERS, (1, 9)) if r == rank},
        "cover_source": ["n10_cost_split.rs", 1, 123], "expected_verdict": "SUCCESS",
        "forecast_cbmc_seconds": 15,
        # The rank's literal write set differs in source from the Check reference. Its equality
        # to the original computed write set is an asserted geometry obligation at this rank.
        "reference_contract_sha256": contract_sha256,
    }


def frozen_request():
    request = dfcc.frozen_request()
    diagnostic = request["diagnostic"] | {
        "phase_order": list(PHASES), "phase_seconds": FULL_PHASE_SECONDS, "window_seconds": FULL_SECONDS,
        "anchors": [*prior.BEFORE_CALL, prior.POST],
        "covers": dict.fromkeys(prior.ALL_COVERS, "SATISFIED"),
        "cover_source": [prior.MODULE_FILE, 1, 530], "expected_verdict": "SUCCESS",
        "forecast": "TIMEOUT_IN_SYMEX_PLAUSIBLE",
    }
    ranks = [rank_profile(rank) for rank in (*PILOT, *REMAINDER)]
    return request | {
        "schema": "smallsort-n10-rank-split-v1", "tree_variable": TREE_VARIABLE,
        "rank_overlay": {"file": BUNDLE, "sha256": BUNDLE_SHA256, "chain": [list(pin) for pin in STD_CHAIN],
                         "changed_paths": CHANGED_PATHS, "prerequisite": list(prior.CANDIDATE)},
        "pilot": list(PILOT), "remainder": list(REMAINDER), "ranks": ranks, "diagnostic": diagnostic,
        "rank_preflight": RANK_PREFLIGHT,
        "phase_argv": PHASE_ARGV, "limits": LIMITS, "boundaries": boundaries(),
    }


def load(here=HERE):
    dfcc.load(here)
    data = shared.read(here / REQUEST)
    shared.require(data == frozen_request(), "frozen N10 rank split request mismatch")
    shared.require(shared.sha256(here / BUNDLE) == BUNDLE_SHA256, "rank split bundle digest mismatch")
    return data


def import_overlay(std, deadline):
    def git(*args):
        return shared.git(std, *args, deadline=deadline)

    bundle = HERE / BUNDLE
    refs, head = git("for-each-ref"), git("rev-parse", "HEAD")
    git("bundle", "verify", str(bundle))
    shared.require(git("bundle", "list-heads", str(bundle)) == f"{STDLIB[0]} HEAD",
                   "rank split bundle does not advertise the pinned Std HEAD")
    git("bundle", "unbundle", str(bundle))
    for parent, pin in zip((prior.CANDIDATE, *STD_CHAIN), STD_CHAIN):
        shared.require(git("rev-parse", f"{pin[0]}^{{tree}}") == pin[1]
                       and git("rev-list", "--parents", "-n", "1", pin[0]).split() == [pin[0], parent[0]],
                       "unexpected rank split Std tree or parent")
    changes = sorted(git("diff", "--name-only", split.CANDIDATE[0], STDLIB[0]).splitlines())
    shared.require(changes == CHANGED_PATHS, "unexpected rank split Std paths")
    shared.require(git("for-each-ref") == refs and git("rev-parse", "HEAD") == head,
                   "rank split bundle changed refs or HEAD")
    return {"status": "APPLICABLE", **frozen_request()["rank_overlay"]}
