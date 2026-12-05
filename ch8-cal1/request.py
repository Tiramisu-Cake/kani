"""Frozen CAL2 inputs and source/trigger checks."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
FORK = "Tiramisu-Cake/kani"
REF = "refs/heads/uninit-ci/ch8-q-pilot-v1"
TRIGGER_PARENT = "467af9cb8dba0e3be78a8d7d07672a1943c4806b"
BASE = ("dab03cf510df5c35141cde49f1368b1242f5035e", "7fd542ad59723ff2beeacb9632fb0568e81b0655")
TOOL = ("9834c96ce90ff57d8495416530b080dc3d52ce25", "938e9932cb2127239afb4f093f6302652c053398")
CAL1_OVERLAY = ("080a0104159fd04b6764a24f8538a97588f6612e", "96f95b8082983b57f203b0e3e12151552dba0f76")
OVERLAY = ("043a1f19f9d36eb1666979f97b8e7e483ab41c5e", "1361a0da67b9bd21fc7c77a941582d0fd17b9a8d")
BUNDLE_SHA256 = "747bed56fb2c137caf90dadc52802b42406840f9240dda3f58a370a33662a481"
STOCK_Z = ["function-contracts", "mem-predicates", "float-lib", "c-ffi", "loop-contracts", "quantifiers", "stubbing"]
CFG = ["kani_smallsort_cal1"]
MASK_CFG = "kani_smallsort_cal2_merge_mask"
PREFIX = "slice::sort::shared::smallsort::verify::"
PROVIDERS = [PREFIX + "cal1::cal1_provider_sort9_n12", PREFIX + "cal1::cal1_provider_merge_n25"]
DARWIN_REGISTRATION_WINDOWS = {
    "NET-U8-N08": 300, "NET-U8-N09": 300, "S13-N13": 1080, "S13-N17": 1080,
    "S13-N32-R": 1080, "MERGE-N32": 780, "NET-N25": 480, "NET-U64-N13": 720,
    "NET-U64-N32": 1080, "GEN-N16-SMALL": 720, "GEN-N16-WIDE": 720,
}
DARWIN_WINDOWS = {key: DARWIN_REGISTRATION_WINDOWS[key] for key in (
    "NET-U8-N08", "NET-U8-N09", "NET-N25", "NET-U64-N13", "MERGE-N32", "GEN-N16-SMALL",
)}
DARWIN_EXCLUDED_WINDOWS = {key: seconds for key, seconds in DARWIN_REGISTRATION_WINDOWS.items()
                           if key not in DARWIN_WINDOWS}
PAIRS = (("S13-N13-OB12", "S13-N13-OB11"), ("MERGE-N32-BELOW-OB12", "MERGE-N32-MASK-OB12"))
AB_SLOTS = frozenset(slot for pair in PAIRS for slot in pair)
WINDOWS = {
    "Linux": {"NET-U8-N08": 300, "NET-U8-N09": 300,
              PAIRS[0][0]: 1080, PAIRS[0][1]: 1080, PAIRS[1][0]: 780, PAIRS[1][1]: 780},
    "Darwin": DARWIN_WINDOWS,
}
# Canonical JSON digests bind the readable request's order, selectors, roles, covers and profile.
ROSTER_DIGESTS = {
    "Linux": "f66f814b655fa11ccbb5065fbe5aab605d03e113a99c9697b28e1402fdce4be7",
    "Darwin": "8e0fcb9a19fb83cf218ced5b1b706f1f642b9253d3b9041920ed9260f9821ca3",
}
DARWIN_EXCLUDED_DIGEST = "d3eb1e7af6ff26271aafa62c8cbead8fbd2429c96fb0a82c72192f8a91c70768"
BATCH_ROOTS = ["NET-U8-N08", "NET-U8-N09"]
MODES = {"Linux": [], "Darwin": ["batch-auto", "batch-jobs1"]}
MIB = 1024 ** 2
GIB_KIB = 1024 ** 2
LIMITS = {
    "job_seconds": 225 * 60, "setup_seconds": 45 * 60,
    "overlay_compile_seconds": 180,
    "batch_seconds": 600, "post_attestation_seconds": 120,
    "finalize_seconds": 12 * 60, "reserve_seconds": 9 * 60,
    "launch_headroom_seconds": 10, "projection_bytes": 4 * MIB, "artifact_bytes": 96 * MIB,
    "Linux": {"singletons_seconds": 72 * 60, "singleton_kib": 10 * GIB_KIB, "reserve_kib": 2 * GIB_KIB},
    "Darwin": {"singleton_kib": 11 * GIB_KIB // 2, "batch_kib": 11 * GIB_KIB // 2,
               "reserve_kib": 5 * GIB_KIB // 4, "singletons_seconds": 55 * 60,
               "discovery_kib": 7 * GIB_KIB, "setup_seconds": 65 * 60},
}
STOCK_BASELINE = {
    "organizer_run": "45173593629", "std_sha": BASE[0], "macos_partition2_job_seconds": 5128,
    "macos_partition2_verify_step_seconds": 5106, "macos_jobs1": "UNKNOWN",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def git(path, *args, deadline=None, timeout=30, strip=True):
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("checkout identity deadline exhausted")
        timeout = min(timeout, remaining)
    output = subprocess.check_output(["git", "-C", str(path), *args], text=True, timeout=timeout)
    return output.strip() if strip else output


def git_blob(path, revision, name):
    return subprocess.check_output(["git", "-C", str(path), "cat-file", "blob", f"{revision}:{name}"], timeout=30)


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else digest(source)


def digest(source):
    result = hashlib.sha256()
    for chunk in iter(lambda: source.read(MIB), b""):
        result.update(chunk)
    return result.hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def darwin_registrations(request):
    rows = {row["id"]: row for row in request["roster"]["Darwin"] + request["darwin_excluded"]}
    return [rows[key] for key in DARWIN_REGISTRATION_WINDOWS]


def roster_digest(rows):
    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def load(here=HERE, *, verify_bundle=True):
    request = read(here / "CI-REQUEST.json")
    frozen = {
        "schema": "smallsort-cal2-v1", "status": "READY_FOR_REVIEW",
        "go": "NOT_GRANTED", "proof_credit": "NONE", "fork": FORK, "ref": REF,
        "trigger_parent": TRIGGER_PARENT, "base": list(BASE), "tool": list(TOOL),
        "limits": LIMITS, "batch_roots": BATCH_ROOTS, "baseline": STOCK_BASELINE,
        "verify_z": ["unstable-options", *STOCK_Z],
        "overlay": list(OVERLAY), "cal1_overlay": list(CAL1_OVERLAY), "overlay_bundle_sha256": BUNDLE_SHA256,
        "q_pilot_source": "6518a69cbe3cd70c03cea07ae64305aeba5104fb",
        "unmeasured_providers": PROVIDERS, "n25_status": "CONDITIONAL_REPLACE",
    }
    require(set(request) == set(frozen) | {"roster", "darwin_excluded"}, "unexpected frozen request keys")
    for key, expected in frozen.items():
        require(request[key] == expected, f"frozen request mismatch for {key}")
    if verify_bundle:
        require(sha256(here / "std-overlay.bundle") == request["overlay_bundle_sha256"],
                "overlay bundle digest mismatch")
    require(set(request["roster"]) == set(WINDOWS), "unexpected roster platforms")
    for system, windows in WINDOWS.items():
        rows = request["roster"][system]
        require(roster_digest(rows) == ROSTER_DIGESTS[system],
                f"frozen roster mismatch for {system}")
        require([(row["id"], row["seconds"]) for row in rows] == list(windows.items()) and
                sum(windows.values()) == LIMITS[system]["singletons_seconds"], "singleton budget mismatch")
    excluded = request["darwin_excluded"]
    require(roster_digest(excluded) == DARWIN_EXCLUDED_DIGEST and
            [(row["id"], row["seconds"]) for row in excluded] == list(DARWIN_EXCLUDED_WINDOWS.items()),
            "frozen Darwin exclusions mismatch")
    return request


def identity(path, expected, *, check_submodules=True, deadline=None):
    sha = git(path, "rev-parse", "HEAD", deadline=deadline)
    tree = git(path, "rev-parse", "HEAD^{tree}", deadline=deadline)
    require((sha, tree) == tuple(expected), f"checkout mismatch in {path}: {sha}/{tree}")
    require(not git(path, "branch", "--show-current", deadline=deadline), f"expected detached checkout in {path}")
    # Verify all initialized submodule indexes and HEADs, including recursive dirt.
    modules = git(path, "submodule", "status", "--recursive", deadline=deadline,
                  timeout=45, strip=False).splitlines() if check_submodules else []
    require(all(line.startswith(" ") for line in modules), f"uninitialized or drifted submodule in {path}")
    require(not git(path, "status", "--porcelain=v1", "--untracked-files=all",
                    "--ignore-submodules=none", deadline=deadline), f"dirty checkout in {path}")
    return {"commit": sha, "tree": tree, "submodules": modules, "clean": True,
            "submodules_checked": check_submodules, "path": str(path)}


def check_trigger(path=REPO, env=os.environ):
    require(env.get("GITHUB_REPOSITORY") == FORK and env.get("GITHUB_EVENT_NAME") == "push"
            and env.get("GITHUB_REF") == REF, "fork/push/exact-ref guard rejected the run")
    require(env.get("GITHUB_RUN_ATTEMPT") == "1", "CAL2 admits only the first run attempt")
    sha, *parents = git(path, "rev-list", "--parents", "-n", "1", "HEAD").split()
    event = read(Path(env["GITHUB_EVENT_PATH"]))
    require(sha == env.get("GITHUB_SHA") == event.get("after") and event.get("ref") == REF
            and event.get("deleted") is False and event.get("repository", {}).get("full_name") == FORK
            and parents == [TRIGGER_PARENT], "trigger SHA or sole commit parent mismatch")
    data = identity(path, (sha, git(path, "rev-parse", "HEAD^{tree}")), check_submodules=False)
    return data | {"parent": parents[0], "repository": FORK, "ref": REF, "event": "push",
                   "push_before": event.get("before"), "push_forced": event.get("forced"),
                   "run_id": env["GITHUB_RUN_ID"], "attempt": env["GITHUB_RUN_ATTEMPT"]}


def check_overlay_layout(std, overlay):
    """Recover the exact base blobs by removing the added opt-in items."""
    root = "library/core/src/slice/sort/shared/smallsort"
    cargo = "library/core/Cargo.toml"
    core = "library/core/src/lib.rs"
    original = {root + ".rs", root + "/verify.rs", cargo, core}
    paths = git(std, "diff", "--name-status", BASE[0], overlay).splitlines()
    additions = set()
    for line in paths:
        status, name = line.split("\t", 1)
        if status == "A" and re.fullmatch(re.escape(root) + r"/verify/cal1(?:_[a-z_]+)?\.rs", name):
            additions.add(Path(name).stem)
        else:
            require(status == "M" and name in original, f"overlay changed out-of-scope source: {line}")
    require({"cal1", "cal1_direct"}.issubset(additions), "overlay lacks a root module")
    modules = git(std, "show", f"{overlay}:{root}/verify.rs")
    pattern = r"^#\[cfg\(kani_smallsort_cal1\)\]\n(?:pub\(super\) )?mod (cal1(?:_[a-z_]+)?);\n"
    require(set(re.findall(pattern, modules, re.M)) == additions, "overlay module cfg or linkage mismatch")
    require(re.sub(pattern, "", modules, flags=re.M) == git(std, "show", f"{BASE[0]}:{root}/verify.rs"),
            "ordinary verification source changed")
    body = git(std, "show", f"{overlay}:{root}.rs")
    guarded = r"^#\[cfg_attr\(\n    all\(kani, kani_smallsort_cal1\),\n.*?^\)\]\n"
    require(re.sub(guarded, "", body, flags=re.M | re.S) == git(std, "show", f"{BASE[0]}:{root}.rs"),
            "SmallSort runtime or cfg-off attributes changed")
    manifest = git_blob(std, overlay, cargo).splitlines(keepends=True)
    for flag in [*CFG, MASK_CFG]:
        declaration = f"    'cfg({flag})',\n".encode("ascii")
        require(manifest.count(declaration) == 1, "missing or duplicate cfg lint declaration")
        manifest.remove(declaration)
    require(b"".join(manifest) == git_blob(std, BASE[0], cargo),
            "core Cargo manifest changed outside the two cfg lint declarations")
    gate = b"#![cfg_attr(all(kani, kani_smallsort_cal1), feature(fn_traits))]\n"
    updated = git_blob(std, overlay, core)
    base = git_blob(std, BASE[0], core)
    require(f"M\t{core}" in paths and updated.splitlines(keepends=True).count(gate) == 1
            and updated.replace(gate, b"", 1) == base, "core lib.rs changed outside the CAL1 fn_traits gate")
    require(git(std, "ls-tree", "--format=%(objectmode)", BASE[0], "--", core) ==
            git(std, "ls-tree", "--format=%(objectmode)", overlay, "--", core), "core lib.rs mode changed")
    observer = root + "/verify/cal1_q_merge_model.rs"
    prior = CAL1_OVERLAY[0]
    require(git(std, "diff", "--name-status", prior, overlay).splitlines() == [f"M\t{cargo}", f"M\t{observer}"],
            "CAL2 overlay changed sources outside the manifest and observer")
    old = "        let target = if len == 32 {\n"
    new = f"        let target = if len == 32 && !cfg!({MASK_CFG}) {{\n"
    before = git(std, "show", f"{prior}:{observer}", strip=False)
    require(before.count(old) == 1 and before.replace(old, new, 1) ==
            git(std, "show", f"{overlay}:{observer}", strip=False), "unexpected CAL2 observer change")
    for path in (cargo, observer):
        require(git(std, "ls-tree", "--format=%(objectmode)", prior, "--", path) ==
                git(std, "ls-tree", "--format=%(objectmode)", overlay, "--", path), f"{path} mode changed")
    return paths
