#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Replay a fixed CBMC JSON-UI report through already-built kani-driver binaries.
# The generated report is streamed directly to each fake-cbmc stdout; no multi-GB
# intermediate report is written to disk.
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Usage: KANI5268-REVIEW-R1-MEMORY.sh BASELINE_BUILD CANDIDATE_BUILD [--fixture REPORT.json] -- [shared kani-driver arguments...]

Each build may be a built Kani repo root, its scripts/kani launcher, or a
direct kani-driver executable. Direct executables run with argv[0] set to kani.
The default report has 200 failing assertions with valid assignment/failure
traces and targets about 3.1 GB. Set KANI5268_REPORT_BYTES to a smaller value
for a lightweight smoke run. KANI5268_EXPECTED_FAILURES defaults to the
generated failure count. Set it for a supplied fixture with a different count.
Set KANI5268_OUT to choose the output directory.
Both binaries receive identical arguments and a PATH-prefixed fake cbmc.
USAGE
  exit 2
}

[[ $# -ge 4 ]] || usage
base_input=$1
candidate_input=$2
shift 2
fixture=
if [[ ${1:-} == --fixture ]]; then
  [[ $# -ge 2 ]] || usage
  fixture=$2
  shift 2
fi
[[ ${1:-} == -- ]] || usage
shift
driver_args=("$@")

resolve_build() {
  local input=$1
  if [[ -d $input ]]; then
    input=$input/target/kani/bin/kani-driver
  elif [[ $input == */scripts/kani || $input == scripts/kani ]]; then
    input=$(readlink -f "$input")
    input=${input%/scripts/kani}/target/kani/bin/kani-driver
  fi
  [[ -x $input ]] || { echo "not executable: $input" >&2; return 1; }
  readlink -f "$input"
}
base_bin=$(resolve_build "$base_input")
candidate_bin=$(resolve_build "$candidate_input")
if [[ -n $fixture && ! -r $fixture ]]; then
  echo "fixture is not readable: $fixture" >&2
  exit 2
fi
[[ -z $fixture ]] || fixture=$(readlink -f "$fixture")
export LC_ALL=C NO_COLOR=1
time_bin=${TIME_BIN:-/usr/bin/time}
if [[ ! -x $time_bin ]]; then
  time_bin=$(command -v gtime || true)
fi
[[ -n $time_bin && -x $time_bin ]] || { echo "GNU time not found; install it or set TIME_BIN" >&2; exit 2; }
time_version=$("$time_bin" --version 2>&1 | sed -n '1p')
[[ ${time_version,,} == *"gnu time"* ]] || { echo "TIME_BIN must be GNU time" >&2; exit 2; }
real_cbmc=$(command -v cbmc || true)
[[ -z $real_cbmc ]] || real_cbmc=$(readlink -f "$real_cbmc")

out=${KANI5268_OUT:-$(mktemp -d "${TMPDIR:-/tmp}/kani5268-memory.XXXXXXXX")}
mkdir -p "$out"
out=$(cd "$out" && pwd)
fake_dir=$out/fake-bin
mkdir -p "$fake_dir"

cat >"$fake_dir/cbmc" <<'PY'
#!/usr/bin/env python3
"""Fake CBMC: stream a fixture or deterministic synthetic JSON-UI."""
import hashlib
import json
import os
import sys

if "--json-ui" not in sys.argv[1:]:
    real_cbmc = os.environ["KANI5268_REAL_CBMC"]
    if real_cbmc:
        os.execv(real_cbmc, [real_cbmc, *sys.argv[1:]])
    if sys.argv[1:] == ["--version"]:
        print("6.11.0 (synthetic memory replay)")
        raise SystemExit(0)
    raise SystemExit("fake CBMC requires --json-ui for replay")

fixture = os.environ.get("KANI5268_FIXTURE")
attest_path = os.environ["KANI5268_ATTEST_FILE"]
report_hash = hashlib.sha256()
report_bytes = 0

def emit_bytes(value):
    global report_bytes
    report_hash.update(value)
    report_bytes += len(value)
    sys.stdout.buffer.write(value)

def emit(value):
    emit_bytes(value.encode("utf-8"))

def save_attestation():
    with open(attest_path, "a", encoding="ascii") as output:
        output.write(f"bytes={report_bytes} sha256={report_hash.hexdigest()}\n")

if fixture:
    with open(fixture, "rb") as source:
        while True:
            block = source.read(1024 * 1024)
            if not block:
                break
            emit_bytes(block)
    sys.stdout.buffer.flush()
    save_attestation()
    raise SystemExit(10)

failure_count = int(os.environ.get("KANI5268_FAILURES", "200"))
target_bytes = int(os.environ.get("KANI5268_REPORT_BYTES", "3100000000"))
location = {"column": "3", "file": "memory_replay.rs", "function": "harness", "line": "7"}
assignment = {
    "stepType": "assignment",
    "lhs": "goto_symex$$return_value$memory_replay",
    "sourceLocation": {**location, "function": "kani::any_raw_internal::<u8, 1_usize>"},
    "value": {"binary": "00101010", "data": "42", "width": 8},
}
def trace_item(item):
    return "\n".join("          " + line for line in json.dumps(item, indent=2).splitlines())

assignment_bytes = (trace_item(assignment) + ",\n").encode("utf-8")
failure_step = trace_item({"stepType": "failure", "sourceLocation": location})
trace_steps = int(os.environ.get("KANI5268_TRACE_STEPS", "0"))
if trace_steps == 0 and failure_count > 0:
    # Estimate steps from the serialized assignment size and target report size.
    trace_steps = max(1, target_bytes // (failure_count * len(assignment_bytes)))
if failure_count < 1 or trace_steps < 1 or target_bytes < 1:
    raise SystemExit("failure count, report size, and trace steps must be positive")

def quoted(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

emit("[\n  {\n    \"program\": \"CBMC 6.11.0 synthetic memory replay\"\n  },\n  {\n    \"result\": [\n")
for check in range(1, failure_count + 1):
    # Exact CBMC framing: six-space property delimiters and at least eight
    # spaces on every property body line. Stream traces without materializing
    # the full property or report in memory.
    emit("      {\n")
    emit("        \"description\": \"synthetic failing assertion\",\n")
    emit("        \"property\": " + quoted(f"harness.assertion.{check}") + ",\n")
    emit("        \"sourceLocation\": " + json.dumps(location) + ",\n")
    emit("        \"status\": \"FAILURE\",\n        \"trace\": [\n")
    for _ in range(trace_steps):
        emit_bytes(assignment_bytes)
    emit(failure_step)
    emit("\n        ]\n      }")
    if check < failure_count:
        emit(",\n")
    else:
        emit("\n")
emit("    ]\n  },\n  {\n    \"cProverStatus\": \"failure\"\n  }\n]\n")
sys.stdout.flush()
save_attestation()
raise SystemExit(10)
PY
chmod +x "$fake_dir/cbmc"

# Match scripts/kani: Kani expects argv[0] to be `kani` even when the measured
# target is the kani-driver executable in a separate baseline/candidate build.
cat >"$fake_dir/run-kani" <<'SH'
#!/usr/bin/env bash
set -e
driver=$1
shift
exec -a kani "$driver" "$@"
SH
chmod +x "$fake_dir/run-kani"

export KANI5268_FIXTURE=$fixture
export KANI5268_REAL_CBMC=$real_cbmc
export KANI5268_FAILURES=${KANI5268_FAILURES:-200}
export KANI5268_REPORT_BYTES=${KANI5268_REPORT_BYTES:-3100000000}
export KANI5268_TRACE_STEPS=${KANI5268_TRACE_STEPS:-0}
export PATH="$fake_dir:$PATH"

sha256() { python3 - "$1" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for block in iter(lambda: f.read(1024 * 1024), b""):
        h.update(block)
print(h.hexdigest())
PY
}

run_one() {
  local label=$1 bin=$2 rc=0
  : >"$out/$label.report-attestation"
  export KANI5268_ATTEST_FILE="$out/$label.report-attestation"
  set +e
  "$time_bin" -v -o "$out/$label.time.txt" "$fake_dir/run-kani" "$bin" "${driver_args[@]}" >"$out/$label.output.txt" 2>&1
  rc=$?
  set -e
  printf '%s\n' "$rc" >"$out/$label.exit-status"
}

run_one baseline "$base_bin"
run_one candidate "$candidate_bin"

# Normalize only ANSI control sequences and elapsed-duration fields. Preserve
# all diagnostics, summaries, check IDs, and exit codes for the byte comparison.
python3 - "$out" <<'PY'
import re
import sys
from pathlib import Path

out = Path(sys.argv[1])
for label in ("baseline", "candidate"):
    data = (out / f"{label}.output.txt").read_text(encoding="utf-8")
    data = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", data)
    data = re.sub(r"(?m)^(Verification Time: ).*$", r"\1<normalized>", data)
    (out / f"{label}.normalized.txt").write_text(data, encoding="utf-8")
PY

base_observed_sha=$(sha256 "$base_bin")
candidate_observed_sha=$(sha256 "$candidate_bin")
base_sha=${KANI5268_BASELINE_SHA256:-$base_observed_sha}
candidate_sha=${KANI5268_CANDIDATE_SHA256:-$candidate_observed_sha}
[[ $base_sha == "$base_observed_sha" ]] || { echo "baseline SHA256 does not match KANI5268_BASELINE_SHA256" >&2; exit 2; }
[[ $candidate_sha == "$candidate_observed_sha" ]] || { echo "candidate SHA256 does not match KANI5268_CANDIDATE_SHA256" >&2; exit 2; }
script_sha=$(sha256 "${BASH_SOURCE[0]}")
fixture_sha=generated
[[ -z $fixture ]] || fixture_sha=$(sha256 "$fixture")
{
  printf 'script_sha256=%s\n' "$script_sha"
  printf 'baseline_commit=%s\ncandidate_commit=%s\n' \
    "${KANI5268_BASELINE_SHA:-unspecified}" "${KANI5268_CANDIDATE_SHA:-unspecified}"
  printf 'baseline_input=%s\nbaseline_path=%s\nbaseline_sha256=%s\n' "$base_input" "$base_bin" "$base_sha"
  printf 'candidate_input=%s\ncandidate_path=%s\ncandidate_sha256=%s\n' "$candidate_input" "$candidate_bin" "$candidate_sha"
  printf 'fixture_sha256=%s\n' "$fixture_sha"
  printf 'generator_failures=%s\ngenerator_trace_steps=%s\ngenerator_target_bytes=%s\n' "$KANI5268_FAILURES" "$KANI5268_TRACE_STEPS" "$KANI5268_REPORT_BYTES"
  printf 'fake_cbmc_sha256=%s\n' "$(sha256 "$fake_dir/cbmc")"
  printf 'baseline_report_attestation='; cat "$out/baseline.report-attestation"
  printf 'candidate_report_attestation='; cat "$out/candidate.report-attestation"
  printf 'python=%s\n' "$(python3 --version 2>&1)"
  printf 'gnu_time=%s\n' "$time_version"
  printf 'driver_arg='; printf '%q ' "${driver_args[@]}"; printf '\n'
  printf 'baseline_exit_status=%s\ncandidate_exit_status=%s\n' "$(cat "$out/baseline.exit-status")" "$(cat "$out/candidate.exit-status")"
} >"$out/provenance.txt"

echo "Results: $out"
expected_failures=${KANI5268_EXPECTED_FAILURES:-$KANI5268_FAILURES}
for label in baseline candidate; do
  [[ $(cat "$out/$label.exit-status") == 1 ]] || { echo "$label Kani invocation did not exit 1" >&2; exit 1; }
  [[ $(wc -l <"$out/$label.report-attestation") == 1 ]] || { echo "$label did not replay exactly one complete report" >&2; exit 1; }
  python3 - "$out/$label.normalized.txt" "$expected_failures" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
expected = int(sys.argv[2])
actual = len(re.findall(r"(?m)^Failed Checks:", text))
if actual != expected:
    raise SystemExit(f"expected {expected} rendered failed checks, found {actual}")
if not re.search(rf"(?m)^ \*\* {expected} of {expected} failed$", text):
    raise SystemExit(f"expected failed-check summary '** {expected} of {expected} failed'")
if not re.search(r"(?m)^VERIFICATION:- FAILED\s*$", text):
    raise SystemExit("missing VERIFICATION:- FAILED")
PY
done
cmp "$out/baseline.report-attestation" "$out/candidate.report-attestation"
cmp "$out/baseline.normalized.txt" "$out/candidate.normalized.txt"
echo NORMALIZED_REPORTS_MATCH
printf 'Report stream %s\n' "$(cat "$out/baseline.report-attestation")"
base_rss=$(awk '/Maximum resident set size \(kbytes\):/ {print $NF}' "$out/baseline.time.txt")
candidate_rss=$(awk '/Maximum resident set size \(kbytes\):/ {print $NF}' "$out/candidate.time.txt")
[[ $base_rss =~ ^[1-9][0-9]*$ && $candidate_rss =~ ^[1-9][0-9]*$ ]]
printf 'GNU time maximum RSS (Kani invocation and waited children) baseline=%s KiB candidate=%s KiB\n' \
  "$base_rss" "$candidate_rss"
