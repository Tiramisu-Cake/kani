#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Runs one group of the `uninit/contract-model` fixtures with one build of Kani and appends one row
# per harness to `build/contract-model/status.tsv`; used by
# `.github/workflows/uninit-contract-model.yml`, one job per build and group. `diag`: the build at
# the head of the branch, in the workspace root. `main`: the build in `$RUNNER_TEMP/kani-main`,
# whose fixtures use `.expected-main` where it exists. The groups split the ten fixtures with a
# contract, 7 to 11 minutes and about 14 000 MiB of CBMC each in run 48498254203, into three jobs.
set -o errexit
set -o nounset
set -o pipefail

unexpected() {
  echo "UNEXPECTED: $*" >&2
  exit 2
}
usage='usage: uninit-contract-model-tests.sh diag|main item-a|item-b|fnptr'
KANI_BUILD=${1:?$usage}
GROUP=${2:?$usage}
case "$GROUP" in
  item-a) fixtures=(item-plain-val item-plain-ref item-base item-body-only item-split) ;;
  item-b) fixtures=(item-contract-ref item-contract-ref-only item-frame-ordered) ;;
  fnptr) fixtures=(fnptr-base fnptr-no-taken fnptr-split fnptr-contract-ref) ;;
  *) unexpected "unknown group $GROUP" ;;
esac
case "$KANI_BUILD" in
  diag) root="$GITHUB_WORKSPACE"; sha="$DIAG_SHA" ;;
  main) root="$RUNNER_TEMP/kani-main"; sha="$MAIN_SHA"
        export PATH="$root/scripts:$PATH" ;;
  *) unexpected "unknown build $KANI_BUILD" ;;
esac
cd "$root"
test "$(git rev-parse HEAD)" = "$(if [[ $KANI_BUILD == diag ]]; then echo "$GITHUB_SHA"; else echo "$sha"; fi)"
test "$(command -v kani)" = "$root/scripts/kani"
output="$GITHUB_WORKSPACE/build/contract-model/$sha"
sections="$output/sections"
build="$RUNNER_TEMP/contract-model-build-$KANI_BUILD"
mkdir -p "$sections" "$build"

# Memory, pressure and the largest processes every 5 s, into the log and into `sampler.txt`, so
# that a step stopped from outside still leaves the state before the stop in the log. `awk`
# rather than `head` reads all of the `ps` output (no SIGPIPE under `pipefail`).
sample() {
  set +o errexit
  while true; do
    {
      printf '%s %s %s\n' "$(date -u +%H:%M:%S)" "$KANI_BUILD" "$GROUP"
      free -m
      printf 'memory pressure: '
      cat /proc/pressure/memory 2>&1 | paste -sd ' '
      df -h "$GITHUB_WORKSPACE" "$RUNNER_TEMP" | awk 'NR > 1 {print "disk: " $0}'
      ps -eo pid,ppid,rss,etime,args --sort=-rss | awk 'NR <= 9 {print substr($0, 1, 200)}'
    } 2>&1 | sed 's/^/[sampler] /' | tee -a "$output/sampler.txt"
    sleep 5
  done
}
sample &
sampler=$!
trap 'kill "$sampler" 2> /dev/null || true' EXIT

# One test at a time: compiletest leaves `test_threads` to libtest, which takes
# `RUST_TEST_THREADS` or else the available parallelism (`tools/compiletest/src/main.rs`,
# `test_opts`); the perf job of `kani.yml` runs the same way. `--verbose` prints the
# configuration, the parallelism and each command line, and after each test the output of Kani;
# libtest captures what a test prints unless `RUST_TEST_NOCAPTURE` is set (compiletest reads it,
# `tools/compiletest/src/main.rs`, `test_opts`), so with it the output of each fixture reaches the
# log when the fixture ends rather than never for a passing test. The output goes to the log as
# it comes and to `compiletest.txt`; `tee` reads to the end, so under `pipefail` the status is
# that of compiletest. One filter per fixture of the group: libtest runs the tests whose name
# contains one of them, and `.rs` keeps `item-contract-ref` from matching `item-contract-ref-only`.
export RUST_TEST_THREADS=1
export RUST_TEST_NOCAPTURE=1
filters=()
for fixture in "${fixtures[@]}"; do
  filters+=("uninit/contract-model/$fixture.rs")
done
printf '%s build compiletest\n' "$(date -u +%H:%M:%S)"
cargo build -p compiletest --quiet
printf '%s run compiletest\n' "$(date -u +%H:%M:%S)"
status=0
cargo run -p compiletest --quiet -- --suite expected --mode expected "${filters[@]}" \
  --color never --force-rerun --no-fail-fast --build-base "$build" --timeout 2400 --verbose \
  2>&1 | tee "$output/compiletest.txt" || status=$?
printf '%s contract-model %s %s compiletest exit=%s\n' "$(date -u +%H:%M:%S)" "$KANI_BUILD" \
  "$GROUP" "$status"

# fixture:harness:verdict recorded in the `.expected` used for this build:expected `checks`:basis.
# `checks` is the full sorted set of the harness's properties in `<u8 as PartialOrd>::lt`
# (`lt.N`), in `<u8 as PartialEq>::eq` (`eq.N`), and of its unsupported constructs for memory
# initialization checks (`unsupported@<function>.N`), each with its status; `none` if there is no
# such property. `<function>` is `harness` for the harness function itself (the property name
# with or without a crate path), `call_mut` for an `FnMut::call_mut` shim, and otherwise the full
# function name as Kani prints it, so that a barrier elsewhere shows up whole. Every other property must not fail. `predicted`: not run yet. The function
# pointer fixtures differ between the builds.
lt_fail='lt.1=FAILURE;lt.2=FAILURE'
lt_ok='lt.1=SUCCESS;lt.2=SUCCESS'
common=(
  "item-base:item_base:FAILED:eq.1=FAILURE;$lt_fail:predicted"
  "item-body-only:item_body_only:FAILED:$lt_fail:predicted"
  "item-split:item_split:SUCCESSFUL:$lt_ok:predicted"
  "item-plain-val:item_plain_val:FAILED:$lt_fail:predicted"
  "item-plain-ref:item_plain_ref:SUCCESSFUL:$lt_ok:predicted"
  "item-contract-ref:item_contract_ref:FAILED:$lt_fail:predicted"
  "item-contract-ref-only:item_contract_ref_only:FAILED:$lt_fail:predicted"
  "item-frame-ordered:item_frame_ordered:FAILED:eq.1=SUCCESS;$lt_fail:predicted"
)
if [[ $KANI_BUILD == diag ]]; then
  fnptr=(
    "fnptr-base:fnptr_base:FAILED:eq.1=FAILURE;$lt_fail:predicted"
    "fnptr-no-taken:fnptr_no_taken:FAILED:eq.1=FAILURE:predicted"
    "fnptr-split:fnptr_split:SUCCESSFUL:$lt_ok:predicted"
    "fnptr-contract-ref:fnptr_contract_ref:FAILED:$lt_fail:predicted"
  )
else
  # Main stops at the first call through a function pointer, `(CMP)(..)` in the harness before
  # `exchange`, and assumes the path away: the shim's barrier and the `eq` check of the frame are
  # not reached. There is no `lt` check: main's points-to analysis skips calls through function
  # pointers.
  barrier='unsupported@call_mut.1=SUCCESS;unsupported@harness.1=FAILURE'
  fnptr=(
    "fnptr-base:fnptr_base:FAILED:eq.1=SUCCESS;$barrier:predicted"
    "fnptr-no-taken:fnptr_no_taken:FAILED:eq.1=SUCCESS;$barrier:predicted"
    "fnptr-split:fnptr_split:FAILED:$barrier:predicted"
    "fnptr-contract-ref:fnptr_contract_ref:FAILED:$barrier:predicted"
  )
fi
# The rows of this group, in the order of the group.
selected=()
for fixture in "${fixtures[@]}"; do
  for entry in "${common[@]}" "${fnptr[@]}"; do
    if [[ ${entry%%:*} == "$fixture" ]]; then
      selected+=("$entry")
    fi
  done
done
[[ ${#selected[@]} -eq ${#fixtures[@]} ]] || unexpected "group $GROUP: ${#selected[@]} rows"
test_out() {
  printf '%s/uninit/contract-model/%s/%s.%s\n' "$build" "$1" "$1" "$2"
}
# A fixture that did not run or left no output gets an empty section and the result `NONE` below,
# so the rows of the other fixtures are still written; the check after the table fails the step.
for entry in "${selected[@]}"; do
  IFS=: read -r fixture harness recorded expected_checks basis <<< "$entry"
  if ! grep -F "test [expected] expected/uninit/contract-model/$fixture.rs ... " \
    "$output/compiletest.txt" > /dev/null; then
    echo "WARNING: $fixture did not run" >&2
  fi
  if [[ -s "$(test_out "$fixture" out)" ]]; then
    cp "$(test_out "$fixture" out)" "$output/$fixture.out"
  else
    echo "WARNING: missing output of $fixture" >&2
    : > "$output/$fixture.out"
  fi
  if [[ -f "$(test_out "$fixture" err)" ]]; then
    cp "$(test_out "$fixture" err)" "$output/$fixture.err"
  fi
done

# One section file per harness, from its `Checking harness` line to the next one.
# Files rather than pipes: `grep -q` would stop reading early and fail the pipeline with
# the writer's SIGPIPE under `pipefail`.
for entry in "${selected[@]}"; do
  IFS=: read -r fixture harness recorded expected_checks basis <<< "$entry"
  section="$sections/$fixture.$harness.txt"
  awk -v start="Checking harness $harness..." '/^Checking harness /{p=($0==start)} p' \
    "$output/$fixture.out" > "$section"
  printf '::group::%s %s %s\n' "$KANI_BUILD" "$fixture" "$harness"
  cat "$section"
  printf '::endgroup::\n'
  sed -nE 's/^VERIFICATION:- (SUCCESSFUL|FAILED)$/\1/p' "$section" > "$output/result.txt"
  result=$(tr '\n' ' ' < "$output/result.txt")
  result=${result% }
  # One `key=status` line per tracked property, sorted; every other failed property goes to its
  # own file. A property is a `Check N: name` line followed by its status and description lines.
  awk -v tracked="$output/tracked.txt" -v others="$output/others.txt" -v harness="$harness" '
    function finish() {
      if (name == "") return
      key = ""
      number = name
      sub(/.*\./, "", number)
      if (name ~ /PartialOrd for u8>::lt\.safety_check\.[0-9]+$/) key = "lt." number
      else if (name ~ /PartialEq for u8>::eq\.safety_check\.[0-9]+$/) key = "eq." number
      else if (name ~ /\.unsupported_construct\.[0-9]+$/ \
               && description ~ /memory initialization checks across/) {
        function_name = name
        sub(/\.unsupported_construct\.[0-9]+$/, "", function_name)
        if (function_name == harness || substr(function_name, length(function_name) \
            - length(harness) - 1) == "::" harness) function_name = "harness"
        else if (function_name ~ /::call_mut$/) function_name = "call_mut"
        else gsub(/[;=\t]/, "_", function_name)
        key = "unsupported@" function_name "." number
      }
      if (key != "") print key "=" state > tracked
      else if (state == "FAILURE") print name > others
      name = ""
    }
    /^Check [0-9]+: / { finish(); name = $0; sub(/^Check [0-9]+: /, "", name); state = ""; description = "" }
    /^[[:space:]]+- Status: / { state = $0; sub(/.*- Status: /, "", state) }
    /^[[:space:]]+- Description: / { description = $0 }
    END { finish() }
  ' "$section"
  touch "$output/tracked.txt" "$output/others.txt"
  LC_ALL=C sort "$output/tracked.txt" > "$output/tracked.sorted.txt"
  checks=$(paste -sd ';' "$output/tracked.sorted.txt")
  others=$(paste -sd ';' "$output/others.txt")
  rm -f "$output/tracked.txt" "$output/tracked.sorted.txt" "$output/others.txt"
  if [[ "$result" == "$recorded" ]]; then match=yes; else match=no; fi
  if [[ "${checks:-none}" == "$expected_checks" ]]; then checks_match=yes; else checks_match=no; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$fixture" "$harness" "$sha" \
    "${result:-NONE}" "$recorded" "$match" "$basis" "${checks:-none}" "$expected_checks" \
    "$checks_match" "${others:-none}" >> "$GITHUB_WORKSPACE/build/contract-model/status.tsv"
done
cat "$GITHUB_WORKSPACE/build/contract-model/status.tsv"

missing=$(awk -F'\t' -v sha="$sha" \
  'NR > 1 && $3 == sha && $4 != "SUCCESSFUL" && $4 != "FAILED" {print $1 "." $2}' \
  "$GITHUB_WORKSPACE/build/contract-model/status.tsv")
[[ -z "$missing" ]] || unexpected "harnesses without a single verification result: $missing"
# Any departure from the prediction fails the job; the rows above stay in the artifact.
departed=$(awk -F'\t' -v sha="$sha" \
  'NR > 1 && $3 == sha && ($6 != "yes" || $10 != "yes" || $11 != "none") {print $1 "." $2}' \
  "$GITHUB_WORKSPACE/build/contract-model/status.tsv")
[[ -z "$departed" ]] || unexpected "harnesses that depart from the prediction: $departed"
exit "$status"
