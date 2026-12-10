#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Runs the `uninit/contract-model` fixtures with one build of Kani and appends one row per harness
# to `build/contract-model/status.tsv`; used by `.github/workflows/uninit-contract-model.yml`.
# `diag`: the build at the head of the branch, in the workspace root. `main`: the build in
# `$RUNNER_TEMP/kani-main`, whose fixtures use `.expected-main` where it exists.
set -o errexit
set -o nounset
set -o pipefail

unexpected() {
  echo "UNEXPECTED: $*" >&2
  exit 2
}
KANI_BUILD=${1:?usage: uninit-contract-model-tests.sh diag|main}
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
status=0
cargo run -p compiletest --quiet -- --suite expected --mode expected \
  uninit/contract-model/ \
  --color never --force-rerun --no-fail-fast --build-base "$build" --timeout 2400 \
  > "$output/compiletest.txt" 2>&1 || status=$?
cat "$output/compiletest.txt"
printf 'contract-model %s compiletest exit=%s\n' "$KANI_BUILD" "$status"

# fixture:harness:verdict recorded in the `.expected` used for this build:expected `checks`:basis.
# `checks` is the full sorted set of the harness's properties in `<u8 as PartialOrd>::lt`
# (`lt.N`), in `<u8 as PartialEq>::eq` (`eq.N`), and of its unsupported constructs for memory
# initialization checks (`unsupported@<function>.N`), each with its status; `none` if there is no
# such property. Every other property must not fail. `predicted`: not run yet. The function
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
  # Main stops at the first call through a function pointer, in the harness, and assumes the
  # path away: the shim's barrier and the `eq` check of the frame are not reached. There is no
  # `lt` check: main's points-to analysis skips calls through function pointers.
  barrier='unsupported@call_mut.1=SUCCESS;unsupported@%s.1=FAILURE'
  fnptr=(
    "fnptr-base:fnptr_base:FAILED:eq.1=SUCCESS;$(printf "$barrier" fnptr_base):predicted"
    "fnptr-no-taken:fnptr_no_taken:FAILED:eq.1=SUCCESS;$(printf "$barrier" fnptr_no_taken):predicted"
    "fnptr-split:fnptr_split:FAILED:$(printf "$barrier" fnptr_split):predicted"
    "fnptr-contract-ref:fnptr_contract_ref:FAILED:$(printf "$barrier" fnptr_contract_ref):predicted"
  )
fi
test_out() {
  printf '%s/uninit/contract-model/%s/%s.%s\n' "$build" "$1" "$1" "$2"
}
for entry in "${common[@]}" "${fnptr[@]}"; do
  IFS=: read -r fixture harness recorded expected_checks basis <<< "$entry"
  grep -qF "test [expected] expected/uninit/contract-model/$fixture.rs ... " \
    "$output/compiletest.txt" || unexpected "$fixture did not run"
  test -s "$(test_out "$fixture" out)" || unexpected "missing output of $fixture"
  cp "$(test_out "$fixture" out)" "$output/$fixture.out"
  if [[ -f "$(test_out "$fixture" err)" ]]; then
    cp "$(test_out "$fixture" err)" "$output/$fixture.err"
  fi
done

# One section file per harness, from its `Checking harness` line to the next one.
# Files rather than pipes: `grep -q` would stop reading early and fail the pipeline with
# the writer's SIGPIPE under `pipefail`.
for entry in "${common[@]}" "${fnptr[@]}"; do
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
  awk -v tracked="$output/tracked.txt" -v others="$output/others.txt" '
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
        if (function_name ~ /::call_mut$/) function_name = "call_mut"
        else sub(/.*::/, "", function_name)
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
