#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Runs the `uninit/contract-model` fixtures with one build of Kani and appends one row per harness
# to `build/contract-model/status.tsv`; used by `.github/workflows/uninit-contract-model.yml`.
# `diag`: the build at the head of the branch, in the workspace root. `main`: the build in
# `kani-main`, whose fixtures use `.expected-main` where it exists.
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
  main) root="$GITHUB_WORKSPACE/kani-main"; sha="$MAIN_SHA"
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

# fixture:harness:verdict recorded in the `.expected` used for this build:basis.
# `predicted`: not run yet. The function pointer fixtures differ between the builds.
common=(
  item-base:item_base:FAILED:predicted
  item-body-only:item_body_only:FAILED:predicted
  item-split:item_split:SUCCESSFUL:predicted
  item-plain-val:item_plain_val:FAILED:predicted
  item-plain-ref:item_plain_ref:SUCCESSFUL:predicted
  item-contract-ref:item_contract_ref:FAILED:predicted
  item-frame-ordered:item_frame_ordered:FAILED:predicted
)
if [[ $KANI_BUILD == diag ]]; then
  fnptr=(
    fnptr-base:fnptr_base:FAILED:predicted
    fnptr-no-taken:fnptr_no_taken:FAILED:predicted
    fnptr-split:fnptr_split:SUCCESSFUL:predicted
    fnptr-contract-ref:fnptr_contract_ref:FAILED:predicted
  )
else
  fnptr=(
    fnptr-base:fnptr_base:FAILED:predicted
    fnptr-no-taken:fnptr_no_taken:FAILED:predicted
    fnptr-split:fnptr_split:FAILED:predicted
    fnptr-contract-ref:fnptr_contract_ref:FAILED:predicted
  )
fi
test_out() {
  printf '%s/uninit/contract-model/%s/%s.%s\n' "$build" "$1" "$1" "$2"
}
for entry in "${common[@]}" "${fnptr[@]}"; do
  IFS=: read -r fixture harness recorded basis <<< "$entry"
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
  IFS=: read -r fixture harness recorded basis <<< "$entry"
  section="$sections/$fixture.$harness.txt"
  awk -v start="Checking harness $harness..." '/^Checking harness /{p=($0==start)} p' \
    "$output/$fixture.out" > "$section"
  printf '::group::%s %s %s\n' "$KANI_BUILD" "$fixture" "$harness"
  cat "$section"
  printf '::endgroup::\n'
  sed -nE 's/^VERIFICATION:- (SUCCESSFUL|FAILED)$/\1/p' "$section" > "$output/result.txt"
  result=$(tr '\n' ' ' < "$output/result.txt")
  result=${result% }
  awk '
    /^Check [0-9]+: / {
      name = ""
      if ($0 ~ /PartialOrd for u8>::lt\.safety_check\.[0-9]+$/) name = "lt"
      else if ($0 ~ /PartialEq for u8>::eq\.safety_check\.[0-9]+$/) name = "eq"
      else if ($0 ~ /\.unsupported_construct\.[0-9]+$/) name = "unsupported"
      number = $0
      sub(/.*\./, "", number)
      next
    }
    /- Status: / && name != "" {
      state = $0
      sub(/.*- Status: /, "", state)
      printf "%s%s.%s=%s", separator, name, number, state
      separator = ";"
      name = ""
    }
  ' "$section" > "$output/checks.txt"
  checks=$(cat "$output/checks.txt")
  if [[ "$result" == "$recorded" ]]; then match=yes; else match=no; fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$fixture" "$harness" "$sha" \
    "${result:-NONE}" "$recorded" "$match" "$basis" "${checks:-none}" \
    >> "$GITHUB_WORKSPACE/build/contract-model/status.tsv"
done
cat "$GITHUB_WORKSPACE/build/contract-model/status.tsv"

missing=$(awk -F'\t' -v sha="$sha" \
  'NR > 1 && $3 == sha && $4 != "SUCCESSFUL" && $4 != "FAILED" {print $1 "." $2}' \
  "$GITHUB_WORKSPACE/build/contract-model/status.tsv")
[[ -z "$missing" ]] || unexpected "harnesses without a single verification result: $missing"
exit "$status"
