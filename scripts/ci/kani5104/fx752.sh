#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# fx752.sh OUT: points-to sets of four verify-std harnesses with array values, and of two
# fixtures of issue 5104 as controls, from the GOTO that Kani hands to CBMC.
#
# Environment:
#   KANI  the `scripts/kani` of the Kani build to use
#   VRS   a checkout of the verify-rust-std tree with the harnesses (its `library/`)
#
# Each case runs Kani with `--keep-temps --verbose`. The GOTO is the file of Kani's
# `[Kani] Running: `cbmc ...`` line for the harness, after Kani's goto-instrument passes. Its
# CBMC options are those of that line without the file, `--verbosity`, `--json-ui`, `--trace`
# and `--compact-trace`. With those options CBMC runs again on the same file:
#   OUT/CASE/points-to.txt      `--show-points-to-sets --json-ui`
#   OUT/CASE/program-only.txt.gz  `--program-only`
# fx752-scan.py reads points-to.txt (see there for what is flagged).
#
# The fixtures run in one `kani verify-std` call with the options of the verify-rust-std
# workflow (scripts/run-kani.sh: unstable features, `--no-assert-contracts`, `--exact`,
# `--output-format=terse`, `--cbmc-args --object-bits 12`), one harness at a time. The controls
# f7_min and rows_each_mut (f7.rs, rows.rs here) run as single files with the same output format
# and `--cbmc-args`; Kani's pin needs `-Z unstable-options` for `--cbmc-args` outside verify-std.
#
# OUT/cases.tsv: one line per case. OUT/scan-summary.tsv: dereferences per case (see
# fx752-scan.py). OUT/flagged.tsv: the flagged dereferences.
# Exit status 2 if a case has no GOTO, no CBMC line or no points-to output, or a control has no
# flagged dereference; otherwise 0, whatever the fixtures show.

set -u -o pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
mkdir -p "$1"
out=$(realpath "$1")
work=${FX752_WORK:-$out/work}
mkdir -p "$work"

unstable=(-Z function-contracts -Z mem-predicates -Z float-lib -Z c-ffi -Z loop-contracts
    -Z quantifiers -Z stubbing)
prefix=slice::sort::shared::smallsort::verify::
fixtures=(
    network::swap_contract_bytes16_n2
    network::swap_contract_bytes17_n2
    merge::sort4_contract_bytes16_n4
    merge::sort4_arbitrary_comparator_bytes16_n4
)

printf 'case\tharness\tverdict\tgoto\tgoto_bytes\tgoto_sha256\tpoints_to_exit\tprogram_only_exit\tcbmc_args\n' \
    > "$out/cases.tsv"
printf 'case\tdereferences\tlargest_set\tseveral\tflagged\n' > "$out/scan-summary.tsv"
: > "$out/flagged.tsv"
problems=()

# cbmc_line LOG HARNESS: Kani's CBMC command for HARNESS, the first `[Kani] Running: `cbmc`
# line after `Checking harness HARNESS...` (one harness at a time, so no thread prefix).
cbmc_line() {
    awk -v start="Checking harness $2..." '
        $0 == start {on = 1; next}
        on && /^Checking harness / {exit}
        on && index($0, "[Kani] Running: `") == 1 && $0 ~ /cbmc / {print; exit}' "$1"
}

# verdict_of LOG HARNESS: the `VERIFICATION:- ...` line after `Checking harness HARNESS...`.
verdict_of() {
    awk -v start="Checking harness $2..." '
        $0 == start {on = 1; next}
        on && /^Checking harness / {exit}
        on && /^VERIFICATION:- / {print $2; exit}' "$1"
}

# points_to CASE HARNESS LOG IDENT: run CBMC on the GOTO of HARNESS in LOG. IDENT must occur in
# the GOTO file name (it holds the mangled harness name).
points_to() {
    local case_name=$1 harness=$2 log=$3 ident=$4
    local case_out="$out/$case_name" line words word goto= skip=0 base=() seen=no
    mkdir -p "$case_out"
    line=$(cbmc_line "$log" "$harness")
    if [[ -z "$line" ]]; then
        problems+=("$case_name: no CBMC command in the Kani log")
        printf '%s\t%s\tNONE\t-\t-\t-\t-\t-\t-\n' "$case_name" "$harness" >> "$out/cases.tsv"
        return
    fi
    printf '%s\n' "$line" > "$case_out/kani-cbmc-command.txt"
    line=${line#*'Running: `'}
    line=${line%'`'}
    read -ra words <<< "$line"
    for word in "${words[@]}"; do
        if [[ "$seen" == no ]]; then
            # Environment assignments, then the program.
            [[ "$word" == cbmc || "$word" == */cbmc ]] && seen=yes
            continue
        fi
        if [[ "$word" == *'"'* ]]; then
            problems+=("$case_name: quoted word in the CBMC command")
        fi
        if ((skip > 0)); then
            skip=$((skip - 1))
            continue
        fi
        case "$word" in
            --verbosity) skip=1 ;;
            --json-ui | --trace | --compact-trace) ;;
            *.out)
                if [[ -n "$goto" ]]; then
                    problems+=("$case_name: two GOTO files in the CBMC command")
                fi
                goto=$word
                ;;
            *) base+=("$word") ;;
        esac
    done
    if [[ -z "$goto" || ! -f "$goto" ]]; then
        problems+=("$case_name: GOTO file '${goto:-}' not found")
        printf '%s\t%s\t%s\t%s\t-\t-\t-\t-\t%s\n' "$case_name" "$harness" \
            "$(verdict_of "$log" "$harness")" "${goto:-NONE}" "${base[*]}" >> "$out/cases.tsv"
        return
    fi
    if ! [[ "$(basename "$goto")" =~ ${ident}([^A-Za-z0-9_]|$) ]]; then
        problems+=("$case_name: GOTO file $(basename "$goto") does not name $ident")
    fi
    printf '%s\n' "${base[@]}" > "$case_out/cbmc-args.txt"
    gzip -c "$goto" > "$case_out/instrumented.goto.gz"

    local status_pt status_po
    {
        printf '%q ' cbmc "${base[@]}" --show-points-to-sets --json-ui "$goto"
        printf '\n'
    } > "$case_out/points-to.txt"
    timeout 3600 cbmc "${base[@]}" --show-points-to-sets --json-ui "$goto" \
        >> "$case_out/points-to.txt" 2> "$case_out/points-to.stderr.txt"
    status_pt=$?
    timeout 3600 cbmc "${base[@]}" --program-only "$goto" 2>&1 | gzip -c \
        > "$case_out/program-only.txt.gz"
    status_po=${PIPESTATUS[0]}

    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$case_name" "$harness" \
        "$(verdict_of "$log" "$harness")" "$goto" "$(stat -c %s "$goto")" \
        "$(sha256sum < "$goto" | cut -d' ' -f1)" "$status_pt" "$status_po" "${base[*]}" \
        >> "$out/cases.tsv"

    if ! grep -q '"PointsToSet"' "$case_out/points-to.txt"; then
        problems+=("$case_name: no points-to set in the CBMC output (exit $status_pt)")
    fi
    python3 -I "$dir/fx752-scan.py" "$case_name" "$case_out/points-to.txt" "$out/flagged.tsv" \
        >> "$out/scan-summary.tsv"
}

# Fixtures: one verify-std call, as in verify-rust-std's workflow.
mkdir -p "$out/fixtures"
harness_args=()
for h in "${fixtures[@]}"; do
    harness_args+=(--harness "$prefix$h")
done
status=0
(cd "$VRS" && timeout 7200 "$KANI" verify-std -Z unstable-options ./library "${unstable[@]}" \
    --no-assert-contracts "${harness_args[@]}" --exact --jobs=1 --output-format=terse \
    --keep-temps --verbose --target-dir "$work/verify-std" \
    --cbmc-args --object-bits 12) > "$out/fixtures/kani.log" 2>&1 || status=$?
printf 'kani verify-std exit=%s\n' "$status"
for h in "${fixtures[@]}"; do
    printf '::group::%s\n' "$h"
    points_to "${h#*::}" "$prefix$h" "$out/fixtures/kani.log" "${h#*::}"
    printf '::endgroup::\n'
done

# Controls: the two fixtures of issue 5104 with the same Kani and the same CBMC options.
for entry in f7:f7_min rows:rows_each_mut; do
    IFS=: read -r fixture harness <<< "$entry"
    printf '::group::control %s\n' "$harness"
    mkdir -p "$out/control-$harness"
    status=0
    (cd "$work" && RUSTFLAGS="--edition=2021" timeout 1800 "$KANI" "$dir/$fixture.rs" \
        -Z unstable-options --harness "$harness" --exact --jobs=1 --output-format=terse \
        --keep-temps --verbose \
        --target-dir "$work/control-$harness" --cbmc-args --object-bits 12) \
        > "$out/control-$harness/kani.log" 2>&1 || status=$?
    printf 'kani %s exit=%s\n' "$harness" "$status"
    points_to "control-$harness" "$harness" "$out/control-$harness/kani.log" "$harness"
    flagged=$(awk -F'\t' -v c="control-$harness" '$1 == c {print $5}' "$out/scan-summary.tsv")
    if [[ "${flagged:-0}" == 0 ]]; then
        problems+=("control $harness: no flagged dereference")
    fi
    printf '::endgroup::\n'
done

cat "$out/cases.tsv" "$out/scan-summary.tsv"
cut -f1-6 "$out/flagged.tsv"
if ((${#problems[@]} > 0)); then
    printf 'UNEXPECTED: %s\n' "${problems[@]}" >&2
    exit 2
fi
exit 0
