#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# cbmc-repro.sh OUT: run CBMC alone, without Kani, on
# - the C programs listed in c_cases below;
# - unless RUN_GOTO=0, two GOTO binaries that Kani produced for the harnesses f7_min and
#   rows_each_mut in run 48974114787 (goto/, the stage1-instrumented.goto files of that run's
#   artifact).
# Run 48999685622 (commit 8ff6345c92) ran the other programs in repro/ and c/, and the GOTO
# binaries.
# The predictions are those for CBMC 6.11.0. With EXPECT_FIXED=1 (a CBMC with a fix for the
# false reads, such as cbmc#9388) every prediction is SUCCESS. The m_* probes have none.
#
# Each program runs with a few option sets. A verdict run adds one line to OUT/results.tsv:
# case, run, exit status, CBMC verdict line, status of the target property, status of its
# reachability check (Kani GOTO only), predicted status of the target property (`-`: none).
# Diagnostic runs (`--program-only`, `--show-points-to-sets --json-ui`) only keep their output in
# OUT/<case>/.
#
# Exit status 2 if a verdict run gives no status for its target property; otherwise 0, whatever
# the verdicts are.

set -u -o pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out=$1
mkdir -p "$out"

# The CBMC options Kani gave f7_min and rows_each_mut in run 48974114787 (cbmc-args.txt).
kani_opts=(--no-malloc-may-fail --no-undefined-shift-check --no-signed-overflow-check --nan-check
    --no-self-loops-to-assumptions --no-pointer-primitive-check --object-bits 16
    --sat-solver cadical --slice-formula)

printf 'case\trun\texit\tverdict\ttarget\treach\tpredicted\n' > "$out/results.tsv"
problems=()

# status_of LOG ID: the status of the property `[ID]` in a text CBMC log.
status_of() {
    awk -v id="[$2]" 'index($0, id) == 1 { n = split($0, f, ": "); s = f[n] } END { print s }' "$1"
}

# reach_of LOG CHECK_ID: the status of the reachability check whose description is CHECK_ID.
reach_of() {
    awk -v id="$2" '$1 ~ /\.reachability_check\.[0-9]+\]$/ {
        line = $0; n = split(line, f, ": "); st = f[n]
        sub(/: [A-Z ]+$/, "", line)
        if (substr(line, length(line) - length(id) + 1) == id) s = st
    } END { print s }' "$1"
}

# run CASE NAME INPUT TARGET REACH_ID PREDICTED OPTION...: a verdict run.
run() {
    local case_name=$1 name=$2 input=$3 target=$4 reach_id=$5 predicted=$6
    shift 6
    if [[ ${EXPECT_FIXED:-0} == 1 && "$predicted" != - ]]; then
        predicted=SUCCESS
    fi
    local log="$out/$case_name/$name.txt" status verdict target_status reach_status=-
    mkdir -p "$out/$case_name"
    local command=(cbmc "$@" "$input")
    printf '%q ' "${command[@]}" > "$log"
    printf '\n' >> "$log"
    timeout 300 "${command[@]}" >> "$log" 2>&1
    status=$?
    verdict=$(grep -m1 '^VERIFICATION ' "$log" || true)
    target_status=$(status_of "$log" "$target")
    if [[ "$reach_id" != - ]]; then
        reach_status=$(reach_of "$log" "$reach_id")
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$case_name" "$name" "$status" "${verdict:-NONE}" \
        "${target_status:-NONE}" "${reach_status:-NONE}" "$predicted" >> "$out/results.tsv"
    if [[ -z "$target_status" ]]; then
        problems+=("$case_name/$name: no status for $target (exit $status)")
    fi
}

# show CASE NAME INPUT OPTION...: a diagnostic run, output kept as is.
show() {
    local case_name=$1 name=$2 input=$3
    shift 3
    local log="$out/$case_name/$name.txt" status
    mkdir -p "$out/$case_name"
    local command=(cbmc "$@" "$input")
    printf '%q ' "${command[@]}" > "$log"
    printf '\n' >> "$log"
    timeout 300 "${command[@]}" >> "$log" 2>&1
    status=$?
    printf '%s/%s: exit %s, %s bytes\n' "$case_name" "$name" "$status" "$(wc -c < "$log")"
}

# C programs. `defaults`: CBMC's own defaults. The other runs use Kani's options, `kani` alone
# and with one change each. Predicted status of the assertion, in this order: defaults, kani,
# no-simplify, no-propagation, paths-lifo.
# name:file:predictions
c_cases=(
    f1_split_cast:repro/f1_split_cast.c:FAILURE,FAILURE,SUCCESS,SUCCESS,SUCCESS
    f1_fn_split:repro/f1_fn_split.c:FAILURE,FAILURE,SUCCESS,SUCCESS,SUCCESS
    f1_typed_offset:repro/f1_typed_offset.c:SUCCESS,SUCCESS,SUCCESS,SUCCESS,SUCCESS
    f2_rows_whole:repro/f2_rows_whole.c:FAILURE,FAILURE,FAILURE,FAILURE,FAILURE
    f2_rows_char:repro/f2_rows_char.c:FAILURE,FAILURE,FAILURE,FAILURE,FAILURE
    m_root_first:repro/m_root_first.c:-,-,-,-,-
    m_other_root:repro/m_other_root.c:-,-,-,-,-
    m_same_root:repro/m_same_root.c:-,-,-,-,-
)
for entry in "${c_cases[@]}"; do
    IFS=: read -r name file predictions <<< "$entry"
    IFS=, read -r p_defaults p_kani p_simplify p_propagation p_lifo <<< "$predictions"
    input="$dir/$file"
    printf '::group::C %s\n' "$name"
    run "$name" defaults "$input" main.assertion.1 - "$p_defaults"
    run "$name" kani "$input" main.assertion.1 - "$p_kani" "${kani_opts[@]}"
    run "$name" no-simplify "$input" main.assertion.1 - "$p_simplify" "${kani_opts[@]}" \
        --no-simplify
    run "$name" no-propagation "$input" main.assertion.1 - "$p_propagation" "${kani_opts[@]}" \
        --no-propagation
    run "$name" paths-lifo "$input" main.assertion.1 - "$p_lifo" "${kani_opts[@]}" --paths lifo
    show "$name" program-only "$input" "${kani_opts[@]}" --program-only
    show "$name" points-to "$input" "${kani_opts[@]}" --show-points-to-sets --json-ui
    show "$name" points-to-no-simplify "$input" "${kani_opts[@]}" --no-simplify \
        --show-points-to-sets --json-ui
    show "$name" points-to-no-propagation "$input" "${kani_opts[@]}" --no-propagation \
        --show-points-to-sets --json-ui
    printf '::endgroup::\n'
done

if [[ ${RUN_GOTO:-1} == 1 ]]; then
# Kani GOTO of run 48974114787, with Kani's options as in that run.
f7_input="$dir/goto/f7_min.goto"
f7_target=f7_min.assertion.1
f7_reach=KANI_CHECK_ID_f7.a5c1643602bb0600::f7_3
printf '::group::GOTO f7_min\n'
run f7_min kani "$f7_input" "$f7_target" "$f7_reach" FAILURE "${kani_opts[@]}"
run f7_min no-simplify "$f7_input" "$f7_target" "$f7_reach" SUCCESS "${kani_opts[@]}" \
    --no-simplify
run f7_min no-propagation "$f7_input" "$f7_target" "$f7_reach" SUCCESS "${kani_opts[@]}" \
    --no-propagation
show f7_min points-to "$f7_input" "${kani_opts[@]}" --show-points-to-sets --json-ui
show f7_min points-to-no-simplify "$f7_input" "${kani_opts[@]}" --no-simplify \
    --show-points-to-sets --json-ui
show f7_min points-to-no-propagation "$f7_input" "${kani_opts[@]}" --no-propagation \
    --show-points-to-sets --json-ui
printf '::endgroup::\n'

# rows_each_mut: without simplification or propagation the `each_mut` loop does not terminate in
# symex (run 48974114787: exit 124 after 10240 iterations). These runs bound it with
# `--unwind 3 --no-unwinding-assertions`; the loops of the harness run two iterations. The
# reachability check of the assertion shows whether the assertion is still reached.
rows_input="$dir/goto/rows_each_mut.goto"
rows_target=rows_each_mut.panic.9
rows_reach=KANI_CHECK_ID_rows.a91e65fc7c88dad7::rows_25
bound=(--unwind 3 --no-unwinding-assertions)
printf '::group::GOTO rows_each_mut\n'
run rows_each_mut kani "$rows_input" "$rows_target" "$rows_reach" FAILURE "${kani_opts[@]}"
run rows_each_mut kani-bounded "$rows_input" "$rows_target" "$rows_reach" FAILURE \
    "${kani_opts[@]}" "${bound[@]}"
run rows_each_mut no-simplify-bounded "$rows_input" "$rows_target" "$rows_reach" - \
    "${kani_opts[@]}" --no-simplify "${bound[@]}"
run rows_each_mut no-propagation-bounded "$rows_input" "$rows_target" "$rows_reach" - \
    "${kani_opts[@]}" --no-propagation "${bound[@]}"
run rows_each_mut no-array-field-sensitivity "$rows_input" "$rows_target" "$rows_reach" FAILURE \
    "${kani_opts[@]}" --no-array-field-sensitivity
show rows_each_mut points-to "$rows_input" "${kani_opts[@]}" --show-points-to-sets --json-ui
show rows_each_mut points-to-no-simplify-bounded "$rows_input" "${kani_opts[@]}" --no-simplify \
    "${bound[@]}" --show-points-to-sets --json-ui
printf '::endgroup::\n'
fi

cat "$out/results.tsv"
if ((${#problems[@]} > 0)); then
    printf 'UNEXPECTED: %s\n' "${problems[@]}" >&2
    exit 2
fi
exit 0
