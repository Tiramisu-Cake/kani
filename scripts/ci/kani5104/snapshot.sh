#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Stage snapshots of the fixtures of issue 5104.
#
# usage: snapshot.sh rust FIXTURE.rs HARNESS OUT
#        snapshot.sh c FIXTURE.c OUT CBMC_ARGS_FILE
#
# rust mode writes to OUT:
#   mir/*.mir                  MIR of the compiled items: `*.kani.mir` is the body Kani codegens
#                              (after its transformations), any other `*.mir` is rustc's output
#   stage0-kani.goto           GOTO from Kani, linked, before goto-instrument (`--only-codegen`)
#   stage1-instrumented.goto   the model after goto-instrument, as Kani hands it to CBMC
#   stageN.functions.txt       `goto-instrument --show-goto-functions` of stage 0 and 1
#   stageN.c                   `goto-instrument --dump-c` of stage 0 and 1
#   stageN.validate.txt        `goto-instrument --validate-goto-model` of stage 0 and 1
#   symtab.{symbols,functions}.diff
#                              when the symbol tables of the two compilations differ in bytes:
#                              the diff of their `--show-symbol-table` and `--show-goto-functions`
#                              with each target directory replaced by TARGET
#   stage2-cbmc.functions.txt  the program after CBMC's own processing, with Kani's CBMC options
#   stage3-ssa.txt             the symex equation (`--program-only`), with Kani's CBMC options.
#                              CBMC prints it after `postprocess_equation`, so with
#                              `--slice-formula` the sliced steps show as `(sliced)`
#   stage3-ssa-noslice.txt     the same without `--slice-formula` (CBMC's simple slicer only)
#   stage3-byte-ops*.txt       the byte operations of the equation (`--show-byte-ops`), both ways
#   kani.log                   `--verbose --output-format old --cbmc-args --trace`: the commands
#                              Kani ran and the full CBMC trace of each failed property
#   cbmc-args.txt              Kani's CBMC options without the input file, `--trace` and
#                              `--verbosity`, one per line; empty if none were found
#   toggles/NAME.txt           a direct CBMC run of stage 1 with one change to Kani's options
#   toggles.tsv                one line per toggle, see `toggle`
#   summary.tsv                key and value of each step: exit status, file count, sha256,
#                              verdicts
# c mode compiles the C file with goto-cc and runs CBMC with CBMC's defaults and with the options
# in CBMC_ARGS_FILE, and writes the same kind of files.
#
# Verdicts. The old output format gives the raw results of CBMC, and Kani's reachability checks
# are `assert(false)` properties of class `reachability_check` that fail whenever their property
# is reachable, so the raw CBMC verdict of every Kani harness is FAILED. `raw` is that verdict.
# `verdict` is the one Kani reports: FAILED if a property of a class other than
# `reachability_check` and `cover` fails, UNKNOWN if none fails but such a property is UNKNOWN,
# ERROR or NOT CHECKED, SUCCESSFUL otherwise, and NONE if CBMC printed no verdict. It is
# PARSE_ERROR if CBMC printed a verdict but no property result line could be read, or a raw
# FAILED verdict with no failed property among the lines read: the format is not the expected one.
#
# Work files go to $KANI5104_WORK (default OUT/work). No step stops the script: each records its
# exit status in summary.tsv, and the caller decides what is unexpected.

set -o nounset
set -o pipefail

record() {
    printf '%s\t%s\n' "$1" "$2" >> "$summary"
}

# results LOG: one line per property result of a CBMC log in the text output format, with the
# class, the status and `[id] description`. A property id is `function.class.counter` or
# `class.counter`; function names can contain dots, classes cannot.
results() {
    local statuses='SUCCESS|FAILURE|UNKNOWN|UNREACHABLE|ERROR|NOT CHECKED'
    sed -nE "s/^(\[[^]]*\]) (.*): ($statuses)\$/\1\t\3\t\2/p" "$1" | awk -F'\t' '{
            id = substr($1, 2, length($1) - 2)
            n = split(id, part, ".")
            class = (n >= 2) ? part[n - 1] : id
            print class "\t" $2 "\t" $1 " " $3
        }'
}

# assess LOG: set `raw`, `verdict`, `failed`, `unreached` and `covers` from a CBMC log, as the
# header describes. `failed`: the failed properties that count. `unreached`: the reachability
# checks that did not fail, i.e. properties CBMC found unreachable. `covers`: each cover with
# SATISFIED (its property failed) or UNSATISFIED.
assess() {
    local log=$1 lines undecided count any_failure
    raw=$(sed -nE 's/^VERIFICATION (SUCCESSFUL|FAILED)$/\1/p' "$log" | paste -sd ' ')
    raw=${raw:-NONE}
    lines=$(results "$log")
    count=$(grep -c . <<< "$lines")
    any_failure=$(awk -F'\t' '$2 == "FAILURE" {print "yes"; exit}' <<< "$lines")
    failed=$(awk -F'\t' '$1 != "reachability_check" && $1 != "cover" && $2 == "FAILURE" {
        print $3}' <<< "$lines" | paste -sd ';')
    undecided=$(awk -F'\t' '$1 != "reachability_check" && $1 != "cover" &&
        ($2 == "UNKNOWN" || $2 == "ERROR" || $2 == "NOT CHECKED") {print $3}' <<< "$lines")
    unreached=$(awk -F'\t' '$1 == "reachability_check" && $2 != "FAILURE" {print $3}' \
        <<< "$lines" | paste -sd ';')
    covers=$(awk -F'\t' '$1 == "cover" {
        print $3 "=" ($2 == "FAILURE" ? "SATISFIED" : "UNSATISFIED")}' <<< "$lines" |
        paste -sd ';')
    if [[ "$raw" == NONE ]]; then
        verdict=NONE
    elif ((count == 0)) || [[ "$raw" == *FAILED* && -z "$any_failure" ]]; then
        verdict=PARSE_ERROR
    elif [[ -n "$failed" ]]; then
        verdict=FAILED
    elif [[ -n "$undecided" ]]; then
        verdict=UNKNOWN
    else
        verdict=SUCCESSFUL
    fi
}

# only LABEL DIR FIND-ARGS...: print the single file under DIR that matches, and record the count.
only() {
    local label=$1 dir=$2
    shift 2
    local found=()
    if [[ -d "$dir" ]]; then
        mapfile -t found < <(find "$dir" -type f "$@" | sort)
    fi
    record "files:$label" "${#found[@]}"
    if [[ ${#found[@]} -eq 1 ]]; then
        printf '%s\n' "${found[0]}"
    fi
}

# dump STAGE GOTO: the goto-instrument views of one GOTO binary.
dump() {
    local stage=$1 goto=$2
    record "sha256:$stage" "$(sha256sum < "$goto" | cut -d' ' -f1)"
    goto-instrument --show-goto-functions "$goto" > "$out/$stage.functions.txt" 2>&1
    record "exit:$stage.functions" $?
    goto-instrument --dump-c "$goto" "$out/$stage.c" > "$out/$stage.dump-c.log" 2>&1
    record "exit:$stage.dump-c" $?
    goto-instrument --validate-goto-model "$goto" "$work/$stage.validated.goto" \
        > "$out/$stage.validate.txt" 2>&1
    record "exit:$stage.validate" $?
}

# compare_symtabs SYMTAB0 TARGET0 SYMTAB1 TARGET1: compare the symbol tables of the two
# compilations. `bytes` if the files are equal. Otherwise each is linked alone with goto-cc, its
# target directory is replaced by TARGET in `--show-symbol-table` and `--show-goto-functions`, and
# the two are diffed: `views` if both diffs are empty, `differs` if not.
compare_symtabs() {
    if [[ -z "$1" || -z "$3" ]]; then
        record symtab-same missing
        return
    fi
    if cmp -s "$1" "$3"; then
        record symtab-same bytes
        return
    fi
    local side symtab target view status same=yes
    for side in 0 1; do
        if ((side == 0)); then
            symtab=$1 target=$2
        else
            symtab=$3 target=$4
        fi
        goto-cc "$symtab" -o "$work/symtab$side.goto" > "$out/symtab$side.goto-cc.log" 2>&1
        record "exit:symtab$side.goto-cc" $?
        for view in symbols functions; do
            if [[ "$view" == symbols ]]; then
                goto-instrument --show-symbol-table "$work/symtab$side.goto" 2>&1
            else
                goto-instrument --show-goto-functions "$work/symtab$side.goto" 2>&1
            fi | sed "s#$target#TARGET#g" > "$work/symtab$side.$view.txt"
        done
    done
    for view in symbols functions; do
        diff -u "$work/symtab0.$view.txt" "$work/symtab1.$view.txt" > "$out/symtab.$view.diff"
        status=$?
        record "symtab-diff-lines:$view" "$(wc -l < "$out/symtab.$view.diff")"
        if ((status != 0)); then
            same=no
        fi
    done
    if [[ "$same" == yes ]]; then
        record symtab-same views
    else
        record symtab-same differs
    fi
}

# minus OPTION COUNT: set `args` to `base` without OPTION and the COUNT words after it.
minus() {
    local option=$1 count=$2 skip=0 word
    args=()
    for word in "${base[@]}"; do
        if ((skip > 0)); then
            skip=$((skip - 1))
            continue
        fi
        if [[ "$word" == "$option" ]]; then
            skip=$count
            continue
        fi
        args+=("$word")
    done
}

# toggle NAME EXTRA...: run CBMC on `input` with `args`, EXTRA, `trace` and Kani's verbosity, and
# add a line to toggles.tsv: case, toggle, exit status, raw, verdict, failed, unreached, and the
# solver line of the log (`Solving with …`, else `Passing problem to …`).
toggle() {
    local name=$1
    shift
    local log="$out/toggles/$name.txt" status solver
    local command=(cbmc "${args[@]}" "$@" "$trace" --verbosity 9 "$input")
    {
        printf '%q ' "${command[@]}"
        printf '\n'
    } > "$log"
    timeout 900 "${command[@]}" >> "$log" 2>&1
    status=$?
    assess "$log"
    solver=$(grep -m1 '^Solving with ' "$log" || grep -m1 '^Passing problem to ' "$log")
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$case_name" "$name" "$status" "$raw" "$verdict" \
        "$failed" "$unreached" "$solver" >> "$out/toggles.tsv"
}

# The toggles: each changes one thing in Kani's CBMC options. They are chosen to separate the
# dereference of a pointer with several targets, field sensitivity, the simplifier and constant
# propagation in symex, and the array encoding and solver after symex. `kani` repeats Kani's
# command with the full trace; the others keep a compact trace.
toggles() {
    args=("${base[@]}")
    trace=--trace
    toggle kani
    trace=--compact-trace
    minus --slice-formula 0
    toggle no-slice-formula
    args=("${base[@]}")
    toggle no-simplify --no-simplify
    toggle no-propagation --no-propagation
    toggle no-simplify-no-propagation --no-simplify --no-propagation
    toggle no-array-field-sensitivity --no-array-field-sensitivity
    toggle symex-cache-dereferences --symex-cache-dereferences
    toggle paths-lifo --paths lifo
    toggle arrays-uf-always --arrays-uf-always
    toggle arrays-uf-never --arrays-uf-never
    toggle refine-arrays --refine-arrays
    toggle validate --validate-goto-model --validate-ssa-equation
    # Without `--sat-solver`: the SAT solver CBMC was built with as its default. The solver
    # column of toggles.tsv names it.
    minus --sat-solver 1
    toggle default-sat-solver
    toggle z3 --z3
    minus --object-bits 1
    toggle object-bits-32 --object-bits 32
}

# cbmc_views: CBMC's processed program and the symex equation of `input` with Kani's options, and
# the equation again without `--slice-formula`.
cbmc_views() {
    cbmc "${base[@]}" --show-goto-functions "$input" > "$out/stage2-cbmc.functions.txt" 2>&1
    record exit:stage2.functions $?
    cbmc "${base[@]}" --program-only "$input" > "$out/stage3-ssa.txt" 2>&1
    record exit:stage3.ssa $?
    cbmc "${base[@]}" --show-byte-ops "$input" > "$out/stage3-byte-ops.txt" 2>&1
    record exit:stage3.byte-ops $?
    minus --slice-formula 0
    cbmc "${args[@]}" --program-only "$input" > "$out/stage3-ssa-noslice.txt" 2>&1
    record exit:stage3.ssa-noslice $?
    cbmc "${args[@]}" --show-byte-ops "$input" > "$out/stage3-byte-ops-noslice.txt" 2>&1
    record exit:stage3.byte-ops-noslice $?
}

rust_mode() {
    local fixture harness
    fixture=$(realpath "$1")
    harness=$2
    case_name=$harness
    local codegen="$work/codegen" verify="$work/verify"
    rm -rf "$codegen" "$verify"

    # The edition of the crates in the reports, and a MIR dump. Both runs use the same flags, so
    # they compile the same model; `symtab-same` in summary.tsv checks that.
    export RUSTFLAGS="--edition=2021 --emit mir"

    timeout 1200 kani "$fixture" --harness "$harness" --exact --target-dir "$codegen" \
        --keep-temps --only-codegen > "$out/codegen.log" 2>&1
    record exit:codegen $?

    mkdir -p "$out/mir"
    find "$codegen" -type f -name '*.mir' -exec cp -t "$out/mir" {} +
    record files:mir "$(find "$out/mir" -type f | wc -l)"

    local symtab0 goto0
    symtab0=$(only symtab0 "$codegen" -name '*.symtab.out')
    goto0=$(only goto0 "$codegen" -name '*.out' ! -name '*.symtab.out')
    if [[ -n "$goto0" ]]; then
        cp "$goto0" "$out/stage0-kani.goto"
        dump stage0 "$out/stage0-kani.goto"
    fi

    timeout 1200 kani "$fixture" --harness "$harness" --exact --target-dir "$verify" \
        --keep-temps --verbose -Z unstable-options --output-format old --cbmc-args --trace \
        > "$out/kani.log" 2>&1
    record exit:kani $?
    assess "$out/kani.log"
    record raw:kani "$raw"
    record verdict:kani "$verdict"
    record failed:kani "$failed"
    record unreached:kani "$unreached"
    record covers:kani "$covers"

    local symtab1 goto1
    symtab1=$(only symtab1 "$verify" -name '*.symtab.out')
    compare_symtabs "$symtab0" "$(realpath "$codegen")" "$symtab1" "$(realpath "$verify")"
    goto1=$(only goto1 "$verify" -name '*.out' ! -name '*.symtab.out')
    if [[ -z "$goto1" ]]; then
        return
    fi
    cp "$goto1" "$out/stage1-instrumented.goto"
    dump stage1 "$out/stage1-instrumented.goto"
    input="$out/stage1-instrumented.goto"

    # Kani's CBMC command, as `--verbose` printed it, without the input file, `--trace` and
    # `--verbosity`. Kani quotes no argument here: none of them has a space.
    local line word skip=0 words=()
    line=$(grep -m1 -E '^\[Kani\] Running: `cbmc ' "$out/kani.log")
    line=${line#'[Kani] Running: `cbmc '}
    line=${line%'`'}
    read -ra words <<< "$line"
    base=()
    for word in "${words[@]}"; do
        if ((skip > 0)); then
            skip=$((skip - 1))
            continue
        fi
        case "$word" in
            --trace) ;;
            --verbosity) skip=1 ;;
            *.out) ;;
            *) base+=("$word") ;;
        esac
    done
    record cbmc-args-count "${#base[@]}"
    if [[ ${#base[@]} -eq 0 ]]; then
        : > "$out/cbmc-args.txt"
        return
    fi
    printf '%s\n' "${base[@]}" > "$out/cbmc-args.txt"
    record cbmc-args "${base[*]}"

    cbmc_views
    toggles
}

c_mode() {
    local fixture
    fixture=$(realpath "$1")
    case_name=$(basename "$fixture")
    base=()
    if [[ -f "$2" ]]; then
        mapfile -t base < <(grep -v '^$' "$2")
    fi
    record cbmc-args-count "${#base[@]}"
    record cbmc-args "${base[*]}"

    goto-cc "$fixture" -o "$out/stage0-goto-cc.goto" > "$out/goto-cc.log" 2>&1
    record exit:goto-cc $?
    dump stage0 "$out/stage0-goto-cc.goto"
    input="$out/stage0-goto-cc.goto"

    # CBMC's defaults, as in the report of the C program.
    args=()
    trace=--trace
    toggle defaults
    if [[ ${#base[@]} -eq 0 ]]; then
        return
    fi
    cbmc_views
    toggles
}

mode=$1
shift
case "$mode" in
    rust) out=$3 ;;
    c) out=$2 ;;
    *)
        echo "usage: snapshot.sh rust FIXTURE.rs HARNESS OUT | c FIXTURE.c OUT CBMC_ARGS_FILE" >&2
        exit 2
        ;;
esac
mkdir -p "$out/toggles"
out=$(realpath "$out")
work=${KANI5104_WORK:-$out/work}
mkdir -p "$work"
summary="$out/summary.tsv"
: > "$summary"
: > "$out/toggles.tsv"
base=()
args=()
input=
case_name=
trace=--trace
raw=
verdict=
failed=
unreached=
covers=

case "$mode" in
    rust) rust_mode "$1" "$2" ;;
    c) c_mode "$1" "$3" ;;
esac
exit 0
