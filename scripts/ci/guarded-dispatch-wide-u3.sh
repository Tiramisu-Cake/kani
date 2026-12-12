#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# One shard of the wide U3 guarded dispatch run. Every row of the shard in
# guarded-dispatch-wide-u3-rows.tsv gets, on HEAD, a planner probe; a barrier row also gets the
# refusal census and, after an admission, a solve. Then B solves the barrier rows that B has not
# solved yet. A failing row is recorded as ERROR and does not stop the shard.
set -euo pipefail

shard=${WIDE_SHARD:?}
[[ $shard =~ ^[bc][0-9]+$ ]]
root="$GITHUB_WORKSPACE"
std="$root/u3-std"
census="$root/u3-census/ch8-ub-census"
out="$RUNNER_TEMP/guarded-dispatch-wide-u3/$shard"
work="$RUNNER_TEMP/guarded-dispatch-wide-u3-work"
build="$std/kani_build"
record="$root/scripts/ci/guarded-dispatch-u3.py"
report="$root/scripts/ci/guarded-dispatch-wide-u3.py"
rows="${WIDE_ROWS:-$root/scripts/ci/guarded-dispatch-wide-u3-rows.tsv}"
# Wall limits around one Kani invocation: codegen took about 45 s in run 48805779607, and a solve
# adds at most the 600 s harness timeout.
probe_limit=1200
solve_limit=1800

unset WORKER_INDEX WORKER_TOTAL KANI_JOBS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTUP_TOOLCHAIN \
    RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTFLAGS KANI_GUARDED_DISPATCH_HARNESS \
    KANI_GUARDED_DISPATCH_CENSUS
export KANI_LOG=kani_compiler::kani_middle::transform::guarded_dispatch=debug
# Capture rustc's diagnostics even when Cargo's compile succeeds.
export CARGO_TERM_VERBOSE=true

mkdir -p "$out" "$work"/{guard,observe}
export U3_CBMC_REAL
U3_CBMC_REAL=$(command -v cbmc)
cbmc_version=$("$U3_CBMC_REAL" --version)
[[ $cbmc_version =~ ^6\.11\.0([[:space:]]|$) ]]
{
    printf 'shard=%s\ncbmc=%s\n' "$shard" "$cbmc_version"
    sha256sum "$U3_CBMC_REAL"
    uname -a
    nproc
    free -k
    printf 'image=%s\n' "${ImageVersion:-unknown}"
} > "$out/runner.txt"
install -m 0755 "$census/cbmc_wrap.py" "$work/guard/cbmc"

# The census wrapper still owns the process group and its limits. Retain CBMC's
# native JSON privately until the reporter has projected the selected results.
cat > "$work/observe/cbmc" <<'SHIM'
#!/usr/bin/env bash
set -u
if [[ $# == 1 && $1 == --version ]]; then
    exec "$U3_CBMC_REAL" "$@"
fi
if [[ ! -v U3_CBMC_JSON ]]; then
    echo 'CBMC was invoked during a codegen-only probe' >&2
    : > "$U3_CBMC_FENCE"
    exit 125
fi
if [[ -e $U3_CBMC_JSON ]]; then
    echo 'Unexpected second solver invocation' >&2
    exit 125
fi
"$U3_CBMC_REAL" "$@" | tee "$U3_CBMC_JSON"
statuses=("${PIPESTATUS[@]}")
(( statuses[1] == 0 )) || exit 74
exit "${statuses[0]}"
SHIM
chmod 0755 "$work/observe/cbmc"

build_kani() {
    local arm=$1 revision=$2
    rm -rf -- "$build"
    git init -q "$build"
    git -C "$build" fetch -q --depth 1 "$root" "$revision"
    git -C "$build" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD
    test "$(git -C "$build" rev-parse HEAD)" = "$revision"
    GIT_LFS_SKIP_SMUDGE=1 git -C "$build" submodule update --init --recursive --depth 1
    (cd "$build" && cargo build-dev --release) > "$out/$arm-build.log" 2>&1
    test -z "$(git -C "$build" status --porcelain --untracked-files=no)"
    printf 'commit = "%s"\n' "$revision" > "$work/kani.toml"
    {
        git -C "$build" log -1 --format='commit=%H%ntree=%T%nparent=%P'
        (cd "$build" && rustc -vV && cargo --version)
        "$build/scripts/kani" --version --verbose
        sha256sum "$build"/target/kani/bin/kani-{driver,compiler} "$U3_CBMC_REAL"
    } > "$out/$arm-tools.txt"
}

# measure DEST PHASE HARNESS REVISION SELECTED UNWIND: one Kani invocation and its record.
# Returns non-zero when the record rejects the invocation; DEST/summary.json then holds the error.
measure() {
    local dest=$1 phase=$2 harness=$3 revision=$4 selected=$5 unwind=$6
    local scratch="$work/scratch" guard_pid run_exit=0 guard_exit=0 limit=$probe_limit rc=0
    rm -rf -- "$scratch"
    mkdir -p "$dest" "$scratch"
    local -a args=(--verbose --harness "$harness" --exact --jobs=1 --output-format=terse
        -Z uninit-checks --harness-timeout 600s --target-dir "$scratch/target" --keep-temps)
    unset KANI_GUARDED_DISPATCH_CENSUS
    if [[ $selected == yes || $selected == census ]]; then
        export KANI_GUARDED_DISPATCH_HARNESS="$harness"
    else
        unset KANI_GUARDED_DISPATCH_HARNESS
    fi
    if [[ $selected == census ]]; then
        # Every refusal on the row's paths; the planner admits nothing.
        [[ $phase == probe ]]
        export KANI_GUARDED_DISPATCH_CENSUS=1
    fi
    export CENSUS_RSS_LOG="$dest/cbmc-rss.jsonl" U3_CBMC_FENCE="$dest/probe-used-cbmc"
    unset U3_CBMC_JSON
    if [[ $phase == probe ]]; then
        args+=(--only-codegen)
    else
        limit=$solve_limit
        args+=(-Z export-json --export-json "$dest/export.json" --output-into-files)
        export U3_CBMC_JSON="$scratch/cbmc.json"
        mkdir -p "$scratch/target"
        # The native result filename contains ::, which upload-artifact rejects.
        python3 -I "$census/census.py" memguard --out "$dest" --min-available-kib 1048576 \
            > "$dest/memguard.log" 2>&1 &
        guard_pid=$!
    fi
    local -a command=("$std/scripts/run-kani.sh" --path "$std" --kani-args "${args[@]}")
    export KANI_TOML_FILE="$work/kani.toml"
    {
        printf 'kani=%s\nstd=%s\nharness=%s\nphase=%s\nselector=%s\ncensus=%s\nunwind=%s\n' \
            "$revision" "$STD_SHA" "$harness" "$phase" "${KANI_GUARDED_DISPATCH_HARNESS:-}" \
            "${KANI_GUARDED_DISPATCH_CENSUS:-}" "$unwind"
        printf 'wall_limit_s=%s\nargv=' "$limit"
        printf '%q ' "${command[@]}"
        printf '\n'
    } > "$dest/invocation.txt"
    local start=$SECONDS
    PATH="$work/guard:$work/observe:$PATH" timeout -k 60 "$limit" "${command[@]}" \
        > "$dest/stdout.txt" 2> "$dest/stderr.txt" || run_exit=$?
    printf '%s\n' "$run_exit" > "$dest/run.exit"
    printf '%s\n' "$((SECONDS - start))" > "$dest/wall.s"
    unset KANI_GUARDED_DISPATCH_CENSUS
    if [[ $phase == solve ]]; then
        # Sweep once after Kani has reaped its child, including after a harness timeout.
        python3 -I "$census/census.py" memguard --out "$dest" --min-available-kib 1048576 --once \
            >> "$dest/memguard.log" 2>&1 || touch "$dest/memguard.dead"
        if kill -0 "$guard_pid" && kill "$guard_pid"; then
            wait "$guard_pid" || guard_exit=$?
            [[ $guard_exit == 143 ]] || touch "$dest/memguard.dead"
        else
            wait "$guard_pid" || guard_exit=$?
            printf '%s\n' "$guard_exit" > "$dest/memguard.dead"
        fi
    fi
    python3 -I "$record" "$dest" "$scratch" "$phase" "$harness" "$revision" "$selected" \
        --unwind "$unwind" > "$dest/record.log" 2>&1 || rc=$?
    cat "$dest/record.log"
    rm -rf -- "$scratch"
    return "$rc"
}

admission_of() {
    cat "$1/admission" 2>/dev/null || true
}

# The rows of this shard, checked against the whole list first.
mapfile -t shard_rows < <(python3 -I "$report" rows "$rows" "$shard")
(( ${#shard_rows[@]} > 0 ))
printf '%s\n' "${shard_rows[@]}" > "$out/rows.txt"

build_kani head "$GITHUB_SHA"
need_b=no
for line in "${shard_rows[@]}"; do
    IFS=$'\t' read -r slug row_set harness unwind b_solve _ <<< "$line"
    dir="$out/rows/$slug"
    echo "::group::HEAD $slug"
    measure "$dir/probe" probe "$harness" "$GITHUB_SHA" yes "$unwind" || true
    if [[ $row_set == barrier ]]; then
        measure "$dir/census" probe "$harness" "$GITHUB_SHA" census "$unwind" || true
        if [[ $(admission_of "$dir/probe") == admitted ]]; then
            measure "$dir/solve" solve "$harness" "$GITHUB_SHA" yes "$unwind" || true
        fi
    fi
    [[ $b_solve != yes ]] || need_b=yes
    echo '::endgroup::'
done

if [[ $need_b == yes ]]; then
    build_kani B "$B_SHA"
    for line in "${shard_rows[@]}"; do
        IFS=$'\t' read -r slug row_set harness unwind b_solve _ <<< "$line"
        if [[ $b_solve == yes ]]; then
            echo "::group::B $slug"
            measure "$out/rows/$slug/B-solve" solve "$harness" "$B_SHA" no "$unwind" || true
            echo '::endgroup::'
        fi
    done
fi

# Per-row ERROR lines do not fail the shard; a broken report does.
python3 -I "$report" shard "$rows" "$shard" "$out" "$GITHUB_SHA" "$B_SHA"
