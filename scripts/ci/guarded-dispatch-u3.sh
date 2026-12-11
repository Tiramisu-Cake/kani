#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
set -euo pipefail

root="$GITHUB_WORKSPACE"
std="$root/u3-std"
census="$root/u3-census/ch8-ub-census"
out="$RUNNER_TEMP/guarded-dispatch-u3"
work="$RUNNER_TEMP/guarded-dispatch-u3-work"
build="$std/kani_build"
report="$root/scripts/ci/guarded-dispatch-u3.py"
fixture="$root/scripts/ci/guarded-dispatch-geometry.rs"
geometry=fnptr_guarded_geometry
status=0

unset WORKER_INDEX WORKER_TOTAL KANI_JOBS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTUP_TOOLCHAIN \
    RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTFLAGS KANI_GUARDED_DISPATCH_HARNESS \
    KANI_GUARDED_DISPATCH_CENSUS
export KANI_LOG=kani_compiler::kani_middle::transform::guarded_dispatch=debug
# Capture rustc's diagnostics even when Cargo's compile succeeds.
export CARGO_TERM_VERBOSE=true

mkdir -p "$work"/{guard,observe}
export U3_CBMC_REAL
U3_CBMC_REAL=$(command -v cbmc)
cbmc_version=$("$U3_CBMC_REAL" --version)
[[ $cbmc_version =~ ^6\.11\.0([[:space:]]|$) ]]
{
    printf 'cbmc=%s\n' "$cbmc_version"
    sha256sum "$U3_CBMC_REAL"
    uname -a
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

measure() {
    local label=$1 phase=$2 harness=$3 revision=$4 selected=$5
    local dest="$out/$label" scratch="$work/$label" guard_pid run_exit=0 guard_exit=0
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
        args+=(-Z export-json --export-json "$dest/export.json" --output-into-files)
        export U3_CBMC_JSON="$scratch/cbmc.json"
        mkdir -p "$scratch/target"
        # The native result filename contains ::, which upload-artifact rejects.
        python3 -I "$census/census.py" memguard --out "$dest" --min-available-kib 1048576 \
            > "$dest/memguard.log" 2>&1 &
        guard_pid=$!
    fi
    local -a command
    if [[ $harness == "$geometry" ]]; then
        command=("$build/scripts/kani" "$fixture" -Z unstable-options -Z mem-predicates
            "${args[@]}" --cbmc-args --object-bits 12)
        export RUSTFLAGS='-Zmir-opt-level=0'
    else
        command=("$std/scripts/run-kani.sh" --path "$std" --kani-args "${args[@]}")
    fi
    export KANI_TOML_FILE="$work/kani.toml"
    {
        printf 'kani=%s\nstd=%s\nharness=%s\nphase=%s\nselector=%s\ncensus=%s\n' \
            "$revision" "$STD_SHA" "$harness" "$phase" "${KANI_GUARDED_DISPATCH_HARNESS:-}" \
            "${KANI_GUARDED_DISPATCH_CENSUS:-}"
        printf 'argv='
        printf '%q ' "${command[@]}"
        printf '\n'
    } > "$dest/invocation.txt"
    PATH="$work/guard:$work/observe:$PATH" "${command[@]}" \
        > "$dest/stdout.txt" 2> "$dest/stderr.txt" || run_exit=$?
    printf '%s\n' "$run_exit" > "$dest/run.exit"
    unset RUSTFLAGS KANI_GUARDED_DISPATCH_CENSUS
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
    python3 -I "$report" "$dest" "$scratch" "$phase" "$harness" "$revision" "$selected" \
        || status=1
    rm -rf -- "$scratch"
}

flow=${U3_FLOW:-first-row}
if [[ $flow != first-row ]]; then
    # A later admission step (ubchecks, offset, ...): probe the row on HEAD unconditionally,
    # solve on HEAD and on B only after an admission. Earlier runs measured the prototype and
    # the previous steps; the arms carry the flow name. The census probe lists every refusal
    # left on HEAD.
    [[ $flow =~ ^[a-z0-9]+$ ]]
    build_kani "$flow" "$GITHUB_SHA"
    measure "$flow-probe" probe "$U3_HARNESS" "$GITHUB_SHA" yes
    measure "$flow-census" probe "$U3_HARNESS" "$GITHUB_SHA" census
    solve_b=no
    if [[ $(cat "$out/$flow-probe/admission" 2>/dev/null || true) == admitted ]]; then
        measure "$flow-solve" solve "$U3_HARNESS" "$GITHUB_SHA" yes
        solve_b=yes
    fi
    build_kani B "$B_SHA"
    measure B-probe probe "$U3_HARNESS" "$B_SHA" no
    if [[ $solve_b == yes ]]; then
        measure B-solve solve "$U3_HARNESS" "$B_SHA" no
    fi
    exit "$status"
fi

# The original planner is always measured before any solver work.
build_kani prototype "$PROTO_SHA"
measure prototype-probe probe "$U3_HARNESS" "$PROTO_SHA" yes
prototype=unavailable
if [[ -f $out/prototype-probe/admission ]]; then
    prototype=$(cat "$out/prototype-probe/admission")
fi
solve_b=no
if [[ $prototype == admitted ]]; then
    measure prototype-solve solve "$U3_HARNESS" "$PROTO_SHA" yes
    solve_b=yes
fi

if [[ -f $fixture ]]; then
    measure geometry-prototype probe "$geometry" "$PROTO_SHA" yes
    build_kani pointer-object "$GITHUB_SHA"
    if [[ $prototype == pointer-object ]]; then
        measure pointer-object-probe probe "$U3_HARNESS" "$GITHUB_SHA" yes
    fi
    measure geometry-pointer-object solve "$geometry" "$GITHUB_SHA" yes
    if [[ $(cat "$out/geometry-prototype/admission" 2>/dev/null || true) == pointer-object &&
         -f $out/geometry-pointer-object/complete ]]; then
        if [[ $(cat "$out/pointer-object-probe/admission" 2>/dev/null || true) == admitted ]]; then
            measure pointer-object-solve solve "$U3_HARNESS" "$GITHUB_SHA" yes
            solve_b=yes
        fi
    else
        echo 'PointerObject geometry control did not distinguish the two planners' >&2
        status=1
    fi
fi

build_kani B "$B_SHA"
measure B-probe probe "$U3_HARNESS" "$B_SHA" no
if [[ $solve_b == yes ]]; then
    measure B-solve solve "$U3_HARNESS" "$B_SHA" no
fi
exit "$status"
