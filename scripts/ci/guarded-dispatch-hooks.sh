#!/usr/bin/env bash
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Controls for the pointer query hooks and the empty drop glue of closures in guarded
# dispatch. The package parent has the planner and the refusal census without these rules;
# HEAD adds them. Both run the same fixture from this checkout.
set -euo pipefail

root="$GITHUB_WORKSPACE"
out="$RUNNER_TEMP/guarded-dispatch-hooks"
work="$RUNNER_TEMP/guarded-dispatch-hooks-work"
parent_build="$RUNNER_TEMP/kani-hooks-parent"
fixture="$root/scripts/ci/guarded-dispatch-hooks.rs"
report="$root/scripts/ci/guarded-dispatch-hooks.py"
guarded=(
    hooks_object_guarded
    hooks_offset_guarded
    hooks_closure_guarded
    hooks_padding_guarded
    hooks_untracked_guarded
    hooks_closure_opaque_guarded
)

unset WORKER_INDEX WORKER_TOTAL KANI_JOBS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTUP_TOOLCHAIN \
    RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_BUILD_RUSTFLAGS KANI_GUARDED_DISPATCH_HARNESS \
    KANI_GUARDED_DISPATCH_CENSUS
export KANI_LOG=kani_compiler::kani_middle::transform::guarded_dispatch=debug
mkdir -p "$out" "$work"
{
    cbmc --version
    sha256sum "$(command -v cbmc)" "$fixture" "$report" "${BASH_SOURCE[0]}"
    uname -a
    printf 'image=%s\n' "${ImageVersion:-unknown}"
} > "$out/runner.txt"

build_kani() {
    local arm=$1 revision=$2 dir=$3
    if [[ $dir != "$root" ]]; then
        rm -rf -- "$dir"
        git init -q "$dir"
        git -C "$dir" fetch -q --depth 1 "$root" "$revision"
        git -C "$dir" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD
        GIT_LFS_SKIP_SMUDGE=1 git -C "$dir" submodule update --init --recursive --depth 1
    fi
    test "$(git -C "$dir" rev-parse HEAD)" = "$revision"
    (cd "$dir" && cargo build-dev) > "$out/$arm-build.log" 2>&1
    test -z "$(git -C "$dir" status --porcelain --untracked-files=no)"
    {
        git -C "$dir" log -1 --format='commit=%H%ntree=%T%nparent=%P'
        (cd "$dir" && rustc -vV && cargo --version)
        "$dir/scripts/kani" --version --verbose
        sha256sum "$dir"/target/kani/bin/kani-{driver,compiler}
    } > "$out/$arm-tools.txt"
}

run_fixture() {
    local label=$1 dir=$2 revision=$3 selected=$4
    shift 4
    local dest="$out/$label" run_exit=0
    mkdir -p "$dest" "$work/$label"
    unset KANI_GUARDED_DISPATCH_CENSUS
    if [[ $selected == yes || $selected == census ]]; then
        KANI_GUARDED_DISPATCH_HARNESS=$(IFS=,; printf '%s' "${guarded[*]}")
        export KANI_GUARDED_DISPATCH_HARNESS
    else
        unset KANI_GUARDED_DISPATCH_HARNESS
    fi
    if [[ $selected == census ]]; then
        export KANI_GUARDED_DISPATCH_CENSUS=1
    fi
    local -a command=("$dir/scripts/kani" "$fixture" -Z unstable-options -Z uninit-checks
        -Z mem-predicates --output-format regular
        --target-dir "$work/$label/target" "$@")
    {
        printf 'kani=%s\nselector=%s\ncensus=%s\n' "$revision" "${KANI_GUARDED_DISPATCH_HARNESS:-}" \
            "${KANI_GUARDED_DISPATCH_CENSUS:-}"
        printf 'argv='
        printf '%q ' "${command[@]}"
        printf '\n'
    } > "$dest/invocation.txt"
    RUSTFLAGS='-Zmir-opt-level=0' "${command[@]}" > "$dest/stdout.txt" 2> "$dest/stderr.txt" \
        || run_exit=$?
    printf '%s\n' "$run_exit" > "$dest/run.exit"
    unset KANI_GUARDED_DISPATCH_CENSUS
    rm -rf -- "${work:?}/$label"
}

# The parent planner decides on the same fixture before the rules exist, and its census lists
# what it refuses. No solver runs.
build_kani parent "$PARENT_SHA" "$parent_build"
run_fixture parent-probe "$parent_build" "$PARENT_SHA" yes --only-codegen
run_fixture parent-census "$parent_build" "$PARENT_SHA" census --only-codegen
rm -rf -- "$parent_build"

build_kani head "$GITHUB_SHA" "$root"
run_fixture head-candidate "$root" "$GITHUB_SHA" yes
run_fixture head-b "$root" "$GITHUB_SHA" no
# The census lists every refusal and admits nothing. No solver runs.
run_fixture head-census "$root" "$GITHUB_SHA" census --only-codegen

python3 -I "$report" "$out" "${guarded[@]}"
