#!/bin/sh
# One part of the tests, for the jobs of `ci` that run side by side, and what puts the parts together.
#
#   ci-part.sh test K/N [args]      part K of the tests, into target/part/
#   ci-part.sh coverage K/N [args]  the same with coverage, as coverage.sh does it; part 1 keeps the binaries
#   ci-part.sh complete DIR         the parts below DIR are all tests, and each test is in one of them
#   ci-part.sh gate DIR             the gate of coverage.sh, over the profiles of all parts below DIR
#
# The arguments go to nextest's `list` and `run`.
set -eu

out=target/part
target=${CARGO_TARGET_DIR:-target}

instrumented() {
    RUSTUP_TOOLCHAIN=${KIYOME_NIGHTLY:?KIYOME_NIGHTLY is set in the dev image}
    export RUSTUP_TOOLCHAIN
    env=$(cargo llvm-cov show-env --branch --sh)
    eval "$env"
    profdata=$(rustc --print target-libdir)/../bin/llvm-profdata
}

run() {
    part=$1
    shift
    mkdir -p "$out"
    cargo nextest list --workspace --locked --message-format oneline "$@" >"$out/all.txt"
    cargo nextest list --workspace --locked --message-format oneline --partition "slice:$part" "$@" >"$out/part.txt"
    # All faults at once: there is no other run that would tell of them.
    cargo nextest run --workspace --locked --no-fail-fast --partition "slice:$part" "$@"
}

all_once() {
    first=$(echo "$1"/*-1/all.txt)
    [ -s "$first" ] || { echo "no list of all tests: $first" >&2; exit 1; }
    for all in "$1"/*/all.txt; do
        cmp "$first" "$all"
    done
    LC_ALL=C sort "$first" >"$1/all"
    LC_ALL=C sort "$1"/*/part.txt >"$1/parts"
    diff "$1/all" "$1/parts" || { echo "the parts are not all tests, each once" >&2; exit 1; }
    echo "$(wc -l <"$1/all") tests in $(find "$1" -name part.txt | wc -l) parts"
}

do=$1
shift
case $do in
    test) run "$@" ;;
    coverage)
        instrumented
        run "$@"
        find "$target" -maxdepth 1 -name '*.profraw' >"$out/profiles"
        # `report` looks for files that begin like those of the tests.
        name=$(basename "${LLVM_PROFILE_FILE%%-%p*}")
        "$profdata" merge --sparse --input-files="$out/profiles" --output="$out/$name-part-${1%/*}.profraw"
        rm "$out/profiles"
        [ "${1%/*}" = 1 ] || exit 0
        # Of the binaries the report needs what the compiler wrote for it.
        (cd "$target" && find debug -type f -perm -u+x ! -name 'build[-_]script*' ! -name '*.so') >"$out/binaries"
        while read -r file; do
            objcopy -j '__llvm_cov*' -j __llvm_prf_names "$target/$file"
        done <"$out/binaries"
        # Empty: `report` tells by them where the nightly's cargo puts binaries.
        (cd "$target" && find debug/build -type d -name fingerprint) >>"$out/binaries"
        tar -C "$target" --zstd --no-recursion -cf "$out/binaries.tar.zst" -T "$out/binaries"
        rm "$out/binaries"
        ;;
    complete) all_once "$1" ;;
    gate)
        all_once "$1"
        report="$target/llvm-cov.json"
        mkdir -p "$target"
        tar -C "$target" -xf "$(echo "$1"/*-1/binaries.tar.zst)"
        cp "$1"/*/*.profraw "$target/"
        (
            instrumented
            cargo llvm-cov report --branch --json --summary-only --output-path "$report"
            cargo llvm-cov report --branch --lcov --output-path lcov.info
        )
        # The new baseline, which is written only if the gate passes, is for a commit that records it.
        cargo xtask coverage-gate --report "$report" --update-baseline
        ;;
    *) echo "ci-part.sh: unknown: $do" >&2; exit 1 ;;
esac
