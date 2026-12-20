#!/bin/sh
# Mutation testing on the critical crates (docs/spec/08-testing.md §3, COV-8).
# Fails if the mutation score is below 85 %. Extra arguments go to cargo-mutants.
set -eu

crates="kiyome-codec"
set -- --output . "$@"
for crate in $crates; do
    set -- --package "$crate" "$@"
done

# cargo-mutants exits 2 (missed) or 3 (timeouts) when mutants survive; the score gate decides.
# Each cargo-mutants worker needs its own build directory; the image-wide
# CARGO_TARGET_DIR would make parallel workers share (and race on) one.
status=0
env -u CARGO_TARGET_DIR cargo mutants "$@" || status=$?
case $status in
    0 | 2 | 3) ;;
    *) echo "cargo mutants failed with exit code $status" >&2; exit "$status" ;;
esac
cargo xtask mutation-score --outcomes mutants.out/outcomes.json --min 85
