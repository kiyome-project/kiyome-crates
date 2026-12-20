#!/bin/sh
# Coverage with gates, as in CI (docs/spec/08-testing.md §3). Run via `./dev cov`.
# Extra arguments are passed to `cargo llvm-cov nextest`.
set -eu

# shortcut: RSMAD_NIGHTLY is the name in the pre-kiyome-dev image; drop once kiyome-dev is pinned.
nightly=${KIYOME_NIGHTLY:-${RSMAD_NIGHTLY:?KIYOME_NIGHTLY is set in the dev image}}
target=${CARGO_TARGET_DIR:-target}
report="$target/llvm-cov.json"

cargo "+$nightly" llvm-cov clean --workspace
cargo "+$nightly" llvm-cov nextest --workspace --branch --no-report "$@"
cargo "+$nightly" llvm-cov report --branch --json --summary-only --output-path "$report"
cargo "+$nightly" llvm-cov report --branch --lcov --output-path lcov.info
cargo xtask coverage-gate --report "$report" ${UPDATE_BASELINE:+--update-baseline}
