#!/bin/sh
# Dev image smoke test (DEV-010): every pinned tool reports the version in devenv/tools.toml.
# Run inside the image: ./dev devenv/tests/smoke.sh
# req: DEV-002, DEV-010
set -eu

TOOLS=${1:-devenv/tools.toml}
failures=0

want() {
    sed -n "s/^$1[[:space:]]*=[[:space:]]*\"\(.*\)\"[[:space:]]*\$/\1/p" "$TOOLS"
}

check() {
    name=$1
    expected=$2
    shift 2
    actual=$("$@" 2>&1 || true)
    case $actual in
        *"$expected"*) printf 'ok    %-20s %s\n' "$name" "$expected" ;;
        *)
            printf 'FAIL  %-20s want %s, got: %s\n' "$name" "$expected" "$(printf '%s' "$actual" | head -n 1)"
            failures=$((failures + 1))
            ;;
    esac
}

check rustc "rustc $(want rust_version)" rustc --version
check toolchain-file "channel = \"$(want rust_version)\"" cat rust-toolchain.toml
check nightly "$(want rust_nightly)" rustup toolchain list
check cargo-nextest "$(want cargo_nextest)" cargo nextest --version
check cargo-llvm-cov "$(want cargo_llvm_cov)" cargo llvm-cov --version
check cargo-mutants "$(want cargo_mutants)" cargo mutants --version
check cargo-deny "$(want cargo_deny)" cargo deny --version
check cargo-audit "$(want cargo_audit)" cargo audit --version
check cargo-machete "$(want cargo_machete)" cargo machete --version
check cargo-semver-checks "$(want cargo_semver_checks)" cargo semver-checks --version
check cargo-hack "$(want cargo_hack)" cargo hack --version
check cargo-fuzz "$(want cargo_fuzz)" cargo fuzz --version
check typos "$(want typos_cli)" typos --version
check cargo-dist "$(want cargo_dist)" dist --version
check cargo-binstall "$(want cargo_binstall)" cargo binstall -V
check node "v$(want node_version)" node --version
check go "go$(want go_version) " go version
check playwright "$(want playwright_version)" npx --no-install playwright --version
check protoc "$(want protoc_version)" protoc --version
check bats "$(want bats_version)" bats --version
check shellcheck "$(want shellcheck_version)" shellcheck --version
check hadolint "$(want hadolint_version)" hadolint --version
check diff-cover "$(want diff_cover_version)" diff-cover --version

if [ "$failures" -gt 0 ]; then
    echo "smoke: $failures tool(s) do not match devenv/tools.toml" >&2
    exit 1
fi
echo "smoke: ok"
