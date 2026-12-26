#!/usr/bin/env bats
# Tests for devenv/scripts/mutants.sh (COV-8). cargo is a stub: `cargo mutants` ends with $STATUS.

SCRIPT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)/devenv/scripts/mutants.sh"

bats_require_minimum_version 1.5.0

setup() {
    cd "$BATS_TEST_TMPDIR" || return 1
    mkdir -p bin crates/a/src
    printf '[crates.a]\n' >coverage.toml
    echo 'fn a() {}' >crates/a/src/lib.rs
    cat >bin/cargo <<'EOF'
#!/bin/sh
echo "$@" >>cargo.log
[ "$1" != mutants ] || exit "${STATUS:-0}"
EOF
    chmod +x bin/cargo
    export PATH="$PWD/bin:$PATH"
}

# req: COV-8
@test "the score is checked, also when mutants survive" {
    STATUS=2 run "$SCRIPT" --jobs 2
    [ "$status" -eq 0 ]
    grep -qx 'mutants --package a --output . --jobs 2' cargo.log
    grep -q '^xtask mutation-score .*--min 85$' cargo.log
}

# req: COV-8
@test "one shard has no score of its own, but fails when it breaks" {
    STATUS=2 run "$SCRIPT" --shard 0/14 --sharding round-robin
    [ "$status" -eq 0 ]
    run ! grep mutation-score cargo.log
    STATUS=4 run "$SCRIPT" --shard 0/14
    [ "$status" -eq 4 ]
}
