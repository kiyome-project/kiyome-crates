#!/usr/bin/env bats
# Tests for the ./dev wrapper (DEV-004, DEV-010).
# podman is replaced by a stub that records its arguments, one per line.

REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
DIGEST="sha256:$(printf '%064d' 7)"

bats_require_minimum_version 1.5.0

setup() {
    WS="$BATS_TEST_TMPDIR/ws"
    mkdir -p "$WS/devenv" "$WS/ui"
    printf 'product = "x"\n' >"$WS/devenv/dev.conf"
    cp "$REPO_ROOT/dev" "$WS/dev"
    printf 'debian_image = "debian:x"\nrust_version = "1.0.0"\n# comment\ncargo_nextest = "0.1"\n' >"$WS/devenv/tools.toml"
    printf 'image = "localhost/kiyome-dev"\ndigest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"

    LOG="$BATS_TEST_TMPDIR/podman.log"
    export PODMAN="$BATS_TEST_TMPDIR/podman"
    cat >"$PODMAN" <<EOF
#!/bin/sh
printf '%s\n' "\$@" >"$LOG"
if [ "\$1 \$2" = "image inspect" ]; then echo "$DIGEST"; fi
EOF
    chmod +x "$PODMAN"
    unset CARGO_TERM_COLOR RUST_LOG RUST_BACKTRACE NEXTEST_PROFILE CARGO_BUILD_JOBS CI GITHUB_ACTIONS DEV_VOLUME_OPTS
}

logged() {
    grep -qxF -- "$1" "$LOG"
}

# req: DEV-004
@test "help prints usage and no arguments is a usage error" {
    run "$WS/dev" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"image build|pull|verify"* ]]
    [[ "$output" == *"compat-<suite> [args]"* ]]
    [[ "$output" == "Usage:"* ]]
    [[ "$output" != *"set -eu"* ]]
    run "$WS/dev"
    [ "$status" -eq 2 ]
    run "$WS/dev" --bogus
    [ "$status" -eq 1 ]
    [[ "$output" == *"unknown option: --bogus"* ]]
}

@test "runs commands in the locally pinned image as the host user" {
    run "$WS/dev" cargo build -p x
    [ "$status" -eq 0 ]
    logged run
    logged --rm
    logged --userns=keep-id
    logged "$WS:/work:Z"
    logged kiyome-cargo-registry:/opt/cargo/registry
    logged x-target:/cache/target
    logged "$(printf '%064d' 7)"
    [ "$(tail -n 5 "$LOG" | tr '\n' ' ')" = "$(printf '%064d' 7) cargo build -p x " ]
    run ! logged --privileged
}

@test "registry images are referenced by digest" {
    printf 'image = "ghcr.io/o/kiyome-dev"\ndigest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"
    run "$WS/dev" true
    [ "$status" -eq 0 ]
    logged "ghcr.io/o/kiyome-dev@$DIGEST"
}

@test "missing or malformed lock fails" {
    rm "$WS/devenv/image.lock"
    run "$WS/dev" true
    [ "$status" -eq 1 ]
    [[ "$output" == *"image.lock not found"* ]]
    printf 'image = "x"\ndigest = "sha256:short"\n' >"$WS/devenv/image.lock"
    run "$WS/dev" true
    [[ "$output" == *"must be sha256:<64 hex>"* ]]
    printf 'digest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"
    run "$WS/dev" true
    [[ "$output" == *"missing 'image'"* ]]
}

# req: DEV-007
@test "privileged mode replaces keep-id with privileged flags" {
    run "$WS/dev" --privileged cargo test
    [ "$status" -eq 0 ]
    logged --privileged
    logged --cgroupns=private
    run ! logged --userns=keep-id
}

@test "only set environment variables are passed through" {
    RUST_LOG=debug CI=true run "$WS/dev" true
    logged RUST_LOG
    logged CI
    run ! logged CARGO_TERM_COLOR
}

@test "volume options can be overridden" {
    DEV_VOLUME_OPTS="" run "$WS/dev" true
    logged "$WS:/work"
}

@test "shortcut commands" {
    run "$WS/dev" test -p foo
    [ "$(tail -n 6 "$LOG" | tr '\n' ' ')" = "cargo nextest run --workspace -p foo " ]
    run "$WS/dev" shell
    [ "$(tail -n 1 "$LOG")" = bash ]
    run "$WS/dev" cov
    [ "$(tail -n 1 "$LOG")" = devenv/scripts/coverage.sh ]
    mkdir -p "$WS/devenv/scripts"
    : >"$WS/devenv/scripts/compat-api.sh"
    run "$WS/dev" compat-api example-status
    [ "$(tail -n 2 "$LOG" | tr '\n' ' ')" = "devenv/scripts/compat-api.sh example-status " ]
    run "$WS/dev" fuzz codec
    [ "$(tail -n 1 "$LOG")" = codec ]
    logged fuzz
    # shellcheck disable=SC2016 # the container expands it
    grep -qF -- 'fuzz run --target "$(uname -m)-unknown-linux-gnu"' "$LOG"
    run "$WS/dev" fuzz
    [ "$status" -eq 1 ]
}

@test "e2e requires a Playwright config" {
    run "$WS/dev" e2e
    [ "$status" -eq 1 ]
    [[ "$output" == *"no UI E2E suite yet"* ]]
    touch "$WS/ui/playwright.config.ts"
    run "$WS/dev" e2e --headed
    [ "$status" -eq 0 ]
    logged e2e
    logged --headed
}

# req: DEV-006
@test "compose uses devenv/compose.yaml on the host podman" {
    run "$WS/dev" compose up reference
    [ "$status" -eq 0 ]
    [ "$(tr '\n' ' ' <"$LOG")" = "compose --file $WS/devenv/compose.yaml up reference " ]
}

# req: DEV-003
@test "image build passes tools.toml as build args and pins the result" {
    printf 'image = "x"\n' >"$WS/devenv/image.lock"
    run "$WS/dev" image build
    [ "$status" -eq 0 ]
    [[ "$output" == *"pinned localhost/kiyome-dev:1.0.0-local"* ]]
    grep -qx "image = \"localhost/kiyome-dev\"" "$WS/devenv/image.lock"
    grep -qx "digest = \"$DIGEST\"" "$WS/devenv/image.lock"
}

@test "image build records the build arguments" {
    # The stub log is overwritten by the final inspect call; capture the build call separately.
    cat >"$PODMAN" <<EOF
#!/bin/sh
if [ "\$1" = build ]; then printf '%s\n' "\$@" >"$LOG"; fi
if [ "\$1 \$2" = "image inspect" ]; then echo "$(printf '%064d' 7)"; fi
EOF
    run "$WS/dev" image build --no-cache
    [ "$status" -eq 0 ]
    logged DEBIAN_IMAGE=debian:x
    logged RUST_VERSION=1.0.0
    logged CARGO_NEXTEST=0.1
    logged --no-cache
    logged --format
    logged docker
    grep -qx "digest = \"$DIGEST\"" "$WS/devenv/image.lock"
}

@test "image pull and verify need a registry image" {
    run "$WS/dev" image pull
    [ "$status" -eq 1 ]
    [[ "$output" == *"pins a local build"* ]]
    run "$WS/dev" image verify
    [ "$status" -eq 1 ]

    printf 'image = "ghcr.io/o/kiyome-dev"\ndigest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"
    run "$WS/dev" image pull
    [ "$status" -eq 0 ]
    [ "$(tr '\n' ' ' <"$LOG")" = "pull ghcr.io/o/kiyome-dev@$DIGEST " ]
    run "$WS/dev" image verify
    [ "$status" -eq 0 ]
    logged verify
    logged https://token.actions.githubusercontent.com
    logged "ghcr.io/o/kiyome-dev@$DIGEST"

    run "$WS/dev" image frobnicate
    [ "$status" -eq 1 ]
}

# req: DEV-005
@test "image build and sync point the devcontainer at the pinned image" {
    mkdir -p "$WS/.devcontainer"
    printf '{\n  "name": "x",\n  "image": "old",\n  "x": 1\n}\n' >"$WS/.devcontainer/devcontainer.json"
    run "$WS/dev" image build
    [ "$status" -eq 0 ]
    grep -qx "  \"image\": \"$(printf '%064d' 7)\"," "$WS/.devcontainer/devcontainer.json"
    grep -qx '  "x": 1' "$WS/.devcontainer/devcontainer.json"

    printf 'image = "ghcr.io/o/kiyome-dev"\ndigest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"
    run "$WS/dev" image sync
    [ "$status" -eq 0 ]
    grep -qx "  \"image\": \"ghcr.io/o/kiyome-dev@$DIGEST\"," "$WS/.devcontainer/devcontainer.json"
}

@test "coverage baseline updates are passed through" {
    UPDATE_BASELINE=1 run "$WS/dev" cov
    logged UPDATE_BASELINE
}

@test "image verify passes the registry login to cosign" {
    printf 'image = "ghcr.io/o/kiyome-dev"\ndigest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"
    printf '{"auths":{}}' >"$BATS_TEST_TMPDIR/auth.json"
    REGISTRY_AUTH_FILE="$BATS_TEST_TMPDIR/auth.json" run "$WS/dev" image verify
    [ "$status" -eq 0 ]
    logged "$BATS_TEST_TMPDIR/auth.json:/cosign-auth/config.json:ro"
    logged DOCKER_CONFIG=/cosign-auth
    logged --user
    logged 0:0

    HOME="$BATS_TEST_TMPDIR/nohome" XDG_RUNTIME_DIR="" run "$WS/dev" image verify
    [ "$status" -eq 0 ]
    run ! logged DOCKER_CONFIG=/cosign-auth
}

# req: DEV-004
@test "product volumes come from dev.conf" {
    run "$WS/dev" true
    [ "$status" -eq 0 ]
    logged x-target:/cache/target
    logged x-playwright:/cache/playwright
    logged kiyome-cargo-registry:/opt/cargo/registry
    logged kiyome-cargo-git:/opt/cargo/git
}

# req: DEV-004
@test "missing dev.conf is an error" {
    rm "$WS/devenv/dev.conf"
    run "$WS/dev" true
    [ "$status" -eq 1 ]
    [[ "$output" == *"dev: devenv/dev.conf missing"* ]]
}

# req: DEV-004
@test "publishes a port when PUBLISH is set" {
    PUBLISH=8080:80 run "$WS/dev" true
    [ "$status" -eq 0 ]
    logged --publish
    logged 8080:80
}

# req: DEV-004
@test "no --publish without PUBLISH" {
    run "$WS/dev" true
    run ! logged --publish
}

# req: DEV-004
@test "joins a network when NETWORK is set" {
    NETWORK=ref_default run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --network "$LOG" | grep -qxF ref_default
}

# req: DEV-004
@test "no --network without NETWORK" {
    run "$WS/dev" true
    run ! logged --network
}

# req: DEV-004
@test "the host's DNS search domains stay out, with and without NETWORK" {
    NETWORK=ref_default run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --dns-search "$LOG" | grep -qxF .
    : >"$LOG"
    run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --dns-search "$LOG" | grep -qxF .
}

# req: DEV-004
@test "NETWORK=none has no --dns-search, which podman refuses there" {
    NETWORK=none run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --network "$LOG" | grep -qxF none
    run ! logged --dns-search
}

# req: DEV-004
@test "DNS_SEARCH sets the search domain" {
    NETWORK=ref_default DNS_SEARCH=example.test run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --dns-search "$LOG" | grep -qxF example.test
    DNS_SEARCH=other.test run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --dns-search "$LOG" | grep -qxF other.test
}

# req: DEV-004
@test "IP needs NETWORK" {
    IP=10.0.0.1 run "$WS/dev" true
    [ "$status" -eq 2 ]
    [[ "$output" == *"IP= needs NETWORK="* ]]
    DNS_SEARCH=example.test IP=10.0.0.1 run "$WS/dev" true
    [ "$status" -eq 2 ]
}

# req: DEV-004
@test "MEMORY limits the memory, without swap" {
    MEMORY=8g run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --memory "$LOG" | grep -qxF 8g
    grep -xF -A1 -- --memory-swap "$LOG" | grep -qxF 8g
    : >"$LOG"
    run "$WS/dev" true
    run ! logged --memory
}

# req: DEV-004
@test "CPUS limits the CPU time" {
    CPUS=4 run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --cpus "$LOG" | grep -qxF 4
    : >"$LOG"
    run "$WS/dev" true
    run ! logged --cpus
}

# req: DEV-004
@test "a container gives way when the CPU is busy, but not in CI" {
    run "$WS/dev" true
    [ "$status" -eq 0 ]
    grep -xF -A1 -- --cpu-shares "$LOG" | grep -qxF 128
    : >"$LOG"
    CI=true run "$WS/dev" true
    [ "$status" -eq 0 ]
    run ! logged --cpu-shares
}

@test "image verify pins the signer to the protected ref and cosign to a digest" {
    printf 'image = "ghcr.io/o/kiyome-dev"\ndigest = "%s"\n' "$DIGEST" >"$WS/devenv/image.lock"
    run "$WS/dev" image verify
    [ "$status" -eq 0 ]
    logged '^https://github.com/kiyome-project/kiyome-crates/\.github/workflows/dev-image\.yml@refs/heads/main$'
    grep -qE '^ghcr\.io/sigstore/cosign/cosign:v[0-9.]+@sha256:[0-9a-f]{64}$' "$LOG"
}

# req: DEV-004
@test "the advisory database lives in a writable named volume" {
    run "$WS/dev" true
    [ "$status" -eq 0 ]
    logged kiyome-cargo-advisory-dbs:/opt/cargo/advisory-dbs:U
}

@test "compat suites need an existing script and a plain name" {
    run "$WS/dev" compat-nope
    [ "$status" -eq 1 ]
    [[ "$output" == *"no devenv/scripts/compat-nope.sh in this repository"* ]]
    run "$WS/dev" "compat-../x"
    [ "$status" -eq 1 ]
    [[ "$output" == *"invalid compat suite name"* ]]
    run "$WS/dev" compat-
    [ "$status" -eq 1 ]
}
