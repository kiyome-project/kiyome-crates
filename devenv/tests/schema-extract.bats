#!/usr/bin/env bats
# Tests for devenv/schema-extract/extract.sh (CR-6: only MPL-2.0 sources are read).
# The tag tarball is built here and handed over with --tarball; `go` is a stub.

REPO_ROOT="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
EXTRACT="$REPO_ROOT/devenv/schema-extract/extract.sh"

bats_require_minimum_version 1.5.0

setup() {
    SRC="$BATS_TEST_TMPDIR/proj-1.0"
    mkdir -p "$SRC/sub/pkg" "$SRC/other"
    echo 'Mozilla Public License, version 2.0' >"$SRC/LICENSE"
    echo 'Business Source License 1.1' >"$SRC/sub/LICENSE"
    echo 'package pkg' >"$SRC/sub/pkg/x.go"
    echo 'package other' >"$SRC/other/x.go"
    TARBALL="$BATS_TEST_TMPDIR/proj.tgz"
    tar -czf "$TARBALL" -C "$BATS_TEST_TMPDIR" proj-1.0

    printf '# roots\nJob\nAllocation\n' >"$BATS_TEST_TMPDIR/roots.txt"
    mkdir "$BATS_TEST_TMPDIR/bin"
    cat >"$BATS_TEST_TMPDIR/bin/go" <<EOF
#!/bin/sh
printf '%s\n' "\$@" >"$BATS_TEST_TMPDIR/go.args"
echo '# extracted'
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/go"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    cd "$BATS_TEST_TMPDIR" || return 1
}

extract() {
    "$EXTRACT" --repo acme/proj --tag v1.0 --roots roots.txt --out out.toml --tarball "$TARBALL" "$@"
}

# req: CR-6
@test "extract_checks_the_nearest_license" {
    run -1 extract --dir sub/pkg
    [ "$output" = "extract: sub/pkg at v1.0 is not MPL-2.0; refusing to read it" ]
    [ ! -e out.toml ]

    run -0 extract --dir other
    [ "$output" = "extract: wrote $BATS_TEST_TMPDIR/out.toml" ]
    [ "$(cat out.toml)" = "# extracted" ]
    grep -qxF -- 'Job,Allocation' go.args
    grep -qxF -- 'acme/proj v1.0 other' go.args
}

@test "extract_refuses_a_tree_without_a_license" {
    rm "$SRC/LICENSE"
    tar -czf "$TARBALL" -C "$BATS_TEST_TMPDIR" proj-1.0
    run -1 extract --dir other
    [ "$output" = "extract: other at v1.0 is not MPL-2.0; refusing to read it" ]
}

@test "extract_needs_every_flag" {
    run -1 "$EXTRACT" --repo acme/proj
    [ "$output" = "extract: missing --tag" ]
    run -1 "$EXTRACT" --nope x
    [ "$output" = "extract: unknown flag --nope" ]
}

@test "extract_rejects_absolute_and_parent_dirs" {
    run -1 extract --dir /other
    [ "$output" = "extract: --dir must be a relative path without '..': /other" ]
    run -1 extract --dir ../other
    [ "$output" = "extract: --dir must be a relative path without '..': ../other" ]
    run -1 extract --dir sub/../other
    [[ "$output" == *"without '..'"* ]]
}

@test "extract_refuses_a_symlinked_license" {
    rm "$SRC/LICENSE"
    ln -s sub/LICENSE "$SRC/LICENSE"
    tar -czf "$TARBALL" -C "$BATS_TEST_TMPDIR" proj-1.0
    run -1 extract --dir other
    [ "$output" = "extract: LICENSE at or above other at v1.0 is a symlink; refusing to read it" ]
}
