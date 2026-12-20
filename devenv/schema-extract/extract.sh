#!/bin/sh
# Extracts wire-schema facts from the Go sources of one tag of a public repository.
# Only MPL-2.0 sources are read: the nearest LICENSE at or above --dir must be
# MPL-2.0 (the clean-room rule of the product's spec; verified per tag).
# Runs in the dev container:
#   ./dev devenv/schema-extract/extract.sh --repo <owner/name> --tag <tag> \
#       --dir <path in the repository> --roots <file> --out <file>
#
#   --repo     GitHub repository, e.g. hashicorp/nomad
#   --tag      tag to read, e.g. v1.6.5
#   --dir      directory of the repository holding the Go declarations
#   --roots    file listing the root type names, one per line ('#' comments)
#   --out      file the extracted TOML is written to
#   --tarball  (tests) read this local tag tarball instead of downloading it
#
# --roots and --out are relative to the current directory.
set -eu

die() {
    echo "extract: $*" >&2
    exit 1
}

REPO=""
TAG=""
DIR=""
ROOTS=""
OUT=""
TARBALL=""
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs a value"
    case $1 in
        --repo) REPO=$2 ;;
        --tag) TAG=$2 ;;
        --dir) DIR=$2 ;;
        --roots) ROOTS=$2 ;;
        --out) OUT=$2 ;;
        --tarball) TARBALL=$2 ;;
        *) die "unknown flag $1" ;;
    esac
    shift 2
done
for v in REPO TAG DIR ROOTS OUT; do
    eval "[ -n \"\$$v\" ]" || die "missing --$(echo "$v" | tr '[:upper:]' '[:lower:]')"
done
DIR=${DIR%/}
case /$DIR/ in
    //* | */../*) die "--dir must be a relative path without '..': $DIR" ;;
esac

HERE=$(cd "$(dirname "$0")" && pwd)
abs() { case $1 in /*) printf '%s\n' "$1" ;; *) printf '%s/%s\n' "$PWD" "$1" ;; esac }
ROOTS=$(abs "$ROOTS")
OUT=$(abs "$OUT")

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [ -n "$TARBALL" ]; then
    cp "$TARBALL" "$WORK/src.tgz"
else
    curl -fsSL -o "$WORK/src.tgz" "https://codeload.github.com/$REPO/tar.gz/refs/tags/$TAG"
fi
mkdir "$WORK/src"
tar -xz -C "$WORK/src" --strip-components=1 --wildcards -f "$WORK/src.tgz" '*/LICENSE' "*/$DIR"

# The nearest LICENSE at or above --dir governs it.
d=$DIR
license=""
while :; do
    if [ -e "$WORK/src/$d/LICENSE" ] || [ -L "$WORK/src/$d/LICENSE" ]; then
        license="$WORK/src/$d/LICENSE"
        break
    fi
    [ "$d" = . ] && break
    d=$(dirname "$d")
done
if [ -L "$license" ]; then
    die "LICENSE at or above $DIR at $TAG is a symlink; refusing to read it"
fi
if [ -z "$license" ] || ! grep -q 'Mozilla Public License, version 2.0' "$license"; then
    die "$DIR at $TAG is not MPL-2.0; refusing to read it"
fi

roots=$(grep -v '^#' "$ROOTS" | paste -sd, -)
cd "$HERE"
go run . -src "$WORK/src/$DIR" -roots "$roots" \
    -source-name "$REPO $TAG $DIR" >"$OUT"
echo "extract: wrote $OUT"
