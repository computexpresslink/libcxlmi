#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Build a mainline kernel for scripts/qemu-socket-tests.sh: one of the
# releases below, pinned by tag and commit, configured with x86_64_defconfig,
# the kernel's kvm_guest.config and scripts/kernel-vm.config. Writes
# <out>/bzImage, <out>/config and <out>/config.stamp, and does nothing if
# <out> already holds the bzImage of the same release, fragment and script,
# which is how CI caches it.
#
# The sources come from a git tree of yours, with --source, which is only
# read (git archive), or else from a shallow fetch of the tag; either way
# the tag must be the pinned commit.

set -e -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRAGMENT="$SCRIPT_DIR/kernel-vm.config"

URL="${KERNEL_GIT_URL:-https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git}"
VERSION=""
SOURCE=""
OUT=""
WORK=""
JOBS="$(nproc)"
KEEP=""
CLEANUP=""

usage() {
    cat <<USAGE
Usage: $0 --version <release> --out <dir> [options]

Required:
  -v, --version <release>  7.3 or 6.16
  -o, --out <dir>          Where to write bzImage, config and config.stamp

Options:
  -s, --source <git dir>   Take the sources from this git tree, read only,
                           instead of fetching the tag
  -u, --url <url>          Where to fetch the tag from (default: $URL)
  -w, --work <dir>         Where to unpack and build (default: a temporary
                           directory, removed afterwards)
  -j, --jobs <n>           Parallel make jobs (default: $JOBS)
  -K, --keep               Keep the temporary work directory
  -h, --help               Show this help

Environment:
  KERNEL_GIT_URL           Alternative way to specify the URL

Requirements: git, make, gcc, flex, bison, bc, and the libelf and
OpenSSL headers.
USAGE
    exit "${1:-1}"
}

log() { echo "[*] $*"; }
die() { echo "[ERROR] $*" >&2; exit 1; }

cleanup() {
    if [ -n "$CLEANUP" ] && [ -d "$WORK" ]; then
        if [ -n "$KEEP" ]; then
            log "Work directory kept: $WORK"
        else
            rm -rf "$WORK"
        fi
    fi
}
trap cleanup EXIT

while [ $# -gt 0 ]; do
    case "$1" in
    -v|--version) VERSION="$2"; shift 2 ;;
    -o|--out)     OUT="$2"; shift 2 ;;
    -s|--source)  SOURCE="$2"; shift 2 ;;
    -u|--url)     URL="$2"; shift 2 ;;
    -w|--work)    WORK="$2"; shift 2 ;;
    -j|--jobs)    JOBS="$2"; shift 2 ;;
    -K|--keep)    KEEP=1; shift ;;
    -h|--help)    usage 0 ;;
    *)            echo "Unknown option: $1" >&2; usage ;;
    esac
done

[ -n "$VERSION" ] && [ -n "$OUT" ] || usage

# The releases, by tag and the commit it must be
case "$VERSION" in
7.3)  TAG=v7.3;  SHA=c03c1a14507dfaf8b856c2608f9ac216021fc222 ;;
6.16) TAG=v6.16; SHA=038d61fd642278bab63ee8ef722c50d10ab01e8f ;;
*)    die "No pinned release $VERSION: 7.3 or 6.16" ;;
esac

# What the bzImage in <out> is built from: if that has not changed, it is
# up to date
STAMP=$(cat "$FRAGMENT" "${BASH_SOURCE[0]}" | sha256sum | cut -d' ' -f1)
STAMP="$TAG $SHA $STAMP"

mkdir -p "$OUT"
OUT="$(realpath "$OUT")"
if [ -f "$OUT/bzImage" ] && [ -f "$OUT/config.stamp" ] &&
   [ "$(cat "$OUT/config.stamp")" = "$STAMP" ]; then
    log "Linux $TAG is up to date in $OUT"
    exit 0
fi

# Checked before anything is made or removed
if [ -z "$WORK" ]; then
    WORK=$(mktemp -d)
    CLEANUP=1
fi
WORK="$(realpath -m "$WORK")"
case "$WORK/" in
"$OUT"/*) die "the work directory must not be inside $OUT" ;;
esac
mkdir -p "$WORK"
rm -f "$OUT/bzImage" "$OUT/config" "$OUT/config.stamp"

if [ -n "$SOURCE" ]; then
    GIT="$SOURCE"
    got=$(git -C "$GIT" rev-parse --verify -q "$TAG^{commit}") ||
        die "$SOURCE has no tag $TAG"
else
    GIT="$WORK/git"
    log "Fetching $TAG from $URL"
    rm -rf "$GIT"
    git init -q --bare "$GIT"
    git -C "$GIT" fetch -q --depth 1 "$URL" tag "$TAG"
    got=$(git -C "$GIT" rev-parse --verify "FETCH_HEAD^{commit}")
fi
[ "$got" = "$SHA" ] || die "$TAG is $got, not the pinned $SHA"

SRC="$WORK/linux"
log "Unpacking $TAG ($SHA)"
rm -rf "$SRC"
mkdir -p "$SRC"
git -C "$GIT" archive "$SHA" | tar -x -C "$SRC"

log "Configuring"
cp "$FRAGMENT" "$SRC/kernel/configs/libcxlmi.config"
make -C "$SRC" -s x86_64_defconfig kvm_guest.config libcxlmi.config

# make olddefconfig drops what it cannot have, quietly: check that all of
# it is there
missing=""
while read -r line; do
    grep -qx "$line" "$SRC/.config" || missing="$missing $line"
done < <(grep '^CONFIG_' "$FRAGMENT")
[ -z "$missing" ] || die "not in the kernel's configuration:$missing"

log "Building Linux $(make -C "$SRC" -s kernelrelease) with $JOBS jobs"
start=$(date +%s)
make -C "$SRC" -s -j "$JOBS" bzImage
log "Built in $(( $(date +%s) - start ))s"

cp "$SRC/arch/x86/boot/bzImage" "$OUT/bzImage"
cp "$SRC/.config" "$OUT/config"
echo "$STAMP" > "$OUT/config.stamp"
log "Wrote $OUT/bzImage"
