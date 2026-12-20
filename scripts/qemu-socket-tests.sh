#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Run the tests that need the kernel's real AF_MCTP sockets, and root, in a
# QEMU guest with a kernel of your choosing: mctp-notify-tests, whose Event
# Notification listener needs Linux 6.17 or later, and mctp-loopback-tests.
# No CXL device, mctpd or image is needed: the guest's root filesystem is
# this machine's own, shared read-only over 9p, so the guest runs the
# libcxlmi build made here first.
#
# See scripts/qemu-socket-guest.sh for the guest side.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
KERNEL=""
TIMEOUT=300
ACCEL=""
KEEP=""
WORKDIR=""

usage() {
    cat <<USAGE
Usage: $0 --kernel <bzImage> [options]

Required:
  -k, --kernel <path>     Kernel bzImage, Linux 6.17 or later

Options:
  -q, --qemu <path>       QEMU binary (default: qemu-system-x86_64)
  -t, --timeout <secs>    Give up after this long (default: 300)
  -a, --accel <kvm|tcg>   Accelerator (default: kvm if /dev/kvm is usable)
  -K, --keep              Keep the work directory, with the console log
  -h, --help              Show this help

Environment:
  QEMU_BIN                Alternative way to specify the QEMU binary

Kernel requirements, all built in:
  CONFIG_MCTP=y, CONFIG_TUN=y, CONFIG_NET_NS=y
  CONFIG_NET_9P=y, CONFIG_NET_9P_VIRTIO=y, CONFIG_9P_FS=y,
  CONFIG_VIRTIO_PCI=y, CONFIG_DEVTMPFS=y, CONFIG_TMPFS=y,
  CONFIG_MAGIC_SYSRQ=y

Requirements on this machine, which the guest uses as its root:
  meson, ninja and a C compiler
USAGE
    exit "${1:-1}"
}

cleanup() {
    if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
        if [ -n "$KEEP" ]; then
            echo "[*] Work directory kept: $WORKDIR"
        else
            rm -rf "$WORKDIR"
        fi
    fi
}
trap cleanup EXIT

log() { echo "[*] $*"; }
die() { echo "[ERROR] $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
    -k|--kernel)  KERNEL="$2"; shift 2 ;;
    -q|--qemu)    QEMU_BIN="$2"; shift 2 ;;
    -t|--timeout) TIMEOUT="$2"; shift 2 ;;
    -a|--accel)   ACCEL="$2"; shift 2 ;;
    -K|--keep)    KEEP=1; shift ;;
    -h|--help)    usage 0 ;;
    *)            echo "Unknown option: $1" >&2; usage ;;
    esac
done

[ -n "$KERNEL" ] || usage
command -v "$QEMU_BIN" > /dev/null || die "QEMU not found: $QEMU_BIN"
[ -f "$KERNEL" ] || die "Kernel not found: $KERNEL"

if [ -z "$ACCEL" ]; then
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        ACCEL=kvm
    else
        ACCEL=tcg
    fi
fi
[ "$ACCEL" = tcg ] && ACCEL=tcg,thread=multi

WORKDIR=$(mktemp -d)
BUILD="$WORKDIR/build"

# The guest runs this build: it sees this machine's files as they are here
log "Building libcxlmi"
{ meson setup "$BUILD" "$PROJECT_DIR" &&
  meson compile -C "$BUILD"; } > "$WORKDIR/build.log" 2>&1 ||
    { tail -n 40 "$WORKDIR/build.log"; die "build failed"; }
for t in mctp-notify-tests mctp-loopback-tests; do
    [ -x "$BUILD/tests/$t" ] ||
        die "$t was not built: no <linux/mctp.h> here?"
done

INIT_CMD="BUILD=$BUILD exec /bin/sh $PROJECT_DIR/scripts/qemu-socket-guest.sh"
case "$INIT_CMD" in
*\"*) die "paths must not contain double quotes" ;;
esac

log "Booting the guest ($ACCEL), timeout ${TIMEOUT}s"

set +e
timeout "$TIMEOUT" "$QEMU_BIN" \
    -machine q35 -accel "$ACCEL" -cpu max -smp 2 -m 1G \
    -kernel "$KERNEL" \
    -append "rootfstype=9p root=hostroot rootflags=trans=virtio,version=9p2000.L,msize=512000,cache=loose ro console=ttyS0,115200 panic=-1 quiet init=/bin/sh -- -c \"$INIT_CMD\"" \
    -fsdev local,id=hostroot,path=/,readonly=on,security_model=none,multidevs=remap \
    -device virtio-9p-pci,fsdev=hostroot,mount_tag=hostroot \
    -display none -monitor none -no-reboot \
    -serial file:"$WORKDIR/console.log" \
    > "$WORKDIR/qemu.log" 2>&1
qemu_rc=$?
set -e

# What the guest script printed, without the carriage returns of the console
tr -d '\r' < "$WORKDIR/console.log" |
    grep -E '^(\[guest\]|ok  |FAIL|SKIP|     |CXLMI-RESULT)' || true

if grep -q '^CXLMI-RESULT: PASS' "$WORKDIR/console.log"; then
    log "PASSED"
    exit 0
fi

if [ $qemu_rc -eq 124 ]; then
    echo "[ERROR] Timed out after ${TIMEOUT}s" >&2
elif ! grep -q '^CXLMI-RESULT' "$WORKDIR/console.log"; then
    echo "[ERROR] The guest did not get to a result (QEMU exit status $qemu_rc)" >&2
    cat "$WORKDIR/qemu.log" >&2
    tr -d '\r' < "$WORKDIR/console.log" | tail -n 30 >&2
fi
log "FAILED"
exit 1
