#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Run the tests that need the kernel's real AF_MCTP sockets, and root, in a
# QEMU guest with a kernel of your choosing: mctp-notify-tests, whose Event
# Notification listener needs Linux 6.17 or later, and mctp-loopback-tests.
# scripts/build-test-kernel.sh builds such a kernel.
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
SANITIZE=""
WORKDIR=""
TESTS="mctp-notify-tests mctp-loopback-tests"
EXPECT=()

usage() {
    cat <<USAGE
Usage: $0 --kernel <bzImage> [options]

Required:
  -k, --kernel <path>     Kernel bzImage

Options:
  -e, --expect-skip <test>:<reason>
                          Expect <test> to skip, for a reason that contains
                          <reason>: such a skip does not fail the run, but
                          the test passing does. Can be repeated. Any other
                          skip fails the run.
  -S, --sanitize          Build with AddressSanitizer and
                          UndefinedBehaviorSanitizer (CC, default clang)
  -q, --qemu <path>       QEMU binary (default: qemu-system-x86_64)
  -t, --timeout <secs>    Give up after this long (default: 300)
  -a, --accel <kvm|tcg>   Accelerator (default: kvm if /dev/kvm is usable;
                          kvm fails if it is not)
  -K, --keep              Keep the work directory, with the console log
  -h, --help              Show this help

Environment:
  QEMU_BIN                Alternative way to specify the QEMU binary

Before Linux 6.17, mctp-notify-tests skips, with --expect-skip
"mctp-notify-tests:older than Linux 6.17" not failing the run.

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
    -e|--expect-skip) EXPECT+=("$2"); shift 2 ;;
    -S|--sanitize) SANITIZE=1; shift ;;
    -K|--keep)    KEEP=1; shift ;;
    -h|--help)    usage 0 ;;
    *)            echo "Unknown option: $1" >&2; usage ;;
    esac
done

[ -n "$KERNEL" ] || usage
command -v "$QEMU_BIN" > /dev/null || die "QEMU not found: $QEMU_BIN"
[ -f "$KERNEL" ] || die "Kernel not found: $KERNEL"
for e in "${EXPECT[@]}"; do
    test="${e%%:*}"
    reason="${e#*:}"
    [ "$test" != "$e" ] && [ -n "$reason" ] ||
        die "--expect-skip wants <test>:<reason>, not: $e"
    case " $TESTS " in
    *" $test "*) ;;
    *) die "--expect-skip: no test $test, only: $TESTS" ;;
    esac
done

if [ -z "$ACCEL" ]; then
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
        ACCEL=kvm
    else
        ACCEL=tcg
    fi
elif [ "$ACCEL" = kvm ]; then
    # Say so at once, rather than leave it to QEMU
    [ -r /dev/kvm ] && [ -w /dev/kvm ] ||
        die "--accel kvm, but /dev/kvm is not usable by $(id -un)"
fi
[ "$ACCEL" = tcg ] && ACCEL=tcg,thread=multi

WORKDIR=$(mktemp -d)
BUILD="$WORKDIR/build"

# The guest runs this build: it sees this machine's files as they are here
SETUP=()
if [ -n "$SANITIZE" ]; then
    export CC="${CC:-clang}"
    SETUP=("-Db_sanitize=address,undefined" -Db_lundef=false)
    log "Building libcxlmi with the sanitizers ($CC)"
else
    log "Building libcxlmi"
fi
{ meson setup "${SETUP[@]}" "$BUILD" "$PROJECT_DIR" &&
  meson compile -C "$BUILD"; } > "$WORKDIR/build.log" 2>&1 ||
    { tail -n 40 "$WORKDIR/build.log"; die "build failed"; }
for t in $TESTS; do
    [ -x "$BUILD/tests/$t" ] ||
        die "$t was not built: no <linux/mctp.h> here?"
done

# The guest reads the expected skips from a file, as it does the build:
# the reasons have spaces, which the kernel command line would need quoted
printf '%s\n' "${EXPECT[@]}" | grep -v '^$' > "$WORKDIR/expect-skip" || true

INIT_CMD="BUILD=$BUILD EXPECT_SKIP=$WORKDIR/expect-skip exec /bin/sh $PROJECT_DIR/scripts/qemu-socket-guest.sh"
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
