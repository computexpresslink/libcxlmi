#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# End-to-end MCTP test in QEMU, with a real mctpd.
#
# Boots a guest with a CXL switch and two type 3 devices, each also exposed
# as an MCTP-over-USB endpoint (usb-cxl-mctp). In the guest, mctpd sets up
# the endpoints, and then:
#
#  - cxlmi_scan_mctp() has to find all three endpoints through mctpd;
#  - the hardware test programs are run against the switch and a type 3
#    device, over the kernel's MCTP sockets.
#
# With --gfam, the switch is a PBR switch with two G-FAM Devices (GFDs) and
# a Global Memory Access Endpoint (GAE), and the G-FAM commands run end to
# end: the FM reaches the GFDs by Fabric Crawl Out through the switch's own
# MCTP endpoint, and the host reaches its GAE, and through it the GFDs,
# over the upstream port's.
#
# libcxlmi is built here first. The guest's root filesystem is this
# machine's own, shared read-only over 9p, so the guest runs the build and
# this machine's dbus-daemon, busctl and mctpd, and no image is needed.
#
# See scripts/qemu-mctp-usb-guest.sh for the guest side.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
KERNEL=""
MCTPBIN=""
MCTPD_POLICY=""
PBR=""
GFAM=""
GFAM_PROXY_DELAY_MS=${GFAM_PROXY_DELAY_MS:-3000}
TIMEOUT=600
ACCEL=""
KEEP=""
WORKDIR=""

usage() {
    cat <<USAGE
Usage: $0 --kernel <bzImage> [options]

Required:
  -k, --kernel <path>     Kernel bzImage

Options:
  -q, --qemu <path>       QEMU binary (default: qemu-system-x86_64)
  -m, --mctp <dir>        Directory holding mctpd and mctp (default: PATH)
  -p, --mctpd-policy <f>  mctpd's D-Bus policy (conf/mctpd-dbus.conf in the
                          mctp sources), if it is not installed here
  -P, --pbr               Make the switch a PBR switch (cxl-pbr-switch)
  -G, --gfam              Add two GFDs below the PBR switch and a GAE in
                          its upstream port, and run the G-FAM tests
                          (implies --pbr)
  -t, --timeout <secs>    Give up after this long (default: 600)
  -a, --accel <kvm|tcg>   Accelerator (default: kvm if /dev/kvm is usable)
  -K, --keep              Keep the work directory, with the console log
  -h, --help              Show this help

Environment:
  QEMU_BIN                Alternative way to specify the QEMU binary
  GFAM_PROXY_DELAY_MS     With --gfam, how long the GAE takes to proxy a
                          command to a GFD (default: 3000, at most 3000)

QEMU requirements:
  - CXL switch support (cxl-upstream, cxl-downstream, cxl-type3)
  - the usb-cxl-mctp device
  - for --pbr, the cxl-pbr-switch device
  - for --gfam, the cxl-gfd device, a cxl-pbr-switch with gaes, a
    cxl-switch-mailbox-cci with gae, and a usb-cxl-mctp with x-gae

Kernel requirements, all built in:
  CONFIG_MCTP=y, CONFIG_MCTP_TRANSPORT_USB=y
  CONFIG_USB_EHCI_HCD=y, CONFIG_USB_EHCI_PCI=y
  CONFIG_NET_9P=y, CONFIG_NET_9P_VIRTIO=y, CONFIG_9P_FS=y
  CONFIG_VIRTIO_PCI=y, CONFIG_DEVTMPFS=y, CONFIG_TMPFS=y,
  CONFIG_MAGIC_SYSRQ=y

Requirements on this machine, which the guest uses as its root:
  - meson, ninja, a C compiler and the libdbus development files
  - dbus-daemon and busctl
  - mctpd and mctp, from https://github.com/CodeConstruct/mctp (v2.0 or
    later)

Example:
  $0 -k bzImage -q ~/qemu/build/qemu-system-x86_64 \\
     -m ~/mctp/build -p ~/mctp/conf/mctpd-dbus.conf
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
    -k|--kernel)       KERNEL="$2"; shift 2 ;;
    -q|--qemu)         QEMU_BIN="$2"; shift 2 ;;
    -m|--mctp)         MCTPBIN="$2"; shift 2 ;;
    -p|--mctpd-policy) MCTPD_POLICY="$2"; shift 2 ;;
    -P|--pbr)          PBR=1; shift ;;
    -G|--gfam)         GFAM=1; PBR=1; shift ;;
    -t|--timeout)      TIMEOUT="$2"; shift 2 ;;
    -a|--accel)        ACCEL="$2"; shift 2 ;;
    -K|--keep)         KEEP=1; shift ;;
    -h|--help)         usage 0 ;;
    *)                 echo "Unknown option: $1" >&2; usage ;;
    esac
done

[ -n "$KERNEL" ] || usage
command -v "$QEMU_BIN" > /dev/null || die "QEMU not found: $QEMU_BIN"
[ -f "$KERNEL" ] || die "Kernel not found: $KERNEL"
if [ -n "$MCTPBIN" ]; then
    MCTPBIN=$(realpath "$MCTPBIN")
    [ -x "$MCTPBIN/mctpd" ] && [ -x "$MCTPBIN/mctp" ] ||
        die "No mctpd and mctp in $MCTPBIN"
else
    command -v mctpd > /dev/null && command -v mctp > /dev/null ||
        die "mctpd or mctp not found; give their directory with --mctp"
fi
if [ -n "$MCTPD_POLICY" ]; then
    MCTPD_POLICY=$(realpath "$MCTPD_POLICY")
    [ -f "$MCTPD_POLICY" ] || die "mctpd policy not found: $MCTPD_POLICY"
fi

devices=$("$QEMU_BIN" -device help 2>&1)
needed="cxl-type3 cxl-upstream cxl-downstream usb-cxl-mctp"
[ -n "$PBR" ] && needed="$needed cxl-pbr-switch"
[ -n "$GFAM" ] && needed="$needed cxl-gfd"
for dev in $needed; do
    echo "$devices" | grep -q "\"$dev\"" ||
        die "QEMU lacks the $dev device"
done
if [ -n "$GFAM" ]; then
    for prop in cxl-pbr-switch:gaes cxl-switch-mailbox-cci:gae \
                cxl-switch-mailbox-cci:x-gae-proxy-delay-ms \
                cxl-switch-mailbox-cci:x-gae-gam-entries usb-cxl-mctp:x-gae; do
        "$QEMU_BIN" -device "${prop%%:*},help" 2>&1 |
            grep -q "^ *${prop#*:}=" ||
            die "QEMU's ${prop%%:*} lacks the ${prop#*:} property"
    done
    # libcxlmi waits at most 6 s for a command: twice the delay
    [ "$GFAM_PROXY_DELAY_MS" -ge 1 ] && [ "$GFAM_PROXY_DELAY_MS" -le 3000 ] ||
        die "GFAM_PROXY_DELAY_MS must be 1 to 3000"
fi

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
{ meson setup "$BUILD" "$PROJECT_DIR" -Dlibdbus=enabled &&
  meson compile -C "$BUILD"; } > "$WORKDIR/build.log" 2>&1 ||
    { tail -n 40 "$WORKDIR/build.log"; die "build failed"; }

truncate -s 256M "$WORKDIR/mem1.raw" "$WORKDIR/mem2.raw"
truncate -s 1M "$WORKDIR/lsa1.raw" "$WORKDIR/lsa2.raw"

PBR_ARGS=()
USP_PBR=""
SWCCI_GAE=""
GFAM_ARGS=()
GFAM_USB=()
GFAM_EXPECT=""
if [ -n "$PBR" ]; then
    # The commas are QEMU's, inside one argument
    # shellcheck disable=SC2054
    PBR_ARGS=(-device cxl-pbr-switch,id=pbr0,sn=0x5000${GFAM:+,gaes=on})
    USP_PBR=",pbr-switch=pbr0"
fi
if [ -n "$GFAM" ]; then
    # Each GFD's properties are given, so that the guest can check that
    # the commands report them: --expect of cxl-test-gfam, DMP size in MiB
    GFD_PROPS="num-dmps=2,dmp-size=4G,num-regions=3,num-grpids=31"
    GFD_PROPS="$GFD_PROPS,max-extents=64,max-tags=16,gdt-per-rpid=8"
    GAE_PROPS="gae=on,gae-threads=2,gae-max-pids=64,gae-fast-segments=16"
    # 128 GAM Buffer entries of 32 bytes: one 4 KiB page of the guest
    GAE_PROPS="$GAE_PROPS,gae-idt-entries=64,x-gae-gam-entries=128"
    GAE_PROPS="$GAE_PROPS,x-gae-proxy-delay-ms=$GFAM_PROXY_DELAY_MS"
    GFAM_EXPECT="num-dmps=2,dmp-size=4096,num-regions=3,num-grpids=31"
    GFAM_EXPECT="$GFAM_EXPECT,max-extents=64,max-tags=16,gdt-per-rpid=8"
    GFAM_EXPECT="$GFAM_EXPECT,gae-threads=2,gae-max-pids=64"
    GFAM_EXPECT="$GFAM_EXPECT,gae-fast-segments=16,gae-idt-entries=64"
    GFAM_EXPECT="$GFAM_EXPECT,gam-entries=128"
    SWCCI_GAE=",$GAE_PROPS"
    # shellcheck disable=SC2054
    GFAM_ARGS=(-device "cxl-gfd,id=gfd0,pbr-switch=pbr0,pbr-port=8,sn=0x6000,$GFD_PROPS"
               -device "cxl-gfd,id=gfd1,pbr-switch=pbr0,pbr-port=9,sn=0x6001,$GFD_PROPS")
    # The FM's endpoint: the PBR switch's own MCTP-based CCI. The host's
    # GAE is the upstream port's, usb0, with x-gae.
    # shellcheck disable=SC2054
    GFAM_USB=(-device usb-cxl-mctp,bus=ehci.0,id=usb3,target=pbr0)
fi

# The guest script is init, on this machine's root filesystem
INIT_CMD="SRC=$PROJECT_DIR BUILD=$BUILD PBR=$PBR GFAM=$GFAM GFAM_PROXY_DELAY_MS=$GFAM_PROXY_DELAY_MS GFAM_EXPECT=$GFAM_EXPECT MCTPBIN=$MCTPBIN MCTPD_POLICY=$MCTPD_POLICY exec /bin/sh $PROJECT_DIR/scripts/qemu-mctp-usb-guest.sh"
case "$INIT_CMD" in
*\"*) die "paths must not contain double quotes" ;;
esac

log "Booting the guest ($ACCEL), timeout ${TIMEOUT}s"

set +e
timeout "$TIMEOUT" "$QEMU_BIN" \
    -machine q35,cxl=on -accel "$ACCEL" -cpu max -smp 4 -m 4G,maxmem=16G,slots=4 \
    -kernel "$KERNEL" \
    -append "rootfstype=9p root=hostroot rootflags=trans=virtio,version=9p2000.L,msize=512000,cache=loose ro console=ttyS0,115200 panic=-1 quiet init=/bin/sh -- -c \"$INIT_CMD\"" \
    -fsdev local,id=hostroot,path=/,readonly=on,security_model=none,multidevs=remap \
    -device virtio-9p-pci,fsdev=hostroot,mount_tag=hostroot \
    -display none -monitor none -no-reboot \
    -serial file:"$WORKDIR/console.log" \
    -object memory-backend-file,id=cxl-mem1,mem-path="$WORKDIR/mem1.raw",size=256M \
    -object memory-backend-file,id=cxl-mem2,mem-path="$WORKDIR/mem2.raw",size=256M \
    -object memory-backend-file,id=cxl-lsa1,mem-path="$WORKDIR/lsa1.raw",size=1M \
    -object memory-backend-file,id=cxl-lsa2,mem-path="$WORKDIR/lsa2.raw",size=1M \
    "${PBR_ARGS[@]}" \
    -device pxb-cxl,bus_nr=12,bus=pcie.0,id=cxl.1,hdm_for_passthrough=true \
    -device cxl-rp,port=0,bus=cxl.1,id=rp0,chassis=0,slot=2 \
    -device cxl-upstream,port=2,sn=1234,bus=rp0,id=us0,addr=0.0,multifunction=on$USP_PBR \
    -device cxl-switch-mailbox-cci,bus=rp0,addr=0.1,target=us0$SWCCI_GAE \
    "${GFAM_ARGS[@]}" \
    -device cxl-downstream,port=0,bus=us0,id=swport0,chassis=0,slot=4 \
    -device cxl-downstream,port=1,bus=us0,id=swport1,chassis=0,slot=5 \
    -device cxl-type3,bus=swport0,persistent-memdev=cxl-mem1,id=cxl-pmem1,lsa=cxl-lsa1,sn=3 \
    -device cxl-type3,bus=swport1,persistent-memdev=cxl-mem2,id=cxl-pmem2,lsa=cxl-lsa2,sn=4 \
    -device usb-ehci,id=ehci,bus=pcie.0 \
    -device usb-cxl-mctp,bus=ehci.0,id=usb0,target=us0${GFAM:+,x-gae=on} \
    -device usb-cxl-mctp,bus=ehci.0,id=usb1,target=cxl-pmem1 \
    -device usb-cxl-mctp,bus=ehci.0,id=usb2,target=cxl-pmem2 \
    "${GFAM_USB[@]}" \
    -machine cxl-fmw.0.targets.0=cxl.1,cxl-fmw.0.size=4G,cxl-fmw.0.interleave-granularity=1k \
    > "$WORKDIR/qemu.log" 2>&1
qemu_rc=$?
set -e

# What the guest script printed, without the carriage returns of the console
tr -d '\r' < "$WORKDIR/console.log" |
    grep -E '^(\[guest\]|ok  |FAIL|     |CXLMI-RESULT)' || true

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
