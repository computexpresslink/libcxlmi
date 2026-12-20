#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Guest side of qemu-mctp-usb-test.sh. Runs as init, on the host's root
# filesystem mounted read-only over 9p, with these in the environment:
#
#   SRC           the libcxlmi source tree
#   BUILD         its build directory, built by the host with D-Bus support
#   MCTPBIN       optional: the directory holding mctpd and mctp
#   MCTPD_POLICY  optional: mctpd's D-Bus policy, if it is not installed
#   PBR           optional: set when the switch is a PBR switch
#
# It:
#
#  - starts a system D-Bus and mctpd, and has mctpd set up the endpoint
#    behind each MCTP-over-USB interface;
#  - checks that cxlmi_scan_mctp() finds every endpoint through mctpd, and
#    runs the hardware test programs against a switch and a type 3 device.
#  - for a PBR switch, checks that it refuses FM-API commands until an FM
#    claims it, and claims it, so that the FM-API tests can run. The test
#    programs never claim: on real hardware a claim cannot be undone, and
#    this guest is thrown away.
#
# Everything it writes goes to a tmpfs on /run.
#
# The verdict goes to the console as "CXLMI-RESULT: PASS" or "FAIL".

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SRC=${SRC:?}
BUILD=${BUILD:?}
T=/run/t
export TMPDIR=$T
MCTPD_NAME=au.com.codeconstruct.MCTP1
MCTPD_PATH=/au/com/codeconstruct/mctp1

# What qemu-mctp-usb-test.sh gives the guest: a switch and two type 3 devices
NR_ENDPOINTS=3

# Tests that fail against the emulated devices, not because of the library:
# QEMU rejects Set Response Message Limit with the value it reports itself.
KNOWN_FAILURES="set_response_msg_limit"

failed=0

log() { echo "[guest] $*"; }

finish() {
	if [ "$failed" = 0 ] && [ "$1" = ok ]; then
		echo "CXLMI-RESULT: PASS"
	else
		echo "CXLMI-RESULT: FAIL"
	fi
	sync
	echo o > /proc/sysrq-trigger
	sleep 5
	exit 1
}

die() {
	echo "[guest] ERROR: $*"
	finish fail
}

check() {
	desc=$1; shift
	if "$@" > $T/check.out 2>&1; then
		echo "ok   $desc"
		sed 's/^/     /' $T/check.out
	else
		echo "FAIL $desc"
		sed 's/^/     /' $T/check.out | tail -n 40
		failed=1
	fi
}

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmpfs /run
mkdir -p $T
[ -n "$MCTPBIN" ] && export PATH=$MCTPBIN:$PATH

for tool in dbus-daemon mctpd mctp busctl cc; do
	command -v $tool > /dev/null || die "$tool not found in the root filesystem"
done

log "kernel $(uname -r)"

# D-Bus and mctpd
mkdir -p /run/dbus
cat > $T/system.conf <<EOF2
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
 <include>/usr/share/dbus-1/system.conf</include>
$([ -n "$MCTPD_POLICY" ] && echo " <include>$MCTPD_POLICY</include>")
</busconfig>
EOF2
dbus-daemon --config-file=$T/system.conf --fork || die "cannot start dbus-daemon"
mctpd > $T/mctpd.log 2>&1 &
i=0
until busctl call org.freedesktop.DBus /org/freedesktop/DBus \
		org.freedesktop.DBus NameHasOwner s $MCTPD_NAME 2> $T/busctl.err |
		grep -q true; do
	i=$((i + 1))
	if [ $i -gt 50 ]; then
		sed 's/^/     /' $T/busctl.err $T/mctpd.log
		die "mctpd did not appear on D-Bus"
	fi
	sleep 0.2
done

# The USB devices are still being enumerated this early after boot
i=0
until [ "$(ls -d /sys/class/net/mctpusb* 2> /dev/null | wc -l)" -ge $NR_ENDPOINTS ]; do
	i=$((i + 1))
	[ $i -gt 100 ] && die "fewer than $NR_ENDPOINTS MCTP-over-USB interfaces"
	sleep 0.1
done

# One endpoint behind each MCTP-over-USB interface. The first is the switch,
# then the type 3 devices, in the order QEMU was given them.
eids=""
n=0
for dev in /sys/class/net/mctpusb*; do
	[ -e "$dev" ] || die "no MCTP-over-USB interfaces"
	link=$(basename "$dev")
	mctp link set "$link" up || die "cannot bring $link up"
	mctp addr add $((50 + n)) dev "$link" || die "cannot set an address on $link"
	n=$((n + 1))
done
sleep 1
for dev in /sys/class/net/mctpusb*; do
	link=$(basename "$dev")
	# a device may not answer the first query after its link comes up
	i=0
	until reply=$(busctl call $MCTPD_NAME $MCTPD_PATH/interfaces/"$link" \
			au.com.codeconstruct.MCTP.BusOwner1 SetupEndpoint ay 0 \
			2> $T/busctl.err); do
		i=$((i + 1))
		if [ $i -ge 5 ]; then
			sed 's/^/     /' $T/busctl.err
			die "SetupEndpoint failed on $link"
		fi
		log "SetupEndpoint on $link: $(cat $T/busctl.err), retrying"
		sleep 1
	done
	# reply is: yisb <eid> <net> <path> <new>
	set -- $reply
	eids="$eids $2"
	net=$3
done
set -- $eids
switch_eid=$1
type3_eid=$2
log "$n endpoints on network $net: switch at EID $switch_eid, type 3 at EID $type3_eid"

# libcxlmi, with the default mctpd option: it has to find mctpd anyway
# cxlmi_scan_mctp() through the real mctpd
cat > $T/scan.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <libcxlmi.h>

int main(int argc, char **argv)
{
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	struct cxlmi_endpoint *ep;
	int expected, n, again, count = 0;

	if (argc != 2 || !ctx)
		return 2;
	expected = atoi(argv[1]);

	n = cxlmi_scan_mctp(ctx);
	again = cxlmi_scan_mctp(ctx);
	cxlmi_for_each_endpoint(ctx, ep)
		count++;

	printf("scan found %d, a second scan %d more, %d open; expected %d\n",
	       n, again, count, expected);
	cxlmi_free_ctx(ctx);

	return n == expected && again == 0 && count == expected ? 0 : 1;
}
EOF
cc -o $T/scan $T/scan.c -I$SRC/src -L$BUILD/src -lcxlmi ||
	die "cannot build the scan check"
export LD_LIBRARY_PATH=$BUILD/src

check "cxlmi_scan_mctp() finds all $n endpoints through mctpd" $T/scan $n

# The hardware test programs: no failures other than the known ones, and
# something must have passed.
run_tests() {
	prog=$1
	target=$2

	$BUILD/tests/$prog "$target" > $T/$prog.out 2>&1
	rc=$?
	grep 'Results:' $T/$prog.out
	[ $rc -eq 2 ] && { echo "every test was skipped"; return 1; }
	for name in $(sed -n 's/^ *\[FAIL\] \([a-z0-9_]*\):.*/\1/p' $T/$prog.out); do
		case " $KNOWN_FAILURES " in
		*" $name "*)
			echo "known failure: $name" ;;
		*)
			grep "\[FAIL\] $name:" $T/$prog.out
			return 1 ;;
		esac
	done
	grep -q '\[PASS\]' $T/$prog.out
}

check "generic commands on the switch" \
	run_tests cxl-test-generic "mctp:$net,$switch_eid"
# A PBR switch accepts FM-API commands only from its primary FM (CXL r4.0
# Section 7.7.12.2), so claim it first, as an FM would.
if [ -n "$PBR" ]; then
	cat > $T/claim.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>
#include <libcxlmi.h>

#define FM_PID		0x001
#define SWITCH_PID	0x100

static int identify_sw(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp rsp;

	return cxlmi_cmd_fmapi_identify_sw_device(ep, NULL, &rsp);
}

int main(int argc, char **argv)
{
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	struct cxlmi_cmd_identify_pbr_component_rsp id;
	struct cxlmi_cmd_claim_ownership_req req = {
		.operation = 0x00,	/* Register Primary FM and assign PID */
		.fm_pid = FM_PID,
		.uuid = { 0x6c, 0x69, 0x62, 0x63, 0x78, 0x6c, 0x6d, 0x69,
			  0x2d, 0x71, 0x65, 0x6d, 0x75, 0x2d, 0x66, 0x6d },
		.assigned_pid = SWITCH_PID,
	};
	struct cxlmi_cmd_claim_ownership_rsp rsp;
	struct cxlmi_endpoint *ep;
	int rc, bad = 0;

	if (argc != 3 || !ctx)
		return 2;
	ep = cxlmi_open_mctp(ctx, atoi(argv[1]), strtol(argv[2], NULL, 0));
	if (!ep || cxlmi_endpoint_enable_fmapi(ep)) {
		printf("cannot open the switch with FM-API\n");
		return 1;
	}

	rc = identify_sw(ep);
	printf("before the claim, Identify Switch Device: %s\n",
	       rc < 0 ? "transport error" : cxlmi_cmd_retcode_tostr(rc));
	bad |= rc != CXLMI_RET_UNSUPPORTED;

	rc = cxlmi_cmd_identify_pbr_component(ep, NULL, &id);
	if (rc) {
		printf("Identify PBR Component failed: %d\n", rc);
		return 1;
	}
	printf("before the claim, PID %03xh, primary FM %03xh\n",
	       id.pid, id.primary_fm_pid);
	bad |= id.primary_fm_pid != 0xfff;

	rc = cxlmi_cmd_claim_ownership(ep, NULL, &req, &rsp);
	printf("Claim Ownership as FM %03xh, assigning PID %03xh: %s\n",
	       FM_PID, SWITCH_PID,
	       rc < 0 ? "transport error" : cxlmi_cmd_retcode_tostr(rc));
	if (rc)
		return 1;
	bad |= rsp.primary_fm_pid != FM_PID;

	rc = cxlmi_cmd_identify_pbr_component(ep, NULL, &id);
	printf("after the claim, PID %03xh, primary FM %03xh\n",
	       id.pid, id.primary_fm_pid);
	bad |= rc || id.pid != SWITCH_PID || id.primary_fm_pid != FM_PID;

	rc = identify_sw(ep);
	printf("after the claim, Identify Switch Device: %s\n",
	       rc < 0 ? "transport error" : cxlmi_cmd_retcode_tostr(rc));
	bad |= rc != CXLMI_RET_SUCCESS;

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
	return bad;
}
EOF
	cc -o $T/claim $T/claim.c -I$SRC/src -L$BUILD/src -lcxlmi ||
		die "cannot build the claim"
	check "the PBR switch takes FM-API commands only once claimed" \
		$T/claim $net $switch_eid
fi

check "FM-API commands on the switch" \
	run_tests cxl-test-fmapi "mctp:$net,$switch_eid"
check "generic commands on a type 3 device" \
	run_tests cxl-test-generic "mctp:$net,$type3_eid"

finish ok
