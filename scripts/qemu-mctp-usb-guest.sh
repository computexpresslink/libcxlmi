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
#   GFAM          optional: set when it also has GFDs and a GAE (--gfam)
#   GFAM_PROXY_DELAY_MS, GFAM_EXPECT
#                 with GFAM: the GAE's proxy delay, and what the GFDs and
#                 the GAE were configured with (cxl-test-gfam --expect)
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
#  - for G-FAM, claims the switch through its own MCTP endpoint, as the FM,
#    then the GFDs by Fabric Crawl Out, routes them and the host, and
#    enables them in the host's GAE; then runs the hardware test programs
#    against a GFD, by Fabric Crawl Out, and against the GAE, and the G-FAM
#    scenario (cxl-test-gfam) against both.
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

# What qemu-mctp-usb-test.sh gives the guest: a switch and two type 3
# devices, and with G-FAM the PBR switch's own endpoint, the FM's
NR_ENDPOINTS=3
[ -n "$GFAM" ] && NR_ENDPOINTS=4

# The G-FAM fabric: the GFDs' ports on the PBR switch and the PIDs the FM
# gives them, the host's PID, and a PID in the GAE's GFD Mapping Vector
# that no component has
GFD_PORTS="8 9"
GFD_PIDS="0x200 0x201"
HOST_PID=0x010
SPARE_PID=0x2ff

# What cxl-test-gfam skips by design: the commands a GFD sends; a GFD's own
# MCTP CCI, which QEMU does not model; and what the Host Interface may leave
# out (Table 8-308, "O"), which QEMU does. Any other skip fails the run.
GFAM_SKIPS="0107h:- 0108h:- 49xxh:direct
	4903h:hop 4905h:hop 4906h:hop 4907h:hop 4908h:hop 4909h:hop 490Ah:hop
	490Bh:hop 490Ch:hop 490Dh:hop 490Eh:hop 490Fh:hop 4910h:hop 4911h:hop
	4912h:hop"

# Tests that fail against the emulated devices, not because of the library:
# QEMU rejects Set Response Message Limit with the value it reports itself,
# and answers Event Notification, which a component's MCTP-based CCI
# discards (CXL r4.0 Section 8.2.10.2.8).
KNOWN_FAILURES="set_response_msg_limit event_notification"

failed=0

log() { echo "[guest] $*"; }

finish() {
	if [ "$failed" = 0 ] && [ "$1" = ok ]; then
		echo "CXLMI-RESULT: PASS"
	else
		echo "CXLMI-RESULT: FAIL"
	fi
	sync
	# The verdict is still on its way out of the serial console, and the
	# kernel prints "sysrq: Power Off" ahead of it and powers off: give
	# the line the time to be sent, or the host reads half of it
	sleep 1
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
# then the type 3 devices, then the PBR switch's own, in the order QEMU was
# given them.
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
fm_eid=${4:-}
log "$n endpoints on network $net: switch at EID $switch_eid, type 3 at EID $type3_eid${fm_eid:+, FM at EID $fm_eid}"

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
# something must have passed. Options for the program follow the target.
run_tests() {
	prog=$1
	target=$2
	shift 2

	$BUILD/tests/$prog "$@" "$target" > $T/$prog.out 2>&1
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

# cxl-test-memdev on a GFD: it must have found one (Identify GFD passed)
run_gfd_memdev() {
	run_tests cxl-test-memdev "$1" -P "$2" || return 1
	if ! grep -q '\[PASS\] identify_gfd' $T/cxl-test-memdev.out; then
		grep 'identify_gfd' $T/cxl-test-memdev.out
		echo "no GFD: was it claimed?"
		return 1
	fi
}

# cxl-test-gfam: no failure, and nothing skipped but what GFAM_SKIPS lists
run_gfam() {
	$BUILD/tests/cxl-test-gfam "$@" > $T/gfam.out 2>&1
	rc=$?
	cat $T/gfam.out
	if [ $rc -ne 0 ]; then
		# what failed, where check shows it: at the end
		grep '\[FAIL\]' $T/gfam.out
		echo "cxl-test-gfam exited with $rc"
		return 1
	fi
	bad=0
	grep '^ *\[SKIP\]' $T/gfam.out > $T/gfam.skips
	while read -r _ op path _; do
		path=${path%:}
		case " $GFAM_SKIPS " in
		*[[:space:]]"$op:$path"[[:space:]]*) ;;
		*) echo "unexpected skip: $op $path"; bad=1 ;;
		esac
	done < $T/gfam.skips
	return $bad
}

check "generic commands on the switch" \
	run_tests cxl-test-generic "mctp:$net,$switch_eid"
# A PBR switch accepts FM-API commands only from its primary FM (CXL r4.0
# Section 7.7.12.2), so claim it first, as an FM would. With G-FAM the FM
# is at the switch's own endpoint, and the upstream port's stays the
# host's: the claim does not gate the commands of its GAE, which are the
# host's.
fmapi_eid=$switch_eid
[ -n "$GFAM" ] && fmapi_eid=$fm_eid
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
		$T/claim $net $fmapi_eid
fi

# The FM: the host's PID, the GFDs claimed by Fabric Crawl Out out their
# ports, the routes to them and to the host, and the GFDs and the spare PID
# in the GFD Mapping Vector of the host's GAE
if [ -n "$GFAM" ]; then
	cat > $T/gfam-setup.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <libcxlmi.h>

#define FM_PID			0x001
#define TARGET_HOST_EDGE_PORT	0x1
#define DRT_PHYSICAL_PORT	0x1

static const uint8_t fm_uuid[0x10] = {
	0x6c, 0x69, 0x62, 0x63, 0x78, 0x6c, 0x6d, 0x69,
	0x2d, 0x71, 0x65, 0x6d, 0x75, 0x2d, 0x66, 0x6d,
};

static int bad;

static void step(const char *what, int rc)
{
	printf("%s: %s\n", what,
	       rc < 0 ? "transport error" : cxlmi_cmd_retcode_tostr(rc));
	bad |= rc != 0;
}

/* DRT 0 of the switch: @pid out physical port @port */
static void route(struct cxlmi_endpoint *ep, unsigned int pid,
		  unsigned int port)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_set_drt_req) +
		    sizeof(struct cxlmi_cmd_fmapi_drt_entry)] = { 0 };
	struct cxlmi_cmd_fmapi_set_drt_req *req = (void *)buf;
	char what[64];

	req->num_entries = 1;
	req->start_entry = pid;
	req->drt_entry_list[0].entry_type = DRT_PHYSICAL_PORT;
	req->drt_entry_list[0].routing_target = port;
	snprintf(what, sizeof(what), "Set DRT: PID %03xh out port %u", pid,
		 port);
	step(what, cxlmi_cmd_fmapi_set_drt(ep, NULL, req));
}

static void enable(struct cxlmi_endpoint *ep, unsigned int pid)
{
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req req = {
		.vcs_id = 0,
		.latency_base_unit = 1000, .latency_entry = 100,
		.bw_base_unit = 1000, .bw_entry = 100,
	};
	char what[64];

	req.pid_operation = pid |
		CXLMI_GAE_PID_OP_ENABLE_GMV << CXLMI_GAE_PID_OP_SHIFT;
	snprintf(what, sizeof(what),
		 "Configure VCS PID Access: %03xh in VCS 0's GMV", pid);
	step(what, cxlmi_cmd_fmapi_configure_vcs_pid_access(ep, NULL, &req));
}

/* Usage: gfam-setup <net> <eid> <host pid> <spare pid> <port>:<pid>... */
int main(int argc, char **argv)
{
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	struct cxlmi_cmd_fmapi_get_pid_target_list_req tl_req = {
		.num_targets = 64,
	};
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *tl;
	uint8_t pa_buf[sizeof(struct cxlmi_cmd_fmapi_configure_pid_assignment_req) +
		       sizeof(struct cxlmi_cmd_fmapi_pid_assignment)] = { 0 };
	struct cxlmi_cmd_fmapi_configure_pid_assignment_req *pa =
		(void *)pa_buf;
	struct cxlmi_cmd_identify_pbr_component_rsp id;
	struct cxlmi_endpoint *ep;
	unsigned int host_pid, spare_pid, port, pid;
	int host = -1, usp_port = -1, rc, i;
	char what[96];

	if (argc < 6 || !ctx)
		return 2;
	host_pid = strtoul(argv[3], NULL, 0);
	spare_pid = strtoul(argv[4], NULL, 0);
	ep = cxlmi_open_mctp(ctx, atoi(argv[1]), strtol(argv[2], NULL, 0));
	if (!ep || cxlmi_endpoint_enable_fmapi(ep)) {
		printf("cannot open the switch with FM-API\n");
		return 1;
	}

	/* the host's PID, for the Host Edge Port of VCS 0 */
	tl = calloc(1, sizeof(*tl) + 64 * sizeof(tl->target_list[0]));
	if (!tl)
		return 1;
	rc = cxlmi_cmd_fmapi_get_pid_target_list(ep, NULL, &tl_req, tl);
	step("Get PID Target List", rc);
	for (i = 0; !rc && i < tl->num_targets; i++)
		if ((tl->target_list[i].target_type & 0x7) ==
		    TARGET_HOST_EDGE_PORT && tl->target_list[i].vcs_id == 0) {
			host = tl->target_list[i].target_id;
			usp_port = tl->target_list[i].phys_port_id;
		}
	if (host < 0) {
		printf("no Host Edge Port in VCS 0\n");
		return 1;
	}
	pa->operation = 0;	/* Assign PID */
	pa->num_targets = 1;
	pa->pid_assignment_list[0].pid = host_pid;
	pa->pid_assignment_list[0].target_id = host;
	snprintf(what, sizeof(what),
		 "Configure PID Assignment: %03xh to the Host Edge Port, port %d",
		 host_pid, usp_port);
	step(what, cxlmi_cmd_fmapi_configure_pid_assignment(ep, NULL, pa));
	/* GAMs go to the host by its PID */
	route(ep, host_pid, usp_port);

	for (i = 5; i < argc; i++) {
		struct cxlmi_cmd_claim_ownership_req req = {
			.operation = 0x00,	/* Register Primary FM, assign PID */
			.fm_pid = FM_PID,
		};
		struct cxlmi_cmd_claim_ownership_rsp rsp;
		struct cxlmi_tunnel_info ti = { 0 };

		if (sscanf(argv[i], "%u:%i", &port, (int *)&pid) != 2)
			return 2;
		/* by port: the GFD has no PID yet */
		ti.hops[0].type = CXLMI_TUNNEL_HOP_PBR_PORT;
		ti.hops[0].id = port;
		memcpy(req.uuid, fm_uuid, sizeof(fm_uuid));
		req.assigned_pid = pid;
		snprintf(what, sizeof(what),
			 "Claim Ownership of the GFD at port %u, as PID %03xh",
			 port, pid);
		step(what, cxlmi_cmd_claim_ownership(ep, &ti, &req, &rsp));
		route(ep, pid, port);

		/* and now by its PID */
		ti.hops[0].type = CXLMI_TUNNEL_HOP_PBR_PID;
		ti.hops[0].id = pid;
		rc = cxlmi_cmd_identify_pbr_component(ep, &ti, &id);
		printf("Identify PBR Component of PID %03xh: %s, PID %03xh, primary FM %03xh\n",
		       pid, rc < 0 ? "transport error" :
		       cxlmi_cmd_retcode_tostr(rc), rc ? 0xfff : id.pid,
		       rc ? 0xfff : id.primary_fm_pid);
		bad |= rc || id.pid != pid || id.primary_fm_pid != FM_PID;
		enable(ep, pid);
	}
	enable(ep, spare_pid);

	free(tl);
	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
	return bad;
}
EOF
	cc -o $T/gfam-setup $T/gfam-setup.c -I$SRC/src -L$BUILD/src -lcxlmi ||
		die "cannot build the G-FAM setup"
	set -- $GFD_PIDS
	gfd=$1
	gfd2=$2
	gfds=""
	for port in $GFD_PORTS; do
		gfds="$gfds $port:$1"
		shift
	done
	check "the FM claims and routes the GFDs, and enables them in the GAE" \
		$T/gfam-setup $net $fm_eid $HOST_PID $SPARE_PID $gfds
fi

check "FM-API commands on the switch" \
	run_tests cxl-test-fmapi "mctp:$net,$fmapi_eid"

if [ -n "$GFAM" ]; then
	check "FM-API commands on the GAE" \
		run_tests cxl-test-fmapi "mctp:$net,$switch_eid"
	check "generic commands on a GFD, by Fabric Crawl Out" \
		run_tests cxl-test-generic "mctp:$net,$fm_eid" -P $gfd
	check "memory device commands on a GFD, by Fabric Crawl Out" \
		run_gfd_memdev "mctp:$net,$fm_eid" $gfd
	check "the G-FAM scenario: FM, GAE, proxy and proxy hop" \
		run_gfam --fm "mctp:$net,$fm_eid" --gae "mctp:$net,$switch_eid" \
		--gfd $gfd --gfd2 $gfd2 --host-pid $HOST_PID \
		--spare-pid $SPARE_PID --proxy-delay-ms "$GFAM_PROXY_DELAY_MS" \
		--expect "$GFAM_EXPECT"
fi
check "generic commands on a type 3 device" \
	run_tests cxl-test-generic "mctp:$net,$type3_eid"

finish ok
