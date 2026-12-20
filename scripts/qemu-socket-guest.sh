#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Guest side of qemu-socket-tests.sh. Runs as init, as root, on the host's
# root filesystem mounted read-only over 9p, with BUILD, the libcxlmi build
# directory, in the environment. Runs the tests that need real AF_MCTP
# sockets and root, and prints, for each, "CXLMI-RESULT: <test> PASS",
# "FAIL" or "SKIP", and then the verdict, "CXLMI-RESULT: PASS" if none
# failed or was skipped, else "CXLMI-RESULT: FAIL".

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

BUILD=${BUILD:?}
T=/run/t
TESTS="mctp-notify-tests mctp-loopback-tests"

failed=0

log() { echo "[guest] $*"; }

finish() {
	if [ "$failed" = 0 ]; then
		echo "CXLMI-RESULT: PASS"
	else
		echo "CXLMI-RESULT: FAIL"
	fi
	sync
	echo o > /proc/sysrq-trigger
	sleep 5
	exit 1
}

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmpfs /run
mkdir -p $T

log "kernel $(uname -r)"

for t in $TESTS; do
	"$BUILD/tests/$t" > $T/$t.out 2>&1
	rc=$?
	case $rc in
	0)  echo "ok   $t"; result=PASS ;;
	77) echo "SKIP $t"; result=SKIP; failed=1 ;;
	*)  echo "FAIL $t (exit status $rc)"; result=FAIL; failed=1 ;;
	esac
	sed 's/^/     /' $T/$t.out
	echo "CXLMI-RESULT: $t $result"
done

finish
