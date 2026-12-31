#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Guest side of qemu-socket-tests.sh. Runs as init, as root, on the host's
# root filesystem mounted read-only over 9p, with BUILD, the libcxlmi build
# directory, in the environment, and EXPECT_SKIP, if set, the file that
# lists the skips this kernel is expected to make, one "<test>:<reason>" a
# line. Runs the tests that need real AF_MCTP sockets and root, and prints,
# for each, "CXLMI-RESULT: <test> PASS", "FAIL" or "SKIP", and then the
# verdict, "CXLMI-RESULT: PASS" if none failed or was skipped, else
# "CXLMI-RESULT: FAIL".
#
# A skip is expected if the reason the test gives for it contains the
# <reason> listed for it; it does not fail the run. A test listed that
# passes does: the kernel was expected to lack what it needs.

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

BUILD=${BUILD:?}
EXPECT_SKIP=${EXPECT_SKIP:-}
T=/run/t
TESTS="mctp-notify-tests mctp-loopback-tests"

failed=0

log() { echo "[guest] $*"; }

# The reasons that test $1 is expected to skip for, one a line
expected() {
	[ -n "$EXPECT_SKIP" ] || return 0
	while IFS= read -r line; do
		case "$line" in
		"$1":*) printf '%s\n' "${line#*:}" ;;
		esac
	done < "$EXPECT_SKIP"
}

# Whether reason $1 contains one of the lines of $2
matches() {
	printf '%s\n' "$2" | while IFS= read -r want; do
		case "$1" in
		*"$want"*) [ -n "$want" ] && echo yes && break ;;
		esac
	done
}

finish() {
	if [ "$failed" = 0 ]; then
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

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmpfs /run
mkdir -p $T

# For a build with the sanitizers: stop at the first error, and fail
export ASAN_OPTIONS=abort_on_error=1:halt_on_error=1
export UBSAN_OPTIONS=abort_on_error=1:halt_on_error=1:print_stacktrace=1

log "kernel $(uname -r)"

for t in $TESTS; do
	"$BUILD/tests/$t" > $T/$t.out 2>&1
	rc=$?
	want=$(expected "$t")
	case $rc in
	0)
		if [ -n "$want" ]; then
			echo "FAIL $t: passed, where a skip was expected: $want"
			result=FAIL; failed=1
		else
			echo "ok   $t"; result=PASS
		fi
		;;
	77)
		why=$(sed -n "s/^$t: \(.*\), skipping\$/\1/p" "$T/$t.out" | tail -n 1)
		result=SKIP
		if [ -n "$(matches "$why" "$want")" ]; then
			echo "SKIP $t (expected): $why"
		else
			echo "SKIP $t: $why"; failed=1
		fi
		;;
	*)  echo "FAIL $t (exit status $rc)"; result=FAIL; failed=1 ;;
	esac
	sed 's/^/     /' $T/$t.out
	echo "CXLMI-RESULT: $t $result"
done

finish
