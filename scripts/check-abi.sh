#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Compare the ABI of two builds of libcxlmi, and fail if it changed in a
# way no commit says was intended.
#
# Usage: check-abi.sh BASE CURRENT RANGE
#
#   BASE, CURRENT  source trees, each built in its own build/ directory
#   RANGE          the commits that made the change, as git log takes them
#                  (e.g. "main..HEAD"), read from CURRENT's repository
#
# The ABI is what the installed headers declare. The library also exports
# internal functions (it is not built with -fvisibility=hidden), and the
# in-tree mock API, which are not compared. An ABI change passes if a
# commit in RANGE has a line starting "ABI-Change:" in its message, saying
# why. Functions that were only added are not a change.
#
# Until a version is released (a tag v<digit>... in CURRENT's history),
# there is no ABI to keep: a change is reported, and passes.

set -u

if [ $# -ne 3 ]; then
	echo "usage: $0 BASE CURRENT RANGE" >&2
	exit 2
fi

base=$1
current=$2
range=$3

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The headers each build installs
for tree in base current; do
	dir=${!tree}
	meson install -C "$dir/build" --destdir "$tmp/$tree" --no-rebuild \
		> "$tmp/$tree.log" 2>&1 || {
		cat "$tmp/$tree.log"
		echo "::error::installing $dir failed"
		exit 1
	}
done
base_hdrs=$(dirname "$(find "$tmp/base" -name libcxlmi.h)")
current_hdrs=$(dirname "$(find "$tmp/current" -name libcxlmi.h)")

# The functions the base exports that its installed headers do not
# declare were never part of the ABI, so changes to them do not count.
# One that was declared is still compared if a change undeclares it.
supp=$tmp/private.abignore
nm -D --defined-only "$base/build/src/libcxlmi.so" |
	awk '$2 == "T" { print $3 }' | while read -r fn; do
	grep -qrw -- "$fn" "$base_hdrs" ||
		printf '[suppress_function]\n  name = %s\n' "$fn"
done > "$supp"

rc=0
abidiff --headers-dir1 "$base_hdrs" --headers-dir2 "$current_hdrs" \
	--suppressions "$supp" \
	"$base/build/src/libcxlmi.so" "$current/build/src/libcxlmi.so" \
	--no-added-syms --drop-private-types || rc=$?

# abidiff's exit status is a bit mask: 1 an error, 2 a usage error,
# 4 an ABI change to review, 8 an incompatible ABI change.
if [ $((rc & 3)) -ne 0 ]; then
	echo "::error::abidiff failed with exit status $rc"
	exit 1
fi

if [ $((rc & 12)) -eq 0 ]; then
	echo "No ABI change."
	exit 0
fi

if [ -z "$(git -C "$current" tag --list 'v[0-9]*' --merged HEAD 2>/dev/null)" ]; then
	echo "::notice::ABI changed, as shown above. No version has been" \
		"released yet, so this is not checked."
	exit 0
fi

if git -C "$current" log --format=%B "$range" 2>/dev/null |
	grep -q '^ABI-Change:'; then
	echo "::notice::ABI changed, and a commit says why in an ABI-Change: line."
	exit 0
fi

echo "::error::The ABI changed, as shown above. If that is intended, say why" \
	"in a line starting \"ABI-Change:\" in the commit message."
exit 1
