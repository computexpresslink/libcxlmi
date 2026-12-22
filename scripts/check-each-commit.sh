#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Build and test each commit of a range, not just its tip, so that a
# commit that only builds or passes with a later one is caught (it
# would break bisection). Each commit, oldest first, is configured with
# the given meson options (default: -Dlibdbus=enabled --werror), built
# and run through meson test. All commits are tried; the script fails
# if any did, naming them.
#
# Usage: scripts/check-each-commit.sh [-m max] [-w workdir] <base> <head>
#        [-- meson setup options]
#
# Builds the commits of base..head, following first parents only: a
# merge commit is built as the tree it makes, and the commits it brings
# in are not (they are checked on their own branch). Then:
#   - base empty or all zeros (a new branch, or a first push): there is
#     no old tip to compare with, so only head is built;
#   - base not in the repository (a force push dropped it, and nothing
#     fetched it): only head is built;
#   - base not an ancestor of head (a force push, or a branch based on
#     an older base): the commits of head that base does not have are
#     built, which is what base..head means;
#   - more than max commits (default 20): the newest max are built, and
#     the others listed as skipped.
#
# The commits are checked out in a clone of the repository under
# workdir (default: a temporary directory, removed at the end), never
# in the tree this script runs from, and one build directory is reused
# across them, so that each build only recompiles what changed.

set -eu

usage() {
	echo "usage: $0 [-m max] [-w workdir] <base> <head> [-- meson setup options]" >&2
	exit 2
}

max=20
workdir=
while getopts m:w: opt; do
	case $opt in
	m) max=$OPTARG ;;
	w) workdir=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -ge 2 ] || usage
base=$1
head=$2
shift 2
if [ $# -gt 0 ]; then
	[ "$1" = -- ] || usage
	shift
fi
if [ $# -gt 0 ]; then
	setup_opts=("$@")
else
	setup_opts=(-Dlibdbus=enabled --werror)
fi
case $max in
'' | *[!0-9]* | 0) echo "max must be a positive number: $max" >&2; exit 2 ;;
esac

repo=$(git rev-parse --show-toplevel)
head=$(git rev-parse --verify --quiet "$head^{commit}") || {
	echo "no such commit: $2" >&2
	exit 2
}

# In GitHub Actions, fold each commit's output and annotate failures
# and skipped commits. A workflow command's message must have its %
# written as %25 (a subject may hold one); it holds no newline.
escape() { local m=$*; printf '%s' "${m//%/%25}"; }
group() { [ -z "${GITHUB_ACTIONS:-}" ] || echo "::group::$(escape "$@")"; }
endgroup() { [ -z "${GITHUB_ACTIONS:-}" ] || echo "::endgroup::"; }
error() {
	if [ -n "${GITHUB_ACTIONS:-}" ]; then
		echo "::error::$(escape "$@")"
	else
		echo "error: $*" >&2
	fi
}
warning() {
	if [ -n "${GITHUB_ACTIONS:-}" ]; then
		echo "::warning::$(escape "$@")"
	else
		echo "warning: $*" >&2
	fi
}

if [ -z "$base" ] || [ -z "${base//0/}" ]; then
	echo "No base (a new branch or a first push): building only the tip."
	commits=("$head")
elif ! git cat-file -e "$base^{commit}" 2>/dev/null; then
	echo "Base $base is not in the repository (force push?): building only the tip."
	commits=("$head")
else
	if ! git merge-base --is-ancestor "$base" "$head"; then
		echo "Base $base is not an ancestor of the tip (force push, or" \
		     "an older base): building the commits it does not have."
	fi
	mapfile -t commits < <(git rev-list --reverse --first-parent \
				"$head" "^$base")
	if [ ${#commits[@]} -eq 0 ]; then
		echo "No commits in $base..$head: building only the tip."
		commits=("$head")
	fi
fi

if [ ${#commits[@]} -gt "$max" ]; then
	skip=$((${#commits[@]} - max))
	# Shown on the run's summary too, as the job still passes.
	warning "$((skip + max)) commits, more than $max:" \
		"skipping the oldest $skip, which are not checked"
	echo "Skipped:"
	for c in "${commits[@]:0:skip}"; do
		git log -1 --format='  %h %s' "$c"
	done
	commits=("${commits[@]:skip}")
fi

if [ -z "$workdir" ]; then
	workdir=$(mktemp -d)
	trap 'rm -rf "$workdir"' EXIT
else
	mkdir -p "$workdir"
fi
src=$workdir/src
build=$workdir/build
rm -rf "$src" "$build"

# --shared: the clone borrows this repository's objects, so it costs
# little and has every commit this repository has.
git clone --quiet --shared --no-checkout "$repo" "$src"

# Configure, build and test the commit checked out in $src.
check() {
	if [ ! -f "$build/build.ninja" ]; then
		meson setup "$build" "$src" "${setup_opts[@]}" || return 1
	fi
	# A failure with a build directory configured by an earlier commit
	# might be that directory's: retry once from a fresh one.
	if ! meson compile -C "$build"; then
		echo "Build failed: retrying in a fresh build directory."
		meson setup --wipe "$build" "$src" "${setup_opts[@]}" &&
			meson compile -C "$build" || return 1
	fi
	meson test -C "$build" --print-errorlogs
}

echo "Checking ${#commits[@]} commit(s) with meson setup ${setup_opts[*]}:"
for c in "${commits[@]}"; do
	git log -1 --format='  %h %s' "$c"
done

failed=()
for c in "${commits[@]}"; do
	subject=$(git log -1 --format='%h ("%s")' "$c")
	group "$subject"
	git -C "$src" checkout --quiet --force --detach "$c"
	if check; then
		endgroup
		echo "ok: $subject"
	else
		endgroup
		error "$subject does not build or pass meson test"
		failed+=("$subject")
		# Start the next commit from a fresh build directory.
		rm -rf "$build"
	fi
done

if [ ${#failed[@]} -gt 0 ]; then
	echo "${#failed[@]} of ${#commits[@]} commit(s) failed:"
	printf '  %s\n' "${failed[@]}"
	exit 1
fi
echo "All ${#commits[@]} commit(s) build and pass meson test."
