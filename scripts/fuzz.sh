#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Build the libFuzzer fuzz targets of tests/fuzz with clang, AddressSanitizer
# and UndefinedBehaviorSanitizer, and run each for a while: from its seeds,
# the regression inputs of tests/fuzz/corpus/<target>, and the corpus of
# earlier runs, which it adds to and then minimizes. A crash, leak, timeout
# or out-of-memory fails the run, with the input that caused it left in the
# output directory. The CI's Fuzz workflow runs this, as is.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

BUILD="$PROJECT_DIR/build-fuzz"
TIME=60
CORPUS=""
OUT=""
TARGETS=()

usage() {
    cat <<USAGE
Usage: $0 [options] [target...]

Targets: cmd, tunnel, notify (default: all that were built)

Options:
  -b, --build <dir>     Build directory (default: build-fuzz). Configured,
                        if it is not, with CC (default clang) and
                          -Dfuzz=enabled -Db_sanitize=address,undefined
                          -Db_lundef=false -Ddefault_library=static
  -t, --time <secs>     How long to fuzz each target, at least 1
                        (default: 60)
  -c, --corpus <dir>    Corpus kept between runs, a directory per target,
                        minimized after each run that found no failure
                        (default: <build>/fuzz-corpus)
  -o, --out <dir>       Where the seeds, logs and the inputs that failed go
                        (default: <build>/fuzz-out)
  -h, --help            Show this help

A failing input is replayed with
  <build>/tests/fuzz/fuzz-<target> <input>
or, without libFuzzer, under any compiler or Valgrind,
  <build>/tests/fuzz/fuzz-<target>-replay --no-seeds <input>
USAGE
    exit "${1:-1}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        -b|--build) BUILD="$2"; shift 2 ;;
        -t|--time) TIME="$2"; shift 2 ;;
        -c|--corpus) CORPUS="$2"; shift 2 ;;
        -o|--out) OUT="$2"; shift 2 ;;
        -h|--help) usage 0 ;;
        -*) echo "Unknown option: $1" >&2; usage ;;
        *) TARGETS+=("$1"); shift ;;
    esac
done

# Not 0 either, which libFuzzer's -max_total_time takes as no limit at all.
case "$TIME" in
    ''|*[!0-9]*) TIME=0 ;;
esac
if [ "$TIME" -lt 1 ]; then
    echo "--time takes a number of seconds, at least 1" >&2
    exit 1
fi

if [ ! -f "$BUILD/build.ninja" ]; then
    echo "[*] Configuring $BUILD"
    CC="${CC:-clang}" meson setup "$BUILD" "$PROJECT_DIR" \
        -Dfuzz=enabled -Db_sanitize=address,undefined -Db_lundef=false \
        -Ddefault_library=static
fi
meson compile -C "$BUILD"

FUZZ_DIR="$BUILD/tests/fuzz"
CORPUS="${CORPUS:-$BUILD/fuzz-corpus}"
OUT="${OUT:-$BUILD/fuzz-out}"
mkdir -p "$CORPUS" "$OUT"

if [ ${#TARGETS[@]} -eq 0 ]; then
    for t in cmd tunnel notify; do
        [ -x "$FUZZ_DIR/fuzz-$t" ] && TARGETS+=("$t")
    done
fi
if [ ${#TARGETS[@]} -eq 0 ]; then
    echo "No fuzz targets in $FUZZ_DIR: was it configured with -Dfuzz=enabled?" >&2
    exit 1
fi

export ASAN_OPTIONS="abort_on_error=1:detect_leaks=1${ASAN_OPTIONS:+:$ASAN_OPTIONS}"
export UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1${UBSAN_OPTIONS:+:$UBSAN_OPTIONS}"

failed=()
for t in "${TARGETS[@]}"; do
    bin="$FUZZ_DIR/fuzz-$t"
    if [ ! -x "$bin" ]; then
        echo "No fuzz target $t in $FUZZ_DIR" >&2
        exit 1
    fi

    seeds="$OUT/seeds/$t"
    rm -rf "$seeds"
    mkdir -p "$OUT/seeds" "$CORPUS/$t"
    "$FUZZ_DIR/fuzz-seeds" "$t" "$seeds"

    dirs=("$CORPUS/$t" "$seeds")
    if [ -d "$PROJECT_DIR/tests/fuzz/corpus/$t" ]; then
        dirs+=("$PROJECT_DIR/tests/fuzz/corpus/$t")
    fi

    rm -f "$OUT/$t"-crash-* "$OUT/$t"-leak-* "$OUT/$t"-timeout-* \
        "$OUT/$t"-oom-* "$OUT/$t"-slow-unit-*
    echo "[*] Fuzzing $t for $TIME s"
    rc=0
    "$bin" -max_total_time="$TIME" -max_len=65536 -timeout=10 \
        -rss_limit_mb=2048 -artifact_prefix="$OUT/$t-" \
        -print_final_stats=1 "${dirs[@]}" >"$OUT/$t.log" 2>&1 || rc=$?
    grep -E '^#[0-9]+[[:space:]]+(INITED|DONE)|^stat::' "$OUT/$t.log" || true

    # Any input left fails the run, a slow-unit- one too, with which
    # libFuzzer exits 0: it took at least -report_slow_units, 10 s by
    # default, as long as -timeout, but ended before the timeout was seen.
    mapfile -t artifacts < <(find "$OUT" -maxdepth 1 -name "$t-*" -type f | sort)
    if [ "$rc" -ne 0 ] || [ ${#artifacts[@]} -ne 0 ]; then
        echo "[!] fuzz-$t failed (exit $rc); the end of $OUT/$t.log:"
        tail -n 60 "$OUT/$t.log"
        for a in "${artifacts[@]}"; do
            printf '[!] Replay: %q %q\n' "$bin" "$a"
            printf '[!]     or: %q --no-seeds %q\n' "$FUZZ_DIR/fuzz-$t-replay" "$a"
        done
        failed+=("$t")
        continue
    fi

    # Keep, of the corpus, only the inputs that cover what it covers, for
    # it not to grow with each run. A failure leaves it as it is, and so
    # does a path with white space: libFuzzer runs the merge in a shell
    # command of its own, with its paths unquoted.
    case "$bin$CORPUS$OUT" in
        *[[:space:]]*)
            echo "[*] Corpus of $t not minimized: libFuzzer cannot merge paths with spaces"
            continue ;;
    esac
    merged="$OUT/$t.corpus"
    rm -rf "$merged"
    mkdir "$merged"
    before=$(find "$CORPUS/$t" -type f | wc -l)
    mrc=0
    "$bin" -merge=1 -max_len=65536 -timeout=10 -rss_limit_mb=2048 \
        -artifact_prefix="$OUT/$t.merge-" "$merged" "$CORPUS/$t" \
        >"$OUT/$t.merge.log" 2>&1 || mrc=$?
    after=$(find "$merged" -type f | wc -l)
    if [ "$mrc" -eq 0 ] && { [ "$after" -gt 0 ] || [ "$before" -eq 0 ]; }; then
        rm -rf "${CORPUS:?}/$t"
        mv "$merged" "$CORPUS/$t"
        echo "[*] Corpus of $t: $before inputs, $after once minimized"
    else
        echo "[!] Corpus of $t not minimized (exit $mrc, $after of $before inputs kept); see $OUT/$t.merge.log"
        rm -rf "$merged"
    fi
done

if [ ${#failed[@]} -ne 0 ]; then
    echo "[!] Failed: ${failed[*]}"
    exit 1
fi
echo "[*] No failures: ${TARGETS[*]}"
