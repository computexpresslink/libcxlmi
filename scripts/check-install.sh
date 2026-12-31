#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Install a configured build into a temporary DESTDIR and check that
# programs can be built against the installed headers and library:
#   - every installed header compiles on its own, as C and as C++
#   - a program using the API links via pkg-config and runs
#   - an application with its own "log.h" can include <libcxlmi.h>
#     in either order
#
# Usage: scripts/check-install.sh <builddir>

set -eu

builddir=${1:?usage: $0 <builddir>}
cc=${CC:-cc}
cxx=${CXX:-c++}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dest="$tmp/dest"

meson install -C "$builddir" --destdir "$dest" --quiet

pcfile=$(find "$dest" -name libcxlmi.pc | head -n 1)
if [ -z "$pcfile" ]; then
	echo "libcxlmi.pc was not installed" >&2
	exit 1
fi

# The .pc file names the real prefix; point it into DESTDIR instead.
PKG_CONFIG_PATH=$(dirname "$pcfile")${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}
export PKG_CONFIG_PATH
prefix=$(pkg-config --variable=prefix libcxlmi)
pc() { pkg-config --define-variable=prefix="$dest$prefix" "$@" libcxlmi; }

cflags=$(pc --cflags)
libs=$(pc --libs)
incdir=$(pc --variable=includedir)
libdir=$(pc --variable=libdir)

fail=0
check() {
	desc=$1; shift
	if "$@" >"$tmp/out" 2>&1; then
		echo "ok   $desc"
	else
		echo "FAIL $desc"
		sed 's/^/     /' "$tmp/out"
		fail=1
	fi
}

# Each installed header must be self-contained.
for hdr in $(cd "$incdir" && find . -name '*.h' | sed 's|^\./||' | sort); do
	printf '#include <%s>\n' "$hdr" >"$tmp/hdr.c"
	check "C   header $hdr" \
		"$cc" -Wall -Werror $cflags -fsyntax-only "$tmp/hdr.c"
	# Valid ISO C: e.g. no array of a struct with a flexible array member
	check "C11 pedantic header $hdr" \
		"$cc" -std=c11 -Wall -Wpedantic -Werror $cflags -fsyntax-only \
		"$tmp/hdr.c"
	if command -v "$cxx" >/dev/null 2>&1; then
		check "C++ header $hdr" \
			"$cxx" -Wall -Werror $cflags -fsyntax-only -x c++ "$tmp/hdr.c"
	fi
done

# Every tunnel macro must expand to valid code, in C and C++ (the
# CXLMI_TUNNEL*() compound literals in C only), with every hop type.
cat >"$tmp/tunnel.c" <<'EOF'
#include <libcxlmi.h>

/* a command's int goes to cxlmi_cmd_retcode_tostr() as it is */
const char *why(struct cxlmi_endpoint *ep);
const char *why(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc = cxlmi_cmd_identify(ep, CXLMI_NO_TUNNEL, &id);

	if (rc > 0)
		return cxlmi_cmd_retcode_tostr(rc);
	return rc ? "not a return code" : cxlmi_cmd_retcode_tostr(CXLMI_RET_SUCCESS);
}

int f(struct cxlmi_endpoint *ep, int port, unsigned int ld);
int f(struct cxlmi_endpoint *ep, int port, unsigned int ld)
{
	struct cxlmi_cmd_identify_rsp id;
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(h, port, ld);
	DEFINE_CXLMI_TUNNEL_MLD(a, 1);
	DEFINE_CXLMI_TUNNEL_SWITCH(b, 2);
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(c, 3, 4);
	DEFINE_CXLMI_TUNNEL_MHD(d);
	DEFINE_CXLMI_TUNNEL(e, { CXLMI_TUNNEL_HOP_PBR_PID, 0xfff },
			    { CXLMI_TUNNEL_HOP_PBR_PORT, 5 },
			    { CXLMI_TUNNEL_HOP_PORT, 6 },
			    { CXLMI_TUNNEL_HOP_LD_POOL, 0 },
			    { CXLMI_TUNNEL_HOP_LD, 7 });
	struct cxlmi_tunnel_info g = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_LD, 9 });
	/* variables, as the header says to write them */
	enum cxlmi_tunnel_hop_type type = CXLMI_TUNNEL_HOP_PBR_PID;
	DEFINE_CXLMI_TUNNEL(v, { (uint8_t)type, (uint16_t)port },
			    { CXLMI_TUNNEL_HOP_LD, (uint16_t)ld });
	int rc = 0;

	rc |= cxlmi_cmd_identify(ep, &a, &id);
	rc |= cxlmi_cmd_identify(ep, &b, &id);
	rc |= cxlmi_cmd_identify(ep, &c, &id);
	rc |= cxlmi_cmd_identify(ep, &d, &id);
	rc |= cxlmi_cmd_identify(ep, &e, &id);
	rc |= cxlmi_cmd_identify(ep, &g, &id);
	rc |= cxlmi_cmd_identify(ep, &h, &id);
	rc |= cxlmi_cmd_identify(ep, &v, &id);
	rc |= cxlmi_cmd_identify(ep, CXLMI_NO_TUNNEL, &id);
#ifndef __cplusplus
	rc |= cxlmi_cmd_identify(ep, CXLMI_TUNNEL_MLD(1), &id);
	rc |= cxlmi_cmd_identify(ep, CXLMI_TUNNEL_SWITCH(2), &id);
	rc |= cxlmi_cmd_identify(ep, CXLMI_TUNNEL_SWITCH_MLD(port, ld), &id);
	rc |= cxlmi_cmd_identify(ep, CXLMI_TUNNEL_MHD, &id);
#endif
	return rc;
}
EOF
check "tunnel macros, C11" \
	"$cc" -std=c11 -Wall -Wextra -Wpedantic -Werror $cflags -fsyntax-only \
	"$tmp/tunnel.c"
if command -v "$cxx" >/dev/null 2>&1; then
	# not -Wpedantic: the payload structs' flexible array members are
	# a GNU extension in C++
	for std in c++17 c++20; do
		check "tunnel macros, $std" \
			"$cxx" -std=$std -Wall -Wextra -Werror \
			$cflags -fsyntax-only -x c++ "$tmp/tunnel.c"
	done
fi

cat >"$tmp/consumer.c" <<'EOF'
#include <libcxlmi.h>

int main(void)
{
	struct cxlmi_ctx *ctx;

	ctx = cxlmi_new_ctx(stderr, CXLMI_DEFAULT_LOGLEVEL);
	if (!ctx)
		return 1;
	cxlmi_free_ctx(ctx);
	return 0;
}
EOF
check "link and run a program via pkg-config" \
	sh -c '"$1" -Wall -Werror $2 "$3" -o "$4" $5 &&
	       LD_LIBRARY_PATH="$6" "$4"' \
	sh "$cc" "$cflags" "$tmp/consumer.c" "$tmp/consumer" "$libs" "$libdir"

# The mock API is installed, for testing code against a mock endpoint.
cat >"$tmp/mock.c" <<'EOF'
#include <libcxlmi.h>
#include <cxlmi/mock.h>

int main(void)
{
	struct cxlmi_cmd_identify_rsp rsp = { .vendor_id = 0x1234 }, ret;
	struct cxlmi_endpoint *ep;
	struct cxlmi_ctx *ctx;
	int rc = 1;

	ctx = cxlmi_new_ctx(stderr, CXLMI_DEFAULT_LOGLEVEL);
	if (!ctx)
		return 1;
	ep = cxlmi_open_mock(ctx);
	if (ep &&
	    !cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				     &rsp, sizeof(rsp)) &&
	    !cxlmi_cmd_identify(ep, CXLMI_NO_TUNNEL, &ret) &&
	    ret.vendor_id == 0x1234)
		rc = 0;
	if (ep)
		cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
	return rc;
}
EOF
check "link and run a mock endpoint program via pkg-config" \
	sh -c '"$1" -Wall -Werror $2 "$3" -o "$4" $5 &&
	       LD_LIBRARY_PATH="$6" "$4"' \
	sh "$cc" "$cflags" "$tmp/mock.c" "$tmp/mock" "$libs" "$libdir"
if command -v "$cxx" >/dev/null 2>&1; then
	check "C++17 header cxlmi/mock.h" \
		"$cxx" -std=c++17 -Wall -Werror $cflags -fsyntax-only -x c++ \
		"$tmp/mock.c"
fi

# Applications commonly have their own log.h; the library's must not
# collide with it whichever comes first.
mkdir -p "$tmp/app"
cat >"$tmp/app/log.h" <<'EOF'
#ifndef _LOG_H
#define _LOG_H
void app_log(const char *msg);
#endif
EOF
cat >"$tmp/app/first.c" <<'EOF'
#include "log.h"
#include <libcxlmi.h>
void f(void) { app_log("x"); (void)cxlmi_new_ctx(stderr, CXLMI_DEFAULT_LOGLEVEL); }
EOF
cat >"$tmp/app/second.c" <<'EOF'
#include <libcxlmi.h>
#include "log.h"
void f(void) { app_log("x"); (void)cxlmi_new_ctx(stderr, CXLMI_DEFAULT_LOGLEVEL); }
EOF
for order in first second; do
	check "app log.h included $order" \
		"$cc" -Wall -Werror -I"$tmp/app" $cflags -fsyntax-only \
		"$tmp/app/$order.c"
done

exit $fail
