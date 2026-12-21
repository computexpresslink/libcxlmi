#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check that the library keeps its error convention: a function that
# returns int returns 0, a CXL return code (> 0) or a negative errno, and
# neither sets errno nor reads it to tell its caller what failed. Only
# the functions that return a pointer, or cannot return a negative value,
# report an error in errno, and they are listed below.
#
# -1 is -EPERM, a real value: a stray "return -1" or "rc = -1" would read
# as "not permitted", and nothing would notice. So it fails here, in
# src/cxlmi/*.c:
#
#  1. "return -1;", "<name> = -1;" or a -1 picked by "?:", but for file
#     descriptors, poll()'s timeout and the functions in MINUS_ONE, whose
#     -1 is not an error
#  2. "errno =", but in the functions in SETS_ERRNO
#  3. "%m" or "strerror(errno)": a log prints the value it returns
#  4. a read of errno other than "-errno", or "errno == EINTR" to retry,
#     but in the functions in SETS_ERRNO
#  5. an errno name (EINVAL, EPROTO, ...) without its minus, but where
#     errno is set to it or compared with it: a positive one reads as a
#     CXL return code, or as a count
#
# and in the installed headers:
#
#  6. a comment on a function that returns int that says it returns -1
#     or fails with errno
#
# Usage: check-errno.py

import errno
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = 'src/cxlmi'
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/mock.h']

# They return a pointer, or an unsigned value, and so set errno; or they
# keep errno as it was for such a caller
SETS_ERRNO = {
    'cxlmi_new_ctx', 'cxlmi_open_mctp', 'cxlmi_open', 'cxlmi_open_mock',
    'cxlmi_endpoint_desc', 'cxlmi_endpoint_get_devname',
    'cxlmi_endpoint_get_userdata', 'cxlmi_endpoint_get_timeout',
    'init_endpoint', 'uuid_name',
    # keep errno across what they do: see each
    'cxlmi__msg', 'mock_delay', 'notify_close',
}

# their -1 is not an error: "no such hop type"
MINUS_ONE = {'tunnel_hop_max_id'}

# -1 that is not an errno: a closed file descriptor, poll() for ever, the
# "unspoiled" kind of a mock reply
MINUS_ONE_LHS = re.compile(
    r'(?:\b(?:fd|sd|fmapi_sd|epfd|mock_rx|mock_tx|timeout|sd\[\d\]|'
    r'sd\[0\] = n->sd\[1\] = n->mock_rx = n->mock_tx)|\*fd)\s*=\s*-1\s*;')

# A definition starts at the first column: its return type, then its name
# and "(", maybe on a line of their own after an attribute.
FUNC = re.compile(r'^(?:[A-Za-z_][^;]*?\b)?(\w+)\s*\([^;]*$')
NOT_NAMES = {'__attribute__', 'if', 'for', 'while', 'switch', 'return',
             'sizeof'}
RETURN_MINUS_ONE = re.compile(r'\breturn\s+-1\s*;|[^=!<>]=\s*-1\s*;|'
                              r'[?:]\s*-1\b')
ERRNO_SET = re.compile(r'\berrno\s*=[^=]')
ERRNO_READ = re.compile(r'\berrno\b')
ERRNO_OK = re.compile(r'-errno\b|\berrno\s*==\s*EINTR\b')
# an errno name, but negated, or set in errno or compared with it
# (errno.errorcode, by number, has one name of each: not EOPNOTSUPP)
ERRNO_NAME = re.compile(r'\b(?:' + '|'.join(
    sorted(n for n in dir(errno) if re.fullmatch(r'E[A-Z0-9]+', n)))
                        + r')\b')
ERRNO_NAME_OK = re.compile(r'-\s*E[A-Z0-9]+\b|'
                           r'\berrno\s*[!=]?=\s*E[A-Z0-9]+\b')


def uncomment(text):
    # Keep the newlines, so line numbers stay right; strings stay
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: '\n' * m.group(0).count('\n') or ' ', text,
                  flags=re.S)


def check_source(path, errors):
    text = uncomment(open(os.path.join(ROOT, path)).read())
    func = None
    for n, line in enumerate(text.split('\n'), 1):
        m = FUNC.match(line)
        if m and not line.startswith('#') and m.group(1) not in NOT_NAMES:
            func = m.group(1)
        elif line.startswith('}'):
            func = None
        if func is None:
            continue

        def fail(what):
            errors.append(f'{path}:{n}: {func}(): {what}: {line.strip()}')

        if RETURN_MINUS_ONE.search(line) and func not in MINUS_ONE and \
                not MINUS_ONE_LHS.search(line):
            fail('-1 is -EPERM: return a negative errno')
        if ERRNO_NAME.search(ERRNO_NAME_OK.sub('', line)):
            fail('an errno name without its minus')
        if '%m' in line or 'strerror(errno)' in line:
            fail('log the value returned, not errno')
        if func in SETS_ERRNO:
            continue
        if ERRNO_SET.search(line):
            fail('errno set by a function that returns its error')
        elif ERRNO_READ.search(ERRNO_OK.sub('', line)):
            fail('errno read other than as -errno')


# The declaration a comment block documents, right after it
DECL = re.compile(r'\s*((?:const\s+)?[\w\s]*?)\b(cxlmi_\w+)\s*\(')


def check_header(path, errors):
    text = open(os.path.join(ROOT, path)).read()
    # each comment block, with the line it starts on
    for m in re.finditer(r'/\*.*?\*/', text, re.S):
        block = m.group(0)
        d = DECL.match(text, m.end())
        # only the functions that return int: the others return NULL or
        # an unsigned value, with errno
        if not d or d.group(1).split() != ['int']:
            continue
        flat = re.sub(r'\s*\n\s*\*?\s*', ' ', block)
        for bad in re.finditer(r'-1 with errno|-1, with errno|or -1\b|'
                               r'returns? -1\b|fails with -1\b|'
                               r'with errno (?:set|E)|errno is set', flat):
            line = text.count('\n', 0, m.start()) + 1
            errors.append(f'{path}:{line}: "{bad.group(0)}": a failure '
                          'is a negative errno')


def main():
    errors = []
    for name in sorted(os.listdir(os.path.join(ROOT, SOURCES))):
        if name.endswith('.c'):
            check_source(os.path.join(SOURCES, name), errors)
    for path in HEADERS:
        check_header(path, errors)
    for e in errors:
        print(e)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
