#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check the names the installed headers, and test.h (which projects using
# libcxlmi as a subproject include), put in every user's namespace:
# each macro, struct, union, enum and enumerator must start with cxlmi_,
# CXLMI_, DEFINE_CXLMI_ or (for include guards) LIBCXLMI_, and none may be
# a reserved identifier (C11 7.1.3: a leading underscore followed by an
# uppercase letter or another underscore).
#
# Usage: check-header-names.py

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/api-types.h', 'src/cxlmi/log.h',
           'src/cxlmi/test.h']

PREFIX = re.compile(r'^(cxlmi_|CXLMI_|DEFINE_CXLMI_|LIBCXLMI_)')
RESERVED = re.compile(r'\b(_[A-Z_]\w*)\b')
# Not ours to rename: the language's own
ALLOWED = {'__attribute__', '__cplusplus', '__VA_ARGS__'}


def uncomment(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: '\n' * m.group(0).count('\n') or ' ', text,
                  flags=re.S)


def main():
    errors, checked = 0, 0
    for path in HEADERS:
        text = uncomment(open(os.path.join(ROOT, path)).read())

        def report(pos, msg):
            nonlocal errors
            print(f'{path}:{text.count(chr(10), 0, pos) + 1}: {msg}')
            errors += 1

        for m in re.finditer(r'^[ \t]*#[ \t]*define[ \t]+(\w+)', text, re.M):
            checked += 1
            if not PREFIX.match(m.group(1)):
                report(m.start(1), f'macro {m.group(1)} has no cxlmi prefix')
        for m in re.finditer(r'\b(struct|union|enum)[ \t]+(\w+)[ \t\n]*\{',
                             text):
            checked += 1
            if not PREFIX.match(m.group(2)):
                report(m.start(2), f'{m.group(1)} {m.group(2)} has no '
                       f'cxlmi prefix')
        for m in re.finditer(r'\benum\b[^{;]*\{([^}]*)\}', text):
            for e in re.finditer(r'(?:^|,)\s*(\w+)', m.group(1)):
                checked += 1
                if not PREFIX.match(e.group(1)):
                    report(m.start(1) + e.start(1),
                           f'enumerator {e.group(1)} has no cxlmi prefix')
        for m in RESERVED.finditer(text):
            if m.group(1) not in ALLOWED:
                report(m.start(1), f'{m.group(1)} is a reserved identifier')

    print(f'{checked} public names checked: '
          f'{"ok" if not errors else f"{errors} problem(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
