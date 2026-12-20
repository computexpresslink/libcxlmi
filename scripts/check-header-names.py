#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check the names the installed headers put in every user's namespace:
# each macro, struct, union, enum, enumerator, typedef and function must
# start with cxlmi_, CXLMI_, DEFINE_CXLMI_ or (for include guards)
# LIBCXLMI_, and none may be a reserved identifier (C11 7.1.3: a leading
# underscore followed by an uppercase letter or another underscore).
#
# Usage: check-header-names.py

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/api-types.h', 'src/cxlmi/log.h',
           'src/cxlmi/mock.h']

PREFIX = re.compile(r'^(cxlmi_|CXLMI_|DEFINE_CXLMI_|LIBCXLMI_)')
RESERVED = re.compile(r'\b(_[A-Z_]\w*)\b')
# Not ours to rename: the language's own
ALLOWED = {'__attribute__', '__cplusplus', '__VA_ARGS__'}


def uncomment(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: '\n' * m.group(0).count('\n') or ' ', text,
                  flags=re.S)


def blank(m):
    return re.sub(r'[^\n]', ' ', m.group(0))


def declarations(text):
    """Yield (position, statement) for each declaration at file scope.

    Preprocessor lines and the bodies of structs, unions and enums are
    left out, and extern "C" { opens no block."""
    text = re.sub(r'^[ \t]*#(?:\\\n|[^\n])*', blank, text, flags=re.M)
    text = re.sub(r'\bextern\s*"C"\s*\{', blank, text)
    depth, start, stmt = 0, None, []
    for pos, c in enumerate(text):
        if c == '{':
            depth += 1
        elif c == '}':
            # the extern "C" block's closing brace is at file scope
            depth = max(depth - 1, 0)
        elif depth == 0 and c == ';':
            if start is not None:
                yield start, ''.join(stmt)
            start, stmt = None, []
        elif depth == 0:
            if start is None and not c.isspace():
                start = pos
            stmt.append(c)


def strip_attributes(stmt):
    while True:
        m = re.search(r'\b__attribute__\s*\(', stmt)
        if not m:
            return stmt
        depth, end = 0, m.end() - 1
        for end in range(m.end() - 1, len(stmt)):
            depth += {'(': 1, ')': -1}.get(stmt[end], 0)
            if depth == 0:
                break
        stmt = stmt[:m.start()] + ' ' + stmt[end + 1:]


def declared_name(stmt):
    """The name a declaration declares, or None for a struct, union or
    enum that declares only its tag."""
    stmt = strip_attributes(stmt)
    if re.match(r'\s*typedef\b', stmt):
        # a pointer to a function: typedef void (*name)(...)
        m = re.search(r'\(\s*\*\s*(\w+)\s*\)', stmt)
        if m:
            return m.group(1)
        return re.findall(r'\w+', stmt)[-1]
    if '(' in stmt:
        # a function: the name before its parameters
        return re.match(r'[^(]*?(\w+)\s*\(', stmt).group(1)
    if re.fullmatch(r'\s*(struct|union|enum)\s+\w+\s*', stmt):
        return None
    return re.findall(r'\w+', stmt)[-1]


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
        for pos, stmt in declarations(text):
            name = declared_name(stmt)
            if name is None:
                continue
            checked += 1
            if not PREFIX.match(name):
                report(pos, f'{name} has no cxlmi prefix')
        for m in RESERVED.finditer(text):
            if m.group(1) not in ALLOWED:
                report(m.start(1), f'{m.group(1)} is a reserved identifier')

    print(f'{checked} public names checked: '
          f'{"ok" if not errors else f"{errors} problem(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
