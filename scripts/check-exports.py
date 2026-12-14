#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check that every function the installed headers declare is defined in
# src/cxlmi/ with CXLMI_EXPORT, so it stays exported when the library is
# built with hidden visibility. A function defined more than once (for
# example, once per #ifdef branch) must be marked every time.
#
# Usage: check-exports.py

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/api-types.h', 'src/cxlmi/log.h']
SOURCES = 'src/cxlmi'

DECL = re.compile(r'\b(cxlmi_\w+)\s*\([^;{)]*\)\s*;')
# A definition: the name and its parameters, then a body. What comes
# before the name, back to the previous statement, block or directive, is
# its return type and storage class, which may span lines.
DEF = re.compile(r'\b(cxlmi_\w+)\s*\(([^;{}()]*(?:\([^;{}()]*\)[^;{}()]*)*)\)'
                 r'\s*\{')
PREFIX_END = re.compile(r'[;{}]|^[ \t]*#[^\n]*$', re.M)


def uncomment(text):
    # Keep the newlines, so line numbers stay right
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: '\n' * m.group(0).count('\n') or ' ', text,
                  flags=re.S)


def main():
    declared = set()
    for path in HEADERS:
        text = uncomment(open(os.path.join(ROOT, path)).read())
        # Macro bodies are not declarations
        text = re.sub(r'^[ \t]*#[ \t]*define[^\n]*(?:\\\n[^\n]*)*', '',
                      text, flags=re.M)
        declared.update(DECL.findall(text))

    defined = {}
    for name in sorted(os.listdir(os.path.join(ROOT, SOURCES))):
        if not name.endswith('.c'):
            continue
        path = os.path.join(SOURCES, name)
        text = uncomment(open(os.path.join(ROOT, path)).read())
        for m in DEF.finditer(text):
            func = m.group(1)
            if func not in declared:
                continue
            before = text[:m.start(1)]
            ends = list(PREFIX_END.finditer(before))
            prefix = before[ends[-1].end():] if ends else before
            # A call inside an expression, not a definition
            if re.search(r'[=(,!&|?:]|\breturn\b', prefix):
                continue
            line = text.count('\n', 0, m.start(1)) + 1
            defined.setdefault(func, []).append(
                (path, line, 'CXLMI_EXPORT' in prefix))

    errors = 0
    for func in sorted(declared):
        if func not in defined:
            print(f'{func}() is declared in an installed header but defined '
                  f'nowhere in {SOURCES}/')
            errors += 1
            continue
        for path, line, exported in defined[func]:
            if not exported:
                print(f'{path}:{line}: {func}() is not marked CXLMI_EXPORT')
                errors += 1

    print(f'{len(declared)} public functions checked: '
          f'{"ok" if not errors else f"{errors} problem(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
