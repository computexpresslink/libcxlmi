#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check that every function the installed headers declare is defined in
# src/cxlmi/ with CXLMI_EXPORT, so it stays exported when the library is
# built with hidden visibility. A function defined more than once (for
# example, once per #ifdef branch) must be marked every time. And that
# every function marked CXLMI_EXPORT is declared by an installed header:
# one that is not would be exported, so ABI, but no user could see it, nor
# check-abi.sh compare it. And that src/libcxlmi.map, the version script,
# lists every one of those functions once, and nothing else: a function it
# does not list is not exported, whatever CXLMI_EXPORT says.
#
# Usage: check-exports.py

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/api-types.h', 'src/cxlmi/log.h',
           'src/cxlmi/mock.h']
SOURCES = 'src/cxlmi'
MAP = 'src/libcxlmi.map'

DECL = re.compile(r'\b(cxlmi_\w+)\s*\([^;{)]*\)\s*;')
# A definition: the name and its parameters, then a body. What comes
# before the name, back to the previous statement, block or directive, is
# its return type and storage class, which may span lines.
DEF = re.compile(r'\b(cxlmi_\w+)\s*\(([^;{}()]*(?:\([^;{}()]*\)[^;{}()]*)*)\)'
                 r'\s*\{')
PREFIX_END = re.compile(r'[;{}]|^[ \t]*#[^\n]*$', re.M)
# What CXLMI_EXPORT marks: the name before the parameters
EXPORT = re.compile(r'\bCXLMI_EXPORT\b[^;{}(]*?\b(\w+)\s*\(')


def uncomment(text):
    # Keep the newlines, so line numbers stay right
    return re.sub(r'/\*.*?\*/|//[^\n]*',
                  lambda m: '\n' * m.group(0).count('\n') or ' ', text,
                  flags=re.S)


def read_map():
    """The names the version script exports, each with its line, and what
    in it this check cannot read, each with its line"""
    names, unread = [], []
    text = open(os.path.join(ROOT, MAP)).read()
    # Comments, in one pass from the left as ld reads them: '#' to the end
    # of the line (a '/*' in it too), and /* */
    text = re.sub(r'/\*.*?\*/|#[^\n]*',
                  lambda m: '\n' * m.group(0).count('\n'), text, flags=re.S)
    toks = []
    for line, raw in enumerate(text.split('\n'), 1):
        toks += [(t, line) for t in
                 re.findall(r'"[^"\n]*"|[^\s;{}:"]+|[;{}:]', raw)]
    # Outside a node, its name and the one it inherits; inside, a name
    # before any 'global:' or 'local:' is global, as ld and lld take it.
    # The map is a list of plain names: an extern block, a block in a
    # node, is not read but refused, wherever it is.
    scope, depth = None, 0
    for k, (tok, line) in enumerate(toks):
        nxt = toks[k + 1][0] if k + 1 < len(toks) else ''
        if tok == '{':
            if depth:
                unread.append((tok, line))
            else:
                scope = 'global'
            depth += 1
        elif tok == '}':
            depth = max(depth - 1, 0)
            if not depth:
                scope = None
        elif scope is None or tok in (';', ':'):
            continue
        elif depth > 1 or tok == 'extern':
            unread.append((tok, line))
        elif tok in ('global', 'local') and nxt == ':':
            scope = tok
        elif scope == 'local':
            continue
        elif re.fullmatch(r'"?cxlmi_\w+"?', tok):
            names.append((tok.strip('"'), line))
        else:
            # a pattern, or anything else this does not read
            unread.append((tok, line))
    return names, unread


def main():
    declared = set()
    for path in HEADERS:
        text = uncomment(open(os.path.join(ROOT, path)).read())
        # Macro bodies are not declarations
        text = re.sub(r'^[ \t]*#[ \t]*define[^\n]*(?:\\\n[^\n]*)*', '',
                      text, flags=re.M)
        declared.update(DECL.findall(text))

    defined = {}
    undeclared = []
    for name in sorted(os.listdir(os.path.join(ROOT, SOURCES))):
        if not name.endswith('.c'):
            continue
        path = os.path.join(SOURCES, name)
        text = uncomment(open(os.path.join(ROOT, path)).read())
        for m in EXPORT.finditer(text):
            if m.group(1) not in declared:
                line = text.count('\n', 0, m.start(1)) + 1
                undeclared.append((path, line, m.group(1)))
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

    for path, line, func in undeclared:
        print(f'{path}:{line}: {func}() is marked CXLMI_EXPORT but declared '
              f'in no installed header')
        errors += 1

    mapped = {}
    names, unread = read_map()
    for tok, line in unread:
        print(f'{MAP}:{line}: {tok}: list each function by its name')
        errors += 1
    for name, line in names:
        if name in mapped:
            print(f'{MAP}:{line}: {name} is listed twice (also at line '
                  f'{mapped[name]})')
            errors += 1
            continue
        mapped[name] = line
        if name not in declared:
            print(f'{MAP}:{line}: {name} is listed but declared in no '
                  f'installed header')
            errors += 1
    for func in sorted(declared - mapped.keys()):
        print(f'{func}() is declared in an installed header but not listed '
              f'in {MAP}, so it is not exported')
        errors += 1

    print(f'{len(declared)} public functions checked: '
          f'{"ok" if not errors else f"{errors} problem(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
