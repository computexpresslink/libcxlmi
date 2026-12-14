#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check the command references against the headers: each payload struct,
# function prototype and DEFINE_CXLMI_TUNNEL_*() macro the docs show must
# be the one in src/libcxlmi.h, src/cxlmi/api-types.h or src/cxlmi/log.h,
# token for token, and each command function must be documented.
#
# Comments, whitespace and __attribute__((packed)) are ignored, and
# numbers are compared by value (0x6 is 6).
#
# Usage: check-doc-references.py

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/api-types.h', 'src/cxlmi/log.h']
REFERENCES = ['docs/Generic-Component-Commands.md',
              'docs/Memory-Device-Commands.md', 'docs/FM-API.md']
# Docs that document a command outside the references
OTHER_DOCS = ['docs/Vendor-Specific-Commands.md']
# Functions named like commands that are not commands
NOT_COMMANDS = {'cxlmi_cmd_retcode_tostr'}

FENCE = re.compile(r'^[ \t]*```[ \t]*([A-Za-z]*)[ \t]*\n(.*?)^[ \t]*```',
                   re.M | re.S)
TOKEN = re.compile(r'#\s*\w+|0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*|\w+|[^\s\w]')
STRUCT = re.compile(r'\bstruct\s+(\w+)\s*\{')
PROTO = re.compile(r'^[ \t]*(?:CXLMI_EXPORT\s+)?(?:const\s+)?\w+[\w \t]*?'
                   r'[\s*]\**(cxlmi_\w+)\s*\([^;{)]*\)\s*;', re.M)
MACRO_DEF = re.compile(r'^[ \t]*#[ \t]*define[ \t]+(DEFINE_CXLMI_\w+)'
                       r'\(([^)]*)\)', re.M)
MACRO_DOC = re.compile(r'^[ \t]*(DEFINE_CXLMI_\w+)\(([^)]*)\)[ \t]*;?[ \t]*$',
                       re.M)


def uncomment(text):
    return re.sub(r'/\*.*?\*/|//[^\n]*', ' ', text, flags=re.S)


def tokens(text):
    toks = TOKEN.findall(text)
    out = []
    for t in toks:
        if re.fullmatch(r'0[xX][0-9a-fA-F]+[uUlL]*|\d+[uUlL]*', t):
            t = str(int(t.rstrip('uUlL'), 0))
        out.append(t)
    joined = ' '.join(out)
    joined = re.sub(r'__attribute__ \( \( packed \) \)', ' ', joined)
    return joined.split()


def definitions(text):
    """The structs, prototypes and macros in some C, as {(kind, name): [text]}."""
    text = uncomment(text)
    found = {}
    for m in STRUCT.finditer(text):
        i, depth = m.end(), 1
        while depth and i < len(text):
            depth += (text[i] == '{') - (text[i] == '}')
            i += 1
        end = text.find(';', i)
        found.setdefault(('struct', m.group(1)), []).append(
            text[m.start():end + 1])
    for m in PROTO.finditer(text):
        found.setdefault(('function', m.group(1)), []).append(m.group(0))
    for m in MACRO_DEF.finditer(text):
        found.setdefault(('macro', m.group(1)), []).append(
            f'{m.group(1)}({m.group(2)})')
    return found


def doc_definitions(text):
    """As definitions(), plus macros shown by name and parameters."""
    found = definitions(text)
    for m in MACRO_DOC.finditer(uncomment(text)):
        found.setdefault(('macro', m.group(1)), []).append(
            f'{m.group(1)}({m.group(2)})')
    return found


def first_difference(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def main():
    headers = {}
    for path in HEADERS:
        for key, texts in definitions(open(os.path.join(ROOT, path)).read()).items():
            headers.setdefault(key, []).extend(texts)

    errors, checked, documented = 0, 0, set()
    for path in REFERENCES + OTHER_DOCS:
        text = open(os.path.join(ROOT, path)).read()
        for m in FENCE.finditer(text):
            if m.group(1).lower() != 'c':
                continue
            line = text.count('\n', 0, m.start()) + 1
            defs = doc_definitions(m.group(2))
            if not defs:
                if path in REFERENCES:
                    print(f'{path}:{line}: no struct, prototype or macro')
                    errors += 1
                continue
            for (kind, name), texts in defs.items():
                documented.add(name)
                for doc in texts:
                    checked += 1
                    want = [tokens(h) for h in headers.get((kind, name), [])]
                    got = tokens(doc)
                    if not want:
                        print(f'{path}:{line}: {kind} {name} is not in the headers')
                        errors += 1
                    elif got not in want:
                        i = first_difference(got, want[0])
                        print(f'{path}:{line}: {kind} {name} differs from the '
                              f'header, at "{" ".join(got[max(0, i - 3):i + 3])}"'
                              f' where the header has '
                              f'"{" ".join(want[0][max(0, i - 3):i + 3])}"')
                        errors += 1

    for kind, name in sorted(headers):
        if kind == 'function' and name.startswith('cxlmi_cmd_') and \
                name not in NOT_COMMANDS and name not in documented:
            print(f'{name}() is in the headers but in no command reference')
            errors += 1

    print(f'{checked} definitions checked: '
          f'{"ok" if not errors else f"{errors} problem(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
