#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Compile the C examples in the usage docs against the library's headers,
# and fail if one uses a libcxlmi name wrongly: a function, struct, field,
# macro or constant that does not exist, or a call with the wrong arguments.
#
# The examples are fragments that leave things to the reader, such as a
# buffer to fill in, so errors that involve no libcxlmi name are not
# counted. Each block is compiled on its own: fragments go in a function
# body, with the endpoint "ep", "ctx", "rc", "err" and "i" declared, and
# blocks that define functions are compiled as they are. An expression
# that uses another undeclared name is not checked further by clang.
#
# Usage: check-doc-examples.py [-v] [--build DIR] [FILE.md ...]
#
# It needs clang, and a configured build directory (default: build) for
# the config.h that ccan's headers include.

import os
import re
import subprocess
import sys
import tempfile
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ['README.md', 'docs/Notifications.md', 'docs/Testing.md',
        'docs/Tunneling.md', 'docs/Vendor-Specific-Commands.md']

PRELUDE = '''#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <libcxlmi.h>
#include <cxlmi/mock.h>
'''

CFLAGS = ['-fsyntax-only', '-std=gnu11', '-fno-color-diagnostics',
          '-fno-caret-diagnostics', '-fno-spell-checking',
          '-Werror=implicit-function-declaration',
          '-Werror=incompatible-pointer-types', '-Werror=int-conversion',
          '-I', os.path.join(ROOT, 'src'), '-I', os.path.join(ROOT, 'tests'),
          '-I', os.path.join(ROOT, 'ccan')]

FENCE = re.compile(r'^([ \t]*)```[ \t]*([A-Za-z]*)[ \t]*\n(.*?)^[ \t]*```',
                   re.M | re.S)
# A function defined at file scope: a declarator at column 0, not a
# statement, whose body opens on the same line or the next.
FUNC_DEF = re.compile(r'^(?!(if|for|while|switch|do|else|return)\b)'
                      r'[A-Za-z_][^;=]*\)\s*(\{|\n\{)', re.M)
LIBNAME = re.compile(r'cxlmi', re.I)


def blocks(path):
    text = open(os.path.join(ROOT, path)).read()
    for m in FENCE.finditer(text):
        if m.group(2).lower() == 'c':
            yield text.count('\n', 0, m.start()) + 1, \
                textwrap.dedent(m.group(3).expandtabs(8))


def source(body):
    includes = [ln for ln in body.splitlines() if ln.startswith('#include')]
    rest = '\n'.join(ln for ln in body.splitlines()
                     if not ln.startswith('#include'))
    head = PRELUDE + '\n'.join(includes) + '\n'
    if FUNC_DEF.search(rest):
        return head + rest + '\n', 0
    # The names nearly every fragment uses without declaring them, so that
    # the expressions using them are checked; the fragment's own
    # declarations, in the inner block, take precedence.
    return head + ('int doc_example(void)\n{\n'
                   'struct cxlmi_ctx *ctx = NULL;\n'
                   'struct cxlmi_endpoint *ep = NULL;\n'
                   'int rc = 0, err = 0, i = 0;\n'
                   '{\n' + rest + '\n}\nreturn 0;\n}\n'), 0


DIAG = re.compile(r'^(.*?):(\d+):(\d+): (fatal error|error|warning|note): (.*)$')


def diagnostics(output):
    """Clang's errors, each as its message and those of the notes after it."""
    groups, current = [], None
    for line in output.splitlines():
        m = DIAG.match(line)
        if not m:
            continue
        kind, msg = m.group(4), m.group(5)
        if kind == 'fatal error':
            # Compiling stopped, so the rest of the block went unchecked
            current = ['fatal error: ' + msg + ' (cxlmi: block unchecked)']
            groups.append(current)
        elif kind == 'error':
            current = [msg]
            groups.append(current)
        elif kind == 'note' and current is not None:
            current.append('note: ' + msg)
        else:
            current = None
    return groups


def check(path, line, body, verbose):
    src, _ = source(body)
    with tempfile.NamedTemporaryFile('w', suffix='.c', delete=False) as f:
        f.write(src)
        name = f.name
    try:
        out = subprocess.run(['clang'] + CFLAGS + [name], capture_output=True,
                             text=True).stderr
    finally:
        os.unlink(name)
    bad, ignored = [], 0
    for group in diagnostics(out):
        if LIBNAME.search('\n'.join(group)):
            bad.append(group)
        else:
            ignored += 1
    where = f'{path}:{line}'
    if verbose or bad:
        print(f'{where}: {len(bad)} error(s), {ignored} ignored')
    for group in bad:
        for msg in group:
            print('    ' + msg)
    return not bad


def main(argv):
    verbose = '-v' in argv
    argv = [a for a in argv if a != '-v']
    build = os.path.join(ROOT, 'build')
    if '--build' in argv:
        i = argv.index('--build')
        build = os.path.abspath(argv[i + 1])
        del argv[i:i + 2]
    CFLAGS.extend(['-I', build])
    files = argv or DOCS
    ok, n = True, 0
    for path in files:
        for line, body in blocks(path):
            n += 1
            ok = check(path, line, body, verbose) and ok
    print(f'{n} C examples checked: {"ok" if ok else "FAILED"}')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
