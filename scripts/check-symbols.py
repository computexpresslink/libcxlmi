#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check that the shared library exports only its public API: every symbol
# it defines in its dynamic symbol table must start with "cxlmi_". Internal
# functions, and those of any library linked in statically (libdbus, when
# it is built as a subproject), must not be linkable: once released, they
# would be ABI, and an application could interpose them.
#
# Usage: check-symbols.py <libcxlmi.so> [nm]

import subprocess
import sys


def main():
    if len(sys.argv) not in (2, 3):
        print(__doc__ or 'usage: check-symbols.py <libcxlmi.so> [nm]',
              file=sys.stderr)
        return 2
    lib = sys.argv[1]
    nm = sys.argv[2] if len(sys.argv) == 3 else 'nm'

    out = subprocess.run([nm, '-D', '--defined-only', lib],
                         check=True, capture_output=True, text=True).stdout
    names = []
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        kind, name = fields[1], fields[2]
        # the version definitions a version script adds
        if kind == 'A':
            continue
        names.append(name.split('@')[0])

    public = [n for n in names if n.startswith('cxlmi_')]
    bad = sorted(set(n for n in names if not n.startswith('cxlmi_')))
    if not public:
        print(f'{lib}: no cxlmi_ symbol exported', file=sys.stderr)
        return 1
    if bad:
        print(f'{lib}: {len(bad)} symbols exported that are not the '
              'public API:', file=sys.stderr)
        for n in bad:
            print(f'  {n}', file=sys.stderr)
        return 1
    print(f'{lib}: {len(public)} symbols exported, all cxlmi_')
    return 0


if __name__ == '__main__':
    sys.exit(main())
