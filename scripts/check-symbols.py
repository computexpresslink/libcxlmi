#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check that the shared library exports only its public API: every symbol
# it defines in its dynamic symbol table must start with "cxlmi_", and not
# with "cxlmi__", which is for what the library's own files share. Internal
# functions, and those of any library linked in statically (libdbus, when
# it is built as a subproject), must not be linkable: once released, they
# would be ABI, and an application could interpose them. Each must also
# have a LIBCXLMI_ version, which src/libcxlmi.map gives it (name@@LIBCXLMI_x,
# or name@LIBCXLMI_x for an older one): one with none was exported without
# the version script. nm prints the versions of dynamic symbols from binutils
# 2.35.
#
# Given the static archive instead (a name that ends in ".a"), check that
# every global symbol its objects define starts with "cxlmi_". Hidden
# visibility only takes effect when the shared library is linked: in the
# archive, what the library's files share, and ccan's functions, stay
# global, and a program that links it gets them too. Under the library's
# prefix, they cannot collide with the program's own names, or those of
# another library it links.
#
# Usage: check-symbols.py <libcxlmi.so | libcxlmi.a> [nm]

import subprocess
import sys


def shared_names(nm, lib):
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
        names.append(name)
    return names


def archive_names(nm, lib):
    out = subprocess.run([nm, '-g', '--defined-only', lib],
                         check=True, capture_output=True, text=True).stdout
    names = []
    for line in out.splitlines():
        fields = line.split()
        # blank lines, and the "member.o:" before each member's symbols
        if len(fields) < 3:
            continue
        names.append(fields[2])
    return names


def main():
    if len(sys.argv) not in (2, 3):
        print('usage: check-symbols.py <libcxlmi.so | libcxlmi.a> [nm]',
              file=sys.stderr)
        return 2
    lib = sys.argv[1]
    nm = sys.argv[2] if len(sys.argv) == 3 else 'nm'

    if lib.endswith('.a'):
        names = archive_names(nm, lib)
        what = 'defined'
        bad = sorted(set(n for n in names if not n.startswith('cxlmi_')))
    else:
        versioned = shared_names(nm, lib)
        # name@@LIBCXLMI_x is the default version, name@LIBCXLMI_x an
        # older one kept for compatibility
        unversioned = sorted(n for n in versioned
                             if '@LIBCXLMI_' not in n)
        if unversioned:
            print(f'{lib}: {len(unversioned)} symbols exported with no '
                  f'LIBCXLMI_ version (src/libcxlmi.map):', file=sys.stderr)
            for n in unversioned:
                print(f'  {n}', file=sys.stderr)
            return 1
        names = [n.split('@')[0] for n in versioned]
        what = 'exported'
        bad = sorted(set(n for n in names if not n.startswith('cxlmi_') or
                         n.startswith('cxlmi__')))

    public = set(n for n in names
                 if n.startswith('cxlmi_') and not n.startswith('cxlmi__'))
    if not public:
        print(f'{lib}: no cxlmi_ symbol {what}', file=sys.stderr)
        return 1
    if bad:
        print(f'{lib}: {len(bad)} symbols {what} that are not the '
              f'{"library" if what == "defined" else "public API"}\'s:',
              file=sys.stderr)
        for n in bad:
            print(f'  {n}', file=sys.stderr)
        return 1
    print(f'{lib}: {len(set(names))} symbols {what}, all cxlmi_')
    return 0


if __name__ == '__main__':
    sys.exit(main())
