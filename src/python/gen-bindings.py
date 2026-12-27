#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Run clang2py against the libcxlmi that was just built, make the generated
# module load the library by name rather than by its build path, and add
# what clang2py cannot give: the object-like macros of the headers, with
# the values the C preprocessor expands them to, and the function-like ones,
# in Python (macros.py).
#
# Usage: gen-bindings.py <clang2py> <cc> <libcxlmi.so> <soname> <version>
#                        <macros.py> <header>... <output.py>
#
# <version> is the libcxlmi version the module is made from, the meson
# project version: the module's __version__.
#
# Every installed header is given: clang2py emits what the files it is
# given declare, and from the headers they include only the types those
# declarations refer to.

import os
import re
import subprocess
import sys

if len(sys.argv) < 9:
    sys.exit('usage: gen-bindings.py <clang2py> <cc> <libcxlmi.so> <soname> '
             '<version> <macros.py> <header>... <output.py>')
clang2py, cc, lib, soname, version, macros_py = sys.argv[1:7]
headers, output = sys.argv[7:-1], sys.argv[-1]

# clang2py needs a path to the library to see which symbols it exports.
# Given a bare name it instead loads whatever libcxlmi is installed, if any.
subprocess.run([clang2py, '-l', lib, *headers, '-o', output], check=True)

with open(output) as f:
    text = f.read()

# The generated code loads the library with ctypes.CDLL(<the -l path>), and
# keeps it as _libraries[<a name of clang2py's>]. Load it by its SONAME, so
# the module works once installed, with only the runtime library
# (libcxlmi.so is for linking), does not point into the build directory,
# and gets the ABI it was made for. It is kept as _libraries['libcxlmi.so'].
load = re.compile(r"^_libraries\[('[^'\n]*')\] = ctypes\.CDLL\(" +
                  re.escape(repr(lib)) + r"\)$", re.M)
found = load.findall(text)
if len(found) != 1:
    sys.exit(f'{output}: {len(found)} loads of {lib}; clang2py output changed?')
key = found[0]
text = load.sub(lambda m: f"_libraries['libcxlmi.so'] = ctypes.CDLL({soname!r})",
                text)
text = text.replace(f'_libraries[{key}]', "_libraries['libcxlmi.so']")
if lib in text:
    sys.exit(f'{output}: {lib} is still named; clang2py output changed?')


def object_macros(header):
    """The object-like macros of @header, but an include guard (no value)"""
    names = []
    with open(header) as f:
        for m in re.finditer(r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)'
                             r'(\(?)([^\n]*)', f.read(), re.M):
            name, fn, value = m.groups()
            if fn or not value.strip() or name.startswith('_'):
                continue
            names.append(name)
    return names


# Compound literals, a new object at each use: macros.py gives them
BY_HAND = {'CXLMI_TUNNEL_MHD'}

names = []
for h in headers:
    names += [n for n in object_macros(h) if n not in names]

# Their values, as the C preprocessor expands them, each on a line of its
# own, with the headers of the source tree: src/ holds libcxlmi.h, and the
# cxlmi/ directory of the others.
src = os.path.dirname(os.path.abspath(headers[0]))
# Each is marked with its index in names, which the preprocessor leaves.
probe = ''.join(f'#include "{os.path.abspath(h)}"\n' for h in headers)
probe += ''.join(f'\n__CXLMI_MACRO__ {i} = {n}\n'
                 for i, n in enumerate(names) if n not in BY_HAND)
cpp = subprocess.run([cc, '-E', '-P', '-x', 'c', '-I', src, '-'],
                     input=probe, capture_output=True, text=True)
if cpp.returncode:
    sys.exit(f'{cc} -E failed:\n{cpp.stderr}')
expanded = {names[int(i)]: v for i, v in
            re.findall(r'^__CXLMI_MACRO__ (\d+) = (.*)$', cpp.stdout, re.M)}


class CType:
    """An integer type of an LP64 target: its width and signedness"""

    def __init__(self, bits, signed):
        self.bits, self.signed = bits, signed

    def wrap(self, v):
        v &= (1 << self.bits) - 1
        if self.signed and v >> (self.bits - 1):
            v -= 1 << self.bits
        return v


INT, UINT = CType(32, True), CType(32, False)
LONG, ULONG = CType(64, True), CType(64, False)
CASTS = {
    'uint8_t': CType(8, False), 'uint16_t': CType(16, False),
    'uint32_t': UINT, 'uint64_t': ULONG,
    'int8_t': CType(8, True), 'int16_t': CType(16, True),
    'int32_t': INT, 'int64_t': LONG,
}

TOKEN = re.compile(r'\s*(?:(0[xX][0-9a-fA-F]+|\d+)([uUlL]*)\b|'
                   r'(<<|>>|[-+~|&^*(){},])|([A-Za-z_]\w*))')


def tokenize(s):
    toks, pos = [], 0
    s = s.strip()
    while pos < len(s):
        m = TOKEN.match(s, pos)
        if not m:
            raise ValueError(f'cannot read {s[pos:]!r}')
        pos = m.end()
        if m.group(1):
            toks.append(('num', m.group(1), m.group(2).lower()))
        elif m.group(3):
            toks.append(('op', m.group(3)))
        else:
            toks.append(('id', m.group(4)))
    return toks


def literal(digits, suffix):
    """An integer constant and its type, C11 6.4.4.1"""
    if suffix not in ('', 'u', 'l', 'ul', 'lu', 'll', 'ull', 'llu'):
        raise ValueError(f'suffix {suffix!r}')
    if digits[:2].lower() == '0x':
        v, decimal = int(digits, 16), False
    elif len(digits) > 1 and digits[0] == '0':
        v, decimal = int(digits, 8), False
    else:
        v, decimal = int(digits), True
    unsigned, longs = 'u' in suffix, 'l' in suffix
    # the first type of its list that the value fits in
    if unsigned:
        cands = [ULONG] if longs else [UINT, ULONG]
    elif decimal:
        cands = [LONG] if longs else [INT, LONG]
    else:
        cands = [LONG, ULONG] if longs else [INT, UINT, LONG, ULONG]
    for t in cands:
        if v < 1 << (t.bits - 1 if t.signed else t.bits):
            return v, t
    raise ValueError(f'{digits}{suffix} does not fit')


def promote(t):
    return INT if t.bits < 32 else t


def common(a, b):
    """The usual arithmetic conversions of two integer types"""
    a, b = promote(a), promote(b)
    if a.bits != b.bits:
        return a if a.bits > b.bits else b
    return CType(a.bits, a.signed and b.signed)


class Parser:
    LEVELS = [['|'], ['^'], ['&'], ['<<', '>>'], ['+', '-'], ['*']]

    def __init__(self, toks):
        self.toks, self.i = toks, 0

    def peek(self, k=0):
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else None

    def take(self, op=None):
        t = self.peek()
        if t is None or (op and t != ('op', op)):
            raise ValueError(f'expected {op!r}, got {t!r}')
        self.i += 1
        return t

    def binary(self, level=0):
        if level == len(self.LEVELS):
            return self.unary()
        v, t = self.binary(level + 1)
        while self.peek() and self.peek()[0] == 'op' and \
                self.peek()[1] in self.LEVELS[level]:
            op = self.take()[1]
            w, u = self.binary(level + 1)
            if op in ('<<', '>>'):
                # the type of the promoted left operand
                t = promote(t)
                if not 0 <= w < t.bits:
                    raise ValueError('shift out of range')
                if op == '<<':
                    if t.signed and (v < 0 or v << w >> (t.bits - 1)):
                        raise ValueError('signed shift overflow')
                    v = t.wrap(v << w)
                else:
                    v = t.wrap(v >> w)
                continue
            t = common(t, u)
            a, b = t.wrap(v), t.wrap(w)
            r = {'|': a | b, '^': a ^ b, '&': a & b,
                 '+': a + b, '-': a - b, '*': a * b}[op]
            if t.signed and t.wrap(r) != r:
                raise ValueError('signed overflow')
            v = t.wrap(r)
        return v, t

    def unary(self):
        t = self.peek()
        if t in (('op', '~'), ('op', '-'), ('op', '+')):
            self.take()
            v, ty = self.unary()
            ty = promote(ty)
            r = {'~': ~v, '-': -v, '+': v}[t[1]]
            if t[1] == '-' and ty.signed and ty.wrap(r) != r:
                raise ValueError('signed overflow')
            return ty.wrap(r), ty
        if t == ('op', '('):
            nxt = self.peek(1)
            if nxt and nxt[0] == 'id' and nxt[1] in CASTS and \
                    self.peek(2) == ('op', ')'):
                self.i += 3
                v, _ = self.unary()
                ty = CASTS[nxt[1]]
                return ty.wrap(v), ty
            self.take()
            r = self.binary()
            self.take(')')
            return r
        if t and t[0] == 'num':
            self.take()
            return literal(t[1], t[2])
        raise ValueError(f'unexpected {t!r}')


def evaluate(value):
    """The Python value of a macro's expansion: an int, None, or a list of
    the bytes of an array initializer"""
    v = value.strip()
    if re.fullmatch(r'\(\s*\(\s*void\s*\*\s*\)\s*0\s*\)', v):
        return None
    toks = tokenize(v)
    if toks and toks[0] == ('op', '{'):
        vals, i = [], 1
        while i < len(toks) and toks[i] != ('op', '}'):
            if toks[i][0] != 'num':
                raise ValueError(f'unexpected {toks[i]!r}')
            n, _ = literal(toks[i][1], toks[i][2])
            if n > 0xff:
                raise ValueError(f'{n:#x} is not a byte')
            vals.append(n)
            i += 1
            if i < len(toks) and toks[i] == ('op', ','):
                i += 1
        if i != len(toks) - 1:
            raise ValueError('text after the initializer')
        return vals
    p = Parser(toks)
    n, _ = p.binary()
    if p.i != len(toks):
        raise ValueError(f'text after the value: {toks[p.i:]!r}')
    return n


consts, arrays, bad = [], [], []
for n in names:
    if n in BY_HAND:
        continue
    if n not in expanded:
        bad.append(f'{n}: not expanded')
        continue
    try:
        v = evaluate(expanded[n])
    except ValueError as e:
        bad.append(f'{n} = {expanded[n]}: {e}')
        continue
    if isinstance(v, list):
        arrays.append((n, v))
    elif v is None:
        consts.append((n, 'None'))
    else:
        consts.append((n, hex(v) if not -10 < v < 10 else str(v)))
if bad:
    sys.exit('gen-bindings.py cannot translate these macros; teach it their '
             'form, or give them in macros.py:\n  ' + '\n  '.join(bad))

text += ('\n\n# The object-like macros of the C headers, with the values '
         'the C preprocessor\n# expands them to (gen-bindings.py)\n')
text += ''.join(f'{n} = {v}\n' for n, v in consts)
text += ('\n# Their array initializers, the UUIDs: each use gives a new '
         'ctypes array\n# (macros.py)\n_CXLMI_ARRAY_MACROS = {\n')
text += ''.join(f'    {n!r}: ({", ".join(f"0x{b:02x}" for b in v)}),\n'
                for n, v in arrays)
text += '}\n'
text += '__all__ += %r\n' % [n for n, _ in consts]

with open(macros_py) as f:
    text += '\n' + f.read()

# Not in __all__: 'from cxlmi import *' gives the API alone
text += ('\n# The libcxlmi version the module is made from, as pkg-config gives '
         'it\n__version__ = %r\n' % version)

with open(output, 'w') as f:
    f.write(text)
