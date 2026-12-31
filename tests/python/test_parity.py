#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# The Python module against the C API of the installed headers: every
# function, struct, enum constant and macro of the headers is in the
# module, and the C compiler agrees with it on the value of each constant
# and macro, and on the size of each struct and the offset of each of its
# members. A C program, generated from the headers and the module, prints
# what C has; the test compares.
#
# Environment: CC, the C compiler; CXLMI_SRC, the source tree.

import ctypes
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

import cxlmi

SRC = os.environ['CXLMI_SRC']
CC = shlex.split(os.environ.get('CC', 'cc'))
HEADERS = ['src/libcxlmi.h', 'src/cxlmi/api-types.h', 'src/cxlmi/log.h',
           'src/cxlmi/mock.h']


def header_text():
    texts = []
    for h in HEADERS:
        with open(os.path.join(SRC, h)) as f:
            texts.append(f.read())
    return texts


def strip_comments(s):
    return re.sub(r'/\*.*?\*/|//[^\n]*', ' ', s, flags=re.S)


def macros():
    """object-like (name, value) and function-like names of the headers"""
    obj, fn = [], []
    for s in header_text():
        for m in re.finditer(r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)'
                             r'(\(?)([^\n]*)', s, re.M):
            name, paren, value = m.groups()
            if name.startswith('_'):
                continue
            if paren:
                fn.append(name)
            elif value.strip():
                obj.append(name)
    return obj, fn


def functions():
    names = []
    for s in header_text():
        s = strip_comments(s)
        s = re.sub(r'^[ \t]*#[^\n]*(\\\n[^\n]*)*', ' ', s, flags=re.M)
        names += re.findall(r'\b(cxlmi_\w+)\s*\([^()]*(?:\([^()]*\)[^()]*)*'
                            r'\)\s*;', s)
    return sorted(set(n for n in names if not n.endswith('_t')))


def prototypes():
    """name: (return type, number of parameters, indexes of those declared
    as arrays) of each function of the headers"""
    protos = {}
    for s in header_text():
        s = strip_comments(s)
        s = re.sub(r'^[ \t]*#[^\n]*(\\\n[^\n]*)*', ' ', s, flags=re.M)
        for m in re.finditer(r'([\w \t\n\*]+?)\b(cxlmi_\w+)\s*\('
                             r'([^()]*(?:\([^()]*\)[^()]*)*)\)\s*;', s):
            ret, name, params = m.groups()
            if name.endswith('_t') or 'typedef' in ret:
                continue
            ret = ' '.join(ret.split())
            args, depth, cur = [], 0, ''
            for c in params:
                depth += c == '('
                depth -= c == ')'
                if c == ',' and depth == 0:
                    args.append(cur.strip())
                    cur = ''
                else:
                    cur += c
            if cur.strip() and cur.strip() != 'void':
                args.append(cur.strip())
            protos[name] = ('void' if ret == 'void' else ret, len(args),
                            [i for i, a in enumerate(args) if '[' in a])
    return protos


def structs():
    names = []
    for s in header_text():
        names += re.findall(r'\bstruct\s+(cxlmi_\w+)\s*\{', s)
    return sorted(set(names))


def enum_constants():
    names = []
    for s in header_text():
        for body in re.findall(r'\benum\s+\w*\s*\{(.*?)\}', strip_comments(s),
                               re.S):
            names += re.findall(r'(?:^|,)\s*([A-Z_][A-Z0-9_]*)\s*(?:=[^,]*)?',
                                body)
    return names


def array_macros():
    return set(cxlmi._CXLMI_ARRAY_MACROS)


class Program:
    """A C program over the installed headers: each check prints a line,
    'key value...', and the test reads them back by key"""

    def __init__(self):
        self.lines = []

    def add(self, line):
        self.lines.append(line)

    def run(self):
        src = ('#include <stddef.h>\n#include <stdio.h>\n'
               '#include <string.h>\n'
               '#include "libcxlmi.h"\n#include "cxlmi/mock.h"\n'
               'static void bytes(const char *k, const void *p, size_t n)\n'
               '{\n\tconst unsigned char *b = p;\n\tprintf("%s", k);\n'
               '\tfor (size_t i = 0; i < n; i++)\n'
               '\t\tprintf(" %u", b[i]);\n\tprintf("\\n");\n}\n'
               'int main(void)\n{\n' + '\n'.join(self.lines) +
               '\n\treturn 0;\n}\n')
        with tempfile.TemporaryDirectory() as d:
            c, exe = os.path.join(d, 'parity.c'), os.path.join(d, 'parity')
            with open(c, 'w') as f:
                f.write(src)
            cc = subprocess.run(
                [*CC, '-std=gnu11', '-w', '-I', os.path.join(SRC, 'src'),
                 '-o', exe, c], capture_output=True, text=True)
            if cc.returncode:
                raise AssertionError(f'{shlex.join(CC)} failed:\n{cc.stderr}')
            out = subprocess.run([exe], capture_output=True, text=True,
                                 check=True).stdout
        res = {}
        for line in out.splitlines():
            k, *v = line.split(' ')
            res[k] = v
        return res


def c_int(key, expr):
    """print @expr, an integer, as its sign and its value modulo 2^64"""
    return (f'\tprintf("{key} %d %llu\\n", ({expr}) < 0, '
            f'(unsigned long long)({expr}));')


def from_c(v):
    neg, u = int(v[0]), int(v[1])
    return u - (1 << 64) if neg else u


class TestCoverage(unittest.TestCase):
    """Everything the headers declare has its name in the module"""

    def test_functions(self):
        fns = functions()
        self.assertGreater(len(fns), 200)
        missing = [f for f in fns if not callable(getattr(cxlmi, f, None))]
        self.assertEqual(missing, [])

    def test_signatures(self):
        """Each function takes as many arguments as in C, returns nothing
        only where C returns void, and takes None where C takes NULL: an
        array parameter is a pointer in C"""
        protos = prototypes()
        self.assertGreater(len(protos), 200)
        bad = []
        for name, (ret, nargs, arrays) in sorted(protos.items()):
            f = getattr(cxlmi, name)
            if f.argtypes is None or len(f.argtypes) != nargs:
                bad.append(f'{name}: {nargs} arguments in C, '
                           f'argtypes {f.argtypes}')
                continue
            if (ret == 'void') != (f.restype is None):
                bad.append(f'{name}: returns {ret} in C, {f.restype}')
            for i in arrays:
                try:
                    f.argtypes[i].from_param(None)
                except (TypeError, ctypes.ArgumentError):
                    bad.append(f'{name}: argument {i} is an array in C '
                               f'and does not take None: {f.argtypes[i]}')
        self.assertEqual(bad, [])

    def test_structs(self):
        missing = [s for s in structs() if not hasattr(cxlmi, 'struct_' + s)]
        self.assertEqual(missing, [])

    def test_enum_constants(self):
        names = enum_constants()
        self.assertGreater(len(names), 80)
        missing = [n for n in names if not hasattr(cxlmi, n)]
        self.assertEqual(missing, [])

    def test_object_macros(self):
        obj, _ = macros()
        self.assertGreater(len(obj), 140)
        missing = [n for n in obj if not hasattr(cxlmi, n)]
        self.assertEqual(missing, [])

    def test_function_macros(self):
        _, fn = macros()
        self.assertGreater(len(fn), 15)
        missing = [n for n in fn if not callable(getattr(cxlmi, n, None))]
        self.assertEqual(missing, [])

    def test_star_import(self):
        ns = {}
        exec('from cxlmi import *', ns)
        obj, fn = macros()
        missing = [n for n in obj + fn + functions() if n not in ns]
        self.assertEqual(missing, [])


class TestValues(unittest.TestCase):
    """The C compiler and the module agree on each value"""

    @classmethod
    def setUpClass(cls):
        p = Program()
        obj, _ = macros()
        cls.obj = obj
        for n in obj:
            if n in array_macros():
                p.add(f'\t{{ static const unsigned char a[] = {n}; '
                      f'bytes("{n}", a, sizeof(a)); }}')
            elif n == 'CXLMI_NO_TUNNEL':
                p.add(f'\tprintf("{n} %d\\n", {n} == NULL);')
            elif n == 'CXLMI_TUNNEL_MHD':
                p.add(f'\tbytes("{n}", {n}, sizeof(*{n}));')
            else:
                p.add(c_int(n, n))
        for n in enum_constants():
            p.add(c_int('enum.' + n, n))
        cls.c = p.run()

    def test_integer_macros(self):
        bad = []
        for n in self.obj:
            if n in array_macros() or n in ('CXLMI_NO_TUNNEL',
                                            'CXLMI_TUNNEL_MHD'):
                continue
            v = getattr(cxlmi, n)
            if type(v) is not int or v != from_c(self.c[n]):
                bad.append((n, v, self.c[n]))
        self.assertEqual(bad, [])

    def test_array_macros(self):
        self.assertGreaterEqual(len(array_macros()), 25)
        for n in array_macros():
            a = getattr(cxlmi, n)
            self.assertEqual(list(a), [int(b) for b in self.c[n]], n)
            # a new array each time, as each use in C
            a[0] ^= 0xff
            self.assertNotEqual(getattr(cxlmi, n)[0], a[0], n)

    def test_no_tunnel(self):
        self.assertEqual(self.c['CXLMI_NO_TUNNEL'], ['1'])
        self.assertIsNone(cxlmi.CXLMI_NO_TUNNEL)

    def test_tunnel_mhd(self):
        t = cxlmi.CXLMI_TUNNEL_MHD
        self.assertEqual(list(bytes(t)),
                         [int(b) for b in self.c['CXLMI_TUNNEL_MHD']])
        self.assertIsNot(t, cxlmi.CXLMI_TUNNEL_MHD)

    def test_enum_constants(self):
        bad = [(n, getattr(cxlmi, n), self.c['enum.' + n])
               for n in enum_constants()
               if getattr(cxlmi, n) != from_c(self.c['enum.' + n])]
        self.assertEqual(bad, [])


class TestFunctionMacros(unittest.TestCase):
    """The Python form of each function-like macro gives what C does"""

    GAM = [0, 1, 0xff << 56, 0x123456789abcdef0, (1 << 64) - 1]
    CXLIO = [0, 1, 0x123456, 0xabcdef12, 0xffffffff]
    VPPB = [(0, 0), (0xff, 0xff), (0x12, 0x34), (7, 0x10)]
    VCS = [(0, 0), (3, 2), (2, 3), (255, 255), (5, 0)]
    THREAD = [(0, 0), (0x123, 1), (0xfff, 0xf), (0xffff, 0xff),
              (0xabcd, 0x5a)]
    TUNNELS = [
        ('DEFINE_CXLMI_TUNNEL_MLD', (5,)),
        ('DEFINE_CXLMI_TUNNEL_SWITCH', (3,)),
        ('DEFINE_CXLMI_TUNNEL_SWITCH_MLD', (2, 1)),
        ('DEFINE_CXLMI_TUNNEL_MLD', (0x12345,)),
        ('DEFINE_CXLMI_TUNNEL_SWITCH_MLD', (0x1ff, 0xffff)),
    ]

    @classmethod
    def setUpClass(cls):
        p = Program()
        for i, v in enumerate(cls.GAM):
            p.add(c_int(f'gam{i}', f'CXLMI_GAM_BUFFER_INDEX({v}ULL)'))
        for i, v in enumerate(cls.CXLIO):
            p.add(f'\t{{ uint8_t f[4] = {{ 0xaa, 0xaa, 0xaa, 0xaa }}; '
                  f'CXLMI_CXLIO_FIELDS_SET(f, {v}U); bytes("cxlio{i}", f, 4);'
                  f' printf("cxlioget{i} %u\\n", CXLMI_CXLIO_FIELDS_GET(f)); }}')
        for i, (port, ld) in enumerate(cls.VPPB):
            p.add(f'\t{{ struct cxlmi_cmd_fmapi_vppb_info v = '
                  f'{{ .bound_port_id = {port}, .bound_ld_id = {ld} }}; '
                  + c_int(f'vppb{i}', 'CXLMI_VPPB_BOUND_PID(&v)').strip()
                  + ' }')
        for i, (n, lim) in enumerate(cls.VCS):
            p.add(f'\t{{ struct cxlmi_cmd_fmapi_vcs_info_block b = '
                  f'{{ .num_vppbs = {n} }}; '
                  + c_int(f'vcs{i}', f'CXLMI_VCS_INFO_NUM_ENTRIES(&b, {lim})')
                  .strip() + ' }')
        for i, (pid, csn) in enumerate(cls.THREAD):
            p.add(c_int(f'thread{i}',
                        f'CXLMI_GAE_PROXY_THREAD({pid}, {csn})'))
        for i, (m, args) in enumerate(cls.TUNNELS):
            a = ''.join(f', {x}' for x in args)
            p.add(f'\t{{ {m}(t{a}); bytes("tunnel{i}", &t, sizeof(t)); }}')
            lit = m.replace('DEFINE_', '')
            p.add(f'\tbytes("literal{i}", {lit}({", ".join(map(str, args))}),'
                  f' sizeof(struct cxlmi_tunnel_info));')
        p.add('\t{ DEFINE_CXLMI_TUNNEL_MHD(t); bytes("mhd", &t, sizeof(t)); }')
        p.add('\t{ DEFINE_CXLMI_TUNNEL(t, { CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },'
              ' { CXLMI_TUNNEL_HOP_PBR_PORT, 7 }, { CXLMI_TUNNEL_HOP_LD, 1 });'
              ' bytes("define", &t, sizeof(t)); }')
        p.add('\t{ struct cxlmi_tunnel_info t = CXLMI_TUNNEL_INITIALIZER('
              '{ CXLMI_TUNNEL_HOP_PORT, 4 }); bytes("init", &t, sizeof(t)); }')
        cls.c = p.run()

    def test_gam_buffer_index(self):
        for i, v in enumerate(self.GAM):
            self.assertEqual(cxlmi.CXLMI_GAM_BUFFER_INDEX(v),
                             from_c(self.c[f'gam{i}']), hex(v))

    def test_cxlio_fields(self):
        for i, v in enumerate(self.CXLIO):
            f = (ctypes.c_uint8 * 4)(0xaa, 0xaa, 0xaa, 0xaa)
            cxlmi.CXLMI_CXLIO_FIELDS_SET(f, v)
            self.assertEqual(list(f), [int(b) for b in self.c[f'cxlio{i}']])
            self.assertEqual(cxlmi.CXLMI_CXLIO_FIELDS_GET(f),
                             int(self.c[f'cxlioget{i}'][0]))

    def test_cxlio_fields_of_a_request(self):
        req = cxlmi.struct_cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req()
        cxlmi.CXLMI_CXLIO_FIELDS_SET(req.transaction_fields, 0x812345)
        self.assertEqual(
            cxlmi.CXLMI_CXLIO_FIELDS_GET(req.transaction_fields), 0x812345)

    def test_vppb_bound_pid(self):
        for i, (port, ld) in enumerate(self.VPPB):
            v = cxlmi.struct_cxlmi_cmd_fmapi_vppb_info(bound_port_id=port,
                                                       bound_ld_id=ld)
            want = from_c(self.c[f'vppb{i}'])
            self.assertEqual(cxlmi.CXLMI_VPPB_BOUND_PID(v), want)
            self.assertEqual(cxlmi.CXLMI_VPPB_BOUND_PID(ctypes.pointer(v)),
                             want)

    def test_vcs_info_num_entries(self):
        for i, (n, lim) in enumerate(self.VCS):
            b = cxlmi.struct_cxlmi_cmd_fmapi_vcs_info_block(num_vppbs=n)
            want = from_c(self.c[f'vcs{i}'])
            self.assertEqual(cxlmi.CXLMI_VCS_INFO_NUM_ENTRIES(b, lim), want)
            self.assertEqual(
                cxlmi.CXLMI_VCS_INFO_NUM_ENTRIES(ctypes.pointer(b), lim),
                want)

    def test_gae_proxy_thread(self):
        for i, (pid, csn) in enumerate(self.THREAD):
            self.assertEqual(cxlmi.CXLMI_GAE_PROXY_THREAD(pid, csn),
                             from_c(self.c[f'thread{i}']))

    def test_tunnels(self):
        for i, (m, args) in enumerate(self.TUNNELS):
            want = [int(b) for b in self.c[f'tunnel{i}']]
            self.assertEqual(list(bytes(getattr(cxlmi, m)(*args))), want, m)
            lit = m.replace('DEFINE_', '')
            self.assertEqual(list(bytes(getattr(cxlmi, lit)(*args))),
                             [int(b) for b in self.c[f'literal{i}']], lit)
        self.assertEqual(list(bytes(cxlmi.DEFINE_CXLMI_TUNNEL_MHD())),
                         [int(b) for b in self.c['mhd']])
        t = cxlmi.DEFINE_CXLMI_TUNNEL((cxlmi.CXLMI_TUNNEL_HOP_PBR_PID, 0x123),
                                      (cxlmi.CXLMI_TUNNEL_HOP_PBR_PORT, 7),
                                      (cxlmi.CXLMI_TUNNEL_HOP_LD, 1))
        self.assertEqual(list(bytes(t)), [int(b) for b in self.c['define']])
        t = cxlmi.CXLMI_TUNNEL_INITIALIZER((cxlmi.CXLMI_TUNNEL_HOP_PORT, 4))
        self.assertEqual(list(bytes(t)), [int(b) for b in self.c['init']])

    def test_too_many_hops(self):
        hops = [(cxlmi.CXLMI_TUNNEL_HOP_PORT, 1)] * \
            (cxlmi.CXLMI_TUNNEL_MAX_HOPS + 1)
        with self.assertRaises(ValueError):
            cxlmi.DEFINE_CXLMI_TUNNEL(*hops)
        cxlmi.DEFINE_CXLMI_TUNNEL(*hops[1:])


class TestLayout(unittest.TestCase):
    """The size of each struct of the headers, and the offset of each of
    its members, nested ones included, are those of C"""

    @staticmethod
    def members(t, path):
        """(C member designator, offset) of each member of ctypes type @t,
        and of the members of a struct it holds, or of the first element
        of an array of them"""
        for f in t._fields_:
            name, ft = f[0], f[1]
            if name.startswith('PADDING'):
                continue
            off = getattr(t, name).offset
            yield path + name, off
            inner, sub = ft, path + name
            while issubclass(inner, ctypes.Array):
                inner, sub = inner._type_, sub + '[0]'
            if issubclass(inner, ctypes.Structure) and \
                    hasattr(inner, '_fields_'):
                for p, o in TestLayout.members(inner, sub + '.'):
                    yield p, off + o

    @classmethod
    def setUpClass(cls):
        p = Program()
        cls.want = {}
        for s in structs():
            t = getattr(cxlmi, 'struct_' + s)
            cls.want[f'sizeof.{s}'] = ctypes.sizeof(t)
            p.add(f'\tprintf("sizeof.{s} %zu\\n", sizeof(struct {s}));')
            for m, off in cls.members(t, ''):
                k = f'offsetof.{s}.{m}'
                cls.want[k] = off
                p.add(f'\tprintf("{k} %zu\\n", '
                      f'offsetof(struct {s}, {m}));')
        cls.c = p.run()

    def test_layout(self):
        self.assertGreater(len(self.want), 1300)
        bad = [(k, v, self.c[k]) for k, v in self.want.items()
               if int(self.c[k][0]) != v]
        self.assertEqual(bad, [])

    def test_nested(self):
        nested = [k for k in self.want if k.count('.') > 2]
        self.assertGreater(len(nested), 10)


if __name__ == '__main__':
    unittest.main()
