#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check the Python examples in docs/Python.md against the generated
# bindings, without running them: each block must parse, each cxlmi name
# must exist, a struct's fields must be ones it has, and a library
# function must be called with as many arguments as it takes, none by
# keyword (ctypes functions take none). Each cxlmi.NAME in inline code
# outside the examples must exist too.
#
# Usage: check-doc-python.py --build DIR [FILE.md ...]
#
# DIR is a build directory configured with -Dpython=enabled and built.

import ast
import ctypes
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ['docs/Python.md']

FENCE = re.compile(r'^[ \t]*```[ \t]*([A-Za-z]*)[ \t]*\n(.*?)^[ \t]*```',
                   re.M | re.S)
LIBNAME = re.compile(r'^(struct_)?cxlmi_|^CXLMI_')
CONSTRUCTORS = {'from_buffer', 'from_buffer_copy', 'from_address'}


def load(build):
    # Load the library by path first, so the module's CDLL('libcxlmi.so.1')
    # finds it already loaded
    ctypes.CDLL(os.path.join(build, 'src', 'libcxlmi.so'), ctypes.RTLD_GLOBAL)
    sys.path.insert(0, os.path.join(build, 'src', 'python'))
    import cxlmi
    return cxlmi


def blocks(path):
    text = open(os.path.join(ROOT, path)).read()
    for m in FENCE.finditer(text):
        if m.group(1).lower() == 'python':
            yield text.count('\n', 0, m.start()) + 2, m.group(2)


INLINE = re.compile(r'`([^`\n]+)`')
# cxlmi.py and the like are file names, not attributes
INLINE_NAME = re.compile(r'\bcxlmi\.(?!(?:py|so|h|c)\b)(\w+)')


def inline_names(path):
    """The cxlmi.NAME references in inline code outside fenced blocks."""
    text = open(os.path.join(ROOT, path)).read()
    prose = FENCE.sub(lambda m: '\n' * m.group(0).count('\n'), text)
    for m in INLINE.finditer(prose):
        for name in INLINE_NAME.findall(m.group(1)):
            yield prose.count('\n', 0, m.start()) + 1, name


class Checker(ast.NodeVisitor):
    def __init__(self, cxlmi):
        self.cxlmi = cxlmi
        self.types = {}   # variable -> the struct class it holds
        self.problems = []

    def problem(self, node, msg):
        self.problems.append((node.lineno, msg))

    def resolve(self, node):
        """The bindings' object an expression names, or None."""
        if isinstance(node, ast.Attribute) and \
                isinstance(node.value, ast.Name) and node.value.id == 'cxlmi':
            return getattr(self.cxlmi, node.attr, None)
        if isinstance(node, ast.Name) and LIBNAME.match(node.id):
            return getattr(self.cxlmi, node.id, None)
        return None

    def struct_of(self, node):
        """The struct class an expression makes, or None."""
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in CONSTRUCTORS:
                f = f.value
            cls = self.resolve(f)
            if isinstance(cls, type) and issubclass(cls, ctypes.Structure):
                return cls
        return None

    def visit_Attribute(self, node):
        if isinstance(node.value, ast.Name):
            if node.value.id == 'cxlmi' and \
                    not hasattr(self.cxlmi, node.attr):
                self.problem(node, f'cxlmi.{node.attr} does not exist')
            cls = self.types.get(node.value.id)
            if cls is not None and not hasattr(cls, node.attr):
                self.problem(node, f'{node.value.id}.{node.attr}: '
                             f'{cls.__name__} has no {node.attr}')
        self.generic_visit(node)

    def visit_Name(self, node):
        if LIBNAME.match(node.id) and not hasattr(self.cxlmi, node.id):
            self.problem(node, f'{node.id} does not exist')

    def visit_Assign(self, node):
        self.visit(node.value)
        cls = self.struct_of(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                if cls is not None:
                    self.types[target.id] = cls
                else:
                    self.types.pop(target.id, None)
            self.visit(target)

    def visit_Call(self, node):
        obj = self.resolve(node.func)
        if isinstance(obj, type) and issubclass(obj, ctypes.Structure):
            fields = {f[0] for f in obj._fields_}
            for kw in node.keywords:
                if kw.arg is not None and kw.arg not in fields:
                    self.problem(node, f'{obj.__name__} has no field {kw.arg}')
        elif obj is not None and getattr(obj, 'argtypes', None) is not None:
            name = getattr(obj, '__name__', '?')
            if node.keywords:
                self.problem(node, f'{name}() takes no keyword arguments')
            if not any(isinstance(a, ast.Starred) for a in node.args) and \
                    len(node.args) != len(obj.argtypes):
                self.problem(node, f'{name}() takes {len(obj.argtypes)} '
                             f'arguments, not {len(node.args)}')
        self.generic_visit(node)


def main(argv):
    if '--build' not in argv:
        print(__doc__ if __doc__ else 'usage: check-doc-python.py --build DIR')
        return 2
    i = argv.index('--build')
    build = os.path.abspath(argv[i + 1])
    files = argv[:i] + argv[i + 2:] or DOCS
    cxlmi = load(build)

    errors, n, refs = 0, 0, 0
    for path in files:
        for line, code in blocks(path):
            n += 1
            try:
                tree = ast.parse(code)
            except SyntaxError as e:
                print(f'{path}:{line + (e.lineno or 1) - 1}: {e.msg}')
                errors += 1
                continue
            checker = Checker(cxlmi)
            checker.visit(tree)
            for lineno, msg in checker.problems:
                print(f'{path}:{line + lineno - 1}: {msg}')
                errors += 1
        for line, name in inline_names(path):
            refs += 1
            if not hasattr(cxlmi, name):
                print(f'{path}:{line}: cxlmi.{name} does not exist')
                errors += 1
    print(f'{n} Python examples and {refs} inline references checked: '
          f'{"ok" if not errors else f"{errors} problem(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
