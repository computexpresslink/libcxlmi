#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Check the links between the docs: that each relative link names a file
# that exists, and that each #anchor names a heading (or an HTML anchor)
# in the file it points to, as GitHub makes them. Links to other sites are
# not followed.
#
# Usage: check-doc-links.py [FILE.md ...]   (default: README.md docs/*.md)

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FENCE = re.compile(r'^[ \t]*(```|~~~)')
ATX = re.compile(r'^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$')
SETEXT = re.compile(r'^ {0,3}(=+|-+)[ \t]*$')
HTML_ANCHOR = re.compile(r'<a\s[^>]*\b(?:name|id)\s*=\s*"([^"]+)"', re.I)
LINK = re.compile(r'!?\[(?:[^\]\[]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?'
                  r'(?:\s+"[^"]*")?\s*\)')
REF_DEF = re.compile(r'^ {0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+".*")?\s*$')
IMG_SRC = re.compile(r'<img\s[^>]*\bsrc\s*=\s*"([^"]+)"', re.I)
EXTERNAL = re.compile(r'^[a-z][a-z0-9+.-]*:', re.I)


def prose_lines(text):
    """The lines outside fenced code blocks, with inline code removed."""
    fenced = False
    for n, line in enumerate(text.splitlines(), 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if not fenced:
            yield n, re.sub(r'`+[^`]*`+', '', line), line


def slug(heading):
    """GitHub's anchor for a heading's text."""
    text = re.sub(r'!?\[([^\]]*)\]\([^)]*\)', r'\1', heading)
    text = re.sub(r'<[^>]+>', '', text).strip().lower()
    text = re.sub(r'[^\w\- ]', '', text)
    return text.replace(' ', '-')


_anchors = {}


def anchors(path):
    if path in _anchors:
        return _anchors[path]
    found, seen = set(), {}
    prev = ''
    for _, _, raw in prose_lines(open(path).read()):
        heading = None
        m = ATX.match(raw)
        if m:
            heading = m.group(2)
        elif SETEXT.match(raw) and prev.strip() and not ATX.match(prev):
            heading = prev.strip()
        if heading is not None:
            s = slug(heading)
            if s in seen:
                seen[s] += 1
                s = f'{s}-{seen[s]}'
            else:
                seen[s] = 0
            found.add(s)
        found.update(HTML_ANCHOR.findall(raw))
        prev = raw
    _anchors[path] = found
    return found


def targets(path):
    for n, line, raw in prose_lines(open(path).read()):
        for t in LINK.findall(line):
            yield n, t
        m = REF_DEF.match(raw)
        if m:
            yield n, m.group(1)
        for t in IMG_SRC.findall(raw):
            yield n, t


def check(path):
    errors = 0
    rel = os.path.relpath(path, ROOT)
    for n, target in targets(path):
        if EXTERNAL.match(target):
            continue
        file, _, anchor = target.partition('#')
        dest = os.path.normpath(os.path.join(os.path.dirname(path), file)) \
            if file else path
        if not os.path.exists(dest):
            print(f'{rel}:{n}: {target}: no such file')
            errors += 1
        elif anchor and dest.endswith('.md') and anchor not in anchors(dest):
            print(f'{rel}:{n}: {target}: no such heading in '
                  f'{os.path.relpath(dest, ROOT)}')
            errors += 1
    return errors


def main(argv):
    files = [os.path.abspath(f) for f in argv] or \
        [os.path.join(ROOT, 'README.md')] + \
        sorted(glob.glob(os.path.join(ROOT, 'docs', '*.md')))
    errors = sum(check(f) for f in files)
    print(f'{len(files)} files checked: '
          f'{"ok" if not errors else f"{errors} broken link(s)"}')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
