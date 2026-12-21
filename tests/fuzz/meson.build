# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
# Fuzz targets: see docs/Testing.md. Each is built as fuzz-<target>-replay,
# which runs the target's seeds and the regression inputs of
# corpus/<target>/ with any compiler (a test), and, with -Dfuzz=enabled,
# as fuzz-<target>, a libFuzzer executable. Nothing here is installed.

fs = import('fs')

fuzz_common = ['fuzz-cmds.c', 'seeds.c']
fuzz_targets = {
    'cmd': {'sources': ['fuzz-cmd.c', 'fuzz-mock.c'], 'deps': []},
    'notify': {'sources': ['fuzz-notify.c', 'fuzz-mock.c'], 'deps': []},
}
# Over the mailbox ioctl, faked as tests/fake-transport.c does
if conf.get('HAVE_LINUX_CXL_MEM_H') == 1
    fuzz_targets += {
        'tunnel': {
            'sources': ['fuzz-tunnel.c'],
            'deps': [cc.find_library('dl', required: false)],
        },
    }
endif

executable(
    'fuzz-seeds',
    ['gen-seeds.c'] + fuzz_common,
    dependencies: libcxlmi_dep,
    include_directories: [inc],
)

foreach name, t : fuzz_targets
    replay = executable(
        'fuzz-@0@-replay'.format(name),
        t['sources'] + fuzz_common + ['replay.c'],
        dependencies: [libcxlmi_dep] + t['deps'],
        include_directories: [inc],
    )

    corpus = []
    if fs.is_dir('corpus' / name)
        corpus += meson.current_source_dir() / 'corpus' / name
    endif
    test('fuzz-@0@-corpus'.format(name), replay, args: corpus)

    if build_fuzz
        executable(
            'fuzz-@0@'.format(name),
            t['sources'] + fuzz_common,
            dependencies: [libcxlmi_dep] + t['deps'],
            include_directories: [inc],
            link_args: ['-fsanitize=fuzzer'],
        )
    endif
endforeach
