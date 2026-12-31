# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
assert(python3.found(), 'python3 is needed to run the tests')

# dlsym(), where the C library keeps it apart: for the tests that put a
# fake transport under the library
dl_dep = cc.find_library('dl', required: false)

executable(
    'api-simple-tests',
    ['api-simple-tests.c'],
    dependencies: libcxlmi_dep,
    include_directories: [inc]
)

# mock-tests checks what cxlmi_scan_mctp() does in a build without D-Bus
mock_tests = executable(
    'mock-tests',
    ['mock-tests.c'],
    c_args: ['-DTEST_HAVE_DBUS=@0@'.format(libdbus_dep.found() ? 1 : 0)],
    dependencies: libcxlmi_dep,
    include_directories: [inc]
)

test('mock-tests', mock_tests)

# The helpers of test-common.h that the hardware test programs use
test('test-common-tests',
    executable(
        'test-common-tests',
        ['test-common-tests.c'],
        dependencies: libcxlmi_dep,
        include_directories: [inc]
    )
)

# The library's functions that return int return 0, a CXL return code or a
# negative errno, and leave errno alone: no "return -1" (-EPERM), no errno
# set or read to report an error, no log of errno (scripts/check-errno.py)
test('errno-convention',
    python3,
    args: [files('../scripts/check-errno.py')],
)

# Only the public API is exported from the shared library, and the static
# archive defines no global symbol that a program linking it could have
# too: all start with cxlmi_, or cxlmi__ for what the library's files share
# (see private.h). Not checked on a build instrumented for coverage or a
# sanitizer: their runtimes add symbols of their own to it (libgcov's
# __gcov_*, AddressSanitizer's __start_asan_globals), which an installed
# build does not have.
if not get_option('b_coverage') and get_option('b_sanitize') == 'none'
    nm = find_program('nm', required: false)
    if nm.found()
        if get_option('default_library') != 'static'
            shared_cxlmi = cxlmi
            if get_option('default_library') == 'both'
                shared_cxlmi = cxlmi.get_shared_lib()
            endif
            test('exported-symbols',
                python3,
                args: [files('../scripts/check-symbols.py'), shared_cxlmi,
                       nm.full_path()],
                depends: shared_cxlmi,
            )
        endif
        if get_option('default_library') != 'shared'
            static_cxlmi = cxlmi
            if get_option('default_library') == 'both'
                static_cxlmi = cxlmi.get_static_lib()
            endif
            test('archive-symbols',
                python3,
                args: [files('../scripts/check-symbols.py'), static_cxlmi,
                       nm.full_path()],
                depends: static_cxlmi,
            )
        endif
    endif
endif

# The ioctl and MCTP send paths, against a fake component that the test
# puts behind open(), ioctl(), socket() and sendto(). It runs in its own
# process: those definitions apply to all of it.
if conf.get('HAVE_LINUX_CXL_MEM_H') == 1
    tunnel_tests = executable(
        'tunnel-tests',
        ['tunnel-tests.c', 'fake-transport.c'],
        dependencies: [libcxlmi_dep, dl_dep],
        include_directories: [inc]
    )

    test('tunnel-tests', tunnel_tests)

    # How an ioctl endpoint sends each command, by the kernel's named
    # commands or raw, against the same fake as the kernel.
    ioctl_tests = executable(
        'ioctl-tests',
        ['ioctl-tests.c', 'fake-transport.c'],
        dependencies: [libcxlmi_dep, dl_dep],
        include_directories: [inc]
    )

    test('ioctl-tests', ioctl_tests)

    # The Event Notification listener of an MCTP endpoint, against the
    # same fake: its sockets, their addresses, and the acknowledgments.
    if conf.get('HAVE_LINUX_MCTP_H') == 1
        notify_tests = executable(
            'notify-tests',
            ['notify-tests.c', 'fake-transport.c'],
            dependencies: [libcxlmi_dep, dl_dep],
            include_directories: [inc]
        )

        test('notify-tests', notify_tests)
    endif
endif

# The MCTP transport over AF_MCTP loopback, with a responder in the test
# itself. It needs root and a kernel with MCTP, and skips itself otherwise.
if conf.get('HAVE_LINUX_MCTP_H') == 1
    mctp_loopback_tests = executable(
        'mctp-loopback-tests',
        ['mctp-loopback-tests.c'],
        dependencies: libcxlmi_dep,
        include_directories: [inc]
    )

    test('mctp-loopback-tests', mctp_loopback_tests)

    # Event Notifications between two MCTP interfaces on TUN devices,
    # with a component in the test itself. It needs Linux 6.17,
    # CONFIG_TUN and root, and skips itself otherwise.
    mctp_notify_tests = executable(
        'mctp-notify-tests',
        ['mctp-notify-tests.c'],
        dependencies: libcxlmi_dep,
        include_directories: [inc]
    )

    test('mctp-notify-tests', mctp_notify_tests)
endif

# cxlmi_scan_mctp() against a fake mctpd on a private D-Bus; the test
# skips itself if there is no dbus-daemon to run.
if libdbus_dep.found()
    scan_mctp_tests = executable(
        'scan-mctp-tests',
        ['scan-mctp-tests.c'],
        dependencies: [libcxlmi_dep, libdbus_dep],
        include_directories: [inc]
    )

    test('scan-mctp-tests', scan_mctp_tests)
endif

executable(
    'cxl-test-generic',
    ['cxl-test-generic.c'],
    dependencies: libcxlmi_dep,
    include_directories: [inc]
)

executable(
    'cxl-test-memdev',
    ['cxl-test-memdev.c'],
    dependencies: libcxlmi_dep,
    include_directories: [inc]
)

executable(
    'cxl-test-fmapi',
    ['cxl-test-fmapi.c'],
    dependencies: libcxlmi_dep,
    include_directories: [inc]
)

# The G-FAM scenario: fabric-changing, for a test fabric only; run by hand,
# not as a meson test
executable(
    'cxl-test-gfam',
    ['cxl-test-gfam.c'],
    dependencies: libcxlmi_dep,
    include_directories: [inc]
)

# The test runs the build machine's python3, which cannot load a cross-built
# libcxlmi; it would fail, or silently load an installed native copy.
if build_python and not meson.is_cross_build()
    test('python-bindings',
        python,
        args: [files('python/test_cxlmi.py'), '-v'],
        depends: [cxlmi, python_bindings],
        env: {
            'PYTHONPATH': python_module_dir,
            'LD_LIBRARY_PATH': meson.project_build_root() / 'src',
            # what cxlmi.__version__ must be
            'CXLMI_VERSION': meson.project_version(),
        },
    )
    # The module against the C API of the installed headers, which it
    # compiles a program over with the build's C compiler
    test('python-parity',
        python,
        args: [files('python/test_parity.py'), '-v'],
        depends: [cxlmi, python_bindings],
        env: {
            'PYTHONPATH': python_module_dir,
            'LD_LIBRARY_PATH': meson.project_build_root() / 'src',
            'CXLMI_SRC': meson.project_source_root(),
            'CC': ' '.join(cc.cmd_array()),
        },
    )
endif

# Fuzz targets for the parsing of responses, and the replay of their
# seeds and regression inputs as tests.
subdir('fuzz')
