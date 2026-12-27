# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libcxlmi.
#
deps = [ libdbus_dep ]

sources = [
	'cxlmi/log.c',
	'cxlmi/commands.c',
	'cxlmi/cxlmi.c',
	'cxlmi/mock.c',
	'cxlmi/notify.c',
	'cxlmi/uuid.c'
]

# Every exported function, with the version it came in (src/libcxlmi.map)
libcxlmi_map = meson.current_source_dir() / 'libcxlmi.map'
map_args = ['-Wl,--version-script=' + libcxlmi_map]

# The shared library is libcxlmi.so.1, its SONAME: a release that breaks
# the ABI of LIBCXLMI_1.0 makes it libcxlmi.so.2. libcxlmi.so links to it.
libcxlmi_soversion = '1'
libcxlmi_soname = 'libcxlmi.so.' + libcxlmi_soversion

cxlmi = library('cxlmi', # defaults to shared lib
		sources,
		version : libcxlmi_soversion + '.0.0',
		soversion : libcxlmi_soversion,
		include_directories : inc,
		dependencies : deps,
		install : true,
		# only what CXLMI_EXPORT marks, and the version script lists, is
		# exported
		gnu_symbol_visibility : 'hidden',
		link_args : map_args,
		link_depends : 'libcxlmi.map',
		link_with: libccan)

libcxlmi_dep = declare_dependency(
    include_directories: ['.'],
    link_with: cxlmi,
)

# For projects that use libcxlmi as a meson subproject: let them find it
# with dependency('libcxlmi'). The headers are given as system headers,
# as they are when installed, so that the warning flags of the parent
# project do not apply to them: C++ built with -Wpedantic rejects the
# flexible array members of the payload structures.
meson.override_dependency('libcxlmi', libcxlmi_dep.as_system('system'))

subdir('python')