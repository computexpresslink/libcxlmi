# libcxlmi Release Notes

## 1.0

The first release of libcxlmi, and the first with a stable ABI.

### What the library is

libcxlmi builds, sends and decodes CXL CCI commands, in-band through the
Linux CXL mailbox ioctl and out-of-band over MCTP, for BMCs, firmware and
fabric managers. See the [README](../README.md) for the concepts and the
API.

### Commands

- Every one of the 165 CCI commands of CXL r4.0: the Generic Component
  command sets, the Memory Device command sets, GFD Component Management
  included, and the FM API command sets, PBR switch and GAE commands
  included. [Supported Commands](Supported-Commands.md) lists them, and
  [Generic Component Commands](Generic-Component-Commands.md),
  [Memory Device Commands](Memory-Device-Commands.md) and
  [FM-API](FM-API.md) give each one's payloads and prototype.
- Vendor specific commands (C000h to FFFFh), sent as the caller builds
  them: see [Vendor Specific Commands](Vendor-Specific-Commands.md).
- The payload structures follow CXL r4.0, and work with components of
  earlier revisions, from CXL 2.0 on: a shorter reply leaves the fields
  added since as 0, and a longer one, with fields a later revision
  appends, is not an error.

### Transports and paths

- MCTP: `cxlmi_open_mctp()` and `cxlmi_scan_mctp()`. FM API commands go
  out as FM-API (07h) messages and every other command as CXL CCI (08h)
  messages. Linux 5.15 or later.
- Linux mailbox ioctl: `cxlmi_open()` and `cxlmi_scan()`. A command the
  kernel has a named command for is sent as that, any other as a raw
  command. Linux 5.19 or later.
- Tunneling, on either transport, to an LD of an MLD, an MLD behind a
  switch port, the LD Pool CCI of a Multi-Headed Device, a component of a
  PBR fabric or a G-FAM Device, on a path of up to `CXLMI_TUNNEL_MAX_HOPS`
  hops declared with the `DEFINE_CXLMI_TUNNEL*()` macros: see
  [Tunneling](Tunneling.md).
- Event Notifications (0106h) over MCTP, per endpoint, with a file
  descriptor for the application's own event loop: see
  [Event Notifications](Notifications.md). Linux 6.17 or later.

### ABI

- The shared library is `libcxlmi.so.1`. Every exported function has the
  symbol version `LIBCXLMI_1.0` (`src/libcxlmi.map`); functions added
  after this release go in a new version node.
- `<libcxlmi.h>` and `<cxlmi/mock.h>` are the public headers. The mock
  transport of `<cxlmi/mock.h>`, for testing code that uses libcxlmi
  without hardware, is part of the stable API.
- `pkg-config --modversion libcxlmi` and the Python module's
  `__version__` both give the library's version.

### Python

Python bindings generated with ctypeslib2 (`-Dpython=enabled`) cover the
same commands and structures. They are a preview, and are not part of the
stable ABI: see [Python Bindings](Python.md).

### Build and targets

- meson, as a shared or static library, or as a meson subproject.
- Scanning for MCTP endpoints over D-Bus is built in when libdbus is
  found: `-Dlibdbus=enabled` requires it, `-Dlibdbus=disabled` leaves it
  out.
- x86-64 and arm64, and 32-bit ARM, 32-bit x86 and 64-bit RISC-V with the
  cross files in `scripts/cross/`. glibc and musl.
- LGPL-2.1-or-later.
