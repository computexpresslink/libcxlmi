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

### API conventions

- A command function returns 0 on success, the command's CXL return code
  when it is positive, and a negative errno otherwise. Every other
  function that returns an `int` returns a negative errno on failure, and
  0 or its value, such as a count or a file descriptor, on success; those
  that send a command themselves, `cxlmi_endpoint_probe()` and the
  `cxlmi_notify_enable()`, `cxlmi_notify_disable()` and
  `cxlmi_notify_get_enabled()` of notifications, can also return that
  command's CXL return code. None of them gives its error in `errno`. A
  function that returns a pointer returns `NULL` with `errno` set.
- The library holds no locks: calls on an endpoint are the caller's to
  serialize.
- Multi-byte fields are converted to and from the host's byte order.
- Reserved bits of a request are sent as 0. Reserved encodings are sent
  as given, and the library does not police what the caller asks a
  component to do.
- A reply is checked against its own length fields and against the room
  the caller gave: `-EPROTO` for one that does not hold what it says it
  holds, `-EOVERFLOW` for one that lists more than there is room for.
  The room for the lists a request cannot limit, of Get Event Records,
  Get Supported Logs, Get Poison List and Get Scan Media Results, is the
  caller's, the command's last argument.
- Over MCTP, a reply with more than 1024 bytes of Message Payload fails
  with `-EPROTO`. A request is sent whatever its size.
- The descriptors of an endpoint are close-on-exec.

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

### Changes since earlier snapshots of the main branch

There was no release before this one. Code written against an earlier
snapshot of the main branch needs these changes:

- Errors are returned, not left in `errno`: a function that returned -1
  with `errno` set now returns the negative errno. Check for a negative
  value before reading the result as a CXL return code.
- Get Event Records, Get Supported Logs, Get Poison List and Get Scan
  Media Results take the room for their list as a last argument.
- "extent" is spelled out in the names of the extent list commands and
  of their fields.
- The `LIBCXLMI_PROBE_ENABLED` environment variable is gone: use
  `cxlmi_set_probe_enabled()`.
- `struct cxlmi_tunnel_hop` is no longer packed: compare two paths with
  `cxlmi_tunnel_equal()`, not `memcmp()`.
- An endpoint's timeout is unsigned, in `cxlmi_endpoint_set_timeout()` and
  `cxlmi_endpoint_get_timeout()`. The latter returns 0 or a negative errno,
  and gives the timeout through a pointer: 0 is a timeout, and was also
  what it returned for no endpoint.
- `cxlmi_cmd_retcode_tostr()` takes the `int` a command returns, not an
  `enum cxlmi_cmd_retcode`.
- Gone, with nothing in their place: `cxlmi_endpoint_get_last_status()`,
  `cxlmi_endpoint_desc()`, `cxlmi_log_uuid_tostr()`,
  `cxlmi_feature_uuid_tostr()`, `struct cxlmi_cmd_get_log_rsp`,
  `CXLMI_EVENT_NOTIFY_DEFINED`, and the list sizes
  `CXLMI_MAX_SUPPORTED_EVENT_RECORDS`, `CXLMI_MAX_SUPPORTED_LOGS`,
  `CXLMI_MAX_POISON_RECORDS` and `CXLMI_MAX_SCAN_MEDIA_RECORDS`.
- The library has a SONAME, `libcxlmi.so.1` (the file is
  `libcxlmi.so.1.0.0`): relink.

### Known limits

- Commands started on MCTP-based CCIs are not tracked across component
  state changes, such as Conventional Resets.
- GFD Enhanced Event Notification (0107h) is not received.
- The library converts every multi-byte field to and from little-endian,
  but it is only tested on little-endian hosts.
- Over the ioctl, which commands can be sent is the kernel's choice: see
  "Which commands can an ioctl endpoint send?" in the
  [README](../README.md#which-commands-can-an-ioctl-endpoint-send).
