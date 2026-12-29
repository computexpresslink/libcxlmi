# Python Bindings for libcxlmi

This document describes the Python bindings for libcxlmi, providing Python developers with access to CXL Management Interface functionality.

The Python interface is a work-in-progress, provided as a preview of what can be done when integrating with Python.
It is not guaranteed to be stable, as there are dependencies for the binding generator,
which may break across versions. See, the [Limitations](#limitations) section for a list of known shortcomings/areas of improvement.

## Overview

The Python bindings are generated using clang2py and provide a ctypes-based interface to the libcxlmi C library. The bindings support all CXL command structures and functions through direct ctypes wrapping.

- **Generic Component Commands**: Device identification, events, firmware, logs
- **Memory Device Commands**: Capacity, health, security, dynamic capacity
- **FM-API Commands**: Fabric Manager operations, switch management, MLD operations
- **Vendor Specific Commands**: Custom vendor-defined commands

## Building with Python Support

### Prerequisites
We use the ctypeslib2 tool to generate python bindings, this requires the following:
- Python 3.7 or later
- clang compiler (clang llvm llvm-dev), 11 or later; versions 14 (Debian 12),
  18 (Ubuntu 24.04, as CI uses) and 19 are tested
- clang python bindings with the *same version* as the clang compiler that was installed
- ctypeslib2

The upstream ctypeslib2 release from PyPI works; no fork is needed. ctypes itself
is part of the Python standard library.

For example, on Debian or Ubuntu:
```bash
# Install clang (the distribution's version, e.g. 14 on Debian 12,
# 18 on Ubuntu 24.04)
sudo apt-get install clang

# Start a Python venv to install the Python dependencies
python3 -m venv venv
. venv/bin/activate

# Install clang Python bindings with the *same* major version as the
# clang on your PATH, plus ctypeslib2
pip install "clang==$(clang -dumpversion | cut -d. -f1).*" ctypeslib2
```

`pip install -r src/python/requirements.txt` also works, but it installs the
newest clang bindings below 20, which may not match your clang.

If generating the bindings fails with your default `clang` and another version
is installed alongside it (e.g. `/usr/lib/llvm-19/bin`), put that directory first
in `PATH` when configuring.

The bindings are generated from `src/libcxlmi.h`, the headers it includes
(`src/cxlmi/api-types.h`, `src/cxlmi/log.h`), and the mock API of
`src/cxlmi/mock.h`, against the `libcxlmi.so` in
the build tree, so no installed copy of libcxlmi is needed, and one that is
installed does not affect the result.

### Build Configuration

Python bindings are **disabled by default**. To enable them:

```bash
# Enable Python bindings
meson setup build -Dpython=enabled

# Build
meson compile -C build

# Run tests
meson test -C build
```

## Installation

When Python bindings are enabled, `cxlmi.py` is installed into the site-packages
directory of the `python3` found at configure time (the venv's, if one was active):

```bash
meson install -C build
```

`meson install --destdir` (or `DESTDIR`) is honoured, for staged installs and packaging.

The module has the version of the libcxlmi it is made from, which is its own:
`cxlmi.__version__` is the version `pkg-config --modversion libcxlmi` gives.

The module loads the library by its SONAME, `libcxlmi.so.1`, so that only the
runtime library is needed (`libcxlmi.so` is for linking C programs) and the module
gets the ABI it was made for; it is kept as `cxlmi._libraries['libcxlmi.so']`.
The installed library must be on
the dynamic loader's search path: install to a directory the loader searches (run
`ldconfig` afterwards if needed), or set `LD_LIBRARY_PATH`. Conversely, a libcxlmi
already installed in a system directory is picked up whenever `LD_LIBRARY_PATH`
does not point elsewhere, so set it when using the module from a build tree.

For development, you can use the module directly from the build directory without installing:

```bash
export PYTHONPATH=/path/to/build/src/python
export LD_LIBRARY_PATH=/path/to/build/src
python3 your_script.py
```

## Troubleshooting

**`clang (X) and python-clang (Y) versions differ!`** at configure time: the clang
Python bindings must have the same major version as the `clang` on your `PATH`.
Reinstall them with `pip install "clang==$(clang -dumpversion | cut -d. -f1).*"`.

**`OSError: libcxlmi.so.1: cannot open shared object file`** on `import cxlmi`: the
library is not on the loader's search path. Set `LD_LIBRARY_PATH` to the build's
`src/` directory or the install's library directory, or run `ldconfig` after installing.

**`AttributeError: ...libcxlmi.so: undefined symbol: _filepath`** from clang2py:
older libcxlmi builds passed clang2py the bare library name `-l cxlmi`, which upstream
ctypeslib2 cannot handle, and which also made it pick up any libcxlmi already installed
on the system. Current builds pass the path of the library they just built. If you
see this error, update libcxlmi rather than ctypeslib2.

## Limitations

1. "This param type is not defined" warning
Ex:
```text
INFO:cursorhandler:This param type is not declared: uint8_t
```
ctypeslib2 uses the clang AST, which does not expose #define macros. Some uint types
in stdint may be defined as macros with #define instead of with typedef, which will
trigger this warning.

It should be safe to ignore, as ctypeslib2 will default to its built-in map of common
type conversion.

2. "Bad source code, bitsize == -16 on __" warning
Ex:
```text
WARNING:cursorhandler:Bad source code, bitsize == -16 <0 on records
```
ctypeslib2 can trigger this warning for flex-arrays, as the clang AST internally represents
the size of flex arrays as -2. `cursorhandler` calculate sthe number of bits for each field of
a struct, which results in the -16.

The warning checks for cases such as having something like `int a[-4];` in the source code but
is not accurate for flex arrays. Thus, it can be safely ignored.

3. **#define macros are not in the clang AST**, so ctypeslib2 does not
translate them. `src/python/gen-bindings.py` adds them instead, so that the
module has every macro of the C headers:

    - **Constants** (`CXLMI_TUNNEL_MAX_HOPS`, `CXLMI_GAE_PROXY_MAX_MSG`,
      `CXLMI_MEDIA_DPA_MASK`, ...) are expanded by the C preprocessor
      against the headers and evaluated with C's integer types and
      conversions, so each has the value C gives it. `CXLMI_NO_TUNNEL` is
      `None`. A macro it cannot evaluate fails the build.
    - **UUIDs** (`CXLMI_EVENT_UUID_*`, `CXLMI_LOG_UUID_*`,
      `CXLMI_FEATURE_UUID_*`) are a `ctypes.c_ubyte * 16`, a new one each
      time it is read from the module (`cxlmi.CXLMI_LOG_UUID_CEL`), as each
      use in C is a new array: the
      functions that take a UUID take one, and a struct's `uuid` field can
      be set to one. `from cxlmi import *` binds each name to one array,
      at import: do not change it.
    - **Function-like macros** are written out by hand in
      `src/python/macros.py`, and appended to the module:
      `cxlmi_for_each_endpoint(ctx)` and `cxlmi_for_each_endpoint_safe(ctx)`
      are generators; the `DEFINE_CXLMI_TUNNEL*()` macros return a new
      `struct_cxlmi_tunnel_info` (they take no name); the field helpers (`CXLMI_GAM_BUFFER_INDEX()`,
      `CXLMI_CXLIO_FIELDS_GET()`/`_SET()`, `CXLMI_VPPB_BOUND_PID()`,
      `CXLMI_VCS_INFO_NUM_ENTRIES()`, `CXLMI_GAE_PROXY_THREAD()`) take
      what the C macro takes, a struct or a pointer to one.

    `tests/python/test_parity.py` compiles a C program over the headers
    and checks the module against it: every function, struct, enum
    constant and macro of the headers is in the module, each constant and
    UUID has C's value, each function-like macro gives what C does, and
    each struct has C's size and member offsets.

## Usage

### Module Import

```python
import cxlmi
```

### Struct Initialization
Python’s ctypes automatically creates a generated __init__ that accepts keyword arguments for all field names. Thus, you can initialize a struct/class with any
number of its defined fields, or none.

Unspecified fields default to zero / false / null.

For example:
```python
# Default initialize
ident = cxlmi.struct_cxlmi_cmd_identify_rsp()

# Initialize some fields
req = cxlmi.struct_cxlmi_cmd_get_log_req(offset=0, length=64)
```

This applies to all structs.

### Opening IOCTL EPs
To open a specific device, use the built-in `.encode()` function to convert a
string to `ctypes.c_char_p` because Python `str` cannot be automatically cast to
`char *`

Ex:
```python

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <cxl_device>")
        print(f"Example: {sys.argv[0]} mem0")
        return 1

    device_name = sys.argv[1]

    ctx = cxlmi.cxlmi_new_ctx(None, 6)
    try:
        ep = cxlmi.cxlmi_open(ctx, device_name.encode())
        if not ep:
            print(f"Failed to open device: {device_name}")
            return 1
        # ... send commands to ep ...
        cxlmi.cxlmi_close(ep)
    finally:
        cxlmi.cxlmi_free_ctx(ctx)
    return 0
```

### Byte Strings
Fixed-size byte-strings are not automatically 0-padded. For example, take the
set_passphrase request struct:
```C
/* CXL r4.0 Section 8.2.10.9.6.2: Set Passphrase (Opcode 4501h) */
struct cxlmi_cmd_memdev_set_passphrase_req {
	uint8_t passphrase_type;
	uint8_t rsvd[0x1F];
	uint8_t current_passphrase[0x20];
	uint8_t new_passphrase[0x20];
} __attribute__((packed));
```
The following Python assignment will fail because ctypes expects an array object of exactly the same type (c_ubyte * 32), not raw bytes.

Even if it did accept the bytes, ctypes never automatically pads them with zeros; it would truncate or reject them depending on context:
```python
set_pass = cxlmi.struct_cxlmi_cmd_memdev_set_passphrase_req()
set_pass.current_passphrase = b'current_pass'
```

Use the built-in `ljust` or left-justify method to pad with 0s:
```python
set_pass = cxlmi.struct_cxlmi_cmd_memdev_set_passphrase_req()
set_pass.current_passphrase = b'current_pass'.ljust(32, b'\0')
```

### Flexible Arrays

Some CXL structures contain C99 flexible array members (for example `uint8_t data[]`) at the end.
ctypeslib2 cannot create a Python attribute with a dynamic-length array, so the generated bindings declare
the flexible field as an array of length 0 (for example `records = struct_cxlmi_event_record * 0`).

--------------------------------------------------------------

The general pattern is:

1. Decide how many elements (N) you need in the flexible array. A
   command whose list the request cannot limit, such as
   `cxlmi_cmd_get_event_records()`, takes N as its last argument.
2. Allocate one contiguous buffer using `create_string_buffer`:

```python
total_size = ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp) + \
             N * ctypes.sizeof(cxlmi.struct_cxlmi_event_record)
buf = ctypes.create_string_buffer(total_size)
```

3. Create a typed view of the header using `.from_buffer()`:

```python
event_rsp = cxlmi.struct_cxlmi_cmd_get_event_records_rsp.from_buffer(buf)
```

4. Create an array type for the flexible element and make a typed view starting at the header size offset:

```python
records_type = cxlmi.struct_cxlmi_event_record * N
records = records_type.from_buffer(buf, ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp))
```

5. Use `records[i]` to access or modify individual elements. Each element is a ctypes Structure so you can set fields
   directly (for example `records[0].handle = 0x100`).

Important notes and gotchas
--------------------------

- Keep a reference to the original `buf`. If it is garbage-collected the views (`event_rsp`, `records`) may become
  invalid and accessing them will crash. The easiest approach is to keep `buf` in scope for as long as you need the views.
- Use `ctypes.sizeof()` to compute header and element sizes — avoid hard-coding sizes.
- The structure packing (`_pack_`) and field order in the generated bindings already reflect the C layout; the views
  created with `from_buffer` will therefore map correctly onto the memory buffer.
- Endianness and ABI are governed by the platform and the compiled C library; the ctypes views assume the native
  platform layout.

--------------------------------------------------------

The following snippet demonstrates this pattern. It allocates a buffer for
`req.extent_count` `struct_cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp_0` entries (the element
type of the response's `extents` flexible array), sends the command to the device
and reads the extent information out of the returned list.

```python
# Allocate one contiguous buffer: header + N extents
total_size = ctypes.sizeof(struct_cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp) + \
            req.extent_count * ctypes.sizeof(struct_cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp_0)
buf = ctypes.create_string_buffer(total_size)

# Create typed views into the buffer
rsp = struct_cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp.from_buffer(buf)
extents = struct_cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp_0 * req.extent_count
rsp_extents = extents.from_buffer(buf, ctypes.sizeof(struct_cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp))

# Create array for extents in response
ret = cxlmi_cmd_fmapi_get_dc_region_extent_lists(ep, None, req, rsp)

if ret != 0:
    print(f"Bad rc {ret}")
    return ret

print(f"Total Extents: {rsp.total_extents}")
print(f"Extents Returned: {rsp.extents_returned}")
print(f"Extent Starting Index: {rsp.start_extent_index}")

# Access extents directly from the response structure
for i in range(rsp.extents_returned):
    extent = rsp_extents[i]
    print(f"Extent {i}:")
    print(f"  Start DPA: {extent.start_dpa}")
    print(f"  Length: {extent.len}")

print("Done")
```

A GFD is reached by crawling out to its PID. The extents of a GFD
Memory Group are read the same way, the extent type named:

```python
# Through Fabric Crawl Out to the GFD at PID 0x123
ti = cxlmi.DEFINE_CXLMI_TUNNEL((cxlmi.CXLMI_TUNNEL_HOP_PBR_PID, 0x123))

req = cxlmi.struct_cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req()
req.grp_id = 0
req.extent_count = 8

# Allocate one contiguous buffer: header + N extents
hdr_size = ctypes.sizeof(cxlmi.struct_cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp)
buf = ctypes.create_string_buffer(hdr_size + req.extent_count *
                                  ctypes.sizeof(cxlmi.struct_cxlmi_cmd_memdev_gfd_extent))
rsp = cxlmi.struct_cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp.from_buffer(buf)
extents = (cxlmi.struct_cxlmi_cmd_memdev_gfd_extent * req.extent_count).from_buffer(buf, hdr_size)

rc = cxlmi.cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, ctypes.byref(ti), req, rsp)
if rc == 0:
    for i in range(rsp.extents_returned):
        print(f"Extent {i}: DPA {extents[i].start_dpa:#x}, {extents[i].len:#x} bytes")
```

Summary
-------

The `from_buffer` pattern is a safe, zero-copy way to work with C flexible array members using ctypes. The test-suite
includes examples (see `tests/python/test_cxlmi.py::test_event_records_response`) which you can reuse as a template.

### Core Library Functions

#### Context Management
- `cxlmi.cxlmi_new_ctx(fp, log_level)` - Create library context
- `cxlmi.cxlmi_free_ctx(ctx)` - Free context
- `cxlmi.cxlmi_set_probe_enabled(ctx, enabled)` - Enable/disable automatic probing

#### Endpoint Opening and Scanning
- `cxlmi.cxlmi_open(ctx, devname)` - Open CXL device (e.g., "mem0")
- `cxlmi.cxlmi_open_mctp(ctx, net, eid)` - Open MCTP endpoint
- `cxlmi.cxlmi_scan(ctx)` - Scan /dev/cxl/ for ioctl endpoints; returns how many this scan opened, or a negative errno such as `-errno.EINVAL`
- `cxlmi.cxlmi_scan_mctp(ctx)` - Scan for MCTP endpoints (requires D-Bus: without it, `-errno.EOPNOTSUPP`)
- `cxlmi.cxlmi_close(ep)` - Close endpoint

#### Endpoint Configuration
- `cxlmi.cxlmi_endpoint_get_timeout(ep, timeout_ms)` - Get the timeout in milliseconds, in a `c_uint` passed by reference; 0, or `-errno.EINVAL`
- `cxlmi.cxlmi_endpoint_set_timeout(ep, timeout_ms)` - Set timeout
- `cxlmi.cxlmi_tunnel_equal(a, b)` - Whether two tunnel paths have the same hops; None is no tunnel, the same as a zeroed path
- `cxlmi.cxlmi_endpoint_set_proxy_buffer(ep, va, bus_addr, len)` - Give a GAE endpoint the DMA-able memory that commands sent through a `CXLMI_TUNNEL_HOP_GAE_PROXY` hop use; NULL and 0 for none
- `cxlmi.cxlmi_endpoint_get_mctp_addr(ep, net, eid)` - Get the MCTP network and EID of an MCTP endpoint
- `cxlmi.cxlmi_endpoint_get_transport(ep)` - How the endpoint is reached: `cxlmi.CXLMI_TRANSPORT_IOCTL`, `CXLMI_TRANSPORT_MCTP` or `CXLMI_TRANSPORT_MOCK`; `-errno.EINVAL` for no endpoint
- `cxlmi.cxlmi_endpoint_get_last_status(ep, bo, vendor_status)` - The Background Operation bit (`c_bool`) and Vendor Specific Extended Status (`c_uint16`) of the reply to the last command, passed by reference (either may be None); 0, or `-errno.ENODATA` if it had none, such as a command sent directly over the ioctl
- `cxlmi.cxlmi_endpoint_get_devname(ep)` - A `POINTER(c_char)` to the `/dev/cxl/` name of an ioctl endpoint, such as "mem0"; NULL for any other (see [Memory Management](#memory-management))
- `cxlmi.cxlmi_endpoint_desc(ep)` - A `POINTER(c_char)` to a description, such as "mctp: net 1 eid 9", that the caller must `free()` (see [Memory Management](#memory-management))
- `cxlmi.cxlmi_endpoint_set_userdata(ep, data)` - Keep a pointer with the endpoint; the library never frees it, and Python must keep what it points to alive while it is set
- `cxlmi.cxlmi_endpoint_get_userdata(ep)` - The pointer last set, or None
- `cxlmi.cxlmi_endpoint_probe(ep)` - Probe the endpoint now (Identify), enabling FM-API for a Switch or a Type 3 Device; 0 on success, the CXL return code Identify was answered with (such as `CXLMI_RET_RETRY`), or a negative errno on failure
- `cxlmi.cxlmi_endpoint_has_fmapi(ep)` - Check FM-API support
- `cxlmi.cxlmi_endpoint_enable_fmapi(ep)` - Enable FM-API command set; 0 on success, a negative errno on failure
- `cxlmi.cxlmi_endpoint_disable_fmapi(ep)` - Disable FM-API command set; 0 on success, `-errno.EINVAL` for no endpoint

#### Endpoint Iteration
- `cxlmi.cxlmi_first_endpoint(ctx)` - Get first endpoint
- `cxlmi.cxlmi_next_endpoint(ctx, ep)` - Get next endpoint
- `cxlmi.cxlmi_for_each_endpoint(ctx)` - A generator of the endpoints
- `cxlmi.cxlmi_for_each_endpoint_safe(ctx)` - The same, and the loop may close the endpoint it is given

### Usage Examples

#### Context Management

```python
# Create a new context
ctx = cxlmi.cxlmi_new_ctx(None, 0)  # NULL log file, log level 0

# Enable/disable automatic probing
cxlmi.cxlmi_set_probe_enabled(ctx, True)

# Scan for ioctl endpoints in /dev/cxl/
num_ioctl_eps = cxlmi.cxlmi_scan(ctx)
print(f"Opened {num_ioctl_eps} ioctl endpoints")

# Scan for MCTP endpoints
num_mctp_eps = cxlmi.cxlmi_scan_mctp(ctx)
print(f"Found {num_mctp_eps} MCTP endpoints")

# Free context when done
cxlmi.cxlmi_free_ctx(ctx)
```

#### Endpoint Management

```python
# Open MCTP endpoint
ep = cxlmi.cxlmi_open_mctp(ctx, 0, 8)  # net 0, EID 8

# Open character device endpoint
ep = cxlmi.cxlmi_open(ctx, b"mem0")

# Get/set timeout
timeout = ctypes.c_uint()
cxlmi.cxlmi_endpoint_get_timeout(ep, ctypes.byref(timeout))
cxlmi.cxlmi_endpoint_set_timeout(ep, 5000)  # 5 seconds

# A probe on opening that failed leaves FM-API off: probe again. Retry
# Required means the component is not ready yet; try later
rc = cxlmi.cxlmi_endpoint_probe(ep)
if rc == cxlmi.CXLMI_RET_RETRY:
    print("component not ready yet")

# Check FM-API support, and enable it if it is off: 0 is success
if not cxlmi.cxlmi_endpoint_has_fmapi(ep):
    if cxlmi.cxlmi_endpoint_enable_fmapi(ep) != 0:
        print("cannot enable FM-API")

# Close endpoint when done
cxlmi.cxlmi_close(ep)
```

#### Iterating Endpoints

```python
for ep in cxlmi.cxlmi_for_each_endpoint(ctx):
    # Work with endpoint
    ...

# closing them on the way
for ep in cxlmi.cxlmi_for_each_endpoint_safe(ctx):
    cxlmi.cxlmi_close(ep)
```

### Executing Commands

Commands follow the C API pattern with Python-friendly argument passing:

```python
# Commands with output only
ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
cxlmi.cxlmi_cmd_identify(ep, None, ident)  # None = no tunneling
print(f"Vendor ID: 0x{ident.vendor_id:04x}")
print(f"Device ID: 0x{ident.device_id:04x}")

# Commands with input and output
req = cxlmi.struct_cxlmi_cmd_get_event_records_req()
req.event_log = 0  # Informational Event Log
# Room for 20 records, the last argument: see Flexible Arrays
room = 20
buf = ctypes.create_string_buffer(ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp) +
                                  room * ctypes.sizeof(cxlmi.struct_cxlmi_event_record))
rsp = cxlmi.struct_cxlmi_cmd_get_event_records_rsp.from_buffer(buf)
cxlmi.cxlmi_cmd_get_event_records(ep, None, req, rsp, room)
print(f"Event record count: {rsp.record_count}")

# Commands with input only
req = cxlmi.struct_cxlmi_cmd_set_timestamp_req()
req.timestamp = 1234567890
cxlmi.cxlmi_cmd_set_timestamp(ep, None, req)

# Commands with no payload
cxlmi.cxlmi_cmd_request_bg_op_abort(ep, None)
```

Vendor-specific commands take the output buffer's size by reference: on
entry it is the longest reply accepted, at most 1FFFFFh bytes, and on
success it is set to the length of the reply; a longer reply fails with
`-errno.EOVERFLOW`. The
argument before it is the shortest reply that is not an error (see
[Vendor-Specific-Commands.md](Vendor-Specific-Commands.md)):

```python
import ctypes

req = (ctypes.c_uint8 * 2)(0x01, 0x00)
out = (ctypes.c_uint8 * 256)()
size = ctypes.c_size_t(ctypes.sizeof(out))
rc = cxlmi.cxlmi_cmd_vendor_specific(ep, None, 0xC000,
                                     req, ctypes.sizeof(req),
                                     out, 4, ctypes.byref(size))
if rc == cxlmi.CXLMI_RET_SUCCESS:
    print(bytes(out[:size.value]).hex())
```

Security Receive takes its output buffer's size by reference the same way,
but has no minimum length (no `ret_min` argument): on entry the size is the
longest Data accepted, and on success it is set to the length of the Data
the device returned. Data longer than the buffer fails with
`-errno.EOVERFLOW`:

```python
import ctypes

req = cxlmi.struct_cxlmi_cmd_memdev_security_receive_req()
req.security_protocol = 0x00  # Security protocol information
out = (ctypes.c_uint8 * 1024)()
size = ctypes.c_size_t(ctypes.sizeof(out))
rc = cxlmi.cxlmi_cmd_memdev_security_receive(ep, None, req, out,
                                             ctypes.byref(size))
if rc == cxlmi.CXLMI_RET_SUCCESS:
    print(bytes(out[:size.value]).hex())
```

### Working with Structures

All CXL command structures are available as Python classes:

```python
# Create and populate structures
health = cxlmi.struct_cxlmi_cmd_memdev_get_health_info_rsp()
cxlmi.cxlmi_cmd_memdev_get_health_info(ep, None, health)

# Access fields
print(f"Media status: {health.media_status}")
print(f"Dirty shutdown count: {health.dirty_shutdown_count}")
print(f"Life used: {health.life_used}%")

# Structures with flexible array members
# The flexible array field is a zero-length array (records), but all fixed
# fields work normally
event_rsp = cxlmi.struct_cxlmi_cmd_get_event_records_rsp()
event_rsp.overflow_err_count = 5
event_rsp.record_count = 3
print(f"Events: {event_rsp.record_count}")
```

### Error Handling

The bindings use ctypes error handling. Functions may raise:
- `ctypes.ArgumentError` - Invalid argument types
- `OSError` - Library loading or system call errors
- `ValueError` - Invalid parameter values

### Return Codes

All CXL return codes are available as constants:

```python
cxlmi.CXLMI_RET_SUCCESS        # 0x0 - Success
cxlmi.CXLMI_RET_BACKGROUND     # Background operation started
cxlmi.CXLMI_RET_INPUT          # Invalid input
cxlmi.CXLMI_RET_UNSUPPORTED    # Unsupported command
cxlmi.CXLMI_RET_INTERNAL       # Internal error
# ... and 28 more return codes
```

### Event Notifications

An Event Notification handler (see [Notifications.md](Notifications.md)) is
a ctypes callback, made with the `cxlmi_notify_handler_t` type. Keep a
reference to it for as long as notifications are enabled: the library keeps
only the C pointer, and a callback that Python has collected crashes the
process when it is called.

```python
import ctypes
import select

@cxlmi.cxlmi_notify_handler_t
def on_notification(ep, n, userdata):
    events = n.contents.events
    if events & cxlmi.CXLMI_EVENT_NOTIFY_BG_OP:
        rsp = cxlmi.struct_cxlmi_cmd_bg_op_status_rsp()
        cxlmi.cxlmi_cmd_bg_op_status(ep, None, rsp)
    # for the log bits: Get Event Records, then Clear Event Records

cfg = cxlmi.struct_cxlmi_notify_config()
cfg.size = ctypes.sizeof(cfg)
cfg.events = cxlmi.CXLMI_EVENT_NOTIFY_INFO | cxlmi.CXLMI_EVENT_NOTIFY_BG_OP
cfg.handler = on_notification
rc = cxlmi.cxlmi_notify_enable(ep, ctypes.byref(cfg))

poller = select.poll()
poller.register(cxlmi.cxlmi_notify_get_fd(ep), select.POLLIN)
if poller.poll(60 * 1000):
    cxlmi.cxlmi_notify_process(ep, None)
cxlmi.cxlmi_notify_disable(ep)
```

## Examples

Complete example programs are provided in the `examples/python/` directory demonstrating various aspects of the library.

### Running Examples

Make sure the Python module is in your PYTHONPATH or has been installed via the
`meson install` command:

```bash
export PYTHONPATH=/path/to/libcxlmi/build/src/python:$PYTHONPATH
export LD_LIBRARY_PATH=/path/to/libcxlmi/build/src:$LD_LIBRARY_PATH
```

Then run any example:

```bash
python3 identify_device.py
python3 get_partition_info.py mem0
```

### Type Definitions

The bindings include common C types mapped to Python:
- `uint8_t`, `uint16_t`
- Custom types like `c_int128` and `c_uint128`

## Testing

The Python bindings include unit tests in `tests/python/test_cxlmi.py`:

- Tests for context management, endpoint handling, structures, tunneling
- Tests for flexible array member handling
- Tests for error handling and constants
- Tests of the macros, and of Python functions as callbacks

and `tests/python/test_parity.py` checks the module against the C headers
(see [Limitations](#limitations)). Run them with:

```bash
meson test -C build python-bindings python-parity
```

Or directly:

```bash
cd tests/python
PYTHONPATH=../../build/src/python LD_LIBRARY_PATH=../../build/src python3 -m unittest test_cxlmi.py
```

## Technical Details

### Memory Management

The bindings are ctypes-based, so memory ownership follows C semantics but is represented with ctypes types in Python. Key points:

- Context and endpoint objects are opaque C pointers exposed as ctypes POINTER types (for example the result of
  `cxlmi.cxlmi_new_ctx()` is a `ctypes.POINTER(struct_cxlmi_ctx)`). These objects are owned by the C library and
  must be released with the corresponding C free functions exposed in the bindings:

```python
ctx = cxlmi.cxlmi_new_ctx(None, 6)
...
cxlmi.cxlmi_free_ctx(ctx)

ep = cxlmi.cxlmi_open(ctx, b"mem0")
...
cxlmi.cxlmi_close(ep)
```

- A tunnel path is a `struct_cxlmi_tunnel_info` that Python owns, made with `DEFINE_CXLMI_TUNNEL()` from its
  (hop type, ID) hops, in the order they are taken (see [Tunneling.md](Tunneling.md)), or with one of the
  `DEFINE_CXLMI_TUNNEL_*()` shorthands. Pass it to a command as its tunnel argument; `None`
  (`CXLMI_NO_TUNNEL`) is no tunnel:

```python
# switch port 2, then LD 0 of the MLD on it
ti = cxlmi.DEFINE_CXLMI_TUNNEL((cxlmi.CXLMI_TUNNEL_HOP_PORT, 2),
                               (cxlmi.CXLMI_TUNNEL_HOP_LD, 0))
ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
cxlmi.cxlmi_cmd_identify(ep, ti, ident)
```

- Command request/response structures are plain `ctypes.Structure` instances allocated in Python. They are garbage
  collected by Python when no longer referenced. Pass them to C calls using `ctypes.byref()` or by passing the object
  when the binding's argtypes expect a pointer.

- Flexible-array members (C99 flexible arrays declared as `type name[]`) are represented in the generated bindings as
  a zero-length array type at the end of the structure. To use them you must allocate a contiguous buffer large enough
  for the header plus N elements and create typed views with `.from_buffer()` (see the [Flexible Arrays](#flexible-arrays) section
  for an example). Importantly, keep the original buffer object alive for as long as you need the views to avoid
  use-after-free crashes.

- Functions that return `char *` or `const char *` (for example string helpers) will usually be declared with a
  `ctypes.POINTER(ctypes.c_char)` or `ctypes.c_char_p` restype. Convert these to Python strings using `ctypes.cast(...).value`
  or the generated helper functions such as `string_cast()` if provided:

```python
# function declared as returning POINTER(c_char)
ptr = cxlmi.cxlmi_cmd_retcode_tostr(cxlmi.CXLMI_RET_UNSUPPORTED)
msg = ctypes.cast(ptr, ctypes.c_char_p).value.decode('utf-8')
# or if the generated bindings provide a helper:
msg = cxlmi.string_cast(ptr)
```

  `cxlmi_cmd_retcode_tostr()` never returns `NULL`: for a code that CXL r4.0 Table 8-208 does not define, or a negative
  value, it returns "unknown return code". A command's negative return is not a return code but a negative errno (`-errno.ETIMEDOUT`, ...): check for it first, and use `os.strerror(-rc)` for it.

- If a C function allocates memory that the caller must free (rare and always documented in the C API), the bindings
  will generally expose a matching free function. Only call the free function if the C API specifies the caller owns
  the memory.

  `cxlmi_endpoint_desc()` returns a string the caller must `free()`, with no free function of libcxlmi's. Do not give
  it a `ctypes.c_char_p` restype: ctypes then converts the result to `bytes` and the pointer, needed to free it, is
  lost. Keep the `POINTER(c_char)` and free it with libc's `free()`:

```python
libc = ctypes.CDLL(None)
libc.free.argtypes = [ctypes.c_void_p]

ptr = cxlmi.cxlmi_endpoint_desc(ep)
if ptr:
    desc = ctypes.cast(ptr, ctypes.c_char_p).value.decode('utf-8')
    libc.free(ctypes.cast(ptr, ctypes.c_void_p))
```

  `cxlmi_endpoint_get_devname()` returns a string libcxlmi owns, valid until the endpoint is closed: do not free it.

- A Python function given to the library as a callback (`cxlmi_notify_handler_t`, the mock's
  `cxlmi_mock_handler_t`) is a ctypes function object, and the library keeps only its C pointer: keep a reference to
  the object for as long as the library may call it. Python collects one it no longer references, and a call to it
  then crashes the process.

- `cxlmi_new_ctx()` logs to a C `FILE *`, or to stderr for `None`. To log to a file, open it with the C library's
  `fopen()` and close it with `fclose()` after `cxlmi_free_ctx()`:

```python
libc = ctypes.CDLL(None)
libc.fopen.restype = ctypes.POINTER(cxlmi.struct__IO_FILE)
libc.fopen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
libc.fclose.argtypes = [ctypes.POINTER(cxlmi.struct__IO_FILE)]

fp = libc.fopen(b"/var/log/cxlmi.log", b"a")
ctx = cxlmi.cxlmi_new_ctx(fp, cxlmi.CXLMI_DEFAULT_LOGLEVEL)
...
cxlmi.cxlmi_free_ctx(ctx)
libc.fclose(fp)
```

Summary: Python code allocates and passes ctypes structures and buffers; release C-owned opaque pointers with the
library-provided free functions; keep manually-created buffers alive while using `.from_buffer()` views; and use the
provided string/utility helpers for safe conversions between C pointers and Python types.

## Command Reference

The Python bindings expose all CXL commands across three command sets:

#### Generic Component Commands
- `cxlmi_cmd_identify()` - Device identification
- `cxlmi_cmd_bg_op_status()` - Background operation status
- `cxlmi_cmd_get_response_msg_limit()` - Get response message limit
- `cxlmi_cmd_set_response_msg_limit()` - Set response message limit
- `cxlmi_cmd_request_bg_op_abort()` - Request background operation abort
- `cxlmi_cmd_get_event_records()` - Get event records
- `cxlmi_cmd_clear_event_records()` - Clear event records
- `cxlmi_cmd_get_event_interrupt_policy()` - Get event interrupt policy
- `cxlmi_cmd_set_event_interrupt_policy()` - Set event interrupt policy
- `cxlmi_cmd_get_mctp_event_interrupt_policy()` - Get MCTP event interrupt policy
- `cxlmi_cmd_set_mctp_event_interrupt_policy()` - Set MCTP event interrupt policy
- `cxlmi_cmd_event_notification()` - Event notification
- `cxlmi_cmd_gfd_enhanced_event_notification()` - GFD enhanced event notification, as a GFD sends it
- `cxlmi_cmd_gfd_to_gae_enhanced_event_notification()` - GFD to GAE enhanced event notification, as a GFD sends it
- `cxlmi_cmd_get_gam_buffer()` - Get the GAM Buffer of a GAE
- `cxlmi_cmd_set_gam_buffer()` - Set the GAM Buffer of a GAE
- `cxlmi_notify_enable()`, `cxlmi_notify_get_fd()`, `cxlmi_notify_process()`,
  `cxlmi_notify_disable()`, `cxlmi_notify_get_enabled()` - receive Event
  Notifications; see [Event Notifications](#event-notifications)
- `cxlmi_cmd_get_fw_info()` - Get firmware info
- `cxlmi_cmd_transfer_fw()` - Transfer firmware
- `cxlmi_cmd_activate_fw()` - Activate firmware
- `cxlmi_cmd_get_timestamp()` - Get timestamp
- `cxlmi_cmd_set_timestamp()` - Set timestamp
- `cxlmi_cmd_get_supported_logs()` - Get supported logs
- `cxlmi_cmd_get_log()` - Get log
- `cxlmi_cmd_get_log_cel()` - Get Command Effects Log (CEL)
- `cxlmi_cmd_get_log_capabilities()` - Get log capabilities
- `cxlmi_cmd_clear_log()` - Clear log
- `cxlmi_cmd_populate_log()` - Populate log
- `cxlmi_cmd_get_supported_logs_sublist()` - Get supported logs sublist
- `cxlmi_cmd_get_supported_features()` - Get supported features
- `cxlmi_cmd_get_feature()` - Get feature
- `cxlmi_cmd_set_feature()` - Set feature
- `cxlmi_cmd_perform_maintenance()` - Perform maintenance
- `cxlmi_cmd_identify_pbr_component()` - Identify PBR component
- `cxlmi_cmd_claim_ownership()` - Claim ownership
- `cxlmi_cmd_read_cdat()` - Read CDAT
- `cxlmi_cmd_vendor_specific()` - Vendor-specific command

#### Memory Device Commands
- `cxlmi_cmd_memdev_identify()` - Memory device identification
- `cxlmi_cmd_memdev_get_partition_info()` - Get partition info
- `cxlmi_cmd_memdev_set_partition_info()` - Set partition info
- `cxlmi_cmd_memdev_get_lsa()` - Get Label Storage Area
- `cxlmi_cmd_memdev_set_lsa()` - Set Label Storage Area
- `cxlmi_cmd_memdev_get_health_info()` - Get health info
- `cxlmi_cmd_memdev_get_alert_config()` - Get alert configuration
- `cxlmi_cmd_memdev_set_alert_config()` - Set alert configuration
- `cxlmi_cmd_memdev_get_shutdown_state()` - Get shutdown state
- `cxlmi_cmd_memdev_set_shutdown_state()` - Set shutdown state
- `cxlmi_cmd_memdev_get_poison_list()` - Get poison list
- `cxlmi_cmd_memdev_inject_poison()` - Inject poison
- `cxlmi_cmd_memdev_clear_poison()` - Clear poison
- `cxlmi_cmd_memdev_get_scan_media_capabilities()` - Get scan media capabilities
- `cxlmi_cmd_memdev_scan_media()` - Scan media
- `cxlmi_cmd_memdev_get_scan_media_results()` - Get scan media results
- `cxlmi_cmd_memdev_sanitize()` - Sanitize memory
- `cxlmi_cmd_memdev_secure_erase()` - Secure erase
- `cxlmi_cmd_memdev_media_operations_discovery()` - Media operations discovery
- `cxlmi_cmd_memdev_media_operations_sanitize()` - Media operations sanitize
- `cxlmi_cmd_memdev_security_send()` - Security send
- `cxlmi_cmd_memdev_security_receive()` - Security receive
- `cxlmi_cmd_memdev_get_security_state()` - Get security state
- `cxlmi_cmd_memdev_set_passphrase()` - Set passphrase
- `cxlmi_cmd_memdev_disable_passphrase()` - Disable passphrase
- `cxlmi_cmd_memdev_unlock()` - Unlock device
- `cxlmi_cmd_memdev_freeze_security_state()` - Freeze security state
- `cxlmi_cmd_memdev_passphrase_secure_erase()` - Passphrase secure erase
- `cxlmi_cmd_memdev_get_sld_qos_control()` - Get SLD QoS control
- `cxlmi_cmd_memdev_set_sld_qos_control()` - Set SLD QoS control
- `cxlmi_cmd_memdev_get_sld_qos_status()` - Get SLD QoS status
- `cxlmi_cmd_memdev_get_dc_config()` - Get Dynamic Capacity configuration
- `cxlmi_cmd_memdev_get_dc_extent_list()` - Get DC extent list
- `cxlmi_cmd_memdev_add_dc_response()` - Add DC response
- `cxlmi_cmd_memdev_release_dc()` - Release Dynamic Capacity
- `cxlmi_cmd_memdev_identify_gfd()` - Identify GFD
- `cxlmi_cmd_memdev_get_gfd_status()` - Get GFD status
- `cxlmi_cmd_memdev_get_gfd_dc_region_config()` - Get GFD DC region configuration
- `cxlmi_cmd_memdev_set_gfd_dc_region_config()` - Set GFD DC region configuration
- `cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists()` - Get GFD DC region extent lists
- `cxlmi_cmd_memdev_get_gfd_dmp_config()` - Get GFD DMP configuration
- `cxlmi_cmd_memdev_set_gfd_dmp_config()` - Set GFD DMP configuration
- `cxlmi_cmd_memdev_gfd_dc_add()` - GFD dynamic capacity add
- `cxlmi_cmd_memdev_gfd_dc_release()` - GFD dynamic capacity release
- `cxlmi_cmd_memdev_gfd_dc_add_reference()` - GFD dynamic capacity add reference
- `cxlmi_cmd_memdev_gfd_dc_remove_reference()` - GFD dynamic capacity remove reference
- `cxlmi_cmd_memdev_gfd_dc_list_tags()` - GFD dynamic capacity list tags
- `cxlmi_cmd_memdev_get_gfd_sat_entry()` - Get GFD SAT entry
- `cxlmi_cmd_memdev_set_gfd_sat_entry()` - Set GFD SAT entry
- `cxlmi_cmd_memdev_get_gfd_qos_control()` - Get GFD QoS control
- `cxlmi_cmd_memdev_set_gfd_qos_control()` - Set GFD QoS control
- `cxlmi_cmd_memdev_get_gfd_qos_status()` - Get GFD QoS status
- `cxlmi_cmd_memdev_get_gfd_qos_bw_limit()` - Get GFD QoS bandwidth limit
- `cxlmi_cmd_memdev_set_gfd_qos_bw_limit()` - Set GFD QoS bandwidth limit
- `cxlmi_cmd_memdev_get_gdt_config()` - Get GDT configuration
- `cxlmi_cmd_memdev_set_gdt_config()` - Set GDT configuration

#### FM-API Commands
- `cxlmi_cmd_fmapi_identify_sw_device()` - Identify switch device
- `cxlmi_cmd_fmapi_get_phys_port_state()` - Get physical port state
- `cxlmi_cmd_fmapi_phys_port_control()` - Physical port control
- `cxlmi_cmd_fmapi_send_ppb_cxlio_config_request()` - Send PPB CXL.io config request
- `cxlmi_cmd_fmapi_get_domain_validation_sv_state()` - Get domain validation SV state
- `cxlmi_cmd_fmapi_set_domain_validation_sv()` - Set domain validation SV
- `cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state()` - Get VCS domain validation SV state
- `cxlmi_cmd_fmapi_get_domain_validation_sv()` - Get domain validation SV
- `cxlmi_cmd_fmapi_get_vcs_info()` - Get Virtual CXL Switch info
- `cxlmi_cmd_fmapi_bind_vppb()` - Bind virtual PPB
- `cxlmi_cmd_fmapi_unbind_vppb()` - Unbind virtual PPB
- `cxlmi_cmd_fmapi_generate_aer_event()` - Generate AER event
- `cxlmi_cmd_fmapi_send_ld_cxlio_config_request()` - Send LD CXL.io config request
- `cxlmi_cmd_fmapi_send_ld_cxlio_mem_request()` - Send LD CXL.io mem request
- `cxlmi_cmd_fmapi_get_ld_info()` - Get Logical Device info
- `cxlmi_cmd_fmapi_get_ld_allocations()` - Get LD allocations
- `cxlmi_cmd_fmapi_set_ld_allocations()` - Set LD allocations
- `cxlmi_cmd_fmapi_get_qos_control()` - Get QoS control
- `cxlmi_cmd_fmapi_set_qos_control()` - Set QoS control
- `cxlmi_cmd_fmapi_get_qos_status()` - Get QoS status
- `cxlmi_cmd_fmapi_get_qos_allocated_bw()` - Get QoS allocated bandwidth
- `cxlmi_cmd_fmapi_set_qos_allocated_bw()` - Set QoS allocated bandwidth
- `cxlmi_cmd_fmapi_get_qos_bw_limit()` - Get QoS bandwidth limit
- `cxlmi_cmd_fmapi_set_qos_bw_limit()` - Set QoS bandwidth limit
- `cxlmi_cmd_fmapi_get_multiheaded_info()` - Get multi-headed info
- `cxlmi_cmd_fmapi_get_head_info()` - Get head info
- `cxlmi_cmd_fmapi_get_dcd_info()` - Get DCD info
- `cxlmi_cmd_fmapi_get_host_dc_region_config()` - Get DC region config
- `cxlmi_cmd_fmapi_set_dc_region_config()` - Set DC region config
- `cxlmi_cmd_fmapi_get_dc_region_extent_lists()` - Get DC region extent lists
- `cxlmi_cmd_fmapi_initiate_dc_add()` - Initiate DC add
- `cxlmi_cmd_fmapi_initiate_dc_release()` - Initiate DC release
- `cxlmi_cmd_fmapi_dc_add_reference()` - DC add reference
- `cxlmi_cmd_fmapi_dc_remove_reference()` - DC remove reference
- `cxlmi_cmd_fmapi_dc_list_tags()` - DC list tags
- `cxlmi_cmd_fmapi_identify_pbr_switch()` - Identify PBR switch
- `cxlmi_cmd_fmapi_fabric_crawl_out()` - Fabric crawl out
- `cxlmi_cmd_fmapi_get_pbr_link_partner_info()` - Get PBR link partner info
- `cxlmi_cmd_fmapi_get_pid_target_list()` - Get PID target list
- `cxlmi_cmd_fmapi_configure_pid_assignment()` - Configure PID assignment
- `cxlmi_cmd_fmapi_get_pid_binding()` - Get PID binding
- `cxlmi_cmd_fmapi_configure_pid_binding()` - Configure PID binding
- `cxlmi_cmd_fmapi_get_table_descriptors()` - Get table descriptors
- `cxlmi_cmd_fmapi_get_drt()` - Get DRT
- `cxlmi_cmd_fmapi_set_drt()` - Set DRT
- `cxlmi_cmd_fmapi_get_rgt()` - Get RGT
- `cxlmi_cmd_fmapi_set_rgt()` - Set RGT
- `cxlmi_cmd_fmapi_get_ldst_idt_caps()` - Get LDST/IDT capabilities
- `cxlmi_cmd_fmapi_set_ldst_idt_config()` - Set LDST/IDT configuration
- `cxlmi_cmd_fmapi_get_ldst_segment_entries()` - Get LDST segment entries
- `cxlmi_cmd_fmapi_set_ldst_segment_entries()` - Set LDST segment entries
- `cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries()` - Get LDST IDT DPID entries
- `cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries()` - Set LDST IDT DPID entries
- `cxlmi_cmd_fmapi_get_cid_rerouter_entries()` - Get Completer ID-Based Re-Router entries
- `cxlmi_cmd_fmapi_set_cid_rerouter_entries()` - Set Completer ID-Based Re-Router entries
- `cxlmi_cmd_fmapi_get_ldst_access_vector()` - Get LDST access vector
- `cxlmi_cmd_fmapi_get_vcs_ldst_access_vector()` - Get VCS LDST access vector
- `cxlmi_cmd_fmapi_configure_vcs_ldst_access()` - Configure VCS LDST access
- `cxlmi_cmd_fmapi_identify_gae()` - Identify GAE
- `cxlmi_cmd_fmapi_get_pid_interrupt_vector()` - Get PID interrupt vector
- `cxlmi_cmd_fmapi_get_pid_access_vectors()` - Get PID access vectors (GMV, VTV)
- `cxlmi_cmd_fmapi_get_fast_idt_caps()` - Get FAST/IDT capabilities
- `cxlmi_cmd_fmapi_set_fast_idt_config()` - Set FAST/IDT configuration
- `cxlmi_cmd_fmapi_get_fast_segment_entries()` - Get FAST segment entries
- `cxlmi_cmd_fmapi_set_fast_segment_entries()` - Set FAST segment entries
- `cxlmi_cmd_fmapi_get_idt_dpid_entries()` - Get IDT DPID entries
- `cxlmi_cmd_fmapi_set_idt_dpid_entries()` - Set IDT DPID entries
- `cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd()` - Proxy a GFD management command
- `cxlmi_cmd_fmapi_get_proxy_thread_status()` - Get proxy thread status
- `cxlmi_cmd_fmapi_cancel_proxy_thread()` - Cancel proxy thread
- `cxlmi_cmd_fmapi_identify_vcs_gae()` - Identify VCS GAE
- `cxlmi_cmd_fmapi_get_vcs_pid_access_vectors()` - Get VCS PID access vectors
- `cxlmi_cmd_fmapi_configure_vcs_pid_access()` - Configure VCS PID access
- `cxlmi_cmd_fmapi_get_vendprefixl0_state()` - Get VendPrefixL0 state
- `cxlmi_cmd_fmapi_set_vendprefixl0_state()` - Set VendPrefixL0 state

## Compatibility

- **Python versions**: 3.7, 3.8, 3.9, 3.10, 3.11, 3.12+
- **Platforms**: Linux (MCTP and character device endpoints)
- **CXL specifications**: CXL 2.0, 3.0, 3.1, 3.2, 4.0

## License

The Python bindings are licensed under LGPL-2.1-or-later, matching the libcxlmi library.

## Contributing

When adding new commands to libcxlmi, the Python bindings automatically expose them if:
- The command structures are in `cxlmi/api-types.h`
- The command function is declared in `libcxlmi.h`, defined with `CXLMI_EXPORT`, and
  listed in the version script `src/libcxlmi.map`: the module calls it in the shared
  library, which exports nothing else (`scripts/check-exports.py` checks the three
  agree)

For questions or issues with the Python bindings, please open an issue at the libcxlmi repository.