# libcxlmi

CXL Management Interface library (libcxlmi).

[![Build](https://github.com/computexpresslink/libcxlmi/actions/workflows/build.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/build.yml)
[![Test](https://github.com/computexpresslink/libcxlmi/actions/workflows/test.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/test.yml)
[![Analysis](https://github.com/computexpresslink/libcxlmi/actions/workflows/analysis.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/analysis.yml)
[![ABI](https://github.com/computexpresslink/libcxlmi/actions/workflows/abi.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/abi.yml)
[![Spelling](https://github.com/computexpresslink/libcxlmi/actions/workflows/spelling.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/spelling.yml)
[![Fuzz](https://github.com/computexpresslink/libcxlmi/actions/workflows/fuzz.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/fuzz.yml)
[![Coverity](https://scan.coverity.com/projects/31615/badge.svg)](https://scan.coverity.com/projects/computexpresslink-libcxlmi)

libcxlmi provides type definitions for the CXL specification's structures
and enumerations, and helper functions to construct, send and decode CCI
commands and their payloads, both in-band (Linux) and out-of-band (OoB),
typically over MCTP-based CCIs on I2C or VDM. Its users will mostly be
BMCs, firmware and fabric managers, managing a Type 3 SLD, a Type 3 MLD
(FM owned) or a CXL Switch.

CXL components are managed through their Component Command Interface
(CCI), which takes commands, and is either a set of Mailbox Registers or
MCTP-based.

Out-of-band management lacks the safety that the in-band (OS driver)
equivalent provides, but it:
- is a single development environment (the BMC);
- works on any host OS;
- does not require an OS (pre-boot).

## Contents

- [Concepts](#concepts)
- [Component discovery](#component-discovery)
- [Sending commands](#sending-commands)
- [FM-API Management](#fm-api-management)
- [G-FAM Devices](#g-fam-devices)
- [Event Notifications](#event-notifications)
- [Logging](#logging)
- [Considerations](#considerations)
- [Documentation](#documentation)
- [FAQ](#faq)
- [Requirements](#requirements), [Build](#build), [Testing](#testing),
  [Linking](#linking)
- [References](#references), [Resources](#resources)

## Concepts

The context and the endpoints are opaque: unlike the CCI command payloads,
their members cannot be referenced directly.

### Context

`struct cxlmi_ctx` holds what is common to all the endpoints it opens and
tracks, and the library's settings. Create one with `cxlmi_new_ctx()`,
which takes the logging settings, before discovering components, and free
it with `cxlmi_free_ctx()` when done.

### Endpoints

A CXL component may have several CCIs, of different types, which operate
independently. A `struct cxlmi_endpoint` is one of them: either MCTP-based,
or the Linux ioctl interface to the primary Mailbox registers. For MCTP,
the endpoint is the component that holds the MCTP address (EID) and
receives the request messages.

- `cxlmi_open_mctp()` opens an MCTP endpoint, `cxlmi_open()` a Linux CXL
  device, and `cxlmi_close()` closes either.
- `cxlmi_for_each_endpoint()` iterates over the endpoints of a context
  (`cxlmi_for_each_endpoint_safe()` allows closing them on the way;
  `cxlmi_first_endpoint()` and `cxlmi_next_endpoint()` are the underlying
  calls).
- `cxlmi_endpoint_get_transport()` tells how an endpoint is reached:
  `CXLMI_TRANSPORT_IOCTL`, `CXLMI_TRANSPORT_MCTP` or `CXLMI_TRANSPORT_MOCK`.
- `cxlmi_endpoint_get_devname()` gives the `/dev/cxl/` name of an ioctl
  endpoint, such as `mem0`, and `cxlmi_endpoint_get_mctp_addr()` the
  network and EID of an MCTP one.

### Application data

An application keeps its own state for an endpoint with
`cxlmi_endpoint_set_userdata()`, and finds it with
`cxlmi_endpoint_get_userdata()`. libcxlmi never frees it: `cxlmi_close()`
and `cxlmi_free_ctx()` drop the pointer, so release what it points to
first:

```C
struct cxlmi_endpoint *ep;

cxlmi_for_each_endpoint(ctx, ep)
	free(cxlmi_endpoint_get_userdata(ep));
cxlmi_free_ctx(ctx);
```

### One endpoint per CCI

A component can have several CCIs: up to two Mailboxes for every instance
of its CXL Device registers, and up to one MCTP-based CCI per MCTP-capable
interconnect (CXL r4.0 Section 9.20). Linux drives only the primary
Mailbox, through `/dev/cxl/memN`. A context opens each CCI once, as one
endpoint: an MCTP endpoint already open, by `nid:eid`, or an ioctl one, by
device name, cannot be opened again, and `cxlmi_open_mctp()` and
`cxlmi_open()` fail with `errno` set to `EEXIST`. The library does not
tell which component a CCI belongs to, so it opens the MCTP-based CCI and
the Mailbox of the same component as two endpoints.

## Component discovery

### MCTP

- `cxlmi_open_mctp()` opens one MCTP endpoint, by `nid:eid`, and sets up
  the path for CCI commands to it.
- `cxlmi_scan_mctp()` opens every MCTP endpoint it finds. The scan can be
  repeated on the same context to pick up endpoints that have appeared
  since; endpoints that are already open are left alone, and the number of
  newly opened ones is returned.

By default, opening an MCTP endpoint also probes it, to learn which CXL
component it belongs to: a Switch or a Type 3 device. Probing can be
disabled with `cxlmi_set_probe_enabled()`, for example to avoid the
Identify command it sends, or to keep FM-API disabled.

A probe that fails does not fail the open: the endpoint is opened with
FM-API off. That is the case when the component answers Identify with
Retry Required, as one that is "not yet ready to accept commands" does
(CXL r4.0 Section 7.6.6.1), or does not answer in time. The library does
not retry the probe. `cxlmi_endpoint_probe()` probes an endpoint again,
whether or not probing is enabled, and returns what Identify was answered
with, so that the application can decide whether and when to try again:

```C
rc = cxlmi_endpoint_probe(ep);
if (rc == CXLMI_RET_RETRY || rc == -ETIMEDOUT)
	fprintf(stderr, "not ready, or no answer: probe again later\n");
```

### Linux ioctl

- `cxlmi_open()` opens one Linux CXL device, for in-band communication with
  the primary Mailbox through the kernel's CXL mailbox ioctl, which needs
  Linux 5.19 or later.
- `cxlmi_scan()` scans `/dev/cxl/` and opens each CXL device found, as
  `cxlmi_open()` does. As with `cxlmi_scan_mctp()`, the scan can be
  repeated on the same context: devices that are already open are left
  alone.

At open, the library asks the kernel which of its named commands it has
for the device (`CXL_MEM_QUERY_COMMANDS`). A command whose opcode has one is
sent as that named command, any other as a raw command: see
[Which commands can an ioctl endpoint send?](#which-commands-can-an-ioctl-endpoint-send).
A failure of that query fails the open, with its `errno`; a device whose
ioctl has no query (`ENOTTY`) has every command sent raw.

## Sending commands

Once an endpoint is open, commands can be sent to its CXL component. The
API follows the CXL specification closely, payloads included: the caller
is expected to know what to look for, such as which structure members to
read.

### Names and payloads

Command functions are named `cxlmi_cmd_[memdev_|fmapi_]<cmdname>()`, and
their payload structures likewise, with a `_req` suffix for the input
payload and `_rsp` for the output. `memdev` and `fmapi` are the Memory
Device and FM-API command sets; the other commands are of the Generic
Component set. Commands that return raw data, such as Get LSA or the Log
commands, take a `void *ret` buffer instead of a structured response, which
the caller interprets.

Vendor-specific commands are sent with `cxlmi_cmd_vendor_specific()`, given
the opcode and any input and output buffers with their sizes; the output
payload may be of variable length (see
[Vendor-Specific-Commands.md](docs/Vendor-Specific-Commands.md)).

Every command function takes the endpoint, a `struct cxlmi_tunnel_info *`,
which is NULL to send the command to the endpoint itself (see
[Tunneling](#tunneling)), and its payloads. Simple payloads can be on the
stack; for more complex ones, the caller provides the buffer. The result
of a Set command, the setting as the component took it, may be NULL; every
other payload argument is required, but for the buffers of a vendor command
and of Security Receive, which may be NULL when their size is 0. Some
examples:

1. Input-only payload

   ```C
   struct cxlmi_cmd_set_timestamp_req ts = {
	  .timestamp = 946684800ULL * 1000000000, /* Jan 1, 2000, in ns */
   };

   err = cxlmi_cmd_set_timestamp(ep, NULL, &ts);
   if (err) {
	   /* handle error */
   }
   ```

2. Output-only payload

   ```C
   struct cxlmi_cmd_get_timestamp_rsp ts;

   err = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
   if (!err) {
	   /* do something with ts.timestamp */
   }
   ```

3. Input and output payloads

   ```C
   /*
    * The first 256 bytes of the CEL, which a reply from any CCI carries:
    * the rest of a larger log is read the same way, moving .offset on.
    */
   uint32_t len = cel_size < 256 ? cel_size : 256;
   struct cxlmi_cmd_get_log_req in = {
	   .uuid = CXLMI_LOG_UUID_CEL,
	   .offset = 0,
	   .length = len,
   };
   struct cxlmi_cmd_get_log_cel_rsp *ret = calloc(1, len);

   err = cxlmi_cmd_get_log_cel(ep, NULL, &in, ret);
   if (err == 0) {
	   /* do something with ret[i].opcode */
   }
   free(ret);
   ```

   The Log Identifiers, Event Record Identifiers and Feature Identifiers
   the specification defines are constants, such as `CXLMI_LOG_UUID_CEL`,
   and `cxlmi_event_record_uuid_to_type()` tells the event records apart:
   see the [Generic Component Commands](docs/Generic-Component-Commands.md).

4. No input, no output payload

   ```C
   err = cxlmi_cmd_request_bg_op_abort(ep, NULL);
   if (err) {
	   /* handle error */
   }
   ```

### Timeouts

`cxlmi_endpoint_set_timeout()` sets how long a command waits for its
response, within any maximum the transport has, and
`cxlmi_endpoint_get_timeout()` reads it. Over MCTP:

- the default is 3 seconds: a component has 2 seconds to start its reply
  (CXL r4.0 Section 9.20.2), plus time for the round trip;
- the maximum is 6 seconds, as long as the kernel keeps a request's tag;
  past it the reply can no longer be delivered. A value above the maximum
  returns `-EINVAL`, and the timeout is left as it was;
- 0 waits for ever, also for a reply that was lost.

Over the Linux mailbox ioctl, the library does not time a command, which
the kernel sends: the endpoint's timeout, 5 seconds by default, bounds
only the wait for a command through a GAE (see
[Tunneling.md](docs/Tunneling.md#the-gae-proxy-buffer)).

### Tunneling

A command is sent either directly to the endpoint, as to an SLD, or through
a tunnel, to a component the endpoint reaches: an LD of an MLD, an MLD
behind a switch port, the LD Pool CCI of a Multi-Headed Device, a component
of a PBR fabric, or, from a host, a G-FAM Device through the GAE of its
switch. The path is a `struct cxlmi_tunnel_info` of up to
`CXLMI_TUNNEL_MAX_HOPS` hops, each a Tunnel Management Command (5300h), a
Fabric Crawl Out (5701h) or a Proxy GFD Management Command (5809h), and is
declared with the `DEFINE_CXLMI_TUNNEL*()` macros. For example, to an LD
in an MLD that is behind port 3 of a CXL Switch:

```C
struct cxlmi_cmd_memdev_set_lsa_req *lsa = arm_lsa(offset, data, data_sz);
DEFINE_CXLMI_TUNNEL_SWITCH_MLD(ti, 3, 1);

rc = cxlmi_cmd_memdev_set_lsa(ep, &ti, lsa, data_sz);
if (rc) {
	/* handle error */
}
```

[Tunneling.md](docs/Tunneling.md) has the hop types, the helpers, seven
examples, six of them with a diagram, the GAE proxy buffer, and the
errors.

### Return values

A command function returns:

| Return | Meaning |
|---|---|
| `0` | Success. |
| `> 0` | The command's CXL return code, `cxlmi_cmd_retcode` (through a tunnel, that of the tunneled command or of the Tunnel Management Command, Fabric Crawl Out, Proxy GFD Management Command or Get Proxy Thread Status of any hop). `CXLMI_RET_BACKGROUND` means a background operation has started, which is a success: see [Background operations](#background-operations). |
| `-ETIMEDOUT` | Over MCTP, no reply came within the endpoint's timeout; or, through a GAE on any transport, the proxy thread was still in progress at the timeout. |
| `-EPROTO` | The reply failed the library's checks: over MCTP, it has more than 1024 bytes of Message Payload, or its MCTP message type is not the request's, the Integrity Check bit set included (see [Considerations](#considerations)); it is not a response; a reply it carries through a tunnel has another tag; it answers another command; it is shorter than the command needs, or its length does not match its own payload length field, whatever its return code; or it does not hold the list entries or bytes it says it holds (see [What does the library do with a list shorter than its count?](#what-does-the-library-do-with-a-list-shorter-than-its-count)). Also over the Linux mailbox ioctl, a return value from the kernel that is wider than a 16-bit return code, or a tunneled reply that fails those checks; and, over either transport, a tunneled reply in which a hop's Response Length is more than the bytes received, or counts a message that does not agree with its own payload length field; or, through a GAE, a response longer than the room for it. |
| `-EOVERFLOW` | The reply says it holds more list entries, or bytes, than were asked for or than the result has room for, whether or not it carries that many. It is not taken for a malformed reply, but there is no room for what it lists, and the same request is answered the same way again. The room for a list the request cannot limit, of Get Event Records (`0100h`), Get Supported Logs (`0400h`), Get Poison List (`4300h`) or Get Scan Media Results (`4305h`), is the caller's, the command's last argument. GFD Dynamic Capacity List Tags (`490Bh`), which has no count, returns it for a reply of more tags than Max Tags. Also Security Receive (`4601h`), or a vendor command (`C000h`-`FFFFh`; see [Vendor-Specific-Commands.md](docs/Vendor-Specific-Commands.md)), whose well-formed reply is longer than the caller's buffer; but that reply is lost to the caller, and whether asking again returns it depends on the command: for `4601h`, on the Security Protocol. |
| `-EINVAL` | Refused before anything is sent: the `struct cxlmi_tunnel_info` is not a path the library can send, for example a hop's ID too large for its type, or a hop after the end of the path that is not 0; or it goes through a GAE that has no proxy buffer; or a vendor command's `in_size` or `*ret_size` is more than 1FFFFFh, the longest payload a CCI message carries, or the data of Transfer FW (`0201h`), Set Feature (`0502h`), Set LSA (`4103h`) or Security Send (`4600h`) makes the request longer than that; or Get Log (`0401h`), Get Supported Features (`0500h`) or Get LSA (`4102h`) is asked for more data than fits a response payload of 1 MiB; or another command's request or response cannot be encoded or sized, such as a Dynamic Capacity extent list of more than fits 1 MiB, or buffer and size arguments of Security Receive or of a vendor command that do not agree. Over the ioctl, the kernel also refuses some sizes with it, and the library a raw command when the memdev's `payload_max` is not a payload size: see the FAQ below. |
| `-E2BIG` | Refused before anything is sent: a message to tunnel is larger than a 16-bit Command Size; or, through a GAE, the request is larger than `CXLMI_GAE_PROXY_MAX_MSG` (1024 bytes), or the command's shortest response does not fit the proxy buffer. |
| `-EOPNOTSUPP` | Refused before anything is sent: the endpoint does not have FM-API enabled (see `cxlmi_endpoint_has_fmapi()`), and the command is an FM-API command; or, over MCTP, it is sent through a tunnel (each hop of a tunnel is a Tunnel Management Command or a Fabric Crawl Out, both FM-API commands); or, on any transport, it goes through a GAE (Proxy GFD Management Command is an FM-API command). |
| other `< 0` | A negative errno from the library, such as `-ENOMEM`, or from the transport, such as the kernel's for a command it refuses over the ioctl: see [Which commands can an ioctl endpoint send?](#which-commands-can-an-ioctl-endpoint-send) |

Over MCTP, a reply with another tag answers another request, such as one
that came after its command timed out: it is discarded, and the command
keeps waiting for its own reply.

A reply longer than the command knows, with fields a later revision
appends, is not an error: see
[What does the library do with a reply longer than the command knows?](#what-does-the-library-do-with-a-reply-longer-than-the-command-knows)

A negative value is not a return code, so check for it first;
`strerror(-rc)` describes it. `cxlmi_cmd_retcode_tostr()` names a return
code, and never returns `NULL`: a code that CXL r4.0 Table 8-208 does not
define, such as one from a device of a later revision, gives "unknown
return code". On any error, the output payload is undefined and must not
be used.

```C
err = cxlmi_cmd_fmapi_identify_sw_device(ep, NULL, &ret);
if (err) {
	if (err > 0)
		fprintf(stderr, "%s", cxlmi_cmd_retcode_tostr(err));
	return err;
}
```

The library's functions that return an `int` do not use `errno`: do not
read it after calling one. Those that return a pointer, such as
`cxlmi_new_ctx()` and `cxlmi_open()`, return `NULL` with `errno` set on
failure.

### Background operations

A command that starts a background operation returns
`CXLMI_RET_BACKGROUND`, which is a success: check for it where it applies.

```C
err = cxlmi_cmd_memdev_sanitize(ep, NULL);
if (err && err != CXLMI_RET_BACKGROUND) {
	if (err > 0)
		fprintf(stderr, "%s", cxlmi_cmd_retcode_tostr(err));
	return err;
}
```

CXL does not specify background contexts, so users polling for the
completion of a background command can race with the hardware starting a
new one.

### Commands the kernel refuses

Over the Linux mailbox ioctl, a command the kernel refuses returns the
kernel's `errno`, negated, as `CXL_MEM_SEND_COMMAND` gives it, and the
library does not send it another way. Which commands, and why: see
[Which commands can an ioctl endpoint send?](#which-commands-can-an-ioctl-endpoint-send)

## FM-API Management

An endpoint allows FM-API commands once FM-API is enabled on it. Over MCTP
the probe enables it when Identify reports a Switch or a Type 3 Device:
disabling probing, or a probe that failed, leaves it disabled. An endpoint
opened with `cxlmi_open()` is not asked, as Identify is prohibited on a
device's mailboxes: FM-API is enabled when it is opened, unless probing is
disabled (see [Component discovery](#component-discovery)).

- `cxlmi_endpoint_has_fmapi()` tells whether an endpoint has FM-API.
- `cxlmi_endpoint_disable_fmapi()` and `cxlmi_endpoint_enable_fmapi()`
  change it at any time. Like other fallible calls, they return 0 on
  success, including when FM-API is already in the requested state, or a
  negative errno: `-EINVAL` for no endpoint, or, when enabling on an MCTP
  endpoint, that of `socket()` if the FM-API socket cannot be opened.

```C
rc = cxlmi_endpoint_enable_fmapi(ep);
if (rc)
	fprintf(stderr, "cannot enable FM-API: %s\n", strerror(-rc));
```

Without FM-API, any FM-API command fails, and so does, over MCTP, any
tunneled command. Disabled by the user, the command fails in the library,
with `-EOPNOTSUPP`; unsupported by the component, it fails with its return
code, `CXLMI_RET_UNSUPPORTED`.

## G-FAM Devices

A G-FAM Device (GFD, CXL r4.0 Section 7.7.2.1) takes the GFD Component
Management commands (49xxh) and the Generic Component commands it
supports. An FM reaches it with Fabric Crawl Out, or on an MCTP-based CCI
of its own; a host, through the Global Memory Access Endpoint (GAE) of its
switch. [Reaching a G-FAM Device](docs/Tunneling.md#reaching-a-g-fam-device)
has the path for each case, and what an FM must do first. A GFD's
notifications to an FM, GFD Enhanced Event Notification (0107h), are not
received: see [Notifications.md](docs/Notifications.md).

## Event Notifications

Over MCTP, a CXL component can tell the agent that manages it, the Fabric
Manager or a BMC, that it has new event records, or that a background
operation has completed, without being asked: it sends an Event
Notification (0106h). libcxlmi receives these per endpoint:

- `cxlmi_notify_enable()` opens a listener for the endpoint, then turns
  notifications on in the component with Set MCTP Event Interrupt Policy
  (0105h), for the events and the handler given.
- `cxlmi_notify_get_fd()` gives a file descriptor to poll, from the
  application's own event loop.
- `cxlmi_notify_process()`, called when that descriptor is readable,
  acknowledges each notification and calls the handler with the endpoint
  and the events notified.
- `cxlmi_notify_disable()` turns off, in the component, the notifications
  it enabled and closes the listener; `cxlmi_notify_get_enabled()` reads
  what the component has on (0104h).

A notification only says which event logs have new records: the handler
reads and clears them with Get and Clear Event Records. Only events that
come after the 0105h are notified, so read every enabled log once after
enabling, and, as a notification can be lost, on a timer as well.

Notifications need an MCTP endpoint, not an ioctl one or a tunnel; Linux
6.17 or later (before it, `cxlmi_notify_enable()` returns `-EOPNOTSUPP`);
and `CAP_NET_BIND_SERVICE`. See
[Event Notifications](docs/Notifications.md) for the details and an
example.

## Logging

The library's internal logging is set up when the context is created, to
`stderr` by default. The logging levels are the standard `syslog` ones.

## Considerations

- The library leaves all serialization to the user: it holds no locks.
- The descriptors of an endpoint are close-on-exec: a program the
  application runs with `fork()` and an `exec` does not get them.
- The library is endianness-aware.
- Users must send the right command to the right CXL component. Commands
  may alter the device's state, as their semantics say, and users get to
  keep the pieces.
- Commands started on MCTP-based CCIs are not tracked across component
  state changes, such as Conventional Resets.
- Over MCTP, "the DMTF-defined message type field indicates the command
  set" (CXL r4.0 Section 8.2.10): commands from the FM API command sets
  are transported as DSP0234 defines, and "All other CCI commands ... as
  defined by the respective binding specification, such as" DSP0281
  (Section 7.6.3). libcxlmi sends the FM API command sets, 51h to 59h,
  every tunnel among them, as FM-API (07h) messages, and every other
  command, the generic, Memory Device and vendor-specific (C000h and up)
  ones, as CXL CCI (08h) messages. `cxlmi_scan_mctp()` opens only the
  endpoints that advertise the CXL CCI message type, so it skips one
  that advertises FM-API alone.
- A CXL message over MCTP has at most 1024 bytes of Message Payload: its
  message body "shall be less than or equal to 1088 bytes", "a maximum of
  1024 bytes" of it the payload (DSP0234 and DSP0281 1.0.0, Section 7.5).
  The library fails a reply received on an MCTP socket with more, the
  outermost reply of a tunnel included, with `-EPROTO`. It sends a request
  whatever its size, as the caller builds it: a component takes requests
  of at most its Maximum Supported Message Size, 256, 512 or 1024 bytes of
  payload, which Identify (`0001h`) reports, and returns Invalid Payload
  Length for a longer one (CXL r4.0 Table 8-216), or discards it, and the
  command times out. Through a tunnel, the request on the socket carries
  every hop's: see [Tunneling](docs/Tunneling.md). The Linux mailbox ioctl
  has no such limit: its payload size is the mailbox's.
- A CXL message over MCTP has no message integrity check, and "shall set
  the Integrity Check (IC) bit to 0b" (DSP0234 and DSP0281 1.0.0, Section
  7.4.1). The Linux kernel delivers a reply by its tag whatever its type
  byte, and gives a socket bound to type 08h a request of type 88h: the
  library fails a reply whose type is not the request's, 07h or 08h with
  the bit clear, with `-EPROTO`, and drops an Event Notification whose
  type is not that of its listener, unanswered.

## Documentation

- [Generic Component Commands](docs/Generic-Component-Commands.md)
- [Memory Device Commands](docs/Memory-Device-Commands.md)
- [FM-API](docs/FM-API.md)
- [Vendor Specific Commands](docs/Vendor-Specific-Commands.md)
- [Supported Commands](docs/Supported-Commands.md)
- [Tunneling](docs/Tunneling.md)
- [Event Notifications](docs/Notifications.md)
- [Python Bindings](docs/Python.md)
- [Testing](docs/Testing.md)
- [Release Notes](docs/Release-Notes.md)

## FAQ

### How is libcxlmi different from ndctl's libcxl?

`libcxlmi` aims to be a CXL Swiss army knife to interact with CXL component(s)
through CCI command(s), both in and out of band transports. The user is
given full freedom to send any command to any device. `libcxl`, on the
other hand, is very much tied to Linux, acting as wrappers for sysfs and
ioctl interfaces, and hence provides more safety by the CXL driver itself.

### Which CXL revision does libcxlmi follow?

CXL r4.0. The payload structures follow it, and the library has every one
of the 165 CCI commands it defines (see
[Supported Commands](docs/Supported-Commands.md)), and its headers cite
r4.0 sections and tables.

As QEMU and the Linux driver do, it works with components of every
revision, from CXL 2.0 on, with the same structures. A component built to
an earlier revision may reply with less, leaving out fields added since,
and those read as 0: a CXL 2.0 device's Get Event Interrupt Policy and
Identify Memory Device replies, for example, have no `dcd_settings` and
`dc_event_log_size`. As a component treats what is not sent as 0, Set Event
Interrupt Policy leaves `dcd_settings` out when it is 0, so that a CXL 2.0
device takes it.

### What does the library do with a reply longer than the command knows?

"Commands may evolve by defining new fields in the payload definitions
that were originally defined as Reserved or by appending new fields, but
only in a way where software written using the earlier definition will
continue to work correctly" (CXL r4.0 Section 8.2.10). So a reply longer
than the payload a command knows is not an error:

- a fixed layout, such as Identify (`0001h`), is taken if it is at least
  as long as the command needs, and the bytes after it are ignored; a
  shorter one fails with `-EPROTO`, on every transport;
- a list, whose count field says how many entries follow, is taken with
  the entries it counts, and the bytes after them are ignored; a count of
  more entries than were asked for, or than the result has room for,
  still fails with `-EOVERFLOW`, and a reply that does not hold all the
  entries it counts with `-EPROTO` (see the next question);
- GFD Dynamic Capacity List Tags (`490Bh`), whose tags are as many as
  the reply's length holds, as it does not count them, cannot tell an
  appended field from a tag: a reply of more tags than Max Tags fails
  with `-EOVERFLOW`, and one that is not of whole tags with `-EPROTO`;
- data whose length the request gives, such as Get Log (`0401h`), Get LSA
  (`4102h`) and Get Feature (`0501h`), or the reply's own Number of Bytes,
  such as Read CDAT (`0702h`), is taken up to that length, and the bytes
  after it are not written to the caller's buffer;
- Security Receive (`4601h`), whose whole payload is Data, and the vendor
  commands (`C000h`-`FFFFh`), whose layout the library does not know,
  cannot tell an appended field from the rest: a reply longer than the
  caller's buffer fails with `-EOVERFLOW`, on every transport, as it is
  well formed, but there is no room for it; a malformed one, or one a
  transport cut short before it could be checked, with `-EPROTO`.

Over MCTP, each reply is received whole, however long (`MSG_PEEK` and
`MSG_TRUNC`, which `AF_MCTP` has from Linux 5.15), and its Message
Payload Length checked against its real length; a reply to another
request is still discarded by its tag. Sent directly over the ioctl, the
kernel copies no more than the command asks for, and a raw command asks
for no more than the mailbox payload size (see
[Which commands can an ioctl endpoint send?](#which-commands-can-an-ioctl-endpoint-send)).
Through a tunnel, bytes after the message a hop's Response Length counts
are ignored; a tunnel over the ioctl asks for as much as the mailbox
holds, and a command through a GAE gives it all of the proxy buffer's
response room: see [Tunneling.md](docs/Tunneling.md). An Event
Notification (`0106h`) with appended fields is taken whole, up to the
1024 bytes of Message Payload a CXL message over MCTP has at most; a
longer one is dropped, unanswered.

### What does the library do with a list shorter than its count?

A command whose reply says how many entries, or bytes, it holds fails a
reply that does not hold them all with `-EPROTO`, on every transport.
None of the entries is returned, and those the reply lacks are
not read as zeroes; the result's count is not to be read either, as not
every command and transport sets it. A count past what was asked for,
or than the result has room for, is still `-EOVERFLOW`, whether or not
the reply holds that many, and bytes after the entries are still
ignored. The fields a layout puts after the entries, such as the four
counts of extents and tags after the region configurations of Get
Dynamic Capacity Configuration (`4800h`) and Get Host DC Region
Configuration (`5601h`), must be there too. These commands check:

- generic: Get Event Records (`0100h`), Get Supported Logs (`0400h`),
  Get Supported Logs Sub-List (`0405h`), Get Supported Features
  (`0500h`), Read CDAT (`0702h`);
- memory device: Get Poison List (`4300h`), Get Scan Media Results
  (`4305h`), Media Operations Discovery (`4402h`), Get Dynamic Capacity
  Configuration (`4800h`), Get Dynamic Capacity Extent List (`4801h`),
  and the GFD's lists (`4902h`, `4904h`, `4905h`, `4907h`, `4908h`,
  `490Ch`, `4911h`, `4912h`, `4913h`);
- FM-API: Get Physical Port State (`5101h`), Get Virtual CXL Switch Info
  (`5200h`), a read's Return Data of Send LD CXL.io Memory Request
  (`5302h`), Get and Set LD Allocations (`5401h`, `5402h`), Get and Set
  QoS Allocated BW and QoS BW Limit (`5406h`-`5409h`), Get Multi-Headed
  Info (`5500h`), Get Head Info (`5501h`), Get Host DC Region
  Configuration (`5601h`), Get DC Region Extent Lists (`5603h`), Dynamic
  Capacity List Tags (`5608h`), Fabric Crawl Out's Response Message
  (`5701h`), and the PBR switch and GAE lists (`5702h`, `5703h`,
  `5707h`, `5708h`, `570Ah`, `570Eh`, `5710h`, `5712h`, `5714h`, `5715h`,
  `5800h`-`5803h`, `5805h`, `5807h`, `5900h`, `5901h`); and a tunnel
  hop's Response Length (`5300h`, `5701h`).

A count of what the device has in all, not of what the reply holds, is
not checked against the reply: for example Total Number of Supported Log
Entries (`0405h`), Device Supported Features (`0500h`), Total Extent
Count (`4801h`, `5603h`) or Number of LDs (`5500h`). Nor is Total Number
of Tags (`5608h`, `490Bh`), whose description (sic) is "Maximum number of
tags to return in the response payload" (Tables 7-77 and 8-372): it is
not a count of this reply's tags. Number of Tags Returned (`5608h`) is.
GFD Dynamic Capacity List Tags (`490Bh`) has no count of the tags it
returns: they are as many as its length holds.
Get Log (`0401h`) and Get LSA (`4102h`) have no count in the reply: it
is the Length asked for, and a shorter reply fails the command's minimum
with `-EPROTO`.

### Which commands can an ioctl endpoint send?

The kernel's CXL mailbox ioctl (`/dev/cxl/memN`) sends a command either as
one of its named commands, which it checks and which need nothing more, or
as a raw command, which it only takes when built with
`CONFIG_CXL_MEM_RAW_COMMANDS=y` and not under kernel lockdown, and refuses
otherwise with `-EPERM`. An `ioctl` endpoint sends the opcodes the kernel
has named commands for as those, and every other one raw. Which way an
opcode goes is fixed at open, by what `CXL_MEM_QUERY_COMMANDS` lists: a
refused command is not sent the other way. The named commands, by the
Linux release that added them:

| Opcode | Command | Linux |
|--------|---------|-------|
| `0200h` | Get FW Info | 5.12 |
| `0400h` | Get Supported Logs | 5.12 |
| `0401h` | Get Log | 5.12 |
| `4000h` | Identify Memory Device | 5.12 |
| `4100h` | Get Partition Info | 5.12 |
| `4102h` | Get LSA | 5.12 |
| `4200h` | Get Health Info | 5.12 |
| `4101h` | Set Partition Info | 5.14 |
| `4103h` | Set LSA | 5.14 |
| `4201h`, `4202h` | Get and Set Alert Configuration | 5.14 |
| `4203h`, `4204h` | Get and Set Shutdown State | 5.14 |
| `4303h` | Get Scan Media Capabilities | 5.14 |
| `4300h`-`4302h`, `4304h`, `4305h` | Get Poison List, Inject and Clear Poison, Scan Media, Get Scan Media Results | 5.14 to 6.3 |
| `0300h` | Get Timestamp | 6.8 |
| `0402h`, `0403h`, `0405h` | Get Log Capabilities, Clear Log, Get Supported Logs Sub-List | 6.10 |

So with raw commands off, these are what an `ioctl` endpoint can send;
Identify (`0001h`), Background Operation Status, the event, firmware
transfer and every other command fail with `-EPERM`.

What the kernel refuses, and how (as `CXL_MEM_SEND_COMMAND` gives it,
negated); some commands it refuses whichever way they are sent. Over MCTP
none of this applies.

| Command | Result |
|---|---|
| Any raw command, with raw commands off | `-EPERM` |
| A raw command the kernel does not take | `-EPERM` |
| A named command the device does not list in its Command Effects Log; sent raw instead, the device would answer Unsupported | `-ENOTTY` |
| A named command the kernel keeps to itself, or whose input it does not allow: Set LSA and Set Shutdown State while its NVDIMM bridge (`CONFIG_CXL_PMEM`) has the device, Clear Log for any log but the Vendor Debug Log, and Set Partition Info with Immediate set | `-EBUSY` |
| A size the kernel does not take | `-ENOMEM` |
| An input larger than the mailbox payload | `-EINVAL` |
| Get Poison List, Inject Poison, Clear Poison, Scan Media and Get Scan Media Results, from Linux 6.4: no longer named commands, and refused raw, as Scan Media and Get Scan Media Results already were, because the kernel keeps poison and media scanning to itself | `-EPERM` |
| Activate FW, and the Sanitize and security command sets (`44h`-`46h`), which have no named commands, raw, unless the kernel's `raw_allow_all` debugfs switch is set | `-EPERM` |
| Set Partition Info, Set LSA and Set Shutdown State, which the kernel refuses raw, and which go named, so get the named commands' checks even with `raw_allow_all` set | `-EBUSY`, `-ENOTTY` |
| Get Supported Features, Get Feature and Set Feature, from Linux 7.3 (see below) | `-EPERM` |

A raw command sent directly asks for no more output than the mailbox
payload size: the kernel refuses a raw command that asks for more, and
copies out no more than that of any command. For a raw command with room
for more than 256 bytes, the least payload size the kernel takes, the
library reads the memdev's `/sys/bus/cxl/devices/memX/payload_max`, once;
if it cannot, the command fails with that negative errno, or `-EINVAL`
for a value that is not a payload size, and nothing is sent.

Set Partition Info is sent with 10 bytes of input: the kernel takes no
other size, though Table 8-311 has 9, so the library pads it with a zero
byte, as ndctl does; no other command is padded.

### Why do the Feature commands fail over the ioctl?

Get Supported Features, Get Feature and Set Feature have no named commands,
and from Linux 7.3 the kernel refuses them raw too: it gives them to its
CXL fwctl driver (`/dev/fwctl/`), which the library does not use, so over
the ioctl they fail with `-EPERM`. Over MCTP they are sent as any other
command.

### Why does the ioctl transport need Linux 5.19?

Up to 5.18, before 6dd0e5cc87b3 ("cxl/mbox: Move cxl_mem_command
construction to helper funcs") went into 5.19, the kernel copied out as
much of a named command's variable-size output (Get Supported Logs, Get
Log, Get LSA, Get Poison List, Get Scan Media Results) as the device gave,
up to the mailbox payload size, whatever `out.size` said, so past the end
of the library's buffer; from 5.19 it copies no more than `out.size`, as
for a raw command. The library does not check the kernel's version.

## Requirements
1. x86-64 or arm64 architecture, or a 32-bit x86/ARM or a 64-bit RISC-V
   target built with one of the cross files described under Build.

2. Linux kernel v5.15+ for MCTP support (as well as header files), and
   v5.19+ for the ioctl transport (see
   [Why does the ioctl transport need Linux 5.19?](#why-does-the-ioctl-transport-need-linux-519)).

3. Enabling use of aspeed-i2c with ACPI **out-of-tree** series
   https://lore.kernel.org/all/20230531100600.13543-1-Jonathan.Cameron@huawei.com/

4. Kernel configurations enabled (raw command support only for the ioctl
   commands that have no named command, see
   [Which commands can an ioctl endpoint send?](#which-commands-can-an-ioctl-endpoint-send)):
   ```
   CONFIG_MCTP_TRANSPORT_I2C=y
   CONFIG_MCTP=y
   CONFIG_MCTP_FLOWS=y
   CONFIG_I2C_ASPEED=y
   CONFIG_CXL_MEM_RAW_COMMANDS=y
   ```

For more info, refer to https://gitlab.com/jic23/cxl-fmapi-tests


## Build
This project uses the `meson` build system.

1. To configure as a shared library (default):

```
meson setup build
```
Alternatively, to configure for static libraries:
```
meson setup --default-library=static build
```
To cross-compile for a 32-bit target such as a BMC, or for 64-bit RISC-V,
pass one of the cross files in `scripts/cross/` with `--cross-file`. The
`qemu-*.txt` overlays additionally let `meson test` run the cross-built
tests under qemu-user.

On an x86-64 host:

* 32-bit ARM (armhf), `apt-get install gcc-arm-linux-gnueabihf qemu-user-static`:
```
meson setup build --cross-file scripts/cross/arm-linux-gnueabihf.txt \
                  --cross-file scripts/cross/qemu-arm.txt
```
* 32-bit x86 (i686), `apt-get install gcc-multilib`. The tests run natively,
  so no qemu overlay is needed:
```
meson setup build --cross-file scripts/cross/i686-multilib.txt
```
* 64-bit RISC-V (riscv64), `apt-get install gcc-riscv64-linux-gnu qemu-user-static`:
```
meson setup build --cross-file scripts/cross/riscv64-linux-gnu.txt \
                  --cross-file scripts/cross/qemu-riscv64.txt
```

On an arm64 host:

* 32-bit ARM (armhf), `apt-get install gcc-arm-linux-gnueabihf qemu-user-static`.
  Drop the `qemu-arm.txt` overlay if the CPU can execute AArch32 binaries
  natively:
```
meson setup build --cross-file scripts/cross/arm-linux-gnueabihf.txt \
                  --cross-file scripts/cross/qemu-arm.txt
```
* 32-bit x86 (i686), `apt-get install gcc-i686-linux-gnu qemu-user-static libc6-i386-cross`:
```
meson setup build --cross-file scripts/cross/i686-linux-gnu.txt \
                  --cross-file scripts/cross/qemu-i386.txt
```
* 64-bit RISC-V (riscv64), `apt-get install gcc-riscv64-linux-gnu qemu-user-static`:
```
meson setup build --cross-file scripts/cross/riscv64-linux-gnu.txt \
                  --cross-file scripts/cross/qemu-riscv64.txt
```

Dependencies such as libdbus need the matching multiarch packages (e.g.
`libdbus-1-dev:i386`), or disable them with `-Dlibdbus=disabled`. Add
`-Ddefault_library=static` to link libcxlmi into the test binaries
themselves. Do not link them fully static (`-Dc_link_args=-static`): the
tests that fake the transports interpose libc's `open()` and `ioctl()`
through `dlsym(RTLD_NEXT)`, which a static binary cannot do, and they
crash.

Scanning for MCTP endpoints, `cxlmi_scan_mctp()`, needs libdbus. It is
built in when libdbus is found (`libdbus-1-dev` on Debian and Ubuntu);
`-Dlibdbus=enabled` makes a build without it fail, and `-Dlibdbus=disabled`
leaves it out. The MCTP transport itself does not need it. To choose the
names of the MCTP daemon:
```
meson setup -Dmctpd=(openbmc | codeconstruct) build
```
mctpd has used two sets of D-Bus names: the OpenBMC ones (`xyz.openbmc_project.MCTP`) up to v1.1, and its
own (`au.com.codeconstruct.MCTP1`) as of [mctpd v2](https://codeconstruct.com.au/docs/mctp-utils-v2-0-release/).
A scan works with either: the `mctpd` option only selects which one is tried first, "openbmc" (the default)
or "codeconstruct". Without D-Bus support, `cxlmi_scan_mctp()` returns `-EOPNOTSUPP`.

To build the Python bindings (see [Python.md](docs/Python.md) for their requirements):
```
meson setup build -Dpython=enabled
```

The tests are built by default; to skip them:
```
meson setup build -Dtests=false
```

To configure a build for debugging purposes (i.e. optimization turned
off and debug symbols enabled):

```bash
meson setup build --buildtype=debug
```

To enable address sanitizer (advanced debugging of memory issues):

```bash
meson setup build -Db_sanitize=address
```

This option adds `-fsanitize=address` to the gcc options.

Note that when using the sanitize feature, the library `libasan.so` must be available and must be the very first library loaded when running an executable. If experiencing linking issues, ensure that `libasan.so` gets loaded first with the `LD_PRELOAD` environment variable.

It's also possible to enable the undefined behavior sanitizer with `-Db_sanitize=undefined`. To enable both, use `-Db_sanitize=address,undefined`.

2. Then compile it:
```
meson compile -C build
```
3. Optionally, to install:
```
meson install -C build
```
4. To purge everything:
```
rm -rf build
```

The library can also be built as a subproject of another `meson` project,
which then finds it with `dependency('libcxlmi')`. With the sources (or a
link to them) in `subprojects/libcxlmi`, the parent project needs
`subprojects/libcxlmi.wrap`:
```
[wrap-file]
directory = libcxlmi

[provide]
dependency_names = libcxlmi
```
Only the library is built in that case, not its tests and examples, and its
options are set as `-Dlibcxlmi:libdbus=enabled`. Where a libcxlmi is also
installed, `--force-fallback-for=libcxlmi` selects the subproject.

## Testing

The library includes a mock transport layer for unit testing without hardware.
To run the tests:

```
meson setup build
meson test -C build
```

The mock transport intercepts commands at the transport layer, exercising the
complete command encoding/decoding path including endianness conversion. This
enables testing of all CCI commands without CXL hardware.

Include `<cxlmi/mock.h>` for the mock API, to test code that uses libcxlmi
against a mock endpoint. It is installed with `<libcxlmi.h>`, and is stable
public API as that is:

```C
#include <libcxlmi.h>
#include <cxlmi/mock.h>

struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_ERR);
struct cxlmi_endpoint *ep = cxlmi_open_mock(ctx);

/* Configure a mock response */
struct cxlmi_cmd_identify_rsp rsp = { .vendor_id = 0x1234 };
cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));

/* Send the command - it will receive the configured response */
struct cxlmi_cmd_identify_rsp ret;
int rc = cxlmi_cmd_identify(ep, NULL, &ret);

cxlmi_close(ep);
cxlmi_free_ctx(ctx);
```

### Code Coverage
To generate code coverage reports (requires `lcov` or `gcovr`):

```bash
meson setup build-coverage -Db_coverage=true
meson compile -C build-coverage
meson test -C build-coverage
ninja -C build-coverage coverage-html
```

The HTML report will be at `build-coverage/meson-logs/coveragereport/index.html`.

For detailed documentation on the mock testing infrastructure, coverage
reporting, and fuzz testing, see [docs/Testing.md](docs/Testing.md).

## Linking

Programs making use of this library must include the `libcxlmi.h` header file
and link with `-lcxlmi`.


## References
- This library has been influenced by cxl-fmapi-tests and libnvme(-mi).
- CXL Specifications.
- CXL Type3 Device Component Command Interface over MCTP Binding Specification (DSP0281).
- CXL Fabric Manager API over MCTP Binding Specification (DSP0234).

## Resources
- [libcxlmi: CXL Management Interface library (LPC24)](https://lpc.events/event/18/contributions/1876/attachments/1441/3072/lpc24-dbueso-libcxlmi.pdf)

- [How To Add a Command with an FMAPI DCD Example](docs/How-To-Add-A-Command.md)
