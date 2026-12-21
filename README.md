# libcxlmi

CXL Management Interface library (libcxlmi).

[![Build](https://github.com/computexpresslink/libcxlmi/actions/workflows/build.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/build.yml)
[![Test](https://github.com/computexpresslink/libcxlmi/actions/workflows/test.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/test.yml)
[![Analysis](https://github.com/computexpresslink/libcxlmi/actions/workflows/analysis.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/analysis.yml)
[![ABI](https://github.com/computexpresslink/libcxlmi/actions/workflows/abi.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/abi.yml)
[![Spelling](https://github.com/computexpresslink/libcxlmi/actions/workflows/spelling.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/spelling.yml)
[![Fuzz](https://github.com/computexpresslink/libcxlmi/actions/workflows/fuzz.yml/badge.svg)](https://github.com/computexpresslink/libcxlmi/actions/workflows/fuzz.yml)
[![Coverity](https://scan.coverity.com/projects/31615/badge.svg)](https://scan.coverity.com/projects/computexpresslink-libcxlmi)

CXL Management Interface utility library provides type definitions
for CXL specification structures, enumerations and helper functions to
construct, send and decode CCI commands and payloads over both
in-band (Linux) and out-of-band (OoB) link, typically MCTP-based
CCIs over I2C or VDM. As such, users will mostly be BMC, firmware
and/or fabric managers, targeting: Type3 SLD, Type3 MLD
(FM owned) or a CXL Switch.

Actual management of CXL components is done through the Component Command
Interface (CCI), which represents a command, and can be either Mailbox
Registers or MCTP-based.

Keeping in mind the lack of safety provided by the in-band (OS driver)
equivalent, benefits for OoB management include:
- Single development environment (BMC).
- Works on any host OS.
- Does not require an OS (pre-boot).

Abstractions
------------

Unlike the actual CCI commands described below, the library provided
abstractions (data structures) listed here are opaque, and therefore
individual members cannot be directly referenced.

- `struct cxlmi_ctx`: library context object - holds general information
common to all opened/tracked endpoints as well as library settings. Before
component enumeration, a new context must be created via `cxlmi_new_ctx()`,
providing basic logging information. And once finished with it, the
`cxlmi_free_ctx()` counterpart must be called.

- `struct cxlmi_endpoint`: A CXL component may include different types
of CCIs, which operate independently. As such library endpoint represents
a specific type: either MCTP-based or the Linux ioctl interface to the
primary Mailbox registers. For MCTP, an endpoint will be the component
that holds the MCTP address (EID), and receives request messages. Endpoint
creation is done by opening an MCTP endpoint through `cxlmi_open_mctp()`.
Similarly, opening a Linux CXL device is done through `cxlmi_open()`. The
respective housekeeping is done with the `cxlmi_close()` counterpart.
Given a context, all tracked endpoints in the system can be reached with
the (and related) `cxlmi_for_each_endpoint()` iterator.

An endpoint tells how it is reached with `cxlmi_endpoint_get_transport()`:
`CXLMI_TRANSPORT_IOCTL`, `CXLMI_TRANSPORT_MCTP` or `CXLMI_TRANSPORT_MOCK`.
`cxlmi_endpoint_get_devname()` gives the `/dev/cxl/` name of an ioctl
endpoint, such as `mem0`, and `cxlmi_endpoint_get_mctp_addr()` the network
and EID of an MCTP one. `cxlmi_endpoint_desc()` describes any endpoint, for
logs and people, as `ioctl: mem0` or `mctp: net 1 eid 9`; the caller frees
the string:

   ```C
   static void list_endpoints(struct cxlmi_ctx *ctx)
   {
	   struct cxlmi_endpoint *ep;

	   cxlmi_for_each_endpoint(ctx, ep) {
		   char *desc = cxlmi_endpoint_desc(ep);

		   printf("%s\n", desc ? desc : "(no memory)");
		   free(desc);
	   }
   }
   ```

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

While a library context can track different representations of CCIs for
the same underlying CXL component, duplicates of each type is forbidden.
This matches the component requirement of 1:1 MCTP and a primary Mailbox
(secondary is ignored in Linux). For example, if already open, the same
MCTP endpoint cannot be opened again: `cxlmi_open_mctp()` and `cxlmi_open()`
fail with `errno` set to `EEXIST`.


Component discovery
-------------------
- Individual, MCTP-specific `nid:eid` endpoint by using `cxlmi_open_mctp()`.
  This will setup the path for CCI commands to be sent. By default, it will
  also probe the endpoint to get the CXL component this belongs to: either
  a Switch or a Type3 device. This auto-probing can be disabled with
  `cxlmi_set_probe_enabled()` or with the `$LIBCXLMI_PROBE_ENABLED` environment
  variable. Potential reasons to disable probing are wanting to avoid
  the necessary Identify command and/or disabling the FM-API.
  A probe that fails, for example because the component answers Identify
  with Retry Required, as one that is "not yet ready to accept commands"
  does (CXL r4.0 Section 7.6.6.1), or does not answer in time, does not
  fail the open: the endpoint is opened with FM-API off. The library does
  not retry it. `cxlmi_endpoint_probe()` probes an endpoint again, whether
  or not probing is enabled, and returns what Identify was answered with,
  so that the application can decide whether and when to try again:

   ```C
   rc = cxlmi_endpoint_probe(ep);
   if (rc == CXLMI_RET_RETRY || rc == -ETIMEDOUT)
	   fprintf(stderr, "not ready, or no answer: probe again later\n");
   ```

- Enumerate all MCTP endpoints with `cxlmi_scan_mctp()`. Each found endpoint
  will be subject to the above treatment. The scan can be repeated on the same
  context to pick up endpoints that have appeared since; endpoints that are
  already open are left alone, and the number of newly opened ones is returned.

- Individual, Linux-specific `device` endpoint by using `cxlmi_open()`. This
  is for in-band communication with the primary Mailbox through the kernel's
  CXL mailbox ioctl, which needs Linux 5.19 or later. At open, the library
  asks the kernel which of its named commands it has for the device
  (`CXL_MEM_QUERY_COMMANDS`): a command whose opcode has one is sent as
  that named command, any other as a raw command, see "Commands over the
  ioctl" in the [FAQ](#faq). A failure of that query fails the open, with
  its `errno`; a device whose ioctl has no query (`ENOTTY`) has every
  command sent raw.

- Enumerate all Linux CXL devices with `cxlmi_scan()`. This function scans the
  `/dev/cxl/` directory for available CXL devices and opens each one found.
  Each found endpoint will be subject to the same treatment as `cxlmi_open()`.
  As with `cxlmi_scan_mctp()`, the scan can be repeated on the same context:
  devices that are already open are left alone.

Issuing CCI commands
--------------------
Once an endpoint is open, commands may be sent to the CXL component, for which
response timeouts are configurable through `cxlmi_endpoint_set_timeout()`,
within any maximum set by the transport. Over MCTP the default is 3 seconds:
a component has 2 seconds to start its reply (CXL r4.0 Section 9.20.2), plus
time for the round trip. The maximum is 6 seconds, as long as the kernel keeps
a request's tag; past it the reply can no longer be delivered. A value above
the maximum returns `-EINVAL`, and the timeout is left
as it was. Similarly, the `cxlmi_endpoint_get_timeout()` counterpart may be
used to obtain the timeout value.

API for sending commands is very ad-hoc to the CXL specification, such as for
payload input and output. As such, the user is expected to know what to look
for in each case, accessing particular structure members, for example.

The names of both the functions to send commands and the CXL-defined payload
data structures follow a `cxlmi_cmd_[memdev|fmapi_]<cmdname>()` format. All
payload structures use consistent naming with `_req` suffix for input
payloads and `_rsp` suffix for output payloads. Commands that return
raw data (such as Get LSA or Log commands) use a `void *ret` parameter instead
of a structured response, for which the user is expected to handle the buffer
accordingly.

Naturally, `memdev` and `fmapi` corresponds to the respective command set,
otherwise the command belongs to the Generic Component set. Vendor-specific
commands can use `cxlmi_cmd_vendor_specific()` passing the opcode, along with
any input and/or output buffers, with their respective sizes; the output
payload may be of variable length (see
[Vendor-Specific-Commands.md](docs/Vendor-Specific-Commands.md)).

When sending any CXL command, the passed parameters, in addition to the
corresponding endpoint and respective payload information, must indicate the
way the command will be issued: either directly (such as the case of a SLD) or
through tunneling (such as the CXL-spec images below). For the library, this
is done by passing a `struct cxlmi_tunnel_info`, the path to the target, as a
list of up to `CXLMI_TUNNEL_MAX_HOPS` `{ type, id }` hops - otherwise, direct
calls can simply pass NULL. Each hop is a Tunnel Management Command (5300h)
or a Fabric Crawl Out (5701h), and the command runs at the target of the last
hop. A hop goes out a switch port (`CXLMI_TUNNEL_HOP_PORT`), to an LD of an
MLD (`CXLMI_TUNNEL_HOP_LD`), to the LD Pool CCI of a Multi-Headed Device
(`CXLMI_TUNNEL_HOP_LD_POOL`), or across a PBR fabric, out a PBR switch port
(`CXLMI_TUNNEL_HOP_PBR_PORT`) or to a PBR-ID (`CXLMI_TUNNEL_HOP_PBR_PID`).
From a host, a G-FAM Device is reached through the GAE of its switch, in a
Proxy GFD Management Command (5809h): a path of the one hop
`CXLMI_TUNNEL_HOP_GAE_PROXY` (example 7). A
path is declared with `DEFINE_CXLMI_TUNNEL(name, hops...)`, whose hops may
be variables, e.g. while crawling a fabric. The common paths have their own
helpers: `DEFINE_CXLMI_TUNNEL_SWITCH()`, which needs the port
number, `DEFINE_CXLMI_TUNNEL_MLD()`, which needs the LD id,
`DEFINE_CXLMI_TUNNEL_SWITCH_MLD()`, which needs both, and
`DEFINE_CXLMI_TUNNEL_MHD()`, which targets the LD Pool CCI of a Multi-Headed
Device and needs neither.

1. Tunneling Commands to an MLD through a CXL Switch.

<img src="http://stgolabs.net/tunnel0.png" width="650" height="260">

   ```C
   struct cxlmi_cmd_fmapi_set_ld_allocations_req *alloc_req;
   struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *alloc_rsp;
   DEFINE_CXLMI_TUNNEL_SWITCH(ti, 1);

   /* prepare payload buffers... */

   rc = cxlmi_cmd_fmapi_set_ld_allocations(ep, &ti, alloc_req, alloc_rsp);
   if (rc) {
	   /* handle error */
   }
   ```

2. Tunneling Commands to an LD in an MLD.

When sent to an MLD, the provided command is tunneled by the FM-owned LD to
the specified LD.

<img src="http://stgolabs.net/tunnel1.png" width="650" height="260">

   ```C
   struct cxlmi_cmd_memdev_set_lsa_req *lsa = arm_lsa(offset, data, data_sz);
   DEFINE_CXLMI_TUNNEL_MLD(ti, 1);

   rc = cxlmi_cmd_memdev_set_lsa(ep, &ti, lsa, data_sz);
   if (rc) {
	   /* handle error */
   }
   ```

3. Tunneling Commands to an LD in an MLD through a CXL Switch.

An additional layer of tunneling is needed for commands issued on LDs in an MLD
that is accessible through an MLD port of a CXL Switch.

<img src="http://stgolabs.net/tunnel2.png" width="850 " height="260">

   ```C
   struct cxlmi_cmd_memdev_set_lsa_req *lsa = arm_lsa(offset, data, data_sz);
   DEFINE_CXLMI_TUNNEL_SWITCH_MLD(ti, 3, 1);

   rc = cxlmi_cmd_memdev_set_lsa(ep, &ti, lsa, data_sz);
   if (rc) {
	   /* handle error */
   }
   ```

4. Tunneling Commands to the LD Pool CCI in a Multi-Headed Device.

<img src="http://stgolabs.net/tunnel3.png" width="650" height="260">

   ```C
   struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {
	  .start_ld_id = 0,
	  .ld_map_list_limit = 4,
   };
   struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *rsp;
   DEFINE_CXLMI_TUNNEL_MHD(ti);

   /* prepare payload return buffer... */

   err = cxlmi_cmd_fmapi_get_multiheaded_info(ep, &ti, &req, rsp);
   if (!err) {
	   for (i = 0; i < rsp->ld_map_len; i++) {
		   /* do something with rsp->ld_map[i] */
	   }
   }
   ```

5. Tunneling Commands to a Remote Device in a PBR fabric.

A command sent to a PBR switch with Fabric Crawl Out is forwarded to the
component with the given PBR-ID.

<img src="docs/images/tunnel4.png" width="650" height="276">

   ```C
   struct cxlmi_cmd_identify_rsp id;
   DEFINE_CXLMI_TUNNEL(ti, { CXLMI_TUNNEL_HOP_PBR_PID, 0x12 });

   rc = cxlmi_cmd_identify(ep, &ti, &id);
   if (rc) {
	   /* handle error */
   }
   ```

6. Tunneling Commands to a Remote Device with No Assigned PID.

An additional layer of tunneling reaches a component that has no PBR-ID
yet, out of a port of the PBR switch it is attached to. While crawling a
fabric, the hops come from what was found so far, e.g. each port of the
switch with PBR-ID `pid`:

<img src="docs/images/tunnel5.png" width="850" height="324">

   ```C
   struct cxlmi_cmd_identify_rsp id;

   for (port = 0; port < num_ports; port++) {
	   DEFINE_CXLMI_TUNNEL(ti, { CXLMI_TUNNEL_HOP_PBR_PID, pid },
				   { CXLMI_TUNNEL_HOP_PBR_PORT, port });

	   rc = cxlmi_cmd_identify(ep, &ti, &id);
	   /* ... */
   }
   ```

7. Commands to a G-FAM Device from a Host, through its GAE.

A host has no Fabric Crawl Out: it reaches a GFD through the Global Memory
Access Endpoint (GAE) of its switch, which carries the command to the GFD
with PBR-ID `pid` (CXL r4.0 Section 3.1.11). The GAE reads the request from,
and writes the response to, host memory: the endpoint needs a proxy buffer
the GAE can reach by DMA, at a bus address the library cannot find out by
itself. The request goes at its start, the response at
`CXLMI_PROXY_BUFFER_RSP_OFFSET`, each at most `CXLMI_GAE_PROXY_MAX_MSG`
(1024) bytes with its header; a command whose request, or least response,
does not fit fails with `-E2BIG`.

The library sends Proxy GFD Management Command (5809h), then Get Proxy
Thread Status (580Ah) until the command is done, for at most the endpoint's
timeout, and returns the GFD's response as for any command. It retries
nothing: a 5809h refused, e.g. with Resources Exhausted when the GAE has no
proxy thread free, returns that return code. At the timeout it cancels the
thread (580Bh), so that the GAE writes nothing more to the buffer, and
fails with `-ETIMEDOUT`; the GFD may or may not have run the command.

   ```C
   struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
   DEFINE_CXLMI_TUNNEL(ti, { CXLMI_TUNNEL_HOP_GAE_PROXY, pid });
   void *buf;		/* CXLMI_PROXY_BUFFER_SIZE bytes of DMA-able memory */
   uint64_t bus_addr;	/* its bus address, as the GAE reaches it */

   /* the GAE is reached over its mailbox, or MCTP: an FM-API command set */
   rc = cxlmi_endpoint_set_proxy_buffer(ep, buf, bus_addr,
					CXLMI_PROXY_BUFFER_SIZE);
   if (rc) {
	   /* handle error */
   }

   rc = cxlmi_cmd_memdev_identify_gfd(ep, &ti, &gfd);
   if (rc) {
	   /* handle error */
   }
   ```

Commands with simple payload input/output can use stack-allocated variables,
while more complex ones require the user to already provide the respective payload
buffer. Next are a few examples for sending commands directly.

1. Input-only payload

   ```C
   struct cxlmi_cmd_set_timestamp_req ts = {
	  .timestamp = 946684800, /* Jan 1, 2000 */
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
   struct cxlmi_cmd_get_log_req in = {
	   .uuid = CXLMI_LOG_UUID_CEL,
	   .offset = 0,
	   .length = cel_size,
   };
   struct cxlmi_cmd_get_log_cel_rsp *ret = calloc(1, cel_size);

   err = cxlmi_cmd_get_log_cel(ep, NULL, &in, ret);
   if (err == 0) {
	   /* do something with ret[i].opcode */
   }
   free(ret);
   ```

   The Log Identifiers, Event Record Identifiers and Feature Identifiers
   the specification defines are constants, such as `CXLMI_LOG_UUID_CEL`,
   and `cxlmi_log_uuid_tostr()`, `cxlmi_event_record_uuid_to_type()` and
   `cxlmi_feature_uuid_tostr()` tell them apart: see the
   [Generic Component Commands](docs/Generic-Component-Commands.md).

4. No input, no output payload

   ```C
   err = cxlmi_cmd_request_bg_op_abort(ep, NULL);
   if (err) {
	   /* handle error */
   }
   ```

When sending a command to a device, a return of `0` indicates success.
Otherwise a negative errno value (such as `-ETIMEDOUT`) is returned to
indicate a problem sending the command, while `> 0` corresponds to the CXL defined returned code `cxlmi_cmd_retcode`
(through a tunnel, that of the tunneled command or of the Tunnel Management
Command or Fabric Crawl Out of any hop), which can be translated to a string with
`cxlmi_cmd_retcode_tostr()`. It never returns `NULL`: a code that CXL r4.0
Table 8-208 does not define, such as one from a device of a later revision,
gives "unknown return code". A negative value is not a return code, so check
for it first; `strerror(-rc)` describes it. The library's functions that
return an `int` do not use `errno`: do not read it after calling one. Those
that return a pointer, such as `cxlmi_new_ctx()` and `cxlmi_open()`, return
`NULL` with `errno` set on failure.
Upon error, the return payload is undefined and should be considered invalid.
Over MCTP, a command that gets no reply within the endpoint's timeout returns
`-ETIMEDOUT`. A reply with another tag answers another
request, such as one that came after its command timed out: it is discarded,
and the command keeps waiting for its own reply. A command whose reply fails
the library's other checks (it is not a response, a reply it carries through
a tunnel has another tag, it answers another command, its length does not
match the command's or its own payload length field, or it does not hold the
list entries or bytes it says it holds) returns `-EPROTO`. So does a command over the Linux mailbox ioctl whose return value
from the kernel is wider than a 16-bit return code, a command tunnelled over
that ioctl whose reply fails those checks, and a tunnelled command, over either
transport, whose reply fails the check of a hop's Response Length against
the reply it carries. A command whose reply says it holds more list entries,
or bytes, than were asked for or than the result has room for returns
`-EOVERFLOW`, whether or not the reply carries that many:
it is not taken for a malformed one, but there is no room for what it lists,
and the same request is answered the same way again. A command that is
refused before anything is sent
returns `-EINVAL` if its `struct cxlmi_tunnel_info`
is not a path the library can send (for example a hop's ID too large for its
type, or a hop after the end of the path that is not 0), `-E2BIG` if a message to tunnel
is larger than a 16-bit Command Size, or `-EOPNOTSUPP` if the endpoint does
not have FM-API enabled (see `cxlmi_endpoint_has_fmapi()`) and the command is
an FM-API command or, over MCTP, is sent through a tunnel (each hop of a
tunnel is a Tunnel Management Command or a Fabric Crawl Out, both FM-API
commands).

   ```C
   err = cxlmi_cmd_fmapi_identify_sw_device(ep, NULL, &ret);
   if (err) {
	   if (err > 0)
		   fprintf(stderr, "%s", cxlmi_cmd_retcode_tostr(err));
	   return err;
   }
   ```

The exception to this is when a background operation has been started,
which is considered a successful return value. The user must ensure to
verify, when appropriate, against the `CXLMI_RET_BACKGROUND` value.

   ```C
   err = cxlmi_cmd_memdev_sanitize(ep, NULL);
   if (err && err != CXLMI_RET_BACKGROUND) {
	   if (err > 0)
		   fprintf(stderr, "%s", cxlmi_cmd_retcode_tostr(err));
	   return err;
   }
   ```

Over the Linux mailbox ioctl, a command the kernel refuses returns the
kernel's `errno`, negated, as `CXL_MEM_SEND_COMMAND` gives it: `-EPERM` for
a raw command it does not take, `-ENOTTY` for a named command the device
does not list in its Command Effects Log, `-EBUSY` for one the kernel keeps
to itself or whose input it does not allow, `-ENOMEM` for a size it does
not take, and `-EINVAL` for an input larger than the mailbox payload, or,
raw, an output larger than it. The library does not send a refused command
another way.

Note that CXL does not specify background contexts, so users polling for
bg command completions can race with hardware starting a new command.

FM-API Management
-----------------
By default, an endpoint will allow FM-API commands, *if* supported by the
CXL component (disabling probing, or a probe that failed, leaves them
disabled, see Component Discovery section above). To check if such command set is supported, `cxlmi_endpoint_has_fmapi()`
can be called. Similarly, to control it (disable/enable) dynamically,
`cxlmi_endpoint_disable_fmapi()` and `cxlmi_endpoint_enable_fmapi()` can be used.
Like other fallible calls, they return 0 on success, including when FM-API is
already in the requested state, or a negative errno: `-EINVAL` for no
endpoint, or, when enabling on an MCTP endpoint, that of `socket()` if
the FM-API socket cannot be opened.

   ```C
   rc = cxlmi_endpoint_enable_fmapi(ep);
   if (rc)
	   fprintf(stderr, "cannot enable FM-API: %s\n", strerror(-rc));
   ```

This will impact, for example, on whether or not tunneling is available as a
form of sending commands. Naturally, if FM-API is disabled/unsupported, any
FM-API command, and over MCTP any tunneled command, will fail. One distinction
is that if disabled by the user, the failure is at the library level
(`-EOPNOTSUPP`), while unsupported is the expected hardware
return via `CXLMI_RET_UNSUPPORTED`.

Reaching a G-FAM Device
-----------------------
A G-FAM Device (GFD, CXL r4.0 Section 7.7.2.1) takes the GFD
Component Management commands (49xxh) and the Generic Component commands it
supports, whichever way they reach it. Which way depends on who sends them,
and on how far the FM has brought up the fabric:

| From | To | `ti` | Sent as |
|---|---|---|---|
| FM | a GFD with no PID yet | `{ CXLMI_TUNNEL_HOP_PBR_PORT, port }` (example 6): Fabric Crawl Out out the PBR switch port it is attached to | FM-API |
| FM | a GFD with a PID | `{ CXLMI_TUNNEL_HOP_PBR_PID, pid }` (example 5), once the GFD is claimed (Claim Ownership, 0701h) and the switches route its PID | FM-API |
| FM | a GFD with an MCTP-based CCI of its own (optional) | NULL, on its own endpoint | CXL CCI |
| Host | a GFD | `{ CXLMI_TUNNEL_HOP_GAE_PROXY, pid }` (example 7), or 5809h, 580Ah and 580Bh sent by the caller | FM-API |
| Host | the GAE of its switch | NULL: the GAE commands (58xxh), and Get and Set GAM Buffer (0109h, 010Ah) | FM-API; CXL CCI for 01xxh |
| FM | the GAEs of a PBR switch | NULL, or `{ CXLMI_TUNNEL_HOP_PBR_PID, pid }` of the switch: the GAE Management commands (59xxh) | FM-API |

"Sent as" is the MCTP message type over MCTP: FM-API (07h) or CXL CCI (08h);
FM-API command sets need FM-API on the endpoint (see FM-API Management
above). Until an FM has claimed it, a PBR device takes only Identify, Get
Supported Logs, Get Log, Identify PBR Component and Claim Ownership, and
fails all other commands (Section 7.7.12.2); Fabric Crawl Out nests
at most two layers (Section 7.7.13.2), which libcxlmi leaves to the switch
to enforce. A GFD's notifications to an FM, GFD Enhanced Event Notification
(0107h), are not received: see [Notifications.md](docs/Notifications.md).

Event Notifications
-------------------
Over MCTP, a CXL component can tell the agent that manages it, the Fabric
Manager or a BMC, that it has new event records, or that a background
operation has completed, without being asked: it sends an Event Notification
(0106h). libcxlmi receives these per endpoint:

- `cxlmi_notify_enable()` opens a listener for the endpoint, then turns
notifications on in the component with Set MCTP Event Interrupt Policy
(0105h), for the events and the handler given.

- `cxlmi_notify_get_fd()` gives a file descriptor to poll, from the
application's own event loop.

- `cxlmi_notify_process()`, called when that descriptor is readable,
acknowledges each notification and calls the handler with the endpoint and
the events notified.

- `cxlmi_notify_disable()` turns off, in the component, the notifications it
enabled and closes the listener; `cxlmi_notify_get_enabled()` reads what the
component has on (0104h).

A notification only says which event logs have new records: the handler
reads and clears them with Get and Clear Event Records. Only events that come
after the 0105h are notified, so every enabled log should be read once after
enabling, and, as a notification can be lost, on a timer as well.

Notifications need an MCTP endpoint, not an ioctl one or a tunnel, Linux 6.17
or later (before it, `cxlmi_notify_enable()` returns `-EOPNOTSUPP`), and
`CAP_NET_BIND_SERVICE`. See [Event Notifications](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Notifications.md)
for the details and an example.

Logging
-------
Library internal logging information is set upon context creation, using `stderr`
by default. Logging levels are standard `syslog`.


Considerations
--------------
A few things to consider when evaluating using this library:

- The library leaves any and all serialization up to the user - libs should not
hold locks.

- The library is endianness-aware.

- Users must provide the correct command to the correct CXL component. Similarly
device state may be altered by command semantics, and therefore users get to keep
the pieces.

- Commands initiated on MCTP-based CCIs are not tracked across any component state
change, such as Conventional Resets.

- Multiple hosts are currently unsupported. G-FAM devices (GFD) are
reached as in Reaching a G-FAM Device above; that a GFD notifies an FM
(0107h) is not received.

- The payload structures follow CXL 4.0. A component built to an earlier
revision may reply with less, leaving out fields added since, and those
read as 0: a CXL 2.0 device's Get Event Interrupt Policy and Identify Memory
Device replies, for example, have no `dcd_settings` and `dc_event_log_size`.
As a component treats what is not sent as 0, Set Event Interrupt Policy
leaves `dcd_settings` out when it is 0, so that a CXL 2.0 device takes it.

- CXL r3.1 + DMTF binding specs are not clear on what Message type is used for the
generic command set - these can be issued to either a switch or a type 3 device.
The assumption here is that for those command either smctp_type is fine.

API References
==============

- [Generic Component Commands](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md)

- [Memory Device Commands](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md)

- [FM-API](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md)

- [Vendor Specific Commands](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Vendor-Specific-Commands.md)

- [Supported Commands](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Supported-Commands.md)

- [Event Notifications](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Notifications.md)

- [Python Bindings](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Python.md)

FAQ
===

- How is this library different from ndctl's libcxl?
`libcxlmi` aims to be a CXL Swiss army knife to interact with CXL component(s)
through CCI command(s), both in and out of band transports. The user is given
full freedom to send any command to any device. `libcxl`, on the other hand,
is very much tied to Linux, acting as wrappers for sysfs and ioctl interfaces,
and hence provides more safety by the CXL driver itself.

- Commands over the ioctl

  The kernel's CXL mailbox ioctl (`/dev/cxl/memN`) sends a command either
  as one of its named commands, which it checks and which need nothing
  more, or as a raw command, which it only takes when built with
  `CONFIG_CXL_MEM_RAW_COMMANDS=y` and not under kernel lockdown, and
  refuses otherwise with `-EPERM`. An `ioctl` endpoint sends the opcodes
  the kernel has named commands for as those, and every other one raw.
  Which way an opcode goes is fixed at open, by what
  `CXL_MEM_QUERY_COMMANDS` lists: a refused command is not sent the other
  way. The named commands, by the Linux release that added them:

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

  A named command must be one the device lists in its Command Effects Log,
  or the kernel refuses it with `-ENOTTY` (sent raw, the device answered
  Unsupported). The kernel refuses Set LSA and Set Shutdown State with
  `-EBUSY` while its NVDIMM bridge (`CONFIG_CXL_PMEM`) has the device, Clear
  Log for any log but the Vendor Debug Log, and Set Partition Info with
  Immediate set. Set Partition Info is sent with 10 bytes of input: the
  kernel takes no other size, though Table 8-311 has 9, so the library
  pads it with a zero byte, as ndctl does; no other command is padded.
  The ioctl transport needs Linux 5.19 or later. Up to 5.18, before
  6dd0e5cc87b3 ("cxl/mbox: Move cxl_mem_command construction to helper
  funcs") went into 5.19, the kernel copied out as much of a named
  command's variable-size output (Get Supported Logs, Get Log, Get LSA,
  Get Poison List, Get Scan Media Results) as the device gave, up to the
  mailbox payload size, whatever `out.size` said, so past the end of the
  library's buffer; from 5.19 it copies no more than `out.size`, as for
  a raw command. The library does not check the kernel's version.

  Some commands the kernel refuses whichever way they are sent. Linux 6.4
  made Get Poison List, Inject Poison, Clear Poison, Scan Media and Get
  Scan Media Results named commands no more (on 5.14 to 6.3 they go
  named), and refuses them raw, as it already did Scan Media and Get Scan
  Media Results: they fail with `-EPERM`, as the kernel keeps poison and
  media scanning to itself, or, Get Poison List and Get Scan Media
  Results, with `-EINVAL` when the mailbox payload is smaller than the
  output the library asks for, which the kernel checks first. Raw, it
  also refuses Activate FW and the Sanitize and security command sets
  (`44h`-`46h`), which have no named commands, unless its
  `raw_allow_all` debugfs switch is set; and Set
  Partition Info, Set LSA and Set Shutdown State, which go named, and so
  get the named commands' checks (`-EBUSY`, `-ENOTTY`) even with that
  switch set. Get Supported Features, Get Feature and Set Feature have no
  named commands, and from Linux 7.3 the kernel refuses them raw too: it
  gives them to its CXL fwctl driver (`/dev/fwctl/`), which the library
  does not use, so over the ioctl they fail with `-EPERM`. Over MCTP none
  of this applies.

- What CXL version does this library support? Similar to how qemu and the kernel
driver work, libcxlmi loosely supports all versions of the CXL specification.
While originally developed against 3.1, it also supports functionality from
earlier (2.0) and later versions of CXL.


Requirements
============
1. x86-64 or arm64 architecture, or a 32-bit x86/ARM or a 64-bit RISC-V
   target built with one of the cross files described under Build.

2. Linux kernel v5.15+ for MCTP support (as well as header files), and
   v5.19+ for the ioctl transport (see "Commands over the ioctl" in the
   [FAQ](#faq)).

3. Enabling use of aspeed-i2c with ACPI **out-of-tree** series
   https://lore.kernel.org/all/20230531100600.13543-1-Jonathan.Cameron@huawei.com/

4. Kernel configurations enabled (raw command support only for the ioctl
   commands that have no named command, see "Commands over the ioctl" in
   the [FAQ](#faq)):
   ```
   CONFIG_MCTP_TRANSPORT_I2C=y
   CONFIG_MCTP=y
   CONFIG_MCTP_FLOWS=y
   CONFIG_I2C_ASPEED=y
   CONFIG_CXL_MEM_RAW_COMMANDS=y
   ```

For more info, refer to https://gitlab.com/jic23/cxl-fmapi-tests


Build
=====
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

Also, to configure with dbus support to enable MCTP scanning:
```
meson setup -Dlibdbus=enabled -Dmctpd=(openbmc | codeconstruct) build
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

Note that when using the sanitize feature, the library `libasan.so` must be available and must be the very first library loaded when running an executable. If experiencing linking issues, ensure that `libasan.so` gets loaded first with the `LD_PRELOAD` environment variable as follows:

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

Testing
=======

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

Code Coverage
-------------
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

Linking
=======

Programs making use of this library must include the `libcxlmi.h` header file
and link with `-lcxlmi`.


References
==========
- This library has been influenced by cxl-fmapi-tests and libnvme(-mi).
- CXL Specifications.
- CXL Type3 Device Component Command Interface over MCTP Binding Specification (DSP0281).
- CXL Fabric Manager API over MCTP Binding Specification (DSP0324).

Resources
=========
- [libcxlmi: CXL Management Interface library (LPC24)](https://lpc.events/event/18/contributions/1876/attachments/1441/3072/lpc24-dbueso-libcxlmi.pdf)

- [How To Add a Command with an FMAPI DCD Example](https://github.com/computexpresslink/libcxlmi/blob/main/docs/How-To-Add-A-Command.md)
