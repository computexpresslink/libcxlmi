# Tunneling

Not every component a Fabric Manager or BMC manages has a CCI it can reach
directly. An LD of an MLD, the MLD behind a switch port, the LD Pool CCI
of a Multi-Headed Device and the components of a PBR fabric are reached
through another component, which carries the command to them. libcxlmi
does this for any command: pass the path to the target, a
`struct cxlmi_tunnel_info`, instead of NULL, and the command runs at the
end of the path. The reply comes back as if the target had been sent the
command directly.

This page is about how to use tunnels. The calls themselves are
documented with their prototypes in `src/libcxlmi.h`, and the commands that
carry tunnels in [FM-API](FM-API.md).

## Table of Contents

1. [The commands that carry a tunnel](#the-commands-that-carry-a-tunnel)
2. [The path](#the-path)
3. [Declaring a path](#declaring-a-path)
4. [Examples](#examples)
5. [Reaching a G-FAM Device](#reaching-a-g-fam-device)
6. [The GAE proxy buffer](#the-gae-proxy-buffer)
7. [Over MCTP and over the ioctl](#over-mctp-and-over-the-ioctl)
8. [Errors](#errors)
9. [What the components limit](#what-the-components-limit)
10. [API](#api)
11. [Testing](#testing)

## The commands that carry a tunnel

Each hop of a path is one of these commands, which the library builds,
nests and sends, and whose replies it unwraps and checks:

- **Tunnel Management Command (5300h, CXL r4.0 Section 7.6.7.3.1)**. Sent
  to a switch, it tunnels the command "to the FM-owned LD of the MLD on
  the specified port"; sent to an MLD, the FM-owned LD tunnels it to the
  given LD. Its Target Type 1h targets the LD Pool CCI of a Multi-Headed
  Device.
- **Fabric Crawl Out (5701h, Section 7.7.13.2)**. Sent to a PBR switch, it
  carries the command to a PBR device with no assigned PID, out the switch
  port it is attached to (with the reserved DPID FFFh), or to one with an
  assigned PID.
- **Proxy GFD Management Command (5809h, Section 7.7.14.10)**, with Get
  Proxy Thread Status (580Ah) and Cancel Proxy Thread (580Bh). A host has
  no Fabric Crawl Out: it reaches a G-FAM Device (GFD) through the Global
  Memory Access Endpoint (GAE) of its switch, which carries the command to
  the GFD with the given PID (Section 3.1.11.1). See
  [The GAE proxy buffer](#the-gae-proxy-buffer).

5300h, 5701h and the 58xxh commands are FM-API commands.

## The path

```
struct cxlmi_tunnel_hop { uint8_t type; uint16_t id; };
struct cxlmi_tunnel_info { struct cxlmi_tunnel_hop hops[CXLMI_TUNNEL_MAX_HOPS]; };
```

A path is a list of up to `CXLMI_TUNNEL_MAX_HOPS` (8) `{ type, id }` hops,
the first sent to the endpoint. The endpoint forwards the command to the
target of `hops[0]`, which forwards it to the target of `hops[1]`, and so
on: the command runs at the target of the last hop. The path ends at the
first hop of type `CXLMI_TUNNEL_HOP_NONE`, and the hops after it must be 0.
A zeroed `struct cxlmi_tunnel_info`, like NULL, sends the command to the
endpoint itself. Compare two paths with `cxlmi_tunnel_equal()`: it
compares every hop, `type` and `id`, and takes NULL as a zeroed path.

| Hop type | Reaches | Carried by | `id` |
|---|---|---|---|
| `CXLMI_TUNNEL_HOP_PORT` | The egress port `id` of a switch, an MLD Port: the FM-owned LD of the MLD on that port | 5300h, Target Type 0h | Port, 0-255 |
| `CXLMI_TUNNEL_HOP_LD` | LD-ID `id` of an MLD | 5300h, Target Type 0h | LD-ID, 0-255 |
| `CXLMI_TUNNEL_HOP_LD_POOL` | The LD Pool CCI of a Multi-Headed Device | 5300h, Target Type 1h | 0 |
| `CXLMI_TUNNEL_HOP_PBR_PORT` | The component on the far end of port `id` of a PBR switch | 5701h, Target Type 0h | Port, 0-255 |
| `CXLMI_TUNNEL_HOP_PBR_PID` | The component of a PBR fabric with PID `id` | 5701h, Target Type 1h | PBR-ID, 0-FFFh |
| `CXLMI_TUNNEL_HOP_GAE_PROXY` | From a host, through the GAE of its switch, the GFD with PID `id` | 5809h, 580Ah, 580Bh | PBR-ID, 0-FFFh |

The ranges are those of the fields that carry the `id` (CXL r4.0 Table
7-39, Table 7-115 and Table 7-178). A `CXLMI_TUNNEL_HOP_GAE_PROXY` hop is a
path of its own: it must be the only hop.

## Declaring a path

A path is declared with `DEFINE_CXLMI_TUNNEL(name, hops...)`, each hop a
`{ type, id }` pair, first hop first. Its hops may be variables, e.g. one
hop further than a component already reached while crawling a fabric. In
C++, a type or id that is a variable must be cast, as a narrowing
conversion is ill-formed there (an error with clang++, a warning with
g++): `{ (uint8_t)type, (uint16_t)id }`.

The common paths have their own helpers:

| Macro | Path | Takes |
|---|---|---|
| `DEFINE_CXLMI_TUNNEL_SWITCH(name, port)` | To an MLD through a CXL Switch | the switch downstream port number |
| `DEFINE_CXLMI_TUNNEL_MLD(name, ld)` | To an LD in an MLD | the LD id |
| `DEFINE_CXLMI_TUNNEL_SWITCH_MLD(name, port, ld)` | To an LD in an MLD through a CXL Switch | both: the port (outer tunnel) and the LD id (inner tunnel) |
| `DEFINE_CXLMI_TUNNEL_MHD(name)` | To the LD Pool CCI of a Multi-Headed Device | nothing |

## Examples

### 1. Tunneling Commands to an MLD through a CXL Switch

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

### 2. Tunneling Commands to an LD in an MLD

When sent to an MLD, the command is tunneled by the FM-owned LD to the
specified LD.

<img src="http://stgolabs.net/tunnel1.png" width="650" height="260">

```C
struct cxlmi_cmd_memdev_set_lsa_req *lsa = arm_lsa(offset, data, data_sz);
DEFINE_CXLMI_TUNNEL_MLD(ti, 1);

rc = cxlmi_cmd_memdev_set_lsa(ep, &ti, lsa, data_sz);
if (rc) {
	/* handle error */
}
```

### 3. Tunneling Commands to an LD in an MLD through a CXL Switch

An additional layer of tunneling is needed for commands issued to LDs in
an MLD that is accessible through an MLD port of a CXL Switch.

<img src="http://stgolabs.net/tunnel2.png" width="850" height="260">

```C
struct cxlmi_cmd_memdev_set_lsa_req *lsa = arm_lsa(offset, data, data_sz);
DEFINE_CXLMI_TUNNEL_SWITCH_MLD(ti, 3, 1);

rc = cxlmi_cmd_memdev_set_lsa(ep, &ti, lsa, data_sz);
if (rc) {
	/* handle error */
}
```

### 4. Tunneling Commands to the LD Pool CCI in a Multi-Headed Device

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

### 5. Tunneling Commands to a Remote Device in a PBR fabric

A command sent to a PBR switch with Fabric Crawl Out is forwarded to the
component with the given PBR-ID.

<img src="images/tunnel4.png" width="650" height="276">

```C
struct cxlmi_cmd_identify_rsp id;
DEFINE_CXLMI_TUNNEL(ti, { CXLMI_TUNNEL_HOP_PBR_PID, 0x12 });

rc = cxlmi_cmd_identify(ep, &ti, &id);
if (rc) {
	/* handle error */
}
```

### 6. Tunneling Commands to a Remote Device with No Assigned PID

An additional layer of tunneling reaches a component that has no PBR-ID
yet, out of a port of the PBR switch it is attached to. While crawling a
fabric, the hops come from what was found so far, e.g. each port of the
switch with PBR-ID `pid`:

<img src="images/tunnel5.png" width="850" height="324">

```C
struct cxlmi_cmd_identify_rsp id;

for (port = 0; port < num_ports; port++) {
	DEFINE_CXLMI_TUNNEL(ti, { CXLMI_TUNNEL_HOP_PBR_PID, pid },
				{ CXLMI_TUNNEL_HOP_PBR_PORT, port });

	rc = cxlmi_cmd_identify(ep, &ti, &id);
	/* ... */
}
```

### 7. Commands to a G-FAM Device from a Host, through its GAE

The endpoint is the GAE, a switch Mailbox CCI, and needs a proxy buffer
first: see [The GAE proxy buffer](#the-gae-proxy-buffer).

```C
struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
DEFINE_CXLMI_TUNNEL(ti, { CXLMI_TUNNEL_HOP_GAE_PROXY, pid });
void *buf;		/* CXLMI_PROXY_BUFFER_SIZE bytes of DMA-able memory */
uint64_t bus_addr;	/* its bus address, as the GAE reaches it */

/* ep is the GAE, and has FM-API: its commands (58xxh) are FM-API */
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

## Reaching a G-FAM Device

A G-FAM Device (GFD, CXL r4.0 Section 7.7.2.1) takes the GFD Component
Management commands (49xxh) and the Generic Component commands it
supports, whichever way they reach it. Which way depends on who sends
them, and on how far the FM has brought up the fabric:

| From | To | `ti` | Sent as |
|---|---|---|---|
| FM | a GFD with no PID yet | `{ CXLMI_TUNNEL_HOP_PBR_PORT, port }` ([example 6](#6-tunneling-commands-to-a-remote-device-with-no-assigned-pid)): Fabric Crawl Out out the PBR switch port it is attached to | FM-API |
| FM | a GFD with a PID | `{ CXLMI_TUNNEL_HOP_PBR_PID, pid }` ([example 5](#5-tunneling-commands-to-a-remote-device-in-a-pbr-fabric)), once the GFD is claimed (Claim Ownership, 0701h) and the switches route its PID | FM-API |
| FM | a GFD with an MCTP-based CCI of its own (optional) | NULL, on its own endpoint | CXL CCI |
| Host | a GFD | `{ CXLMI_TUNNEL_HOP_GAE_PROXY, pid }` ([example 7](#7-commands-to-a-g-fam-device-from-a-host-through-its-gae)), or 5809h, 580Ah and 580Bh sent by the caller | FM-API |
| Host | the GAE of its switch | NULL: the GAE commands (58xxh), and Get and Set GAM Buffer (0109h, 010Ah) | FM-API; CXL CCI for 01xxh |
| FM | the GAEs of a PBR switch | NULL, or `{ CXLMI_TUNNEL_HOP_PBR_PID, pid }` of the switch: the GAE Management commands (59xxh) | FM-API |

"Sent as" is the MCTP message type over MCTP: FM-API (07h) or CXL CCI
(08h). FM-API command sets need FM-API on the endpoint (see
[Over MCTP and over the ioctl](#over-mctp-and-over-the-ioctl)).

CXL r4.0 Table 8-397 has the GAE commands (58xxh) as Mandatory for a GAE
on the Switch Host Mailbox, and as Prohibited on Switch MCTP, with
footnote 4: "A Mailbox CCI configured for FM use is permitted to also
operate as a GAE. In such a case, these commands may optionally be
supported." The library sends them on any transport.

A PBR device accepts only Identify, Get Supported Logs, Get Log, Identify
PBR Component and Claim Ownership from an FM that is not registered as its
primary FM, and fails all other commands (Section 7.7.12.2). A GFD's
notifications to an FM, GFD Enhanced Event Notification (0107h), are not
received: see [Notifications.md](Notifications.md#what-cannot-be-done).

## The GAE proxy buffer

The GAE reads the request from, and writes the response to, host memory
(Section 3.1.11.1). So an endpoint that sends through a
`CXLMI_TUNNEL_HOP_GAE_PROXY` hop needs a proxy buffer, set with
`cxlmi_endpoint_set_proxy_buffer()`: memory that the GAE can read and
write by DMA, at a bus address that the library cannot find out by
itself, coherent with the process's view of it. The library can neither
get such memory nor check it.

- The request goes at the start of the buffer, the response at
  `CXLMI_PROXY_BUFFER_RSP_OFFSET` (400h). Each is a CCI message of at most
  `CXLMI_GAE_PROXY_MAX_MSG` (1024) bytes, header included.
- `CXLMI_PROXY_BUFFER_SIZE` (800h) bytes have room for the largest
  response. A buffer must be at least `CXLMI_PROXY_BUFFER_MIN` bytes, room
  for a 12-byte response header; a smaller one than
  `CXLMI_PROXY_BUFFER_SIZE` limits the responses the GFD may return.
- The bus address, and the buffer's address in the process, must be
  multiples of 4. A NULL buffer with a length of 0 removes it.
- The counts of a list command, such as the Extent Count of 4904h or the
  Max Tags of 490Bh, are not brought down to what the room holds: ask for
  no more than fits. With `CXLMI_PROXY_BUFFER_SIZE`, a 4904h response
  holds at most 24 extents.

A proxied command is sent as follows:

1. A request that does not fit the buffer, or a command whose shortest
   response does not fit it, fails with `-E2BIG`, and nothing is sent.
2. The request is written, the response room cleared, and 5809h sent. A
   return code of 5809h, such as Invalid Input (a proxy thread to the GFD
   is already outstanding) or Resources Exhausted (the GAE has no proxy
   thread free), is returned as it is: the library retries nothing.
3. Get Proxy Thread Status (580Ah) is sent until the thread is no longer
   in progress, for at most the endpoint's timeout, counted from the reply
   to 5809h (0 waits for ever); past it the command fails with
   `-ETIMEDOUT`. Each 580Ah may take up to the timeout of its own, as may
   the 580Bh that follows: a proxied command that times out can take two
   to three times as long.
4. The GFD's response is checked as one received from the GFD directly,
   and its return code returned as for any command. 5809h gives the GAE
   all of the buffer's response room as Maximum Response Size, at most
   `CXLMI_GAE_PROXY_MAX_MSG`, the 256 DWORDs a response can be (CXL r4.0
   Sections 3.1.11.4 and 3.1.11.5, Table 3-8), so that a response with
   fields a later revision appends (Section 8.2.10) comes whole; the
   command is given as much of it as it has room for. A response longer
   than the room was cut by the GFD (Section 3.1.11.1) and fails with
   `-EPROTO`, if the GFD does not refuse the command itself (CXL r4.0 does
   not say what it does).

If the thread was started but not seen to complete, at the timeout or
after a failed 580Ah, the library cancels it with Cancel Proxy Thread
(580Bh) before failing, so that the GAE writes nothing more to the buffer
and does not refuse the next command to the GFD. The GFD may or may not
have run the command. If 580Bh fails too, which is logged, the GAE may
still write the buffer until the thread completes.

Commands to one endpoint are not to be sent concurrently, as for any
endpoint; the proxy buffer, too, is used by one command at a time.

## Over MCTP and over the ioctl

Over MCTP, every hop's command is an FM-API command: the request of the
first hop goes on the endpoint's FM-API socket, whatever it carries. A
tunneled command, of any command set, needs FM-API enabled on the endpoint
(`cxlmi_endpoint_has_fmapi()`), and fails with `-EOPNOTSUPP` without it.
See FM-API Management in the [README](../README.md#fm-api-management).

Over the Linux mailbox ioctl, the kernel has no named command for 5300h or
5701h, so the first hop is sent as a raw command, with the rest of the
path inside its payload; with raw commands off, it fails with `-EPERM`
(see [Which commands can an ioctl endpoint send?](../README.md#which-commands-can-an-ioctl-endpoint-send)).
The kernel's return code is that of the first hop. The first hop asks
for as much output as the mailbox holds, the memdev's
`/sys/bus/cxl/devices/memX/payload_max`, read once, so that the response
comes whole; if that cannot be read, the command fails with its negative
errno, or `-EINVAL` for a value that is not a payload size, and nothing
is sent. Note that CXL r4.0 Table 8-397 has 5300h and 5701h as
Prohibited on the Type 1/2/3 Device Mailbox and the Switch Host Mailbox,
so a component that follows it does not take them there. Section 2.5
says otherwise for one case: the LD Pool CCI of a Multi-Headed Device
"can be accessed via the Tunnel Management Command command through a
head's Mailbox CCI". The library sends a tunnel over the ioctl as it
is given, and leaves it to the component to refuse it.

The kernel has no named command for 5809h, 580Ah or 580Bh either: over
the ioctl, they are sent raw, and with raw commands off a command through
a GAE fails with `-EPERM`. Table 8-397 has them, too, as Prohibited on
the Type 1/2/3 Device Mailbox.

Each hop's request, and the command's, has a CCI Message Tag of its own,
new with each command, so that a command sent again after it timed out,
a retransmission, has new tags at every hop: "New Message Tags shall be
used every time that a request is retransmitted" (CXL r4.0 Section
9.20.2). Over MCTP the outermost one is unique on the socket, as for any
command.

## Errors

A tunneled command returns what any command returns (see Return values in
the [README](../README.md#return-values)), and:

| Return | When |
|---|---|
| `-EINVAL` | The path is not one the library can send, before anything is sent: a hop type it does not know, a hop's `id` too large for its type, a hop after the end of the path that is not 0, or a `CXLMI_TUNNEL_HOP_GAE_PROXY` hop that is not the only one; or a proxy hop on an endpoint with no proxy buffer; or, over the ioctl, a memdev `payload_max` that is not a payload size |
| `-E2BIG` | A message to tunnel is larger than a 16-bit Command Size; or, through a GAE, the request or the command's shortest response does not fit the proxy buffer |
| `-EOPNOTSUPP` | Over MCTP, the endpoint does not have FM-API enabled; on any transport, the command, or a proxied command's 5809h, is an FM-API one and FM-API is off |
| `-EPROTO` | A hop's reply is malformed: its Response Length is more than the bytes received, or the message it counts does not agree with its own Message Payload Length or does not answer the request it carried; or a proxied response is longer than the room for it |
| `-ETIMEDOUT` | Over MCTP, no reply within the endpoint's timeout; on any transport, through a GAE, the thread still in progress at the timeout |
| `> 0` | The return code of the tunneled command, or of the Tunnel Management Command, Fabric Crawl Out, 5809h or 580Ah of any hop |

A hop's Response Length is the "Number of valid bytes in Response
Message" (CXL r4.0 Tables 7-40 and 7-116): bytes after the message it
counts, fields a later revision appends to the hop's response (Section
8.2.10), are ignored.

## What the components limit

The library does not enforce these, and leaves them to the components:

- A Multi-Headed Device "shall terminate the processing of a request that
  includes more than three layers of tunneling and return the Unsupported
  return code" (Section 7.6.7.3.1).
- Fabric Crawl Out nests at most two layers: "Components shall terminate
  the processing of a request that includes more than two layers of
  tunneling and provide an Unsupported return code" (Section 7.7.13.2).
- 5300h to any target other than a switch MLD Port, a valid LD of an MLD
  or the LD Pool CCI of a Multi-Headed Device returns Invalid Input, as
  does 5701h to a nonexistent switch port or a PID with no valid DRT
  entry.
- Only one proxy request may be outstanding per target PID; another fails
  with Invalid Input, and 5809h fails with Resources Exhausted when no
  proxy thread is free (Section 7.7.14.10).
- Each component takes requests whose Message Payload is no longer than
  its Maximum Supported Message Size, which Identify (`0001h`) gives: 256,
  512 or 1024 bytes (Table 8-216). It returns Invalid Payload Length for a
  longer one. The payload of each hop's request is the message it
  carries, 0Ch bytes of CCI message header (Table 7-16) and its payload,
  after the 4-byte header of a Tunnel Management Command (Table 7-39) or
  the 6-byte header of Fabric Crawl Out (Table 7-115): each hop adds 10h
  or 12h bytes. A command through two 5300h hops reaches the first
  component in a payload 20h bytes longer than its own.
- Over MCTP, the message on the socket, the request of the first hop and
  its reply, has at most 1024 bytes of Message Payload (DSP0234 1.0.0,
  Section 7.5). Each hop's reply adds 10h bytes to the command's: the
  4-byte header of its response (Tables 7-40 and 7-116) and 0Ch bytes of
  CCI message header. The library fails a reply on the socket with more
  than 1024 bytes of payload with `-EPROTO`; it sends a request whatever
  its size, and leaves the component to refuse it.

## API

In `src/libcxlmi.h`:

- `enum cxlmi_tunnel_hop_type`, `struct cxlmi_tunnel_hop`,
  `struct cxlmi_tunnel_info` and `CXLMI_TUNNEL_MAX_HOPS`: the path.
- `DEFINE_CXLMI_TUNNEL()`, `DEFINE_CXLMI_TUNNEL_SWITCH()`,
  `DEFINE_CXLMI_TUNNEL_MLD()`, `DEFINE_CXLMI_TUNNEL_SWITCH_MLD()` and
  `DEFINE_CXLMI_TUNNEL_MHD()`: declaring one.
- `cxlmi_tunnel_equal()`: comparing two.
- `cxlmi_endpoint_set_proxy_buffer()`, with `CXLMI_PROXY_BUFFER_RSP_OFFSET`,
  `CXLMI_PROXY_BUFFER_MIN` and `CXLMI_PROXY_BUFFER_SIZE`: the GAE proxy
  buffer. `CXLMI_GAE_PROXY_MAX_MSG` is in `cxlmi/api-types.h`.
- `cxlmi_endpoint_has_fmapi()`, `cxlmi_endpoint_enable_fmapi()` and
  `cxlmi_endpoint_disable_fmapi()`: FM-API on an endpoint.

Callers that build the tunneled messages themselves can send Fabric Crawl
Out with `cxlmi_cmd_fmapi_fabric_crawl_out()`, and drive a GAE with
`cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd()`,
`cxlmi_cmd_fmapi_get_proxy_thread_status()` and
`cxlmi_cmd_fmapi_cancel_proxy_thread()`: see [FM-API](FM-API.md).

## Testing

`tests/tunnel-tests.c` covers paths, their wrapping and the checks of their
replies, over MCTP and over the ioctl; see [Testing.md](Testing.md).
