# Event Notifications

A CXL component with an MCTP-based CCI can tell the agent that manages it,
the Fabric Manager or a BMC, that it has new events to read, without being
asked: an Event Notification (0106h, CXL 4.0 Section 8.2.10.2.8) is a
request the component sends. libcxlmi receives them for an endpoint through
a listener of its own, opened by `cxlmi_notify_enable()`, which also turns
them on in the component with Set MCTP Event Interrupt Policy (0105h,
Section 8.2.10.2.7).

This page is about how to use the listener. The calls themselves are
documented with their prototypes in `src/libcxlmi.h`.

## Table of Contents

1. [What the component sends](#what-the-component-sends)
2. [The calls](#the-calls)
3. [What the caller must do](#what-the-caller-must-do)
4. [An example](#an-example)
5. [The handler](#the-handler)
6. [Threads and the fd](#threads-and-the-fd)
7. [Requirements and errors](#requirements-and-errors)
8. [What cannot be done](#what-cannot-be-done)
9. [Testing](#testing)

## What the component sends

Get MCTP Event Interrupt Policy (0104h, Section 8.2.10.2.6) and Set MCTP
Event Interrupt Policy (0105h) carry one 2-byte bitmask (Table 8-236), and
an Event Notification carries the same bits (Table 8-237). They are named
by `enum cxlmi_event_notify`:

| Bit       | Name                           | Meaning                                      |
| :-------- | :----------------------------- | :------------------------------------------- |
| 0         | `CXLMI_EVENT_NOTIFY_INFO`      | Informational Event Log has new records      |
| 1         | `CXLMI_EVENT_NOTIFY_WARN`      | Warning Event Log has new records            |
| 2         | `CXLMI_EVENT_NOTIFY_FAIL`      | Failure Event Log has new records            |
| 3         | `CXLMI_EVENT_NOTIFY_FATAL`     | Fatal Event Log has new records              |
| 4         | `CXLMI_EVENT_NOTIFY_DCD`       | Dynamic Capacity Event Log has new records   |
| 14:5      |                                | Reserved                                     |
| 15        | `CXLMI_EVENT_NOTIFY_BG_OP`     | A Background Operation completed             |

`CXLMI_EVENT_NOTIFY_DEFINED` is all the defined bits.

What the CXL 4.0 text says about them, and what follows for a caller:

- The component sends its notifications to "the agent that issued the Set
  MCTP Event Interrupt Policy request": it "may capture the address of the
  requesting component in a transport-specific way" (Sections 8.2.10.2.7,
  8.2.10.2.8). Over MCTP, that is the address the 0105h came from, so the
  listener must be open before the 0105h is sent, which
  `cxlmi_notify_enable()` does.
- A notification names no record, and no component: "An Event Record is not
  sent with the Event Notification message" (Section 7.6.6.4). Which
  endpoint sent it is known only from the MCTP address it came from, and so
  from the listener that got it.
- Notifications are only sent "for events that occur after this command is
  received" (Section 8.2.10.2.7): what is in the logs already is not
  notified.
- For each log, a notification is sent when the log goes from no entries to
  some, and no more until it is empty again. After clearing a log, Get Event
  Records "should be used to confirm that all entries have been cleared from
  the log to ensure that the notification trigger has been re-armed"
  (Sections 8.2.10.2.6, 8.2.10.2.8). The completion of every Background
  Operation is notified.
- "The recipient of this message may optionally acknowledge a notification
  by returning a response" (Section 8.2.10.2.8). A component may send an
  unacknowledged one again, with a new tag: "New Message Tags shall be used
  every time that a request is retransmitted" (Section 9.20.2), so the same
  notification can arrive twice and cannot be told from a new one.
  Components "should immediately terminate the retransmission" of what was
  not acknowledged when its log is disabled (Section 8.2.10.2.7).
- The CXL 4.0 text does not say how long a component waits for the
  response to its notification. The CCI command timeout is 2 seconds, and
  "In the event of a command timeout, the requester may retransmit the
  request" (Section 9.20.2): so a component may send it again after about
  2 seconds.
- 0104h to 0106h are prohibited on mailboxes, optional on the MCTP-based
  CCIs of devices and switches, mandatory on a GFD's FM interface and
  prohibited on its host interface (Table 8-215). A device or switch may
  not support them, and then answers Unsupported.

## The calls

```c
int cxlmi_notify_enable(struct cxlmi_endpoint *ep,
			const struct cxlmi_notify_config *cfg);
int cxlmi_notify_get_fd(struct cxlmi_endpoint *ep);
int cxlmi_notify_process(struct cxlmi_endpoint *ep, void *userdata);
int cxlmi_notify_disable(struct cxlmi_endpoint *ep);
int cxlmi_notify_get_enabled(struct cxlmi_endpoint *ep, uint16_t *events);
```

- `cxlmi_notify_enable()` opens the endpoint's listener, then sends 0105h
  with `cfg->events`, as given: it does not add to what the component has
  already. To add bits, read them first with `cxlmi_notify_get_enabled()`.
  If the 0105h fails, the listener is closed again, and the return code
  (`> 0`), or a negative errno, is returned. Called again, it keeps the
  listener and sends a new 0105h; the flags must then be the same, and the
  listener is kept as it is, also if FM-API was disabled on the endpoint
  since.
- `cxlmi_notify_get_fd()` gives an fd to poll for `POLLIN`, an epoll fd
  whatever the listener has in it.
- `cxlmi_notify_process()` takes what came, without waiting, up to 32
  messages, acknowledges each notification, and calls the handler with it.
  It returns how many it delivered. A 0106h whose payload is longer than
  its 2-byte Event carries fields a later revision appends (CXL r4.0
  Section 8.2.10): it is taken whole, up to the 1024 bytes of Message
  Payload a CXL message over MCTP has at most (DSP0234 and DSP0281 1.0.0,
  Section 7.5), and the handler gets all of it. Anything that is not a
  well-formed 0106h request from the endpoint is dropped, unanswered, and
  counts towards the 32: a longer message, and one whose MCTP message type
  is not that of its listener, 08h or 07h, as one with the Integrity Check
  bit set (88h, 87h), which the kernel gives the listener, and which a CXL
  message over MCTP "shall set ... to 0b" (Section 7.4.1). A failed receive returns its negative errno, unless a
  notification was delivered before it: then the count is returned, and an
  error that lasts comes with the next call.
- `cxlmi_notify_disable()` reads the bits with 0104h, clears this
  listener's with 0105h, and closes the listener.
- `cxlmi_notify_get_enabled()` is 0104h, and needs no listener.

The listener for an MCTP endpoint is an `AF_MCTP` socket per MCTP message
type, connected to the endpoint's network and EID, so that the kernel gives
it that endpoint's requests and no others, ahead of any other socket bound
to the type. Type 08h (CXL CCI) is always listened on. The CXL 4.0 text does
not say which MCTP message type a component sends its Event Notifications
on; to listen on type 07h (CXL FM-API) too, on an endpoint with FM-API, set
`CXLMI_NOTIFY_FMAPI_TYPE` in `cfg->flags`.

`cxlmi_close()` and `cxlmi_free_ctx()` close the listener without telling
the component, which goes on notifying: the kernel drops what it sends. Call
`cxlmi_notify_disable()` first to stop it.

## What the caller must do

1. Call `cxlmi_notify_enable()`.
2. Read every enabled log once, until it is empty: what was in it before
   the 0105h is not notified, and a log that is not empty is not notified
   again.
3. Poll the fd from `cxlmi_notify_get_fd()`, and call
   `cxlmi_notify_process()` when it is readable.
4. In the handler, look at `n->events`:
   - for bits 0 to 4, Get Event Records (0100h) and Clear Event Records
     (0101h) on that log, until Get Event Records returns none. That re-arms
     the log's notification;
   - for bit 15, Background Operation Status (0002h).
5. Read the logs on a timer as well. A notification can be lost, as the
   component need not send it again, and the listener's socket can fill up.
6. Expect duplicates, and notifications of logs that turn out to be empty.

## An example

```c
#include <poll.h>

static void on_notification(struct cxlmi_endpoint *ep,
			    const struct cxlmi_notification *n, void *userdata)
{
	int log;

	(void)userdata;
	for (log = 0; log <= 4; log++) {
		if (!(n->events & (1 << log)))
			continue;
		/*
		 * Get Event Records with event_log = log, handle and clear
		 * them, until none are left
		 */
	}
	if (n->events & CXLMI_EVENT_NOTIFY_BG_OP) {
		struct cxlmi_cmd_bg_op_status_rsp rsp;

		cxlmi_cmd_bg_op_status(ep, NULL, &rsp);
	}
}

static int watch(struct cxlmi_endpoint *ep)
{
	struct cxlmi_notify_config cfg = {
		.size = sizeof(cfg),
		.events = CXLMI_EVENT_NOTIFY_INFO | CXLMI_EVENT_NOTIFY_WARN |
			  CXLMI_EVENT_NOTIFY_FAIL | CXLMI_EVENT_NOTIFY_FATAL |
			  CXLMI_EVENT_NOTIFY_BG_OP,
		.handler = on_notification,
	};
	struct pollfd pfd = { .events = POLLIN };
	int rc;

	rc = cxlmi_notify_enable(ep, &cfg);
	if (rc)
		return rc;
	/* read every enabled log once here */

	pfd.fd = cxlmi_notify_get_fd(ep);
	for (;;) {
		if (poll(&pfd, 1, 60 * 1000) < 0)
			break;
		if (pfd.revents & POLLIN)
			cxlmi_notify_process(ep, NULL);
		/* and, every so often, read the logs anyway */
	}
	return cxlmi_notify_disable(ep);
}
```

## The handler

```c
typedef void (*cxlmi_notify_handler_t)(struct cxlmi_endpoint *ep,
				       const struct cxlmi_notification *n,
				       void *userdata);
```

`n` is valid only while the handler runs. `n->events` is the notification's
bitmask in host order, with any reserved bits as received; `n->payload` and
`n->payload_len` are the whole payload, 2 bytes, or more from a component
that appends fields (Section 8.2.10). `userdata` is what
`cxlmi_notify_process()` was given. The application's state for `ep` itself
is better kept with `cxlmi_endpoint_set_userdata()`, and found in the
handler with `cxlmi_endpoint_get_userdata(ep)`; `cxlmi_endpoint_desc(ep)`
names it in a log. Neither sends anything, and both may be called from
the handler.

The notification is acknowledged before the handler is called, and the
handler returns nothing. The handler is where the logs get read and cleared,
and each command can take up to the endpoint's timeout: an acknowledgment
sent after it would often come more than 2 seconds after the notification,
when a component may have sent it again (see above), with a new tag, which
cannot be told from a new notification. The acknowledgment clears
nothing, and a component need not send again what is not acknowledged, so
there is nothing to gain by holding it back.

In the handler, any command can be sent, to any endpoint, `ep` included;
`cxlmi_notify_get_enabled()` and `cxlmi_notify_get_fd()` can be called,
endpoints opened, and other endpoints' notifications enabled, processed or
disabled. `cxlmi_notify_process()`, `cxlmi_notify_enable()` and
`cxlmi_notify_disable()` on `ep` itself fail with `-EBUSY`. `cxlmi_free_ctx()`
must not be called from the handler, nor `cxlmi_close()` of `ep` or of any
other endpoint whose `cxlmi_notify_process()` is running (one whose handler
called, directly or not, the `cxlmi_notify_process()` that called this
handler): they cannot report an error. A notification that comes while the handler runs
waits in the listener, for this `cxlmi_notify_process()` call or the next.

## Threads and the fd

libcxlmi takes no locks of its own.

- Calls that send commands on an endpoint must not run at the same time:
  `cxlmi_cmd_*()`, `cxlmi_notify_enable()`, `cxlmi_notify_disable()` and
  `cxlmi_notify_get_enabled()`.
- `cxlmi_notify_process()` uses only the listener, and may run in one
  thread while another sends commands on the endpoint; the commands its
  handler sends are under the rule above. Take a lock around them in the
  handler, not around `cxlmi_notify_process()`.
- `cxlmi_notify_process()`, `cxlmi_notify_enable()`,
  `cxlmi_notify_disable()` and `cxlmi_close()` on one endpoint must not run
  at the same time.
- `cxlmi_open*()`, `cxlmi_scan*()`, `cxlmi_close()` and `cxlmi_free_ctx()`
  must not run at the same time as anything else on the context.

The fd is valid from a successful enable until disable, `cxlmi_close()` or
`cxlmi_free_ctx()`: take it out of any epoll set, and stop polling it,
first. After a disable, enabling again may give another number. It is
close-on-exec, and must not be used in a forked child.

## Requirements and errors

On an MCTP endpoint, the listener needs:

- Linux 6.17 or later, which has `connect()` on `AF_MCTP` sockets. Before
  it, `cxlmi_notify_enable()` returns `-EOPNOTSUPP`, having sent nothing.
  The same is returned for an ioctl endpoint; `cxlmi_endpoint_get_transport()`
  tells the two apart.
- `CAP_NET_BIND_SERVICE`, else `-EACCES`. Sending the acknowledgment, as
  every command, needs `CAP_NET_RAW`.
- No other listener to the same endpoint on the same network and MCTP
  type, in this process or another, else `-EADDRINUSE`: the component sends
  to one agent only.

`cxlmi_notify_enable()` also returns `-EINVAL` for a bad `cfg` (no
handler, no events, reserved event bits, unknown flags, or
`CXLMI_NOTIFY_FMAPI_TYPE` on an endpoint without FM-API, or other flags than
the listener has, or a `cfg->size` smaller than that of the first release),
`-E2BIG` for a `cfg` larger than this library knows with nonzero bytes past
the end it knows, `-EBUSY` from the handler,
`-EAFNOSUPPORT` without `AF_MCTP`, `-ENOMEM` or `-EMFILE`; or the 0105h's
own return code or negative errno.

## What cannot be done

- **ioctl endpoints**: 0104h to 0106h are prohibited on mailboxes (Table
  8-215), and the kernel's mailbox has no way to deliver a request from a
  component. `cxlmi_notify_enable()` and `cxlmi_notify_get_enabled()`
  return `-EOPNOTSUPP`.
- **Through a tunnel**: 0104h and 0105h are always sent to the endpoint
  itself. Behind a switch's Tunnel Management Command (5300h), the requester
  the component would capture is the switch, and the CXL text defines no
  way for its notifications to come back.
- **Notifications from an address with no endpoint enabled**: the listener
  takes only its endpoint's. In a PBR fabric, the FM's PID is used to
  direct transactions to it, "such as Event Notifications generated by
  components owned by the FM" (Section 7.7.6.5); the CXL text does not say
  what MCTP address such a notification comes from.
- **GFD Enhanced Event Notification (0107h)**, a request a G-FAM Device
  sends to the FM (Section 8.2.10.2.9), is not delivered: the listener
  takes only 0106h. The CXL text does not say how it reaches an FM attached
  out of band, and the Fabric Crawl Out that reaches a GFD carries the FM's
  requests to it, not its requests back. GFD to GAE Enhanced Event
  Notification (0108h) is not a CCI request at all: a GAE writes it to the
  GAM Buffer in host memory (Section 7.7.2.7), which a host reads with Get
  GAM Buffer (`cxlmi_cmd_get_gam_buffer()`).

## Testing

`cxlmi_mock_inject_request()` and `cxlmi_mock_get_last_ack()`, in
`cxlmi/mock.h`, give a mock endpoint a listener of its own, into which a
test puts requests as a component would send them, and see the
acknowledgment it sent. The mock endpoint stands for an MCTP one: what
`cxlmi_notify_process()` takes from it, and drops, is what it takes and
drops on an MCTP listener, a message with more than 1024 bytes of Message
Payload too. `tests/mock-tests.c` covers the calls that way,
`tests/notify-tests.c` the `AF_MCTP` socket calls against a fake transport,
and `tests/mctp-notify-tests.c` delivery over the kernel's own sockets; see
[Testing.md](Testing.md#no-mctptransport-layer-testing).
