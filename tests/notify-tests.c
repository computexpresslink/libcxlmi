// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Tests of the Event Notification listener of an MCTP endpoint, against
 * the fake AF_MCTP sockets of fake-transport.c: which sockets it opens,
 * with which addresses and in which order, how it fails, what it takes
 * from them and where it sends acknowledgments. The kernel's side of it,
 * and delivery between two real MCTP interfaces, is in
 * mctp-notify-tests.c.
 */
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/socket.h>

#include <libcxlmi.h>

#include "fake-transport.h"

#define NET	1
#define EID	11

static int checks, failures;

static void check(bool ok, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void check(bool ok, const char *fmt, ...)
{
	va_list ap;

	checks++;
	if (ok)
		return;
	failures++;
	printf("FAIL: ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

/* what the handler saw */
static struct {
	unsigned int calls;
	struct cxlmi_endpoint *ep;
	struct cxlmi_notification n;
	uint8_t last;		/* the last byte of its payload */
	int acks;		/* fake.ack_hits as it was called */
} seen;

static void handler(struct cxlmi_endpoint *ep,
		    const struct cxlmi_notification *n, void *userdata)
{
	(void)userdata;
	seen.calls++;
	seen.ep = ep;
	seen.n = *n;
	seen.last = n->payload_len ?
		((const uint8_t *)n->payload)[n->payload_len - 1] : 0;
	seen.acks = fake.ack_hits;
}

static int enable(struct cxlmi_endpoint *ep, uint32_t flags, uint16_t events)
{
	struct cxlmi_notify_config cfg = {
		.size = sizeof(cfg),
		.flags = flags,
		.events = events,
		.handler = handler,
	};

	return cxlmi_notify_enable(ep, &cfg);
}

static int open_fds(void)
{
	struct dirent *d;
	DIR *dir;
	int n = 0;

	dir = opendir("/proc/self/fd");
	if (!dir)
		return -1;
	while ((d = readdir(dir)))
		n += d->d_name[0] != '.';
	closedir(dir);
	return n;
}

/* an Event Notification request: CXL r4.0 Table 7-16, Table 8-237 */
static size_t note(uint8_t *m, uint8_t cci_tag, uint16_t events)
{
	memset(m, 0, 14);
	m[1] = cci_tag;
	m[3] = 0x06;
	m[4] = 0x01;
	m[5] = 2;
	m[12] = events & 0xff;
	m[13] = events >> 8;
	return 14;
}

static struct cxlmi_ctx *new_ctx(void)
{
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_CRIT);

	if (!ctx) {
		perror("cxlmi_new_ctx");
		exit(1);
	}
	/* nothing to probe: send nothing until a test asks */
	cxlmi_set_probe_enabled(ctx, false);
	return ctx;
}

static struct cxlmi_endpoint *open_mctp(struct cxlmi_ctx *ctx,
					unsigned int net, uint8_t eid)
{
	struct cxlmi_endpoint *ep = cxlmi_open_mctp(ctx, net, eid);

	if (!ep) {
		printf("FAIL: cannot open fake MCTP endpoint %u:%u\n", net, eid);
		exit(1);
	}
	return ep;
}

/* the reply to 0105h, and to 0104h: the policy, Table 8-236 */
static const uint8_t policy[2] = { 0x1f, 0x80 };

static void reset(void)
{
	fake_reset();
	fake.inner_pl = policy;
	fake.inner_pl_len = sizeof(policy);
	memset(&seen, 0, sizeof(seen));
}

/*
 * The listener is connect()ed to the endpoint, with tag 0, and bound to
 * any local address on its network, before 0105h goes out on the command
 * socket; with the flag, a second one for type 07h.
 */
static void test_addresses(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	struct cxlmi_endpoint *fm = open_mctp(ctx, NET, 12);
	struct cxlmi_endpoint *any = open_mctp(ctx, 0, 13);
	int rc, fd;

	reset();
	rc = enable(ep, 0, 0x000f);
	check(rc == 0, "enable: %d", rc);
	check(!strcmp(fake.trace,
		      "socket(dgram,nonblock,cloexec) connect(1,11,8,0) bind(1,255,8) send(0105) "),
	      "enable: %s", fake.trace);
	fd = cxlmi_notify_get_fd(ep);
	check(fd >= 0, "get_fd: %d", fd);

	/* the command socket still answers commands */
	reset();
	fake.inner_pl = NULL;
	fake.inner_pl_len = 18;
	rc = cxlmi_cmd_identify(ep, NULL, &(struct cxlmi_cmd_identify_rsp){ 0 });
	check(rc == 0, "Identify with the listener open: %d", rc);

	check(cxlmi_endpoint_enable_fmapi(fm) == 0, "FM-API on");
	reset();
	rc = enable(fm, CXLMI_NOTIFY_FMAPI_TYPE, 0x000f);
	check(rc == 0, "enable, with 07h: %d", rc);
	check(!strcmp(fake.trace,
		      "socket(dgram,nonblock,cloexec) connect(1,12,8,0) bind(1,255,8) "
		      "socket(dgram,nonblock,cloexec) connect(1,12,7,0) bind(1,255,7) "
		      "send(0105) "),
	      "enable, with 07h: %s", fake.trace);

	/* net 0, MCTP_NET_ANY: the kernel takes it for the default net */
	reset();
	rc = enable(any, 0, 0x000f);
	check(rc == 0, "enable, net 0: %d", rc);
	check(!strcmp(fake.trace,
		      "socket(dgram,nonblock,cloexec) connect(0,13,8,0) bind(0,255,8) send(0105) "),
	      "enable, net 0: %s", fake.trace);

	cxlmi_free_ctx(ctx);
}

/*
 * A connect() or bind() that fails (on Linux before 6.17, connect() is
 * EOPNOTSUPP) fails enable with its negative errno, with nothing sent and
 * no fd left open, also when only the second listener fails.
 */
static void test_listen_errors(void)
{
	static const struct {
		const char *what;
		int connect_errno, bind_errno, bind_nth;
		uint32_t flags;
		const char *trace;
	} cases[] = {
		{ "connect EOPNOTSUPP (Linux < 6.17)", EOPNOTSUPP, 0, 0, 0,
		  "socket(dgram,nonblock,cloexec) connect(1,11,8,0) " },
		{ "bind EACCES", 0, EACCES, 0, 0,
		  "socket(dgram,nonblock,cloexec) connect(1,11,8,0) bind(1,255,8) " },
		{ "bind EADDRINUSE", 0, EADDRINUSE, 0, 0,
		  "socket(dgram,nonblock,cloexec) connect(1,11,8,0) bind(1,255,8) " },
		{ "bind of 07h EADDRINUSE", 0, EADDRINUSE, 2,
		  CXLMI_NOTIFY_FMAPI_TYPE,
		  "socket(dgram,nonblock,cloexec) connect(1,11,8,0) bind(1,255,8) "
		  "socket(dgram,nonblock,cloexec) connect(1,11,7,0) bind(1,255,7) " },
	};
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	unsigned int i;
	int before, rc;

	cxlmi_endpoint_enable_fmapi(ep);
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		reset();
		fake.connect_errno = cases[i].connect_errno;
		fake.bind_errno = cases[i].bind_errno;
		fake.bind_nth = cases[i].bind_nth;
		before = open_fds();
		rc = enable(ep, cases[i].flags, 0x000f);
		check(rc == -(cases[i].connect_errno ?: cases[i].bind_errno),
		      "%s: %d", cases[i].what, rc);
		check(!strcmp(fake.trace, cases[i].trace),
		      "%s, nothing sent: %s", cases[i].what, fake.trace);
		check(open_fds() == before, "%s: %d fds open, %d before",
		      cases[i].what, open_fds(), before);
		check(cxlmi_notify_get_fd(ep) == -EINVAL, "%s: no fd",
		      cases[i].what);
	}

	/* and then it works */
	reset();
	rc = enable(ep, 0, 0x000f);
	check(rc == 0, "enable after the failures: %d", rc);
	cxlmi_free_ctx(ctx);
}

/*
 * A notification from the endpoint is acknowledged, to where it came from
 * with Tag Owner clear, before the handler runs; and delivered.
 */
static void test_ack(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	struct pollfd pfd = { .events = POLLIN };
	uint8_t m[14];
	int rc;

	reset();
	cxlmi_endpoint_enable_fmapi(ep);
	check(enable(ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x801f) == 0, "enable");
	pfd.fd = cxlmi_notify_get_fd(ep);
	check(poll(&pfd, 1, 0) == 0, "nothing pending");

	reset();
	check(!fake_notify(NET, EID, 8, 0x08 | 3, m, note(m, 0x42, 0x8011)),
	      "notify");
	check(poll(&pfd, 1, 0) == 1, "POLLIN");
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == 1, "process: %d", rc);
	check(seen.calls == 1 && seen.ep == ep, "handler: %u calls", seen.calls);
	check(seen.n.opcode == 0x0106 && seen.n.events == 0x8011 &&
	      seen.n.mctp_type == 8 && seen.n.payload_len == 2,
	      "notification: %04x %04x %u %zu", seen.n.opcode, seen.n.events,
	      seen.n.mctp_type, seen.n.payload_len);
	check(seen.acks == 1, "acked before the handler: %d", seen.acks);
	check(fake.ack_hits == 1, "one ack: %d", fake.ack_hits);
	check(fake.ack_addr.set && fake.ack_addr.net == NET &&
	      fake.ack_addr.eid == EID && fake.ack_addr.type == 8 &&
	      fake.ack_addr.tag == 3,
	      "ack to %u:%u type %u tag %u", fake.ack_addr.net,
	      fake.ack_addr.eid, fake.ack_addr.type, fake.ack_addr.tag);
	check(fake.ack_flags & MSG_DONTWAIT, "ack does not block");
	check(fake.ack_len == 12 && fake.ack[0] == 1 && fake.ack[1] == 0x42 &&
	      fake.ack[3] == 0x06 && fake.ack[4] == 0x01 && !fake.ack[5] &&
	      !fake.ack[6] && !fake.ack[7] && !fake.ack[8] && !fake.ack[9] &&
	      !fake.ack[10] && !fake.ack[11],
	      "the ack, %zu bytes", fake.ack_len);
	check(!strcmp(fake.trace, "ack "), "only the ack sent: %s", fake.trace);
	check(poll(&pfd, 1, 0) == 0, "nothing pending after");

	/* on type 07h, acked on 07h */
	reset();
	check(!fake_notify(NET, EID, 7, 0x08 | 5, m, note(m, 0x43, 0x0001)),
	      "notify on 07h");
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == 1 && seen.n.mctp_type == 7,
	      "07h: %d, type %u", rc, seen.n.mctp_type);
	check(fake.ack_addr.type == 7 && fake.ack_addr.tag == 5,
	      "07h ack: type %u tag %u", fake.ack_addr.type, fake.ack_addr.tag);

	/* a failed ack is logged, and the notification delivered */
	reset();
	fake.ack_errno = EAGAIN;
	check(!fake_notify(NET, EID, 8, 0x08 | 1, m, note(m, 0x44, 0x0002)),
	      "notify");
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == 1 && seen.calls == 1 && seen.n.events == 0x0002,
	      "ack failed: %d, %u calls", rc, seen.calls);
	check(fake.ack_hits == 1, "the ack was tried: %d", fake.ack_hits);

	cxlmi_free_ctx(ctx);
}

/*
 * What does not come from the endpoint, as a request, is dropped. The
 * kernel gives a connect()ed socket nothing else: this is defensive.
 */
static void test_other_senders(void)
{
	static const struct {
		const char *what;
		unsigned int net;
		uint8_t eid, tag;
	} cases[] = {
		{ "another EID", NET, EID + 1, 0x08 },
		{ "another network", NET + 1, EID, 0x08 },
		{ "Tag Owner clear", NET, EID, 0x00 },
	};
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	unsigned int i;
	uint8_t m[14];
	int rc;

	reset();
	check(enable(ep, 0, 0x000f) == 0, "enable");
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		reset();
		check(!fake_notify(cases[i].net, cases[i].eid, 8, cases[i].tag,
				   m, note(m, 0x50, 0x0001)), "notify");
		rc = cxlmi_notify_process(ep, NULL);
		check(rc == 0 && !seen.calls && !fake.ack_hits,
		      "%s: %d, %u calls, %d acks", cases[i].what, rc,
		      seen.calls, fake.ack_hits);
	}
	cxlmi_free_ctx(ctx);
}

/* a 0106h of @len bytes in @m, its Payload Length set to match */
static size_t long_note(uint8_t *m, size_t len, uint8_t cci_tag)
{
	size_t pl_len = len - 12;

	memset(m, 0xee, len);
	note(m, cci_tag, 0x0001);
	m[5] = pl_len & 0xff;
	m[6] = (pl_len >> 8) & 0xff;
	m[7] = (pl_len >> 16) & 0x1f;
	return len;
}

/*
 * A notification longer than 0106h's 2 bytes of payload carries fields a
 * later revision appends (CXL r4.0 Section 8.2.10): it is taken whole, and
 * acknowledged, up to the 1024 bytes of Message Payload a CXL message over
 * MCTP has at most (DSP0234 and DSP0281 1.0.0, Section 7.5). A longer one
 * is not a CXL message: it is dropped, unanswered, on either listener, as
 * is one longer than the listener's buffer, of which recvfrom() with
 * MSG_TRUNC gives the whole length. The next one is taken.
 */
static void test_long(void)
{
	static uint8_t m[65536 + 1];
	static const size_t sizes[] = {
		12 + 3, 12 + 1023, 12 + 1024,		/* taken */
		12 + 1025, 5000, 65535, 65536, 65537,	/* dropped */
	};
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	uint8_t type;
	size_t i, len;
	int rc, ok;

	reset();
	cxlmi_endpoint_enable_fmapi(ep);
	check(enable(ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x000f) == 0, "enable");
	for (type = 7; type <= 8; type++) {
		for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
			len = sizes[i];
			ok = len <= 12 + 1024;
			reset();
			check(!fake_notify(NET, EID, type, 0x08 | 1, m,
					   long_note(m, len, 0x5f)), "notify");
			rc = cxlmi_notify_process(ep, NULL);
			if (ok)
				check(rc == 1 && seen.calls == 1 &&
				      fake.ack_hits == 1 &&
				      seen.n.events == 0x0001 &&
				      seen.n.mctp_type == type &&
				      seen.n.payload_len == len - 12 &&
				      seen.last == 0xee,
				      "type %02xh, %zu bytes of payload: %d, %u calls (payload_len %zu), %d acks",
				      type, len - 12, rc, seen.calls,
				      seen.n.payload_len, fake.ack_hits);
			else
				check(rc == 0 && !seen.calls && !fake.ack_hits,
				      "type %02xh, %zu bytes of payload: %d, %u calls, %d acks",
				      type, len - 12, rc, seen.calls,
				      fake.ack_hits);
		}
	}

	/* and the next one is taken */
	reset();
	check(!fake_notify(NET, EID, 8, 0x08 | 3, m, note(m, 0x61, 0x0002)),
	      "notify");
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == 1 && seen.calls == 1 && seen.n.events == 0x0002,
	      "after it: %d, %u calls", rc, seen.calls);
	cxlmi_free_ctx(ctx);
}

/*
 * DSP0234 and DSP0281 1.0.0, Section 7.4.1: a CXL message over MCTP "shall
 * set the Integrity Check (IC) bit to 0b". The kernel gives a socket bound
 * to type 07h or 08h a message whose type byte is 87h or 88h, and gives
 * that byte back: such a message is not a CXL message. It is dropped,
 * unanswered, and an acknowledgment with the IC bit set never sent. The
 * next one is taken.
 */
static void test_integrity_check(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	uint8_t m[14], type;
	int rc;

	reset();
	cxlmi_endpoint_enable_fmapi(ep);
	check(enable(ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x000f) == 0, "enable");
	for (type = 7; type <= 8; type++) {
		reset();
		check(!fake_notify(NET, EID, type | 0x80, 0x08 | 2, m,
				   note(m, 0x60, 0x0001)), "notify");
		rc = cxlmi_notify_process(ep, NULL);
		check(rc == 0 && !seen.calls && !fake.ack_hits,
		      "type %02xh: %d, %u calls, %d acks (type %02xh)",
		      type | 0x80, rc, seen.calls, fake.ack_hits,
		      fake.ack_addr.type);

		reset();
		check(!fake_notify(NET, EID, type, 0x08 | 3, m,
				   note(m, 0x61, 0x0002)), "notify");
		rc = cxlmi_notify_process(ep, NULL);
		check(rc == 1 && seen.calls == 1 && seen.n.mctp_type == type &&
		      fake.ack_hits == 1 && fake.ack_addr.type == type,
		      "type %02xh after it: %d, %u calls, ack type %02xh",
		      type, rc, seen.calls, fake.ack_addr.type);
	}
	cxlmi_free_ctx(ctx);
}

/*
 * A receive that fails, other than with EAGAIN, fails process with its
 * negative errno; unless a notification was delivered first, and then that count
 * is returned
 */
static void test_recv_error(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	uint8_t m[14];
	int rc;

	reset();
	check(enable(ep, 0, 0x000f) == 0, "enable");

	reset();
	check(!fake_notify(NET, EID, 8, 0x08 | 1, m, note(m, 0x70, 0x0001)),
	      "notify");
	fake.recv_errno = EIO;
	/* the value the library looks for itself: it is not read */
	errno = EAGAIN;
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == -EIO && !seen.calls,
	      "EIO: %d, %u calls", rc, seen.calls);

	/* the one pending is still there; the receive after it fails */
	reset();
	fake.recv_errno = EIO;
	fake.recv_nth = 2;
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == 1 && seen.calls == 1 && fake.ack_hits == 1,
	      "EIO after one: %d, %u calls, %d acks", rc, seen.calls,
	      fake.ack_hits);

	reset();
	rc = cxlmi_notify_process(ep, NULL);
	check(rc == 0 && !seen.calls, "nothing left: %d", rc);
	cxlmi_free_ctx(ctx);
}

/* Disable: 0104h, 0105h, and the listener closed */
static void test_disable(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	int at_open = open_fds();
	struct cxlmi_endpoint *ep = open_mctp(ctx, NET, EID);
	int before, rc;

	before = open_fds();
	reset();
	check(enable(ep, 0, 0x000f) == 0, "enable");
	check(open_fds() > before, "the listener is open");
	reset();
	rc = cxlmi_notify_disable(ep);
	check(rc == 0, "disable: %d", rc);
	check(!strcmp(fake.trace, "send(0104) send(0105) "),
	      "disable: %s", fake.trace);
	check(open_fds() == before, "%d fds open, %d before", open_fds(),
	      before);
	check(cxlmi_notify_get_fd(ep) == -EINVAL, "no fd");

	/* close sends nothing, and closes the listener with the endpoint */
	reset();
	check(enable(ep, 0, 0x000f) == 0, "enable");
	reset();
	cxlmi_close(ep);
	check(!fake.trace[0], "close: %s", fake.trace);
	check(open_fds() == at_open, "close: %d fds open, %d before open",
	      open_fds(), at_open);
	cxlmi_free_ctx(ctx);
}

/* ioctl endpoints: refused, nothing sent */
static void test_ioctl(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep = cxlmi_open(ctx, "fake0");
	uint16_t events;
	int hits, rc;

	if (!ep) {
		check(false, "cannot open the fake ioctl endpoint");
		cxlmi_free_ctx(ctx);
		return;
	}
	reset();
	hits = fake.ioctl_hits;
	rc = enable(ep, 0, 0x000f);
	check(rc == -EOPNOTSUPP, "enable: %d", rc);
	rc = cxlmi_notify_get_enabled(ep, &events);
	check(rc == -EOPNOTSUPP, "get_enabled: %d", rc);
	check(fake.ioctl_hits == hits, "nothing sent: %d ioctls",
	      fake.ioctl_hits - hits);
	check(!fake.trace[0], "no socket: %s", fake.trace);
	check(cxlmi_endpoint_get_mctp_addr(ep, NULL, NULL) == -EINVAL,
	      "told apart from an MCTP endpoint");
	cxlmi_free_ctx(ctx);
}

int main(void)
{
	fake_reset();

	test_addresses();
	test_listen_errors();
	test_ack();
	test_other_senders();
	test_long();
	test_integrity_check();
	test_recv_error();
	test_disable();
	test_ioctl();

	check(fake.connect_hits && fake.bind_hits,
	      "interposition: connect %d, bind %d hits", fake.connect_hits,
	      fake.bind_hits);

	printf("%d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
