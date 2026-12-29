// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Tests of Event Notifications over the kernel's real AF_MCTP sockets.
 *
 * Delivery cannot be tested over the loopback device: everything sent on a
 * device has its one address as source, so a component there would send
 * from the address the library sends to, and the endpoint's listener would
 * take the library's own requests to it. Two MCTP interfaces are needed,
 * wired to each other. The test makes two TUN devices in its own network
 * namespace, which the kernel's MCTP stack takes as MCTP interfaces, and
 * a child process carries every packet from one to the other:
 *
 *   mctptun (the host, "FM"):  MCTP net 1, EID 9, route to EID 8
 *   mctptun (the component):   MCTP net 2, EID 8, route to EID 9
 *
 * (A pty pair with the MCTP serial line discipline on both ends does not
 * do: mctp-serial sends a packet a chunk at a time, each after the tty's
 * write wakeup, and a pty only sends that to its writer when the reader's
 * line discipline unthrottles, which the MCTP one never does. The first
 * chunk goes, and the interface stalls.)
 *
 * A responder, in another child process, binds the CXL types on net 2 and
 * answers the library's commands; on request, it sends Event Notifications
 * to the host, and reports what it sees.
 *
 * This needs Linux 6.17 or later (connect() on AF_MCTP), CONFIG_MCTP,
 * CONFIG_TUN and root. Exits with 77 (skipped) without them, having changed
 * nothing outside its namespace. A kernel's connect() is probed first, and
 * needs no privilege.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE	/* CLONE_NEWNET, setns(), when not built by meson */
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <linux/mctp.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <libcxlmi.h>

/*
 * The room given for a list the request cannot limit: the caller's to
 * choose, and no limit of the library or of the specification
 */
#define MAX_SUPPORTED_EVENT_RECORDS 20

#ifndef AF_MCTP
#define AF_MCTP 45
#endif
#ifndef ETH_P_MCTP
#define ETH_P_MCTP 0x00fa
#endif

#define MCTP_TYPE_CXL_FMAPI	0x7
#define MCTP_TYPE_CXL_CCI	0x8

#define SKIP		77

#define HOST_NET	1	/* the kernel's default MCTP network */
#define HOST_EID	9
#define COMP_NET	2
#define COMP_EID	8

#define WAIT_MS		2000	/* for what should come */
#define QUIET_MS	300	/* for what should not */

static int failures, checks;

#define CHECK(cond, fmt, ...) do {					\
	checks++;							\
	if (!(cond)) {							\
		failures++;						\
		printf("FAIL %s: " fmt "\n", __func__, ##__VA_ARGS__);	\
	}								\
} while (0)

static void __attribute__((noreturn)) die(const char *what)
{
	fprintf(stderr, "mctp-notify-tests: %s: %s\n", what, strerror(errno));
	exit(1);
}

static void __attribute__((noreturn)) skip(const char *why)
{
	fprintf(stderr, "mctp-notify-tests: %s, skipping\n", why);
	exit(SKIP);
}

static void report(const char *test, int before)
{
	printf("%s %s\n", failures == before ? "ok  " : "FAIL", test);
}

/* CCI messages: CXL r4.0 Table 7-16 */

struct cci_msg {
	uint8_t category;
	uint8_t tag;
	uint8_t rsv1;
	uint8_t command;
	uint8_t command_set;
	uint8_t pl_length[3];
	uint8_t return_code[2];
	uint8_t vendor_ext_status[2];
	uint8_t payload[];
} __attribute__((packed));

static size_t mk_msg(uint8_t *buf, uint8_t category, uint8_t tag,
		     uint16_t opcode, uint16_t rc, const uint8_t *pl,
		     size_t pl_len)
{
	struct cci_msg *m = (void *)buf;

	memset(m, 0, sizeof(*m));
	m->category = category;
	m->tag = tag;
	m->command = opcode & 0xff;
	m->command_set = opcode >> 8;
	m->pl_length[0] = pl_len & 0xff;
	m->pl_length[1] = (pl_len >> 8) & 0xff;
	m->pl_length[2] = (pl_len >> 16) & 0x1f;
	m->return_code[0] = rc & 0xff;
	m->return_code[1] = rc >> 8;
	if (pl_len)
		memcpy(m->payload, pl, pl_len);
	return sizeof(*m) + pl_len;
}

/* responder, run in a child process */

enum ctl_op {
	CTL_NOTIFY_ON_0105 = 1,	/* send a 0106h after the next reply to 0105h */
	CTL_NOTIFY_ON_0100,	/* send a 0106h before the next reply to 0100h */
	CTL_NOTIFY_NOW,		/* send a 0106h now */
	CTL_NOTIFY_IC,		/* send one now, of type 88h: the IC bit set */
	CTL_NOTIFY_TOO_LONG,	/* send one now, with 1025 bytes of payload */
};

struct ctl {
	int op;
	uint16_t events;
};

/* what the responder saw or did */
struct obs {
	char what;		/* 'R' request, 'A' response, 'N' 0106h sent */
	uint16_t opcode;
	uint16_t value;		/* a 2-byte payload, little-endian */
	uint16_t rc;		/* 'A': its return code */
	unsigned int net;	/* where it came from */
	uint8_t eid;
	uint8_t mctp_tag;	/* as received */
	uint8_t mctp_type;	/* as received */
	uint8_t cci_tag;
	int err;		/* 'N': the errno of the send, 0 if it went */
	size_t len;
};

static int responder_bind(uint8_t type)
{
	struct sockaddr_mctp addr = {
		.smctp_family = AF_MCTP,
		.smctp_network = COMP_NET,
		.smctp_addr.s_addr = MCTP_ADDR_ANY,
		.smctp_type = type,
	};
	int sd;

	sd = socket(AF_MCTP, SOCK_DGRAM, 0);
	if (sd < 0)
		return -1;
	if (bind(sd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(sd);
		return -1;
	}
	return sd;
}

static void obs_send(int fd, const struct obs *o)
{
	if (write(fd, o, sizeof(*o)) != sizeof(*o))
		_exit(1);
}

/*
 * the most Message Payload a CXL message over MCTP may have: DSP0234 and
 * DSP0281 1.0.0, Section 7.5
 */
#define MCTP_PL_MAX	1024

/*
 * An Event Notification (0106h) to the host, as a request: for
 * CTL_NOTIFY_IC with the Integrity Check bit of its type byte set, for
 * CTL_NOTIFY_TOO_LONG its 2-byte Event followed by bytes a later revision
 * might append, to MCTP_PL_MAX + 1 bytes of payload
 */
static void responder_notify(int sd, int obs_fd, uint16_t events, int op)
{
	static uint8_t cci_tag = 0x80;
	struct sockaddr_mctp to = {
		.smctp_family = AF_MCTP,
		.smctp_network = COMP_NET,
		.smctp_addr.s_addr = HOST_EID,
		.smctp_type = MCTP_TYPE_CXL_CCI,
		.smctp_tag = MCTP_TAG_OWNER,
	};
	struct obs o = { .what = 'N', .opcode = 0x0106, .value = events };
	static uint8_t pl[MCTP_PL_MAX + 1], buf[12 + sizeof(pl)];
	size_t len, pl_len = 2;

	memset(pl, 0xee, sizeof(pl));
	pl[0] = events & 0xff;
	pl[1] = events >> 8;
	if (op == CTL_NOTIFY_IC)
		to.smctp_type |= 0x80;
	else if (op == CTL_NOTIFY_TOO_LONG)
		pl_len = sizeof(pl);
	o.cci_tag = cci_tag++;
	len = mk_msg(buf, 0, o.cci_tag, 0x0106, 0, pl, pl_len);
	if (sendto(sd, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0)
		o.err = errno;
	obs_send(obs_fd, &o);
}

static void responder_run(int ready_fd, int ctl_fd, int obs_fd)
{
	static uint8_t rx[4096], tx[4096];
	bool notify_on_0105 = false, notify_on_0100 = false;
	uint16_t notify_events = 0, policy = 0;
	struct pollfd pfd[3];
	int i, err;

	prctl(PR_SET_PDEATHSIG, SIGKILL);

	pfd[0].fd = responder_bind(MCTP_TYPE_CXL_CCI);
	pfd[1].fd = responder_bind(MCTP_TYPE_CXL_FMAPI);
	err = pfd[0].fd < 0 || pfd[1].fd < 0 ? errno : 0;
	if (write(ready_fd, &err, sizeof(err)) != sizeof(err) || err)
		_exit(1);
	close(ready_fd);
	pfd[2].fd = ctl_fd;
	for (i = 0; i < 3; i++)
		pfd[i].events = POLLIN;

	for (;;) {
		if (poll(pfd, 3, -1) < 0) {
			if (errno == EINTR)
				continue;
			_exit(1);
		}
		if (pfd[2].revents & POLLHUP)
			_exit(0);
		if (pfd[2].revents & POLLIN) {
			struct ctl c;

			if (read(ctl_fd, &c, sizeof(c)) != sizeof(c))
				_exit(0);
			notify_events = c.events;
			if (c.op == CTL_NOTIFY_ON_0105)
				notify_on_0105 = true;
			else if (c.op == CTL_NOTIFY_ON_0100)
				notify_on_0100 = true;
			else
				responder_notify(pfd[0].fd, obs_fd, c.events,
						 c.op);
		}
		for (i = 0; i < 2; i++) {
			struct cci_msg *req = (void *)rx;
			struct sockaddr_mctp peer = { 0 };
			socklen_t peer_len = sizeof(peer);
			struct obs o = { 0 };
			uint8_t pl[32] = { 0 };
			size_t pl_len = 0;
			ssize_t len;

			if (!(pfd[i].revents & POLLIN))
				continue;
			len = recvfrom(pfd[i].fd, rx, sizeof(rx), MSG_TRUNC,
				       (struct sockaddr *)&peer, &peer_len);
			if (len < (ssize_t)sizeof(*req) || len > (ssize_t)sizeof(rx))
				continue;

			o.what = (req->category & 0xf) ? 'A' : 'R';
			o.opcode = req->command_set << 8 | req->command;
			o.rc = req->return_code[0] | req->return_code[1] << 8;
			o.net = peer.smctp_network;
			o.eid = peer.smctp_addr.s_addr;
			o.mctp_tag = peer.smctp_tag;
			o.mctp_type = peer.smctp_type;
			o.cci_tag = req->tag;
			o.len = len;
			if (len >= (ssize_t)sizeof(*req) + 2)
				o.value = req->payload[0] | req->payload[1] << 8;
			obs_send(obs_fd, &o);
			if (o.what == 'A')
				continue;

			switch (o.opcode) {
			case 0x0104:
				pl[0] = policy & 0xff;
				pl[1] = policy >> 8;
				pl_len = 2;
				break;
			case 0x0105:
				policy = o.value;
				pl[0] = policy & 0xff;
				pl[1] = policy >> 8;
				pl_len = 2;
				break;
			case 0x0100:
				/* Get Event Records: none */
				pl_len = 32;
				if (notify_on_0100) {
					notify_on_0100 = false;
					responder_notify(pfd[0].fd, obs_fd,
							 notify_events,
							 CTL_NOTIFY_NOW);
				}
				break;
			default:
				break;
			}

			len = mk_msg(tx, 1, req->tag, o.opcode,
				     pl_len || o.opcode == 0x0101 ? 0 :
				     CXLMI_RET_UNSUPPORTED, pl, pl_len);
			/* the reply goes back with the request's tag */
			peer.smctp_tag &= ~MCTP_TAG_OWNER;
			sendto(pfd[i].fd, tx, len, 0, (struct sockaddr *)&peer,
			       sizeof(peer));

			if (o.opcode == 0x0105 && notify_on_0105 && policy) {
				notify_on_0105 = false;
				responder_notify(pfd[0].fd, obs_fd,
						 notify_events, CTL_NOTIFY_NOW);
			}
		}
	}
}

static int ctl_fd = -1, obs_fd = -1;
static pid_t responder_pid = -1;

static void responder_start(void)
{
	int ready[2], ctl[2], obs[2], err = EIO;

	if (pipe(ready) || pipe(ctl) || pipe(obs))
		die("pipe");

	responder_pid = fork();
	if (responder_pid < 0)
		die("fork");
	if (!responder_pid) {
		close(ready[0]);
		close(ctl[1]);
		close(obs[0]);
		responder_run(ready[1], ctl[0], obs[1]);
		_exit(1);
	}
	close(ready[1]);
	close(ctl[0]);
	close(obs[1]);
	if (read(ready[0], &err, sizeof(err)) != sizeof(err))
		err = EIO;
	close(ready[0]);
	if (err) {
		errno = err;
		die("the responder cannot bind");
	}
	ctl_fd = ctl[1];
	obs_fd = obs[0];
}

static void responder_stop(void)
{
	if (responder_pid <= 0)
		return;
	kill(responder_pid, SIGKILL);
	waitpid(responder_pid, NULL, 0);
	responder_pid = -1;
}

static void ctl(int op, uint16_t events)
{
	struct ctl c = { .op = op, .events = events };

	if (write(ctl_fd, &c, sizeof(c)) != sizeof(c))
		die("responder control");
}

/* the next observation matching @what and @opcode, discarding others */
static bool obs_find(char what, uint16_t opcode, int timeout_ms,
		     struct obs *o)
{
	struct pollfd pfd = { .fd = obs_fd, .events = POLLIN };
	struct timespec t0, t1;
	long left = timeout_ms;

	/* what a failed check prints, when nothing matched */
	memset(o, 0, sizeof(*o));
	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (left > 0 && poll(&pfd, 1, left) == 1) {
		if (read(obs_fd, o, sizeof(*o)) != sizeof(*o))
			return false;
		if (o->what == what && o->opcode == opcode)
			return true;
		clock_gettime(CLOCK_MONOTONIC, &t1);
		left = timeout_ms - ((t1.tv_sec - t0.tv_sec) * 1000 +
				     (t1.tv_nsec - t0.tv_nsec) / 1000000);
	}
	return false;
}

/* discard what the responder reported so far */
static void obs_drain(void)
{
	struct pollfd pfd = { .fd = obs_fd, .events = POLLIN };
	struct obs o;

	while (poll(&pfd, 1, 50) == 1)
		if (read(obs_fd, &o, sizeof(o)) != sizeof(o))
			return;
}

/* the library side */

static struct {
	unsigned int calls;
	struct cxlmi_endpoint *ep;
	struct cxlmi_notification n;
} seen;

static void handler(struct cxlmi_endpoint *ep,
		    const struct cxlmi_notification *n, void *userdata)
{
	(void)userdata;
	seen.calls++;
	seen.ep = ep;
	seen.n = *n;
}

static int enable(struct cxlmi_endpoint *ep, uint16_t events)
{
	struct cxlmi_notify_config cfg = {
		.size = sizeof(cfg),
		.events = events,
		.handler = handler,
	};

	return cxlmi_notify_enable(ep, &cfg);
}

static struct cxlmi_ctx *new_ctx(void)
{
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stdout, LOG_CRIT);

	if (!ctx)
		die("cannot create context");
	cxlmi_set_probe_enabled(ctx, false);
	return ctx;
}

/* wait for a notification, and process it: the number delivered */
static int wait_process(struct cxlmi_endpoint *ep, int timeout_ms)
{
	struct pollfd pfd = { .events = POLLIN };

	pfd.fd = cxlmi_notify_get_fd(ep);
	if (pfd.fd < 0 || poll(&pfd, 1, timeout_ms) != 1)
		return 0;
	return cxlmi_notify_process(ep, NULL);
}

/*
 * Enable: the component sees 0105h from the host's address; a notification
 * it sends is delivered, and it gets the acknowledgment.
 */
static void test_deliver(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep;
	int before = failures, rc;
	struct obs o, n;

	memset(&seen, 0, sizeof(seen));
	obs_drain();
	ep = cxlmi_open_mctp(ctx, HOST_NET, COMP_EID);
	if (!ep)
		die("cannot open the endpoint");

	ctl(CTL_NOTIFY_ON_0105, 0x0001);
	rc = enable(ep, 0x000f);
	CHECK(rc == 0, "enable: %d (%s)", rc, strerror(-rc));
	CHECK(obs_find('R', 0x0105, WAIT_MS, &o), "no 0105h seen");
	CHECK(o.value == 0x000f, "0105h mask %04x", o.value);
	CHECK(o.net == COMP_NET && o.eid == HOST_EID,
	      "0105h from %u:%u", o.net, o.eid);
	CHECK(obs_find('N', 0x0106, WAIT_MS, &n) && !n.err,
	      "0106h not sent: %s", strerror(n.err));

	rc = wait_process(ep, WAIT_MS);
	CHECK(rc == 1, "process: %d", rc);
	CHECK(seen.calls == 1 && seen.ep == ep, "%u handler calls",
	      seen.calls);
	CHECK(seen.n.opcode == 0x0106 && seen.n.events == 0x0001 &&
	      seen.n.mctp_type == MCTP_TYPE_CXL_CCI && seen.n.payload_len == 2,
	      "notification %04x %04x type %u", seen.n.opcode, seen.n.events,
	      seen.n.mctp_type);

	CHECK(obs_find('A', 0x0106, WAIT_MS, &o), "no acknowledgment");
	CHECK(o.rc == 0 && o.cci_tag == n.cci_tag && o.len == 12,
	      "ack: rc %u, CCI tag %02x (sent %02x), %zu bytes", o.rc,
	      o.cci_tag, n.cci_tag, o.len);
	CHECK(!(o.mctp_tag & MCTP_TAG_OWNER), "ack with Tag Owner set");
	CHECK(o.net == COMP_NET && o.eid == HOST_EID, "ack from %u:%u",
	      o.net, o.eid);

	rc = cxlmi_notify_disable(ep);
	CHECK(rc == 0, "disable: %d", rc);
	cxlmi_free_ctx(ctx);
	report("delivery and acknowledgment", before);
}

/*
 * A notification the component sends before it replies to a command: the
 * command gets its reply, and the notification waits for process().
 */
static void test_during_command(void)
{
	struct cxlmi_cmd_get_event_records_req get = { .event_log = 0 };
	static uint8_t evbuf[sizeof(struct cxlmi_cmd_get_event_records_rsp) +
			     MAX_SUPPORTED_EVENT_RECORDS *
			     sizeof(struct cxlmi_event_record)];
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep;
	int before = failures, rc;
	struct obs o;

	memset(&seen, 0, sizeof(seen));
	obs_drain();
	ep = cxlmi_open_mctp(ctx, HOST_NET, COMP_EID);
	if (!ep)
		die("cannot open the endpoint");
	rc = enable(ep, 0x000f);
	CHECK(rc == 0, "enable: %d", rc);

	ctl(CTL_NOTIFY_ON_0100, 0x0002);
	rc = cxlmi_cmd_get_event_records(ep, NULL, &get, (void *)evbuf,
					 MAX_SUPPORTED_EVENT_RECORDS);
	CHECK(rc == 0, "Get Event Records: %d (%s)", rc, strerror(-rc));
	CHECK(obs_find('N', 0x0106, WAIT_MS, &o) && !o.err,
	      "0106h not sent first");
	rc = wait_process(ep, WAIT_MS);
	CHECK(rc == 1 && seen.n.events == 0x0002, "process: %d, events %04x",
	      rc, seen.n.events);

	cxlmi_notify_disable(ep);
	cxlmi_free_ctx(ctx);
	report("a notification while a command is under way", before);
}

/* A second listener to the endpoint is refused, until the first is gone */
static void test_exclusive(void)
{
	struct cxlmi_ctx *ctx1 = new_ctx(), *ctx2 = new_ctx();
	struct cxlmi_endpoint *ep1, *ep2;
	int before = failures, rc;
	struct obs o;

	obs_drain();
	ep1 = cxlmi_open_mctp(ctx1, HOST_NET, COMP_EID);
	ep2 = cxlmi_open_mctp(ctx2, HOST_NET, COMP_EID);
	if (!ep1 || !ep2)
		die("cannot open the endpoints");
	CHECK(enable(ep1, 0x000f) == 0, "enable 1");
	obs_drain();
	rc = enable(ep2, 0x000f);
	CHECK(rc == -EADDRINUSE, "enable 2: %d", rc);
	CHECK(!obs_find('R', 0x0105, QUIET_MS, &o), "0105h sent all the same");
	CHECK(cxlmi_notify_disable(ep1) == 0, "disable 1");
	rc = enable(ep2, 0x000f);
	CHECK(rc == 0, "enable 2, after: %d (%s)", rc, strerror(-rc));
	cxlmi_notify_disable(ep2);
	cxlmi_free_ctx(ctx1);
	cxlmi_free_ctx(ctx2);
	report("one listener per endpoint", before);
}

/* An endpoint on network 0 listens on the default network */
static void test_net_any(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep;
	int before = failures, rc;
	struct obs o;

	memset(&seen, 0, sizeof(seen));
	obs_drain();
	ep = cxlmi_open_mctp(ctx, MCTP_NET_ANY, COMP_EID);
	if (!ep)
		die("cannot open the endpoint");
	ctl(CTL_NOTIFY_ON_0105, 0x8000);
	rc = enable(ep, 0x800f);
	CHECK(rc == 0, "enable: %d (%s)", rc, strerror(-rc));
	CHECK(obs_find('N', 0x0106, WAIT_MS, &o) && !o.err, "0106h not sent");
	rc = wait_process(ep, WAIT_MS);
	CHECK(rc == 1 && seen.n.events == 0x8000, "process: %d, events %04x",
	      rc, seen.n.events);
	cxlmi_notify_disable(ep);
	cxlmi_free_ctx(ctx);
	report("network 0, the default one", before);
}

/*
 * Disable: 0104h, then 0105h with the bits cleared; the listener is gone,
 * and the kernel drops what the component sends after.
 */
static void test_disable(void)
{
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep;
	int before = failures, rc;
	struct obs o;

	obs_drain();
	ep = cxlmi_open_mctp(ctx, HOST_NET, COMP_EID);
	if (!ep)
		die("cannot open the endpoint");
	CHECK(enable(ep, 0x000f) == 0, "enable");
	obs_drain();
	rc = cxlmi_notify_disable(ep);
	CHECK(rc == 0, "disable: %d", rc);
	CHECK(obs_find('R', 0x0104, WAIT_MS, &o), "no 0104h");
	CHECK(obs_find('R', 0x0105, WAIT_MS, &o) && o.value == 0,
	      "no 0105h clearing the bits (%04x)", o.value);
	CHECK(cxlmi_notify_get_fd(ep) == -EINVAL, "an fd after disable");

	ctl(CTL_NOTIFY_NOW, 0x0001);
	CHECK(obs_find('N', 0x0106, WAIT_MS, &o) && !o.err, "0106h not sent");
	CHECK(!obs_find('A', 0x0106, QUIET_MS, &o), "acknowledged after disable");
	cxlmi_free_ctx(ctx);
	report("disable", before);
}

/*
 * What a CXL message over MCTP is not (DSP0234 and DSP0281 1.0.0): one
 * with the Integrity Check bit of its type byte set, which it "shall set
 * ... to 0b" (Section 7.4.1), and one with more than 1024 bytes of Message
 * Payload (Section 7.5). The kernel gives the listener bound to 08h both,
 * the first with its type byte 88h; neither is delivered, nor
 * acknowledged. The next notification is, with an acknowledgment of type
 * 08h.
 */
static void test_not_cxl(void)
{
	static const int ops[] = { CTL_NOTIFY_IC, CTL_NOTIFY_TOO_LONG };
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep;
	int before = failures, rc;
	struct obs o;
	size_t i;

	memset(&seen, 0, sizeof(seen));
	obs_drain();
	ep = cxlmi_open_mctp(ctx, HOST_NET, COMP_EID);
	if (!ep)
		die("cannot open the endpoint");
	CHECK(enable(ep, 0x000f) == 0, "enable");
	obs_drain();

	for (i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
		ctl(ops[i], 0x0001);
		CHECK(obs_find('N', 0x0106, WAIT_MS, &o) && !o.err,
		      "0106h %zu not sent: %s", i, strerror(o.err));
		rc = wait_process(ep, WAIT_MS);
		CHECK(rc == 0 && !seen.calls, "%s: process %d, %u calls",
		      i ? "1025 bytes of payload" : "type 88h", rc,
		      seen.calls);
		CHECK(!obs_find('A', 0x0106, QUIET_MS, &o),
		      "%s acknowledged, with type %02xh",
		      i ? "1025 bytes of payload" : "type 88h", o.mctp_type);
	}

	ctl(CTL_NOTIFY_NOW, 0x0002);
	CHECK(obs_find('N', 0x0106, WAIT_MS, &o) && !o.err, "0106h not sent");
	rc = wait_process(ep, WAIT_MS);
	CHECK(rc == 1 && seen.calls == 1 && seen.n.events == 0x0002,
	      "the next one: process %d, %u calls", rc, seen.calls);
	CHECK(obs_find('A', 0x0106, WAIT_MS, &o) &&
	      o.mctp_type == MCTP_TYPE_CXL_CCI,
	      "its ack: type %02xh", o.mctp_type);

	cxlmi_notify_disable(ep);
	cxlmi_free_ctx(ctx);
	report("not CXL messages over MCTP", before);
}

/* A wildcard listener bound after enable does not take the notifications */
static void test_wildcard(void)
{
	struct sockaddr_mctp any = {
		.smctp_family = AF_MCTP,
		.smctp_network = MCTP_NET_ANY,
		.smctp_addr.s_addr = MCTP_ADDR_ANY,
		.smctp_type = MCTP_TYPE_CXL_CCI,
	};
	struct pollfd pfd = { .events = POLLIN };
	struct cxlmi_ctx *ctx = new_ctx();
	struct cxlmi_endpoint *ep;
	int before = failures, rc;
	struct obs o;

	memset(&seen, 0, sizeof(seen));
	obs_drain();
	ep = cxlmi_open_mctp(ctx, HOST_NET, COMP_EID);
	if (!ep)
		die("cannot open the endpoint");
	CHECK(enable(ep, 0x000f) == 0, "enable");

	pfd.fd = socket(AF_MCTP, SOCK_DGRAM, 0);
	CHECK(pfd.fd >= 0 && !bind(pfd.fd, (struct sockaddr *)&any, sizeof(any)),
	      "wildcard bind: %s", strerror(errno));

	ctl(CTL_NOTIFY_NOW, 0x0004);
	CHECK(obs_find('N', 0x0106, WAIT_MS, &o) && !o.err, "0106h not sent");
	rc = wait_process(ep, WAIT_MS);
	CHECK(rc == 1 && seen.n.events == 0x0004, "process: %d", rc);
	CHECK(poll(&pfd, 1, 0) == 0, "the wildcard listener got it");
	close(pfd.fd);
	cxlmi_notify_disable(ep);
	cxlmi_free_ctx(ctx);
	report("ahead of a wildcard listener", before);
}

/* setting up the two interfaces */

struct nlreq {
	struct nlmsghdr nh;
	union {
		struct ifinfomsg ifi;
		struct ifaddrmsg ifa;
		struct rtmsg rtm;
	};
	uint8_t attrs[256];
};

static struct rtattr *nl_attr(struct nlreq *r, size_t hdr, unsigned short type,
			      const void *data, size_t len)
{
	struct rtattr *rta;

	if (!r->nh.nlmsg_len)
		r->nh.nlmsg_len = NLMSG_LENGTH(hdr);
	rta = (void *)((uint8_t *)r + NLMSG_ALIGN(r->nh.nlmsg_len));
	rta->rta_type = type;
	rta->rta_len = RTA_LENGTH(len);
	if (len)
		memcpy(RTA_DATA(rta), data, len);
	r->nh.nlmsg_len = NLMSG_ALIGN(r->nh.nlmsg_len) + RTA_ALIGN(rta->rta_len);
	return rta;
}

static void nl_nest_end(struct nlreq *r, struct rtattr *nest)
{
	nest->rta_len = (uint8_t *)r + r->nh.nlmsg_len - (uint8_t *)nest;
}

/* send a request and read its ack: 0, or -1 with errno */
static int nl_talk(int sd, struct nlreq *r, uint16_t type, uint16_t flags)
{
	struct {
		struct nlmsghdr nh;
		struct nlmsgerr err;
		uint8_t more[256];
	} ack;

	r->nh.nlmsg_type = type;
	r->nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | flags;
	if (send(sd, r, r->nh.nlmsg_len, 0) < 0 ||
	    recv(sd, &ack, sizeof(ack), 0) < 0)
		return -1;
	if (ack.nh.nlmsg_type == NLMSG_ERROR && ack.err.error) {
		errno = -ack.err.error;
		return -1;
	}
	return 0;
}

/* the step of link_setup() that failed */
static const char *nl_step = "";

/* bring @ifname up on MCTP network @net, as EID @eid, with a route to @peer */
static int link_setup(int nl, const char *ifname, uint32_t net, uint8_t eid,
		      uint8_t peer)
{
	struct rtattr *spec, *af;
	struct nlreq r;
	uint32_t ifindex = if_nametoindex(ifname);

	nl_step = ifname;
	if (!ifindex)
		return -1;

	nl_step = "link up, MCTP net";
	memset(&r, 0, sizeof(r));
	r.ifi.ifi_family = AF_UNSPEC;
	r.ifi.ifi_index = ifindex;
	r.ifi.ifi_flags = IFF_UP;
	r.ifi.ifi_change = IFF_UP;
	/* the kernel parses the AF_MCTP nest strictly: NLA_F_NESTED */
	spec = nl_attr(&r, sizeof(r.ifi), IFLA_AF_SPEC | NLA_F_NESTED, NULL, 0);
	af = nl_attr(&r, sizeof(r.ifi), AF_MCTP | NLA_F_NESTED, NULL, 0);
	nl_attr(&r, sizeof(r.ifi), IFLA_MCTP_NET, &net, sizeof(net));
	nl_nest_end(&r, af);
	nl_nest_end(&r, spec);
	if (nl_talk(nl, &r, RTM_NEWLINK, 0))
		return -1;

	nl_step = "address";
	memset(&r, 0, sizeof(r));
	r.ifa.ifa_family = AF_MCTP;
	r.ifa.ifa_index = ifindex;
	nl_attr(&r, sizeof(r.ifa), IFA_LOCAL, &eid, sizeof(eid));
	if (nl_talk(nl, &r, RTM_NEWADDR, NLM_F_CREATE))
		return -1;

	nl_step = "route";
	memset(&r, 0, sizeof(r));
	r.rtm.rtm_family = AF_MCTP;
	r.rtm.rtm_table = RT_TABLE_DEFAULT;
	r.rtm.rtm_protocol = RTPROT_STATIC;
	r.rtm.rtm_scope = RT_SCOPE_LINK;
	r.rtm.rtm_type = RTN_UNICAST;
	nl_attr(&r, sizeof(r.rtm), RTA_DST, &peer, sizeof(peer));
	nl_attr(&r, sizeof(r.rtm), RTA_OIF, &ifindex, sizeof(ifindex));
	return nl_talk(nl, &r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL);
}

/*
 * A TUN device, of which the MCTP stack makes an MCTP interface: its fd, and
 * its name in @name; -1 with errno. Each packet read or written has a
 * struct tun_pi ahead of it, whose protocol says it is MCTP.
 */
static int tun_open(char *name)
{
	struct ifreq ifr = { 0 };
	int fd;

	fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ifr.ifr_flags = IFF_TUN;
	strcpy(ifr.ifr_name, "mctptun%d");
	if (ioctl(fd, TUNSETIFF, &ifr)) {
		int err = errno;

		close(fd);
		errno = err;	/* the caller skips on ENOENT or ENODEV */
		return -1;
	}
	memcpy(name, ifr.ifr_name, IFNAMSIZ);
	return fd;
}

/* in a child process: carry every packet between the two TUN devices */
static pid_t relay_pid = -1;

static void relay_start(int fd0, int fd1)
{
	struct pollfd pfd[2] = {
		{ .fd = fd0, .events = POLLIN },
		{ .fd = fd1, .events = POLLIN },
	};
	static uint8_t buf[4096];
	ssize_t len;
	int i;

	relay_pid = fork();
	if (relay_pid < 0)
		die("fork");
	if (relay_pid)
		return;

	prctl(PR_SET_PDEATHSIG, SIGKILL);
	for (;;) {
		if (poll(pfd, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			_exit(1);
		}
		for (i = 0; i < 2; i++) {
			struct tun_pi *pi = (void *)buf;

			if (!(pfd[i].revents & POLLIN))
				continue;
			len = read(pfd[i].fd, buf, sizeof(buf));
			if (len <= (ssize_t)sizeof(*pi) ||
			    pi->proto != htons(ETH_P_MCTP))
				continue;
			/* a write fails only for a packet lost on a wire */
			if (write(pfd[!i].fd, buf, len) < 0)
				continue;
		}
	}
}

static void relay_stop(void)
{
	if (relay_pid <= 0)
		return;
	kill(relay_pid, SIGKILL);
	waitpid(relay_pid, NULL, 0);
	relay_pid = -1;
}

/* the raw probe: Linux 6.17 has connect() on AF_MCTP, older ones do not */
static void probe_connect(void)
{
	struct sockaddr_mctp peer = {
		.smctp_family = AF_MCTP,
		.smctp_network = HOST_NET,
		.smctp_addr.s_addr = COMP_EID,
		.smctp_type = MCTP_TYPE_CXL_CCI,
	};
	int sd, rc, err;

	sd = socket(AF_MCTP, SOCK_DGRAM, 0);
	if (sd < 0)
		skip("no AF_MCTP sockets in this kernel");
	rc = connect(sd, (struct sockaddr *)&peer, sizeof(peer));
	err = errno;
	close(sd);
	if (rc && err == EOPNOTSUPP)
		skip("connect() on AF_MCTP is EOPNOTSUPP: the kernel is older than Linux 6.17");
	if (rc) {
		errno = err;
		die("connect() on AF_MCTP");
	}
}

int main(void)
{
	char name[2][IFNAMSIZ];
	int tun[2], nl;

	setvbuf(stdout, NULL, _IOLBF, 0);

	/* needs no privilege, and changes nothing */
	probe_connect();

	if (geteuid())
		skip("not root");
	if (unshare(CLONE_NEWNET)) {
		if (errno == EPERM)
			skip("not allowed to create a network namespace");
		die("cannot create a network namespace");
	}

	/* the two interfaces, in the test's own namespace */
	tun[0] = tun_open(name[0]);
	if (tun[0] < 0) {
		if (errno == ENOENT || errno == ENODEV)
			skip("no TUN devices (CONFIG_TUN, /dev/net/tun)");
		die("cannot make a TUN device");
	}
	tun[1] = tun_open(name[1]);
	if (tun[1] < 0)
		die("cannot make the second TUN device");

	nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (nl < 0)
		die("netlink");
	if (link_setup(nl, name[0], HOST_NET, HOST_EID, COMP_EID) ||
	    link_setup(nl, name[1], COMP_NET, COMP_EID, HOST_EID)) {
		fprintf(stderr, "mctp-notify-tests: %s: ", nl_step);
		die("cannot set up the MCTP interfaces");
	}
	close(nl);
	printf("%s: net %d EID %d; %s: net %d EID %d\n", name[0], HOST_NET,
	       HOST_EID, name[1], COMP_NET, COMP_EID);

	relay_start(tun[0], tun[1]);
	responder_start();

	test_deliver();
	test_during_command();
	test_exclusive();
	test_net_any();
	test_disable();
	test_wildcard();
	test_not_cxl();

	responder_stop();
	relay_stop();
	close(tun[0]);
	close(tun[1]);

	printf("%d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
