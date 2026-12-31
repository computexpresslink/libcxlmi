// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * A fake CXL component behind both of libcxlmi's transports, so that the
 * library's real send paths (send_ioctl_direct/tunnel and
 * send_mctp_direct/tunnel) run without a device, a kernel driver
 * or privileges. The mock endpoint cannot do this: send_cmd_cci() hands a
 * mock endpoint its command before choosing a transport.
 *
 * The test executable defines open(), close(), ioctl(), socket(), sendto(),
 * connect(), bind(), recvfrom(), opendir() and stat() (and, for glibc,
 * open64() and stat64(), and __stat64_time64() when it is 32-bit).
 * libcxlmi calls them through its PLT (or directly, linked
 * statically), so these definitions win. Only /dev/cxl and its paths,
 * the memdevs' /sys/bus/cxl/devices/<name>/payload_max,
 * CXL_MEM_SEND_COMMAND on the fds handed out for them, and AF_MCTP
 * sockets are faked; everything else goes to the next definition (libc,
 * or a sanitizer's interceptor).
 *
 * The ioctl side models the kernel's CXL_MEM_QUERY_COMMANDS and
 * CXL_MEM_SEND_COMMAND (drivers/cxl/core/mbox.c, drivers/cxl/pci.c):
 *   - the query lists the entries the test gives (fake.query[]): the
 *     count when asked for 0 entries, else that many entries at most,
 *     with n_commands left as it was
 *   - an ID of 0, or past the kernel's last: ENOTTY
 *   - in.size larger than the mailbox payload size: EINVAL
 *   - RAW: raw.rsvd set, or out.size larger than the payload size:
 *     EINVAL; refused (fake.raw_eperm): EPERM
 *   - a named command: flags or a reserved field set, raw.opcode
 *     included: EINVAL; not listed, or listed without
 *     CXL_MEM_COMMAND_FLAG_ENABLED: ENOTTY; with _EXCLUSIVE: EBUSY;
 *     in.size other than a fixed size_in, or out.size less than a fixed
 *     size_out: ENOMEM; it is sent with the opcode the kernel has for
 *     its ID, out.size cut to the payload size
 *   - a transport failure: the ioctl fails with that errno
 *   - a return code other than Success or Background Command Started:
 *     the ioctl succeeds, retval is set, out.size is left as asked and
 *     the output is zeroed
 *   - otherwise out.size is min(asked, produced) and that much is copied
 *
 * An AF_MCTP socket is one end of an AF_UNIX SOCK_SEQPACKET pair: sendto()
 * builds the reply and writes it to the other end, so the library's own
 * poll() and recvfrom() (fortified or not) read it from a real socket.
 *
 * A socket that is bound is a listener, as for Event Notifications:
 * fake_notify() queues a request on it, with the address it comes from,
 * recvfrom() gives both back as the kernel would, and sendto() on it
 * records what is sent (an acknowledgment) and answers nothing.
 *
 * The component answers a Tunnel Management Command (5300h, CXL r4.0
 * 7.6.7.3.1) or a Fabric Crawl Out (5701h, 7.7.13.2) by answering the
 * message inside it, one level deeper, and wraps that reply as in Table
 * 7-40 or 7-116. Every multi-byte field is encoded and
 * decoded a byte at a time, little-endian, so that on a big-endian host
 * these checks fail a library that sends or reads one in host order.
 */

/* the interposed symbols must keep their plain names, see above */
#undef _FILE_OFFSET_BITS
#undef _TIME_BITS
/*
 * and their plain declarations: built with _FORTIFY_SOURCE, glibc's
 * headers declare recvfrom() again as a fortified wrapper, which Clang
 * refuses to see defined here. What the fortified callers reach,
 * __recvfrom_chk(), is interposed below.
 */
#undef _FORTIFY_SOURCE
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <linux/ioctl.h>
#include <linux/cxl_mem.h>
#if HAVE_LINUX_MCTP_H
#include <linux/mctp.h>
#else
struct sockaddr_mctp {
	unsigned short int	smctp_family;
	uint16_t		__smctp_pad0;
	unsigned int		smctp_network;
	struct {
		uint8_t		s_addr;
	} smctp_addr;
	uint8_t			smctp_type;
	uint8_t			smctp_tag;
	uint8_t			__smctp_pad1;
};
#endif

#include <libcxlmi.h>

#include "fake-transport.h"

#ifndef AF_MCTP
#define AF_MCTP 45
#endif

/* glibc's socket calls take a transparent union for the address */
#ifndef __CONST_SOCKADDR_ARG
#define __CONST_SOCKADDR_ARG const struct sockaddr *
#endif
#ifndef __SOCKADDR_ARG
#define __SOCKADDR_ARG struct sockaddr *
#endif

#define CCI_HDR 12
#define TUNNEL_HDR 4	/* 5300h request, and 5300h and 5701h response */
#define CRAWL_HDR 6	/* 5701h request */
#define FAKE_BUF (1 << 17)

struct fake_cxl fake;

enum { FAKE_NONE, FAKE_IOCTL, FAKE_MCTP };

static struct {
	int fd;
	int peer;	/* FAKE_MCTP: the end the replies are written to */
	int kind;
	int bound;	/* FAKE_MCTP: bind() was called: a listener, the nth */
	uint8_t type;	/* the MCTP type it was connect()ed or bound to */
	/* FAKE_MCTP, not bound: where its replies come from, as last sent */
	struct fake_addr from;
} fds[32];

/* binds since fake_reset(), for fake.bind_nth; and in all, for fds[].bound */
static int binds, binds_ever;
/* recvfrom() calls on fake listeners since fake_reset() */
static int recvs;
/* socket(AF_MCTP, ...) calls since fake_reset(), for fake.socket_nth */
static int sockets;

static uint8_t reqbuf[FAKE_BUF], rspbuf[FAKE_BUF];

/* a reply held back by fake.hold_reply, for the socket end held_peer */
static uint8_t heldbuf[FAKE_BUF];
static size_t held_len;
static int held_peer = -1;

static pid_t stream_pid = -1;

/*
 * GAE mode: the proxy threads outstanding, at most one per target PID,
 * each with its response and where to write it; and the last Command
 * Sequence Number of each PID
 */
#define GAE_THREADS 8
static struct {
	int used;
	uint16_t pid;
	uint8_t csn;
	int busy_left;
	uint64_t response_addr;
	uint16_t max_response_size;
	size_t rsp_len;
	uint8_t rsp[FAKE_BUF];
} gae_threads[GAE_THREADS];
static uint8_t gae_csn[0x1000];

void fake_wait(void)
{
	if (stream_pid > 0)
		waitpid(stream_pid, NULL, 0);
	stream_pid = -1;
}

/* send fake.stream_ms worth of replies with another tag to @peer */
static void fake_stream(int peer, ssize_t (*real_send)(int, const void *,
							 size_t, int),
			size_t n)
{
	int i;

	rspbuf[1] ^= 0x40;
	stream_pid = fork();
	if (stream_pid)
		return;
	for (i = 0; i < fake.stream_ms / 20; i++) {
		real_send(peer, rspbuf, n, 0);
		nanosleep(&(struct timespec){ .tv_nsec = 20000000L }, NULL);
	}
	_exit(0);
}

int fake_send_held(void)
{
	ssize_t (*real_send)(int, const void *, size_t, int);

	if (held_peer < 0) {
		errno = ENOENT;
		return -1;
	}
	real_send = (ssize_t (*)(int, const void *, size_t, int))
		dlsym(RTLD_NEXT, "send");
	if (real_send(held_peer, heldbuf, held_len, 0) < 0)
		return -1;
	held_peer = -1;
	return 0;
}

void fake_reset(void)
{
	int oh = fake.open_hits, ih = fake.ioctl_hits;
	int sh = fake.socket_hits, th = fake.sendto_hits;
	int bh = fake.bad_header_hits;
	int ch = fake.connect_hits, bdh = fake.bind_hits;
	int qh = fake.query_hits;

	memset(&fake, 0, sizeof(fake));
	fake.open_hits = oh;
	fake.ioctl_hits = ih;
	fake.socket_hits = sh;
	fake.sendto_hits = th;
	fake.bad_header_hits = bh;
	fake.connect_hits = ch;
	fake.bind_hits = bdh;
	fake.query_hits = qh;
	binds = 0;
	recvs = 0;
	sockets = 0;
	fake.inner_opcode = -1;
	fake.inner_depth = -1;
	fake.reply_len = -1;
	fake.inner_pl_len = 18;	/* Identify (0001h) */
	fake.gae_write_len = -1;
	fake.gae_wrote = -1;
	memset(gae_threads, 0, sizeof(gae_threads));
	memset(gae_csn, 0, sizeof(gae_csn));
}

static void trace(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

static void trace(const char *fmt, ...)
{
	size_t n = strlen(fake.trace);
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(fake.trace + n, sizeof(fake.trace) - n, fmt, ap);
	va_end(ap);
}

static int fake_slot(int fd)
{
	size_t i;

	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++)
		if (fds[i].kind != FAKE_NONE && fds[i].fd == fd)
			return i;
	return -1;
}

static int fake_kind(int fd)
{
	size_t i;

	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++)
		if (fds[i].kind != FAKE_NONE && fds[i].fd == fd)
			return fds[i].kind;
	return FAKE_NONE;
}

static int fake_add(int fd, int peer, int kind)
{
	size_t i;

	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		if (fds[i].kind == FAKE_NONE) {
			fds[i].fd = fd;
			fds[i].peer = peer;
			fds[i].kind = kind;
			fds[i].bound = 0;
			fds[i].type = 0;
			memset(&fds[i].from, 0, sizeof(fds[i].from));
			return 0;
		}
	}
	return -1;
}

static uint16_t get16(const uint8_t *p)
{
	return p[0] | p[1] << 8;
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = v & 0xff;
	p[1] = v >> 8;
}

static uint64_t get64(const uint8_t *p)
{
	return (uint64_t)get16(p) | (uint64_t)get16(p + 2) << 16 |
		(uint64_t)get16(p + 4) << 32 | (uint64_t)get16(p + 6) << 48;
}

static uint32_t get_pl_len(const uint8_t *m)
{
	return m[5] | m[6] << 8 | (m[7] & 0x1f) << 16;
}

/* bits[7:5] of byte 7, BO among them, are left as they are */
static void set_pl_len(uint8_t *m, uint32_t n)
{
	m[5] = n & 0xff;
	m[6] = (n >> 8) & 0xff;
	m[7] = (m[7] & ~0x1f) | ((n >> 16) & 0x1f);
}

/*
 * Answer the CCI message @req of @req_len bytes into @rsp; return the
 * length of the reply.
 */
static size_t respond(const uint8_t *req, size_t req_len, uint8_t *rsp,
		      int depth);

/* the number of proxy threads the fake GAE has free */
static uint16_t gae_available(void)
{
	uint16_t n = GAE_THREADS;
	int i;

	for (i = 0; i < GAE_THREADS; i++)
		n -= gae_threads[i].used;
	return n;
}

/* the outstanding thread of @pid, or of handle @thread if @pid < 0 */
static int gae_find(int pid, uint16_t thread)
{
	int i;

	for (i = 0; i < GAE_THREADS; i++) {
		if (!gae_threads[i].used)
			continue;
		if (pid >= 0 ? gae_threads[i].pid == pid :
		    (gae_threads[i].pid | gae_threads[i].csn << 12) == thread)
			return i;
	}
	return -1;
}

/* write thread @t's response, as fake.gae_* says, and end it */
static void gae_complete(int t)
{
	size_t n = gae_threads[t].rsp_len;

	if (n > gae_threads[t].max_response_size)
		n = gae_threads[t].max_response_size;
	if (fake.gae_write_len >= 0 && n > (size_t)fake.gae_write_len)
		n = fake.gae_write_len;
	memcpy((void *)(uintptr_t)(gae_threads[t].response_addr -
				   FAKE_GAE_BUS_OFFSET), gae_threads[t].rsp, n);
	fake.gae_wrote = n;
	gae_threads[t].used = 0;
}

/*
 * Answer @req, a request of the GAE proxy commands (5809h-580Bh) whose
 * header respond() has checked, into the payload of @rsp. Returns the
 * return code, and the payload length in *@n.
 */
static uint16_t gae_respond(const uint8_t *req, uint8_t *rsp, int depth,
			    size_t *n)
{
	const uint8_t *p = req + CCI_HDR;
	uint8_t *pl = rsp + CCI_HDR;
	uint32_t len = get_pl_len(req);
	uint16_t pid;
	uint8_t *g;
	int t;

	*n = 0;
	switch (req[3]) {
	case 0x09:	/* Table 7-178 */
		if (len != 0x16) {
			fake.bad_request++;
			return CXLMI_RET_PAYLOADLEN;
		}
		fake.gae_starts++;
		fake.gae_pbr_id = get16(p);
		fake.gae_request_addr = get64(p + 2);
		fake.gae_request_size = get16(p + 0x0a);
		fake.gae_response_addr = get64(p + 0x0c);
		fake.gae_max_response_size = get16(p + 0x14);
		if (fake.gae_pbr_id > 0xfff)
			fake.bad_request++;
		if (fake.gae_rc)
			return fake.gae_rc;
		/* one thread per target PID (Section 7.7.14.10) */
		pid = fake.gae_pbr_id & 0xfff;
		if (gae_find(pid, 0) >= 0)
			return CXLMI_RET_INPUT;
		for (t = 0; t < GAE_THREADS && gae_threads[t].used; t++)
			;
		if (t == GAE_THREADS)
			return CXLMI_RET_RESOURCEEXHAUSTED;
		/* not a bus address: a pointer, say, sent as one */
		if (fake.gae_request_addr < FAKE_GAE_BUS_OFFSET ||
		    fake.gae_response_addr < FAKE_GAE_BUS_OFFSET) {
			fake.bad_request++;
			return CXLMI_RET_INPUT;
		}
		gae_threads[t].rsp_len =
			respond((const uint8_t *)(uintptr_t)
				(fake.gae_request_addr - FAKE_GAE_BUS_OFFSET),
				fake.gae_request_size, gae_threads[t].rsp,
				depth + 1);
		g = gae_threads[t].rsp;
		g[0] = fake.gae_as_request ? 0 : g[0];
		g[1] ^= fake.gae_tag_xor;
		g[3] ^= fake.gae_cmd_xor;
		set_pl_len(g, get_pl_len(g) + fake.gae_pl_skew);
		gae_threads[t].used = 1;
		gae_threads[t].pid = pid;
		gae_threads[t].busy_left = fake.gae_busy;
		gae_threads[t].response_addr = fake.gae_response_addr;
		gae_threads[t].max_response_size = fake.gae_max_response_size;
		/* the Command Sequence Number is the PID's (7.7.14.10) */
		gae_csn[pid] = (gae_csn[pid] + 1) & 7;
		gae_threads[t].csn = gae_csn[pid];
		fake.gae_thread = pid | gae_csn[pid] << 12;
		/* Table 7-179 */
		pl[0] = gae_csn[pid];
		put16(pl + 1, gae_available());
		*n = 3;
		return CXLMI_RET_SUCCESS;
	case 0x0a:	/* Tables 7-180, 7-181 */
		if (len != 2) {
			fake.bad_request++;
			return CXLMI_RET_PAYLOADLEN;
		}
		fake.gae_polls++;
		fake.gae_polled = get16(p);
		if (fake.gae_poll_rc)
			return fake.gae_poll_rc;
		pl[0] = 0;
		t = gae_find(-1, fake.gae_polled);
		if (t >= 0) {
			if (gae_threads[t].busy_left) {
				pl[0] = 1;
				if (gae_threads[t].busy_left > 0)
					gae_threads[t].busy_left--;
			} else {
				gae_complete(t);
			}
		}
		pl[1] = 0;
		put16(pl + 2, gae_available());
		*n = 4;
		return CXLMI_RET_SUCCESS;
	default:	/* 0x0b: Tables 7-182, 7-183 */
		if (len != 2) {
			fake.bad_request++;
			return CXLMI_RET_PAYLOADLEN;
		}
		fake.gae_cancels++;
		fake.gae_cancelled = get16(p);
		if (fake.gae_cancel_rc)
			return fake.gae_cancel_rc;
		t = gae_find(-1, fake.gae_cancelled);
		if (t >= 0)
			gae_threads[t].used = 0;	/* its response discarded */
		put16(pl, gae_available());
		*n = 2;
		return CXLMI_RET_SUCCESS;
	}
}

static size_t respond(const uint8_t *req, size_t req_len, uint8_t *rsp,
		      int depth)
{
	uint16_t rc = CXLMI_RET_SUCCESS;
	size_t n = 0, i;

	memset(rsp, 0, CCI_HDR);
	rsp[0] = 1 | fake.category_or[depth];	/* Response */
	rsp[1] = req[1] ^ fake.tag_xor[depth];
	rsp[3] = req[3];
	rsp[4] = req[4];

	if (req_len < CCI_HDR || req_len != CCI_HDR + get_pl_len(req)) {
		fake.bad_request++;
		rc = CXLMI_RET_PAYLOADLEN;
		goto out;
	}

	/*
	 * Table 7-16: Message Category "0h = Request"; Return Code and
	 * Vendor Specific Extended Status "Must be 0 for Request messages."
	 * Counted, and otherwise answered as usual.
	 */
	if ((req[0] & 0xf) != 0 || get16(req + 8) || get16(req + 10)) {
		fake.bad_request++;
		fake.bad_header_hits++;
	}

	if (fake.gae && depth == 0 && req[4] == 0x58 && req[3] >= 0x09 &&
	    req[3] <= 0x0b) {
		rc = gae_respond(req, rsp, depth, &n);
		goto out;
	}

	if (((req[4] == 0x53 && req[3] == 0x00) ||
	     (req[4] == 0x57 && req[3] == 0x01)) && depth < FAKE_MAX_DEPTH - 1) {
		const uint8_t *t = req + CCI_HDR;
		struct fake_hop *h = &fake.hop[depth];
		int crawl = req[4] == 0x57;
		size_t hdr = crawl ? CRAWL_HDR : TUNNEL_HDR;
		size_t inner;

		if (req_len < CCI_HDR + hdr) {
			fake.bad_request++;
			rc = CXLMI_RET_PAYLOADLEN;
			goto out;
		}
		h->seen = 1;
		h->tag = req[1];
		h->opcode = req[4] << 8 | req[3];
		if (crawl) {
			/* Table 7-115 */
			h->id = get16(t);
			h->target_type = t[2] & 0xf;
			h->command_size = get16(t + 4);
			/* reserved: bits 7:4 of 2h, 3h, and Target's spare bits */
			if ((t[2] >> 4) || t[3] || h->target_type > 1 ||
			    h->id > (h->target_type ? 0xfff : 0xff))
				fake.bad_request++;
		} else {
			/* Table 7-39 */
			h->id = t[0];
			h->target_type = t[1] & 0xf;
			h->command_size = get16(t + 2);
			if ((t[1] >> 4) || h->target_type > 1)
				fake.bad_request++;
		}
		/* Number of valid bytes in Management Command */
		if (h->command_size != req_len - CCI_HDR - hdr) {
			fake.bad_request++;
			rc = CXLMI_RET_PAYLOADLEN;
			goto out;
		}
		if (fake.rc_at_depth[depth]) {
			rc = fake.rc_at_depth[depth];
			goto out;
		}
		inner = respond(t + hdr, h->command_size,
				rsp + CCI_HDR + TUNNEL_HDR, depth + 1);
		/* Table 7-40, Table 7-116 */
		put16(rsp + CCI_HDR, inner + fake.len_skew[depth]);
		put16(rsp + CCI_HDR + 2, 0);
		n = TUNNEL_HDR + inner;
		memset(rsp + CCI_HDR + n, 0xee, fake.hop_tail[depth]);
		n += fake.hop_tail[depth];
	} else {
		fake.inner_opcode = req[4] << 8 | req[3];
		fake.inner_depth = depth;
		fake.inner_tag = req[1];
		rc = fake.inner_rc;
		n = rc ? fake.inner_err_pl_len : fake.inner_pl_len;
		for (i = 0; i < n; i++)
			rsp[CCI_HDR + i] = !rc && fake.inner_pl ?
				fake.inner_pl[i] : i + 1;
	}
out:
	put16(rsp + 8, rc);
	put16(rsp + 10, fake.vendor_status[depth]);
	set_pl_len(rsp, n + fake.pl_skew[depth]);
	if (fake.bo[depth])
		rsp[7] |= 0x80;
	return CCI_HDR + n;
}

/*
 * The opcode the kernel sends for each named command ID: cxl_mem_commands[]
 * in drivers/cxl/core/mbox.c, the IDs of include/uapi/linux/cxl_mem.h.
 * Spelled out, as the library's own table is: this is the kernel's side.
 */
#define FAKE_ID_RAW 2
#define FAKE_KERNEL_ID_MAX 25	/* CXL_MEM_COMMAND_ID_MAX, Linux 6.10 on */

static const uint16_t kernel_opcode[FAKE_KERNEL_ID_MAX] = {
	[1] = 0x4000, [3] = 0x0400, [4] = 0x0200, [5] = 0x4100,
	[6] = 0x4102, [7] = 0x4200, [8] = 0x0401, [9] = 0x4101,
	[10] = 0x4103, [11] = 0x4201, [12] = 0x4202, [13] = 0x4203,
	[14] = 0x4204, [15] = 0x4300, [16] = 0x4301, [17] = 0x4302,
	[18] = 0x4303, [19] = 0x4304, [20] = 0x4305, [21] = 0x0300,
	[22] = 0x0402, [23] = 0x0403, [24] = 0x0405,
};

static int fake_query_commands(struct cxl_mem_query_commands *q)
{
	unsigned int i;

	fake.query_hits++;
	if (fake.query_errno) {
		errno = fake.query_errno;
		return -1;
	}
	if (!q->n_commands) {
		q->n_commands = fake.query_n;
		return 0;
	}
	for (i = 0; i < q->n_commands && i < fake.query_n; i++) {
		q->commands[i].id = fake.query[i].id;
		q->commands[i].flags = fake.query_no_flags ? 0 :
			fake.query[i].flags;
		q->commands[i].size_in = fake.query[i].size_in;
		q->commands[i].size_out = fake.query[i].size_out;
	}
	return 0;
}

/* the checks of cxl_to_mem_cmd(); returns the opcode, or -1 and errno */
static int fake_named_command(struct cxl_send_command *cmd)
{
	const struct fake_cmd_info *info = NULL;
	unsigned int i;

	if (cmd->flags & ~(FAKE_CMD_ENABLED | FAKE_CMD_EXCLUSIVE) ||
	    cmd->rsvd || cmd->in.rsvd || cmd->out.rsvd) {
		errno = EINVAL;
		return -1;
	}
	for (i = 0; i < fake.query_n; i++)
		if (fake.query[i].id == cmd->id)
			info = &fake.query[i];
	if (!info || !(info->flags & FAKE_CMD_ENABLED) ||
	    cmd->id >= FAKE_KERNEL_ID_MAX || !kernel_opcode[cmd->id]) {
		errno = ENOTTY;
		return -1;
	}
	if (info->flags & FAKE_CMD_EXCLUSIVE) {
		errno = EBUSY;
		return -1;
	}
	if ((info->size_in != FAKE_VARIABLE &&
	     info->size_in != cmd->in.size) ||
	    (info->size_out != FAKE_VARIABLE &&
	     cmd->out.size < info->size_out)) {
		errno = ENOMEM;
		return -1;
	}
	if (cmd->out.size > FAKE_PAYLOAD_SIZE)
		cmd->out.size = FAKE_PAYLOAD_SIZE;
	return kernel_opcode[cmd->id];
}

static int fake_send_command(struct cxl_send_command *cmd)
{
	size_t produced;
	uint16_t rc;
	int opcode;

	fake.ioctl_hits++;
	fake.send_id = cmd->id;
	fake.send_in_size = cmd->in.size;
	fake.send_out_size = cmd->out.size;
	memset(fake.send_in, 0, sizeof(fake.send_in));
	memcpy(fake.send_in, (void *)(uintptr_t)cmd->in.payload,
	       cmd->in.size < sizeof(fake.send_in) ?
	       cmd->in.size : sizeof(fake.send_in));

	if (cmd->id == 0 ||
	    cmd->id >= (fake.query_n ? fake.query_n : FAKE_KERNEL_ID_MAX)) {
		errno = ENOTTY;
		return -1;
	}
	if (cmd->in.size > FAKE_PAYLOAD_SIZE) {
		errno = EINVAL;
		return -1;
	}
	if (cmd->id == FAKE_ID_RAW) {
		if (cmd->raw.rsvd || cmd->out.size > FAKE_PAYLOAD_SIZE) {
			errno = EINVAL;
			return -1;
		}
		if (fake.raw_eperm) {
			errno = EPERM;
			return -1;
		}
		opcode = cmd->raw.opcode;
	} else {
		opcode = fake_named_command(cmd);
		if (opcode < 0)
			return -1;
	}
	fake.top_opcode = opcode;

	if (fake.ioctl_errno) {
		errno = fake.ioctl_errno;
		return -1;
	}
	if (fake.ioctl_retval) {
		cmd->retval = fake.ioctl_retval;
		memset((void *)(uintptr_t)cmd->out.payload, 0, cmd->out.size);
		return 0;
	}

	/* the kernel puts the command in a CCI message of its own */
	memset(reqbuf, 0, CCI_HDR);
	reqbuf[3] = opcode & 0xff;
	reqbuf[4] = opcode >> 8;
	set_pl_len(reqbuf, cmd->in.size);
	memcpy(reqbuf + CCI_HDR, (void *)(uintptr_t)cmd->in.payload,
	       cmd->in.size);

	produced = respond(reqbuf, CCI_HDR + cmd->in.size, rspbuf, 0) -
		CCI_HDR;
	if (fake.reply_len >= 0 && produced > (size_t)fake.reply_len)
		produced = fake.reply_len;
	rc = get16(rspbuf + 8);
	cmd->retval = rc;
	if (rc != CXLMI_RET_SUCCESS && rc != CXLMI_RET_BACKGROUND) {
		memset((void *)(uintptr_t)cmd->out.payload, 0, cmd->out.size);
		return 0;
	}
	if (produced < (size_t)cmd->out.size)
		cmd->out.size = produced;
	memcpy((void *)(uintptr_t)cmd->out.payload, rspbuf + CCI_HDR,
	       cmd->out.size);
	return 0;
}

/* a request of MCTP message type @type sent on the fake MCTP socket @fd */
static ssize_t fake_mctp_send(int fd, const void *buf, size_t len,
			      uint8_t type)
{
	ssize_t (*real_send)(int, const void *, size_t, int);
	size_t i, n;

	fake.sendto_hits++;
	trace("send(%04x) ", len > 4 ? ((const uint8_t *)buf)[4] << 8 |
	      ((const uint8_t *)buf)[3] : 0);
	if (fake.send_types < FAKE_MAX_SENDS)
		fake.send_type[fake.send_types] = type;
	fake.send_types++;
	if (fake.sendto_errno) {
		errno = fake.sendto_errno;
		return -1;
	}
	if (len > sizeof(reqbuf)) {
		errno = EMSGSIZE;
		return -1;
	}
	if (fake.sendto_short && fake.sendto_short < len)
		return fake.sendto_short;
	memcpy(reqbuf, buf, len);
	fake.top_opcode = len > 4 ? reqbuf[4] << 8 | reqbuf[3] : 0;
	n = respond(reqbuf, len, rspbuf, 0);
	if (fake.reply_len >= 0 && n > (size_t)fake.reply_len)
		n = fake.reply_len;

	real_send = (ssize_t (*)(int, const void *, size_t, int))
		dlsym(RTLD_NEXT, "send");
	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		if (fds[i].kind == FAKE_MCTP && fds[i].fd == fd) {
			/* a reply that came too late goes first */
			if (held_peer == fds[i].peer && !fake.keep_held) {
				if (real_send(held_peer, heldbuf, held_len, 0) < 0)
					return -1;
				held_peer = -1;
			}
			if (fake.stream_ms > 0) {
				fake_stream(fds[i].peer, real_send, n);
				return len;
			}
			if (fake.hold_reply) {
				memcpy(heldbuf, rspbuf, n);
				held_len = n;
				held_peer = fds[i].peer;
				return len;
			}
			if (real_send(fds[i].peer, rspbuf, n, 0) < 0)
				return -1;
			return len;
		}
	}
	errno = EBADF;
	return -1;
}

/* --- interposed libc entry points --- */

/* @flags: O_CLOEXEC is the device's descriptor's as it is asked for */
static int open_fake(int flags)
{
	int (*real)(const char *, int, ...) =
		(int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
	int fd;

	fake.open_hits++;
	if (fake.open_errno) {
		errno = fake.open_errno;
		return -1;
	}
	fd = real("/dev/null", O_RDWR | (flags & O_CLOEXEC));
	if (fd >= 0 && fake_add(fd, -1, FAKE_IOCTL)) {
		close(fd);
		errno = EMFILE;
		return -1;
	}
	return fd;
}

/*
 * The memdev's payload_max attribute (drivers/cxl/core/memdev.c): the
 * read end of a pipe that holds its text
 */
static int open_payload_max(void)
{
	char text[32];
	const char *t = fake.payload_max;
	int p[2];

	fake.payload_max_hits++;
	if (fake.payload_max_errno) {
		errno = fake.payload_max_errno;
		return -1;
	}
	if (!t) {
		snprintf(text, sizeof(text), "%d\n", FAKE_PAYLOAD_SIZE);
		t = text;
	}
	if (pipe(p))
		return -1;
	if (write(p[1], t, strlen(t)) != (ssize_t)strlen(t)) {
		close(p[0]);
		close(p[1]);
		errno = EIO;
		return -1;
	}
	close(p[1]);
	return p[0];
}

static int is_payload_max(const char *path)
{
	static const char dir[] = "/sys/bus/cxl/devices/";
	static const char attr[] = "/payload_max";
	size_t n = strlen(path);

	return !strncmp(path, dir, sizeof(dir) - 1) &&
		n > sizeof(dir) - 1 + sizeof(attr) - 1 &&
		!strcmp(path + n - (sizeof(attr) - 1), attr);
}

#define FAKE_OPEN(sym)							\
int sym(const char *path, int flags, ...);				\
int sym(const char *path, int flags, ...)				\
{									\
	static int (*real)(const char *, int, ...);			\
	mode_t mode = 0;						\
									\
	if (flags & (O_CREAT | O_TMPFILE)) {				\
		va_list ap;						\
									\
		va_start(ap, flags);					\
		mode = va_arg(ap, mode_t);				\
		va_end(ap);						\
	}								\
	if (!strncmp(path, "/dev/cxl/", 9))				\
		return open_fake(flags);					\
	if (is_payload_max(path))					\
		return open_payload_max();				\
	if (!real)							\
		real = (int (*)(const char *, int, ...))		\
			dlsym(RTLD_NEXT, #sym);				\
	return real(path, flags, mode);					\
}

FAKE_OPEN(open)
#ifdef __GLIBC__
/* glibc's name for open() with a 64-bit offset: musl has open() alone */
FAKE_OPEN(open64)
#endif

/* what glibc's fortified open() calls, with no O_CREAT and so no mode */
#define FAKE_OPEN_2(sym)						\
int sym(const char *path, int flags);					\
int sym(const char *path, int flags)					\
{									\
	static int (*real)(const char *, int);				\
									\
	if (!strncmp(path, "/dev/cxl/", 9))				\
		return open_fake(flags);					\
	if (is_payload_max(path))					\
		return open_payload_max();				\
	if (!real)							\
		real = (int (*)(const char *, int))dlsym(RTLD_NEXT, #sym); \
	return real(path, flags);					\
}

FAKE_OPEN_2(__open_2)
FAKE_OPEN_2(__open64_2)

int close(int fd)
{
	static int (*real)(int);
	size_t i;

	if (!real)
		real = (int (*)(int))dlsym(RTLD_NEXT, "close");
	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		if (fds[i].kind != FAKE_NONE && fds[i].fd == fd) {
			if (fds[i].kind == FAKE_MCTP)
				real(fds[i].peer);
			fds[i].kind = FAKE_NONE;
		}
	}
	return real(fd);
}

#ifdef HAVE_GLIBC_IOCTL
#define IOCTL_REQ_T unsigned long
#else
#define IOCTL_REQ_T int
#endif

/*
 * A request number has its top bits set for the direction, and is
 * negative as musl's int: compare its 32 bits, not the value widened.
 */
#define FAKE_IOCTL_FN(sym)						\
int sym(int fd, IOCTL_REQ_T req, ...);					\
int sym(int fd, IOCTL_REQ_T req, ...)					\
{									\
	static int (*real)(int, IOCTL_REQ_T, ...);			\
	va_list ap;							\
	void *arg;							\
									\
	va_start(ap, req);						\
	arg = va_arg(ap, void *);					\
	va_end(ap);							\
	if ((unsigned int)req == (unsigned int)CXL_MEM_SEND_COMMAND &&		\
	    fake_kind(fd) == FAKE_IOCTL)				\
		return fake_send_command(arg);				\
	if ((unsigned int)req == (unsigned int)CXL_MEM_QUERY_COMMANDS &&		\
	    fake_kind(fd) == FAKE_IOCTL)				\
		return fake_query_commands(arg);			\
	if (!real)							\
		real = (int (*)(int, IOCTL_REQ_T, ...))			\
			dlsym(RTLD_NEXT, #sym);				\
	return real(fd, req, arg);					\
}

FAKE_IOCTL_FN(ioctl)
#if defined(__GLIBC__) && __SIZEOF_LONG__ == 4
/* 32-bit glibc built with _TIME_BITS=64 calls this one */
FAKE_IOCTL_FN(__ioctl_time64)
#endif

DIR *opendir(const char *name)
{
	static __typeof__(opendir) *real;

	if (!real)
		real = (__typeof__(opendir) *)dlsym(RTLD_NEXT, "opendir");
	if (!strcmp(name, "/dev/cxl") || !strcmp(name, "/dev/cxl/")) {
		if (!fake.cxl_dir) {
			errno = ENOENT;
			return NULL;
		}
		return real(fake.cxl_dir);
	}
	return real(name);
}

/*
 * /dev/cxl/<name> is fake.cxl_dir/<name>; a regular file there is a
 * character device, as /dev/null is
 */
#define FAKE_STAT(sym, type)						\
int sym(const char *path, struct type *st);				\
int sym(const char *path, struct type *st)				\
{									\
	static int (*real)(const char *, struct type *);		\
	char in_dir[PATH_MAX];						\
	int rc;								\
									\
	if (!real)							\
		real = (int (*)(const char *, struct type *))		\
			dlsym(RTLD_NEXT, #sym);				\
	if (strncmp(path, "/dev/cxl/", 9))				\
		return real(path, st);					\
	if (!fake.cxl_dir) {						\
		errno = ENOENT;						\
		return -1;						\
	}								\
	snprintf(in_dir, sizeof(in_dir), "%s/%s", fake.cxl_dir,	\
		 path + 9);						\
	rc = real(in_dir, st);						\
	if (rc || !S_ISREG(st->st_mode))				\
		return rc;						\
	return real("/dev/null", st);					\
}

FAKE_STAT(stat, stat)
#ifdef __GLIBC__
FAKE_STAT(stat64, stat64)
#endif

#if defined(__GLIBC__) && __SIZEOF_LONG__ == 4
/*
 * 32-bit glibc built with _TIME_BITS=64 calls this one, with a struct
 * of its own: tell what the path is with stat64(), and fill in the
 * caller's with the real one
 */
int __stat64_time64(const char *path, void *st);
int __stat64_time64(const char *path, void *st)
{
	static int (*real)(const char *, void *);
	char in_dir[PATH_MAX];
	struct stat64 st64;

	if (!real)
		real = (int (*)(const char *, void *))
			dlsym(RTLD_NEXT, "__stat64_time64");
	if (strncmp(path, "/dev/cxl/", 9))
		return real(path, st);
	if (!fake.cxl_dir) {
		errno = ENOENT;
		return -1;
	}
	snprintf(in_dir, sizeof(in_dir), "%s/%s", fake.cxl_dir, path + 9);
	if (stat64(in_dir, &st64))
		return -1;
	return real(S_ISREG(st64.st_mode) ? "/dev/null" : in_dir, st);
}
#endif

int socket(int domain, int type, int protocol)
{
	static int (*real)(int, int, int);
	int sv[2];

	if (!real)
		real = (int (*)(int, int, int))dlsym(RTLD_NEXT, "socket");
	if (domain != AF_MCTP)
		return real(domain, type, protocol);

	fake.socket_hits++;
	sockets++;
	trace("socket(%s%s%s) ", (type & 0xf) == SOCK_DGRAM ? "dgram" : "?",
	      type & SOCK_NONBLOCK ? ",nonblock" : "",
	      type & SOCK_CLOEXEC ? ",cloexec" : "");
	if (fake.socket_errno &&
	    (!fake.socket_nth || fake.socket_nth == sockets)) {
		errno = fake.socket_errno;
		return -1;
	}
	if (socketpair(AF_UNIX, SOCK_SEQPACKET |
		       (type & (SOCK_NONBLOCK | SOCK_CLOEXEC)), 0, sv))
		return -1;
	if (fake_add(sv[0], sv[1], FAKE_MCTP)) {
		close(sv[0]);
		close(sv[1]);
		errno = EMFILE;
		return -1;
	}
	return sv[0];
}

/* the address a socket call was given, in a transparent union or not */
static const struct sockaddr_mctp *mctp_addr(const void *arg, socklen_t len)
{
	const struct sockaddr_mctp *a;

	memcpy(&a, arg, sizeof(a));
	if (!a || len < sizeof(*a))
		return NULL;
	return a;
}

/* sendto() on a listener: an acknowledgment, recorded and not answered */
static ssize_t fake_ack(const void *buf, size_t len, int flags,
			const struct sockaddr_mctp *to)
{
	fake.ack_hits++;
	trace("ack ");
	fake.ack_flags = flags;
	memset(&fake.ack_addr, 0, sizeof(fake.ack_addr));
	if (to) {
		fake.ack_addr.set = to->smctp_family == AF_MCTP;
		fake.ack_addr.net = to->smctp_network;
		fake.ack_addr.eid = to->smctp_addr.s_addr;
		fake.ack_addr.type = to->smctp_type;
		fake.ack_addr.tag = to->smctp_tag;
	}
	fake.ack_len = len < sizeof(fake.ack) ? len : sizeof(fake.ack);
	memcpy(fake.ack, buf, fake.ack_len);
	if (fake.ack_errno) {
		errno = fake.ack_errno;
		return -1;
	}
	return len;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
	       __CONST_SOCKADDR_ARG addr, socklen_t addrlen)
{
	static __typeof__(sendto) *real;
	int i = fake_slot(fd);

	if (i >= 0 && fds[i].kind == FAKE_MCTP && fds[i].bound)
		return fake_ack(buf, len, flags, mctp_addr(&addr, addrlen));
	if (i >= 0 && fds[i].kind == FAKE_MCTP) {
		/*
		 * The library's command sockets are neither connect()ed nor
		 * bound: the type is the address's, else the socket's.
		 */
		const struct sockaddr_mctp *to = mctp_addr(&addr, addrlen);
		uint8_t type = to ? to->smctp_type : fds[i].type;

		/*
		 * The reply comes from the address the request went to, with
		 * its tag, not as its owner, and its MCTP type
		 */
		fds[i].from = (struct fake_addr) {
			.set = 1,
			.net = to ? to->smctp_network : 0,
			.eid = to ? to->smctp_addr.s_addr : 0,
			.type = type ^ fake.reply_type_xor,
			.tag = to ? to->smctp_tag & 7 : 0,
		};
		return fake_mctp_send(fd, buf, len, type);
	}
	if (!real)
		real = (__typeof__(sendto) *)dlsym(RTLD_NEXT, "sendto");
	return real(fd, buf, len, flags, addr, addrlen);
}

int connect(int fd, __CONST_SOCKADDR_ARG addr, socklen_t addrlen)
{
	static __typeof__(connect) *real;
	const struct sockaddr_mctp *a;
	int i = fake_slot(fd);

	if (i < 0 || fds[i].kind != FAKE_MCTP) {
		if (!real)
			real = (__typeof__(connect) *)dlsym(RTLD_NEXT, "connect");
		return real(fd, addr, addrlen);
	}

	fake.connect_hits++;
	a = mctp_addr(&addr, addrlen);
	if (!a || a->smctp_family != AF_MCTP) {
		trace("connect(?) ");
		errno = EINVAL;
		return -1;
	}
	trace("connect(%u,%u,%u,%u) ", a->smctp_network, a->smctp_addr.s_addr,
	      a->smctp_type, a->smctp_tag);
	if (fake.connect_errno) {
		errno = fake.connect_errno;
		return -1;
	}
	fds[i].type = a->smctp_type;
	return 0;
}

int bind(int fd, __CONST_SOCKADDR_ARG addr, socklen_t addrlen)
{
	static __typeof__(bind) *real;
	const struct sockaddr_mctp *a;
	int i = fake_slot(fd);

	if (i < 0 || fds[i].kind != FAKE_MCTP) {
		if (!real)
			real = (__typeof__(bind) *)dlsym(RTLD_NEXT, "bind");
		return real(fd, addr, addrlen);
	}

	fake.bind_hits++;
	binds++;
	a = mctp_addr(&addr, addrlen);
	if (!a || a->smctp_family != AF_MCTP) {
		trace("bind(?) ");
		errno = EINVAL;
		return -1;
	}
	trace("bind(%u,%u,%u) ", a->smctp_network, a->smctp_addr.s_addr,
	      a->smctp_type);
	if (fake.bind_errno && (!fake.bind_nth || fake.bind_nth == binds)) {
		errno = fake.bind_errno;
		return -1;
	}
	fds[i].type = a->smctp_type;
	fds[i].bound = ++binds_ever;
	return 0;
}

int fake_notify(unsigned int net, uint8_t eid, uint8_t type, uint8_t tag,
		const void *msg, size_t len)
{
	ssize_t (*real_send)(int, const void *, size_t, int);
	static uint8_t rec[sizeof(struct fake_addr) + FAKE_BUF];
	struct fake_addr from = {
		.set = 1, .net = net, .eid = eid, .type = type, .tag = tag,
	};
	size_t i;
	int best = -1;

	for (i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		/* the kernel matches a bind on 7 bits of the type byte */
		if (fds[i].kind == FAKE_MCTP && fds[i].bound &&
		    fds[i].type == (type & 0x7f) &&
		    (best < 0 || fds[i].bound > fds[best].bound))
			best = i;
	}
	if (best < 0 || len > FAKE_BUF) {
		errno = best < 0 ? ENOENT : EMSGSIZE;
		return -1;
	}

	memcpy(rec, &from, sizeof(from));
	memcpy(rec + sizeof(from), msg, len);
	real_send = (ssize_t (*)(int, const void *, size_t, int))
		dlsym(RTLD_NEXT, "send");
	if (real_send(fds[best].peer, rec, sizeof(from) + len, 0) < 0)
		return -1;
	return 0;
}

/* recvfrom() on a listener: a request fake_notify() queued, and its sender */
static ssize_t fake_recv_request(int fd, void *buf, size_t len, int flags,
				 void *addr_arg, socklen_t *addrlen)
{
	ssize_t (*real_recv)(int, void *, size_t, int);
	static uint8_t rec[sizeof(struct fake_addr) + FAKE_BUF];
	struct sockaddr_mctp *a = NULL;
	struct fake_addr from;
	ssize_t n;
	size_t msg_len;

	recvs++;
	if (fake.recv_errno && (!fake.recv_nth || fake.recv_nth == recvs)) {
		errno = fake.recv_errno;
		return -1;
	}
	real_recv = (ssize_t (*)(int, void *, size_t, int))
		dlsym(RTLD_NEXT, "recv");
	n = real_recv(fd, rec, sizeof(rec), flags & ~MSG_TRUNC);
	if (n < 0)
		return -1;
	if ((size_t)n < sizeof(from)) {
		errno = EIO;
		return -1;
	}
	memcpy(&from, rec, sizeof(from));
	msg_len = n - sizeof(from);
	memcpy(buf, rec + sizeof(from), msg_len < len ? msg_len : len);

	memcpy(&a, addr_arg, sizeof(a));
	if (a && addrlen && *addrlen >= sizeof(*a)) {
		memset(a, 0, sizeof(*a));
		a->smctp_family = AF_MCTP;
		a->smctp_network = from.net;
		a->smctp_addr.s_addr = from.eid;
		a->smctp_type = from.type;
		a->smctp_tag = from.tag;
		*addrlen = sizeof(*a);
	}

	if (flags & MSG_TRUNC)
		return msg_len;
	return msg_len < len ? msg_len : len;
}

/*
 * The address a reply received on the fake MCTP socket of slot @i comes
 * from, into @addr_arg, an address argument as the library passed it
 * (from recvfrom(), a transparent union, or __recvfrom_chk()), of @room
 * bytes: the length *@addrlen had, before the AF_UNIX recvfrom() set it to
 * that of its own address
 */
static void fake_reply_addr(int i, void *addr_arg, socklen_t room,
			    socklen_t *addrlen)
{
	struct sockaddr_mctp *a = NULL;

	memcpy(&a, addr_arg, sizeof(a));
	if (!a || !addrlen || room < sizeof(*a))
		return;
	memset(a, 0, sizeof(*a));
	a->smctp_family = AF_MCTP;
	a->smctp_network = fds[i].from.net;
	a->smctp_addr.s_addr = fds[i].from.eid;
	a->smctp_type = fds[i].from.type;
	a->smctp_tag = fds[i].from.tag;
	*addrlen = sizeof(*a);
}

/*
 * recvfrom() of a reply on a fake MCTP socket that is not a listener, if
 * fake.reply_recv_errno says it fails: the reply is dropped, so that the
 * next command does not read it, and -1 is returned with that errno.
 */
static bool fake_recv_reply_fails(int fd)
{
	ssize_t (*real_recv)(int, void *, size_t, int);
	uint8_t drop[FAKE_BUF];
	int i = fake_slot(fd);

	if (i < 0 || fds[i].kind != FAKE_MCTP || fds[i].bound ||
	    !fake.reply_recv_errno)
		return false;
	real_recv = (ssize_t (*)(int, void *, size_t, int))
		dlsym(RTLD_NEXT, "recv");
	if (real_recv(fd, drop, sizeof(drop), MSG_DONTWAIT) < 0)
		abort();
	errno = fake.reply_recv_errno;
	return true;
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
		 __SOCKADDR_ARG addr, socklen_t *addrlen)
{
	static __typeof__(recvfrom) *real;
	int i = fake_slot(fd);

	if (i >= 0 && fds[i].kind == FAKE_MCTP && fds[i].bound)
		return fake_recv_request(fd, buf, len, flags, &addr, addrlen);
	if (fake_recv_reply_fails(fd))
		return -1;
	if (!real)
		real = (__typeof__(recvfrom) *)dlsym(RTLD_NEXT, "recvfrom");
	if (i >= 0 && fds[i].kind == FAKE_MCTP) {
		socklen_t room = addrlen ? *addrlen : 0;
		ssize_t n = real(fd, buf, len, flags, addr, addrlen);

		if (n >= 0)
			fake_reply_addr(i, &addr, room, addrlen);
		return n;
	}
	return real(fd, buf, len, flags, addr, addrlen);
}

/* what glibc's fortified recvfrom() calls */
ssize_t __recvfrom_chk(int fd, void *buf, size_t len, size_t buflen,
		       int flags, struct sockaddr *addr, socklen_t *addrlen);
ssize_t __recvfrom_chk(int fd, void *buf, size_t len, size_t buflen,
		       int flags, struct sockaddr *addr, socklen_t *addrlen)
{
	static __typeof__(__recvfrom_chk) *real;
	int i = fake_slot(fd);

	if (i >= 0 && fds[i].kind == FAKE_MCTP && fds[i].bound) {
		if (len > buflen)
			abort();
		return fake_recv_request(fd, buf, len, flags, &addr, addrlen);
	}
	if (fake_recv_reply_fails(fd))
		return -1;
	if (!real)
		real = (__typeof__(__recvfrom_chk) *)dlsym(RTLD_NEXT,
							   "__recvfrom_chk");
	if (i >= 0 && fds[i].kind == FAKE_MCTP) {
		socklen_t room = addrlen ? *addrlen : 0;
		ssize_t n = real(fd, buf, len, buflen, flags, addr, addrlen);

		if (n >= 0)
			fake_reply_addr(i, &addr, room, addrlen);
		return n;
	}
	return real(fd, buf, len, buflen, flags, addr, addrlen);
}
