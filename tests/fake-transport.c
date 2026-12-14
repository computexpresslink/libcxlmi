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
 * The test executable defines open(), open64(), close(), ioctl(), socket()
 * and sendto(). libcxlmi calls them through its PLT (or directly, linked
 * statically), so these definitions win. Only /dev/cxl/<name> paths,
 * CXL_MEM_SEND_COMMAND on the fds handed out for them, and AF_MCTP
 * sockets are faked; everything else goes to the next definition (libc,
 * or a sanitizer's interceptor).
 *
 * The ioctl side models the kernel's CXL_MEM_SEND_COMMAND
 * (drivers/cxl/core/mbox.c, drivers/cxl/pci.c):
 *   - in.size or out.size larger than the mailbox payload size: EINVAL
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
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <linux/ioctl.h>
#include <linux/cxl_mem.h>

#include <libcxlmi.h>

#include "fake-transport.h"

#ifndef AF_MCTP
#define AF_MCTP 45
#endif

/* glibc's sendto() takes a transparent union for the address */
#ifndef __CONST_SOCKADDR_ARG
#define __CONST_SOCKADDR_ARG const struct sockaddr *
#endif

#define CCI_HDR 12
#define TUNNEL_HDR 4	/* 5300h request, and 5300h and 5701h response */
#define CRAWL_HDR 6	/* 5701h request */
#define FAKE_PAYLOAD_SIZE 4096	/* the mailbox payload size */
#define FAKE_BUF (1 << 16)

struct fake_cxl fake;

enum { FAKE_NONE, FAKE_IOCTL, FAKE_MCTP };

static struct {
	int fd;
	int peer;	/* FAKE_MCTP: the end the replies are written to */
	int kind;
} fds[32];

static uint8_t reqbuf[FAKE_BUF], rspbuf[FAKE_BUF];

/* a reply held back by fake.hold_reply, for the socket end held_peer */
static uint8_t heldbuf[FAKE_BUF];
static size_t held_len;
static int held_peer = -1;

static pid_t stream_pid = -1;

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

void fake_reset(void)
{
	int oh = fake.open_hits, ih = fake.ioctl_hits;
	int sh = fake.socket_hits, th = fake.sendto_hits;
	int bh = fake.bad_header_hits;

	memset(&fake, 0, sizeof(fake));
	fake.open_hits = oh;
	fake.ioctl_hits = ih;
	fake.socket_hits = sh;
	fake.sendto_hits = th;
	fake.bad_header_hits = bh;
	fake.inner_opcode = -1;
	fake.inner_depth = -1;
	fake.reply_len = -1;
	fake.inner_pl_len = 18;	/* Identify (0001h) */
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

static uint32_t get_pl_len(const uint8_t *m)
{
	return m[5] | m[6] << 8 | (m[7] & 0x1f) << 16;
}

static void set_pl_len(uint8_t *m, uint32_t n)
{
	m[5] = n & 0xff;
	m[6] = (n >> 8) & 0xff;
	m[7] = (n >> 16) & 0x1f;
}

/*
 * Answer the CCI message @req of @req_len bytes into @rsp; return the
 * length of the reply.
 */
static size_t respond(const uint8_t *req, size_t req_len, uint8_t *rsp,
		      int depth)
{
	uint16_t rc = CXLMI_RET_SUCCESS;
	size_t n = 0, i;

	memset(rsp, 0, CCI_HDR);
	rsp[0] = 1;	/* Response */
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
	} else {
		fake.inner_opcode = req[4] << 8 | req[3];
		fake.inner_depth = depth;
		rc = fake.inner_rc;
		n = rc ? fake.inner_err_pl_len : fake.inner_pl_len;
		for (i = 0; i < n; i++)
			rsp[CCI_HDR + i] = !rc && fake.inner_pl ?
				fake.inner_pl[i] : i + 1;
	}
out:
	put16(rsp + 8, rc);
	set_pl_len(rsp, n);
	return CCI_HDR + n;
}

static int fake_send_command(struct cxl_send_command *cmd)
{
	size_t produced;
	uint16_t rc;

	fake.ioctl_hits++;
	fake.top_opcode = cmd->raw.opcode;

	if (cmd->id != CXL_MEM_COMMAND_ID_RAW || cmd->raw.rsvd ||
	    cmd->in.size > FAKE_PAYLOAD_SIZE ||
	    cmd->out.size > FAKE_PAYLOAD_SIZE || cmd->out.size < 0) {
		errno = EINVAL;
		return -1;
	}
	if (fake.ioctl_errno) {
		errno = fake.ioctl_errno;
		return -1;
	}

	/* the kernel puts the command in a CCI message of its own */
	memset(reqbuf, 0, CCI_HDR);
	reqbuf[3] = cmd->raw.opcode & 0xff;
	reqbuf[4] = cmd->raw.opcode >> 8;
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

static ssize_t fake_mctp_send(int fd, const void *buf, size_t len)
{
	ssize_t (*real_send)(int, const void *, size_t, int);
	size_t i, n;

	fake.sendto_hits++;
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
			if (held_peer == fds[i].peer) {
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

static int open_fake(void)
{
	int (*real)(const char *, int, ...) =
		(int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
	int fd;

	fake.open_hits++;
	fd = real("/dev/null", O_RDWR);
	if (fd >= 0 && fake_add(fd, -1, FAKE_IOCTL)) {
		close(fd);
		errno = EMFILE;
		return -1;
	}
	return fd;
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
		return open_fake();					\
	if (!real)							\
		real = (int (*)(const char *, int, ...))		\
			dlsym(RTLD_NEXT, #sym);				\
	return real(path, flags, mode);					\
}

FAKE_OPEN(open)
FAKE_OPEN(open64)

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
	if ((unsigned long)req == CXL_MEM_SEND_COMMAND &&		\
	    fake_kind(fd) == FAKE_IOCTL)				\
		return fake_send_command(arg);				\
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

int socket(int domain, int type, int protocol)
{
	static int (*real)(int, int, int);
	int sv[2];

	if (!real)
		real = (int (*)(int, int, int))dlsym(RTLD_NEXT, "socket");
	if (domain != AF_MCTP)
		return real(domain, type, protocol);

	fake.socket_hits++;
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv))
		return -1;
	if (fake_add(sv[0], sv[1], FAKE_MCTP)) {
		close(sv[0]);
		close(sv[1]);
		errno = EMFILE;
		return -1;
	}
	return sv[0];
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
	       __CONST_SOCKADDR_ARG addr, socklen_t addrlen)
{
	static __typeof__(sendto) *real;

	if (fake_kind(fd) == FAKE_MCTP)
		return fake_mctp_send(fd, buf, len);
	if (!real)
		real = (__typeof__(sendto) *)dlsym(RTLD_NEXT, "sendto");
	return real(fd, buf, len, flags, addr, addrlen);
}
