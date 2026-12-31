// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Fuzz the mailbox ioctl transport, and the unwrapping of tunnelled
 * responses (Tunnel Management Command 5300h, Fabric Crawl Out 5701h),
 * which the mock endpoint does not reach: a command of the table in
 * fuzz-cmds.c is sent through a path of 0 to 8 hops to an endpoint
 * opened on /dev/cxl/fuzz0, and each CXL_MEM_SEND_COMMAND ioctl on it is
 * answered as the input says.
 *
 * The requests the library sends are checked as well: a hop's request that
 * is not well-formed aborts, as a reply the library mishandles does.
 *
 * As tests/fake-transport.c does, this executable defines open(),
 * open64(), close() and ioctl(), which libcxlmi calls instead of libc's;
 * only /dev/cxl/ paths and the fds handed out for them are faked.
 *
 * Input:
 *   [hops][type, id LE16]... (one for each of min(hops % 10, 8) hops;
 *	hops % 10 of 9 is a path of 8 hops with a 9th type byte read, and
 *	nothing else changed)
 *   [command, see struct fz_call]
 *   [ioctl records]...
 *
 * An ioctl record:
 *   [ctl][rc LE16][length LE16][knob, skew]... (one per hop) [payload]
 *
 * ctl bits 2:0 say what the ioctl does:
 *   0-3 Success, with the reply of each hop built around that of the
 *	 command, as a component would, and spoiled as each hop's knob
 *	 says (below). The command's reply has return code rc if ctl bit 6
 *	 is set, else Success, and a payload of length % (room + 1) bytes,
 *	 or of length bytes if ctl bit 7 is set. ctl bit 3 cuts off the last
 *	 byte of the whole.
 *   4   Success, with length bytes of the input as is (at most what the
 *	 library asked for).
 *   5   fails, with errno EIO, EINVAL, ENOTTY or EINTR (rc % 4).
 *   6   Success, with retval rc (if not 0) and no output.
 *   7   as 0.
 * A hop's knob and skew spoil the reply that hop carries: skew, signed,
 * is added to its Response Length; knob bit 2 changes the Message Tag of
 * the message it carries, bit 3 makes it a request, bit 4 changes its
 * opcode, and bit 5 gives it return code (knob >> 6) + 1.
 * When the input has no records left, the ioctl fails with ENOTTY.
 */

/* the interposed symbols must keep their plain names */
#undef _FILE_OFFSET_BITS
#undef _TIME_BITS
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/cxl_mem.h>

#include "fuzz.h"

const char fz_target[] = "tunnel";

#define CCI_HDR		12
#define TUNNEL_RSP_HDR	4	/* Tables 7-40 and 7-116 */
#define HDR_5300	4	/* Table 7-39 */
#define HDR_5701	6	/* Table 7-115 */
/* the largest payload the kernel's mailbox takes, in and out */
#define MBOX_MAX	(1 << 20)

static struct cxlmi_ctx *ctx;
static struct fz *input;
/* the hops of the path the command is sent through */
static int path_hops;
static int fake_fd = -1;
static uint8_t out[MBOX_MAX + 2 * CXLMI_TUNNEL_MAX_HOPS * 16];

static uint16_t get16(const uint8_t *p)
{
	return p[0] | p[1] << 8;
}

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = v & 0xff;
	p[1] = v >> 8;
}

static void put_cci_hdr(uint8_t *m, const uint8_t *req, uint16_t rc,
			size_t pl_len, uint8_t knob)
{
	memset(m, 0, CCI_HDR);
	m[0] = knob & 0x08 ? 0 : 1;			/* Response */
	m[1] = req[1] ^ (knob & 0x04 ? 1 : 0);		/* tag */
	m[3] = req[3] ^ (knob & 0x10 ? 1 : 0);		/* command */
	m[4] = req[4];					/* command set */
	m[5] = pl_len & 0xff;
	m[6] = (pl_len >> 8) & 0xff;
	m[7] = (pl_len >> 16) & 0x1f;
	put16(m + 8, rc);
}

/*
 * The request messages of the @n hops of a tunnelled command, in the
 * ioctl's payload @pl: req[i] is the CCI message hop i sent, req[n] the
 * command. The library made them from a path it took: any that is not a
 * well-formed Tunnel Management Command (Table 7-39) or Fabric Crawl Out
 * (Table 7-115) request, carrying a well-formed request message, is a bug,
 * and aborts.
 */
static void parse_request(uint16_t opcode, const uint8_t *pl, size_t len,
			  int n, const uint8_t *req[CXLMI_TUNNEL_MAX_HOPS + 1])
{
	int i;

	for (i = 1; i <= n; i++) {
		size_t hdr = opcode == 0x5300 ? HDR_5300 : HDR_5701;
		size_t cmd_size, pl_len;

		if ((opcode != 0x5300 && opcode != 0x5701) ||
		    len < hdr + CCI_HDR)
			goto bad;
		/* Command Size: the bytes of the message that follows */
		cmd_size = get16(pl + (opcode == 0x5300 ? 2 : 4));
		if (cmd_size != len - hdr)
			goto bad;
		pl += hdr;
		len -= hdr;
		req[i] = pl;
		pl_len = pl[5] | pl[6] << 8 | (pl[7] & 0x1f) << 16;
		/* a request, its Message Payload Length what follows */
		if ((pl[0] & 0xf) != 0 || pl_len != len - CCI_HDR)
			goto bad;
		opcode = pl[4] << 8 | pl[3];
		pl += CCI_HDR;
		len -= CCI_HDR;
	}
	return;
bad:
	fprintf(stderr, "fuzz-tunnel: malformed request at hop %d of %d\n",
		i - 1, n);
	abort();
}

/*
 * Build the reply to a tunnelled command in out[], from the command's
 * reply out: returns its length.
 */
static size_t build_reply(struct fz *f, const uint8_t **req, int n,
			  uint8_t ctl, uint16_t rc, uint16_t len,
			  size_t room)
{
	uint8_t knob[CXLMI_TUNNEL_MAX_HOPS];
	int8_t skew[CXLMI_TUNNEL_MAX_HOPS];
	size_t pl, size;
	int i;

	for (i = 0; i < n; i++) {
		uint8_t s;

		knob[i] = fz_u8(f);
		s = fz_u8(f);
		memcpy(&skew[i], &s, 1);
	}

	pl = ctl & FZ_REC_RAW_LEN ? len : len % (room + 1);
	if (pl > MBOX_MAX)
		pl = MBOX_MAX;

	/*
	 * The command's reply ends the buffer, and each hop's goes before
	 * the one it carries: start at the end, with room for all the
	 * headers before it.
	 */
	size = CCI_HDR + pl;
	{
		uint8_t *m = out + n * (CCI_HDR + TUNNEL_RSP_HDR);

		put_cci_hdr(m, req[n], ctl & FZ_REC_RC ? rc : 0, pl,
			    n ? knob[n - 1] : 0);
		fz_copy(f, m + CCI_HDR, pl);
		if (n && knob[n - 1] & 0x20)
			put16(m + 8, (knob[n - 1] >> 6) + 1);
	}

	for (i = n - 1; i >= 0; i--) {
		uint8_t *t = out + i * (CCI_HDR + TUNNEL_RSP_HDR) + CCI_HDR;
		put16(t, size + skew[i]);
		put16(t + 2, 0);
		size += TUNNEL_RSP_HDR;
		if (i) {
			/* the reply of hop i - 1, which carried hop i */
			uint8_t k = knob[i - 1];

			put_cci_hdr(t - CCI_HDR, req[i],
				    k & 0x20 ? (k >> 6) + 1 : 0, size, k);
			size += CCI_HDR;
		}
	}

	/* hop 0's reply is the ioctl's payload: the kernel strips its header */
	memmove(out, out + CCI_HDR, size);
	if (ctl & 0x08 && size)
		size--;
	return size;
}

static int fake_send_command(struct cxl_send_command *cmd)
{
	const uint8_t *req[CXLMI_TUNNEL_MAX_HOPS + 1];
	uint8_t top[CCI_HDR] = { 0 };
	struct fz *f = input;
	uint8_t *dst = (uint8_t *)(uintptr_t)cmd->out.payload;
	size_t asked = cmd->out.size, size = 0;
	uint16_t rc, len;
	uint8_t ctl;
	int n;

	/* the kernel's checks: drivers/cxl/core/mbox.c */
	if (cmd->id != CXL_MEM_COMMAND_ID_RAW || cmd->in.size > MBOX_MAX ||
	    cmd->out.size < 0 || cmd->out.size > MBOX_MAX) {
		errno = EINVAL;
		return -1;
	}

	/* the request is the library's: read all of it */
	fz_read_all((const void *)(uintptr_t)cmd->in.payload, cmd->in.size);

	if (!f || !f->n) {
		errno = ENOTTY;
		return -1;
	}
	ctl = fz_u8(f);
	rc = fz_u16(f);
	len = fz_u16(f);

	switch (ctl & 7) {
	case 4:
		size = len < asked ? len : asked;
		fz_copy(f, dst, size);
		cmd->retval = ctl & FZ_REC_RC ? rc : 0;
		cmd->out.size = size;
		return 0;
	case 5: {
		static const int errs[] = { EIO, EINVAL, ENOTTY, EINTR };

		errno = errs[rc % 4];
		return -1;
	}
	case 6:
		cmd->retval = rc;
		memset(dst, 0, asked);
		return 0;
	}

	/* the command the kernel sends, as a CCI message of its own */
	top[3] = cmd->raw.opcode & 0xff;
	top[4] = cmd->raw.opcode >> 8;
	req[0] = top;
	n = path_hops;
	parse_request(cmd->raw.opcode,
		      (const uint8_t *)(uintptr_t)cmd->in.payload,
		      cmd->in.size, n, req);

	if (!n) {
		/* not tunnelled: the payload alone */
		size_t pl = ctl & FZ_REC_RAW_LEN ? len : len % (asked + 1);

		cmd->retval = ctl & FZ_REC_RC ? rc : 0;
		if (cmd->retval) {
			memset(dst, 0, asked);
			return 0;
		}
		size = pl < asked ? pl : asked;
		fz_copy(f, dst, size);
		cmd->out.size = size;
		return 0;
	}

	/* room for the command's payload, what the library asked for */
	if (asked < (size_t)n * (CCI_HDR + TUNNEL_RSP_HDR)) {
		errno = EINVAL;
		return -1;
	}
	size = build_reply(f, req, n, ctl, rc, len,
			   asked - n * (CCI_HDR + TUNNEL_RSP_HDR));
	cmd->retval = 0;
	if (size > asked)
		size = asked;
	memcpy(dst, out, size);
	cmd->out.size = size;
	return 0;
}

/* --- interposed libc entry points --- */

static int open_fake(void)
{
	int (*real)(const char *, int, ...) =
		(int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");

	if (fake_fd >= 0) {
		errno = EBUSY;
		return -1;
	}
	fake_fd = real("/dev/null", O_RDWR | O_CLOEXEC);
	return fake_fd;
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

/* what glibc's fortified open() calls, with no O_CREAT and so no mode */
#define FAKE_OPEN_2(sym)						\
int sym(const char *path, int flags);					\
int sym(const char *path, int flags)					\
{									\
	static int (*real)(const char *, int);				\
									\
	if (!strncmp(path, "/dev/cxl/", 9))				\
		return open_fake();					\
	if (!real)							\
		real = (int (*)(const char *, int))dlsym(RTLD_NEXT, #sym); \
	return real(path, flags);					\
}

FAKE_OPEN_2(__open_2)
FAKE_OPEN_2(__open64_2)

int close(int fd)
{
	static int (*real)(int);

	if (!real)
		real = (int (*)(int))dlsym(RTLD_NEXT, "close");
	if (fd >= 0 && fd == fake_fd)
		fake_fd = -1;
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
	if ((unsigned int)req == (unsigned int)CXL_MEM_SEND_COMMAND &&		\
	    fd >= 0 && fd == fake_fd)					\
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

/* --- the target --- */

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	ctx = fz_new_ctx();
	/* no commands of its own when the endpoint is opened */
	cxlmi_set_probe_enabled(ctx, false);
	return 0;
}

void fz_cleanup(void)
{
	fz_free_ctx(ctx);
	ctx = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct cxlmi_tunnel_info ti;
	struct fz f = { data, size };
	struct cxlmi_endpoint *ep;
	struct fz_call c;
	int hops, i;

	memset(&ti, 0, sizeof(ti));
	hops = fz_u8(&f) % (CXLMI_TUNNEL_MAX_HOPS + 2);
	for (i = 0; i < hops; i++) {
		uint8_t type = fz_u8(&f) % (CXLMI_TUNNEL_HOP_PBR_PID + 1);
		uint16_t id = fz_u16(&f);

		if (i < CXLMI_TUNNEL_MAX_HOPS) {
			ti.hops[i].type = type;
			ti.hops[i].id = id;
		}
	}

	ep = cxlmi_open(ctx, "fuzz0");
	if (!ep)
		abort();
	/* FM-API commands, the tunnel ones too, fail with EOPNOTSUPP without */
	if (cxlmi_endpoint_enable_fmapi(ep))
		abort();

	/* the hops, if the library takes the path: else it sends nothing */
	for (path_hops = 0; path_hops < CXLMI_TUNNEL_MAX_HOPS &&
	     ti.hops[path_hops].type; path_hops++)
		;

	if (fz_call_prepare(&f, &c)) {
		input = &f;
		/*
		 * The ioctl never fails with EPERM here: -EPERM, which is -1,
		 * would be a failure the library did not take from errno
		 */
		if (fz_call_run(ep, hops ? &ti : NULL, &c) == -EPERM)
			abort();
		input = NULL;
	}
	fz_call_free(&c);
	cxlmi_close(ep);
	return 0;
}
