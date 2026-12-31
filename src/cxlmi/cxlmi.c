// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */
#include <errno.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <poll.h>
#include <limits.h>

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>

#include <linux/types.h>
#if HAVE_LINUX_CXL_MEM_H
#include <linux/cxl_mem.h>
#endif

#ifdef CONFIG_DBUS
#include <dbus/dbus.h>
#endif

#include <ccan/array_size/array_size.h>
#include <ccan/minmax/minmax.h>
#include <ccan/endian/endian.h>
#include <ccan/list/list.h>

#include <libcxlmi.h>

#include "private.h"

/*
 * A component has 2 s to start replying (CXL r4.0 Section 9.20.2), and
 * requesters "must account for round-trip transmission time in addition
 * to the command timeout", for which the spec gives no number: allow a
 * further second by default. Waiting longer than the kernel keeps the
 * request's tag (mctp_key_lifetime, 6 s from the send) cannot help, as it
 * then drops the reply.
 */
#define MCTP_DEFAULT_TIMEOUT 3000
#define MCTP_MAX_TIMEOUT 6000

CXLMI_EXPORT struct cxlmi_ctx *cxlmi_new_ctx(FILE *fp, int log_level)
{
	struct cxlmi_ctx *ctx;

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return NULL;

	ctx->fp = fp ? fp : stderr;
	ctx->log_level = log_level;
	ctx->probe_enabled = true;
	list_head_init(&ctx->endpoints);

	return ctx;
}

CXLMI_EXPORT void cxlmi_free_ctx(struct cxlmi_ctx *ctx)
{
	struct cxlmi_endpoint *ep, *next;

	if (!ctx)
		return;

	/* Close all remaining endpoints to prevent memory leaks */
	list_for_each_safe(&ctx->endpoints, ep, next, entry) {
		cxlmi_close(ep);
	}

	free(ctx);
}

static const int nsec_per_sec = 1000 * 1000 * 1000;
/* timercmp and timersub, but for struct timespec */
#define timespec_cmp(a, b, CMP)						\
	(((a)->tv_sec == (b)->tv_sec)					\
		? ((a)->tv_nsec CMP (b)->tv_nsec)			\
		: ((a)->tv_sec CMP (b)->tv_sec))

#define timespec_sub(a, b, result)					\
	do {								\
		(result)->tv_sec = (a)->tv_sec - (b)->tv_sec;		\
		(result)->tv_nsec = (a)->tv_nsec - (b)->tv_nsec;	\
		if ((result)->tv_nsec < 0) {				\
			--(result)->tv_sec;				\
			(result)->tv_nsec += nsec_per_sec;		\
		}							\
	} while (0)

static void cxlmi_insert_delay(struct cxlmi_endpoint *ep)
{
	struct timespec now, next, delay;
	int rc;

	if (!ep->last_resp_time_valid)
		return;

	/* calculate earliest next command time */
	next.tv_nsec = ep->last_resp_time.tv_nsec + ep->inter_command_us * 1000;
	next.tv_sec = ep->last_resp_time.tv_sec;
	if (next.tv_nsec > nsec_per_sec) {
		next.tv_nsec -= nsec_per_sec;
		next.tv_sec += 1;
	}

	rc = clock_gettime(CLOCK_MONOTONIC, &now);
	if (rc) {
		/* not much we can do; continue immediately */
		return;
	}

	if (timespec_cmp(&now, &next, >=))
		return;

	timespec_sub(&next, &now, &delay);

	nanosleep(&delay, NULL);
}

static struct cxlmi_endpoint *init_endpoint(struct cxlmi_ctx *ctx)
{
	struct cxlmi_endpoint *ep;

	ep = calloc(1, sizeof(*ep));
	if (!ep)
		return NULL;

	list_node_init(&ep->entry);
	ep->ctx = ctx;
	ep->fd = -1;
	ep->timeout_ms = 5000;
	list_add(&ctx->endpoints, &ep->entry);

	return ep;
}

CXLMI_EXPORT int cxlmi_endpoint_set_timeout(struct cxlmi_endpoint *ep,
					    unsigned int timeout_ms)
{
	if (!ep)
		return -EINVAL;

	if (ep->transport_data && !cxlmi_is_mock_endpoint(ep) &&
	    timeout_ms > MCTP_MAX_TIMEOUT) {
		return -EINVAL;
	}
	ep->timeout_ms = timeout_ms;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_set_proxy_buffer(struct cxlmi_endpoint *ep,
						 void *va, uint64_t bus_addr,
						 size_t len)
{
	if (!ep || !va != !len)
		return -EINVAL;
	/* SeqLen counts DWORDs (CXL r4.0 Section 3.1.11.1) */
	if (va && (len < CXLMI_PROXY_BUFFER_MIN || (uintptr_t)va % 4 ||
		   bus_addr % 4))
		return -EINVAL;

	ep->proxy_va = va;
	ep->proxy_bus_addr = va ? bus_addr : 0;
	ep->proxy_len = len;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_get_mctp_addr(struct cxlmi_endpoint *ep,
					    unsigned int *net, uint8_t *eid)
{
	struct cxlmi_transport_mctp *mctp;

	if (!ep)
		return -EINVAL;
	if (cxlmi_is_mock_endpoint(ep))
		return mock_get_mctp_addr(ep, net, eid);
	if (!ep->transport_data)
		return -EINVAL;

	mctp = ep->transport_data;
	if (net)
		*net = mctp->nid;
	if (eid)
		*eid = mctp->eid;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_get_last_status(const struct cxlmi_endpoint *ep,
					      bool *bo, uint16_t *vendor_status)
{
	if (!ep)
		return -EINVAL;
	if (!ep->last_status.valid)
		return -ENODATA;

	if (bo)
		*bo = ep->last_status.bo;
	if (vendor_status)
		*vendor_status = ep->last_status.vendor_status;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_get_transport(const struct cxlmi_endpoint *ep)
{
	if (!ep)
		return -EINVAL;

	return ep->transport;
}

CXLMI_EXPORT const char *
cxlmi_endpoint_get_devname(const struct cxlmi_endpoint *ep)
{
	if (!ep || ep->transport != CXLMI_TRANSPORT_IOCTL) {
		errno = EINVAL;
		return NULL;
	}

	return ep->devname;
}

CXLMI_EXPORT char *cxlmi_endpoint_desc(const struct cxlmi_endpoint *ep)
{
	const struct cxlmi_transport_mctp *mctp;
	int rc, errno_save = errno;
	unsigned int net;
	uint8_t eid;
	char *s;

	if (!ep) {
		errno = EINVAL;
		return NULL;
	}

	switch (ep->transport) {
	case CXLMI_TRANSPORT_MCTP:
		mctp = ep->transport_data;
		rc = asprintf(&s, "mctp: net %u eid %u",
			      (unsigned int)mctp->nid, mctp->eid);
		break;
	case CXLMI_TRANSPORT_MOCK:
		if (mock_get_mctp_addr(ep, &net, &eid))
			rc = asprintf(&s, "mock endpoint");
		else
			rc = asprintf(&s, "mock: net %u eid %u", net, eid);
		break;
	default:
		rc = asprintf(&s, "ioctl: %s", ep->devname);
		break;
	}

	if (rc < 0) {
		errno = ENOMEM;
		return NULL;
	}
	/* as when naming it in a log of what failed: a mock may have no address */
	errno = errno_save;
	return s;
}

CXLMI_EXPORT void cxlmi_endpoint_set_userdata(struct cxlmi_endpoint *ep,
					     void *data)
{
	if (ep)
		ep->userdata = data;
}

CXLMI_EXPORT void *cxlmi_endpoint_get_userdata(const struct cxlmi_endpoint *ep)
{
	if (!ep) {
		errno = EINVAL;
		return NULL;
	}

	return ep->userdata;
}

CXLMI_EXPORT int cxlmi_endpoint_get_timeout(const struct cxlmi_endpoint *ep,
					    unsigned int *timeout_ms)
{
	if (!ep || !timeout_ms)
		return -EINVAL;

	*timeout_ms = ep->timeout_ms;
	return 0;
}

static bool cxlmi_ep_has_quirk(struct cxlmi_endpoint *ep, unsigned long quirk)
{
	return ep->quirks & quirk;
}

CXLMI_EXPORT bool cxlmi_endpoint_has_fmapi(struct cxlmi_endpoint *ep)
{
	if (!ep)
		return false;

	return ep->has_fmapi;
}

CXLMI_EXPORT int cxlmi_endpoint_enable_fmapi(struct cxlmi_endpoint *ep)
{
	int rc;

	if (!ep)
		return -EINVAL;

	if (cxlmi_endpoint_has_fmapi(ep)) /* nop */
		return 0;

	/* a mock endpoint has no socket: only MCTP ones do */
	if (ep->transport_data && !cxlmi_is_mock_endpoint(ep)) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;
		struct sockaddr_mctp fmapi_addr = {
			.smctp_family = AF_MCTP,
			.smctp_network = mctp->nid,
			.smctp_addr.s_addr = mctp->eid,
			.smctp_type = MCTP_TYPE_CXL_FMAPI,
			.smctp_tag = MCTP_TAG_OWNER,
		};

		/* owned by the endpoint once stored: disable or close frees it */
		int sd = socket(AF_MCTP, SOCK_DGRAM, 0);

		if (sd < 0) {
			rc = -errno;
			cxlmi_msg(ep->ctx, LOG_INFO, "FM-API unsupported: %s\n",
				  strerror(-rc));
			return rc;
		}

		mctp->fmapi_sd = sd;
		mctp->fmapi_addr = fmapi_addr;
	}

	ep->has_fmapi = true;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_disable_fmapi(struct cxlmi_endpoint *ep)
{
	if (!ep)
		return -EINVAL;

	if (!cxlmi_endpoint_has_fmapi(ep)) /* nop */
		return 0;

	if (ep->transport_data && !cxlmi_is_mock_endpoint(ep)) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;

		close(mctp->fmapi_sd);
		mctp->fmapi_sd = -1;
		memset(&mctp->fmapi_addr, 0, sizeof(mctp->fmapi_addr));
	}

	ep->has_fmapi = false;
	return 0;
}

static void mctp_close(struct cxlmi_endpoint *ep)
{
	struct cxlmi_transport_mctp *mctp = ep->transport_data;

	if (cxlmi_endpoint_has_fmapi(ep)) {
		close(mctp->fmapi_sd);
		mctp->fmapi_sd = -1;
	}

	close(mctp->sd);
	mctp->sd = -1;
}

CXLMI_EXPORT void cxlmi_close(struct cxlmi_endpoint *ep)
{
	if (!ep)
		return;

	/* nothing is sent: the component goes on notifying, and is dropped */
	notify_close(ep);

	if (cxlmi_is_mock_endpoint(ep)) {
		mock_close(ep);
	} else if (ep->transport_data) {
		mctp_close(ep);
		free(ep->transport_data);
		ep->transport_data = NULL;
	} else {
		if (ep->fd >= 0) {
			close(ep->fd);
			ep->fd = -1;
		}
		if (ep->devname) {
			free(ep->devname);
			ep->devname = NULL;
		}
	}

	list_del(&ep->entry);
	free(ep);
}

/*
 * Check @rsp, a reply to @req of @len bytes: the whole of it, as the
 * transport received it. A reply that fails these checks is not one the
 * library can trust: -EPROTO, as for any other malformed reply. A reply
 * that passes them returns its return code.
 *
 * A reply longer than @min_length passes: CXL r4.0 Section 8.2.10 lets a
 * later revision append fields to an output payload, "in a way where
 * software written using the earlier definition will continue to work
 * correctly", which ignores what it does not know. Each command checks
 * what its payload says of its own length (a count of entries, a length
 * it asked for), and cci_rsp_deliver() gives it no more than its buffer
 * holds.
 */
int sanity_check_mctp_rsp(struct cxlmi_endpoint *ep,
			  struct cxlmi_cci_msg *req, struct cxlmi_cci_msg *rsp,
			  size_t len, size_t min_length)
{
	uint32_t pl_length;
	uint16_t return_code;
	struct cxlmi_ctx *ctx = ep->ctx;

	if (len < sizeof(*rsp)) {
		cxlmi_msg(ctx, LOG_ERR, "Too short to read error code\n");
		return -EPROTO;
	}

	/*
	 * Bits[3:0] are the Message Category, bits[7:4] are reserved (CXL
	 * r4.0 Table 7-16), and "the receiver should ignore them" (Table
	 * 1-1, Reserved)
	 */
	if ((rsp->category & CXL_MCTP_CATEGORY_MASK) !=
	    CXL_MCTP_CATEGORY_RSP) {
		cxlmi_msg(ctx, LOG_ERR, "Message not a response\n");
		return -EPROTO;
	}
	if (rsp->tag != req->tag) {
		cxlmi_msg(ctx, LOG_ERR, "Reply has wrong tag %d %d\n",
			  rsp->tag, req->tag);
		return -EPROTO;
	}
	if ((rsp->command != req->command) ||
	    (rsp->command_set != req->command_set)) {
		cxlmi_msg(ctx, LOG_ERR, "Response to wrong command\n");
		return -EPROTO;
	}

	/* Table 7-16: byte 7 Bit[7], BO, and Vendor Specific Extended Status */
	ep->last_status = (struct cxlmi_reply_status) {
		.valid = true,
		.bo = rsp->pl_length[2] & CXLMI_CCI_BO,
		.vendor_status = le16_to_cpu(rsp->vendor_ext_status),
	};

	/*
	 * The Message Payload is as long as the Message Payload Length says
	 * (Table 7-16), whatever the Return Code: check it for every reply,
	 * before taking its Return Code.
	 */
	pl_length = cci_msg_pl_length(rsp);
	if (len - sizeof(*rsp) != pl_length) {
		cxlmi_msg(ctx, LOG_ERR,
			"Payload length not matching expected part of full message %zu %d\n",
			  len - sizeof(*rsp), pl_length);
		ep->last_status.valid = false;
		return -EPROTO;
	}

	return_code = le16_to_cpu(rsp->return_code);
	if (return_code != 0) {
		if (return_code != CXLMI_RET_BACKGROUND)
			cxlmi_msg(ctx, LOG_ERR, "Error code in response: %d\n",
				  return_code);
		return return_code;
	}

	/* a command's own payload only comes with Success */
	if (len < min_length) {
		cxlmi_msg(ctx, LOG_ERR,
			  "Response of %zu bytes, shorter than %zu\n",
			  len, min_length);
		ep->last_status.valid = false;
		return -EPROTO;
	}

	return 0;
}

/*
 * Give the command @rsp, its buffer of @rsp_sz bytes (a CCI message header
 * at least), the reply @whole of @len bytes, checked whole: as much of it
 * as fits, the rest of @rsp set to 0. Of a reply longer than @rsp_sz, the
 * command gets what it has room for, and the Message Payload Length of what
 * it got, as from the ioctl, which copies no more than it is asked for: a
 * command reads no further than that, and the bytes it did not ask for are
 * fields appended by a later revision (CXL r4.0 Section 8.2.10), or more
 * entries than it asked for, which its count of them shows.
 */
void cci_rsp_deliver(struct cxlmi_cci_msg *rsp, size_t rsp_sz,
		     const struct cxlmi_cci_msg *whole, size_t len)
{
	size_t n = len < rsp_sz ? len : rsp_sz;

	if (rsp != whole)
		memcpy(rsp, whole, n);
	memset((uint8_t *)rsp + n, 0, rsp_sz - n);
	if (len > rsp_sz) {
		/* bits[7:5] of byte 7, BO among them, as received (Table 7-16) */
		uint8_t hi = rsp->pl_length[2] & ~CXLMI_CCI_PL_LENGTH_HI_MASK;

		cci_msg_set_pl_length(rsp, rsp_sz - sizeof(*rsp));
		rsp->pl_length[2] |= hi;
	}
}

/*
 * Wait for, and receive whole, the reply to @req on the MCTP socket @sd:
 * until the endpoint's timeout has passed since this was called, just after
 * @req was sent. A reply that fits in @rsp, of @rsp_sz bytes, is received
 * into it, and *@whole set to @rsp; a longer one into a buffer of its own
 * length, which *@whole is set to and the caller frees. Its length is that
 * of one MCTP message, which the kernel bounds: 64 KiB in Linux, its MCTP
 * message type byte included, which recvfrom() does not return, so 65535
 * bytes (since 4a992bbd3650 "mctp: Implement message fragmentation &
 * reassembly").
 *
 * A reply whose CCI Message Tag is not @req's answers another request: one
 * that timed out, and whose reply came too late (the kernel still delivers
 * it while it keeps the request's MCTP tag). Discard it and keep waiting, as
 * "Requesters may discard responses that arrive after the command timeout
 * period has lapsed" (CXL r4.0 Section 9.20.2). Taken as this command's
 * reply instead, it would leave this command's own reply queued for the
 * next one, and so on: every later command would fail.
 *
 * The kernel delivers a reply by its MCTP tag, whatever its message type
 * byte. One whose type is not @type, the request's, is not a reply to it:
 * a CXL message over MCTP "shall set the Integrity Check (IC) bit to 0b"
 * (DSP0234 and DSP0281 1.0.0, Section 7.4.1), so 87h or 88h is not one,
 * and nor is a message of the other CXL type. The kernel has delivered it
 * as the reply, and gives the request no other: -EPROTO.
 *
 * Returns the length received, or a negative errno (-ETIMEDOUT for none).
 */
static ssize_t mctp_recv_rsp(struct cxlmi_endpoint *ep, int sd, uint8_t type,
			     struct cxlmi_cci_msg *req,
			     struct cxlmi_cci_msg *rsp, size_t rsp_sz,
			     struct cxlmi_cci_msg **whole)
{
	struct pollfd pollfds[1] = { { .fd = sd, .events = POLLIN } };
	struct timespec deadline, now, left;
	struct sockaddr_mctp addrrx;
	struct cxlmi_cci_msg *buf;
	bool has_deadline = false;
	socklen_t addrlen;
	int rc, timeout = -1;
	ssize_t len, got;

	/* @rsp until a reply needs a buffer of its own */
	*whole = rsp;

	if (ep->timeout_ms && !clock_gettime(CLOCK_MONOTONIC, &deadline)) {
		deadline.tv_sec += ep->timeout_ms / 1000;
		deadline.tv_nsec += (long)(ep->timeout_ms % 1000) * 1000000;
		if (deadline.tv_nsec >= nsec_per_sec) {
			deadline.tv_nsec -= nsec_per_sec;
			deadline.tv_sec += 1;
		}
		has_deadline = true;
	}

	while (1) {
		if (has_deadline) {
			if (clock_gettime(CLOCK_MONOTONIC, &now))
				timeout = ep->timeout_ms;
			else if (timespec_cmp(&now, &deadline, >=))
				break;	/* no more reading past it */
			else {
				timespec_sub(&deadline, &now, &left);
				/* round up: poll() would return early */
				timeout = left.tv_sec * 1000 +
					(left.tv_nsec + 999999) / 1000000;
			}
		} else if (ep->timeout_ms) {
			timeout = ep->timeout_ms;
		}

		rc = poll(pollfds, 1, timeout);
		if (rc == 0) {
			break;
		} else if (rc < 0) {
			rc = -errno;
			if (rc == -EINTR)
				continue;
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Failed polling on MCTP socket: %s\n",
				  strerror(-rc));
			return rc;
		}

		/*
		 * Its whole length, and as much of it as fits in @rsp, left
		 * queued: MSG_TRUNC gives the length of the message, not that
		 * of what was copied (AF_MCTP has both flags from 833ef3b91de6,
		 * Linux 5.15)
		 */
		memset(rsp, 0, rsp_sz);
		addrlen = sizeof(addrrx);
		len = recvfrom(sd, rsp, rsp_sz, MSG_PEEK | MSG_TRUNC,
			       (struct sockaddr *)&addrrx, &addrlen);
		if (len < 0)
			goto recv_failed;

		buf = rsp;
		if ((size_t)len > rsp_sz) {
			buf = malloc(len);
			if (!buf)
				return -ENOMEM;
		}
		/*
		 * Taken off the queue: a reply, or another's to discard. Not
		 * waited for: the message peeked at is there, unless another
		 * reader of the socket took it, which the library does not
		 * do (commands to an endpoint are not sent concurrently), so
		 * that it fails rather than blocks with no timeout. The
		 * address is zeroed: a shorter one leaves the rest unwritten.
		 */
		memset(&addrrx, 0, sizeof(addrrx));
		addrlen = sizeof(addrrx);
		got = recvfrom(sd, buf, buf == rsp ? rsp_sz : (size_t)len,
			       MSG_TRUNC | MSG_DONTWAIT,
			       (struct sockaddr *)&addrrx, &addrlen);
		if (got != len) {
			rc = got < 0 ? -errno : -EIO;
			if (buf != rsp)
				free(buf);
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Failed to receive on MCTP socket: %s\n",
				  strerror(-rc));
			return rc;
		}

		if (addrlen < sizeof(addrrx) ||
		    addrrx.smctp_family != AF_MCTP ||
		    addrrx.smctp_type != type) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Reply of MCTP message type %02xh to a request of %02xh\n",
				  addrrx.smctp_type, type);
			if (buf != rsp)
				free(buf);
			return -EPROTO;
		}

		/* the tag is all a reply needs to show it is another's */
		if (len > (ssize_t)offsetof(struct cxlmi_cci_msg, tag) &&
		    buf->tag != req->tag) {
			cxlmi_msg(ep->ctx, LOG_WARNING,
				  "Discarding a reply with tag %d, waiting for tag %d\n",
				  buf->tag, req->tag);
			if (buf != rsp)
				free(buf);
			continue;
		}

		*whole = buf;
		return len;
	}

	cxlmi_msg(ep->ctx, LOG_DEBUG, "Timeout on MCTP socket\n");
	return -ETIMEDOUT;

recv_failed:
	rc = -errno;
	cxlmi_msg(ep->ctx, LOG_ERR, "Failed to receive on MCTP socket: %s\n",
		  strerror(-rc));
	return rc;
}

/*
 * "The CXL FM API message body over MCTP shall be less than or equal to
 * 1088 bytes", "a maximum of 1024 bytes" of it the message payload: DSP0234
 * 1.0.0 Section 7.5, and of a CXL Type 3 CCI message, DSP0281 1.0.0
 * Section 7.5. A component limits its replies to it (CXL r4.0 Table 8-218,
 * Response Message Limit, at most 1024 bytes). A reply of @len bytes
 * received on an MCTP socket, the outermost of a tunnel, with a longer
 * Message Payload is malformed: -EPROTO.
 *
 * A request is sent whatever its size: the component discards one longer
 * than it takes, and "shall return ... 'Invalid Payload Length'" for it
 * (CXL r4.0 Table 8-216, Maximum Supported Message Size).
 */
static int mctp_check_rsp_size(struct cxlmi_endpoint *ep, size_t len)
{
	if (len <= sizeof(struct cxlmi_cci_msg) + CXLMI_MCTP_PL_MAX)
		return 0;

	cxlmi_msg(ep->ctx, LOG_ERR,
		  "Reply over MCTP with %zu bytes of payload, more than %d\n",
		  len - sizeof(struct cxlmi_cci_msg), CXLMI_MCTP_PL_MAX);
	return -EPROTO;
}

/*
 * Send the request @req of @req_sz bytes on the MCTP socket @sd, to @addr.
 * What is queued on @sd is discarded first: commands to an endpoint are not
 * sent concurrently, so it is the reply to an earlier request, which timed
 * out ("Requesters may discard responses that arrive after the command
 * timeout period has lapsed", CXL r4.0 Section 9.20.2). Left queued, it
 * would be taken as the reply to a later request, once the Message Tag, of
 * 8 bits and shared by the endpoint's sockets, comes round to its own.
 *
 * Returns what sendto() does.
 */
static ssize_t mctp_send_req(struct cxlmi_endpoint *ep, int sd,
			     const struct sockaddr_mctp *addr,
			     const struct cxlmi_cci_msg *req, size_t req_sz)
{
	struct pollfd pollfds[1] = { { .fd = sd, .events = POLLIN } };
	struct cxlmi_cci_msg late;
	int i;

	/* a peer is owed 8 replies at most, one per MCTP tag: more is a flood */
	for (i = 0; i <= MCTP_TAG_MASK && poll(pollfds, 1, 0) > 0; i++) {
		if (recvfrom(sd, &late, sizeof(late), MSG_TRUNC | MSG_DONTWAIT,
			     NULL, NULL) < 0)
			break;
		cxlmi_msg(ep->ctx, LOG_WARNING,
			  "Discarding a reply that came too late\n");
	}

	return sendto(sd, req, req_sz, 0, (const struct sockaddr *)addr,
		      sizeof(*addr));
}

static int send_mctp_direct(struct cxlmi_endpoint *ep, bool fmapi,
			    struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			    struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			    size_t rsp_msg_sz_min)
{
	ssize_t len;
	int rc;
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	int sd = !fmapi ? mctp->sd : mctp->fmapi_sd;
	struct sockaddr_mctp addr = !fmapi ? mctp->addr : mctp->fmapi_addr;
	struct cxlmi_cci_msg *whole;

	memset(rsp_msg, 0, rsp_msg_sz);

	if (mctp_send_req(ep, sd, &addr, req_msg, req_msg_sz) < 0) {
		rc = -errno;
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Failed to send on MCTP socket: %s\n", strerror(-rc));
		return rc;
	}

	len = mctp_recv_rsp(ep, sd, addr.smctp_type, req_msg, rsp_msg,
			    rsp_msg_sz, &whole);
	if (len < 0)
		return len;

	rc = mctp_check_rsp_size(ep, len);
	if (!rc)
		rc = sanity_check_mctp_rsp(ep, req_msg, whole, len,
					   rsp_msg_sz_min);
	cci_rsp_deliver(rsp_msg, rsp_msg_sz, whole, len);
	if (whole != rsp_msg)
		free(whole);
	return rc;
}

/*
 * A new Message Tag for a request sent on @ep: one an MCTP endpoint's
 * socket has not had since it wrapped, for the request it sends; another
 * of the endpoint's own for a message a tunnel carries, and for any over
 * the ioctl or to the mock. "New Message Tags shall be used every time
 * that a request is retransmitted" (CXL r4.0 Section 9.20.2): a caller
 * that sends a command again after it timed out retransmits it, and each
 * message of it, every hop's included, has a new tag.
 */
static uint8_t cci_next_tag(struct cxlmi_endpoint *ep, bool on_socket)
{
	if (on_socket && ep->transport_data && !cxlmi_is_mock_endpoint(ep)) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;

		return mctp->tag++;
	}
	return ep->tag++;
}

/*
 * Tunneling: CXL r4.0 Tunnel Management Command (5300h, Section 7.6.7.3.1,
 * Tables 7-39 and 7-40) and Fabric Crawl Out (5701h, Section 7.7.13.2,
 * Tables 7-115 and 7-116). Each hop of a struct cxlmi_tunnel_info is one
 * of them, carrying the CCI message of the next hop, or of the command.
 * Their responses share one header.
 */
struct tunnel_5300_req {
	uint8_t id;		/* Port or LD ID */
	uint8_t target_type;
	uint16_t command_size;
	uint8_t message[];
} __attribute__((packed));

struct tunnel_5701_req {
	uint16_t target;
	uint8_t target_type;
	uint8_t rsvd;
	uint16_t command_size;
	uint8_t message[];
} __attribute__((packed));

struct tunnel_rsp {
	uint16_t length;	/* Response Length */
	uint16_t rsvd;
	uint8_t message[];
} __attribute__((packed));

#define TUNNEL_5300_TARGET_PORT_OR_LD	0x0
#define TUNNEL_5300_TARGET_LD_POOL_CCI	0x1
#define TUNNEL_5701_TARGET_PORT		0x0
#define TUNNEL_5701_TARGET_PID		0x1

/* The largest @id of each hop type, CXL r4.0 Tables 7-39 and 7-115 */
static long tunnel_hop_max_id(uint8_t type)
{
	switch (type) {
	case CXLMI_TUNNEL_HOP_PORT:
	case CXLMI_TUNNEL_HOP_LD:
	case CXLMI_TUNNEL_HOP_PBR_PORT:
		return 0xff;	/* a 1-byte Port or LD ID; Bits[7:0] */
	case CXLMI_TUNNEL_HOP_LD_POOL:
		return 0;	/* no target ID */
	case CXLMI_TUNNEL_HOP_PBR_PID:
	case CXLMI_TUNNEL_HOP_GAE_PROXY:
		return 0xfff;	/* PBR-ID, Bits[11:0]; Table 7-178 */
	default:
		return -1;
	}
}

CXLMI_EXPORT bool cxlmi_tunnel_equal(const struct cxlmi_tunnel_info *a,
				     const struct cxlmi_tunnel_info *b)
{
	static const struct cxlmi_tunnel_info none;

	if (!a)
		a = &none;
	if (!b)
		b = &none;
	for (int i = 0; i < CXLMI_TUNNEL_MAX_HOPS; i++) {
		if (a->hops[i].type != b->hops[i].type ||
		    a->hops[i].id != b->hops[i].id)
			return false;
	}
	return true;
}

/*
 * The number of hops of @ti, or -EINVAL if @ti is not a path the library
 * can send: see struct cxlmi_tunnel_info.
 */
static int tunnel_num_hops(const struct cxlmi_tunnel_info *ti)
{
	int n = 0, i;

	if (!ti)
		return 0;
	while (n < CXLMI_TUNNEL_MAX_HOPS &&
	       ti->hops[n].type != CXLMI_TUNNEL_HOP_NONE) {
		const struct cxlmi_tunnel_hop *h = &ti->hops[n];
		long max = tunnel_hop_max_id(h->type);

		if (max < 0 || h->id > max)
			goto inval;
		/* the proxy hop is a path of its own */
		if (h->type == CXLMI_TUNNEL_HOP_GAE_PROXY && n)
			goto inval;
		n++;
	}
	for (i = n; i < CXLMI_TUNNEL_MAX_HOPS; i++)
		if (ti->hops[i].type || ti->hops[i].id)
			goto inval;
	if (n > 1 && ti->hops[0].type == CXLMI_TUNNEL_HOP_GAE_PROXY)
		goto inval;
	return n;
inval:
	return -EINVAL;
}

static bool tunnel_hop_is_crawl_out(const struct cxlmi_tunnel_hop *h)
{
	return h->type == CXLMI_TUNNEL_HOP_PBR_PORT ||
		h->type == CXLMI_TUNNEL_HOP_PBR_PID;
}

/* The size of the request header of the command that makes hop @h */
static size_t tunnel_req_hdr_size(const struct cxlmi_tunnel_hop *h)
{
	return tunnel_hop_is_crawl_out(h) ? sizeof(struct tunnel_5701_req) :
		sizeof(struct tunnel_5300_req);
}

/*
 * The CCI messages of a tunneled command, nested in one buffer: msg[0] is
 * the request of hop 0, the whole buffer; msg[i] the request of hop i,
 * inside the payload of msg[i - 1]; and msg[n] a copy of the command,
 * inside msg[n - 1]. size[i] is the size of msg[i].
 */
struct tunnel_msgs {
	int n;
	struct cxlmi_cci_msg *msg[CXLMI_TUNNEL_MAX_HOPS + 1];
	size_t size[CXLMI_TUNNEL_MAX_HOPS + 1];
};

static void tunnel_msgs_free(struct tunnel_msgs *t)
{
	free(t->msg[0]);
	t->msg[0] = NULL;
}

/*
 * Wrap @req_msg in the @n (at least 1) hops of @ti. Fails with -E2BIG if a
 * message to carry is larger than the 16-bit Command Size of the hop that
 * carries it. On failure nothing is left to free; on success, the caller
 * frees @t with tunnel_msgs_free().
 */
static int tunnel_wrap(struct cxlmi_endpoint *ep,
		       const struct cxlmi_tunnel_info *ti, int n,
		       struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		       struct tunnel_msgs *t)
{
	uint8_t *buf;
	size_t off, sz;
	int i;

	CXLMI_BUILD_BUG_ON(sizeof(struct tunnel_5300_req) != 0x04);
	CXLMI_BUILD_BUG_ON(sizeof(struct tunnel_5701_req) != 0x06);
	CXLMI_BUILD_BUG_ON(sizeof(struct tunnel_rsp) != 0x04);

	*t = (struct tunnel_msgs) { 0 };
	if (n < 1 || n > CXLMI_TUNNEL_MAX_HOPS)
		return -EINVAL;

	/* the sizes, from the command out */
	sz = req_msg_sz;
	t->size[n] = sz;
	for (i = n - 1; i >= 0; i--) {
		if (sz > UINT16_MAX) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Tunneled message of %zu bytes is larger than a Command Size\n",
				  sz);
			return -E2BIG;
		}
		sz += sizeof(struct cxlmi_cci_msg) +
			tunnel_req_hdr_size(&ti->hops[i]);
		t->size[i] = sz;
	}

	buf = calloc(1, sz);
	if (!buf)
		return -ENOMEM;
	t->n = n;

	/* the requests, from hop 0 in, each followed by the one it carries */
	for (i = 0, off = 0; i < n; i++) {
		const struct cxlmi_tunnel_hop *h = &ti->hops[i];
		struct cxlmi_cci_msg *req = (struct cxlmi_cci_msg *)(buf + off);
		size_t pl_sz = t->size[i] - sizeof(*req);
		uint16_t inner_sz = t->size[i + 1];

		t->msg[i] = req;
		*req = (struct cxlmi_cci_msg) {
			.category = CXL_MCTP_CATEGORY_REQ,
			/* the outermost tag must be unique on the socket */
			.tag = cci_next_tag(ep, !i),
		};
		cci_msg_set_pl_length(req, pl_sz);

		if (tunnel_hop_is_crawl_out(h)) {
			struct tunnel_5701_req *r = (void *)req->payload;

			req->command_set = PBR_SWITCH;
			req->command = FABRIC_CRAWL_OUT;
			r->target = cpu_to_le16(h->id);
			r->target_type =
				h->type == CXLMI_TUNNEL_HOP_PBR_PID ?
				TUNNEL_5701_TARGET_PID :
				TUNNEL_5701_TARGET_PORT;
			r->command_size = cpu_to_le16(inner_sz);
		} else {
			struct tunnel_5300_req *r = (void *)req->payload;

			req->command_set = MLD_PORT;
			req->command = TUNNEL_MANAGEMENT_COMMAND;
			r->target_type =
				h->type == CXLMI_TUNNEL_HOP_LD_POOL ?
				TUNNEL_5300_TARGET_LD_POOL_CCI :
				TUNNEL_5300_TARGET_PORT_OR_LD;
			/* "Valid only when Target Type is 0" */
			r->id = h->id;
			r->command_size = cpu_to_le16(inner_sz);
		}
		off += t->size[i] - inner_sz;
	}
	t->msg[n] = (struct cxlmi_cci_msg *)(buf + off);
	memcpy(t->msg[n], req_msg, req_msg_sz);
	return 0;
}

/* The size of the reply to t->msg[0] that carries a reply of @rsp_msg_sz */
static size_t tunnel_rsp_size(const struct tunnel_msgs *t, size_t rsp_msg_sz)
{
	return t->n * (sizeof(struct cxlmi_cci_msg) +
		       sizeof(struct tunnel_rsp)) + rsp_msg_sz;
}

/*
 * Unwrap a reply to t->msg[0]: @pl, of @pl_len bytes, is its payload, a
 * tunnel response whose CCI header the caller has checked, received
 * whole. At each hop, Response Length is the "Number of valid bytes in
 * Response Message" (CXL r4.0 Tables 7-40 and 7-116): it may not be more
 * than the bytes that are left, and those bytes are the message, which
 * must answer the request the hop carried and whose own Message Payload
 * Length must agree with them. Bytes after them, fields appended to the
 * hop's response by a later revision (Section 8.2.10), are ignored. The
 * command's reply, which may be longer than the command asks for, is
 * checked whole, and given to @rsp_msg as cci_rsp_deliver() does.
 *
 * Returns 0; a return code from a hop or the command; or -EPROTO for a
 * reply that does not add up.
 */
static int tunnel_unwrap(struct cxlmi_endpoint *ep,
			 const struct tunnel_msgs *t,
			 uint8_t *pl, size_t pl_len,
			 struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			 size_t rsp_msg_sz_min)
{
	for (int i = 0; i < t->n; i++) {
		struct tunnel_rsp *t_rsp = (struct tunnel_rsp *)pl;
		struct cxlmi_cci_msg *inner;
		size_t len;
		int rc;

		if (pl_len < sizeof(*t_rsp)) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Tunnel response %d too short: %zu bytes\n",
				  i, pl_len);
			return -EPROTO;
		}
		len = le16_to_cpu(t_rsp->length);
		if (len > pl_len - sizeof(*t_rsp)) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Tunnel %d length %zu past the %zu bytes received\n",
				  i, len, pl_len - sizeof(*t_rsp));
			return -EPROTO;
		}
		if (len < pl_len - sizeof(*t_rsp))
			cxlmi_msg(ep->ctx, LOG_DEBUG,
				  "Tunnel %d: %zu bytes after the response message ignored\n",
				  i, pl_len - sizeof(*t_rsp) - len);
		inner = (struct cxlmi_cci_msg *)t_rsp->message;

		if (i < t->n - 1) {
			rc = sanity_check_mctp_rsp(ep, t->msg[i + 1], inner,
					len, sizeof(*inner) + sizeof(*t_rsp));
			if (rc)
				return rc;
			pl = inner->payload;
			pl_len = len - sizeof(*inner);
			continue;
		}

		/* the command's own reply */
		rc = sanity_check_mctp_rsp(ep, t->msg[t->n], inner, len,
					   rsp_msg_sz_min);
		if (rc)
			return rc;
		cci_rsp_deliver(rsp_msg, rsp_msg_sz, inner, len);
	}
	return 0;
}

/*
 * Over MCTP, every hop's command is an FM-API one (5300h or 5701h): the
 * request of the first hop goes on the FM-API socket, whatever it carries.
 */
static int send_mctp_tunnel(struct cxlmi_endpoint *ep,
			    const struct cxlmi_tunnel_info *ti, int n,
			    struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			    struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			    size_t rsp_msg_sz_min)
{
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	struct cxlmi_cci_msg *t_rsp_msg = NULL, *whole;
	struct tunnel_msgs t;
	size_t t_rsp_msg_sz;
	ssize_t len;
	int rc;

	cxlmi_msg(ep->ctx, LOG_DEBUG, "%d level tunnel of opcode %02x%02x\n",
		  n, req_msg->command_set, req_msg->command);

	rc = tunnel_wrap(ep, ti, n, req_msg, req_msg_sz, &t);
	if (rc)
		goto out;

	t_rsp_msg_sz = tunnel_rsp_size(&t, rsp_msg_sz);
	t_rsp_msg = calloc(1, t_rsp_msg_sz);
	if (!t_rsp_msg) {
		rc = -ENOMEM;
		goto out;
	}

	len = mctp_send_req(ep, mctp->fmapi_sd, &mctp->fmapi_addr, t.msg[0],
			    t.size[0]);
	if (len != (ssize_t)t.size[0]) {
		/* sent in part: no errno from sendto() */
		rc = len < 0 ? -errno : -EIO;
		cxlmi_msg(ep->ctx, LOG_ERR, "Failed to send whole request: %s\n",
			  strerror(-rc));
		goto out;
	}

	len = mctp_recv_rsp(ep, mctp->fmapi_sd, mctp->fmapi_addr.smctp_type,
			    t.msg[0], t_rsp_msg, t_rsp_msg_sz, &whole);
	if (len < 0) {
		rc = len;
		goto out;
	}

	/*
	 * The first hop's reply: its length depends on what it carries, e.g.
	 * a failed command has no payload. Only its header must be there.
	 */
	rc = mctp_check_rsp_size(ep, len);
	if (!rc)
		rc = sanity_check_mctp_rsp(ep, t.msg[0], whole, len,
				sizeof(*whole) + sizeof(struct tunnel_rsp));
	if (!rc)
		rc = tunnel_unwrap(ep, &t, whole->payload,
				   len - sizeof(*whole), rsp_msg, rsp_msg_sz,
				   rsp_msg_sz_min);
	if (whole != t_rsp_msg)
		free(whole);
out:
	free(t_rsp_msg);
	tunnel_msgs_free(&t);
	return rc;
}

/*
 * The opcode that the kernel sends for each of its named commands, by
 * command ID: those of cxl_mem_commands[] in drivers/cxl/core/mbox.c
 * (CXL_CMD() and CXL_MBOX_OP_*), with the release that added each. 0 is
 * none: INVALID, and RAW, which sends the opcode it is given.
 */
static const uint16_t ioctl_named_opcode[CXLMI_IOCTL_ID_NR] = {
	/* Linux 5.12; IDENTIFY is Identify Memory Device */
	[CXLMI_IOCTL_ID_IDENTIFY]		= 0x4000,
	[CXLMI_IOCTL_ID_GET_SUPPORTED_LOGS]	= 0x0400,
	[CXLMI_IOCTL_ID_GET_FW_INFO]		= 0x0200,
	[CXLMI_IOCTL_ID_GET_PARTITION_INFO]	= 0x4100,
	[CXLMI_IOCTL_ID_GET_LSA]		= 0x4102,
	[CXLMI_IOCTL_ID_GET_HEALTH_INFO]	= 0x4200,
	[CXLMI_IOCTL_ID_GET_LOG]		= 0x0401,
	/*
	 * Linux 5.14. Linux 6.4 deprecated GET_POISON, INJECT_POISON,
	 * CLEAR_POISON, SCAN_MEDIA and GET_SCAN_MEDIA: it lists them no more,
	 * and refuses their opcodes as raw commands too.
	 */
	[CXLMI_IOCTL_ID_SET_PARTITION_INFO]	= 0x4101,
	[CXLMI_IOCTL_ID_SET_LSA]		= 0x4103,
	[CXLMI_IOCTL_ID_GET_ALERT_CONFIG]	= 0x4201,
	[CXLMI_IOCTL_ID_SET_ALERT_CONFIG]	= 0x4202,
	[CXLMI_IOCTL_ID_GET_SHUTDOWN_STATE]	= 0x4203,
	[CXLMI_IOCTL_ID_SET_SHUTDOWN_STATE]	= 0x4204,
	[CXLMI_IOCTL_ID_GET_POISON]		= 0x4300,
	[CXLMI_IOCTL_ID_INJECT_POISON]		= 0x4301,
	[CXLMI_IOCTL_ID_CLEAR_POISON]		= 0x4302,
	[CXLMI_IOCTL_ID_GET_SCAN_MEDIA_CAPS]	= 0x4303,
	[CXLMI_IOCTL_ID_SCAN_MEDIA]		= 0x4304,
	[CXLMI_IOCTL_ID_GET_SCAN_MEDIA]		= 0x4305,
	/* Linux 6.8 */
	[CXLMI_IOCTL_ID_GET_TIMESTAMP]		= 0x0300,
	/* Linux 6.10 */
	[CXLMI_IOCTL_ID_GET_LOG_CAPS]		= 0x0402,
	[CXLMI_IOCTL_ID_CLEAR_LOG]		= 0x0403,
	[CXLMI_IOCTL_ID_GET_SUP_LOG_SUBLIST]	= 0x0405,
};

/*
 * Learn which named commands the kernel has for the device, with
 * CXL_MEM_QUERY_COMMANDS: the number of entries first, then the entries.
 *
 * The kernel lists every slot of its table, whether the device supports
 * the command or not (CXL_MEM_COMMAND_FLAG_ENABLED, from Linux 6.3, says
 * which), so the list holds entries of ID 0 for the IDs it has no command
 * for: RAW without CONFIG_CXL_MEM_RAW_COMMANDS, and from Linux 6.4 the
 * deprecated poison and scan media ones. Those, RAW and IDs past the last
 * this library knows are left out. A device whose ioctl has no
 * CXL_MEM_QUERY_COMMANDS (ENOTTY) has no named commands. Returns 0, or a
 * negative errno.
 */
static int ioctl_query_named(struct cxlmi_endpoint *ep)
{
	struct cxl_mem_query_commands count = { .n_commands = 0 };
	struct cxl_mem_query_commands *q;
	struct cxlmi_ctx *ctx = ep->ctx;
	uint32_t i, n;
	int rc;

	/* as the header the library is built with has them */
	CXLMI_BUILD_BUG_ON((int)CXL_MEM_COMMAND_ID_IDENTIFY !=
			   CXLMI_IOCTL_ID_IDENTIFY);
	CXLMI_BUILD_BUG_ON((int)CXL_MEM_COMMAND_ID_RAW != CXLMI_IOCTL_ID_RAW);
	CXLMI_BUILD_BUG_ON((int)CXL_MEM_COMMAND_ID_GET_LOG !=
			   CXLMI_IOCTL_ID_GET_LOG);
	CXLMI_BUILD_BUG_ON((int)CXL_MEM_COMMAND_ID_SET_SHUTDOWN_STATE !=
			   CXLMI_IOCTL_ID_SET_SHUTDOWN_STATE);
	CXLMI_BUILD_BUG_ON((int)CXL_MEM_COMMAND_ID_GET_SCAN_MEDIA_CAPS !=
			   CXLMI_IOCTL_ID_GET_SCAN_MEDIA_CAPS);

	if (ioctl(ep->fd, CXL_MEM_QUERY_COMMANDS, &count) < 0) {
		rc = -errno;
		if (rc == -ENOTTY) {
			cxlmi_msg(ctx, LOG_DEBUG,
				  "%s: no command query, all commands raw\n",
				  ep->devname);
			return 0;
		}
		cxlmi_msg(ctx, LOG_ERR, "%s: command query failed: %s\n",
			  ep->devname, strerror(-rc));
		return rc;
	}

	n = count.n_commands;
	if (!n)
		return 0;

	/* SIZE_MAX, which calloc() fails, if it overflows */
	q = calloc(1, struct_size(q, commands, n));
	if (!q)
		return -ENOMEM;
	q->n_commands = n;

	if (ioctl(ep->fd, CXL_MEM_QUERY_COMMANDS, q) < 0) {
		rc = -errno;
		cxlmi_msg(ctx, LOG_ERR, "%s: command query failed: %s\n",
			  ep->devname, strerror(-rc));
		free(q);
		return rc;
	}

	/* the kernel fills in n entries, and leaves n_commands as it was */
	for (i = 0; i < n; i++) {
		const struct cxl_command_info *info = &q->commands[i];

		if (info->id >= CXLMI_IOCTL_ID_NR ||
		    !ioctl_named_opcode[info->id])
			continue;

		ep->ioctl_named[info->id] = (struct cxlmi_ioctl_named) {
			.listed = true,
			.size_in = info->size_in,
		};
		cxlmi_msg(ctx, LOG_DEBUG,
			  "%s: opcode %04x is command %u, flags 0x%x\n",
			  ep->devname, ioctl_named_opcode[info->id],
			  info->id, info->flags);
	}

	free(q);
	return 0;
}

/*
 * Fill in @cmd to send @opcode with the @in_sz bytes at @in, and room for
 * @out_sz at @out. An opcode the kernel listed a named command for goes by
 * that command's ID, any other as a raw command: the choice is the
 * kernel's, and whichever way it refuses the command, that is the
 * caller's error. A zero-padded input it needs is in @pad, for the caller
 * to free.
 *
 * The kernel takes no other input size of a named command than its own,
 * if fixed, and refuses any other (ENOMEM). Set Partition Info is 9 bytes
 * (CXL r4.0 Table 8-311), and 0Ah in the kernel's table, which is what
 * ndctl sends: it alone goes zero-padded to the kernel's size.
 *
 * A named command's output is no longer than out.size from Linux 5.19,
 * as a raw command's: before 6dd0e5cc87b3, the kernel copied out as much
 * of a variable one as the device gave, up to the payload size, past
 * out.size. So the ioctl transport needs Linux 5.19 or later.
 */
static int ioctl_cmd_init(struct cxlmi_endpoint *ep,
			  struct cxl_send_command *cmd, uint16_t opcode,
			  void *in, size_t in_sz, void *out, size_t out_sz,
			  void **pad)
{
	const struct cxlmi_ioctl_named *named = NULL;
	uint32_t id;

	*pad = NULL;
	for (id = 0; id < CXLMI_IOCTL_ID_NR; id++) {
		if (ioctl_named_opcode[id] == opcode &&
		    ep->ioctl_named[id].listed) {
			named = &ep->ioctl_named[id];
			break;
		}
	}

	*cmd = (struct cxl_send_command) {
		.in.size = in_sz,
		.in.payload = (__u64)(uintptr_t)in,
		.out.size = out_sz,
		.out.payload = (__u64)(uintptr_t)out,
	};

	if (!named) {
		cmd->id = CXL_MEM_COMMAND_ID_RAW;
		cmd->raw.opcode = opcode;
		cxlmi_msg(ep->ctx, LOG_DEBUG, "%s: opcode %04x as a raw command\n",
			  ep->devname, opcode);
		return 0;
	}

	/* raw.opcode must stay 0: it is reserved for a named command */
	cmd->id = id;
	cxlmi_msg(ep->ctx, LOG_DEBUG, "%s: opcode %04x as command %u\n",
		  ep->devname, opcode, id);

	if (opcode == 0x4101 && named->size_in != UINT32_MAX &&
	    in_sz < named->size_in) {
		*pad = calloc(1, named->size_in);
		if (!*pad)
			return -ENOMEM;
		if (in_sz)
			memcpy(*pad, in, in_sz);
		cmd->in.size = named->size_in;
		cmd->in.payload = (__u64)(uintptr_t)*pad;
	}

	return 0;
}


/* the smallest mailbox payload size Linux takes (drivers/cxl/pci.c) */
#define IOCTL_PAYLOAD_MIN	256

/*
 * The mailbox payload size of the memdev @ep has open, which the kernel
 * gives in /sys/bus/cxl/devices/memX/payload_max (Linux 5.12, b39cb1052a5c):
 * read at the first call, and kept. 0, -errno, or -EINVAL for a value that
 * is not a payload size, such as the empty line of a memdev without a
 * mailbox.
 */
static int ioctl_payload_max(struct cxlmi_endpoint *ep, size_t *size)
{
	char path[PATH_MAX], buf[32], *end;
	size_t v;
	ssize_t n;
	int fd, rc;

	if (ep->ioctl_payload_max) {
		*size = ep->ioctl_payload_max;
		return 0;
	}

	snprintf(path, sizeof(path), "/sys/bus/cxl/devices/%s/payload_max",
		 ep->devname);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		rc = -errno;
		cxlmi_msg(ep->ctx, LOG_ERR, "cannot open %s: %s\n", path,
			  strerror(-rc));
		return rc;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	rc = n < 0 ? -errno : 0;
	close(fd);
	if (rc) {
		cxlmi_msg(ep->ctx, LOG_ERR, "cannot read %s: %s\n", path,
			  strerror(-rc));
		return rc;
	}
	buf[n] = '\0';

	/* no payload is longer than its 21-bit length (CXL r4.0 Table 7-16) */
	for (end = buf, v = 0; *end >= '0' && *end <= '9'; end++) {
		v = v * 10 + (*end - '0');
		if (v > CXLMI_CCI_PL_LENGTH_MAX)
			break;
	}
	if (end == buf || (*end && strcmp(end, "\n")) || !v ||
	    v > CXLMI_CCI_PL_LENGTH_MAX) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%s is not a payload size: '%s'\n",
			  path, buf);
		return -EINVAL;
	}
	ep->ioctl_payload_max = v;
	*size = v;
	return 0;
}

static int send_ioctl_direct(struct cxlmi_endpoint *ep,
		      struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		      struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		      size_t rsp_msg_sz_min)
{
	int rc;
	struct cxlmi_ctx *ctx = ep->ctx;
	uint16_t opcode = req_msg->command | (req_msg->command_set << 8);
	struct cxl_send_command cmd;
	void *pad;

	/* The payload is the same, but take off the CCI message header */
	rc = ioctl_cmd_init(ep, &cmd, opcode, req_msg->payload,
			    req_msg_sz - sizeof(*req_msg), rsp_msg->payload,
			    rsp_msg_sz - sizeof(*rsp_msg), &pad);
	if (rc)
		return rc;

	/*
	 * The kernel refuses a raw command whose out.size is more than the
	 * mailbox payload size (drivers/cxl/core/mbox.c), and copies out no
	 * more than that of any command (drivers/cxl/pci.c): a raw command
	 * asks for no more. Linux refuses a mailbox of less than
	 * IOCTL_PAYLOAD_MIN bytes (drivers/cxl/pci.c), so payload_max is
	 * read only for a command that asks for more than that.
	 */
	if (cmd.id == CXL_MEM_COMMAND_ID_RAW &&
	    cmd.out.size > IOCTL_PAYLOAD_MIN) {
		size_t max = cmd.out.size;

		rc = ioctl_payload_max(ep, &max);
		if (rc) {
			free(pad);
			return rc;
		}
		if (cmd.out.size > max)
			cmd.out.size = max;
	}

	rc = ioctl(ep->fd, CXL_MEM_SEND_COMMAND, &cmd);
	if (rc < 0) {
		rc = -errno;
		cxlmi_msg(ctx, LOG_ERR, "ioctl failed for opcode %04x: %s\n",
			  opcode, strerror(-rc));
		free(pad);
		return rc;
	}
	free(pad);

	/* the kernel's retval is a 16-bit mailbox return code */
	if (cmd.retval > 0xffff) {
		cxlmi_msg(ctx, LOG_ERR,
			  "ioctl returned retval %#x, not a return code\n",
			  cmd.retval);
		return -EPROTO;
	}
	if (cmd.retval != 0) {
		if (cmd.retval != CXLMI_RET_BACKGROUND)
			cxlmi_msg(ctx, LOG_ERR,
				  "ioctl returned non zero retval %d\n",
				  cmd.retval);
		return cmd.retval;
	}
	/*
	 * The ioctl returns the output payload alone: give the response the
	 * length of the payload the kernel copied, as the other transports
	 * do, for callers that take variable-length replies.
	 */
	cci_msg_set_pl_length(rsp_msg, cmd.out.size);

	/*
	 * A reply shorter than the command's minimum fails, as over MCTP.
	 * A command that an earlier revision defined shorter has that
	 * earlier length for its minimum (e.g. Identify Memory Device,
	 * Get Event Interrupt Policy), so a CXL 2.0 device's reply passes.
	 */
	if (cmd.out.size < rsp_msg_sz_min - sizeof(*rsp_msg)) {
		cxlmi_msg(ctx, LOG_ERR,
			  "Response payload of %u bytes, shorter than %zu\n",
			  cmd.out.size, rsp_msg_sz_min - sizeof(*rsp_msg));
		return -EPROTO;
	}

	return 0;
}

/*
 * Over the mailbox ioctl, the kernel sends the first hop's command (5300h
 * or 5701h) as a raw command, in a CCI message of its own: hand it the
 * payload of t.msg[0], and unwrap the payload it returns.
 *
 * Its response is asked for as much of as the mailbox holds: the kernel
 * refuses a raw command whose out.size is more than its payload size
 * (drivers/cxl/core/mbox.c), and copies out no more than the device
 * returned. So the response comes whole, however much longer than the
 * command asks for its own reply is (CXL r4.0 Section 8.2.10), and every
 * hop's Response Length is checked against it, as tunnel_unwrap() does.
 */
static int send_ioctl_tunnel(struct cxlmi_endpoint *ep,
			     const struct cxlmi_tunnel_info *ti, int n,
			     struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			     struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			     size_t rsp_msg_sz_min)
{
	struct cxl_send_command cmd;
	struct tunnel_msgs t;
	void *pad = NULL;
	uint8_t *t_rsp = NULL;
	size_t t_rsp_sz;
	uint16_t opcode;
	int rc;

	cxlmi_msg(ep->ctx, LOG_DEBUG,
		  "%d level tunnel of opcode %02x%02x by IOCTL\n",
		  n, req_msg->command_set, req_msg->command);

	rc = tunnel_wrap(ep, ti, n, req_msg, req_msg_sz, &t);
	if (rc)
		goto out;

	rc = ioctl_payload_max(ep, &t_rsp_sz);
	if (rc)
		goto out;
	t_rsp = calloc(1, t_rsp_sz);
	if (!t_rsp) {
		rc = -ENOMEM;
		goto out;
	}

	/* 5300h and 5701h: no named command has them, so far */
	opcode = t.msg[0]->command | t.msg[0]->command_set << 8;
	rc = ioctl_cmd_init(ep, &cmd, opcode, t.msg[0]->payload,
			    t.size[0] - sizeof(*t.msg[0]), t_rsp, t_rsp_sz,
			    &pad);
	if (rc)
		goto out;

	rc = ioctl(ep->fd, CXL_MEM_SEND_COMMAND, &cmd);
	if (rc < 0) {
		rc = -errno;
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "ioctl failed for opcode %04x: %s\n", opcode,
			  strerror(-rc));
		goto out;
	}

	if (cmd.retval > 0xffff) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "ioctl returned retval %#x, not a return code\n",
			  cmd.retval);
		rc = -EPROTO;
		goto out;
	}
	if (cmd.retval) {
		if (cmd.retval != CXLMI_RET_BACKGROUND)
			cxlmi_msg(ep->ctx, LOG_ERR, "bad return value %d\n",
				  cmd.retval);
		rc = cmd.retval;
		goto out;
	}

	rc = tunnel_unwrap(ep, &t, t_rsp, cmd.out.size, rsp_msg, rsp_msg_sz,
			   rsp_msg_sz_min);
out:
	free(pad);
	free(t_rsp);
	tunnel_msgs_free(&t);
	return rc;
}

static void cxlmi_record_resp_time(struct cxlmi_endpoint *ep)
{
	int rc;

	rc = clock_gettime(CLOCK_MONOTONIC, &ep->last_resp_time);
	ep->last_resp_time_valid = !rc;
}

static bool cxlmi_cmd_is_fmapi(int cmdset)
{
	switch(cmdset) {
	case PHYSICAL_SWITCH:
        case VIRTUAL_SWITCH:
	case MLD_PORT:
	case MLD_COMPONENTS:
	case MHD:
	case DCD_MANAGEMENT:
	case PBR_SWITCH:
	case GAE:
	case GAE_MANAGEMENT:
		return true;
	default:
		return false;
	}
}

/*
 * The room for the response in the proxy buffer, in bytes: whole DWORDs,
 * at most CXLMI_GAE_PROXY_MAX_MSG (400h)
 */
static size_t proxy_rsp_room(const struct cxlmi_endpoint *ep)
{
	size_t room = ep->proxy_len - CXLMI_PROXY_BUFFER_RSP_OFFSET;

	if (room > CXLMI_GAE_PROXY_MAX_MSG)
		room = CXLMI_GAE_PROXY_MAX_MSG;
	return room & ~(size_t)3;
}

/*
 * The poll interval of Get Proxy Thread Status, in ms: short, as the GFD's
 * command may take little more than its round trip, but not so short as to
 * flood the GAE
 */
#define PROXY_POLL_MS	10

/* Sleep PROXY_POLL_MS, or until @deadline if that is sooner */
static void proxy_poll_wait(const struct timespec *deadline)
{
	struct timespec now, left, delay = {
		.tv_nsec = PROXY_POLL_MS * 1000000L,
	};

	if (deadline && !clock_gettime(CLOCK_MONOTONIC, &now)) {
		if (timespec_cmp(&now, deadline, >=))
			return;
		timespec_sub(deadline, &now, &left);
		if (timespec_cmp(&left, &delay, <))
			delay = left;
	}
	nanosleep(&delay, NULL);
}

/*
 * Send @req_msg to the G-FAM Device with PID @pid through the endpoint, a
 * GAE, in a Proxy GFD Management Command (5809h), and wait for it with Get
 * Proxy Thread Status (580Ah), CXL r4.0 Section 7.7.14.10-11: see
 * cxlmi_endpoint_set_proxy_buffer(). The GFD's response is checked and
 * copied to @rsp_msg as a reply received directly is.
 *
 * Nothing is retried. If the thread was started but not seen to complete,
 * it is cancelled (580Bh): without that, the GAE could write a late
 * response into the buffer, which the next command, or the caller, uses
 * by then, and would refuse the next command to the GFD (Invalid Input:
 * "Only one proxy request may be outstanding per target PID").
 */
static int send_gae_proxy(struct cxlmi_endpoint *ep, uint16_t pid,
			  struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			  struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			  size_t rsp_msg_sz_min)
{
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req start = { 0 };
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp started;
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req status_req;
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp status;
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req cancel_req;
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp cancelled;
	struct cxlmi_reply_status last_status;
	struct timespec deadline, now;
	bool has_deadline = false;
	uint8_t *buf = ep->proxy_va, copy[CXLMI_GAE_PROXY_MAX_MSG];
	struct cxlmi_cci_msg *rsp;
	size_t max, len;
	int rc;

	if (!buf) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Proxy to PID %03x: the endpoint has no proxy buffer\n",
			  pid);
		return -EINVAL;
	}
	if (req_msg_sz > CXLMI_GAE_PROXY_MAX_MSG) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Proxy to PID %03x: a %zu byte request, more than %u\n",
			  pid, req_msg_sz, CXLMI_GAE_PROXY_MAX_MSG);
		return -E2BIG;
	}
	/*
	 * All of the room, not just what the command asks for: the GFD
	 * sends its response "up to total length of Max_Rsp_Len" (CXL r4.0
	 * Section 3.1.11.1, step 6), and one longer than the command knows,
	 * its fields appended by a later revision (Section 8.2.10), is to
	 * come whole, to be checked
	 */
	max = proxy_rsp_room(ep);
	if (rsp_msg_sz_min > max) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Proxy to PID %03x: a response of at least %zu bytes, room for %zu\n",
			  pid, rsp_msg_sz_min, max);
		return -E2BIG;
	}

	cxlmi_msg(ep->ctx, LOG_DEBUG, "proxy of opcode %02x%02x to PID %03x\n",
		  req_msg->command_set, req_msg->command, pid);

	/* the response cleared: one the GAE does not write is not taken */
	rsp = (struct cxlmi_cci_msg *)(buf + CXLMI_PROXY_BUFFER_RSP_OFFSET);
	memcpy(buf, req_msg, req_msg_sz);
	memset(rsp, 0, max);
	/* written before the GAE is told to read it */
	__atomic_thread_fence(__ATOMIC_SEQ_CST);

	start.pbr_id = pid;
	start.request_addr = ep->proxy_bus_addr;
	start.request_size = req_msg_sz;
	start.response_addr = ep->proxy_bus_addr +
		CXLMI_PROXY_BUFFER_RSP_OFFSET;
	start.max_response_size = max;
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(ep, NULL, &start, &started);
	if (rc)
		return rc;

	status_req.thread = CXLMI_GAE_PROXY_THREAD(pid, started.csn);
	if (ep->timeout_ms && !clock_gettime(CLOCK_MONOTONIC, &deadline)) {
		deadline.tv_sec += ep->timeout_ms / 1000;
		deadline.tv_nsec += (long)(ep->timeout_ms % 1000) * 1000000;
		if (deadline.tv_nsec >= nsec_per_sec) {
			deadline.tv_nsec -= nsec_per_sec;
			deadline.tv_sec += 1;
		}
		has_deadline = true;
	}
	while (1) {
		rc = cxlmi_cmd_fmapi_get_proxy_thread_status(ep, NULL,
							     &status_req,
							     &status);
		if (rc)
			goto cancel;
		if (!(status.in_progress & CXLMI_GAE_PROXY_IN_PROGRESS))
			break;
		if (has_deadline && !clock_gettime(CLOCK_MONOTONIC, &now) &&
		    timespec_cmp(&now, &deadline, >=)) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Proxy thread %04x still in progress after %u ms\n",
				  status_req.thread, ep->timeout_ms);
			rc = -ETIMEDOUT;
			goto cancel;
		}
		proxy_poll_wait(has_deadline ? &deadline : NULL);
	}
	/* read after the GAE is seen to be done with it */
	__atomic_thread_fence(__ATOMIC_SEQ_CST);

	/*
	 * Copied out of the buffer first, so that what is checked is what is
	 * given to the command. Its length is what its header says: past
	 * the room, the GFD cut it at Max_Rsp_Len, and what it said cannot
	 * be checked.
	 */
	memcpy(copy, rsp, max);
	rsp = (struct cxlmi_cci_msg *)copy;
	len = sizeof(*rsp) + cci_msg_pl_length(rsp);
	if (len > max) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Proxied response of %zu bytes, more than the %zu of room\n",
			  len, max);
		return -EPROTO;
	}
	/* checked whole, and given to the command as a direct reply is */
	rc = sanity_check_mctp_rsp(ep, req_msg, rsp, len, rsp_msg_sz_min);
	cci_rsp_deliver(rsp_msg, rsp_msg_sz, rsp, len);
	return rc;

cancel:
	/* the status is that of the reply whose return code is returned */
	last_status = ep->last_status;
	cancel_req.thread = status_req.thread;
	if (cxlmi_cmd_fmapi_cancel_proxy_thread(ep, NULL, &cancel_req,
						&cancelled))
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Cancel Proxy Thread %04x failed: the GAE may still write the proxy buffer\n",
			  status_req.thread);
	ep->last_status = last_status;
	return rc;
}

int send_cmd_cci(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		 struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		 struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		 size_t rsp_msg_sz_min)
{
	int rc, hops;
	bool fmapi_cmd = cxlmi_cmd_is_fmapi(req_msg->command_set);

	ep->last_status.valid = false;
	if (fmapi_cmd && !cxlmi_endpoint_has_fmapi(ep))
		return -EOPNOTSUPP;

	/* ensure a valid tunnel path before anything else */
	hops = tunnel_num_hops(ti);
	if (hops < 0)
		return hops;

	/*
	 * Over MCTP every hop of a tunnel is an FM-API command (5300h or
	 * 5701h), sent on the FM-API socket whatever it carries.
	 */
	if (hops && ep->transport_data && !cxlmi_is_mock_endpoint(ep) &&
	    !cxlmi_endpoint_has_fmapi(ep))
		return -EOPNOTSUPP;

	/* commands of its own to the GAE, each of which goes through here */
	if (hops == 1 && ti->hops[0].type == CXLMI_TUNNEL_HOP_GAE_PROXY) {
		rc = send_gae_proxy(ep, ti->hops[0].id, req_msg, req_msg_sz,
				    rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		goto out;
	}

	if (cxlmi_ep_has_quirk(ep, CXLMI_QUIRK_MIN_INTER_COMMAND_TIME))
		cxlmi_insert_delay(ep);

	if (cxlmi_is_mock_endpoint(ep)) {
		rc = send_mock_cmd(ep, ti, req_msg, req_msg_sz,
				   rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
	} else if (ep->transport_data) {
		if (!hops)
			rc = send_mctp_direct(ep, fmapi_cmd, req_msg, req_msg_sz,
				      rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		else
			rc = send_mctp_tunnel(ep, ti, hops, req_msg, req_msg_sz,
				      rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
	} else {
		if (!hops)
			rc = send_ioctl_direct(ep, req_msg, req_msg_sz,
				       rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		else
			rc = send_ioctl_tunnel(ep, ti, hops, req_msg, req_msg_sz,
				       rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
	}

	if (cxlmi_ep_has_quirk(ep, CXLMI_QUIRK_MIN_INTER_COMMAND_TIME))
		cxlmi_record_resp_time(ep);
out:
	/*
	 * a reply whose header was checked, then refused, or, through a
	 * GAE, a failure after the GAE's own replies: no status
	 */
	if (rc < 0)
		ep->last_status.valid = false;
	return rc;
}

CXLMI_EXPORT void cxlmi_set_probe_enabled(struct cxlmi_ctx *ctx, bool enabled)
{
	if (!ctx)
		return;

	ctx->probe_enabled = enabled;
}

/*
 * Identify the component (CXL r4.0 Section 8.2.10.1.1) and, if it is of a
 * type with FM-API command sets, enable FM-API. This only ever enables it:
 * a failure, or another type, leaves FM-API as it was. @identified, if
 * not NULL, is whether Identify succeeded: if so, a failure is that of
 * cxlmi_endpoint_enable_fmapi(), which logs it.
 */
static int endpoint_probe_identify(struct cxlmi_endpoint *ep,
				   bool *identified)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	rc = cxlmi_cmd_identify(ep, NULL, &id);
	if (identified)
		*identified = !rc;
	if (rc)
		return rc;

	/*
	 * Probing topology is not cached as it may change dynamically.
	 * It is up to the user to have an updated view of what underlying
	 * CXL component this endpoint corresponds to.
	 */
	switch (id.component_type) {
	case 0x00:
		cxlmi_msg(ep->ctx, LOG_INFO, "detected a CXL Switch device\n");
		break;
	case 0x03:
		cxlmi_msg(ep->ctx, LOG_INFO,
			  "detected a CXL Type3 device (SLD or MLD FM-owned LD)\n");
		break;
	case 0x04:
		/*
		 * No FM-API command set has a GFD column (Table 8-397): the
		 * FM manages a GFD through a PBR switch (Fabric Crawl Out,
		 * Section 7.7.13.2).
		 */
		cxlmi_msg(ep->ctx, LOG_INFO, "detected a GFD\n");
		return 0;
	default:
		cxlmi_msg(ep->ctx, LOG_WARNING,
			  "mctp probe found unsupported CXL component\n");
		return 0;
	}

	return cxlmi_endpoint_enable_fmapi(ep);
}

CXLMI_EXPORT int cxlmi_endpoint_probe(struct cxlmi_endpoint *ep)
{
	if (!ep)
		return -EINVAL;

	/*
	 * Nothing is sent on a mailbox, as when it is opened: Identify is
	 * "PMB = Prohibited on the primary and secondary mailboxes" of a
	 * Type 1/2/3 Device (Table 8-215), and which component the mailbox
	 * is of is not known here.
	 */
	if (!ep->transport_data)
		return cxlmi_endpoint_enable_fmapi(ep);

	return endpoint_probe_identify(ep, NULL);
}

static void endpoint_probe(struct cxlmi_endpoint *ep)
{
	bool identified;
	int rc;

	if (!ep->ctx->probe_enabled)
		return;

	/* XXX: quirk machinery is there, but no currently known quirks */
	ep->quirks = 0;

	/*
	 * If we're quirking for the inter-command time, record the last
	 * command time now, so we don't conflict with the just-sent identify.
	 */
	if (ep->quirks & CXLMI_QUIRK_MIN_INTER_COMMAND_TIME)
		cxlmi_record_resp_time(ep);

	if (ep->quirks) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "endpoint: applying quirks 0x%08lx\n", ep->quirks);
	}

	if (!ep->transport_data) {
		ep->has_fmapi = true;
		return;
	}

	/*
	 * A component may not be ready yet, or not answer in time: the
	 * endpoint is opened all the same, and the application can probe
	 * again when it chooses.
	 */
	rc = endpoint_probe_identify(ep, &identified);
	if (rc > 0)
		cxlmi_msg(ep->ctx, LOG_INFO,
			  "probe failed: %s; FM-API off until cxlmi_endpoint_probe()\n",
			  cxlmi_cmd_retcode_tostr(rc));
	else if (rc < 0 && !identified)
		cxlmi_msg(ep->ctx, LOG_INFO,
			  "probe failed: %s; FM-API off until cxlmi_endpoint_probe()\n",
			  strerror(-rc));
}

static bool mctp_endpoint_is_open(struct cxlmi_ctx *ctx, unsigned int netid,
				  uint8_t eid)
{
	struct cxlmi_endpoint *ep;

	cxlmi_for_each_endpoint(ctx, ep) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;

		if (ep->transport == CXLMI_TRANSPORT_MCTP &&
		    mctp->nid == netid && mctp->eid == eid)
			return true;
	}

	return false;
}

CXLMI_EXPORT struct cxlmi_endpoint *cxlmi_open_mctp(struct cxlmi_ctx *ctx,
					    unsigned int netid, uint8_t eid)
{
	struct cxlmi_endpoint *ep;
	struct cxlmi_transport_mctp *mctp;
	int errno_save;
	struct sockaddr_mctp cci_addr = {
		.smctp_family = AF_MCTP,
		.smctp_network = netid,
		.smctp_addr.s_addr = eid,
		.smctp_type = MCTP_TYPE_CXL_CCI,
		.smctp_tag = MCTP_TAG_OWNER,
	};

	if (!ctx) {
		errno = EINVAL;
		return NULL;
	}

	/* ensure no duplicates */
	if (mctp_endpoint_is_open(ctx, netid, eid)) {
		cxlmi_msg(ctx, LOG_ERR, "mctp endpoint %d:%d already opened\n",
			  netid, eid);
		errno = EEXIST;
		return NULL;
	}

	ep = init_endpoint(ctx);
	if (!ep)
		return NULL;

	mctp = calloc(1, sizeof(*mctp));
	if (!mctp) {
		errno_save = errno;
		goto err_close_ep;
	}
	mctp->fmapi_sd = -1;	/* until the probe or enable_fmapi() opens it */

	mctp->sd = socket(AF_MCTP, SOCK_DGRAM, 0);
	if (mctp->sd < 0) {
		errno_save = errno;
		cxlmi_msg(ctx, LOG_ERR,
			  "cannot open socket for mctp endpoint %d:%d\n",
			  netid, eid);
		goto err_free_mctp;
	}

	mctp->nid = netid;
	mctp->eid = eid;
	mctp->addr = cci_addr;

	ep->transport = CXLMI_TRANSPORT_MCTP;
	ep->transport_data = mctp;
	ep->timeout_ms = MCTP_DEFAULT_TIMEOUT;
	endpoint_probe(ep);

	return ep;

err_free_mctp:
	free(mctp);
err_close_ep:
	cxlmi_close(ep);
	errno = errno_save;
	return NULL;
}

#ifdef CONFIG_DBUS

static int cxlmi_mctp_add(struct cxlmi_ctx *ctx, unsigned int netid, __u8 eid)
{
	struct cxlmi_endpoint *ep = NULL;

	/* it returns a pointer, so it fails with errno set */
	ep = cxlmi_open_mctp(ctx, netid, eid);
	return ep ? 0 : -errno;
}

static bool dbus_object_is_type(DBusMessageIter *obj, int type)
{
	return dbus_message_iter_get_arg_type(obj) == type;
}

static bool dbus_object_is_dict(DBusMessageIter *obj)
{
	return dbus_object_is_type(obj, DBUS_TYPE_ARRAY) &&
		dbus_message_iter_get_element_type(obj) == DBUS_TYPE_DICT_ENTRY;
}

static int read_variant_basic(DBusMessageIter *var, int type, void *val)
{
	if (!dbus_object_is_type(var, type))
		return -EPROTO;

	dbus_message_iter_get_basic(var, val);

	return 0;
}

static bool has_message_type(DBusMessageIter *prop, uint8_t type)
{
	DBusMessageIter inner;
	uint8_t *types;
	int i, n;

	if (!dbus_object_is_type(prop, DBUS_TYPE_ARRAY) ||
	    dbus_message_iter_get_element_type(prop) != DBUS_TYPE_BYTE)
		return false;

	dbus_message_iter_recurse(prop, &inner);

	dbus_message_iter_get_fixed_array(&inner, &types, &n);

	for (i = 0; i < n; i++) {
		if (types[i] == type)
			return true;
	}

	return false;
}

static int handle_mctp_endpoint(struct cxlmi_ctx *ctx, const char* objpath,
				DBusMessageIter *props, int *opened)
{
	bool have_eid = false, have_net = false, have_cxlmi = false;
	mctp_eid_t eid;
	int net, rc = 0;

	/* for each property; an empty dict has nothing to recurse into */
	while (!dbus_object_is_type(props, DBUS_TYPE_INVALID)) {
		DBusMessageIter prop, val;
		const char *propname;

		dbus_message_iter_recurse(props, &prop);

		if (!dbus_object_is_type(&prop, DBUS_TYPE_STRING)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "error unmashalling object (propname)\n");
			return -EPROTO;
		}

		dbus_message_iter_get_basic(&prop, &propname);
		dbus_message_iter_next(&prop);

		if (!dbus_object_is_type(&prop, DBUS_TYPE_VARIANT)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "error unmashalling object (propval)\n");
			return -EPROTO;
		}

		dbus_message_iter_recurse(&prop, &val);

		if (!strcmp(propname, "EID")) {
			rc = read_variant_basic(&val, DBUS_TYPE_BYTE, &eid);
			have_eid = true;
		} else if (!strcmp(propname, "NetworkId")) {
			/* 'u' as of mctpd 2.0, 'i' before that */
			rc = read_variant_basic(&val, DBUS_TYPE_UINT32, &net);
			if (rc)
				rc = read_variant_basic(&val, DBUS_TYPE_INT32,
							&net);
			have_net = true;
		} else if (!strcmp(propname, "SupportedMessageTypes")) {
			have_cxlmi = has_message_type(&val, MCTP_TYPE_CXL_CCI);
		}

		if (rc) {
			cxlmi_msg(ctx, LOG_ERR,
				  "Unexpected type for property %s of %s\n",
				  propname, objpath);
			return -EPROTO;
		}

		dbus_message_iter_next(props);
	}

	if (have_cxlmi) {
		if (!(have_eid && have_net)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "Missing property for %s\n", objpath);
			return -ENOENT;
		}

		/* already known, eg. from an earlier scan */
		if (mctp_endpoint_is_open(ctx, net, eid))
			return 0;

		rc = cxlmi_mctp_add(ctx, net, eid);
		if (rc < 0)
			cxlmi_msg(ctx, LOG_ERR,
				  "Error adding net %d eid %d: %s\n", net, eid,
				  strerror(-rc));
		else
			*opened = 1;
	} else {
		/* Ignore other endpoints */
		rc = 0;
	}
	return rc;
}

/* obj is an array of (object path, interfaces) dict entries - ie., dbus type
 *   a{oa{sa{sv}}}
 */
static int handle_mctp_obj(struct cxlmi_ctx *ctx, DBusMessageIter *obj,
			   int *opened)
{
	const char *objpath = NULL;
	DBusMessageIter intfs;

	*opened = 0;

	if (!dbus_object_is_type(obj, DBUS_TYPE_OBJECT_PATH)) {
		cxlmi_msg(ctx, LOG_ERR, "error unmashalling object (path)\n");
		return -EPROTO;
	}

	dbus_message_iter_get_basic(obj, &objpath);
	dbus_message_iter_next(obj);

	if (!dbus_object_is_dict(obj)) {
		cxlmi_msg(ctx, LOG_ERR, "error unmashalling object (intfs)\n");
		return -EPROTO;
	}

	dbus_message_iter_recurse(obj, &intfs);

	/* for each interface; an empty dict has nothing to recurse into */
	while (!dbus_object_is_type(&intfs, DBUS_TYPE_INVALID)) {
		DBusMessageIter props, intf;
		const char *intfname;

		dbus_message_iter_recurse(&intfs, &intf);

		if (!dbus_object_is_type(&intf, DBUS_TYPE_STRING)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "error unmashalling object (intf)\n");
			return -EPROTO;
		}

		dbus_message_iter_get_basic(&intf, &intfname);

		if (strcmp(intfname, MCTP_DBUS_IFACE_ENDPOINT)) {
			dbus_message_iter_next(&intfs);
			continue;
		}

		dbus_message_iter_next(&intf);

		if (!dbus_object_is_dict(&intf)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "error unmarshalling object (props)\n");
			return -EPROTO;
		}

		dbus_message_iter_recurse(&intf, &props);
		return handle_mctp_endpoint(ctx, objpath, &props, opened);
	}

	return 0;
}

/*
 * mctpd has been reachable under two sets of D-Bus names: the OpenBMC ones
 * up to v1.1, and its own as of v2.0. Try the configured one first, then
 * the other, so that one build works with either daemon.
 */
static const struct {
	const char *name;
	const char *path;
} mctpd_services[] = {
	{ MCTP_DBUS_IFACE, MCTP_DBUS_PATH },
	{ "au.com.codeconstruct.MCTP1", "/au/com/codeconstruct/mctp1" },
	{ "xyz.openbmc_project.MCTP", "/xyz/openbmc_project/mctp" },
};

static bool mctpd_error_is_unowned(DBusError *err)
{
	return dbus_error_has_name(err, DBUS_ERROR_SERVICE_UNKNOWN) ||
		dbus_error_has_name(err, DBUS_ERROR_NAME_HAS_NO_OWNER);
}

/*
 * A D-Bus error as a negative errno: -ECONNREFUSED if nothing owns the
 * name, -ETIMEDOUT for no reply in time, -EACCES if the bus policy denies
 * it, -ENOMEM, or -EIO for any other.
 */
static int dbus_error_errno(DBusError *err)
{
	if (mctpd_error_is_unowned(err))
		return -ECONNREFUSED;
	if (dbus_error_has_name(err, DBUS_ERROR_NO_REPLY) ||
	    dbus_error_has_name(err, DBUS_ERROR_TIMEOUT))
		return -ETIMEDOUT;
	if (dbus_error_has_name(err, DBUS_ERROR_ACCESS_DENIED))
		return -EACCES;
	if (dbus_error_has_name(err, DBUS_ERROR_NO_MEMORY))
		return -ENOMEM;
	return -EIO;
}

/* The reply of mctpd, or NULL with a negative errno in *@rc */
static DBusMessage *mctpd_get_managed_objects(struct cxlmi_ctx *ctx,
					      DBusConnection *bus,
					      DBusError *berr, int *rc)
{
	DBusMessage *msg, *resp;
	DBusError err;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(mctpd_services); i++) {
		if (i && !strcmp(mctpd_services[i].name,
				 mctpd_services[0].name))
			continue;

		msg = dbus_message_new_method_call(mctpd_services[i].name,
					mctpd_services[i].path,
					"org.freedesktop.DBus.ObjectManager",
					"GetManagedObjects");
		if (!msg) {
			cxlmi_msg(ctx, LOG_ERR,
				  "Failed creating call message\n");
			*rc = -ENOMEM;
			return NULL;
		}

		dbus_error_init(&err);
		resp = dbus_connection_send_with_reply_and_block(bus, msg,
						DBUS_TIMEOUT_USE_DEFAULT,
						&err);
		dbus_message_unref(msg);
		if (resp)
			return resp;

		/*
		 * Only look elsewhere if nothing owns this name. If nothing
		 * owns any of them, report that for the configured one.
		 */
		if (!mctpd_error_is_unowned(&err)) {
			dbus_error_free(berr);
			dbus_move_error(&err, berr);
			break;
		}

		if (dbus_error_is_set(berr))
			dbus_error_free(&err);
		else
			dbus_move_error(&err, berr);
	}

	cxlmi_msg(ctx, LOG_ERR, "Failed querying MCTP D-Bus: %s (%s)\n",
		  berr->message, berr->name);
	*rc = dbus_error_errno(berr);
	return NULL;
}

CXLMI_EXPORT int cxlmi_scan_mctp(struct cxlmi_ctx *ctx)
{
	DBusMessage *resp = NULL;
	DBusConnection *bus = NULL;
	DBusMessageIter args, objs;
	dbus_bool_t drc;
	DBusError berr;
	int nopen = 0, rc;

	if (!ctx)
		return -EINVAL;

	dbus_error_init(&berr);

	bus = dbus_bus_get(DBUS_BUS_SYSTEM, &berr);
	if (!bus) {
		cxlmi_msg(ctx, LOG_ERR, "Failed connecting to D-Bus: %s (%s)\n",
			  berr.message, berr.name);
		/* no system bus to ask mctpd on */
		rc = dbus_error_has_name(&berr, DBUS_ERROR_NO_MEMORY) ?
			-ENOMEM : -ECONNREFUSED;
		goto out;
	}

	resp = mctpd_get_managed_objects(ctx, bus, &berr, &rc);
	if (!resp)
		goto out;

	/* argument container */
	drc = dbus_message_iter_init(resp, &args);
	if (!drc) {
		cxlmi_msg(ctx, LOG_ERR, "can't read dbus reply args\n");
		rc = -EPROTO;
		goto out;
	}

	if (!dbus_object_is_dict(&args)) {
		cxlmi_msg(ctx, LOG_ERR, "error unmashalling args\n");
		rc = -EPROTO;
		goto out;
	}

	/* objects container; empty if mctpd has no endpoints */
	dbus_message_iter_recurse(&args, &objs);
	rc = 0;

	while (!dbus_object_is_type(&objs, DBUS_TYPE_INVALID)) {
		DBusMessageIter ent;
		int opened;

		dbus_message_iter_recurse(&objs, &ent);

		rc = handle_mctp_obj(ctx, &ent, &opened);
		if (rc)
			break;

		nopen += opened;
		dbus_message_iter_next(&objs);
	}
out:
	if (resp)
		dbus_message_unref(resp);
	if (bus)
		dbus_connection_unref(bus);
	dbus_error_free(&berr);

	return rc < 0 ? rc : nopen;
}

#else /* CONFIG_DBUS */

CXLMI_EXPORT int cxlmi_scan_mctp(struct cxlmi_ctx *ctx)
{
	/* there is no mctpd to ask */
	return ctx ? -EOPNOTSUPP : -EINVAL;
}

#endif /* CONFIG_DBUS */

static bool ioctl_endpoint_is_open(struct cxlmi_ctx *ctx, const char *devname)
{
	struct cxlmi_endpoint *ep;

	cxlmi_for_each_endpoint(ctx, ep) {
		if (ep->devname && !strcmp(ep->devname, devname))
			return true;
	}

	return false;
}

CXLMI_EXPORT struct cxlmi_endpoint *cxlmi_open(struct cxlmi_ctx *ctx,
					       const char *devname)
{
	struct cxlmi_endpoint *ep;
	int errno_save;
	char filename[PATH_MAX];

	if (!ctx || !devname) {
		errno = EINVAL;
		return NULL;
	}

	/* ensure no duplicates */
	if (ioctl_endpoint_is_open(ctx, devname)) {
		cxlmi_msg(ctx, LOG_ERR, "endpoint '%s' already open\n",
			  devname);
		errno = EEXIST;
		return NULL;
	}

	ep = init_endpoint(ctx);
	if (!ep)
		return NULL;

	snprintf(filename, sizeof(filename), "/dev/cxl/%s", devname);

	ep->fd = open(filename, O_RDWR);
	if (ep->fd < 0) {
		errno_save = errno;
		cxlmi_msg(ctx, LOG_ERR, "could not open %s\n", filename);
		goto err_close_ep;
	}

	ep->devname = strdup(devname);
	if (!ep->devname) {
		errno_save = errno;
		goto err_close_ep;
	}

	errno_save = -ioctl_query_named(ep);
	if (errno_save)
		goto err_close_ep;

	endpoint_probe(ep);

	return ep;
err_close_ep:
	cxlmi_close(ep);
	errno = errno_save;
	return NULL;
}

CXLMI_EXPORT int cxlmi_scan(struct cxlmi_ctx *ctx)
{
	const char *cxl_dev_path = "/dev/cxl";
	DIR *dir;
	struct dirent *entry;
	int nopen = 0, rc;

	if (!ctx)
		return -EINVAL;

	dir = opendir(cxl_dev_path);
	if (!dir) {
		rc = -errno;
		if (rc == -ENOENT) {
			cxlmi_msg(ctx, LOG_DEBUG, "%s directory not found\n", cxl_dev_path);
			return 0; /* No CXL devices available */
		}
		cxlmi_msg(ctx, LOG_ERR, "Failed to open %s directory: %s\n",
			  cxl_dev_path, strerror(-rc));
		return rc;
	}

	while ((entry = readdir(dir)) != NULL) {
		struct cxlmi_endpoint *ep;
		struct stat statbuf;
		char fullpath[PATH_MAX];

		/* Skip . and .. */
		if (entry->d_name[0] == '.')
			continue;

		/* Build full path to check if it's a character device */
		snprintf(fullpath, sizeof(fullpath), "%s/%s", cxl_dev_path, entry->d_name);

		if (stat(fullpath, &statbuf) != 0) {
			rc = -errno;
			cxlmi_msg(ctx, LOG_DEBUG, "Failed to stat %s: %s\n",
				  fullpath, strerror(-rc));
			continue;
		}

		/* Only process character devices */
		if (!S_ISCHR(statbuf.st_mode)) {
			cxlmi_msg(ctx, LOG_DEBUG, "Skipping %s: not a character device\n",
				  fullpath);
			continue;
		}

		/* already known, eg. from an earlier scan */
		if (ioctl_endpoint_is_open(ctx, entry->d_name))
			continue;

		ep = cxlmi_open(ctx, entry->d_name);
		if (ep) {
			nopen++;
			cxlmi_msg(ctx, LOG_DEBUG, "Opened CXL device: %s\n", entry->d_name);
		} else {
			cxlmi_msg(ctx, LOG_DEBUG, "Failed to open %s\n", entry->d_name);
		}
	}

	closedir(dir);
	return nopen;
}

CXLMI_EXPORT const char *cxlmi_cmd_retcode_tostr(int code)
{
	/*
	 * One case for each code of CXL r4.0 Table 8-208, 0000h-0020h, and no
	 * default: -Wswitch then warns of an enumerator that has no string.
	 */
	switch ((enum cxlmi_cmd_retcode)code) {
	case CXLMI_RET_SUCCESS:
		return "success";
	case CXLMI_RET_BACKGROUND:
		return "background cmd started successfully";
	case CXLMI_RET_INPUT:
		return "cmd input was invalid";
	case CXLMI_RET_UNSUPPORTED:
		return "cmd is not supported";
	case CXLMI_RET_INTERNAL:
		return "internal device error";
	case CXLMI_RET_RETRY:
		return "temporary error, retry once";
	case CXLMI_RET_BUSY:
		return "ongoing background operation";
	case CXLMI_RET_MEDIADISABLED:
		return "media access is disabled";
	case CXLMI_RET_FWINPROGRESS:
		return "one FW package can be transferred at a time";
	case CXLMI_RET_FWOOO:
		return "FW package content was transferred out of order";
	case CXLMI_RET_FWAUTH:
		return "FW package verification failed";
	case CXLMI_RET_FWSLOT:
		return "FW slot is not supported or not valid for requested operation";
	case CXLMI_RET_FWROLLBACK:
		return "rolled back to the previous active FW";
	case CXLMI_RET_FWRESET:
		return "FW failed to activate, needs cold reset";
	case CXLMI_RET_HANDLE:
		return "one or more Event Record Handles were invalid or out of order";
	case CXLMI_RET_PADDR:
		return "physical address specified is invalid";
	case CXLMI_RET_POISONLMT:
		return "poison injection limit has been reached";
	case CXLMI_RET_MEDIAFAILURE:
		return "permanent issue with the media";
	case CXLMI_RET_ABORT:
		return "background cmd was aborted by device";
	case CXLMI_RET_SECURITY:
		return "not valid in the current security state";
	case CXLMI_RET_PASSPHRASE:
		return "passphrase doesn't match the currently set passphrase";
	case CXLMI_RET_MBUNSUPPORTED:
		return "unsupported on the mailbox or CCI it was issued on";
	case CXLMI_RET_PAYLOADLEN:
		return "invalid payload length";
	case CXLMI_RET_LOG:
		return "invalid or unsupported log page";
	case CXLMI_RET_INTERRUPTED:
		return "interrupted by an asynchronous event";
	case CXLMI_RET_FEATUREVERSION:
		return "unsupported feature version";
	case CXLMI_RET_FEATURESELVALUE:
		return "unsupported feature selection value";
	case CXLMI_RET_FEATURETRANSFERIP:
		return "feature transfer in progress";
	case CXLMI_RET_FEATURETRANSFEROOO:
		return "feature transfer out of order";
	case CXLMI_RET_RESOURCEEXHAUSTED:
		return "resources are exhausted";
	case CXLMI_RET_EXTENT_LIST:
		return "invalid Extent List";
	case CXLMI_RET_TRANSFEROOO:
		return "transfer out of order";
	case CXLMI_RET_NO_BGABORT:
		return "on-going background cmd is not abortable";
	}

	/* past 0020h, or negative: not a code of Table 8-208 */
	return "unknown return code";
}

CXLMI_EXPORT struct cxlmi_endpoint *cxlmi_first_endpoint(struct cxlmi_ctx *ctx)
{
	if (!ctx)
		return NULL;

	return list_top(&ctx->endpoints, struct cxlmi_endpoint, entry);
}

CXLMI_EXPORT struct cxlmi_endpoint *cxlmi_next_endpoint(struct cxlmi_ctx *ctx,
						struct cxlmi_endpoint *ep)
{
	if (!ctx || !ep)
		return NULL;

	return list_next(&ctx->endpoints, ep, entry);
}

void arm_cci_request(struct cxlmi_endpoint *ep, struct cxlmi_cci_msg *req,
		     size_t req_pl_sz, uint8_t cmdset, uint8_t cmd)
{
	/* the CCI message header, Table 7-16: the payload starts at 0Ch */
	CXLMI_BUILD_BUG_ON(sizeof(*req) != 0xc);

	/*
	 * Over the ioctl the kernel sends the payload in a message of its
	 * own, but a tunnel carries this one whole
	 */
	*req = (struct cxlmi_cci_msg) {
		.category = CXL_MCTP_CATEGORY_REQ,
		.tag = cci_next_tag(ep, true),
		.command = cmd,
		.command_set = cmdset,
	};
	if (req_pl_sz)
		cci_msg_set_pl_length(req, req_pl_sz);
}
