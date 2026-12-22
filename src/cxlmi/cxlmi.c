// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */
#include <errno.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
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

static bool cxlmi_probe_enabled_default(void)
{
	char *val;

	val = getenv("LIBCXLMI_PROBE_ENABLED");
	if (!val)
		return true;

	return strcmp(val, "0") &&
		strcasecmp(val, "false") &&
		strncasecmp(val, "disable", 7);
}

CXLMI_EXPORT struct cxlmi_ctx *cxlmi_new_ctx(FILE *fp, int log_level)
{
	struct cxlmi_ctx *ctx;

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return NULL;

	ctx->fp = fp ? fp : stderr;
	ctx->log_level = log_level;
	ctx->probe_enabled = cxlmi_probe_enabled_default();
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
	if (!ep) {
		errno = EINVAL;
		return -1;
	}

	if (ep->transport_data && !cxlmi_is_mock_endpoint(ep) &&
	    timeout_ms > MCTP_MAX_TIMEOUT) {
		errno = EINVAL;
		return -1;
	}
	ep->timeout_ms = timeout_ms;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_get_mctp_addr(struct cxlmi_endpoint *ep,
					    unsigned int *net, uint8_t *eid)
{
	struct cxlmi_transport_mctp *mctp;

	if (!ep) {
		errno = EINVAL;
		return -1;
	}
	if (cxlmi_is_mock_endpoint(ep))
		return mock_get_mctp_addr(ep, net, eid);
	if (!ep->transport_data) {
		errno = EINVAL;
		return -1;
	}

	mctp = ep->transport_data;
	if (net)
		*net = mctp->nid;
	if (eid)
		*eid = mctp->eid;
	return 0;
}

CXLMI_EXPORT int cxlmi_endpoint_get_transport(const struct cxlmi_endpoint *ep)
{
	if (!ep) {
		errno = EINVAL;
		return -1;
	}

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

CXLMI_EXPORT unsigned int cxlmi_endpoint_get_timeout(struct cxlmi_endpoint *ep)
{
	if (!ep) {
		errno = EINVAL;
		return 0;
	}

	return ep->timeout_ms;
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
	if (!ep) {
		errno = EINVAL;
		return -1;
	}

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

		if (sd < 0)
			goto err;

		mctp->fmapi_sd = sd;
		mctp->fmapi_addr = fmapi_addr;
	}

	ep->has_fmapi = true;
	return 0;
err:
	/* cxlmi_msg() keeps errno, that of socket() */
	cxlmi_msg(ep->ctx, LOG_INFO, "FM-API unsupported: %m\n");
	return -1;
}

CXLMI_EXPORT int cxlmi_endpoint_disable_fmapi(struct cxlmi_endpoint *ep)
{
	if (!ep) {
		errno = EINVAL;
		return -1;
	}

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
 * A reply that fails these checks is not one the library can trust: -1, with
 * errno EPROTO, as for any other malformed reply. A reply that passes them
 * returns its return code.
 */
int sanity_check_mctp_rsp(struct cxlmi_endpoint *ep,
			  struct cxlmi_cci_msg *req, struct cxlmi_cci_msg *rsp,
			  size_t len, bool fixed_length, size_t min_length)
{
	uint32_t pl_length;
	uint16_t return_code;
	struct cxlmi_ctx *ctx = ep->ctx;

	if (len < sizeof(*rsp)) {
		cxlmi_msg(ctx, LOG_ERR, "Too short to read error code\n");
		errno = EPROTO;
		return -1;
	}

	if (rsp->category != CXL_MCTP_CATEGORY_RSP) {
		cxlmi_msg(ctx, LOG_ERR, "Message not a response\n");
		errno = EPROTO;
		return -1;
	}
	if (rsp->tag != req->tag) {
		cxlmi_msg(ctx, LOG_ERR, "Reply has wrong tag %d %d\n",
			  rsp->tag, req->tag);
		errno = EPROTO;
		return -1;
	}
	if ((rsp->command != req->command) ||
	    (rsp->command_set != req->command_set)) {
		cxlmi_msg(ctx, LOG_ERR, "Response to wrong command\n");
		errno = EPROTO;
		return -1;
	}

	return_code = le16_to_cpu(rsp->return_code);
	if (return_code != 0) {
		if (return_code != CXLMI_RET_BACKGROUND)
			cxlmi_msg(ctx, LOG_ERR, "Error code in response: %d\n",
				  return_code);
		return return_code;
	}

	if (fixed_length) {
		if (len != min_length) {
			cxlmi_msg(ctx, LOG_ERR,
				  "Unexpected fixed length of response. %zu %zu\n",
				  len, min_length);
			errno = EPROTO;
			return -1;
		}
	} else {
		if (len < min_length) {
			cxlmi_msg(ctx, LOG_ERR,
				  "Unexpected minimum length of response\n");
			errno = EPROTO;
			return -1;
		}
	}
	pl_length = cci_msg_pl_length(rsp);
	if (len - sizeof(*rsp) != pl_length) {
		cxlmi_msg(ctx, LOG_ERR,
			"Payload length not matching expected part of full message %zu %d\n",
			  len - sizeof(*rsp), pl_length);
		errno = EPROTO;
		return -1;
	}

	return 0;
}

/*
 * Wait for, and receive into @rsp, the reply to @req on the MCTP socket @sd:
 * until the endpoint's timeout has passed since this was called, just after
 * @req was sent.
 *
 * A reply whose CCI Message Tag is not @req's answers another request: one
 * that timed out, and whose reply came too late (the kernel still delivers
 * it while it keeps the request's MCTP tag). Discard it and keep waiting, as
 * "Requesters may discard responses that arrive after the command timeout
 * period has lapsed" (CXL r4.0 Section 9.20.2). Taken as this command's
 * reply instead, it would leave this command's own reply queued for the
 * next one, and so on: every later command would fail.
 *
 * Returns the length received, or -1 with errno set (ETIMEDOUT for none).
 */
static ssize_t mctp_recv_rsp(struct cxlmi_endpoint *ep, int sd,
			     struct cxlmi_cci_msg *req,
			     struct cxlmi_cci_msg *rsp, size_t rsp_sz)
{
	struct pollfd pollfds[1] = { { .fd = sd, .events = POLLIN } };
	struct timespec deadline, now, left;
	struct sockaddr_mctp addrrx;
	bool has_deadline = false;
	socklen_t addrlen;
	int rc, errno_save, timeout = -1;
	ssize_t len;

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
			if (errno == EINTR)
				continue;
			errno_save = errno;
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Failed polling on MCTP socket");
			errno = errno_save;
			return -1;
		}

		memset(rsp, 0, rsp_sz);
		addrlen = sizeof(addrrx);
		len = recvfrom(sd, rsp, rsp_sz, 0,
			       (struct sockaddr *)&addrrx, &addrlen);
		if (len < 0) {
			errno_save = errno;
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Failed to receive on MCTP socket: %m\n");
			errno = errno_save;
			return -1;
		}

		/* the tag is all a reply needs to show it is another's */
		if (len > (ssize_t)offsetof(struct cxlmi_cci_msg, tag) &&
		    rsp->tag != req->tag) {
			cxlmi_msg(ep->ctx, LOG_WARNING,
				  "Discarding a reply with tag %d, waiting for tag %d\n",
				  rsp->tag, req->tag);
			continue;
		}

		return len;
	}

	cxlmi_msg(ep->ctx, LOG_DEBUG, "Timeout on MCTP socket");
	errno = ETIMEDOUT;
	return -1;
}

static int send_mctp_direct(struct cxlmi_endpoint *ep, bool fmapi,
			    struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			    struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			    size_t rsp_msg_sz_min)
{
	int errno_save;
	ssize_t len;
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	int sd = !fmapi ? mctp->sd : mctp->fmapi_sd;
	struct sockaddr_mctp addr = !fmapi ? mctp->addr : mctp->fmapi_addr;

	memset(rsp_msg, 0, rsp_msg_sz);

	if (sendto(sd, req_msg, req_msg_sz, 0,
		   (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		errno_save = errno;
		cxlmi_msg(ep->ctx, LOG_ERR, "Failed to send on MCTP socket");
		errno = errno_save;
		return -1;
	}

	len = mctp_recv_rsp(ep, sd, req_msg, rsp_msg, rsp_msg_sz);
	if (len < 0)
		return -1;

	return sanity_check_mctp_rsp(ep, req_msg, rsp_msg, len,
				rsp_msg_sz == rsp_msg_sz_min, rsp_msg_sz_min);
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
		return 0xfff;	/* PBR-ID, Bits[11:0] */
	default:
		return -1;
	}
}

/*
 * The number of hops of @ti, or -1 with errno EINVAL if @ti is not a path
 * the library can send: see struct cxlmi_tunnel_info.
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
		n++;
	}
	for (i = n; i < CXLMI_TUNNEL_MAX_HOPS; i++)
		if (ti->hops[i].type || ti->hops[i].id)
			goto inval;
	return n;
inval:
	errno = EINVAL;
	return -1;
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
 * Wrap @req_msg in the @n (at least 1) hops of @ti. Fails with E2BIG if a
 * message to carry is larger than the 16-bit Command Size of the hop that
 * carries it. On failure nothing is left to free; on success, the caller
 * frees @t with tunnel_msgs_free().
 */
static int tunnel_wrap(struct cxlmi_endpoint *ep,
		       const struct cxlmi_tunnel_info *ti, int n,
		       struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		       struct tunnel_msgs *t)
{
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	uint8_t *buf;
	size_t off, sz;
	int i;

	CXLMI_BUILD_BUG_ON(sizeof(struct tunnel_5300_req) != 0x04);
	CXLMI_BUILD_BUG_ON(sizeof(struct tunnel_5701_req) != 0x06);
	CXLMI_BUILD_BUG_ON(sizeof(struct tunnel_rsp) != 0x04);

	*t = (struct tunnel_msgs) { 0 };
	if (n < 1 || n > CXLMI_TUNNEL_MAX_HOPS) {
		errno = EINVAL;
		return -1;
	}

	/* the sizes, from the command out */
	sz = req_msg_sz;
	t->size[n] = sz;
	for (i = n - 1; i >= 0; i--) {
		if (sz > UINT16_MAX) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Tunneled message of %zu bytes is larger than a Command Size\n",
				  sz);
			errno = E2BIG;
			return -1;
		}
		sz += sizeof(struct cxlmi_cci_msg) +
			tunnel_req_hdr_size(&ti->hops[i]);
		t->size[i] = sz;
	}

	buf = calloc(1, sz);
	if (!buf)
		return -1;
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
			.tag = mctp && !cxlmi_is_mock_endpoint(ep) && !i ?
				mctp->tag++ : 0x10 + i,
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
 * tunnel response whose CCI header the caller has checked. At each hop,
 * Response Length must be the bytes that are left, and the message must
 * answer the request the hop carried. The command's reply is copied to
 * @rsp_msg, and the rest of @rsp_msg set to 0.
 *
 * Returns 0; a return code from a hop or the command; or -1 with errno
 * EPROTO for a reply that does not add up.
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
			errno = EPROTO;
			return -1;
		}
		len = pl_len - sizeof(*t_rsp);
		if (le16_to_cpu(t_rsp->length) != len) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Tunnel %d length %u not consistent with received length %zu\n",
				  i, le16_to_cpu(t_rsp->length), len);
			errno = EPROTO;
			return -1;
		}
		inner = (struct cxlmi_cci_msg *)t_rsp->message;

		if (i < t->n - 1) {
			rc = sanity_check_mctp_rsp(ep, t->msg[i + 1], inner,
					len, false,
					sizeof(*inner) + sizeof(*t_rsp));
			if (rc)
				return rc;
			pl = inner->payload;
			pl_len = len - sizeof(*inner);
			continue;
		}

		/* the command's own reply */
		rc = sanity_check_mctp_rsp(ep, t->msg[t->n], inner, len,
					   rsp_msg_sz_min == rsp_msg_sz,
					   rsp_msg_sz_min);
		if (rc)
			return rc;
		if (len > rsp_msg_sz) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Tunneled response of %zu bytes, more than %zu\n",
				  len, rsp_msg_sz);
			errno = EPROTO;
			return -1;
		}
		memcpy(rsp_msg, inner, len);
		memset((uint8_t *)rsp_msg + len, 0, rsp_msg_sz - len);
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
	struct cxlmi_cci_msg *t_rsp_msg = NULL;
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
		rc = -1;
		goto out;
	}

	len = sendto(mctp->fmapi_sd, t.msg[0], t.size[0], 0,
		     (struct sockaddr *)&mctp->fmapi_addr,
		     sizeof(mctp->fmapi_addr));
	if (len != (ssize_t)t.size[0]) {
		if (len >= 0)	/* sent in part: no errno from sendto() */
			errno = EIO;
		cxlmi_msg(ep->ctx, LOG_ERR, "Failed to send whole request\n");
		rc = -1;
		goto out;
	}

	len = mctp_recv_rsp(ep, mctp->fmapi_sd, t.msg[0], t_rsp_msg,
			    t_rsp_msg_sz);
	if (len < 0) {
		rc = -1;
		goto out;
	}

	/*
	 * The first hop's reply: its length depends on what it carries, e.g.
	 * a failed command has no payload. Only its header must be there.
	 */
	rc = sanity_check_mctp_rsp(ep, t.msg[0], t_rsp_msg, len, false,
				   sizeof(*t_rsp_msg) + sizeof(struct tunnel_rsp));
	if (rc)
		goto out;

	rc = tunnel_unwrap(ep, &t, t_rsp_msg->payload,
			   len - sizeof(*t_rsp_msg), rsp_msg, rsp_msg_sz,
			   rsp_msg_sz_min);
out:
	free(t_rsp_msg);
	tunnel_msgs_free(&t);
	return rc;
}

static int send_ioctl_direct(struct cxlmi_endpoint *ep,
		      struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		      struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		      size_t rsp_msg_sz_min)
{
	int rc, errno_save;
	struct cxlmi_ctx *ctx = ep->ctx;
	struct cxl_send_command cmd = {
		.id = CXL_MEM_COMMAND_ID_RAW,
		.raw.opcode = req_msg->command | (req_msg->command_set << 8),
		/* The payload is the same, but take off the CCI message header */
		.in.size = req_msg_sz - sizeof(*req_msg),
		.in.payload = (__u64)(uintptr_t)req_msg->payload,
		.out.size = rsp_msg_sz - sizeof(*rsp_msg),
		.out.payload = (__u64)(uintptr_t)rsp_msg->payload,
	};

	rc = ioctl(ep->fd, CXL_MEM_SEND_COMMAND, &cmd);
	if (rc < 0) {
		errno_save = errno;
		cxlmi_msg(ctx, LOG_ERR, "ioctl failed %d\n", rc);
		goto err;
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

	/* To make it compatible with CXL2.0, do not impose size check */
	if (cmd.out.size < rsp_msg_sz_min - sizeof(*rsp_msg)) {
		cxlmi_msg(ctx, LOG_WARNING, "ioctl returned too little data\n");
	}

	return 0;
err:
	errno = errno_save;
	return -1;
}

/*
 * Over the mailbox ioctl, the kernel sends the first hop's command (5300h
 * or 5701h) as a raw command, in a CCI message of its own: hand it the
 * payload of t.msg[0], and unwrap the payload it returns.
 */
static int send_ioctl_tunnel(struct cxlmi_endpoint *ep,
			     const struct cxlmi_tunnel_info *ti, int n,
			     struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			     struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			     size_t rsp_msg_sz_min)
{
	struct cxl_send_command cmd;
	struct tunnel_msgs t;
	uint8_t *t_rsp = NULL;
	size_t t_rsp_sz;
	int rc;

	cxlmi_msg(ep->ctx, LOG_DEBUG,
		  "%d level tunnel of opcode %02x%02x by IOCTL\n",
		  n, req_msg->command_set, req_msg->command);

	rc = tunnel_wrap(ep, ti, n, req_msg, req_msg_sz, &t);
	if (rc)
		goto out;

	t_rsp_sz = tunnel_rsp_size(&t, rsp_msg_sz) - sizeof(struct cxlmi_cci_msg);
	t_rsp = calloc(1, t_rsp_sz);
	if (!t_rsp) {
		rc = -1;
		goto out;
	}

	cmd = (struct cxl_send_command) {
		.id = CXL_MEM_COMMAND_ID_RAW,
		.raw.opcode = t.msg[0]->command | t.msg[0]->command_set << 8,
		.in.payload = (__u64)(uintptr_t)t.msg[0]->payload,
		.in.size = t.size[0] - sizeof(*t.msg[0]),
		.out.payload = (__u64)(uintptr_t)t_rsp,
		.out.size = t_rsp_sz,
	};
	rc = ioctl(ep->fd, CXL_MEM_SEND_COMMAND, &cmd);
	if (rc < 0) {
		int errno_save = errno;

		cxlmi_msg(ep->ctx, LOG_ERR, "ioctl failed %d\n", rc);
		errno = errno_save;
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
		return true;
	default:
		return false;
	}
}

int send_cmd_cci(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		 struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		 struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		 size_t rsp_msg_sz_min)
{
	int rc = -1, hops;
	bool fmapi_cmd = cxlmi_cmd_is_fmapi(req_msg->command_set);

	if (fmapi_cmd && !cxlmi_endpoint_has_fmapi(ep)) {
		errno = EOPNOTSUPP;
		return -1;
	}

	/* ensure a valid tunnel path before anything else */
	hops = tunnel_num_hops(ti);
	if (hops < 0)
		return -1;

	/*
	 * Over MCTP every hop of a tunnel is an FM-API command (5300h or
	 * 5701h), sent on the FM-API socket whatever it carries.
	 */
	if (hops && ep->transport_data && !cxlmi_is_mock_endpoint(ep) &&
	    !cxlmi_endpoint_has_fmapi(ep)) {
		errno = EOPNOTSUPP;
		return -1;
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
	if (!ep) {
		errno = EINVAL;
		return -1;
	}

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
			  "probe failed: %m; FM-API off until cxlmi_endpoint_probe()\n");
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

	ep = cxlmi_open_mctp(ctx, netid, eid);
	if (!ep)
		return -1;

	return 0;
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
		return -1;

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
			return -1;
		}

		dbus_message_iter_get_basic(&prop, &propname);
		dbus_message_iter_next(&prop);

		if (!dbus_object_is_type(&prop, DBUS_TYPE_VARIANT)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "error unmashalling object (propval)\n");
			return -1;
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
			errno = EPROTO;
			return rc;
		}

		dbus_message_iter_next(props);
	}

	if (have_cxlmi) {
		if (!(have_eid && have_net)) {
			cxlmi_msg(ctx, LOG_ERR,
				 "Missing property for %s\n", objpath);
			errno = ENOENT;
			return -1;
		}

		/* already known, eg. from an earlier scan */
		if (mctp_endpoint_is_open(ctx, net, eid))
			return 0;

		rc = cxlmi_mctp_add(ctx, net, eid);
		if (rc < 0) {
			int errno_save = errno;
			cxlmi_msg(ctx, LOG_ERR,
				 "Error adding net %d eid %d: %m\n", net, eid);
			errno = errno_save;
		} else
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
		return -1;
	}

	dbus_message_iter_get_basic(obj, &objpath);
	dbus_message_iter_next(obj);

	if (!dbus_object_is_dict(obj)) {
		cxlmi_msg(ctx, LOG_ERR, "error unmashalling object (intfs)\n");
		return -1;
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
			return -1;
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
			return -1;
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

static DBusMessage *mctpd_get_managed_objects(struct cxlmi_ctx *ctx,
					      DBusConnection *bus,
					      DBusError *berr)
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
			errno = ENOMEM;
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
	return NULL;
}

CXLMI_EXPORT int cxlmi_scan_mctp(struct cxlmi_ctx *ctx)
{
	DBusMessage *resp = NULL;
	DBusConnection *bus = NULL;
	DBusMessageIter args, objs;
	dbus_bool_t drc;
	DBusError berr;
	int errno_save, nopen = 0, rc = -1;

	if (!ctx) {
		errno = EINVAL;
		return -1;
	}

	dbus_error_init(&berr);

	bus = dbus_bus_get(DBUS_BUS_SYSTEM, &berr);
	if (!bus) {
		cxlmi_msg(ctx, LOG_ERR, "Failed connecting to D-Bus: %s (%s)\n",
			  berr.message, berr.name);
		goto out;
	}

	resp = mctpd_get_managed_objects(ctx, bus, &berr);
	if (!resp)
		goto out;

	/* argument container */
	drc = dbus_message_iter_init(resp, &args);
	if (!drc) {
		cxlmi_msg(ctx, LOG_ERR, "can't read dbus reply args\n");
		goto out;
	}

	if (!dbus_object_is_dict(&args)) {
		cxlmi_msg(ctx, LOG_ERR, "error unmashalling args\n");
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
	errno_save = errno;
	if (resp)
		dbus_message_unref(resp);
	if (bus)
		dbus_connection_unref(bus);
	dbus_error_free(&berr);

	if (rc < 0)
		errno = errno_save;
	else
		rc = nopen;

	return rc;
}

#else /* CONFIG_DBUS */

CXLMI_EXPORT int cxlmi_scan_mctp(struct cxlmi_ctx *ctx)
{
	/* there is no mctpd to ask */
	errno = ctx ? EOPNOTSUPP : EINVAL;
	return -1;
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
	int nopen = 0;

	if (!ctx) {
		errno = EINVAL;
		return -1;
	}

	dir = opendir(cxl_dev_path);
	if (!dir) {
		if (errno == ENOENT) {
			cxlmi_msg(ctx, LOG_DEBUG, "%s directory not found\n", cxl_dev_path);
			return 0; /* No CXL devices available */
		}
		cxlmi_msg(ctx, LOG_ERR, "Failed to open %s directory: %s\n",
			  cxl_dev_path, strerror(errno));
		return -1;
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
			cxlmi_msg(ctx, LOG_DEBUG, "Failed to stat %s: %s\n",
				  fullpath, strerror(errno));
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

CXLMI_EXPORT const char *cxlmi_cmd_retcode_tostr(enum cxlmi_cmd_retcode code)
{
	/*
	 * One case for each code of CXL r4.0 Table 8-208, 0000h-0020h, and no
	 * default: -Wswitch then warns of an enumerator that has no string.
	 */
	switch (code) {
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
	case CXLMI_RET_EXTLIST:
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

	if (ep->transport_data && !cxlmi_is_mock_endpoint(ep)) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;

		*req = (struct cxlmi_cci_msg) {
			.category = CXL_MCTP_CATEGORY_REQ,
			.tag = mctp->tag++,
			.command = cmd,
			.command_set = cmdset,
		};

		if (req_pl_sz)
			cci_msg_set_pl_length(req, req_pl_sz);
	} else {
		/* ioctl and mock: add general info */
		*req = (struct cxlmi_cci_msg) {
			.command = cmd,
			.command_set = cmdset,
		};

		if (req_pl_sz)
			cci_msg_set_pl_length(req, req_pl_sz);
	}
}
