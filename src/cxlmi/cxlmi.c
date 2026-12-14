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
#if HAVE_LINUX_MCTP_H
#include <linux/mctp.h>
#endif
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
#include "mock.h"

#if !defined(AF_MCTP)
#define AF_MCTP 45
#endif /* !AF_MCTP */

#if !HAVE_LINUX_MCTP_H
/* As of kernel v5.15, these AF_MCTP-related definitions are provided by
 * linux/mctp.h. Keep this fallback to fail gracefully upon older standard
 * includes.
 * These were all introduced in the same version as AF_MCTP was defined,
 * so we can key off the presence of that.
 */

typedef __u8			mctp_eid_t;

struct mctp_addr {
	mctp_eid_t		s_addr;
};

struct sockaddr_mctp {
	unsigned short int	smctp_family;
	__u16			__smctp_pad0;
	unsigned int		smctp_network;
	struct mctp_addr	smctp_addr;
	__u8			smctp_type;
	__u8			smctp_tag;
	__u8			__smctp_pad1;
};

#define MCTP_NET_ANY		0x0

#define MCTP_ADDR_NULL		0x00
#define MCTP_ADDR_ANY		0xff

#define MCTP_TAG_MASK		0x07
#define MCTP_TAG_OWNER		0x08

#endif /* !HAVE_LINUX_MCTP_H */

#define CXL_MCTP_CATEGORY_REQ 0
#define CXL_MCTP_CATEGORY_RSP 1

struct cxlmi_transport_mctp {
	int	nid;
	uint8_t	eid;
	int	sd;
	int	fmapi_sd;
	struct sockaddr_mctp addr;
	struct sockaddr_mctp fmapi_addr;
	int tag;
};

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

#define MCTP_TYPE_CXL_FMAPI 0x7
#define MCTP_TYPE_CXL_CCI   0x8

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

CXLMI_EXPORT bool cxlmi_endpoint_enable_fmapi(struct cxlmi_endpoint *ep)
{
	if (!ep)
		return false;

	if (cxlmi_endpoint_has_fmapi(ep)) /* nop */
		return true;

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

		mctp->fmapi_sd = socket(AF_MCTP, SOCK_DGRAM, 0);
		if (mctp->fmapi_sd < 0)
			goto err;

		mctp->fmapi_addr = fmapi_addr;
	}

	ep->has_fmapi = true;
	return true;
err:
	cxlmi_msg(ep->ctx, LOG_INFO, "FM-API unsupported\n");
	return false;
}

CXLMI_EXPORT bool cxlmi_endpoint_disable_fmapi(struct cxlmi_endpoint *ep)
{
	if (!ep)
		return false;

	if (!cxlmi_endpoint_has_fmapi(ep)) /* nop */
		return true;

	if (ep->transport_data && !cxlmi_is_mock_endpoint(ep)) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;

		close(mctp->fmapi_sd);
		mctp->fmapi_sd = -1;
		memset(&mctp->fmapi_addr, 0, sizeof(mctp->fmapi_addr));
	}

	ep->has_fmapi = false;
	return true;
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
static int sanity_check_mctp_rsp(struct cxlmi_endpoint *ep,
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

/* CXL r3.1 Section 7.6.7.3.2: Tunnel Management Command (Opcode 5300h) */
struct cxlmi_cmd_fmapi_tunnel_command_req {
	uint8_t id; /* Port or LD ID as appropriate */
	uint8_t target_type;
	uint16_t command_size;
	struct cxlmi_cci_msg message[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_tunnel_command_rsp {
	uint16_t length;
	uint16_t resv;
	struct cxlmi_cci_msg message[]; /* only one but lets closs over that */
} __attribute__((packed));

static void extract_rsp_msg_from_tunnel(struct cxlmi_cci_msg *tunnel_msg,
					struct cxlmi_cci_msg *extracted_msg,
					size_t extracted_msg_size)
{
	struct cxlmi_cmd_fmapi_tunnel_command_rsp *rsp =
		(struct cxlmi_cmd_fmapi_tunnel_command_rsp *)tunnel_msg->payload;

	memcpy(extracted_msg, &rsp->message, extracted_msg_size);
}


#define TUNNEL_TARGET_TYPE_PORT_OR_LD  0
#define TUNNEL_TARGET_TYPE_LD_POOL_CCI 1

/*
 * Set the target of one level of tunnel: a port or LD, or for -1 the LD
 * Pool CCI of a Multi-Headed Device.
 */
static void set_tunnel_target(struct cxlmi_cmd_fmapi_tunnel_command_req *t_req,
			      int port_or_ld)
{
	t_req->target_type = port_or_ld == -1 ?
		TUNNEL_TARGET_TYPE_LD_POOL_CCI : TUNNEL_TARGET_TYPE_PORT_OR_LD;
	t_req->id = port_or_ld; /* ignored if type=1 */
}

/* The target of a 1 level tunnel, as set_tunnel_target() takes it */
static int tunnel1_target(struct cxlmi_tunnel_info *ti)
{
	if (ti->mhd)
		return -1;
	return ti->ld == -1 ? ti->port : ti->ld;
}

static int build_tunnel_req(struct cxlmi_endpoint *ep, int port_or_ld,
		    struct cxlmi_cci_msg *payload_in, size_t payload_in_sz,
		    struct cxlmi_cci_msg **payload_out, size_t *payload_out_sz)
{
	struct cxlmi_cmd_fmapi_tunnel_command_req *t_req;
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	struct cxlmi_cci_msg *req;
	size_t t_req_sz = sizeof(*t_req) + payload_in_sz;
	size_t req_sz = sizeof(*req) + t_req_sz;
	int tag = 0x10; /* can start anywhere when not tracking */

	req = calloc(1, req_sz);
	if (!req)
		return -1;

	*req = (struct cxlmi_cci_msg) {
		.category = CXL_MCTP_CATEGORY_REQ,
		.tag = mctp ? mctp->tag++ : tag,
		.command = TUNNEL_MANAGEMENT_COMMAND,
		.command_set = MLD_PORT,
	};
	cci_msg_set_pl_length(req, t_req_sz);

	t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req *)req->payload;
	*t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req) {
		.command_size = cpu_to_le16(payload_in_sz),
	};
	set_tunnel_target(t_req, port_or_ld);
	if (payload_in_sz)
		memcpy(t_req->message, payload_in, payload_in_sz);
	*payload_out = req;
	*payload_out_sz = req_sz;

	return 0;
}

static int send_mctp_tunnel1(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			     struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			     size_t rsp_msg_sz_min)
{
	struct cxlmi_cmd_fmapi_tunnel_command_req *t_req;
	struct cxlmi_cmd_fmapi_tunnel_command_rsp *t_rsp;
	struct cxlmi_cci_msg *t_req_msg, *t_rsp_msg;
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	size_t t_req_msg_sz, t_rsp_msg_sz, len_max, len_min;
	int rc;
	ssize_t len;

	cxlmi_msg(ep->ctx, LOG_DEBUG, "1 Level tunnel of opcode %02x%02x\n",
		  req_msg->command_set, req_msg->command);

	rc = build_tunnel_req(ep, tunnel1_target(ti),
			      req_msg, req_msg_sz, &t_req_msg, &t_req_msg_sz);
	if (rc)
		return rc;

	/* Outer CCI message + tunnel header + inner message */
	t_rsp_msg_sz = sizeof(*t_rsp_msg) + sizeof(*t_rsp) + rsp_msg_sz;
	/* These length will be update as tunnel unwound */
	len_min = sizeof(*t_rsp_msg) + sizeof(*t_rsp) + rsp_msg_sz_min;
	len_max = sizeof(*t_rsp_msg) + sizeof(*t_rsp) + rsp_msg_sz;
	t_rsp_msg = calloc(1, t_rsp_msg_sz);
	if (!t_rsp_msg) {
		rc = -1;
		goto free_req;
	}

	len = sendto(mctp->fmapi_sd, t_req_msg, t_req_msg_sz, 0,
		     (struct sockaddr *)&mctp->fmapi_addr,
		     sizeof(mctp->fmapi_addr));
	if (len != t_req_msg_sz) {
		if (len >= 0)	/* sent in part: no errno from sendto() */
			errno = EIO;
		cxlmi_msg(ep->ctx, LOG_ERR, "Failed to send whole request\n");
		rc = -1;
		goto free_rsp;
	}

	len = mctp_recv_rsp(ep, mctp->fmapi_sd, t_req_msg, t_rsp_msg,
			    t_rsp_msg_sz);
	if (len < 0) {
		rc = -1;
		goto free_rsp;
	}

	/*
	 * For the outer tunnel response, don't use fixed-length check.
	 * The inner response length varies depending on whether the tunneled
	 * command succeeded or failed (error responses have no payload).
	 * Only check minimum length for the outer CCI + tunnel header.
	 */
	rc = sanity_check_mctp_rsp(ep, t_req_msg, t_rsp_msg, len,
				   false, sizeof(*t_rsp_msg) + sizeof(*t_rsp));
	if (rc)
		goto free_rsp;

	/* Update lengths to unwind the outer tunnel */
	len -= sizeof(*t_rsp_msg) + sizeof(*t_rsp);
	len_max -= sizeof(*t_rsp_msg) + sizeof(*t_rsp);
	len_min -= sizeof(*t_rsp_msg) + sizeof(*t_rsp);

	/* Unwind one level of tunnel */
	t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req *)t_req_msg->payload;
	t_rsp = (struct cxlmi_cmd_fmapi_tunnel_command_rsp *)t_rsp_msg->payload;

	if (le16_to_cpu(t_rsp->length) != len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		  "Tunnel length is not consistent with received length\n");
		errno = EPROTO;
		rc = -1;
		goto free_rsp;
	}

	/* Need to exclude the tunneled command header from sizes as used for PL check */
	rc = sanity_check_mctp_rsp(ep, t_req->message, t_rsp->message, len,
			      len_min == len_max, len_min);
	if (rc)
		goto free_rsp;

	extract_rsp_msg_from_tunnel(t_rsp_msg, rsp_msg, rsp_msg_sz);

free_rsp:
	free(t_rsp_msg);
free_req:
	free(t_req_msg);
	return rc;
}

static int send_mctp_tunnel2(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
			     struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			     size_t rsp_msg_sz_min)
{
	struct cxlmi_cci_msg *inner_req, *outer_req, *inner_rsp, *outer_rsp;
	size_t inner_req_sz, outer_req_sz, outer_rsp_sz, len_min, len_max;
	struct cxlmi_cmd_fmapi_tunnel_command_req *inner_t_req, *outer_t_req;
	struct cxlmi_cmd_fmapi_tunnel_command_rsp *inner_t_rsp, *outer_t_rsp;
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	int rc;
	ssize_t len;

	cxlmi_msg(ep->ctx, LOG_DEBUG, "2 Level tunnel of opcode %02x%02x\n",
		  req_msg->command_set, req_msg->command);

	rc = build_tunnel_req(ep, ti->ld, req_msg, req_msg_sz,
			      &inner_req, &inner_req_sz);
	if (rc)
		return rc;

	rc = build_tunnel_req(ep, ti->port, inner_req, inner_req_sz,
			      &outer_req, &outer_req_sz);
	if (rc)
		goto free_inner_req;

	/*
	 * Outer tunnel message + outer tunnel header +
	 * inner tunnel message + inner tunnel header +
	 * inner message
	 */
	outer_rsp_sz = sizeof(*outer_rsp) + sizeof(*outer_t_rsp) +
		sizeof(*inner_rsp) + sizeof(*inner_t_rsp) + rsp_msg_sz;
	len_min = sizeof(*outer_rsp) + sizeof(*outer_t_rsp) +
		sizeof(*inner_rsp) + sizeof(*inner_t_rsp) + rsp_msg_sz_min;
	len_max = outer_rsp_sz;
	outer_rsp = calloc(1, outer_rsp_sz);
	if (!outer_rsp) {
		rc = -1;
		goto free_outer_req;
	}

	len = sendto(mctp->fmapi_sd, outer_req, outer_req_sz, 0,
		     (struct sockaddr *)&mctp->fmapi_addr,
		     sizeof(mctp->fmapi_addr));
	if (len != outer_req_sz) {
		if (len >= 0)	/* sent in part: no errno from sendto() */
			errno = EIO;
		cxlmi_msg(ep->ctx, LOG_ERR, "Failed to send whole request\n");
		rc = -1;
		goto free_outer_rsp;
	}

	len = mctp_recv_rsp(ep, mctp->fmapi_sd, outer_req, outer_rsp,
			    outer_rsp_sz);
	if (len < 0) {
		rc = -1;
		goto free_outer_rsp;
	}

	/*
	 * For the outer tunnel response, don't use fixed-length check.
	 * The inner response length varies depending on whether the tunneled
	 * command succeeded or failed (error responses have no payload).
	 */
	rc = sanity_check_mctp_rsp(ep, outer_req, outer_rsp, len,
				   false, sizeof(*outer_rsp) + sizeof(*outer_t_rsp));
	if (rc)
		goto free_outer_rsp;

	len -= sizeof(*outer_rsp) + sizeof(*outer_t_rsp);
	len_min -= sizeof(*outer_rsp) + sizeof(*outer_t_rsp);
	len_max -= sizeof(*outer_rsp) + sizeof(*outer_t_rsp);

	outer_t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req *)outer_req->payload;
	outer_t_rsp = (struct cxlmi_cmd_fmapi_tunnel_command_rsp *)outer_rsp->payload;

	if (le16_to_cpu(outer_t_rsp->length) != len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		  "Tunnel length not consistent with received length\n");
		errno = EPROTO;
		rc = -1;
		goto free_outer_rsp;
	}

	/*
	 * For the inner (first-level) tunnel, also don't use fixed-length check.
	 * The innermost response length varies based on command success/failure.
	 */
	rc = sanity_check_mctp_rsp(ep, outer_t_req->message,
				   outer_t_rsp->message, len,
				   false, sizeof(*inner_rsp) + sizeof(*inner_t_rsp));
	if (rc)
		goto free_outer_rsp;

	/*
	 * TODO: Consider doing the extra copies so that
	 * extract_rsp_msg_from_tunnel() could be used
	 */
	inner_rsp = outer_t_rsp->message;
	inner_t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req *)inner_req->payload;
	inner_t_rsp = (struct cxlmi_cmd_fmapi_tunnel_command_rsp *)inner_rsp->payload;

	len -= sizeof(*inner_rsp) + sizeof(*inner_t_rsp);
	len_min -= sizeof(*inner_rsp) + sizeof(*inner_t_rsp);
	len_max -= sizeof(*inner_rsp) + sizeof(*inner_t_rsp);

	if (le16_to_cpu(inner_t_rsp->length) != len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		  "Tunnel length not consistent with received length\n");
		errno = EPROTO;
		rc = -1;
		goto free_outer_rsp;
	}
	rc = sanity_check_mctp_rsp(ep, inner_t_req->message,
				   inner_t_rsp->message, len,
				   len_min == len_max, len_min);
	if (rc)
		goto free_outer_rsp;

	extract_rsp_msg_from_tunnel(inner_rsp, rsp_msg, rsp_msg_sz);

 free_outer_rsp:
	free(outer_rsp);
 free_outer_req:
	free(outer_req);
 free_inner_req:
	free(inner_req);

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

static int
send_ioctl_tunnel1(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		   struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		   struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		   size_t rsp_msg_sz_min)
{
	struct cxlmi_cmd_fmapi_tunnel_command_req *t_req;
	struct cxlmi_cmd_fmapi_tunnel_command_rsp *t_rsp;
	size_t t_req_sz, t_rsp_sz, len_min, len_max;
	struct cxl_send_command cmd;
	uint16_t tunnel_len;
	int rc, len;

	cxlmi_msg(ep->ctx, LOG_DEBUG,
		  "Tunneling over switch CCI mailbox by IOCTL\n");

	/*
	 * Step 1. Wrap the CCI message in a tunnel command
	 * that we will send via ioctl.
	 */
	t_req_sz = sizeof(*t_req) + req_msg_sz;
	t_req = calloc(1, t_req_sz);
	if (!t_req)
		return -1;

	*t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req) {
		.command_size = cpu_to_le16(req_msg_sz),
	};
	set_tunnel_target(t_req, tunnel1_target(ti));
	memcpy(t_req->message, req_msg, req_msg_sz);
	/* These will be updated to reflect current parsing state */
	len_min = sizeof(*t_req) + rsp_msg_sz_min;
	len_max = sizeof(*t_req) + rsp_msg_sz;

	t_rsp_sz = sizeof(*t_rsp) + rsp_msg_sz;
	t_rsp = calloc(t_rsp_sz, 1);
	if (!t_rsp) {
		rc = -1;
		goto free_tunnel_req;
	}

	cmd = (struct cxl_send_command) {
		.id = CXL_MEM_COMMAND_ID_RAW,
		.raw.opcode = 0 | (0x53 << 8),
		.in.payload = (__u64)(uintptr_t)t_req,
		.in.size = t_req_sz,
		.out.payload = (__u64)(uintptr_t)t_rsp,
		.out.size = t_rsp_sz,
	};
	rc = ioctl(ep->fd, CXL_MEM_SEND_COMMAND, &cmd);
	if (rc < 0)
		goto free_tunnel_rsp;

	if (cmd.retval) {
		if (cmd.retval != CXLMI_RET_BACKGROUND)
			cxlmi_msg(ep->ctx, LOG_ERR, "bad return value %d\n",
				  cmd.retval);
		rc = cmd.retval;
		goto free_tunnel_rsp;
	}
	len = cmd.out.size;

	/*
	 * Only the tunnel header and the tunnelled CCI message header are
	 * sure to be there: a failed command may have no payload, or a short
	 * one. Its Return Code is checked before its length, below.
	 */
	if (len < (int)(sizeof(*t_rsp) + sizeof(*rsp_msg))) {
		cxlmi_msg(ep->ctx, LOG_ERR, "IOCTL output too small %d < %zu\n",
			  len, sizeof(*t_rsp) + sizeof(*rsp_msg));
		errno = EPROTO;
		rc = -1;
		goto free_tunnel_rsp;
	}

	len -= sizeof(*t_rsp);
	len_min -= sizeof(*t_rsp);
	len_max -= sizeof(*t_rsp);

	tunnel_len = le16_to_cpu(t_rsp->length);
	if (tunnel_len != len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		  "Tunnel length not consistent with ioctl data returned\n");
		errno = EPROTO;
		rc = -1;
		goto free_tunnel_rsp;
	}
	rc = sanity_check_mctp_rsp(ep, t_req->message, t_rsp->message, len,
			      len_max == len_min, len_min);
	if (rc) {
		/*
		 * For a return code, sanity_check_mctp_rsp() has logged it,
		 * unless it is Background Command Started: not an error.
		 */
		if (rc < 0)
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Inner tunnel response failed\n");
		goto free_tunnel_rsp;
	}

	memcpy(rsp_msg, t_rsp->message, rsp_msg_sz);

 free_tunnel_rsp:
	free(t_rsp);
 free_tunnel_req:
	free(t_req);
	return rc;
}


/*
 * 2 level tunnel - so there are two tunnel_command_req, tunnel_comamnd_rsp
 * buried in an ioctl message
 */
static int
send_ioctl_tunnel2(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		   struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		   struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		   size_t rsp_msg_sz_min)
{
	struct cxlmi_cci_msg *inner_req, *inner_rsp;
	size_t inner_req_sz;
	struct cxlmi_cmd_fmapi_tunnel_command_req *outer_t_req, *inner_t_req;
	struct cxlmi_cmd_fmapi_tunnel_command_rsp *outer_t_rsp, *inner_t_rsp;
	size_t outer_t_req_sz, outer_t_rsp_sz, len_min, len_max;
	struct cxl_send_command cmd;
	uint16_t outer_tunnel_len;
	int rc, len;

	cxlmi_msg(ep->ctx, LOG_DEBUG,
		  "Tunneling 2 levels over switch CCI mailbox by IOCTL\n");

	/*
	 * Step 1. Wrap to be the tunneled CCI message including payload in a
	 * CCI message that is a Tunneled request.
	 *      12             4            req_msg_sz
	 * | CCIMessage | TunnelHdr | req_msg (CCIMessage +PL) |
	 */
	rc = build_tunnel_req(ep, ti->ld, req_msg, req_msg_sz, &inner_req,
			      &inner_req_sz);
	if (rc)
		return rc;

	/*
	 * Step 2. Wrap the now already inner wrapped CCI message in
	 * tunnel command that we will send via ioctl.
	 * |      4        12 + 4 + req_msg_sz
	 * | Tunnel Hdr | Inner Req as above   |
	 */
	outer_t_req_sz = sizeof(*outer_t_req) + inner_req_sz;
	outer_t_req = calloc(1, outer_t_req_sz);
	if (!outer_t_req) {
		rc = -1;
		goto free_inner_req;
	}
	*outer_t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req) {
		.command_size = cpu_to_le16(inner_req_sz),
	};
	set_tunnel_target(outer_t_req, ti->port);
	memcpy(outer_t_req->message, inner_req, inner_req_sz);

	/*
	 * Allocate the whole response in one go
	 *       4           12           4             resp_msg_sz
	 * | TunnelHdr | CCIMessage | TunnelHdr | rsp_msg (CCIMessage + PL) |
	 */
	outer_t_rsp_sz = sizeof(*outer_t_rsp) + sizeof(*outer_t_rsp->message) +
		sizeof(*inner_t_rsp) + rsp_msg_sz;
	/*
	 * Also compute the max/min good response size - this will be updated as
	 * the tunnelling is unwound.
	 */
	len_min = sizeof(*outer_t_rsp) + sizeof(*outer_t_rsp->message) +
		sizeof(*inner_t_rsp) + rsp_msg_sz_min;
	len_max = outer_t_rsp_sz;

	outer_t_rsp = calloc(outer_t_rsp_sz, 1);
	if (!outer_t_rsp) {
		rc = -1;
		goto free_tunnel_req;
	}

	cmd = (struct cxl_send_command) {
		.id = CXL_MEM_COMMAND_ID_RAW,
		.raw.opcode = 0 | (0x53 << 8),
		.in.payload = (__u64)(uintptr_t)outer_t_req,
		.in.size = outer_t_req_sz,
		.out.payload = (__u64)(uintptr_t)outer_t_rsp,
		.out.size = outer_t_rsp_sz,
	};
	rc = ioctl(ep->fd, CXL_MEM_SEND_COMMAND, &cmd);
	if (rc < 0)
		goto free_tunnel_rsp;

	if (cmd.retval) {
		if (cmd.retval != CXLMI_RET_BACKGROUND)
			cxlmi_msg(ep->ctx, LOG_ERR, "Bad return value %d\n",
				  cmd.retval);
		rc = cmd.retval;
		goto free_tunnel_rsp;
	}
	len = cmd.out.size;

	/*
	 * Check overall message size: only the outer tunnel header and the
	 * header of the inner 5300h's reply are sure to be there. As over
	 * MCTP, each level's Return Code is checked before its length.
	 */
	if (len < (int)(sizeof(*outer_t_rsp) + sizeof(*outer_t_rsp->message))) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		       "IOCTL output too small %d < %zu\n", len,
		       sizeof(*outer_t_rsp) + sizeof(*outer_t_rsp->message));
		errno = EPROTO;
		rc = -1;
		goto free_tunnel_rsp;
	}

	/* Check the length in the tunnel header */
	len -= sizeof(*outer_t_rsp);
	len_min -= sizeof(*outer_t_rsp);
	len_max -= sizeof(*outer_t_rsp);

	outer_tunnel_len = le16_to_cpu(outer_t_rsp->length);
	if (outer_tunnel_len != len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		  "Tunnel length not consistent with ioctl data returned\n");
		errno = EPROTO;
		rc = -1;
		goto free_tunnel_rsp;
	}

	/*
	 * Check the outer tunnel: the inner 5300h's reply, which carries its
	 * own tunnel header unless it failed.
	 */
	rc = sanity_check_mctp_rsp(ep, outer_t_req->message, outer_t_rsp->message, len,
			      false, sizeof(*inner_t_rsp->message) +
			      sizeof(*inner_t_rsp));
	if (rc) {
		/*
		 * For a return code, sanity_check_mctp_rsp() has logged it,
		 * unless it is Background Command Started. The 5300h does not
		 * list that code (CXL r4.0 7.6.7.3.1); if one reports it
		 * anyway, it is returned unlogged, as from any other level.
		 */
		if (rc < 0)
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Outer tunnel response failed\n");
		goto free_tunnel_rsp;
	}

	len -= sizeof(*inner_t_rsp) + sizeof(*inner_t_rsp->message);
	len_min -= sizeof(*inner_t_rsp) + sizeof(*inner_t_rsp->message);
	len_max -= sizeof(*inner_t_rsp) + sizeof(*inner_t_rsp->message);

	inner_t_req = (struct cxlmi_cmd_fmapi_tunnel_command_req *)inner_req->payload;
	inner_rsp = outer_t_rsp->message;
	inner_t_rsp = (struct cxlmi_cmd_fmapi_tunnel_command_rsp *)inner_rsp->payload;
	if (le16_to_cpu(inner_t_rsp->length) != len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
		  "Tunnel length not consistent with ioctl data returned\n");
		errno = EPROTO;
		rc = -1;
		goto free_tunnel_rsp;
	}
	rc = sanity_check_mctp_rsp(ep, inner_t_req->message, inner_t_rsp->message, len,
			      len_max == len_min, len_min);
	if (rc) {
		/*
		 * For a return code, sanity_check_mctp_rsp() has logged it,
		 * unless it is Background Command Started: not an error.
		 */
		if (rc < 0)
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Inner tunnel response failed\n");
		goto free_tunnel_rsp;
	}
	extract_rsp_msg_from_tunnel(inner_rsp, rsp_msg, rsp_msg_sz);
 free_tunnel_rsp:
	free(outer_t_rsp);

 free_tunnel_req:
	free(outer_t_req);

 free_inner_req:
	free(inner_req);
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
	int rc = -1;
	bool fmapi_cmd = cxlmi_cmd_is_fmapi(req_msg->command_set);

	if (fmapi_cmd && !cxlmi_endpoint_has_fmapi(ep)) {
		errno = EOPNOTSUPP;
		return -1;
	}

	/* ensure valid tunnel info before anything else */
	if (ti) {
		if (ti->level < 0 || ti->level > 2) {
			errno = EINVAL;
			return -1;
		}
	}

	/*
	 * Over MCTP every level of tunnel is a Tunnel Management Command
	 * (5300h), sent on the FM-API socket whatever it carries.
	 */
	if (ti && ti->level > 0 && ep->transport_data &&
	    !cxlmi_is_mock_endpoint(ep) && !cxlmi_endpoint_has_fmapi(ep)) {
		errno = EOPNOTSUPP;
		return -1;
	}

	if (cxlmi_ep_has_quirk(ep, CXLMI_QUIRK_MIN_INTER_COMMAND_TIME))
		cxlmi_insert_delay(ep);

	if (cxlmi_is_mock_endpoint(ep)) {
		rc = send_mock_cmd(ep, ti, req_msg, req_msg_sz,
				   rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
	} else if (ep->transport_data) {
		if (!ti || ti->level == 0)
			rc = send_mctp_direct(ep, fmapi_cmd, req_msg, req_msg_sz,
				      rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		else if (ti->level == 1)
			rc = send_mctp_tunnel1(ep, ti, req_msg, req_msg_sz,
				       rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		else if (ti->level == 2)
			rc = send_mctp_tunnel2(ep, ti, req_msg, req_msg_sz,
				       rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
	} else {
		if (!ti || ti->level == 0)
			rc = send_ioctl_direct(ep, req_msg, req_msg_sz,
				       rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		else if (ti->level == 1)
			rc = send_ioctl_tunnel1(ep, ti, req_msg, req_msg_sz,
				       rsp_msg, rsp_msg_sz, rsp_msg_sz_min);
		else if (ti->level == 2)
			rc = send_ioctl_tunnel2(ep, ti, req_msg, req_msg_sz,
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

/* probe cxl component for basic device info */
static void endpoint_probe_mctp(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	struct sockaddr_mctp fmapi_addr = {
		.smctp_family = AF_MCTP,
		.smctp_network = mctp->nid,
		.smctp_addr.s_addr = mctp->eid,
		.smctp_type = MCTP_TYPE_CXL_FMAPI,
		.smctp_tag = MCTP_TAG_OWNER,
	};

	if (cxlmi_cmd_identify(ep, NULL, &id))
		return;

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
	default:
		cxlmi_msg(ep->ctx, LOG_WARNING,
			  "mctp probe found unsupported CXL component\n");
		return;
	}

	/* FM-API errors are ignored and the CCI will only be available */
	mctp->fmapi_sd = socket(AF_MCTP, SOCK_DGRAM, 0);
	if (mctp->fmapi_sd < 0) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "FM-API unsupported, CCI-only mode\n");
		return;
	}
	mctp->fmapi_addr = fmapi_addr;
	ep->has_fmapi = true;
}

static void endpoint_probe(struct cxlmi_endpoint *ep)
{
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

	if (ep->transport_data)
		endpoint_probe_mctp(ep);
	else
		ep->has_fmapi = true;
}

static bool mctp_endpoint_is_open(struct cxlmi_ctx *ctx, unsigned int netid,
				  uint8_t eid)
{
	struct cxlmi_endpoint *ep;

	cxlmi_for_each_endpoint(ctx, ep) {
		struct cxlmi_transport_mctp *mctp = ep->transport_data;

		if (mctp && mctp->nid == netid && mctp->eid == eid)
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

	/* ensure no duplicates */
	if (mctp_endpoint_is_open(ctx, netid, eid)) {
		cxlmi_msg(ctx, LOG_ERR, "mctp endpoint %d:%d already opened\n",
			  netid, eid);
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
	return -1;
}

#endif /* CONFIG_DBUS */

CXLMI_EXPORT struct cxlmi_endpoint *cxlmi_open(struct cxlmi_ctx *ctx,
					       const char *devname)
{
	struct cxlmi_endpoint *ep, *tmp;
	int errno_save;
	char filename[PATH_MAX];

	/* ensure no duplicates */
	cxlmi_for_each_endpoint(ctx, tmp) {
		if (tmp->devname && !strcmp(tmp->devname, devname)) {
			cxlmi_msg(ctx, LOG_ERR,
				  "endpoint '%s' already open\n",
				  devname);
			return NULL;
		}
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

static const char *const cxlmi_cmd_retcode_tbl[] = {
	[CXLMI_RET_SUCCESS] = "success",
	[CXLMI_RET_BACKGROUND] = "background cmd started successfully",
	[CXLMI_RET_INPUT] = "cmd input was invalid",
	[CXLMI_RET_UNSUPPORTED] = "cmd is not supported",
	[CXLMI_RET_INTERNAL] = "internal device error",
	[CXLMI_RET_RETRY] = "temporary error, retry once",
	[CXLMI_RET_BUSY] = "ongoing background operation",
	[CXLMI_RET_MEDIADISABLED] = "media access is disabled",
	[CXLMI_RET_FWINPROGRESS] = "one FW package can be transferred at a time",
	[CXLMI_RET_FWOOO] = "FW package content was transferred out of order",
	[CXLMI_RET_FWAUTH] = "FW package authentication failed",
	[CXLMI_RET_FWSLOT] = "FW slot is not supported for requested operation",
	[CXLMI_RET_FWROLLBACK] = "rolled back to the previous active FW",
	[CXLMI_RET_FWRESET] = "FW failed to activate, needs cold reset",
	[CXLMI_RET_HANDLE] = "one or more Event Record Handles were invalid",
	[CXLMI_RET_PADDR] = "physical address specified is invalid",
	[CXLMI_RET_POISONLMT] = "poison injection limit has been reached",
	[CXLMI_RET_MEDIAFAILURE] = "permanent issue with the media",
	[CXLMI_RET_ABORT] = "background cmd was aborted by device",
	[CXLMI_RET_SECURITY] = "not valid in the current security state",
	[CXLMI_RET_PASSPHRASE] = "phrase doesn't match current set passphrase",
	[CXLMI_RET_MBUNSUPPORTED] = "unsupported on the mailbox it was issued on",
	[CXLMI_RET_PAYLOADLEN] = "invalid payload length",
	[CXLMI_RET_LOG] = "invalid or unsupported log page",
	[CXLMI_RET_INTERRUPTED] = "asynchronous event occurred",
	[CXLMI_RET_FEATUREVERSION] = "unsupported feature version",
	[CXLMI_RET_FEATURESELVALUE] = "unsupported feature selection value",
	[CXLMI_RET_FEATURETRANSFERIP] = "feature transfer in progress",
	[CXLMI_RET_FEATURETRANSFEROOO] = "feature transfer out of order",
	[CXLMI_RET_RESOURCEEXHAUSTED] = "resources are exhausted",
	[CXLMI_RET_EXTLIST] = "invalid Extent List",
	[CXLMI_RET_TRANSFEROOO] = "transfer out of order",
	[CXLMI_RET_NO_BGABORT] = "on-going background cmd is not abortable",
};

CXLMI_EXPORT const char *cxlmi_cmd_retcode_tostr(enum cxlmi_cmd_retcode code)
{
	if (code > ARRAY_SIZE(cxlmi_cmd_retcode_tbl) - 1)
		return NULL;

	return cxlmi_cmd_retcode_tbl[code];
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
