// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Event Notifications: a component sends Event Notification requests
 * (0106h, CXL r4.0 Section 8.2.10.2.8) to the requester of its last Set
 * MCTP Event Interrupt Policy (0105h, Section 8.2.10.2.7). Each endpoint
 * that enables them gets a listener of its own: an AF_MCTP socket per MCTP
 * message type, connect()ed to the endpoint and bound to MCTP_ADDR_ANY on
 * its network, so that the kernel gives it that endpoint's requests, and
 * those only. That takes Linux 6.17, whose AF_MCTP has connect(): the
 * peer-limited bind. The command sockets are not bound, so the replies to
 * commands never reach the listener. A mock endpoint's listener is a
 * socketpair the test writes requests into.
 */
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/epoll.h>
#include <sys/socket.h>

#include <ccan/endian/endian.h>

#include <libcxlmi.h>

#include "private.h"

/* the most messages one cxlmi_notify_process() takes */
#define NOTIFY_MAX_PER_PROCESS	32
/*
 * The listener's buffer: the longest request it takes, a CCI message with
 * the 1024 bytes of Message Payload a CXL message over MCTP has at most
 * (DSP0234 and DSP0281 1.0.0, Section 7.5), from an MCTP endpoint or a
 * mock one, which stands for one. A longer one is dropped: recv() with
 * MSG_TRUNC gives its whole length.
 */
#define NOTIFY_MSG_MAX		(sizeof(struct cxlmi_cci_msg) + CXLMI_MCTP_PL_MAX)
/* a mock record: [MCTP type][MCTP tag][CCI message] */
#define NOTIFY_MOCK_HDR		2

#define EVENT_NOTIFICATION	((EVENTS << 8) | NOTIFICATION)

struct cxlmi_notify {
	int epfd;
	int sd[2];		/* AF_MCTP, types 08h and 07h; -1 if none */
	int mock_rx, mock_tx;	/* mock endpoints only; -1 otherwise */
	uint32_t flags;		/* enum cxlmi_notify_flags */
	uint16_t events;	/* what enable() set */
	cxlmi_notify_handler_t handler;	/* NULL until enable() succeeds */
	bool in_handler;
	uint8_t buf[NOTIFY_MOCK_HDR + NOTIFY_MSG_MAX];
};

static bool ep_is_ioctl(struct cxlmi_endpoint *ep)
{
	return !ep->transport_data;
}

static bool ep_is_enabled(struct cxlmi_endpoint *ep)
{
	return ep->notify && ep->notify->handler;
}

static void close_fd(int *fd)
{
	if (*fd >= 0)
		close(*fd);
	*fd = -1;
}

void notify_close(struct cxlmi_endpoint *ep)
{
	struct cxlmi_notify *n = ep->notify;
	int errno_save = errno;

	if (!n)
		return;

	close_fd(&n->sd[0]);
	close_fd(&n->sd[1]);
	close_fd(&n->mock_rx);
	close_fd(&n->mock_tx);
	close_fd(&n->epfd);
	free(n);
	ep->notify = NULL;
	errno = errno_save;
}

static int epoll_add(struct cxlmi_notify *n, int fd)
{
	struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };

	return epoll_ctl(n->epfd, EPOLL_CTL_ADD, fd, &ev) ? -errno : 0;
}

static int listen_mock(struct cxlmi_notify *n)
{
	int sv[2];

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC,
		       0, sv))
		return -errno;
	n->mock_rx = sv[0];
	n->mock_tx = sv[1];
	return epoll_add(n, n->mock_rx);
}

/* the listener's socket for message type @type, in n->sd[@i] */
static int listen_mctp_type(struct cxlmi_endpoint *ep, struct cxlmi_notify *n,
			    int i, uint8_t type)
{
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	/* not mctp->addr: connect() takes no tag, Tag Owner neither */
	struct sockaddr_mctp peer = {
		.smctp_family = AF_MCTP,
		.smctp_network = mctp->nid,
		.smctp_addr.s_addr = mctp->eid,
		.smctp_type = type,
		.smctp_tag = 0,
	};
	struct sockaddr_mctp local = {
		.smctp_family = AF_MCTP,
		.smctp_network = mctp->nid,
		.smctp_addr.s_addr = MCTP_ADDR_ANY,
		.smctp_type = type,
	};
	const char *what;
	int rc;

	n->sd[i] = socket(AF_MCTP, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			  0);
	if (n->sd[i] < 0) {
		rc = -errno;
		what = "socket";
		goto err;
	}
	/* EOPNOTSUPP before Linux 6.17 */
	if (connect(n->sd[i], (struct sockaddr *)&peer, sizeof(peer))) {
		rc = -errno;
		what = "connect";
		goto err;
	}
	/* EACCES without CAP_NET_BIND_SERVICE; EADDRINUSE if another has it */
	if (bind(n->sd[i], (struct sockaddr *)&local, sizeof(local))) {
		rc = -errno;
		what = "bind";
		goto err;
	}
	rc = epoll_add(n, n->sd[i]);
	if (rc) {
		what = "epoll_ctl";
		goto err;
	}
	return 0;

err:
	cxlmi_msg(ep->ctx, LOG_INFO,
		  "notify: %s for %d:%d type %02xh failed: %s\n", what,
		  mctp->nid, mctp->eid, type, strerror(-rc));
	return rc;
}

static int listen_mctp(struct cxlmi_endpoint *ep, struct cxlmi_notify *n)
{
	int rc;

	rc = listen_mctp_type(ep, n, 0, MCTP_TYPE_CXL_CCI);
	if (rc)
		return rc;
	if (n->flags & CXLMI_NOTIFY_FMAPI_TYPE)
		return listen_mctp_type(ep, n, 1, MCTP_TYPE_CXL_FMAPI);
	return 0;
}

/* Open the listener of @ep, for 08h (and 07h with the flag): all or none */
static int notify_open(struct cxlmi_endpoint *ep, uint32_t flags)
{
	struct cxlmi_notify *n;
	int rc;

	n = calloc(1, sizeof(*n));
	if (!n)
		return -ENOMEM;
	n->sd[0] = n->sd[1] = n->mock_rx = n->mock_tx = -1;
	n->flags = flags;

	n->epfd = epoll_create1(EPOLL_CLOEXEC);
	if (n->epfd < 0) {
		rc = -errno;
		free(n);
		return rc;
	}
	ep->notify = n;

	if (cxlmi_is_mock_endpoint(ep))
		rc = listen_mock(n);
	else
		rc = listen_mctp(ep, n);
	if (rc) {
		notify_close(ep);
		return rc;
	}

	return 0;
}

static int set_policy(struct cxlmi_endpoint *ep, uint16_t events)
{
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req req = {
		.event_interrupt_settings = events,
	};

	/* never through a tunnel: the component notifies its requester */
	return cxlmi_cmd_set_mctp_event_interrupt_policy(ep, NULL, &req, NULL);
}

static int get_policy(struct cxlmi_endpoint *ep, uint16_t *events)
{
	struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp rsp = { 0 };
	int rc;

	rc = cxlmi_cmd_get_mctp_event_interrupt_policy(ep, NULL, &rsp);
	if (!rc)
		*events = rsp.event_interrupt_settings;
	return rc;
}

/*
 * The size of struct cxlmi_notify_config in the first release: the least
 * a caller may give. A caller built against it keeps working when fields
 * are appended; those it does not have are taken as 0.
 */
#define NOTIFY_CONFIG_SIZE_V1						\
	(offsetof(struct cxlmi_notify_config, handler) +		\
	 sizeof(cxlmi_notify_handler_t))

/* Copy the config the caller has, as far as this library knows it */
static int config_copy(const struct cxlmi_notify_config *cfg,
		       struct cxlmi_notify_config *out)
{
	const uint8_t *tail;
	size_t i;

	if (cfg->size < NOTIFY_CONFIG_SIZE_V1)
		return -EINVAL;
	if (cfg->size > sizeof(*out)) {
		tail = (const uint8_t *)cfg + sizeof(*out);
		for (i = 0; i < cfg->size - sizeof(*out); i++) {
			if (tail[i])
				return -E2BIG;
		}
	}
	memset(out, 0, sizeof(*out));
	memcpy(out, cfg, cfg->size < sizeof(*out) ? cfg->size : sizeof(*out));

	if ((out->flags & ~(uint32_t)CXLMI_NOTIFY_FMAPI_TYPE) ||
	    !out->events || (out->events & ~CXLMI_EVENT_NOTIFY_DEFINED) ||
	    !out->handler) {
		return -EINVAL;
	}

	return 0;
}

CXLMI_EXPORT int cxlmi_notify_enable(struct cxlmi_endpoint *ep,
				     const struct cxlmi_notify_config *cfg)
{
	struct cxlmi_notify_config c;
	bool opened = false;
	int rc;

	if (!ep || !cfg)
		return -EINVAL;
	if (ep->notify && (ep->notify->in_handler || !ep->notify->handler)) {
		/* from its handler, or from within the enable that opens it */
		return -EBUSY;
	}
	rc = config_copy(cfg, &c);
	if (rc)
		return rc;
	/* 0104h-0106h are prohibited on the mailboxes: Table 8-215, PMB */
	if (ep_is_ioctl(ep))
		return -EOPNOTSUPP;

	if (ep->notify) {
		/* the listener stays as opened, FM-API on the endpoint or not */
		if (c.flags != ep->notify->flags)
			return -EINVAL;
	} else {
		if ((c.flags & CXLMI_NOTIFY_FMAPI_TYPE) &&
		    !cxlmi_endpoint_has_fmapi(ep)) {
			return -EINVAL;
		}
		rc = notify_open(ep, c.flags);
		if (rc)
			return rc;
		opened = true;
	}

	rc = set_policy(ep, c.events);
	if (rc) {
		if (opened)
			notify_close(ep);
		return rc;
	}

	ep->notify->events = c.events;
	ep->notify->handler = c.handler;
	return 0;
}

CXLMI_EXPORT int cxlmi_notify_get_fd(struct cxlmi_endpoint *ep)
{
	if (!ep || !ep_is_enabled(ep))
		return -EINVAL;

	return ep->notify->epfd;
}

/*
 * A well-formed Event Notification request (Table 7-16, Table 8-237):
 * Message Category Request, opcode 0106h, a payload length that is the
 * received one, and the 2-byte Event. Reserved bits and the Return Code
 * and Vendor Specific Extended Status fields, which are 0 in a request,
 * are not looked at (Table 1-1: the receiver ignores reserved bits).
 */
static bool is_notification(struct cxlmi_endpoint *ep,
			    const struct cxlmi_cci_msg *msg, size_t len)
{
	uint16_t opcode;
	uint32_t pl_len;

	if (len < sizeof(*msg)) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "notify: dropping a %zu byte message\n", len);
		return false;
	}

	opcode = msg->command_set << 8 | msg->command;
	pl_len = cci_msg_pl_length(msg);
	if ((msg->category & CXL_MCTP_CATEGORY_MASK) != CXL_MCTP_CATEGORY_REQ ||
	    opcode != EVENT_NOTIFICATION || pl_len != len - sizeof(*msg) ||
	    pl_len < sizeof(uint16_t)) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "notify: dropping category %u opcode %04xh, payload %u of %zu bytes\n",
			  msg->category & CXL_MCTP_CATEGORY_MASK, opcode, pl_len,
			  len - sizeof(*msg));
		return false;
	}

	return true;
}

/* The response to @req, Success and no payload: CXL r4.0 Table 7-16 */
static void make_ack(const struct cxlmi_cci_msg *req,
		     struct cxlmi_cci_msg *ack)
{
	memset(ack, 0, sizeof(*ack));
	ack->category = CXL_MCTP_CATEGORY_RSP;
	ack->tag = req->tag;
	ack->command = req->command;
	ack->command_set = req->command_set;
	ack->return_code = cpu_to_le16(CXLMI_RET_SUCCESS);
}

static void deliver(struct cxlmi_endpoint *ep, struct cxlmi_notify *n,
		    const struct cxlmi_cci_msg *msg, size_t len,
		    uint8_t mctp_type, void *userdata)
{
	struct cxlmi_notification note = {
		.size = sizeof(note),
		.opcode = msg->command_set << 8 | msg->command,
		.events = msg->payload[0] | msg->payload[1] << 8,
		.mctp_type = mctp_type,
		.payload = msg->payload,
		.payload_len = len - sizeof(*msg),
	};

	n->in_handler = true;
	n->handler(ep, &note, userdata);
	n->in_handler = false;
}

/*
 * Take one message from the mock listener: 1 if a notification was
 * delivered, 0 if a message was dropped, -EAGAIN if none was pending, or
 * the receive's negative errno.
 */
static int take_mock(struct cxlmi_endpoint *ep, struct cxlmi_notify *n,
		     void *userdata)
{
	struct cxlmi_cci_msg *msg = (void *)(n->buf + NOTIFY_MOCK_HDR);
	struct cxlmi_cci_msg ack;
	uint8_t type, tag;
	ssize_t len;

	do {
		len = recv(n->mock_rx, n->buf, sizeof(n->buf),
			   MSG_DONTWAIT | MSG_TRUNC);
	} while (len < 0 && errno == EINTR);
	if (len < 0)
		return -errno;
	/* longer than an MCTP message's, as take_mctp() drops it */
	if (len < NOTIFY_MOCK_HDR || (size_t)len > sizeof(n->buf)) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "notify: dropping a %zd byte record\n", len);
		return 0;
	}
	type = n->buf[0];
	tag = n->buf[1];
	len -= NOTIFY_MOCK_HDR;

	/* a request, from the endpoint: inject sets Tag Owner */
	if (!(tag & MCTP_TAG_OWNER) || !is_notification(ep, msg, len))
		return 0;

	make_ack(msg, &ack);
	mock_record_ack(ep, type, tag & MCTP_TAG_MASK, &ack, sizeof(ack));
	deliver(ep, n, msg, len, type, userdata);
	return 1;
}

/*
 * Take one message from the AF_MCTP listener of type n->sd[@i], as
 * take_mock() does. The kernel gives it only requests from the endpoint:
 * what it is given is checked all the same.
 */
static int take_mctp(struct cxlmi_endpoint *ep, struct cxlmi_notify *n,
		     int i, void *userdata)
{
	struct cxlmi_transport_mctp *mctp = ep->transport_data;
	struct cxlmi_cci_msg *msg = (void *)n->buf;
	uint8_t type = i ? MCTP_TYPE_CXL_FMAPI : MCTP_TYPE_CXL_CCI;
	struct sockaddr_mctp from;
	struct cxlmi_cci_msg ack;
	socklen_t from_len;
	ssize_t len;

	do {
		memset(&from, 0, sizeof(from));
		from_len = sizeof(from);
		len = recvfrom(n->sd[i], n->buf, NOTIFY_MSG_MAX,
			       MSG_DONTWAIT | MSG_TRUNC,
			       (struct sockaddr *)&from, &from_len);
	} while (len < 0 && errno == EINTR);
	if (len < 0)
		return -errno;
	/*
	 * "The CXL ... message body over MCTP shall be less than or equal to
	 * 1088 bytes", of which "a maximum of 1024 bytes" is the Message
	 * Payload (DSP0234 and DSP0281 1.0.0, Section 7.5): a longer message
	 * is not a CXL message, whatever fields a later revision appends to
	 * the request (CXL r4.0 Section 8.2.10). Nor is one with the Integrity
	 * Check bit set: CXL messages "shall set the Integrity Check (IC) bit
	 * to 0b" (Section 7.4.1). The kernel gives a socket bound to type 08h
	 * a message of type 88h, with that type byte: answered at the address
	 * it came from, the acknowledgment would have it set too.
	 */
	if ((size_t)len > NOTIFY_MSG_MAX) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "notify: dropping a %zd byte message\n", len);
		return 0;
	}

	if (from_len < sizeof(from) || from.smctp_family != AF_MCTP ||
	    from.smctp_type != type ||
	    from.smctp_addr.s_addr != mctp->eid ||
	    (mctp->nid != MCTP_NET_ANY &&
	     from.smctp_network != (unsigned int)mctp->nid) ||
	    !(from.smctp_tag & MCTP_TAG_OWNER)) {
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "notify: dropping a message of type %02xh from %u:%u tag %02xh\n",
			  from.smctp_type, from.smctp_network,
			  from.smctp_addr.s_addr, from.smctp_tag);
		return 0;
	}
	if (!is_notification(ep, msg, len))
		return 0;

	/* the response goes back with the request's tag, not as its owner */
	make_ack(msg, &ack);
	from.smctp_tag &= MCTP_TAG_MASK;
	if (sendto(n->sd[i], &ack, sizeof(ack), MSG_DONTWAIT,
		   (struct sockaddr *)&from, sizeof(from)) < 0) {
		int rc = -errno;

		cxlmi_msg(ep->ctx, LOG_WARNING,
			  "notify: cannot acknowledge %d:%d: %s\n",
			  mctp->nid, mctp->eid, strerror(-rc));
	}

	deliver(ep, n, msg, len, type, userdata);
	return 1;
}

/* whether the source @src is open: sd[0], sd[1], then the mock listener */
static bool source_open(const struct cxlmi_notify *n, int src)
{
	return (src < 2 ? n->sd[src] : n->mock_rx) >= 0;
}

/* take one message from the open source @src: see take_mock() */
static int take(struct cxlmi_endpoint *ep, struct cxlmi_notify *n, int src,
		void *userdata)
{
	if (src < 2)
		return take_mctp(ep, n, src, userdata);
	return take_mock(ep, n, userdata);
}

CXLMI_EXPORT int cxlmi_notify_process(struct cxlmi_endpoint *ep,
				      void *userdata)
{
	struct cxlmi_notify *n;
	int taken = 0, delivered = 0, rc, src;
	bool any;

	if (!ep || !ep_is_enabled(ep))
		return -EINVAL;
	n = ep->notify;
	if (n->in_handler)
		return -EBUSY;

	/* in turn from each source, until none has any or enough were taken */
	do {
		any = false;
		for (src = 0; src < 3 && taken < NOTIFY_MAX_PER_PROCESS; src++) {
			if (!source_open(n, src))
				continue;
			/* EWOULDBLOCK is EAGAIN on Linux */
			rc = take(ep, n, src, userdata);
			if (rc == -EAGAIN)
				continue;
			/* what was delivered is told; a lasting error comes again */
			if (rc < 0)
				return delivered ? delivered : rc;
			any = true;
			taken++;
			delivered += rc;
		}
	} while (any && taken < NOTIFY_MAX_PER_PROCESS);

	return delivered;
}

CXLMI_EXPORT int cxlmi_notify_disable(struct cxlmi_endpoint *ep)
{
	uint16_t cur = 0;
	int rc_get, rc_set;

	if (!ep)
		return -EINVAL;
	if (!ep_is_enabled(ep))
		return 0;
	if (ep->notify->in_handler)
		return -EBUSY;

	/*
	 * clear the bits enable() set, keep the others: none if unknown. Of
	 * those, the reserved Bits[14:5] (CXL r4.0 Table 8-236) the component
	 * returned are not written back: "message reserved bits should be
	 * cleared to 0 by the sender" (Table 1-1).
	 */
	rc_get = get_policy(ep, &cur);
	if (rc_get)
		cur = 0;
	rc_set = set_policy(ep, cur & CXLMI_EVENT_NOTIFY_DEFINED &
			    ~ep->notify->events);

	notify_close(ep);

	return rc_set ? rc_set : rc_get;
}

CXLMI_EXPORT int cxlmi_notify_get_enabled(struct cxlmi_endpoint *ep,
					  uint16_t *events)
{
	if (!ep || !events)
		return -EINVAL;
	if (ep_is_ioctl(ep))
		return -EOPNOTSUPP;

	return get_policy(ep, events);
}

int notify_mock_inject(struct cxlmi_endpoint *ep, uint8_t mctp_type,
		       uint8_t mctp_tag, const void *msg, size_t len)
{
	struct cxlmi_notify *n = ep->notify;
	uint8_t *rec;
	int rc;

	if (mctp_tag > MCTP_TAG_MASK || (!msg && len))
		return -EINVAL;
	/* as the kernel drops a request no socket is bound for */
	if (!n || n->mock_tx < 0 ||
	    !(mctp_type == MCTP_TYPE_CXL_CCI ||
	      (mctp_type == MCTP_TYPE_CXL_FMAPI &&
	       (n->flags & CXLMI_NOTIFY_FMAPI_TYPE)))) {
		return -ENOENT;
	}

	rec = malloc(NOTIFY_MOCK_HDR + len);
	if (!rec)
		return -ENOMEM;
	rec[0] = mctp_type;
	rec[1] = mctp_tag | MCTP_TAG_OWNER;
	if (len)
		memcpy(rec + NOTIFY_MOCK_HDR, msg, len);

	if (send(n->mock_tx, rec, NOTIFY_MOCK_HDR + len, MSG_DONTWAIT) < 0) {
		rc = -errno;
		free(rec);
		return rc == -EWOULDBLOCK ? -EAGAIN : rc;
	}

	free(rec);
	return 0;
}
