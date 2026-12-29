// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Mock transport layer for testing without hardware.
 */

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#include <ccan/endian/endian.h>
#include <ccan/list/list.h>

#include <libcxlmi.h>
#include <cxlmi/mock.h>

#include "private.h"

struct cxlmi_mock_response {
	struct list_node entry;
	uint8_t command_set;
	uint8_t command;
	uint16_t return_code;
	void *payload;
	size_t payload_size;
};

struct cxlmi_transport_mock {
	struct list_head responses;
	/* Stats for testing */
	unsigned int commands_sent;
	unsigned int responses_returned;
	/* Last command received (for verification) */
	uint8_t last_command_set;
	uint8_t last_command;
	void *last_payload;
	size_t last_payload_size;
	/* and the tunnel it was sent through: level 0 if none */
	struct cxlmi_tunnel_info last_tunnel;
	/* the MCTP address it stands for, if a test gave it one */
	bool has_mctp_addr;
	/* check queued responses as the MCTP transport checks a reply */
	bool strict;
	/* asked first about each request, if set */
	cxlmi_mock_handler_t handler;
	void *handler_priv;
	unsigned int mctp_net;
	uint8_t mctp_eid;
	/* the responses its Event Notification listener sent, and the last */
	unsigned int ack_count;
	uint8_t ack_type, ack_tag;
	uint8_t ack_msg[64];
	size_t ack_len;
};

bool cxlmi_is_mock_endpoint(const struct cxlmi_endpoint *ep)
{
	return ep && ep->transport == CXLMI_TRANSPORT_MOCK;
}

CXLMI_EXPORT struct cxlmi_endpoint *cxlmi_open_mock(struct cxlmi_ctx *ctx)
{
	struct cxlmi_endpoint *ep;
	struct cxlmi_transport_mock *mock;

	if (!ctx) {
		errno = EINVAL;
		return NULL;
	}

	ep = calloc(1, sizeof(*ep));
	if (!ep)
		return NULL;

	mock = calloc(1, sizeof(*mock));
	if (!mock) {
		free(ep);
		return NULL;
	}

	list_head_init(&mock->responses);

	list_node_init(&ep->entry);
	ep->ctx = ctx;
	ep->transport = CXLMI_TRANSPORT_MOCK;
	ep->transport_data = mock;
	ep->timeout_ms = 5000;
	ep->has_fmapi = true; /* Mock supports everything */
	ep->fd = -1;

	list_add(&ctx->endpoints, &ep->entry);

	return ep;
}

CXLMI_EXPORT int cxlmi_mock_set_response(struct cxlmi_endpoint *ep,
					 uint8_t command_set,
					 uint8_t command,
					 uint16_t return_code,
					 void *payload,
					 size_t payload_size)
{
	struct cxlmi_transport_mock *mock;
	struct cxlmi_mock_response *resp;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;

	resp = calloc(1, sizeof(*resp));
	if (!resp)
		return -ENOMEM;

	resp->command_set = command_set;
	resp->command = command;
	resp->return_code = return_code;

	if (payload && payload_size > 0) {
		resp->payload = malloc(payload_size);
		if (!resp->payload) {
			free(resp);
			return -ENOMEM;
		}
		memcpy(resp->payload, payload, payload_size);
		resp->payload_size = payload_size;
	}

	list_add_tail(&mock->responses, &resp->entry);

	return 0;
}

CXLMI_EXPORT void cxlmi_mock_clear_responses(struct cxlmi_endpoint *ep)
{
	struct cxlmi_transport_mock *mock;
	struct cxlmi_mock_response *resp, *next;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return;

	mock = ep->transport_data;

	list_for_each_safe(&mock->responses, resp, next, entry) {
		list_del(&resp->entry);
		free(resp->payload);
		free(resp);
	}
}

CXLMI_EXPORT int cxlmi_mock_get_stats(struct cxlmi_endpoint *ep,
				      unsigned int *commands_sent,
				      unsigned int *responses_returned)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;

	if (commands_sent)
		*commands_sent = mock->commands_sent;
	if (responses_returned)
		*responses_returned = mock->responses_returned;

	return 0;
}

CXLMI_EXPORT int cxlmi_mock_set_mctp_addr(struct cxlmi_endpoint *ep,
					  unsigned int net, uint8_t eid)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;
	mock->has_mctp_addr = true;
	mock->mctp_net = net;
	mock->mctp_eid = eid;
	return 0;
}

CXLMI_EXPORT int cxlmi_mock_set_strict(struct cxlmi_endpoint *ep, bool strict)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;
	mock->strict = strict;
	return 0;
}

CXLMI_EXPORT int cxlmi_mock_set_handler(struct cxlmi_endpoint *ep,
				       cxlmi_mock_handler_t handler,
				       void *priv)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;
	mock->handler = handler;
	mock->handler_priv = handler ? priv : NULL;
	return 0;
}

int mock_get_mctp_addr(const struct cxlmi_endpoint *ep, unsigned int *net,
		       uint8_t *eid)
{
	const struct cxlmi_transport_mock *mock = ep->transport_data;

	if (!mock->has_mctp_addr)
		return -EINVAL;
	if (net)
		*net = mock->mctp_net;
	if (eid)
		*eid = mock->mctp_eid;
	return 0;
}

CXLMI_EXPORT int cxlmi_mock_get_last_tunnel(struct cxlmi_endpoint *ep,
					    struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !ti || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;
	*ti = mock->last_tunnel;
	return 0;
}

CXLMI_EXPORT int cxlmi_mock_get_last_command(struct cxlmi_endpoint *ep,
					     uint8_t *command_set,
					     uint8_t *command,
					     void *payload,
					     size_t *payload_size)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	mock = ep->transport_data;

	if (command_set)
		*command_set = mock->last_command_set;
	if (command)
		*command = mock->last_command;
	if (payload_size) {
		if (payload && mock->last_payload) {
			size_t copy_size = *payload_size < mock->last_payload_size ?
					   *payload_size : mock->last_payload_size;
			memcpy(payload, mock->last_payload, copy_size);
		}
		*payload_size = mock->last_payload_size;
	}

	return 0;
}

/* Internal: find and consume a matching response */
static struct cxlmi_mock_response *
mock_find_response(struct cxlmi_transport_mock *mock,
		   uint8_t command_set, uint8_t command)
{
	struct cxlmi_mock_response *resp;

	list_for_each(&mock->responses, resp, entry) {
		if (resp->command_set == command_set &&
		    resp->command == command) {
			list_del(&resp->entry);
			return resp;
		}
	}

	return NULL;
}

/*
 * Internal: answer req_msg with a reply as the MCTP transport would receive
 * it, and check it as that transport does. The reply carries the payload
 * length it was sent with, payload_size, and is received whole, however
 * long: checked whole, and then given to the caller as far as its buffer
 * holds, as the MCTP transport does.
 */
static int mock_wire_reply(struct cxlmi_endpoint *ep,
			   struct cxlmi_cci_msg *req_msg,
			   struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			   size_t rsp_msg_sz_min, uint16_t return_code,
			   const void *payload, size_t payload_size, int bad)
{
	size_t pl_length = payload_size, len;
	struct cxlmi_cci_msg *whole;
	int rc;

	/* send_mock_cmd() has already refused a reply with no room for a header */
	if (payload_size > CXLMI_CCI_PL_LENGTH_MAX) {
		/* no Message Payload Length gives it (CXL r4.0 Table 7-16) */
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "mock: a %zu byte reply payload, longer than any\n",
			  payload_size);
		return -EPROTO;
	}
	len = sizeof(*whole) + payload_size;
	whole = calloc(1, len);
	if (!whole)
		return -ENOMEM;
	whole->category = 1; /* Response */
	whole->tag = req_msg->tag;
	whole->command = req_msg->command;
	whole->command_set = req_msg->command_set;
	whole->return_code = cpu_to_le16(return_code);
	if (payload && payload_size)
		memcpy(whole->payload, payload, payload_size);

	/* spoil it, as tests/mctp-loopback-tests.c's responder does */
	switch (bad) {
	case -1:
		break;
	case CXLMI_MOCK_BAD_TAG:
		whole->tag ^= 0x55;
		break;
	case CXLMI_MOCK_BAD_CATEGORY:
		whole->category = 0; /* Request */
		break;
	case CXLMI_MOCK_BAD_OPCODE:
		whole->command ^= 1;
		break;
	case CXLMI_MOCK_BAD_LENGTH:
		pl_length++;
		break;
	case CXLMI_MOCK_BAD_TRUNCATED:
		len--;
		break;
	}

	cci_msg_set_pl_length(whole, pl_length);

	rc = sanity_check_mctp_rsp(ep, req_msg, whole, len, rsp_msg_sz_min);
	cci_rsp_deliver(rsp_msg, rsp_msg_sz, whole, len);
	free(whole);
	return rc;
}

/*
 * What the handler is told the answer's size is: the end of its last
 * field, and not sizeof(), which counts the padding after it. A field a
 * later release appends may start in that padding, and a handler built for
 * it would take this library to have the field.
 */
#define MOCK_RSP_SIZE							\
	(offsetof(struct cxlmi_mock_rsp, delay_ms) +			\
	 sizeof(((struct cxlmi_mock_rsp *)0)->delay_ms))

/*
 * Internal: ask the handler about a request. Returns false to go on to the
 * queued responses, or true with what the command returns in *rc.
 */
static bool mock_ask_handler(struct cxlmi_endpoint *ep,
			    struct cxlmi_transport_mock *mock,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cci_msg *req_msg, size_t req_pl_size,
			    struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
			    size_t rsp_msg_sz_min, int *rc,
			    unsigned int *delay_ms)
{
	size_t hdr = sizeof(*rsp_msg);
	struct cxlmi_mock_req req = {
		.size = sizeof(req),
		.command_set = req_msg->command_set,
		.command = req_msg->command,
		.payload = req_pl_size ? req_msg->payload : NULL,
		.payload_size = req_pl_size,
		/* a zeroed tunnel sends to the endpoint itself, as NULL does */
		.ti = ti && ti->hops[0].type != CXLMI_TUNNEL_HOP_NONE ? ti : NULL,
		.rsp_room = rsp_msg_sz > hdr ? rsp_msg_sz - hdr : 0,
		.rsp_min = rsp_msg_sz_min > hdr ? rsp_msg_sz_min - hdr : 0,
		.rsp_fixed = rsp_msg_sz == rsp_msg_sz_min,
		.seq = mock->commands_sent,
	};
	struct cxlmi_mock_rsp rsp = { .size = MOCK_RSP_SIZE };

	mock->handler(ep, &req, &rsp, mock->handler_priv);
	*delay_ms = rsp.delay_ms;

	switch (rsp.action) {
	case CXLMI_MOCK_PASS:
		return false;
	case CXLMI_MOCK_REPLY:
		*rc = mock_wire_reply(ep, req_msg, rsp_msg, rsp_msg_sz,
				      rsp_msg_sz_min, rsp.rc, rsp.payload,
				      rsp.payload_size, -1);
		return true;
	case CXLMI_MOCK_BAD:
		if (rsp.bad < CXLMI_MOCK_BAD_TAG ||
		    rsp.bad > CXLMI_MOCK_BAD_TRUNCATED)
			break;
		*rc = mock_wire_reply(ep, req_msg, rsp_msg, rsp_msg_sz,
				      rsp_msg_sz_min, rsp.rc, rsp.payload,
				      rsp.payload_size, rsp.bad);
		return true;
	case CXLMI_MOCK_LOST:
		/*
		 * errno values are 1 to 4095: a larger one is not an errno,
		 * and a negative one is what the command fails with, not
		 * the errno
		 */
		if (rsp.err < 0 || rsp.err > 4095)
			break;
		if (rsp_msg && rsp_msg_sz)
			memset(rsp_msg, 0, rsp_msg_sz);
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "mock: no reply to cmd %02x:%02x\n",
			  req_msg->command_set, req_msg->command);
		*rc = rsp.err > 0 ? -rsp.err : -ETIMEDOUT;
		return true;
	}

	cxlmi_msg(ep->ctx, LOG_ERR,
		  "mock: the handler answered cmd %02x:%02x with action %d, bad %d, err %d\n",
		  req_msg->command_set, req_msg->command, rsp.action, rsp.bad,
		  rsp.err);
	*rc = -EINVAL;
	return true;
}

/*
 * Internal: wait delay_ms before the reply, but no longer than the endpoint
 * waits for one. Returns true if that wait timed out.
 */
static bool mock_delay(struct cxlmi_endpoint *ep, unsigned int delay_ms)
{
	bool timed_out = false;
	struct timespec ts;
	int errno_save = errno;

	/* a timeout of 0 waits for ever, as over MCTP */
	if (ep->timeout_ms && delay_ms >= ep->timeout_ms) {
		delay_ms = ep->timeout_ms;
		timed_out = true;
	}

	ts.tv_sec = delay_ms / 1000;
	ts.tv_nsec = (long)(delay_ms % 1000) * 1000000;
	while (nanosleep(&ts, &ts) && errno == EINTR)
		;

	errno = errno_save;
	return timed_out;
}

/* Internal: called by send_cmd_cci for mock transport */
int send_mock_cmd(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		  struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		  struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		  size_t rsp_msg_sz_min)
{
	struct cxlmi_transport_mock *mock = ep->transport_data;
	struct cxlmi_mock_response *resp;
	size_t req_pl_size;

	mock->commands_sent++;

	/* Store last command for verification */
	mock->last_command_set = req_msg->command_set;
	mock->last_command = req_msg->command;
	if (ti)
		mock->last_tunnel = *ti;
	else
		memset(&mock->last_tunnel, 0, sizeof(mock->last_tunnel));

	req_pl_size = cci_msg_pl_length(req_msg);

	free(mock->last_payload);
	mock->last_payload = NULL;
	mock->last_payload_size = 0;

	if (req_pl_size > 0) {
		mock->last_payload = malloc(req_pl_size);
		if (mock->last_payload) {
			memcpy(mock->last_payload, req_msg->payload, req_pl_size);
			mock->last_payload_size = req_pl_size;
		}
	}

	/*
	 * Every response has a CCI header, which carries the return code, even
	 * for a command with no output payload. The MCTP transport fails a
	 * command that leaves no room for it ("Too short to read error code"),
	 * and over the ioctl the output size is computed from it; so does the
	 * mock.
	 */
	if (!rsp_msg || rsp_msg_sz < sizeof(*rsp_msg)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "mock: cmd %02x:%02x has no room for a response header\n",
			  req_msg->command_set, req_msg->command);
		return -EPROTO;
	}

	if (mock->handler) {
		unsigned int delay_ms = 0;
		bool answered;
		int rc;

		answered = mock_ask_handler(ep, mock, ti, req_msg, req_pl_size,
					    rsp_msg, rsp_msg_sz,
					    rsp_msg_sz_min, &rc, &delay_ms);
		if (delay_ms && mock_delay(ep, delay_ms)) {
			/*
			 * The reply came too late: the endpoint's wait for it
			 * timed out. A queued response it passed the request
			 * on to is used up, as the device did answer.
			 */
			if (!answered) {
				resp = mock_find_response(mock,
							  req_msg->command_set,
							  req_msg->command);
				if (resp) {
					mock->responses_returned++;
					free(resp->payload);
					free(resp);
				}
			}
			if (rsp_msg && rsp_msg_sz)
				memset(rsp_msg, 0, rsp_msg_sz);
			cxlmi_msg(ep->ctx, LOG_DEBUG,
				  "mock: reply to cmd %02x:%02x %u ms late, timed out\n",
				  req_msg->command_set, req_msg->command,
				  delay_ms);
			return -ETIMEDOUT;
		}
		if (answered)
			return rc;
	}

	/* Find matching response */
	resp = mock_find_response(mock, req_msg->command_set, req_msg->command);
	if (!resp) {
		/* No response configured - return unsupported */
		cxlmi_msg(ep->ctx, LOG_DEBUG,
			  "mock: no response for cmd %02x:%02x\n",
			  req_msg->command_set, req_msg->command);
		if (rsp_msg && rsp_msg_sz > 0) {
			memset(rsp_msg, 0, rsp_msg_sz);
			rsp_msg->command_set = req_msg->command_set;
			rsp_msg->command = req_msg->command;
			rsp_msg->return_code =
				cpu_to_le16(CXLMI_RET_UNSUPPORTED);
		}
		return CXLMI_RET_UNSUPPORTED;
	}

	mock->responses_returned++;

	if (mock->strict) {
		int rc = mock_wire_reply(ep, req_msg, rsp_msg, rsp_msg_sz,
					 rsp_msg_sz_min, resp->return_code,
					 resp->payload, resp->payload_size,
					 -1);

		free(resp->payload);
		free(resp);
		return rc;
	}

	/*
	 * A payload where the caller has room for none: no transport fails
	 * it. Over MCTP it is fields appended to an empty output payload
	 * (CXL r4.0 Section 8.2.10), checked and left out; over the ioctl,
	 * send_ioctl_direct() asks the kernel for no output payload and the
	 * kernel copies no more than was asked for. This mock fails it, so
	 * that a command whose response payload was not provided for shows
	 * here; the strict mock, above, takes it as MCTP does.
	 */
	if (rsp_msg && rsp_msg_sz == sizeof(*rsp_msg) &&
	    resp->payload && resp->payload_size > 0 &&
	    resp->return_code == CXLMI_RET_SUCCESS) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "mock: a %zu byte payload for cmd %02x:%02x, which has room for none\n",
			  resp->payload_size, req_msg->command_set, req_msg->command);
		free(resp->payload);
		free(resp);
		return -EPROTO;
	}

	/* Build response message */
	if (rsp_msg && rsp_msg_sz > 0) {
		memset(rsp_msg, 0, rsp_msg_sz);
		rsp_msg->category = 1; /* Response */
		rsp_msg->tag = req_msg->tag;
		rsp_msg->command = req_msg->command;
		rsp_msg->command_set = req_msg->command_set;
		rsp_msg->return_code = cpu_to_le16(resp->return_code);

		if (resp->payload && resp->payload_size > 0) {
			size_t copy_size = resp->payload_size;
			if (copy_size > rsp_msg_sz - sizeof(*rsp_msg))
				copy_size = rsp_msg_sz - sizeof(*rsp_msg);

			memcpy(rsp_msg->payload, resp->payload, copy_size);
			cci_msg_set_pl_length(rsp_msg, copy_size);
		}
	}

	int rc = resp->return_code;
	free(resp->payload);
	free(resp);

	return rc;
}

CXLMI_EXPORT int cxlmi_mock_inject_request(struct cxlmi_endpoint *ep,
					  uint8_t mctp_type, uint8_t mctp_tag,
					  const void *msg, size_t len)
{
	if (!ep || !cxlmi_is_mock_endpoint(ep))
		return -EINVAL;

	return notify_mock_inject(ep, mctp_type, mctp_tag, msg, len);
}

void mock_record_ack(struct cxlmi_endpoint *ep, uint8_t mctp_type,
		     uint8_t mctp_tag, const void *msg, size_t len)
{
	struct cxlmi_transport_mock *mock = ep->transport_data;

	mock->ack_count++;
	mock->ack_type = mctp_type;
	mock->ack_tag = mctp_tag;
	if (len > sizeof(mock->ack_msg))
		len = sizeof(mock->ack_msg);
	memcpy(mock->ack_msg, msg, len);
	mock->ack_len = len;
}

CXLMI_EXPORT int cxlmi_mock_get_last_ack(struct cxlmi_endpoint *ep,
					unsigned int *count,
					uint8_t *mctp_type, uint8_t *mctp_tag,
					void *msg, size_t *len)
{
	struct cxlmi_transport_mock *mock;

	if (!ep || !cxlmi_is_mock_endpoint(ep) || (msg && !len))
		return -EINVAL;

	mock = ep->transport_data;
	if (count)
		*count = mock->ack_count;
	if (mctp_type)
		*mctp_type = mock->ack_type;
	if (mctp_tag)
		*mctp_tag = mock->ack_tag;
	if (len) {
		if (msg)
			memcpy(msg, mock->ack_msg,
			       *len < mock->ack_len ? *len : mock->ack_len);
		*len = mock->ack_len;
	}

	return 0;
}

void mock_close(struct cxlmi_endpoint *ep)
{
	struct cxlmi_transport_mock *mock = ep->transport_data;

	if (!mock)
		return;

	cxlmi_mock_clear_responses(ep);
	free(mock->last_payload);
	free(mock);
	ep->transport_data = NULL;
}
