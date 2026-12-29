// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * The mock endpoint: for testing code that uses libcxlmi without
 * hardware. A mock endpoint is reached through the API of libcxlmi.h as
 * any other, and answers each command with a response a test queued, or
 * one a handler of the test makes. This is stable public API, as
 * libcxlmi.h is, kept apart from it as only tests need it.
 */
#ifndef LIBCXLMI_MOCK_H
#define LIBCXLMI_MOCK_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct cxlmi_ctx;
struct cxlmi_endpoint;
struct cxlmi_tunnel_info;

/**
 * cxlmi_open_mock() - Create a mock endpoint for testing.
 * @ctx: library context object to create under
 *
 * Creates a mock endpoint that doesn't require hardware. Use
 * cxlmi_mock_set_response() to configure expected responses.
 *
 * Return: New mock endpoint object, or NULL with errno set: EINVAL for
 * no @ctx, or ENOMEM.
 *
 * See &cxlmi_mock_set_response, &cxlmi_close
 */
struct cxlmi_endpoint *cxlmi_open_mock(struct cxlmi_ctx *ctx);

/**
 * cxlmi_mock_set_response() - Configure a response for the mock endpoint.
 * @ep: Mock endpoint object
 * @command_set: Command set (opcode high byte)
 * @command: Command (opcode low byte)
 * @return_code: CXL return code to return
 * @payload: Response payload data (copied, may be NULL)
 * @payload_size: Size of payload in bytes
 *
 * Queues a response to be returned when a matching command is sent.
 * Responses are consumed in FIFO order per command.
 *
 * Return: 0 on success; -EINVAL if @ep is not a mock endpoint, or -ENOMEM.
 */
int cxlmi_mock_set_response(struct cxlmi_endpoint *ep,
			    uint8_t command_set,
			    uint8_t command,
			    uint16_t return_code,
			    void *payload,
			    size_t payload_size);

/**
 * cxlmi_mock_clear_responses() - Clear all queued mock responses.
 * @ep: Mock endpoint object
 */
void cxlmi_mock_clear_responses(struct cxlmi_endpoint *ep);

/**
 * cxlmi_mock_get_stats() - Get mock endpoint statistics.
 * @ep: Mock endpoint object
 * @commands_sent: Output for number of commands sent (may be NULL)
 * @responses_returned: Output for number of queued responses returned (may
 *                      be NULL); a reply made by a handler is not counted
 *
 * Return: 0 on success, or -EINVAL if @ep is not a mock endpoint.
 */
int cxlmi_mock_get_stats(struct cxlmi_endpoint *ep,
			 unsigned int *commands_sent,
			 unsigned int *responses_returned);

/**
 * cxlmi_mock_get_last_command() - Get the last command sent to mock endpoint.
 * @ep: Mock endpoint object
 * @command_set: Output for command set (may be NULL)
 * @command: Output for command (may be NULL)
 * @payload: Buffer for payload copy (may be NULL)
 * @payload_size: In/out size of payload buffer. On input, the buffer size.
 *                On output, the actual payload size (0 if no payload).
 *
 * Return: 0 on success, or -EINVAL if @ep is not a mock endpoint.
 */
int cxlmi_mock_get_last_command(struct cxlmi_endpoint *ep,
				uint8_t *command_set,
				uint8_t *command,
				void *payload,
				size_t *payload_size);

/**
 * cxlmi_mock_get_last_tunnel() - Get the tunnel the last command sent to a
 * mock endpoint was sent through.
 * @ep: Mock endpoint object
 * @ti: Output: the tunnel path the command was sent with; zeroed, a path
 *      of no hops, if it was sent through none.
 *
 * The mock does not wrap a command in Tunnel Management Commands: it
 * answers the inner command. This says where a real endpoint would have
 * sent it.
 *
 * Return: 0 on success, or -EINVAL if @ep is not a mock endpoint or @ti is
 * NULL.
 */
int cxlmi_mock_get_last_tunnel(struct cxlmi_endpoint *ep,
			       struct cxlmi_tunnel_info *ti);

/**
 * cxlmi_mock_set_mctp_addr() - Give a mock endpoint an MCTP address.
 * @ep: Mock endpoint object
 * @net: MCTP network
 * @eid: Endpoint ID
 *
 * cxlmi_endpoint_get_mctp_addr() then reports it, as for an endpoint
 * reached over MCTP: for testing code that tells endpoints by address,
 * such as the sender of an Event Notification. A mock endpoint has none
 * until it is given one.
 *
 * Return: 0 on success, or -EINVAL if @ep is not a mock endpoint.
 */
int cxlmi_mock_set_mctp_addr(struct cxlmi_endpoint *ep, unsigned int net,
			     uint8_t eid);

/**
 * cxlmi_mock_set_strict() - Check queued responses as MCTP checks a reply.
 * @ep: Mock endpoint object
 * @strict: true to check them, false (the default) not to
 *
 * By default a queued response is copied into the caller's response buffer
 * as far as it fits, and the rest of the buffer is zero-filled, so that a
 * test need queue no more of a response than it looks at.
 *
 * Strict, the mock instead sends the response as an MCTP reply would come,
 * with the payload length it was queued with, and checks it whole as the
 * MCTP transport checks a reply. A payload shorter than the command's
 * minimum fails the command with -EPROTO. A longer one than the caller has
 * room for is taken, as fields appended by a later revision of the command
 * (CXL r4.0 Section 8.2.10), and cut off where the caller's buffer ends,
 * as over MCTP; the command then checks what it got. A response with a
 * return code other than success is returned as such, as over MCTP.
 *
 * Return: 0 on success, or -EINVAL if @ep is not a mock endpoint.
 */
int cxlmi_mock_set_strict(struct cxlmi_endpoint *ep, bool strict);

/**
 * struct cxlmi_mock_req - A request, as a mock endpoint's handler sees it.
 * @size: sizeof(struct cxlmi_mock_req) in the library that made it; a
 *        field that ends beyond it is not there
 * @command_set: Command set (opcode high byte)
 * @command: Command (opcode low byte)
 * @payload: The request's payload, NULL if it has none
 * @payload_size: Its size in bytes
 * @ti: The tunnel the command is sent through, NULL if none (also for a
 *      zeroed tunnel, which sends to the endpoint itself). The mock does
 *      not wrap a command in Tunnel Management Commands: this is the inner
 *      command, and @ti says where a real endpoint would have sent it.
 * @rsp_room: The response payload the caller has room for, in bytes
 * @rsp_min: The shortest response payload the caller accepts, in bytes
 * @rsp_fixed: The command knows a response payload of @rsp_min bytes
 *             only; a longer one is still taken, its tail cut off
 *             (CXL r4.0 Section 8.2.10)
 * @seq: The command's number among those sent to the endpoint, from 1
 *
 * Valid only during the call of the handler.
 */
struct cxlmi_mock_req {
	size_t size;
	uint8_t command_set;
	uint8_t command;
	const void *payload;
	size_t payload_size;
	const struct cxlmi_tunnel_info *ti;
	size_t rsp_room;
	size_t rsp_min;
	bool rsp_fixed;
	unsigned int seq;
};

/**
 * enum cxlmi_mock_action - What a mock endpoint does with a request.
 * @CXLMI_MOCK_PASS: Answer it from the queued responses, as with no
 *                   handler; this is what a handler that sets nothing does
 * @CXLMI_MOCK_REPLY: Reply with &cxlmi_mock_rsp.rc and its payload
 * @CXLMI_MOCK_LOST: Do not reply: the command fails with
 *                   -&cxlmi_mock_rsp.err, -ETIMEDOUT if that is 0
 * @CXLMI_MOCK_BAD: Reply as for @CXLMI_MOCK_REPLY, but spoiled in the way
 *                  &cxlmi_mock_rsp.bad says
 */
enum cxlmi_mock_action {
	CXLMI_MOCK_PASS = 0,
	CXLMI_MOCK_REPLY = 1,
	CXLMI_MOCK_LOST = 2,
	CXLMI_MOCK_BAD = 3,
};

/**
 * enum cxlmi_mock_bad - How a @CXLMI_MOCK_BAD reply is spoiled.
 * @CXLMI_MOCK_BAD_TAG: It carries another Message Tag than the request's
 * @CXLMI_MOCK_BAD_CATEGORY: Its Message Category is not Response
 * @CXLMI_MOCK_BAD_OPCODE: It answers another Command Opcode
 * @CXLMI_MOCK_BAD_LENGTH: Its Message Payload Length is one more than its
 *                         payload
 * @CXLMI_MOCK_BAD_TRUNCATED: It is one byte shorter than it says it is
 *
 * The MCTP transport fails each of these with -EPROTO, whatever the
 * return code: the Message Payload of a reply that failed is as long as
 * its Message Payload Length says too (CXL r4.0 Table 7-16).
 */
enum cxlmi_mock_bad {
	CXLMI_MOCK_BAD_TAG = 0,
	CXLMI_MOCK_BAD_CATEGORY = 1,
	CXLMI_MOCK_BAD_OPCODE = 2,
	CXLMI_MOCK_BAD_LENGTH = 3,
	CXLMI_MOCK_BAD_TRUNCATED = 4,
};

/**
 * struct cxlmi_mock_rsp - A mock endpoint handler's answer to a request.
 * @size: Where the last field of struct cxlmi_mock_rsp ends in the library
 *        that made it, which is less than its sizeof() where padding
 *        follows: the handler must not write a field that ends beyond it
 * @action: What to do, &enum cxlmi_mock_action
 * @rc: The reply's return code, &enum cxlmi_cmd_retcode
 * @payload: The reply's payload, NULL for none
 * @payload_size: Its size in bytes. It may be under the request's
 *                &cxlmi_mock_req.rsp_min or over its rsp_room, but not
 *                over 1FFFFFh, the most Message Payload Length gives
 *                (CXL r4.0 Table 7-16): the command then fails with
 *                -EPROTO.
 * @bad: For @CXLMI_MOCK_BAD, &enum cxlmi_mock_bad
 * @err: For @CXLMI_MOCK_LOST, the errno, at most 4095, which the command
 *       fails with negated; 0 for ETIMEDOUT. A larger or a negative value
 *       is not an errno: the command fails with -EINVAL, as for an
 *       unknown @action.
 * @delay_ms: How long to wait before the command returns, for any action,
 *            @CXLMI_MOCK_PASS too. The wait is no longer than the
 *            endpoint's timeout (cxlmi_endpoint_set_timeout()), unless that
 *            is 0. A delay at or over the timeout fails the command, after
 *            the timeout, with -ETIMEDOUT, as the reply came too late; a
 *            queued response the request was passed on to is then used
 *            up all the same, as the device did answer.
 *
 * The library zeroes it, and sets @size, before it calls the handler.
 * @payload is read after the handler returns, and before the command does:
 * it must not point into the handler's own stack frame.
 */
struct cxlmi_mock_rsp {
	size_t size;
	enum cxlmi_mock_action action;
	uint16_t rc;
	const void *payload;
	size_t payload_size;
	int bad;
	int err;
	unsigned int delay_ms;
};

/**
 * typedef cxlmi_mock_handler_t - A mock endpoint's request handler.
 * @ep: Mock endpoint object
 * @req: The request
 * @rsp: The answer, zeroed (@CXLMI_MOCK_PASS) for the handler to fill in
 * @priv: What the handler was set with
 */
typedef void (*cxlmi_mock_handler_t)(struct cxlmi_endpoint *ep,
				     const struct cxlmi_mock_req *req,
				     struct cxlmi_mock_rsp *rsp, void *priv);

/**
 * cxlmi_mock_set_handler() - Have a function answer a mock endpoint's
 * requests.
 * @ep: Mock endpoint object
 * @handler: The function, or NULL for none
 * @priv: Passed to it
 *
 * The handler is asked about each request sent to the endpoint, after the
 * request is recorded for cxlmi_mock_get_last_command(), except one whose
 * caller has no room for a response header: that fails with -EPROTO
 * before the handler is asked, as it does with no handler. The
 * handler either passes the request on to the queued responses, or
 * answers it itself, and then no queued response is used. A reply it
 * makes is sent and checked as an MCTP reply, as cxlmi_mock_set_strict()
 * does for queued responses, whether or not the endpoint is strict. An
 * action or a @CXLMI_MOCK_BAD kind that is not known fails the command
 * with -EINVAL.
 *
 * Return: 0 on success, or -EINVAL if @ep is not a mock endpoint.
 */
int cxlmi_mock_set_handler(struct cxlmi_endpoint *ep,
			   cxlmi_mock_handler_t handler, void *priv);

/**
 * cxlmi_mock_inject_request() - A request from a mock endpoint's component
 * @ep:        Mock endpoint, with cxlmi_notify_enable() done
 * @mctp_type: MCTP message type it comes on, 08h or 07h
 * @mctp_tag:  Its MCTP tag, 0-7 (it is sent as tag owner)
 * @msg:       The whole CCI message (CXL r4.0 Table 7-16), not checked
 * @len:       Its length
 *
 * Queues it on the endpoint's listener, as the kernel queues a request on
 * a bound socket. May be called from a mock handler (cxlmi_mock_set_handler()),
 * e.g. to send a notification while a command is under way.
 * cxlmi_notify_process() takes it as from an MCTP listener: one with more
 * than 1024 bytes of Message Payload, as anything not a well-formed Event
 * Notification, is dropped, unanswered.
 *
 * Return: 0, or a negative errno: -EINVAL, -ENOENT (no listener for
 * @mctp_type: the kernel would drop it), -EAGAIN (the listener's queue is
 * full), -EMSGSIZE (@len larger than the listener's socket buffer),
 * -ENOMEM.
 */
int cxlmi_mock_inject_request(struct cxlmi_endpoint *ep, uint8_t mctp_type,
			      uint8_t mctp_tag, const void *msg, size_t len);

/**
 * cxlmi_mock_get_last_ack() - The responses a mock endpoint's listener sent
 * @ep:        Mock endpoint
 * @count:     Output: how many it sent since cxlmi_open_mock() (may be NULL)
 * @mctp_type: Output: the MCTP type of the last (may be NULL)
 * @mctp_tag:  Output: its MCTP tag, as addressed: Tag Owner clear (may be NULL)
 * @msg:       Buffer for the last one's CCI message (may be NULL)
 * @len:       In: @msg's size. Out: the message's length, 0 if none yet
 *             (may be NULL if @msg is)
 *
 * Return: 0, or -EINVAL.
 */
int cxlmi_mock_get_last_ack(struct cxlmi_endpoint *ep, unsigned int *count,
			    uint8_t *mctp_type, uint8_t *mctp_tag,
			    void *msg, size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* LIBCXLMI_MOCK_H */
