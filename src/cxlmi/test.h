// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Mock transport API for testing without hardware.
 * This header is separate from libcxlmi.h to keep the public API clean.
 */
#ifndef _LIBCXLMI_TEST_H
#define _LIBCXLMI_TEST_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct cxlmi_ctx;
struct cxlmi_endpoint;

/**
 * cxlmi_open_mock() - Create a mock endpoint for testing.
 * @ctx: library context object to create under
 *
 * Creates a mock endpoint that doesn't require hardware. Use
 * cxlmi_mock_set_response() to configure expected responses.
 *
 * Return: New mock endpoint object, or NULL on failure.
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
 * Return: 0 on success, -1 on failure.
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
 * @responses_returned: Output for number of responses returned (may be NULL)
 *
 * Return: 0 on success, -1 on failure.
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
 * Return: 0 on success, -1 on failure.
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
 * Return: 0 on success, -1 on failure.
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
 * Return: 0 on success, -1 on failure.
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
 * Strict, the mock instead sends the response as an MCTP reply would come:
 * with the payload length it was queued with, cut off where the caller's
 * buffer ends, and then checks it as the MCTP transport checks a reply. A
 * payload shorter than the command's minimum, one of another length than a
 * fixed-length command's, or one longer than the caller has room for, fails
 * the command: -1, with errno EPROTO. A response with a return code other
 * than success is returned as such, as over MCTP.
 *
 * Return: 0 on success, -1 on failure.
 */
int cxlmi_mock_set_strict(struct cxlmi_endpoint *ep, bool strict);

#ifdef __cplusplus
}
#endif

#endif /* _LIBCXLMI_TEST_H */
