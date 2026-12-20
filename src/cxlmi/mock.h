// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Internal mock transport declarations.
 */
#ifndef _LIBCXLMI_MOCK_H
#define _LIBCXLMI_MOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct cxlmi_endpoint;
struct cxlmi_cci_msg;

/* Check if endpoint is a mock endpoint */
bool cxlmi_is_mock_endpoint(struct cxlmi_endpoint *ep);

/* Internal send function for mock transport */
int send_mock_cmd(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		  struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		  struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		  size_t rsp_msg_sz_min);

/* The MCTP address a test gave a mock endpoint: -1, EINVAL, if none */
int mock_get_mctp_addr(struct cxlmi_endpoint *ep, unsigned int *net,
		       uint8_t *eid);

/* Record a response the Event Notification listener of @ep sent */
void mock_record_ack(struct cxlmi_endpoint *ep, uint8_t mctp_type,
		     uint8_t mctp_tag, const void *msg, size_t len);

/* Internal close function for mock transport */
void mock_close(struct cxlmi_endpoint *ep);

#endif /* _LIBCXLMI_MOCK_H */
