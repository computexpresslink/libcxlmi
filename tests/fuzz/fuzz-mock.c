// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * A mock endpoint's handler that answers each request with the next reply
 * record of the fuzz input: see fuzz.h. It never delays a reply, so that
 * nothing sleeps.
 */
#include <string.h>

#include "fuzz.h"

struct fz *fz_mock_input;

/* the payload of the last reply, read by the library after the handler */
static uint8_t payload[FZ_MAX_PAYLOAD];

void fz_mock_handler(struct cxlmi_endpoint *ep,
		     const struct cxlmi_mock_req *req,
		     struct cxlmi_mock_rsp *rsp, void *priv)
{
	struct fz *f = fz_mock_input;
	uint8_t ctl;
	uint16_t rc, len;
	size_t n;

	(void)ep;
	(void)priv;

	/* the request is the library's: read all of it */
	fz_read_all(req->payload, req->payload_size);

	if (!f || !f->n) {
		rsp->action = CXLMI_MOCK_REPLY;
		rsp->rc = CXLMI_RET_UNSUPPORTED;
		return;
	}

	ctl = fz_u8(f);
	rc = fz_u16(f);
	len = fz_u16(f);

	if (ctl & FZ_REC_RAW_LEN)
		n = len;
	else if (req->rsp_room >= req->rsp_min)
		n = req->rsp_min + len % (req->rsp_room - req->rsp_min + 1);
	else
		n = req->rsp_min;
	if (n > sizeof(payload))
		n = sizeof(payload);
	fz_copy(f, payload, n);

	rsp->payload = payload;
	rsp->payload_size = n;
	rsp->rc = ctl & FZ_REC_RC ? rc : CXLMI_RET_SUCCESS;

	switch (ctl & 7) {
	case FZ_REC_BAD:
		rsp->action = CXLMI_MOCK_BAD;
		rsp->bad = (ctl >> 3 & 7) % (CXLMI_MOCK_BAD_TRUNCATED + 1);
		break;
	case FZ_REC_LOST:
		rsp->action = CXLMI_MOCK_LOST;
		break;
	case FZ_REC_PASS:
		rsp->action = CXLMI_MOCK_PASS;
		break;
	default:
		rsp->action = CXLMI_MOCK_REPLY;
		break;
	}
}
