// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Fuzz the Event Notification listener: what a component sends a host
 * that enabled its notifications, on a mock endpoint, whose listener is
 * reached through the public mock API.
 *
 * Input:
 *   [flags][events LE16]  cxlmi_notify_enable(): flags bit 0 is
 *			   CXLMI_NOTIFY_FMAPI_TYPE, bit 1 has the handler
 *			   send Get Event Records; events are masked to
 *			   the defined ones, 0 taken as Informational
 *   then operations, until the input runs out or one stops them:
 *   [op]
 *     op % 5 = 0, 1: [MCTP type][tag][length LE16][message: length % 4201
 *		      bytes]: the component sends it
 *     op % 5 = 2:    cxlmi_notify_process()
 *     op % 5 = 3:    cxlmi_notify_get_enabled(), and enable again with
 *		      the events op / 5
 *     op % 5 = 4:    stop
 *   and last cxlmi_notify_process(), cxlmi_notify_disable().
 *
 * Every command the library sends (0105h, 0104h, and 0100h from the
 * handler) takes the next reply record of the input: see fuzz.h. They
 * are read from the same input as the operations, as they come.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

/*
 * The room given for a list the request cannot limit: the caller's to
 * choose, and no limit of the library or of the specification
 */
#define MAX_SUPPORTED_EVENT_RECORDS 20

const char fz_target[] = "notify";

/* the largest message sent: over the listener's NOTIFY_MSG_MAX of 4096 */
#define MSG_MAX		4200

static struct cxlmi_ctx *ctx;
static bool get_records;
static uint8_t msg[MSG_MAX];

static void handler(struct cxlmi_endpoint *ep,
		    const struct cxlmi_notification *n, void *userdata)
{
	struct cxlmi_cmd_get_event_records_req req = { 0 };
	struct cxlmi_cmd_get_event_records_rsp *ret;

	(void)userdata;

	/* an Event Notification, with the 2 bytes of its Event at least */
	if (n->size < sizeof(*n) || n->opcode != 0x0106 ||
	    n->payload_len < 2 || n->payload_len > 4096 - 12)
		abort();
	fz_read_all(n->payload, n->payload_len);
	if (n->events != (((const uint8_t *)n->payload)[0] |
			  ((const uint8_t *)n->payload)[1] << 8))
		abort();

	/* the listener refuses to be used from its own handler */
	if (cxlmi_notify_process(ep, NULL) != -EBUSY)
		abort();

	if (!get_records)
		return;
	ret = malloc(sizeof(*ret) + MAX_SUPPORTED_EVENT_RECORDS *
		     sizeof(ret->records[0]));
	if (!ret)
		return;
	fz_rc(cxlmi_cmd_get_event_records(ep, NULL, &req, ret,
					  MAX_SUPPORTED_EVENT_RECORDS));
	free(ret);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	ctx = fz_new_ctx();
	return 0;
}

/* the bits CXL r4.0 Table 8-236 defines: cxlmi_notify_enable() takes no other */
#define EVENT_NOTIFY_DEFINED 0x801f

static uint16_t events_of(uint16_t v)
{
	v &= EVENT_NOTIFY_DEFINED;
	return v ? v : CXLMI_EVENT_NOTIFY_INFO;
}

void fz_cleanup(void)
{
	fz_free_ctx(ctx);
	ctx = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct fz f = { data, size };
	struct cxlmi_notify_config cfg = {
		.size = sizeof(cfg),
		.handler = handler,
	};
	struct cxlmi_endpoint *ep;
	uint8_t flags;
	uint16_t events;

	ep = cxlmi_open_mock(ctx);
	if (!ep)
		abort();
	if (cxlmi_mock_set_handler(ep, fz_mock_handler, NULL))
		abort();
	fz_mock_input = &f;

	flags = fz_u8(&f);
	cfg.flags = flags & 1 ? CXLMI_NOTIFY_FMAPI_TYPE : 0;
	get_records = flags & 2;
	cfg.events = events_of(fz_u16(&f));

	if (fz_rc(cxlmi_notify_enable(ep, &cfg))) {
		/* the 0105h failed: the listener is not open */
		if (cxlmi_notify_get_fd(ep) >= 0)
			abort();
		goto out;
	}

	while (f.n) {
		uint8_t op = fz_u8(&f);

		if (op % 5 == 4)
			break;
		switch (op % 5) {
		case 0:
		case 1: {
			uint8_t type = fz_u8(&f), tag = fz_u8(&f);
			size_t len = fz_u16(&f) % (MSG_MAX + 1);

			fz_copy(&f, msg, len);
			if (fz_rc(cxlmi_mock_inject_request(ep, type, tag, msg,
							   len)) == -EAGAIN)
				fz_rc(cxlmi_notify_process(ep, NULL));
			break;
		}
		case 2:
			fz_rc(cxlmi_notify_process(ep, NULL));
			break;
		case 3:
			fz_rc(cxlmi_notify_get_enabled(ep, &events));
			cfg.events = events_of(op / 5);
			fz_rc(cxlmi_notify_enable(ep, &cfg));
			break;
		}
	}

	fz_rc(cxlmi_notify_process(ep, NULL));
	fz_rc(cxlmi_notify_disable(ep));
out:
	fz_mock_input = NULL;
	cxlmi_close(ep);
	return 0;
}
