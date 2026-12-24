// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Tests of the helpers in test-common.h that the hardware test programs
 * use, against a mock endpoint.
 */
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include <libcxlmi.h>
#include <cxlmi/mock.h>

#include "test-common.h"

static int failures;

#define CHECK(cond, ...) do {					\
	if (!(cond)) {						\
		fprintf(stderr, "FAIL: " __VA_ARGS__);		\
		fprintf(stderr, "\n");				\
		failures++;					\
	}							\
} while (0)

/* A Background Operation Status reply (CXL r4.0 Table 8-217) */
static void bg_status(struct cxlmi_endpoint *ep, uint8_t status,
		      unsigned int n)
{
	uint8_t pl[8] = { status, 0, 0x04, 0x44 };	/* opcode 4404h */

	while (n--)
		cxlmi_mock_set_response(ep, 0x00, 0x02, CXLMI_RET_SUCCESS,
					pl, sizeof(pl));
}

static struct cxlmi_endpoint *open_mock(struct cxlmi_ctx **ctx)
{
	*ctx = cxlmi_new_ctx(stderr, LOG_CRIT);
	if (!*ctx)
		return NULL;
	return cxlmi_open_mock(*ctx);
}

/*
 * Bit[0] is whether an operation is in progress, Bits[7:1] how far it is
 * (Table 8-217): a finished one reads C8h, 100% and not in progress, and
 * is done; one at 50% and running is not.
 */
static void test_finished_operation(void)
{
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep = open_mock(&ctx);
	unsigned int sent, returned;

	CHECK(ep, "mock endpoint");
	if (!ep)
		return;

	bg_status(ep, 0xc8, 1);
	CHECK(wait_for_bg_done(ep, NULL, 1000), "C8h (100%%, idle) is done");
	cxlmi_mock_get_stats(ep, &sent, &returned);
	CHECK(sent == 1, "C8h asked %u times", sent);

	cxlmi_mock_clear_responses(ep);
	bg_status(ep, 0x00, 1);
	CHECK(wait_for_bg_done(ep, NULL, 1000), "00h (none ran) is done");

	cxlmi_mock_clear_responses(ep);
	bg_status(ep, (50 << 1) | 1, 2);
	bg_status(ep, 0xc8, 1);
	CHECK(wait_for_bg_done(ep, NULL, 1000), "done once it finishes");

	cxlmi_mock_clear_responses(ep);
	bg_status(ep, (50 << 1) | 1, 5);
	CHECK(!wait_for_bg_done(ep, NULL, 300), "still running at timeout");

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
}

/* A status that cannot be read does not say the operation is done */
static void test_status_unknown(void)
{
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep = open_mock(&ctx);

	CHECK(ep, "mock endpoint");
	if (!ep)
		return;

	cxlmi_mock_set_response(ep, 0x00, 0x02, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	CHECK(!wait_for_bg_done(ep, NULL, 1000),
	      "an unreadable status is not done");

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
}

/* The status is asked of the CCI the operation was started on */
static void test_same_path(void)
{
	DEFINE_CXLMI_TUNNEL_SWITCH(ti, 3);
	struct cxlmi_tunnel_info got;
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep = open_mock(&ctx);

	CHECK(ep, "mock endpoint");
	if (!ep)
		return;

	cxlmi_endpoint_enable_fmapi(ep);
	bg_status(ep, 0xc8, 1);
	CHECK(wait_for_bg_done(ep, &ti, 1000), "done through a switch port");
	memset(&got, 0xff, sizeof(got));
	cxlmi_mock_get_last_tunnel(ep, &got);
	CHECK(got.hops[0].type == CXLMI_TUNNEL_HOP_PORT &&
	      got.hops[0].id == 3, "status asked through port %u (type %d)",
	      got.hops[0].id, got.hops[0].type);

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
}

int main(void)
{
	test_finished_operation();
	test_status_unknown();
	test_same_path();

	if (failures) {
		fprintf(stderr, "%d failed\n", failures);
		return 1;
	}
	printf("test-common: all passed\n");
	return 0;
}
