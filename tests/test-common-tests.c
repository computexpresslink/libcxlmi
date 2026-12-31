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

/* Identify Memory Device (4000h) and Get Partition Info (4100h) replies */
static void partition_replies(struct cxlmi_endpoint *ep, uint64_t vol_only,
			      uint64_t align, uint8_t get_rc,
			      uint64_t active_vmem, uint64_t next_vmem)
{
	uint8_t id[0x45] = { 0 }, part[0x20] = { 0 };

	id[0x10] = 16;			/* Total Capacity */
	id[0x18] = vol_only;		/* Volatile Only Capacity */
	id[0x28] = align;		/* Partition Alignment */
	part[0x00] = active_vmem;
	part[0x10] = next_vmem;
	cxlmi_mock_set_response(ep, 0x40, 0x00, CXLMI_RET_SUCCESS, id, sizeof(id));
	cxlmi_mock_set_response(ep, 0x41, 0x00, get_rc, part,
				get_rc ? 0 : sizeof(part));
}

/*
 * Set Partition Info takes "The amount of partitionable capacity that
 * shall be allocated to volatile capacity" (CXL r4.0 Table 8-311), and
 * Get Partition Info gives "the sum of the device's Volatile Only capacity
 * and the capacity that is partitioned for volatile use" (Table 8-310):
 * the split as it is is the second less the Volatile Only Capacity. It is
 * not written when it is not known, nor over a change that is pending.
 */
static void test_partition_same_volatile(void)
{
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep = open_mock(&ctx);
	uint64_t vol = ~0ULL;
	const char *why;

	CHECK(ep, "mock endpoint");
	if (!ep)
		return;

	/* 2 volatile only, 3 of the partitionable capacity volatile */
	partition_replies(ep, 2, 1, CXLMI_RET_SUCCESS, 5, 0);
	why = partition_same_volatile(ep, NULL, &vol);
	CHECK(!why && vol == 3, "5 active with 2 volatile only: %llu (%s)",
	      (unsigned long long)vol, why ? why : "no reason");

	/* a Get that failed says nothing of the split */
	cxlmi_mock_clear_responses(ep);
	partition_replies(ep, 2, 1, CXLMI_RET_INTERNAL, 5, 0);
	why = partition_same_volatile(ep, NULL, &vol);
	CHECK(why, "a split from a Get Partition Info that failed");

	/* "there is no partitionable capacity", Partition Alignment 0 */
	cxlmi_mock_clear_responses(ep);
	partition_replies(ep, 2, 0, CXLMI_RET_SUCCESS, 2, 0);
	why = partition_same_volatile(ep, NULL, &vol);
	CHECK(why, "a split of a device with no partitionable capacity");

	/* a change is pending: the same split again would undo it */
	cxlmi_mock_clear_responses(ep);
	partition_replies(ep, 2, 1, CXLMI_RET_SUCCESS, 5, 4);
	why = partition_same_volatile(ep, NULL, &vol);
	CHECK(why, "a split written over a pending change");

	/* less active than is volatile only: not a split to write back */
	cxlmi_mock_clear_responses(ep);
	partition_replies(ep, 6, 1, CXLMI_RET_SUCCESS, 5, 0);
	why = partition_same_volatile(ep, NULL, &vol);
	CHECK(why, "a split of less than the Volatile Only Capacity");

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
}

/* a Get Shutdown State (4203h) reply */
static void shutdown_reply(struct cxlmi_endpoint *ep, uint8_t rc, uint8_t state)
{
	cxlmi_mock_clear_responses(ep);
	cxlmi_mock_set_response(ep, 0x42, 0x03, rc, &state, rc ? 0 : 1);
}

/*
 * Set Shutdown State with the state as it is takes the one Get Shutdown
 * State gave (CXL r4.0 Tables 8-318 and 8-319). None is written when the
 * Get failed: 0 is "clean", and would clear a state that is "dirty".
 */
static void test_shutdown_state_same(void)
{
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep = open_mock(&ctx);
	const char *why;
	uint8_t state;

	CHECK(ep, "mock endpoint");
	if (!ep)
		return;

	state = 0xff;
	shutdown_reply(ep, CXLMI_RET_SUCCESS, 1);
	why = shutdown_state_same(ep, NULL, &state);
	CHECK(!why && state == 1, "a dirty state: %u (%s)", state,
	      why ? why : "no reason");

	state = 0xff;
	shutdown_reply(ep, CXLMI_RET_SUCCESS, 0);
	why = shutdown_state_same(ep, NULL, &state);
	CHECK(!why && state == 0, "a clean state: %u (%s)", state,
	      why ? why : "no reason");

	/* a Get that failed says nothing of the state */
	state = 0xff;
	shutdown_reply(ep, CXLMI_RET_INTERNAL, 1);
	why = shutdown_state_same(ep, NULL, &state);
	CHECK(why && state == 0xff, "a state from a Get that failed: %u", state);

	state = 0xff;
	shutdown_reply(ep, CXLMI_RET_MEDIADISABLED, 1);
	why = shutdown_state_same(ep, NULL, &state);
	CHECK(why && state == 0xff, "a state with the media disabled: %u", state);

	state = 0xff;
	shutdown_reply(ep, CXLMI_RET_UNSUPPORTED, 1);
	why = shutdown_state_same(ep, NULL, &state);
	CHECK(why && state == 0xff, "a state of a device with none: %u", state);

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
}

int main(void)
{
	test_finished_operation();
	test_status_unknown();
	test_same_path();
	test_partition_same_volatile();
	test_shutdown_state_same();

	if (failures) {
		fprintf(stderr, "%d failed\n", failures);
		return 1;
	}
	printf("test-common: all passed\n");
	return 0;
}
