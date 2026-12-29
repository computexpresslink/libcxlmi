// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Tests of how an ioctl endpoint sends each command, against the fake
 * kernel in fake-transport.c: by the command ID of one of the kernel's
 * named commands, for an opcode that CXL_MEM_QUERY_COMMANDS listed at
 * open, or else as a raw command; with the sizes the kernel checks; and
 * with the kernel's error, whichever way it refuses the command, given to
 * the caller as is, after a single ioctl.
 *
 * The kernel tables below are those of drivers/cxl/core/mbox.c
 * cxl_mem_commands[] in the releases named.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <ccan/array_size/array_size.h>

#include <libcxlmi.h>

#include "fake-transport.h"

/*
 * The room given for a list the request cannot limit: the caller's to
 * choose, and no limit of the library or of the specification
 */
#define MAX_SUPPORTED_LOGS 7
#define MAX_POISON_RECORDS 256
#define MAX_SCAN_MEDIA_RECORDS 256

#define SENTINEL 9999	/* not an errno value: errno was not set */
#define V FAKE_VARIABLE
#define RAW 2

static int checks, failures;

static void check(bool ok, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void check(bool ok, const char *fmt, ...)
{
	va_list ap;

	checks++;
	if (ok)
		return;
	failures++;
	printf("FAIL: ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

/* size_in and size_out of each command ID, as Linux 6.10 to 7.4 have them */
static const struct {
	uint32_t in, out;
} kernel_sizes[FAKE_MAX_CMDS] = {
	[1] = { 0, 0x43 },	/* IDENTIFY */
	[2] = { V, V },		/* RAW */
	[3] = { 0, V },		/* GET_SUPPORTED_LOGS */
	[4] = { 0, 0x50 },	/* GET_FW_INFO */
	[5] = { 0, 0x20 },	/* GET_PARTITION_INFO */
	[6] = { 0x8, V },	/* GET_LSA */
	[7] = { 0, 0x12 },	/* GET_HEALTH_INFO */
	[8] = { 0x18, V },	/* GET_LOG */
	[9] = { 0x0a, 0 },	/* SET_PARTITION_INFO */
	[10] = { V, 0 },	/* SET_LSA */
	[11] = { 0, 0x10 },	/* GET_ALERT_CONFIG */
	[12] = { 0xc, 0 },	/* SET_ALERT_CONFIG */
	[13] = { 0, 0x1 },	/* GET_SHUTDOWN_STATE */
	[14] = { 0x1, 0 },	/* SET_SHUTDOWN_STATE */
	[15] = { 0x10, V },	/* GET_POISON, up to Linux 6.3 */
	[16] = { 0x8, 0 },	/* INJECT_POISON, up to Linux 6.3 */
	[17] = { 0x48, 0 },	/* CLEAR_POISON, up to Linux 6.3 */
	[18] = { 0x10, 0x4 },	/* GET_SCAN_MEDIA_CAPS */
	[19] = { 0x11, 0 },	/* SCAN_MEDIA, up to Linux 6.3 */
	[20] = { 0, V },	/* GET_SCAN_MEDIA, up to Linux 6.3 */
	[21] = { 0, 0x8 },	/* GET_TIMESTAMP */
	[22] = { 0x10, 0x4 },	/* GET_LOG_CAPS */
	[23] = { 0x10, 0 },	/* CLEAR_LOG */
	[24] = { 0x2, V },	/* GET_SUP_LOG_SUBLIST */
};

enum kernel {
	LINUX_6_1,	/* CXL_MEM_COMMAND_ID_MAX 21; no query flags */
	LINUX_6_4,	/* 21 slots; poison and scan media deprecated */
	LINUX_7_4,	/* 25 slots */
};

/*
 * Script what the query lists, as a kernel of @k does: an entry for each
 * slot of its table, ID 0 for one with no command; RAW only with @raw
 * (CONFIG_CXL_MEM_RAW_COMMANDS); each command enabled for the device.
 */
static void script_kernel(enum kernel k, bool raw)
{
	unsigned int i, n = k == LINUX_7_4 ? 25 : 21;

	fake_reset();
	fake.query_n = n;
	fake.query_no_flags = k == LINUX_6_1;
	for (i = 0; i < n; i++) {
		bool deprecated = i == 15 || i == 16 || i == 17 || i == 19 ||
			i == 20;

		if (i == 0 || (i == RAW && !raw) ||
		    (deprecated && k != LINUX_6_1))
			continue;
		fake.query[i] = (struct fake_cmd_info) {
			.id = i,
			.flags = FAKE_CMD_ENABLED,
			.size_in = kernel_sizes[i].in,
			.size_out = kernel_sizes[i].out,
		};
	}
}

static struct cxlmi_ctx *ctx;
static FILE *logf;

static struct cxlmi_endpoint *open_ep(const char *name)
{
	struct cxlmi_endpoint *ep;

	ep = cxlmi_open(ctx, name);
	check(ep != NULL, "%s: cannot open: %s", name, strerror(errno));
	if (!ep)
		exit(1);
	return ep;
}

/* how the last command went to the fake kernel */
static void check_sent(const char *what, uint32_t id, uint16_t opcode)
{
	check(fake.send_id == id && fake.top_opcode == opcode,
	      "%s: sent as command %u, opcode %04x; expected %u, %04x",
	      what, fake.send_id, fake.top_opcode, id, opcode);
}

/* @expected, a negative errno, after one ioctl: the kernel's, not retried */
static void check_refused(const char *what, int rc, int hits, int expected)
{
	check(rc == expected && fake.ioctl_hits == hits + 1,
	      "%s: rc %d after %d ioctls; expected %d after 1",
	      what, rc, fake.ioctl_hits - hits, expected);
}

/*
 * The query at open: the count, then the entries. Each opcode of a
 * listed command goes by its ID, any other as a raw command, tunnels
 * included.
 */
static void test_mainline(void)
{
	struct cxlmi_cmd_get_timestamp_rsp ts;
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_cmd_memdev_identify_rsp mid;
	struct cxlmi_cmd_memdev_inject_poison_req inject = { 0 };
	struct cxlmi_cmd_memdev_get_lsa_req lsa_req = { .offset = 0, .length = 64 };
	struct cxlmi_cmd_get_supported_logs_rsp *logs;
	struct cxlmi_tunnel_info ti =
		CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD, 5 });
	struct cxlmi_endpoint *ep;
	uint8_t lsa[64], vs[4];
	size_t vs_size;
	int rc, qh;

	script_kernel(LINUX_7_4, true);
	qh = fake.query_hits;
	ep = open_ep("mem0");
	check(fake.query_hits == qh + 2,
	      "open: %d queries, expected 2: the count, then the list",
	      fake.query_hits - qh);

	fake.inner_pl_len = 8;
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == 0, "Get Timestamp: rc %d", rc);
	check_sent("Get Timestamp", 21, 0x0300);
	check(fake.send_in_size == 0 && fake.send_out_size == 8,
	      "Get Timestamp: in %u out %u", fake.send_in_size,
	      fake.send_out_size);

	/* Identify (0001h) is not the kernel's IDENTIFY (4000h) */
	fake.inner_pl_len = 18;
	rc = cxlmi_cmd_identify(ep, NULL, &id);
	check(rc == 0, "Identify: rc %d", rc);
	check_sent("Identify", RAW, 0x0001);

	fake.inner_pl_len = 0x45;
	rc = cxlmi_cmd_memdev_identify(ep, NULL, &mid);
	check(rc == 0, "Identify Memory Device: rc %d", rc);
	check_sent("Identify Memory Device", 1, 0x4000);
	check(fake.send_out_size == 0x45,
	      "Identify Memory Device: out %u, expected 0x45 (>= 0x43)",
	      fake.send_out_size);

	fake.inner_pl_len = 64;
	rc = cxlmi_cmd_memdev_get_lsa(ep, NULL, &lsa_req, lsa);
	check(rc == 0, "Get LSA: rc %d", rc);
	check_sent("Get LSA", 6, 0x4102);
	check(fake.send_in_size == 8 && fake.send_out_size == 64,
	      "Get LSA: in %u out %u", fake.send_in_size, fake.send_out_size);

	/* a variable output: as large as the caller has room for */
	logs = calloc(1, sizeof(*logs) + (MAX_SUPPORTED_LOGS + 2) *
		      sizeof(logs->entries[0]));
	if (!logs)
		exit(1);
	fake.inner_pl_len = 8;
	fake.inner_pl = (const uint8_t[8]) { 0 };
	rc = cxlmi_cmd_get_supported_logs(ep, NULL, logs,
					  MAX_SUPPORTED_LOGS + 2);
	check(rc == 0, "Get Supported Logs: rc %d", rc);
	check_sent("Get Supported Logs", 3, 0x0400);
	check(fake.send_out_size == 8 + (MAX_SUPPORTED_LOGS + 2) * 0x14,
	      "Get Supported Logs: out %u", fake.send_out_size);
	fake.inner_pl = NULL;
	free(logs);

	/* deprecated in Linux 6.4: no command, so raw */
	fake.inner_rc = CXLMI_RET_UNSUPPORTED;
	rc = cxlmi_cmd_memdev_inject_poison(ep, NULL, &inject);
	check(rc == CXLMI_RET_UNSUPPORTED, "Inject Poison: rc %d", rc);
	check_sent("Inject Poison", RAW, 0x4301);
	fake.inner_rc = 0;

	/* no named command takes 5300h: the tunnel is raw */
	fake.inner_pl_len = 8;
	rc = cxlmi_cmd_get_timestamp(ep, &ti, &ts);
	check(rc == 0, "tunnelled Get Timestamp: rc %d", rc);
	check_sent("tunnelled Get Timestamp", RAW, 0x5300);
	check(fake.inner_opcode == 0x0300,
	      "tunnelled Get Timestamp: carried %04x", fake.inner_opcode);

	fake.inner_pl_len = sizeof(vs);
	vs_size = sizeof(vs);
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, vs,
				       sizeof(vs), &vs_size);
	check(rc == 0, "vendor specific: rc %d", rc);
	check_sent("vendor specific", RAW, 0xc000);
	check(fake.send_out_size == sizeof(vs) + 1,
	      "vendor specific: out.size %u, one byte past the buffer",
	      fake.send_out_size);

	/* longer than the buffer: the byte past it shows it */
	fake.inner_pl_len = sizeof(vs) + 1;
	vs_size = sizeof(vs);
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, vs,
				       sizeof(vs), &vs_size);
	check(rc == -EOVERFLOW && vs_size == sizeof(vs),
	      "vendor specific, a reply longer than the buffer: rc %d", rc);
	fake.inner_pl_len = 0;

	/*
	 * a buffer the size of the mailbox payload: the byte past it is not
	 * asked for, as the kernel copies no more than the payload size, and
	 * a reply that fills the mailbox is taken
	 */
	{
		static uint8_t mbox[FAKE_PAYLOAD_SIZE];

		fake.inner_pl_len = sizeof(mbox);
		vs_size = sizeof(mbox);
		rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, mbox,
					       0, &vs_size);
		check(rc == 0 && vs_size == sizeof(mbox) &&
		      fake.send_out_size == FAKE_PAYLOAD_SIZE,
		      "vendor specific, buffer of the mailbox payload size: rc %d out %u",
		      rc, fake.send_out_size);

		/* one byte less: the reply does not fit */
		vs_size = sizeof(mbox) - 1;
		rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, mbox,
					       0, &vs_size);
		check(rc == -EOVERFLOW && vs_size == sizeof(mbox) - 1,
		      "vendor specific, mailbox-size reply, one byte less room: rc %d",
		      rc);
		fake.inner_pl_len = 0;
	}

	cxlmi_close(ep);
}

/*
 * A fixed input size of the kernel's is what is sent: Set Partition Info
 * is 9 bytes (CXL r4.0 Table 8-311), and 0Ah in the kernel's table, so it
 * goes zero-padded; a kernel that took 9 would get 9. No other command is
 * padded.
 */
static void test_input_size(void)
{
	struct cxlmi_cmd_memdev_set_partition_info_req req = {
		.volatile_capacity = 0x0102030405060708ULL,
		.flags = 0,
	};
	static const uint8_t sent[10] = {
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00, 0x00
	};
	struct cxlmi_cmd_memdev_set_shutdown_state_req shutdown = { 0 };
	struct cxlmi_endpoint *ep;
	int rc, hits;

	script_kernel(LINUX_7_4, false);
	ep = open_ep("mem0");
	rc = cxlmi_cmd_memdev_set_partition_info(ep, NULL, &req);
	check(rc == 0, "Set Partition Info: rc %d", rc);
	check_sent("Set Partition Info", 9, 0x4101);
	check(fake.send_in_size == 10 && !memcmp(fake.send_in, sent, 10),
	      "Set Partition Info: in %u bytes, expected the 9 and a 0",
	      fake.send_in_size);
	cxlmi_close(ep);

	script_kernel(LINUX_7_4, false);
	fake.query[9].size_in = 9;
	ep = open_ep("mem0");
	rc = cxlmi_cmd_memdev_set_partition_info(ep, NULL, &req);
	check(rc == 0 && fake.send_in_size == 9,
	      "Set Partition Info, kernel size 9: rc %d, in %u", rc,
	      fake.send_in_size);
	cxlmi_close(ep);

	/* no other input is padded: a larger kernel size is ENOMEM */
	script_kernel(LINUX_7_4, false);
	fake.query[14].size_in = 2;
	ep = open_ep("mem0");
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_set_shutdown_state(ep, NULL, &shutdown);
	check_refused("Set Shutdown State, kernel size 2", rc, hits, -ENOMEM);
	check(fake.send_id == 14 && fake.send_in_size == 1,
	      "Set Shutdown State, kernel size 2: sent as %u, in %u",
	      fake.send_id, fake.send_in_size);
	cxlmi_close(ep);
}

/*
 * Linux 6.1: fewer IDs, no flags, and the poison and scan media
 * commands are named ones: Get Timestamp (6.8) is raw.
 */
static void test_old_kernel(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req pl_req = { 0 };
	struct cxlmi_cmd_memdev_get_poison_list_rsp pl;
	struct cxlmi_cmd_memdev_scan_media_req sm = { 0 };
	struct cxlmi_cmd_get_timestamp_rsp ts;
	struct cxlmi_endpoint *ep;
	int rc;

	script_kernel(LINUX_6_1, true);
	ep = open_ep("mem0");

	fake.inner_pl_len = 8;
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == 0, "6.1 Get Timestamp: rc %d", rc);
	check_sent("6.1 Get Timestamp", RAW, 0x0300);

	fake.inner_rc = CXLMI_RET_UNSUPPORTED;
	rc = cxlmi_cmd_memdev_get_poison_list(ep, NULL, &pl_req, &pl, 0);
	check(rc == CXLMI_RET_UNSUPPORTED, "6.1 Get Poison List: rc %d", rc);
	check_sent("6.1 Get Poison List", 15, 0x4300);
	check(fake.send_in_size == 0x10, "6.1 Get Poison List: in %u",
	      fake.send_in_size);

	rc = cxlmi_cmd_memdev_scan_media(ep, NULL, &sm);
	check(rc == CXLMI_RET_UNSUPPORTED, "6.1 Scan Media: rc %d", rc);
	check_sent("6.1 Scan Media", 19, 0x4304);
	check(fake.send_in_size == 0x11, "6.1 Scan Media: in %u",
	      fake.send_in_size);
	fake.inner_rc = 0;

	cxlmi_close(ep);
}

/*
 * IDs the library does not know (a later kernel's), and an entry for
 * RAW, change nothing; nor does an empty list.
 */
static void test_unknown_ids(void)
{
	static const uint32_t later[] = { 25, 26, 40, 1000, UINT32_MAX };
	struct cxlmi_cmd_get_timestamp_rsp ts;
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_endpoint *ep;
	unsigned int i;
	int rc;

	script_kernel(LINUX_7_4, true);
	fake.query_n = 25 + sizeof(later) / sizeof(later[0]);
	for (i = 25; i < fake.query_n; i++)
		fake.query[i] = (struct fake_cmd_info) {
			.id = later[i - 25], .flags = FAKE_CMD_ENABLED,
			.size_in = 3, .size_out = 3,
		};
	fake.query[RAW].size_in = 0;
	ep = open_ep("mem0");
	fake.inner_pl_len = 18;
	rc = cxlmi_cmd_identify(ep, NULL, &id);
	check(rc == 0, "Identify, unknown IDs: rc %d", rc);
	check_sent("Identify, unknown IDs", RAW, 0x0001);
	fake.inner_pl_len = 8;
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == 0, "Get Timestamp, unknown IDs: rc %d", rc);
	check_sent("Get Timestamp, unknown IDs", 21, 0x0300);
	cxlmi_close(ep);

	fake_reset();	/* a query of 0 entries */
	ep = open_ep("mem0");
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == 0, "Get Timestamp, empty list: rc %d", rc);
	check_sent("Get Timestamp, empty list", RAW, 0x0300);
	cxlmi_close(ep);
}

/*
 * A device whose ioctl has no query has no named commands; any other
 * failure of the query fails the open.
 */
static void test_query_fails(void)
{
	struct cxlmi_cmd_get_timestamp_rsp ts;
	struct cxlmi_endpoint *ep;
	int rc;

	script_kernel(LINUX_7_4, true);
	fake.query_errno = ENOTTY;
	ep = open_ep("mem0");
	fake.inner_pl_len = 8;
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == 0, "Get Timestamp, no query: rc %d", rc);
	check_sent("Get Timestamp, no query", RAW, 0x0300);
	cxlmi_close(ep);

	fake.query_errno = EIO;
	errno = SENTINEL;
	ep = cxlmi_open(ctx, "mem0");
	check(!ep && errno == EIO, "open, query fails: %p, errno %d",
	      (void *)ep, errno);
	cxlmi_close(ep);
}

/* the kernel's error, from one ioctl, whichever way it was sent */
static void test_errors(void)
{
	struct cxlmi_cmd_memdev_set_alert_config_req alert = { 0 };
	struct cxlmi_cmd_memdev_get_health_info_rsp health;
	struct cxlmi_cmd_memdev_set_lsa_req *set_lsa;
	struct cxlmi_cmd_memdev_identify_rsp mid;
	struct cxlmi_cmd_get_timestamp_rsp ts;
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_endpoint *ep;
	int rc, hits;

	set_lsa = calloc(1, sizeof(*set_lsa) + 16);
	if (!set_lsa)
		exit(1);

	/* RAW off: named commands go, raw ones get EPERM */
	script_kernel(LINUX_7_4, false);
	fake.raw_eperm = 1;
	fake.query[7].flags = 0;			/* not in the CEL */
	fake.query[10].flags |= FAKE_CMD_EXCLUSIVE;	/* the kernel's */
	fake.query[12].size_in = 4;			/* not libcxlmi's 12 */
	fake.query[1].size_out = 0x50;			/* more than 45h */
	ep = open_ep("mem0");

	fake.inner_pl_len = 8;
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == 0, "RAW off, Get Timestamp: rc %d", rc);
	check_sent("RAW off, Get Timestamp", 21, 0x0300);

	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_identify(ep, NULL, &id);
	check_refused("RAW off, Identify", rc, hits, -EPERM);
	check(fake.send_id == RAW, "RAW off, Identify: sent as %u",
	      fake.send_id);

	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_get_health_info(ep, NULL, &health);
	check_refused("not enabled, Get Health Info", rc, hits, -ENOTTY);
	check(fake.send_id == 7, "not enabled, Get Health Info: sent as %u",
	      fake.send_id);

	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_set_lsa(ep, NULL, set_lsa, 16);
	check_refused("exclusive, Set LSA", rc, hits, -EBUSY);
	check(fake.send_id == 10, "exclusive, Set LSA: sent as %u",
	      fake.send_id);

	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_set_alert_config(ep, NULL, &alert);
	check_refused("size_in 4, Set Alert Config", rc, hits, -ENOMEM);
	check(fake.send_in_size == 12,
	      "size_in 4, Set Alert Config: in %u, expected 12 as is",
	      fake.send_in_size);

	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_identify(ep, NULL, &mid);
	check_refused("size_out 50h, Identify Memory Device", rc, hits,
		      -ENOMEM);

	/* a return code of the device's: as over RAW */
	fake.inner_rc = CXLMI_RET_INTERNAL;
	rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
	check(rc == CXLMI_RET_INTERNAL, "Get Timestamp, Internal Error: rc %d",
	      rc);
	check_sent("Get Timestamp, Internal Error", 21, 0x0300);

	cxlmi_close(ep);
	free(set_lsa);
}

/* the named commands: each opcode, by its ID, as the kernel has them */
static const struct {
	uint16_t opcode;
	uint32_t id;
	const char *name;
} named[] = {
	{ 0x4000, 1, "Identify Memory Device" },
	{ 0x0400, 3, "Get Supported Logs" },
	{ 0x0200, 4, "Get FW Info" },
	{ 0x4100, 5, "Get Partition Info" },
	{ 0x4102, 6, "Get LSA" },
	{ 0x4200, 7, "Get Health Info" },
	{ 0x0401, 8, "Get Log" },
	{ 0x4101, 9, "Set Partition Info" },
	{ 0x4103, 10, "Set LSA" },
	{ 0x4201, 11, "Get Alert Configuration" },
	{ 0x4202, 12, "Set Alert Configuration" },
	{ 0x4203, 13, "Get Shutdown State" },
	{ 0x4204, 14, "Set Shutdown State" },
	{ 0x4300, 15, "Get Poison List" },
	{ 0x4301, 16, "Inject Poison" },
	{ 0x4302, 17, "Clear Poison" },
	{ 0x4303, 18, "Get Scan Media Capabilities" },
	{ 0x4304, 19, "Scan Media" },
	{ 0x4305, 20, "Get Scan Media Results" },
	{ 0x0300, 21, "Get Timestamp" },
	{ 0x0402, 22, "Get Log Capabilities" },
	{ 0x0403, 23, "Clear Log" },
	{ 0x0405, 24, "Get Supported Logs Sub-List" },
};

static uint8_t req_buf[0x100] __attribute__((aligned(16)));
static uint8_t rsp_buf[0x10000] __attribute__((aligned(16)));

#define REQ(type) ((struct type *)(void *)req_buf)
#define RSP(type) ((struct type *)(void *)rsp_buf)

/* send @opcode by the library's command for it */
static int send_opcode(struct cxlmi_endpoint *ep, uint16_t opcode)
{
	memset(req_buf, 0, sizeof(req_buf));
	switch (opcode) {
	case 0x4000:
		return cxlmi_cmd_memdev_identify(ep, NULL,
				RSP(cxlmi_cmd_memdev_identify_rsp));
	case 0x0400:
		return cxlmi_cmd_get_supported_logs(ep, NULL,
				RSP(cxlmi_cmd_get_supported_logs_rsp),
				MAX_SUPPORTED_LOGS);
	case 0x0200:
		return cxlmi_cmd_get_fw_info(ep, NULL,
				RSP(cxlmi_cmd_get_fw_info_rsp));
	case 0x4100:
		return cxlmi_cmd_memdev_get_partition_info(ep, NULL,
				RSP(cxlmi_cmd_memdev_get_partition_info_rsp));
	case 0x4102:
		REQ(cxlmi_cmd_memdev_get_lsa_req)->length = 64;
		return cxlmi_cmd_memdev_get_lsa(ep, NULL,
				REQ(cxlmi_cmd_memdev_get_lsa_req), rsp_buf);
	case 0x4200:
		return cxlmi_cmd_memdev_get_health_info(ep, NULL,
				RSP(cxlmi_cmd_memdev_get_health_info_rsp));
	case 0x0401:
		REQ(cxlmi_cmd_get_log_req)->length = 64;
		return cxlmi_cmd_get_log(ep, NULL,
				REQ(cxlmi_cmd_get_log_req), rsp_buf);
	case 0x4101:
		return cxlmi_cmd_memdev_set_partition_info(ep, NULL,
				REQ(cxlmi_cmd_memdev_set_partition_info_req));
	case 0x4103:
		return cxlmi_cmd_memdev_set_lsa(ep, NULL,
				REQ(cxlmi_cmd_memdev_set_lsa_req), 16);
	case 0x4201:
		return cxlmi_cmd_memdev_get_alert_config(ep, NULL,
				RSP(cxlmi_cmd_memdev_get_alert_config_rsp));
	case 0x4202:
		return cxlmi_cmd_memdev_set_alert_config(ep, NULL,
				REQ(cxlmi_cmd_memdev_set_alert_config_req));
	case 0x4203:
		return cxlmi_cmd_memdev_get_shutdown_state(ep, NULL,
				RSP(cxlmi_cmd_memdev_get_shutdown_state_rsp));
	case 0x4204:
		return cxlmi_cmd_memdev_set_shutdown_state(ep, NULL,
				REQ(cxlmi_cmd_memdev_set_shutdown_state_req));
	case 0x4300:
		return cxlmi_cmd_memdev_get_poison_list(ep, NULL,
				REQ(cxlmi_cmd_memdev_get_poison_list_req),
				RSP(cxlmi_cmd_memdev_get_poison_list_rsp),
				MAX_POISON_RECORDS);
	case 0x4301:
		return cxlmi_cmd_memdev_inject_poison(ep, NULL,
				REQ(cxlmi_cmd_memdev_inject_poison_req));
	case 0x4302:
		return cxlmi_cmd_memdev_clear_poison(ep, NULL,
				REQ(cxlmi_cmd_memdev_clear_poison_req));
	case 0x4303:
		return cxlmi_cmd_memdev_get_scan_media_capabilities(ep, NULL,
			REQ(cxlmi_cmd_memdev_get_scan_media_capabilities_req),
			RSP(cxlmi_cmd_memdev_get_scan_media_capabilities_rsp));
	case 0x4304:
		return cxlmi_cmd_memdev_scan_media(ep, NULL,
				REQ(cxlmi_cmd_memdev_scan_media_req));
	case 0x4305:
		return cxlmi_cmd_memdev_get_scan_media_results(ep, NULL,
			RSP(cxlmi_cmd_memdev_get_scan_media_results_rsp),
			MAX_SCAN_MEDIA_RECORDS);
	case 0x0300:
		return cxlmi_cmd_get_timestamp(ep, NULL,
				RSP(cxlmi_cmd_get_timestamp_rsp));
	case 0x0402:
		return cxlmi_cmd_get_log_capabilities(ep, NULL,
				REQ(cxlmi_cmd_get_log_capabilities_req),
				RSP(cxlmi_cmd_get_log_capabilities_rsp));
	case 0x0403:
		return cxlmi_cmd_clear_log(ep, NULL,
				REQ(cxlmi_cmd_clear_log_req));
	case 0x0405:
		REQ(cxlmi_cmd_get_supported_logs_sublist_req)->
			max_supported_log_entries = 1;
		return cxlmi_cmd_get_supported_logs_sublist(ep, NULL,
			REQ(cxlmi_cmd_get_supported_logs_sublist_req),
			RSP(cxlmi_cmd_get_supported_logs_sublist_rsp));
	}
	return -1;
}

/*
 * Each opcode that has a named command goes by its ID, with the sizes the
 * kernel takes, under a kernel that lists every one the library knows (no
 * release does: 6.4 dropped the poison and scan media ones before 6.8
 * added Get Timestamp), without raw commands.
 */
static void test_every_named(void)
{
	struct cxlmi_endpoint *ep;
	unsigned int i;
	int rc;

	script_kernel(LINUX_7_4, false);
	for (i = 15; i <= 20; i++)
		fake.query[i] = (struct fake_cmd_info) {
			.id = i,
			.flags = FAKE_CMD_ENABLED,
			.size_in = kernel_sizes[i].in,
			.size_out = kernel_sizes[i].out,
		};
	fake.raw_eperm = 1;
	ep = open_ep("mem0");

	/* the device answers Unsupported: what was sent is the point */
	fake.inner_rc = CXLMI_RET_UNSUPPORTED;
	for (i = 0; i < sizeof(named) / sizeof(named[0]); i++) {
		fake.send_id = 0;
		fake.top_opcode = 0;
		rc = send_opcode(ep, named[i].opcode);
		check(rc == CXLMI_RET_UNSUPPORTED, "every named, %s: rc %d",
		      named[i].name, rc);
		check_sent(named[i].name, named[i].id, named[i].opcode);
	}
	fake.inner_rc = 0;

	cxlmi_close(ep);
}

/*
 * Linux 6.4: the poison and scan media commands are named ones no more,
 * and Get Timestamp (6.8) not yet: they go raw.
 */
static void test_linux_6_4(void)
{
	static const uint16_t raw[] = { 0x4301, 0x4302, 0x4304, 0x0300 };
	/*
	 * raw, these have room for more output than the payload size: they
	 * ask for no more, which the kernel takes
	 */
	static const uint16_t raw_big[] = { 0x4300, 0x4305 };
	struct cxlmi_endpoint *ep;
	unsigned int i;
	int rc;

	script_kernel(LINUX_6_4, true);
	ep = open_ep("mem0");
	fake.inner_rc = CXLMI_RET_UNSUPPORTED;
	for (i = 0; i < sizeof(raw) / sizeof(raw[0]); i++) {
		fake.send_id = 0;
		fake.top_opcode = 0;
		send_opcode(ep, raw[i]);
		check_sent("6.4 deprecated or later", RAW, raw[i]);
	}
	for (i = 0; i < sizeof(raw_big) / sizeof(raw_big[0]); i++) {
		fake.send_id = 0;
		rc = send_opcode(ep, raw_big[i]);
		check(rc == CXLMI_RET_UNSUPPORTED && fake.send_id == RAW &&
		      fake.send_out_size == FAKE_PAYLOAD_SIZE,
		      "6.4 %04x: rc %d, sent as %u, out %u", raw_big[i], rc,
		      fake.send_id, fake.send_out_size);
	}
	send_opcode(ep, 0x4303);
	check_sent("6.4 Get Scan Media Capabilities", 18, 0x4303);
	fake.inner_rc = 0;
	cxlmi_close(ep);
}

/*
 * A raw command asks for no more output than the mailbox payload size,
 * the memdev's payload_max: the kernel refuses a raw out.size above it
 * (drivers/cxl/core/mbox.c), and copies no more than that of any command
 * (drivers/cxl/pci.c). payload_max is read once, and only for a raw
 * command with room for more than 256 bytes, the least Linux takes; if
 * it cannot be read, nothing is sent. A named command is left as it is.
 */
static void test_raw_payload_max(void)
{
	static uint8_t big[2 * FAKE_PAYLOAD_SIZE];
	struct cxlmi_cmd_get_supported_logs_rsp *logs;
	struct cxlmi_endpoint *ep;
	uint8_t small[255];
	size_t size;
	int rc, hits;

	script_kernel(LINUX_7_4, true);
	ep = open_ep("mem0");

	/* less than 256 bytes of room: payload_max is not read */
	fake.inner_pl_len = sizeof(small);
	size = sizeof(small);
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, small, 0,
				       &size);
	check(rc == 0 && fake.payload_max_hits == 0,
	      "raw, 255 byte buffer: rc %d, payload_max read %d times", rc,
	      fake.payload_max_hits);

	/* unreadable: its errno, and nothing sent */
	fake.payload_max_errno = EACCES;
	hits = fake.ioctl_hits;
	size = sizeof(big);
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, big, 0,
				       &size);
	check(rc == -EACCES && fake.ioctl_hits == hits &&
	      size == sizeof(big),
	      "raw, payload_max unreadable: rc %d after %d ioctls", rc,
	      fake.ioctl_hits - hits);
	fake.payload_max_errno = 0;

	/* larger than any output payload: -EINVAL, and nothing sent */
	hits = fake.ioctl_hits;
	fake.inner_pl_len = 16;
	size = SIZE_MAX - 4;
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, big, 0,
				       &size);
	check(rc == -EINVAL && fake.ioctl_hits == hits &&
	      size == SIZE_MAX - 4,
	      "raw, *ret_size near SIZE_MAX: rc %d after %d ioctls", rc,
	      fake.ioctl_hits - hits);

	/* a reply that fills the mailbox, into room for more */
	fake.payload_max_hits = 0;
	fake.inner_pl_len = FAKE_PAYLOAD_SIZE;
	size = sizeof(big);
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, big, 0,
				       &size);
	check(rc == 0 && size == FAKE_PAYLOAD_SIZE &&
	      fake.send_out_size == FAKE_PAYLOAD_SIZE,
	      "raw, room past the mailbox: rc %d size %zu out %u", rc, size,
	      fake.send_out_size);
	size = sizeof(big);
	rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xc000, NULL, 0, big, 0,
				       &size);
	check(rc == 0 && fake.payload_max_hits == 1,
	      "raw, again: rc %d, payload_max read %d times", rc,
	      fake.payload_max_hits);

	/* a named command: as it was, payload_max not read */
	fake.payload_max_hits = 0;
	logs = calloc(1, sizeof(*logs) + MAX_SUPPORTED_LOGS *
		      sizeof(logs->entries[0]));
	if (!logs)
		exit(1);
	fake.inner_pl_len = 8;
	fake.inner_pl = (const uint8_t[8]) { 0 };
	rc = cxlmi_cmd_get_supported_logs(ep, NULL, logs,
					  MAX_SUPPORTED_LOGS);
	check(rc == 0 && fake.payload_max_hits == 0,
	      "named: rc %d, payload_max read %d times", rc,
	      fake.payload_max_hits);
	fake.inner_pl = NULL;
	free(logs);

	cxlmi_close(ep);
}

/*
 * The ioctl gives the payload as long as the device's: a list reply
 * that holds fewer entries than its count says fails with -EPROTO, and
 * a count of 0, by a named command (Get Supported Logs, CXL r4.0 Table
 * 8-249) and a raw one (Get Dynamic Capacity Extent List, Table 8-349);
 * one that holds them all, or bytes after them (Section 8.2.10), is
 * taken.
 */
static void test_short_list(void)
{
	static uint8_t pl[0x10 + 2 * 0x28 + 8];
	struct cxlmi_cmd_memdev_get_dc_extent_list_req extent_req = {
		.extent_count = 2,
	};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *extent_list =
		RSP(cxlmi_cmd_memdev_get_dc_extent_list_rsp);
	struct cxlmi_cmd_get_supported_logs_rsp *logs =
		RSP(cxlmi_cmd_get_supported_logs_rsp);
	static const struct {
		size_t len;
		int rc;
		unsigned int n;
	} logs_cases[] = {
		{ 8 + 0x14, -EPROTO, 0 },
		{ 8 + 2 * 0x14 - 1, -EPROTO, 0 },
		{ 8 + 2 * 0x14, 0, 2 },
		{ 8 + 2 * 0x14 + 8, 0, 2 },
	}, extent_cases[] = {
		{ 0x10 + 0x28, -EPROTO, 0 },
		{ 0x10 + 2 * 0x28 - 1, -EPROTO, 0 },
		{ 0x10 + 2 * 0x28, 0, 2 },
		{ 0x10 + 2 * 0x28 + 8, 0, 2 },
	};
	struct cxlmi_endpoint *ep;
	unsigned int i;
	int rc;

	script_kernel(LINUX_7_4, true);
	ep = open_ep("mem0");
	fake.inner_pl = pl;

	memset(pl, 0, sizeof(pl));
	pl[0] = 2;			/* Number of Supported Log Entries */
	for (i = 0; i < ARRAY_SIZE(logs_cases); i++) {
		memset(rsp_buf, 0xff, sizeof(rsp_buf));
		fake.inner_pl_len = logs_cases[i].len;
		rc = cxlmi_cmd_get_supported_logs(ep, NULL, logs,
					  MAX_SUPPORTED_LOGS);
		check(rc == logs_cases[i].rc &&
		      logs->num_supported_log_entries == logs_cases[i].n,
		      "Get Supported Logs, %zu bytes: rc %d, %u entries",
		      logs_cases[i].len, rc, logs->num_supported_log_entries);
		check_sent("Get Supported Logs", 3, 0x0400);
	}

	memset(pl, 0, sizeof(pl));
	pl[0] = 2;			/* Returned Extent Count */
	for (i = 0; i < ARRAY_SIZE(extent_cases); i++) {
		memset(rsp_buf, 0xff, sizeof(rsp_buf));
		fake.inner_pl_len = extent_cases[i].len;
		rc = cxlmi_cmd_memdev_get_dc_extent_list(ep, NULL, &extent_req,
							 extent_list);
		check(rc == extent_cases[i].rc &&
		      extent_list->num_extents_returned == extent_cases[i].n,
		      "Get DC Extent List, %zu bytes: rc %d, %u extents",
		      extent_cases[i].len, rc, extent_list->num_extents_returned);
		check_sent("Get DC Extent List", RAW, 0x4801);
	}

	fake.inner_pl = NULL;
	fake.inner_pl_len = 0;
	cxlmi_close(ep);
}

/*
 * A successful reply shorter than the command's minimum fails with
 * -EPROTO, as over MCTP: the fields it lacks are not read as 0. The
 * minimum of a command that an earlier revision defined shorter is that
 * earlier length, so a CXL 2.0 device's reply is taken: Identify Memory
 * Device, 43h bytes before Dynamic Capacity Event Log Size (CXL r4.0
 * Table 8-309), and Get Event Interrupt Policy, 4 bytes before the
 * Dynamic Capacity Event Log interrupt settings (Table 8-234). Each
 * named command of a fixed output size is taken at the size the kernel
 * has for it (drivers/cxl/core/mbox.c), which copies no more than that.
 */
static void test_short_reply(void)
{
	static const uint8_t zero[0x100];
	static const struct {
		const char *name;
		uint16_t opcode;
		size_t len;		/* the least the command takes */
	} fixed[] = {
		{ "Identify Memory Device", 0x4000, 0x43 },
		{ "Get FW Info", 0x0200, 0x50 },
		{ "Get Partition Info", 0x4100, 0x20 },
		{ "Get Health Info", 0x4200, 0x12 },
		{ "Get Alert Configuration", 0x4201, 0x10 },
		{ "Get Shutdown State", 0x4203, 1 },
		{ "Get Scan Media Capabilities", 0x4303, 4 },
		{ "Get Timestamp", 0x0300, 8 },
		{ "Get Log Capabilities", 0x0402, 4 },
		{ "Get Supported Logs", 0x0400, 8 },
	};
	struct cxlmi_cmd_get_event_interrupt_policy_rsp policy;
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_endpoint *ep;
	unsigned int i;
	int rc;

	script_kernel(LINUX_6_1, true);
	ep = open_ep("mem0");
	fake.inner_pl = zero;

	for (i = 0; i < ARRAY_SIZE(fixed); i++) {
		fake.inner_pl_len = fixed[i].len;
		rc = send_opcode(ep, fixed[i].opcode);
		check(rc == 0, "%s, %zu bytes: rc %d", fixed[i].name,
		      fixed[i].len, rc);

		fake.inner_pl_len = fixed[i].len - 1;
		rc = send_opcode(ep, fixed[i].opcode);
		check(rc == -EPROTO, "%s, %zu bytes: rc %d", fixed[i].name,
		      fixed[i].len - 1, rc);
	}

	/* raw: Identify (0001h), 12h bytes (Table 8-216) */
	fake.inner_pl_len = 0x12;
	rc = cxlmi_cmd_identify(ep, NULL, &id);
	check(rc == 0, "Identify, 12h bytes: rc %d", rc);
	check_sent("Identify", RAW, 0x0001);
	for (i = 0; i < 0x12; i += 0x11) {
		fake.inner_pl_len = i;
		rc = cxlmi_cmd_identify(ep, NULL, &id);
		check(rc == -EPROTO, "Identify, %u bytes: rc %d", i, rc);
	}

	/* raw: Get Event Interrupt Policy (0102h), CXL 2.0's 4 bytes */
	for (i = 3; i <= 5; i++) {
		fake.inner_pl_len = i;
		rc = cxlmi_cmd_get_event_interrupt_policy(ep, NULL, &policy);
		check(rc == (i < 4 ? -EPROTO : 0),
		      "Get Event Interrupt Policy, %u bytes: rc %d", i, rc);
		check_sent("Get Event Interrupt Policy", RAW, 0x0102);
	}

	fake.inner_pl = NULL;
	fake.inner_pl_len = 0;
	cxlmi_close(ep);
}

int main(void)
{
	logf = tmpfile();
	if (!logf) {
		perror("tmpfile");
		return 1;
	}
	ctx = cxlmi_new_ctx(logf, LOG_ERR);
	if (!ctx) {
		perror("cxlmi_new_ctx");
		return 1;
	}
	cxlmi_set_probe_enabled(ctx, false);

	test_mainline();
	test_input_size();
	test_old_kernel();
	test_unknown_ids();
	test_query_fails();
	test_errors();
	test_every_named();
	test_linux_6_4();
	test_raw_payload_max();
	test_short_list();
	test_short_reply();

	cxlmi_free_ctx(ctx);
	fclose(logf);

	check(fake.ioctl_hits && fake.query_hits,
	      "interposition: ioctl %d, query %d hits", fake.ioctl_hits,
	      fake.query_hits);

	printf("%d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
