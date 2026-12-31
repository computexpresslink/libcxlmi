// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Comprehensive unit tests using the mock transport layer.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <ccan/array_size/array_size.h>
#include <ccan/endian/endian.h>

#include <libcxlmi.h>
#include <cxlmi/mock.h>

/*
 * The room given for a list the request cannot limit: the caller's to
 * choose, and no limit of the library or of the specification
 */
#define MAX_SUPPORTED_EVENT_RECORDS 20
#define MAX_SUPPORTED_LOGS 7
#define MAX_POISON_RECORDS 256
#define MAX_SCAN_MEDIA_RECORDS 256

/* the largest payload the library sends or asks for: 1 MiB */
#define CCI_PAYLOAD_MAX	0x100000

static int tests_run = 0;
static int tests_passed = 0;
static int tests_failed = 0;
static const char *current_suite = NULL;

#define RUN_TEST(test_func) do { \
	tests_run++; \
	printf("  %-60s ", #test_func); \
	fflush(stdout); \
	if (test_func() == 0) { \
		printf("[PASS]\n"); \
		tests_passed++; \
	} else { \
		printf("[FAIL]\n"); \
		tests_failed++; \
	} \
} while (0)

#define TEST_SUITE(name) do { \
	current_suite = name; \
	printf("\n%s:\n", name); \
} while (0)

#define ASSERT_EQ(actual, expected, msg) do { \
	if ((actual) != (expected)) { \
		fprintf(stderr, "\n    ASSERT FAILED: %s (got %d, expected %d)\n", \
			msg, (int)(actual), (int)(expected)); \
		return 1; \
	} \
} while (0)

#define ASSERT_TRUE(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "\n    ASSERT FAILED: %s\n", msg); \
		return 1; \
	} \
} while (0)

/* Helper: create mock context and endpoint */
static struct cxlmi_ctx *test_ctx;
static struct cxlmi_endpoint *test_ep;

/*
 * The Identify Memory Device output payload (CXL r4.0 Table 8-309), as it
 * is on the wire: what the library returns is in CPU order, its 3-byte
 * Poison List Maximum Media Error Records too.
 */
struct memdev_identify_pl {
	char fw_revision[0x10];
	uint64_t total_capacity;
	uint64_t volatile_capacity;
	uint64_t persistent_capacity;
	uint64_t partition_align;
	uint16_t info_event_log_size;
	uint16_t warning_event_log_size;
	uint16_t failure_event_log_size;
	uint16_t fatal_event_log_size;
	uint32_t lsa_size;
	uint8_t poison_list_max_mer[3];
	uint16_t inject_poison_limit;
	uint8_t poison_caps;
	uint8_t qos_telemetry_caps;
	uint16_t dc_event_log_size;
} __attribute__((packed));
_Static_assert(sizeof(struct memdev_identify_pl) == 0x45, "Table 8-309");

/* Helper to write little-endian values to potentially unaligned buffer */
static void write_le16(uint8_t *p, uint16_t v)
{
	leint16_t le = cpu_to_le16(v);
	memcpy(p, &le, sizeof(le));
}

static void write_le32(uint8_t *p, uint32_t v)
{
	leint32_t le = cpu_to_le32(v);
	memcpy(p, &le, sizeof(le));
}

static void write_le64(uint8_t *p, uint64_t v)
{
	leint64_t le = cpu_to_le64(v);
	memcpy(p, &le, sizeof(le));
}

/* Helpers to read little-endian values from a potentially unaligned buffer */
static uint16_t read_le16(const uint8_t *p)
{
	leint16_t le;

	memcpy(&le, p, sizeof(le));
	return le16_to_cpu(le);
}

static uint32_t read_le32(const uint8_t *p)
{
	leint32_t le;

	memcpy(&le, p, sizeof(le));
	return le32_to_cpu(le);
}

static uint64_t read_le64(const uint8_t *p)
{
	leint64_t le;

	memcpy(&le, p, sizeof(le));
	return le64_to_cpu(le);
}

/* Helper: set multiple identical responses for retry testing */
static int mock_set_response_n(struct cxlmi_endpoint *ep,
			       uint8_t command_set, uint8_t command,
			       uint16_t return_code,
			       void *payload, size_t payload_size,
			       unsigned int count)
{
	unsigned int i;
	int rc;

	for (i = 0; i < count; i++) {
		rc = cxlmi_mock_set_response(ep, command_set, command,
					     return_code, payload, payload_size);
		if (rc)
			return rc;
	}
	return 0;
}

static int setup(void)
{
	test_ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	if (!test_ctx)
		return -1;
	test_ep = cxlmi_open_mock(test_ctx);
	if (!test_ep) {
		cxlmi_free_ctx(test_ctx);
		return -1;
	}
	return 0;
}

static void teardown(void)
{
	if (test_ep)
		cxlmi_close(test_ep);
	if (test_ctx)
		cxlmi_free_ctx(test_ctx);
	test_ep = NULL;
	test_ctx = NULL;
}

/* ============================================================
 * Mock Infrastructure Tests
 * ============================================================ */

static int test_mock_create_close(void)
{
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep;

	ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	ASSERT_TRUE(ctx != NULL, "failed to create context");

	ep = cxlmi_open_mock(ctx);
	ASSERT_TRUE(ep != NULL, "failed to create mock endpoint");

	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
	return 0;
}

static int test_mock_no_response_returns_unsupported(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected UNSUPPORTED");
	return 0;
}

static int test_mock_stats_tracking(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	unsigned int sent, returned;

	ASSERT_EQ(setup(), 0, "setup failed");

	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 0, "initial sent should be 0");

	cxlmi_cmd_identify(test_ep, NULL, &id);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 1, "sent should be 1");

	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	cxlmi_cmd_identify(test_ep, NULL, &id);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 2, "sent should be 2");
	ASSERT_EQ(returned, 1, "returned should be 1");

	teardown();
	return 0;
}

static int test_mock_clear_responses(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");

	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	cxlmi_mock_clear_responses(test_ep);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);

	teardown();
	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected UNSUPPORTED after clear");
	return 0;
}

static int test_mock_payload_size_zero_when_no_payload(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	uint8_t payload[16];
	size_t payload_size;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* identify has no request payload */
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	payload_size = sizeof(payload);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);

	teardown();
	ASSERT_EQ(payload_size, 0, "payload_size should be 0 for no-payload commands");
	return 0;
}

/*
 * Not strict, a payload in reply to a command with room for none fails with
 * -EPROTO, so that a command whose response payload was not provided for
 * shows; no transport fails it (see test_mock_strict_room_for_none()).
 */
static int test_mock_room_for_none_errno(void)
{
	struct cxlmi_cmd_set_timestamp_req ts = { .timestamp = 1 };
	uint8_t junk[8] = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");

	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS,
				junk, sizeof(junk));
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &ts);
	ASSERT_EQ(rc, -EPROTO, "a payload with room for none should fail");

	teardown();
	return 0;
}

static int test_mock_response_sequence(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* Queue: BUSY, BUSY, SUCCESS - simulates retry scenario */
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_BUSY, &rsp, sizeof(rsp));
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_BUSY, &rsp, sizeof(rsp));
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));

	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_BUSY, "first call should return BUSY");

	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_BUSY, "second call should return BUSY");

	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "third call should return SUCCESS");

	/* Fourth call should return UNSUPPORTED (no more responses) */
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "fourth call should return UNSUPPORTED");

	teardown();
	return 0;
}

static int test_mock_response_sequence_helper(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* Use helper to queue 3 identical responses */
	rc = mock_set_response_n(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				 &rsp, sizeof(rsp), 3);
	ASSERT_EQ(rc, 0, "failed to queue responses");

	cxlmi_cmd_identify(test_ep, NULL, &id);
	cxlmi_cmd_identify(test_ep, NULL, &id);
	cxlmi_cmd_identify(test_ep, NULL, &id);

	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 3, "sent should be 3");
	ASSERT_EQ(returned, 3, "returned should be 3");

	/* Fourth call exhausts responses */
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "should be UNSUPPORTED after exhausting responses");

	teardown();
	return 0;
}

/* ============================================================
 * Return Codes
 * ============================================================ */

/* CXL r4.0 Table 8-208 "CXL-defined Command Return Codes" */
static const struct {
	enum cxlmi_cmd_retcode code;
	unsigned int spec;
	const char *str;
} spec_retcodes[] = {
	{ CXLMI_RET_SUCCESS, 0x0000, "success" },
	{ CXLMI_RET_BACKGROUND, 0x0001, "background cmd started successfully" },
	{ CXLMI_RET_INPUT, 0x0002, "cmd input was invalid" },
	{ CXLMI_RET_UNSUPPORTED, 0x0003, "cmd is not supported" },
	{ CXLMI_RET_INTERNAL, 0x0004, "internal device error" },
	{ CXLMI_RET_RETRY, 0x0005, "temporary error, retry once" },
	{ CXLMI_RET_BUSY, 0x0006, "ongoing background operation" },
	{ CXLMI_RET_MEDIADISABLED, 0x0007, "media access is disabled" },
	{ CXLMI_RET_FWINPROGRESS, 0x0008,
	  "one FW package can be transferred at a time" },
	{ CXLMI_RET_FWOOO, 0x0009,
	  "FW package content was transferred out of order" },
	{ CXLMI_RET_FWAUTH, 0x000A, "FW package verification failed" },
	{ CXLMI_RET_FWSLOT, 0x000B,
	  "FW slot is not supported or not valid for requested operation" },
	{ CXLMI_RET_FWROLLBACK, 0x000C, "rolled back to the previous active FW" },
	{ CXLMI_RET_FWRESET, 0x000D, "FW failed to activate, needs cold reset" },
	{ CXLMI_RET_HANDLE, 0x000E,
	  "one or more Event Record Handles were invalid or out of order" },
	{ CXLMI_RET_PADDR, 0x000F, "physical address specified is invalid" },
	{ CXLMI_RET_POISONLMT, 0x0010, "poison injection limit has been reached" },
	{ CXLMI_RET_MEDIAFAILURE, 0x0011, "permanent issue with the media" },
	{ CXLMI_RET_ABORT, 0x0012, "background cmd was aborted by device" },
	{ CXLMI_RET_SECURITY, 0x0013, "not valid in the current security state" },
	{ CXLMI_RET_PASSPHRASE, 0x0014,
	  "passphrase doesn't match the currently set passphrase" },
	{ CXLMI_RET_MBUNSUPPORTED, 0x0015,
	  "unsupported on the mailbox or CCI it was issued on" },
	{ CXLMI_RET_PAYLOADLEN, 0x0016, "invalid payload length" },
	{ CXLMI_RET_LOG, 0x0017, "invalid or unsupported log page" },
	{ CXLMI_RET_INTERRUPTED, 0x0018, "interrupted by an asynchronous event" },
	{ CXLMI_RET_FEATUREVERSION, 0x0019, "unsupported feature version" },
	{ CXLMI_RET_FEATURESELVALUE, 0x001A,
	  "unsupported feature selection value" },
	{ CXLMI_RET_FEATURETRANSFERIP, 0x001B, "feature transfer in progress" },
	{ CXLMI_RET_FEATURETRANSFEROOO, 0x001C, "feature transfer out of order" },
	{ CXLMI_RET_RESOURCEEXHAUSTED, 0x001D, "resources are exhausted" },
	{ CXLMI_RET_EXTENT_LIST, 0x001E, "invalid Extent List" },
	{ CXLMI_RET_TRANSFEROOO, 0x001F, "transfer out of order" },
	{ CXLMI_RET_NO_BGABORT, 0x0020,
	  "on-going background cmd is not abortable" },
};

#define RETCODE_UNKNOWN "unknown return code"

static int test_retcode_spec_values(void)
{
	size_t i;

	/* every Table 8-208 code, 0000h to 0020h, with no gap */
	ASSERT_EQ(sizeof(spec_retcodes) / sizeof(spec_retcodes[0]), 0x21,
		  "Table 8-208 has 33 codes");
	for (i = 0; i < sizeof(spec_retcodes) / sizeof(spec_retcodes[0]); i++) {
		ASSERT_EQ(spec_retcodes[i].spec, i, "codes in order");
		ASSERT_EQ((unsigned int)spec_retcodes[i].code, spec_retcodes[i].spec,
			  "enumerator has the Table 8-208 value");
	}
	return 0;
}

static int test_retcode_tostr_spec(void)
{
	size_t i, j;

	for (i = 0; i < sizeof(spec_retcodes) / sizeof(spec_retcodes[0]); i++) {
		const char *s = cxlmi_cmd_retcode_tostr(spec_retcodes[i].spec);

		if (!s || strcmp(s, spec_retcodes[i].str)) {
			fprintf(stderr, "\n    %04Xh: got \"%s\", expected \"%s\"\n",
				spec_retcodes[i].spec, s ? s : "(NULL)",
				spec_retcodes[i].str);
			return 1;
		}
		for (j = 0; j < i; j++)
			ASSERT_TRUE(strcmp(s, cxlmi_cmd_retcode_tostr(
					       spec_retcodes[j].spec)),
				    "each code has its own string");
	}
	return 0;
}

static int test_retcode_tostr_unknown(void)
{
	/* not in Table 8-208: past 0020h, and not a code at all */
	static const int unknown[] = {
		0x21, 0x22, 0xFF, 0x100, 0xFFFF, 0x10000, 0x7FFFFFFF,
		-1, -0x21, -0x7FFFFFFF - 1,
	};
	size_t i;

	for (i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
		const char *s = cxlmi_cmd_retcode_tostr(unknown[i]);

		if (!s || strcmp(s, RETCODE_UNKNOWN)) {
			fprintf(stderr, "\n    %d: got \"%s\", expected \"%s\"\n",
				unknown[i], s ? s : "(NULL)", RETCODE_UNKNOWN);
			return 1;
		}
	}
	return 0;
}

/* ============================================================
 * Event Record, Log and Feature UUIDs
 * ============================================================ */

/*
 * Each constant as an unsized array, so that one with too few or too many
 * bytes shows in its size instead of being padded to 16.
 */
static const uint8_t u_log_cel[] = CXLMI_LOG_UUID_CEL;
static const uint8_t u_log_vendor_debug[] = CXLMI_LOG_UUID_VENDOR_DEBUG;
static const uint8_t u_log_csd[] = CXLMI_LOG_UUID_COMPONENT_STATE_DUMP;
static const uint8_t u_log_ddr5_ecs[] = CXLMI_LOG_UUID_DDR5_ECS;
static const uint8_t u_log_mt_cap[] = CXLMI_LOG_UUID_MEDIA_TEST_CAPABILITY;
static const uint8_t u_log_mt_short[] = CXLMI_LOG_UUID_MEDIA_TEST_RESULTS_SHORT;
static const uint8_t u_log_mt_long[] = CXLMI_LOG_UUID_MEDIA_TEST_RESULTS_LONG;
static const uint8_t u_ev_gm[] = CXLMI_EVENT_UUID_GENERAL_MEDIA;
static const uint8_t u_ev_dram[] = CXLMI_EVENT_UUID_DRAM;
static const uint8_t u_ev_mm[] = CXLMI_EVENT_UUID_MEMORY_MODULE;
static const uint8_t u_ev_ms[] = CXLMI_EVENT_UUID_MEMORY_SPARING;
static const uint8_t u_ev_ps[] = CXLMI_EVENT_UUID_PHYSICAL_SWITCH;
static const uint8_t u_ev_vs[] = CXLMI_EVENT_UUID_VIRTUAL_SWITCH;
static const uint8_t u_ev_mld[] = CXLMI_EVENT_UUID_MLD_PORT;
static const uint8_t u_ev_dc[] = CXLMI_EVENT_UUID_DYNAMIC_CAPACITY;
static const uint8_t u_ft_metabits[] = CXLMI_FEATURE_UUID_METABITS_STORAGE;
static const uint8_t u_ft_sppr[] = CXLMI_FEATURE_UUID_SPPR;
static const uint8_t u_ft_hppr[] = CXLMI_FEATURE_UUID_HPPR;
static const uint8_t u_ft_cacheline[] = CXLMI_FEATURE_UUID_CACHELINE_SPARING;
static const uint8_t u_ft_row[] = CXLMI_FEATURE_UUID_ROW_SPARING;
static const uint8_t u_ft_bank[] = CXLMI_FEATURE_UUID_BANK_SPARING;
static const uint8_t u_ft_rank[] = CXLMI_FEATURE_UUID_RANK_SPARING;
static const uint8_t u_ft_scrub[] = CXLMI_FEATURE_UUID_PATROL_SCRUB;
static const uint8_t u_ft_ecs[] = CXLMI_FEATURE_UUID_DDR5_ECS;
static const uint8_t u_ft_cvme[] = CXLMI_FEATURE_UUID_CVME_THRESHOLD;

enum spec_uuid_kind { SPEC_LOG, SPEC_EVENT, SPEC_FEATURE };

/*
 * The UUIDs and names as CXL r4.0 prints them, case and all (Table
 * 8-292 has "96C33386-...-fdaf6503baC4" and "78b79636-90ac-4b64-A4ef-..."),
 * parsed at run time: a typo here or in the header fails the test.
 */
static const struct {
	enum spec_uuid_kind kind;
	const char *spec;
	const uint8_t *bytes;
	size_t size;
	const char *name;
	enum cxlmi_event_record_type type;
} spec_uuids[] = {
#define LOG(s, b, n) { SPEC_LOG, s, b, sizeof(b), n, CXLMI_EVENT_RECORD_UNKNOWN }
#define EVENT(s, b, n, t) { SPEC_EVENT, s, b, sizeof(b), n, t }
#define FEATURE(s, b, n) \
	{ SPEC_FEATURE, s, b, sizeof(b), n, CXLMI_EVENT_RECORD_UNKNOWN }
	/* Table 8-250 */
	LOG("0da9c0b5-bf41-4b78-8f79-96b1623b3f17", u_log_cel,
	    "Command Effects Log (CEL)"),
	LOG("5e1819d9-11a9-400c-811f-d60719403d86", u_log_vendor_debug,
	    "Vendor Debug Log"),
	LOG("b3fab4cf-01b6-4332-943e-5e9962f23567", u_log_csd,
	    "Component State Dump Log"),
	LOG("f1720d60-a7a9-4306-a003-11948f9e077c", u_log_ddr5_ecs,
	    "DDR5 Error Check Scrub (ECS) Log"),
	LOG("e6dfa32c-d13e-4a5c-8ca8-99bebbf731a4", u_log_mt_cap,
	    "Media Test Capability Log"),
	LOG("2c255522-8ce4-11ec-b909-0242ac120002", u_log_mt_short,
	    "Media Test Results Short Log"),
	LOG("c1fe0b3e-7a00-448e-a24e-a6aabbfe587a", u_log_mt_long,
	    "Media Test Results Long Log"),
	/* Table 8-221 */
	EVENT("fbcd0a77-c260-417f-85a9-088b1621eba6", u_ev_gm,
	      "General Media Event Record", CXLMI_EVENT_RECORD_GENERAL_MEDIA),
	EVENT("601dcbb3-9c06-4eab-b8af-4e9bfb5c9624", u_ev_dram,
	      "DRAM Event Record", CXLMI_EVENT_RECORD_DRAM),
	EVENT("fe927475-dd59-4339-a586-79bab113b774", u_ev_mm,
	      "Memory Module Event Record", CXLMI_EVENT_RECORD_MEMORY_MODULE),
	EVENT("e71f3a40-2d29-4092-8a39-4d1c966c7c65", u_ev_ms,
	      "Memory Sparing Event Record", CXLMI_EVENT_RECORD_MEMORY_SPARING),
	EVENT("77cf9271-9c02-470b-9fe4-bc7b75f2da97", u_ev_ps,
	      "Physical Switch Event Record",
	      CXLMI_EVENT_RECORD_PHYSICAL_SWITCH),
	EVENT("40d26425-3396-4c4d-a5da-3d47263af425", u_ev_vs,
	      "Virtual Switch Event Record", CXLMI_EVENT_RECORD_VIRTUAL_SWITCH),
	EVENT("8dc44363-0c96-4710-b7bf-04bb99534c3f", u_ev_mld,
	      "MLD Port Event Record", CXLMI_EVENT_RECORD_MLD_PORT),
	EVENT("ca95afa7-f183-4018-8c2f-95268e101a2a", u_ev_dc,
	      "Dynamic Capacity Event Record",
	      CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY),
	/* Table 8-281 */
	FEATURE("3568da82-e69c-4518-95a2-446fe34ea865", u_ft_metabits,
		"Metabits Storage Feature"),
	/* Table 8-292 */
	FEATURE("892ba475-fad8-474e-9d3e-692c917568bb", u_ft_sppr,
		"sPPR Feature"),
	FEATURE("80ea4521-786f-4127-afb1-ec7459fb0e24", u_ft_hppr,
		"hPPR Feature"),
	FEATURE("96C33386-91dd-44c7-9ecb-fdaf6503baC4", u_ft_cacheline,
		"Cacheline Memory Sparing Feature"),
	FEATURE("450ebf67-b135-4f97-a498-c2d57f279bed", u_ft_row,
		"Row Memory Sparing Feature"),
	FEATURE("78b79636-90ac-4b64-A4ef-faac5d18a863", u_ft_bank,
		"Bank Memory Sparing Feature"),
	FEATURE("34dbaff5-0552-4281-8f76-da0b5e7a76a7", u_ft_rank,
		"Rank Memory Sparing Feature"),
	/* Tables 8-388, 8-391 and 8-394 */
	FEATURE("96dad7d6-fde8-482b-a733-75774e06db8a", u_ft_scrub,
		"Device Patrol Scrub Control Feature"),
	FEATURE("e5b13f22-2328-4a14-b8ba-b9691e893386", u_ft_ecs,
		"DDR5 ECS Control Feature"),
	FEATURE("1478ad9d-ce00-4733-9db8-f392a4c2d0cc", u_ft_cvme,
		"Advanced Programmable Corrected Volatile Memory Error "
		"Threshold Feature"),
#undef LOG
#undef EVENT
#undef FEATURE
};

#define NR_SPEC_UUIDS (sizeof(spec_uuids) / sizeof(spec_uuids[0]))

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", either case, to its 16 bytes */
static int parse_uuid(const char *s, uint8_t out[16])
{
	size_t i, n = 0;

	if (strlen(s) != 36)
		return -1;
	for (i = 0; i < 36; i += 2) {
		int hi, lo;

		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (s[i] != '-')
				return -1;
			i--;
			continue;
		}
		hi = hex_digit(s[i]);
		lo = hex_digit(s[i + 1]);
		if (hi < 0 || lo < 0)
			return -1;
		out[n++] = hi << 4 | lo;
	}
	return n == 16 ? 0 : -1;
}

static int test_uuid_constants_spec(void)
{
	unsigned int nr[3] = { 0 };
	size_t i, j;

	for (i = 0; i < NR_SPEC_UUIDS; i++) {
		uint8_t want[16];

		ASSERT_EQ(spec_uuids[i].size, 16, "a UUID is 16 bytes");
		ASSERT_EQ(parse_uuid(spec_uuids[i].spec, want), 0,
			  "the spec string parses");
		if (memcmp(want, spec_uuids[i].bytes, 16)) {
			fprintf(stderr, "\n    %s (%s): constant does not match\n",
				spec_uuids[i].spec, spec_uuids[i].name);
			return 1;
		}
		for (j = 0; j < i; j++)
			ASSERT_TRUE(memcmp(spec_uuids[i].bytes,
					   spec_uuids[j].bytes, 16),
				    "each UUID is distinct");
		nr[spec_uuids[i].kind]++;
	}
	ASSERT_EQ(nr[SPEC_LOG], 7, "Table 8-250 has 7 Log Identifiers");
	ASSERT_EQ(nr[SPEC_EVENT], 8, "Table 8-221 has 8 Event Record Identifiers");
	ASSERT_EQ(nr[SPEC_FEATURE], 10, "r4.0 has 10 Feature Identifiers");
	return 0;
}

static int test_event_record_uuid_to_type(void)
{
	static const uint8_t vendor[16] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
	};
	struct cxlmi_event_record rec = { 0 };
	bool seen[CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY + 1] = { false };
	size_t i;
	int t;

	for (i = 0; i < NR_SPEC_UUIDS; i++) {
		enum cxlmi_event_record_type type;
		const char *s;

		/* through a record, as cxlmi_cmd_get_event_records() gives it */
		memcpy(rec.uuid, spec_uuids[i].bytes, sizeof(rec.uuid));
		type = cxlmi_event_record_uuid_to_type(rec.uuid);
		ASSERT_EQ(type, spec_uuids[i].type, "the UUID's type");
		if (spec_uuids[i].kind != SPEC_EVENT)
			continue;
		ASSERT_TRUE(!seen[type], "one UUID for each type");
		seen[type] = true;
		s = cxlmi_event_record_type_tostr(type);
		if (!s || strcmp(s, spec_uuids[i].name)) {
			fprintf(stderr, "\n    %s: got \"%s\", expected \"%s\"\n",
				spec_uuids[i].spec, s ? s : "(NULL)",
				spec_uuids[i].name);
			return 1;
		}
	}
	/* every enumerator but UNKNOWN has its UUID */
	for (t = CXLMI_EVENT_RECORD_GENERAL_MEDIA;
	     t <= CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY; t++)
		ASSERT_TRUE(seen[t], "each type has a UUID");

	ASSERT_EQ(cxlmi_event_record_uuid_to_type(vendor),
		  CXLMI_EVENT_RECORD_UNKNOWN, "a vendor's UUID is unknown");
	memset(rec.uuid, 0, sizeof(rec.uuid));
	ASSERT_EQ(cxlmi_event_record_uuid_to_type(rec.uuid),
		  CXLMI_EVENT_RECORD_UNKNOWN, "the nil UUID is unknown");
	ASSERT_EQ(cxlmi_event_record_uuid_to_type(NULL),
		  CXLMI_EVENT_RECORD_UNKNOWN, "NULL is unknown");
	return 0;
}

static int test_event_record_type_tostr_unknown(void)
{
	static const long long unknown[] = {
		CXLMI_EVENT_RECORD_UNKNOWN, CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY + 1,
		0xff, 0x7fffffff, -1, -0x7fffffff - 1,
	};
	size_t i;

	for (i = 0; i < sizeof(unknown) / sizeof(unknown[0]); i++) {
		const char *s = cxlmi_event_record_type_tostr(
			(enum cxlmi_event_record_type)unknown[i]);

		if (!s || strcmp(s, "unknown event record")) {
			fprintf(stderr, "\n    %lld: got \"%s\"\n", unknown[i],
				s ? s : "(NULL)");
			return 1;
		}
	}
	return 0;
}

/* ============================================================
 * Generic Component Commands (Info/Status - 0x00)
 * ============================================================ */

static int test_cmd_identify(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, ret;
	int rc;

	rsp.vendor_id = cpu_to_le16(0x1234);
	rsp.device_id = cpu_to_le16(0x5678);
	rsp.serial_num = cpu_to_le64(0xDEADBEEFCAFEBABE);
	rsp.max_msg_size = 8;	/* 2^8, the least (Table 8-216) */
	rsp.component_type = 0x03;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.vendor_id, 0x1234, "vendor_id mismatch");
	ASSERT_EQ(ret.device_id, 0x5678, "device_id mismatch");
	ASSERT_EQ(ret.component_type, 0x03, "component_type mismatch");
	return 0;
}

static int test_cmd_bg_op_status(void)
{
	struct cxlmi_cmd_bg_op_status_rsp rsp = {0}, ret;
	int rc;

	rsp.status = 0x01;
	rsp.opcode = 0x4304;
	rsp.returncode = 0x0000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x02, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_bg_op_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.status, 0x01, "status mismatch");
	return 0;
}

static int test_cmd_get_response_msg_limit(void)
{
	struct cxlmi_cmd_get_response_msg_limit_rsp rsp = {0}, ret;
	int rc;

	rsp.limit = 10;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x03, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_response_msg_limit(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.limit, 10, "limit mismatch");
	return 0;
}

static int test_cmd_set_response_msg_limit(void)
{
	struct cxlmi_cmd_set_response_msg_limit_req req = {0};
	struct cxlmi_cmd_set_response_msg_limit_rsp rsp = {0}, ret;
	int rc;

	req.limit = 8;
	rsp.limit = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x04, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_set_response_msg_limit(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.limit, 8, "limit mismatch");
	return 0;
}

static int test_cmd_request_bg_op_abort(void)
{
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_request_bg_op_abort(test_ep, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Events Commands (0x01)
 * ============================================================ */

static int test_cmd_get_event_records(void)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	struct cxlmi_cmd_get_event_records_rsp rsp = {0}, ret = {0};
	int rc;

	req.event_log = 0; /* Info log */
	rsp.flags = 0;
	rsp.record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.record_count, 0, "record_count mismatch");
	return 0;
}

static int test_cmd_get_event_interrupt_policy(void)
{
	struct cxlmi_cmd_get_event_interrupt_policy_rsp rsp = {0}, ret;
	int rc;

	rsp.informational_settings = 0x01;
	rsp.warning_settings = 0x02;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x02, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_event_interrupt_policy(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.informational_settings, 0x01, "info settings mismatch");
	return 0;
}

static int test_cmd_set_event_interrupt_policy(void)
{
	struct cxlmi_cmd_set_event_interrupt_policy_req req = {0};
	int rc;

	req.informational_settings = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_event_interrupt_policy(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Firmware Update Commands (0x02)
 * ============================================================ */

static int test_cmd_get_fw_info(void)
{
	struct cxlmi_cmd_get_fw_info_rsp rsp = {0}, ret;
	int rc;

	rsp.slots_supported = 2;
	rsp.slot_info = 0x01;
	memcpy(rsp.fw_rev1, "1.0.0", 5);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_fw_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.slots_supported, 2, "slots_supported mismatch");
	return 0;
}

static int test_cmd_activate_fw(void)
{
	struct cxlmi_cmd_activate_fw_req req = {0};
	int rc;

	req.action = 0x01;
	req.slot = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Timestamp Commands (0x03)
 * ============================================================ */

static int test_cmd_get_timestamp(void)
{
	struct cxlmi_cmd_get_timestamp_rsp rsp = {0}, ret;
	int rc;

	rsp.timestamp = 0x123456789ABCDEF0ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_timestamp(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.timestamp == 0x123456789ABCDEF0ULL, "timestamp mismatch");
	return 0;
}

static int test_cmd_set_timestamp(void)
{
	struct cxlmi_cmd_set_timestamp_req req = {0};
	int rc;

	req.timestamp = 0x123456789ABCDEF0ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Logs Commands (0x04)
 * ============================================================ */

static int test_cmd_get_supported_logs(void)
{
	struct cxlmi_cmd_get_supported_logs_rsp *rsp, *ret;
	size_t struct_sz;
	int rc, result = 1;

	/* Allocate space for header + 2 entries (flexible array member) */
	struct_sz = sizeof(*rsp) + 2 * sizeof(rsp->entries[0]);
	rsp = calloc(1, struct_sz);
	ret = calloc(1, struct_sz);
	if (!rsp || !ret)
		goto cleanup;

	rsp->num_supported_log_entries = 2;
	/* Fill in some test UUIDs */
	memset(rsp->entries[0].uuid, 0xAA, sizeof(rsp->entries[0].uuid));
	rsp->entries[0].log_size = 0x100;
	memset(rsp->entries[1].uuid, 0xBB, sizeof(rsp->entries[1].uuid));
	rsp->entries[1].log_size = 0x200;

	if (setup() != 0) {
		fprintf(stderr, "\n    ASSERT FAILED: setup failed\n");
		goto cleanup;
	}
	cxlmi_mock_set_response(test_ep, 0x04, 0x00, CXLMI_RET_SUCCESS, rsp, struct_sz);
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, ret, 2);
	teardown();

	if (rc != CXLMI_RET_SUCCESS) {
		fprintf(stderr, "\n    ASSERT FAILED: command failed (got %d, expected %d)\n",
			rc, CXLMI_RET_SUCCESS);
		goto cleanup;
	}
	if (ret->num_supported_log_entries != 2) {
		fprintf(stderr, "\n    ASSERT FAILED: num entries mismatch\n");
		goto cleanup;
	}
	if (ret->entries[0].log_size != 0x100) {
		fprintf(stderr, "\n    ASSERT FAILED: entry 0 log_size mismatch\n");
		goto cleanup;
	}
	if (ret->entries[1].log_size != 0x200) {
		fprintf(stderr, "\n    ASSERT FAILED: entry 1 log_size mismatch\n");
		goto cleanup;
	}

	result = 0;
cleanup:
	free(rsp);
	free(ret);
	return result;
}

static int test_cmd_get_log_capabilities(void)
{
	struct cxlmi_cmd_get_log_capabilities_req req = {0};
	struct cxlmi_cmd_get_log_capabilities_rsp rsp = {0}, ret;
	int rc;

	rsp.parameter_flags = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x02, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_log_capabilities(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.parameter_flags, 0x01, "flags mismatch");
	return 0;
}

static int test_cmd_clear_log(void)
{
	struct cxlmi_cmd_clear_log_req req = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_clear_log(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_populate_log(void)
{
	struct cxlmi_cmd_populate_log_req req = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_populate_log(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Memory Device Identify (0x40)
 * ============================================================ */

static int test_cmd_memdev_identify(void)
{
	struct memdev_identify_pl rsp = {0};
	struct cxlmi_cmd_memdev_identify_rsp ret;
	int rc;

	rsp.total_capacity = 0x1000;
	rsp.volatile_capacity = 0x800;
	rsp.persistent_capacity = 0x800;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.total_capacity == 0x1000, "total_capacity mismatch");
	return 0;
}

/* ============================================================
 * CCLS Commands (0x41)
 * ============================================================ */

static int test_cmd_memdev_get_partition_info(void)
{
	struct cxlmi_cmd_memdev_get_partition_info_rsp rsp = {0}, ret;
	int rc;

	rsp.active_vmem = 0x100;
	rsp.active_pmem = 0x200;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_partition_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.active_vmem == 0x100, "active_vmem mismatch");
	return 0;
}

static int test_cmd_memdev_set_partition_info(void)
{
	struct cxlmi_cmd_memdev_set_partition_info_req req = {0};
	int rc;

	req.volatile_capacity = 0x100;
	req.flags = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_partition_info(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Health Info/Alerts Commands (0x42)
 * ============================================================ */

static int test_cmd_memdev_get_health_info(void)
{
	struct cxlmi_cmd_memdev_get_health_info_rsp rsp = {0}, ret;
	int rc;

	rsp.health_status = 0x01;
	rsp.media_status = 0x00;
	rsp.life_used = 10;
	rsp.device_temperature = cpu_to_le16(35); /* 35 C */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_health_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.health_status, 0x01, "health_status mismatch");
	ASSERT_EQ(ret.life_used, 10, "life_used mismatch");
	return 0;
}

static int test_cmd_memdev_get_alert_config(void)
{
	struct cxlmi_cmd_memdev_get_alert_config_rsp rsp = {0}, ret;
	int rc;

	rsp.valid_alerts = 0xFF;
	rsp.life_used_critical_alert_threshold = 90;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_alert_config(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.valid_alerts, 0xFF, "valid_alerts mismatch");
	return 0;
}

static int test_cmd_memdev_set_alert_config(void)
{
	struct cxlmi_cmd_memdev_set_alert_config_req req = {0};
	int rc;

	req.valid_alert_actions = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_alert_config(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_get_shutdown_state(void)
{
	struct cxlmi_cmd_memdev_get_shutdown_state_rsp rsp = {0}, ret;
	int rc;

	rsp.state = 0x00;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x03, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_shutdown_state(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.state, 0x00, "state mismatch");
	return 0;
}

static int test_cmd_memdev_set_shutdown_state(void)
{
	struct cxlmi_cmd_memdev_set_shutdown_state_req req = {0};
	int rc;

	req.state = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_shutdown_state(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Media and Poison Commands (0x43)
 * ============================================================ */

static int test_cmd_memdev_inject_poison(void)
{
	struct cxlmi_cmd_memdev_inject_poison_req req = {0};
	int rc;

	req.inject_poison_phy_addr = 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_inject_poison(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_clear_poison(void)
{
	struct cxlmi_cmd_memdev_clear_poison_req req = {0};
	int rc;

	req.clear_poison_phy_addr = 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_clear_poison(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_get_scan_media_capabilities(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req req = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp rsp = {0}, ret;
	int rc;

	req.get_scan_media_capabilities_start_physaddr = 0x0;
	req.get_scan_media_capabilities_physaddr_length = 0x10000 / CXLMI_MEDIA_LEN_UNIT;
	rsp.estimated_scan_media_time = 1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.estimated_scan_media_time, 1000, "time mismatch");
	return 0;
}

static int test_cmd_scan_media(void)
{
	struct cxlmi_cmd_memdev_scan_media_req req = {0};
	int rc;

	req.scan_media_physaddr = 0x0;
	req.scan_media_physaddr_length = 0x10000 / CXLMI_MEDIA_LEN_UNIT;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x04, CXLMI_RET_BACKGROUND, NULL, 0);
	rc = cxlmi_cmd_memdev_scan_media(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BACKGROUND, "expected background op");
	return 0;
}

/* ============================================================
 * Sanitize Commands (0x44)
 * ============================================================ */

static int test_cmd_memdev_sanitize(void)
{
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x00, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_sanitize(test_ep, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_secure_erase(void)
{
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_secure_erase(test_ep, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Security Commands (0x45)
 * ============================================================ */

/*
 * The Memory Device fields CXL r4.0 encodes: Media Operation Classes and
 * Subclasses (Table 8-331), Security State (Table 8-335), Passphrase
 * Type (Tables 8-336, 8-337 and 8-339), QoS Telemetry Control (Table
 * 8-343), and the More flag of the DC responses (Tables 8-350 and 8-352)
 */
static int test_memdev_field_defines(void)
{
	ASSERT_EQ(CXLMI_MEDIA_OP_CLASS_GENERAL, 0x00, "General class");
	ASSERT_EQ(CXLMI_MEDIA_OP_SUBCLASS_DISCOVERY, 0x00, "Discovery");
	ASSERT_EQ(CXLMI_MEDIA_OP_CLASS_SANITIZE, 0x01, "Sanitize class");
	ASSERT_EQ(CXLMI_MEDIA_OP_SUBCLASS_SANITIZE, 0x00, "Sanitize");
	ASSERT_EQ(CXLMI_MEDIA_OP_SUBCLASS_ZERO, 0x01, "Zero");
	ASSERT_EQ(CXLMI_SECURITY_STATE_USER_PASS_SET, 1 << 0, "bit 0");
	ASSERT_EQ(CXLMI_SECURITY_STATE_MASTER_PASS_SET, 1 << 1, "bit 1");
	ASSERT_EQ(CXLMI_SECURITY_STATE_LOCKED, 1 << 2, "bit 2");
	ASSERT_EQ(CXLMI_SECURITY_STATE_FROZEN, 1 << 3, "bit 3");
	ASSERT_EQ(CXLMI_SECURITY_STATE_USER_PLIMIT, 1 << 4, "bit 4");
	ASSERT_EQ(CXLMI_SECURITY_STATE_MASTER_PLIMIT, 1 << 5, "bit 5");
	ASSERT_EQ(CXLMI_PASSPHRASE_TYPE_MASTER, 0x00, "Master passphrase");
	ASSERT_EQ(CXLMI_PASSPHRASE_TYPE_USER, 0x01, "User passphrase");
	ASSERT_EQ(CXLMI_SLD_QOS_EGRESS_PORT_CONGESTION, 1 << 0, "bit 0");
	ASSERT_EQ(CXLMI_SLD_QOS_TEMP_THROUGHPUT_REDUCTION, 1 << 1, "bit 1");
	ASSERT_EQ(CXLMI_DC_RESPONSE_MORE, 1 << 0, "More, bit 0");
	return 0;
}

static int test_cmd_memdev_get_security_state(void)
{
	struct cxlmi_cmd_memdev_get_security_state_rsp rsp = {0}, ret;
	int rc;

	rsp.security_state = 0x00;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_security_state(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.security_state, 0x00, "security_state mismatch");
	return 0;
}

static int test_cmd_memdev_freeze_security_state(void)
{
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_freeze_security_state(test_ep, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * SLD QoS Commands (0x47)
 * ============================================================ */

static int test_cmd_memdev_get_sld_qos_control(void)
{
	struct cxlmi_cmd_memdev_get_sld_qos_control_rsp rsp = {0}, ret;
	int rc;

	rsp.qos_telemetry_control = 0x01;
	rsp.egress_moderate_percentage = 50;
	rsp.egress_severe_percentage = 80;
	rsp.backpressure_sample_interval = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x47, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_sld_qos_control(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.qos_telemetry_control, 0x01, "qos_telemetry_control mismatch");
	return 0;
}

static int test_cmd_memdev_set_sld_qos_control(void)
{
	struct cxlmi_cmd_memdev_set_sld_qos_control_req req = {0};
	int rc;

	req.qos_telemetry_control = CXLMI_SLD_QOS_EGRESS_PORT_CONGESTION;
	req.egress_moderate_percentage = 10;
	req.egress_severe_percentage = 25;
	req.backpressure_sample_interval = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x47, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_sld_qos_control(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_get_sld_qos_status(void)
{
	struct cxlmi_cmd_memdev_get_sld_qos_status_rsp rsp = {0}, ret;
	int rc;

	rsp.backpressure_avg_percentage = 25;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x47, 0x02, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_sld_qos_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.backpressure_avg_percentage, 25, "percentage mismatch");
	return 0;
}

/* ============================================================
 * DCD Config Commands (0x48)
 * ============================================================ */

/*
 * A list of DC region configurations as a device sends it, after a header
 * of @hdr bytes at @r that the caller fills in: @n regions of 28h bytes
 * (CXL r4.0 Tables 8-347 and 7-68), region i the 1 GB at i GB, of 2 MB
 * blocks, then the four counts (Tables 8-346 and 7-67). Returns its
 * length.
 */
#define DC_REGION_SZ 0x28
#define DC_REGIONS_RSP_SZ(hdr, n) ((hdr) + (n) * DC_REGION_SZ + 0x10)

static size_t dc_regions_rsp(uint8_t *r, size_t hdr, unsigned int n)
{
	uint8_t *p = r + hdr;
	unsigned int i;

	memset(p, 0, n * DC_REGION_SZ + 0x10);
	for (i = 0; i < n; i++, p += DC_REGION_SZ) {
		write_le64(&p[0x00], (uint64_t)i << 30);  /* Region Base */
		write_le64(&p[0x08], 4);	/* Decode Length, 256 MB units */
		write_le64(&p[0x10], 1ULL << 30);	/* Region Length */
		write_le64(&p[0x18], 2ULL << 20);	/* Region Block Size */
	}
	write_le32(&p[0x0], 0x100);	/* Total Number of Supported Extents */
	write_le32(&p[0x4], 0xf0);	/* Number of Available Extents */
	write_le32(&p[0x8], 0x10);	/* Total Number of Supported Tags */
	write_le32(&p[0xc], 0x0c);	/* Number of Available Tags */
	return DC_REGIONS_RSP_SZ(hdr, n);
}

/* the region and the counts dc_regions_rsp() sends, as returned */
static int dc_regions_check(uint64_t base, uint64_t decode_len,
			    uint64_t region_len, uint64_t block_size,
			    uint32_t extents, uint32_t extents_avail,
			    uint32_t tags, uint32_t tags_avail, unsigned int i)
{
	ASSERT_TRUE(base == (uint64_t)i << 30, "Region Base");
	ASSERT_TRUE(decode_len == 1ULL << 30, "Region Decode Length, bytes");
	ASSERT_TRUE(region_len == 1ULL << 30, "Region Length");
	ASSERT_TRUE(block_size == 2ULL << 20, "Region Block Size");
	ASSERT_EQ(extents, 0x100, "Total Number of Supported Extents");
	ASSERT_EQ(extents_avail, 0xf0, "Number of Available Extents");
	ASSERT_EQ(tags, 0x10, "Total Number of Supported Tags");
	ASSERT_EQ(tags_avail, 0x0c, "Number of Available Tags");
	return 0;
}

/*
 * Two regions returned, of two: the counts follow the second region, at
 * 8h + 2 * 28h (CXL r4.0 Table 8-346)
 */
static int test_cmd_memdev_get_dc_config(void)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp ret;
	uint8_t rsp[DC_REGIONS_RSP_SZ(8, 2)] = { 0 };
	int rc;

	req.region_cnt = 8;
	req.start_region_id = 0;
	rsp[0] = 2;	/* Number of Available Regions */
	rsp[1] = 2;	/* Number of Regions Returned */

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS, rsp,
				dc_regions_rsp(rsp, 8, 2));
	rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_regions, 2, "num_regions mismatch");
	ASSERT_EQ(ret.regions_returned, 2, "regions_returned mismatch");
	return dc_regions_check(ret.region_configs[1].base,
				ret.region_configs[1].decode_len,
				ret.region_configs[1].region_len,
				ret.region_configs[1].block_size,
				ret.num_extents_supported,
				ret.num_extents_available,
				ret.num_tags_supported,
				ret.num_tags_available, 1);
}

/*
 * Region Count is "The maximum number of region configuration structures
 * to return in the output payload" (CXL r4.0 Table 8-345): more Regions
 * Returned than that is refused, as is a reply that does not hold them
 */
static int test_cmd_memdev_get_dc_config_region_count(void)
{
	static const struct {
		uint8_t asked, returned;
		size_t cut;	/* bytes off the end of the reply */
		int rc;
		const char *what;
	} cases[] = {
		{ 2, 2, 0, 0, "as many regions as asked for" },
		{ 4, 2, 0, 0, "fewer regions than asked for" },
		{ 1, 2, 0, -EOVERFLOW, "more regions than asked for" },
		{ 2, 2, 0x10 + 1, -EPROTO, "a reply cut in its second region" },
		{ 9, 8, 0, 0, "8 regions for a Region Count of 9" },
		{ 9, 9, 0, -EOVERFLOW, "9 regions for a Region Count of 9" },
	};
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp ret;
	uint8_t rsp[DC_REGIONS_RSP_SZ(8, 9)];
	size_t i, len;
	int rc;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		memset(rsp, 0, sizeof(rsp));
		rsp[0] = 8;	/* Number of Available Regions */
		rsp[1] = cases[i].returned;	/* Regions Returned */
		len = dc_regions_rsp(rsp, 8, cases[i].returned);
		req.region_cnt = cases[i].asked;
		memset(&ret, 0x5a, sizeof(ret));

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS,
					rsp, len - cases[i].cut);
		rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);
		teardown();

		ASSERT_EQ(rc, cases[i].rc, cases[i].what);
		ASSERT_EQ(ret.regions_returned,
			  rc ? 0 : cases[i].returned, cases[i].what);
	}
	return 0;
}

/* ============================================================
 * FM-API Physical Switch Commands (0x51)
 * ============================================================ */

static int test_cmd_fmapi_identify_sw_device(void)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp rsp = {0}, ret;
	int rc;

	rsp.ingress_port_id = 0;
	rsp.num_physical_ports = 8;
	rsp.num_vcs = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_physical_ports, 8, "num_physical_ports mismatch");
	return 0;
}

static int test_cmd_fmapi_phys_port_control(void)
{
	struct cxlmi_cmd_fmapi_phys_port_control_req req = {0};
	int rc;

	req.ppb_id = 0;
	req.port_opcode = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_phys_port_control(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * FM-API Virtual Switch Commands (0x52)
 * ============================================================ */

/*
 * Get Virtual CXL Switch Info (5200h), CXL r4.0 Tables 7-32 to 7-34. Each
 * VCS information block is 4 bytes followed by min(vPPB List Limit, Number
 * of vPPBs) 4-byte vPPB entries, so blocks are not at a fixed stride.
 */
static uint8_t vcs_rsp[256];
static size_t vcs_rsp_len;

static void vcs_rsp_start(uint8_t num_vcs)
{
	memset(vcs_rsp, 0, sizeof(vcs_rsp));
	vcs_rsp[0] = num_vcs;
	vcs_rsp_len = 4;
}

/*
 * Append a block with @entries vPPB entries: entry i of Binding Status
 * i % 5, port 0x10 + i, and LD 0x20 + i when the status is 03h, Bound LD,
 * FFh otherwise (CXL r4.0 Table 7-34); for 04h, Bound PID, PID 0x210 + i.
 */
static void vcs_rsp_block(uint8_t vcs_id, uint8_t state, uint8_t usp_id,
			  uint8_t num_vppbs, int entries)
{
	uint8_t *b = &vcs_rsp[vcs_rsp_len];

	b[0] = vcs_id;
	b[1] = state;
	b[2] = usp_id;
	b[3] = num_vppbs;
	for (int i = 0; i < entries; i++) {
		b[4 + 4 * i] = i % 5;
		b[5 + 4 * i] = 0x10 + i;
		b[6 + 4 * i] = i % 5 == 3 ? 0x20 + i : 0xff;
		if (i % 5 == 4)
			b[6 + 4 * i] = 0x02;
	}
	vcs_rsp_len += 4 + 4 * entries;
}

static int vcs_send(struct cxlmi_cmd_fmapi_get_vcs_info_req *req,
		    struct cxlmi_cmd_fmapi_get_vcs_info_rsp *ret)
{
	int rc;

	if (setup())
		return -2;
	cxlmi_mock_set_response(test_ep, 0x52, 0x00, CXLMI_RET_SUCCESS,
				vcs_rsp, vcs_rsp_len);
	rc = cxlmi_cmd_fmapi_get_vcs_info(test_ep, NULL, req, ret);
	return rc;
}

static int test_cmd_fmapi_get_vcs_info_request(void)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_get_vcs_info_req) + 2];
	struct cxlmi_cmd_fmapi_get_vcs_info_req *req = (void *)reqbuf;
	_Alignas(8) uint8_t retbuf[256];
	uint8_t sent[16];
	size_t sent_sz = sizeof(sent);
	int rc;

	req->start_vppb = 1;
	req->vppb_list_limit = 2;
	req->num_vcs = 2;
	req->vcs_id_list[0] = 3;
	req->vcs_id_list[1] = 5;
	vcs_rsp_start(2);
	vcs_rsp_block(3, 1, 0, 1, 1);
	vcs_rsp_block(5, 1, 1, 0, 0);

	rc = vcs_send(req, (void *)retbuf);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, sent, &sent_sz);
	teardown();

	ASSERT_EQ(rc, 0, "command failed");
	ASSERT_EQ(sent_sz, 5, "request is 3 bytes plus one per VCS ID");
	ASSERT_TRUE(sent[0] == 1 && sent[1] == 2 && sent[2] == 2 &&
		    sent[3] == 3 && sent[4] == 5, "request bytes");
	return 0;
}

/* Two VCSs of different sizes: the second block is past the first's vPPBs */
static int test_cmd_fmapi_get_vcs_info_blocks(void)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_get_vcs_info_req) + 3];
	struct cxlmi_cmd_fmapi_get_vcs_info_req *req = (void *)reqbuf;
	_Alignas(8) uint8_t retbuf[256];
	struct cxlmi_cmd_fmapi_get_vcs_info_rsp *ret = (void *)retbuf;
	struct cxlmi_cmd_fmapi_vcs_info_block *b;
	int rc;

	req->start_vppb = 0;
	req->vppb_list_limit = 2;
	req->num_vcs = 3;
	req->vcs_id_list[0] = 3;
	req->vcs_id_list[1] = 5;
	req->vcs_id_list[2] = 7;
	vcs_rsp_start(3);
	vcs_rsp_block(3, 1, 0, 1, 1);	/* 1 vPPB: 1 entry */
	vcs_rsp_block(5, 1, 4, 6, 2);	/* 6 vPPBs, limit 2: 2 entries */
	vcs_rsp_block(7, 0, 9, 0, 0);	/* none */

	rc = vcs_send(req, ret);
	teardown();

	ASSERT_EQ(rc, 0, "command failed");
	ASSERT_EQ(ret->num_vcs, 3, "num_vcs");
	b = cxlmi_fmapi_vcs_info_block(ret, req->vppb_list_limit, 0);
	ASSERT_TRUE(b && b->vcs_id == 3 && b->num_vppbs == 1, "block 0");
	ASSERT_EQ(b->vppbs[0].bound_port_id, 0x10, "block 0 vPPB 0 port");
	b = cxlmi_fmapi_vcs_info_block(ret, req->vppb_list_limit, 1);
	ASSERT_TRUE(b && b->vcs_id == 5 && b->usp_id == 4 && b->num_vppbs == 6,
		    "block 1");
	ASSERT_EQ(CXLMI_VCS_INFO_NUM_ENTRIES(b, req->vppb_list_limit), 2,
		  "block 1 entries");
	ASSERT_EQ(b->vppbs[1].binding_status, 1, "block 1 vPPB 1 status");
	ASSERT_EQ(b->vppbs[1].bound_port_id, 0x11, "block 1 vPPB 1 port");
	ASSERT_EQ(b->vppbs[1].bound_ld_id, 0xff, "block 1 vPPB 1 LD, not bound");
	b = cxlmi_fmapi_vcs_info_block(ret, req->vppb_list_limit, 2);
	ASSERT_TRUE(b && b->vcs_id == 7 && b->usp_id == 9, "block 2");
	ASSERT_TRUE(!cxlmi_fmapi_vcs_info_block(ret, req->vppb_list_limit, 3),
		    "no block 3");
	return 0;
}

/* FFh: Invalid VCS ID; a block with no vPPBs is 4 bytes */
static int test_cmd_fmapi_get_vcs_info_invalid_vcs(void)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_get_vcs_info_req) + 2];
	struct cxlmi_cmd_fmapi_get_vcs_info_req *req = (void *)reqbuf;
	_Alignas(8) uint8_t retbuf[256];
	struct cxlmi_cmd_fmapi_get_vcs_info_rsp *ret = (void *)retbuf;
	struct cxlmi_cmd_fmapi_vcs_info_block *b;
	int rc;

	req->vppb_list_limit = 4;
	req->num_vcs = 2;
	req->vcs_id_list[0] = 9;
	req->vcs_id_list[1] = 1;
	vcs_rsp_start(2);
	vcs_rsp_block(9, 0xff, 0, 0, 0);
	vcs_rsp_block(1, 1, 2, 3, 3);

	rc = vcs_send(req, ret);
	teardown();

	ASSERT_EQ(rc, 0, "command failed");
	b = cxlmi_fmapi_vcs_info_block(ret, req->vppb_list_limit, 0);
	ASSERT_TRUE(b && b->vcs_state == 0xff, "block 0 invalid");
	b = cxlmi_fmapi_vcs_info_block(ret, req->vppb_list_limit, 1);
	ASSERT_TRUE(b && b->vcs_id == 1 && b->vppbs[2].bound_port_id == 0x12 &&
		    b->vppbs[2].bound_ld_id == 0xff, "block 1");
	return 0;
}

/*
 * Bits 11:0 of the 2-byte field at 5h are the Bound PID for status 04h;
 * bits 15:12, reserved, are set on purpose, to show they are left out
 */
static int test_cmd_fmapi_get_vcs_info_bound_pid(void)
{
	struct cxlmi_cmd_fmapi_vppb_info v = {
		.binding_status = 4, .bound_port_id = 0x34, .bound_ld_id = 0xf2,
	};

	ASSERT_EQ(CXLMI_VPPB_BOUND_PID(&v), 0x234, "PID is bits 11:0");
	return 0;
}

/*
 * A reply whose blocks run past its length is refused. Bytes after the
 * blocks are fields a later revision appends (CXL r4.0 Section 8.2.10):
 * ignored, and not returned.
 */
static int test_cmd_fmapi_get_vcs_info_bad_length(void)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_get_vcs_info_req) + 2];
	struct cxlmi_cmd_fmapi_get_vcs_info_req *req = (void *)reqbuf;
	_Alignas(8) uint8_t retbuf[256];
	int rc;

	req->vppb_list_limit = 2;
	req->num_vcs = 2;
	req->vcs_id_list[0] = 3;
	req->vcs_id_list[1] = 5;

	/* Second block's vPPB entry missing */
	vcs_rsp_start(2);
	vcs_rsp_block(3, 1, 0, 1, 1);
	vcs_rsp_block(5, 1, 1, 1, 0);
	rc = vcs_send(req, (void *)retbuf);
	teardown();
	ASSERT_TRUE(rc == -EPROTO, "short reply refused");

	/* Bytes past the last block */
	vcs_rsp_start(2);
	vcs_rsp_block(3, 1, 0, 1, 1);
	vcs_rsp_block(5, 1, 1, 1, 1);
	memset(&vcs_rsp[vcs_rsp_len], 0xee, 4);
	vcs_rsp_len += 4;
	memset(retbuf, 0xaa, sizeof(retbuf));
	rc = vcs_send(req, (void *)retbuf);
	teardown();
	ASSERT_EQ(rc, 0, "bytes after the blocks are ignored");
	ASSERT_TRUE(retbuf[4 + 8 + 8] == 0 && retbuf[4 + 8 + 8 + 3] == 0,
		    "and not returned");

	/* More VCSs than asked for */
	vcs_rsp_start(3);
	vcs_rsp_block(3, 1, 0, 0, 0);
	vcs_rsp_block(5, 1, 1, 0, 0);
	vcs_rsp_block(6, 1, 1, 0, 0);
	rc = vcs_send(req, (void *)retbuf);
	teardown();
	ASSERT_TRUE(rc == -EOVERFLOW, "extra VCS refused");

	/* Shorter than the 4-byte header */
	vcs_rsp_start(0);
	vcs_rsp_len = 2;
	rc = vcs_send(req, (void *)retbuf);
	teardown();
	ASSERT_TRUE(rc == -EPROTO, "no header refused");
	return 0;
}

/* vPPB List Limit and Number of VCSs "shall have a minimum value of 1" */
static int test_cmd_fmapi_get_vcs_info_zero_input(void)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_get_vcs_info_req) + 1];
	struct cxlmi_cmd_fmapi_get_vcs_info_req *req = (void *)reqbuf;
	_Alignas(8) uint8_t retbuf[256];
	unsigned int sent = 1;
	int rc;

	vcs_rsp_start(1);
	vcs_rsp_block(3, 1, 0, 0, 0);

	req->vppb_list_limit = 0;
	req->num_vcs = 1;
	req->vcs_id_list[0] = 3;
	rc = vcs_send(req, (void *)retbuf);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	teardown();
	ASSERT_TRUE(rc == -EINVAL && sent == 0, "limit 0");

	req->vppb_list_limit = 1;
	req->num_vcs = 0;
	sent = 1;
	rc = vcs_send(req, (void *)retbuf);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	teardown();
	ASSERT_TRUE(rc == -EINVAL && sent == 0, "num_vcs 0");
	return 0;
}

static int test_cmd_fmapi_bind_vppb(void)
{
	struct cxlmi_cmd_fmapi_bind_vppb_req req = {0};
	int rc;

	req.vcs_id = 0;
	req.vppb_id = 0;
	req.port_id = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x52, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_bind_vppb(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_fmapi_unbind_vppb(void)
{
	struct cxlmi_cmd_fmapi_unbind_vppb_req req = {0};
	int rc;

	req.vcs_id = 0;
	req.vppb_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x52, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_unbind_vppb(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * FM-API MLD Components Commands (0x54)
 * ============================================================ */

static int test_cmd_fmapi_get_ld_info(void)
{
	struct cxlmi_cmd_fmapi_get_ld_info_rsp rsp = {0}, ret;
	int rc;

	rsp.memory_size = 0x100000000ULL;
	rsp.ld_count = 16;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ld_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.ld_count, 16, "ld_count mismatch");
	return 0;
}

static int test_cmd_fmapi_get_qos_control(void)
{
	struct cxlmi_cmd_fmapi_get_qos_control_rsp rsp = {0}, ret;
	int rc;

	rsp.qos_telemetry_control = 0x01;
	rsp.egress_moderate_percentage = 50;
	rsp.egress_severe_percentage = 80;
	rsp.backpressure_sample_interval = 8;
	rsp.completion_collection_interval = 64;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x03, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_control(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.qos_telemetry_control, 0x01, "qos_telemetry_control mismatch");
	return 0;
}

static int test_cmd_fmapi_get_qos_status(void)
{
	struct cxlmi_cmd_fmapi_get_qos_status_rsp rsp = {0}, ret;
	int rc;

	rsp.backpressure_avg_percentage = 10;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x05, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.backpressure_avg_percentage, 10, "percentage mismatch");
	return 0;
}

/* ============================================================
 * FM-API DCD Management Commands (0x56)
 * ============================================================ */

static int test_cmd_fmapi_get_dcd_info(void)
{
	struct cxlmi_cmd_fmapi_get_dcd_info_rsp rsp = {0}, ret;
	int rc;

	/*
	 * Table 7-65: at least one add and one removal policy, and one block
	 * size for each of the regions supported
	 */
	rsp.num_hosts = 4;
	rsp.num_supported_dc_regions = 2;
	rsp.capacity_selection_policies = cpu_to_le16(0x0001);	/* Free */
	rsp.capacity_removal_policies = cpu_to_le16(0x0001);	/* Tag-based */
	rsp.total_dynamic_capacity = cpu_to_le64(0x1000);	/* 256 MB units */
	rsp.region_0_supported_blk_sz_mask = cpu_to_le64(1ULL << 21);
	rsp.region_1_supported_blk_sz_mask = cpu_to_le64(1ULL << 28);

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x56, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_dcd_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_hosts, 4, "num_hosts mismatch");
	ASSERT_EQ(ret.capacity_selection_policies, 0x0001, "add policies");
	ASSERT_EQ(ret.capacity_removal_policies, 0x0001, "removal policies");
	ASSERT_TRUE(ret.total_dynamic_capacity == 0x1000ULL << 28,
		    "Total Dynamic Capacity, in bytes");
	ASSERT_TRUE(ret.region_1_supported_blk_sz_mask == 1ULL << 28,
		    "Region 1 Supported Block Size Mask");
	return 0;
}

/* ============================================================
 * Additional Logs Commands (0x04)
 * ============================================================ */

static int test_cmd_get_log(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	uint8_t ret_buf[64] = {0};
	uint8_t rsp_data[32];
	int rc;

	/* Fill response with pattern */
	for (int i = 0; i < 32; i++)
		rsp_data[i] = i;

	memset(req.uuid, 0xAA, sizeof(req.uuid));
	req.offset = 0;
	req.length = 32;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				rsp_data, sizeof(rsp_data));
	rc = cxlmi_cmd_get_log(test_ep, NULL, &req, ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret_buf[0], 0, "ret_buf[0] mismatch");
	ASSERT_EQ(ret_buf[31], 31, "ret_buf[31] mismatch");
	return 0;
}

static int test_cmd_get_log_cel(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	struct cxlmi_cmd_get_log_cel_rsp rsp = {0};
	struct cxlmi_cmd_get_log_cel_rsp *ret;
	int rc, result = 1;

	rsp.opcode = 0x0001; /* Identify */
	rsp.command_effect = 0x0000;

	req.offset = 0;
	req.length = sizeof(rsp);

	ret = calloc(1, sizeof(*ret) + req.length);
	if (!ret) {
		fprintf(stderr, "\n    ASSERT FAILED: allocation failed\n");
		return 1;
	}

	if (setup() != 0) {
		fprintf(stderr, "\n    ASSERT FAILED: setup failed\n");
		goto cleanup;
	}
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, ret);
	teardown();

	if (rc != CXLMI_RET_SUCCESS) {
		fprintf(stderr, "\n    ASSERT FAILED: command failed (got %d, expected %d)\n",
			rc, CXLMI_RET_SUCCESS);
		goto cleanup;
	}

	result = 0;
cleanup:
	free(ret);
	return result;
}

static int test_cmd_get_supported_logs_sublist(void)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req req = {0};
	/* the header and the two entries it reports */
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_get_supported_logs_sublist_rsp) +
			2 * sizeof(struct cxlmi_supported_log_entry)] = {0};
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *rsp = (void *)rsp_buf;
	/* Allocate storage for entries - lib will copy entries into ret */
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_logs_sublist_rsp) +
			8 * sizeof(struct cxlmi_supported_log_entry)];
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *ret =
		(struct cxlmi_cmd_get_supported_logs_sublist_rsp *)ret_buf;
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));
	req.max_supported_log_entries = 8;
	req.start_log_entry_index = 0;

	rsp->num_supported_log_entries = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x05, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_supported_logs_sublist(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_log_entries, 2, "num entries mismatch");
	return 0;
}

/* ============================================================
 * Features Commands (0x05)
 * ============================================================ */

static int test_cmd_get_supported_features(void)
{
	struct cxlmi_cmd_get_supported_features_req req = {0};
	/* Response buffer with storage for 3 entries (each 48 bytes) */
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_get_supported_features_rsp) + 3 * 48];
	struct cxlmi_cmd_get_supported_features_rsp *rsp =
		(struct cxlmi_cmd_get_supported_features_rsp *)rsp_buf;
	/* Return buffer with storage for entries */
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_features_rsp) + 3 * 48];
	struct cxlmi_cmd_get_supported_features_rsp *ret =
		(struct cxlmi_cmd_get_supported_features_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.count = 8 + 3 * 48;	/* the header and 3 entries */
	req.starting_feature_index = 0;

	rsp->num_supported_feature_entries = 3;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x00, CXLMI_RET_SUCCESS,
				&rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_supported_features(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_feature_entries, 3, "num features mismatch");
	return 0;
}

/*
 * A Get Feature result on the stack with room for @n bytes of Feature Data,
 * and one guard byte past them; all set to 0x5a.
 */
#define FEATURE_RET(ret, n)						\
	uint8_t ret##_buf[sizeof(struct cxlmi_cmd_get_feature_rsp) + (n) + 1]; \
	struct cxlmi_cmd_get_feature_rsp *ret =				\
		(struct cxlmi_cmd_get_feature_rsp *)memset(ret##_buf, 0x5a, \
							   sizeof(ret##_buf))

static int test_cmd_get_feature(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	FEATURE_RET(ret, 32);
	/* the output payload is the Feature Data (Table 8-279) */
	uint8_t rsp[32] = {0};
	int rc;

	memset(req.feature_id, 0xBB, sizeof(req.feature_id));
	req.offset = 0;
	req.count = 32;
	req.selection = 0; /* Current value */

	rsp[0] = 0x12;
	rsp[1] = 0x34;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_bytes, 32, "the bytes returned");
	ASSERT_EQ(ret->feature_data[0], 0x12, "feature data mismatch");
	ASSERT_EQ(ret->feature_data[32], 0x5a, "wrote past Count");
	return 0;
}

/*
 * Count is the caller's room for Feature Data, whatever its size: one of
 * 1000h bytes, more than any one size the library could hold, is sent as
 * given and filled, and nothing past it is written.
 */
static int test_cmd_get_feature_large_count(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	FEATURE_RET(ret, 0x1000);
	static uint8_t rsp[0x1000];
	uint8_t payload[sizeof(req)];
	size_t payload_size = sizeof(payload);
	unsigned int sent;
	int rc;

	memset(rsp, 0xaa, sizeof(rsp));
	req.count = 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, ret);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "a Count of 1000h must be sent");
	ASSERT_EQ(sent, 1, "the command was not sent");
	ASSERT_EQ(payload[0x12] | payload[0x13] << 8, 0x1000, "Count sent");
	ASSERT_EQ(ret->num_bytes, 0x1000, "the bytes returned");
	ASSERT_EQ(ret->feature_data[0xfff], 0xaa, "the last byte asked for");
	ASSERT_EQ(ret->feature_data[0x1000], 0x5a, "wrote past Count");
	return 0;
}

/* Only Count bytes are written, even when the device sends more. */
static int test_cmd_get_feature_longer_reply(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	FEATURE_RET(ret, 32);
	uint8_t data[64];
	int rc;

	memset(data, 0xAA, sizeof(data));
	req.count = 32;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_SUCCESS,
				data, sizeof(data));
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_bytes, 32, "the Count bytes taken");
	ASSERT_EQ(ret->feature_data[31], 0xAA, "requested data mismatch");
	ASSERT_EQ(ret->feature_data[32], 0x5A, "wrote past Count");
	return 0;
}

/*
 * The device returns fewer bytes than Count when Offset + Count runs past
 * the end of the Feature: num_bytes says how many, and the rest of the
 * requested bytes read as zero.
 */
static int test_cmd_get_feature_shorter_reply(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	FEATURE_RET(ret, 32);
	uint8_t data[8];
	int rc;

	memset(data, 0xAA, sizeof(data));
	req.count = 32;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_SUCCESS,
				data, sizeof(data));
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_bytes, 8, "the bytes returned");
	ASSERT_EQ(ret->feature_data[7], 0xAA, "returned data mismatch");
	ASSERT_EQ(ret->feature_data[8], 0, "unreturned bytes must be zero");
	ASSERT_EQ(ret->feature_data[31], 0, "unreturned bytes must be zero");
	ASSERT_EQ(ret->feature_data[32], 0x5A, "wrote past Count");
	return 0;
}

/* Perform Maintenance (0600h): an sPPR request (Table 8-285) sent as given */
static int test_cmd_perform_maintenance(void)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_perform_maintenance_req) + 12];
	struct cxlmi_cmd_perform_maintenance_req *req = (void *)buf;
	uint8_t params[12] = {
		0x01,					/* Flags: Query Resources */
		0x00, 0x10, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, /* DPA */
		0xff, 0xff, 0xff,			/* Nibble Mask */
	};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req->maint_op_class = 0x01;		/* PPR */
	req->maint_op_subclass = 0x00;		/* sPPR */
	memcpy(req->params, params, sizeof(params));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x06, 0x00, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_perform_maintenance(test_ep, NULL, req, sizeof(params));
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x06, "command set should be 0x06");
	ASSERT_EQ(cmd, 0x00, "command should be 0x00");
	ASSERT_EQ(payload_size, 0x0e, "sPPR payload is 0Eh bytes");
	ASSERT_EQ(payload[0], 0x01, "class mismatch");
	ASSERT_EQ(payload[1], 0x00, "subclass mismatch");
	ASSERT_TRUE(memcmp(&payload[2], params, sizeof(params)) == 0,
		    "parameters mismatch");
	return 0;
}

/* No operation (Table 8-292) has no parameters: class and subclass alone */
static int test_cmd_perform_maintenance_no_params(void)
{
	struct cxlmi_cmd_perform_maintenance_req req = {
		.maint_op_class = 0x00,
		.maint_op_subclass = 0x00,
	};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x06, 0x00, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_perform_maintenance(test_ep, NULL, &req, 0);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload should be class and subclass");
	ASSERT_EQ(payload[0], 0x00, "class mismatch");
	ASSERT_EQ(payload[1], 0x00, "subclass mismatch");
	return 0;
}

/* An hPPR request (Table 8-286) the device runs in the background */
static int test_cmd_perform_maintenance_background(void)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_perform_maintenance_req) + 12] = {
		0x01, 0x01,				/* PPR, hPPR */
		0x00,					/* Flags */
		0x00, 0x20, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, /* DPA */
		0xff, 0xff, 0xff,			/* Nibble Mask */
	};
	struct cxlmi_cmd_perform_maintenance_req *req = (void *)buf;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x06, 0x00, CXLMI_RET_BACKGROUND, NULL, 0);
	rc = cxlmi_cmd_perform_maintenance(test_ep, NULL, req, 12);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BACKGROUND, "expected Background Command Started");
	return 0;
}

/* Parameters larger than a request can carry are refused before sending */
static int test_cmd_perform_maintenance_too_large(void)
{
	struct cxlmi_cmd_perform_maintenance_req req = { .maint_op_class = 1 };
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	rc = cxlmi_cmd_perform_maintenance(test_ep, NULL, &req, CCI_PAYLOAD_MAX - 1);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	teardown();

	ASSERT_EQ(rc, -EINVAL, "oversized parameters must fail");
	ASSERT_EQ(sent, 0, "nothing should be sent");
	return 0;
}

/* A Read CDAT response: 10h-byte header and @data_len bytes of CDAT */
static size_t read_cdat_rsp(uint8_t *buf, uint64_t total, uint64_t num,
			    size_t data_len)
{
	size_t i;

	write_le64(&buf[0], total);
	write_le64(&buf[8], num);
	for (i = 0; i < data_len; i++)
		buf[0x10 + i] = (uint8_t)(i + 1);
	return 0x10 + data_len;
}

/*
 * A Read CDAT result on the stack with room for 0x40 bytes of data, and
 * one guard byte past them; all set to 0x5a.
 */
#define READ_CDAT_RET(ret)						\
	uint8_t ret##_buf[sizeof(struct cxlmi_cmd_read_cdat_rsp) + 0x40 + 1]; \
	struct cxlmi_cmd_read_cdat_rsp *ret =				\
		(struct cxlmi_cmd_read_cdat_rsp *)memset(ret##_buf, 0x5a, \
							 sizeof(ret##_buf))

/*
 * Identify PBR Component (0700h): no input payload, and the 26h-byte
 * response of Table 8-303 decoded, the reserved bits 15:12 of each PID
 * dropped.
 */
static int test_cmd_identify_pbr_component(void)
{
	struct cxlmi_cmd_identify_pbr_component_rsp ret;
	uint8_t rsp[0x26], payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	write_le16(&rsp[0x00], 0xf123);	/* PID */
	write_le16(&rsp[0x02], 0xa456);	/* Primary FM PID */
	for (i = 0; i < 0x10; i++) {
		rsp[0x04 + i] = 0xa0 + i;		/* Primary FM UUID */
		rsp[0x16 + i] = 0xb0 + i;		/* Secondary FM UUID */
	}
	write_le16(&rsp[0x14], 0xffff);	/* none registered */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_identify_pbr_component(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x07, "command set should be 0x07");
	ASSERT_EQ(cmd, 0x00, "command should be 0x00");
	ASSERT_EQ(payload_size, 0, "no input payload");
	ASSERT_EQ(ret.pid, 0x123, "PID mismatch, or bits 15:12 kept");
	ASSERT_EQ(ret.primary_fm_pid, 0x456, "Primary FM PID mismatch");
	ASSERT_EQ(ret.secondary_fm_pid, 0xfff, "Secondary FM PID mismatch");
	for (i = 0; i < 0x10; i++) {
		ASSERT_EQ(ret.primary_fm_uuid[i], 0xa0 + i, "Primary FM UUID mismatch");
		ASSERT_EQ(ret.secondary_fm_uuid[i], 0xb0 + i,
			  "Secondary FM UUID mismatch");
	}
	return 0;
}

/* An error response has no payload: its return code is returned */
static int test_cmd_identify_pbr_component_error(void)
{
	struct cxlmi_cmd_identify_pbr_component_rsp ret;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x00, CXLMI_RET_INTERNAL,
				NULL, 0);
	rc = cxlmi_cmd_identify_pbr_component(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "expected Internal Error");
	return 0;
}

/*
 * Claim Ownership (0701h): the 15h-byte request of Table 8-304, with the
 * reserved bits 15:12 of each PID sent as 0, and the 24h-byte response of
 * Table 8-305 decoded with those bits dropped.
 */
static int test_cmd_claim_ownership(void)
{
	struct cxlmi_cmd_claim_ownership_req req = {
		.operation = 0x00,	/* Register Primary FM and assign PID */
		.fm_pid = 0xf456,
		.assigned_pid = 0xe123,
	};
	struct cxlmi_cmd_claim_ownership_rsp ret;
	uint8_t rsp[0x24], payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	for (i = 0; i < 0x10; i++)
		req.uuid[i] = 0xc0 + i;

	write_le16(&rsp[0x00], 0xf456);	/* Primary FM PID */
	write_le16(&rsp[0x12], 0x0fff);	/* no secondary FM */
	for (i = 0; i < 0x10; i++) {
		rsp[0x02 + i] = 0xc0 + i;		/* Primary FM UUID */
		rsp[0x14 + i] = 0;			/* Secondary FM UUID */
	}

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x01, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_claim_ownership(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x07, "command set should be 0x07");
	ASSERT_EQ(cmd, 0x01, "command should be 0x01");
	ASSERT_EQ(payload_size, 0x15, "request payload is 15h bytes");
	ASSERT_EQ(payload[0x00], 0x00, "Operation mismatch");
	ASSERT_EQ(payload[0x01], 0x56, "FM PID low byte");
	ASSERT_EQ(payload[0x02], 0x04, "FM PID bits 15:12 must be 0");
	for (i = 0; i < 0x10; i++)
		ASSERT_EQ(payload[0x03 + i], 0xc0 + i, "UUID mismatch");
	ASSERT_EQ(payload[0x13], 0x23, "Assigned PID low byte");
	ASSERT_EQ(payload[0x14], 0x01, "Assigned PID bits 15:12 must be 0");

	ASSERT_EQ(ret.primary_fm_pid, 0x456, "Primary FM PID mismatch, or bits 15:12 kept");
	ASSERT_EQ(ret.secondary_fm_pid, 0xfff, "Secondary FM PID mismatch");
	for (i = 0; i < 0x10; i++) {
		ASSERT_EQ(ret.primary_fm_uuid[i], 0xc0 + i, "Primary FM UUID mismatch");
		ASSERT_EQ(ret.secondary_fm_uuid[i], 0, "Secondary FM UUID mismatch");
	}
	return 0;
}

/* Invalid Input, e.g. a primary FM already registered: no payload */
static int test_cmd_claim_ownership_rejected(void)
{
	struct cxlmi_cmd_claim_ownership_req req = { .operation = 0x00,
						     .fm_pid = 0x1, .assigned_pid = 0x2 };
	struct cxlmi_cmd_claim_ownership_rsp ret;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x01, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_claim_ownership(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* Read CDAT (0702h): the request encoding, Table 8-306 */
static int test_payload_read_cdat(void)
{
	struct cxlmi_cmd_read_cdat_req req = {
		.target_pid = 0xf123,	/* bits 15:12 are reserved */
		.start_byte = 0x0102030405060708ULL,
		.num_bytes = 0x40,
	};
	READ_CDAT_RET(ret);
	uint8_t rsp[0x50], payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 0x40, 0x40));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x07, "command set should be 0x07");
	ASSERT_EQ(cmd, 0x02, "command should be 0x02");
	ASSERT_EQ(payload_size, 0x14, "request payload is 14h bytes");
	ASSERT_EQ(payload[0], 0x23, "Target PID low byte");
	ASSERT_EQ(payload[1], 0x01, "Target PID bits 15:12 must be 0");
	ASSERT_EQ(payload[2], 0, "reserved");
	ASSERT_EQ(payload[3], 0, "reserved");
	ASSERT_TRUE(read_le64(&payload[4]) == 0x0102030405060708ULL,
		    "Start Byte mismatch");
	ASSERT_TRUE(read_le64(&payload[0xc]) == 0x40,
		    "Number of Bytes mismatch");
	return 0;
}

/* The response, Table 8-307, with all the data asked for */
static int test_cmd_read_cdat(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = 0x40 };
	READ_CDAT_RET(ret);
	uint8_t rsp[0x50];
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 0x40, 0x40));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret->total_cdat_size == 0x200, "Total CDAT Size mismatch");
	ASSERT_TRUE(ret->num_bytes == 0x40, "Number of Bytes mismatch");
	ASSERT_EQ(ret->cdat_data[0], 1, "first data byte");
	ASSERT_EQ(ret->cdat_data[0x3f], 0x40, "last data byte");
	ASSERT_EQ(ret->cdat_data[0x40], 0x5a, "wrote past the data asked for");
	return 0;
}

/* Fewer bytes than asked for: the rest of the buffer is zeroed */
static int test_cmd_read_cdat_short(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .start_byte = 0x1f8, .num_bytes = 0x40 };
	READ_CDAT_RET(ret);
	uint8_t rsp[0x50];
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 8, 8));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret->num_bytes == 8, "Number of Bytes mismatch");
	ASSERT_EQ(ret->cdat_data[7], 8, "last returned byte");
	ASSERT_EQ(ret->cdat_data[8], 0, "unreturned bytes must be zero");
	ASSERT_EQ(ret->cdat_data[0x3f], 0, "unreturned bytes must be zero");
	ASSERT_EQ(ret->cdat_data[0x40], 0x5a, "wrote past the data asked for");
	return 0;
}

/* A Number of Bytes larger than the data in the reply is a protocol error */
static int test_cmd_read_cdat_inconsistent(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = 0x40 };
	READ_CDAT_RET(ret);
	uint8_t rsp[0x50];
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 0x20, 8));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "an inconsistent reply must fail");
	return 0;
}

/*
 * A Number of Bytes past the Number of Bytes asked for: EOVERFLOW, whether
 * or not the reply carries them, and nothing is written past the room
 */
static int test_cmd_read_cdat_more_than_asked(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = 0x40 };
	READ_CDAT_RET(ret);
	uint8_t rsp[0x50];
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 0x48, 8));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more bytes than asked for accepted");
	ASSERT_EQ(ret->cdat_data[0x40], 0x5a, "wrote past the data asked for");
	return 0;
}

/* More bytes than a response can carry are refused before sending */
static int test_cmd_read_cdat_too_large(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = CCI_PAYLOAD_MAX };
	struct cxlmi_cmd_read_cdat_rsp ret;
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	teardown();

	ASSERT_EQ(rc, -EINVAL, "an oversized read must fail");
	ASSERT_EQ(sent, 0, "nothing should be sent");
	return 0;
}

/* A success reply shorter than the 10h-byte response header is refused */
static int test_cmd_read_cdat_no_header(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = 0x40 };
	READ_CDAT_RET(ret);
	uint8_t rsp[8] = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "a reply without its header must fail");
	return 0;
}

/* Number of Bytes 0: the reply is the header alone */
static int test_cmd_read_cdat_zero(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .start_byte = 0x200 };
	READ_CDAT_RET(ret);
	uint8_t rsp[0x10];
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 0, 0));
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret->total_cdat_size == 0x200, "Total CDAT Size mismatch");
	ASSERT_TRUE(ret->num_bytes == 0, "Number of Bytes mismatch");
	ASSERT_EQ(ret->cdat_data[0], 0x5a, "no data may be written");
	return 0;
}

/*
 * The largest count a response can carry is sent; one more is refused.
 * The response limit is CCI_PAYLOAD_MAX less the 10h-byte
 * response header.
 */
static int test_cmd_read_cdat_count_limit(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = CCI_PAYLOAD_MAX - 0x10 };
	struct cxlmi_cmd_read_cdat_rsp *ret;
	unsigned int sent, returned;
	uint8_t rsp[0x10];
	int rc_max, rc_over;

	ret = malloc(sizeof(*ret) + req.num_bytes);
	if (!ret || setup()) {
		free(ret);
		ASSERT_TRUE(0, "alloc or setup failed");
	}
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_SUCCESS, rsp,
				read_cdat_rsp(rsp, 0x200, 0, 0));
	rc_max = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	req.num_bytes++;
	rc_over = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	teardown();
	free(ret);

	ASSERT_EQ(rc_max, CXLMI_RET_SUCCESS, "the largest count must be sent");
	ASSERT_EQ(rc_over, -EINVAL, "one byte more must fail");
	ASSERT_EQ(sent, 1, "only the largest count should be sent");
	return 0;
}

/* An error response has no payload: its return code is returned */
static int test_cmd_read_cdat_error(void)
{
	struct cxlmi_cmd_read_cdat_req req = { .num_bytes = 0x40 };
	READ_CDAT_RET(ret);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x07, 0x02, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* Generate AER Event (5203h): the request encoding, Table 7-37 */
static int test_cmd_fmapi_generate_aer_event(void)
{
	struct cxlmi_cmd_fmapi_generate_aer_event_req req = {
		.vcs_id = 0x01,
		.vppb_instance = 0x02,
		.rsvd = { 0xaa, 0xbb },		/* must not be sent */
		.aer_error = 0x80000005,	/* Uncorrectable, bit 5 */
	};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	for (i = 0; i < 0x20; i++)
		req.aer_header[i] = (uint8_t)(0x10 + i);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x52, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_generate_aer_event(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x52, "command set should be 0x52");
	ASSERT_EQ(cmd, 0x03, "command should be 0x03");
	ASSERT_EQ(payload_size, 0x28, "request payload is 28h bytes");
	ASSERT_EQ(payload[0], 0x01, "Virtual CXL Switch ID mismatch");
	ASSERT_EQ(payload[1], 0x02, "vPPB Instance mismatch");
	ASSERT_EQ(payload[2], 0, "reserved");
	ASSERT_EQ(payload[3], 0, "reserved");
	ASSERT_EQ(payload[4], 0x05, "AER Error byte 0");
	ASSERT_EQ(payload[7], 0x80, "AER Error byte 3 (Severity)");
	ASSERT_EQ(payload[8], 0x10, "AER Header first byte");
	ASSERT_EQ(payload[0x27], 0x2f, "AER Header last byte");
	return 0;
}

static int test_cmd_set_feature(void)
{
	struct cxlmi_cmd_set_feature_req req = {0};
	int rc;

	memset(req.feature_id, 0xCC, sizeof(req.feature_id));
	req.set_feature_flags = 0x01;
	req.offset = 0;
	req.version = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_feature(test_ep, NULL, &req, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional CCLS Commands (0x41)
 * ============================================================ */

static int test_cmd_memdev_get_lsa(void)
{
	struct cxlmi_cmd_memdev_get_lsa_req req = {0};
	uint8_t ret_buf[64] = {0};
	uint8_t rsp_data[32];
	int rc;

	for (int i = 0; i < 32; i++)
		rsp_data[i] = 0xA0 + i;

	req.offset = 0;
	req.length = 32;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x02, CXLMI_RET_SUCCESS,
				rsp_data, sizeof(rsp_data));
	rc = cxlmi_cmd_memdev_get_lsa(test_ep, NULL, &req, ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret_buf[0], 0xA0, "lsa data mismatch");
	return 0;
}

static int test_cmd_memdev_set_lsa(void)
{
	/* req struct has flexible array member for data */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_set_lsa_req) + 32];
	struct cxlmi_cmd_memdev_set_lsa_req *req =
		(struct cxlmi_cmd_memdev_set_lsa_req *)req_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->offset = 0;
	memset(req->data, 0xAA, 32);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_lsa(test_ep, NULL, req, 32);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional Media/Poison Commands (0x43)
 * ============================================================ */

static int test_cmd_get_poison_list(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp rsp = {0}, ret;
	int rc;

	req.get_poison_list_phy_addr = 0x0;
	req.get_poison_list_phy_addr_len = 0x100000 / CXLMI_MEDIA_LEN_UNIT;

	rsp.poison_list_flags = 0x01;
	rsp.overflow_timestamp = 0x123456789ABCDEF0ULL;
	rsp.media_error_record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.poison_list_flags, 0x01, "flags mismatch");
	return 0;
}

static int test_cmd_get_scan_media_results(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp rsp = {0}, ret;
	int rc;

	rsp.scan_media_restart_physaddr = 0x1000;
	rsp.scan_media_restart_physaddr_length = 0x500;
	rsp.scan_media_flags = 0x01;
	rsp.media_error_record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.scan_media_flags, 0x01, "flags mismatch");
	return 0;
}

/* ============================================================
 * Additional DCD Commands (0x48)
 * ============================================================ */

static int test_cmd_memdev_get_dc_extent_list(void)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp rsp = {0}, ret;
	int rc;

	req.extent_count = 8;
	req.start_extent_index = 0;

	/* Return 0 extents to avoid accessing flexible array member */
	rsp.num_extents_returned = 0;
	rsp.total_num_extents = 5;
	rsp.generation_num = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.total_num_extents, 5, "total extents mismatch");
	return 0;
}

static int test_cmd_memdev_add_dc_response(void)
{
	struct cxlmi_cmd_memdev_add_dc_response_req req = {0};
	int rc;

	req.updated_extent_list_size = 0;
	req.flags = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_add_dc_response(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* One extent: the Updated Extent List Size "Shall be > 0" (Table 8-352) */
static int test_cmd_memdev_release_dc(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_release_dc_req) +
			0x18];
	struct cxlmi_cmd_memdev_release_dc_req *req = (void *)req_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->updated_extent_list_size = 1;
	req->flags = 0;
	req->extents[0].start_dpa = 0x10000000;
	req->extents[0].len = 0x10000000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_release_dc(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional FM-API Physical Switch Commands (0x51)
 * ============================================================ */

static int test_cmd_fmapi_get_phys_port_state(void)
{
	/* Request struct has flexible array for ports */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 1];
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_req *)req_buf;
	/* Response struct has flexible array for port_info_list */
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) + 64];
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) + 64];
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->num_ports = 1;
	req->ports[0] = 0;

	rsp->num_ports = 1;

	/* one port: a 4-byte header and one 16-byte block (Tables 7-20, 7-21) */
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x01, CXLMI_RET_SUCCESS, rsp_buf,
				sizeof(*rsp) + sizeof(rsp->ports[0]));
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_ports, 1, "num_ports mismatch");
	return 0;
}

/* ============================================================
 * Additional FM-API MLD Components Commands (0x54)
 * ============================================================ */

static int test_cmd_fmapi_get_ld_allocations(void)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {0};
	/* Response has flexible array for ld_allocation_list */
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			4 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			4 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.start_ld_id = 0;
	req.ld_allocation_list_limit = 4;

	/* two LDs: the lesser of the limit, 4, and 2 blocks (Table 7-48) */
	rsp->number_ld = 2;
	rsp->ld_allocation_list_len = 2;
	rsp->start_ld_id = 0;
	rsp->ld_allocation_list[0].range_1_allocation_mult = cpu_to_le64(1);
	rsp->ld_allocation_list[1].range_1_allocation_mult = cpu_to_le64(2);

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x54, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(*rsp) +
				2 * sizeof(rsp->ld_allocation_list[0]));
	rc = cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 2, "number_ld mismatch");
	ASSERT_EQ(ret->ld_allocation_list_len, 2, "list length mismatch");
	ASSERT_TRUE(ret->ld_allocation_list[1].range_1_allocation_mult == 2,
		    "LD 1 Range 1 Allocation Multiplier");
	return 0;
}

static int test_cmd_fmapi_set_qos_control(void)
{
	struct cxlmi_cmd_fmapi_set_qos_control_req req = {0};
	struct cxlmi_cmd_fmapi_set_qos_control_rsp rsp = {0}, ret;
	int rc;

	req.qos_telemetry_control = 0x01;
	req.egress_moderate_percentage = 50;
	req.egress_severe_percentage = 80;

	rsp.qos_telemetry_control = 0x01;
	rsp.egress_moderate_percentage = 50;
	rsp.egress_severe_percentage = 80;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x04, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_set_qos_control(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.qos_telemetry_control, 0x01, "telemetry control mismatch");
	return 0;
}

static int test_cmd_fmapi_get_qos_allocated_bw(void)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = {0};
	/* Response has flexible array for qos_allocation_fraction */
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.number_ld = 2;
	req.start_ld_id = 0;

	rsp->number_ld = 2;
	rsp->start_ld_id = 0;
	rsp->qos_allocation_fraction[0] = 0x40;
	rsp->qos_allocation_fraction[1] = 0x80;

	/* 2 + Number of LDs bytes (Table 7-55) */
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x06, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(*rsp) + rsp->number_ld);
	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 2, "number_ld mismatch");
	ASSERT_EQ(ret->qos_allocation_fraction[0], 0x40, "fraction 0 mismatch");
	ASSERT_EQ(ret->qos_allocation_fraction[1], 0x80, "fraction 1 mismatch");
	return 0;
}

static int test_cmd_fmapi_set_qos_allocated_bw(void)
{
	/* Both req and rsp have flexible arrays for qos_allocation_fraction */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *req =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->number_ld = 1;
	req->start_ld_id = 0;

	rsp->number_ld = 1;
	rsp->start_ld_id = 0;
	rsp->qos_allocation_fraction[0] = 0x55;

	/* 2 + Number of LDs bytes (Table 7-56) */
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x07, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(*rsp) + rsp->number_ld);
	rc = cxlmi_cmd_fmapi_set_qos_allocated_bw(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 1, "number_ld mismatch");
	ASSERT_EQ(ret->qos_allocation_fraction[0], 0x55, "fraction mismatch");
	return 0;
}

static int test_cmd_fmapi_get_qos_bw_limit(void)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = {0};
	/* Response has flexible array for qos_bw_limit_fraction */
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.number_ld = 2;
	req.start_ld_id = 0;

	rsp->number_ld = 2;
	rsp->start_ld_id = 0;
	rsp->qos_limit_fraction[0] = 0x40;
	rsp->qos_limit_fraction[1] = 0x80;

	/* 2 + Number of LDs bytes (Table 7-58) */
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x08, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(*rsp) + rsp->number_ld);
	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 2, "number_ld mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[0], 0x40, "fraction 0 mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[1], 0x80, "fraction 1 mismatch");
	return 0;
}

static int test_cmd_fmapi_set_qos_bw_limit(void)
{
	/* Both req and rsp have flexible arrays for qos_bw_limit_fraction */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req) + 4];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *req =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->number_ld = 1;
	req->start_ld_id = 0;

	rsp->number_ld = 1;
	rsp->start_ld_id = 0;
	rsp->qos_limit_fraction[0] = 0x55;

	/* 2 + Number of LDs bytes (Table 7-59) */
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x09, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(*rsp) + rsp->number_ld);
	rc = cxlmi_cmd_fmapi_set_qos_bw_limit(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 1, "number_ld mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[0], 0x55, "fraction mismatch");
	return 0;
}

/* ============================================================
 * FM-API Multi-Headed Commands (0x55)
 * ============================================================ */

static int test_cmd_fmapi_get_multiheaded_info(void)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {0};
	/*
	 * 2 LDs, 2 heads; LD Map Length = Min(4, 2 - 0) = 2 (Table 7-61):
	 * LD 0 on the head at port 1, LD 1 on none
	 */
	uint8_t rsp[8 + 2] = { 2, 2, 0, 0, 0, 2, 0, 0, 1, 0xff };
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret = (void *)ret_buf;
	int rc;

	req.start_ld_id = 0;
	req.ld_map_list_limit = 4;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x55, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_heads, 2, "num_heads mismatch");
	ASSERT_EQ(ret->ld_map_len, 2, "LD Map Length");
	ASSERT_EQ(ret->ld_map[0], 1, "LD 0's head");
	ASSERT_EQ(ret->ld_map[1], 0xff, "LD 1 on no head");
	return 0;
}

/*
 * An LD Map Length past the LD Map List Limit, which it "= Min (LD Map List
 * Limit, ...)" cannot be (Table 7-61): EOVERFLOW, with the fields before
 * the LD Map as the device returned them and none of the map.
 */
static int test_cmd_fmapi_get_multiheaded_info_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {
		.start_ld_id = 3, .ld_map_list_limit = 1,
	};
	uint8_t rsp[8 + 1] = { 8, 2, 0, 0, 3, 5, 0, 0, 1 };
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) + 1 + 4];
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret = (void *)ret_buf;
	size_t i;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x55, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "5 LD Map entries for a limit of 1 accepted");
	ASSERT_EQ(ret->num_lds, 8, "Number of LDs not kept");
	ASSERT_EQ(ret->num_heads, 2, "Number of Heads not kept");
	ASSERT_EQ(ret->start_ld_id, 3, "Start LD ID not kept");
	ASSERT_EQ(ret->ld_map_len, 0, "LD Map entries reported to the caller");
	for (i = sizeof(*ret); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "LD Map written");
	return 0;
}

/*
 * A Start LD ID of Number of LDs: LD Map Length = Min (LD Map List Limit,
 * (Number of LDs - Start LD ID)) is 0 (Table 7-61), and Section 7.6.7.5.1
 * does not make it Invalid Input, so the 8 bytes before the LD Map are a
 * whole reply, strict or not.
 */
static int test_cmd_fmapi_get_multiheaded_info_empty(void)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {
		.start_ld_id = 4, .ld_map_list_limit = 2,
	};
	uint8_t rsp[8] = { 4, 2, 0, 0, 4, 0, 0, 0 };
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) + 2];
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret = (void *)ret_buf;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		ASSERT_EQ(cxlmi_mock_set_strict(test_ep, strict), 0,
			  "set strict");
		cxlmi_mock_set_response(test_ep, 0x55, 0x00,
					CXLMI_RET_SUCCESS, rsp, sizeof(rsp));
		rc = cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req,
							  ret);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "empty LD Map refused");
		ASSERT_EQ(ret->num_lds, 4, "Number of LDs");
		ASSERT_EQ(ret->start_ld_id, 4, "Start LD ID");
		ASSERT_EQ(ret->ld_map_len, 0, "LD Map Length");
	}
	return 0;
}

/*
 * An LD Map Length of entries, in a reply of no LD Map: -EPROTO, strict
 * or not, with none of the map reported
 */
static int test_cmd_fmapi_get_multiheaded_info_cut_short(void)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {
		.start_ld_id = 0, .ld_map_list_limit = 2,
	};
	uint8_t rsp[8] = { 4, 2, 0, 0, 0, 2, 0, 0 };
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) + 2];
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret = (void *)ret_buf;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		ASSERT_EQ(cxlmi_mock_set_strict(test_ep, strict), 0,
			  "set strict");
		cxlmi_mock_set_response(test_ep, 0x55, 0x00, CXLMI_RET_SUCCESS,
					rsp, sizeof(rsp));
		rc = cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req,
							  ret);
		teardown();

		ASSERT_EQ(rc, -EPROTO, "2 LD Map entries taken from none");
		ASSERT_EQ(ret->ld_map_len, 0, "LD Map Length");
	}
	return 0;
}

static int test_cmd_fmapi_get_head_info(void)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_get_head_info_blkfmt)];
	struct cxlmi_cmd_fmapi_get_head_info_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_head_info_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_get_head_info_blkfmt)];
	struct cxlmi_cmd_fmapi_get_head_info_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_head_info_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.start_head = 0;
	req.num_heads = 2;

	rsp->num_heads = 2;
	rsp->head_info_list[0].port_num = 1;
	rsp->head_info_list[0].ltssm_state = 0x04;	/* L0 (Table 7-64) */
	rsp->head_info_list[1].port_num = 2;
	rsp->head_info_list[1].ltssm_state = 0x04;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x55, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_head_info(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_heads, 2, "num_heads mismatch");
	ASSERT_EQ(ret->head_info_list[0].port_num, 1, "head[0].port_num mismatch");
	ASSERT_EQ(ret->head_info_list[1].port_num, 2, "head[1].port_num mismatch");
	return 0;
}

/* ============================================================
 * FM-API DCD Management Commands (0x56)
 * ============================================================ */

static int test_cmd_fmapi_get_host_dc_region_config(void)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret;
	uint8_t rsp[DC_REGIONS_RSP_SZ(4, 2)] = { 0 };
	int rc;

	req.host_id = 0;
	req.region_cnt = 4;
	req.start_region_id = 0;

	/* Host ID 0; two regions returned, of two (Table 7-67) */
	rsp[2] = 2;
	rsp[3] = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS, rsp,
				dc_regions_rsp(rsp, 4, 2));
	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_regions, 2, "num_regions mismatch");
	ASSERT_EQ(ret.regions_returned, 2, "regions_returned mismatch");
	return dc_regions_check(ret.region_configs[1].base,
				ret.region_configs[1].decode_len,
				ret.region_configs[1].region_len,
				ret.region_configs[1].block_size,
				ret.num_extents_supported,
				ret.num_extents_available,
				ret.num_tags_supported,
				ret.num_tags_available, 1);
}

/*
 * Region Count is "The maximum number of region configurations to return
 * in the output payload" (CXL r4.0 Table 7-66): a longer Region
 * Configuration List is refused, as is a reply that does not hold it
 */
static int test_cmd_fmapi_get_host_dc_region_config_region_count(void)
{
	static const struct {
		uint8_t asked, returned;
		size_t cut;	/* bytes off the end of the reply */
		int rc;
		const char *what;
	} cases[] = {
		{ 2, 2, 0, 0, "as many regions as asked for" },
		{ 4, 2, 0, 0, "fewer regions than asked for" },
		{ 1, 2, 0, -EOVERFLOW, "more regions than asked for" },
		{ 2, 2, 0x10 + 1, -EPROTO, "a reply cut in its second region" },
		{ 9, 8, 0, 0, "8 regions for a Region Count of 9" },
		{ 9, 9, 0, -EOVERFLOW, "9 regions for a Region Count of 9" },
	};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret;
	uint8_t rsp[DC_REGIONS_RSP_SZ(4, 9)];
	size_t i, len;
	int rc;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		memset(rsp, 0, sizeof(rsp));
		rsp[2] = 8;	/* Number of Available Regions */
		rsp[3] = cases[i].returned;	/* Number of Regions Returned */
		len = dc_regions_rsp(rsp, 4, cases[i].returned);
		req.region_cnt = cases[i].asked;
		memset(&ret, 0x5a, sizeof(ret));

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS,
					rsp, len - cases[i].cut);
		rc = cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);
		teardown();

		ASSERT_EQ(rc, cases[i].rc, cases[i].what);
		ASSERT_EQ(ret.regions_returned,
			  rc ? 0 : cases[i].returned, cases[i].what);
	}
	return 0;
}

/*
 * A Set DC Region Configuration response, which has the request's layout
 * (CXL r4.0 Table 7-69): the 10h bytes of @req as set, at @pl
 */
static size_t dc_region_config_rsp(uint8_t *pl,
	const struct cxlmi_cmd_fmapi_set_dc_region_config_req *req)
{
	memset(pl, 0, 0x10);
	pl[0] = req->region_id;
	write_le64(&pl[4], req->block_size);
	pl[0xc] = req->sanitize_on_release & CXLMI_DC_REGION_SANITIZE_ON_RELEASE;
	return 0x10;
}

static int test_cmd_fmapi_set_dc_region_config(void)
{
	struct cxlmi_cmd_fmapi_set_dc_region_config_req req = {0};
	uint8_t pl[0x10];
	int rc;

	req.region_id = 0;
	req.block_size = 0x10000;
	req.sanitize_on_release = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS, pl,
				dc_region_config_rsp(pl, &req));
	rc = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &req, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/*
 * Set DC Region Configuration's response payload is the request's layout
 * (CXL r4.0 Table 7-69): it is returned, in CPU order, to a caller that
 * asks for it. A successful reply without all 16 bytes is not one Table
 * 7-69 allows: it fails -EPROTO, with or without @ret. One with fields
 * appended is taken (Section 8.2.10).
 */
static int test_cmd_fmapi_set_dc_region_config_payload(void)
{
	static const size_t short_lens[] = { 0, 1, 15 };
	struct cxlmi_cmd_fmapi_set_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_set_dc_region_config_rsp ret;
	uint8_t pl[17] = {0};
	unsigned int i;
	int rc, rc_long;

	req.region_id = 3;
	req.block_size = 0x10000000;
	req.sanitize_on_release = CXLMI_DC_REGION_SANITIZE_ON_RELEASE;
	pl[0] = 3;			/* Region ID */
	write_le64(&pl[4], 0x10000000);	/* Region Block Size */
	pl[0xc] = 0x01;			/* Sanitize on Release */
	memset(&ret, 0xff, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS,
				pl, 16);
	rc = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &req, &ret);
	cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc_long = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &req,
						       NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.region_id, 3, "Region ID");
	ASSERT_TRUE(ret.block_size == 0x10000000, "Region Block Size");
	ASSERT_EQ(ret.sanitize_on_release, 0x01, "Sanitize on Release");
	ASSERT_EQ(ret.rsvd[0], 0, "Reserved");
	ASSERT_EQ(rc_long, CXLMI_RET_SUCCESS, "a longer reply failed");

	for (i = 0; i < ARRAY_SIZE(short_lens); i++) {
		ASSERT_EQ(setup(), 0, "setup failed");
		/* as MCTP takes a reply, which the mock does when strict */
		ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0,
			  "set strict");
		cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS,
					short_lens[i] ? pl : NULL,
					short_lens[i]);
		rc = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &req,
							  &ret);
		cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS,
					short_lens[i] ? pl : NULL,
					short_lens[i]);
		rc_long = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL,
							       &req, NULL);
		teardown();
		ASSERT_EQ(rc, -EPROTO, "a short reply, with ret");
		ASSERT_EQ(rc_long, -EPROTO, "a short reply, without ret");
	}
	return 0;
}

static int test_cmd_fmapi_get_dc_region_extent_lists(void)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp rsp = {0}, ret;
	int rc;

	req.host_id = 0;
	req.extent_count = 8;
	req.start_extent_index = 0;

	/* Return 0 extents to avoid accessing flexible array member */
	rsp.extents_returned = 0;
	rsp.total_extents = 5;
	rsp.list_generation_num = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.total_extents, 5, "total extents mismatch");
	return 0;
}

static int test_cmd_fmapi_initiate_dc_add(void)
{
	struct cxlmi_cmd_fmapi_initiate_dc_add_req req = {0};
	int rc;

	req.host_id = 0;
	req.selection_policy = 0;
	req.region_num = 0;
	req.length = 0x10000;
	req.extent_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_initiate_dc_add(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_fmapi_initiate_dc_release(void)
{
	struct cxlmi_cmd_fmapi_initiate_dc_release_req req = {0};
	int rc;

	req.host_id = 0;
	req.flags = 0;
	req.extent_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_initiate_dc_release(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional Events Commands (0x01)
 * ============================================================ */

static int test_cmd_clear_event_records(void)
{
	struct cxlmi_cmd_clear_event_records_req req = {0};
	int rc;

	req.event_log = 0x01; /* Warning Event Log */
	req.clear_flags = 0x01; /* Clear all */
	req.nr_recs = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_clear_event_records(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_get_mctp_event_interrupt_policy(void)
{
	struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp rsp = {0}, ret;
	int rc;

	/* Bits[14:5] are reserved (Table 8-236) */
	rsp.event_interrupt_settings = cpu_to_le16(CXLMI_EVENT_NOTIFY_BG_OP |
						  CXLMI_EVENT_NOTIFY_WARN);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x04, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_mctp_event_interrupt_policy(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.event_interrupt_settings, 0x8002, "settings mismatch");
	return 0;
}

/*
 * The bits of the Event Interrupt Settings of 0104h/0105h and of the Event
 * of 0106h: CXL r4.0 Tables 8-236 and 8-237.
 */
static int test_event_notify_bits(void)
{
	ASSERT_EQ(CXLMI_EVENT_NOTIFY_INFO, 1 << 0, "Bit[0]: Informational");
	ASSERT_EQ(CXLMI_EVENT_NOTIFY_WARN, 1 << 1, "Bit[1]: Warning");
	ASSERT_EQ(CXLMI_EVENT_NOTIFY_FAIL, 1 << 2, "Bit[2]: Failure");
	ASSERT_EQ(CXLMI_EVENT_NOTIFY_FATAL, 1 << 3, "Bit[3]: Fatal");
	ASSERT_EQ(CXLMI_EVENT_NOTIFY_DCD, 1 << 4, "Bit[4]: Dynamic Capacity");
	ASSERT_EQ(CXLMI_EVENT_NOTIFY_BG_OP, 1 << 15,
		  "Bit[15]: Background Operation completed");
	return 0;
}

static int test_cmd_set_mctp_event_interrupt_policy(void)
{
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req req = {0};
	uint8_t pl[2] = { 0x0c, 0x00 };	/* the policy as set (Table 8-236) */
	int rc;

	req.event_interrupt_settings = CXLMI_EVENT_NOTIFY_FAIL |
				       CXLMI_EVENT_NOTIFY_FATAL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS, pl,
				sizeof(pl));
	rc = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL, &req, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/*
 * The output payload of Set MCTP Event Interrupt Policy is the policy as
 * set (Table 8-236): a response that carries it is a success, and it is
 * returned, in CPU order, to a caller that asks for it. A successful one
 * without both bytes is not one Table 8-236 allows: it fails -EPROTO,
 * with or without @ret.
 */
static int test_cmd_set_mctp_event_interrupt_policy_payload(void)
{
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req req = {0};
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_rsp ret;
	uint8_t pl[2] = { 0x0f, 0x80 };
	int rc, rc_ret, rc_empty, rc_one, rc_one_ret;
	uint16_t got;

	req.event_interrupt_settings = 0x800f;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL, &req, NULL);
	memset(&ret, 0xff, sizeof(ret));
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc_ret = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL, &req,
							   &ret);
	got = ret.event_interrupt_settings;
	/* as MCTP takes a reply, which the mock does when strict */
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc_empty = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL,
							     &req, NULL);
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS,
				pl, 1);
	rc_one = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL,
							   &req, NULL);
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS,
				pl, 1);
	rc_one_ret = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL,
							       &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "a response with the policy failed");
	ASSERT_EQ(rc_ret, CXLMI_RET_SUCCESS, "a response with ret failed");
	ASSERT_EQ(got, 0x800f, "the policy as set");
	ASSERT_EQ(rc_empty, -EPROTO, "an empty response");
	ASSERT_EQ(rc_one, -EPROTO, "a 1 byte response");
	ASSERT_EQ(rc_one_ret, -EPROTO, "a 1 byte response, with ret");
	return 0;
}

/* A mock endpoint has an MCTP address once a test gives it one */
static int test_mock_mctp_addr(void)
{
	unsigned int net = 0;
	uint8_t eid = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_get_mctp_addr(test_ep, &net, &eid), -EINVAL,
		  "an address before one was given");
	ASSERT_EQ(cxlmi_mock_set_mctp_addr(test_ep, 3, 0x42), 0, "set failed");
	ASSERT_EQ(cxlmi_endpoint_get_mctp_addr(test_ep, &net, &eid), 0, "get failed");
	ASSERT_EQ(net, 3, "network");
	ASSERT_EQ(eid, 0x42, "EID");
	ASSERT_EQ(cxlmi_endpoint_get_mctp_addr(test_ep, NULL, NULL), 0,
		  "get with nowhere to put it");
	/* the largest of each */
	ASSERT_EQ(cxlmi_mock_set_mctp_addr(test_ep, 4294967295u, 255), 0,
		  "set failed");
	ASSERT_EQ(cxlmi_endpoint_get_mctp_addr(test_ep, &net, &eid), 0, "get failed");
	ASSERT_EQ(net, 4294967295u, "largest network");
	ASSERT_EQ(eid, 255, "largest EID");
	teardown();
	ASSERT_EQ(cxlmi_endpoint_get_mctp_addr(NULL, &net, &eid), -EINVAL,
		  "no endpoint");
	return 0;
}

/* A mock endpoint is reached over the mock transport, and has no device */
static int test_mock_endpoint_getters(void)
{
	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_get_transport(test_ep), CXLMI_TRANSPORT_MOCK,
		  "transport");
	errno = 0;
	ASSERT_TRUE(cxlmi_endpoint_get_devname(test_ep) == NULL,
		    "a mock endpoint has a device name");
	ASSERT_EQ(errno, EINVAL, "devname errno");
	teardown();
	return 0;
}

/* No endpoint: -EINVAL, or NULL with errno EINVAL */
static int test_endpoint_getters_no_endpoint(void)
{
	ASSERT_EQ(cxlmi_endpoint_get_transport(NULL), -EINVAL, "transport");
	errno = 0;
	ASSERT_TRUE(cxlmi_endpoint_get_devname(NULL) == NULL, "devname");
	ASSERT_EQ(errno, EINVAL, "devname errno");
	errno = 0;
	ASSERT_TRUE(cxlmi_open_mock(NULL) == NULL, "mock, no context");
	ASSERT_EQ(errno, EINVAL, "mock, no context: errno");
	return 0;
}

/* The transport numbers are ABI */
static int test_transport_values(void)
{
	ASSERT_EQ(CXLMI_TRANSPORT_IOCTL, 0, "ioctl");
	ASSERT_EQ(CXLMI_TRANSPORT_MCTP, 1, "mctp");
	ASSERT_EQ(CXLMI_TRANSPORT_MOCK, 2, "mock");
	return 0;
}

/*
 * Built without D-Bus, cxlmi_scan_mctp() cannot ask mctpd: -EOPNOTSUPP,
 * having opened nothing. With D-Bus, scan-mctp-tests runs it.
 */
static int test_scan_mctp_without_dbus(void)
{
#if TEST_HAVE_DBUS
	printf("(built with D-Bus) ");
#else
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	int rc;

	ASSERT_TRUE(ctx != NULL, "failed to create context");
	rc = cxlmi_scan_mctp(ctx);
	ASSERT_EQ(rc, -EOPNOTSUPP, "scan without D-Bus");
	ASSERT_TRUE(cxlmi_first_endpoint(ctx) == NULL, "opened an endpoint");
	cxlmi_free_ctx(ctx);
#endif
	return 0;
}

/* No context, or no device name: NULL with errno EINVAL, or -EINVAL */
static int test_open_scan_no_context(void)
{
	struct cxlmi_ctx *ctx;

	errno = 0;
	ASSERT_TRUE(cxlmi_open(NULL, "mem0") == NULL, "open, no context");
	ASSERT_EQ(errno, EINVAL, "open, no context: errno");
	errno = 0;
	ASSERT_TRUE(cxlmi_open_mctp(NULL, 1, 8) == NULL, "open_mctp, no context");
	ASSERT_EQ(errno, EINVAL, "open_mctp, no context: errno");
	ASSERT_EQ(cxlmi_scan(NULL), -EINVAL, "scan, no context");
	ASSERT_EQ(cxlmi_scan_mctp(NULL), -EINVAL, "scan_mctp, no context");

	ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	ASSERT_TRUE(ctx != NULL, "failed to create context");
	errno = 0;
	ASSERT_TRUE(cxlmi_open(ctx, NULL) == NULL, "open, no device name");
	ASSERT_EQ(errno, EINVAL, "open, no device name: errno");
	ASSERT_TRUE(cxlmi_first_endpoint(ctx) == NULL, "opened an endpoint");
	cxlmi_free_ctx(ctx);
	return 0;
}

/*
 * Userdata is the application's: NULL until it sets some, given back as
 * it was set, and never freed by the library
 */
static int test_endpoint_userdata(void)
{
	int a, b;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_TRUE(cxlmi_endpoint_get_userdata(test_ep) == NULL,
		    "userdata before any was set");
	cxlmi_endpoint_set_userdata(test_ep, &a);
	ASSERT_TRUE(cxlmi_endpoint_get_userdata(test_ep) == &a, "userdata");
	cxlmi_endpoint_set_userdata(test_ep, &b);
	ASSERT_TRUE(cxlmi_endpoint_get_userdata(test_ep) == &b,
		    "userdata set again");
	/* a pointer to the stack: freeing it would be caught */
	teardown();

	/* no endpoint: nothing set, nothing to get */
	cxlmi_endpoint_set_userdata(NULL, &a);
	errno = 0;
	ASSERT_TRUE(cxlmi_endpoint_get_userdata(NULL) == NULL,
		    "userdata of no endpoint");
	ASSERT_EQ(errno, EINVAL, "errno");
	return 0;
}

/* A mock endpoint is not held to the MCTP transport's timeout limit */
static int test_mock_timeout(void)
{
	unsigned int timeout = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_get_timeout(test_ep, &timeout), 0, "get");
	ASSERT_EQ(cxlmi_endpoint_set_timeout(test_ep, timeout), 0,
		  "setting the default back");
	ASSERT_EQ(cxlmi_endpoint_set_timeout(test_ep, 10000), 0, "10000 ms");
	ASSERT_EQ(cxlmi_endpoint_get_timeout(test_ep, &timeout), 0, "get");
	ASSERT_EQ(timeout, 10000, "timeout");
	/* 0 waits for ever: a timeout, and told apart from a failure */
	ASSERT_EQ(cxlmi_endpoint_set_timeout(test_ep, 0), 0, "0 ms");
	timeout = 1;
	ASSERT_EQ(cxlmi_endpoint_get_timeout(test_ep, &timeout), 0, "get 0");
	ASSERT_EQ(timeout, 0, "timeout of 0");
	timeout = 77;
	ASSERT_EQ(cxlmi_endpoint_get_timeout(NULL, &timeout), -EINVAL,
		  "no endpoint");
	ASSERT_EQ(timeout, 77, "left as it was");
	ASSERT_EQ(cxlmi_endpoint_get_timeout(test_ep, NULL), -EINVAL,
		  "nowhere to put it");
	ASSERT_EQ(cxlmi_endpoint_set_timeout(NULL, 1000), -EINVAL, "no endpoint");
	teardown();
	return 0;
}

/* The number of hops of @ti, up to the first of type 0 */
static int nr_hops(const struct cxlmi_tunnel_info *ti)
{
	int n = 0;

	while (n < CXLMI_TUNNEL_MAX_HOPS && ti->hops[n].type)
		n++;
	return n;
}

/* The tunnel a command was sent through is recorded with it */
static int test_mock_last_tunnel(void)
{
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_tunnel_info ti;
	DEFINE_CXLMI_TUNNEL_SWITCH(sw, 5);
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(sw_ld, 3, 1);

	ASSERT_EQ(setup(), 0, "setup failed");

	cxlmi_cmd_identify(test_ep, &sw, &id);
	ASSERT_EQ(cxlmi_mock_get_last_tunnel(test_ep, &ti), 0, "get failed");
	ASSERT_EQ(nr_hops(&ti), 1, "switch tunnel hops");
	ASSERT_EQ(ti.hops[0].type, CXLMI_TUNNEL_HOP_PORT, "switch hop type");
	ASSERT_EQ(ti.hops[0].id, 5, "switch tunnel port");

	cxlmi_cmd_identify(test_ep, &sw_ld, &id);
	cxlmi_mock_get_last_tunnel(test_ep, &ti);
	ASSERT_EQ(nr_hops(&ti), 2, "switch and MLD hops");
	ASSERT_EQ(ti.hops[0].type, CXLMI_TUNNEL_HOP_PORT, "hop 0 type");
	ASSERT_EQ(ti.hops[0].id, 3, "switch and MLD tunnel port");
	ASSERT_EQ(ti.hops[1].type, CXLMI_TUNNEL_HOP_LD, "hop 1 type");
	ASSERT_EQ(ti.hops[1].id, 1, "switch and MLD tunnel LD");

	cxlmi_cmd_identify(test_ep, CXLMI_NO_TUNNEL, &id);
	cxlmi_mock_get_last_tunnel(test_ep, &ti);
	ASSERT_EQ(nr_hops(&ti), 0, "no tunnel hops");

	teardown();
	return 0;
}

/*
 * The tunnel the mock recorded is the one declared with the macros, hop by
 * hop, whatever was in it before
 */
static int test_tunnel_compare(void)
{
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_tunnel_info got;
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(sw_ld, 3, 1);
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(same, 3, 1);
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(other, 3, 2);
	DEFINE_CXLMI_TUNNEL(pbr, { CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },
			    { CXLMI_TUNNEL_HOP_PBR_PORT, 7 });
	DEFINE_CXLMI_TUNNEL(pbr_same, { CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },
			    { CXLMI_TUNNEL_HOP_PBR_PORT, 7 });

	ASSERT_EQ(setup(), 0, "setup failed");

	memset(&got, 0xa5, sizeof(got));
	cxlmi_cmd_identify(test_ep, &sw_ld, &id);
	ASSERT_EQ(cxlmi_mock_get_last_tunnel(test_ep, &got), 0, "get failed");
	ASSERT_TRUE(cxlmi_tunnel_equal(&got, &same), "recorded tunnel differs");
	ASSERT_TRUE(!cxlmi_tunnel_equal(&got, &other), "another LD compares equal");

	memset(&got, 0xa5, sizeof(got));
	cxlmi_cmd_identify(test_ep, &pbr, &id);
	cxlmi_mock_get_last_tunnel(test_ep, &got);
	ASSERT_TRUE(cxlmi_tunnel_equal(&got, &pbr_same),
		    "recorded PBR tunnel differs");

	teardown();
	return 0;
}

/* Fill @ti's padding, if any, with @fill, then give it @ti's hops */
static void tunnel_with_padding(struct cxlmi_tunnel_info *dst,
				const struct cxlmi_tunnel_info *ti, int fill)
{
	memset(dst, fill, sizeof(*dst));
	for (int i = 0; i < CXLMI_TUNNEL_MAX_HOPS; i++) {
		dst->hops[i].type = ti->hops[i].type;
		dst->hops[i].id = ti->hops[i].id;
	}
}

/*
 * cxlmi_tunnel_equal() compares every hop, type and id, whatever the
 * padding holds, both ways round; NULL is a zeroed path
 */
static int test_tunnel_equal(void)
{
	struct cxlmi_tunnel_info a, b, zero = {0};
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(sw_ld, 3, 1);
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(other_ld, 3, 2);
	DEFINE_CXLMI_TUNNEL(other_type, { CXLMI_TUNNEL_HOP_PBR_PORT, 3 },
			    { CXLMI_TUNNEL_HOP_LD, 1 });
	DEFINE_CXLMI_TUNNEL_SWITCH(sw, 3);
	struct cxlmi_tunnel_info last = {0};

	ASSERT_TRUE(cxlmi_tunnel_equal(NULL, NULL), "NULL differs from NULL");
	ASSERT_TRUE(cxlmi_tunnel_equal(NULL, &zero) &&
		    cxlmi_tunnel_equal(&zero, NULL),
		    "NULL differs from a zeroed path");
	ASSERT_TRUE(!cxlmi_tunnel_equal(NULL, &sw) &&
		    !cxlmi_tunnel_equal(&sw, NULL),
		    "NULL compares equal to a hop");

	tunnel_with_padding(&a, &sw_ld, 0x00);
	tunnel_with_padding(&b, &sw_ld, 0xff);
	ASSERT_TRUE(cxlmi_tunnel_equal(&a, &b) && cxlmi_tunnel_equal(&b, &a),
		    "padding made two paths differ");
	tunnel_with_padding(&b, &zero, 0xff);
	ASSERT_TRUE(cxlmi_tunnel_equal(NULL, &b),
		    "padding made a zeroed path differ from NULL");

	ASSERT_TRUE(!cxlmi_tunnel_equal(&sw_ld, &other_ld) &&
		    !cxlmi_tunnel_equal(&other_ld, &sw_ld),
		    "another id compares equal");
	ASSERT_TRUE(!cxlmi_tunnel_equal(&sw_ld, &other_type) &&
		    !cxlmi_tunnel_equal(&other_type, &sw_ld),
		    "another type compares equal");
	ASSERT_TRUE(!cxlmi_tunnel_equal(&sw, &sw_ld),
		    "a path compares equal to a longer one");

	last.hops[CXLMI_TUNNEL_MAX_HOPS - 1].id = 1;
	ASSERT_TRUE(!cxlmi_tunnel_equal(&zero, &last),
		    "the last hop is not compared");
	return 0;
}

/* Send Identify through @ti: 0 if it was sent, else the errno, nothing sent */
static int send_through(struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	unsigned int before = 0, sent = 0;
	int rc;

	cxlmi_mock_clear_responses(test_ep);
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	cxlmi_mock_get_stats(test_ep, &before, NULL);
	rc = cxlmi_cmd_identify(test_ep, ti, &id);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	sent -= before;
	if (rc == 0)
		return sent == 1 ? 0 : -100;
	return rc < 0 && sent == 0 ? -rc : -101;
}

/*
 * A path the library can't send is refused before anything is sent, on a
 * mock endpoint as on the others: an ID larger than its hop type's field,
 * an unknown type, a hop past the end that is not 0, or a proxy hop that
 * is not the only one, or with no proxy buffer.
 */
static int test_mock_bad_tunnel_path(void)
{
	struct {
		const char *what;
		struct cxlmi_tunnel_info ti;
		int err;
	} cases[] = {
		{ "port 255", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 255 }), 0 },
		{ "port 256", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 256 }), EINVAL },
		{ "LD 255", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD, 255 }), 0 },
		{ "LD 256", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD, 256 }), EINVAL },
		{ "LD Pool", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD_POOL, 0 }), 0 },
		{ "LD Pool id 1", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD_POOL, 1 }), EINVAL },
		{ "PBR port 255", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PORT, 255 }), 0 },
		{ "PBR port 256", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PORT, 256 }), EINVAL },
		{ "PID FFFh", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 0xfff }), 0 },
		{ "PID 1000h", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 0x1000 }), EINVAL },
		{ "type 7", CXLMI_TUNNEL_INITIALIZER({ 7, 0 }), EINVAL },
		/* the proxy hop: valid with a proxy buffer, which there is not */
		{ "proxy PID FFFh, no buffer", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0xfff }), EINVAL },
		{ "proxy PID 1000h", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x1000 }), EINVAL },
		{ "proxy, then a hop", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_GAE_PROXY, 1 },
			{ CXLMI_TUNNEL_HOP_LD, 1 }), EINVAL },
		{ "a hop, then proxy", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_PBR_PID, 1 },
			{ CXLMI_TUNNEL_HOP_GAE_PROXY, 1 }), EINVAL },
		{ "hop after the end", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_NONE, 0 },
			{ CXLMI_TUNNEL_HOP_PORT, 1 }), EINVAL },
		{ "id after the end", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_NONE, 1 }), EINVAL },
		{ "no hops", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_NONE, 0 }), 0 },
	};
	struct cxlmi_tunnel_info full;
	size_t i;
	int err;

	ASSERT_EQ(setup(), 0, "setup failed");
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		err = send_through(&cases[i].ti);
		if (err != cases[i].err) {
			fprintf(stderr, "\n    %s: got %d, expected %d\n",
				cases[i].what, err, cases[i].err);
			teardown();
			return 1;
		}
	}
	memset(&full, 0, sizeof(full));
	for (i = 0; i < CXLMI_TUNNEL_MAX_HOPS; i++)
		full.hops[i] = (struct cxlmi_tunnel_hop) {
			CXLMI_TUNNEL_HOP_PORT, (uint16_t)i };
	err = send_through(&full);
	ASSERT_EQ(err, 0, "a path of CXLMI_TUNNEL_MAX_HOPS hops");
	teardown();
	return 0;
}

/* The DEFINE_CXLMI_TUNNEL_*() helpers build the paths they say */
static int test_tunnel_macros(void)
{
	DEFINE_CXLMI_TUNNEL(sw_ld_want, { CXLMI_TUNNEL_HOP_PORT, 3 },
			    { CXLMI_TUNNEL_HOP_LD, 1 });
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(sw_ld, 3, 1);
	DEFINE_CXLMI_TUNNEL_SWITCH(sw, 5);
	DEFINE_CXLMI_TUNNEL_MLD(ld, 7);
	DEFINE_CXLMI_TUNNEL_MHD(mhd);
	int port = 2, id = 0xabc;
	DEFINE_CXLMI_TUNNEL(pbr, { CXLMI_TUNNEL_HOP_PBR_PID, (uint16_t)id },
			    { CXLMI_TUNNEL_HOP_PORT, (uint16_t)port });

	ASSERT_TRUE(cxlmi_tunnel_equal(&sw_ld, &sw_ld_want), "SWITCH_MLD");
	ASSERT_EQ(nr_hops(&sw_ld), 2, "SWITCH_MLD hops");
	ASSERT_TRUE(nr_hops(&sw) == 1 && sw.hops[0].type == CXLMI_TUNNEL_HOP_PORT &&
		    sw.hops[0].id == 5, "SWITCH");
	ASSERT_TRUE(nr_hops(&ld) == 1 && ld.hops[0].type == CXLMI_TUNNEL_HOP_LD &&
		    ld.hops[0].id == 7, "MLD");
	ASSERT_TRUE(nr_hops(&mhd) == 1 &&
		    mhd.hops[0].type == CXLMI_TUNNEL_HOP_LD_POOL &&
		    mhd.hops[0].id == 0, "MHD");
	ASSERT_TRUE(nr_hops(&pbr) == 2 && pbr.hops[0].id == 0xabc &&
		    pbr.hops[1].id == 2, "from variables");
	return 0;
}

/*
 * Enabling and disabling FM-API return 0, also when it already is as
 * asked, and -EINVAL for no endpoint.
 */
static int test_mock_fmapi_toggle_return(void)
{
	ASSERT_EQ(setup(), 0, "setup failed");

	ASSERT_EQ(cxlmi_endpoint_enable_fmapi(test_ep), 0, "enable, already on");
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "disable");
	ASSERT_TRUE(!cxlmi_endpoint_has_fmapi(test_ep), "FM-API still on");
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "disable, already off");
	ASSERT_EQ(cxlmi_endpoint_enable_fmapi(test_ep), 0, "enable");
	ASSERT_TRUE(cxlmi_endpoint_has_fmapi(test_ep), "FM-API still off");

	ASSERT_EQ(cxlmi_endpoint_enable_fmapi(NULL), -EINVAL,
		  "enable, no endpoint");
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(NULL), -EINVAL,
		  "disable, no endpoint");

	teardown();
	return 0;
}

/*
 * cxlmi_endpoint_probe() sends Identify through the mock: a return code it
 * is answered with is returned, and leaves FM-API as it was; a Type 3
 * Device enables FM-API, a GFD does not. NULL is -EINVAL.
 */
static int test_mock_probe(void)
{
	struct cxlmi_cmd_identify_rsp id = { .max_msg_size = 8 };
	uint8_t cmd_set, cmd;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "disable failed");

	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_RETRY, NULL, 0);
	rc = cxlmi_endpoint_probe(test_ep);
	ASSERT_EQ(rc, CXLMI_RET_RETRY, "probe, Retry Required");
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, NULL, NULL);
	ASSERT_TRUE(cmd_set == 0x00 && cmd == 0x01, "Identify not sent");
	ASSERT_TRUE(!cxlmi_endpoint_has_fmapi(test_ep), "FM-API on");

	id.component_type = 0x04;
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&id, sizeof(id));
	ASSERT_EQ(cxlmi_endpoint_probe(test_ep), 0, "probe, a GFD");
	ASSERT_TRUE(!cxlmi_endpoint_has_fmapi(test_ep), "a GFD: FM-API on");

	id.component_type = 0x03;
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&id, sizeof(id));
	ASSERT_EQ(cxlmi_endpoint_probe(test_ep), 0, "probe, a Type 3 Device");
	ASSERT_TRUE(cxlmi_endpoint_has_fmapi(test_ep), "FM-API off");

	ASSERT_EQ(cxlmi_endpoint_probe(NULL), -EINVAL, "probe, no endpoint");

	teardown();
	return 0;
}

/*
 * FM-API can be disabled and enabled again on a mock endpoint: it has no
 * socket to close or open, and while disabled an FM-API command is
 * refused before it is sent.
 */
static int test_mock_fmapi_disable(void)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp rsp = {0}, sw;
	struct cxlmi_cmd_identify_rsp id_rsp = { .max_msg_size = 8 }, id;
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&id_rsp, sizeof(id_rsp));
	cxlmi_mock_set_response(test_ep, 0x51, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));

	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "disable failed");
	ASSERT_TRUE(!cxlmi_endpoint_has_fmapi(test_ep), "FM-API still on");
	rc = cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL, &sw);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(rc, -EOPNOTSUPP, "an FM-API command without FM-API should fail");
	ASSERT_EQ(sent, 0, "nothing should be sent");

	/* the queued responses are intact */
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "Identify without FM-API");

	ASSERT_EQ(cxlmi_endpoint_enable_fmapi(test_ep), 0, "enable failed");
	ASSERT_TRUE(cxlmi_endpoint_has_fmapi(test_ep), "FM-API still off");
	rc = cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL, &sw);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "FM-API command with FM-API");
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 2, "sent");
	ASSERT_EQ(returned, 2, "returned");

	cxlmi_mock_clear_responses(test_ep);
	teardown();
	return 0;
}

static int test_cmd_event_notification(void)
{
	struct cxlmi_cmd_event_notification_req req = {0};
	int rc;

	req.event = 0x0001; /* Event notification */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_event_notification(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional Firmware Commands (0x02)
 * ============================================================ */

static int test_cmd_transfer_fw(void)
{
	/* transfer_fw req has flexible array for data */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_transfer_fw_req) + 64];
	struct cxlmi_cmd_transfer_fw_req *req =
		(struct cxlmi_cmd_transfer_fw_req *)req_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->action = 0x01; /* Initiate FW Transfer */
	req->slot = 0x01;
	req->offset = 0;
	memset(req->data, 0xAA, 64);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_transfer_fw(test_ep, NULL, req, 64);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/*
 * A payload of 1 MiB sets bit 20 of the 21-bit CCI payload length, which
 * a 20-bit decode drops: the whole request must still arrive.
 */
static int test_cmd_transfer_fw_1mib(void)
{
	static uint8_t req_buf[sizeof(struct cxlmi_cmd_transfer_fw_req) +
			       1024 * 1024];
	static uint8_t got[sizeof(req_buf)];
	struct cxlmi_cmd_transfer_fw_req *req =
		(struct cxlmi_cmd_transfer_fw_req *)req_buf;
	size_t data_sz = sizeof(req_buf) - sizeof(*req);
	size_t got_sz = sizeof(got);
	int rc, rc_last;

	memset(req_buf, 0, sizeof(req_buf));
	req->action = 0x01; /* Initiate FW Transfer */
	req->slot = 0x01;
	memset(req->data, 0xAA, data_sz);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_transfer_fw(test_ep, NULL, req, data_sz);
	rc_last = cxlmi_mock_get_last_command(test_ep, NULL, NULL, got, &got_sz);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(rc_last, 0, "get last command failed");
	ASSERT_EQ(got_sz, sizeof(req_buf), "request payload length");
	ASSERT_EQ(got[sizeof(got) - 1], 0xAA, "last data byte");
	return 0;
}

/* the longest payload Message Payload Length[20:0] gives (Table 7-16) */
#define PL_LENGTH_MAX	0x1fffffUL

enum data_req {
	DATA_REQ_TRANSFER_FW,
	DATA_REQ_SET_FEATURE,
	DATA_REQ_SET_LSA,
	DATA_REQ_SECURITY_SEND,
	DATA_REQ_VENDOR,
};

/* @buf: the command's input payload, then @data_sz bytes of data */
static int send_data_req(enum data_req which, void *buf, size_t data_sz)
{
	switch (which) {
	case DATA_REQ_TRANSFER_FW:
		return cxlmi_cmd_transfer_fw(test_ep, NULL, buf, data_sz);
	case DATA_REQ_SET_FEATURE:
		return cxlmi_cmd_set_feature(test_ep, NULL, buf, data_sz);
	case DATA_REQ_SET_LSA:
		return cxlmi_cmd_memdev_set_lsa(test_ep, NULL, buf, data_sz);
	case DATA_REQ_SECURITY_SEND:
		return cxlmi_cmd_memdev_security_send(test_ep, NULL, buf,
						      data_sz);
	case DATA_REQ_VENDOR:
		return cxlmi_cmd_vendor_specific(test_ep, NULL, 0xc000, buf,
						 data_sz, NULL, 0, NULL);
	}
	return -1;
}

/*
 * A request of @hdr bytes and @data_sz bytes of data whose payload is
 * longer than Message Payload Length[20:0] can give (CXL r4.0 Table
 * 7-16) is refused with EINVAL, and nothing is sent: the field would
 * carry its length cut to 21 bits. The longest one it can give is sent
 * whole.
 */
static int check_data_req_length(enum data_req which, size_t hdr,
				 uint8_t cmdset, uint8_t cmd)
{
	size_t max = PL_LENGTH_MAX - hdr;
	size_t got_sz = PL_LENGTH_MAX + 1;
	uint8_t *buf, *got, last;
	unsigned int sent_long, sent_wrap;
	int rc_long, rc_wrap, rc_max, rc_last;

	/* room for one byte more than any payload */
	buf = calloc(1, PL_LENGTH_MAX + 1);
	got = calloc(1, got_sz);
	if (!buf || !got) {
		free(buf);
		free(got);
		ASSERT_TRUE(0, "alloc failed");
	}
	memset(buf + hdr, 0xAA, max + 1);

	if (setup()) {
		free(buf);
		free(got);
		ASSERT_TRUE(0, "setup failed");
	}
	cxlmi_mock_set_response(test_ep, cmdset, cmd, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc_long = send_data_req(which, buf, max + 1);
	cxlmi_mock_get_stats(test_ep, &sent_long, NULL);
	/*
	 * data whose size wraps a size_t with the command's header, or,
	 * with none, with the CCI message header
	 */
	rc_wrap = send_data_req(which, buf, hdr ? SIZE_MAX - hdr + 1 : SIZE_MAX);
	cxlmi_mock_get_stats(test_ep, &sent_wrap, NULL);
	/* the reply above is still queued only if nothing was sent */
	if (sent_wrap)
		cxlmi_mock_set_response(test_ep, cmdset, cmd,
					CXLMI_RET_SUCCESS, NULL, 0);
	rc_max = send_data_req(which, buf, max);
	rc_last = cxlmi_mock_get_last_command(test_ep, NULL, NULL, got,
					      &got_sz);
	teardown();
	last = got[PL_LENGTH_MAX - 1];

	if (rc_long != -EINVAL || sent_long || rc_wrap != -EINVAL ||
	    sent_wrap || rc_max != CXLMI_RET_SUCCESS || rc_last ||
	    got_sz != PL_LENGTH_MAX || last != 0xAA)
		printf("  %04x: long %d (%u sent), wrap %d (%u sent), max %d, %zu bytes sent\n",
		       cmdset << 8 | cmd, rc_long, sent_long, rc_wrap,
		       sent_wrap, rc_max, got_sz);
	free(buf);
	free(got);

	ASSERT_EQ(rc_long, -EINVAL, "a payload past 1FFFFFh must fail");
	ASSERT_EQ(sent_long, 0, "nothing should be sent");
	ASSERT_EQ(rc_wrap, -EINVAL, "a wrapping size must fail");
	ASSERT_EQ(sent_wrap, 0, "nothing should be sent");
	ASSERT_EQ(rc_max, CXLMI_RET_SUCCESS, "a 1FFFFFh byte payload goes");
	ASSERT_EQ(rc_last, 0, "get last command failed");
	ASSERT_EQ(got_sz, PL_LENGTH_MAX, "request payload length");
	ASSERT_EQ(last, 0xAA, "last data byte");
	return 0;
}

static int test_cmd_transfer_fw_payload_length(void)
{
	return check_data_req_length(DATA_REQ_TRANSFER_FW,
			sizeof(struct cxlmi_cmd_transfer_fw_req), 0x02, 0x01);
}

static int test_cmd_set_feature_payload_length(void)
{
	return check_data_req_length(DATA_REQ_SET_FEATURE,
			sizeof(struct cxlmi_cmd_set_feature_req), 0x05, 0x02);
}

static int test_cmd_memdev_set_lsa_payload_length(void)
{
	return check_data_req_length(DATA_REQ_SET_LSA,
			sizeof(struct cxlmi_cmd_memdev_set_lsa_req), 0x41, 0x03);
}

static int test_cmd_memdev_security_send_payload_length(void)
{
	return check_data_req_length(DATA_REQ_SECURITY_SEND,
			sizeof(struct cxlmi_cmd_memdev_security_send_req),
			0x46, 0x00);
}

static int test_cmd_vendor_specific_payload_length(void)
{
	return check_data_req_length(DATA_REQ_VENDOR, 0, 0xc0, 0x00);
}

/* ============================================================
 * Additional Security Commands (0x45)
 * ============================================================ */

static int test_cmd_memdev_set_passphrase(void)
{
	struct cxlmi_cmd_memdev_set_passphrase_req req = {0};
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_USER;
	memset(req.current_passphrase, 0x11, sizeof(req.current_passphrase));
	memset(req.new_passphrase, 0x22, sizeof(req.new_passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_passphrase(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_disable_passphrase(void)
{
	struct cxlmi_cmd_memdev_disable_passphrase_req req = {0};
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_USER;
	memset(req.passphrase, 0x33, sizeof(req.passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_disable_passphrase(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_unlock(void)
{
	struct cxlmi_cmd_memdev_unlock_req req = {0};
	int rc;

	memset(req.current_passphrase, 0x44, sizeof(req.current_passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_unlock(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_passphrase_secure_erase(void)
{
	struct cxlmi_cmd_memdev_passphrase_secure_erase_req req = {0};
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_USER;
	memset(req.passphrase, 0x55, sizeof(req.passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_passphrase_secure_erase(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_memdev_security_send(void)
{
	/* req struct has flexible array member for data */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_security_send_req) + 32];
	struct cxlmi_cmd_memdev_security_send_req *req =
		(struct cxlmi_cmd_memdev_security_send_req *)req_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->security_protocol = 0x01;
	req->sp_specific = 0x1234;
	memset(req->data, 0xAA, 32);

	ASSERT_EQ(setup(), 0, "setup failed");
	/* Security command set 0x46, Security Send opcode 0x00 */
	cxlmi_mock_set_response(test_ep, 0x46, 0x00, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_security_send(test_ep, NULL, req, 32);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional Media Operations Commands (0x44)
 * ============================================================ */

static int test_cmd_memdev_media_operations_discovery(void)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req req = {0};
	struct cxlmi_cmd_memdev_media_operations_discovery_rsp rsp = {0}, ret;
	int rc;

	req.media_operation_class = CXLMI_MEDIA_OP_CLASS_GENERAL;
	req.media_operation_subclass = CXLMI_MEDIA_OP_SUBCLASS_DISCOVERY;
	req.dpa_range_count = 0;
	req.discovery_osa.start_index = 0;
	req.discovery_osa.num_ops = 4;

	rsp.dpa_range_granularity = 0x1000;
	rsp.total_supported_ops = 2;
	rsp.num_supported_ops = 0; /* Return 0 to avoid flexible array */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_media_operations_discovery(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.total_supported_ops, 2, "total_supported_ops mismatch");
	return 0;
}

static int test_cmd_memdev_media_operations_sanitize(void)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req req = {0};
	int rc;

	req.media_operation_class = CXLMI_MEDIA_OP_CLASS_SANITIZE;
	req.media_operation_subclass = CXLMI_MEDIA_OP_SUBCLASS_SANITIZE;
	req.dpa_range_count = 0; /* No DPA ranges */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_media_operations_sanitize(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional FM-API Physical Switch Commands (0x51)
 * ============================================================ */

static int test_cmd_fmapi_send_ppb_cxlio_config_request(void)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp rsp = {0}, ret;
	int rc;

	req.ppb_id = 0x01;
	req.transaction_data = 0x12345678;

	rsp.return_data = 0xABCDEF01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.return_data, 0xABCDEF01, "return_data mismatch");
	return 0;
}

static int test_cmd_fmapi_get_domain_validation_sv_state(void)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp rsp = {0}, ret;
	int rc;

	rsp.secret_value_state = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x04, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_domain_validation_sv_state(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.secret_value_state, 0x01, "state mismatch");
	return 0;
}

static int test_cmd_fmapi_set_domain_validation_sv(void)
{
	struct cxlmi_cmd_fmapi_set_domain_validation_sv_req req = {0};
	int rc;

	memset(req.secret_value_uuid, 0xAA, sizeof(req.secret_value_uuid));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_domain_validation_sv(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_fmapi_get_vcs_domain_validation_sv_state(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req req = {0};
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp rsp = {0}, ret;
	int rc;

	req.vcs_id = 0x01;
	rsp.secret_value_state = 0x00;	/* Not set (Table 7-28) */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x06, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.secret_value_state, 0x00, "state mismatch");
	return 0;
}

static int test_cmd_fmapi_get_domain_validation_sv(void)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_req req = {0};
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp rsp = {0}, ret;
	int rc;

	req.vcs_id = 0x01;
	memset(rsp.secret_value_uuid, 0xBB, sizeof(rsp.secret_value_uuid));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x07, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_domain_validation_sv(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.secret_value_uuid[0], 0xBB, "uuid mismatch");
	return 0;
}

/* ============================================================
 * Additional FM-API MLD Port Commands (0x53)
 * ============================================================ */

static int test_cmd_fmapi_send_ld_cxlio_config_request(void)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp rsp = {0}, ret;
	int rc;

	req.ppb_id = 0x01;
	req.ld_id = 0x0002;
	req.transaction_data = 0x12345678;

	rsp.return_data = 0xABCDEF01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_config_request(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.return_data, 0xABCDEF01, "return_data mismatch");
	return 0;
}

static int test_cmd_fmapi_send_ld_cxlio_mem_request(void)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp rsp = {0}, ret;
	int rc;

	req.port_id = 0x01;
	req.ld_id = 0x0002;
	req.transaction_len = 0;
	req.transaction_addr = 0x1000;

	rsp.return_size = 0; /* No return data to avoid flexible array */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional FM-API MLD Components Commands (0x54)
 * ============================================================ */

static int test_cmd_fmapi_set_ld_allocations(void)
{
	struct cxlmi_cmd_fmapi_set_ld_allocations_req req = {0};
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp rsp = {0}, ret;
	int rc;

	req.number_ld = 0; /* No LD allocations to avoid flexible array */
	req.start_ld_id = 0;

	rsp.number_ld = 0;
	rsp.start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* ============================================================
 * Additional FM-API DCD Commands (0x56)
 * ============================================================ */

static int test_cmd_fmapi_dc_add_reference(void)
{
	struct cxlmi_cmd_fmapi_dc_add_reference_req req = {0};
	int rc;

	memset(req.tag, 0xAA, sizeof(req.tag));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_dc_add_reference(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_fmapi_dc_remove_reference(void)
{
	struct cxlmi_cmd_fmapi_dc_remove_reference_req req = {0};
	int rc;

	memset(req.tag, 0xBB, sizeof(req.tag));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x07, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_dc_remove_reference(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

static int test_cmd_fmapi_dc_list_tags(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp rsp = {0}, ret;
	int rc;

	req.start_idx = 0;
	req.tags_count = 4;

	rsp.generation_num = 1;
	rsp.total_num_tags = 5;
	rsp.num_tags_returned = 0; /* Avoid flexible array */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.total_num_tags, 5, "total_num_tags mismatch");
	return 0;
}

/*
 * The extent and tag lists below have a count from the caller, which sizes
 * the response buffer, and a count from the device, which drives the copy.
 */
#define DC_EXTENT_LIST_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp) + \
	 (n) * sizeof(((struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *)0)->extents[0]))

static int test_cmd_fmapi_get_dc_region_extent_lists_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	uint8_t rsp_buf[DC_EXTENT_LIST_SZ(4)] = {0};
	uint8_t ret_buf[DC_EXTENT_LIST_SZ(2)] = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *rsp = (void *)rsp_buf;
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret = (void *)ret_buf;
	int rc, i;

	/* room for one extent, then a canary where a second would go */
	memset(&ret->extents[1], 0x5a, sizeof(ret->extents[1]));

	req.extent_count = 1;

	/* the device returns more than was asked for */
	rsp->extents_returned = cpu_to_le32(4);
	rsp->total_extents = cpu_to_le32(4);
	for (i = 0; i < 4; i++)
		rsp->extents[i].start_dpa = cpu_to_le64(0x1000 * (i + 1));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS,
				rsp, DC_EXTENT_LIST_SZ(4));
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more extents than requested not rejected");
	ASSERT_EQ(ret->extents_returned, 0, "extents reported to the caller");
	for (i = 0; i < (int)sizeof(ret->extents[1]); i++)
		ASSERT_EQ(((uint8_t *)&ret->extents[1])[i], 0x5a,
			  "wrote past the caller's buffer");

	return 0;
}

static int test_cmd_fmapi_get_dc_region_extent_lists_huge_count(void)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	uint8_t rsp_buf[DC_EXTENT_LIST_SZ(2)] = {0};
	uint8_t ret_buf[DC_EXTENT_LIST_SZ(2)] = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *rsp = (void *)rsp_buf;
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret = (void *)ret_buf;
	int rc;

	/* times the size of an extent, this does not fit in 32 bits */
	req.extent_count = 0xffffffff;

	rsp->extents_returned = cpu_to_le32(2);
	rsp->total_extents = cpu_to_le32(2);
	rsp->extents[0].start_dpa = cpu_to_le64(0x1000);
	rsp->extents[1].start_dpa = cpu_to_le64(0x2000);
	rsp->extents[1].len = cpu_to_le64(0x400);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS,
				rsp, DC_EXTENT_LIST_SZ(2));
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->extents_returned, 2, "extents returned mismatch");
	ASSERT_TRUE(ret->extents[0].start_dpa == 0x1000, "first extent");
	ASSERT_TRUE(ret->extents[1].start_dpa == 0x2000 &&
		    ret->extents[1].len == 0x400, "second extent");

	return 0;
}

#define DC_TAG_LIST_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_dc_list_tags_rsp) + \
	 (n) * sizeof(((struct cxlmi_cmd_fmapi_dc_list_tags_rsp *)0)->tags_list[0]))

static int test_cmd_fmapi_dc_list_tags_too_many(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	uint8_t rsp_buf[DC_TAG_LIST_SZ(4)] = {0};
	uint8_t ret_buf[DC_TAG_LIST_SZ(2)] = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *rsp = (void *)rsp_buf;
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret = (void *)ret_buf;
	int rc, i;
	memset(&ret->tags_list[1], 0x5a, sizeof(ret->tags_list[1]));

	req.tags_count = 1;

	rsp->total_num_tags = cpu_to_le32(4);
	rsp->num_tags_returned = cpu_to_le32(4);
	for (i = 0; i < 4; i++)
		rsp->tags_list[i].tag[0] = i + 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS,
				rsp, DC_TAG_LIST_SZ(4));
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more tags than requested not rejected");
	ASSERT_EQ(ret->num_tags_returned, 0, "tags reported to the caller");
	for (i = 0; i < (int)sizeof(ret->tags_list[1]); i++)
		ASSERT_EQ(((uint8_t *)&ret->tags_list[1])[i], 0x5a,
			  "wrote past the caller's buffer");

	return 0;
}

static int test_cmd_fmapi_dc_list_tags_huge_count(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	uint8_t rsp_buf[DC_TAG_LIST_SZ(2)] = {0};
	uint8_t ret_buf[DC_TAG_LIST_SZ(2)] = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *rsp = (void *)rsp_buf;
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret = (void *)ret_buf;
	int rc;

	/* times the size of a tag entry, this does not fit in 32 bits */
	req.tags_count = 0xffffffff;

	rsp->total_num_tags = cpu_to_le32(2);
	rsp->num_tags_returned = cpu_to_le32(2);
	rsp->tags_list[0].tag[0] = 0x11;
	rsp->tags_list[1].tag[0] = 0x22;
	rsp->tags_list[1].flags = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS,
				rsp, DC_TAG_LIST_SZ(2));
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_tags_returned, 2, "tags returned mismatch");
	ASSERT_EQ(ret->tags_list[0].tag[0], 0x11, "first tag");
	ASSERT_TRUE(ret->tags_list[1].tag[0] == 0x22 &&
		    ret->tags_list[1].flags == 1, "second tag");

	return 0;
}

/* a failed command leaves nothing to decode */
static int test_cmd_fmapi_dc_list_tags_error(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = { .tags_count = 1 };
	uint8_t ret_buf[DC_TAG_LIST_SZ(1)];
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret = (void *)ret_buf;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "return code not passed on");
	ASSERT_TRUE(ret->num_tags_returned == 0x5a5a5a5a,
		    "output written for a failed command");

	return 0;
}

/*
 * Identify PBR Switch (5700h): no input payload, and the 0Ch-byte
 * response of Table 7-114 decoded, bits 5:3 of byte Bh and byte Ah,
 * reserved, returned as 0.
 */
static int test_cmd_fmapi_identify_pbr_switch(void)
{
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp ret;
	uint8_t rsp[0x0c] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	write_le64(&rsp[0x00], 0x8000000000000005ULL);
	rsp[0x08] = 4;		/* Number of DRTs */
	rsp[0x09] = 2;		/* Number of RGTs */
	rsp[0x0a] = 0xff;	/* reserved */
	/* Random, Advanced CA, vendor modes 1 and 2; and bits 5:3 */
	rsp[0x0b] = 0xfd;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_fmapi_identify_pbr_switch(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x00, "command should be 0x00");
	ASSERT_EQ(payload_size, 0, "no input payload");
	ASSERT_TRUE(ret.gae_support_map == 0x8000000000000005ULL,
		    "GAE Support Map mismatch");
	ASSERT_EQ(ret.num_drts, 4, "Number of DRTs mismatch");
	ASSERT_EQ(ret.num_rgts, 2, "Number of RGTs mismatch");
	ASSERT_EQ(ret.rsvd, 0, "reserved byte Ah returned");
	ASSERT_EQ(ret.routing_modes_supported, 0xc5,
		  "routing modes supported, bits 5:3 0");
	return 0;
}

/* An error response has no payload: its return code is returned */
static int test_cmd_fmapi_identify_pbr_switch_error(void)
{
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp ret;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x00, CXLMI_RET_INTERNAL,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_identify_pbr_switch(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "expected Internal Error");
	return 0;
}

/* A Fabric Crawl Out request with room for a 10h-byte management command */
#define CRAWL_OUT_REQ(req)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_fabric_crawl_out_req) + \
			  0x10] = {0};					\
	struct cxlmi_cmd_fmapi_fabric_crawl_out_req *req =		\
		(struct cxlmi_cmd_fmapi_fabric_crawl_out_req *)req##_buf

/*
 * A Fabric Crawl Out result with room for 20h bytes of response message,
 * and one guard byte past them; all set to 0x5a.
 */
#define CRAWL_OUT_RET(ret)						\
	uint8_t ret##_buf[sizeof(struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp) + \
			  0x20 + 1];					\
	struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *ret =		\
		(struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *)memset(ret##_buf, \
								  0x5a, \
								  sizeof(ret##_buf))

/* An Identify (0001h) request in the CCI Message Format, 0Ch bytes */
static void crawl_out_identify_req(uint8_t *msg)
{
	memset(msg, 0, 0x0c);
	msg[1] = 0x42;		/* Message Tag */
	msg[3] = 0x01;		/* Command */
	msg[4] = 0x00;		/* Command Set */
}

/*
 * A Fabric Crawl Out response: Response Length of @len, and a Response
 * Message of @msg_len bytes, a CCI message (CXL r4.0 Table 7-116, Figure
 * 7-19) answering crawl_out_identify_req(): a response header with its
 * tag and opcode, of a payload of the bytes past it, numbered from 0Dh;
 * a header alone answers Unsupported. One of less than a header, which
 * a component does not send, is numbered from 1 throughout, on purpose.
 */
static size_t crawl_out_rsp(uint8_t *buf, uint16_t len, size_t msg_len)
{
	struct cxlmi_cci_msg *msg = (void *)&buf[4];
	size_t i;

	write_le16(&buf[0], len);
	buf[2] = 0;
	buf[3] = 0;
	for (i = 0; i < msg_len; i++)
		buf[4 + i] = (uint8_t)(i + 1);
	if (msg_len < sizeof(*msg))
		return 4 + msg_len;
	memset(msg, 0, sizeof(*msg));
	msg->category = 1;		/* Response */
	msg->tag = 0x42;
	msg->command = 0x01;		/* Identify */
	msg->command_set = 0x00;
	msg->pl_length[0] = (msg_len - sizeof(*msg)) & 0xff;
	msg->pl_length[1] = ((msg_len - sizeof(*msg)) >> 8) & 0xff;
	msg->pl_length[2] = ((msg_len - sizeof(*msg)) >> 16) & 0x1f;
	if (msg_len == sizeof(*msg))
		write_le16((uint8_t *)&msg->return_code, CXLMI_RET_UNSUPPORTED);
	return 4 + msg_len;
}

/*
 * Fabric Crawl Out (5701h) to a PID: the request of Table 7-115, with the
 * reserved bits 15:12 of the PID and 7:4 of Target Type sent as 0, and the
 * management command at offset 6; the response of Table 7-116 returned.
 */
static int test_cmd_fmapi_fabric_crawl_out(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	uint8_t rsp[0x40], payload[0x40];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	req->target = 0xf123;
	req->target_type = 0xf1;	/* PBR-ID, reserved bits set */
	req->rsvd = 0xff;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				crawl_out_rsp(rsp, 0x1e, 0x1e));
	rc = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x01, "command should be 0x01");
	ASSERT_EQ(payload_size, 6 + 0x0c, "request payload is 6 + Command Size");
	ASSERT_EQ(payload[0], 0x23, "Target PID low byte");
	ASSERT_EQ(payload[1], 0x01, "Target bits 15:12 must be 0");
	ASSERT_EQ(payload[2], 0x01, "Target Type bits 7:4 must be 0");
	ASSERT_EQ(payload[3], 0x00, "reserved byte must be 0");
	ASSERT_EQ(payload[4], 0x0c, "Command Size low byte");
	ASSERT_EQ(payload[5], 0x00, "Command Size high byte");
	ASSERT_EQ(payload[6 + 1], 0x42, "management command tag");
	ASSERT_EQ(payload[6 + 3], 0x01, "management command opcode");
	for (i = 0; i < 0x0c; i++)
		ASSERT_EQ(payload[6 + i], req->management_command[i],
			  "management command mismatch");

	ASSERT_EQ(ret->response_length, 0x1e, "Response Length mismatch");
	for (i = 0; i < 0x1e; i++)
		ASSERT_EQ(ret->response_message[i], rsp[4 + i],
			  "response message mismatch");
	ASSERT_EQ(ret->response_message[1], 0x42, "the response's tag");
	ASSERT_EQ(ret->response_message[5], 0x12,
		  "an Identify payload, 12h bytes (Table 8-216)");
	ASSERT_EQ(ret->response_message[0x0c], 0x0d, "the payload's first byte");
	ASSERT_EQ(ret->response_message[0x1e], 0, "unused byte not cleared");
	ASSERT_EQ(ret->response_message[0x1f], 0, "unused byte not cleared");
	ASSERT_EQ(ret->response_message[0x20], 0x5a,
		  "wrote past the caller's buffer");
	return 0;
}

/* Target Type 0h: the egress port in bits 7:0, bits 15:8 sent as 0 */
static int test_cmd_fmapi_fabric_crawl_out_port(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	uint8_t rsp[0x40], payload[0x40];
	size_t payload_size = sizeof(payload);
	int rc;

	req->target = 0x1234;
	req->target_type = 0x00;
	req->command_size = 0x10;
	crawl_out_identify_req(req->management_command);
	req->management_command[5] = 0x04;	/* a 4-byte payload */
	req->management_command[0x0c] = 0xaa;
	req->management_command[0x0f] = 0xbb;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				crawl_out_rsp(rsp, 0x0c, 0x0c));
	rc = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 6 + 0x10, "request payload is 6 + Command Size");
	ASSERT_EQ(payload[0], 0x34, "Port Number");
	ASSERT_EQ(payload[1], 0x00, "Target bits 15:8 must be 0");
	ASSERT_EQ(payload[2], 0x00, "Target Type");
	ASSERT_EQ(payload[4], 0x10, "Command Size");
	ASSERT_EQ(payload[6 + 0x0c], 0xaa, "management command payload");
	ASSERT_EQ(payload[6 + 0x0f], 0xbb, "management command payload end");
	ASSERT_EQ(ret->response_length, 0x0c, "Response Length mismatch");
	return 0;
}

/* Invalid Input, e.g. no DRT entry for the PID: nothing is returned */
static int test_cmd_fmapi_fabric_crawl_out_error(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	int rc;

	req->target = 0x0123;
	req->target_type = 0x01;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->response_length, 0x5a5a, "output written for a failed command");
	return 0;
}

/*
 * Requests refused before sending: a management command shorter than a
 * CCI message header, and a response buffer larger than a response.
 */
static int test_cmd_fmapi_fabric_crawl_out_bad_args(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	unsigned int sent, returned;
	int rc_size, rc_ret;

	req->target = 0x0001;
	req->target_type = 0x01;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	req->command_size = 0x0b;
	rc_size = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);

	req->command_size = 0x0c;
	rc_ret = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret,
						  CCI_PAYLOAD_MAX - 3);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	teardown();

	ASSERT_EQ(rc_size, -EINVAL, "a command shorter than a header must fail");
	ASSERT_EQ(rc_ret, -EINVAL, "a response larger than a message must fail");
	ASSERT_EQ(sent, 0, "nothing should be sent");
	return 0;
}

/*
 * A reserved Target Type, 2h-Fh, is sent as given, for the switch to
 * answer, with Type bits 7:4 as 0; as the layout of Target is then
 * unknown, Target is sent as given too
 */
static int test_cmd_fmapi_fabric_crawl_out_reserved_type(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	uint8_t payload[0x40];
	size_t payload_size;
	unsigned int sent;
	int type, rc;

	req->target = 0xf123;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	for (type = 2; type <= 15; type++) {
		req->target_type = 0xf0 | type;
		payload_size = sizeof(payload);

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_INPUT,
					NULL, 0);
		rc = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret,
						      0x20);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "the switch's answer");
		ASSERT_EQ(sent, 1, "a reserved Target Type sent");
		ASSERT_EQ(payload_size, 6 + 0x0c, "the request");
		ASSERT_EQ(read_le16(&payload[0]), 0xf123, "Target as given");
		ASSERT_EQ(payload[2], type, "Target Type as given, bits 7:4 0");
	}
	return 0;
}

/* The largest response buffer that fits in a response is accepted */
static int test_cmd_fmapi_fabric_crawl_out_max(void)
{
	CRAWL_OUT_REQ(req);
	struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *ret;
	uint8_t rsp[0x40];
	uint16_t len;
	int rc;

	req->target = 0x0001;
	req->target_type = 0x01;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	ret = calloc(1, sizeof(*ret) + CCI_PAYLOAD_MAX - 4);
	if (!ret) {
		teardown();
		ASSERT_TRUE(0, "allocation failed");
	}
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				crawl_out_rsp(rsp, 0x0c, 0x0c));
	rc = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret,
					      CCI_PAYLOAD_MAX - 4);
	len = ret->response_length;
	free(ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(len, 0x0c, "Response Length mismatch");
	return 0;
}

/*
 * A Response Length past the end of the response, or past the caller's
 * buffer (the response is cut to the buffer), is refused.
 */
static int test_cmd_fmapi_fabric_crawl_out_too_long(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	uint8_t rsp[0x40];
	int rc_len, rc_big;

	req->target = 0x0001;
	req->target_type = 0x01;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	/* says 20h bytes, carries 10h */
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				crawl_out_rsp(rsp, 0x20, 0x10));
	rc_len = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);

	/* 30h bytes, for a caller with room for 20h */
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				crawl_out_rsp(rsp, 0x30, 0x30));
	rc_big = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);
	teardown();

	ASSERT_EQ(rc_len, -EPROTO, "Response Length past the response accepted");
	ASSERT_EQ(rc_big, -EOVERFLOW, "Response Length past the buffer accepted");
	ASSERT_EQ(ret->response_message[0x20], 0x5a,
		  "wrote past the caller's buffer");
	return 0;
}

/* A response with no room for the 4-byte header is refused */
static int test_cmd_fmapi_fabric_crawl_out_no_header(void)
{
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	uint8_t rsp[2] = { 0x0c, 0x00 };
	int rc;

	req->target = 0x0001;
	req->target_type = 0x01;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret, 0x20);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "a response shorter than its header accepted");
	return 0;
}

/*
 * A Response Message is a CCI message (CXL r4.0 Table 7-116, "formatted
 * in the CCI Message Format as defined in Figure 7-19"), whose header is
 * 0Ch bytes (Table 7-16): a Response Length of less, which leaves no
 * header to hold the tunneled command's return code, is refused, and
 * nothing is returned. One of 0Ch is taken.
 */
static int test_cmd_fmapi_fabric_crawl_out_short_message(void)
{
	static const uint16_t lens[] = { 0, 1, 0x0b };
	CRAWL_OUT_REQ(req);
	CRAWL_OUT_RET(ret);
	uint8_t rsp[0x40];
	int rc[3], rc_hdr;
	size_t i;

	req->target = 0x0001;
	req->target_type = 0x01;
	req->command_size = 0x0c;
	crawl_out_identify_req(req->management_command);

	ASSERT_EQ(setup(), 0, "setup failed");
	for (i = 0; i < 3; i++) {
		cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS,
					rsp, crawl_out_rsp(rsp, lens[i],
							   lens[i]));
		rc[i] = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req,
							 ret, 0x20);
	}
	cxlmi_mock_set_response(test_ep, 0x57, 0x01, CXLMI_RET_SUCCESS, rsp,
				crawl_out_rsp(rsp, 0x0c, 0x0c));
	rc_hdr = cxlmi_cmd_fmapi_fabric_crawl_out(test_ep, NULL, req, ret,
						  0x20);
	teardown();

	for (i = 0; i < 3; i++)
		ASSERT_EQ(rc[i], -EPROTO,
			  "a Response Message shorter than a CCI header accepted");
	ASSERT_EQ(rc_hdr, CXLMI_RET_SUCCESS, "a 0Ch-byte Response Message refused");
	ASSERT_EQ(ret->response_length, 0x0c, "Response Length mismatch");
	return 0;
}

#define LINK_PARTNER_BLOCK_SZ 0x36

/* A Get PBR Link Partner Info result with room for @n blocks */
#define LINK_PARTNER_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_link_partner_info_block))

/* A Link Partner Info block (Table 7-119) for @port, at @blk */
static void link_partner_block(uint8_t *blk, uint8_t port)
{
	int i;

	blk[0x00] = port;				/* Port ID */
	blk[0x01] = port + 0x10;			/* Far End Port ID */
	write_le16(&blk[0x02], 0xa000 | (port << 4) | 3);
	for (i = 0; i < 0x10; i++) {
		blk[0x04 + i] = port + i;		/* Link Partner ID */
		blk[0x16 + i] = 0xa0 + i;		/* Primary FM UUID */
		blk[0x26 + i] = 0xb0 + i;		/* Secondary FM UUID */
	}
	blk[0x14] = 0x0f;				/* Standard FC VC List */
	blk[0x15] = 0x03;				/* UIO FC VC List */
}

/*
 * Get PBR Link Partner Info (5702h): the request of Table 7-117, and the
 * response of Tables 7-118 and 7-119 decoded, Device Type kept in bits
 * 15:12 of the PID field.
 */
static int test_cmd_fmapi_get_pbr_link_partner_info(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req) + 2];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *req = (void *)req_buf;
	uint8_t ret_buf[LINK_PARTNER_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_link_partner_info_block *b;
	uint8_t rsp[4 + 2 * LINK_PARTNER_BLOCK_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, n, rc;

	req->num_ports = 2;
	req->port_id_list[0] = 3;
	req->port_id_list[1] = 7;

	rsp[0] = 2;
	rsp[1] = rsp[2] = rsp[3] = 0;
	link_partner_block(&rsp[4], 3);
	link_partner_block(&rsp[4 + LINK_PARTNER_BLOCK_SZ], 7);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x02, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_pbr_link_partner_info(test_ep, NULL, req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x02, "command should be 0x02");
	ASSERT_EQ(payload_size, 3, "request payload is 1 + Number of Ports");
	ASSERT_EQ(payload[0], 2, "Number of Ports");
	ASSERT_EQ(payload[1], 3, "first Port ID");
	ASSERT_EQ(payload[2], 7, "second Port ID");

	ASSERT_EQ(sizeof(*b), LINK_PARTNER_BLOCK_SZ, "a block is 36h bytes");
	ASSERT_EQ(ret->num_ports, 2, "Number of Ports mismatch");
	for (n = 0; n < 2; n++) {
		uint8_t port = n ? 7 : 3;

		b = &ret->link_partner_info_list[n];
		ASSERT_EQ(b->port_id, port, "Port ID mismatch");
		ASSERT_EQ(b->far_end_port_id, port + 0x10, "Far End Port ID mismatch");
		ASSERT_EQ(b->pid_device_type, 0xa000 | (port << 4) | 3,
			  "PID/Device Type mismatch, or Device Type dropped");
		ASSERT_EQ(b->std_fc_vc_list, 0x0f, "Standard FC VC List mismatch");
		ASSERT_EQ(b->uio_fc_vc_list, 0x03, "UIO FC VC List mismatch");
		for (i = 0; i < 0x10; i++) {
			ASSERT_EQ(b->link_partner_id[i], port + i,
				  "Link Partner ID mismatch");
			ASSERT_EQ(b->primary_fm_uuid[i], 0xa0 + i,
				  "Primary FM UUID mismatch");
			ASSERT_EQ(b->secondary_fm_uuid[i], 0xb0 + i,
				  "Secondary FM UUID mismatch");
		}
	}
	return 0;
}

/* Invalid Input, e.g. a port that is not a PBR link: nothing returned */
static int test_cmd_fmapi_get_pbr_link_partner_info_error(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req) + 1];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *req = (void *)req_buf;
	uint8_t ret_buf[LINK_PARTNER_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret = (void *)ret_buf;
	int rc;

	req->num_ports = 1;
	req->port_id_list[0] = 9;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x02, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_pbr_link_partner_info(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_ports, 0x5a, "output written for a failed command");
	return 0;
}

/* More blocks than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_pbr_link_partner_info_too_many(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req) + 1];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *req = (void *)req_buf;
	uint8_t ret_buf[LINK_PARTNER_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * LINK_PARTNER_BLOCK_SZ] = {0};
	size_t i;
	int rc;

	req->num_ports = 1;
	req->port_id_list[0] = 3;

	rsp[0] = 2;
	link_partner_block(&rsp[4], 3);
	link_partner_block(&rsp[4 + LINK_PARTNER_BLOCK_SZ], 7);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x02, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_pbr_link_partner_info(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more blocks than requested not rejected");
	ASSERT_EQ(ret->num_ports, 0, "blocks reported to the caller");
	for (i = LINK_PARTNER_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Number of Ports larger than the blocks the response carries */
static int test_cmd_fmapi_get_pbr_link_partner_info_short(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req) + 2];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *req = (void *)req_buf;
	uint8_t ret_buf[LINK_PARTNER_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + LINK_PARTNER_BLOCK_SZ] = {0};
	int rc;

	req->num_ports = 2;
	req->port_id_list[0] = 3;
	req->port_id_list[1] = 7;

	rsp[0] = 2;
	link_partner_block(&rsp[4], 3);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x02, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_pbr_link_partner_info(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "blocks missing from the response not rejected");
	ASSERT_EQ(ret->num_ports, 0, "blocks reported to the caller");
	return 0;
}

#define PID_TARGET_SZ 8

/* A Get PID Target List result with room for @n targets */
#define PID_TARGET_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_pid_target_list_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_pid_target))

/* A Target List entry (Table 7-122) numbered @n, at @e */
static void pid_target_entry(uint8_t *e, uint8_t n, uint8_t type, uint16_t pid)
{
	write_le16(&e[0x00], 0x0100 + n);	/* Target ID */
	e[0x02] = type;						/* Target Type */
	e[0x03] = 0x10 + n;					/* Instance ID */
	e[0x04] = 0x20 + n;					/* VCS ID */
	e[0x05] = 0x30 + n;					/* Physical Port ID */
	write_le16(&e[0x06], pid);		/* PID */
}

/*
 * Get PID Target List (5703h): the request of Table 7-120, and the
 * response of Tables 7-121 and 7-122 decoded, with the reserved bits of
 * Target Type and PID cleared.
 */
static int test_cmd_fmapi_get_pid_target_list(void)
{
	struct cxlmi_cmd_fmapi_get_pid_target_list_req req = {0};
	uint8_t ret_buf[PID_TARGET_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_pid_target *t;
	uint8_t rsp[4 + 2 * PID_TARGET_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, rc;

	req.start_index = 0x0102;
	req.num_targets = 3;

	write_le16(&rsp[0], 0x0234);	/* Total Number of Targets */
	write_le16(&rsp[2], 2);		/* Number of Targets */
	pid_target_entry(&rsp[4], 0, 0xf9, 0xf123);	/* Host Edge Port */
	pid_target_entry(&rsp[4 + PID_TARGET_SZ], 1, 0x02, 0x0fff);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x03, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_pid_target_list(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x03, "command should be 0x03");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(payload[0], 0x02, "Start Index low byte");
	ASSERT_EQ(payload[1], 0x01, "Start Index high byte");
	ASSERT_EQ(payload[2], 0x03, "Number of Targets low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Targets high byte");

	ASSERT_EQ(sizeof(*t), PID_TARGET_SZ, "a target is 8 bytes");
	ASSERT_EQ(ret->total_num_targets, 0x0234, "Total Number of Targets mismatch");
	ASSERT_EQ(ret->num_targets, 2, "Number of Targets mismatch");
	for (n = 0; n < 2; n++) {
		t = &ret->target_list[n];
		ASSERT_EQ(t->target_id, 0x0100 + n, "Target ID mismatch");
		ASSERT_EQ(t->instance_id, 0x10 + n, "Instance ID mismatch");
		ASSERT_EQ(t->vcs_id, 0x20 + n, "VCS ID mismatch");
		ASSERT_EQ(t->phys_port_id, 0x30 + n, "Physical Port ID mismatch");
	}
	ASSERT_EQ(ret->target_list[0].target_type, 0x01,
		  "Target Type bits 7:3 must be cleared");
	ASSERT_EQ(ret->target_list[0].pid, 0x123, "PID bits 15:12 must be cleared");
	ASSERT_EQ(ret->target_list[1].target_type, 0x02, "Target Type mismatch");
	ASSERT_EQ(ret->target_list[1].pid, 0xfff, "an unassigned PID is FFFh");
	return 0;
}

/* Invalid Input, e.g. a Start Index past the list: nothing returned */
static int test_cmd_fmapi_get_pid_target_list_error(void)
{
	struct cxlmi_cmd_fmapi_get_pid_target_list_req req = {0};
	uint8_t ret_buf[PID_TARGET_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret = (void *)ret_buf;
	int rc;

	req.start_index = 0x100;
	req.num_targets = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x03, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_pid_target_list(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_targets, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More targets than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_pid_target_list_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_pid_target_list_req req = {0};
	uint8_t ret_buf[PID_TARGET_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * PID_TARGET_SZ] = {0};
	size_t i;
	int rc;

	req.num_targets = 1;

	write_le16(&rsp[0], 2);
	write_le16(&rsp[2], 2);
	pid_target_entry(&rsp[4], 0, 0x00, 0x001);
	pid_target_entry(&rsp[4 + PID_TARGET_SZ], 1, 0x00, 0x001);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x03, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_pid_target_list(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more targets than requested not rejected");
	ASSERT_EQ(ret->num_targets, 0, "targets reported to the caller");
	for (i = PID_TARGET_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Number of Targets larger than the entries the response carries */
static int test_cmd_fmapi_get_pid_target_list_short(void)
{
	struct cxlmi_cmd_fmapi_get_pid_target_list_req req = {0};
	uint8_t ret_buf[PID_TARGET_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + PID_TARGET_SZ] = {0};
	int rc;

	req.num_targets = 2;

	write_le16(&rsp[0], 2);
	write_le16(&rsp[2], 2);
	pid_target_entry(&rsp[4], 0, 0x00, 0x001);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x03, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_pid_target_list(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "targets missing from the response not rejected");
	ASSERT_EQ(ret->num_targets, 0, "targets reported to the caller");
	return 0;
}

/* A Configure PID Assignment request with room for @n entries */
#define PID_ASSIGN_REQ(req, n)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_configure_pid_assignment_req) + \
			  (n) * sizeof(struct cxlmi_cmd_fmapi_pid_assignment)] = {0}; \
	struct cxlmi_cmd_fmapi_configure_pid_assignment_req *req =	\
		(struct cxlmi_cmd_fmapi_configure_pid_assignment_req *)req##_buf

/*
 * Configure PID Assignment (5704h): the request of Tables 7-123 and 7-124,
 * PID before Target ID in each 5-byte entry, with the reserved bits of
 * Operation and of each PID, and byte 1h, sent as 0.
 */
static int test_cmd_fmapi_configure_pid_assignment(void)
{
	PID_ASSIGN_REQ(req, 2);
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req->operation = 0xf9;		/* Clear PID, reserved bits set */
	req->rsvd = 0xff;
	req->num_targets = 2;
	req->pid_assignment_list[0].pid = 0xf456;
	req->pid_assignment_list[0].target_id = 0x0789;
	req->pid_assignment_list[0].instance_id = 3;
	req->pid_assignment_list[1].pid = 0x0abc;
	req->pid_assignment_list[1].target_id = 0x0102;
	req->pid_assignment_list[1].instance_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_pid_assignment(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x04, "command should be 0x04");
	ASSERT_EQ(sizeof(req->pid_assignment_list[0]), 5, "an entry is 5 bytes");
	ASSERT_EQ(payload_size, 4 + 2 * 5, "request payload is 4 + 5 per target");
	ASSERT_EQ(payload[0], 0x01, "Operation bits 7:3 must be 0");
	ASSERT_EQ(payload[1], 0x00, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x02, "Number of Targets low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Targets high byte");
	ASSERT_EQ(payload[4], 0x56, "first PID low byte");
	ASSERT_EQ(payload[5], 0x04, "first PID bits 15:12 must be 0");
	ASSERT_EQ(payload[6], 0x89, "first Target ID low byte");
	ASSERT_EQ(payload[7], 0x07, "first Target ID high byte");
	ASSERT_EQ(payload[8], 0x03, "first Instance ID");
	ASSERT_EQ(payload[9], 0xbc, "second PID low byte");
	ASSERT_EQ(payload[10], 0x0a, "second PID high byte");
	ASSERT_EQ(payload[11], 0x02, "second Target ID low byte");
	ASSERT_EQ(payload[12], 0x01, "second Target ID high byte");
	ASSERT_EQ(payload[13], 0x00, "second Instance ID");
	return 0;
}

/* Invalid Input, e.g. a PID already assigned to another target */
static int test_cmd_fmapi_configure_pid_assignment_error(void)
{
	PID_ASSIGN_REQ(req, 1);
	int rc;

	req->operation = 0x00;
	req->num_targets = 1;
	req->pid_assignment_list[0].pid = 0x0010;
	req->pid_assignment_list[0].target_id = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x04, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_pid_assignment(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * A reserved Operation, 2h-7h, is sent as given, for the switch to answer;
 * bits 7:3 still go out as 0
 */
static int test_cmd_fmapi_configure_pid_assignment_reserved_op(void)
{
	PID_ASSIGN_REQ(req, 1);
	uint8_t payload[16];
	size_t payload_size;
	unsigned int sent;
	int op, rc;

	for (op = 2; op <= 7; op++) {
		req->operation = 0xf8 | op;
		req->num_targets = 1;
		req->pid_assignment_list[0].pid = 0x0010;
		payload_size = sizeof(payload);

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x57, 0x04, CXLMI_RET_INPUT,
					NULL, 0);
		rc = cxlmi_cmd_fmapi_configure_pid_assignment(test_ep, NULL, req);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "the switch's answer");
		ASSERT_EQ(sent, 1, "a reserved Operation sent");
		ASSERT_EQ(payload_size, 4 + 5, "the request");
		ASSERT_EQ(payload[0], op, "the Operation as given, bits 7:3 0");
	}
	return 0;
}

/*
 * Get PID Binding (5705h): the request of Table 7-125, and the 18h-byte
 * response of Table 7-126 decoded, with its unaligned 64-bit fields.
 */
static int test_cmd_fmapi_get_pid_binding(void)
{
	struct cxlmi_cmd_fmapi_get_pid_binding_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp ret;
	uint8_t rsp[0x18] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.target_vcs = 2;
	req.target_vppb = 5;

	write_le16(&rsp[0x00], 0xf0ab);	/* PID */
	rsp[0x02] = 0xff;				/* Reserved */
	rsp[0x03] = 0xff;
	write_le64(&rsp[0x04], 0x1122334455667788ULL);
	write_le16(&rsp[0x0c], 0x99aa);
	write_le64(&rsp[0x0e], 0x0102030405060708ULL);
	write_le16(&rsp[0x16], 0xbbcc);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x05, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_fmapi_get_pid_binding(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x05, "command should be 0x05");
	ASSERT_EQ(payload_size, 2, "request payload is 2 bytes");
	ASSERT_EQ(payload[0], 2, "Target VCS");
	ASSERT_EQ(payload[1], 5, "Target vPPB");

	ASSERT_EQ(ret.pid, 0x0ab, "PID bits 15:12 must be cleared");
	ASSERT_EQ(ret.rsvd[0], 0, "reserved bytes must be cleared");
	ASSERT_EQ(ret.rsvd[1], 0, "reserved bytes must be cleared");
	ASSERT_TRUE(ret.latency_entry_base_unit == 0x1122334455667788ULL,
		    "Latency Entry Base Unit mismatch");
	ASSERT_EQ(ret.latency_entry, 0x99aa, "Latency Entry mismatch");
	ASSERT_TRUE(ret.bw_entry_base_unit == 0x0102030405060708ULL,
		    "BW Entry Base Unit mismatch");
	ASSERT_EQ(ret.bw_entry, 0xbbcc, "BW Entry mismatch");
	return 0;
}

/* Busy: the return code is returned, nothing is decoded */
static int test_cmd_fmapi_get_pid_binding_error(void)
{
	struct cxlmi_cmd_fmapi_get_pid_binding_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp ret;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x05, CXLMI_RET_BUSY, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_pid_binding(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BUSY, "expected Busy");
	ASSERT_EQ(ret.pid, 0x5a5a, "output written for a failed command");
	return 0;
}

/* Run in the background: no payload, the caller's buffer untouched */
static int test_cmd_fmapi_get_pid_binding_background(void)
{
	struct cxlmi_cmd_fmapi_get_pid_binding_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp ret;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x05, CXLMI_RET_BACKGROUND,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_get_pid_binding(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BACKGROUND, "expected Background Command Started");
	ASSERT_EQ(ret.pid, 0x5a5a, "output written for a background command");
	ASSERT_EQ(ret.bw_entry, 0x5a5a, "output written for a background command");
	return 0;
}

/*
 * Configure PID Binding (5706h): the 1Ch-byte request of Table 7-127, with
 * the reserved bits of Operation and PID, and bytes 03h and 06h-07h, sent
 * as 0.
 */
static int test_cmd_fmapi_configure_pid_binding(void)
{
	struct cxlmi_cmd_fmapi_configure_pid_binding_req req;
	uint8_t payload[0x40];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.operation = 0xf8;		/* Bind, reserved bits set */
	req.target_vcs = 3;
	req.target_vppb = 7;
	req.pid = 0xf321;
	req.latency_entry_base_unit = 0x1122334455667788ULL;
	req.latency_entry = 0x99aa;
	req.bw_entry_base_unit = 0x0102030405060708ULL;
	req.bw_entry = 0xbbcc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_pid_binding(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x06, "command should be 0x06");
	ASSERT_EQ(payload_size, 0x1c, "request payload is 1Ch bytes");
	ASSERT_EQ(payload[0x00], 0x00, "Operation bits 7:3 must be 0");
	ASSERT_EQ(payload[0x01], 3, "Target VCS");
	ASSERT_EQ(payload[0x02], 7, "Target vPPB");
	ASSERT_EQ(payload[0x03], 0, "byte 03h must be 0");
	ASSERT_EQ(payload[0x04], 0x21, "PID low byte");
	ASSERT_EQ(payload[0x05], 0x03, "PID bits 15:12 must be 0");
	ASSERT_EQ(payload[0x06], 0, "byte 06h must be 0");
	ASSERT_EQ(payload[0x07], 0, "byte 07h must be 0");
	ASSERT_TRUE(read_le64(&payload[0x08]) == 0x1122334455667788ULL,
		    "Latency Entry Base Unit at 08h");
	ASSERT_EQ(read_le16(&payload[0x10]), 0x99aa,
		  "Latency Entry at 10h");
	ASSERT_TRUE(read_le64(&payload[0x12]) == 0x0102030405060708ULL,
		    "BW Entry Base Unit at 12h");
	ASSERT_EQ(read_le16(&payload[0x1a]), 0xbbcc,
		  "BW Entry at 1Ah");
	return 0;
}

/* Invalid Input, e.g. a vPPB that does not exist */
static int test_cmd_fmapi_configure_pid_binding_error(void)
{
	struct cxlmi_cmd_fmapi_configure_pid_binding_req req = {0};
	int rc;

	req.operation = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x06, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_pid_binding(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* Background Command Started is returned as is */
static int test_cmd_fmapi_configure_pid_binding_background(void)
{
	struct cxlmi_cmd_fmapi_configure_pid_binding_req req = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x06, CXLMI_RET_BACKGROUND,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_pid_binding(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BACKGROUND, "expected Background Command Started");
	return 0;
}

/*
 * A reserved Operation, 2h-7h, is sent as given, for the switch to answer;
 * bits 7:3 still go out as 0
 */
static int test_cmd_fmapi_configure_pid_binding_reserved_op(void)
{
	struct cxlmi_cmd_fmapi_configure_pid_binding_req req = {0};
	uint8_t payload[0x40];
	size_t payload_size;
	unsigned int sent;
	int op, rc;

	for (op = 2; op <= 7; op++) {
		req.operation = 0xf8 | op;
		payload_size = sizeof(payload);

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x57, 0x06, CXLMI_RET_INPUT,
					NULL, 0);
		rc = cxlmi_cmd_fmapi_configure_pid_binding(test_ep, NULL, &req);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "the switch's answer");
		ASSERT_EQ(sent, 1, "a reserved Operation sent");
		ASSERT_EQ(payload_size, 0x1c, "the request");
		ASSERT_EQ(payload[0], op, "the Operation as given, bits 7:3 0");
	}
	return 0;
}

#define TABLE_DESC_SZ 0x27

/* A Get Table Descriptors result with room for @n descriptors */
#define TABLE_DESC_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_table_descriptors_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_table_descriptor))

/* A table descriptor (Table 7-130) numbered @n, at @e */
static void table_desc_entry(uint8_t *e, uint8_t n, uint8_t type)
{
	int i;

	e[0x00] = type;						/* Table Type */
	write_le16(&e[0x01], 0x0a00 + n);	/* Table Index */
	for (i = 0; i < 0x20; i++)				/* Active Port Mask */
		e[0x03 + i] = (uint8_t)(n * 0x40 + i);
	memset(&e[0x23], 0xff, 4);				/* Reserved */
}

/*
 * Get Table Descriptors (5707h): the request of Table 7-128, Start Index
 * before the count, and the response of Tables 7-129 and 7-130 decoded,
 * with the reserved bits of Table Type and the reserved bytes cleared.
 */
static int test_cmd_fmapi_get_table_descriptors(void)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	uint8_t ret_buf[TABLE_DESC_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_table_descriptor *d;
	uint8_t rsp[4 + 2 * TABLE_DESC_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, i, rc;

	req.start_index = 0x0102;
	req.num_descriptors = 3;

	write_le16(&rsp[0], 0x0102);	/* Start Index */
	write_le16(&rsp[2], 2);		/* Number of Descriptors */
	table_desc_entry(&rsp[4], 0, 0xfd);		/* RGT, reserved bits set */
	table_desc_entry(&rsp[4 + TABLE_DESC_SZ], 1, 0x00);	/* DRT */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x07, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_table_descriptors(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x07, "command should be 0x07");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(payload[0], 0x02, "Start Index low byte");
	ASSERT_EQ(payload[1], 0x01, "Start Index high byte");
	ASSERT_EQ(payload[2], 0x03, "Number of Descriptors low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Descriptors high byte");

	ASSERT_EQ(sizeof(*d), TABLE_DESC_SZ, "a descriptor is 27h bytes");
	ASSERT_EQ(ret->start_index, 0x0102, "Start Index mismatch");
	ASSERT_EQ(ret->num_descriptors, 2, "Number of Descriptors mismatch");
	for (n = 0; n < 2; n++) {
		d = &ret->table_descriptors_list[n];
		ASSERT_EQ(d->table_index, 0x0a00 + n, "Table Index mismatch");
		for (i = 0; i < 0x20; i++)
			ASSERT_EQ(d->active_port_mask[i], n * 0x40 + i,
				  "Active Port Mask mismatch");
		for (i = 0; i < 4; i++)
			ASSERT_EQ(d->rsvd[i], 0, "reserved bytes must be cleared");
	}
	ASSERT_EQ(ret->table_descriptors_list[0].table_type, 0x01,
		  "Table Type bits 7:2 must be cleared");
	ASSERT_EQ(ret->table_descriptors_list[1].table_type, 0x00,
		  "Table Type mismatch");
	return 0;
}

/* Invalid Input, e.g. a Start Index past the list: nothing returned */
static int test_cmd_fmapi_get_table_descriptors_error(void)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	uint8_t ret_buf[TABLE_DESC_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret = (void *)ret_buf;
	int rc;

	req.start_index = 0x100;
	req.num_descriptors = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x07, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_table_descriptors(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_descriptors, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More descriptors than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_table_descriptors_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	uint8_t ret_buf[TABLE_DESC_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * TABLE_DESC_SZ] = {0};
	size_t i;
	int rc;

	req.num_descriptors = 1;

	write_le16(&rsp[2], 2);
	table_desc_entry(&rsp[4], 0, 0x00);
	table_desc_entry(&rsp[4 + TABLE_DESC_SZ], 1, 0x01);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x07, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_table_descriptors(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more descriptors than requested not rejected");
	ASSERT_EQ(ret->num_descriptors, 0, "descriptors reported to the caller");
	for (i = TABLE_DESC_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Number of Descriptors larger than the descriptors the response carries */
static int test_cmd_fmapi_get_table_descriptors_short(void)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	uint8_t ret_buf[TABLE_DESC_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + TABLE_DESC_SZ] = {0};
	int rc;

	req.num_descriptors = 2;

	write_le16(&rsp[2], 2);
	table_desc_entry(&rsp[4], 0, 0x00);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x07, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_table_descriptors(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "descriptors missing from the response not rejected");
	ASSERT_EQ(ret->num_descriptors, 0, "descriptors reported to the caller");
	return 0;
}

/* A Success response too short for the 4-byte Get Table Descriptors header */
static int test_cmd_fmapi_get_table_descriptors_no_header(void)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	uint8_t ret_buf[TABLE_DESC_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret = (void *)ret_buf;
	uint8_t rsp[2] = { 0x01, 0x02 };
	int rc;

	req.num_descriptors = 2;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x07, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_table_descriptors(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "response without a header not rejected");
	ASSERT_EQ(ret->num_descriptors, 0, "descriptors reported to the caller");
	return 0;
}

/*
 * 0xffff descriptors do not fit in one CCI message: no more are asked for
 * than do, (CCI_PAYLOAD_MAX - 4) / 27h.
 */
static int test_cmd_fmapi_get_table_descriptors_max(void)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	uint8_t ret_buf[TABLE_DESC_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret = (void *)ret_buf;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	req.num_descriptors = 0xffff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x07, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_table_descriptors(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(read_le16(&payload[2]),
		  (CCI_PAYLOAD_MAX - 4) / TABLE_DESC_SZ,
		  "Number of Descriptors not limited to one message");
	return 0;
}

#define DRT_ENTRY_SZ 2

/* A Get DRT result with room for @n entries */
#define DRT_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_drt_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_drt_entry))

/*
 * Get DRT (5708h): the request of Table 7-131, the count before Start
 * Entry, and the response of Tables 7-132 and 7-133 decoded, entries at
 * 8h, with the reserved bits of Entry Type and the reserved bytes cleared.
 */
static int test_cmd_fmapi_get_drt(void)
{
	struct cxlmi_cmd_fmapi_get_drt_req req = {0};
	uint8_t ret_buf[DRT_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[8 + 2 * DRT_ENTRY_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.drt_index = 5;
	req.rsvd = 0xff;
	req.num_entries = 3;
	req.start_entry = 0x0201;

	rsp[0] = 5;					/* DRT Index */
	rsp[1] = 0xff;					/* Reserved */
	write_le16(&rsp[2], 2);		/* Number of Entries */
	write_le16(&rsp[4], 0x0201);	/* Start Entry */
	rsp[6] = 7;					/* Associated RGT Index */
	rsp[7] = 0xff;					/* Reserved */
	rsp[8] = 0xfd;		/* Physical Port number, reserved bits set */
	rsp[9] = 0x11;
	rsp[10] = 0x02;		/* RGT index */
	rsp[11] = 0x22;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x08, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_drt(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x08, "command should be 0x08");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 5, "DRT Index");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x03, "Number of Entries low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Entries high byte");
	ASSERT_EQ(payload[4], 0x01, "Start Entry low byte");
	ASSERT_EQ(payload[5], 0x02, "Start Entry high byte");

	ASSERT_EQ(sizeof(ret->drt_entry_list[0]), DRT_ENTRY_SZ, "an entry is 2 bytes");
	ASSERT_EQ(ret->drt_index, 5, "DRT Index mismatch");
	ASSERT_EQ(ret->rsvd, 0, "byte 1h must be cleared");
	ASSERT_EQ(ret->num_entries, 2, "Number of Entries mismatch");
	ASSERT_EQ(ret->start_entry, 0x0201, "Start Entry mismatch");
	ASSERT_EQ(ret->rgt_index, 7, "Associated RGT Index mismatch");
	ASSERT_EQ(ret->rsvd2, 0, "byte 7h must be cleared");
	ASSERT_EQ(ret->drt_entry_list[0].entry_type, 0x01,
		  "Entry Type bits 7:2 must be cleared");
	ASSERT_EQ(ret->drt_entry_list[0].routing_target, 0x11, "Routing Target mismatch");
	ASSERT_EQ(ret->drt_entry_list[1].entry_type, 0x02, "Entry Type mismatch");
	ASSERT_EQ(ret->drt_entry_list[1].routing_target, 0x22, "Routing Target mismatch");
	return 0;
}

/* Invalid Input, e.g. a DRT Index that does not exist */
static int test_cmd_fmapi_get_drt_error(void)
{
	struct cxlmi_cmd_fmapi_get_drt_req req = {0};
	uint8_t ret_buf[DRT_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret = (void *)ret_buf;
	int rc;

	req.drt_index = 0xff;
	req.num_entries = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x08, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_drt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_entries, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More entries than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_drt_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_drt_req req = {0};
	uint8_t ret_buf[DRT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[8 + 2 * DRT_ENTRY_SZ] = {0};
	size_t i;
	int rc;

	req.num_entries = 1;

	write_le16(&rsp[2], 2);
	rsp[8] = 0x01;
	rsp[10] = 0x01;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x08, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_drt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested not rejected");
	ASSERT_EQ(ret->num_entries, 0, "entries reported to the caller");
	for (i = DRT_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Number of Entries larger than the entries the response carries */
static int test_cmd_fmapi_get_drt_short(void)
{
	struct cxlmi_cmd_fmapi_get_drt_req req = {0};
	uint8_t ret_buf[DRT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[8 + DRT_ENTRY_SZ] = {0};
	int rc;

	req.num_entries = 2;

	write_le16(&rsp[2], 2);
	rsp[8] = 0x01;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x08, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_drt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "entries missing from the response not rejected");
	ASSERT_EQ(ret->num_entries, 0, "entries reported to the caller");
	return 0;
}

/* A Success response too short for the 8-byte Get DRT header */
static int test_cmd_fmapi_get_drt_no_header(void)
{
	struct cxlmi_cmd_fmapi_get_drt_req req = {0};
	uint8_t ret_buf[DRT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[2] = { 0x01, 0x02 };
	int rc;

	req.num_entries = 2;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x08, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_drt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "response without a header not rejected");
	ASSERT_EQ(ret->num_entries, 0, "entries reported to the caller");
	return 0;
}

/* A Set DRT request with room for @n entries */
#define SET_DRT_REQ(req, n)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_set_drt_req) +	\
			  (n) * sizeof(struct cxlmi_cmd_fmapi_drt_entry)] = {0}; \
	struct cxlmi_cmd_fmapi_set_drt_req *req =			\
		(struct cxlmi_cmd_fmapi_set_drt_req *)req##_buf

/*
 * Set DRT (5709h): the request of Tables 7-134 and 7-133, entries at 6h,
 * with the reserved bits of Entry Type, and byte 1h, sent as 0.
 */
static int test_cmd_fmapi_set_drt(void)
{
	SET_DRT_REQ(req, 2);
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req->drt_index = 4;
	req->rsvd = 0xff;
	req->num_entries = 2;
	req->start_entry = 0x0304;
	req->drt_entry_list[0].entry_type = 0xfe;	/* RGT index, reserved bits set */
	req->drt_entry_list[0].routing_target = 0x09;
	req->drt_entry_list[1].entry_type = 0x00;	/* Invalid */
	req->drt_entry_list[1].routing_target = 0xff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x09, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_drt(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x09, "command should be 0x09");
	ASSERT_EQ(payload_size, 6 + 2 * DRT_ENTRY_SZ, "request payload is 6 + 2 per entry");
	ASSERT_EQ(payload[0], 4, "DRT Index");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x02, "Number of Entries low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Entries high byte");
	ASSERT_EQ(payload[4], 0x04, "Start Entry low byte");
	ASSERT_EQ(payload[5], 0x03, "Start Entry high byte");
	ASSERT_EQ(payload[6], 0x02, "first Entry Type bits 7:2 must be 0");
	ASSERT_EQ(payload[7], 0x09, "first Routing Target");
	ASSERT_EQ(payload[8], 0x00, "second Entry Type");
	ASSERT_EQ(payload[9], 0xff, "second Routing Target");
	return 0;
}

/* Invalid Input, e.g. a DRT Index that does not exist */
static int test_cmd_fmapi_set_drt_error(void)
{
	SET_DRT_REQ(req, 1);
	int rc;

	req->drt_index = 0xff;
	req->num_entries = 1;
	req->drt_entry_list[0].entry_type = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x09, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_drt(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * The reserved Entry Type, 3h, is sent as given, for the switch to
 * answer; bits 7:2 still go out as 0
 */
static int test_cmd_fmapi_set_drt_reserved_type(void)
{
	SET_DRT_REQ(req, 2);
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	unsigned int sent;
	int rc;

	req->num_entries = 2;
	req->drt_entry_list[0].entry_type = 0x01;
	req->drt_entry_list[1].entry_type = 0xff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x09, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_drt(test_ep, NULL, req);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "the switch's answer");
	ASSERT_EQ(sent, 1, "a reserved Entry Type sent");
	ASSERT_EQ(payload_size, 6 + 2 * 2, "the request");
	ASSERT_EQ(payload[6], 0x01, "entry 0 Entry Type");
	ASSERT_EQ(payload[8], 0x03, "entry 1 Entry Type as given, bits 7:2 0");
	return 0;
}

#define RGT_ENTRY_SZ 0x0c

/* A Get RGT result with room for @n entries */
#define RGT_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_rgt_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_rgt_entry))

/* An RGT entry (Table 7-137) numbered @n, at @e, reserved bits set */
static void rgt_entry(uint8_t *e, uint8_t n)
{
	int i;

	for (i = 0; i < 8; i++)			/* Egress Port[0..7] */
		e[i] = (uint8_t)(n * 0x10 + i);
	e[0x08] = 0xc0 | (n << 3) | 0x07;	/* Highest Primary n, Valid 7 */
	e[0x09] = 0xc0 | (n << 3) | 0x02;	/* Mix Setting n, ACA */
	e[0x0a] = 0xff;				/* Reserved */
	e[0x0b] = 0xff;
}

/*
 * Get RGT (570Ah): the request of Table 7-135, and the response of Tables
 * 7-136 and 7-137 decoded, entries at 6h, with the reserved bits and
 * bytes cleared.
 */
static int test_cmd_fmapi_get_rgt(void)
{
	struct cxlmi_cmd_fmapi_get_rgt_req req = {0};
	uint8_t ret_buf[RGT_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_rgt_entry *e;
	uint8_t rsp[6 + 2 * RGT_ENTRY_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, i, rc;

	req.rgt_index = 6;
	req.rsvd = 0xff;
	req.num_entries = 3;
	req.start_entry = 0x0405;

	rsp[0] = 6;					/* RGT Index */
	rsp[1] = 0xff;					/* Reserved */
	write_le16(&rsp[2], 2);		/* Number of Entries */
	write_le16(&rsp[4], 0x0405);	/* Start Entry */
	rgt_entry(&rsp[6], 1);
	rgt_entry(&rsp[6 + RGT_ENTRY_SZ], 2);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0a, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_rgt(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x0a, "command should be 0x0a");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 6, "RGT Index");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x03, "Number of Entries low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Entries high byte");
	ASSERT_EQ(payload[4], 0x05, "Start Entry low byte");
	ASSERT_EQ(payload[5], 0x04, "Start Entry high byte");

	ASSERT_EQ(sizeof(*e), RGT_ENTRY_SZ, "an entry is 0Ch bytes");
	ASSERT_EQ(ret->rgt_index, 6, "RGT Index mismatch");
	ASSERT_EQ(ret->rsvd, 0, "byte 1h must be cleared");
	ASSERT_EQ(ret->num_entries, 2, "Number of Entries mismatch");
	ASSERT_EQ(ret->start_entry, 0x0405, "Start Entry mismatch");
	for (n = 0; n < 2; n++) {
		e = &ret->rgt_entry_list[n];
		for (i = 0; i < 8; i++)
			ASSERT_EQ(e->egress_port[i], (n + 1) * 0x10 + i,
				  "Egress Port mismatch");
		ASSERT_EQ(e->highest_entry, ((n + 1) << 3) | 0x07,
			  "Highest Valid/Primary Entry, bits 7:6 cleared");
		ASSERT_EQ(e->dynamic_routing, ((n + 1) << 3) | 0x02,
			  "Dynamic Routing Mode/Mix Setting, bits 7:6 cleared");
		ASSERT_EQ(e->rsvd[0], 0, "byte Ah must be cleared");
		ASSERT_EQ(e->rsvd[1], 0, "byte Bh must be cleared");
	}
	return 0;
}

/* Invalid Input, e.g. an RGT Index that does not exist */
static int test_cmd_fmapi_get_rgt_error(void)
{
	struct cxlmi_cmd_fmapi_get_rgt_req req = {0};
	uint8_t ret_buf[RGT_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret = (void *)ret_buf;
	int rc;

	req.rgt_index = 0xff;
	req.num_entries = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0a, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_rgt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_entries, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More entries than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_rgt_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_rgt_req req = {0};
	uint8_t ret_buf[RGT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[6 + 2 * RGT_ENTRY_SZ] = {0};
	size_t i;
	int rc;

	req.num_entries = 1;

	write_le16(&rsp[2], 2);
	rgt_entry(&rsp[6], 0);
	rgt_entry(&rsp[6 + RGT_ENTRY_SZ], 1);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0a, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_rgt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested not rejected");
	ASSERT_EQ(ret->num_entries, 0, "entries reported to the caller");
	for (i = RGT_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Number of Entries larger than the entries the response carries */
static int test_cmd_fmapi_get_rgt_short(void)
{
	struct cxlmi_cmd_fmapi_get_rgt_req req = {0};
	uint8_t ret_buf[RGT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[6 + RGT_ENTRY_SZ] = {0};
	int rc;

	req.num_entries = 2;

	write_le16(&rsp[2], 2);
	rgt_entry(&rsp[6], 0);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0a, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_rgt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "entries missing from the response not rejected");
	ASSERT_EQ(ret->num_entries, 0, "entries reported to the caller");
	return 0;
}

/* A Success response too short for the 6-byte Get RGT header */
static int test_cmd_fmapi_get_rgt_no_header(void)
{
	struct cxlmi_cmd_fmapi_get_rgt_req req = {0};
	uint8_t ret_buf[RGT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret = (void *)ret_buf;
	uint8_t rsp[2] = { 0x01, 0x02 };
	int rc;

	req.num_entries = 2;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0a, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_rgt(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "response without a header not rejected");
	ASSERT_EQ(ret->num_entries, 0, "entries reported to the caller");
	return 0;
}

/* A Set RGT request with room for @n entries */
#define SET_RGT_REQ(req, n)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_set_rgt_req) +	\
			  (n) * sizeof(struct cxlmi_cmd_fmapi_rgt_entry)] = {0}; \
	struct cxlmi_cmd_fmapi_set_rgt_req *req =			\
		(struct cxlmi_cmd_fmapi_set_rgt_req *)req##_buf

/*
 * Set RGT (570Bh): the request of Tables 7-138 and 7-137, entries at 6h,
 * with the reserved bits and bytes sent as 0 and the Dynamic Routing Mode
 * as given.
 */
static int test_cmd_fmapi_set_rgt(void)
{
	SET_RGT_REQ(req, 2);
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, i, rc;

	req->rgt_index = 3;
	req->rsvd = 0xff;
	req->num_entries = 2;
	req->start_entry = 0x0607;
	for (n = 0; n < 2; n++) {
		for (i = 0; i < 8; i++)
			req->rgt_entry_list[n].egress_port[i] = n * 0x10 + i;
		req->rgt_entry_list[n].highest_entry = 0xc0 | (n << 3) | 0x05;
		req->rgt_entry_list[n].dynamic_routing = 0xc0 | (n << 3) | 0x04;
		req->rgt_entry_list[n].rsvd[0] = 0xff;
		req->rgt_entry_list[n].rsvd[1] = 0xff;
	}

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0b, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_rgt(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x0b, "command should be 0x0b");
	ASSERT_EQ(payload_size, 6 + 2 * RGT_ENTRY_SZ,
		  "request payload is 6 + 0Ch per entry");
	ASSERT_EQ(payload[0], 3, "RGT Index");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x02, "Number of Entries low byte");
	ASSERT_EQ(payload[3], 0x00, "Number of Entries high byte");
	ASSERT_EQ(payload[4], 0x07, "Start Entry low byte");
	ASSERT_EQ(payload[5], 0x06, "Start Entry high byte");
	for (n = 0; n < 2; n++) {
		uint8_t *e = &payload[6 + n * RGT_ENTRY_SZ];

		for (i = 0; i < 8; i++)
			ASSERT_EQ(e[i], n * 0x10 + i, "Egress Port");
		ASSERT_EQ(e[8], (n << 3) | 0x05, "byte 8h bits 7:6 must be 0");
		ASSERT_EQ(e[9], (n << 3) | 0x04, "byte 9h bits 7:6 must be 0");
		ASSERT_EQ(e[10], 0, "byte Ah must be 0");
		ASSERT_EQ(e[11], 0, "byte Bh must be 0");
	}
	return 0;
}

/* Invalid Input, e.g. an RGT Index that does not exist */
static int test_cmd_fmapi_set_rgt_error(void)
{
	SET_RGT_REQ(req, 1);
	int rc;

	req->rgt_index = 0xff;
	req->num_entries = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0b, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_rgt(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * Get LDST/IDT Capabilities (570Ch): the request of Table 7-139, and the
 * 1Ah-byte response of Table 7-140 decoded, with its unaligned fields and
 * the reserved bits of LDST Segment Size and Local PID cleared.
 */
static int test_cmd_fmapi_get_ldst_idt_caps(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp ret;
	uint8_t rsp[0x1a] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.vppb_instance = 2;

	rsp[0x00] = 2;						/* vPPB Instance */
	write_le16(&rsp[0x01], 0x0400);		/* Number of Segments */
	rsp[0x03] = 0xfb;					/* LDST Segment Size */
	write_le16(&rsp[0x04], 0x1234);		/* Number of IDT */
	write_le16(&rsp[0x06], 0x5678);		/* Number of CID Re-Routers */
	write_le16(&rsp[0x08], 0xf9ab);		/* Local PID */
	write_le64(&rsp[0x0a], 0x1122334455667788ULL);	/* Fabric Base */
	write_le64(&rsp[0x12], 0x99aabbccddeeff00ULL);	/* Fabric Limit */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0c, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_fmapi_get_ldst_idt_caps(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x0c, "command should be 0x0c");
	ASSERT_EQ(payload_size, 1, "request payload is 1 byte");
	ASSERT_EQ(payload[0], 2, "vPPB Instance");

	ASSERT_EQ(sizeof(ret), 0x1a, "response is 1Ah bytes");
	ASSERT_EQ(ret.vppb_instance, 2, "vPPB Instance mismatch");
	ASSERT_EQ(ret.num_segments, 0x0400, "Number of Segments mismatch");
	ASSERT_EQ(ret.ldst_segment_size, 0x03,
		  "LDST Segment Size bits 7:3 must be cleared");
	ASSERT_EQ(ret.num_idt, 0x1234, "Number of IDT mismatch");
	ASSERT_EQ(ret.num_cid_rerouters, 0x5678,
		  "Number of Completer ID-Based Re-Routers mismatch");
	ASSERT_EQ(ret.local_pid, 0x09ab, "Local PID bits 15:12 must be cleared");
	ASSERT_TRUE(ret.fabric_base == 0x1122334455667788ULL, "Fabric Base mismatch");
	ASSERT_TRUE(ret.fabric_limit == 0x99aabbccddeeff00ULL, "Fabric Limit mismatch");
	return 0;
}

/* Invalid Input, e.g. a vPPB Instance that does not exist */
static int test_cmd_fmapi_get_ldst_idt_caps_error(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp ret;
	int rc;

	req.vppb_instance = 0xff;
	memset(&ret, 0x5a, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0c, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_ldst_idt_caps(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret.num_segments, 0x5a5a, "output written for a failed command");
	return 0;
}

/*
 * Set LDST/IDT Configuration (570Dh): the 12h-byte request of Table 7-141,
 * with the reserved bits of LDST Segment Size sent as 0.
 */
static int test_cmd_fmapi_set_ldst_idt_config(void)
{
	struct cxlmi_cmd_fmapi_set_ldst_idt_config_req req;
	uint8_t payload[0x20];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.vppb_instance = 1;
	req.ldst_segment_size = 0xfd;
	req.fabric_base = 0x0000010000000000ULL;
	req.fabric_limit = 0x0000020000000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0d, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ldst_idt_config(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x0d, "command should be 0x0d");
	ASSERT_EQ(payload_size, 0x12, "request payload is 12h bytes");
	ASSERT_EQ(payload[0x00], 1, "vPPB Instance");
	ASSERT_EQ(payload[0x01], 0x05, "LDST Segment Size bits 7:3 must be 0");
	ASSERT_TRUE(read_le64(&payload[0x02]) == 0x0000010000000000ULL,
		    "FabricBase at 2h");
	ASSERT_TRUE(read_le64(&payload[0x0a]) == 0x0000020000000000ULL,
		    "FabricLimit at Ah");
	return 0;
}

/* Invalid Input, e.g. a FabricBase not aligned to the segment size */
static int test_cmd_fmapi_set_ldst_idt_config_error(void)
{
	struct cxlmi_cmd_fmapi_set_ldst_idt_config_req req = {0};
	int rc;

	req.fabric_base = 0x1000;
	req.fabric_limit = 0x2000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0d, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ldst_idt_config(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

#define LDST_SEG_ENTRY_SZ 8

/* A Get LDST Segment Entries result with room for @n entries */
#define LDST_SEG_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_ldst_segment_entry))

/* An LDST Segment Entry (Table 7-144) numbered @n, at @e, reserved bits set */
static void ldst_seg_entry(uint8_t *e, uint8_t n)
{
	e[0] = 0xfc | (n & 0x03);				/* Valid */
	e[1] = 0xf0 | ((n + 1) & 0x0f);				/* Intlv */
	e[2] = 0xf0 | ((n + 2) & 0x0f);				/* Gran */
	e[3] = 0xff;						/* Reserved */
	write_le16(&e[4], 0xf000 | (0x0100 * n + 0x23)); /* DPID/IX */
	e[6] = 0xff;						/* Reserved */
	e[7] = 0xff;
}

/*
 * Get LDST Segment Entries (570Eh): the request of Table 7-142, and the
 * response of Tables 7-143 and 7-144 decoded, entries at 4h, with the
 * reserved bits and bytes cleared.
 */
static int test_cmd_fmapi_get_ldst_segment_entries(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req req = {0};
	uint8_t ret_buf[LDST_SEG_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_ldst_segment_entry *s;
	uint8_t rsp[4 + 2 * LDST_SEG_ENTRY_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, rc;

	req.vppb_instance = 3;
	req.rsvd = 0xff;
	req.seg_count = 3;
	req.start_seg_index = 0x0201;

	write_le16(&rsp[0], 2);		/* Seg Count */
	write_le16(&rsp[2], 0x0201);	/* Starting Segment Index */
	ldst_seg_entry(&rsp[4], 0);
	ldst_seg_entry(&rsp[4 + LDST_SEG_ENTRY_SZ], 1);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0e, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_ldst_segment_entries(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x0e, "command should be 0x0e");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 3, "vPPB Instance");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x03, "Seg Count low byte");
	ASSERT_EQ(payload[3], 0x00, "Seg Count high byte");
	ASSERT_EQ(payload[4], 0x01, "Starting Segment Index low byte");
	ASSERT_EQ(payload[5], 0x02, "Starting Segment Index high byte");

	ASSERT_EQ(sizeof(*s), LDST_SEG_ENTRY_SZ, "an entry is 8 bytes");
	ASSERT_EQ(ret->seg_count, 2, "Seg Count mismatch");
	ASSERT_EQ(ret->start_seg_index, 0x0201, "Starting Segment Index mismatch");
	for (n = 0; n < 2; n++) {
		s = &ret->segment_list[n];
		ASSERT_EQ(s->valid, n & 0x03, "Valid bits 7:2 must be cleared");
		ASSERT_EQ(s->intlv, (n + 1) & 0x0f, "Intlv bits 7:4 must be cleared");
		ASSERT_EQ(s->gran, (n + 2) & 0x0f, "Gran bits 7:4 must be cleared");
		ASSERT_EQ(s->rsvd, 0, "byte 3h must be cleared");
		ASSERT_EQ(s->dpid_ix, 0x0100 * n + 0x23,
			  "DPID/IX bits 15:12 must be cleared");
		ASSERT_EQ(s->rsvd2[0], 0, "byte 6h must be cleared");
		ASSERT_EQ(s->rsvd2[1], 0, "byte 7h must be cleared");
	}
	return 0;
}

/* Invalid Input, e.g. a Starting Segment Index past the table */
static int test_cmd_fmapi_get_ldst_segment_entries_error(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req req = {0};
	uint8_t ret_buf[LDST_SEG_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret = (void *)ret_buf;
	int rc;

	req.seg_count = 1;
	req.start_seg_index = 0xffff;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0e, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_ldst_segment_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->seg_count, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More entries than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_ldst_segment_entries_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req req = {0};
	uint8_t ret_buf[LDST_SEG_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * LDST_SEG_ENTRY_SZ] = {0};
	size_t i;
	int rc;

	req.seg_count = 1;

	write_le16(&rsp[0], 2);
	ldst_seg_entry(&rsp[4], 0);
	ldst_seg_entry(&rsp[4 + LDST_SEG_ENTRY_SZ], 1);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0e, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ldst_segment_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested not rejected");
	ASSERT_EQ(ret->seg_count, 0, "entries reported to the caller");
	for (i = LDST_SEG_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Seg Count larger than the entries the response carries */
static int test_cmd_fmapi_get_ldst_segment_entries_short(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req req = {0};
	uint8_t ret_buf[LDST_SEG_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + LDST_SEG_ENTRY_SZ] = {0};
	int rc;

	req.seg_count = 2;

	write_le16(&rsp[0], 2);
	ldst_seg_entry(&rsp[4], 0);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0e, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ldst_segment_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "entries missing from the response not rejected");
	ASSERT_EQ(ret->seg_count, 0, "entries reported to the caller");
	return 0;
}

/* A Set LDST Segment Entries request with room for @n entries */
#define SET_LDST_SEG_REQ(req, n)					\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req) + \
			  (n) * sizeof(struct cxlmi_cmd_fmapi_ldst_segment_entry)] = {0}; \
	struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *req =	\
		(struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *)req##_buf

/*
 * Set LDST Segment Entries (570Fh): the request of Tables 7-145 and 7-144,
 * entries at 6h, with the reserved bits and bytes sent as 0.
 */
static int test_cmd_fmapi_set_ldst_segment_entries(void)
{
	SET_LDST_SEG_REQ(req, 2);
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, rc;

	req->vppb_instance = 1;
	req->rsvd = 0xff;
	req->seg_count = 2;
	req->start_seg_index = 0x0403;
	for (n = 0; n < 2; n++) {
		struct cxlmi_cmd_fmapi_ldst_segment_entry *s = &req->segment_list[n];

		s->valid = 0xfc | (n + 1);
		s->intlv = 0xf0 | (n + 3);
		s->gran = 0xf0 | (n + 5);
		s->rsvd = 0xff;
		s->dpid_ix = 0xf000 | (0x0100 * n + 0x45);
		s->rsvd2[0] = 0xff;
		s->rsvd2[1] = 0xff;
	}

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0f, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ldst_segment_entries(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x0f, "command should be 0x0f");
	ASSERT_EQ(payload_size, 6 + 2 * LDST_SEG_ENTRY_SZ,
		  "request payload is 6 + 8 per entry");
	ASSERT_EQ(payload[0], 1, "vPPB Instance");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x02, "Seg Count low byte");
	ASSERT_EQ(payload[3], 0x00, "Seg Count high byte");
	ASSERT_EQ(payload[4], 0x03, "Starting Segment Index low byte");
	ASSERT_EQ(payload[5], 0x04, "Starting Segment Index high byte");
	for (n = 0; n < 2; n++) {
		uint8_t *e = &payload[6 + n * LDST_SEG_ENTRY_SZ];

		ASSERT_EQ(e[0], n + 1, "Valid bits 7:2 must be 0");
		ASSERT_EQ(e[1], n + 3, "Intlv bits 7:4 must be 0");
		ASSERT_EQ(e[2], n + 5, "Gran bits 7:4 must be 0");
		ASSERT_EQ(e[3], 0, "byte 3h must be 0");
		ASSERT_EQ(e[4], 0x45, "DPID/IX low byte");
		ASSERT_EQ(e[5], n, "DPID/IX bits 15:12 must be 0");
		ASSERT_EQ(e[6], 0, "byte 6h must be 0");
		ASSERT_EQ(e[7], 0, "byte 7h must be 0");
	}
	return 0;
}

/* Invalid Input, e.g. a DPID whose access is not enabled in the LAV */
static int test_cmd_fmapi_set_ldst_segment_entries_error(void)
{
	SET_LDST_SEG_REQ(req, 1);
	int rc;

	req->seg_count = 1;
	req->segment_list[0].valid = 0x01;
	req->segment_list[0].dpid_ix = 0x0123;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x0f, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ldst_segment_entries(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* A Get LDST IDT DPID Entries result with room for @n entries */
#define LDST_IDT_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp) + \
	 (n) * sizeof(uint16_t))

/*
 * Get LDST IDT DPID Entries (5710h): the request of Table 7-146, and the
 * response of Table 7-147 decoded, DPIDs at 4h with bits 15:12 cleared.
 */
static int test_cmd_fmapi_get_ldst_idt_dpid_entries(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req req = {0};
	uint8_t ret_buf[LDST_IDT_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * 2] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.vppb_instance = 2;
	req.rsvd = 0xff;
	req.idt_entry_count = 3;
	req.start_idt_entry_index = 0x0605;

	write_le16(&rsp[0], 2);		/* LDST IDT Entry Count */
	write_le16(&rsp[2], 0x0605);	/* Starting Entry Index */
	write_le16(&rsp[4], 0xf123);	/* reserved bits set */
	write_le16(&rsp[6], 0x0abc);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x10, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x10, "command should be 0x10");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 2, "vPPB Instance");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x03, "LDST IDT Entry Count low byte");
	ASSERT_EQ(payload[3], 0x00, "LDST IDT Entry Count high byte");
	ASSERT_EQ(payload[4], 0x05, "Starting LDST IDT Entry Index low byte");
	ASSERT_EQ(payload[5], 0x06, "Starting LDST IDT Entry Index high byte");

	ASSERT_EQ(ret->idt_entry_count, 2, "LDST IDT Entry Count mismatch");
	ASSERT_EQ(ret->start_idt_entry_index, 0x0605,
		  "Starting LDST IDT Entry Index mismatch");
	ASSERT_EQ(ret->idt_dpid[0], 0x0123, "DPID bits 15:12 must be cleared");
	ASSERT_EQ(ret->idt_dpid[1], 0x0abc, "DPID mismatch");
	return 0;
}

/* Invalid Input, e.g. a Starting LDST IDT Entry Index past the table */
static int test_cmd_fmapi_get_ldst_idt_dpid_entries_error(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req req = {0};
	uint8_t ret_buf[LDST_IDT_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret = (void *)ret_buf;
	int rc;

	req.idt_entry_count = 1;
	req.start_idt_entry_index = 0xffff;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x10, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->idt_entry_count, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More entries than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_ldst_idt_dpid_entries_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req req = {0};
	uint8_t ret_buf[LDST_IDT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * 2] = {0};
	size_t i;
	int rc;

	req.idt_entry_count = 1;

	write_le16(&rsp[0], 2);
	write_le16(&rsp[4], 0x0001);
	write_le16(&rsp[6], 0x0002);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x10, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested not rejected");
	ASSERT_EQ(ret->idt_entry_count, 0, "entries reported to the caller");
	for (i = LDST_IDT_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* An LDST IDT Entry Count larger than the entries the response carries */
static int test_cmd_fmapi_get_ldst_idt_dpid_entries_short(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req req = {0};
	uint8_t ret_buf[LDST_IDT_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2] = {0};
	int rc;

	req.idt_entry_count = 2;

	write_le16(&rsp[0], 2);
	write_le16(&rsp[4], 0x0001);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x10, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "entries missing from the response not rejected");
	ASSERT_EQ(ret->idt_entry_count, 0, "entries reported to the caller");
	return 0;
}

/* A Set LDST IDT DPID Entries request with room for @n entries */
#define SET_LDST_IDT_REQ(req, n)					\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req) + \
			  (n) * sizeof(uint16_t)] = {0};			\
	struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *req =	\
		(struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *)req##_buf

/*
 * Set LDST IDT DPID Entries (5711h): the request of Table 7-148, the
 * reserved bytes at 6h and the DPIDs from 8h, bits 15:12 sent as 0.
 */
static int test_cmd_fmapi_set_ldst_idt_dpid_entries(void)
{
	SET_LDST_IDT_REQ(req, 2);
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req->vppb_instance = 4;
	req->rsvd = 0xff;
	req->idt_entry_count = 2;
	req->start_idt_entry_index = 0x0807;
	req->rsvd2[0] = 0xff;
	req->rsvd2[1] = 0xff;
	req->idt_dpid[0] = 0xf456;
	req->idt_dpid[1] = 0x0789;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x11, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x11, "command should be 0x11");
	ASSERT_EQ(sizeof(*req), 8, "request header is 8 bytes");
	ASSERT_EQ(payload_size, 8 + 2 * 2, "request payload is 8 + 2 per entry");
	ASSERT_EQ(payload[0], 4, "vPPB Instance");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x02, "LDST IDT Entry Count low byte");
	ASSERT_EQ(payload[3], 0x00, "LDST IDT Entry Count high byte");
	ASSERT_EQ(payload[4], 0x07, "Starting LDST IDT Entry Index low byte");
	ASSERT_EQ(payload[5], 0x08, "Starting LDST IDT Entry Index high byte");
	ASSERT_EQ(payload[6], 0, "byte 6h must be 0");
	ASSERT_EQ(payload[7], 0, "byte 7h must be 0");
	ASSERT_EQ(payload[8], 0x56, "first DPID low byte");
	ASSERT_EQ(payload[9], 0x04, "first DPID bits 15:12 must be 0");
	ASSERT_EQ(payload[10], 0x89, "second DPID low byte");
	ASSERT_EQ(payload[11], 0x07, "second DPID high byte");
	return 0;
}

/* Invalid Input, e.g. an entry past the IDT */
static int test_cmd_fmapi_set_ldst_idt_dpid_entries_error(void)
{
	SET_LDST_IDT_REQ(req, 1);
	int rc;

	req->idt_entry_count = 1;
	req->start_idt_entry_index = 0xffff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x11, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

#define CID_REROUTER_ENTRY_SZ 5

/* A Get Completer ID-Based Re-Router Entries result with room for @n entries */
#define CID_REROUTER_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_cid_rerouter_entry))

/* A Completer ID-Based Re-Router Entry (Table 7-151) numbered @n, at @e */
static void cid_rerouter_entry(uint8_t *e, uint8_t n)
{
	/* reserved bits 15:13 set, Enable PCIe Segment for odd entries */
	write_le16(&e[0], 0xe000 | ((n & 1) << 12) | (0x0100 * n + 0x67));
	e[2] = 0x10 + n;		/* Requester PCIe Segment */
	e[3] = 0x20 + n;		/* Requester Bus Number */
	e[4] = (uint8_t)((n + 3) << 3 | (n + 1));	/* Device, Function */
}

/*
 * Get Completer ID-Based Re-Router Entries (5712h): the request of Table
 * 7-149, and the response of Tables 7-150 and 7-151 decoded, 5-byte
 * entries at 4h, with Enable PCIe Segment kept and bits 15:13 cleared.
 */
static int test_cmd_fmapi_get_cid_rerouter_entries(void)
{
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req req = {0};
	uint8_t ret_buf[CID_REROUTER_RET_SZ(3)];
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry *e;
	uint8_t rsp[4 + 2 * CID_REROUTER_ENTRY_SZ] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, rc;

	req.vppb_instance = 5;
	req.rsvd = 0xff;
	req.entry_count = 3;
	req.start_entry_index = 0x0a09;

	write_le16(&rsp[0], 2);		/* Entry Count */
	write_le16(&rsp[2], 0x0a09);	/* Starting Entry Index */
	cid_rerouter_entry(&rsp[4], 0);
	cid_rerouter_entry(&rsp[4 + CID_REROUTER_ENTRY_SZ], 1);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x12, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_cid_rerouter_entries(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x12, "command should be 0x12");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 5, "vPPB Instance");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x03, "Entry Count low byte");
	ASSERT_EQ(payload[3], 0x00, "Entry Count high byte");
	ASSERT_EQ(payload[4], 0x09, "Starting Entry Index low byte");
	ASSERT_EQ(payload[5], 0x0a, "Starting Entry Index high byte");

	ASSERT_EQ(sizeof(*e), CID_REROUTER_ENTRY_SZ, "an entry is 5 bytes");
	ASSERT_EQ(ret->entry_count, 2, "Entry Count mismatch");
	ASSERT_EQ(ret->start_entry_index, 0x0a09, "Starting Entry Index mismatch");
	for (n = 0; n < 2; n++) {
		e = &ret->entry_list[n];
		ASSERT_EQ(e->dpid, ((n & 1) << 12) | (0x0100 * n + 0x67),
			  "DPID bits 15:13 must be cleared, bit 12 kept");
		ASSERT_EQ(e->requester_segment, 0x10 + n, "Requester PCIe Segment");
		ASSERT_EQ(e->requester_bus, 0x20 + n, "Requester Bus Number");
		ASSERT_EQ(e->requester_devfn, (n + 3) << 3 | (n + 1),
			  "Requester Device and Function Numbers");
	}
	return 0;
}

/* Invalid Input, e.g. a Starting Entry Index past the table */
static int test_cmd_fmapi_get_cid_rerouter_entries_error(void)
{
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req req = {0};
	uint8_t ret_buf[CID_REROUTER_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret = (void *)ret_buf;
	int rc;

	req.entry_count = 1;
	req.start_entry_index = 0xffff;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x12, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_cid_rerouter_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->entry_count, 0x5a5a, "output written for a failed command");
	return 0;
}

/* More entries than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_cid_rerouter_entries_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req req = {0};
	uint8_t ret_buf[CID_REROUTER_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 2 * CID_REROUTER_ENTRY_SZ] = {0};
	size_t i;
	int rc;

	req.entry_count = 1;

	write_le16(&rsp[0], 2);
	cid_rerouter_entry(&rsp[4], 0);
	cid_rerouter_entry(&rsp[4 + CID_REROUTER_ENTRY_SZ], 1);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x12, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_cid_rerouter_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested not rejected");
	ASSERT_EQ(ret->entry_count, 0, "entries reported to the caller");
	for (i = CID_REROUTER_RET_SZ(1); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* An Entry Count larger than the entries the response carries */
static int test_cmd_fmapi_get_cid_rerouter_entries_short(void)
{
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req req = {0};
	uint8_t ret_buf[CID_REROUTER_RET_SZ(2)];
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + CID_REROUTER_ENTRY_SZ] = {0};
	int rc;

	req.entry_count = 2;

	write_le16(&rsp[0], 2);
	cid_rerouter_entry(&rsp[4], 0);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x12, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_cid_rerouter_entries(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "entries missing from the response not rejected");
	ASSERT_EQ(ret->entry_count, 0, "entries reported to the caller");
	return 0;
}

/* A Set Completer ID-Based Re-Router Entries request with room for @n entries */
#define SET_CID_REROUTER_REQ(req, n)					\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req) + \
			  (n) * sizeof(struct cxlmi_cmd_fmapi_cid_rerouter_entry)] = {0}; \
	struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *req =	\
		(struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *)req##_buf

/*
 * Set Completer ID-Based Re-Router Entries (5713h): the request of Tables
 * 7-152 and 7-151, 5-byte entries at 6h, with DPID bits 15:13 sent as 0
 * and Enable PCIe Segment kept.
 */
static int test_cmd_fmapi_set_cid_rerouter_entries(void)
{
	SET_CID_REROUTER_REQ(req, 2);
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int n, rc;

	req->vppb_instance = 6;
	req->rsvd = 0xff;
	req->entry_count = 2;
	req->start_entry_index = 0x0c0b;
	for (n = 0; n < 2; n++) {
		struct cxlmi_cmd_fmapi_cid_rerouter_entry *e = &req->entry_list[n];

		e->dpid = 0xe000 | ((n & 1) << 12) | (0x0100 * n + 0x89);
		e->requester_segment = 0x30 + n;
		e->requester_bus = 0x40 + n;
		e->requester_devfn = (uint8_t)((n + 7) << 3 | (n + 2));
	}

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x13, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_cid_rerouter_entries(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x13, "command should be 0x13");
	ASSERT_EQ(payload_size, 6 + 2 * CID_REROUTER_ENTRY_SZ,
		  "request payload is 6 + 5 per entry");
	ASSERT_EQ(payload[0], 6, "vPPB Instance");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0x02, "Entry Count low byte");
	ASSERT_EQ(payload[3], 0x00, "Entry Count high byte");
	ASSERT_EQ(payload[4], 0x0b, "Starting Entry Index low byte");
	ASSERT_EQ(payload[5], 0x0c, "Starting Entry Index high byte");
	for (n = 0; n < 2; n++) {
		uint8_t *e = &payload[6 + n * CID_REROUTER_ENTRY_SZ];

		ASSERT_EQ(e[0], 0x89, "DPID low byte");
		ASSERT_EQ(e[1], ((n & 1) << 4) | n,
			  "DPID bits 15:13 must be 0, bit 12 kept");
		ASSERT_EQ(e[2], 0x30 + n, "Requester PCIe Segment");
		ASSERT_EQ(e[3], 0x40 + n, "Requester Bus Number");
		ASSERT_EQ(e[4], (n + 7) << 3 | (n + 2),
			  "Requester Device and Function Numbers");
	}
	return 0;
}

/* Invalid Input, e.g. a DPID whose access is not enabled in the LAV */
static int test_cmd_fmapi_set_cid_rerouter_entries_error(void)
{
	SET_CID_REROUTER_REQ(req, 1);
	int rc;

	req->entry_count = 1;
	req->entry_list[0].dpid = 0x0123;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x13, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_cid_rerouter_entries(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* A Get (VCS) LDST Access Vector result with room for @n bytes */
#define LAV_RET_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp) + (n))

/*
 * Get LDST Access Vector (5714h): the 8-byte request of Table 7-153, and
 * the response of Table 7-154 decoded, the Vector Data at 4h.
 */
static int test_cmd_fmapi_get_ldst_access_vector(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(8)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 6] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	req.start_byte = 0x01020304;
	req.num_bytes = 8;

	write_le32(&rsp[0], 6);		/* Number of Bytes */
	for (i = 0; i < 6; i++)
		rsp[4 + i] = 0xa0 + i;			/* Vector Data */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x14, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_ldst_access_vector(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x14, "command should be 0x14");
	ASSERT_EQ(payload_size, 8, "request payload is 8 bytes");
	ASSERT_EQ(read_le32(&payload[0]), 0x01020304,
		  "Start Byte at 0h");
	ASSERT_EQ(read_le32(&payload[4]), 8,
		  "Number of Bytes at 4h");

	ASSERT_EQ(ret->num_bytes, 6, "Number of Bytes mismatch");
	for (i = 0; i < 6; i++)
		ASSERT_EQ(ret->vector_data[i], 0xa0 + i, "Vector Data mismatch");
	ASSERT_EQ(ret->vector_data[6], 0x5a, "wrote past the bytes returned");
	return 0;
}

/* Invalid Input: the byte range exceeds the vector */
static int test_cmd_fmapi_get_ldst_access_vector_error(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	int rc;

	req.start_byte = 0x200;
	req.num_bytes = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x14, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_ldst_access_vector(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_bytes, 0x5a5a5a5a, "output written for a failed command");
	return 0;
}

/* More bytes than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_ldst_access_vector_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(8)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 8];
	size_t i;
	int rc;

	req.num_bytes = 4;

	memset(rsp, 0xff, sizeof(rsp));
	write_le32(&rsp[0], 8);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x14, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ldst_access_vector(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more bytes than requested not rejected");
	ASSERT_EQ(ret->num_bytes, 0, "bytes reported to the caller");
	for (i = LAV_RET_SZ(4); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/* A Number of Bytes larger than the Vector Data the response carries */
static int test_cmd_fmapi_get_ldst_access_vector_short(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(8)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 4] = {0};
	int rc;

	req.num_bytes = 8;

	write_le32(&rsp[0], 8);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x14, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ldst_access_vector(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "bytes missing from the response not rejected");
	ASSERT_EQ(ret->num_bytes, 0, "bytes reported to the caller");
	return 0;
}

/*
 * 0xffffffff bytes do not fit in one CCI message: no more are asked for
 * than do, CCI_PAYLOAD_MAX - 4.
 */
static int test_cmd_fmapi_get_ldst_access_vector_max(void)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	req.num_bytes = 0xffffffff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x14, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_ldst_access_vector(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(payload_size, 8, "request payload is 8 bytes");
	ASSERT_EQ(read_le32(&payload[4]), CCI_PAYLOAD_MAX - 4,
		  "Number of Bytes not limited to one message");
	return 0;
}

/*
 * Get VCS LDST Access Vector (5715h): the 0Ch-byte request of Table 7-156,
 * reserved bytes 1h-3h sent as 0, and the response of Table 7-154 decoded.
 */
static int test_cmd_fmapi_get_vcs_ldst_access_vector(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req req;
	uint8_t ret_buf[LAV_RET_SZ(4)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 4] = {0}, payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	memset(&req, 0xff, sizeof(req));
	req.vcs_id = 7;
	req.start_byte = 0x1f0;
	req.num_bytes = 4;

	write_le32(&rsp[0], 4);
	for (i = 0; i < 4; i++)
		rsp[4 + i] = 0xc0 + i;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x15, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x15, "command should be 0x15");
	ASSERT_EQ(payload_size, 0x0c, "request payload is 0Ch bytes");
	ASSERT_EQ(payload[0], 7, "VCS ID");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0, "byte 2h must be 0");
	ASSERT_EQ(payload[3], 0, "byte 3h must be 0");
	ASSERT_EQ(read_le32(&payload[4]), 0x1f0, "Start Byte at 4h");
	ASSERT_EQ(read_le32(&payload[8]), 4, "Number of Bytes at 8h");

	ASSERT_EQ(ret->num_bytes, 4, "Number of Bytes mismatch");
	for (i = 0; i < 4; i++)
		ASSERT_EQ(ret->vector_data[i], 0xc0 + i, "Vector Data mismatch");
	return 0;
}

/* Invalid Input, e.g. a VCS ID that does not exist */
static int test_cmd_fmapi_get_vcs_ldst_access_vector_error(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(1)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	int rc;

	req.vcs_id = 0xff;
	req.num_bytes = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x15, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret->num_bytes, 0x5a5a5a5a, "output written for a failed command");
	return 0;
}

/* More bytes than requested are refused, the caller's buffer untouched */
static int test_cmd_fmapi_get_vcs_ldst_access_vector_too_many(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req req = {0};
	uint8_t ret_buf[LAV_RET_SZ(8)];
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret = (void *)ret_buf;
	uint8_t rsp[4 + 8];
	size_t i;
	int rc;

	req.num_bytes = 2;

	memset(rsp, 0xff, sizeof(rsp));
	write_le32(&rsp[0], 8);
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x15, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more bytes than requested not rejected");
	ASSERT_EQ(ret->num_bytes, 0, "bytes reported to the caller");
	for (i = LAV_RET_SZ(2); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the caller's buffer");
	return 0;
}

/*
 * Configure VCS LDST Access (5716h): the 4-byte request of Table 7-157,
 * PID in bits 11:0 and Operation in bits 14:12, reserved bits and bytes
 * sent as 0.
 */
static int test_cmd_fmapi_configure_vcs_ldst_access(void)
{
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req req;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.vcs_id = 3;
	req.rsvd = 0xff;
	req.pid_operation = 0x8000 | (1 << 12) | 0x0abc;	/* Disable */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x16, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_vcs_ldst_access(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x57, "command set should be 0x57");
	ASSERT_EQ(cmd, 0x16, "command should be 0x16");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(payload[0], 3, "VCS ID");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 0xbc, "PID low byte");
	ASSERT_EQ(payload[3], 0x1a, "Operation in bits 14:12, bit 15 must be 0");
	return 0;
}

/* Invalid Input, e.g. a VCS ID that does not exist */
static int test_cmd_fmapi_configure_vcs_ldst_access_error(void)
{
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req req = {0};
	int rc;

	req.vcs_id = 0xff;
	req.pid_operation = 0x0001;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x57, 0x16, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_vcs_ldst_access(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * A reserved Operation, 010b-111b, is sent as given, for the switch to
 * answer; bit 15 still goes out as 0
 */
static int test_cmd_fmapi_configure_vcs_ldst_access_reserved_op(void)
{
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req req = {0};
	uint8_t payload[16];
	size_t payload_size;
	unsigned int sent;
	int op, rc;

	for (op = 2; op <= 7; op++) {
		req.pid_operation = 0x8000 | (op << 12) | 0x0001;
		payload_size = sizeof(payload);

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x57, 0x16, CXLMI_RET_INPUT,
					NULL, 0);
		rc = cxlmi_cmd_fmapi_configure_vcs_ldst_access(test_ep, NULL,
							       &req);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "the switch's answer");
		ASSERT_EQ(sent, 1, "a reserved Operation sent");
		ASSERT_EQ(payload_size, 4, "the request");
		ASSERT_EQ(read_le16(&payload[2]), (op << 12) | 0x0001,
			  "PID and the Operation as given, bit 15 0");
	}
	return 0;
}

/*
 * Security Receive (4601h), CXL r4.0 Table 8-342: the output payload is
 * Data of "Varies" length, and Table 8-341 gives the device no allocation
 * length. For Security Protocol 00h, a device that supports 3 protocols
 * sends 6 reserved bytes, a 2 byte length and 3 protocol IDs: 11 bytes.
 */
static const uint8_t secrecv_pl[] = {
	0, 0, 0, 0, 0, 0, 0, 3, 0x00, 0xea, 0xef
};

/*
 * Receive the reply @pl (@pl_len bytes, returned with @rc) into a buffer
 * of @room bytes, inside a larger one of 0xaa, with @strict as the mock's
 * MCTP checks. *@size_out and *@sent are what the call leaves.
 */
static int secrecv_run(uint8_t proto, const void *pl, size_t pl_len,
		       uint16_t rc_dev, bool strict, uint8_t *buf, size_t room,
		       size_t *size_out, unsigned int *sent)
{
	struct cxlmi_cmd_memdev_security_receive_req req = {
		.security_protocol = proto,
	};
	size_t size = room;
	int rc;

	if (setup())
		return -2;
	cxlmi_mock_set_strict(test_ep, strict);
	cxlmi_mock_set_response(test_ep, 0x46, 0x01, rc_dev, (void *)pl,
				pl_len);
	rc = cxlmi_cmd_memdev_security_receive(test_ep, NULL, &req, buf,
					       &size);
	cxlmi_mock_get_stats(test_ep, sent, NULL);
	teardown();
	*size_out = size;
	return rc;
}

static bool all_bytes(const uint8_t *p, size_t n, uint8_t v)
{
	while (n--)
		if (*p++ != v)
			return false;
	return true;
}

/* A reply shorter than the buffer: its length, its bytes, and 0 past them */
static int test_cmd_memdev_security_receive(void)
{
	uint8_t buf[512];
	unsigned int sent;
	size_t size;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		memset(buf, 0xaa, sizeof(buf));
		rc = secrecv_run(0x00, secrecv_pl, sizeof(secrecv_pl),
				 CXLMI_RET_SUCCESS, strict, buf, 264, &size, &sent);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(size, sizeof(secrecv_pl), "length returned");
		ASSERT_TRUE(!memcmp(buf, secrecv_pl, sizeof(secrecv_pl)),
			    "Data copied");
		ASSERT_TRUE(all_bytes(buf + sizeof(secrecv_pl),
				      264 - sizeof(secrecv_pl), 0),
			    "bytes past the reply set to 0");
		ASSERT_TRUE(all_bytes(buf + 264, sizeof(buf) - 264, 0xaa),
			    "nothing written past the buffer");
	}
	return 0;
}

/* A reply that exactly fills the buffer */
static int test_cmd_memdev_security_receive_exact(void)
{
	uint8_t buf[64];
	unsigned int sent;
	size_t size;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		memset(buf, 0xaa, sizeof(buf));
		rc = secrecv_run(0x00, secrecv_pl, sizeof(secrecv_pl),
				 CXLMI_RET_SUCCESS, strict, buf,
				 sizeof(secrecv_pl), &size, &sent);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(size, sizeof(secrecv_pl), "length returned");
		ASSERT_TRUE(!memcmp(buf, secrecv_pl, sizeof(secrecv_pl)),
			    "Data copied");
		ASSERT_TRUE(all_bytes(buf + sizeof(secrecv_pl),
				      sizeof(buf) - sizeof(secrecv_pl), 0xaa),
			    "nothing written past the buffer");
	}
	return 0;
}

/*
 * A reply longer than the buffer fails with -EOVERFLOW, strict (as MCTP
 * sees its length) or not (as the ioctl copies one byte more than the
 * buffer holds), by one byte or by many: it is well formed, but there is
 * no room for it. Nothing is written to the buffer, and the size is not
 * changed.
 */
static int test_cmd_memdev_security_receive_too_long(void)
{
	static uint8_t big[300];
	const size_t rooms[] = { sizeof(secrecv_pl) - 1, 1, 0 };
	unsigned int sent;
	uint8_t buf[512];
	size_t size, r;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		for (r = 0; r < sizeof(rooms) / sizeof(rooms[0]); r++) {
			memset(buf, 0xaa, sizeof(buf));
			rc = secrecv_run(0x00, secrecv_pl, sizeof(secrecv_pl),
					 CXLMI_RET_SUCCESS, strict,
					 rooms[r] ? buf : NULL, rooms[r],
					 &size, &sent);
			ASSERT_EQ(rc, -EOVERFLOW,
				  "a reply longer than the buffer fails");
			ASSERT_EQ(size, rooms[r], "size not changed on failure");
			ASSERT_TRUE(all_bytes(buf, sizeof(buf), 0xaa),
				    "buffer not written on failure");
		}
		/* the old fixed 264 bytes are not a limit: 300 fit in 512 */
		memset(big, 0x5a, sizeof(big));
		rc = secrecv_run(0x00, big, sizeof(big), CXLMI_RET_SUCCESS,
				 strict, buf, sizeof(buf), &size, &sent);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "300 byte reply, 512 of room");
		ASSERT_EQ(size, sizeof(big), "length returned");
		/* but not in 264 */
		rc = secrecv_run(0x00, big, sizeof(big), CXLMI_RET_SUCCESS,
				 strict, buf, 264, &size, &sent);
		ASSERT_EQ(rc, -EOVERFLOW, "300 byte reply, 264 of room");
		ASSERT_EQ(size, 264, "size not changed on failure");
	}
	return 0;
}

/*
 * Security Receive is a passthrough (CXL r4.0 8.2.10.9.7): any Security
 * Protocol is sent as given, and its Data returned as is.
 */
static int test_cmd_memdev_security_receive_protocols(void)
{
	const uint8_t protos[] = { 0x00, 0x01, 0xea, 0xec, 0xef, 0xff };
	struct cxlmi_cmd_memdev_security_receive_req req = { 0 };
	uint8_t buf[64], payload[16];
	size_t i, size, payload_size;
	int rc;

	for (i = 0; i < sizeof(protos); i++) {
		req.security_protocol = protos[i];
		req.sp_specific = 0x1234;
		size = sizeof(buf);
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x46, 0x01, CXLMI_RET_SUCCESS,
					(void *)secrecv_pl, sizeof(secrecv_pl));
		rc = cxlmi_cmd_memdev_security_receive(test_ep, NULL, &req,
						       buf, &size);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "protocol passed through");
		ASSERT_EQ(size, sizeof(secrecv_pl), "length returned");
		ASSERT_EQ(payload_size, 8, "payload size");
		ASSERT_EQ(payload[0], protos[i], "Security Protocol sent");
		ASSERT_EQ(payload[1], 0x34, "SP Specific[7:0]");
		ASSERT_EQ(payload[2], 0x12, "SP Specific[15:8]");
	}
	return 0;
}

/* An empty reply: 0 bytes, with or without a buffer */
static int test_cmd_memdev_security_receive_empty(void)
{
	unsigned int sent;
	uint8_t buf[16];
	size_t size;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		rc = secrecv_run(0x00, NULL, 0, CXLMI_RET_SUCCESS, strict,
				 NULL, 0, &size, &sent);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "empty reply, no buffer");
		ASSERT_EQ(size, 0, "length returned");

		memset(buf, 0xaa, sizeof(buf));
		rc = secrecv_run(0x00, NULL, 0, CXLMI_RET_SUCCESS, strict,
				 buf, sizeof(buf), &size, &sent);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "empty reply, a buffer");
		ASSERT_EQ(size, 0, "length returned");
		ASSERT_TRUE(all_bytes(buf, sizeof(buf), 0), "buffer set to 0");
	}
	return 0;
}

/* A CXL return code: returned, with the buffer and its size as they were */
static int test_cmd_memdev_security_receive_retcode(void)
{
	unsigned int sent;
	uint8_t buf[32];
	size_t size;
	int rc;

	memset(buf, 0xaa, sizeof(buf));
	rc = secrecv_run(0x00, NULL, 0, CXLMI_RET_UNSUPPORTED, true, buf,
			 sizeof(buf), &size, &sent);
	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "return code");
	ASSERT_EQ(size, sizeof(buf), "size not changed");
	ASSERT_TRUE(all_bytes(buf, sizeof(buf), 0xaa), "buffer not written");
	return 0;
}

/* Arguments that do not fit together: EINVAL, and nothing is sent */
static int test_cmd_memdev_security_receive_einval(void)
{
	struct cxlmi_cmd_memdev_security_receive_req req = { 0 };
	const struct {
		bool in, ret, size;
		size_t sz;
		const char *what;
	} c[] = {
		{ false, true, true, 16, "NULL in" },
		{ true, true, false, 0, "NULL ret_size" },
		{ true, false, true, 16, "NULL ret, nonzero size" },
		{ true, true, true, 0, "a buffer of 0 bytes" },
		/* CXL r4.0 Table 7-16: Message Payload Length is 21 bits */
		{ true, true, true, 0x200000, "larger than a CCI payload" },
		{ true, true, true, SIZE_MAX, "SIZE_MAX" },
	};
	unsigned int sent;
	uint8_t buf[16];
	size_t i, size;
	int rc;

	for (i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
		size = c[i].sz;
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x46, 0x01, CXLMI_RET_SUCCESS,
					NULL, 0);
		rc = cxlmi_cmd_memdev_security_receive(test_ep, NULL,
					c[i].in ? &req : NULL,
					c[i].ret ? buf : NULL,
					c[i].size ? &size : NULL);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		teardown();
		if (rc != -EINVAL || sent || size != c[i].sz) {
			fprintf(stderr, "\n    %s: rc=%d sent=%u\n",
				c[i].what, rc, sent);
			return 1;
		}
	}
	return 0;
}

/* The largest Data a CCI message carries, 2^21 - 1 bytes (Table 7-16) */
static int test_cmd_memdev_security_receive_max(void)
{
	const size_t max = 0x1fffff;
	unsigned int sent;
	uint8_t *buf;
	size_t size;
	int rc, strict;

	buf = malloc(max);
	ASSERT_TRUE(buf != NULL, "malloc");
	for (strict = 0; strict <= 1; strict++) {
		rc = secrecv_run(0x00, secrecv_pl, sizeof(secrecv_pl),
				 CXLMI_RET_SUCCESS, strict, buf, max, &size, &sent);
		if (rc != CXLMI_RET_SUCCESS || size != sizeof(secrecv_pl) ||
		    memcmp(buf, secrecv_pl, sizeof(secrecv_pl))) {
			free(buf);
			ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "largest buffer");
			ASSERT_EQ(size, sizeof(secrecv_pl), "length returned");
			ASSERT_TRUE(false, "Data copied");
		}
	}
	free(buf);
	return 0;
}

static int test_cmd_vendor_specific(void)
{
	uint8_t in_data[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
	uint8_t out_data[16] = {0};
	uint8_t expected[16] = {0xAA, 0xBB, 0xCC, 0xDD};
	size_t out_size;
	int rc;

	/* Vendor-specific opcode must be >= 0xC000 */
	uint16_t opcode = 0xC001;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, opcode >> 8, opcode & 0xFF,
				CXLMI_RET_SUCCESS, expected, sizeof(expected));
	out_size = sizeof(out_data);
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, opcode,
				       in_data, sizeof(in_data),
				       out_data, sizeof(out_data), &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(out_size, sizeof(out_data), "out_size mismatch");
	ASSERT_EQ(out_data[0], 0xAA, "out_data[0] mismatch");
	ASSERT_EQ(out_data[1], 0xBB, "out_data[1] mismatch");
	return 0;
}

/* A reply shorter than the buffer, and no shorter than ret_min. */
static int test_cmd_vendor_specific_variable(void)
{
	uint8_t reply[5] = {0x10, 0x20, 0x30, 0x40, 0x50};
	uint8_t out_data[16];
	size_t out_size = sizeof(out_data);
	int rc, i;

	memset(out_data, 0xEE, sizeof(out_data));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x02, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC102, NULL, 0,
				       out_data, 2, &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(out_size, sizeof(reply), "out_size is not the reply's length");
	ASSERT_EQ(memcmp(out_data, reply, sizeof(reply)), 0, "reply mismatch");
	for (i = sizeof(reply); i < (int)sizeof(out_data); i++)
		ASSERT_EQ(out_data[i], 0, "bytes past the reply not zeroed");
	return 0;
}

/*
 * The strict mock encodes its reply's header as a component does (CXL r4.0
 * Table 7-16): a payload of more than 1 MiB sets bit 20 of the 21-bit
 * Message Payload Length, which a reply checked whole must carry for its
 * length to add up, and the Return Code is little-endian.
 */
static int test_mock_strict_reply_header(void)
{
	static uint8_t reply[0x100000 + 0x10], out_data[sizeof(reply)];
	size_t out_size = sizeof(out_data);
	int rc, rc_err;

	memset(reply, 0xA5, sizeof(reply));
	reply[sizeof(reply) - 1] = 0x5A;
	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x05, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC105, NULL, 0,
				       out_data, 0, &out_size);
	cxlmi_mock_set_response(test_ep, 0xC1, 0x05, CXLMI_RET_FWINPROGRESS,
				NULL, 0);
	out_size = sizeof(out_data);
	rc_err = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC105, NULL, 0,
					   out_data, 0, &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "a reply of more than 1 MiB refused");
	ASSERT_EQ(out_data[sizeof(out_data) - 1], 0x5A, "last byte");
	ASSERT_EQ(rc_err, CXLMI_RET_FWINPROGRESS, "return code mismatch");
	return 0;
}

/* A reply with no payload at all, where none is the minimum. */
static int test_cmd_vendor_specific_empty_reply(void)
{
	uint8_t out_data[8];
	size_t out_size = sizeof(out_data);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC103, NULL, 0,
				       out_data, 0, &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(out_size, 0, "out_size is not 0");
	return 0;
}

/* A reply shorter than ret_min fails, and out_size is left alone. */
static int test_cmd_vendor_specific_too_short(void)
{
	uint8_t reply[4] = {1, 2, 3, 4};
	uint8_t out_data[16];
	size_t out_size = sizeof(out_data);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x04, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC104, NULL, 0,
				       out_data, 8, &out_size);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "a reply below ret_min was accepted");
	ASSERT_EQ(out_size, sizeof(out_data), "out_size changed on failure");
	return 0;
}

/* A fixed-size reply: ret_min equal to the buffer, reply of that size. */
static int test_cmd_vendor_specific_fixed(void)
{
	uint8_t reply[8] = {8, 7, 6, 5, 4, 3, 2, 1};
	uint8_t out_data[8] = {0};
	size_t out_size = sizeof(out_data);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x05, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC105, NULL, 0,
				       out_data, sizeof(out_data), &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(out_size, sizeof(reply), "out_size mismatch");
	ASSERT_EQ(memcmp(out_data, reply, sizeof(reply)), 0, "reply mismatch");
	return 0;
}

/*
 * A well-formed reply longer than the buffer fails with -EOVERFLOW,
 * strict (as MCTP sees its length) or not (as the ioctl copies one byte
 * more than the buffer holds), by one byte or by many: the buffer and
 * out_size are left alone. So does a payload where none is expected.
 */
static int test_cmd_vendor_specific_too_long(void)
{
	uint8_t reply[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
	static const size_t rooms[] = { 11, 4 };
	uint8_t out_data[16];
	size_t out_size, r;
	int rc, strict;

	for (strict = 0; strict <= 1; strict++) {
		for (r = 0; r < sizeof(rooms) / sizeof(rooms[0]); r++) {
			memset(out_data, 0xEE, sizeof(out_data));
			out_size = rooms[r];
			ASSERT_EQ(setup(), 0, "setup failed");
			cxlmi_mock_set_strict(test_ep, strict);
			cxlmi_mock_set_response(test_ep, 0xC1, 0x08,
						CXLMI_RET_SUCCESS, reply,
						sizeof(reply));
			rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC108,
						       NULL, 0, out_data, 0,
						       &out_size);
			teardown();
			ASSERT_EQ(rc, -EOVERFLOW,
				  "a reply longer than the buffer");
			ASSERT_EQ(out_size, rooms[r], "out_size changed");
			ASSERT_EQ(out_data[0], 0xEE, "buffer written");
		}

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, strict);
		cxlmi_mock_set_response(test_ep, 0xC1, 0x08, CXLMI_RET_SUCCESS,
					reply, 1);
		rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC108, NULL, 0,
					       NULL, 0, NULL);
		teardown();
		ASSERT_EQ(rc, -EOVERFLOW, "a payload where none is expected");
	}
	return 0;
}

/* A command with no output: no buffer, no size. */
static int test_cmd_vendor_specific_no_output(void)
{
	uint8_t in_data[2] = {0xAB, 0xCD};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC106,
				       in_data, sizeof(in_data), NULL, 0, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/* A device error is returned as is, and out_size is left alone. */
static int test_cmd_vendor_specific_device_error(void)
{
	uint8_t out_data[8];
	size_t out_size = sizeof(out_data);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x07, CXLMI_RET_INPUT,
				NULL, 0);
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC107, NULL, 0,
				       out_data, 0, &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "device error not returned");
	ASSERT_EQ(out_size, sizeof(out_data), "out_size changed on error");
	return 0;
}

/* Arguments that do not fit together are refused before anything is sent. */
/* A buffer of the largest output payload, 1FFFFFh bytes, is taken. */
static int test_cmd_vendor_specific_largest_buffer(void)
{
	static uint8_t out_data[0x1fffff];
	uint8_t reply[4] = {0x11, 0x22, 0x33, 0x44};
	size_t out_size = sizeof(out_data);
	int rc;

	memset(out_data, 0xEE, sizeof(out_data));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC1, 0x09, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC109, NULL, 0,
				       out_data, 0, &out_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(out_size, sizeof(reply), "out_size is not the reply's length");
	ASSERT_EQ(memcmp(out_data, reply, sizeof(reply)), 0, "reply mismatch");
	ASSERT_EQ(out_data[sizeof(out_data) - 1], 0,
		  "bytes past the reply not zeroed");
	return 0;
}

static int test_cmd_vendor_specific_bad_args(void)
{
	uint8_t buf[8];
	size_t size = sizeof(buf), zero = 0;
	size_t huge = SIZE_MAX - 4, past = 0x200000;
	unsigned int sent;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* not a vendor-specific opcode */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xBFFF, NULL, 0,
					    buf, 0, &size), -EINVAL, "opcode < C000h");
	/* a buffer with no size */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    buf, 0, NULL), -EINVAL, "ret without ret_size");
	/* a buffer of size 0 */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    buf, 0, &zero), -EINVAL, "*ret_size of 0");
	/* a size with no buffer */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    NULL, 0, &size), -EINVAL, "ret_size without ret");
	/* a minimum with no buffer */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    NULL, 4, NULL), -EINVAL, "ret_min without ret");
	/* a minimum larger than the buffer */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    buf, sizeof(buf) + 1, &size), -EINVAL,
		  "ret_min > *ret_size");
	/* input buffer and size that do not match */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, buf, 0,
					    NULL, 0, NULL), -EINVAL, "in without in_size");
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 4,
					    NULL, 0, NULL), -EINVAL, "in_size without in");
	/*
	 * a buffer larger than any output payload, 1FFFFFh bytes (Table
	 * 7-16): the room for the reply is not sized from it
	 */
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    buf, 0, &huge), -EINVAL,
		  "*ret_size near SIZE_MAX");
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    buf, 0, &past), -EINVAL,
		  "*ret_size of 200000h");
	ASSERT_EQ(cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, NULL, 0,
					    buf, huge, &huge), -EINVAL,
		  "ret_min near SIZE_MAX");

	ASSERT_EQ(cxlmi_mock_get_stats(test_ep, &sent, NULL), 0, "stats");
	teardown();

	ASSERT_EQ(size, sizeof(buf), "*ret_size changed");
	ASSERT_EQ(huge, SIZE_MAX - 4, "*ret_size near SIZE_MAX changed");
	ASSERT_EQ(past, 0x200000, "*ret_size of 200000h changed");
	ASSERT_EQ(sent, 0, "a command was sent");
	return 0;
}

/* ============================================================
 * Error Code Tests
 * ============================================================ */

static int test_error_code_busy(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_BUSY, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BUSY, "expected BUSY");
	return 0;
}

static int test_error_code_invalid_input(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected INPUT error");
	return 0;
}

static int test_error_code_internal(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_INTERNAL, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "expected INTERNAL error");
	return 0;
}

static int test_error_code_retry(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_RETRY, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_RETRY, "expected RETRY error");
	return 0;
}

static int test_error_code_media_disabled(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_MEDIADISABLED, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_MEDIADISABLED, "expected MEDIADISABLED error");
	return 0;
}

static int test_error_code_abort(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_ABORT, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_ABORT, "expected ABORT error");
	return 0;
}

static int test_error_code_security(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SECURITY, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SECURITY, "expected SECURITY error");
	return 0;
}

static int test_error_code_passphrase(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_PASSPHRASE, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_PASSPHRASE, "expected PASSPHRASE error");
	return 0;
}

static int test_error_code_mailbox_unsupported(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_MBUNSUPPORTED, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_MBUNSUPPORTED, "expected MBUNSUPPORTED error");
	return 0;
}

static int test_error_code_payload_length(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_PAYLOADLEN, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_PAYLOADLEN, "expected PAYLOADLEN error");
	return 0;
}

static int test_error_code_log(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_LOG, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_LOG, "expected LOG error");
	return 0;
}

static int test_error_code_interrupted(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_INTERRUPTED, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INTERRUPTED, "expected INTERRUPTED error");
	return 0;
}

/* Firmware-specific error codes */
static int test_error_code_fw_in_progress(void)
{
	struct cxlmi_cmd_activate_fw_req req = { .action = 1, .slot = 1 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_FWINPROGRESS, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FWINPROGRESS, "expected FWINPROGRESS error");
	return 0;
}

static int test_error_code_fw_out_of_order(void)
{
	struct cxlmi_cmd_activate_fw_req req = { .action = 1, .slot = 1 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_FWOOO, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FWOOO, "expected FWOOO error");
	return 0;
}

static int test_error_code_fw_auth(void)
{
	struct cxlmi_cmd_activate_fw_req req = { .action = 1, .slot = 1 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_FWAUTH, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FWAUTH, "expected FWAUTH error");
	return 0;
}

static int test_error_code_fw_slot(void)
{
	struct cxlmi_cmd_activate_fw_req req = { .action = 1, .slot = 99 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_FWSLOT, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FWSLOT, "expected FWSLOT error");
	return 0;
}

static int test_error_code_fw_rollback(void)
{
	struct cxlmi_cmd_activate_fw_req req = { .action = 1, .slot = 1 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_FWROLLBACK, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FWROLLBACK, "expected FWROLLBACK error");
	return 0;
}

static int test_error_code_fw_reset(void)
{
	struct cxlmi_cmd_activate_fw_req req = { .action = 1, .slot = 1 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_FWRESET, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FWRESET, "expected FWRESET error");
	return 0;
}

/* Memory/media error codes */
static int test_error_code_invalid_handle(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_HANDLE, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_HANDLE, "expected HANDLE error");
	return 0;
}

static int test_error_code_physical_address(void)
{
	struct cxlmi_cmd_memdev_inject_poison_req req = {0};
	int rc;

	req.inject_poison_phy_addr = 0xFFFFFFFFFFFFFFFFULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* MEDIA_AND_POISON=0x43, INJECT_POISON=0x01 */
	cxlmi_mock_set_response(test_ep, 0x43, 0x01, CXLMI_RET_PADDR, NULL, 0);
	rc = cxlmi_cmd_memdev_inject_poison(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_PADDR, "expected PADDR error");
	return 0;
}

static int test_error_code_poison_limit(void)
{
	struct cxlmi_cmd_memdev_inject_poison_req req = {0};
	int rc;

	req.inject_poison_phy_addr = 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* MEDIA_AND_POISON=0x43, INJECT_POISON=0x01 */
	cxlmi_mock_set_response(test_ep, 0x43, 0x01, CXLMI_RET_POISONLMT, NULL, 0);
	rc = cxlmi_cmd_memdev_inject_poison(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_POISONLMT, "expected POISONLMT error");
	return 0;
}

static int test_error_code_media_failure(void)
{
	struct cxlmi_cmd_memdev_clear_poison_req req = {0};
	int rc;

	req.clear_poison_phy_addr = 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* MEDIA_AND_POISON=0x43, CLEAR_POISON=0x02 */
	cxlmi_mock_set_response(test_ep, 0x43, 0x02, CXLMI_RET_MEDIAFAILURE, NULL, 0);
	rc = cxlmi_cmd_memdev_clear_poison(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_MEDIAFAILURE, "expected MEDIAFAILURE error");
	return 0;
}

/* Feature-specific error codes */
static int test_error_code_feature_version(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	struct cxlmi_cmd_get_feature_rsp rsp = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* FEATURES=0x05, GET_FEATURE=0x01 */
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_FEATUREVERSION, NULL, 0);
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, &rsp);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FEATUREVERSION, "expected FEATUREVERSION error");
	return 0;
}

static int test_error_code_feature_selection(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	struct cxlmi_cmd_get_feature_rsp rsp = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* FEATURES=0x05, GET_FEATURE=0x01 */
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_FEATURESELVALUE, NULL, 0);
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, &rsp);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FEATURESELVALUE, "expected FEATURESELVALUE error");
	return 0;
}

static int test_error_code_feature_transfer_in_progress(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	struct cxlmi_cmd_get_feature_rsp rsp = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* FEATURES=0x05, GET_FEATURE=0x01 */
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_FEATURETRANSFERIP, NULL, 0);
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, &rsp);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FEATURETRANSFERIP, "expected FEATURETRANSFERIP error");
	return 0;
}

static int test_error_code_feature_transfer_out_of_order(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	struct cxlmi_cmd_get_feature_rsp rsp = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* FEATURES=0x05, GET_FEATURE=0x01 */
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_FEATURETRANSFEROOO, NULL, 0);
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, &rsp);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_FEATURETRANSFEROOO, "expected FEATURETRANSFEROOO error");
	return 0;
}

/* Resource and DCD error codes */
static int test_error_code_resource_exhausted(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_RESOURCEEXHAUSTED, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_RESOURCEEXHAUSTED, "expected RESOURCEEXHAUSTED error");
	return 0;
}

static int test_error_code_extent_list(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_EXTENT_LIST, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_EXTENT_LIST, "expected EXTENT_LIST error");
	return 0;
}

static int test_error_code_transfer_out_of_order(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_TRANSFEROOO, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_TRANSFEROOO, "expected TRANSFEROOO error");
	return 0;
}

static int test_error_code_no_bg_abort(void)
{
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x05, CXLMI_RET_NO_BGABORT, NULL, 0);
	rc = cxlmi_cmd_request_bg_op_abort(test_ep, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_NO_BGABORT, "expected NO_BGABORT error");
	return 0;
}

static int test_error_code_background(void)
{
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x00, CXLMI_RET_BACKGROUND, NULL, 0);
	rc = cxlmi_cmd_memdev_sanitize(test_ep, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_BACKGROUND, "expected BACKGROUND (success, bg started)");
	return 0;
}

/* Error sequence tests - simulating real-world scenarios */
static int test_error_retry_then_success(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	int rc;

	rsp.vendor_id = cpu_to_le16(0x1234);
	rsp.max_msg_size = 8;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* First attempt returns RETRY */
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_RETRY, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_RETRY, "first call should return RETRY");

	/* Second attempt succeeds */
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "second call should succeed");
	ASSERT_EQ(id.vendor_id, 0x1234, "vendor_id should match");

	teardown();
	return 0;
}

static int test_error_busy_multiple_retries(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	unsigned int sent, returned;
	int rc;

	rsp.vendor_id = cpu_to_le16(0xABCD);
	rsp.max_msg_size = 8;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* Queue: BUSY, BUSY, BUSY, SUCCESS */
	mock_set_response_n(test_ep, 0x00, 0x01, CXLMI_RET_BUSY, NULL, 0, 3);
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));

	/* Simulate polling loop */
	do {
		rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	} while (rc == CXLMI_RET_BUSY);

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "should eventually succeed");
	ASSERT_EQ(id.vendor_id, 0xABCD, "vendor_id should match");

	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 4, "should have sent 4 commands");
	ASSERT_EQ(returned, 4, "should have returned 4 responses");

	teardown();
	return 0;
}

static int test_error_with_partial_response(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, id;
	int rc;

	/* Set only some fields: the others are zero */
	rsp.vendor_id = cpu_to_le16(0x5678);
	rsp.max_msg_size = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command should succeed");
	ASSERT_EQ(id.vendor_id, 0x5678, "vendor_id should match");
	ASSERT_EQ(id.device_id, 0, "unset fields should be zero");
	return 0;
}

static int test_error_different_commands_different_errors(void)
{
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_cmd_get_timestamp_rsp ts;
	int rc1, rc2;

	ASSERT_EQ(setup(), 0, "setup failed");

	/* Queue different errors for different commands */
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_BUSY, NULL, 0);
	cxlmi_mock_set_response(test_ep, 0x03, 0x00, CXLMI_RET_INTERNAL, NULL, 0);

	rc1 = cxlmi_cmd_identify(test_ep, NULL, &id);
	rc2 = cxlmi_cmd_get_timestamp(test_ep, NULL, &ts);

	teardown();

	ASSERT_EQ(rc1, CXLMI_RET_BUSY, "identify should return BUSY");
	ASSERT_EQ(rc2, CXLMI_RET_INTERNAL, "get_timestamp should return INTERNAL");
	return 0;
}

/* ============================================================
 * Edge Case Tests - Variable-Length Responses
 * ============================================================ */

/* Test get_supported_logs with zero entries */
static int test_edge_get_supported_logs_empty(void)
{
	struct cxlmi_cmd_get_supported_logs_rsp rsp = {0}, ret;
	int rc;

	rsp.num_supported_log_entries = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_supported_log_entries, 0, "should be 0 entries");
	return 0;
}

/* Test get_supported_logs with multiple entries */
static int test_edge_get_supported_logs_multiple(void)
{
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
			3 * sizeof(struct cxlmi_supported_log_entry)] = {0};
	struct cxlmi_cmd_get_supported_logs_rsp *rsp =
		(struct cxlmi_cmd_get_supported_logs_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
			3 * sizeof(struct cxlmi_supported_log_entry)] = {0};
	struct cxlmi_cmd_get_supported_logs_rsp *ret =
		(struct cxlmi_cmd_get_supported_logs_rsp *)ret_buf;
	int rc;

	rsp->num_supported_log_entries = cpu_to_le16(3);
	/* Entry 0 */
	rsp->entries[0].log_size = cpu_to_le32(0x1000);
	/* Entry 1 */
	rsp->entries[1].log_size = cpu_to_le32(0x2000);
	/* Entry 2 */
	rsp->entries[2].log_size = cpu_to_le32(0x3000);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x00, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, ret, 3);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_log_entries, 3, "should be 3 entries");
	return 0;
}

/* Test get_event_records with zero records */
static int test_edge_get_event_records_empty(void)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	struct cxlmi_cmd_get_event_records_rsp rsp = {0}, ret = {0};
	int rc;

	req.event_log = 0;
	rsp.flags = 0;
	rsp.overflow_err_count = 0;
	rsp.first_overflow_timestamp = 0;
	rsp.last_overflow_timestamp = 0;
	rsp.record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.record_count, 0, "should be 0 records");
	return 0;
}

/*
 * Get Poison List's input (CXL r4.0 Table 8-320) is two little-endian
 * qwords: at 00h the Poison List Flags in Bits[5:0] and the DPA in
 * Bits[63:6], at 08h a length in units of 64 bytes.
 */
static int test_poison_list_request_encoding(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp rsp = {0}, ret;
	uint8_t want[0x10] = {
		0x41, 0x10, 0, 0, 0, 0, 0, 0x80, /* DPA 8000000000001040h, Restart */
		0x02, 0, 0, 0, 0, 0, 0, 0,	/* 2h: 128 bytes */
	};
	uint8_t payload[0x20];
	size_t payload_size = sizeof(payload);
	int rc;

	req.get_poison_list_phy_addr = (0x8000000000001040ULL &
					CXLMI_MEDIA_DPA_MASK) |
				       CXLMI_POISON_LIST_RESTART_REQUEST;
	req.get_poison_list_phy_addr_len = 128 / CXLMI_MEDIA_LEN_UNIT;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, &ret, 0);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, sizeof(want), "payload size");
	ASSERT_TRUE(!memcmp(payload, want, sizeof(want)), "payload bytes");
	return 0;
}

/*
 * Get Poison List's output (CXL r4.0 Table 8-321): the Poison List Flags,
 * and Media Error Records (Table 8-322) whose address holds the Error
 * Source in Bits[2:0] and the DPA in Bits[63:6], and whose length is in
 * units of 64 bytes.
 */
static int test_poison_list_record_decode(void)
{
	uint8_t rsp[0x20 + 2 * 0x10] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)] = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_memdev_get_poison_list_req req = {
		.get_poison_list_phy_addr_len = 0x100000 / CXLMI_MEDIA_LEN_UNIT,
	};
	struct cxlmi_media_error_record *r;
	int rc;

	rsp[0x00] = 0x0f;	/* More, Overflow, Scan Media in Progress, Ack */
	write_le64(&rsp[0x02], 0x1122334455667788ULL);	/* Overflow Timestamp */
	write_le16(&rsp[0x0a], 2);			/* Media Error Record Count */
	/* DPA 1000h, Reserved Bits[5:3] set, 011b Injected */
	write_le64(&rsp[0x20], 0x1000 | 0x38 | 0x3);
	write_le32(&rsp[0x28], 2);
	/* the highest DPA, Reserved Bits[5:3] set, 111b Vendor Specific */
	write_le64(&rsp[0x30], 0xffffffffffffffc0ULL | 0x38 | 0x7);
	write_le32(&rsp[0x38], 1);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret, 2);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret->poison_list_flags & CXLMI_POISON_LIST_MORE_RECORDS,
		    "More Media Error Records");
	ASSERT_TRUE(ret->poison_list_flags & CXLMI_POISON_LIST_OVERFLOW,
		    "Poison List Overflow");
	ASSERT_TRUE(ret->poison_list_flags &
		    CXLMI_POISON_LIST_SCAN_MEDIA_IN_PROGRESS,
		    "Scan Media in Progress");
	ASSERT_TRUE(ret->poison_list_flags & CXLMI_POISON_LIST_RESTART_ACK,
		    "Restart Ack");
	ASSERT_TRUE(ret->overflow_timestamp == 0x1122334455667788ULL,
		    "Overflow Timestamp");
	ASSERT_EQ(ret->media_error_record_count, 2, "Media Error Record Count");

	r = &ret->records[0];
	ASSERT_TRUE((r->media_error_address & CXLMI_MEDIA_DPA_MASK) == 0x1000,
		    "record 0 DPA");
	ASSERT_EQ(r->media_error_address & CXLMI_MEDIA_ERROR_SOURCE_MASK,
		  CXLMI_MEDIA_ERROR_SOURCE_INJECTED, "record 0 Error Source");
	ASSERT_EQ(r->media_error_length * CXLMI_MEDIA_LEN_UNIT, 128,
		  "record 0 length in bytes");

	r = &ret->records[1];
	ASSERT_TRUE((r->media_error_address & CXLMI_MEDIA_DPA_MASK) ==
		    0xffffffffffffffc0ULL, "record 1 DPA");
	ASSERT_EQ(r->media_error_address & CXLMI_MEDIA_ERROR_SOURCE_MASK,
		  CXLMI_MEDIA_ERROR_SOURCE_VENDOR, "record 1 Error Source");
	ASSERT_EQ(r->media_error_length, 1, "record 1 length");

	/* Table 8-322, "Bits[2:0]: Error Source" */
	ASSERT_EQ(CXLMI_MEDIA_ERROR_SOURCE_MASK, 0x7, "Bits[2:0]");
	ASSERT_EQ(CXLMI_MEDIA_ERROR_SOURCE_UNKNOWN, 0x0, "000b = Unknown");
	ASSERT_EQ(CXLMI_MEDIA_ERROR_SOURCE_EXTERNAL, 0x1, "001b = External");
	ASSERT_EQ(CXLMI_MEDIA_ERROR_SOURCE_INTERNAL, 0x2, "010b = Internal");
	ASSERT_EQ(CXLMI_MEDIA_ERROR_SOURCE_INJECTED, 0x3, "011b = Injected");
	ASSERT_EQ(CXLMI_MEDIA_ERROR_SOURCE_VENDOR, 0x7,
		  "111b = Vendor Specific");
	return 0;
}

/*
 * A Get Poison List reply that holds fewer Media Error Records than its
 * Media Error Record Count says is refused, and not padded with records
 * of address and length 0.
 */
static int test_poison_list_short_payload(void)
{
	uint8_t rsp[0x20 + 0x10] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			MAX_POISON_RECORDS *
			sizeof(struct cxlmi_media_error_record)];
	struct cxlmi_cmd_memdev_get_poison_list_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_memdev_get_poison_list_req req = {
		.get_poison_list_phy_addr_len = 1,
	};
	int rc;

	write_le16(&rsp[0x0a], 2);	/* two records, and one sent */
	write_le64(&rsp[0x20], 0x40 | 0x2);	/* 010b Internal */
	write_le32(&rsp[0x28], 1);
	memset(ret_buf, 0xff, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret,
					      MAX_POISON_RECORDS);
	ASSERT_TRUE(rc == -EPROTO, "short reply refused");
	ASSERT_EQ(ret->media_error_record_count, 0, "count zeroed");

	/* the record a reply holds, it holds in full */
	write_le16(&rsp[0x0a], 1);
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp) - 1);
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret,
					      MAX_POISON_RECORDS);
	ASSERT_TRUE(rc == -EPROTO, "cut record refused");
	ASSERT_EQ(ret->media_error_record_count, 0, "count zeroed");

	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret,
					      MAX_POISON_RECORDS);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "full reply");
	ASSERT_EQ(ret->media_error_record_count, 1, "one record");
	return 0;
}

/*
 * Scan Media's input (CXL r4.0 Table 8-327): the DPA, the length in units
 * of 64 bytes and, at 10h, the Scan Media Flags; Get Scan Media
 * Capabilities' (Table 8-325) the DPA and length the same way.
 */
static int test_scan_media_request_encoding(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req cap = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp cap_rsp = {0};
	struct cxlmi_cmd_memdev_scan_media_req req = {0};
	uint8_t payload[0x20];
	size_t payload_size = sizeof(payload);
	int rc;

	cap.get_scan_media_capabilities_start_physaddr = 0x2000 & CXLMI_MEDIA_DPA_MASK;
	cap.get_scan_media_capabilities_physaddr_length = 0x10000 / CXLMI_MEDIA_LEN_UNIT;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS,
				&cap_rsp, sizeof(cap_rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL, &cap,
							  &cap_rsp);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4303h failed");
	ASSERT_EQ(payload_size, 0x10, "4303h payload size");
	ASSERT_EQ(payload[1], 0x20, "4303h DPA");
	ASSERT_EQ(payload[9], 0x04, "4303h length 400h");

	req.scan_media_physaddr = 0x40;
	req.scan_media_physaddr_length = 1;
	req.scan_media_flags = CXLMI_SCAN_MEDIA_NO_EVENT_LOG;
	payload_size = sizeof(payload);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_scan_media(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4304h failed");
	ASSERT_EQ(payload_size, 0x11, "4304h payload size");
	ASSERT_EQ(payload[0], 0x40, "4304h DPA");
	ASSERT_EQ(payload[8], 1, "4304h length");
	ASSERT_EQ(payload[0x10], 0x01, "4304h Bit[0]: No Event Log");
	return 0;
}

/*
 * Get Scan Media Results' output (CXL r4.0 Table 8-328): the restart
 * DPA and length, the Scan Media Flags, and the records of Table 8-322.
 */
static int test_scan_media_results_record_decode(void)
{
	uint8_t rsp[0x20 + 0x10] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_scan_media_results_rsp) +
			MAX_SCAN_MEDIA_RECORDS *
			sizeof(struct cxlmi_media_error_record)] = {0};
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp *ret = (void *)ret_buf;
	int rc;

	write_le64(&rsp[0x00], 0x4000);		/* Restart Physical Address */
	write_le64(&rsp[0x08], 0x10);		/* its Length, 400h bytes */
	rsp[0x10] = 0x03;			/* More, Scan Stopped Prematurely */
	write_le16(&rsp[0x12], 1);
	/* DPA 80h, Reserved Bits[5:3] set, 001b External */
	write_le64(&rsp[0x20], 0x80 | 0x38 | 0x1);
	write_le32(&rsp[0x28], 2);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret,
						     MAX_SCAN_MEDIA_RECORDS);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE((ret->scan_media_restart_physaddr & CXLMI_MEDIA_DPA_MASK) ==
		    0x4000, "Restart Physical Address");
	ASSERT_TRUE(ret->scan_media_restart_physaddr_length *
		    CXLMI_MEDIA_LEN_UNIT == 0x400, "Restart Length in bytes");
	ASSERT_TRUE(ret->scan_media_flags & CXLMI_SCAN_MEDIA_MORE_RECORDS,
		    "More Media Error Records");
	ASSERT_TRUE(ret->scan_media_flags & CXLMI_SCAN_MEDIA_STOPPED_PREMATURELY,
		    "Scan Stopped Prematurely");
	ASSERT_EQ(ret->media_error_record_count, 1, "Media Error Record Count");
	ASSERT_TRUE((ret->records[0].media_error_address &
		     CXLMI_MEDIA_DPA_MASK) == 0x80, "record DPA");
	ASSERT_EQ(ret->records[0].media_error_address &
		  CXLMI_MEDIA_ERROR_SOURCE_MASK,
		  CXLMI_MEDIA_ERROR_SOURCE_EXTERNAL, "record Error Source");
	ASSERT_EQ(ret->records[0].media_error_length, 2, "record length");
	return 0;
}

/* as test_poison_list_short_payload(), for Get Scan Media Results */
static int test_scan_media_results_short_payload(void)
{
	uint8_t rsp[0x20 + 0x10] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_scan_media_results_rsp) +
			MAX_SCAN_MEDIA_RECORDS *
			sizeof(struct cxlmi_media_error_record)];
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp *ret = (void *)ret_buf;
	int rc;

	write_le16(&rsp[0x12], 2);	/* two records, and one sent */
	write_le64(&rsp[0x20], 0x80 | 0x1);	/* 001b External */
	write_le32(&rsp[0x28], 1);
	memset(ret_buf, 0xff, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret,
						     MAX_SCAN_MEDIA_RECORDS);
	ASSERT_TRUE(rc == -EPROTO, "short reply refused");
	ASSERT_EQ(ret->media_error_record_count, 0, "count zeroed");

	write_le16(&rsp[0x12], 1);
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp) - 1);
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret,
						     MAX_SCAN_MEDIA_RECORDS);
	ASSERT_TRUE(rc == -EPROTO, "cut record refused");
	ASSERT_EQ(ret->media_error_record_count, 0, "count zeroed");

	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret,
						     MAX_SCAN_MEDIA_RECORDS);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "full reply");
	ASSERT_EQ(ret->media_error_record_count, 1, "one record");
	return 0;
}

/* Test get_poison_list with zero records */
static int test_edge_get_poison_list_empty(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp rsp = {0}, ret;
	int rc;

	req.get_poison_list_phy_addr = 0;
	req.get_poison_list_phy_addr_len = 0x100000 / CXLMI_MEDIA_LEN_UNIT;

	rsp.poison_list_flags = 0;
	rsp.overflow_timestamp = 0;
	rsp.media_error_record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.media_error_record_count, 0, "should be 0 records");
	return 0;
}

/*
 * A full page of a 1 MiB mailbox: 65534 Media Error Records of 10h after the
 * 20h-byte header (CXL r4.0 Tables 8-321, 8-322) make a payload of exactly
 * 1 MiB, the largest Linux gives a mailbox. A caller with room for them
 * all gets them all.
 */
static int test_poison_list_full_mailbox(void)
{
	enum { N = (CCI_PAYLOAD_MAX - 0x20) / 0x10 };
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp *ret;
	static uint8_t pl[0x20 + N * 0x10];
	int rc;

	ASSERT_EQ(sizeof(pl), CCI_PAYLOAD_MAX, "a 1 MiB payload");
	memset(pl, 0, sizeof(pl));
	write_le16(&pl[0x0a], N);	/* Media Error Record Count */
	write_le64(&pl[0x20 + (N - 1) * 0x10], 0x40ull * N);
	ret = calloc(1, sizeof(*ret) + N * sizeof(ret->records[0]));
	if (!ret || setup()) {
		free(ret);
		ASSERT_TRUE(0, "alloc or setup failed");
	}
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret, N);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "a full 1 MiB page");
	ASSERT_EQ(ret->media_error_record_count, N, "every record");
	ASSERT_EQ(ret->records[N - 1].media_error_address, 0x40ull * N,
		  "the last record");
	free(ret);
	return 0;
}

/* Test get_poison_list with multiple records */
static int test_edge_get_poison_list_multiple(void)
{
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)] = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp *rsp =
		(struct cxlmi_cmd_memdev_get_poison_list_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)] = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp *ret =
		(struct cxlmi_cmd_memdev_get_poison_list_rsp *)ret_buf;
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	int rc;

	req.get_poison_list_phy_addr = 0;
	req.get_poison_list_phy_addr_len = 0x100000 / CXLMI_MEDIA_LEN_UNIT;

	rsp->poison_list_flags = 0;
	rsp->media_error_record_count = cpu_to_le16(2);
	/* Record 0 */
	rsp->records[0].media_error_address = cpu_to_le64(0x1000);
	rsp->records[0].media_error_length = cpu_to_le32(64);
	/* Record 1 */
	rsp->records[1].media_error_address = cpu_to_le64(0x2000);
	rsp->records[1].media_error_length = cpu_to_le32(128);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret, 2);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->media_error_record_count, 2, "should be 2 records");
	return 0;
}

/*
 * Get DC Extent List (4801h): Extent Count is "the maximum number of
 * extents to return" (CXL r4.0 Table 8-348), with no other limit. A count
 * of 12 is sent as 12, and the 12 extents returned are all taken.
 */
static int test_dc_extent_list_count_above_8(void)
{
	enum { N = 12 };
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {
		.extent_count = N,
	};
	static uint8_t pl[0x10 + N * 0x28];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_dc_extent_list_rsp) +
			N * 0x28 + 1];
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *ret = (void *)ret_buf;
	uint8_t payload[8];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(pl, 0, sizeof(pl));
	write_le32(&pl[0], N);		/* Returned Extent Count */
	write_le32(&pl[4], 20);		/* Total Extent Count */
	for (int i = 0; i < N; i++)	/* each Starting DPA */
		write_le64(&pl[0x10 + i * 0x28], 0x10000000ull * (i + 1));
	memset(ret_buf, 0x5a, sizeof(ret_buf));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "12 extents asked for and returned");
	ASSERT_EQ(read_le32(&payload[0]), N, "Extent Count sent as given");
	ASSERT_EQ(ret->num_extents_returned, N, "every extent returned");
	ASSERT_EQ(ret->extents[N - 1].start_dpa, 0x10000000ull * N,
		  "the last extent");
	ASSERT_EQ(ret_buf[sizeof(ret_buf) - 1], 0x5a, "wrote past the room");
	return 0;
}

/*
 * An Extent Count past what a response carries, 26214 extents of 28h after
 * the 10h bytes in CCI_PAYLOAD_MAX, is sent as that many.
 */
static int test_dc_extent_list_count_brought_down(void)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {
		.extent_count = 0xffffffff,
	};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp ret;
	uint8_t pl[0x10] = { 0 };
	uint8_t payload[8];
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(read_le32(&payload[0]), (CCI_PAYLOAD_MAX - 0x10) / 0x28,
		  "Extent Count brought down to what a response carries");
	return 0;
}

/* Test get_dc_extent_list with zero extents */
static int test_edge_get_dc_extent_list_empty(void)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp rsp = {0}, ret;
	int rc;

	req.extent_count = 8;
	req.start_extent_index = 0;

	rsp.num_extents_returned = 0;
	rsp.total_num_extents = 0;
	rsp.generation_num = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_extents_returned, 0, "should be 0 extents returned");
	ASSERT_EQ(ret.total_num_extents, 0, "should be 0 total extents");
	return 0;
}

/* Test fmapi_get_ld_allocations with zero allocations */
static int test_edge_fmapi_get_ld_allocations_empty(void)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {0};
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp rsp = {0}, ret;
	int rc;

	req.start_ld_id = 0;
	req.ld_allocation_list_limit = 8;

	rsp.number_ld = 0;
	rsp.memory_granularity = 0;
	rsp.start_ld_id = 0;
	rsp.ld_allocation_list_len = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.ld_allocation_list_len, 0, "should be 0 allocations");
	return 0;
}

/*
 * An LD Allocation List Length within the limit asked for, in a reply too
 * short to hold that many blocks, is a malformed reply: EPROTO, not the
 * EOVERFLOW of a list longer than was asked for.
 */
static int test_edge_fmapi_get_ld_allocations_short(void)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {
		.ld_allocation_list_limit = 2,
	};
	uint8_t rsp[4 + 16] = { 2, 0, 0, 2 };	/* 2 blocks, 1 carried */
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret = (void *)ret_buf;
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x01, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "a short reply accepted");
	ASSERT_EQ(ret->ld_allocation_list_len, 0, "blocks reported to the caller");
	return 0;
}

/* Test fmapi_get_ld_allocations with multiple allocations */
static int test_edge_fmapi_get_ld_allocations_multiple(void)
{
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			3 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)] = {0};
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			3 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)] = {0};
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)ret_buf;
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {0};
	int rc;

	req.start_ld_id = 0;
	req.ld_allocation_list_limit = 8;

	rsp->number_ld = 3;
	rsp->memory_granularity = 8;
	rsp->start_ld_id = 0;
	rsp->ld_allocation_list_len = 3;
	/* Allocation entries */
	rsp->ld_allocation_list[0].range_1_allocation_mult = cpu_to_le64(0x1000);
	rsp->ld_allocation_list[1].range_1_allocation_mult = cpu_to_le64(0x2000);
	rsp->ld_allocation_list[2].range_1_allocation_mult = cpu_to_le64(0x3000);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->ld_allocation_list_len, 3, "should be 3 allocations");
	return 0;
}

/* Test fmapi_get_phys_port_state with zero ports */
static int test_edge_fmapi_get_phys_port_state_empty(void)
{
	struct cxlmi_cmd_fmapi_get_phys_port_state_req req = {0};
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp rsp = {0}, ret;
	int rc;

	req.num_ports = 0;

	rsp.num_ports = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_ports, 0, "should be 0 ports");
	return 0;
}

/* Test fmapi_get_qos_allocated_bw with zero LDs */
static int test_edge_fmapi_get_qos_allocated_bw_empty(void)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = {0};
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp rsp = {0}, ret;
	int rc;

	req.number_ld = 0;
	req.start_ld_id = 0;

	rsp.number_ld = 0;
	rsp.start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x06, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.number_ld, 0, "should be 0 LDs");
	return 0;
}

/* Test fmapi_get_qos_bw_limit with zero LDs */
static int test_edge_fmapi_get_qos_bw_limit_empty(void)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = {0};
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp rsp = {0}, ret;
	int rc;

	req.number_ld = 0;
	req.start_ld_id = 0;

	rsp.number_ld = 0;
	rsp.start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x08, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.number_ld, 0, "should be 0 LDs");
	return 0;
}

/* Test get_supported_features with zero features */
static int test_edge_get_supported_features_empty(void)
{
	struct cxlmi_cmd_get_supported_features_req req = {0};
	struct cxlmi_cmd_get_supported_features_rsp rsp = {0}, ret;
	int rc;

	req.count = 8;
	req.starting_feature_index = 0;

	rsp.num_supported_feature_entries = 0;
	rsp.device_supported_features = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_supported_features(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_supported_feature_entries, 0, "should be 0 features");
	return 0;
}

/* Test get_log_cel with zero entries */
static int test_edge_get_log_cel_empty(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	struct cxlmi_cmd_get_log_cel_rsp rsp = {0}, ret;
	int rc;

	req.offset = 0;
	req.length = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				&rsp, 0);
	rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return 0;
}

/*
 * Get Log of the CEL writes the Length / 4 entries it decodes and nothing
 * else: a result of exactly Length bytes is not written past, and the
 * bytes of a Length that is not of whole entries are left alone.
 */
static int test_get_log_cel_exact_buffer(void)
{
	static const uint32_t lengths[] = { 0, 2, 3, 4, 6 };
	uint8_t pl[8] = { 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00 };
	size_t i, k;
	int rc;

	for (i = 0; i < ARRAY_SIZE(lengths); i++) {
		struct cxlmi_cmd_get_log_req req = { .length = lengths[i] };
		struct cxlmi_cmd_get_log_cel_rsp *ret;
		uint8_t guard[8];

		/* exactly Length bytes: a sanitizer sees a write past them */
		ret = malloc(req.length);
		if (setup()) {
			free(ret);
			ASSERT_TRUE(0, "setup failed");
		}
		cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
					pl, req.length);
		rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, ret);
		free(ret);
		if (rc) {
			teardown();
			ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		}

		memset(guard, 0x5a, sizeof(guard));
		cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
					pl, req.length);
		rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, (void *)guard);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		if (req.length >= 4)
			ASSERT_EQ(guard[0], 0x01, "the first entry's Opcode");
		for (k = req.length / 4 * 4; k < sizeof(guard); k++)
			ASSERT_EQ(guard[k], 0x5a, "wrote past the entries");
	}
	return 0;
}

/* Test get_scan_media_results with zero errors */
static int test_edge_get_scan_media_results_empty(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp rsp = {0}, ret;
	int rc;

	rsp.scan_media_restart_physaddr = 0;
	rsp.scan_media_restart_physaddr_length = 0;
	rsp.scan_media_flags = 0;
	rsp.media_error_record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.media_error_record_count, 0, "should be 0 errors");
	return 0;
}

/* ============================================================
 * Edge Case Tests - Boundary Values
 *
 * Deliberately past what CXL r4.0 allows: these fill fields with all
 * ones, reserved encodings and out-of-range values among them, which a
 * device does not send, to show that the library returns a field as the
 * device sent it, as a receiver that ignores reserved values does.
 * ============================================================ */

/* Test identify with maximum values */
static int test_edge_identify_max_values(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, ret;
	int rc;

	rsp.vendor_id = cpu_to_le16(0xFFFF);
	rsp.device_id = cpu_to_le16(0xFFFF);
	rsp.subsys_vendor_id = cpu_to_le16(0xFFFF);
	rsp.subsys_id = cpu_to_le16(0xFFFF);
	rsp.serial_num = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.max_msg_size = 0xFF;
	rsp.component_type = 0xFF;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.vendor_id, 0xFFFF, "vendor_id mismatch");
	ASSERT_EQ(ret.device_id, 0xFFFF, "device_id mismatch");
	ASSERT_TRUE(ret.serial_num == 0xFFFFFFFFFFFFFFFFULL, "serial_num mismatch");
	return 0;
}

/* Test timestamp with max value */
static int test_edge_timestamp_max_value(void)
{
	struct cxlmi_cmd_get_timestamp_rsp rsp = {0}, ret;
	int rc;

	rsp.timestamp = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_timestamp(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.timestamp == 0xFFFFFFFFFFFFFFFFULL, "timestamp mismatch");
	return 0;
}

/* Test timestamp with zero value */
static int test_edge_timestamp_zero_value(void)
{
	struct cxlmi_cmd_get_timestamp_rsp rsp = {0}, ret;
	int rc;

	rsp.timestamp = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_timestamp(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.timestamp == 0, "timestamp should be 0");
	return 0;
}

/* Test health info with critical thresholds */
static int test_edge_health_info_critical(void)
{
	struct cxlmi_cmd_memdev_get_health_info_rsp rsp = {0}, ret;
	uint16_t temperature;
	int rc;

	rsp.health_status = 0xFF; /* All flags set */
	rsp.media_status = 0xFF;
	rsp.additional_status = 0xFF;
	rsp.life_used = 100; /* 100% life used */
	/* CXL r4.0 Table 8-315: 7FFFh if not implemented */
	temperature = cpu_to_le16(CXLMI_DEVICE_TEMPERATURE_NOT_IMPLEMENTED);
	memcpy(&rsp.device_temperature, &temperature, sizeof(temperature));
	rsp.dirty_shutdown_count = cpu_to_le32(0xFFFFFFFF);
	rsp.corrected_volatile_error_count = cpu_to_le32(0xFFFFFFFF);
	rsp.corrected_persistent_error_count = cpu_to_le32(0xFFFFFFFF);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_health_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.health_status, 0xFF, "health_status mismatch");
	ASSERT_EQ(ret.life_used, 100, "life_used mismatch");
	ASSERT_EQ(ret.device_temperature, CXLMI_DEVICE_TEMPERATURE_NOT_IMPLEMENTED,
		  "device_temperature not 7FFFh");
	return 0;
}

/* Test memdev identify with max capacity */
static int test_edge_memdev_identify_max_capacity(void)
{
	struct memdev_identify_pl rsp = {0};
	struct cxlmi_cmd_memdev_identify_rsp ret;
	int rc;

	rsp.total_capacity = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.volatile_capacity = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.persistent_capacity = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.partition_align = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.lsa_size = cpu_to_le32(0xFFFFFFFF);
	/* poison_list_max_mer is a 3-byte field */
	rsp.poison_list_max_mer[0] = 0xFF;
	rsp.poison_list_max_mer[1] = 0xFF;
	rsp.poison_list_max_mer[2] = 0xFF;
	rsp.inject_poison_limit = cpu_to_le16(0xFFFF);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.total_capacity == 0xFFFFFFFFFFFFFFFFULL,
		    "total_capacity mismatch");
	ASSERT_EQ(ret.poison_list_max_mer, 0xFFFFFF,
		  "poison_list_max_mer mismatch");
	ASSERT_EQ(ret.inject_poison_limit, 0xFFFF,
		  "inject_poison_limit mismatch");
	return 0;
}

/* Test DC config with max regions */
static int test_edge_dc_config_max_regions(void)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp rsp = {0}, ret;
	int rc;

	req.region_cnt = 8;
	req.start_region_id = 0;

	rsp.num_regions = 8;
	rsp.regions_returned = 8;
	rsp.num_extents_supported = cpu_to_le32(0xFFFFFFFF);
	rsp.num_extents_available = cpu_to_le32(0xFFFFFFFF);
	rsp.num_tags_supported = cpu_to_le32(0xFFFFFFFF);
	rsp.num_tags_available = cpu_to_le32(0xFFFFFFFF);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_regions, 8, "num_regions mismatch");
	ASSERT_EQ(ret.num_extents_supported, 0xFFFFFFFF, "num_extents mismatch");
	return 0;
}

/* Test QoS status with max values */
static int test_edge_qos_status_max_values(void)
{
	struct cxlmi_cmd_fmapi_get_qos_status_rsp rsp = {0}, ret;
	int rc;

	rsp.backpressure_avg_percentage = 0xFF;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x05, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.backpressure_avg_percentage, 0xFF, "backpressure mismatch");
	return 0;
}

/* Test FW info with all slots used */
static int test_edge_fw_info_all_slots(void)
{
	struct cxlmi_cmd_get_fw_info_rsp rsp = {0}, ret;
	int rc;

	rsp.slots_supported = 4;
	rsp.slot_info = 0x04; /* Slot 4 active */
	rsp.caps = 0xFF;
	memset(rsp.fw_rev1, 'A', sizeof(rsp.fw_rev1));
	memset(rsp.fw_rev2, 'B', sizeof(rsp.fw_rev2));
	memset(rsp.fw_rev3, 'C', sizeof(rsp.fw_rev3));
	memset(rsp.fw_rev4, 'D', sizeof(rsp.fw_rev4));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_fw_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.slots_supported, 4, "slots_supported mismatch");
	return 0;
}

/* Test bg_op_status with max values */
static int test_edge_bg_op_status_max_values(void)
{
	struct cxlmi_cmd_bg_op_status_rsp rsp = {0}, ret;
	int rc;

	rsp.status = 0xFF;
	rsp.opcode = cpu_to_le16(0xFFFF);
	rsp.returncode = cpu_to_le16(0xFFFF);
	rsp.vendor_ext_status = cpu_to_le16(0xFFFF);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_bg_op_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.status, 0xFF, "status mismatch");
	ASSERT_EQ(ret.opcode, 0xFFFF, "opcode mismatch");
	return 0;
}

/* Test event records with overflow flags */
static int test_edge_event_records_overflow(void)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	struct cxlmi_cmd_get_event_records_rsp rsp = {0}, ret = {0};
	int rc;

	req.event_log = 0;

	rsp.flags = 0x03; /* More records + overflow */
	rsp.overflow_err_count = cpu_to_le16(0xFFFF);
	rsp.first_overflow_timestamp = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.last_overflow_timestamp = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.flags, 0x03, "flags mismatch");
	ASSERT_EQ(ret.overflow_err_count, 0xFFFF, "overflow_err_count mismatch");
	return 0;
}

/* Test poison list with overflow */
static int test_edge_poison_list_overflow(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp rsp = {0}, ret;
	int rc;

	req.get_poison_list_phy_addr = 0;
	req.get_poison_list_phy_addr_len = 0x100000 / CXLMI_MEDIA_LEN_UNIT;

	rsp.poison_list_flags = 0x03; /* More data + overflow */
	rsp.overflow_timestamp = cpu_to_le64(0xFFFFFFFFFFFFFFFFULL);
	rsp.media_error_record_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.poison_list_flags, 0x03, "flags mismatch");
	return 0;
}

/* Test response message limit at boundaries */
static int test_edge_response_msg_limit_boundaries(void)
{
	struct cxlmi_cmd_get_response_msg_limit_rsp rsp = {0}, ret;
	int rc;

	/* Test minimum limit (256 bytes = 0x08) */
	rsp.limit = 0x08;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_response_msg_limit(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.limit, 0x08, "min limit mismatch");

	/* Test maximum limit */
	rsp.limit = 0xFF;
	cxlmi_mock_set_response(test_ep, 0x00, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_response_msg_limit(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.limit, 0xFF, "max limit mismatch");
	return 0;
}

/* ============================================================
 * Request Payload Verification Tests
 * ============================================================ */

/* --- Generic Component Commands (0x00) --- */

static int test_payload_set_response_msg_limit(void)
{
	struct cxlmi_cmd_set_response_msg_limit_req req = {0};
	struct cxlmi_cmd_set_response_msg_limit_rsp ret;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.limit = 0x0A;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x04, CXLMI_RET_SUCCESS, &req, sizeof(req));
	rc = cxlmi_cmd_set_response_msg_limit(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 1, "payload size should be 1 byte");
	ASSERT_EQ(payload[0], 0x0A, "limit mismatch");

	return 0;
}

/* --- Events Commands (0x01) --- */

static int test_payload_get_event_records(void)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	struct cxlmi_cmd_get_event_records_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.event_log = 0x02; /* Warning log */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, &ret, 0);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 1, "payload size should be 1 byte");
	ASSERT_EQ(payload[0], 0x02, "event_log mismatch");

	return 0;
}

static int test_payload_set_event_interrupt_policy(void)
{
	struct cxlmi_cmd_set_event_interrupt_policy_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.informational_settings = 0x01;
	req.warning_settings = 0x02;
	req.failure_settings = 0x03;
	req.fatal_settings = 0x42;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_event_interrupt_policy(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload[0], 0x01, "informational_settings mismatch");
	ASSERT_EQ(payload[1], 0x02, "warning_settings mismatch");
	ASSERT_EQ(payload[2], 0x03, "failure_settings mismatch");
	ASSERT_EQ(payload[3], 0x42, "fatal_settings mismatch");

	return 0;
}

/* --- Firmware Commands (0x02) --- */

static int test_payload_set_timestamp(void)
{
	struct cxlmi_cmd_set_timestamp_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint64_t sent_timestamp;
	int rc;

	req.timestamp = 0x123456789ABCDEF0ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &req);

	/* Verify the payload that was sent */
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size should be 8 bytes");

	/* Verify little-endian encoding */
	sent_timestamp = read_le64(payload);
	ASSERT_TRUE(sent_timestamp == 0x123456789ABCDEF0ULL, "timestamp not encoded correctly");

	return 0;
}

static int test_payload_activate_fw(void)
{
	struct cxlmi_cmd_activate_fw_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.action = 0x02;
	req.slot = 0x03;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_activate_fw(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size should be 2 bytes");
	ASSERT_EQ(payload[0], 0x02, "action byte mismatch");
	ASSERT_EQ(payload[1], 0x03, "slot byte mismatch");

	return 0;
}

static int test_payload_set_partition_info(void)
{
	struct cxlmi_cmd_memdev_set_partition_info_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint64_t sent_capacity;
	int rc;

	req.volatile_capacity = 0x0000000100000000ULL; /* 256MB units */
	req.flags = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_partition_info(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 9, "payload size should be 9 bytes");

	/* Verify little-endian encoding of 64-bit capacity */
	sent_capacity = read_le64(payload);
	ASSERT_TRUE(sent_capacity == 0x0000000100000000ULL, "capacity not encoded correctly");
	ASSERT_EQ(payload[8], 0x01, "flags byte mismatch");

	return 0;
}

static int test_payload_inject_poison(void)
{
	struct cxlmi_cmd_memdev_inject_poison_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint64_t sent_addr;
	int rc;

	req.inject_poison_phy_addr = 0xDEADBEEF00001000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_inject_poison(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size should be 8 bytes");

	sent_addr = read_le64(payload);
	ASSERT_TRUE(sent_addr == 0xDEADBEEF00001000ULL, "address not encoded correctly");

	return 0;
}

static int test_payload_command_opcode(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, ret;
	uint8_t cmd_set, cmd;
	int rc;

	rsp.vendor_id = cpu_to_le16(0x1234);
	rsp.max_msg_size = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &ret);

	/* Verify the command set and opcode that were sent */
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, NULL, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x00, "command set should be 0x00 (INFOSTAT)");
	ASSERT_EQ(cmd, 0x01, "command should be 0x01 (IDENTIFY)");

	return 0;
}

static int test_payload_fmapi_bind_vppb(void)
{
	struct cxlmi_cmd_fmapi_bind_vppb_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.vcs_id = 0x02;
	req.vppb_id = 0x05;
	req.port_id = 0x07;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x52, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_bind_vppb(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x52, "command set should be 0x52 (FMAPI VS)");
	ASSERT_EQ(cmd, 0x01, "command should be 0x01 (BIND_VPPB)");
	ASSERT_EQ(payload[0], 0x02, "vcs_id mismatch");
	ASSERT_EQ(payload[1], 0x05, "vppb_id mismatch");
	ASSERT_EQ(payload[2], 0x07, "port_id mismatch");

	return 0;
}

/* --- Logs Commands (0x04) --- */

static int test_payload_get_log(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	uint8_t ret_buf[512];
	uint8_t rsp_data[256] = {0}; /* Mock response payload */
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint32_t offset, length;
	int rc;

	/* CEL UUID */
	memset(req.uuid, 0xAA, sizeof(req.uuid));
	req.offset = 0x00001000;
	req.length = 256;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				rsp_data, sizeof(rsp_data));
	rc = cxlmi_cmd_get_log(test_ep, NULL, &req, ret_buf);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 24, "payload size should be 24 bytes");
	ASSERT_EQ(payload[0], 0xAA, "uuid[0] mismatch");

	offset = read_le32(&payload[16]);
	length = read_le32(&payload[20]);
	ASSERT_EQ(offset, 0x00001000, "offset mismatch");
	ASSERT_EQ(length, 256, "length mismatch");

	return 0;
}

static int test_payload_clear_log(void)
{
	struct cxlmi_cmd_clear_log_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req.uuid, 0xBB, sizeof(req.uuid));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_clear_log(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size should be 16 bytes");
	ASSERT_EQ(payload[0], 0xBB, "uuid[0] mismatch");
	ASSERT_EQ(payload[15], 0xBB, "uuid[15] mismatch");

	return 0;
}

/* --- Memory Device Commands (0x40-0x48) --- */

static int test_payload_get_poison_list(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint64_t addr, len;
	int rc;

	req.get_poison_list_phy_addr = 0x0000100000000000ULL;
	req.get_poison_list_phy_addr_len = 0x0000000010000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, &ret, 0);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size should be 16 bytes");

	addr = read_le64(&payload[0]);
	len = read_le64(&payload[8]);
	ASSERT_TRUE(addr == 0x0000100000000000ULL, "phy_addr mismatch");
	ASSERT_TRUE(len == 0x0000000010000000ULL, "phy_addr_len mismatch");

	return 0;
}

static int test_payload_clear_poison(void)
{
	struct cxlmi_cmd_memdev_clear_poison_req req = {0};
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	uint64_t addr;
	int rc;

	req.clear_poison_phy_addr = 0xDEADBEEF12345640ULL;
	memset(req.clear_poison_write_data, 0x55, 64);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_clear_poison(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 72, "payload size should be 72 bytes");

	addr = read_le64(&payload[0]);
	ASSERT_TRUE(addr == 0xDEADBEEF12345640ULL, "phy_addr mismatch");
	ASSERT_EQ(payload[8], 0x55, "write_data[0] mismatch");
	ASSERT_EQ(payload[71], 0x55, "write_data[63] mismatch");

	return 0;
}

static int test_payload_scan_media(void)
{
	struct cxlmi_cmd_memdev_scan_media_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint64_t addr, len;
	int rc;

	req.scan_media_physaddr = 0x0000200000000000ULL;
	req.scan_media_physaddr_length = 0x0000000020000000ULL;
	req.scan_media_flags = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_scan_media(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 17, "payload size should be 17 bytes");

	addr = read_le64(&payload[0]);
	len = read_le64(&payload[8]);
	ASSERT_TRUE(addr == 0x0000200000000000ULL, "physaddr mismatch");
	ASSERT_TRUE(len == 0x0000000020000000ULL, "physaddr_length mismatch");
	ASSERT_EQ(payload[16], 0x01, "flags mismatch");

	return 0;
}

static int test_payload_set_alert_config(void)
{
	struct cxlmi_cmd_memdev_set_alert_config_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint16_t temp;
	int rc;

	req.valid_alert_actions = 0x1F;
	req.enable_alert_actions = 0x0F;
	req.life_used_programmable_warning_threshold = 80;
	req.device_over_temperature_programmable_warning_threshold = 85; /* 85 C */
	req.device_under_temperature_programmable_warning_threshold = 5;  /* 5 C */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_alert_config(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload[0], 0x1F, "valid_alert_actions mismatch");
	ASSERT_EQ(payload[1], 0x0F, "enable_alert_actions mismatch");
	ASSERT_EQ(payload[2], 80, "life_used threshold mismatch");

	temp = read_le16(&payload[4]);
	ASSERT_EQ(temp, 85, "over_temp threshold mismatch");

	return 0;
}

static int test_payload_set_shutdown_state(void)
{
	struct cxlmi_cmd_memdev_set_shutdown_state_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.state = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_shutdown_state(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 1, "payload size should be 1 byte");
	ASSERT_EQ(payload[0], 0x01, "state mismatch");

	return 0;
}

static int test_payload_get_dc_config(void)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp ret = {0};
	uint8_t rsp[DC_REGIONS_RSP_SZ(8, 1)] = { 3, 1 };
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.region_cnt = 8;
	req.start_region_id = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS, rsp,
				dc_regions_rsp(rsp, 8, 1));
	rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size should be 2 bytes");
	ASSERT_EQ(payload[0], 8, "region_cnt mismatch");
	ASSERT_EQ(payload[1], 2, "start_region_id mismatch");

	return 0;
}

static int test_payload_set_sld_qos_control(void)
{
	struct cxlmi_cmd_memdev_set_sld_qos_control_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.qos_telemetry_control = 0x01;
	req.egress_moderate_percentage = 50;
	req.egress_severe_percentage = 80;
	req.backpressure_sample_interval = 15;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x47, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_sld_qos_control(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 4, "payload size should be 4 bytes");
	ASSERT_EQ(payload[0], 0x01, "qos_telemetry_control mismatch");
	ASSERT_EQ(payload[1], 50, "egress_moderate_percentage mismatch");
	ASSERT_EQ(payload[2], 80, "egress_severe_percentage mismatch");
	ASSERT_EQ(payload[3], 15, "backpressure_sample_interval mismatch");

	return 0;
}

/* --- FM-API Commands (0x51-0x56) --- */

static int test_payload_fmapi_phys_port_control(void)
{
	struct cxlmi_cmd_fmapi_phys_port_control_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.ppb_id = 0x03;
	req.port_opcode = 0x02; /* Reset PPB */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_phys_port_control(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x51, "command set should be 0x51");
	ASSERT_EQ(cmd, 0x02, "command should be 0x02");
	ASSERT_EQ(payload_size, 2, "payload size should be 2 bytes");
	ASSERT_EQ(payload[0], 0x03, "ppb_id mismatch");
	ASSERT_EQ(payload[1], 0x02, "port_opcode mismatch");

	return 0;
}

static int test_payload_fmapi_unbind_vppb(void)
{
	struct cxlmi_cmd_fmapi_unbind_vppb_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.vcs_id = 0x01;
	req.vppb_id = 0x04;
	req.option = 0x01; /* Simulate Managed Hot-Remove */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x52, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_unbind_vppb(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x52, "command set should be 0x52");
	ASSERT_EQ(cmd, 0x02, "command should be 0x02");
	ASSERT_EQ(payload[0], 0x01, "vcs_id mismatch");
	ASSERT_EQ(payload[1], 0x04, "vppb_id mismatch");
	ASSERT_EQ(payload[2], 0x01, "option mismatch");

	return 0;
}

static int test_payload_clear_event_records(void)
{
	/* Use a buffer to hold the request with flexible array member */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_clear_event_records_req) +
			2 * sizeof(uint16_t)];
	struct cxlmi_cmd_clear_event_records_req *req =
		(struct cxlmi_cmd_clear_event_records_req *)req_buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->event_log = 0x03; /* Failure log */
	req->clear_flags = 0x01;
	req->nr_recs = 2;
	req->handles[0] = 0x1234;
	req->handles[1] = 0x5678;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_clear_event_records(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload[0], 0x03, "event_log mismatch");
	ASSERT_EQ(payload[1], 0x01, "clear_flags mismatch");
	ASSERT_EQ(payload[2], 2, "nr_recs mismatch");

	return 0;
}

static int test_payload_get_log_capabilities(void)
{
	struct cxlmi_cmd_get_log_capabilities_req req = {0};
	struct cxlmi_cmd_get_log_capabilities_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/* Set UUID to specific pattern */
	memset(req.uuid, 0xCC, sizeof(req.uuid));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x02, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_get_log_capabilities(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size should be 16 bytes");
	ASSERT_EQ(payload[0], 0xCC, "uuid[0] mismatch");
	ASSERT_EQ(payload[15], 0xCC, "uuid[15] mismatch");

	return 0;
}

static int test_payload_populate_log(void)
{
	struct cxlmi_cmd_populate_log_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/* Set UUID to specific pattern */
	memset(req.uuid, 0xDD, sizeof(req.uuid));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_populate_log(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size should be 16 bytes");
	ASSERT_EQ(payload[0], 0xDD, "uuid[0] mismatch");
	ASSERT_EQ(payload[15], 0xDD, "uuid[15] mismatch");

	return 0;
}

static int test_payload_get_supported_logs_sublist(void)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req req = {0};
	struct cxlmi_cmd_get_supported_logs_sublist_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.max_supported_log_entries = 16;
	req.start_log_entry_index = 4;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x05, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_get_supported_logs_sublist(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size should be 2 bytes");
	ASSERT_EQ(payload[0], 16, "max_supported_log_entries mismatch");
	ASSERT_EQ(payload[1], 4, "start_log_entry_index mismatch");

	return 0;
}

static int test_payload_fmapi_get_ld_allocations(void)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {0};
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.start_ld_id = 4;
	req.ld_allocation_list_limit = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x01, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size should be 2 bytes");
	ASSERT_EQ(payload[0], 4, "start_ld_id mismatch");
	ASSERT_EQ(payload[1], 8, "ld_allocation_list_limit mismatch");

	return 0;
}

static int test_payload_fmapi_set_qos_control(void)
{
	struct cxlmi_cmd_fmapi_set_qos_control_req req = {0};
	struct cxlmi_cmd_fmapi_set_qos_control_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint16_t recmpbasis;
	int rc;

	req.qos_telemetry_control = 0x03;
	req.egress_moderate_percentage = 45;
	req.egress_severe_percentage = 75;
	req.backpressure_sample_interval = 12;
	req.recmpbasis = 300;
	req.completion_collection_interval = 200;
	/* the response is the settings as set (Table 7-52) */
	memcpy(&ret, &req, sizeof(ret));
	ret.recmpbasis = cpu_to_le16(300);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x04, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_fmapi_set_qos_control(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 7, "payload size should be 7 bytes");
	ASSERT_EQ(payload[0], 0x03, "qos_telemetry_control mismatch");
	ASSERT_EQ(payload[1], 45, "egress_moderate_percentage mismatch");
	ASSERT_EQ(payload[2], 75, "egress_severe_percentage mismatch");
	ASSERT_EQ(payload[3], 12, "backpressure_sample_interval mismatch");

	recmpbasis = read_le16(&payload[4]);
	ASSERT_EQ(recmpbasis, 300, "recmpbasis mismatch");
	ASSERT_EQ(payload[6], 200, "completion_collection_interval mismatch");

	return 0;
}

static int test_payload_memdev_get_lsa(void)
{
	struct cxlmi_cmd_memdev_get_lsa_req req = {0};
	uint8_t ret_buf[64] = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint32_t offset, length;
	int rc;

	req.offset = 0x00001234;
	req.length = 0x00000040;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x02, CXLMI_RET_SUCCESS, ret_buf, 64);
	rc = cxlmi_cmd_memdev_get_lsa(test_ep, NULL, &req, ret_buf);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size should be 8 bytes");

	offset = read_le32(&payload[0]);
	length = read_le32(&payload[4]);
	ASSERT_EQ(offset, 0x00001234, "offset mismatch");
	ASSERT_EQ(length, 0x00000040, "length mismatch");

	return 0;
}

static int test_payload_get_scan_media_capabilities(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req req = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp ret = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint64_t addr, len;
	int rc;

	req.get_scan_media_capabilities_start_physaddr = 0x0000300000000000ULL;
	req.get_scan_media_capabilities_physaddr_length = 0x0000000040000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size should be 16 bytes");

	addr = read_le64(&payload[0]);
	len = read_le64(&payload[8]);
	ASSERT_TRUE(addr == 0x0000300000000000ULL, "start_physaddr mismatch");
	ASSERT_TRUE(len == 0x0000000040000000ULL, "physaddr_length mismatch");

	return 0;
}

static int test_payload_transfer_fw(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_transfer_fw_req) + 16];
	struct cxlmi_cmd_transfer_fw_req *req =
		(struct cxlmi_cmd_transfer_fw_req *)req_buf;
	uint8_t payload[256];
	size_t payload_size = sizeof(payload);
	uint32_t offset;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->action = 0x02;
	req->slot = 0x01;
	req->offset = 0x00001000;
	memset(req->data, 0x55, 16);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_transfer_fw(test_ep, NULL, req, 16);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (0x80 bytes) + data (16 bytes) */
	ASSERT_EQ(payload_size, 0x80 + 16, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x02, "action mismatch");
	ASSERT_EQ(payload[1], 0x01, "slot mismatch");
	offset = read_le32(&payload[4]);
	ASSERT_EQ(offset, 0x00001000, "offset mismatch");
	/* Check data starts at offset 0x80 */
	ASSERT_EQ(payload[0x80], 0x55, "data[0] mismatch");
	ASSERT_EQ(payload[0x80 + 15], 0x55, "data[15] mismatch");

	return 0;
}

static int test_payload_memdev_set_lsa(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_set_lsa_req) + 32];
	struct cxlmi_cmd_memdev_set_lsa_req *req =
		(struct cxlmi_cmd_memdev_set_lsa_req *)req_buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint32_t offset;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->offset = 0x00000100;
	memset(req->data, 0xAA, 32);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_lsa(test_ep, NULL, req, 32);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (8 bytes: offset + rsvd) + data (32 bytes) */
	ASSERT_EQ(payload_size, 8 + 32, "payload size mismatch");
	offset = read_le32(&payload[0]);
	ASSERT_EQ(offset, 0x00000100, "offset mismatch");
	/* Check data starts at offset 8 */
	ASSERT_EQ(payload[8], 0xAA, "data[0] mismatch");
	ASSERT_EQ(payload[8 + 31], 0xAA, "data[31] mismatch");

	return 0;
}

static int test_payload_memdev_add_dc_response(void)
{
	/* Extent size is 24 bytes (8 + 8 + 8) */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_add_dc_response_req) + 2 * 24];
	struct cxlmi_cmd_memdev_add_dc_response_req *req =
		(struct cxlmi_cmd_memdev_add_dc_response_req *)req_buf;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	uint32_t extent_count;
	uint64_t dpa, len;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->updated_extent_list_size = 2;
	req->flags = 0x01;
	req->extents[0].start_dpa = 0x0000100000000000ULL;
	req->extents[0].len = 0x0000000010000000ULL;
	req->extents[1].start_dpa = 0x0000200000000000ULL;
	req->extents[1].len = 0x0000000020000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_add_dc_response(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (8 bytes) + 2 extents (24 bytes each) */
	ASSERT_EQ(payload_size, 8 + 2 * 24, "payload size mismatch");

	extent_count = read_le32(&payload[0]);
	ASSERT_EQ(extent_count, 2, "extent count mismatch");
	ASSERT_EQ(payload[4], 0x01, "flags mismatch");

	/* Check first extent at offset 8 */
	dpa = read_le64(&payload[8]);
	len = read_le64(&payload[16]);
	ASSERT_TRUE(dpa == 0x0000100000000000ULL, "extent[0] dpa mismatch");
	ASSERT_TRUE(len == 0x0000000010000000ULL, "extent[0] len mismatch");

	/* Check second extent at offset 8 + 24 = 32 */
	dpa = read_le64(&payload[32]);
	len = read_le64(&payload[40]);
	ASSERT_TRUE(dpa == 0x0000200000000000ULL, "extent[1] dpa mismatch");
	ASSERT_TRUE(len == 0x0000000020000000ULL, "extent[1] len mismatch");

	return 0;
}

static int test_payload_memdev_release_dc(void)
{
	/* Extent size is 24 bytes (8 + 8 + 8) */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_release_dc_req) + 24];
	struct cxlmi_cmd_memdev_release_dc_req *req =
		(struct cxlmi_cmd_memdev_release_dc_req *)req_buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint32_t extent_count;
	uint64_t dpa, len;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->updated_extent_list_size = 1;
	req->flags = 0x01;
	req->extents[0].start_dpa = 0x0000300000000000ULL;
	req->extents[0].len = 0x0000000030000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_release_dc(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (8 bytes) + 1 extent (24 bytes) */
	ASSERT_EQ(payload_size, 8 + 24, "payload size mismatch");

	extent_count = read_le32(&payload[0]);
	ASSERT_EQ(extent_count, 1, "extent count mismatch");
	ASSERT_EQ(payload[4], 0x01, "flags mismatch");

	dpa = read_le64(&payload[8]);
	len = read_le64(&payload[16]);
	ASSERT_TRUE(dpa == 0x0000300000000000ULL, "extent[0] dpa mismatch");
	ASSERT_TRUE(len == 0x0000000030000000ULL, "extent[0] len mismatch");

	return 0;
}

static int test_payload_fmapi_set_ld_allocations(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_req) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *req =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)ret_buf;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	uint64_t r1, r2;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->number_ld = 2;
	req->start_ld_id = 0;
	req->ld_allocation_list[0].range_1_allocation_mult = 0x100;
	req->ld_allocation_list[0].range_2_allocation_mult = 0x200;
	req->ld_allocation_list[1].range_1_allocation_mult = 0x300;
	req->ld_allocation_list[1].range_2_allocation_mult = 0x400;

	rsp->number_ld = 2;
	rsp->start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x02, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL, req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (4 bytes) + 2 allocations (16 bytes each) */
	ASSERT_EQ(payload_size, 4 + 2 * 16, "payload size mismatch");

	ASSERT_EQ(payload[0], 2, "number_ld mismatch");
	ASSERT_EQ(payload[1], 0, "start_ld_id mismatch");

	/* Check first allocation at offset 4 */
	r1 = read_le64(&payload[4]);
	r2 = read_le64(&payload[12]);
	ASSERT_EQ(r1, 0x100, "alloc[0] range_1 mismatch");
	ASSERT_EQ(r2, 0x200, "alloc[0] range_2 mismatch");

	/* Check second allocation at offset 4 + 16 = 20 */
	r1 = read_le64(&payload[20]);
	r2 = read_le64(&payload[28]);
	ASSERT_EQ(r1, 0x300, "alloc[1] range_1 mismatch");
	ASSERT_EQ(r2, 0x400, "alloc[1] range_2 mismatch");

	return 0;
}

static int test_payload_fmapi_set_qos_allocated_bw(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *req =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)ret_buf;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->number_ld = 4;
	req->start_ld_id = 0;
	req->qos_allocation_fraction[0] = 0x10;
	req->qos_allocation_fraction[1] = 0x20;
	req->qos_allocation_fraction[2] = 0x30;
	req->qos_allocation_fraction[3] = 0x40;

	rsp->number_ld = 4;
	rsp->start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x07, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_set_qos_allocated_bw(test_ep, NULL, req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (2 bytes) + 4 fractions (1 byte each) */
	ASSERT_EQ(payload_size, 2 + 4, "payload size mismatch");

	ASSERT_EQ(payload[0], 4, "number_ld mismatch");
	ASSERT_EQ(payload[1], 0, "start_ld_id mismatch");
	ASSERT_EQ(payload[2], 0x10, "fraction[0] mismatch");
	ASSERT_EQ(payload[3], 0x20, "fraction[1] mismatch");
	ASSERT_EQ(payload[4], 0x30, "fraction[2] mismatch");
	ASSERT_EQ(payload[5], 0x40, "fraction[3] mismatch");

	return 0;
}

static int test_payload_fmapi_set_qos_bw_limit(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req) + 3];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *req =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + 3];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + 3];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)ret_buf;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->number_ld = 3;
	req->start_ld_id = 1;
	req->qos_limit_fraction[0] = 0xAA;
	req->qos_limit_fraction[1] = 0xBB;
	req->qos_limit_fraction[2] = 0xCC;

	rsp->number_ld = 3;
	rsp->start_ld_id = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x09, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_set_qos_bw_limit(test_ep, NULL, req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (2 bytes) + 3 fractions (1 byte each) */
	ASSERT_EQ(payload_size, 2 + 3, "payload size mismatch");

	ASSERT_EQ(payload[0], 3, "number_ld mismatch");
	ASSERT_EQ(payload[1], 1, "start_ld_id mismatch");
	ASSERT_EQ(payload[2], 0xAA, "fraction[0] mismatch");
	ASSERT_EQ(payload[3], 0xBB, "fraction[1] mismatch");
	ASSERT_EQ(payload[4], 0xCC, "fraction[2] mismatch");

	return 0;
}

static int test_payload_security_send(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_security_send_req) + 16];
	struct cxlmi_cmd_memdev_security_send_req *req =
		(struct cxlmi_cmd_memdev_security_send_req *)req_buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint16_t sp_specific;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->security_protocol = 0xEC;
	req->sp_specific = 0x1234;
	memset(req->data, 0x77, 16);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x46, 0x00, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_security_send(test_ep, NULL, req, 16);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (8 bytes) + data (16 bytes) */
	ASSERT_EQ(payload_size, 8 + 16, "payload size mismatch");

	ASSERT_EQ(payload[0], 0xEC, "security_protocol mismatch");
	sp_specific = read_le16(&payload[1]);
	ASSERT_EQ(sp_specific, 0x1234, "sp_specific mismatch");
	/* Data starts at offset 8 */
	ASSERT_EQ(payload[8], 0x77, "data[0] mismatch");
	ASSERT_EQ(payload[8 + 15], 0x77, "data[15] mismatch");

	return 0;
}

/*
 * The most DPA ranges one request can carry: the CCI payload length bounds
 * the 8-byte header plus 16 bytes per range.
 */
#define SANITIZE_MAX_RANGES ((CCI_PAYLOAD_MAX - 8) / 16)

static struct cxlmi_cmd_memdev_media_operations_sanitize_req *
sanitize_req_alloc(uint32_t count)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req;

	req = calloc(1, sizeof(*req) + (size_t)count * sizeof(req->dpa_range_list[0]));
	if (req)
		req->dpa_range_count = count;
	return req;
}

/* As many ranges as fit in one request are sent whole. */
static int test_payload_media_operations_sanitize_max_ranges(void)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req;
	size_t payload_size = 8 + (size_t)SANITIZE_MAX_RANGES * 16;
	uint8_t *payload;
	unsigned int sent, returned;
	uint64_t dpa;
	int rc;

	req = sanitize_req_alloc(SANITIZE_MAX_RANGES);
	payload = malloc(payload_size);
	if (!req || !payload || setup()) {
		free(req);
		free(payload);
		ASSERT_TRUE(0, "alloc or setup failed");
	}
	req->dpa_range_list[SANITIZE_MAX_RANGES - 1].starting_dpa = 0x1234000;

	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_media_operations_sanitize(test_ep, NULL, req);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	dpa = read_le64(&payload[8 + (SANITIZE_MAX_RANGES - 1) * 16]);
	free(req);
	free(payload);

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(sent, 1, "expected one command sent");
	ASSERT_EQ(payload_size, 8 + (size_t)SANITIZE_MAX_RANGES * 16,
		  "payload size mismatch");
	ASSERT_TRUE(dpa == 0x1234000, "last range mismatch");
	return 0;
}

/* One range more than a request can carry is refused before sending. */
static int test_payload_media_operations_sanitize_too_many_ranges(void)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req;
	unsigned int sent, returned;
	int rc;

	req = sanitize_req_alloc(SANITIZE_MAX_RANGES + 1);
	ASSERT_TRUE(req, "alloc failed");

	if (setup()) {
		free(req);
		ASSERT_TRUE(0, "setup failed");
	}
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_media_operations_sanitize(test_ep, NULL, req);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	teardown();
	free(req);

	ASSERT_EQ(rc, -EINVAL, "too many ranges must fail");
	ASSERT_EQ(sent, 0, "nothing should be sent");
	return 0;
}

/*
 * A count whose request size wraps a 32-bit size_t (2^28 ranges of 16
 * bytes is 2^32 bytes) is refused before the ranges are read.
 */
static int test_payload_media_operations_sanitize_wrapping_count(void)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req;
	unsigned int sent, returned;
	int rc;

	req = sanitize_req_alloc(1);
	ASSERT_TRUE(req, "alloc failed");
	req->dpa_range_count = 0x10000000;

	if (setup()) {
		free(req);
		ASSERT_TRUE(0, "setup failed");
	}
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_media_operations_sanitize(test_ep, NULL, req);
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	teardown();
	free(req);

	ASSERT_EQ(rc, -EINVAL, "a wrapping count must fail");
	ASSERT_EQ(sent, 0, "nothing should be sent");
	return 0;
}

/*
 * Send LD CXL.io Memory Request (5302h) puts LD ID at 04h, Transaction
 * Length at 06h, Transaction Address at 08h and a write's Transaction Data
 * at 10h (CXL r4.0 Table 7-43): the field at 01h runs to bit 23.
 */
static int test_payload_send_ld_cxlio_mem_request_layout(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 8] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 8] = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req = (void *)req_buf;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret = (void *)ret_buf;
	uint8_t reply[12] = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t want[0x18] = {
		0x11,				/* Port ID */
		0x00, 0xf0, 0x83,		/* First, Last DW BE, write */
		0x33, 0x22,			/* LD ID */
		0x08, 0x00,			/* Transaction Length */
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
		0xa1, 0xa2, 0xa3, 0xa4,		/* Transaction Data */
		0xa5, 0xa6, 0xa7, 0xa8,
	};
	int rc;

	req->port_id = 0x11;
	/* two Dwords: all of the first, the low two bytes of the last */
	CXLMI_CXLIO_FIELDS_SET(req->transaction_fields,
			       CXLMI_CXLIO_FIRST_DW_BE_MASK |
			       0x3 << CXLMI_CXLIO_LAST_DW_BE_SHIFT |
			       CXLMI_CXLIO_TRANSACTION_WRITE);
	ASSERT_EQ(CXLMI_CXLIO_FIELDS_GET(req->transaction_fields) &
		  CXLMI_CXLIO_LAST_DW_BE_MASK, 0x030000, "Last Dword Byte Enable");
	req->ld_id = 0x2233;
	req->transaction_len = 8;
	req->transaction_addr = 0x0102030405060708ULL;
	memcpy(req->transaction_data, "\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8", 8);
	write_le16(reply, 8);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, sizeof(want), "payload size mismatch");
	ASSERT_TRUE(!memcmp(payload, want, sizeof(want)), "payload layout mismatch");
	return 0;
}

/*
 * A read sends the 10h bytes before Transaction Data, "Write data. Valid
 * only for write transactions" (CXL r4.0 Table 7-43), whatever Transaction
 * Length says, and its Return Data is copied, as many bytes as Return Size
 * says.
 */
static int test_payload_send_ld_cxlio_mem_request_read(void)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 4 + 16] = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret = (void *)ret_buf;
	uint8_t req_buf[sizeof(*req)] = {0};
	uint8_t reply[8] = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/* a request with room for no data: a read has none */
	req = (void *)req_buf;
	req->transaction_len = 4;
	write_le16(reply, 4);
	memcpy(&reply[4], "\xde\xad\xbe\xef", 4);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 0x10, "a read carries no Transaction Data");
	ASSERT_EQ(read_le16(&payload[6]), 4, "Transaction Length");
	ASSERT_EQ(ret->return_size, 4, "return_size mismatch");
	ASSERT_TRUE(!memcmp(ret->return_data, "\xde\xad\xbe\xef", 4),
		    "return data mismatch");
	return 0;
}

/*
 * A read reply whose Return Size is more than was asked for fails with
 * EOVERFLOW, and one whose Return Size is within what was asked for but more
 * than the reply carries with EPROTO: nothing past the caller's room is
 * written.
 */
static int test_payload_send_ld_cxlio_mem_request_bad_return_size(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 4] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 4 + 16] = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req = (void *)req_buf;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret = (void *)ret_buf;
	uint8_t reply[8] = {0};
	uint8_t *canary = ret->return_data + 4;
	int rc_big, rc_short, i;

	memset(canary, 0x5a, 16);
	req->transaction_len = 4;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* 10h bytes for 4 asked, of which the reply carries 4 */
	write_le16(reply, 0x0010);
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc_big = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);

	/* the 4 bytes asked for, in a reply that carries 2 */
	write_le16(reply, 0x0004);
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, sizeof(reply) - 2);
	rc_short = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc_big, -EOVERFLOW, "a Return Size past what was asked must fail");
	ASSERT_EQ(rc_short, -EPROTO, "a Return Size past the reply must fail");
	for (i = 0; i < 16; i++)
		ASSERT_EQ(canary[i], 0x5a, "wrote past the asked-for data");
	return 0;
}

/*
 * A write reply carries no Return Data (CXL r4.0 Table 7-44): Return Size
 * is the bytes written, and nothing is copied into the caller's buffer.
 */
static int test_payload_send_ld_cxlio_mem_request_write(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 4] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 4 + 16] = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req = (void *)req_buf;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret = (void *)ret_buf;
	uint8_t reply[8] = {0};
	uint8_t *canary = ret->return_data;
	int rc, i;

	memset(canary, 0x5a, 4 + 16);
	CXLMI_CXLIO_FIELDS_SET(req->transaction_fields,
			       CXLMI_CXLIO_TRANSACTION_WRITE);
	req->transaction_len = 4;
	write_le16(reply, 4);
	memset(&reply[4], 0xee, 4);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, sizeof(reply));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->return_size, 4, "return_size mismatch");
	for (i = 0; i < 4 + 16; i++)
		ASSERT_EQ(canary[i], 0x5a, "a write must not copy Return Data");
	return 0;
}

/*
 * Transaction Length is "up to a maximum of 4 KB (1000h)" (CXL r4.0 Table
 * 7-43), for the device to enforce: a longer one is sent as given, with
 * as many bytes of a write's Transaction Data, and a read has room for as
 * many bytes of Return Data. Nothing is cut to 4 KB behind the caller.
 */
static int test_payload_send_ld_cxlio_mem_request_past_4k(void)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret;
	const size_t len = 0x1001;
	size_t req_buf_sz = sizeof(*req) + len, ret_buf_sz = sizeof(*ret) + len;
	size_t payload_size = 0x10 + len + 1, reply_sz = 4 + len;
	uint8_t *payload, *reply;
	int rc_wr, rc_rd;
	uint16_t trans_len = 0, rd_size;
	uint8_t last_wr = 0, last_rd;

	req = calloc(1, req_buf_sz);
	ret = calloc(1, ret_buf_sz);
	payload = calloc(1, payload_size);
	reply = calloc(1, reply_sz);
	if (!req || !ret || !payload || !reply || setup()) {
		free(req);
		free(ret);
		free(payload);
		free(reply);
		ASSERT_TRUE(0, "setup failed");
	}

	/* a write of 1001h bytes */
	CXLMI_CXLIO_FIELDS_SET(req->transaction_fields,
			       CXLMI_CXLIO_TRANSACTION_WRITE);
	req->transaction_len = len;
	memset(req->transaction_data, 0x77, len);
	write_le16(reply, len);
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, 4);
	rc_wr = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req,
							  ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
				    &payload_size);
	if (payload_size == 0x10 + len) {
		trans_len = read_le16(&payload[6]);
		last_wr = payload[0x10 + len - 1];
	}

	/* a read of 1001h bytes, all returned */
	CXLMI_CXLIO_FIELDS_SET(req->transaction_fields, 0);
	memset(&reply[4], 0x66, len);
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				reply, reply_sz);
	rc_rd = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req,
							  ret);
	teardown();
	rd_size = ret->return_size;
	last_rd = ret->return_data[len - 1];
	free(req);
	free(ret);
	free(payload);
	free(reply);

	ASSERT_EQ(rc_wr, CXLMI_RET_SUCCESS, "write failed");
	ASSERT_EQ(payload_size, 0x10 + len, "write payload size");
	ASSERT_EQ(trans_len, len, "Transaction Length");
	ASSERT_EQ(last_wr, 0x77, "last byte of Transaction Data");
	ASSERT_EQ(rc_rd, CXLMI_RET_SUCCESS, "read failed");
	ASSERT_EQ(rd_size, len, "Return Size");
	ASSERT_EQ(last_rd, 0x66, "last byte of Return Data");
	return 0;
}

/* Get DC Configuration reports each region's Flags (CXL r4.0 Table 8-347). */
static int test_payload_memdev_get_dc_config_flags(void)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp ret;
	uint8_t rsp[DC_REGIONS_RSP_SZ(8, 2)] = { 2, 2 };
	size_t len;
	int rc;

	req.region_cnt = 2;
	len = dc_regions_rsp(rsp, 8, 2);
	rsp[8 + 0x24] = 0x01;			/* region 0 Flags */
	rsp[8 + DC_REGION_SZ + 0x24] = 0x00;	/* region 1 Flags */

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS,
				rsp, len);
	memset(&ret, 0xff, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.region_configs[0].flags, 0x01, "region 0 flags mismatch");
	ASSERT_EQ(ret.region_configs[1].flags, 0x00, "region 1 flags mismatch");
	return 0;
}

/*
 * The most extents one Add DC Response or Release DC request can carry:
 * the 8-byte header plus 24 bytes per extent within the CCI payload length.
 */
#define DC_RSP_MAX_EXTENTS ((CCI_PAYLOAD_MAX - 8) / 24)

/* Room for a request one extent too big, and a payload copy of the largest */
static uint8_t dc_req_buf[0x100000 + 0x100];
static uint8_t dc_payload_buf[0x100000];

static int dc_rsp_send(int op, void *req)
{
	if (op == 0)
		return cxlmi_cmd_memdev_add_dc_response(test_ep, NULL, req);
	return cxlmi_cmd_memdev_release_dc(test_ep, NULL, req);
}

/* As many extents as fit are sent whole, for 4802h and 4803h alike. */
static int test_payload_dc_response_max_extents(void)
{
	struct cxlmi_cmd_memdev_add_dc_response_req *req = (void *)dc_req_buf;
	size_t full = 8 + (size_t)DC_RSP_MAX_EXTENTS * 24, payload_size;
	unsigned int sent, returned;
	uint64_t dpa;
	int rc, op;

	_Static_assert(!(sizeof(*req) + (size_t)(DC_RSP_MAX_EXTENTS + 1) *
			   sizeof(req->extents[0]) > sizeof(dc_req_buf)), "test buffer layout");

	for (op = 0; op < 2; op++) {
		memset(dc_req_buf, 0, sizeof(dc_req_buf));
		req->updated_extent_list_size = DC_RSP_MAX_EXTENTS;
		req->extents[DC_RSP_MAX_EXTENTS - 1].start_dpa = 0x1234000;
		payload_size = sizeof(dc_payload_buf);

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x48, 0x02 + op,
					CXLMI_RET_SUCCESS, NULL, 0);
		rc = dc_rsp_send(op, req);
		cxlmi_mock_get_stats(test_ep, &sent, &returned);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, dc_payload_buf,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(sent, 1, "expected one command sent");
		ASSERT_EQ(payload_size, full, "payload size mismatch");
		dpa = read_le64(&dc_payload_buf[full - 24]);
		ASSERT_TRUE(dpa == 0x1234000, "last extent mismatch");
	}
	return 0;
}

/*
 * One extent more than fits, and a count whose size wraps a 32-bit size_t
 * (0x0aaaaaab * 24 is 2^32 + 8), are refused before anything is sent.
 */
static int test_payload_dc_response_too_many_extents(void)
{
	static const uint32_t counts[] = { DC_RSP_MAX_EXTENTS + 1, 0x0aaaaaab };
	struct cxlmi_cmd_memdev_add_dc_response_req *req = (void *)dc_req_buf;
	unsigned int sent, returned;
	int rc, op, c;

	memset(dc_req_buf, 0, sizeof(dc_req_buf));
	for (c = 0; c < 2; c++) {
		for (op = 0; op < 2; op++) {
			req->updated_extent_list_size = counts[c];
			ASSERT_EQ(setup(), 0, "setup failed");
			cxlmi_mock_set_response(test_ep, 0x48, 0x02 + op,
						CXLMI_RET_SUCCESS, NULL, 0);
			rc = dc_rsp_send(op, req);
			cxlmi_mock_get_stats(test_ep, &sent, &returned);
			teardown();

			ASSERT_EQ(rc, -EINVAL, "too many extents must fail");
			ASSERT_EQ(sent, 0, "nothing should be sent");
		}
	}
	return 0;
}

/*
 * The most extents one Initiate DC Add or Release request can carry: the
 * 32-byte header plus 40 bytes per extent within the CCI payload length.
 */
#define DC_INIT_MAX_EXTENTS ((CCI_PAYLOAD_MAX - 0x20) / 0x28)

/*
 * Both requests have a 32-byte header with Extent Count at 1Ch and the
 * same extent format, so one buffer serves both.
 */
static int dc_init_send(int op, uint32_t count, uint64_t last_dpa)
{
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *add = (void *)dc_req_buf;
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *rel = (void *)dc_req_buf;

	_Static_assert(!(sizeof(*add) != 0x20 || sizeof(*rel) != 0x20), "test buffer layout");
	_Static_assert(!(sizeof(add->extents[0]) != 0x28 ||
			   sizeof(rel->extents[0]) != 0x28), "test buffer layout");
	_Static_assert(!(0x20 + (size_t)(DC_INIT_MAX_EXTENTS + 1) * 0x28 >
			   sizeof(dc_req_buf)), "test buffer layout");

	memset(dc_req_buf, 0, sizeof(dc_req_buf));
	if (op == 0) {
		add->extent_count = count;
		if (last_dpa)
			add->extents[count - 1].start_dpa = last_dpa;
		return cxlmi_cmd_fmapi_initiate_dc_add(test_ep, NULL, add);
	}
	rel->extent_count = count;
	if (last_dpa)
		rel->extents[count - 1].start_dpa = last_dpa;
	return cxlmi_cmd_fmapi_initiate_dc_release(test_ep, NULL, rel);
}

/* As many extents as fit are sent whole, for 5604h and 5605h alike. */
static int test_payload_initiate_dc_max_extents(void)
{
	size_t full = 0x20 + (size_t)DC_INIT_MAX_EXTENTS * 0x28, payload_size;
	unsigned int sent, returned;
	uint64_t dpa;
	int rc, op;

	for (op = 0; op < 2; op++) {
		payload_size = sizeof(dc_payload_buf);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x56, 0x04 + op,
					CXLMI_RET_SUCCESS, NULL, 0);
		rc = dc_init_send(op, DC_INIT_MAX_EXTENTS, 0x1234000);
		cxlmi_mock_get_stats(test_ep, &sent, &returned);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, dc_payload_buf,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(sent, 1, "expected one command sent");
		ASSERT_EQ(payload_size, full, "payload size mismatch");
		dpa = read_le64(&dc_payload_buf[full - 0x28]);
		ASSERT_TRUE(dpa == 0x1234000, "last extent mismatch");
	}
	return 0;
}

/*
 * One extent more than fits, and a count whose size wraps 32 bits
 * (0x06666667 * 40 is 2^32 + 24), are refused before anything is sent.
 */
static int test_payload_initiate_dc_too_many_extents(void)
{
	static const uint32_t counts[] = { DC_INIT_MAX_EXTENTS + 1, 0x06666667 };
	unsigned int sent, returned;
	int rc, op, c;

	for (c = 0; c < 2; c++) {
		for (op = 0; op < 2; op++) {
			ASSERT_EQ(setup(), 0, "setup failed");
			cxlmi_mock_set_response(test_ep, 0x56, 0x04 + op,
						CXLMI_RET_SUCCESS, NULL, 0);
			rc = dc_init_send(op, counts[c], 0);
			cxlmi_mock_get_stats(test_ep, &sent, &returned);
			teardown();

			ASSERT_EQ(rc, -EINVAL, "too many extents must fail");
			ASSERT_EQ(sent, 0, "nothing should be sent");
		}
	}
	return 0;
}

static int test_payload_media_operations_sanitize(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_media_operations_sanitize_req) +
			2 * sizeof(struct cxlmi_cmd_memdev_media_ops_dpa_range_list_entry)];
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req =
		(struct cxlmi_cmd_memdev_media_operations_sanitize_req *)req_buf;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	uint32_t count;
	uint64_t dpa, len;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->media_operation_class = CXLMI_MEDIA_OP_CLASS_SANITIZE;
	req->media_operation_subclass = CXLMI_MEDIA_OP_SUBCLASS_ZERO;
	req->dpa_range_count = 2;
	req->dpa_range_list[0].starting_dpa = 0x0000400000000000ULL;
	req->dpa_range_list[0].length = 0x0000000010000000ULL;
	req->dpa_range_list[1].starting_dpa = 0x0000500000000000ULL;
	req->dpa_range_list[1].length = 0x0000000020000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_media_operations_sanitize(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (8 bytes) + 2 ranges (16 bytes each) */
	ASSERT_EQ(payload_size, 8 + 2 * 16, "payload size mismatch");

	ASSERT_EQ(payload[0], 0x01, "media_operation_class mismatch");
	ASSERT_EQ(payload[1], 0x01, "media_operation_subclass mismatch");
	count = read_le32(&payload[4]);
	ASSERT_EQ(count, 2, "dpa_range_count mismatch");

	/* First range at offset 8 */
	dpa = read_le64(&payload[8]);
	len = read_le64(&payload[16]);
	ASSERT_TRUE(dpa == 0x0000400000000000ULL, "range[0] dpa mismatch");
	ASSERT_TRUE(len == 0x0000000010000000ULL, "range[0] len mismatch");

	/* Second range at offset 8 + 16 = 24 */
	dpa = read_le64(&payload[24]);
	len = read_le64(&payload[32]);
	ASSERT_TRUE(dpa == 0x0000500000000000ULL, "range[1] dpa mismatch");
	ASSERT_TRUE(len == 0x0000000020000000ULL, "range[1] len mismatch");

	return 0;
}

static int test_payload_fmapi_get_phys_port_state(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 3];
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			3 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			3 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)ret_buf;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->num_ports = 3;
	req->ports[0] = 0x01;
	req->ports[1] = 0x02;
	req->ports[2] = 0x05;

	rsp->num_ports = 3;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (1 byte) + 3 port IDs (1 byte each) */
	ASSERT_EQ(payload_size, 1 + 3, "payload size mismatch");

	ASSERT_EQ(payload[0], 3, "num_ports mismatch");
	ASSERT_EQ(payload[1], 0x01, "port[0] mismatch");
	ASSERT_EQ(payload[2], 0x02, "port[1] mismatch");
	ASSERT_EQ(payload[3], 0x05, "port[2] mismatch");

	return 0;
}

static int test_payload_set_feature(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_set_feature_req) + 8];
	struct cxlmi_cmd_set_feature_req *req =
		(struct cxlmi_cmd_set_feature_req *)req_buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint32_t flags;
	uint16_t offset;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	/* Set a test UUID */
	memset(req->feature_id, 0xAB, sizeof(req->feature_id));
	req->set_feature_flags = 0x00000003;
	req->offset = 0x0100;
	req->version = 0x01;
	memset(req->feature_data, 0x55, 8);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_feature(test_ep, NULL, req, 8);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* feature_id(16) + flags(4) + offset(2) + version(1) + rsvd(9) + feature_data(8) = 40 */
	ASSERT_EQ(payload_size, 32 + 8, "payload size mismatch");
	ASSERT_EQ(payload[0], 0xAB, "feature_id[0] mismatch");
	flags = read_le32(&payload[16]);
	ASSERT_EQ(flags, 0x00000003, "flags mismatch");
	offset = read_le16(&payload[20]);
	ASSERT_EQ(offset, 0x0100, "offset mismatch");
	ASSERT_EQ(payload[22], 0x01, "version mismatch");
	/* feature_data starts at offset 32 (after 16+4+2+1+9 = 32 bytes) */
	ASSERT_EQ(payload[32], 0x55, "feature_data[0] mismatch");

	return 0;
}

static int test_payload_get_feature(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	FEATURE_RET(ret, 0x40);
	uint8_t data[0x40] = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint16_t offset, count;
	int rc;

	memset(req.feature_id, 0xCD, sizeof(req.feature_id));
	req.offset = 0x0200;
	req.count = 0x0040;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_SUCCESS, data, sizeof(data));
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 21, "payload size mismatch");
	ASSERT_EQ(payload[0], 0xCD, "feature_id[0] mismatch");
	offset = read_le16(&payload[16]);
	ASSERT_EQ(offset, 0x0200, "offset mismatch");
	count = read_le16(&payload[18]);
	ASSERT_EQ(count, 0x0040, "count mismatch");

	return 0;
}

static int test_payload_memdev_set_passphrase(void)
{
	struct cxlmi_cmd_memdev_set_passphrase_req req = {0};
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_USER;
	memset(req.current_passphrase, 0x11, sizeof(req.current_passphrase));
	memset(req.new_passphrase, 0x22, sizeof(req.new_passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_passphrase(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* passphrase_type(1) + rsvd(31) + current(32) + new(32) = 96 bytes */
	ASSERT_EQ(payload_size, 96, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x01, "passphrase_type mismatch");
	/* current_passphrase at offset 32 (after type + rsvd) */
	ASSERT_EQ(payload[32], 0x11, "current_passphrase[0] mismatch");
	ASSERT_EQ(payload[63], 0x11, "current_passphrase[31] mismatch");
	/* new_passphrase at offset 64 */
	ASSERT_EQ(payload[64], 0x22, "new_passphrase[0] mismatch");
	ASSERT_EQ(payload[95], 0x22, "new_passphrase[31] mismatch");

	return 0;
}

static int test_payload_memdev_disable_passphrase(void)
{
	struct cxlmi_cmd_memdev_disable_passphrase_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_USER;
	memset(req.passphrase, 0x33, sizeof(req.passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_disable_passphrase(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* passphrase_type(1) + rsvd(31) + passphrase(32) = 64 bytes */
	ASSERT_EQ(payload_size, 64, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x01, "passphrase_type mismatch");
	/* passphrase at offset 32 (after type + rsvd) */
	ASSERT_EQ(payload[32], 0x33, "passphrase[0] mismatch");
	ASSERT_EQ(payload[63], 0x33, "passphrase[31] mismatch");

	return 0;
}

static int test_payload_memdev_unlock(void)
{
	struct cxlmi_cmd_memdev_unlock_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req.current_passphrase, 0x44, sizeof(req.current_passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_unlock(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* current_passphrase(32) = 32 bytes */
	ASSERT_EQ(payload_size, 32, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x44, "current_passphrase[0] mismatch");
	ASSERT_EQ(payload[31], 0x44, "current_passphrase[31] mismatch");

	return 0;
}

static int test_payload_memdev_passphrase_secure_erase(void)
{
	struct cxlmi_cmd_memdev_passphrase_secure_erase_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_USER;
	memset(req.passphrase, 0x55, sizeof(req.passphrase));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_passphrase_secure_erase(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* passphrase_type(1) + rsvd(31) + passphrase(32) = 64 bytes */
	ASSERT_EQ(payload_size, 64, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x01, "passphrase_type mismatch");
	/* passphrase at offset 32 (after type + rsvd) */
	ASSERT_EQ(payload[32], 0x55, "passphrase[0] mismatch");
	ASSERT_EQ(payload[63], 0x55, "passphrase[31] mismatch");

	return 0;
}

static int test_payload_memdev_get_dc_extent_list(void)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp rsp = {0};
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint32_t cnt, start;
	int rc;

	req.extent_count = 6;
	req.start_extent_index = 5;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, &rsp);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size mismatch");
	cnt = read_le32(&payload[0]);
	start = read_le32(&payload[4]);
	ASSERT_EQ(cnt, 6, "extent_count mismatch");
	ASSERT_EQ(start, 5, "start_extent_index mismatch");

	return 0;
}

static int test_payload_fmapi_get_qos_allocated_bw(void)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)ret_buf;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.number_ld = 4;
	req.start_ld_id = 2;

	rsp->number_ld = 4;
	rsp->start_ld_id = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x06, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	ASSERT_EQ(payload[0], 4, "number_ld mismatch");
	ASSERT_EQ(payload[1], 2, "start_ld_id mismatch");

	return 0;
}

static int test_payload_fmapi_get_qos_bw_limit(void)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + 3];
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + 3];
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)ret_buf;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.number_ld = 3;
	req.start_ld_id = 1;

	rsp->number_ld = 3;
	rsp->start_ld_id = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x08, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	ASSERT_EQ(payload[0], 3, "number_ld mismatch");
	ASSERT_EQ(payload[1], 1, "start_ld_id mismatch");

	return 0;
}

static int test_payload_fmapi_initiate_dc_add(void)
{
	/* Extent size is 40 bytes (8 + 8 + 0x10 + 2 + 6) */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_initiate_dc_add_req) + 40];
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *req =
		(struct cxlmi_cmd_fmapi_initiate_dc_add_req *)req_buf;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	uint16_t host_id;
	uint64_t length, dpa, len;
	uint32_t extent_count;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->host_id = 0x1234;
	req->selection_policy = 0x01;
	req->region_num = 0x02;
	req->length = 0x0000000100000000ULL;
	memset(req->tag, 0xEE, sizeof(req->tag));
	req->extent_count = 1;
	req->extents[0].start_dpa = 0x0000600000000000ULL;
	req->extents[0].len = 0x0000000040000000ULL;
	memset(req->extents[0].tag, 0xFF, sizeof(req->extents[0].tag));
	req->extents[0].shared_seq = 0xABCD;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_initiate_dc_add(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (32 bytes) + 1 extent (40 bytes) */
	ASSERT_EQ(payload_size, 32 + 40, "payload size mismatch");

	host_id = read_le16(&payload[0]);
	ASSERT_EQ(host_id, 0x1234, "host_id mismatch");
	ASSERT_EQ(payload[2], 0x01, "selection_policy mismatch");
	ASSERT_EQ(payload[3], 0x02, "region_num mismatch");
	length = read_le64(&payload[4]);
	ASSERT_TRUE(length == 0x0000000100000000ULL, "length mismatch");
	ASSERT_EQ(payload[12], 0xEE, "tag[0] mismatch");
	extent_count = read_le32(&payload[28]);
	ASSERT_EQ(extent_count, 1, "extent_count mismatch");

	/* Check extent at offset 32 */
	dpa = read_le64(&payload[32]);
	len = read_le64(&payload[40]);
	ASSERT_TRUE(dpa == 0x0000600000000000ULL, "extent dpa mismatch");
	ASSERT_TRUE(len == 0x0000000040000000ULL, "extent len mismatch");

	return 0;
}

static int test_payload_fmapi_initiate_dc_release(void)
{
	/* Extent size is 40 bytes (8 + 8 + 0x10 + 2 + 6) */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_initiate_dc_release_req) + 40];
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *req =
		(struct cxlmi_cmd_fmapi_initiate_dc_release_req *)req_buf;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	uint16_t host_id;
	uint64_t length, dpa, len;
	uint32_t extent_count;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->host_id = 0x5678;
	req->flags = 0x03;
	req->length = 0x0000000200000000ULL;
	memset(req->tag, 0xDD, sizeof(req->tag));
	req->extent_count = 1;
	req->extents[0].start_dpa = 0x0000700000000000ULL;
	req->extents[0].len = 0x0000000080000000ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_initiate_dc_release(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (32 bytes) + 1 extent (40 bytes) */
	ASSERT_EQ(payload_size, 32 + 40, "payload size mismatch");

	host_id = read_le16(&payload[0]);
	ASSERT_EQ(host_id, 0x5678, "host_id mismatch");
	ASSERT_EQ(payload[2], 0x03, "flags mismatch");
	length = read_le64(&payload[4]);
	ASSERT_TRUE(length == 0x0000000200000000ULL, "length mismatch");
	ASSERT_EQ(payload[12], 0xDD, "tag[0] mismatch");
	extent_count = read_le32(&payload[28]);
	ASSERT_EQ(extent_count, 1, "extent_count mismatch");

	/* Check extent at offset 32 */
	dpa = read_le64(&payload[32]);
	len = read_le64(&payload[40]);
	ASSERT_TRUE(dpa == 0x0000700000000000ULL, "extent dpa mismatch");
	ASSERT_TRUE(len == 0x0000000080000000ULL, "extent len mismatch");

	return 0;
}

/*
 * Extent Count (1Ch) and the Extent List (20h) of 5604h and 5605h are
 * "Present only when the Selection [Removal] Policy is set to
 * Prescriptive" (CXL r4.0 Tables 7-72 and 7-73): the request of another
 * policy ends at 1Ch. Extents the caller gives with another policy are
 * sent as given, for the device to answer.
 */
static int test_payload_initiate_dc_policy_length(void)
{
	static const struct {
		int op;			/* 0: 5604h, 1: 5605h */
		uint8_t policy;
		uint32_t count;
		size_t len;
	} c[] = {
		{ 0, 0x0, 0, 0x1c },	/* Free */
		{ 0, 0x1, 0, 0x1c },	/* Contiguous */
		{ 0, 0x2, 0, 0x20 },	/* Prescriptive, no extents */
		{ 0, 0x2, 1, 0x48 },	/* Prescriptive */
		{ 0, 0x3, 0, 0x1c },	/* Enable Shared Access */
		{ 0, 0x1, 1, 0x48 },	/* Contiguous, extents as given */
		{ 1, 0x0, 0, 0x1c },	/* Tag-based */
		{ 1, 0x30, 0, 0x1c },	/* Tag-based, Forced, Sanitize */
		{ 1, 0x1, 0, 0x20 },	/* Prescriptive, no extents */
		{ 1, 0x1, 1, 0x48 },	/* Prescriptive */
		{ 1, 0x0, 1, 0x48 },	/* Tag-based, extents as given */
	};
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *add = (void *)dc_req_buf;
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *rel = (void *)dc_req_buf;
	size_t payload_size;
	unsigned int i;
	int rc;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		memset(dc_req_buf, 0, sizeof(dc_req_buf));
		payload_size = sizeof(dc_payload_buf);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x56, 0x04 + c[i].op,
					CXLMI_RET_SUCCESS, NULL, 0);
		if (c[i].op == 0) {
			add->selection_policy = c[i].policy;
			add->length = 0x10000000;
			add->extent_count = c[i].count;
			rc = cxlmi_cmd_fmapi_initiate_dc_add(test_ep, NULL, add);
		} else {
			rel->flags = c[i].policy;
			rel->length = 0x10000000;
			rel->extent_count = c[i].count;
			rc = cxlmi_cmd_fmapi_initiate_dc_release(test_ep, NULL, rel);
		}
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, dc_payload_buf,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		if (payload_size != c[i].len) {
			fprintf(stderr, "\n    case %u: %zu bytes, expected %zu\n",
				i, payload_size, c[i].len);
			return -1;
		}
		ASSERT_TRUE(read_le64(&dc_payload_buf[4]) == 0x10000000,
			    "Length");
		if (c[i].len > 0x1c)
			ASSERT_EQ(read_le32(&dc_payload_buf[0x1c]), c[i].count,
				  "Extent Count");
	}
	return 0;
}

static int test_payload_fmapi_send_ld_cxlio_mem_request(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 8];
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req =
		(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *)req_buf;
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 8];
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *rsp =
		(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 8];
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret =
		(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *)ret_buf;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint16_t ld_id, trans_len;
	uint64_t trans_addr;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->port_id = 0x03;
	/* a write: a read carries no Transaction Data */
	CXLMI_CXLIO_FIELDS_SET(req->transaction_fields,
			       CXLMI_CXLIO_TRANSACTION_WRITE);
	req->ld_id = 0x0102;
	req->transaction_len = 8;
	req->transaction_addr = 0x1000;
	memset(req->transaction_data, 0x99, 8);

	rsp->return_size = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Header (16 bytes, CXL r4.0 Table 7-43) + data (8 bytes) */
	ASSERT_EQ(payload_size, 16 + 8, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x03, "port_id mismatch");
	ld_id = read_le16(&payload[4]);
	ASSERT_EQ(ld_id, 0x0102, "ld_id mismatch");
	trans_len = read_le16(&payload[6]);
	ASSERT_EQ(trans_len, 8, "transaction_len mismatch");
	trans_addr = read_le64(&payload[8]);
	ASSERT_EQ(trans_addr, 0x1000, "transaction_addr mismatch");
	ASSERT_EQ(payload[16], 0x99, "data[0] mismatch");

	return 0;
}

static int test_payload_event_notification(void)
{
	struct cxlmi_cmd_event_notification_req req = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint16_t event;
	int rc;

	req.event = 0x0003;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_event_notification(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	event = read_le16(&payload[0]);
	ASSERT_EQ(event, 0x0003, "event mismatch");

	return 0;
}

/*
 * CXL r4.0 Table 8-237: Event bits 14:5 are reserved, and reserved
 * message bits should be cleared to 0 by the sender (Terms and
 * Acronyms, "Reserved").
 */
static int test_payload_event_notification_reserved(void)
{
	struct cxlmi_cmd_event_notification_req req = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint16_t event;
	int rc;

	req.event = 0xffff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_event_notification(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	event = read_le16(&payload[0]);
	ASSERT_EQ(event, 0x801f, "reserved event bits sent");

	return 0;
}

static int test_payload_set_mctp_event_interrupt_policy(void)
{
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req req = {0};
	uint8_t payload[16], pl[2] = { 0x15, 0x80 };	/* as set */
	size_t payload_size = sizeof(payload);
	uint16_t settings;
	int rc;

	req.event_interrupt_settings = 0x8015;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS, pl,
				sizeof(pl));
	rc = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL, &req, NULL);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	settings = read_le16(&payload[0]);
	ASSERT_EQ(settings, 0x8015, "event_interrupt_settings mismatch");

	return 0;
}

/*
 * The reserved bits of the Events requests go out as 0 (CXL r4.0 Section
 * 1.2, "Reserved": message reserved bits "should be cleared to 0 by the
 * sender"): Clear Event Flags bits 7:1 (Table 8-233), bits 3:2 of the
 * four Event Log settings and bits 7:2 of the Dynamic Capacity one (Table
 * 8-235), and Event Interrupt Settings bits 14:5 (Table 8-236). A Dynamic
 * Capacity byte of reserved bits only is 0, and left out.
 */
static int test_payload_event_requests_reserved(void)
{
	uint8_t clr_buf[sizeof(struct cxlmi_cmd_clear_event_records_req) +
			sizeof(uint16_t)];
	struct cxlmi_cmd_clear_event_records_req *clr = (void *)clr_buf;
	struct cxlmi_cmd_set_event_interrupt_policy_req pol;
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req mctp = {0};
	uint8_t clr_pl[16], pol_pl[16], pol4_pl[16], mctp_pl[16];
	uint8_t mctp_rsp[2] = { 0x1f, 0x80 };	/* the policy as set */
	size_t clr_sz = sizeof(clr_pl), pol_sz = sizeof(pol_pl);
	size_t pol4_sz = sizeof(pol4_pl), mctp_sz = sizeof(mctp_pl);
	int rc_clr, rc_pol, rc_pol4, rc_mctp;

	memset(clr_buf, 0, sizeof(clr_buf));
	clr->event_log = 0x02;
	clr->clear_flags = 0xfe;
	clr->nr_recs = 1;
	clr->handles[0] = 0x0102;
	memset(&pol, 0xff, sizeof(pol));
	mctp.event_interrupt_settings = 0xffff;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc_clr = cxlmi_cmd_clear_event_records(test_ep, NULL, clr);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, clr_pl, &clr_sz);

	cxlmi_mock_set_response(test_ep, 0x01, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc_pol = cxlmi_cmd_set_event_interrupt_policy(test_ep, NULL, &pol);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pol_pl, &pol_sz);

	pol.dcd_settings = 0xfc;
	cxlmi_mock_set_response(test_ep, 0x01, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc_pol4 = cxlmi_cmd_set_event_interrupt_policy(test_ep, NULL, &pol);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pol4_pl, &pol4_sz);

	cxlmi_mock_set_response(test_ep, 0x01, 0x05, CXLMI_RET_SUCCESS,
				mctp_rsp, sizeof(mctp_rsp));
	rc_mctp = cxlmi_cmd_set_mctp_event_interrupt_policy(test_ep, NULL,
							    &mctp, NULL);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, mctp_pl, &mctp_sz);
	teardown();

	ASSERT_EQ(rc_clr, CXLMI_RET_SUCCESS, "0101h failed");
	ASSERT_EQ(clr_sz, 8, "0101h is 6 bytes and a handle");
	ASSERT_EQ(clr_pl[1], 0x00, "Clear Event Flags bits 7:1 sent");
	ASSERT_EQ(read_le16(&clr_pl[6]), 0x0102, "the handle");

	ASSERT_EQ(rc_pol, CXLMI_RET_SUCCESS, "0103h failed");
	ASSERT_EQ(pol_sz, 5, "0103h with its Dynamic Capacity byte");
	ASSERT_EQ(pol_pl[0], 0xf3, "Informational bits 3:2 sent");
	ASSERT_EQ(pol_pl[1], 0xf3, "Warning bits 3:2 sent");
	ASSERT_EQ(pol_pl[2], 0xf3, "Failure bits 3:2 sent");
	ASSERT_EQ(pol_pl[3], 0xf3, "Fatal bits 3:2 sent");
	ASSERT_EQ(pol_pl[4], 0x03, "Dynamic Capacity bits 7:2 sent");

	ASSERT_EQ(rc_pol4, CXLMI_RET_SUCCESS, "0103h of reserved DC bits failed");
	ASSERT_EQ(pol4_sz, 4, "a Dynamic Capacity byte of reserved bits sent");

	ASSERT_EQ(rc_mctp, CXLMI_RET_SUCCESS, "0105h failed");
	ASSERT_EQ(mctp_sz, 2, "0105h is 2 bytes");
	ASSERT_EQ(read_le16(&mctp_pl[0]), 0x801f, "bits 14:5 sent");

	return 0;
}

/*
 * The reserved bits of the one-byte flags of Generic Component and
 * Memory Device requests go out as 0: Set Feature Flags bits 31:4 (CXL
 * r4.0 Table 8-280), Set Partition Info Flags bits 7:1 (Table 8-311),
 * Valid and Enable Alert Actions bits 7:5 (Table 8-317), Set Shutdown
 * State bits 7:1 (Table 8-319), and QoS Telemetry Control bits 7:2
 * (Table 8-343).
 */
static int test_payload_memdev_flags_reserved(void)
{
	uint8_t feat_buf[sizeof(struct cxlmi_cmd_set_feature_req) + 1];
	struct cxlmi_cmd_set_feature_req *feat = (void *)feat_buf;
	struct cxlmi_cmd_memdev_set_partition_info_req part;
	struct cxlmi_cmd_memdev_set_alert_config_req alert;
	struct cxlmi_cmd_memdev_set_shutdown_state_req shut;
	struct cxlmi_cmd_memdev_set_sld_qos_control_req qos;
	uint8_t pl[5][64];
	size_t sz[5];
	int rc[5], i;

	memset(feat_buf, 0xff, sizeof(feat_buf));
	feat->offset = 0;
	memset(&part, 0xff, sizeof(part));
	part.volatile_capacity = 0x10000000;
	memset(&alert, 0xff, sizeof(alert));
	memset(&shut, 0xff, sizeof(shut));
	memset(&qos, 0xff, sizeof(qos));
	for (i = 0; i < 5; i++)
		sz[i] = sizeof(pl[i]);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc[0] = cxlmi_cmd_set_feature(test_ep, NULL, feat, 1);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[0], &sz[0]);
	cxlmi_mock_set_response(test_ep, 0x41, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc[1] = cxlmi_cmd_memdev_set_partition_info(test_ep, NULL, &part);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[1], &sz[1]);
	cxlmi_mock_set_response(test_ep, 0x42, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc[2] = cxlmi_cmd_memdev_set_alert_config(test_ep, NULL, &alert);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[2], &sz[2]);
	cxlmi_mock_set_response(test_ep, 0x42, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc[3] = cxlmi_cmd_memdev_set_shutdown_state(test_ep, NULL, &shut);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[3], &sz[3]);
	cxlmi_mock_set_response(test_ep, 0x47, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc[4] = cxlmi_cmd_memdev_set_sld_qos_control(test_ep, NULL, &qos);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[4], &sz[4]);
	teardown();

	for (i = 0; i < 5; i++)
		ASSERT_EQ(rc[i], CXLMI_RET_SUCCESS, "command failed");

	ASSERT_EQ(sz[0], 0x21, "0502h is 20h bytes and the data");
	ASSERT_EQ(read_le32(&pl[0][0x10]), 0x0f, "Set Feature Flags 31:4 sent");
	ASSERT_EQ(pl[0][0x16], 0xff, "Version");
	ASSERT_EQ(pl[0][0x20], 0xff, "Feature Data");

	ASSERT_EQ(sz[1], 9, "4101h is 9 bytes");
	ASSERT_EQ(pl[1][8], 0x01, "Set Partition Info Flags 7:1 sent");

	ASSERT_EQ(sz[2], 0x0c, "4202h is Ch bytes");
	ASSERT_EQ(pl[2][0], 0x1f, "Valid Alert Actions 7:5 sent");
	ASSERT_EQ(pl[2][1], 0x1f, "Enable Alert Actions 7:5 sent");
	ASSERT_EQ(pl[2][2], 0xff, "Life Used threshold");

	ASSERT_EQ(sz[3], 1, "4204h is 1 byte");
	ASSERT_EQ(pl[3][0], 0x01, "Set Shutdown State 7:1 sent");

	ASSERT_EQ(sz[4], 4, "4701h is 4 bytes");
	ASSERT_EQ(pl[4][0], 0x03, "QoS Telemetry Control 7:2 sent");
	ASSERT_EQ(pl[4][1], 0xff, "Egress Moderate Percentage");
	return 0;
}

/*
 * The reserved bits of the DPAs of the Media and Poison Management
 * requests and of Media Operations go out as 0: bits 5:1 of the Get
 * Poison List qword, whose bit 0 is Restart Request (CXL r4.0 Table
 * 8-320); bits 5:0 of the Inject Poison, Clear Poison, Get Scan Media
 * Capabilities and Scan Media DPAs (Tables 8-323 to 8-325, 8-327) and of
 * each DPA Range's Starting DPA (Table 8-330); and Scan Media Flags bits
 * 7:1 (Table 8-327). Lengths go as given.
 */
static int test_payload_media_dpa_reserved(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req poison = {
		.get_poison_list_phy_addr = ~0ULL,
		.get_poison_list_phy_addr_len = ~0ULL,
	};
	struct cxlmi_cmd_memdev_inject_poison_req inject = {
		.inject_poison_phy_addr = ~0ULL,
	};
	struct cxlmi_cmd_memdev_clear_poison_req clear;
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req caps = {
		.get_scan_media_capabilities_start_physaddr = ~0ULL,
		.get_scan_media_capabilities_physaddr_length = ~0ULL,
	};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp caps_rsp;
	struct cxlmi_cmd_memdev_scan_media_req scan;
	uint8_t san_buf[sizeof(struct cxlmi_cmd_memdev_media_operations_sanitize_req) +
			sizeof(struct cxlmi_cmd_memdev_media_ops_dpa_range_list_entry)];
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *san =
		(void *)san_buf;
	uint8_t poison_rsp[0x20] = { 0 }, caps_buf[4] = { 0 };
	uint8_t poison_ret[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			   sizeof(struct cxlmi_media_error_record)];
	uint8_t pl[6][128];
	size_t sz[6];
	int rc[6], i;

	memset(&clear, 0xff, sizeof(clear));
	memset(&scan, 0xff, sizeof(scan));
	memset(san_buf, 0, sizeof(san_buf));
	san->media_operation_class = 0x01;
	san->dpa_range_count = 1;
	san->dpa_range_list[0].starting_dpa = ~0ULL;
	san->dpa_range_list[0].length = ~0ULL;
	for (i = 0; i < 6; i++)
		sz[i] = sizeof(pl[i]);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				poison_rsp, sizeof(poison_rsp));
	rc[0] = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &poison,
						 (void *)poison_ret, 1);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[0], &sz[0]);
	cxlmi_mock_set_response(test_ep, 0x43, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc[1] = cxlmi_cmd_memdev_inject_poison(test_ep, NULL, &inject);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[1], &sz[1]);
	cxlmi_mock_set_response(test_ep, 0x43, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc[2] = cxlmi_cmd_memdev_clear_poison(test_ep, NULL, &clear);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[2], &sz[2]);
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS,
				caps_buf, sizeof(caps_buf));
	rc[3] = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL,
							     &caps, &caps_rsp);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[3], &sz[3]);
	cxlmi_mock_set_response(test_ep, 0x43, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc[4] = cxlmi_cmd_memdev_scan_media(test_ep, NULL, &scan);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[4], &sz[4]);
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc[5] = cxlmi_cmd_memdev_media_operations_sanitize(test_ep, NULL, san);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[5], &sz[5]);
	teardown();

	for (i = 0; i < 6; i++)
		ASSERT_EQ(rc[i], CXLMI_RET_SUCCESS, "command failed");

	ASSERT_EQ(sz[0], 0x10, "4300h is 10h bytes");
	ASSERT_TRUE(read_le64(&pl[0][0]) == ~0x3eULL,
		    "4300h bits 5:1 sent, or Restart Request not");
	ASSERT_TRUE(read_le64(&pl[0][8]) == ~0ULL, "4300h length");
	ASSERT_EQ(sz[1], 8, "4301h is 8 bytes");
	ASSERT_TRUE(read_le64(&pl[1][0]) == ~0x3fULL, "4301h bits 5:0 sent");
	ASSERT_EQ(sz[2], 0x48, "4302h is 48h bytes");
	ASSERT_TRUE(read_le64(&pl[2][0]) == ~0x3fULL, "4302h bits 5:0 sent");
	ASSERT_EQ(pl[2][0x47], 0xff, "4302h Write Data");
	ASSERT_EQ(sz[3], 0x10, "4303h is 10h bytes");
	ASSERT_TRUE(read_le64(&pl[3][0]) == ~0x3fULL, "4303h bits 5:0 sent");
	ASSERT_TRUE(read_le64(&pl[3][8]) == ~0ULL, "4303h length");
	ASSERT_EQ(sz[4], 0x11, "4304h is 11h bytes");
	ASSERT_TRUE(read_le64(&pl[4][0]) == ~0x3fULL, "4304h bits 5:0 sent");
	ASSERT_TRUE(read_le64(&pl[4][8]) == ~0ULL, "4304h length");
	ASSERT_EQ(pl[4][0x10], 0x01, "Scan Media Flags 7:1 sent");
	ASSERT_EQ(sz[5], 0x18, "4402h is 8h bytes and a range");
	ASSERT_TRUE(read_le64(&pl[5][8]) == ~0x3fULL,
		    "Starting DPA bits 5:0 sent");
	ASSERT_TRUE(read_le64(&pl[5][0x10]) == ~0ULL, "the range's Length");
	return 0;
}

/*
 * Add Dynamic Capacity Response (4802h) and Release Dynamic Capacity
 * (4803h) send Flags bits 7:1 (CXL r4.0 Tables 8-350 and 8-352) and bits
 * 5:0 of each Updated Extent's Starting DPA (Table 8-351), reserved, as
 * 0; Length goes as given.
 */
static int test_payload_dc_response_reserved(void)
{
	uint8_t add_buf[sizeof(struct cxlmi_cmd_memdev_add_dc_response_req) +
			0x18];
	uint8_t rel_buf[sizeof(struct cxlmi_cmd_memdev_release_dc_req) +
			0x18];
	struct cxlmi_cmd_memdev_add_dc_response_req *add = (void *)add_buf;
	struct cxlmi_cmd_memdev_release_dc_req *rel = (void *)rel_buf;
	uint8_t pl[2][64];
	size_t sz[2] = { sizeof(pl[0]), sizeof(pl[1]) };
	int rc[2], i;

	memset(add_buf, 0xff, sizeof(add_buf));
	add->updated_extent_list_size = 1;
	memset(rel_buf, 0xff, sizeof(rel_buf));
	rel->updated_extent_list_size = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc[0] = cxlmi_cmd_memdev_add_dc_response(test_ep, NULL, add);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[0], &sz[0]);
	cxlmi_mock_set_response(test_ep, 0x48, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc[1] = cxlmi_cmd_memdev_release_dc(test_ep, NULL, rel);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[1], &sz[1]);
	teardown();

	for (i = 0; i < 2; i++) {
		ASSERT_EQ(rc[i], CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(sz[i], 0x20, "8 bytes and an 18h-byte extent");
		ASSERT_EQ(read_le32(&pl[i][0]), 1, "Updated Extent List Size");
		ASSERT_EQ(pl[i][4], 0x01, "Flags bits 7:1 sent");
		ASSERT_EQ(pl[i][5] | pl[i][6] | pl[i][7], 0, "bytes 5h-7h");
		ASSERT_TRUE(read_le64(&pl[i][8]) == ~0x3fULL,
			    "Starting DPA bits 5:0 sent");
		ASSERT_TRUE(read_le64(&pl[i][0x10]) == ~0ULL, "Length");
		ASSERT_TRUE(read_le64(&pl[i][0x18]) == 0, "bytes 10h-17h");
	}
	return 0;
}

/*
 * The reserved bits of the FM-API switch and MLD requests go out as 0:
 * bits 22:16 of the CXL.io field at 1h of Send PPB and LD CXL.io
 * Configuration Request (CXL r4.0 Tables 7-23 and 7-41), bits 11:0 and
 * 22:20 of Send LD CXL.io Memory Request's (Table 7-43), Unbind Option
 * bits 7:4 (Table 7-36), AER Error bits 30:5 (Table 7-37), QoS Telemetry
 * Control bits 7:2 (Table 7-52), and bits 7:1 of the Sanitize on Release
 * byte of Set DC Region Configuration (Table 7-69).
 */
static int test_payload_fmapi_requests_reserved(void)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req ppb;
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp ppb_ret;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req ldc;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp ldc_ret;
	uint8_t mem_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 1];
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *mem = (void *)mem_buf;
	uint8_t mem_ret[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp)];
	struct cxlmi_cmd_fmapi_unbind_vppb_req unbind;
	struct cxlmi_cmd_fmapi_generate_aer_event_req aer;
	struct cxlmi_cmd_fmapi_set_qos_control_req qos;
	struct cxlmi_cmd_fmapi_set_qos_control_rsp qos_ret;
	struct cxlmi_cmd_fmapi_set_dc_region_config_req dcr;
	uint8_t data4[4] = { 0 };
	/* the settings as set (Tables 7-52, 7-69), those of reserved bits 0 */
	uint8_t qos_rsp[7] = { 0x03, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	uint8_t dcr_rsp[0x10] = { 0xff, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
				  0xff, 0xff, 0xff, 0xff, 0x01 };
	uint8_t pl[7][64];
	size_t sz[7];
	int rc[7], i;

	memset(&ppb, 0xff, sizeof(ppb));
	memset(&ldc, 0xff, sizeof(ldc));
	memset(mem_buf, 0xff, sizeof(mem_buf));
	mem->transaction_len = 1;	/* a write of 1 byte: bit 23 is set */
	memset(&unbind, 0xff, sizeof(unbind));
	memset(&aer, 0xff, sizeof(aer));
	memset(&qos, 0xff, sizeof(qos));
	memset(&dcr, 0xff, sizeof(dcr));
	for (i = 0; i < 7; i++)
		sz[i] = sizeof(pl[i]);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x03, CXLMI_RET_SUCCESS,
				data4, sizeof(data4));
	rc[0] = cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(test_ep, NULL,
							      &ppb, &ppb_ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[0], &sz[0]);
	cxlmi_mock_set_response(test_ep, 0x53, 0x01, CXLMI_RET_SUCCESS,
				data4, sizeof(data4));
	rc[1] = cxlmi_cmd_fmapi_send_ld_cxlio_config_request(test_ep, NULL,
							     &ldc, &ldc_ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[1], &sz[1]);
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				data4, sizeof(data4));
	rc[2] = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, mem,
							  (void *)mem_ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[2], &sz[2]);
	cxlmi_mock_set_response(test_ep, 0x52, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc[3] = cxlmi_cmd_fmapi_unbind_vppb(test_ep, NULL, &unbind);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[3], &sz[3]);
	cxlmi_mock_set_response(test_ep, 0x52, 0x03, CXLMI_RET_SUCCESS, NULL, 0);
	rc[4] = cxlmi_cmd_fmapi_generate_aer_event(test_ep, NULL, &aer);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[4], &sz[4]);
	cxlmi_mock_set_response(test_ep, 0x54, 0x04, CXLMI_RET_SUCCESS,
				qos_rsp, sizeof(qos_rsp));
	rc[5] = cxlmi_cmd_fmapi_set_qos_control(test_ep, NULL, &qos, &qos_ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[5], &sz[5]);
	cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS,
				dcr_rsp, sizeof(dcr_rsp));
	rc[6] = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &dcr, NULL);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[6], &sz[6]);
	teardown();

	for (i = 0; i < 7; i++)
		ASSERT_EQ(rc[i], CXLMI_RET_SUCCESS, "command failed");

	ASSERT_EQ(sz[0], 8, "5103h is 8 bytes");
	ASSERT_EQ(pl[0][1], 0xff, "5103h Register Number");
	ASSERT_EQ(pl[0][2], 0xff, "5103h Extended Register Number, First BE");
	ASSERT_EQ(pl[0][3], 0x80, "5103h bits 22:16 sent");
	ASSERT_EQ(read_le32(&pl[0][4]), 0xffffffff, "5103h Transaction Data");

	ASSERT_EQ(sz[1], 0x0c, "5301h is Ch bytes");
	ASSERT_EQ(pl[1][1], 0xff, "5301h Register Number");
	ASSERT_EQ(pl[1][2], 0xff, "5301h Extended Register Number, First BE");
	ASSERT_EQ(pl[1][3], 0x80, "5301h bits 22:16 sent");

	ASSERT_EQ(sz[2], 0x11, "5302h is 10h bytes and the byte written");
	ASSERT_EQ(pl[2][1], 0x00, "5302h bits 7:0 sent");
	ASSERT_EQ(pl[2][2], 0xf0, "5302h bits 11:8 sent");
	ASSERT_EQ(pl[2][3], 0x8f, "5302h bits 22:20 sent");
	ASSERT_EQ(pl[2][0x10], 0xff, "5302h Transaction Data");

	ASSERT_EQ(sz[3], 3, "5202h is 3 bytes");
	ASSERT_EQ(pl[3][2], 0x0f, "Unbind Option bits 7:4 sent");

	ASSERT_EQ(sz[4], 0x28, "5203h is 28h bytes");
	ASSERT_EQ(read_le32(&pl[4][4]), 0x8000001f, "AER Error bits 30:5 sent");
	ASSERT_EQ(pl[4][0x27], 0xff, "AER Header");

	ASSERT_EQ(sz[5], 7, "5404h is 7 bytes");
	ASSERT_EQ(pl[5][0], 0x03, "QoS Telemetry Control bits 7:2 sent");
	ASSERT_EQ(pl[5][6], 0xff, "Completion Collection Interval");

	ASSERT_EQ(sz[6], 0x10, "5602h is 10h bytes");
	ASSERT_EQ(pl[6][0x0c], 0x01, "Sanitize on Release bits 7:1 sent");
	return 0;
}

/*
 * Initiate Dynamic Capacity Add (5604h) sends Selection Policy byte bits
 * 7:4 (CXL r4.0 Table 7-72), and Initiate Dynamic Capacity Release
 * (5605h) Flags bits 7:6 (Table 7-73), reserved, as 0; and both bits 5:0
 * of each extent's Starting DPA (Table 8-230). The policy, Forced Removal
 * and Sanitize on Release bits, and the other fields, go as given.
 */
static int test_payload_initiate_dc_reserved(void)
{
	uint8_t add_buf[0x20 + 0x28], rel_buf[0x20 + 0x28];
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *add = (void *)add_buf;
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *rel = (void *)rel_buf;
	uint8_t pl[2][128];
	size_t sz[2] = { sizeof(pl[0]), sizeof(pl[1]) };
	int rc[2], i, k;

	memset(add_buf, 0xff, sizeof(add_buf));
	add->extent_count = 1;
	memset(rel_buf, 0xff, sizeof(rel_buf));
	rel->extent_count = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc[0] = cxlmi_cmd_fmapi_initiate_dc_add(test_ep, NULL, add);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[0], &sz[0]);
	cxlmi_mock_set_response(test_ep, 0x56, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc[1] = cxlmi_cmd_fmapi_initiate_dc_release(test_ep, NULL, rel);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, pl[1], &sz[1]);
	teardown();

	ASSERT_EQ(pl[0][2], 0x0f, "Selection Policy byte bits 7:4 sent");
	ASSERT_EQ(pl[0][3], 0xff, "Region Number");
	ASSERT_EQ(pl[1][2], 0x3f, "Flags bits 7:6 sent");
	ASSERT_EQ(pl[1][3], 0x00, "byte 3h");
	for (i = 0; i < 2; i++) {
		ASSERT_EQ(rc[i], CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(sz[i], 0x48, "20h bytes and a 28h-byte extent");
		ASSERT_EQ(read_le16(&pl[i][0]), 0xffff, "Host ID");
		ASSERT_TRUE(read_le64(&pl[i][4]) == ~0ULL, "Length");
		for (k = 0x0c; k < 0x1c; k++)
			ASSERT_EQ(pl[i][k], 0xff, "Tag");
		ASSERT_EQ(read_le32(&pl[i][0x1c]), 1, "Extent Count");
		ASSERT_TRUE(read_le64(&pl[i][0x20]) == ~0x3fULL,
			    "Starting DPA bits 5:0 sent");
		ASSERT_TRUE(read_le64(&pl[i][0x28]) == ~0ULL, "extent Length");
		ASSERT_EQ(pl[i][0x30], 0xff, "extent Tag");
		ASSERT_EQ(read_le16(&pl[i][0x40]), 0xffff,
			  "Shared Extent Sequence");
		for (k = 0x42; k < 0x48; k++)
			ASSERT_EQ(pl[i][k], 0, "extent bytes 22h-27h");
	}
	return 0;
}

static int test_payload_get_log_cel(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	struct cxlmi_cmd_get_log_cel_rsp ret[2] = {0};
	uint8_t rsp_buf[8] = {0};
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint32_t offset, length;
	int rc;

	memset(req.uuid, 0x00, sizeof(req.uuid));
	req.offset = 0;
	req.length = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS, rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 24, "payload size mismatch");
	offset = read_le32(&payload[16]);
	length = read_le32(&payload[20]);
	ASSERT_EQ(offset, 0, "offset mismatch");
	ASSERT_EQ(length, 8, "length mismatch");

	return 0;
}

static int test_payload_get_supported_features(void)
{
	struct cxlmi_cmd_get_supported_features_req req = {0};
	/*
	 * The 8-byte header and no Supported Feature Entries (Table 8-275):
	 * the request's 4 bytes have no room for one, which is 30h bytes.
	 */
	struct cxlmi_cmd_get_supported_features_rsp rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_features_rsp) + 4] = {0};
	struct cxlmi_cmd_get_supported_features_rsp *ret;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint32_t count;
	uint16_t start_idx;
	int rc;

	ret = (struct cxlmi_cmd_get_supported_features_rsp *)ret_buf;
	req.count = 4;
	req.starting_feature_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x00, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_supported_features(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size mismatch");
	count = read_le32(&payload[0]);
	start_idx = read_le16(&payload[4]);
	ASSERT_EQ(count, 4, "count mismatch");
	ASSERT_EQ(start_idx, 0, "starting_feature_index mismatch");

	return 0;
}

static int test_payload_memdev_media_operations_discovery(void)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req req = {0};
	struct cxlmi_cmd_memdev_media_operations_discovery_rsp ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint32_t dpa_range_count;
	uint16_t start_index, num_ops;
	int rc;

	req.media_operation_class = 0x01;
	req.media_operation_subclass = 0x02;
	req.dpa_range_count = 0;
	req.discovery_osa.start_index = 0;
	req.discovery_osa.num_ops = 4;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS, &ret, sizeof(ret));
	rc = cxlmi_cmd_memdev_media_operations_discovery(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 12, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x01, "media_operation_class mismatch");
	ASSERT_EQ(payload[1], 0x02, "media_operation_subclass mismatch");
	dpa_range_count = read_le32(&payload[4]);
	ASSERT_EQ(dpa_range_count, 0, "dpa_range_count mismatch");
	start_index = read_le16(&payload[8]);
	num_ops = read_le16(&payload[10]);
	ASSERT_EQ(start_index, 0, "start_index mismatch");
	ASSERT_EQ(num_ops, 4, "num_ops mismatch");

	return 0;
}

static int test_payload_memdev_security_receive(void)
{
	struct cxlmi_cmd_memdev_security_receive_req req = {0};
	uint8_t rsp_buf[16] = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload), size = sizeof(rsp_buf);
	uint16_t sp_specific;
	int rc, i;

	req.security_protocol = 0xef;
	req.sp_specific = 0x0201;
	memset(req.rsvd, 0xff, sizeof(req.rsvd));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x46, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_security_receive(test_ep, NULL, &req, rsp_buf,
					       &size);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size mismatch");
	ASSERT_EQ(payload[0], 0xef, "security_protocol mismatch");
	sp_specific = read_le16(&payload[1]);
	ASSERT_EQ(sp_specific, 0x0201, "sp_specific mismatch");
	/* Table 8-341: bytes 03h-07h are Reserved */
	for (i = 3; i < 8; i++)
		ASSERT_EQ(payload[i], 0, "reserved bytes sent as 0");

	return 0;
}

static int test_payload_fmapi_get_multiheaded_info(void)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {0};
	/* 4 LDs from LD 2: Min(8, 4 - 2) = 2 LD Map entries */
	uint8_t rsp[8 + 2] = { 4, 2, 0, 0, 2, 2, 0, 0, 0, 1 };
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) + 8];
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret = (void *)ret_buf;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	req.start_ld_id = 2;
	req.ld_map_list_limit = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x55, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	ASSERT_EQ(payload[0], 2, "start_ld_id mismatch");
	ASSERT_EQ(payload[1], 8, "ld_map_list_limit mismatch");

	return 0;
}

static int test_payload_fmapi_get_head_info(void)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_get_head_info_blkfmt)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_get_head_info_blkfmt)];
	struct cxlmi_cmd_fmapi_get_head_info_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_head_info_rsp *)ret_buf;
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req.start_head = 1;
	req.num_heads = 2;
	rsp_buf[0] = 2;		/* Number of Heads, the blocks returned */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x55, 0x01, CXLMI_RET_SUCCESS, rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_head_info(test_ep, NULL, &req, ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 2, "payload size mismatch");
	ASSERT_EQ(payload[0], 1, "start_head mismatch");
	ASSERT_EQ(payload[1], 2, "num_heads mismatch");

	return 0;
}

static int test_payload_fmapi_send_ppb_cxlio_config_request(void)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp rsp = {0}, ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint32_t trans_data;
	int rc;

	req.ppb_id = 0x05;
	req.transaction_data = 0x12345678;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x03, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x05, "ppb_id mismatch");
	trans_data = read_le32(&payload[4]);
	ASSERT_EQ(trans_data, 0x12345678, "transaction_data mismatch");

	return 0;
}

static int test_payload_fmapi_send_ld_cxlio_config_request(void)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp rsp = {0}, ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint16_t ld_id;
	uint32_t trans_data;
	int rc;

	req.ppb_id = 0x03;
	req.ld_id = 0x0102;
	req.transaction_data = 0xAABBCCDD;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_config_request(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 12, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x03, "ppb_id mismatch");
	ld_id = read_le16(&payload[4]);
	ASSERT_EQ(ld_id, 0x0102, "ld_id mismatch");
	trans_data = read_le32(&payload[8]);
	ASSERT_EQ(trans_data, 0xAABBCCDD, "transaction_data mismatch");

	return 0;
}

static int test_payload_fmapi_get_domain_validation_sv(void)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_req req = {0};
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp rsp = {0}, ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	req.vcs_id = 0x03;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x07, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_domain_validation_sv(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 1, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x03, "vcs_id mismatch");

	return 0;
}

static int test_payload_fmapi_set_domain_validation_sv(void)
{
	struct cxlmi_cmd_fmapi_set_domain_validation_sv_req req = {0};
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req.secret_value_uuid, 0xAB, sizeof(req.secret_value_uuid));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x05, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_domain_validation_sv(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size mismatch");
	ASSERT_EQ(payload[0], 0xAB, "secret_value_uuid[0] mismatch");
	ASSERT_EQ(payload[15], 0xAB, "secret_value_uuid[15] mismatch");

	return 0;
}

static int test_payload_fmapi_get_vcs_domain_validation_sv_state(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req req = {0};
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp rsp = {0}, ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	req.vcs_id = 0x05;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x06, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 1, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x05, "vcs_id mismatch");

	return 0;
}

static int test_payload_fmapi_get_host_dc_region_config(void)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret = {0};
	/* Host ID 0102h, one region returned, of four */
	uint8_t rsp_buf[DC_REGIONS_RSP_SZ(4, 1)] = { 0x02, 0x01, 4, 1 };
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint16_t host_id;
	int rc;

	req.host_id = 0x0102;
	req.region_cnt = 4;
	req.start_region_id = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS, rsp_buf,
				dc_regions_rsp(rsp_buf, 4, 1));
	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 4, "payload size mismatch");
	host_id = read_le16(&payload[0]);
	ASSERT_EQ(host_id, 0x0102, "host_id mismatch");
	ASSERT_EQ(payload[2], 4, "region_cnt mismatch");
	ASSERT_EQ(payload[3], 1, "start_region_id mismatch");

	return 0;
}

static int test_payload_fmapi_set_dc_region_config(void)
{
	struct cxlmi_cmd_fmapi_set_dc_region_config_req req = {0};
	uint8_t payload[32], pl[0x10];
	size_t payload_size = sizeof(payload);
	uint64_t block_size;
	int rc;

	req.region_id = 2;
	req.block_size = 0x100000;
	req.sanitize_on_release = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS, pl,
				dc_region_config_rsp(pl, &req));
	rc = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &req, NULL);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size mismatch");
	ASSERT_EQ(payload[0], 2, "region_id mismatch");
	block_size = read_le64(&payload[4]);
	ASSERT_EQ(block_size, 0x100000, "block_size mismatch");
	ASSERT_EQ(payload[12], 1, "sanitize_on_release mismatch");

	return 0;
}

static int test_payload_fmapi_get_dc_region_extent_lists(void)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp rsp = {0}, ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint16_t host_id;
	uint32_t extent_count, start_extent_index;
	int rc;

	req.host_id = 0x0203;
	req.extent_count = 8;
	req.start_extent_index = 4;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 12, "payload size mismatch");
	host_id = read_le16(&payload[0]);
	ASSERT_EQ(host_id, 0x0203, "host_id mismatch");
	extent_count = read_le32(&payload[4]);
	ASSERT_EQ(extent_count, 8, "extent_count mismatch");
	start_extent_index = read_le32(&payload[8]);
	ASSERT_EQ(start_extent_index, 4, "start_extent_index mismatch");

	return 0;
}

static int test_payload_fmapi_dc_add_reference(void)
{
	struct cxlmi_cmd_fmapi_dc_add_reference_req req = {0};
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req.tag, 0xCD, sizeof(req.tag));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_dc_add_reference(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size mismatch");
	ASSERT_EQ(payload[0], 0xCD, "tag[0] mismatch");
	ASSERT_EQ(payload[15], 0xCD, "tag[15] mismatch");

	return 0;
}

static int test_payload_fmapi_dc_remove_reference(void)
{
	struct cxlmi_cmd_fmapi_dc_remove_reference_req req = {0};
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req.tag, 0xEF, sizeof(req.tag));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x07, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_dc_remove_reference(test_ep, NULL, &req);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 16, "payload size mismatch");
	ASSERT_EQ(payload[0], 0xEF, "tag[0] mismatch");
	ASSERT_EQ(payload[15], 0xEF, "tag[15] mismatch");

	return 0;
}

static int test_payload_fmapi_dc_list_tags(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp rsp = {0}, ret = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	uint32_t start_idx, tags_count;
	int rc;

	req.start_idx = 5;
	req.tags_count = 10;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size mismatch");
	start_idx = read_le32(&payload[0]);
	tags_count = read_le32(&payload[4]);
	ASSERT_EQ(start_idx, 5, "start_idx mismatch");
	ASSERT_EQ(tags_count, 10, "tags_count mismatch");

	return 0;
}

static int test_payload_vendor_specific(void)
{
	uint8_t cmd_data[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
	uint8_t rsp_data[8] = {0};
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	size_t rsp_size = sizeof(rsp_data);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0xC0, 0x00, CXLMI_RET_SUCCESS, rsp_data, sizeof(rsp_data));
	rc = cxlmi_cmd_vendor_specific(test_ep, NULL, 0xC000, cmd_data, sizeof(cmd_data),
				       rsp_data, sizeof(rsp_data), &rsp_size);

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "payload size mismatch");
	ASSERT_EQ(payload[0], 0x11, "cmd_data[0] mismatch");
	ASSERT_EQ(payload[7], 0x88, "cmd_data[7] mismatch");

	return 0;
}

/* ============================================================
 * Response Payload Verification Tests
 * These tests verify that the library correctly decodes
 * little-endian response data from the device.
 * ============================================================ */

static int test_response_identify(void)
{
	struct cxlmi_cmd_identify_rsp rsp = {0}, ret = {0};
	int rc;

	/* Set up response in little-endian wire format */
	rsp.vendor_id = cpu_to_le16(0x1234);
	rsp.device_id = cpu_to_le16(0x5678);
	rsp.subsys_vendor_id = cpu_to_le16(0xABCD);
	rsp.subsys_id = cpu_to_le16(0xEF01);
	rsp.serial_num = cpu_to_le64(0x123456789ABCDEF0ULL);
	rsp.max_msg_size = 9; /* 512 bytes */
	rsp.component_type = 0x03;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.vendor_id, 0x1234, "vendor_id mismatch");
	ASSERT_EQ(ret.device_id, 0x5678, "device_id mismatch");
	ASSERT_EQ(ret.subsys_vendor_id, 0xABCD, "subsys_vendor_id mismatch");
	ASSERT_EQ(ret.subsys_id, 0xEF01, "subsys_id mismatch");
	ASSERT_EQ(ret.serial_num, 0x123456789ABCDEF0ULL, "serial_num mismatch");
	ASSERT_EQ(ret.max_msg_size, 9, "max_msg_size mismatch");
	ASSERT_EQ(ret.component_type, 0x03, "component_type mismatch");

	return 0;
}

static int test_response_bg_op_status(void)
{
	struct cxlmi_cmd_bg_op_status_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.status = 0x02; /* In progress */
	rsp.opcode = cpu_to_le16(0x4400); /* Sanitize */
	rsp.returncode = cpu_to_le16(0x0000);
	rsp.vendor_ext_status = cpu_to_le16(0x1234);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_bg_op_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.status, 0x02, "status mismatch");
	ASSERT_EQ(ret.opcode, 0x4400, "opcode mismatch");
	ASSERT_EQ(ret.vendor_ext_status, 0x1234, "vendor_ext_status mismatch");

	return 0;
}

static int test_response_get_timestamp(void)
{
	struct cxlmi_cmd_get_timestamp_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.timestamp = cpu_to_le64(0xFEDCBA9876543210ULL);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_timestamp(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.timestamp, 0xFEDCBA9876543210ULL, "timestamp mismatch");

	return 0;
}

static int test_response_memdev_identify(void)
{
	struct memdev_identify_pl rsp = {0};
	struct cxlmi_cmd_memdev_identify_rsp ret = {0};
	int rc;

	memcpy(rsp.fw_revision, "TestFW-1.2.3    ", 16);
	rsp.total_capacity = cpu_to_le64(0x100000000ULL); /* 4GB in 256MB units */
	rsp.volatile_capacity = cpu_to_le64(0x80000000ULL);
	rsp.persistent_capacity = cpu_to_le64(0x80000000ULL);
	rsp.partition_align = cpu_to_le64(0x10000000ULL);
	rsp.info_event_log_size = cpu_to_le16(1024);
	rsp.warning_event_log_size = cpu_to_le16(512);
	rsp.failure_event_log_size = cpu_to_le16(256);
	rsp.fatal_event_log_size = cpu_to_le16(128);
	rsp.lsa_size = cpu_to_le32(65536);
	/* 3 bytes, little-endian (Table 8-309 3Ch) */
	rsp.poison_list_max_mer[0] = 0x56;
	rsp.poison_list_max_mer[1] = 0x34;
	rsp.poison_list_max_mer[2] = 0x12;
	rsp.inject_poison_limit = cpu_to_le16(256);
	rsp.poison_caps = 0x07;
	rsp.qos_telemetry_caps = 0x03;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.total_capacity, 0x100000000ULL, "total_capacity mismatch");
	ASSERT_EQ(ret.volatile_capacity, 0x80000000ULL, "volatile_capacity mismatch");
	ASSERT_EQ(ret.persistent_capacity, 0x80000000ULL, "persistent_capacity mismatch");
	ASSERT_EQ(ret.partition_align, 0x10000000ULL, "partition_align mismatch");
	ASSERT_EQ(ret.info_event_log_size, 1024, "info_event_log_size mismatch");
	ASSERT_EQ(ret.warning_event_log_size, 512, "warning_event_log_size mismatch");
	ASSERT_EQ(ret.lsa_size, 65536, "lsa_size mismatch");
	ASSERT_EQ(ret.poison_list_max_mer, 0x123456,
		  "poison_list_max_mer mismatch");
	ASSERT_EQ(ret.inject_poison_limit, 256, "inject_poison_limit mismatch");
	ASSERT_EQ(ret.poison_caps, 0x07, "poison_caps mismatch");
	ASSERT_EQ(ret.qos_telemetry_caps, 0x03, "qos_telemetry_caps mismatch");

	return 0;
}

static int test_response_memdev_get_partition_info(void)
{
	struct cxlmi_cmd_memdev_get_partition_info_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.active_vmem = cpu_to_le64(0x200000000ULL);
	rsp.active_pmem = cpu_to_le64(0x300000000ULL);
	rsp.next_vmem = cpu_to_le64(0x180000000ULL);
	rsp.next_pmem = cpu_to_le64(0x380000000ULL);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_partition_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.active_vmem, 0x200000000ULL, "active_vmem mismatch");
	ASSERT_EQ(ret.active_pmem, 0x300000000ULL, "active_pmem mismatch");
	ASSERT_EQ(ret.next_vmem, 0x180000000ULL, "next_vmem mismatch");
	ASSERT_EQ(ret.next_pmem, 0x380000000ULL, "next_pmem mismatch");

	return 0;
}

static int test_response_memdev_get_health_info(void)
{
	struct cxlmi_cmd_memdev_get_health_info_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.health_status = 0x01;
	rsp.media_status = 0x02;
	rsp.additional_status = 0x03;
	rsp.life_used = 25; /* 25% */
	rsp.device_temperature = cpu_to_le16(32); /* 32 C */
	rsp.dirty_shutdown_count = cpu_to_le32(5);
	rsp.corrected_volatile_error_count = cpu_to_le32(100);
	rsp.corrected_persistent_error_count = cpu_to_le32(50);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_health_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.health_status, 0x01, "health_status mismatch");
	ASSERT_EQ(ret.media_status, 0x02, "media_status mismatch");
	ASSERT_EQ(ret.life_used, 25, "life_used mismatch");
	ASSERT_EQ(ret.device_temperature, 32, "device_temperature mismatch");
	ASSERT_EQ(ret.dirty_shutdown_count, 5, "dirty_shutdown_count mismatch");
	ASSERT_EQ(ret.corrected_volatile_error_count, 100, "corrected_volatile_error_count mismatch");
	ASSERT_EQ(ret.corrected_persistent_error_count, 50, "corrected_persistent_error_count mismatch");

	return 0;
}

static int test_response_memdev_get_alert_config(void)
{
	struct cxlmi_cmd_memdev_get_alert_config_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.valid_alerts = 0xFF;
	rsp.programmable_alerts = 0x0F;
	rsp.life_used_critical_alert_threshold = 90;
	rsp.life_used_programmable_warning_threshold = 80;
	rsp.device_over_temperature_critical_alert_threshold = cpu_to_le16(85);
	rsp.device_under_temperature_critical_alert_threshold = cpu_to_le16(10);
	rsp.device_over_temperature_programmable_warning_threshold = cpu_to_le16(75);
	rsp.device_under_temperature_programmable_warning_threshold = cpu_to_le16(15);
	rsp.corrected_volatile_mem_error_programmable_warning_threshold = cpu_to_le16(1000);
	rsp.corrected_persistent_mem_error_programmable_warning_threshold = cpu_to_le16(500);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_alert_config(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.valid_alerts, 0xFF, "valid_alerts mismatch");
	ASSERT_EQ(ret.life_used_critical_alert_threshold, 90, "life_used_critical mismatch");
	ASSERT_EQ(ret.device_over_temperature_critical_alert_threshold, 85, "over_temp_critical mismatch");
	ASSERT_EQ(ret.device_over_temperature_programmable_warning_threshold, 75, "over_temp_warning mismatch");
	ASSERT_EQ(ret.corrected_volatile_mem_error_programmable_warning_threshold, 1000, "volatile_error_warning mismatch");

	return 0;
}

static int test_response_fmapi_identify_sw_device(void)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.ingress_port_id = 0x05;
	rsp.num_physical_ports = 16;
	rsp.num_vcs = 4;
	rsp.active_port_bitmask[0] = 0xFF;
	rsp.active_port_bitmask[1] = 0x0F;
	rsp.active_vcs_bitmask[0] = 0x0F;
	rsp.num_total_vppb = cpu_to_le16(64);
	rsp.num_active_vppb = cpu_to_le16(32);
	rsp.num_hdm_decoder_per_usp = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.ingress_port_id, 0x05, "ingress_port_id mismatch");
	ASSERT_EQ(ret.num_physical_ports, 16, "num_physical_ports mismatch");
	ASSERT_EQ(ret.num_vcs, 4, "num_vcs mismatch");
	ASSERT_EQ(ret.num_total_vppb, 64, "num_total_vppb mismatch");
	ASSERT_EQ(ret.num_active_vppb, 32, "num_active_vppb mismatch");
	ASSERT_EQ(ret.num_hdm_decoder_per_usp, 8, "num_hdm_decoder_per_usp mismatch");

	return 0;
}

static int test_response_fmapi_get_ld_info(void)
{
	struct cxlmi_cmd_fmapi_get_ld_info_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.memory_size = cpu_to_le64(0x400000000ULL); /* 16GB */
	rsp.ld_count = cpu_to_le16(8);
	rsp.qos_telemetry_capability = 0x07;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_ld_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.memory_size, 0x400000000ULL, "memory_size mismatch");
	ASSERT_EQ(ret.ld_count, 8, "ld_count mismatch");
	ASSERT_EQ(ret.qos_telemetry_capability, 0x07, "qos_telemetry_capability mismatch");

	return 0;
}

static int test_response_fmapi_get_qos_status(void)
{
	struct cxlmi_cmd_fmapi_get_qos_status_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.backpressure_avg_percentage = 45;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x05, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.backpressure_avg_percentage, 45, "backpressure mismatch");

	return 0;
}

static int test_response_get_fw_info(void)
{
	struct cxlmi_cmd_get_fw_info_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.slots_supported = 4;
	rsp.slot_info = 0x12; /* Active slot 2, staged slot 1 */
	rsp.caps = 0x03;
	memcpy(rsp.fw_rev1, "FW-Slot1-v1.0   ", 16);
	memcpy(rsp.fw_rev2, "FW-Slot2-v2.0   ", 16);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x02, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_fw_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.slots_supported, 4, "slots_supported mismatch");
	ASSERT_EQ(ret.slot_info, 0x12, "slot_info mismatch");
	ASSERT_EQ(ret.caps, 0x03, "caps mismatch");
	ASSERT_EQ(memcmp(ret.fw_rev1, "FW-Slot1-v1.0   ", 16), 0, "fw_rev1 mismatch");

	return 0;
}

static int test_response_memdev_get_poison_list(void)
{
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)];
	struct cxlmi_cmd_memdev_get_poison_list_rsp *rsp =
		(struct cxlmi_cmd_memdev_get_poison_list_rsp *)rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)];
	struct cxlmi_cmd_memdev_get_poison_list_rsp *ret =
		(struct cxlmi_cmd_memdev_get_poison_list_rsp *)ret_buf;
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->poison_list_flags = 0x01;
	rsp->overflow_timestamp = cpu_to_le64(0x123456789ABCDEF0ULL);
	rsp->media_error_record_count = cpu_to_le16(2);
	rsp->records[0].media_error_address = cpu_to_le64(0x1000);
	rsp->records[0].media_error_length = cpu_to_le32(0x100);
	rsp->records[1].media_error_address = cpu_to_le64(0x2000);
	rsp->records[1].media_error_length = cpu_to_le32(0x200);

	req.get_poison_list_phy_addr = 0;
	req.get_poison_list_phy_addr_len = 0x10000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret, 2);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->poison_list_flags, 0x01, "poison_list_flags mismatch");
	ASSERT_EQ(ret->overflow_timestamp, 0x123456789ABCDEF0ULL, "overflow_timestamp mismatch");
	ASSERT_EQ(ret->media_error_record_count, 2, "media_error_record_count mismatch");
	ASSERT_EQ(ret->records[0].media_error_address, 0x1000, "records[0].media_error_address mismatch");
	ASSERT_EQ(ret->records[0].media_error_length, 0x100, "records[0].media_error_length mismatch");
	ASSERT_EQ(ret->records[1].media_error_address, 0x2000, "records[1].media_error_address mismatch");

	return 0;
}

static int test_response_get_event_records(void)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	struct cxlmi_cmd_get_event_records_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.flags = 0x03;
	rsp.overflow_err_count = cpu_to_le16(5);
	rsp.first_overflow_timestamp = cpu_to_le64(0x1111222233334444ULL);
	rsp.last_overflow_timestamp = cpu_to_le64(0x5555666677778888ULL);
	rsp.record_count = cpu_to_le16(0); /* No records to avoid flexible array */

	req.event_log = 0x00; /* Information log */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.flags, 0x03, "flags mismatch");
	ASSERT_EQ(ret.overflow_err_count, 5, "overflow_err_count mismatch");
	ASSERT_EQ(ret.first_overflow_timestamp, 0x1111222233334444ULL, "first_overflow_timestamp mismatch");
	ASSERT_EQ(ret.last_overflow_timestamp, 0x5555666677778888ULL, "last_overflow_timestamp mismatch");
	ASSERT_EQ(ret.record_count, 0, "record_count mismatch");

	return 0;
}

static int test_response_get_supported_logs(void)
{
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
			3 * sizeof(struct cxlmi_supported_log_entry)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
			3 * sizeof(struct cxlmi_supported_log_entry)];
	struct cxlmi_cmd_get_supported_logs_rsp *rsp =
		(struct cxlmi_cmd_get_supported_logs_rsp *)rsp_buf;
	struct cxlmi_cmd_get_supported_logs_rsp *ret =
		(struct cxlmi_cmd_get_supported_logs_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->num_supported_log_entries = cpu_to_le16(3);
	/* Set some test data in entries */
	memset(rsp->entries[0].uuid, 0xAA, sizeof(rsp->entries[0].uuid));
	rsp->entries[0].log_size = cpu_to_le32(0x1000);
	memset(rsp->entries[1].uuid, 0xBB, sizeof(rsp->entries[1].uuid));
	rsp->entries[1].log_size = cpu_to_le32(0x2000);
	memset(rsp->entries[2].uuid, 0xCC, sizeof(rsp->entries[2].uuid));
	rsp->entries[2].log_size = cpu_to_le32(0x3000);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x00, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, ret, 3);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_log_entries, 3, "num_supported_log_entries mismatch");
	ASSERT_EQ(ret->entries[0].uuid[0], 0xAA, "entry[0].uuid wrong");
	ASSERT_EQ(ret->entries[0].log_size, 0x1000, "entry[0].log_size wrong");
	ASSERT_EQ(ret->entries[1].uuid[0], 0xBB, "entry[1].uuid wrong");
	ASSERT_EQ(ret->entries[1].log_size, 0x2000, "entry[1].log_size wrong");
	ASSERT_EQ(ret->entries[2].uuid[0], 0xCC, "entry[2].uuid wrong");
	ASSERT_EQ(ret->entries[2].log_size, 0x3000, "entry[2].log_size wrong");

	return 0;
}

static int test_response_get_response_msg_limit(void)
{
	struct cxlmi_cmd_get_response_msg_limit_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.limit = 10; /* 1KB */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_response_msg_limit(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.limit, 10, "limit mismatch");

	return 0;
}

static int test_response_memdev_get_shutdown_state(void)
{
	struct cxlmi_cmd_memdev_get_shutdown_state_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.state = 0x01; /* Clean shutdown */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_shutdown_state(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.state, 0x01, "state mismatch");

	return 0;
}

static int test_response_memdev_get_security_state(void)
{
	struct cxlmi_cmd_memdev_get_security_state_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.security_state = cpu_to_le32(0x0000001F);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x45, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_security_state(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.security_state, 0x0000001F, "security_state mismatch");

	return 0;
}

static int test_response_memdev_get_sld_qos_control(void)
{
	struct cxlmi_cmd_memdev_get_sld_qos_control_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.qos_telemetry_control = 0x03;
	rsp.egress_moderate_percentage = 50;
	rsp.egress_severe_percentage = 80;
	rsp.backpressure_sample_interval = 15;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x47, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_sld_qos_control(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.qos_telemetry_control, 0x03, "qos_telemetry_control mismatch");
	ASSERT_EQ(ret.egress_moderate_percentage, 50, "egress_moderate_percentage mismatch");
	ASSERT_EQ(ret.egress_severe_percentage, 80, "egress_severe_percentage mismatch");
	ASSERT_EQ(ret.backpressure_sample_interval, 15, "backpressure_sample_interval mismatch");

	return 0;
}

static int test_response_memdev_get_sld_qos_status(void)
{
	struct cxlmi_cmd_memdev_get_sld_qos_status_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.backpressure_avg_percentage = 42;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x47, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_sld_qos_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.backpressure_avg_percentage, 42, "backpressure_avg_percentage mismatch");

	return 0;
}

static int test_response_fmapi_get_qos_control(void)
{
	struct cxlmi_cmd_fmapi_get_qos_control_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.qos_telemetry_control = 0x03;
	rsp.egress_moderate_percentage = 40;
	rsp.egress_severe_percentage = 70;
	rsp.backpressure_sample_interval = 5;
	rsp.recmpbasis = cpu_to_le16(1000);
	rsp.completion_collection_interval = 5;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_qos_control(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.qos_telemetry_control, 0x03, "qos_telemetry_control mismatch");
	ASSERT_EQ(ret.egress_moderate_percentage, 40, "egress_moderate_percentage mismatch");
	ASSERT_EQ(ret.recmpbasis, 1000, "recmpbasis mismatch");
	ASSERT_EQ(ret.completion_collection_interval, 5, "completion_collection_interval mismatch");

	return 0;
}

static int test_response_get_scan_media_capabilities(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req req = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.estimated_scan_media_time = cpu_to_le32(3600);

	req.get_scan_media_capabilities_start_physaddr = 0x1000;
	req.get_scan_media_capabilities_physaddr_length = 0x10000 / CXLMI_MEDIA_LEN_UNIT;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.estimated_scan_media_time, 3600, "estimated_scan_media_time mismatch");

	return 0;
}

static int test_response_get_scan_media_results(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.scan_media_restart_physaddr = cpu_to_le64(0x2000);
	rsp.scan_media_restart_physaddr_length = cpu_to_le64(0x8000);
	rsp.scan_media_flags = 0x01;
	rsp.media_error_record_count = cpu_to_le16(0); /* No records to avoid flexible array */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.scan_media_restart_physaddr, 0x2000, "scan_media_restart_physaddr mismatch");
	ASSERT_EQ(ret.scan_media_restart_physaddr_length, 0x8000, "scan_media_restart_physaddr_length mismatch");
	ASSERT_EQ(ret.scan_media_flags, 0x01, "scan_media_flags mismatch");

	return 0;
}

static int test_response_memdev_get_dc_config(void)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp ret = {0};
	/*
	 * The wire format has the extents/tags fields immediately after the
	 * returned region_configs, not at a fixed offset. Build a buffer with
	 * 2 regions followed by the 4 uint32 fields.
	 */
	uint8_t rsp_buf[8 + 2*40 + 16] = {0}; /* hdr + 2 regions + 4 u32s */
	uint8_t *p = rsp_buf;
	int rc;

	/* Header: num_regions, regions_returned, rsvd[6] */
	p[0] = 2; /* num_regions */
	p[1] = 2; /* regions_returned */
	p += 8;   /* skip rsvd */

	/* Region config 0 */
	write_le64(p, 0x100000000ULL); p += 8; /* base */
	write_le64(p, 0x80000000ULL); p += 8;  /* decode_len */
	write_le64(p, 0x80000000ULL); p += 8;  /* region_len */
	write_le64(p, 0x40); p += 8;           /* block_size */
	write_le32(p, 0); p += 4;              /* dsmadhandle */
	*p++ = 0; p += 3;                                       /* flags + rsvd */

	/* Region config 1 */
	write_le64(p, 0x200000000ULL); p += 8; /* base */
	write_le64(p, 0x40000000ULL); p += 8;  /* decode_len */
	write_le64(p, 0x40000000ULL); p += 8;  /* region_len */
	write_le64(p, 0x80); p += 8;           /* block_size */
	write_le32(p, 0); p += 4;              /* dsmadhandle */
	*p++ = 0; p += 3;                                       /* flags + rsvd */

	/* Extents/tags fields immediately after 2 regions */
	write_le32(p, 1024); p += 4; /* num_extents_supported */
	write_le32(p, 512); p += 4;  /* num_extents_available */
	write_le32(p, 256); p += 4;  /* num_tags_supported */
	write_le32(p, 128);          /* num_tags_available */

	req.region_cnt = 8;
	req.start_region_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_regions, 2, "num_regions mismatch");
	ASSERT_EQ(ret.regions_returned, 2, "regions_returned mismatch");
	ASSERT_EQ(ret.region_configs[0].base, 0x100000000ULL, "region_configs[0].base mismatch");
	ASSERT_EQ(ret.num_extents_supported, 1024, "num_extents_supported mismatch");
	ASSERT_EQ(ret.num_extents_available, 512, "num_extents_available mismatch");
	ASSERT_EQ(ret.num_tags_supported, 256, "num_tags_supported mismatch");
	ASSERT_EQ(ret.num_tags_available, 128, "num_tags_available mismatch");

	return 0;
}

static int test_response_fmapi_get_ld_allocations(void)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->number_ld = 2;
	rsp->memory_granularity = 8;
	rsp->start_ld_id = 0;
	rsp->ld_allocation_list_len = 2;
	rsp->ld_allocation_list[0].range_1_allocation_mult = cpu_to_le64(0x100);
	rsp->ld_allocation_list[0].range_2_allocation_mult = cpu_to_le64(0x200);
	rsp->ld_allocation_list[1].range_1_allocation_mult = cpu_to_le64(0x150);
	rsp->ld_allocation_list[1].range_2_allocation_mult = cpu_to_le64(0x250);

	req.start_ld_id = 0;
	req.ld_allocation_list_limit = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 2, "number_ld mismatch");
	ASSERT_EQ(ret->memory_granularity, 8, "memory_granularity mismatch");
	ASSERT_EQ(ret->ld_allocation_list[0].range_1_allocation_mult, 0x100, "entries[0].range1 mismatch");
	ASSERT_EQ(ret->ld_allocation_list[1].range_1_allocation_mult, 0x150, "entries[1].range1 mismatch");

	return 0;
}

static int test_response_fmapi_get_qos_allocated_bw(void)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) + 4];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->number_ld = 4;
	rsp->start_ld_id = 0;
	rsp->qos_allocation_fraction[0] = 64;
	rsp->qos_allocation_fraction[1] = 64;
	rsp->qos_allocation_fraction[2] = 64;
	rsp->qos_allocation_fraction[3] = 64;

	req.number_ld = 4;
	req.start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x06, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 4, "number_ld mismatch");
	ASSERT_EQ(ret->qos_allocation_fraction[0], 64, "fractions[0] mismatch");
	ASSERT_EQ(ret->qos_allocation_fraction[3], 64, "fractions[3] mismatch");

	return 0;
}

static int test_response_fmapi_get_qos_bw_limit(void)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + 4];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->number_ld = 4;
	rsp->start_ld_id = 0;
	rsp->qos_limit_fraction[0] = 128;
	rsp->qos_limit_fraction[1] = 128;
	rsp->qos_limit_fraction[2] = 255;
	rsp->qos_limit_fraction[3] = 255;

	req.number_ld = 4;
	req.start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x08, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 4, "number_ld mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[0], 128, "limits[0] mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[2], 255, "limits[2] mismatch");

	return 0;
}

static int test_response_get_event_interrupt_policy(void)
{
	struct cxlmi_cmd_get_event_interrupt_policy_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.informational_settings = 0x01;
	rsp.warning_settings = 0x02;
	rsp.failure_settings = 0x04;
	rsp.fatal_settings = 0x08;
	rsp.dcd_settings = 0x10;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_event_interrupt_policy(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.informational_settings, 0x01, "informational_settings mismatch");
	ASSERT_EQ(ret.warning_settings, 0x02, "warning_settings mismatch");
	ASSERT_EQ(ret.failure_settings, 0x04, "failure_settings mismatch");
	ASSERT_EQ(ret.fatal_settings, 0x08, "fatal_settings mismatch");

	return 0;
}

/*
 * A CXL 2.0 device's Get Event Interrupt Policy reply has no Dynamic
 * Capacity byte: 4 bytes, not 5. It is taken, over MCTP too, and the byte
 * it lacks reads 0 (CXL r4.0 Section 8.2.10: "software ... can use the 0
 * value or the payload size to detect components that do not support the
 * new field"). One byte less is not.
 */
static int test_cxl20_get_event_interrupt_policy(void)
{
	uint8_t full[5] = { 0x01, 0x02, 0x04, 0x08, 0x01 };
	struct cxlmi_cmd_get_event_interrupt_policy_rsp ret;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");

	memset(&ret, 0xff, sizeof(ret));
	cxlmi_mock_set_response(test_ep, 0x01, 0x02, CXLMI_RET_SUCCESS,
				full, 4);
	rc = cxlmi_cmd_get_event_interrupt_policy(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4-byte (CXL 2.0) reply refused");
	ASSERT_EQ(ret.informational_settings, 0x01, "informational");
	ASSERT_EQ(ret.fatal_settings, 0x08, "fatal");
	ASSERT_EQ(ret.dcd_settings, 0, "dcd_settings not 0 from a 2.0 reply");

	cxlmi_mock_set_response(test_ep, 0x01, 0x02, CXLMI_RET_SUCCESS,
				full, 5);
	rc = cxlmi_cmd_get_event_interrupt_policy(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5-byte reply refused");
	ASSERT_EQ(ret.dcd_settings, 0x01, "dcd_settings");

	cxlmi_mock_set_response(test_ep, 0x01, 0x02, CXLMI_RET_SUCCESS,
				full, 3);
	rc = cxlmi_cmd_get_event_interrupt_policy(test_ep, NULL, &ret);
	ASSERT_EQ(rc, -EPROTO, "3-byte reply taken");
	teardown();

	return 0;
}

/*
 * Set Event Interrupt Policy: the Dynamic Capacity byte is not part of the
 * Minimum Input Payload Length, and a component treats what is not sent as
 * 0 (CXL r4.0 Table 8-235, Section 8.2.10). So with dcd_settings 0 the 4
 * bytes a CXL 2.0 device takes are sent, which a later one reads the same;
 * the 5th only when it is not 0.
 */
static int test_cxl20_set_event_interrupt_policy(void)
{
	struct cxlmi_cmd_set_event_interrupt_policy_req req = {
		.informational_settings = 0x01,
		.warning_settings = 0x02,
		.failure_settings = 0x10,
		.fatal_settings = 0x20,
	};
	uint8_t sent[8];
	size_t len;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x03, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_set_event_interrupt_policy(test_ep, NULL, &req);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "set, dcd 0");
	len = sizeof(sent);
	ASSERT_EQ(cxlmi_mock_get_last_command(test_ep, NULL, NULL, sent, &len),
		  0, "last command");
	ASSERT_EQ(len, 4, "dcd_settings 0: payload length");
	ASSERT_EQ(sent[0], 0x01, "informational sent");
	ASSERT_EQ(sent[3], 0x20, "fatal sent");

	req.dcd_settings = 0x01;
	cxlmi_mock_set_response(test_ep, 0x01, 0x03, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_set_event_interrupt_policy(test_ep, NULL, &req);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "set, dcd 1");
	len = sizeof(sent);
	ASSERT_EQ(cxlmi_mock_get_last_command(test_ep, NULL, NULL, sent, &len),
		  0, "last command");
	ASSERT_EQ(len, 5, "dcd_settings 1: payload length");
	ASSERT_EQ(sent[4], 0x01, "dcd sent");
	teardown();

	return 0;
}

/*
 * A CXL 2.0 device's Identify Memory Device reply ends before the Dynamic
 * Capacity Event Log Size: 43h bytes, not 45h. It is taken, and that field
 * reads 0; anything shorter is not.
 */
static int test_cxl20_memdev_identify(void)
{
	struct memdev_identify_pl rsp = {0};
	struct cxlmi_cmd_memdev_identify_rsp ret;
	int rc;

	rsp.lsa_size = cpu_to_le32(65536);
	rsp.qos_telemetry_caps = 0x03;
	rsp.dc_event_log_size = cpu_to_le16(77);

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");

	memset(&ret, 0xff, sizeof(ret));
	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS,
				&rsp, 0x43);
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "43h-byte (CXL 2.0) reply refused");
	ASSERT_EQ(ret.lsa_size, 65536, "lsa_size");
	ASSERT_EQ(ret.qos_telemetry_caps, 0x03, "qos_telemetry_caps");
	ASSERT_EQ(ret.dc_event_log_size, 0,
		  "dc_event_log_size not 0 from a 2.0 reply");

	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS,
				&rsp, 0x45);
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "45h-byte reply refused");
	ASSERT_EQ(ret.dc_event_log_size, 77, "dc_event_log_size");

	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS,
				&rsp, 0x42);
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	ASSERT_EQ(rc, -EPROTO, "42h-byte reply taken");
	teardown();

	return 0;
}

/*
 * A 44h-byte Identify Memory Device reply ends in the middle of the
 * Dynamic Capacity Event Log Size (CXL r4.0 Table 8-309, 43h, 2 bytes): it
 * is neither a CXL 2.0 reply nor a whole one, and fails with -EPROTO,
 * strict or not, rather than return half of that field. One longer than
 * 45h is taken, as fields appended by a later revision (Section 8.2.10).
 */
static int test_memdev_identify_half_field(void)
{
	uint8_t rsp[sizeof(struct memdev_identify_pl) + 3];
	struct cxlmi_cmd_memdev_identify_rsp ret;
	int rc, strict;

	memset(rsp, 0, sizeof(rsp));
	write_le16(&rsp[offsetof(struct memdev_identify_pl,
				 dc_event_log_size)], 0x1234);

	for (strict = 0; strict <= 1; strict++) {
		ASSERT_EQ(setup(), 0, "setup failed");
		ASSERT_EQ(cxlmi_mock_set_strict(test_ep, strict), 0,
			  "set strict");
		cxlmi_mock_set_response(test_ep, 0x40, 0x00,
					CXLMI_RET_SUCCESS, rsp, 0x44);
		rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
		ASSERT_EQ(rc, -EPROTO, "44h-byte reply taken");

		cxlmi_mock_set_response(test_ep, 0x40, 0x00,
					CXLMI_RET_SUCCESS, rsp, sizeof(rsp));
		rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "48h-byte reply refused");
		ASSERT_EQ(ret.dc_event_log_size, 0x1234, "dc_event_log_size");
	}
	return 0;
}

static int test_response_get_mctp_event_interrupt_policy(void)
{
	struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.event_interrupt_settings = cpu_to_le16(0x8013);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x04, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_mctp_event_interrupt_policy(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.event_interrupt_settings, 0x8013, "event_interrupt_settings mismatch");

	return 0;
}

static int test_response_get_log_capabilities(void)
{
	struct cxlmi_cmd_get_log_capabilities_req req = {0};
	struct cxlmi_cmd_get_log_capabilities_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.parameter_flags = cpu_to_le32(0x00000007);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x02, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_log_capabilities(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.parameter_flags, 0x00000007, "parameter_flags mismatch");

	return 0;
}

static int test_response_get_supported_logs_sublist(void)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req req = {0};
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_get_supported_logs_sublist_rsp) +
			2 * sizeof(struct cxlmi_supported_log_entry)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_logs_sublist_rsp) +
			2 * sizeof(struct cxlmi_supported_log_entry)];
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *rsp =
		(struct cxlmi_cmd_get_supported_logs_sublist_rsp *)rsp_buf;
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *ret =
		(struct cxlmi_cmd_get_supported_logs_sublist_rsp *)ret_buf;
	int rc;

	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->num_supported_log_entries = 2;
	rsp->total_num_supported_log_entries = cpu_to_le16(10);
	rsp->start_log_entry_index = 2;
	/* Set UUIDs for the entries */
	memset(rsp->entries[0].uuid, 0xAA, sizeof(rsp->entries[0].uuid));
	rsp->entries[0].log_size = cpu_to_le32(0x1000);
	memset(rsp->entries[1].uuid, 0xBB, sizeof(rsp->entries[1].uuid));
	rsp->entries[1].log_size = cpu_to_le32(0x2000);

	req.max_supported_log_entries = 5;
	req.start_log_entry_index = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x05, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_supported_logs_sublist(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_log_entries, 2, "num_supported_log_entries mismatch");
	ASSERT_EQ(ret->total_num_supported_log_entries, 10, "total_num_supported_log_entries mismatch");
	ASSERT_EQ(ret->start_log_entry_index, 2, "start_log_entry_index mismatch");
	ASSERT_EQ(ret->entries[0].uuid[0], 0xAA, "entries[0].uuid[0] mismatch");
	ASSERT_EQ(ret->entries[0].log_size, 0x1000, "entries[0].log_size mismatch");
	ASSERT_EQ(ret->entries[1].uuid[0], 0xBB, "entries[1].uuid[0] mismatch");
	ASSERT_EQ(ret->entries[1].log_size, 0x2000, "entries[1].log_size mismatch");

	return 0;
}

static int test_response_get_supported_features(void)
{
	struct cxlmi_cmd_get_supported_features_req req = {0};
	/* Entry struct is 48 bytes: 16 (feature_id) + 2+2+2+4+1+1+2+18 */
	struct {
		uint16_t num_supported_feature_entries;
		uint16_t device_supported_features;
		uint8_t rsvd[4];
		struct {
			uint8_t feature_id[0x10];
			uint16_t feature_index;
			uint16_t get_feature_size;
			uint16_t set_feature_size;
			uint32_t attribute_flags;
			uint8_t get_feature_version;
			uint8_t set_feature_version;
			uint16_t set_feature_effects;
			uint8_t rsvd[18];
		} __attribute__((packed)) entries[2];
	} __attribute__((packed)) rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_features_rsp) + 96];
	struct cxlmi_cmd_get_supported_features_rsp *ret =
		(struct cxlmi_cmd_get_supported_features_rsp *)ret_buf;
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	rsp.num_supported_feature_entries = cpu_to_le16(2);
	rsp.device_supported_features = cpu_to_le16(8);
	memset(rsp.entries[0].feature_id, 0xAA, sizeof(rsp.entries[0].feature_id));
	rsp.entries[0].feature_index = cpu_to_le16(0);
	rsp.entries[0].get_feature_size = cpu_to_le16(64);
	memset(rsp.entries[1].feature_id, 0xBB, sizeof(rsp.entries[1].feature_id));
	rsp.entries[1].feature_index = cpu_to_le16(1);
	rsp.entries[1].get_feature_size = cpu_to_le16(128);

	req.count = sizeof(rsp);
	req.starting_feature_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_supported_features(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_feature_entries, 2, "num_supported_feature_entries mismatch");
	ASSERT_EQ(ret->device_supported_features, 8, "device_supported_features mismatch");
	ASSERT_EQ(ret->supported_feature_entries[0].feature_id[0], 0xAA, "entries[0].feature_id mismatch");
	ASSERT_EQ(ret->supported_feature_entries[0].get_feature_size, 64, "entries[0].get_feature_size mismatch");
	ASSERT_EQ(ret->supported_feature_entries[1].feature_id[0], 0xBB, "entries[1].feature_id mismatch");

	return 0;
}

static int test_response_get_feature(void)
{
	struct cxlmi_cmd_get_feature_req req = {0};
	FEATURE_RET(ret, 64);
	/* the output payload is the Feature Data (Table 8-279) */
	uint8_t rsp[64] = {0};
	int rc;

	/* Set some feature data */
	rsp[0] = 0xAA;
	rsp[1] = 0xBB;
	rsp[2] = 0xCC;

	req.count = 64;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x01, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->feature_data[0], 0xAA, "feature_data[0] mismatch");
	ASSERT_EQ(ret->feature_data[1], 0xBB, "feature_data[1] mismatch");
	ASSERT_EQ(ret->feature_data[2], 0xCC, "feature_data[2] mismatch");

	return 0;
}

static int test_response_memdev_get_dc_extent_list(void)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.num_extents_returned = cpu_to_le32(0);
	rsp.total_num_extents = cpu_to_le32(10);
	rsp.generation_num = cpu_to_le32(5);

	req.extent_count = 8;
	req.start_extent_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_extents_returned, 0, "num_extents_returned mismatch");
	ASSERT_EQ(ret.total_num_extents, 10, "total_num_extents mismatch");
	ASSERT_EQ(ret.generation_num, 5, "generation_num mismatch");

	return 0;
}

static int test_response_fmapi_get_phys_port_state(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 2];
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_req *)req_buf;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *rsp =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->num_ports = 2;
	rsp->ports[0].port_id = 1;
	rsp->ports[0].config_state = 0x04;
	rsp->ports[0].current_link_speed = 5;
	rsp->ports[1].port_id = 2;
	rsp->ports[1].config_state = 0x04;
	rsp->ports[1].current_link_speed = 4;

	req->num_ports = 2;
	req->ports[0] = 1;
	req->ports[1] = 2;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_ports, 2, "num_ports mismatch");
	ASSERT_EQ(ret->ports[0].port_id, 1, "ports[0].port_id mismatch");
	ASSERT_EQ(ret->ports[0].current_link_speed, 5, "ports[0].current_link_speed mismatch");
	ASSERT_EQ(ret->ports[1].port_id, 2, "ports[1].port_id mismatch");

	return 0;
}

/*
 * The packed fields of Get Physical Port State's Port Information Block
 * (CXL r4.0 Table 7-21) come back as they are sent, reserved bits and
 * all, and the CXLMI_ masks take them apart.
 */
static int test_response_fmapi_port_state_packed_fields(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 2];
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)] = {0};
	uint8_t ret_buf[sizeof(rsp_buf)] = {0};
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req = (void *)req_buf;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_port_state_info_block *port;
	uint8_t *blk = rsp_buf + sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp);
	uint8_t *blk2 = blk + sizeof(struct cxlmi_cmd_fmapi_port_state_info_block);
	int rc;

	rsp_buf[0] = 2;		/* Number of Ports */
	blk[0x0] = 7;		/* Port ID */
	blk[0x1] = 0xd4;	/* USP, GAE Support, Bits[7:6] Reserved set */
	blk[0x2] = 0xf3;	/* Standard 256B Flit mode, Bits[7:4] Reserved set */
	blk[0x5] = 0xff;	/* every mode, Bits[7:5] Reserved set */
	blk[0x6] = 0xc8;	/* Maximum Link Width x8 */
	blk[0x7] = 0xc4;	/* Negotiated Link Width x4 */
	blk[0x8] = 0xdf;	/* Supported Link Speeds Vector */
	blk[0x9] = 0xc5;	/* Max Link Speed */
	blk[0xa] = 0xc3;	/* Current Link Speed */

	blk2[0x0] = 9;		/* Port ID */
	blk2[0x1] = 0xef;	/* Fh Invalid Port_ID, no GAE, Bits[7:5] set */
	blk2[0x2] = 0xfd;	/* Dh, a reserved encoding, Bits[7:4] set */
	blk2[0x6] = 0xe0;	/* Bits[5:0] 20h, Bits[7:6] Reserved set */

	req->num_ports = 2;
	req->ports[0] = 7;
	req->ports[1] = 9;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	port = &ret->ports[0];
	ASSERT_EQ(port->config_state & CXLMI_PORT_CONFIG_STATE_MASK, 0x4,
		  "Current Port Configuration State");
	ASSERT_TRUE(port->config_state & CXLMI_PORT_GAE_SUPPORT, "GAE Support");
	ASSERT_EQ(port->conn_dev_mode & CXLMI_CONN_DEV_MODE_MASK, 0x3,
		  "Connected Device Mode");
	ASSERT_EQ(port->supported_cxl_modes & 0x1f,
		  CXLMI_CXL_MODE_RCD | CXLMI_CXL_MODE_68B_FLIT_VH |
		  CXLMI_CXL_MODE_256B_FLIT | CXLMI_CXL_MODE_LO_256B_FLIT |
		  CXLMI_CXL_MODE_PBR, "Supported CXL Modes");
	ASSERT_EQ(CXLMI_CXL_MODE_RCD, 0x01, "Bit[0]: RCD Mode");
	ASSERT_EQ(CXLMI_CXL_MODE_PBR, 0x10, "Bit[4]: PBR Capable");
	ASSERT_EQ(port->max_link_width & CXLMI_LINK_FIELD_MASK, 8,
		  "Maximum Link Width");
	ASSERT_EQ(port->negotiated_link_width & CXLMI_LINK_FIELD_MASK, 4,
		  "Negotiated Link Width");
	ASSERT_EQ(port->supported_link_speeds_vector & CXLMI_LINK_FIELD_MASK,
		  0x1f, "Supported Link Speeds Vector");
	ASSERT_EQ(port->max_link_speed & CXLMI_LINK_FIELD_MASK, 5,
		  "Max Link Speed");
	ASSERT_EQ(port->current_link_speed & CXLMI_LINK_FIELD_MASK, 3,
		  "Current Link Speed");

	port = &ret->ports[1];
	ASSERT_EQ(port->config_state & CXLMI_PORT_CONFIG_STATE_MASK, 0xf,
		  "Fh = Invalid Port_ID");
	ASSERT_TRUE(!(port->config_state & CXLMI_PORT_GAE_SUPPORT),
		    "no GAE Support");
	ASSERT_EQ(port->conn_dev_mode & CXLMI_CONN_DEV_MODE_MASK, 0xd,
		  "Connected Device Mode, Bits[3:0]");
	ASSERT_EQ(port->max_link_width & CXLMI_LINK_FIELD_MASK, 0x20,
		  "Maximum Link Width, Bits[5:0]");
	return 0;
}

/* Get Head Info's link fields are those of 5101h (CXL r4.0 Table 7-64) */
static int test_response_fmapi_head_info_link_fields(void)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = { .num_heads = 1 };
	uint8_t rsp_buf[4 + 9] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
			sizeof(struct cxlmi_cmd_fmapi_get_head_info_blkfmt)] = {0};
	struct cxlmi_cmd_fmapi_get_head_info_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_get_head_info_blkfmt *head;
	int rc;

	rsp_buf[0] = 1;		/* Number of Heads */
	rsp_buf[4] = 3;		/* Port Number */
	rsp_buf[5] = 0xd0;	/* Maximum Link Width x16, Bits[7:6] set */
	rsp_buf[6] = 0x48;	/* Negotiated Link Width x8 */
	rsp_buf[7] = 0x9f;	/* Supported Link Speeds Vector */
	rsp_buf[8] = 0xc6;	/* Max Link Speed */
	rsp_buf[9] = 0x45;	/* Current Link Speed */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x55, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_head_info(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	head = &ret->head_info_list[0];
	ASSERT_EQ(head->max_link_width & CXLMI_LINK_FIELD_MASK, 0x10,
		  "Maximum Link Width");
	ASSERT_EQ(head->negotiated_link_width & CXLMI_LINK_FIELD_MASK, 0x08,
		  "Negotiated Link Width");
	ASSERT_EQ(head->supported_link_speeds_vector & CXLMI_LINK_FIELD_MASK,
		  0x1f, "Supported Link Speeds Vector");
	ASSERT_EQ(head->max_link_speed & CXLMI_LINK_FIELD_MASK, 0x06,
		  "Max Link Speed");
	ASSERT_EQ(head->current_link_speed & CXLMI_LINK_FIELD_MASK, 0x05,
		  "Current Link Speed");
	return 0;
}

/*
 * The 3-byte field at 1h of Send PPB CXL.io Configuration Request (CXL
 * r4.0 Table 7-23) and of Send LD CXL.io Configuration Request (Table
 * 7-41): Bits[7:0] Register Number, Bits[11:8] Extended Register
 * Number, Bits[15:12] First Dword Byte Enable, Bit[23] Transaction
 * Type, little-endian on the wire.
 */
static int test_payload_cxlio_config_transaction_fields(void)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req ppb = {0};
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp ppb_rsp = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req ld = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp ld_rsp = {0};
	uint32_t fields;
	uint8_t payload[16];
	size_t payload_size;
	int rc;

	/* the masks are the bits of Tables 7-23, 7-41 and 7-43 */
	ASSERT_EQ(CXLMI_CXLIO_REG_NUM_MASK, 0x0000ff, "Bits[7:0]");
	ASSERT_EQ(CXLMI_CXLIO_EXT_REG_NUM_MASK, 0x000f00, "Bits[11:8]");
	ASSERT_EQ(CXLMI_CXLIO_FIRST_DW_BE_MASK, 0x00f000, "Bits[15:12]");
	ASSERT_EQ(CXLMI_CXLIO_LAST_DW_BE_MASK, 0x0f0000, "Bits[19:16]");
	ASSERT_EQ(CXLMI_CXLIO_TRANSACTION_WRITE, 0x800000, "Bit[23]");

	/*
	 * a write of the Dword at 504h: register 41h, extended register 5h,
	 * bytes 0 and 2 enabled
	 */
	fields = (0x504 >> 2 & CXLMI_CXLIO_REG_NUM_MASK) |
		 (0x5 << CXLMI_CXLIO_EXT_REG_NUM_SHIFT) |
		 (0x5 << CXLMI_CXLIO_FIRST_DW_BE_SHIFT) |
		 CXLMI_CXLIO_TRANSACTION_WRITE;
	CXLMI_CXLIO_FIELDS_SET(ppb.transaction_fields, fields);
	ASSERT_EQ(CXLMI_CXLIO_FIELDS_GET(ppb.transaction_fields), fields,
		  "FIELDS_GET does not give back FIELDS_SET");
	ASSERT_EQ(ppb.transaction_fields[0], 0x41, "Register Number");
	ASSERT_EQ(ppb.transaction_fields[1], 0x55,
		  "First Dword Byte Enable, Extended Register Number");
	ASSERT_EQ(ppb.transaction_fields[2], 0x80, "Transaction Type");

	ppb.ppb_id = 2;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x03, CXLMI_RET_SUCCESS,
				&ppb_rsp, sizeof(ppb_rsp));
	rc = cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(test_ep, NULL, &ppb,
							   &ppb_rsp);
	payload_size = sizeof(payload);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5103h failed");
	ASSERT_EQ(payload[1], 0x41, "5103h Bits[7:0]");
	ASSERT_EQ(payload[2], 0x55, "5103h Bits[15:8]");
	ASSERT_EQ(payload[3], 0x80, "5103h Bits[23:16]");

	/* a read with extended register Fh, register FFh: the Dword at FFCh */
	fields = CXLMI_CXLIO_REG_NUM_MASK | CXLMI_CXLIO_EXT_REG_NUM_MASK |
		 CXLMI_CXLIO_FIRST_DW_BE_MASK;
	CXLMI_CXLIO_FIELDS_SET(ld.transaction_fields, fields);
	ld.ppb_id = 1;
	ld.ld_id = 3;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x01, CXLMI_RET_SUCCESS,
				&ld_rsp, sizeof(ld_rsp));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_config_request(test_ep, NULL, &ld,
							  &ld_rsp);
	payload_size = sizeof(payload);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5301h failed");
	ASSERT_EQ(payload[1], 0xff, "5301h Bits[7:0]");
	ASSERT_EQ(payload[2], 0xff, "5301h Bits[15:8]");
	ASSERT_EQ(payload[3], 0x00, "5301h Bits[23:16]");
	return 0;
}

/*
 * Get Host DC Region Configuration's Attributes1 and Attributes2 (CXL
 * r4.0 Table 7-68), and Set DC Region Configuration's Sanitize on
 * Release (Table 7-69), with the bits of Table 8-347.
 */
static int test_dc_region_attributes(void)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {
		.region_cnt = 1,
	};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret = {0};
	struct cxlmi_cmd_fmapi_set_dc_region_config_req set = {0};
	uint8_t rsp_buf[4 + 0x28 + 16] = {0};
	uint8_t payload[32], set_rsp[0x10];
	size_t payload_size = sizeof(payload);
	int rc;

	rsp_buf[2] = 1;		/* Number of Available Regions */
	rsp_buf[3] = 1;		/* Number of Regions Returned */
	rsp_buf[4 + 0x20] = 0x44;	/* Attributes1: NonVolatile, Read-Only */
	rsp_buf[4 + 0x24] = 0x01;	/* Attributes2: Sanitize on Release */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5601h failed");
	ASSERT_EQ(ret.region_configs[0].attributes1,
		  CXLMI_DC_REGION_ATTR1_NONVOLATILE | CXLMI_DC_REGION_ATTR1_READ_ONLY,
		  "Attributes1");
	ASSERT_EQ(CXLMI_DC_REGION_ATTR1_SHARABLE, 1 << 3, "Bit[3]: Sharable");
	ASSERT_EQ(CXLMI_DC_REGION_ATTR1_HW_MANAGED_COHERENCY, 1 << 4,
		  "Bit[4]: Hardware Managed Coherency");
	ASSERT_EQ(CXLMI_DC_REGION_ATTR1_IC_SPECIFIC_DC_MANAGEMENT, 1 << 5,
		  "Bit[5]: Interconnect specific Dynamic Capacity Management");
	ASSERT_EQ(ret.region_configs[0].attributes2,
		  CXLMI_DC_REGION_SANITIZE_ON_RELEASE, "Attributes2");

	set.region_id = 1;
	set.block_size = 2ULL << 20;
	set.sanitize_on_release = CXLMI_DC_REGION_SANITIZE_ON_RELEASE;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x02, CXLMI_RET_SUCCESS, set_rsp,
				dc_region_config_rsp(set_rsp, &set));
	rc = cxlmi_cmd_fmapi_set_dc_region_config(test_ep, NULL, &set, NULL);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5602h failed");
	ASSERT_EQ(payload[0xc], 0x01, "5602h Ch Bit[0]: Sanitize on Release");
	return 0;
}

static int test_response_fmapi_get_dcd_info(void)
{
	struct cxlmi_cmd_fmapi_get_dcd_info_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.num_hosts = 4;
	rsp.num_supported_dc_regions = 8;
	rsp.capacity_selection_policies = cpu_to_le16(0x0007);
	rsp.capacity_removal_policies = cpu_to_le16(0x0003);
	/* Library multiplies by 256MB, so set raw value as 4 -> 4*256MB = 1GB */
	rsp.total_dynamic_capacity = cpu_to_le64(4);
	/* a block size for each region (Table 7-65), 2 MB to 256 MB */
	rsp.region_0_supported_blk_sz_mask = cpu_to_le64(1ULL << 21);
	rsp.region_1_supported_blk_sz_mask = cpu_to_le64(1ULL << 22);
	rsp.region_2_supported_blk_sz_mask = cpu_to_le64(1ULL << 23);
	rsp.region_3_supported_blk_sz_mask = cpu_to_le64(1ULL << 24);
	rsp.region_4_supported_blk_sz_mask = cpu_to_le64(1ULL << 25);
	rsp.region_5_supported_blk_sz_mask = cpu_to_le64(1ULL << 26);
	rsp.region_6_supported_blk_sz_mask = cpu_to_le64(1ULL << 27);
	rsp.region_7_supported_blk_sz_mask = cpu_to_le64(1ULL << 28);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x00, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_dcd_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_hosts, 4, "num_hosts mismatch");
	ASSERT_EQ(ret.num_supported_dc_regions, 8, "num_supported_dc_regions mismatch");
	ASSERT_EQ(ret.capacity_selection_policies, 0x0007, "capacity_selection_policies mismatch");
	/* 4 * 256MB = 1GB = 0x40000000 */
	ASSERT_TRUE(ret.total_dynamic_capacity == 0x40000000ULL, "total_dynamic_capacity mismatch");

	return 0;
}

static int test_response_fmapi_get_multiheaded_info(void)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {0};
	/* 4 LDs, 2 heads: Min(4, 4 - 0) = 4 LD Map entries */
	uint8_t rsp[8 + 4] = { 4, 2, 0, 0, 0, 4, 0, 0, 0, 0, 1, 1 };
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) + 4];
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret = (void *)ret_buf;
	int rc;

	req.start_ld_id = 0;
	req.ld_map_list_limit = 4;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x55, 0x00, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_lds, 4, "num_lds mismatch");
	ASSERT_EQ(ret->num_heads, 2, "num_heads mismatch");
	ASSERT_EQ(ret->ld_map_len, 4, "LD Map Length");
	ASSERT_EQ(ret->ld_map[3], 1, "LD 3's head");

	return 0;
}

static int test_response_fmapi_get_head_info(void)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = {0};
	/*
	 * Wire format: 4-byte header + 9 bytes per head entry.
	 * Request 2 heads.
	 */
	uint8_t rsp_buf[4 + 2 * 9] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_get_head_info_blkfmt)];
	struct cxlmi_cmd_fmapi_get_head_info_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_head_info_rsp *)ret_buf;
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	req.start_head = 0;
	req.num_heads = 2;

	/* Header: num_heads(1) + rsvd(3) */
	rsp_buf[0] = 2; /* num_heads */

	/* Head 0 at offset 4 */
	rsp_buf[4] = 1;    /* port_num */
	rsp_buf[5] = 0x10; /* max_link_width */
	rsp_buf[6] = 0x08; /* negotiated_link_width */
	rsp_buf[7] = 0x1F; /* supported_link_speeds_vector */
	rsp_buf[8] = 0x04; /* max_link_speed */
	rsp_buf[9] = 0x03; /* current_link_speed */
	rsp_buf[10] = 0x04; /* ltssm_state: L0 (Table 7-64) */
	rsp_buf[11] = 0;   /* first_negotiated_lane_num */
	rsp_buf[12] = 0x01; /* link_state_flags */

	/* Head 1 at offset 13 */
	rsp_buf[13] = 2;    /* port_num */
	rsp_buf[14] = 0x10; /* max_link_width */
	rsp_buf[15] = 0x08; /* negotiated_link_width */
	rsp_buf[16] = 0x1F; /* supported_link_speeds_vector */
	rsp_buf[17] = 0x04; /* max_link_speed */
	rsp_buf[18] = 0x03; /* current_link_speed */
	rsp_buf[19] = 0x04; /* ltssm_state: L0 */
	rsp_buf[20] = 0;    /* first_negotiated_lane_num */
	rsp_buf[21] = 0x01; /* link_state_flags */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x55, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_head_info(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_heads, 2, "num_heads mismatch");
	ASSERT_EQ(ret->head_info_list[0].port_num, 1, "head[0].port_num mismatch");
	ASSERT_EQ(ret->head_info_list[0].ltssm_state, 0x04, "head[0].ltssm_state mismatch");
	ASSERT_EQ(ret->head_info_list[0].link_state_flags, 0x01, "head[0].link_state_flags mismatch");
	ASSERT_EQ(ret->head_info_list[1].port_num, 2, "head[1].port_num mismatch");
	ASSERT_EQ(ret->head_info_list[1].current_link_speed, 0x03, "head[1].current_link_speed mismatch");

	return 0;
}

static int test_response_fmapi_get_host_dc_region_config(void)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret = {0};
	/*
	 * The wire format has the extents/tags fields immediately after the
	 * returned region_configs, not at a fixed offset. Build a buffer with
	 * 2 regions followed by the 4 uint32 fields.
	 * Region config: base(8) + decode_len(8) + region_len(8) + block_size(8) +
	 *                attributes1(1) + rsvd(3) + attributes2(1) + rsvd2(3) = 40 bytes
	 */
	uint8_t rsp_buf[4 + 2*40 + 16] = {0}; /* hdr + 2 regions + 4 u32s */
	uint8_t *p = rsp_buf;
	int rc;

	/* Header: host_id(2), num_regions(1), regions_returned(1) */
	write_le16(p, 1); p += 2; /* host_id */
	*p++ = 2; /* num_regions */
	*p++ = 2; /* regions_returned */

	/* Region config 0 */
	write_le64(p, 0x100000000ULL); p += 8; /* base */
	write_le64(p, 0x80000000ULL); p += 8;  /* decode_len */
	write_le64(p, 0x80000000ULL); p += 8;  /* region_len */
	write_le64(p, 0x40); p += 8;           /* block_size */
	*p++ = 0; p += 3;                       /* attributes1 + rsvd */
	*p++ = 0; p += 3;                       /* attributes2 + rsvd2 */

	/* Region config 1 */
	write_le64(p, 0x200000000ULL); p += 8; /* base */
	write_le64(p, 0x40000000ULL); p += 8;  /* decode_len */
	write_le64(p, 0x40000000ULL); p += 8;  /* region_len */
	write_le64(p, 0x80); p += 8;           /* block_size */
	*p++ = 0; p += 3;                       /* attributes1 + rsvd */
	*p++ = 0; p += 3;                       /* attributes2 + rsvd2 */

	/* Extents/tags fields immediately after 2 regions */
	write_le32(p, 512); p += 4;  /* num_extents_supported */
	write_le32(p, 256); p += 4;  /* num_extents_available */
	write_le32(p, 128); p += 4;  /* num_tags_supported */
	write_le32(p, 64);           /* num_tags_available */

	req.host_id = 1;
	req.region_cnt = 8;
	req.start_region_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.host_id, 1, "host_id mismatch");
	ASSERT_EQ(ret.num_regions, 2, "num_regions mismatch");
	ASSERT_EQ(ret.num_extents_supported, 512, "num_extents_supported mismatch");
	ASSERT_EQ(ret.num_extents_available, 256, "num_extents_available mismatch");

	return 0;
}

static int test_response_fmapi_get_dc_region_extent_lists(void)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.host_id = cpu_to_le16(1);
	rsp.start_extent_index = cpu_to_le32(0);
	rsp.extents_returned = cpu_to_le32(0);
	rsp.total_extents = cpu_to_le32(10);
	rsp.list_generation_num = cpu_to_le32(5);

	req.host_id = 1;
	req.extent_count = 8;
	req.start_extent_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.host_id, 1, "host_id mismatch");
	ASSERT_EQ(ret.total_extents, 10, "total_extents mismatch");
	ASSERT_EQ(ret.list_generation_num, 5, "list_generation_num mismatch");

	return 0;
}

static int test_response_fmapi_dc_list_tags(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.generation_num = cpu_to_le32(10);
	rsp.total_num_tags = cpu_to_le32(5);
	rsp.num_tags_returned = cpu_to_le32(0);
	rsp.validity_bitmap = 0x1F;

	req.start_idx = 0;
	req.tags_count = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.generation_num, 10, "generation_num mismatch");
	ASSERT_EQ(ret.total_num_tags, 5, "total_num_tags mismatch");
	ASSERT_EQ(ret.validity_bitmap, 0x1F, "validity_bitmap mismatch");

	return 0;
}

static int test_response_memdev_media_operations_discovery(void)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req req = {0};
	/*
	 * Wire format buffer: header (12 bytes) + 2 entries (2 bytes each).
	 * The flexible array member entry[] starts at offset 12.
	 */
	uint8_t rsp_buf[12 + 4] = {0};
	uint8_t *p = rsp_buf;
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_media_operations_discovery_rsp) +
			2 * sizeof(struct cxlmi_cmd_memdev_media_ops_supported_list_entry)];
	struct cxlmi_cmd_memdev_media_operations_discovery_rsp *ret =
		(struct cxlmi_cmd_memdev_media_operations_discovery_rsp *)ret_buf;
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	/* Request 2 entries */
	req.discovery_osa.num_ops = 2;

	/* Header */
	write_le64(p, 0x10000); p += 8; /* dpa_range_granularity */
	write_le16(p, 4); p += 2;       /* total_supported_ops */
	write_le16(p, 2); p += 2;       /* num_supported_ops */

	/* Entries immediately after header */
	*p++ = 0x01; /* entry[0].media_op_class */
	*p++ = 0x02; /* entry[0].media_op_subclass */
	*p++ = 0x03; /* entry[1].media_op_class */
	*p++ = 0x04; /* entry[1].media_op_subclass */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x44, 0x02, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_memdev_media_operations_discovery(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->dpa_range_granularity, 0x10000, "dpa_range_granularity mismatch");
	ASSERT_EQ(ret->total_supported_ops, 4, "total_supported_ops mismatch");
	ASSERT_EQ(ret->num_supported_ops, 2, "num_supported_ops mismatch");
	ASSERT_EQ(ret->entry[0].media_op_class, 0x01, "entry[0].media_op_class mismatch");
	ASSERT_EQ(ret->entry[1].media_op_subclass, 0x04, "entry[1].media_op_subclass mismatch");

	return 0;
}

static int test_response_fmapi_get_domain_validation_sv_state(void)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.secret_value_state = 0x01;	/* Set (Table 7-25) */

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x04, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_domain_validation_sv_state(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.secret_value_state, 0x01, "secret_value_state mismatch");

	return 0;
}

static int test_response_fmapi_get_vcs_domain_validation_sv_state(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req req = {0};
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.secret_value_state = 0x01;
	req.vcs_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x06, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.secret_value_state, 0x01, "secret_value_state mismatch");

	return 0;
}

static int test_response_fmapi_get_domain_validation_sv(void)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_req req = {0};
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp rsp = {0}, ret = {0};
	int rc;

	memset(rsp.secret_value_uuid, 0xAB, sizeof(rsp.secret_value_uuid));
	req.vcs_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x07, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_domain_validation_sv(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.secret_value_uuid[0], 0xAB, "secret_value_uuid[0] mismatch");
	ASSERT_EQ(ret.secret_value_uuid[15], 0xAB, "secret_value_uuid[15] mismatch");

	return 0;
}

static int test_response_fmapi_send_ppb_cxlio_config_request(void)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.return_data = cpu_to_le32(0x12345678);
	req.ppb_id = 1;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x03, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.return_data, 0x12345678, "return_data mismatch");

	return 0;
}

static int test_response_fmapi_send_ld_cxlio_config_request(void)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp rsp = {0}, ret = {0};
	int rc;

	rsp.return_data = cpu_to_le32(0xDEADBEEF);
	req.ppb_id = 1;
	req.ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_config_request(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.return_data, 0xDEADBEEF, "return_data mismatch");

	return 0;
}

static int test_response_fmapi_send_ld_cxlio_mem_request(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 8];
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 8];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 8];
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req =
		(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *)req_buf;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *rsp =
		(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret =
		(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->return_size = cpu_to_le16(8);
	memset(rsp->return_data, 0x55, 8);

	req->port_id = 1;
	req->ld_id = 0;
	req->transaction_len = 8;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x53, 0x02, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->return_size, 8, "return_size mismatch");
	ASSERT_EQ(ret->return_data[0], 0x55, "return_data[0] mismatch");

	return 0;
}

static int test_response_fmapi_set_ld_allocations(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_req) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *req =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_req *)req_buf;
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->number_ld = 2;
	rsp->start_ld_id = 0;
	rsp->ld_allocation_list[0].range_1_allocation_mult = cpu_to_le64(0x100);

	req->number_ld = 2;
	req->start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x02, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 2, "number_ld mismatch");
	ASSERT_EQ(ret->ld_allocation_list[0].range_1_allocation_mult, 0x100, "entries[0].range_1 mismatch");

	return 0;
}

static int test_response_fmapi_set_qos_control(void)
{
	struct cxlmi_cmd_fmapi_set_qos_control_req req = {0};
	struct cxlmi_cmd_fmapi_set_qos_control_rsp rsp = {0}, ret = {0};
	int rc;

	req.qos_telemetry_control = 0x03;
	req.egress_moderate_percentage = 45;
	req.egress_severe_percentage = 75;
	rsp.qos_telemetry_control = 0x03;
	rsp.egress_moderate_percentage = 45;
	rsp.egress_severe_percentage = 75;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x04, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_set_qos_control(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.qos_telemetry_control, 0x03, "qos_telemetry_control mismatch");
	ASSERT_EQ(ret.egress_moderate_percentage, 45, "egress_moderate_percentage mismatch");
	ASSERT_EQ(ret.egress_severe_percentage, 75, "egress_severe_percentage mismatch");

	return 0;
}

static int test_response_fmapi_set_qos_allocated_bw(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req) + 4];
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) + 4];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *req =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *)req_buf;
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->number_ld = 4;
	rsp->start_ld_id = 0;
	rsp->qos_allocation_fraction[0] = 64;
	rsp->qos_allocation_fraction[1] = 64;

	req->number_ld = 4;
	req->start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x07, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_set_qos_allocated_bw(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 4, "number_ld mismatch");
	ASSERT_EQ(ret->qos_allocation_fraction[0], 64, "fractions[0] mismatch");

	return 0;
}

static int test_response_fmapi_set_qos_bw_limit(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req) + 4];
	uint8_t rsp_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + 4];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + 4];
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *req =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *)req_buf;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *rsp =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)rsp_buf;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)ret_buf;
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(rsp_buf, 0, sizeof(rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	rsp->number_ld = 4;
	rsp->start_ld_id = 0;
	rsp->qos_limit_fraction[0] = 128;
	rsp->qos_limit_fraction[1] = 255;

	req->number_ld = 4;
	req->start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x09, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_fmapi_set_qos_bw_limit(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 4, "number_ld mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[0], 128, "limits[0] mismatch");
	ASSERT_EQ(ret->qos_limit_fraction[1], 255, "limits[1] mismatch");

	return 0;
}

static int test_response_get_log_cel(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	/*
	 * Wire format: array of 4-byte entries (opcode le16, command_effect le16).
	 * Request 2 entries.
	 */
	uint8_t rsp_buf[8] = {0};
	struct cxlmi_cmd_get_log_cel_rsp ret[2] = {0};
	int rc;

	/* Entry 0: opcode=0x0001 (Identify), command_effect=0x0010 */
	rsp_buf[0] = 0x01; rsp_buf[1] = 0x00; /* opcode LE */
	rsp_buf[2] = 0x10; rsp_buf[3] = 0x00; /* command_effect LE */
	/* Entry 1: opcode=0x0401 (Get Log), command_effect=0x0020 */
	rsp_buf[4] = 0x01; rsp_buf[5] = 0x04; /* opcode LE */
	rsp_buf[6] = 0x20; rsp_buf[7] = 0x00; /* command_effect LE */

	req.length = sizeof(rsp_buf);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret[0].opcode, 0x0001, "entry[0].opcode mismatch");
	ASSERT_EQ(ret[0].command_effect, 0x0010, "entry[0].command_effect mismatch");
	ASSERT_EQ(ret[1].opcode, 0x0401, "entry[1].opcode mismatch");
	ASSERT_EQ(ret[1].command_effect, 0x0020, "entry[1].command_effect mismatch");

	return 0;
}

/* ============================================================
 * Endianness Verification Tests
 *
 * These tests use byte patterns where byte order matters (high byte != low byte).
 * Values like 0xAABB will become 0xBBAA if endianness is wrong. The
 * patterns are deliberately not valid encodings, reserved bits and
 * values among them: what is tested is only their byte order.
 * ============================================================ */

/*
 * Test 16-bit response field endianness using identify command.
 * Wire format uses little-endian; library converts to host.
 */
static int test_endian_identify_16bit(void)
{
	/*
	 * Build wire-format response with explicit LE byte order.
	 * vendor_id: 0xBEEF -> wire bytes: EF BE
	 * device_id: 0xCAFE -> wire bytes: FE CA
	 * subsys_vendor_id: 0xDEAD -> wire bytes: AD DE
	 * subsys_id: 0xF00D -> wire bytes: 0D F0
	 */
	uint8_t wire_rsp[18] = {
		0xEF, 0xBE,             /* vendor_id LE */
		0xFE, 0xCA,             /* device_id LE */
		0xAD, 0xDE,             /* subsys_vendor_id LE */
		0x0D, 0xF0,             /* subsys_id LE */
		0x78, 0x56, 0x34, 0x12, /* serial_num LE (low 32) */
		0xF0, 0xDE, 0xBC, 0x9A, /* serial_num LE (high 32) */
		0x09,                   /* max_msg_size */
		0x03,                   /* component_type */
	};
	struct cxlmi_cmd_identify_rsp ret = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.vendor_id, 0xBEEF, "vendor_id endianness wrong");
	ASSERT_EQ(ret.device_id, 0xCAFE, "device_id endianness wrong");
	ASSERT_EQ(ret.subsys_vendor_id, 0xDEAD, "subsys_vendor_id endianness wrong");
	ASSERT_EQ(ret.subsys_id, 0xF00D, "subsys_id endianness wrong");

	return 0;
}

/*
 * Test 64-bit response field endianness using identify command.
 * serial_num should be 0x9ABCDEF012345678 (host order).
 */
static int test_endian_identify_64bit(void)
{
	uint8_t wire_rsp[18] = {
		0x00, 0x00,             /* vendor_id */
		0x00, 0x00,             /* device_id */
		0x00, 0x00,             /* subsys_vendor_id */
		0x00, 0x00,             /* subsys_id */
		/* serial_num: 0x9ABCDEF012345678 in LE wire format */
		0x78, 0x56, 0x34, 0x12, /* low 32 bits */
		0xF0, 0xDE, 0xBC, 0x9A, /* high 32 bits */
		0x08,                   /* max_msg_size: 2^8 */
		0x00,                   /* component_type: Switch */
	};
	struct cxlmi_cmd_identify_rsp ret = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.serial_num == 0x9ABCDEF012345678ULL,
		    "serial_num endianness wrong");

	return 0;
}

/*
 * Test 64-bit request field endianness using set_timestamp command.
 * Verify the wire format has correct LE byte order.
 */
static int test_endian_set_timestamp_request(void)
{
	struct cxlmi_cmd_set_timestamp_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/* Host value: 0xFEDCBA9876543210 */
	req.timestamp = 0xFEDCBA9876543210ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &req);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(payload_size, 8, "payload size wrong");
	/* Verify LE wire format: LSB first */
	ASSERT_EQ(payload[0], 0x10, "timestamp byte 0 wrong");
	ASSERT_EQ(payload[1], 0x32, "timestamp byte 1 wrong");
	ASSERT_EQ(payload[2], 0x54, "timestamp byte 2 wrong");
	ASSERT_EQ(payload[3], 0x76, "timestamp byte 3 wrong");
	ASSERT_EQ(payload[4], 0x98, "timestamp byte 4 wrong");
	ASSERT_EQ(payload[5], 0xBA, "timestamp byte 5 wrong");
	ASSERT_EQ(payload[6], 0xDC, "timestamp byte 6 wrong");
	ASSERT_EQ(payload[7], 0xFE, "timestamp byte 7 wrong");

	return 0;
}

/*
 * Test 64-bit response field endianness using get_timestamp command.
 */
static int test_endian_get_timestamp_response(void)
{
	/* Wire format: 0x0102030405060708 in LE */
	uint8_t wire_rsp[8] = {
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
	};
	struct cxlmi_cmd_get_timestamp_rsp ret = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x03, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_timestamp(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.timestamp == 0x0102030405060708ULL,
		    "timestamp endianness wrong");

	return 0;
}

/*
 * Test 32-bit request field endianness using get_log command.
 */
static int test_endian_get_log_request(void)
{
	struct cxlmi_cmd_get_log_req req = {0};
	uint8_t rsp_buf[32] = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/*
	 * Use values with distinct bytes to detect swapping.
	 * Keep length small (32) since library allocates that many bytes.
	 * offset: 0xAABBCCDD (verifies 32-bit LE encoding)
	 * length: 32 (0x00000020) - small but functional
	 */
	req.offset = 0xAABBCCDD;
	req.length = 32;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				rsp_buf, sizeof(rsp_buf));
	rc = cxlmi_cmd_get_log(test_ep, NULL, &req, rsp_buf);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	/* Request payload: uuid[16] + offset[4] + length[4] */
	ASSERT_TRUE(payload_size >= 24, "payload too small");
	/* offset at byte 16, LE format: 0xAABBCCDD -> DD CC BB AA */
	ASSERT_EQ(payload[16], 0xDD, "offset byte 0 wrong");
	ASSERT_EQ(payload[17], 0xCC, "offset byte 1 wrong");
	ASSERT_EQ(payload[18], 0xBB, "offset byte 2 wrong");
	ASSERT_EQ(payload[19], 0xAA, "offset byte 3 wrong");
	/* length at byte 20, LE format: 32 = 0x00000020 -> 20 00 00 00 */
	ASSERT_EQ(payload[20], 0x20, "length byte 0 wrong");
	ASSERT_EQ(payload[21], 0x00, "length byte 1 wrong");
	ASSERT_EQ(payload[22], 0x00, "length byte 2 wrong");
	ASSERT_EQ(payload[23], 0x00, "length byte 3 wrong");

	return 0;
}

/*
 * Test memdev_identify 64-bit capacity fields.
 * Library does le64_to_cpu conversion (no multiplier applied).
 */
static int test_endian_memdev_identify_capacity(void)
{
	/*
	 * Build wire response for memdev_identify.
	 * Struct layout:
	 *   char fw_revision[16]   - offset 0
	 *   uint64_t total_capacity - offset 16
	 *   uint64_t volatile_capacity - offset 24
	 */
	/* 45h bytes (Table 8-309) */
	uint8_t wire_rsp[sizeof(struct memdev_identify_pl)] = {0};
	struct cxlmi_cmd_memdev_identify_rsp ret = {0};
	int rc;

	/* total_capacity at offset 16: 0x123456789ABCDEF0 in LE */
	wire_rsp[16] = 0xF0; wire_rsp[17] = 0xDE;
	wire_rsp[18] = 0xBC; wire_rsp[19] = 0x9A;
	wire_rsp[20] = 0x78; wire_rsp[21] = 0x56;
	wire_rsp[22] = 0x34; wire_rsp[23] = 0x12;

	/* volatile_capacity at offset 24: 0xFEDCBA9876543210 in LE */
	wire_rsp[24] = 0x10; wire_rsp[25] = 0x32;
	wire_rsp[26] = 0x54; wire_rsp[27] = 0x76;
	wire_rsp[28] = 0x98; wire_rsp[29] = 0xBA;
	wire_rsp[30] = 0xDC; wire_rsp[31] = 0xFE;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x40, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_identify(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Library does le64_to_cpu, no multiplier */
	ASSERT_TRUE(ret.total_capacity == 0x123456789ABCDEF0ULL,
		    "total_capacity endianness/multiplier wrong");
	ASSERT_TRUE(ret.volatile_capacity == 0xFEDCBA9876543210ULL,
		    "volatile_capacity endianness/multiplier wrong");

	return 0;
}

/*
 * Test bg_op_status 16-bit fields.
 */
static int test_endian_bg_op_status(void)
{
	/* Wire format for bg_op_status response */
	uint8_t wire_rsp[8] = {
		0x01,             /* status */
		0x00,             /* rsvd */
		0xCD, 0xAB,       /* opcode: 0xABCD in LE */
		0x34, 0x12,       /* returncode: 0x1234 in LE */
		0x78, 0x56,       /* vendor_ext_status: 0x5678 in LE */
	};
	struct cxlmi_cmd_bg_op_status_rsp ret = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x02, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_bg_op_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.status, 0x01, "status mismatch");
	ASSERT_EQ(ret.opcode, 0xABCD, "opcode endianness wrong");
	ASSERT_EQ(ret.returncode, 0x1234, "returncode endianness wrong");
	ASSERT_EQ(ret.vendor_ext_status, 0x5678, "vendor_ext_status endianness wrong");

	return 0;
}

/*
 * Test event_records response with overflow timestamps (64-bit).
 */
static int test_endian_event_records_timestamps(void)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	/*
	 * Wire format: flags, rsvd, overflow_err_count, timestamps, record_count
	 * Minimal header without records.
	 */
	uint8_t wire_rsp[32] = {0};
	struct cxlmi_cmd_get_event_records_rsp ret = {0};
	int rc;

	/* overflow_err_count at offset 2: 0xBEEF in LE */
	wire_rsp[2] = 0xEF; wire_rsp[3] = 0xBE;

	/* first_overflow_timestamp at offset 4: 0x0102030405060708 in LE */
	wire_rsp[4] = 0x08; wire_rsp[5] = 0x07;
	wire_rsp[6] = 0x06; wire_rsp[7] = 0x05;
	wire_rsp[8] = 0x04; wire_rsp[9] = 0x03;
	wire_rsp[10] = 0x02; wire_rsp[11] = 0x01;

	/* last_overflow_timestamp at offset 12: 0xFEDCBA9876543210 in LE */
	wire_rsp[12] = 0x10; wire_rsp[13] = 0x32;
	wire_rsp[14] = 0x54; wire_rsp[15] = 0x76;
	wire_rsp[16] = 0x98; wire_rsp[17] = 0xBA;
	wire_rsp[18] = 0xDC; wire_rsp[19] = 0xFE;

	/* record_count at offset 20: 0 (no records) */
	wire_rsp[20] = 0x00; wire_rsp[21] = 0x00;

	req.event_log = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, &ret, 0);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.overflow_err_count, 0xBEEF, "overflow_err_count endianness wrong");
	ASSERT_TRUE(ret.first_overflow_timestamp == 0x0102030405060708ULL,
		    "first_overflow_timestamp endianness wrong");
	ASSERT_TRUE(ret.last_overflow_timestamp == 0xFEDCBA9876543210ULL,
		    "last_overflow_timestamp endianness wrong");

	return 0;
}

/*
 * Test inject_poison request (64-bit address field).
 */
static int test_endian_inject_poison_request(void)
{
	struct cxlmi_cmd_memdev_inject_poison_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/* Physical address with distinct bytes */
	req.inject_poison_phy_addr = 0xFEDCBA9876543240ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_inject_poison(test_ep, NULL, &req);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(payload_size, 8, "payload size wrong");
	/* Verify LE wire format */
	ASSERT_EQ(payload[0], 0x40, "addr byte 0 wrong");
	ASSERT_EQ(payload[1], 0x32, "addr byte 1 wrong");
	ASSERT_EQ(payload[2], 0x54, "addr byte 2 wrong");
	ASSERT_EQ(payload[3], 0x76, "addr byte 3 wrong");
	ASSERT_EQ(payload[4], 0x98, "addr byte 4 wrong");
	ASSERT_EQ(payload[5], 0xBA, "addr byte 5 wrong");
	ASSERT_EQ(payload[6], 0xDC, "addr byte 6 wrong");
	ASSERT_EQ(payload[7], 0xFE, "addr byte 7 wrong");

	return 0;
}

/*
 * Test get_supported_logs response (32-bit log_size fields).
 */
static int test_endian_supported_logs_size(void)
{
	/*
	 * Wire format: num_supported_log_entries (le16), rsvd[6], entries[]
	 * Each entry: uuid[16], log_size (le32)
	 */
	uint8_t wire_rsp[8 + 20] = {0}; /* header + 1 entry */
	struct cxlmi_cmd_get_supported_logs_rsp *ret;
	size_t ret_sz;
	int rc, result = 1;

	/* num_supported_log_entries: 1 */
	wire_rsp[0] = 0x01; wire_rsp[1] = 0x00;
	/* entry 0: uuid (all zeros) + log_size: 0xAABBCCDD in LE */
	wire_rsp[8 + 16] = 0xDD;
	wire_rsp[8 + 17] = 0xCC;
	wire_rsp[8 + 18] = 0xBB;
	wire_rsp[8 + 19] = 0xAA;

	ret_sz = sizeof(*ret) + sizeof(ret->entries[0]);
	ret = calloc(1, ret_sz);
	if (!ret) {
		fprintf(stderr, "\n    ASSERT FAILED: alloc failed\n");
		return 1;
	}

	if (setup() != 0) {
		fprintf(stderr, "\n    ASSERT FAILED: setup failed\n");
		goto cleanup;
	}
	cxlmi_mock_set_response(test_ep, 0x04, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, ret, 1);
	teardown();

	if (rc != CXLMI_RET_SUCCESS) {
		fprintf(stderr, "\n    ASSERT FAILED: command failed (got %d, expected %d)\n",
			rc, CXLMI_RET_SUCCESS);
		goto cleanup;
	}
	if (ret->num_supported_log_entries != 1) {
		fprintf(stderr, "\n    ASSERT FAILED: num entries wrong\n");
		goto cleanup;
	}
	if (ret->entries[0].log_size != 0xAABBCCDD) {
		fprintf(stderr, "\n    ASSERT FAILED: log_size endianness wrong\n");
		goto cleanup;
	}

	result = 0;
cleanup:
	free(ret);
	return result;
}

/*
 * Test round-trip: host -> wire -> host for 16/32/64 bit values.
 * Uses set_feature request and verifies wire format.
 */
static int test_endian_set_feature_request(void)
{
	struct cxlmi_cmd_set_feature_req req = {0};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	/* set_feature_flags: bits 3:0 defined, 31:4 reserved (32-bit) */
	req.set_feature_flags = 0x0000000B;
	/* offset: 0x1234 (16-bit) */
	req.offset = 0x1234;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	/* set_feature takes feature_data_sz as 4th param */
	rc = cxlmi_cmd_set_feature(test_ep, NULL, &req, 0);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	/*
	 * set_feature request layout:
	 * uuid[16] + set_feature_flags[4] + offset[2] + ...
	 */
	ASSERT_TRUE(payload_size >= 22, "payload too small");

	/* set_feature_flags at offset 16, LE format */
	ASSERT_EQ(payload[16], 0x0B, "flags byte 0 wrong");
	ASSERT_EQ(payload[17], 0x00, "flags byte 1 wrong");
	ASSERT_EQ(payload[18], 0x00, "flags byte 2 wrong");
	ASSERT_EQ(payload[19], 0x00, "flags byte 3 wrong");

	/* offset at offset 20, LE format */
	ASSERT_EQ(payload[20], 0x34, "offset byte 0 wrong");
	ASSERT_EQ(payload[21], 0x12, "offset byte 1 wrong");

	return 0;
}

/*
 * Test get_partition_info response (64-bit fields).
 */
static int test_endian_partition_info(void)
{
	/*
	 * Wire format: active_vmem[8], active_pmem[8], next_vmem[8], next_pmem[8]
	 * Library does le64_to_cpu conversion (no multiplier applied).
	 */
	uint8_t wire_rsp[32] = {0};
	struct cxlmi_cmd_memdev_get_partition_info_rsp ret = {0};
	int rc;

	/* active_vmem: 0x123456789ABCDEF0 in LE */
	wire_rsp[0] = 0xF0; wire_rsp[1] = 0xDE;
	wire_rsp[2] = 0xBC; wire_rsp[3] = 0x9A;
	wire_rsp[4] = 0x78; wire_rsp[5] = 0x56;
	wire_rsp[6] = 0x34; wire_rsp[7] = 0x12;

	/* active_pmem: 0xFEDCBA9876543210 in LE */
	wire_rsp[8] = 0x10; wire_rsp[9] = 0x32;
	wire_rsp[10] = 0x54; wire_rsp[11] = 0x76;
	wire_rsp[12] = 0x98; wire_rsp[13] = 0xBA;
	wire_rsp[14] = 0xDC; wire_rsp[15] = 0xFE;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x41, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_partition_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	/* Library does le64_to_cpu, no multiplier */
	ASSERT_TRUE(ret.active_vmem == 0x123456789ABCDEF0ULL,
		    "active_vmem endianness/multiplier wrong");
	ASSERT_TRUE(ret.active_pmem == 0xFEDCBA9876543210ULL,
		    "active_pmem endianness/multiplier wrong");

	return 0;
}

/*
 * Test health_info response with mixed field sizes.
 */
static int test_endian_health_info(void)
{
	/*
	 * health_info has various field sizes:
	 * - health_status: 1 byte
	 * - media_status: 1 byte
	 * - additional_status: 1 byte
	 * - life_used: 1 byte
	 * - device_temperature: 2 bytes (offset 4)
	 * - dirty_shutdown_count: 4 bytes (offset 6)
	 * - corrected_volatile_error_count: 4 bytes (offset 10)
	 * - corrected_persistent_error_count: 4 bytes (offset 14)
	 */
	uint8_t wire_rsp[18] = {0};
	struct cxlmi_cmd_memdev_get_health_info_rsp ret = {0};
	int rc;

	wire_rsp[0] = 0x01; /* health_status */
	wire_rsp[1] = 0x02; /* media_status */
	wire_rsp[2] = 0x03; /* additional_status */
	wire_rsp[3] = 0x50; /* life_used */

	/* device_temperature: 0xBEEF in LE */
	wire_rsp[4] = 0xEF; wire_rsp[5] = 0xBE;

	/* dirty_shutdown_count: 0xCAFEBABE in LE */
	wire_rsp[6] = 0xBE; wire_rsp[7] = 0xBA;
	wire_rsp[8] = 0xFE; wire_rsp[9] = 0xCA;

	/* corrected_volatile_error_count: 0xDEADBEEF in LE */
	wire_rsp[10] = 0xEF; wire_rsp[11] = 0xBE;
	wire_rsp[12] = 0xAD; wire_rsp[13] = 0xDE;

	/* corrected_persistent_error_count: 0x12345678 in LE */
	wire_rsp[14] = 0x78; wire_rsp[15] = 0x56;
	wire_rsp[16] = 0x34; wire_rsp[17] = 0x12;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_health_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.health_status, 0x01, "health_status wrong");
	ASSERT_EQ(ret.device_temperature, -0x4111 /* BEEFh */,
		  "device_temperature endianness wrong");
	ASSERT_EQ(ret.dirty_shutdown_count, 0xCAFEBABE, "dirty_shutdown_count endianness wrong");
	ASSERT_EQ(ret.corrected_volatile_error_count, 0xDEADBEEF, "corrected_volatile_error_count endianness wrong");
	ASSERT_EQ(ret.corrected_persistent_error_count, 0x12345678, "corrected_persistent_error_count endianness wrong");

	return 0;
}

/*
 * Test get_alert_config response (16-bit temperature thresholds).
 * Struct layout:
 *   uint8_t valid_alerts                                       - offset 0
 *   uint8_t programmable_alerts                                - offset 1
 *   uint8_t life_used_critical_alert_threshold                 - offset 2
 *   uint8_t life_used_programmable_warning_threshold           - offset 3
 *   int16_t device_over_temperature_critical_alert_threshold   - offset 4
 *   int16_t device_under_temperature_critical_alert_threshold  - offset 6
 *   int16_t device_over_temperature_programmable_warning_threshold   - offset 8
 *   int16_t device_under_temperature_programmable_warning_threshold  - offset 10
 *   uint16_t corrected_volatile_mem_error_programmable_warning_threshold   - offset 12
 *   uint16_t corrected_persistent_mem_error_programmable_warning_threshold - offset 14
 */
static int test_endian_get_alert_config(void)
{
	uint8_t wire_rsp[16] = {0};
	struct cxlmi_cmd_memdev_get_alert_config_rsp ret = {0};
	int rc;

	wire_rsp[0] = 0xFF; /* valid_alerts */
	wire_rsp[1] = 0x0F; /* programmable_alerts */
	wire_rsp[2] = 0x50; /* life_used_critical_alert_threshold */
	wire_rsp[3] = 0x40; /* life_used_programmable_warning_threshold */

	/* device_over_temperature_critical_alert_threshold: 0xBEEF in LE */
	wire_rsp[4] = 0xEF; wire_rsp[5] = 0xBE;

	/* device_under_temperature_critical_alert_threshold: 0xCAFE in LE */
	wire_rsp[6] = 0xFE; wire_rsp[7] = 0xCA;

	/* device_over_temperature_programmable_warning_threshold: 0xDEAD in LE */
	wire_rsp[8] = 0xAD; wire_rsp[9] = 0xDE;

	/* device_under_temperature_programmable_warning_threshold: 0xF00D in LE */
	wire_rsp[10] = 0x0D; wire_rsp[11] = 0xF0;

	/* corrected_volatile_mem_error_programmable_warning_threshold: 0x1234 in LE */
	wire_rsp[12] = 0x34; wire_rsp[13] = 0x12;

	/* corrected_persistent_mem_error_programmable_warning_threshold: 0x5678 in LE */
	wire_rsp[14] = 0x78; wire_rsp[15] = 0x56;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x01, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_alert_config(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.valid_alerts, 0xFF, "valid_alerts wrong");
	ASSERT_EQ(ret.programmable_alerts, 0x0F, "programmable_alerts wrong");
	ASSERT_EQ(ret.device_over_temperature_critical_alert_threshold, -0x4111 /* BEEFh */,
		  "device_over_temperature_critical endianness wrong");
	ASSERT_EQ(ret.device_under_temperature_critical_alert_threshold, -0x3502 /* CAFEh */,
		  "device_under_temperature_critical endianness wrong");
	ASSERT_EQ(ret.device_over_temperature_programmable_warning_threshold, -0x2153 /* DEADh */,
		  "device_over_temperature_programmable endianness wrong");
	ASSERT_EQ(ret.device_under_temperature_programmable_warning_threshold, -0x0FF3 /* F00Dh */,
		  "device_under_temperature_programmable endianness wrong");
	ASSERT_EQ(ret.corrected_volatile_mem_error_programmable_warning_threshold, 0x1234,
		  "corrected_volatile_mem_error endianness wrong");
	ASSERT_EQ(ret.corrected_persistent_mem_error_programmable_warning_threshold, 0x5678,
		  "corrected_persistent_mem_error endianness wrong");

	return 0;
}

/*
 * Test set_alert_config request encoding (16-bit temperature thresholds).
 */
static int test_endian_set_alert_config_request(void)
{
	struct cxlmi_cmd_memdev_set_alert_config_req req = {0};
	uint8_t cmd_payload[256];
	size_t cmd_payload_size = sizeof(cmd_payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.valid_alert_actions = 0x1F;
	req.enable_alert_actions = 0x0F;
	req.life_used_programmable_warning_threshold = 0x40;
	req.device_over_temperature_programmable_warning_threshold = -0x4111; /* BEEFh */
	req.device_under_temperature_programmable_warning_threshold = -0x3502; /* CAFEh */
	req.corrected_volatile_mem_error_programmable_warning_threshold = 0xDEAD;
	req.corrected_persistent_mem_error_programmable_warning_threshold = 0xF00D;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_alert_config(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, cmd_payload, &cmd_payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x42, "wrong command set");
	ASSERT_EQ(cmd, 0x02, "wrong command");

	/*
	 * Wire layout:
	 *   valid_alert_actions: 1 byte (offset 0)
	 *   enable_alert_actions: 1 byte (offset 1)
	 *   life_used_programmable_warning_threshold: 1 byte (offset 2)
	 *   rsvd1: 1 byte (offset 3)
	 *   device_over_temperature_programmable_warning_threshold: 2 bytes LE (offset 4)
	 *   device_under_temperature_programmable_warning_threshold: 2 bytes LE (offset 6)
	 *   corrected_volatile_mem_error_programmable_warning_threshold: 2 bytes LE (offset 8)
	 *   corrected_persistent_mem_error_programmable_warning_threshold: 2 bytes LE (offset 10)
	 */
	ASSERT_EQ(cmd_payload[0], 0x1F, "valid_alert_actions wrong");
	ASSERT_EQ(cmd_payload[1], 0x0F, "enable_alert_actions wrong");
	ASSERT_EQ(cmd_payload[2], 0x40, "life_used threshold wrong");

	/* device_over_temperature: 0xBEEF -> EF BE */
	ASSERT_EQ(cmd_payload[4], 0xEF, "device_over_temp low byte wrong");
	ASSERT_EQ(cmd_payload[5], 0xBE, "device_over_temp high byte wrong");

	/* device_under_temperature: 0xCAFE -> FE CA */
	ASSERT_EQ(cmd_payload[6], 0xFE, "device_under_temp low byte wrong");
	ASSERT_EQ(cmd_payload[7], 0xCA, "device_under_temp high byte wrong");

	/* corrected_volatile: 0xDEAD -> AD DE */
	ASSERT_EQ(cmd_payload[8], 0xAD, "corrected_volatile low byte wrong");
	ASSERT_EQ(cmd_payload[9], 0xDE, "corrected_volatile high byte wrong");

	/* corrected_persistent: 0xF00D -> 0D F0 */
	ASSERT_EQ(cmd_payload[10], 0x0D, "corrected_persistent low byte wrong");
	ASSERT_EQ(cmd_payload[11], 0xF0, "corrected_persistent high byte wrong");

	return 0;
}

/*
 * Temperatures are in degrees Celsius, as 2's complement values: CXL r4.0
 * Table 8-315 (Device Temperature) and Table 8-316 (the over- and
 * under-temperature thresholds). -5 C is FFFBh on the wire, and must read
 * as -5, not 65531.
 */
static int test_negative_temperature_health_info(void)
{
	uint8_t wire_rsp[18] = {0};
	struct cxlmi_cmd_memdev_get_health_info_rsp ret = {0};
	int rc;

	/* device_temperature: -5 C, FFFBh in LE */
	wire_rsp[4] = 0xFB; wire_rsp[5] = 0xFF;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_health_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.device_temperature, -5, "device_temperature not -5");
	ASSERT_TRUE(ret.device_temperature < 0,
		    "device_temperature does not compare below 0");

	return 0;
}

static int test_negative_temperature_get_alert_config(void)
{
	uint8_t wire_rsp[16] = {0};
	struct cxlmi_cmd_memdev_get_alert_config_rsp ret = {0};
	int rc;

	/* over-temperature critical: 2 C, 0002h in LE */
	wire_rsp[4] = 0x02; wire_rsp[5] = 0x00;
	/* under-temperature critical: -40 C, FFD8h in LE */
	wire_rsp[6] = 0xD8; wire_rsp[7] = 0xFF;
	/* over-temperature programmable warning: -1 C, FFFFh in LE */
	wire_rsp[8] = 0xFF; wire_rsp[9] = 0xFF;
	/* under-temperature programmable warning: -5 C, FFFBh in LE */
	wire_rsp[10] = 0xFB; wire_rsp[11] = 0xFF;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x01, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_alert_config(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.device_over_temperature_critical_alert_threshold, 2,
		  "over-temperature critical threshold not 2");
	ASSERT_EQ(ret.device_under_temperature_critical_alert_threshold, -40,
		  "under-temperature critical threshold not -40");
	ASSERT_EQ(ret.device_over_temperature_programmable_warning_threshold, -1,
		  "over-temperature warning threshold not -1");
	ASSERT_EQ(ret.device_under_temperature_programmable_warning_threshold, -5,
		  "under-temperature warning threshold not -5");
	ASSERT_TRUE(ret.device_under_temperature_critical_alert_threshold <
		    ret.device_under_temperature_programmable_warning_threshold,
		    "-40 C does not compare below -5 C");

	return 0;
}

/*
 * The thresholds Set Alert Configuration programs (CXL r4.0 Table 8-317)
 * are those Get Alert Configuration reports in 2's complement (Table 8-316).
 */
static int test_negative_temperature_set_alert_config(void)
{
	struct cxlmi_cmd_memdev_set_alert_config_req req = {0};
	uint8_t cmd_payload[256];
	size_t cmd_payload_size = sizeof(cmd_payload);
	int rc;

	req.valid_alert_actions = 0x06;
	req.enable_alert_actions = 0x06;
	req.device_over_temperature_programmable_warning_threshold = -5;
	req.device_under_temperature_programmable_warning_threshold = -40;
	/* The bytes alone do not tell: -5 in a uint16_t is 65531, still FB FF */
	ASSERT_TRUE(req.device_over_temperature_programmable_warning_threshold < 0,
		    "over-temperature threshold does not compare below 0");
	ASSERT_TRUE(req.device_under_temperature_programmable_warning_threshold < 0,
		    "under-temperature threshold does not compare below 0");

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x42, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_alert_config(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, cmd_payload,
				    &cmd_payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_payload_size, 12, "wrong payload size");
	/* -5 C -> FB FF */
	ASSERT_EQ(cmd_payload[4], 0xFB, "over-temperature low byte wrong");
	ASSERT_EQ(cmd_payload[5], 0xFF, "over-temperature high byte wrong");
	/* -40 C -> D8 FF */
	ASSERT_EQ(cmd_payload[6], 0xD8, "under-temperature low byte wrong");
	ASSERT_EQ(cmd_payload[7], 0xFF, "under-temperature high byte wrong");

	return 0;
}

/*
 * Test fmapi_get_dcd_info response (16-bit policies, 64-bit capacity and masks).
 * Struct layout:
 *   uint8_t num_hosts                      - offset 0
 *   uint8_t num_supported_dc_regions       - offset 1
 *   uint8_t rsvd1[2]                       - offset 2
 *   uint16_t capacity_selection_policies   - offset 4
 *   uint8_t rsvd2[2]                       - offset 6
 *   uint16_t capacity_removal_policies     - offset 8
 *   uint8_t sanitize_on_release_config_mask - offset 10
 *   uint8_t rsvd3                          - offset 11
 *   uint64_t total_dynamic_capacity        - offset 12 (multiplied by 256MB)
 *   uint64_t region_0_supported_blk_sz_mask - offset 20
 *   ... (regions 1-7 follow)
 */
static int test_endian_fmapi_get_dcd_info(void)
{
	uint8_t wire_rsp[84] = {0};
	struct cxlmi_cmd_fmapi_get_dcd_info_rsp ret = {0};
	int rc;

	wire_rsp[0] = 0x04; /* num_hosts */
	wire_rsp[1] = 0x02; /* num_supported_dc_regions */

	/* capacity_selection_policies: 0xBEEF in LE at offset 4 */
	wire_rsp[4] = 0xEF; wire_rsp[5] = 0xBE;

	/* capacity_removal_policies: 0xCAFE in LE at offset 8 */
	wire_rsp[8] = 0xFE; wire_rsp[9] = 0xCA;

	wire_rsp[10] = 0x0F; /* sanitize_on_release_config_mask */

	/*
	 * total_dynamic_capacity: 0x12345678 in LE at offset 12
	 * Library multiplies by CXL_CAPACITY_MULTIPLIER (256MB = 0x10000000)
	 */
	wire_rsp[12] = 0x78; wire_rsp[13] = 0x56;
	wire_rsp[14] = 0x34; wire_rsp[15] = 0x12;
	wire_rsp[16] = 0x00; wire_rsp[17] = 0x00;
	wire_rsp[18] = 0x00; wire_rsp[19] = 0x00;

	/* region_0_supported_blk_sz_mask: 0xFEDCBA9876543210 in LE at offset 20 */
	wire_rsp[20] = 0x10; wire_rsp[21] = 0x32;
	wire_rsp[22] = 0x54; wire_rsp[23] = 0x76;
	wire_rsp[24] = 0x98; wire_rsp[25] = 0xBA;
	wire_rsp[26] = 0xDC; wire_rsp[27] = 0xFE;

	/* region_1_supported_blk_sz_mask: 0x123456789ABCDEF0 in LE at offset 28 */
	wire_rsp[28] = 0xF0; wire_rsp[29] = 0xDE;
	wire_rsp[30] = 0xBC; wire_rsp[31] = 0x9A;
	wire_rsp[32] = 0x78; wire_rsp[33] = 0x56;
	wire_rsp[34] = 0x34; wire_rsp[35] = 0x12;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_fmapi_get_dcd_info(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_hosts, 0x04, "num_hosts wrong");
	ASSERT_EQ(ret.num_supported_dc_regions, 0x02, "num_supported_dc_regions wrong");
	ASSERT_EQ(ret.capacity_selection_policies, 0xBEEF,
		  "capacity_selection_policies endianness wrong");
	ASSERT_EQ(ret.capacity_removal_policies, 0xCAFE,
		  "capacity_removal_policies endianness wrong");
	ASSERT_EQ(ret.sanitize_on_release_config_mask, 0x0F,
		  "sanitize_on_release_config_mask wrong");

	/* total_dynamic_capacity: 0x12345678 * 256MB = 0x1234567800000000 */
	ASSERT_TRUE(ret.total_dynamic_capacity == (0x12345678ULL * 256ULL * 1024ULL * 1024ULL),
		    "total_dynamic_capacity endianness/multiplier wrong");

	ASSERT_TRUE(ret.region_0_supported_blk_sz_mask == 0xFEDCBA9876543210ULL,
		    "region_0_supported_blk_sz_mask endianness wrong");
	ASSERT_TRUE(ret.region_1_supported_blk_sz_mask == 0x123456789ABCDEF0ULL,
		    "region_1_supported_blk_sz_mask endianness wrong");

	return 0;
}

/*
 * Test get_poison_list request encoding (64-bit addresses).
 */
static int test_endian_get_poison_list_request(void)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp ret = {0};
	uint8_t cmd_payload[256];
	size_t cmd_payload_size = sizeof(cmd_payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.get_poison_list_phy_addr = 0x123456789ABCDEC0ULL;
	req.get_poison_list_phy_addr_len = 0xFEDCBA9876543210ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* Provide minimal response */
	uint8_t wire_rsp[32] = {0};
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, &ret, 0);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, cmd_payload, &cmd_payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x43, "wrong command set");
	ASSERT_EQ(cmd, 0x00, "wrong command");

	/* get_poison_list_phy_addr: 0x123456789ABCDEC0 -> C0 DE BC 9A 78 56 34 12 */
	ASSERT_EQ(cmd_payload[0], 0xC0, "phy_addr byte 0 wrong");
	ASSERT_EQ(cmd_payload[1], 0xDE, "phy_addr byte 1 wrong");
	ASSERT_EQ(cmd_payload[2], 0xBC, "phy_addr byte 2 wrong");
	ASSERT_EQ(cmd_payload[3], 0x9A, "phy_addr byte 3 wrong");
	ASSERT_EQ(cmd_payload[4], 0x78, "phy_addr byte 4 wrong");
	ASSERT_EQ(cmd_payload[5], 0x56, "phy_addr byte 5 wrong");
	ASSERT_EQ(cmd_payload[6], 0x34, "phy_addr byte 6 wrong");
	ASSERT_EQ(cmd_payload[7], 0x12, "phy_addr byte 7 wrong");

	/* get_poison_list_phy_addr_len: 0xFEDCBA9876543210 -> 10 32 54 76 98 BA DC FE */
	ASSERT_EQ(cmd_payload[8], 0x10, "phy_addr_len byte 0 wrong");
	ASSERT_EQ(cmd_payload[9], 0x32, "phy_addr_len byte 1 wrong");
	ASSERT_EQ(cmd_payload[10], 0x54, "phy_addr_len byte 2 wrong");
	ASSERT_EQ(cmd_payload[11], 0x76, "phy_addr_len byte 3 wrong");
	ASSERT_EQ(cmd_payload[12], 0x98, "phy_addr_len byte 4 wrong");
	ASSERT_EQ(cmd_payload[13], 0xBA, "phy_addr_len byte 5 wrong");
	ASSERT_EQ(cmd_payload[14], 0xDC, "phy_addr_len byte 6 wrong");
	ASSERT_EQ(cmd_payload[15], 0xFE, "phy_addr_len byte 7 wrong");

	return 0;
}

/*
 * Test get_poison_list response (64-bit timestamp, 16-bit count, record fields).
 * Uses compound struct with explicit LE encoding to test endianness conversion.
 */
static int test_endian_get_poison_list_response(void)
{
	uint8_t wire_rsp_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			    2 * sizeof(struct cxlmi_media_error_record)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)];
	struct cxlmi_cmd_memdev_get_poison_list_rsp *wire_rsp =
		(struct cxlmi_cmd_memdev_get_poison_list_rsp *)wire_rsp_buf;
	struct cxlmi_cmd_memdev_get_poison_list_rsp *ret =
		(struct cxlmi_cmd_memdev_get_poison_list_rsp *)ret_buf;
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	int rc;

	memset(wire_rsp_buf, 0, sizeof(wire_rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	/* Encode wire data in LE - library should decode correctly */
	wire_rsp->poison_list_flags = 0x03;
	wire_rsp->overflow_timestamp = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp->media_error_record_count = cpu_to_le16(2);

	/* Records with distinct byte patterns */
	wire_rsp->records[0].media_error_address = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp->records[0].media_error_length = cpu_to_le32(0xCAFEBABE);
	wire_rsp->records[1].media_error_address = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp->records[1].media_error_length = cpu_to_le32(0xDEADBEEF);

	req.get_poison_list_phy_addr = 0x1000;
	req.get_poison_list_phy_addr_len = 0x10000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp_buf, sizeof(wire_rsp_buf));
	rc = cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret, 2);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->poison_list_flags, 0x03, "poison_list_flags wrong");
	ASSERT_TRUE(ret->overflow_timestamp == 0x123456789ABCDEF0ULL,
		    "overflow_timestamp endianness wrong");
	ASSERT_EQ(ret->media_error_record_count, 2, "media_error_record_count wrong");

	ASSERT_TRUE(ret->records[0].media_error_address == 0xFEDCBA9876543210ULL,
		    "records[0].media_error_address endianness wrong");
	ASSERT_EQ(ret->records[0].media_error_length, 0xCAFEBABE,
		  "records[0].media_error_length endianness wrong");

	ASSERT_TRUE(ret->records[1].media_error_address == 0x1122334455667788ULL,
		    "records[1].media_error_address endianness wrong");
	ASSERT_EQ(ret->records[1].media_error_length, 0xDEADBEEF,
		  "records[1].media_error_length endianness wrong");

	return 0;
}

/*
 * Test scan_media request encoding (64-bit addresses).
 * Note: scan_media_flags is 8-bit in struct but library writes 16-bit LE.
 */
static int test_endian_scan_media_request(void)
{
	struct cxlmi_cmd_memdev_scan_media_req req = {0};
	uint8_t cmd_payload[256];
	size_t cmd_payload_size = sizeof(cmd_payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.scan_media_physaddr = 0x123456789ABCDEC0ULL;
	req.scan_media_physaddr_length = 0xFEDCBA9876543210ULL;
	req.scan_media_flags = 0x01;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_scan_media(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, cmd_payload, &cmd_payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x43, "wrong command set");
	ASSERT_EQ(cmd, 0x04, "wrong command");

	/* scan_media_physaddr: 0x123456789ABCDEC0 -> C0 DE BC 9A 78 56 34 12 */
	ASSERT_EQ(cmd_payload[0], 0xC0, "physaddr byte 0 wrong");
	ASSERT_EQ(cmd_payload[1], 0xDE, "physaddr byte 1 wrong");
	ASSERT_EQ(cmd_payload[2], 0xBC, "physaddr byte 2 wrong");
	ASSERT_EQ(cmd_payload[3], 0x9A, "physaddr byte 3 wrong");
	ASSERT_EQ(cmd_payload[4], 0x78, "physaddr byte 4 wrong");
	ASSERT_EQ(cmd_payload[5], 0x56, "physaddr byte 5 wrong");
	ASSERT_EQ(cmd_payload[6], 0x34, "physaddr byte 6 wrong");
	ASSERT_EQ(cmd_payload[7], 0x12, "physaddr byte 7 wrong");

	/* scan_media_physaddr_length: 0xFEDCBA9876543210 -> 10 32 54 76 98 BA DC FE */
	ASSERT_EQ(cmd_payload[8], 0x10, "physaddr_length byte 0 wrong");
	ASSERT_EQ(cmd_payload[9], 0x32, "physaddr_length byte 1 wrong");
	ASSERT_EQ(cmd_payload[10], 0x54, "physaddr_length byte 2 wrong");
	ASSERT_EQ(cmd_payload[11], 0x76, "physaddr_length byte 3 wrong");
	ASSERT_EQ(cmd_payload[12], 0x98, "physaddr_length byte 4 wrong");
	ASSERT_EQ(cmd_payload[13], 0xBA, "physaddr_length byte 5 wrong");
	ASSERT_EQ(cmd_payload[14], 0xDC, "physaddr_length byte 6 wrong");
	ASSERT_EQ(cmd_payload[15], 0xFE, "physaddr_length byte 7 wrong");

	/* scan_media_flags: low byte should be 0x01 (library writes 16-bit LE) */
	ASSERT_EQ(cmd_payload[16], 0x01, "flags low byte wrong");

	return 0;
}

/*
 * Test get_scan_media_results response (64-bit addresses, 16-bit count, records).
 * Uses compound struct with explicit LE encoding to test endianness conversion.
 */
static int test_endian_get_scan_media_results(void)
{
	uint8_t wire_rsp_buf[sizeof(struct cxlmi_cmd_memdev_get_scan_media_results_rsp) +
			    2 * sizeof(struct cxlmi_media_error_record)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_scan_media_results_rsp) +
			2 * sizeof(struct cxlmi_media_error_record)];
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp *wire_rsp =
		(struct cxlmi_cmd_memdev_get_scan_media_results_rsp *)wire_rsp_buf;
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp *ret =
		(struct cxlmi_cmd_memdev_get_scan_media_results_rsp *)ret_buf;
	int rc;

	memset(wire_rsp_buf, 0, sizeof(wire_rsp_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	/* Encode wire data in LE - library should decode correctly */
	wire_rsp->scan_media_restart_physaddr = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp->scan_media_restart_physaddr_length = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp->scan_media_flags = 0x05;
	wire_rsp->media_error_record_count = cpu_to_le16(2);

	/* Records with distinct byte patterns */
	wire_rsp->records[0].media_error_address = cpu_to_le64(0xAABBCCDDEEFF0011ULL);
	wire_rsp->records[0].media_error_length = cpu_to_le32(0x12345678);
	wire_rsp->records[1].media_error_address = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp->records[1].media_error_length = cpu_to_le32(0xABCDEF01);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x05, CXLMI_RET_SUCCESS,
				wire_rsp_buf, sizeof(wire_rsp_buf));
	rc = cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret, 2);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret->scan_media_restart_physaddr == 0x123456789ABCDEF0ULL,
		    "scan_media_restart_physaddr endianness wrong");
	ASSERT_TRUE(ret->scan_media_restart_physaddr_length == 0xFEDCBA9876543210ULL,
		    "scan_media_restart_physaddr_length endianness wrong");
	ASSERT_EQ(ret->scan_media_flags, 0x05, "scan_media_flags wrong");
	ASSERT_EQ(ret->media_error_record_count, 2, "media_error_record_count wrong");

	ASSERT_TRUE(ret->records[0].media_error_address == 0xAABBCCDDEEFF0011ULL,
		    "records[0].media_error_address endianness wrong");
	ASSERT_EQ(ret->records[0].media_error_length, 0x12345678,
		  "records[0].media_error_length endianness wrong");

	ASSERT_TRUE(ret->records[1].media_error_address == 0x1122334455667788ULL,
		    "records[1].media_error_address endianness wrong");
	ASSERT_EQ(ret->records[1].media_error_length, 0xABCDEF01,
		  "records[1].media_error_length endianness wrong");

	return 0;
}

/*
 * Test get_supported_features request encoding (32-bit count, 16-bit index).
 */
static int test_endian_get_supported_features_request(void)
{
	struct cxlmi_cmd_get_supported_features_req req = {0};
	struct cxlmi_cmd_get_supported_features_rsp ret = {0};
	uint8_t cmd_payload[256];
	size_t cmd_payload_size = sizeof(cmd_payload);
	uint8_t cmd_set, cmd;
	int rc;

	/* no more than a response carries, or it is not sent */
	req.count = 0x000C5678;
	req.starting_feature_index = 0xBEEF;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* Provide minimal response */
	uint8_t wire_rsp[8] = {0};
	cxlmi_mock_set_response(test_ep, 0x05, 0x00, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_supported_features(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, cmd_payload, &cmd_payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x05, "wrong command set");
	ASSERT_EQ(cmd, 0x00, "wrong command");

	/* count: 0x000C5678 -> 78 56 0C 00 (32-bit LE at offset 0) */
	ASSERT_EQ(cmd_payload[0], 0x78, "count byte 0 wrong");
	ASSERT_EQ(cmd_payload[1], 0x56, "count byte 1 wrong");
	ASSERT_EQ(cmd_payload[2], 0x0C, "count byte 2 wrong");
	ASSERT_EQ(cmd_payload[3], 0x00, "count byte 3 wrong");

	/* starting_feature_index: 0xBEEF -> EF BE (16-bit LE at offset 4) */
	ASSERT_EQ(cmd_payload[4], 0xEF, "starting_feature_index byte 0 wrong");
	ASSERT_EQ(cmd_payload[5], 0xBE, "starting_feature_index byte 1 wrong");

	return 0;
}

/*
 * Test get_supported_features response (16/32-bit header, per-entry fields).
 * Uses compound struct with explicit LE encoding.
 */
static int test_endian_get_supported_features_response(void)
{
	struct wire_entry {
		uint8_t feature_id[0x10];
		uint16_t feature_index;
		uint16_t get_feature_size;
		uint16_t set_feature_size;
		uint32_t attribute_flags;
		uint8_t get_feature_version;
		uint8_t set_feature_version;
		uint16_t set_feature_effects;
		uint8_t rsvd[18];
	} __attribute__((packed));
	struct {
		uint16_t num_supported_feature_entries;
		uint16_t device_supported_features;
		uint8_t rsvd[4];
		struct wire_entry entries[2];
	} __attribute__((packed)) wire_rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_supported_features_rsp) +
			2 * sizeof(struct wire_entry)];
	struct cxlmi_cmd_get_supported_features_rsp *ret =
		(struct cxlmi_cmd_get_supported_features_rsp *)ret_buf;
	struct cxlmi_cmd_get_supported_features_req req = {0};
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	/* Header fields */
	wire_rsp.num_supported_feature_entries = cpu_to_le16(2);
	wire_rsp.device_supported_features = cpu_to_le16(0xCAFE);

	/* Entry 0 with distinct byte patterns */
	wire_rsp.entries[0].feature_index = cpu_to_le16(0xBEEF);
	wire_rsp.entries[0].get_feature_size = cpu_to_le16(0xDEAD);
	wire_rsp.entries[0].set_feature_size = cpu_to_le16(0xF00D);
	wire_rsp.entries[0].attribute_flags = cpu_to_le32(0x12345678);
	wire_rsp.entries[0].set_feature_effects = cpu_to_le16(0xABCD);

	/* Entry 1 */
	wire_rsp.entries[1].feature_index = cpu_to_le16(0x1234);
	wire_rsp.entries[1].get_feature_size = cpu_to_le16(0x5678);
	wire_rsp.entries[1].set_feature_size = cpu_to_le16(0x9ABC);
	wire_rsp.entries[1].attribute_flags = cpu_to_le32(0xFEDCBA98);
	wire_rsp.entries[1].set_feature_effects = cpu_to_le16(0xEF01);

	req.count = sizeof(wire_rsp.entries);
	req.starting_feature_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x05, 0x00, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_supported_features(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_supported_feature_entries, 2, "num_entries wrong");
	ASSERT_EQ(ret->device_supported_features, 0xCAFE, "device_supported_features endianness wrong");

	/* Entry 0 */
	ASSERT_EQ(ret->supported_feature_entries[0].feature_index, 0xBEEF,
		  "entry[0].feature_index endianness wrong");
	ASSERT_EQ(ret->supported_feature_entries[0].get_feature_size, 0xDEAD,
		  "entry[0].get_feature_size endianness wrong");
	ASSERT_EQ(ret->supported_feature_entries[0].set_feature_size, 0xF00D,
		  "entry[0].set_feature_size endianness wrong");
	ASSERT_EQ(ret->supported_feature_entries[0].attribute_flags, 0x12345678,
		  "entry[0].attribute_flags endianness wrong");
	ASSERT_EQ(ret->supported_feature_entries[0].set_feature_effects, 0xABCD,
		  "entry[0].set_feature_effects endianness wrong");

	/* Entry 1 */
	ASSERT_EQ(ret->supported_feature_entries[1].feature_index, 0x1234,
		  "entry[1].feature_index endianness wrong");
	ASSERT_EQ(ret->supported_feature_entries[1].attribute_flags, 0xFEDCBA98,
		  "entry[1].attribute_flags endianness wrong");

	return 0;
}

/*
 * Test memdev_get_dc_config response (64-bit region fields, 32-bit counts).
 * Struct has region_configs[8] array with base, decode_len, region_len, block_size.
 * decode_len is multiplied by CXL_CAPACITY_MULTIPLIER (256MB).
 */
static int test_endian_memdev_get_dc_config(void)
{
	/*
	 * The response has variable layout: header + N regions + trailing fields.
	 * Trailing fields immediately follow the returned regions (not at fixed offset).
	 * Header: 8 bytes (num_regions, regions_returned, rsvd[6])
	 * Per-region: 40 bytes (base, decode_len, region_len, block_size, dsmadhandle, flags, rsvd[3])
	 * Trailing: 16 bytes (num_extents_supported/available, num_tags_supported/available)
	 */
	struct __attribute__((packed)) {
		uint8_t num_regions;
		uint8_t regions_returned;
		uint8_t rsvd1[6];
		struct __attribute__((packed)) {
			uint64_t base;
			uint64_t decode_len;
			uint64_t region_len;
			uint64_t block_size;
			uint32_t dsmadhandle;
			uint8_t flags;
			uint8_t rsvd2[3];
		} region_configs[2]; /* Only 2 regions */
		uint32_t num_extents_supported;
		uint32_t num_extents_available;
		uint32_t num_tags_supported;
		uint32_t num_tags_available;
	} wire_rsp = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp ret = {0};
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	int rc;

	wire_rsp.num_regions = 2;
	wire_rsp.regions_returned = 2;

	/* Region 0 */
	wire_rsp.region_configs[0].base = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp.region_configs[0].decode_len = cpu_to_le64(0x00000010); /* 16 * 256MB = 4GB */
	wire_rsp.region_configs[0].region_len = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp.region_configs[0].block_size = cpu_to_le64(0xAABBCCDDEEFF0011ULL);
	wire_rsp.region_configs[0].dsmadhandle = cpu_to_le32(0xDEADBEEF);

	/* Region 1 */
	wire_rsp.region_configs[1].base = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp.region_configs[1].decode_len = cpu_to_le64(0x00000020); /* 32 * 256MB = 8GB */
	wire_rsp.region_configs[1].region_len = cpu_to_le64(0x8877665544332211ULL);
	wire_rsp.region_configs[1].block_size = cpu_to_le64(0x0102030405060708ULL);
	wire_rsp.region_configs[1].dsmadhandle = cpu_to_le32(0xCAFEBABE);

	/* Trailing 32-bit fields immediately after region[1] */
	wire_rsp.num_extents_supported = cpu_to_le32(0x11223344);
	wire_rsp.num_extents_available = cpu_to_le32(0x55667788);
	wire_rsp.num_tags_supported = cpu_to_le32(0x99AABBCC);
	wire_rsp.num_tags_available = cpu_to_le32(0xDDEEFF00);

	req.region_cnt = 2;
	req.start_region_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x00, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.num_regions, 2, "num_regions wrong");
	ASSERT_EQ(ret.regions_returned, 2, "regions_returned wrong");

	/* Region 0 */
	ASSERT_TRUE(ret.region_configs[0].base == 0x123456789ABCDEF0ULL,
		    "region[0].base endianness wrong");
	/* decode_len is multiplied by 256MB */
	ASSERT_TRUE(ret.region_configs[0].decode_len == (0x10ULL * 256ULL * 1024ULL * 1024ULL),
		    "region[0].decode_len endianness/multiplier wrong");
	ASSERT_TRUE(ret.region_configs[0].region_len == 0xFEDCBA9876543210ULL,
		    "region[0].region_len endianness wrong");
	ASSERT_TRUE(ret.region_configs[0].block_size == 0xAABBCCDDEEFF0011ULL,
		    "region[0].block_size endianness wrong");
	ASSERT_EQ(ret.region_configs[0].dsmadhandle, 0xDEADBEEF,
		  "region[0].dsmadhandle endianness wrong");

	/* Region 1 */
	ASSERT_TRUE(ret.region_configs[1].base == 0x1122334455667788ULL,
		    "region[1].base endianness wrong");
	ASSERT_TRUE(ret.region_configs[1].decode_len == (0x20ULL * 256ULL * 1024ULL * 1024ULL),
		    "region[1].decode_len endianness/multiplier wrong");
	ASSERT_EQ(ret.region_configs[1].dsmadhandle, 0xCAFEBABE,
		  "region[1].dsmadhandle endianness wrong");

	/* Trailing 32-bit fields */
	ASSERT_EQ(ret.num_extents_supported, 0x11223344,
		  "num_extents_supported endianness wrong");
	ASSERT_EQ(ret.num_extents_available, 0x55667788,
		  "num_extents_available endianness wrong");
	ASSERT_EQ(ret.num_tags_supported, 0x99AABBCC,
		  "num_tags_supported endianness wrong");
	ASSERT_EQ(ret.num_tags_available, 0xDDEEFF00,
		  "num_tags_available endianness wrong");

	return 0;
}

/*
 * Test memdev_get_dc_extent_list request encoding (32-bit fields).
 */
static int test_endian_get_dc_extent_list_request(void)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp ret = {0};
	uint8_t cmd_payload[256];
	size_t cmd_payload_size = sizeof(cmd_payload);
	uint8_t cmd_set, cmd;
	int rc;

	req.extent_count = 0x12345678;
	req.start_extent_index = 0xDEADBEEF;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* Provide minimal response */
	uint8_t wire_rsp[16] = {0};
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, cmd_payload, &cmd_payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x48, "wrong command set");
	ASSERT_EQ(cmd, 0x01, "wrong command");

	/*
	 * extent_count is past what a response carries, so it is sent brought
	 * down; start_extent_index: 0xDEADBEEF -> EF BE AD DE (32-bit LE at
	 * offset 4)
	 */
	ASSERT_EQ(cmd_payload[4], 0xEF, "start_extent_index byte 0 wrong");
	ASSERT_EQ(cmd_payload[5], 0xBE, "start_extent_index byte 1 wrong");
	ASSERT_EQ(cmd_payload[6], 0xAD, "start_extent_index byte 2 wrong");
	ASSERT_EQ(cmd_payload[7], 0xDE, "start_extent_index byte 3 wrong");

	return 0;
}

/*
 * Test memdev_get_dc_extent_list response (32-bit header, 64-bit/16-bit extent fields).
 */
static int test_endian_get_dc_extent_list_response(void)
{
	struct wire_extent {
		uint64_t start_dpa;
		uint64_t len;
		uint8_t tag[0x10];
		uint16_t shared_seq;
		uint8_t rsvd[0x6];
	} __attribute__((packed));
	struct {
		uint32_t num_extents_returned;
		uint32_t total_num_extents;
		uint32_t generation_num;
		uint8_t rsvd[4];
		struct wire_extent extents[2];
	} __attribute__((packed)) wire_rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_memdev_get_dc_extent_list_rsp) +
			2 * sizeof(struct wire_extent)];
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *ret =
		(struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *)ret_buf;
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	/* Header fields */
	wire_rsp.num_extents_returned = cpu_to_le32(2);
	wire_rsp.total_num_extents = cpu_to_le32(0xDEADBEEF);
	wire_rsp.generation_num = cpu_to_le32(0xCAFEBABE);

	/* Extent 0 */
	wire_rsp.extents[0].start_dpa = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp.extents[0].len = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp.extents[0].shared_seq = cpu_to_le16(0xBEEF);

	/* Extent 1 */
	wire_rsp.extents[1].start_dpa = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp.extents[1].len = cpu_to_le64(0x8877665544332211ULL);
	wire_rsp.extents[1].shared_seq = cpu_to_le16(0xF00D);

	req.extent_count = 2;
	req.start_extent_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x48, 0x01, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->num_extents_returned, 2, "num_extents_returned wrong");
	ASSERT_EQ(ret->total_num_extents, 0xDEADBEEF,
		  "total_num_extents endianness wrong");
	ASSERT_EQ(ret->generation_num, 0xCAFEBABE,
		  "generation_num endianness wrong");

	/* Extent 0 */
	ASSERT_TRUE(ret->extents[0].start_dpa == 0x123456789ABCDEF0ULL,
		    "extent[0].start_dpa endianness wrong");
	ASSERT_TRUE(ret->extents[0].len == 0xFEDCBA9876543210ULL,
		    "extent[0].len endianness wrong");
	ASSERT_EQ(ret->extents[0].shared_seq, 0xBEEF,
		  "extent[0].shared_seq endianness wrong");

	/* Extent 1 */
	ASSERT_TRUE(ret->extents[1].start_dpa == 0x1122334455667788ULL,
		    "extent[1].start_dpa endianness wrong");
	ASSERT_TRUE(ret->extents[1].len == 0x8877665544332211ULL,
		    "extent[1].len endianness wrong");
	ASSERT_EQ(ret->extents[1].shared_seq, 0xF00D,
		  "extent[1].shared_seq endianness wrong");

	return 0;
}

/*
 * Test get_event_records response (16/64-bit header and per-record fields).
 * Header has overflow timestamps (64-bit) and counts (16-bit).
 * Each record has handle, related_handle, ld_id (16-bit) and timestamp (64-bit).
 */
static int test_endian_get_event_records(void)
{
	/*
	 * Variable-length response: header + N records.
	 * Need to construct wire format with proper endianness.
	 */
	struct __attribute__((packed)) {
		uint8_t flags;
		uint8_t reserved1;
		uint16_t overflow_err_count;
		uint64_t first_overflow_timestamp;
		uint64_t last_overflow_timestamp;
		uint16_t record_count;
		uint8_t reserved2[0xa];
		struct cxlmi_event_record records[2];
	} wire_rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_get_event_records_rsp) +
			2 * sizeof(struct cxlmi_event_record)];
	struct cxlmi_cmd_get_event_records_rsp *ret =
		(struct cxlmi_cmd_get_event_records_rsp *)ret_buf;
	struct cxlmi_cmd_get_event_records_req req = {0};
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	/* Header fields */
	wire_rsp.flags = 0x01;
	wire_rsp.overflow_err_count = cpu_to_le16(0xABCD);
	wire_rsp.first_overflow_timestamp = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp.last_overflow_timestamp = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp.record_count = cpu_to_le16(2);

	/* Record 0 */
	wire_rsp.records[0].length = 0x80;
	wire_rsp.records[0].handle = cpu_to_le16(0x1234);
	wire_rsp.records[0].related_handle = cpu_to_le16(0x5678);
	wire_rsp.records[0].timestamp = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp.records[0].ld_id = cpu_to_le16(0xBEEF);

	/* Record 1 */
	wire_rsp.records[1].length = 0x80;
	wire_rsp.records[1].handle = cpu_to_le16(0xDEAD);
	wire_rsp.records[1].related_handle = cpu_to_le16(0xBEEF);
	wire_rsp.records[1].timestamp = cpu_to_le64(0x8877665544332211ULL);
	wire_rsp.records[1].ld_id = cpu_to_le16(0xCAFE);

	req.event_log = 0; /* Info log */

	ASSERT_EQ(setup(), 0, "setup failed");
	/* EVENTS=0x01, GET_RECORDS=0x00 */
	cxlmi_mock_set_response(test_ep, 0x01, 0x00, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_event_records(test_ep, NULL, &req, ret, 2);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	/* Header field checks */
	ASSERT_EQ(ret->flags, 0x01, "flags wrong");
	ASSERT_EQ(ret->overflow_err_count, 0xABCD,
		  "overflow_err_count endianness wrong");
	ASSERT_TRUE(ret->first_overflow_timestamp == 0x123456789ABCDEF0ULL,
		    "first_overflow_timestamp endianness wrong");
	ASSERT_TRUE(ret->last_overflow_timestamp == 0xFEDCBA9876543210ULL,
		    "last_overflow_timestamp endianness wrong");
	ASSERT_EQ(ret->record_count, 2, "record_count endianness wrong");

	/* Record 0 checks */
	ASSERT_EQ(ret->records[0].handle, 0x1234,
		  "record[0].handle endianness wrong");
	ASSERT_EQ(ret->records[0].related_handle, 0x5678,
		  "record[0].related_handle endianness wrong");
	ASSERT_TRUE(ret->records[0].timestamp == 0x1122334455667788ULL,
		    "record[0].timestamp endianness wrong");
	ASSERT_EQ(ret->records[0].ld_id, 0xBEEF,
		  "record[0].ld_id endianness wrong");

	/* Record 1 checks */
	ASSERT_EQ(ret->records[1].handle, 0xDEAD,
		  "record[1].handle endianness wrong");
	ASSERT_EQ(ret->records[1].related_handle, 0xBEEF,
		  "record[1].related_handle endianness wrong");
	ASSERT_TRUE(ret->records[1].timestamp == 0x8877665544332211ULL,
		    "record[1].timestamp endianness wrong");
	ASSERT_EQ(ret->records[1].ld_id, 0xCAFE,
		  "record[1].ld_id endianness wrong");

	return 0;
}

/*
 * Test fmapi_get_dc_region_extent_lists request encoding (16/32-bit fields).
 */
static int test_endian_fmapi_get_dc_region_extent_lists_request(void)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp ret = {0};
	uint8_t cmd_set, cmd;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	req.host_id = 0x1234;
	/* Use small extent_count - cmd allocates extent_count * sizeof(extent) bytes */
	req.extent_count = 0x0201;  /* 513 - small enough to allocate, distinct bytes */
	/* Distinct bytes for endianness check */
	req.start_extent_index = 0x04030201;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* DCD_MANAGEMENT=0x56, GET_DC_REGION_EXTENT_LISTS=0x03 */
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, &ret);
	(void)rc; /* May fail due to minimal response, we only care about request encoding */

	/* Check what was sent */
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x56, "wrong command set");
	ASSERT_EQ(cmd, 0x03, "wrong command");

	/* Check host_id encoding (16-bit LE at offset 0) */
	ASSERT_EQ(payload[0], 0x34, "host_id low byte wrong");
	ASSERT_EQ(payload[1], 0x12, "host_id high byte wrong");

	/* Check extent_count encoding (32-bit LE at offset 4) */
	ASSERT_EQ(payload[4], 0x01, "extent_count byte 0 wrong");
	ASSERT_EQ(payload[5], 0x02, "extent_count byte 1 wrong");
	ASSERT_EQ(payload[6], 0x00, "extent_count byte 2 wrong");
	ASSERT_EQ(payload[7], 0x00, "extent_count byte 3 wrong");

	/* Check start_extent_index encoding (32-bit LE at offset 8) */
	ASSERT_EQ(payload[8], 0x01, "start_extent_index byte 0 wrong");
	ASSERT_EQ(payload[9], 0x02, "start_extent_index byte 1 wrong");
	ASSERT_EQ(payload[10], 0x03, "start_extent_index byte 2 wrong");
	ASSERT_EQ(payload[11], 0x04, "start_extent_index byte 3 wrong");

	return 0;
}

/*
 * Test fmapi_get_dc_region_extent_lists response (16/32/64-bit fields with
 * extents).
 */
static int test_endian_fmapi_get_dc_region_extent_lists_response(void)
{
	struct wire_extent {
		uint64_t start_dpa;
		uint64_t len;
		uint8_t tag[0x10];
		uint16_t shared_seq;
		uint8_t rsvd[6];
	} __attribute__((packed));
	struct __attribute__((packed)) {
		uint16_t host_id;
		uint8_t rsvd1[2];
		uint32_t start_extent_index;
		uint32_t extents_returned;
		uint32_t total_extents;
		uint32_t list_generation_num;
		uint8_t rsvd2[4];
		struct wire_extent extents[2];
	} wire_rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp) +
			2 * sizeof(struct wire_extent)];
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret =
		(struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *)ret_buf;
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));

	/* Header fields */
	wire_rsp.host_id = cpu_to_le16(0xABCD);
	wire_rsp.start_extent_index = cpu_to_le32(0x11223344);
	wire_rsp.extents_returned = cpu_to_le32(2);
	wire_rsp.total_extents = cpu_to_le32(0xDEADBEEF);
	wire_rsp.list_generation_num = cpu_to_le32(0xCAFEBABE);

	/* Extent 0 */
	wire_rsp.extents[0].start_dpa = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp.extents[0].len = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp.extents[0].shared_seq = cpu_to_le16(0xBEEF);

	/* Extent 1 */
	wire_rsp.extents[1].start_dpa = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp.extents[1].len = cpu_to_le64(0x8877665544332211ULL);
	wire_rsp.extents[1].shared_seq = cpu_to_le16(0xF00D);

	req.host_id = 0;
	req.extent_count = 2;
	req.start_extent_index = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x03, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	/* Header checks */
	ASSERT_EQ(ret->host_id, 0xABCD, "host_id endianness wrong");
	ASSERT_EQ(ret->start_extent_index, 0x11223344,
		  "start_extent_index endianness wrong");
	ASSERT_EQ(ret->extents_returned, 2, "extents_returned wrong");
	ASSERT_EQ(ret->total_extents, 0xDEADBEEF,
		  "total_extents endianness wrong");
	ASSERT_EQ(ret->list_generation_num, 0xCAFEBABE,
		  "list_generation_num endianness wrong");

	/* Extent 0 checks */
	ASSERT_TRUE(ret->extents[0].start_dpa == 0x123456789ABCDEF0ULL,
		    "extent[0].start_dpa endianness wrong");
	ASSERT_TRUE(ret->extents[0].len == 0xFEDCBA9876543210ULL,
		    "extent[0].len endianness wrong");
	ASSERT_EQ(ret->extents[0].shared_seq, 0xBEEF,
		  "extent[0].shared_seq endianness wrong");

	/* Extent 1 checks */
	ASSERT_TRUE(ret->extents[1].start_dpa == 0x1122334455667788ULL,
		    "extent[1].start_dpa endianness wrong");
	ASSERT_TRUE(ret->extents[1].len == 0x8877665544332211ULL,
		    "extent[1].len endianness wrong");
	ASSERT_EQ(ret->extents[1].shared_seq, 0xF00D,
		  "extent[1].shared_seq endianness wrong");

	return 0;
}

/*
 * Test fmapi_get_host_dc_region_config request encoding (16-bit host_id).
 */
static int test_endian_fmapi_get_host_dc_region_config_request(void)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret = {0};
	uint8_t cmd_set, cmd;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);

	req.host_id = 0xABCD;
	req.region_cnt = 2;
	req.start_region_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* DCD_MANAGEMENT=0x56, GET_HOST_DC_REGION_CONFIG=0x01 */
	cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS,
				NULL, 0);
	cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x56, "wrong command set");
	ASSERT_EQ(cmd, 0x01, "wrong command");

	/* Check host_id encoding (16-bit LE at offset 0) */
	ASSERT_EQ(payload[0], 0xCD, "host_id low byte wrong");
	ASSERT_EQ(payload[1], 0xAB, "host_id high byte wrong");

	return 0;
}

/*
 * Test fmapi_get_host_dc_region_config response (16-bit host_id, 64-bit region fields, 32-bit trailing).
 * Similar to memdev_get_dc_config but with host_id field.
 */
static int test_endian_fmapi_get_host_dc_region_config_response(void)
{
	/*
	 * Variable-length response like memdev_get_dc_config.
	 * Trailing fields follow returned regions.
	 */
	struct __attribute__((packed)) {
		uint16_t host_id;
		uint8_t num_regions;
		uint8_t regions_returned;
		struct __attribute__((packed)) {
			uint64_t base;
			uint64_t decode_len;
			uint64_t region_len;
			uint64_t block_size;
			uint8_t attributes1;
			uint8_t rsvd[3];
			uint8_t attributes2;
			uint8_t rsvd2[3];
		} region_configs[2];
		uint32_t num_extents_supported;
		uint32_t num_extents_available;
		uint32_t num_tags_supported;
		uint32_t num_tags_available;
	} wire_rsp = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp ret = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	int rc;

	wire_rsp.host_id = cpu_to_le16(0xABCD);
	wire_rsp.num_regions = 2;
	wire_rsp.regions_returned = 2;

	/* Region 0 */
	wire_rsp.region_configs[0].base = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp.region_configs[0].decode_len = cpu_to_le64(0x10); /* 16 * 256MB */
	wire_rsp.region_configs[0].region_len = cpu_to_le64(0xFEDCBA9876543210ULL);
	wire_rsp.region_configs[0].block_size = cpu_to_le64(0xAABBCCDDEEFF0011ULL);

	/* Region 1 */
	wire_rsp.region_configs[1].base = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp.region_configs[1].decode_len = cpu_to_le64(0x20); /* 32 * 256MB */
	wire_rsp.region_configs[1].region_len = cpu_to_le64(0x8877665544332211ULL);
	wire_rsp.region_configs[1].block_size = cpu_to_le64(0x0102030405060708ULL);

	/* Trailing fields */
	wire_rsp.num_extents_supported = cpu_to_le32(0x11223344);
	wire_rsp.num_extents_available = cpu_to_le32(0x55667788);
	wire_rsp.num_tags_supported = cpu_to_le32(0x99AABBCC);
	wire_rsp.num_tags_available = cpu_to_le32(0xDDEEFF00);

	req.host_id = 0;
	req.region_cnt = 2;
	req.start_region_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x01, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	/* Header checks */
	ASSERT_EQ(ret.host_id, 0xABCD, "host_id endianness wrong");
	ASSERT_EQ(ret.num_regions, 2, "num_regions wrong");
	ASSERT_EQ(ret.regions_returned, 2, "regions_returned wrong");

	/* Region 0 */
	ASSERT_TRUE(ret.region_configs[0].base == 0x123456789ABCDEF0ULL,
		    "region[0].base endianness wrong");
	ASSERT_TRUE(ret.region_configs[0].decode_len == (0x10ULL * 256ULL * 1024ULL * 1024ULL),
		    "region[0].decode_len endianness/multiplier wrong");
	ASSERT_TRUE(ret.region_configs[0].region_len == 0xFEDCBA9876543210ULL,
		    "region[0].region_len endianness wrong");
	ASSERT_TRUE(ret.region_configs[0].block_size == 0xAABBCCDDEEFF0011ULL,
		    "region[0].block_size endianness wrong");

	/* Region 1 */
	ASSERT_TRUE(ret.region_configs[1].base == 0x1122334455667788ULL,
		    "region[1].base endianness wrong");
	ASSERT_TRUE(ret.region_configs[1].decode_len == (0x20ULL * 256ULL * 1024ULL * 1024ULL),
		    "region[1].decode_len endianness/multiplier wrong");

	/* Trailing fields */
	ASSERT_EQ(ret.num_extents_supported, 0x11223344,
		  "num_extents_supported endianness wrong");
	ASSERT_EQ(ret.num_extents_available, 0x55667788,
		  "num_extents_available endianness wrong");
	ASSERT_EQ(ret.num_tags_supported, 0x99AABBCC,
		  "num_tags_supported endianness wrong");
	ASSERT_EQ(ret.num_tags_available, 0xDDEEFF00,
		  "num_tags_available endianness wrong");

	return 0;
}

/*
 * Test fmapi_initiate_dc_add request encoding (16/32/64-bit fields with extents).
 */
static int test_endian_fmapi_initiate_dc_add_request(void)
{
	/* Extent size is 40 bytes (8 + 8 + 0x10 + 2 + 6) */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_initiate_dc_add_req) + 40];
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *req =
		(struct cxlmi_cmd_fmapi_initiate_dc_add_req *)req_buf;
	uint8_t cmd_set, cmd;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);

	memset(req_buf, 0, sizeof(req_buf));
	req->host_id = 0xABCD;
	req->selection_policy = 0x01;
	req->region_num = 0x02;
	req->length = 0x123456789ABCDEF0ULL;
	req->extent_count = 1;

	req->extents[0].start_dpa = 0xFEDCBA9876543240ULL;
	req->extents[0].len = 0x1122334455667788ULL;
	req->extents[0].shared_seq = 0xBEEF;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* DCD_MANAGEMENT=0x56, INITIATE_DC_ADD=0x04 */
	cxlmi_mock_set_response(test_ep, 0x56, 0x04, CXLMI_RET_SUCCESS,
				NULL, 0);
	cxlmi_cmd_fmapi_initiate_dc_add(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x56, "wrong command set");
	ASSERT_EQ(cmd, 0x04, "wrong command");

	/* Check host_id encoding (16-bit LE at offset 0) */
	ASSERT_EQ(payload[0], 0xCD, "host_id low byte wrong");
	ASSERT_EQ(payload[1], 0xAB, "host_id high byte wrong");

	/* Check length encoding (64-bit LE at offset 4) */
	ASSERT_EQ(payload[4], 0xF0, "length byte 0 wrong");
	ASSERT_EQ(payload[5], 0xDE, "length byte 1 wrong");
	ASSERT_EQ(payload[6], 0xBC, "length byte 2 wrong");
	ASSERT_EQ(payload[7], 0x9A, "length byte 3 wrong");
	ASSERT_EQ(payload[8], 0x78, "length byte 4 wrong");
	ASSERT_EQ(payload[9], 0x56, "length byte 5 wrong");
	ASSERT_EQ(payload[10], 0x34, "length byte 6 wrong");
	ASSERT_EQ(payload[11], 0x12, "length byte 7 wrong");

	/*
	 * Check extent_count encoding (32-bit LE at offset 28: after
	 * 4+8+16=28)
	 */
	ASSERT_EQ(payload[28], 0x01, "extent_count byte 0 wrong");
	ASSERT_EQ(payload[29], 0x00, "extent_count byte 1 wrong");
	ASSERT_EQ(payload[30], 0x00, "extent_count byte 2 wrong");
	ASSERT_EQ(payload[31], 0x00, "extent_count byte 3 wrong");

	/* Check extent[0].start_dpa (64-bit LE at offset 32) */
	ASSERT_EQ(payload[32], 0x40, "extent[0].start_dpa byte 0 wrong");
	ASSERT_EQ(payload[33], 0x32, "extent[0].start_dpa byte 1 wrong");
	ASSERT_EQ(payload[34], 0x54, "extent[0].start_dpa byte 2 wrong");
	ASSERT_EQ(payload[35], 0x76, "extent[0].start_dpa byte 3 wrong");
	ASSERT_EQ(payload[36], 0x98, "extent[0].start_dpa byte 4 wrong");
	ASSERT_EQ(payload[37], 0xBA, "extent[0].start_dpa byte 5 wrong");
	ASSERT_EQ(payload[38], 0xDC, "extent[0].start_dpa byte 6 wrong");
	ASSERT_EQ(payload[39], 0xFE, "extent[0].start_dpa byte 7 wrong");

	/* Check extent[0].len (64-bit LE at offset 40) */
	ASSERT_EQ(payload[40], 0x88, "extent[0].len byte 0 wrong");
	ASSERT_EQ(payload[41], 0x77, "extent[0].len byte 1 wrong");
	ASSERT_EQ(payload[42], 0x66, "extent[0].len byte 2 wrong");
	ASSERT_EQ(payload[43], 0x55, "extent[0].len byte 3 wrong");
	ASSERT_EQ(payload[44], 0x44, "extent[0].len byte 4 wrong");
	ASSERT_EQ(payload[45], 0x33, "extent[0].len byte 5 wrong");
	ASSERT_EQ(payload[46], 0x22, "extent[0].len byte 6 wrong");
	ASSERT_EQ(payload[47], 0x11, "extent[0].len byte 7 wrong");

	/* Check extent[0].shared_seq (16-bit LE at offset 64: 40+8+16=64) */
	ASSERT_EQ(payload[64], 0xEF, "extent[0].shared_seq low byte wrong");
	ASSERT_EQ(payload[65], 0xBE, "extent[0].shared_seq high byte wrong");

	return 0;
}

/*
 * Test fmapi_initiate_dc_release request encoding (16/32/64-bit fields with extents).
 */
static int test_endian_fmapi_initiate_dc_release_request(void)
{
	/* Extent size is 40 bytes (8 + 8 + 0x10 + 2 + 6) */
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_initiate_dc_release_req) + 40];
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *req =
		(struct cxlmi_cmd_fmapi_initiate_dc_release_req *)req_buf;
	uint8_t cmd_set, cmd;
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);

	memset(req_buf, 0, sizeof(req_buf));
	req->host_id = 0xDEAD;
	req->flags = 0x01;
	req->length = 0xCAFEBABE12345678ULL;
	req->extent_count = 1;

	req->extents[0].start_dpa = 0xABCDEF01234567C0ULL;
	req->extents[0].len = 0x9876543210FEDCBAULL;
	req->extents[0].shared_seq = 0xF00D;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* DCD_MANAGEMENT=0x56, INITIATE_DC_RELEASE=0x05 */
	cxlmi_mock_set_response(test_ep, 0x56, 0x05, CXLMI_RET_SUCCESS,
				NULL, 0);
	cxlmi_cmd_fmapi_initiate_dc_release(test_ep, NULL, req);

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x56, "wrong command set");
	ASSERT_EQ(cmd, 0x05, "wrong command");

	/* Check host_id encoding (16-bit LE at offset 0) */
	ASSERT_EQ(payload[0], 0xAD, "host_id low byte wrong");
	ASSERT_EQ(payload[1], 0xDE, "host_id high byte wrong");

	/* Check length encoding (64-bit LE at offset 4) */
	ASSERT_EQ(payload[4], 0x78, "length byte 0 wrong");
	ASSERT_EQ(payload[5], 0x56, "length byte 1 wrong");
	ASSERT_EQ(payload[6], 0x34, "length byte 2 wrong");
	ASSERT_EQ(payload[7], 0x12, "length byte 3 wrong");
	ASSERT_EQ(payload[8], 0xBE, "length byte 4 wrong");
	ASSERT_EQ(payload[9], 0xBA, "length byte 5 wrong");
	ASSERT_EQ(payload[10], 0xFE, "length byte 6 wrong");
	ASSERT_EQ(payload[11], 0xCA, "length byte 7 wrong");

	/* Check extent_count encoding (32-bit LE at offset 28) */
	ASSERT_EQ(payload[28], 0x01, "extent_count byte 0 wrong");
	ASSERT_EQ(payload[29], 0x00, "extent_count byte 1 wrong");

	/* Check extent[0].start_dpa (64-bit LE at offset 32) */
	ASSERT_EQ(payload[32], 0xC0, "extent[0].start_dpa byte 0 wrong");
	ASSERT_EQ(payload[33], 0x67, "extent[0].start_dpa byte 1 wrong");
	ASSERT_EQ(payload[34], 0x45, "extent[0].start_dpa byte 2 wrong");
	ASSERT_EQ(payload[35], 0x23, "extent[0].start_dpa byte 3 wrong");
	ASSERT_EQ(payload[36], 0x01, "extent[0].start_dpa byte 4 wrong");
	ASSERT_EQ(payload[37], 0xEF, "extent[0].start_dpa byte 5 wrong");
	ASSERT_EQ(payload[38], 0xCD, "extent[0].start_dpa byte 6 wrong");
	ASSERT_EQ(payload[39], 0xAB, "extent[0].start_dpa byte 7 wrong");

	/* Check extent[0].shared_seq (16-bit LE at offset 64) */
	ASSERT_EQ(payload[64], 0x0D, "extent[0].shared_seq low byte wrong");
	ASSERT_EQ(payload[65], 0xF0, "extent[0].shared_seq high byte wrong");

	return 0;
}

/*
 * Test get_log_cel response (16-bit opcode and command_effect per entry).
 */
static int test_endian_get_log_cel(void)
{
	struct __attribute__((packed)) {
		uint16_t opcode;
		uint16_t command_effect;
	} wire_rsp[3] = {0};
	struct cxlmi_cmd_get_log_cel_rsp ret[3] = {0};
	struct cxlmi_cmd_get_log_req req = {0};
	int rc;

	/* Entry 0 */
	wire_rsp[0].opcode = cpu_to_le16(0x1234);
	wire_rsp[0].command_effect = cpu_to_le16(0x5678);

	/* Entry 1 */
	wire_rsp[1].opcode = cpu_to_le16(0xABCD);
	wire_rsp[1].command_effect = cpu_to_le16(0xEF01);

	/* Entry 2 */
	wire_rsp[2].opcode = cpu_to_le16(0xDEAD);
	wire_rsp[2].command_effect = cpu_to_le16(0xBEEF);

	memcpy(req.uuid, u_log_cel, sizeof(req.uuid));
	req.offset = 0;
	req.length = sizeof(wire_rsp); /* 12 bytes = 3 entries */

	ASSERT_EQ(setup(), 0, "setup failed");
	/* LOGS=0x04, GET_LOG=0x01 */
	cxlmi_mock_set_response(test_ep, 0x04, 0x01, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_get_log_cel(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");

	/* Entry 0 */
	ASSERT_EQ(ret[0].opcode, 0x1234, "entry[0].opcode endianness wrong");
	ASSERT_EQ(ret[0].command_effect, 0x5678,
		  "entry[0].command_effect endianness wrong");

	/* Entry 1 */
	ASSERT_EQ(ret[1].opcode, 0xABCD, "entry[1].opcode endianness wrong");
	ASSERT_EQ(ret[1].command_effect, 0xEF01,
		  "entry[1].command_effect endianness wrong");

	/* Entry 2 */
	ASSERT_EQ(ret[2].opcode, 0xDEAD, "entry[2].opcode endianness wrong");
	ASSERT_EQ(ret[2].command_effect, 0xBEEF,
		  "entry[2].command_effect endianness wrong");

	return 0;
}

/*
 * Test fmapi_dc_list_tags request encoding (32-bit fields).
 */
static int test_endian_fmapi_dc_list_tags_request(void)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp ret = {0};
	uint8_t cmd_set, cmd;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	req.start_idx = 0x11223344;
	req.tags_count = 0x01020304;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* DCD_MANAGEMENT=0x56, DC_LIST_TAGS=0x08 */
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, &ret);
	(void)rc;

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x56, "wrong command set");
	ASSERT_EQ(cmd, 0x08, "wrong command");

	/* Check start_idx encoding (32-bit LE at offset 0) */
	ASSERT_EQ(payload[0], 0x44, "start_idx byte 0 wrong");
	ASSERT_EQ(payload[1], 0x33, "start_idx byte 1 wrong");
	ASSERT_EQ(payload[2], 0x22, "start_idx byte 2 wrong");
	ASSERT_EQ(payload[3], 0x11, "start_idx byte 3 wrong");

	/* Check tags_count encoding (32-bit LE at offset 4) */
	ASSERT_EQ(payload[4], 0x04, "tags_count byte 0 wrong");
	ASSERT_EQ(payload[5], 0x03, "tags_count byte 1 wrong");
	ASSERT_EQ(payload[6], 0x02, "tags_count byte 2 wrong");
	ASSERT_EQ(payload[7], 0x01, "tags_count byte 3 wrong");

	return 0;
}

/*
 * Test fmapi_dc_list_tags response (32-bit header fields).
 */
static int test_endian_fmapi_dc_list_tags_response(void)
{
	struct __attribute__((packed)) {
		uint32_t generation_num;
		uint32_t total_num_tags;
		uint32_t num_tags_returned;
		uint8_t validity_bitmap;
		uint8_t rsvd[3];
	} wire_rsp = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp ret = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	int rc;

	wire_rsp.generation_num = cpu_to_le32(0x11223344);
	wire_rsp.total_num_tags = cpu_to_le32(0x55667788);
	wire_rsp.num_tags_returned = cpu_to_le32(0); /* No tags to avoid flex array */
	wire_rsp.validity_bitmap = 0xAB;

	req.start_idx = 0;
	req.tags_count = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x56, 0x08, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_fmapi_dc_list_tags(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.generation_num, 0x11223344,
		  "generation_num endianness wrong");
	ASSERT_EQ(ret.total_num_tags, 0x55667788,
		  "total_num_tags endianness wrong");
	ASSERT_EQ(ret.num_tags_returned, 0, "num_tags_returned wrong");
	ASSERT_EQ(ret.validity_bitmap, 0xAB, "validity_bitmap wrong");

	return 0;
}

/*
 * Test get_scan_media_capabilities request encoding (64-bit fields).
 */
static int test_endian_get_scan_media_capabilities_request(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req req = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp ret = {0};
	uint8_t cmd_set, cmd;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	int rc;

	req.get_scan_media_capabilities_start_physaddr = 0x123456789ABCDEC0ULL;
	req.get_scan_media_capabilities_physaddr_length = 0xFEDCBA9876543210ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* MEDIA_AND_POISON=0x43, GET_SCAN_MEDIA_CAPABILITIES=0x03 */
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL, &req, &ret);
	(void)rc;

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x43, "wrong command set");
	ASSERT_EQ(cmd, 0x03, "wrong command");

	/* Check start_physaddr encoding (64-bit LE at offset 0) */
	ASSERT_EQ(payload[0], 0xC0, "start_physaddr byte 0 wrong");
	ASSERT_EQ(payload[1], 0xDE, "start_physaddr byte 1 wrong");
	ASSERT_EQ(payload[2], 0xBC, "start_physaddr byte 2 wrong");
	ASSERT_EQ(payload[3], 0x9A, "start_physaddr byte 3 wrong");
	ASSERT_EQ(payload[4], 0x78, "start_physaddr byte 4 wrong");
	ASSERT_EQ(payload[5], 0x56, "start_physaddr byte 5 wrong");
	ASSERT_EQ(payload[6], 0x34, "start_physaddr byte 6 wrong");
	ASSERT_EQ(payload[7], 0x12, "start_physaddr byte 7 wrong");

	/* Check physaddr_length encoding (64-bit LE at offset 8) */
	ASSERT_EQ(payload[8], 0x10, "physaddr_length byte 0 wrong");
	ASSERT_EQ(payload[9], 0x32, "physaddr_length byte 1 wrong");
	ASSERT_EQ(payload[10], 0x54, "physaddr_length byte 2 wrong");
	ASSERT_EQ(payload[11], 0x76, "physaddr_length byte 3 wrong");
	ASSERT_EQ(payload[12], 0x98, "physaddr_length byte 4 wrong");
	ASSERT_EQ(payload[13], 0xBA, "physaddr_length byte 5 wrong");
	ASSERT_EQ(payload[14], 0xDC, "physaddr_length byte 6 wrong");
	ASSERT_EQ(payload[15], 0xFE, "physaddr_length byte 7 wrong");

	return 0;
}

/*
 * Test get_scan_media_capabilities response (32-bit field).
 */
static int test_endian_get_scan_media_capabilities_response(void)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp wire_rsp = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp ret = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req req = {0};
	int rc;

	wire_rsp.estimated_scan_media_time = cpu_to_le32(0xDEADBEEF);

	req.get_scan_media_capabilities_start_physaddr = 0;
	req.get_scan_media_capabilities_physaddr_length = 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x43, 0x03, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.estimated_scan_media_time, 0xDEADBEEF,
		  "estimated_scan_media_time endianness wrong");

	return 0;
}

/*
 * Test fmapi_set_ld_allocations request encoding (64-bit allocation fields).
 */
static int test_endian_fmapi_set_ld_allocations_request(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_req) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *req =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_req *)req_buf;
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)ret_buf;
	uint8_t cmd_set, cmd;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	memset(ret_buf, 0, sizeof(ret_buf));

	req->number_ld = 2;
	req->start_ld_id = 0;

	req->ld_allocation_list[0].range_1_allocation_mult = 0x123456789ABCDEF0ULL;
	req->ld_allocation_list[0].range_2_allocation_mult = 0xFEDCBA9876543210ULL;

	req->ld_allocation_list[1].range_1_allocation_mult = 0x1122334455667788ULL;
	req->ld_allocation_list[1].range_2_allocation_mult = 0x8877665544332211ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	/* MLD_COMPONENTS=0x54, SET_LD_ALLOCATIONS=0x02 */
	cxlmi_mock_set_response(test_ep, 0x54, 0x02, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL, req, ret);
	(void)rc;

	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload, &payload_size);
	teardown();

	ASSERT_EQ(cmd_set, 0x54, "wrong command set");
	ASSERT_EQ(cmd, 0x02, "wrong command");

	/* Header: number_ld at 0, start_ld_id at 1, rsvd[2] at 2-3 */
	ASSERT_EQ(payload[0], 2, "number_ld wrong");
	ASSERT_EQ(payload[1], 0, "start_ld_id wrong");

	/* LD[0].range_1_allocation_mult (64-bit LE at offset 4) */
	ASSERT_EQ(payload[4], 0xF0, "ld[0].range_1 byte 0 wrong");
	ASSERT_EQ(payload[5], 0xDE, "ld[0].range_1 byte 1 wrong");
	ASSERT_EQ(payload[6], 0xBC, "ld[0].range_1 byte 2 wrong");
	ASSERT_EQ(payload[7], 0x9A, "ld[0].range_1 byte 3 wrong");
	ASSERT_EQ(payload[8], 0x78, "ld[0].range_1 byte 4 wrong");
	ASSERT_EQ(payload[9], 0x56, "ld[0].range_1 byte 5 wrong");
	ASSERT_EQ(payload[10], 0x34, "ld[0].range_1 byte 6 wrong");
	ASSERT_EQ(payload[11], 0x12, "ld[0].range_1 byte 7 wrong");

	/* LD[0].range_2_allocation_mult (64-bit LE at offset 12) */
	ASSERT_EQ(payload[12], 0x10, "ld[0].range_2 byte 0 wrong");
	ASSERT_EQ(payload[13], 0x32, "ld[0].range_2 byte 1 wrong");
	ASSERT_EQ(payload[14], 0x54, "ld[0].range_2 byte 2 wrong");
	ASSERT_EQ(payload[15], 0x76, "ld[0].range_2 byte 3 wrong");
	ASSERT_EQ(payload[16], 0x98, "ld[0].range_2 byte 4 wrong");
	ASSERT_EQ(payload[17], 0xBA, "ld[0].range_2 byte 5 wrong");
	ASSERT_EQ(payload[18], 0xDC, "ld[0].range_2 byte 6 wrong");
	ASSERT_EQ(payload[19], 0xFE, "ld[0].range_2 byte 7 wrong");

	/* LD[1].range_1_allocation_mult (64-bit LE at offset 20) */
	ASSERT_EQ(payload[20], 0x88, "ld[1].range_1 byte 0 wrong");
	ASSERT_EQ(payload[21], 0x77, "ld[1].range_1 byte 1 wrong");
	ASSERT_EQ(payload[22], 0x66, "ld[1].range_1 byte 2 wrong");
	ASSERT_EQ(payload[23], 0x55, "ld[1].range_1 byte 3 wrong");
	ASSERT_EQ(payload[24], 0x44, "ld[1].range_1 byte 4 wrong");
	ASSERT_EQ(payload[25], 0x33, "ld[1].range_1 byte 5 wrong");
	ASSERT_EQ(payload[26], 0x22, "ld[1].range_1 byte 6 wrong");
	ASSERT_EQ(payload[27], 0x11, "ld[1].range_1 byte 7 wrong");

	return 0;
}

/*
 * Test fmapi_set_ld_allocations response (64-bit allocation fields).
 */
static int test_endian_fmapi_set_ld_allocations_response(void)
{
	struct __attribute__((packed)) {
		uint8_t number_ld;
		uint8_t start_ld_id;
		uint8_t rsvd[2];
		struct {
			uint64_t range_1_allocation_mult;
			uint64_t range_2_allocation_mult;
		} ld_list[2];
	} wire_rsp = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_req) +
			2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)ret_buf;
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *req =
		(struct cxlmi_cmd_fmapi_set_ld_allocations_req *)req_buf;
	int rc;

	memset(ret_buf, 0, sizeof(ret_buf));
	memset(req_buf, 0, sizeof(req_buf));

	wire_rsp.number_ld = 2;
	wire_rsp.start_ld_id = 0;

	wire_rsp.ld_list[0].range_1_allocation_mult = cpu_to_le64(0x123456789ABCDEF0ULL);
	wire_rsp.ld_list[0].range_2_allocation_mult = cpu_to_le64(0xFEDCBA9876543210ULL);

	wire_rsp.ld_list[1].range_1_allocation_mult = cpu_to_le64(0x1122334455667788ULL);
	wire_rsp.ld_list[1].range_2_allocation_mult = cpu_to_le64(0x8877665544332211ULL);

	req->number_ld = 2;
	req->start_ld_id = 0;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x54, 0x02, CXLMI_RET_SUCCESS,
				&wire_rsp, sizeof(wire_rsp));
	rc = cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->number_ld, 2, "number_ld wrong");
	ASSERT_EQ(ret->start_ld_id, 0, "start_ld_id wrong");

	/* LD[0] */
	ASSERT_TRUE(ret->ld_allocation_list[0].range_1_allocation_mult == 0x123456789ABCDEF0ULL,
		    "ld[0].range_1 endianness wrong");
	ASSERT_TRUE(ret->ld_allocation_list[0].range_2_allocation_mult == 0xFEDCBA9876543210ULL,
		    "ld[0].range_2 endianness wrong");

	/* LD[1] */
	ASSERT_TRUE(ret->ld_allocation_list[1].range_1_allocation_mult == 0x1122334455667788ULL,
		    "ld[1].range_1 endianness wrong");
	ASSERT_TRUE(ret->ld_allocation_list[1].range_2_allocation_mult == 0x8877665544332211ULL,
		    "ld[1].range_2 endianness wrong");

	return 0;
}

/* ============================================================
 * Main
 * ============================================================ */

/*
 * A device that says it returned more list entries than were asked for,
 * for each command that copies a list: the response and the caller's buffer
 * only have room for what was asked. Each payload is as long as a response
 * with one entry, and claims 200. The command fails with -EOVERFLOW, which
 * tells such a reply from a malformed one (-EPROTO).
 */
static int list_too_many(uint8_t set, uint8_t cmd, const uint8_t *pl,
			 size_t size, int (*call)(void *ret), void *ret)
{
	int rc;

	if (setup())
		return -2;
	cxlmi_mock_set_response(test_ep, set, cmd, CXLMI_RET_SUCCESS,
				(void *)pl, size);
	rc = call(ret);
	teardown();

	return rc;
}

static int call_5101(void *ret)
{
	uint8_t req[2] = { 1, 0 };

	return cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL,
						   (void *)req, ret);
}

static int call_5401(void *ret)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {
		.ld_allocation_list_limit = 1,
	};

	return cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL, &req, ret);
}

static int call_5402(void *ret)
{
	uint8_t req[4 + 16] = { 1 };

	return cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL,
						  (void *)req, ret);
}

static int call_5406(void *ret)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = { .number_ld = 1 };

	return cxlmi_cmd_fmapi_get_qos_allocated_bw(test_ep, NULL, &req, ret);
}

static int call_5407(void *ret)
{
	uint8_t req[3] = { 1, 0, 50 };

	return cxlmi_cmd_fmapi_set_qos_allocated_bw(test_ep, NULL,
						    (void *)req, ret);
}

static int call_5408(void *ret)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = { .number_ld = 1 };

	return cxlmi_cmd_fmapi_get_qos_bw_limit(test_ep, NULL, &req, ret);
}

static int call_5409(void *ret)
{
	uint8_t req[3] = { 1, 0, 50 };

	return cxlmi_cmd_fmapi_set_qos_bw_limit(test_ep, NULL,
						(void *)req, ret);
}

static int call_5500(void *ret)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {
		.ld_map_list_limit = 1,
	};

	return cxlmi_cmd_fmapi_get_multiheaded_info(test_ep, NULL, &req, ret);
}

static int call_5501(void *ret)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = { .num_heads = 1 };

	return cxlmi_cmd_fmapi_get_head_info(test_ep, NULL, &req, ret);
}

static int call_5601(void *ret)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {
		.region_cnt = 8,
	};

	return cxlmi_cmd_fmapi_get_host_dc_region_config(test_ep, NULL, &req, ret);
}

static int call_4800(void *ret)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = { .region_cnt = 8 };

	return cxlmi_cmd_memdev_get_dc_config(test_ep, NULL, &req, ret);
}

static int call_0100(void *ret)
{
	struct cxlmi_cmd_get_event_records_req req = { 0 };

	return cxlmi_cmd_get_event_records(test_ep, NULL, &req, ret, 1);
}

static int test_cmd_list_too_many(void)
{
	/* count at offset 0 unless noted */
	static const uint8_t ports[4 + 16] = { 200 };
	static const uint8_t ldalloc[4 + 16] = { 1, 0, 0, 200 };	/* 3h */
	static const uint8_t setalloc[4 + 16] = { 200 };
	static const uint8_t bw[2 + 1] = { 200 };
	static const uint8_t ldmap[8 + 1] = { 4, 2, 0, 0, 0, 200 };	/* 5h */
	static const uint8_t heads[4 + 9] = { 200 };
	static const uint8_t hostdc[sizeof(struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp)] =
		{ 0, 0, 8, 200 };					/* 3h */
	static const uint8_t memdc[sizeof(struct cxlmi_cmd_memdev_get_dc_config_rsp)] =
		{ 8, 200 };						/* 1h */
	static const uint8_t events[sizeof(struct cxlmi_cmd_get_event_records_rsp)] =
		{ [0x14] = 200 };
	static const struct {
		const char *name;
		uint8_t set, cmd;
		const uint8_t *pl;
		size_t size;
		int (*call)(void *ret);
	} cases[] = {
		{ "5101h", 0x51, 0x01, ports, sizeof(ports), call_5101 },
		{ "5401h", 0x54, 0x01, ldalloc, sizeof(ldalloc), call_5401 },
		{ "5402h", 0x54, 0x02, setalloc, sizeof(setalloc), call_5402 },
		{ "5406h", 0x54, 0x06, bw, sizeof(bw), call_5406 },
		{ "5407h", 0x54, 0x07, bw, sizeof(bw), call_5407 },
		{ "5408h", 0x54, 0x08, bw, sizeof(bw), call_5408 },
		{ "5409h", 0x54, 0x09, bw, sizeof(bw), call_5409 },
		{ "5500h", 0x55, 0x00, ldmap, sizeof(ldmap), call_5500 },
		{ "5501h", 0x55, 0x01, heads, sizeof(heads), call_5501 },
		{ "5601h", 0x56, 0x01, hostdc, sizeof(hostdc), call_5601 },
		{ "4800h", 0x48, 0x00, memdc, sizeof(memdc), call_4800 },
		{ "0100h", 0x01, 0x00, events, sizeof(events), call_0100 },
	};
	/*
	 * Room for what was asked of any of these, then a canary. The
	 * largest are the fixed eight regions of the DC configurations.
	 */
	enum { ROOM = sizeof(struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp) +
		      sizeof(struct cxlmi_cmd_memdev_get_dc_config_rsp),
	       CANARY = 64 };
	uint8_t *ret = malloc(ROOM + CANARY);
	size_t i, j;
	int bad = 0;

	ASSERT_EQ(!ret, 0, "no memory");
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		int rc;

		memset(ret, 0, ROOM);
		memset(ret + ROOM, 0x5a, CANARY);
		rc = list_too_many(cases[i].set, cases[i].cmd, cases[i].pl,
				   cases[i].size, cases[i].call, ret);
		if (rc != -EOVERFLOW) {
			fprintf(stderr, "\n    %s: rc %d for 200 entries where 1 was asked for, expected -EOVERFLOW\n",
				cases[i].name, rc);
			bad = 1;
		}
		for (j = 0; j < CANARY; j++) {
			if (ret[ROOM + j] != 0x5a) {
				fprintf(stderr, "\n    %s: wrote past the caller's buffer\n",
					cases[i].name);
				free(ret);
				return -1;
			}
		}
	}
	free(ret);

	return bad ? -1 : 0;
}

/*
 * Seven more commands return a list whose length the device reports: Get
 * Supported Logs and its Sub-List, Get Supported Features, Get Poison
 * List, Get Scan Media Results, Media Operations Discovery and the memory
 * device's Get Dynamic Capacity Extent List. Each asks for a few entries,
 * or has a fixed number of them, and the device claims many more, in a
 * response that fits what libcxlmi receives into. The command fails and
 * nothing is written past the room the caller was told to give @ret.
 */
static int call_0400(void *ret)
{
	return cxlmi_cmd_get_supported_logs(test_ep, NULL, ret,
					    MAX_SUPPORTED_LOGS);
}

static int call_0405(void *ret)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req req = {
		.max_supported_log_entries = 1,
	};

	return cxlmi_cmd_get_supported_logs_sublist(test_ep, NULL, &req, ret);
}

static int call_0500(void *ret)
{
	struct cxlmi_cmd_get_supported_features_req req = {
		.count = 8 + 0x30,	/* the header and one entry */
	};

	return cxlmi_cmd_get_supported_features(test_ep, NULL, &req, ret);
}

static int call_4300(void *ret)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {
		.get_poison_list_phy_addr_len = 1,
	};

	return cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret,
						MAX_POISON_RECORDS);
}

static int call_4305(void *ret)
{
	return cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret,
						       MAX_SCAN_MEDIA_RECORDS);
}

static int call_4402(void *ret)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req req = {
		.discovery_osa = { .num_ops = 1 },
	};

	return cxlmi_cmd_memdev_media_operations_discovery(test_ep, NULL, &req, ret);
}

static int call_4801(void *ret)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {
		.extent_count = 1
	};

	return cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, ret);
}

static int call_4801_none(void *ret)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {
		.extent_count = 0
	};

	return cxlmi_cmd_memdev_get_dc_extent_list(test_ep, NULL, &req, ret);
}

static int test_cmd_list_too_many_more(void)
{
	enum { CANARY = 64 };
	static const struct {
		const char *name;
		uint8_t set, cmd;
		size_t header, entry;	/* of the response */
		size_t room;		/* entries the caller gives room for */
		size_t count_at;	/* offset of the count */
		size_t count_size;	/* its width */
		int (*call)(void *ret);
	} cases[] = {
		{ "0400h", 0x04, 0x00, 8, 0x14, MAX_SUPPORTED_LOGS, 0, 2, call_0400 },
		{ "0405h", 0x04, 0x05, 8, 0x14, 1, 0, 1, call_0405 },
		{ "0500h", 0x05, 0x00, 8, 0x30, 1, 0, 2, call_0500 },
		{ "4300h", 0x43, 0x00, 0x20, 0x10, MAX_POISON_RECORDS, 0x0a, 2, call_4300 },
		{ "4305h", 0x43, 0x05, 0x20, 0x10, MAX_SCAN_MEDIA_RECORDS, 0x12, 2, call_4305 },
		{ "4402h", 0x44, 0x02, 0x0c, 0x02, 1, 0x0a, 2, call_4402 },
		{ "4801h", 0x48, 0x01, 0x10, 0x28, 1, 0, 4, call_4801 },
		{ "4801h for none", 0x48, 0x01, 0x10, 0x28, 0, 0, 4, call_4801_none },
	};
	size_t i, j;
	int bad = 0;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		size_t room = cases[i].header + cases[i].room * cases[i].entry;
		uint32_t claim = cases[i].count_size == 1 ? 200 : 1000;
		uint8_t *pl = calloc(1, room), *ret = malloc(room + CANARY);
		int rc;

		if (!pl || !ret) {
			free(pl);
			free(ret);
			fprintf(stderr, "\n    no memory\n");
			return -1;
		}
		/* little-endian, as wide as the field */
		for (j = 0; j < cases[i].count_size; j++)
			pl[cases[i].count_at + j] = (uint8_t)(claim >> (8 * j));
		memset(ret, 0, room);
		memset(ret + room, 0x5a, CANARY);

		rc = list_too_many(cases[i].set, cases[i].cmd, pl, room,
				   cases[i].call, ret);
		free(pl);
		if (rc != -EOVERFLOW) {
			fprintf(stderr, "\n    %s: rc %d for %u entries where %zu fit, expected -EOVERFLOW\n",
				cases[i].name, rc, claim, cases[i].room);
			bad = 1;
		}
		for (j = 0; j < CANARY; j++) {
			if (ret[room + j] != 0x5a) {
				fprintf(stderr, "\n    %s: wrote past the caller's buffer\n",
					cases[i].name);
				free(ret);
				return -1;
			}
		}
		/* and the count the caller sees is none */
		for (j = 0; j < cases[i].count_size; j++) {
			if (ret[cases[i].count_at + j]) {
				fprintf(stderr, "\n    %s: a count is reported\n",
					cases[i].name);
				free(ret);
				return -1;
			}
		}
		free(ret);
	}

	return bad ? -1 : 0;
}

static int room_0100(void *ret, size_t room)
{
	struct cxlmi_cmd_get_event_records_req req = { 0 };

	return cxlmi_cmd_get_event_records(test_ep, NULL, &req, ret, room);
}

static int room_0400(void *ret, size_t room)
{
	return cxlmi_cmd_get_supported_logs(test_ep, NULL, ret, room);
}

static int room_4300(void *ret, size_t room)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {
		.get_poison_list_phy_addr_len = 0x1000,
	};

	return cxlmi_cmd_memdev_get_poison_list(test_ep, NULL, &req, ret,
						room);
}

static int room_4305(void *ret, size_t room)
{
	return cxlmi_cmd_memdev_get_scan_media_results(test_ep, NULL, ret,
						       room);
}

/*
 * Lists the request cannot limit: the device returns what fits in its
 * output payload, and the caller says how many entries @ret has room for.
 * A list that fits is returned whole, past the library's suggested
 * number; one longer than the room fails with -EOVERFLOW, and nothing is
 * written past the room; room for more than a message carries is taken
 * as what it carries.
 */
static int test_cmd_list_capacity(void)
{
	enum { CANARY = 64 };
	static const struct {
		const char *name;
		uint8_t set, cmd;
		size_t header, entry;	/* of the response */
		size_t count_at;	/* offset of the 2-byte count */
		size_t dflt;		/* the room these tests give */
		int (*call)(void *ret, size_t room);
	} cases[] = {
		{ "0100h", 0x01, 0x00, 0x20, 0x80, 0x14,
		  MAX_SUPPORTED_EVENT_RECORDS, room_0100 },
		{ "0400h", 0x04, 0x00, 0x08, 0x14, 0x00,
		  MAX_SUPPORTED_LOGS, room_0400 },
		{ "4300h", 0x43, 0x00, 0x20, 0x10, 0x0a,
		  MAX_POISON_RECORDS, room_4300 },
		{ "4305h", 0x43, 0x05, 0x20, 0x10, 0x12,
		  MAX_SCAN_MEDIA_RECORDS, room_4305 },
	};
	size_t i, j, t;
	int bad = 0;

	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		const size_t d = cases[i].dflt;
		const struct {
			size_t held, room;
			int rc;
		} tries[] = {
			{ d + 1, d + 1, 0 },
			{ d + 1, SIZE_MAX, 0 },
			{ 3, 2, -EOVERFLOW },
			{ 1, 0, -EOVERFLOW },
			{ 0, 0, 0 },
		};

		for (t = 0; t < ARRAY_SIZE(tries); t++) {
			size_t held = tries[t].held;
			size_t len = cases[i].header + held * cases[i].entry;
			size_t room = tries[t].room < held ? tries[t].room : held;
			size_t size = cases[i].header + room * cases[i].entry;
			uint8_t *pl = calloc(1, len), *ret = malloc(size + CANARY);
			uint16_t count;
			int rc;

			if (!pl || !ret) {
				free(pl);
				free(ret);
				fprintf(stderr, "\n    no memory\n");
				return -1;
			}
			pl[cases[i].count_at] = (uint8_t)held;
			pl[cases[i].count_at + 1] = (uint8_t)(held >> 8);
			for (j = 0; j < held; j++)
				pl[cases[i].header + j * cases[i].entry] =
					(uint8_t)(0x40 + j);
			memset(ret, 0, size);
			memset(ret + size, 0x5a, CANARY);

			if (setup()) {
				free(pl);
				free(ret);
				return -1;
			}
			cxlmi_mock_set_response(test_ep, cases[i].set,
						cases[i].cmd, CXLMI_RET_SUCCESS,
						pl, len);
			rc = cases[i].call(ret, tries[t].room);
			teardown();
			free(pl);

			if (rc != tries[t].rc) {
				fprintf(stderr, "\n    %s: rc %d for %zu entries, room for %zu, expected %d\n",
					cases[i].name, rc, held,
					tries[t].room, tries[t].rc);
				bad = 1;
			}
			for (j = 0; j < CANARY; j++) {
				if (ret[size + j] != 0x5a) {
					fprintf(stderr, "\n    %s: wrote past room for %zu entries\n",
						cases[i].name, tries[t].room);
					free(ret);
					return -1;
				}
			}
			/* in host order, at the offset it has on the wire */
			memcpy(&count, ret + cases[i].count_at, sizeof(count));
			if (rc == 0 && count != held) {
				fprintf(stderr, "\n    %s: %u entries returned of %zu\n",
					cases[i].name, count, held);
				bad = 1;
			}
			for (j = 0; rc == 0 && j < held; j++) {
				if (ret[cases[i].header + j * cases[i].entry] !=
				    (uint8_t)(0x40 + j)) {
					fprintf(stderr, "\n    %s: entry %zu is not the device's\n",
						cases[i].name, j);
					bad = 1;
					break;
				}
			}
			free(ret);
		}
	}

	return bad ? -1 : 0;
}

/* ============================================================
 * Mock Wire Format Tests
 * ============================================================ */

/* Identify, answered with len bytes of payload */
static int identify_with(bool strict, size_t len)
{
	uint8_t payload[sizeof(struct cxlmi_cmd_identify_rsp) + 8];
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	memset(payload, 0x5a, sizeof(payload));
	if (setup())
		return -100;
	cxlmi_mock_set_strict(test_ep, strict);
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				payload, len);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();
	return rc;
}

/*
 * Identify has a fixed-length response. Strict, a shorter one fails it, as
 * over MCTP, and a longer one is taken, its tail fields appended by a later
 * revision (CXL r4.0 Section 8.2.10); not strict, it is cut off or
 * zero-filled.
 */
static int test_mock_strict_fixed_length(void)
{
	size_t full = sizeof(struct cxlmi_cmd_identify_rsp);
	int rc;

	rc = identify_with(false, 10);
	ASSERT_EQ(rc, 0, "short, not strict: zero-filled");
	rc = identify_with(false, full + 4);
	ASSERT_EQ(rc, 0, "long, not strict: cut off");

	rc = identify_with(true, full);
	ASSERT_EQ(rc, 0, "strict, of the right length");
	rc = identify_with(true, 10);
	ASSERT_EQ(rc, -EPROTO, "strict, short");
	rc = identify_with(true, full + 4);
	ASSERT_EQ(rc, 0, "strict, long: appended fields ignored");
	rc = identify_with(true, 0);
	ASSERT_EQ(rc, -EPROTO, "strict, no payload");
	return 0;
}

/* Get Supported Logs, answered with len bytes of a one-entry payload */
static int supported_logs_with(bool strict, size_t len,
			       uint16_t *count, uint32_t *log_size)
{
	struct cxlmi_cmd_get_supported_logs_rsp *pl, *ret;
	size_t sz = sizeof(*pl) + sizeof(pl->entries[0]);
	int rc = -100;

	pl = calloc(1, sz);
	ret = calloc(1, sizeof(*ret) +
		     MAX_SUPPORTED_LOGS * sizeof(ret->entries[0]));
	if (!pl || !ret || setup())
		goto out;
	pl->num_supported_log_entries = 1;
	pl->entries[0].log_size = 0x40;
	cxlmi_mock_set_strict(test_ep, strict);
	cxlmi_mock_set_response(test_ep, 0x04, 0x00, CXLMI_RET_SUCCESS, pl,
				len);
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, ret,
					  MAX_SUPPORTED_LOGS);
	*count = ret->num_supported_log_entries;
	/* an entry the call returned, if it returned one */
	*log_size = *count ? ret->entries[0].log_size : 0;
	teardown();
out:
	free(pl);
	free(ret);
	return rc;
}

/*
 * Get Supported Logs has a variable-length response, at least its 8 byte
 * header. Strict, a shorter one fails the command; one at or above the
 * minimum is decoded. Not strict, the mock does not impose the minimum,
 * and the command itself refuses a reply without the entry its count
 * says.
 */
static int test_mock_strict_min_length(void)
{
	size_t hdr = sizeof(struct cxlmi_cmd_get_supported_logs_rsp);
	size_t full = hdr + sizeof(struct cxlmi_supported_log_entry);
	uint32_t log_size;
	uint16_t count;
	int rc;

	rc = supported_logs_with(false, 4, &count, &log_size);
	ASSERT_EQ(rc, -EPROTO, "under the minimum, not strict");
	ASSERT_EQ(count, 0, "under the minimum, not strict: entries");

	rc = supported_logs_with(false, full, &count, &log_size);
	ASSERT_EQ(rc, 0, "not strict, the whole payload");
	ASSERT_EQ(count, 1, "not strict: entries");

	rc = supported_logs_with(true, 4, &count, &log_size);
	ASSERT_EQ(rc, -EPROTO, "strict, under the minimum");

	rc = supported_logs_with(true, full, &count, &log_size);
	ASSERT_EQ(rc, 0, "strict, the whole payload");
	ASSERT_EQ(count, 1, "strict: entries");
	ASSERT_EQ(log_size, 0x40, "strict: the entry's log size");

	/*
	 * The header alone is enough for the transport, but not for the
	 * command: the count says 1
	 */
	rc = supported_logs_with(true, hdr, &count, &log_size);
	ASSERT_EQ(rc, -EPROTO, "strict, at the minimum");
	ASSERT_EQ(count, 0, "strict, at the minimum: entries");
	return 0;
}

/* Strict, a return code other than success is returned as such */
static int test_mock_strict_return_code(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_BUSY, NULL, 0);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_BUSY, "busy");
	return 0;
}

/*
 * Strict, a payload with room for none passes the MCTP length check: it is
 * fields appended to an empty output payload (CXL r4.0 Section 8.2.10).
 * Not strict, it fails: see test_mock_room_for_none_errno().
 */
static int test_mock_strict_room_for_none(void)
{
	struct cxlmi_cmd_set_timestamp_req ts = { .timestamp = 1 };
	uint8_t junk[8] = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_strict(test_ep, true), 0, "set strict");
	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS,
				junk, sizeof(junk));
	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &ts);
	ASSERT_EQ(rc, 0, "a payload with room for none");
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &ts);
	ASSERT_EQ(rc, 0, "no payload");
	teardown();

	ASSERT_EQ(cxlmi_mock_set_strict(NULL, true), -EINVAL, "no endpoint");
	return 0;
}

/* ============================================================
 * Longer Replies (CXL r4.0 Section 8.2.10)
 * ============================================================ */

/*
 * "Commands may evolve by defining new fields in the payload definitions
 * that were originally defined as Reserved or by appending new fields":
 * a reply longer than what the command knows is checked whole, as MCTP
 * receives it, and the command takes the fields it knows. The strict mock
 * sends a reply as MCTP would; the payload past the room is not written.
 */
static int strict_reply(uint8_t set, uint8_t cmd, void *pl, size_t len)
{
	if (setup())
		return -1;
	cxlmi_mock_set_strict(test_ep, true);
	return cxlmi_mock_set_response(test_ep, set, cmd, CXLMI_RET_SUCCESS,
				       pl, len);
}

/* Class A, a fixed layout: Identify (0001h), 12h bytes and more */
static int test_longer_reply_fixed(void)
{
	uint8_t pl[0x12 + 0x40];
	struct cxlmi_cmd_identify_rsp id;
	size_t i;
	int rc;

	for (i = 0; i < sizeof(pl); i++)
		pl[i] = i + 1;
	ASSERT_EQ(strict_reply(0x00, 0x01, pl, sizeof(pl)), 0, "setup");
	memset(&id, 0, sizeof(id));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();
	ASSERT_EQ(rc, 0, "a longer Identify");
	ASSERT_EQ(id.vendor_id, 0x0201, "Vendor ID");
	ASSERT_EQ(id.component_type, 0x12, "Component Type, at 11h");

	ASSERT_EQ(strict_reply(0x00, 0x01, pl, 0x11), 0, "setup");
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "shorter than 12h bytes");
	return 0;
}

/* Class A, no output payload: Set Timestamp (0301h) given one anyway */
static int test_longer_reply_no_output(void)
{
	struct cxlmi_cmd_set_timestamp_req ts = { .timestamp = 1 };
	uint8_t pl[0x20] = { 0xee };
	int rc;

	ASSERT_EQ(strict_reply(0x03, 0x01, pl, sizeof(pl)), 0, "setup");
	rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &ts);
	teardown();
	ASSERT_EQ(rc, 0, "a payload where none is defined");
	return 0;
}

/*
 * Class B, a count of entries: Get Physical Port State (5101h) of one
 * port, whose block is followed by appended bytes, is taken; a count of
 * more ports than asked for is still refused, carried or not
 */
static int test_longer_reply_list(void)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 1];
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req = (void *)reqbuf;
	uint8_t retbuf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
		       2 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret = (void *)retbuf;
	uint8_t pl[4 + 2 * 0x10 + 8] = { 0 };
	int rc;

	req->num_ports = 1;
	req->ports[0] = 7;
	pl[0] = 1;			/* Number of Ports */
	pl[4] = 7;			/* Port ID */
	pl[4 + 0x0b] = 0x04;		/* LTSSM State: L0 */
	memset(&pl[4 + 0x10], 0xee, sizeof(pl) - 4 - 0x10);
	ASSERT_EQ(strict_reply(0x51, 0x01, pl, sizeof(pl)), 0, "setup");
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();
	ASSERT_EQ(rc, 0, "a port, then appended bytes");
	ASSERT_EQ(ret->num_ports, 1, "Number of Ports");
	ASSERT_EQ(ret->ports[0].port_id, 7, "Port ID");
	ASSERT_EQ(ret->ports[0].ltssm_state, 0x04, "LTSSM State");

	pl[0] = 2;
	ASSERT_EQ(strict_reply(0x51, 0x01, pl, sizeof(pl)), 0, "setup");
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();
	ASSERT_EQ(rc, -EOVERFLOW, "two ports, one asked for");
	return 0;
}

/*
 * Get Physical Port State's reply has its own count, "Number of port
 * information blocks returned" (CXL r4.0 Table 7-20), apart from the
 * number requested (Table 7-19): a reply of fewer blocks than requested,
 * that holds every block it counts, is taken, over the strict mock as
 * over MCTP, with that many blocks.
 */
static int test_response_fmapi_port_state_fewer_blocks(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 2];
	uint8_t pl[4 + 0x10] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			2 * sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req = (void *)req_buf;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret = (void *)ret_buf;
	int rc;

	req->num_ports = 2;
	req->ports[0] = 7;
	req->ports[1] = 9;
	pl[0] = 1;		/* Number of Ports */
	pl[4] = 7;		/* Port ID */
	pl[4 + 0x0b] = 0x04;	/* LTSSM State: L0 */
	memset(ret_buf, 0xff, sizeof(ret_buf));

	ASSERT_EQ(strict_reply(0x51, 0x01, pl, sizeof(pl)), 0, "setup");
	rc = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "one block of the two asked for");
	ASSERT_EQ(ret->num_ports, 1, "Number of Ports");
	ASSERT_EQ(ret->ports[0].port_id, 7, "Port ID");
	ASSERT_EQ(ret->ports[0].ltssm_state, 0x04, "LTSSM State");
	return 0;
}

/*
 * The reserved bytes of what Identify Switch Device (5100h) and Get
 * Physical Port State (5101h) return are 0, whatever the caller's buffer
 * held: the commands set every byte of the blocks they return.
 */
static int test_response_fmapi_switch_reserved_zeroed(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + 1];
	uint8_t pl[4 + 0x10] = {0}, id_pl[0x49] = {0};
	uint8_t ret_buf[sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
			sizeof(struct cxlmi_cmd_fmapi_port_state_info_block)];
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req = (void *)req_buf;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret = (void *)ret_buf;
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp id;
	int rc_id, rc_ps;

	req->num_ports = 1;
	req->ports[0] = 7;
	pl[0] = 1;		/* Number of Ports */
	pl[4] = 7;		/* Port ID */
	pl[4 + 0x03] = 0xa5;	/* Reserved */
	id_pl[0x01] = 0xa5;	/* Reserved */
	memset(ret_buf, 0xff, sizeof(ret_buf));
	memset(&id, 0xff, sizeof(id));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x51, 0x00, CXLMI_RET_SUCCESS,
				id_pl, sizeof(id_pl));
	rc_id = cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL, &id);
	cxlmi_mock_set_response(test_ep, 0x51, 0x01, CXLMI_RET_SUCCESS,
				pl, sizeof(pl));
	rc_ps = cxlmi_cmd_fmapi_get_phys_port_state(test_ep, NULL, req, ret);
	teardown();

	ASSERT_EQ(rc_id, CXLMI_RET_SUCCESS, "5100h failed");
	ASSERT_EQ(id.rsv1, 0, "5100h Reserved byte at 01h");
	ASSERT_EQ(rc_ps, CXLMI_RET_SUCCESS, "5101h failed");
	ASSERT_EQ(ret->ports[0].rsv1, 0, "5101h Reserved byte at 03h");
	return 0;
}

/*
 * Class B, fewer entries than the room holds, then appended bytes that
 * still fit in it: Get Supported Logs (0400h) of one log, its buffer room
 * for MAX_SUPPORTED_LOGS. The bytes after the counted entry reach
 * the command, which takes the entry it counts and ignores the rest.
 */
static int test_longer_reply_list_within_room(void)
{
	static union {
		struct cxlmi_cmd_get_supported_logs_rsp rsp;
		uint8_t buf[sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
			    MAX_SUPPORTED_LOGS *
			    sizeof(struct cxlmi_supported_log_entry)];
	} ret;
	uint8_t pl[8 + 0x14 + 8];
	int rc;

	memset(pl, 0, sizeof(pl));
	pl[0] = 1;				/* Number of Log Entries */
	memset(&pl[8], 0xaa, 16);		/* Log Identifier */
	pl[8 + 16] = 0x40;			/* Log Size */
	memset(&pl[8 + 0x14], 0xee, 8);		/* appended */
	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(strict_reply(0x04, 0x00, pl, sizeof(pl)), 0, "setup");
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, &ret.rsp,
					  MAX_SUPPORTED_LOGS);
	teardown();
	ASSERT_EQ(rc, 0, "a log, then appended bytes within the room");
	ASSERT_EQ(ret.rsp.num_supported_log_entries, 1, "one log");
	ASSERT_EQ(ret.rsp.entries[0].log_size, 0x40, "its Log Size");
	return 0;
}

/*
 * Class C, a length the request gives: Get Log (0401h) and Get LSA (4102h)
 * return the Length asked for; bytes after it are appended fields, not
 * data, and are not written. Fewer than Length are refused.
 */
static int test_longer_reply_requested_length(void)
{
	struct cxlmi_cmd_get_log_req log = { .length = 0x20 };
	struct cxlmi_cmd_memdev_get_lsa_req lsa = { .length = 0x20 };
	uint8_t pl[0x20 + 0x10], ret[0x40];
	size_t i;
	int rc, c;

	for (i = 0; i < sizeof(pl); i++)
		pl[i] = i;
	for (c = 0; c < 2; c++) {
		uint8_t set = c ? 0x41 : 0x04, cmd = c ? 0x02 : 0x01;

		memset(ret, 0x5a, sizeof(ret));
		ASSERT_EQ(strict_reply(set, cmd, pl, sizeof(pl)), 0, "setup");
		rc = c ? cxlmi_cmd_memdev_get_lsa(test_ep, NULL, &lsa, ret) :
			cxlmi_cmd_get_log(test_ep, NULL, &log, ret);
		teardown();
		ASSERT_EQ(rc, 0, "Length bytes, then appended bytes");
		ASSERT_EQ(ret[0x1f], 0x1f, "the last byte asked for");
		ASSERT_EQ(ret[0x20], 0x5a, "wrote past Length");

		ASSERT_EQ(strict_reply(set, cmd, pl, 0x1f), 0, "setup");
		rc = c ? cxlmi_cmd_memdev_get_lsa(test_ep, NULL, &lsa, ret) :
			cxlmi_cmd_get_log(test_ep, NULL, &log, ret);
		teardown();
		ASSERT_EQ(rc, -EPROTO, "fewer bytes than Length");
	}
	return 0;
}

/*
 * A Length or Count is asked for in a response of the header and that many
 * bytes: Get Log (0401h), of raw data and of the CEL, Get LSA (4102h) and
 * Get Supported Features (0500h) send the largest a response can carry,
 * CCI_PAYLOAD_MAX with the 8-byte header of 0500h, and refuse one byte
 * more, or a value that would wrap the size, before sending.
 */
static int test_requested_length_limit(void)
{
	static const uint32_t over[] = { 1, UINT32_MAX - CCI_PAYLOAD_MAX };
	uint8_t *pl, *ret;
	unsigned int sent;
	size_t i;
	int rc, c;

	pl = calloc(1, CCI_PAYLOAD_MAX);
	/* a byte more than the largest, should one byte more be sent */
	ret = malloc(CCI_PAYLOAD_MAX + 1);
	if (!pl || !ret) {
		free(pl);
		free(ret);
		ASSERT_TRUE(0, "allocation failed");
	}
	for (c = 0; c < 4; c++) {
		struct cxlmi_cmd_get_log_req log = { .length = CCI_PAYLOAD_MAX };
		struct cxlmi_cmd_memdev_get_lsa_req lsa = { .length = CCI_PAYLOAD_MAX };
		struct cxlmi_cmd_get_supported_features_req sf = {
			.count = CCI_PAYLOAD_MAX - 8,
		};
		uint8_t set = c == 2 ? 0x41 : c == 3 ? 0x05 : 0x04;
		uint8_t cmd = c == 2 ? 0x02 : c == 3 ? 0x00 : 0x01;

		for (i = 0; i <= ARRAY_SIZE(over); i++) {
			if (setup()) {
				free(pl);
				free(ret);
				ASSERT_TRUE(0, "setup failed");
			}
			/* Length bytes; of 0500h the header alone, no entry */
			cxlmi_mock_set_response(test_ep, set, cmd,
						CXLMI_RET_SUCCESS, pl,
						c == 3 ? 8 : CCI_PAYLOAD_MAX);
			if (i) {
				log.length = CCI_PAYLOAD_MAX + over[i - 1];
				lsa.length = log.length;
				sf.count = log.length - 8;
			}
			rc = c == 0 ? cxlmi_cmd_get_log(test_ep, NULL, &log, ret) :
			     c == 1 ? cxlmi_cmd_get_log_cel(test_ep, NULL, &log,
							    (void *)ret) :
			     c == 2 ? cxlmi_cmd_memdev_get_lsa(test_ep, NULL,
							       &lsa, ret) :
				      cxlmi_cmd_get_supported_features(test_ep,
						NULL, &sf, (void *)ret);
			cxlmi_mock_get_stats(test_ep, &sent, NULL);
			teardown();
			if (rc != (i ? -EINVAL : 0) || sent != (i ? 0 : 1)) {
				fprintf(stderr,
					"\n    ASSERT FAILED: %02x%02xh, %u more than the largest: rc %d, %u sent\n",
					set, cmd, i ? over[i - 1] : 0, rc, sent);
				free(pl);
				free(ret);
				return 1;
			}
		}
	}
	free(pl);
	free(ret);
	return 0;
}

/*
 * Class C: Get Feature (0501h) returns Count bytes, or fewer at the end of
 * the Feature; and Read CDAT (0702h) Number of Bytes. Bytes after those
 * are not data, and are not written.
 */
static int test_longer_reply_data(void)
{
	struct cxlmi_cmd_get_feature_req freq = { .count = 0x20 };
	FEATURE_RET(fret, 0x20);
	struct cxlmi_cmd_read_cdat_req creq = { .num_bytes = 0x40 };
	READ_CDAT_RET(cret);
	uint8_t pl[0x10 + 0x40 + 0x10];
	int rc;

	memset(pl, 0xaa, sizeof(pl));
	ASSERT_EQ(strict_reply(0x05, 0x01, pl, 0x20 + 8), 0, "setup");
	rc = cxlmi_cmd_get_feature(test_ep, NULL, &freq, fret);
	teardown();
	ASSERT_EQ(rc, 0, "Get Feature, Count bytes and more");
	ASSERT_EQ(fret->feature_data[0x1f], 0xaa, "the last byte asked for");
	ASSERT_EQ(fret->feature_data[0x20], 0x5a, "wrote past Count");

	read_cdat_rsp(pl, 0x200, 0x40, 0x40 + 0x10);
	ASSERT_EQ(strict_reply(0x07, 0x02, pl, sizeof(pl)), 0, "setup");
	rc = cxlmi_cmd_read_cdat(test_ep, NULL, &creq, cret);
	teardown();
	ASSERT_EQ(rc, 0, "Read CDAT, Number of Bytes and more");
	ASSERT_TRUE(cret->num_bytes == 0x40, "Number of Bytes");
	ASSERT_EQ(cret->cdat_data[0x3f], 0x40, "the last byte returned");
	ASSERT_EQ(cret->cdat_data[0x40], 0x5a, "wrote past Number of Bytes");
	return 0;
}

/* ============================================================
 * Mock Handler Tests
 * ============================================================ */

/* what the test handler does, and what it saw */
static struct {
	struct cxlmi_mock_rsp answer;	/* copied into its answer */
	unsigned int calls;
	struct cxlmi_mock_req req;	/* the last request */
	struct cxlmi_tunnel_info ti;
	uint8_t payload[64];
	size_t rsp_size;
	void *priv;
} hd;

static void test_handler(struct cxlmi_endpoint *ep,
			 const struct cxlmi_mock_req *req,
			 struct cxlmi_mock_rsp *rsp, void *priv)
{
	(void)ep;
	hd.calls++;
	hd.req = *req;
	hd.rsp_size = rsp->size;
	hd.priv = priv;
	if (req->ti)
		hd.ti = *req->ti;
	if (req->payload && req->payload_size <= sizeof(hd.payload))
		memcpy(hd.payload, req->payload, req->payload_size);
	hd.answer.size = rsp->size;
	*rsp = hd.answer;
}

static int handler_setup(enum cxlmi_mock_action action)
{
	memset(&hd, 0, sizeof(hd));
	hd.answer.action = action;
	if (setup())
		return -1;
	return cxlmi_mock_set_handler(test_ep, test_handler, &hd);
}

/*
 * A reply payload longer than Message Payload Length[20:0] can give (CXL
 * r4.0 Table 7-16), past what any message holds: -EPROTO, nothing read
 */
static int test_mock_handler_reply_too_long(void)
{
	static const uint8_t pl[1];
	struct cxlmi_cmd_identify_rsp id;
	size_t sizes[] = { 0x200000, (size_t)-1 };
	size_t i;
	int rc;

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		ASSERT_EQ(handler_setup(CXLMI_MOCK_REPLY), 0, "setup failed");
		hd.answer.payload = pl;
		hd.answer.payload_size = sizes[i];
		rc = cxlmi_cmd_identify(test_ep, NULL, &id);
		teardown();
		ASSERT_EQ(rc, -EPROTO, "an impossibly long reply taken");
	}
	return 0;
}

/* PASS goes on to the queued responses, and the handler sees the request */
static int test_mock_handler_pass(void)
{
	struct cxlmi_cmd_identify_rsp rsp = { .vendor_id = 0x1234 }, id;
	struct cxlmi_cmd_set_timestamp_req ts = { .timestamp = 0x0102030405060708ULL };
	DEFINE_CXLMI_TUNNEL_SWITCH(sw, 5);
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(handler_setup(CXLMI_MOCK_PASS), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, 0, "identify");
	ASSERT_EQ(id.vendor_id, 0x1234, "the queued response");
	ASSERT_EQ(hd.calls, 1, "the handler was asked");
	ASSERT_TRUE(hd.priv == &hd, "priv");
	ASSERT_EQ(hd.req.size, sizeof(struct cxlmi_mock_req), "req size");
	/* the end of the last field: tail padding is not counted, as a
	 * field a later release appends there would be claimed by it */
	ASSERT_EQ(hd.rsp_size, offsetof(struct cxlmi_mock_rsp, delay_ms) +
		  sizeof(((struct cxlmi_mock_rsp *)0)->delay_ms), "rsp size");
	ASSERT_EQ(hd.req.command_set, 0x00, "command set");
	ASSERT_EQ(hd.req.command, 0x01, "command");
	ASSERT_EQ(hd.req.payload_size, 0, "no request payload");
	ASSERT_TRUE(hd.req.payload == NULL, "no request payload pointer");
	ASSERT_TRUE(hd.req.ti == NULL, "no tunnel");
	ASSERT_EQ(hd.req.rsp_room, sizeof(id), "room");
	ASSERT_EQ(hd.req.rsp_min, sizeof(id), "minimum");
	ASSERT_TRUE(hd.req.rsp_fixed, "identify is fixed length");
	ASSERT_EQ(hd.req.seq, 1, "first command");
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(returned, 1, "the queued response was used");

	/* a request payload, a tunnel, and no response payload */
	cxlmi_mock_set_response(test_ep, 0x03, 0x01, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_set_timestamp(test_ep, &sw, &ts);
	ASSERT_EQ(rc, 0, "set timestamp");
	ASSERT_EQ(hd.req.seq, 2, "second command");
	ASSERT_EQ(hd.req.command_set, 0x03, "command set");
	ASSERT_EQ(hd.req.payload_size, 8, "request payload");
	ASSERT_EQ(hd.payload[0], 0x08, "request payload, little-endian");
	ASSERT_EQ(hd.payload[7], 0x01, "request payload, last byte");
	ASSERT_TRUE(hd.req.ti != NULL, "a tunnel");
	ASSERT_TRUE(cxlmi_tunnel_equal(&hd.ti, &sw), "the tunnel, whole");
	ASSERT_EQ(hd.req.rsp_room, 0, "no room");
	ASSERT_TRUE(hd.req.rsp_fixed, "fixed, at none");

	/* a zeroed tunnel sends to the endpoint itself: the handler sees none */
	{
		struct cxlmi_tunnel_info none;

		memset(&none, 0, sizeof(none));
		cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
					&rsp, sizeof(rsp));
		rc = cxlmi_cmd_identify(test_ep, &none, &id);
		ASSERT_EQ(rc, 0, "identify, zeroed tunnel");
		ASSERT_TRUE(hd.req.ti == NULL, "a zeroed tunnel is none");
	}

	/* no handler: queued responses only */
	ASSERT_EQ(cxlmi_mock_set_handler(test_ep, NULL, NULL), 0, "unset");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, 0, "identify, no handler");
	ASSERT_EQ(hd.calls, 3, "the handler is not asked once unset");
	teardown();

	ASSERT_EQ(cxlmi_mock_set_handler(NULL, test_handler, NULL), -EINVAL,
		  "no endpoint");
	return 0;
}

/*
 * REPLY answers in place of the queued responses, which are left, and is
 * checked as an MCTP reply whether or not the endpoint is strict.
 */
static int test_mock_handler_reply(void)
{
	struct cxlmi_cmd_identify_rsp rsp = { .vendor_id = 0x1234 }, id;
	struct cxlmi_cmd_identify_rsp mine = { .vendor_id = 0xabcd };
	/* static, so that an ASSERT that returns early leaks nothing */
	static union {
		struct cxlmi_cmd_get_supported_logs_rsp rsp;
		uint8_t buf[sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
			    MAX_SUPPORTED_LOGS *
			    sizeof(((struct cxlmi_cmd_get_supported_logs_rsp *)0)->entries[0])];
	} logs_buf;
	struct cxlmi_cmd_get_supported_logs_rsp *logs = &logs_buf.rsp;
	struct cxlmi_tunnel_info last;
	DEFINE_CXLMI_TUNNEL_SWITCH(sw, 5);
	uint8_t set = 0, cmd = 0, pl[8];
	size_t pl_size = sizeof(pl);
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(handler_setup(CXLMI_MOCK_REPLY), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	hd.answer.payload = &mine;
	hd.answer.payload_size = sizeof(mine);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, 0, "identify");
	ASSERT_EQ(id.vendor_id, 0xabcd, "the handler's reply");
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(returned, 0, "the queued response is left");

	/* a request the handler answers is recorded, with its tunnel */
	rc = cxlmi_cmd_identify(test_ep, &sw, &id);
	ASSERT_EQ(rc, 0, "identify, tunnelled");
	ASSERT_EQ(cxlmi_mock_get_last_command(test_ep, &set, &cmd, pl, &pl_size),
		  0, "last command");
	ASSERT_EQ(set << 8 | cmd, 0x0001, "the handler's request is recorded");
	ASSERT_EQ(cxlmi_mock_get_last_tunnel(test_ep, &last), 0, "last tunnel");
	ASSERT_TRUE(cxlmi_tunnel_equal(&last, &sw), "and its tunnel");

	/* a fixed-length reply shorter than its length */
	hd.answer.payload_size = 10;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EPROTO, "short fixed-length reply");

	/*
	 * one longer than the room: fields appended by a later revision
	 * (CXL r4.0 Section 8.2.10), received whole, checked, and cut off
	 */
	{
		static uint8_t longer[sizeof(mine) + 4096];

		memcpy(longer, &mine, sizeof(mine));
		memset(longer + sizeof(mine), 0xee, sizeof(longer) - sizeof(mine));
		hd.answer.payload = longer;
		hd.answer.payload_size = sizeof(longer);
		memset(&id, 0, sizeof(id));
		rc = cxlmi_cmd_identify(test_ep, NULL, &id);
		ASSERT_EQ(rc, 0, "longer fixed-length reply");
		ASSERT_EQ(id.vendor_id, 0xabcd, "the handler's longer reply");
		hd.answer.payload = &mine;
	}

	/* a reply under the minimum */
	hd.answer.payload_size = 4;
	rc = cxlmi_cmd_get_supported_logs(test_ep, NULL, logs,
					  MAX_SUPPORTED_LOGS);
	ASSERT_EQ(rc, -EPROTO, "reply under the minimum");

	/* a return code, and Background Operation Started */
	hd.answer.payload = NULL;
	hd.answer.payload_size = 0;
	hd.answer.rc = CXLMI_RET_BUSY;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_BUSY, "busy");
	hd.answer.rc = CXLMI_RET_BACKGROUND;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_BACKGROUND, "background");

	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(sent, 7, "sent");
	ASSERT_EQ(returned, 0, "the queued response is still left");

	/* passed on, the queued response is used */
	hd.answer.action = CXLMI_MOCK_PASS;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, 0, "identify, passed on");
	ASSERT_EQ(id.vendor_id, 0x1234, "the queued response");
	teardown();
	return 0;
}

/* LOST: -ETIMEDOUT, or the negated errno the handler gives */
static int test_mock_handler_lost(void)
{
	struct cxlmi_cmd_identify_rsp rsp = { 0 }, id;
	unsigned int sent, returned;
	int rc;

	ASSERT_EQ(handler_setup(CXLMI_MOCK_LOST), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -ETIMEDOUT, "lost");

	hd.answer.err = EHOSTUNREACH;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EHOSTUNREACH, "lost, with an errno");

	/* the largest errno value is 4095; past it, it is not an errno */
	hd.answer.err = 4095;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -4095, "lost, with errno 4095");
	hd.answer.err = 4096;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EINVAL, "lost, with 4096");
	/* the errno, not the value the command fails with: not -EIO */
	hd.answer.err = -EIO;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EINVAL, "lost, with -EIO");

	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(returned, 0, "the queued response is left");
	teardown();
	return 0;
}

/* BAD, the way the loopback test's responder spoils its replies */
static int test_mock_handler_bad(void)
{
	struct cxlmi_cmd_identify_rsp id_pl = { .serial_num = 42 }, id;
	struct cxlmi_cmd_get_response_msg_limit_rsp limit;
	struct cxlmi_cmd_get_timestamp_rsp ts;
	struct cxlmi_cmd_set_timestamp_req set_ts = { .timestamp = 1 };
	struct cxlmi_cmd_set_response_msg_limit_req set_limit = { .limit = 12 };
	struct cxlmi_cmd_set_response_msg_limit_rsp new_limit;
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp sw;
	static uint8_t big[128];
	static const struct {
		const char *what;
		int bad;
		int cmd;
	} cases[] = {
		{ "wrong tag", CXLMI_MOCK_BAD_TAG, 0 },
		{ "payload length field too large", CXLMI_MOCK_BAD_LENGTH, 1 },
		{ "not a response", CXLMI_MOCK_BAD_CATEGORY, 2 },
		{ "reply to another command", CXLMI_MOCK_BAD_OPCODE, 3 },
		{ "truncated payload", CXLMI_MOCK_BAD_TRUNCATED, 4 },
	};
	unsigned int i;
	int rc = 0;

	ASSERT_EQ(handler_setup(CXLMI_MOCK_BAD), 0, "setup failed");
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		hd.answer.bad = cases[i].bad;
		hd.answer.payload = big;
		switch (cases[i].cmd) {
		case 0:
			hd.answer.payload_size = sizeof(limit);
			rc = cxlmi_cmd_get_response_msg_limit(test_ep, NULL,
							      &limit);
			break;
		case 1:
			hd.answer.payload_size = sizeof(ts);
			rc = cxlmi_cmd_get_timestamp(test_ep, NULL, &ts);
			break;
		case 2:
			hd.answer.payload_size = 0;
			rc = cxlmi_cmd_set_timestamp(test_ep, NULL, &set_ts);
			break;
		case 3:
			hd.answer.payload_size = sizeof(new_limit);
			rc = cxlmi_cmd_set_response_msg_limit(test_ep, NULL,
							      &set_limit,
							      &new_limit);
			break;
		case 4:
			hd.answer.payload_size = sizeof(sw);
			rc = cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL,
								&sw);
			break;
		}
		if (rc != -EPROTO) {
			fprintf(stderr, "\n    ASSERT FAILED: %s: %d\n",
				cases[i].what, rc);
			return 1;
		}
	}

	/* the tag, category and command are checked before the return code */
	hd.answer.bad = CXLMI_MOCK_BAD_TAG;
	hd.answer.rc = CXLMI_RET_BUSY;
	hd.answer.payload_size = 0;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EPROTO, "wrong tag, busy");
	/*
	 * and so is the length: the Message Payload is as long as the
	 * Message Payload Length says, whatever the Return Code (CXL r4.0
	 * Table 7-16)
	 */
	hd.answer.bad = CXLMI_MOCK_BAD_LENGTH;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EPROTO, "bad length, busy");
	hd.answer.bad = CXLMI_MOCK_BAD_TRUNCATED;
	hd.answer.payload = big;
	hd.answer.payload_size = 4;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EPROTO, "truncated payload, busy");
	/* a Busy reply that is framed right is Busy */
	hd.answer.action = CXLMI_MOCK_REPLY;
	hd.answer.payload_size = 0;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_BUSY, "busy");

	/* the endpoint is still good for a well-behaved reply */
	hd.answer.action = CXLMI_MOCK_REPLY;
	hd.answer.rc = 0;
	hd.answer.payload = &id_pl;
	hd.answer.payload_size = sizeof(id_pl);
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, 0, "identify afterwards");
	ASSERT_EQ(id.serial_num, 42, "identify afterwards: serial");
	teardown();
	return 0;
}

/* an action or a BAD kind not known is -1, EINVAL */
static int test_mock_handler_unknown(void)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	ASSERT_EQ(handler_setup((enum cxlmi_mock_action)42), 0,
		  "setup failed");
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EINVAL, "unknown action");

	hd.answer.action = CXLMI_MOCK_BAD;
	hd.answer.bad = CXLMI_MOCK_BAD_TRUNCATED + 1;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, -EINVAL, "unknown bad kind");
	teardown();
	return 0;
}

static long ms_since(const struct timespec *t0)
{
	struct timespec t1;

	clock_gettime(CLOCK_MONOTONIC, &t1);
	return (t1.tv_sec - t0->tv_sec) * 1000 +
	       (t1.tv_nsec - t0->tv_nsec) / 1000000;
}

/* identify through the test handler; the time it took in *ms */
static int timed_identify(struct cxlmi_cmd_identify_rsp *id, long *ms)
{
	struct timespec t0;
	int rc;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	rc = cxlmi_cmd_identify(test_ep, NULL, id);
	*ms = ms_since(&t0);
	return rc;
}

/* A delay under the endpoint's timeout is waited out, and answered */
static int test_mock_handler_delay(void)
{
	struct cxlmi_cmd_identify_rsp rsp = { .vendor_id = 0x1234 }, id;
	struct cxlmi_cmd_identify_rsp mine = { .vendor_id = 0xabcd };
	long ms;
	int rc;

	ASSERT_EQ(handler_setup(CXLMI_MOCK_REPLY), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_set_timeout(test_ep, 1000), 0, "timeout");
	hd.answer.payload = &mine;
	hd.answer.payload_size = sizeof(mine);
	hd.answer.delay_ms = 60;
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, 0, "a reply, delayed");
	ASSERT_EQ(id.vendor_id, 0xabcd, "the handler's reply");
	ASSERT_TRUE(ms >= 55 && ms < 900, "waited for the delay");

	/* passed on, the queued response is delayed */
	hd.answer.action = CXLMI_MOCK_PASS;
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, 0, "passed on, delayed");
	ASSERT_EQ(id.vendor_id, 0x1234, "the queued response");
	ASSERT_TRUE(ms >= 55 && ms < 900, "passed on: waited for the delay");

	/* lost, with an errno, after the delay */
	hd.answer.action = CXLMI_MOCK_LOST;
	hd.answer.err = ECONNRESET;
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, -ECONNRESET, "lost, delayed");
	ASSERT_TRUE(ms >= 55 && ms < 900, "lost: waited for the delay");

	/* no timeout: the delay is waited out whatever it is */
	ASSERT_EQ(cxlmi_endpoint_set_timeout(test_ep, 0), 0, "no timeout");
	hd.answer.action = CXLMI_MOCK_REPLY;
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, 0, "no timeout: a reply");
	ASSERT_TRUE(ms >= 55, "no timeout: waited for the delay");
	teardown();
	return 0;
}

/*
 * A delay at or over the endpoint's timeout is cut short at the timeout,
 * and the command fails as if the reply never came.
 */
static int test_mock_handler_delay_timeout(void)
{
	struct cxlmi_cmd_identify_rsp rsp = { .vendor_id = 0x1234 }, id;
	struct cxlmi_cmd_identify_rsp mine = { .vendor_id = 0xabcd };
	unsigned int sent, returned;
	long ms;
	int rc;

	ASSERT_EQ(handler_setup(CXLMI_MOCK_REPLY), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_set_timeout(test_ep, 100), 0, "timeout");
	hd.answer.payload = &mine;
	hd.answer.payload_size = sizeof(mine);
	hd.answer.delay_ms = 3000;
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, -ETIMEDOUT, "too late");
	ASSERT_TRUE(ms >= 95 && ms < 1500, "gave up at the timeout");

	hd.answer.delay_ms = 100;
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, -ETIMEDOUT, "at the timeout");

	/* a queued response passed on to is used up all the same */
	hd.answer.action = CXLMI_MOCK_PASS;
	hd.answer.delay_ms = 3000;
	cxlmi_mock_set_response(test_ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
				&rsp, sizeof(rsp));
	rc = timed_identify(&id, &ms);
	ASSERT_EQ(rc, -ETIMEDOUT, "passed on, too late");
	ASSERT_TRUE(ms >= 95 && ms < 1500, "passed on: gave up at the timeout");
	cxlmi_mock_get_stats(test_ep, &sent, &returned);
	ASSERT_EQ(returned, 1, "the queued response is used up");

	hd.answer.delay_ms = 0;
	rc = cxlmi_cmd_identify(test_ep, NULL, &id);
	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "nothing left queued");
	teardown();
	return 0;
}

/*
 * A command's result is the value it returns: errno is not consulted.
 * Before each command errno is set to a value that a library which read
 * it, or returned -1 for any failure, would return or be taken to return
 * instead. Nothing is said of errno after the command. Run with a log at
 * @lvl to @log.
 */
static int errno_cases(FILE *log, int lvl, const char *logname)
{
	struct cxlmi_cmd_identify_rsp id_pl = { .vendor_id = 0x1234 }, id;
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp sw;
	struct cxlmi_tunnel_info bad_path = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_PORT, 256 });
	struct cxlmi_cmd_fmapi_get_ld_allocations_req ld_req = {
		.ld_allocation_list_limit = 2,
	};
	_Alignas(8) uint8_t ld_ret[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
				   2 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	/* Number of LDs 2, List Length 200, room for 2 entries */
	uint8_t ld_over[4 + 2 * 16] = { 2, 0, 0, 200 };
	/* List Length 2, one entry */
	uint8_t ld_short[4 + 16] = { 2, 0, 0, 2 };
	unsigned int calls;
	int bad = 0;

#define ERRNO_CASE(preset, call, want, what) do {			\
	int rc_;							\
									\
	errno = (preset);						\
	rc_ = (call);							\
	if (rc_ != (want)) {						\
		fprintf(stderr, "\n    %s, %s: got %d, expected %d "	\
			"(errno was %d)\n", logname, what, rc_, (want),	\
			(preset));					\
		bad = 1;						\
	}								\
} while (0)

	memset(&hd, 0, sizeof(hd));
	test_ctx = cxlmi_new_ctx(log, lvl);
	if (!test_ctx)
		return 1;
	test_ep = cxlmi_open_mock(test_ctx);
	if (!test_ep ||
	    cxlmi_mock_set_handler(test_ep, test_handler, &hd)) {
		teardown();
		return 1;
	}

	/* a path the library can't send: nothing is sent */
	hd.answer.action = CXLMI_MOCK_PASS;
	calls = hd.calls;
	ERRNO_CASE(EPROTO, cxlmi_cmd_identify(test_ep, &bad_path, &id),
		   -EINVAL, "bad tunnel path");
	if (hd.calls != calls) {
		fprintf(stderr, "\n    %s, bad tunnel path: sent\n", logname);
		bad = 1;
	}

	/* an FM-API command with FM-API disabled */
	cxlmi_endpoint_disable_fmapi(test_ep);
	ERRNO_CASE(EINVAL, cxlmi_cmd_fmapi_identify_sw_device(test_ep, NULL, &sw),
		   -EOPNOTSUPP, "FM-API off");
	cxlmi_endpoint_enable_fmapi(test_ep);

	/* a reply with another tag */
	hd.answer.action = CXLMI_MOCK_BAD;
	hd.answer.bad = CXLMI_MOCK_BAD_TAG;
	hd.answer.rc = CXLMI_RET_SUCCESS;
	hd.answer.payload = &id_pl;
	hd.answer.payload_size = sizeof(id_pl);
	ERRNO_CASE(ETIMEDOUT, cxlmi_cmd_identify(test_ep, NULL, &id),
		   -EPROTO, "malformed reply");

	/* no reply */
	hd.answer.action = CXLMI_MOCK_LOST;
	hd.answer.err = 0;
	ERRNO_CASE(EPROTO, cxlmi_cmd_identify(test_ep, NULL, &id),
		   -ETIMEDOUT, "lost");
	hd.answer.err = EHOSTUNREACH;
	ERRNO_CASE(ETIMEDOUT, cxlmi_cmd_identify(test_ep, NULL, &id),
		   -EHOSTUNREACH, "lost, with an errno");
	hd.answer.err = 0;

	/* 5401h listing more entries than were asked for, or fewer than it says */
	hd.answer.action = CXLMI_MOCK_REPLY;
	hd.answer.payload = ld_over;
	hd.answer.payload_size = sizeof(ld_over);
	ERRNO_CASE(EPROTO, cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL,
							     &ld_req,
							     (void *)ld_ret),
		   -EOVERFLOW, "5401h over-count");
	hd.answer.payload = ld_short;
	hd.answer.payload_size = sizeof(ld_short);
	ERRNO_CASE(EOVERFLOW, cxlmi_cmd_fmapi_get_ld_allocations(test_ep, NULL,
								 &ld_req,
								 (void *)ld_ret),
		   -EPROTO, "5401h short");

	/* a CXL return code, and success */
	hd.answer.rc = CXLMI_RET_RETRY;
	hd.answer.payload = NULL;
	hd.answer.payload_size = 0;
	ERRNO_CASE(EIO, cxlmi_cmd_identify(test_ep, NULL, &id),
		   CXLMI_RET_RETRY, "Retry Required");
	hd.answer.rc = CXLMI_RET_SUCCESS;
	hd.answer.payload = &id_pl;
	hd.answer.payload_size = sizeof(id_pl);
	ERRNO_CASE(EIO, cxlmi_cmd_identify(test_ep, NULL, &id), 0, "success");
	if (id.vendor_id != 0x1234) {
		fprintf(stderr, "\n    %s, success: not the reply\n", logname);
		bad = 1;
	}
#undef ERRNO_CASE

	teardown();
	return bad;
}

static int test_errno_not_consulted(void)
{
	return errno_cases(stderr, LOG_CRIT, "log at LOG_CRIT");
}

/*
 * The same, logging every step to a file whose every write fails (and sets
 * errno ENOSPC): the library's own logging changes nothing returned.
 */
static int test_errno_not_consulted_full_log(void)
{
	FILE *log = fopen("/dev/full", "w");
	int rc;

	ASSERT_TRUE(log != NULL, "/dev/full");
	setvbuf(log, NULL, _IONBF, 0);
	rc = errno_cases(log, LOG_DEBUG, "/dev/full at LOG_DEBUG");
	fclose(log);
	return rc;
}

/* ============================================================
 * Event Notifications (cxlmi_notify_*)
 * ============================================================ */

/* short, so that the tests of lost and late replies are quick */
#define NOTIFY_TIMEOUT_MS 100

/* what the mock endpoint's component does with 0104h, 0105h and 0100h */
static struct {
	uint16_t policy;		/* 0104h answers it; 0105h sets it */
	uint16_t rc_0104, rc_0105;	/* the replies' return codes */
	bool lost_0104, lost_0105;	/* no reply */
	unsigned int n_0104, n_0105;	/* how many it got */
	uint16_t last_0105;		/* the mask of the last 0105h */
	/* send a 0106h on type 08h before the reply to 0105h, or to 0100h */
	bool inject_on_0105, inject_on_0100;
	int inject_rc;
	/* call cxlmi_notify_enable() from the next 0105h, once */
	bool enable_on_0105;
	int enable_rc;
	enum cxlmi_mock_action action_0100;	/* CXLMI_MOCK_PASS: reply */
	unsigned int delay_0100;
	uint8_t rsp[64];
} cd;

/* a CCI message (CXL r4.0 Table 7-16) into @m; returns its length */
static size_t mk_msg(uint8_t *m, uint8_t category, uint8_t tag,
		     uint16_t opcode, const uint8_t *pl, size_t pl_len)
{
	memset(m, 0, 12);
	m[0] = category;
	m[1] = tag;
	m[3] = opcode & 0xff;
	m[4] = opcode >> 8;
	m[5] = pl_len & 0xff;
	m[6] = (pl_len >> 8) & 0xff;
	m[7] = (pl_len >> 16) & 0x1f;
	if (pl_len)
		memcpy(m + 12, pl, pl_len);
	return 12 + pl_len;
}

/* an Event Notification (0106h) request, as a component sends it */
static int inject_note(struct cxlmi_endpoint *ep, uint8_t mctp_type,
		       uint8_t mctp_tag, uint8_t cci_tag, uint16_t events)
{
	uint8_t m[14], pl[2];

	write_le16(pl, events);
	return cxlmi_mock_inject_request(ep, mctp_type, mctp_tag, m,
					 mk_msg(m, 0, cci_tag, 0x0106, pl, 2));
}

static void note_handler2(struct cxlmi_endpoint *ep,
			  const struct cxlmi_notification *n, void *userdata);

static void notify_cmd_handler(struct cxlmi_endpoint *ep,
			       const struct cxlmi_mock_req *req,
			       struct cxlmi_mock_rsp *rsp, void *priv)
{
	uint16_t op = req->command_set << 8 | req->command;

	(void)priv;
	switch (op) {
	case 0x0104:
		cd.n_0104++;
		if (cd.lost_0104) {
			rsp->action = CXLMI_MOCK_LOST;
			return;
		}
		rsp->action = CXLMI_MOCK_REPLY;
		rsp->rc = cd.rc_0104;
		if (!cd.rc_0104) {
			write_le16(cd.rsp, cd.policy);
			rsp->payload = cd.rsp;
			rsp->payload_size = 2;
		}
		return;
	case 0x0105:
		cd.n_0105++;
		cd.last_0105 = req->payload_size == 2 ?
			read_le16(req->payload) : 0xdead;
		if (cd.inject_on_0105) {
			cd.inject_rc = inject_note(ep, 8, 1, 0x05, 0x0001);
		}
		if (cd.enable_on_0105) {
			struct cxlmi_notify_config cfg = {
				.size = sizeof(cfg),
				.events = 0x0001,
				.handler = note_handler2,
			};

			cd.enable_on_0105 = false;
			cd.enable_rc = cxlmi_notify_enable(ep, &cfg);
		}
		if (cd.lost_0105) {
			rsp->action = CXLMI_MOCK_LOST;
			return;
		}
		rsp->action = CXLMI_MOCK_REPLY;
		rsp->rc = cd.rc_0105;
		if (!cd.rc_0105) {
			cd.policy = cd.last_0105;
			/* the policy as set, Table 8-236 */
			write_le16(cd.rsp, cd.policy);
			rsp->payload = cd.rsp;
			rsp->payload_size = 2;
		}
		return;
	case 0x0100:
		if (cd.inject_on_0100) {
			cd.inject_rc = inject_note(ep, 8, 2, 0x10, 0x0002);
		}
		rsp->action = cd.action_0100 == CXLMI_MOCK_PASS ?
			CXLMI_MOCK_REPLY : cd.action_0100;
		rsp->delay_ms = cd.delay_0100;
		/* no records */
		memset(cd.rsp, 0, sizeof(cd.rsp));
		rsp->payload = cd.rsp;
		rsp->payload_size = sizeof(struct cxlmi_cmd_get_event_records_rsp);
		return;
	case 0x0101:
		rsp->action = CXLMI_MOCK_REPLY;
		return;
	default:
		return;
	}
}

/* what the notification handler saw, and what it does */
static struct {
	unsigned int calls;
	struct cxlmi_endpoint *ep;
	void *userdata;
	struct cxlmi_notification n;
	uint8_t payload[64];
	uint16_t events[64];		/* of each call, in order */
	unsigned int acks_seen;		/* the acks sent, as it was called */
	/* on its first call: try what a handler may and may not do */
	bool nested;
	int process_rc;
	int enable_rc;
	int disable_rc;
	int get_enabled_rc, get_fd_rc;
	uint16_t get_enabled_events;
	int get_records_rc, clear_records_rc, inject_rc;
} nh;

static unsigned int note_handler2_calls;

static void note_handler(struct cxlmi_endpoint *ep,
			 const struct cxlmi_notification *n, void *userdata);

static void note_nested(struct cxlmi_endpoint *ep)
{
	static uint8_t evbuf[sizeof(struct cxlmi_cmd_get_event_records_rsp) +
			     MAX_SUPPORTED_EVENT_RECORDS *
			     sizeof(struct cxlmi_event_record)];
	struct cxlmi_cmd_get_event_records_req get = { .event_log = 0 };
	struct cxlmi_cmd_clear_event_records_req clr = { .clear_flags = 1 };
	struct cxlmi_notify_config cfg = {
		.size = sizeof(cfg),
		.events = 0x000f,
		.handler = note_handler,
	};

	nh.get_records_rc = cxlmi_cmd_get_event_records(ep, NULL, &get,
					(void *)evbuf,
					MAX_SUPPORTED_EVENT_RECORDS);
	nh.clear_records_rc = cxlmi_cmd_clear_event_records(ep, NULL, &clr);
	/* errno, which is not read, says something else each time */
	errno = EINVAL;
	nh.process_rc = cxlmi_notify_process(ep, NULL);
	errno = EINVAL;
	nh.enable_rc = cxlmi_notify_enable(ep, &cfg);
	errno = EINVAL;
	nh.disable_rc = cxlmi_notify_disable(ep);
	nh.get_enabled_rc = cxlmi_notify_get_enabled(ep,
						     &nh.get_enabled_events);
	nh.get_fd_rc = cxlmi_notify_get_fd(ep);
	/* a notification that comes while the handler runs */
	nh.inject_rc = inject_note(ep, 8, 6, 0x66, 0x0004);
}

static void note_handler(struct cxlmi_endpoint *ep,
			 const struct cxlmi_notification *n, void *userdata)
{
	if (nh.calls < 64)
		nh.events[nh.calls] = n->events;
	nh.calls++;
	nh.ep = ep;
	nh.userdata = userdata;
	nh.n = *n;
	if (n->payload && n->payload_len <= sizeof(nh.payload))
		memcpy(nh.payload, n->payload, n->payload_len);
	cxlmi_mock_get_last_ack(ep, &nh.acks_seen, NULL, NULL, NULL, NULL);
	if (nh.nested && nh.calls == 1)
		note_nested(ep);
}

static void note_handler2(struct cxlmi_endpoint *ep,
			  const struct cxlmi_notification *n, void *userdata)
{
	(void)ep;
	(void)n;
	(void)userdata;
	note_handler2_calls++;
}

static int notify_setup(void)
{
	memset(&cd, 0, sizeof(cd));
	memset(&nh, 0, sizeof(nh));
	note_handler2_calls = 0;
	if (setup())
		return -1;
	if (cxlmi_endpoint_set_timeout(test_ep, NOTIFY_TIMEOUT_MS))
		return -1;
	return cxlmi_mock_set_handler(test_ep, notify_cmd_handler, NULL);
}

static int notify_enable(struct cxlmi_endpoint *ep, uint32_t flags,
			 uint16_t events, cxlmi_notify_handler_t handler)
{
	struct cxlmi_notify_config cfg = {
		.size = sizeof(cfg),
		.flags = flags,
		.events = events,
		.handler = handler,
	};

	return cxlmi_notify_enable(ep, &cfg);
}

static bool fd_readable(int fd)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	return poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN);
}

static unsigned int commands_sent(struct cxlmi_endpoint *ep)
{
	unsigned int sent = 0;

	cxlmi_mock_get_stats(ep, &sent, NULL);
	return sent;
}

static unsigned int acks_sent(struct cxlmi_endpoint *ep)
{
	unsigned int count = 0;

	cxlmi_mock_get_last_ack(ep, &count, NULL, NULL, NULL, NULL);
	return count;
}

/* @call fails with the negative errno -@err */
#define ASSERT_NERR(call, err, msg) ASSERT_EQ((call), -(err), msg)

/* Arguments that are not valid fail with nothing sent */
static int test_notify_invalid(void)
{
	struct cxlmi_notify_config good = {
		.size = sizeof(good),
		.events = 0x000f,
		.handler = note_handler,
	}, cfg;
	struct {
		struct cxlmi_notify_config cfg;
		uint64_t more;
	} big;
	uint16_t events;

	ASSERT_EQ(notify_setup(), 0, "setup failed");

	ASSERT_NERR(cxlmi_notify_get_fd(NULL), EINVAL, "get_fd(NULL)");
	ASSERT_NERR(cxlmi_notify_process(NULL, NULL), EINVAL, "process(NULL)");
	ASSERT_NERR(cxlmi_notify_disable(NULL), EINVAL, "disable(NULL)");
	ASSERT_NERR(cxlmi_notify_get_enabled(NULL, &events), EINVAL,
		   "get_enabled(NULL)");
	ASSERT_NERR(cxlmi_notify_get_enabled(test_ep, NULL), EINVAL,
		   "get_enabled with no output");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "get_fd, not enabled");
	ASSERT_NERR(cxlmi_notify_process(test_ep, NULL), EINVAL,
		   "process, not enabled");

	ASSERT_NERR(cxlmi_notify_enable(NULL, &good), EINVAL, "no endpoint");
	ASSERT_NERR(cxlmi_notify_enable(test_ep, NULL), EINVAL, "no config");
	cfg = good;
	cfg.handler = NULL;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "no handler");
	cfg = good;
	cfg.size = sizeof(cfg) - 1;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "size too small");
	cfg.size = 0;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "size 0");
	cfg = good;
	cfg.flags = 1 << 1;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "unknown flag");
	cfg.flags = 1u << 31;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "flag 31");
	cfg = good;
	cfg.events = 0;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "no events");
	cfg.events = 0x0020;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "Bit[5]");
	cfg.events = 0x4001;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL, "Bit[14]");
	cfg = good;
	cfg.flags = CXLMI_NOTIFY_FMAPI_TYPE;
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "disable FM-API");
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &cfg), EINVAL,
		   "FM-API type on an endpoint without FM-API");
	ASSERT_EQ(cxlmi_endpoint_enable_fmapi(test_ep), 0, "enable FM-API");

	memset(&big, 0, sizeof(big));
	big.cfg = good;
	big.cfg.size = sizeof(big);
	big.more = 1;
	ASSERT_NERR(cxlmi_notify_enable(test_ep, &big.cfg), E2BIG,
		   "a larger config, with bytes not 0");

	ASSERT_EQ(commands_sent(test_ep), 0, "nothing was sent");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "still not enabled");

	/* a larger config whose bytes past ours are 0 is taken */
	big.more = 0;
	ASSERT_EQ(cxlmi_notify_enable(test_ep, &big.cfg), 0,
		  "a larger config, its tail 0");
	ASSERT_EQ(cd.n_0105, 1, "0105h sent");
	teardown();
	return 0;
}

/* Enable sends 0105h with the mask as given, and nothing is pending */
static int test_notify_enable(void)
{
	struct cxlmi_tunnel_info ti, none;
	int fd;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x800f, note_handler), 0, "enable");
	ASSERT_EQ(cd.n_0105, 1, "one 0105h");
	ASSERT_EQ(cd.last_0105, 0x800f, "the mask, as given");
	ASSERT_EQ(cd.n_0104, 0, "no 0104h");
	ASSERT_EQ(commands_sent(test_ep), 1, "only 0105h");
	memset(&none, 0, sizeof(none));
	ASSERT_EQ(cxlmi_mock_get_last_tunnel(test_ep, &ti), 0, "tunnel");
	ASSERT_TRUE(cxlmi_tunnel_equal(&ti, &none), "to the endpoint itself");

	fd = cxlmi_notify_get_fd(test_ep);
	ASSERT_TRUE(fd >= 0, "an fd");
	ASSERT_TRUE(fcntl(fd, F_GETFD) & FD_CLOEXEC, "close-on-exec");
	ASSERT_TRUE(!fd_readable(fd), "nothing pending");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 0, "nothing to process");
	ASSERT_EQ(nh.calls, 0, "no handler call");
	ASSERT_EQ(acks_sent(test_ep), 0, "no ack");
	teardown();
	return 0;
}

/*
 * The listener is open before 0105h is sent: a notification the component
 * sends before it even replies is delivered.
 */
static int test_notify_listener_first(void)
{
	ASSERT_EQ(notify_setup(), 0, "setup failed");
	cd.inject_on_0105 = true;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x0001, note_handler), 0, "enable");
	ASSERT_EQ(cd.inject_rc, 0, "a listener took the 0106h sent before the reply");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "it is delivered");
	ASSERT_EQ(nh.events[0], 0x0001, "its events");
	teardown();
	return 0;
}

/* A refused or lost 0105h fails enable, with the listener closed */
static int test_notify_enable_refused(void)
{
	ASSERT_EQ(notify_setup(), 0, "setup failed");
	cd.rc_0105 = CXLMI_RET_UNSUPPORTED;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler),
		  CXLMI_RET_UNSUPPORTED, "0105h Unsupported");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "no fd");
	ASSERT_NERR(inject_note(test_ep, 8, 0, 0, 1), ENOENT, "no listener");

	cd.rc_0105 = 0;
	cd.lost_0105 = true;
	ASSERT_NERR(notify_enable(test_ep, 0, 0x000f, note_handler), ETIMEDOUT,
		   "0105h lost");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "no fd, lost");
	ASSERT_NERR(inject_note(test_ep, 8, 0, 0, 1), ENOENT,
		   "no listener, lost");

	cd.lost_0105 = false;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0,
		  "enable, answered");
	ASSERT_TRUE(cxlmi_notify_get_fd(test_ep) >= 0, "an fd");
	teardown();
	return 0;
}

/* A notification is acked, before the handler, and delivered */
static int test_notify_deliver(void)
{
	uint8_t ack[64], type = 0, tag = 0xff;
	unsigned int count = 99;
	size_t len = sizeof(ack);
	int fd;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_get_last_ack(test_ep, &count, &type, &tag, ack,
					  &len), 0, "no ack yet");
	ASSERT_EQ(count, 0, "no ack yet: count");
	ASSERT_EQ(len, 0, "no ack yet: length");

	ASSERT_EQ(notify_enable(test_ep, 0, 0x801f, note_handler), 0, "enable");
	fd = cxlmi_notify_get_fd(test_ep);
	ASSERT_EQ(inject_note(test_ep, 8, 3, 0x42, 0x8011), 0, "inject");
	ASSERT_TRUE(fd_readable(fd), "POLLIN");
	ASSERT_EQ(cxlmi_notify_process(test_ep, &nh), 1, "one delivered");
	ASSERT_EQ(nh.calls, 1, "one handler call");
	ASSERT_TRUE(nh.ep == test_ep, "the endpoint");
	ASSERT_TRUE(nh.userdata == &nh, "the userdata");
	ASSERT_EQ(nh.n.size, sizeof(struct cxlmi_notification), "size");
	ASSERT_EQ(nh.n.opcode, 0x0106, "opcode");
	ASSERT_EQ(nh.n.events, 0x8011, "events, host order");
	ASSERT_EQ(nh.n.mctp_type, 8, "MCTP type");
	ASSERT_EQ(nh.n.payload_len, 2, "payload length");
	ASSERT_EQ(nh.payload[0], 0x11, "payload, little-endian");
	ASSERT_EQ(nh.payload[1], 0x80, "payload, byte 1");
	ASSERT_TRUE(!fd_readable(fd), "no POLLIN after");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 0, "nothing left");

	/* the ack: a response with the request's tag, Success, no payload */
	ASSERT_EQ(nh.acks_seen, 1, "acked before the handler ran");
	len = sizeof(ack);
	ASSERT_EQ(cxlmi_mock_get_last_ack(test_ep, &count, &type, &tag, ack,
					  &len), 0, "the ack");
	ASSERT_EQ(count, 1, "one ack");
	ASSERT_EQ(type, 8, "on type 08h");
	ASSERT_EQ(tag, 3, "MCTP tag, Tag Owner clear");
	ASSERT_EQ(len, 12, "a header only");
	ASSERT_EQ(ack[0], 1, "category Response");
	ASSERT_EQ(ack[1], 0x42, "the request's Message Tag");
	ASSERT_EQ(ack[2], 0, "reserved");
	ASSERT_EQ(ack[3], 0x06, "opcode, low byte");
	ASSERT_EQ(ack[4], 0x01, "opcode, high byte");
	ASSERT_EQ(ack[5] | ack[6] | ack[7], 0, "payload length 0");
	ASSERT_EQ(read_le16(ack + 8), CXLMI_RET_SUCCESS, "Success");
	ASSERT_EQ(read_le16(ack + 10), 0, "no vendor status");
	ASSERT_EQ(commands_sent(test_ep), 1, "the ack is not a command");
	teardown();
	return 0;
}

/* Every pending notification is taken in one call, in order */
static int test_notify_fifo(void)
{
	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x801f, note_handler), 0, "enable");
	ASSERT_EQ(inject_note(test_ep, 8, 0, 0x01, 0x0001), 0, "inject 1");
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x02, 0x0002), 0, "inject 2");
	ASSERT_EQ(inject_note(test_ep, 8, 2, 0x03, 0x8000), 0, "inject 3");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 3, "three delivered");
	ASSERT_EQ(nh.events[0], 0x0001, "first");
	ASSERT_EQ(nh.events[1], 0x0002, "second");
	ASSERT_EQ(nh.events[2], 0x8000, "third");
	ASSERT_EQ(acks_sent(test_ep), 3, "three acks");
	teardown();
	return 0;
}

/* Anything but a well-formed 0106h request is dropped, unanswered */
static int test_notify_malformed(void)
{
	static uint8_t m[64 * 1024 + 1];
	uint8_t pl[2] = { 0x01, 0x00 };
	struct {
		const char *what;
		size_t len;
	} bad[7];
	uint8_t ack[16];
	size_t len;
	unsigned int i, count;
	uint8_t tag;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x801f, note_handler), 0, "enable");

	for (i = 0; i < 7; i++) {
		memset(m, 0, sizeof(m));
		switch (i) {
		case 0:
			bad[i].what = "a response";
			bad[i].len = mk_msg(m, 1, 0x20, 0x0106, pl, 2);
			break;
		case 1:
			bad[i].what = "request 0100h";
			bad[i].len = mk_msg(m, 0, 0x20, 0x0100, pl, 2);
			break;
		case 2:
			bad[i].what = "request 0107h";
			bad[i].len = mk_msg(m, 0, 0x20, 0x0107, pl, 2);
			break;
		case 3:
			bad[i].what = "a 1 byte payload";
			bad[i].len = mk_msg(m, 0, 0x20, 0x0106, pl, 1);
			break;
		case 4:
			bad[i].what = "an 11 byte message";
			bad[i].len = mk_msg(m, 0, 0x20, 0x0106, pl, 2);
			bad[i].len = 11;
			break;
		case 5:
			bad[i].what = "a length field that does not match";
			bad[i].len = mk_msg(m, 0, 0x20, 0x0106, pl, 2);
			m[5] = 3;
			break;
		case 6:
			/* more than AF_MCTP delivers in one message */
			bad[i].what = "a message of 64 KiB and a byte";
			bad[i].len = mk_msg(m, 0, 0x20, 0x0106, pl, 2);
			m[5] = (sizeof(m) - 12) & 0xff;
			m[6] = ((sizeof(m) - 12) >> 8) & 0xff;
			m[7] = ((sizeof(m) - 12) >> 16) & 0x1f;
			bad[i].len = sizeof(m);
			break;
		}
		ASSERT_EQ(cxlmi_mock_inject_request(test_ep, 8, 4, m,
						    bad[i].len), 0, bad[i].what);
		ASSERT_EQ(inject_note(test_ep, 8, 5, 0x30 + i, 0x0002), 0,
			  "a good one after it");
		ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, bad[i].what);
		ASSERT_EQ(nh.calls, i + 1, bad[i].what);
		ASSERT_EQ(nh.n.events, 0x0002, bad[i].what);
		len = sizeof(ack);
		ASSERT_EQ(cxlmi_mock_get_last_ack(test_ep, &count, NULL, &tag,
						  ack, &len), 0, "ack");
		ASSERT_EQ(count, i + 1, bad[i].what);
		ASSERT_EQ(tag, 5, bad[i].what);
		ASSERT_EQ(ack[1], 0x30 + i, bad[i].what);
	}
	teardown();
	return 0;
}

/*
 * Fields a component appends (CXL r4.0 Section 8.2.10) and reserved bits
 * (Table 1-1: the receiver ignores them) do not stop a notification.
 */
static int test_notify_long_payload(void)
{
	uint8_t pl[4] = { 0x01, 0x00, 0xaa, 0xbb }, m[16];

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x801f, note_handler), 0, "enable");
	ASSERT_EQ(cxlmi_mock_inject_request(test_ep, 8, 0, m,
			mk_msg(m, 0, 0x11, 0x0106, pl, 4)), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "delivered");
	ASSERT_EQ(nh.n.events, 0x0001, "events from bytes 0-1");
	ASSERT_EQ(nh.n.payload_len, 4, "payload length");
	ASSERT_EQ(nh.payload[2], 0xaa, "payload byte 2");
	ASSERT_EQ(nh.payload[3], 0xbb, "payload byte 3");

	/*
	 * A mock endpoint stands for an MCTP one: up to the 1024 bytes of
	 * Message Payload a CXL message over MCTP has at most (DSP0234 and
	 * DSP0281 1.0.0, Section 7.5) a notification is taken, a longer one
	 * is dropped, unanswered, as on an MCTP listener, and the next one
	 * is taken
	 */
	{
		static const size_t pls[] = { 1024, 1025, 4096, 65536 - 12 };
		static uint8_t big[65536];
		unsigned int calls, acks;

		for (size_t i = 0; i < sizeof(pls) / sizeof(pls[0]); i++) {
			size_t len = pls[i];
			bool ok = len <= 1024;

			memset(big, 0xee, sizeof(big));
			mk_msg(big, 0, 0x14, 0x0106, NULL, 0);
			big[5] = len & 0xff;
			big[6] = (len >> 8) & 0xff;
			big[7] = (len >> 16) & 0x1f;
			big[12] = 0x02;
			big[13] = 0x00;
			calls = nh.calls;
			acks = acks_sent(test_ep);
			ASSERT_EQ(cxlmi_mock_inject_request(test_ep, 8, 0, big,
							    12 + len), 0,
				  "inject");
			ASSERT_EQ(inject_note(test_ep, 8, 1, 0x15, 0x0008), 0,
				  "a good one after it");
			ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), ok ? 2 : 1,
				  ok ? "1024 bytes of payload taken" :
				       "more than 1024 bytes of payload dropped");
			ASSERT_EQ(nh.calls - calls, ok ? 2u : 1u, "delivered");
			ASSERT_EQ(acks_sent(test_ep) - acks, ok ? 2u : 1u,
				  "acknowledged");
			if (ok && calls < 64)
				ASSERT_EQ(nh.events[calls], 0x0002,
					  "the 1024 byte one's events");
			ASSERT_EQ(nh.n.events, 0x0008, "the next one's events");
		}
	}

	/* Message Category Bits[7:4], Reserved */
	pl[0] = 0x04;
	ASSERT_EQ(cxlmi_mock_inject_request(test_ep, 8, 0, m,
			mk_msg(m, 0xf0, 0x12, 0x0106, pl, 2)), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1,
		  "reserved category bits");
	ASSERT_EQ(nh.n.events, 0x0004, "its events");

	/* Reserved event bits are passed on, as received */
	ASSERT_EQ(inject_note(test_ep, 8, 0, 0x13, 0x4021), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "reserved bits");
	ASSERT_EQ(nh.n.events, 0x4021, "as received");
	teardown();
	return 0;
}

/* Type 07h is listened on only when asked for */
static int test_notify_fmapi_type(void)
{
	uint8_t type, tag, *big;
	int rc;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	ASSERT_NERR(inject_note(test_ep, 7, 0, 0, 1), ENOENT,
		   "type 07h, not listened on");
	ASSERT_NERR(inject_note(test_ep, 9, 0, 0, 1), ENOENT, "type 09h");
	ASSERT_NERR(inject_note(test_ep, 8, 8, 0, 1), EINVAL, "MCTP tag 8");
	big = calloc(1, 1 << 20);
	ASSERT_TRUE(big != NULL, "alloc");
	rc = cxlmi_mock_inject_request(test_ep, 8, 0, big, 1 << 20);
	free(big);
	ASSERT_EQ(rc, -EMSGSIZE, "1 MiB, more than the listener takes");
	ASSERT_EQ(cxlmi_notify_disable(test_ep), 0, "disable");

	ASSERT_EQ(notify_enable(test_ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x000f,
				note_handler), 0, "enable, with 07h");
	ASSERT_EQ(inject_note(test_ep, 7, 5, 0x77, 0x0008), 0, "type 07h");
	ASSERT_EQ(inject_note(test_ep, 8, 6, 0x88, 0x0004), 0, "type 08h");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 2, "both delivered");
	ASSERT_TRUE((nh.events[0] == 0x0008 && nh.events[1] == 0x0004) ||
		    (nh.events[0] == 0x0004 && nh.events[1] == 0x0008),
		    "both events");
	ASSERT_EQ(inject_note(test_ep, 7, 5, 0x77, 0x0008), 0, "type 07h");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "07h delivered");
	ASSERT_EQ(nh.n.mctp_type, 7, "on type 07h");
	ASSERT_EQ(cxlmi_mock_get_last_ack(test_ep, NULL, &type, &tag, NULL,
					  NULL), 0, "ack");
	ASSERT_EQ(type, 7, "acked on 07h");
	ASSERT_EQ(tag, 5, "with its tag");

	/*
	 * FM-API turned off on the endpoint: enabling again, with the same
	 * flags, keeps the 07h listener it has; it cannot open a new one
	 */
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "FM-API off");
	ASSERT_EQ(notify_enable(test_ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x0003,
				note_handler), 0, "enable again, same flags");
	ASSERT_EQ(cd.last_0105, 0x0003, "the new mask");
	ASSERT_EQ(inject_note(test_ep, 7, 5, 0x77, 0x0008), 0,
		  "type 07h, still listened on");
	ASSERT_EQ(cxlmi_notify_disable(test_ep), 0, "disable");
	ASSERT_NERR(notify_enable(test_ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x000f,
				 note_handler), EINVAL, "no FM-API to open 07h on");
	teardown();
	return 0;
}

/*
 * An enable called from within the enable that opens the listener (here
 * from the mock component's 0105h) fails with EBUSY, and sends nothing
 */
static int test_notify_enable_nested(void)
{
	ASSERT_EQ(notify_setup(), 0, "setup failed");
	cd.enable_on_0105 = true;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	ASSERT_EQ(cd.enable_rc, -EBUSY, "the nested enable");
	ASSERT_EQ(cd.n_0105, 1, "one 0105h");
	ASSERT_EQ(cd.last_0105, 0x000f, "the outer mask");
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x01, 0x0001), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "delivered");
	ASSERT_EQ(nh.calls, 1, "to the outer handler");
	ASSERT_EQ(note_handler2_calls, 0, "not to the nested one");
	teardown();
	return 0;
}

/* What the handler may do on its own endpoint, and what fails with EBUSY */
static int test_notify_reentrancy(void)
{
	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	nh.nested = true;
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x01, 0x0001), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 2,
		  "one, and the one sent while the handler ran");
	ASSERT_EQ(nh.events[1], 0x0004, "the second");
	ASSERT_EQ(nh.get_records_rc, 0, "Get Event Records in the handler");
	ASSERT_EQ(nh.clear_records_rc, 0, "Clear Event Records in the handler");
	ASSERT_EQ(nh.process_rc, -EBUSY, "process in the handler");
	ASSERT_EQ(nh.enable_rc, -EBUSY, "enable in the handler");
	ASSERT_EQ(nh.disable_rc, -EBUSY, "disable in the handler");
	ASSERT_EQ(nh.get_enabled_rc, 0, "get_enabled in the handler");
	ASSERT_EQ(nh.get_enabled_events, 0x000f, "its events");
	ASSERT_TRUE(nh.get_fd_rc >= 0, "get_fd in the handler");
	ASSERT_EQ(nh.inject_rc, 0, "inject in the handler");
	ASSERT_EQ(cd.n_0105, 1, "no 0105h from the handler");
	ASSERT_TRUE(cxlmi_notify_get_fd(test_ep) >= 0, "still enabled");
	teardown();
	return 0;
}

/*
 * A notification sent while a command is under way waits for process(),
 * and the command gets its own reply; also when that reply is lost or late.
 */
static int test_notify_during_command(void)
{
	struct cxlmi_cmd_get_event_records_req get = { .event_log = 0 };
	static uint8_t evbuf[sizeof(struct cxlmi_cmd_get_event_records_rsp) +
			     MAX_SUPPORTED_EVENT_RECORDS *
			     sizeof(struct cxlmi_event_record)];
	struct cxlmi_cmd_get_event_records_rsp *ev = (void *)evbuf;
	const size_t room = MAX_SUPPORTED_EVENT_RECORDS;
	int strict;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.inject_on_0100 = true;

	for (strict = 0; strict < 2; strict++) {
		ASSERT_EQ(cxlmi_mock_set_strict(test_ep, strict), 0, "strict");
		memset(evbuf, 0xff, sizeof(evbuf));
		ASSERT_EQ(cxlmi_cmd_get_event_records(test_ep, NULL, &get, ev, room),
			  0, "the command gets its reply");
		ASSERT_EQ(cd.inject_rc, 0, "sent while it was under way");
		ASSERT_EQ(ev->record_count, 0, "its payload");
		ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "delivered");
		ASSERT_EQ(nh.n.events, 0x0002, "its events");
	}

	cd.action_0100 = CXLMI_MOCK_LOST;
	ASSERT_NERR(cxlmi_cmd_get_event_records(test_ep, NULL, &get, ev, room),
		   ETIMEDOUT, "no reply");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1,
		  "delivered, the command lost");

	cd.action_0100 = CXLMI_MOCK_REPLY;
	cd.delay_0100 = NOTIFY_TIMEOUT_MS;
	ASSERT_NERR(cxlmi_cmd_get_event_records(test_ep, NULL, &get, ev, room),
		   ETIMEDOUT, "a reply too late");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1,
		  "delivered, the reply too late");
	ASSERT_EQ(nh.calls, 4, "four in all");
	teardown();
	return 0;
}

/* One call takes 32 messages at most; the fd stays readable */
static int test_notify_bounded(void)
{
	unsigned int i;
	int fd;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	fd = cxlmi_notify_get_fd(test_ep);
	for (i = 0; i < 40; i++)
		ASSERT_EQ(inject_note(test_ep, 8, i & 7, i, 0x0001), 0,
			  "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 32, "the first 32");
	ASSERT_TRUE(fd_readable(fd), "still readable");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 8, "the other 8");
	ASSERT_TRUE(!fd_readable(fd), "not readable");
	ASSERT_EQ(acks_sent(test_ep), 40, "40 acks");
	teardown();
	return 0;
}

/*
 * Disable writes back the policy it read less its own bits, but not the
 * reserved Bits[14:5] the component returned (CXL r4.0 Table 8-236): "message
 * reserved bits should be cleared to 0 by the sender" (Table 1-1)
 */
static int test_notify_disable_reserved(void)
{
	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.policy = 0xffff;
	ASSERT_EQ(cxlmi_notify_disable(test_ep), 0, "disable");
	ASSERT_EQ(cd.last_0105, 0x8010, "reserved bits written back");
	teardown();
	return 0;
}

/* Disable clears the bits enable set, keeps the others, and closes */
static int test_notify_disable(void)
{
	unsigned int sent;

	ASSERT_EQ(notify_setup(), 0, "setup failed");

	ASSERT_EQ(cxlmi_notify_disable(test_ep), 0, "not enabled");
	ASSERT_EQ(commands_sent(test_ep), 0, "nothing sent");

	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.policy = 0x801f;	/* someone else's bits too */
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x01, 0x0001), 0, "pending");
	ASSERT_EQ(cxlmi_notify_disable(test_ep), 0, "disable");
	ASSERT_EQ(cd.n_0104, 1, "0104h read");
	ASSERT_EQ(cd.n_0105, 2, "0105h sent");
	ASSERT_EQ(cd.last_0105, 0x8010, "the others' bits kept");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "no fd");
	ASSERT_NERR(cxlmi_notify_process(test_ep, NULL), EINVAL, "no process");
	ASSERT_NERR(inject_note(test_ep, 8, 1, 0x01, 1), ENOENT, "no listener");
	sent = commands_sent(test_ep);
	ASSERT_EQ(cxlmi_notify_disable(test_ep), 0, "disabled again");
	ASSERT_EQ(commands_sent(test_ep), sent, "nothing sent");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0,
		  "enable again");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 0,
		  "the one pending at disable is gone");

	/* 0104h fails: every bit is cleared, and its failure returned */
	cd.lost_0104 = true;
	ASSERT_NERR(cxlmi_notify_disable(test_ep), ETIMEDOUT, "0104h lost");
	ASSERT_EQ(cd.last_0105, 0x0000, "every bit cleared");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "closed");
	cd.lost_0104 = false;
	cd.rc_0104 = CXLMI_RET_INTERNAL;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.last_0105 = 0xffff;
	ASSERT_EQ(cxlmi_notify_disable(test_ep), CXLMI_RET_INTERNAL,
		  "0104h refused");
	ASSERT_EQ(cd.last_0105, 0x0000, "every bit cleared, refused");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "closed, refused");

	/* 0105h fails: its failure, and the listener is closed all the same */
	cd.rc_0104 = 0;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.rc_0105 = CXLMI_RET_RETRY;
	ASSERT_EQ(cxlmi_notify_disable(test_ep), CXLMI_RET_RETRY,
		  "0105h refused");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "closed anyway");

	/* both fail: the 0105h failure is the one returned */
	cd.rc_0105 = 0;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.rc_0104 = CXLMI_RET_INTERNAL;
	cd.rc_0105 = CXLMI_RET_RETRY;
	ASSERT_EQ(cxlmi_notify_disable(test_ep), CXLMI_RET_RETRY,
		  "both refused: 0105h's");
	ASSERT_NERR(cxlmi_notify_get_fd(test_ep), EINVAL, "closed, both refused");
	cd.rc_0105 = 0;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	cd.lost_0105 = true;
	ASSERT_NERR(cxlmi_notify_disable(test_ep), ETIMEDOUT,
		   "0104h refused, 0105h lost: 0105h's");
	teardown();
	return 0;
}

/* Enable again: the listener stays, the config is replaced */
static int test_notify_reenable(void)
{
	unsigned int n_0105;
	int fd;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x0001, note_handler), 0, "enable");
	fd = cxlmi_notify_get_fd(test_ep);
	ASSERT_EQ(notify_enable(test_ep, 0, 0x0003, note_handler2), 0,
		  "enable again");
	ASSERT_EQ(cxlmi_notify_get_fd(test_ep), fd, "the same fd");
	ASSERT_EQ(cd.last_0105, 0x0003, "the new mask");
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x01, 0x0002), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "delivered");
	ASSERT_EQ(note_handler2_calls, 1, "to the new handler");
	ASSERT_EQ(nh.calls, 0, "not to the old one");

	/* other flags: refused, nothing sent, the old config kept */
	n_0105 = cd.n_0105;
	ASSERT_NERR(notify_enable(test_ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x0003,
				 note_handler), EINVAL, "other flags");
	ASSERT_EQ(cd.n_0105, n_0105, "nothing sent");
	ASSERT_EQ(cxlmi_notify_get_fd(test_ep), fd, "the same fd, still");
	ASSERT_NERR(inject_note(test_ep, 7, 0, 0, 1), ENOENT, "no 07h listener");

	/* a refused 0105h: the old config kept */
	cd.rc_0105 = CXLMI_RET_INTERNAL;
	ASSERT_EQ(notify_enable(test_ep, 0, 0x0004, note_handler),
		  CXLMI_RET_INTERNAL, "refused");
	ASSERT_EQ(cxlmi_notify_get_fd(test_ep), fd, "the listener kept");
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x01, 0x0002), 0, "inject");
	ASSERT_EQ(cxlmi_notify_process(test_ep, NULL), 1, "delivered");
	ASSERT_EQ(note_handler2_calls, 2, "to the handler before");
	ASSERT_EQ(nh.calls, 0, "not to the refused one");
	teardown();
	return 0;
}

/* get_enabled is 0104h, enabled or not */
static int test_notify_get_enabled(void)
{
	uint16_t events = 0;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	cd.policy = 0x8003;
	ASSERT_EQ(cxlmi_notify_get_enabled(test_ep, &events), 0, "get");
	ASSERT_EQ(events, 0x8003, "its events");
	ASSERT_EQ(cd.n_0104, 1, "one 0104h");
	ASSERT_EQ(commands_sent(test_ep), 1, "nothing else");
	cd.rc_0104 = CXLMI_RET_RETRY;
	ASSERT_EQ(cxlmi_notify_get_enabled(test_ep, &events), CXLMI_RET_RETRY,
		  "its return code");
	cd.rc_0104 = 0;
	cd.lost_0104 = true;
	ASSERT_NERR(cxlmi_notify_get_enabled(test_ep, &events), ETIMEDOUT,
		   "lost");
	teardown();
	return 0;
}

/* cxlmi_close() and cxlmi_free_ctx() close the listener and send nothing */
static int test_notify_close(void)
{
	struct cxlmi_endpoint *ep;

	ASSERT_EQ(notify_setup(), 0, "setup failed");
	ASSERT_EQ(notify_enable(test_ep, 0, 0x000f, note_handler), 0, "enable");
	ASSERT_EQ(inject_note(test_ep, 8, 1, 0x01, 0x0001), 0, "pending");
	ASSERT_EQ(inject_note(test_ep, 8, 2, 0x02, 0x0001), 0, "pending");
	cxlmi_close(test_ep);
	test_ep = NULL;
	ASSERT_EQ(cd.n_0105, 1, "no 0105h at close");
	ASSERT_EQ(nh.calls, 0, "nothing delivered");

	/* freed with the context, notifications pending */
	ep = cxlmi_open_mock(test_ctx);
	ASSERT_TRUE(ep != NULL, "open");
	ASSERT_EQ(cxlmi_mock_set_handler(ep, notify_cmd_handler, NULL), 0,
		  "handler");
	ASSERT_EQ(notify_enable(ep, CXLMI_NOTIFY_FMAPI_TYPE, 0x000f,
				note_handler), 0, "enable");
	ASSERT_EQ(inject_note(ep, 8, 1, 0x01, 0x0001), 0, "pending");
	ASSERT_EQ(inject_note(ep, 7, 1, 0x01, 0x0001), 0, "pending");
	teardown();
	ASSERT_EQ(cd.n_0105, 2, "no 0105h at free");
	return 0;
}

/* ============================================================
 * GFD Component Management Command Set (49h) Tests
 * ============================================================ */

#define GFD_SET 0x49
#define GFD_256MB (256ULL * 1024 * 1024)

/* The length of the Identify GFD response (Table 8-353), 7Ch-8Bh reserved */
#define IDENTIFY_GFD_SZ 0x94

/*
 * An Identify GFD response (CXL r4.0 Table 8-353) at @r, every reserved
 * bit and byte set, the capacities @tdc, @vol and @pers in 256 MB units
 */
static void identify_gfd_rsp(uint8_t *r, uint64_t tdc, uint64_t vol,
			     uint64_t pers)
{
	int i;

	memset(r, 0, IDENTIFY_GFD_SZ);
	r[0x00] = 4;				/* Number of Supported DMPs */
	r[0x01] = 8;				/* Number of Supported DC Regions */
	write_le16(&r[0x02], 0x0140);		/* Number of Supported GrpIDs */
	write_le16(&r[0x04], 0xfff0 | 0x0f);	/* Add Policies, bit 3 kept */
	r[0x06] = 0xfc | 0x03;			/* QoS Telemetry Capability */
	r[0x07] = 0xff;				/* Reserved */
	write_le16(&r[0x08], 0xfffc | 0x02);	/* Release Policies */
	r[0x0a] = 0xa5;				/* Sanitize on Release Mask */
	r[0x0b] = 0xff;				/* Reserved */
	write_le64(&r[0x0c], tdc);
	for (i = 0; i < 8; i++)			/* Region i Block Size Mask */
		write_le64(&r[0x14 + 8 * i], 0x1000ULL << i);
	for (i = 0; i < 4; i++)			/* DMP i Block Size Mask */
		write_le64(&r[0x54 + 8 * i], 0x20000ULL << i);
	write_le64(&r[0x74], vol);
	memset(&r[0x7c], 0xff, 0x10);		/* D1: no row for 7Ch-8Bh */
	write_le64(&r[0x8c], pers);
}

/*
 * Identify GFD (4900h): no request payload; the response of Table 8-353,
 * the reserved bits and bytes cleared, the capacities in bytes
 */
static int test_cmd_memdev_identify_gfd(void)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp ret;
	uint8_t rsp[IDENTIFY_GFD_SZ], payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	const uint8_t *b = (const uint8_t *)&ret;
	int i, rc;

	identify_gfd_rsp(rsp, 0x40, 0x10, 0x20);

	ASSERT_EQ(sizeof(ret), IDENTIFY_GFD_SZ, "the response is 94h bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x00, "command should be 00h");
	ASSERT_EQ(payload_size, 0, "no request payload");

	ASSERT_EQ(ret.num_dmps, 4, "Number of Supported DMPs");
	ASSERT_EQ(ret.num_dc_regions, 8, "Number of Supported DC Regions");
	ASSERT_EQ(ret.num_grp_ids, 0x0140, "Number of Supported GrpIDs");
	ASSERT_EQ(ret.add_capacity_policies, 0x0f,
		  "Add Policies bits 15:4 must be cleared, bit 3 kept");
	ASSERT_TRUE(ret.add_capacity_policies & CXLMI_GFD_ADD_POLICY_FREE &&
		    ret.add_capacity_policies & CXLMI_GFD_ADD_POLICY_CONTIGUOUS &&
		    ret.add_capacity_policies & CXLMI_GFD_ADD_POLICY_PRESCRIPTIVE,
		    "Add Policies bits");
	ASSERT_EQ(ret.qos_telemetry_caps,
		  CXLMI_GFD_QOS_CAP_EGRESS_PORT_CONGESTION |
		  CXLMI_GFD_QOS_CAP_TEMP_THROUGHPUT_REDUCTION,
		  "QoS Telemetry Capability bits 7:2 must be cleared");
	ASSERT_EQ(ret.rsvd, 0, "byte 07h must be cleared");
	ASSERT_EQ(ret.release_capacity_policies,
		  CXLMI_GFD_RELEASE_POLICY_PRESCRIPTIVE,
		  "Release Policies bits 15:2 must be cleared");
	ASSERT_EQ(ret.sanitize_on_release_mask, 0xa5,
		  "Sanitize on Release Configuration Support Mask");
	ASSERT_EQ(ret.rsvd2, 0, "byte 0Bh must be cleared");
	ASSERT_TRUE(ret.total_dynamic_capacity == 0x40 * GFD_256MB,
		    "Total Dynamic Capacity in bytes");
	for (i = 0; i < 8; i++)
		ASSERT_TRUE(ret.region_blk_sz_mask[i] == 0x1000ULL << i,
			    "Region Supported Block Size Mask");
	for (i = 0; i < 4; i++)
		ASSERT_TRUE(ret.dmp_blk_sz_mask[i] == 0x20000ULL << i,
			    "DMP Supported Block Size Mask");
	ASSERT_TRUE(ret.volatile_only_capacity == 0x10 * GFD_256MB,
		    "Volatile Only Capacity in bytes");
	for (i = 0; i < 0x10; i++)
		ASSERT_EQ(b[0x7c + i], 0, "7Ch-8Bh must be cleared");
	ASSERT_TRUE(ret.persistent_only_capacity == 0x20 * GFD_256MB,
		    "Persistent Only Capacity in bytes");
	return 0;
}

/* The three capacities are 256 MB units on the wire, bytes in the API */
static int test_cmd_memdev_identify_gfd_units(void)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp ret;
	uint8_t rsp[IDENTIFY_GFD_SZ];
	int rc;

	identify_gfd_rsp(rsp, 1, 2, 3);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.total_dynamic_capacity == 256ULL << 20,
		    "Total Dynamic Capacity 1 is 256 MB");
	ASSERT_TRUE(ret.volatile_only_capacity == 512ULL << 20,
		    "Volatile Only Capacity 2 is 512 MB");
	ASSERT_TRUE(ret.persistent_only_capacity == 768ULL << 20,
		    "Persistent Only Capacity 3 is 768 MB");
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_identify_gfd_error(void)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp ret;
	const uint8_t *b = (const uint8_t *)&ret;
	size_t i;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x00, CXLMI_RET_RETRY, NULL, 0);
	rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_RETRY, "expected Retry Required");
	for (i = 0; i < sizeof(ret); i++)
		ASSERT_EQ(b[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * A response shorter than 94h is refused, the 84h of a GFD that would
 * close Table 8-353's 7Ch-8Bh hole among them; a longer one is taken, the
 * bytes after 94h fields appended by a later revision (CXL r4.0 Section
 * 8.2.10)
 */
static int test_cmd_memdev_identify_gfd_length(void)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp ret, full;
	uint8_t rsp[IDENTIFY_GFD_SZ + 4];
	size_t len[] = { IDENTIFY_GFD_SZ - 1, 0x84, 0 };
	size_t i;
	int rc;

	identify_gfd_rsp(rsp, 1, 2, 3);
	for (i = 0; i < sizeof(len) / sizeof(len[0]); i++) {
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x00,
					CXLMI_RET_SUCCESS, rsp, len[i]);
		rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &ret);
		teardown();
		ASSERT_EQ(rc, -EPROTO, "a response shorter than 94h bytes");
	}

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				IDENTIFY_GFD_SZ);
	rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &full);
	ASSERT_EQ(rc, 0, "a response of 94h bytes");
	memset(&rsp[IDENTIFY_GFD_SZ], 0xee, 4);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &ret);
	teardown();
	ASSERT_EQ(rc, 0, "a response longer than 94h bytes");
	ASSERT_EQ(memcmp(&ret, &full, sizeof(ret)), 0,
		  "decoded as one of 94h bytes");
	return 0;
}

/* The length of the Get GFD Status response (Table 8-354) */
#define GFD_STATUS_SZ 0x0b

/*
 * Get GFD Status (4901h): no request payload; the response of Table
 * 8-354, its reserved bits cleared
 */
static int test_cmd_memdev_get_gfd_status(void)
{
	struct cxlmi_cmd_memdev_get_gfd_status_rsp ret;
	uint8_t rsp[GFD_STATUS_SZ], payload[16];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	rsp[0] = 0x80 | 0x10 | (2 << 2) | 0x03; /* CXL Reset, bit 4, Error */
	rsp[1] = 0xf0 | 0x05;			/* PBR mode */
	rsp[2] = 0xc0 | 0x10;			/* Max Link Width x16 */
	rsp[3] = 0xc0 | 0x08;			/* Negotiated Link Width x8 */
	rsp[4] = 0xc0 | 0x3f;			/* Supported Link Speeds */
	rsp[5] = 0xc0 | 0x06;			/* Max Link Speed */
	rsp[6] = 0xc0 | 0x05;			/* Current Link Speed */
	rsp[7] = 0x04;				/* LTSSM L0 */
	rsp[8] = 0x03;				/* First Negotiated Lane */
	write_le16(&rsp[9], 0xfff0 | 0x0a);	/* Link State Flags */

	ASSERT_EQ(sizeof(ret), GFD_STATUS_SZ, "the response is 0Bh bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x01, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_gfd_status(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x01, "command should be 01h");
	ASSERT_EQ(payload_size, 0, "no request payload");

	ASSERT_EQ(ret.status, 0x80 | (2 << 2) | 0x03,
		  "status bit 4 must be cleared");
	ASSERT_TRUE(ret.status & CXLMI_GFD_STATUS_DEVICE_FATAL, "Device Fatal");
	ASSERT_TRUE(ret.status & CXLMI_GFD_STATUS_FW_HALT, "FW Halt");
	ASSERT_EQ((ret.status >> CXLMI_GFD_STATUS_MEDIA_SHIFT) &
		  CXLMI_GFD_STATUS_MEDIA_MASK, 2, "Media Status Error");
	ASSERT_EQ((ret.status >> CXLMI_GFD_STATUS_RESET_NEEDED_SHIFT) &
		  CXLMI_GFD_STATUS_RESET_NEEDED_MASK, 4, "Reset Needed");
	ASSERT_EQ(ret.link_mode, 0x05, "Negotiated Link Mode bits 7:4 cleared");
	ASSERT_EQ(ret.max_link_width, 0x10, "Max Link Width bits 7:6 cleared");
	ASSERT_EQ(ret.negotiated_link_width, 0x08,
		  "Negotiated Link Width bits 7:6 cleared");
	ASSERT_EQ(ret.supported_link_speeds, 0x3f,
		  "Supported Link Speeds Vector bits 7:6 cleared");
	ASSERT_EQ(ret.max_link_speed, 0x06, "Max Link Speed bits 7:6 cleared");
	ASSERT_EQ(ret.current_link_speed, 0x05,
		  "Current Link Speed bits 7:6 cleared");
	ASSERT_EQ(ret.ltssm_state, 0x04, "LTSSM State");
	ASSERT_EQ(ret.first_negotiated_lane, 0x03, "First Negotiated Lane");
	ASSERT_EQ(ret.link_state_flags, 0x0a,
		  "Link State Flags bits 15:4 cleared");
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gfd_status_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_status_rsp ret;
	const uint8_t *b = (const uint8_t *)&ret;
	size_t i;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x01, CXLMI_RET_INTERNAL,
				NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "expected Internal Error");
	for (i = 0; i < sizeof(ret); i++)
		ASSERT_EQ(b[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * A response shorter than 0Bh is refused; a longer one is taken (CXL r4.0
 * Section 8.2.10)
 */
static int test_cmd_memdev_get_gfd_status_length(void)
{
	struct cxlmi_cmd_memdev_get_gfd_status_rsp ret;
	uint8_t rsp[GFD_STATUS_SZ + 1] = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x01, CXLMI_RET_SUCCESS, rsp,
				GFD_STATUS_SZ - 2);
	rc = cxlmi_cmd_memdev_get_gfd_status(test_ep, NULL, &ret);
	ASSERT_EQ(rc, -EPROTO, "a short response");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x01, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_gfd_status(test_ep, NULL, &ret);
	teardown();
	ASSERT_EQ(rc, 0, "a long response");
	return 0;
}

/* A GFD DC Region or DMP Configuration entry (Tables 8-357, 8-363) */
#define GFD_CONFIG_SZ 0x28

/*
 * A GFD DC Region Configuration (Table 8-357), or with @dmp a GFD DMP
 * Configuration (Table 8-363), numbered @n, at @e: Decode Length @n + 1
 * 256 MB units, and a Length of as many bytes, a multiple of the 2 MB
 * Block Size, as Table 8-347 requires and Table 8-363 expects; and every
 * reserved bit and byte set, on purpose, to show they are cleared
 */
static void gfd_config_entry(uint8_t *e, int n, bool dmp)
{
	write_le64(&e[0x00], 0x10000000ULL * (n + 1));	/* Base */
	write_le64(&e[0x08], n + 1);			/* Decode Length */
	write_le64(&e[0x10], GFD_256MB * (n + 1));	/* Length */
	write_le64(&e[0x18], 0x200000ULL);		/* Block Size */
	e[0x20] = 0x83 | (((n + 1) << 2) & 0x7c);	/* bits 1:0, 7 rsvd */
	e[0x21] = dmp ? 0x10 + n : 0xff;		/* DMP Index / rsvd */
	e[0x22] = 0xff;
	e[0x23] = 0xff;
	e[0x24] = 0xfe | (n & 1);			/* Sanitize on Release */
	memset(&e[0x25], 0xff, 3);
}

/* the decoded entry @n of gfd_config_entry() */
static int gfd_config_check(const uint8_t *e, int n, bool dmp)
{
	const struct cxlmi_cmd_memdev_gfd_dc_region_config *r = (void *)e;
	const struct cxlmi_cmd_memdev_gfd_dmp_config *d = (void *)e;

	ASSERT_TRUE(r->base == 0x10000000ULL * (n + 1), "Base");
	ASSERT_TRUE(r->decode_len == (n + 1) * GFD_256MB,
		    "Decode Length in bytes");
	ASSERT_TRUE(r->region_len == GFD_256MB * (n + 1), "Length");
	ASSERT_TRUE(r->block_size == 0x200000ULL, "Block Size");
	ASSERT_EQ(r->attributes, ((n + 1) << 2) & 0x7c,
		  "attribute bits 1:0 and 7 must be cleared");
	if (dmp) {
		ASSERT_EQ(d->dmp_index, 0x10 + n, "DMP Index");
		ASSERT_EQ(d->rsvd[0], 0, "byte 22h must be cleared");
		ASSERT_EQ(d->rsvd[1], 0, "byte 23h must be cleared");
	} else {
		ASSERT_EQ(r->rsvd[0], 0, "byte 21h must be cleared");
		ASSERT_EQ(r->rsvd[1], 0, "byte 22h must be cleared");
		ASSERT_EQ(r->rsvd[2], 0, "byte 23h must be cleared");
	}
	ASSERT_EQ(r->sanitize_on_release, n & 1,
		  "Sanitize on Release bits 7:1 must be cleared");
	ASSERT_EQ(r->rsvd2[0] | r->rsvd2[1] | r->rsvd2[2], 0,
		  "bytes 25h-27h must be cleared");
	return 0;
}

/* A Get GFD DC Region Configuration response of @n regions, at @r */
static size_t gfd_region_config_rsp(uint8_t *r, int n, int avail)
{
	uint8_t *c;
	int i;

	r[0] = 0xff;				/* Reserved */
	r[1] = 0xff;
	r[2] = avail;				/* Number of Available Regions */
	r[3] = n;				/* Number of Regions Returned */
	for (i = 0; i < n; i++)
		gfd_config_entry(&r[4 + i * GFD_CONFIG_SZ], i, false);
	c = &r[4 + n * GFD_CONFIG_SZ];
	write_le32(&c[0], 0x01020304);		/* Total Supported Extents */
	write_le32(&c[4], 0x05060708);		/* Available Extents */
	write_le32(&c[8], 0x090a0b0c);		/* Total Supported Tags */
	write_le32(&c[12], 0x0d0e0f10);		/* Available Tags */
	return 4 + n * GFD_CONFIG_SZ + 0x10;
}

/*
 * Get GFD DC Region Configuration (4902h): the request of Table 8-355,
 * and the response of Tables 8-356 and 8-357 decoded, the counters read
 * after the regions returned
 */
static int test_cmd_memdev_get_gfd_dc_region_config(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp ret;
	uint8_t rsp[4 + 8 * GFD_CONFIG_SZ + 0x10], payload[16];
	size_t payload_size = sizeof(payload), len;
	const uint8_t *b = (const uint8_t *)&ret;
	uint8_t cmd_set, cmd;
	int i, rc;

	memset(&req, 0xff, sizeof(req));
	req.region_cnt = 3;
	req.start_region_id = 1;
	len = gfd_region_config_rsp(rsp, 2, 8);

	ASSERT_EQ(sizeof(ret), 0x154, "the response has room for 8 regions");
	ASSERT_EQ(sizeof(ret.region_configs[0]), GFD_CONFIG_SZ,
		  "a region is 28h bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x02, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL, &req,
						       &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x02, "command should be 02h");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(payload[0], 0, "byte 0h must be 0");
	ASSERT_EQ(payload[1], 0, "byte 1h must be 0");
	ASSERT_EQ(payload[2], 3, "Region Count");
	ASSERT_EQ(payload[3], 1, "Starting Region Index");

	ASSERT_EQ(ret.rsvd[0] | ret.rsvd[1], 0, "bytes 0h-1h must be cleared");
	ASSERT_EQ(ret.num_regions, 8, "Number of Available Regions");
	ASSERT_EQ(ret.regions_returned, 2, "Number of Regions Returned");
	for (i = 0; i < 2; i++)
		if (gfd_config_check((const uint8_t *)&ret.region_configs[i],
				     i, false))
			return 1;
	for (i = 4 + 2 * GFD_CONFIG_SZ; i < 4 + 8 * GFD_CONFIG_SZ; i++)
		ASSERT_EQ(b[i], 0, "regions not returned must be cleared");
	ASSERT_TRUE(ret.num_extents_supported == 0x01020304,
		    "Total Number of Supported Extents");
	ASSERT_TRUE(ret.num_extents_available == 0x05060708,
		    "Number of Available Extents");
	ASSERT_TRUE(ret.num_tags_supported == 0x090a0b0c,
		    "Total Number of Supported Tags");
	ASSERT_TRUE(ret.num_tags_available == 0x0d0e0f10,
		    "Number of Available Tags");
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gfd_dc_region_config_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp ret;
	const uint8_t *b = (const uint8_t *)&ret;
	size_t i;
	int rc;

	req.region_cnt = 1;
	req.start_region_id = 9;
	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x02, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL, &req,
						       &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret); i++)
		ASSERT_EQ(b[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * More regions than asked for, in a reply that holds them: refused, the
 * count 0 and the regions untouched
 */
static int test_cmd_memdev_get_gfd_dc_region_config_too_many(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp ret;
	uint8_t rsp[4 + 8 * GFD_CONFIG_SZ + 0x10];
	const uint8_t *b = (const uint8_t *)ret.region_configs;
	size_t len, i;
	int rc;

	req.region_cnt = 1;
	len = gfd_region_config_rsp(rsp, 2, 8);
	memset(&ret, 0x5a, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x02, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL, &req,
						       &ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more regions than requested not rejected");
	ASSERT_EQ(ret.regions_returned, 0, "regions reported to the caller");
	for (i = 0; i < sizeof(ret.region_configs); i++)
		ASSERT_EQ(b[i], 0x5a, "regions written for a refused reply");
	return 0;
}

/*
 * 8 regions fill the response exactly; a Region Count past 8 is sent as
 * given, and 8 returned is not too many
 */
static int test_cmd_memdev_get_gfd_dc_region_config_max(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp ret;
	uint8_t rsp[4 + 8 * GFD_CONFIG_SZ + 0x10 + 4] = {0}, payload[8];
	size_t payload_size, len;
	int i, rc, cnt;

	len = gfd_region_config_rsp(rsp, 8, 8);
	for (cnt = 8; cnt <= 9; cnt++) {
		req.region_cnt = cnt;
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x02,
					CXLMI_RET_SUCCESS, rsp, len);
		rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL,
							       &req, &ret);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "8 regions");
		ASSERT_EQ(payload[2], cnt, "Region Count sent as given");
		ASSERT_EQ(ret.regions_returned, 8, "8 regions returned");
		for (i = 0; i < 8; i++)
			if (gfd_config_check(
				    (const uint8_t *)&ret.region_configs[i], i,
				    false))
				return 1;
		ASSERT_TRUE(ret.num_tags_available == 0x0d0e0f10,
			    "counters after 8 regions");
	}

	/*
	 * Bytes after the counters of 8 regions, more than the room asked
	 * for: fields appended by a later revision (CXL r4.0 Section 8.2.10),
	 * cut off and ignored
	 */
	memset(&rsp[len], 0xee, 4);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x02, CXLMI_RET_SUCCESS, rsp,
				len + 4);
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL, &req,
						       &ret);
	teardown();
	ASSERT_EQ(rc, 0, "a reply longer than 8 regions and counters");
	ASSERT_EQ(ret.regions_returned, 8, "8 regions returned");
	ASSERT_TRUE(ret.num_tags_available == 0x0d0e0f10,
		    "counters after 8 regions, not the bytes after them");
	return 0;
}

/*
 * The counters are at 4h + 28h * N: a reply cut before their end is
 * refused, for N 0, 1 and 8
 */
static int test_cmd_memdev_get_gfd_dc_region_config_trailing(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp ret;
	uint8_t rsp[4 + 8 * GFD_CONFIG_SZ + 0x10];
	static const int ns[] = { 0, 1, 8 };
	size_t len, i;
	int rc;

	req.region_cnt = 8;
	for (i = 0; i < sizeof(ns) / sizeof(ns[0]); i++) {
		len = gfd_region_config_rsp(rsp, ns[i], 8);

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x02,
					CXLMI_RET_SUCCESS, rsp, len);
		rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL,
							       &req, &ret);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "the counters whole");
		ASSERT_EQ(ret.regions_returned, ns[i], "regions returned");
		ASSERT_TRUE(ret.num_extents_supported == 0x01020304,
			    "Total Number of Supported Extents at 4h + 28h * N");

		cxlmi_mock_set_response(test_ep, GFD_SET, 0x02,
					CXLMI_RET_SUCCESS, rsp, len - 1);
		memset(&ret, 0x5a, sizeof(ret));
		rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(test_ep, NULL,
							       &req, &ret);
		teardown();
		ASSERT_EQ(rc, -EPROTO, "the counters cut");
		ASSERT_EQ(ret.regions_returned, 0, "regions reported");
	}
	return 0;
}

/*
 * A Set GFD DC Region Configuration request, Decode Length @dl bytes.
 * Block Size, Base and Length are byte patterns, on purpose not a valid
 * geometry, to show where each byte goes; reserved bits are set.
 */
static void set_gfd_region_req(
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req *req, uint64_t dl)
{
	memset(req, 0xff, sizeof(*req));
	req->region_id = 5;
	req->block_size = 0x0102030405060708ULL;
	req->sanitize_on_release = 0xff;
	req->base = 0x1112131415161718ULL;
	req->decode_len = dl;
	req->region_len = 0x2122232425262728ULL;
}

/*
 * Set GFD DC Region Configuration (4903h): the request of Table 8-358,
 * reserved bits and bytes sent as 0, the Decode Length in 256 MB units;
 * the response is a header
 */
static int test_cmd_memdev_set_gfd_dc_region_config(void)
{
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req req;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int i, rc;

	set_gfd_region_req(&req, 3 * GFD_256MB);

	ASSERT_EQ(sizeof(req), 0x28, "the request is 28h bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x03, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_set_gfd_dc_region_config(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x03, "command should be 03h");
	ASSERT_EQ(payload_size, 0x28, "request payload is 28h bytes");
	ASSERT_EQ(payload[0], 5, "Region ID");
	for (i = 1; i < 4; i++)
		ASSERT_EQ(payload[i], 0, "bytes 1h-3h must be 0");
	ASSERT_TRUE(read_le64(&payload[0x04]) == 0x0102030405060708ULL,
		    "Region Block Size");
	ASSERT_EQ(payload[0x0c], 0x01, "Sanitize on Release bits 7:1 must be 0");
	for (i = 0x0d; i < 0x10; i++)
		ASSERT_EQ(payload[i], 0, "bytes 0Dh-0Fh must be 0");
	ASSERT_TRUE(read_le64(&payload[0x10]) == 0x1112131415161718ULL,
		    "Region Base");
	ASSERT_TRUE(read_le64(&payload[0x18]) == 3,
		    "Region Decode Length in 256 MB units");
	ASSERT_TRUE(read_le64(&payload[0x20]) == 0x2122232425262728ULL,
		    "Region Length");
	return 0;
}

/* A Decode Length that is not a multiple of 256 MB is refused, unsent */
static int test_cmd_memdev_set_gfd_dc_region_config_decode_len(void)
{
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req req;
	static const uint64_t bad[] = { 1, GFD_256MB - 1, GFD_256MB + 0x40,
					0xffffffffffffffffULL };
	unsigned int sent;
	size_t i;
	int rc;

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		set_gfd_region_req(&req, bad[i]);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x03,
					CXLMI_RET_SUCCESS, NULL, 0);
		rc = cxlmi_cmd_memdev_set_gfd_dc_region_config(test_ep, NULL,
							       &req);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		teardown();
		ASSERT_EQ(rc, -EINVAL, "Decode Length not a multiple of 256 MB");
		ASSERT_EQ(sent, 0, "nothing sent");
	}

	set_gfd_region_req(&req, 0);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x03, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_set_gfd_dc_region_config(test_ep, NULL, &req);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "a Decode Length of 0");
	return 0;
}

/* A return code is returned as is */
static int test_cmd_memdev_set_gfd_dc_region_config_error(void)
{
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req req;
	int rc;

	set_gfd_region_req(&req, GFD_256MB);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x03, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	rc = cxlmi_cmd_memdev_set_gfd_dc_region_config(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected Unsupported");
	return 0;
}

/* A Get GFD DMP Configuration response of @n DMPs, at @r */
static size_t gfd_dmp_config_rsp(uint8_t *r, int n, int avail)
{
	int i;

	r[0] = 0xff;				/* Reserved */
	r[1] = 0xff;
	r[2] = avail;				/* Number of Available DMPs */
	r[3] = n;				/* DMP Configurations Returned */
	for (i = 0; i < n; i++)
		gfd_config_entry(&r[4 + i * GFD_CONFIG_SZ], i, true);
	return 4 + n * GFD_CONFIG_SZ;
}

/*
 * Get GFD DMP Configuration (4905h): the request of Table 8-361, and the
 * response of Tables 8-362 and 8-363 decoded
 */
static int test_cmd_memdev_get_gfd_dmp_config(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req;
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp ret;
	uint8_t rsp[4 + 4 * GFD_CONFIG_SZ], payload[16];
	size_t payload_size = sizeof(payload), len;
	const uint8_t *b = (const uint8_t *)&ret;
	uint8_t cmd_set, cmd;
	int i, rc;

	memset(&req, 0xff, sizeof(req));
	req.dmp_cnt = 4;
	req.start_dmp_index = 2;
	len = gfd_dmp_config_rsp(rsp, 2, 4);

	ASSERT_EQ(sizeof(ret), 0xa4, "the response has room for 4 DMPs");
	ASSERT_EQ(sizeof(ret.dmp_configs[0]), GFD_CONFIG_SZ, "a DMP is 28h");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x05, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x05, "command should be 05h");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(payload[0] | payload[1], 0, "bytes 0h-1h must be 0");
	ASSERT_EQ(payload[2], 4, "DMP Count");
	ASSERT_EQ(payload[3], 2, "Starting DMP Index");

	ASSERT_EQ(ret.rsvd[0] | ret.rsvd[1], 0, "bytes 0h-1h must be cleared");
	ASSERT_EQ(ret.num_dmps, 4, "Number of Available DMPs");
	ASSERT_EQ(ret.dmps_returned, 2, "Number of DMP Configurations Returned");
	for (i = 0; i < 2; i++)
		if (gfd_config_check((const uint8_t *)&ret.dmp_configs[i], i,
				     true))
			return 1;
	for (i = 4 + 2 * GFD_CONFIG_SZ; i < (int)sizeof(ret); i++)
		ASSERT_EQ(b[i], 0, "DMPs not returned must be cleared");
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gfd_dmp_config_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp ret;
	const uint8_t *b = (const uint8_t *)&ret;
	size_t i;
	int rc;

	req.dmp_cnt = 1;
	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x05, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected Unsupported");
	for (i = 0; i < sizeof(ret); i++)
		ASSERT_EQ(b[i], 0x5a, "output written for a failed command");
	return 0;
}

/* More DMPs than asked for, in a reply that holds them: refused */
static int test_cmd_memdev_get_gfd_dmp_config_too_many(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp ret;
	uint8_t rsp[4 + 4 * GFD_CONFIG_SZ];
	const uint8_t *b = (const uint8_t *)ret.dmp_configs;
	size_t len, i;
	int rc;

	req.dmp_cnt = 2;
	len = gfd_dmp_config_rsp(rsp, 3, 4);
	memset(&ret, 0x5a, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x05, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more DMPs than requested not rejected");
	ASSERT_EQ(ret.dmps_returned, 0, "DMPs reported to the caller");
	for (i = 0; i < sizeof(ret.dmp_configs); i++)
		ASSERT_EQ(b[i], 0x5a, "DMPs written for a refused reply");
	return 0;
}

/* 4 DMPs fill the response exactly; 5 asked for is sent as given */
static int test_cmd_memdev_get_gfd_dmp_config_max(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp ret;
	uint8_t rsp[4 + 4 * GFD_CONFIG_SZ + 4] = {0}, payload[8];
	size_t payload_size = sizeof(payload), len;
	int i, rc;

	req.dmp_cnt = 5;
	len = gfd_dmp_config_rsp(rsp, 4, 4);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x05, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4 DMPs");
	ASSERT_EQ(payload[2], 5, "DMP Count sent as given");
	ASSERT_EQ(ret.dmps_returned, 4, "4 DMPs returned");
	for (i = 0; i < 4; i++)
		if (gfd_config_check((const uint8_t *)&ret.dmp_configs[i], i,
				     true)) {
			teardown();
			return 1;
		}

	/*
	 * bytes after 4 DMPs, more than the room asked for: fields appended
	 * by a later revision (CXL r4.0 Section 8.2.10), cut off and ignored
	 */
	memset(&rsp[len], 0xee, 4);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x05, CXLMI_RET_SUCCESS, rsp,
				len + 4);
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(test_ep, NULL, &req, &ret);
	teardown();
	ASSERT_EQ(rc, 0, "a reply longer than 4 DMPs");
	ASSERT_EQ(ret.dmps_returned, 4, "4 DMPs returned");
	return 0;
}

/* Fewer DMPs than the reply reports */
static int test_cmd_memdev_get_gfd_dmp_config_short(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp ret;
	uint8_t rsp[4 + 4 * GFD_CONFIG_SZ];
	size_t len;
	int rc;

	req.dmp_cnt = 4;
	len = gfd_dmp_config_rsp(rsp, 2, 4);
	memset(&ret, 0x5a, sizeof(ret));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x05, CXLMI_RET_SUCCESS, rsp,
				len - 1);
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "DMPs missing from the response not rejected");
	ASSERT_EQ(ret.dmps_returned, 0, "DMPs reported to the caller");
	return 0;
}

/* A Set GFD DMP Configuration request with room for @n DMPs */
#define SET_GFD_DMP_REQ(req, n)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_dmp_config_req) + \
			  (n) * sizeof(struct cxlmi_cmd_memdev_gfd_dmp_config)]; \
	struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *req =		\
		(struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *)req##_buf

/*
 * DMP @n of a Set GFD DMP Configuration request, its Length its Decode
 * Length, as Table 8-363 expects; every reserved bit set, on purpose
 */
static void set_gfd_dmp_entry(struct cxlmi_cmd_memdev_gfd_dmp_config *d,
			      int n)
{
	memset(d, 0xff, sizeof(*d));
	d->base = 0x10000000ULL * (n + 1);
	d->decode_len = (n + 2) * GFD_256MB;
	d->len = (n + 2) * GFD_256MB;
	d->block_size = 0x40ULL << n;
	d->attributes = 0xff;
	d->dmp_index = 0x30 + n;
	d->sanitize_on_release = 0xfe | (n & 1);
}

/*
 * Set GFD DMP Configuration (4906h): the request of Tables 8-364 and
 * 8-363, reserved bits and bytes sent as 0, the Decode Lengths in 256 MB
 * units, the attributes and DMP Index as given
 */
static int test_cmd_memdev_set_gfd_dmp_config(void)
{
	SET_GFD_DMP_REQ(req, 2);
	uint8_t payload[128], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int n, rc;

	memset(req, 0xff, sizeof(*req));
	req->dmp_cnt = 2;
	req->start_dmp_index = 1;
	for (n = 0; n < 2; n++)
		set_gfd_dmp_entry(&req->dmp_configs[n], n);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x06, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_set_gfd_dmp_config(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x06, "command should be 06h");
	ASSERT_EQ(payload_size, 4 + 2 * GFD_CONFIG_SZ,
		  "request payload is 4 + 28h per DMP");
	ASSERT_EQ(payload[0] | payload[1], 0, "bytes 0h-1h must be 0");
	ASSERT_EQ(payload[2], 2, "DMP Count");
	ASSERT_EQ(payload[3], 1, "Starting DMP Index");
	for (n = 0; n < 2; n++) {
		const uint8_t *e = &payload[4 + n * GFD_CONFIG_SZ];

		ASSERT_TRUE(read_le64(&e[0x00]) == 0x10000000ULL * (n + 1),
			    "DMP Base");
		ASSERT_TRUE(read_le64(&e[0x08]) == (uint64_t)n + 2,
			    "DMP Decode Length in 256 MB units");
		ASSERT_TRUE(read_le64(&e[0x10]) == (n + 2) * GFD_256MB,
			    "DMP Length");
		ASSERT_TRUE(read_le64(&e[0x18]) == 0x40ULL << n,
			    "DMP Block Size");
		ASSERT_EQ(e[0x20], 0x7c, "attribute bits 1:0 and 7 must be 0");
		ASSERT_EQ(e[0x21], 0x30 + n, "DMP Index as given");
		ASSERT_EQ(e[0x22] | e[0x23], 0, "bytes 22h-23h must be 0");
		ASSERT_EQ(e[0x24], n & 1, "Sanitize on Release bits 7:1 must be 0");
		ASSERT_EQ(e[0x25] | e[0x26] | e[0x27], 0,
			  "bytes 25h-27h must be 0");
	}
	return 0;
}

/* A Decode Length that is not a multiple of 256 MB is refused, unsent */
static int test_cmd_memdev_set_gfd_dmp_config_decode_len(void)
{
	SET_GFD_DMP_REQ(req, 2);
	unsigned int sent;
	int rc;

	memset(req, 0, sizeof(*req));
	req->dmp_cnt = 2;
	set_gfd_dmp_entry(&req->dmp_configs[0], 0);
	set_gfd_dmp_entry(&req->dmp_configs[1], 1);
	req->dmp_configs[1].decode_len = GFD_256MB + 0x1000;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x06, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_set_gfd_dmp_config(test_ep, NULL, req);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	teardown();

	ASSERT_EQ(rc, -EINVAL, "Decode Length not a multiple of 256 MB");
	ASSERT_EQ(sent, 0, "nothing sent");
	return 0;
}

/* A return code is returned as is */
static int test_cmd_memdev_set_gfd_dmp_config_error(void)
{
	SET_GFD_DMP_REQ(req, 1);
	int rc;

	memset(req, 0, sizeof(*req));
	req->dmp_cnt = 1;
	set_gfd_dmp_entry(&req->dmp_configs[0], 0);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x06, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_set_gfd_dmp_config(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* The fixed part of a GFD extent list response (Table 8-360), and an extent */
#define GFD_EXTENT_HDR_SZ 0x18
#define GFD_EXTENT_SZ 0x28
#define GFD_EXTENT_LIST_SZ(n) (GFD_EXTENT_HDR_SZ + (n) * GFD_EXTENT_SZ)
/* the most extents a response carries (CCI_PAYLOAD_MAX) */
#define GFD_EXTENT_MAX ((CCI_PAYLOAD_MAX - GFD_EXTENT_HDR_SZ) / GFD_EXTENT_SZ)

/*
 * A GFD extent list response (Tables 8-360, 8-366, 8-368) of @n extents,
 * reporting @returned, at @r: every reserved bit and byte set
 */
static size_t gfd_extent_list_rsp(uint8_t *r, int n, uint32_t returned)
{
	int i;

	memset(r, 0xff, GFD_EXTENT_LIST_SZ(n));
	write_le16(&r[0x00], 0x1234);		/* GrpID */
	write_le32(&r[0x04], 0x05060708);	/* Starting Extent Index */
	write_le32(&r[0x08], returned);		/* Returned Extent Count */
	write_le32(&r[0x0c], 0x0a0b0c0d);	/* Total Extent Count */
	write_le32(&r[0x10], 0x11121314);	/* Generation Number */
	for (i = 0; i < n; i++) {
		uint8_t *e = &r[GFD_EXTENT_LIST_SZ(i)];
		int k;

		/* bits 5:0 of the Starting DPA are reserved */
		write_le64(&e[0x00], 0x1000000000ULL * (i + 1) | 0x3f);
		write_le64(&e[0x08], 0x10000000ULL << i);
		for (k = 0; k < 0x10; k++)
			e[0x10 + k] = 0xa0 + i * 0x10 + k;
		write_le16(&e[0x20], 0x0102 + i);
	}
	return GFD_EXTENT_LIST_SZ(n);
}

/* the decoded response of gfd_extent_list_rsp() with @n extents */
static int gfd_extent_list_check(
	const struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret,
	uint32_t n)
{
	uint32_t i;
	int k;

	ASSERT_EQ(ret->grp_id, 0x1234, "GrpID");
	ASSERT_EQ(ret->rsvd[0] | ret->rsvd[1], 0, "bytes 2h-3h must be cleared");
	ASSERT_TRUE(ret->start_extent_index == 0x05060708,
		    "Starting Extent Index");
	ASSERT_TRUE(ret->extents_returned == n, "Returned Extent Count");
	ASSERT_TRUE(ret->total_extents == 0x0a0b0c0d, "Total Extent Count");
	ASSERT_TRUE(ret->list_generation_num == 0x11121314,
		    "Extent List Generation Number");
	ASSERT_EQ(ret->rsvd2[0] | ret->rsvd2[1] | ret->rsvd2[2] | ret->rsvd2[3],
		  0, "bytes 14h-17h must be cleared");
	for (i = 0; i < n; i++) {
		const struct cxlmi_cmd_memdev_gfd_extent *x = &ret->extents[i];

		ASSERT_TRUE(x->start_dpa == 0x1000000000ULL * (i + 1),
			    "Starting DPA bits 5:0 must be cleared");
		ASSERT_TRUE(x->len == 0x10000000ULL << i, "Length");
		for (k = 0; k < 0x10; k++)
			ASSERT_EQ(x->tag[k], 0xa0 + i * 0x10 + k, "Tag");
		ASSERT_EQ(x->shared_seq, 0x0102 + i, "Shared Extent Sequence");
		for (k = 0; k < 6; k++)
			ASSERT_EQ(x->rsvd[k], 0, "bytes 22h-27h must be cleared");
	}
	return 0;
}

/*
 * Get GFD DC Region Extent Lists (4904h): the request of Table 8-359,
 * and the response of Tables 8-360 and 8-230 decoded
 */
static int test_cmd_memdev_get_gfd_dc_region_extent_lists(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req req;
	uint8_t rsp[GFD_EXTENT_LIST_SZ(2)], ret_buf[GFD_EXTENT_LIST_SZ(3)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	uint8_t payload[32], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len, i;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.grp_id = 0xabcd;
	req.extent_count = 3;
	req.start_extent_index = 0x01020304;
	len = gfd_extent_list_rsp(rsp, 2, 2);

	ASSERT_EQ(sizeof(req), 0x0c, "the request is 0Ch bytes");
	ASSERT_EQ(sizeof(*ret), GFD_EXTENT_HDR_SZ, "the response header is 18h");
	ASSERT_EQ(sizeof(ret->extents[0]), GFD_EXTENT_SZ, "an extent is 28h");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x04, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(test_ep, NULL, &req,
							 ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x04, "command should be 04h");
	ASSERT_EQ(payload_size, 0x0c, "request payload is 0Ch bytes");
	ASSERT_EQ(read_le16(&payload[0]), 0xabcd, "GrpID");
	ASSERT_EQ(payload[2] | payload[3], 0, "bytes 2h-3h must be 0");
	ASSERT_TRUE(read_le32(&payload[4]) == 3, "Extent Count");
	ASSERT_TRUE(read_le32(&payload[8]) == 0x01020304,
		    "Starting Extent Index");
	if (gfd_extent_list_check(ret, 2))
		return 1;
	for (i = 0; i < GFD_EXTENT_SZ; i++)
		ASSERT_EQ(((uint8_t *)&ret->extents[2])[i], 0x5a,
			  "wrote past the extents returned");
	return 0;
}

/* Extent Count 0: the totals, and no extent */
static int test_cmd_memdev_get_gfd_dc_region_extent_lists_zero(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req req = {0};
	uint8_t rsp[GFD_EXTENT_LIST_SZ(0)], ret_buf[GFD_EXTENT_LIST_SZ(0)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload), len;
	int rc;

	len = gfd_extent_list_rsp(rsp, 0, 0);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x04, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(test_ep, NULL, &req,
							 ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(read_le32(&payload[4]) == 0, "Extent Count 0 sent");
	return gfd_extent_list_check(ret, 0);
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gfd_dc_region_extent_lists_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req req = {0};
	uint8_t ret_buf[GFD_EXTENT_LIST_SZ(1)];
	size_t i;
	int rc;

	req.extent_count = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x04, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(test_ep, NULL, &req,
							 (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/* A GFD Dynamic Capacity Add request with room for @n extents */
#define GFD_DC_REQ(T, req, n)						\
	uint8_t req##_buf[sizeof(struct T) +				\
			  (n) * sizeof(struct cxlmi_cmd_memdev_gfd_extent)]; \
	struct T *req = (struct T *)req##_buf

/* the three commands that return a GFD extent list, by opcode */
static int gfd_extent_cmd(int op, uint32_t room,
		       struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_add_req, add, 0);
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_release_req, rel, 0);
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req get = {0};

	memset(add_buf, 0, sizeof(add_buf));
	memset(rel_buf, 0, sizeof(rel_buf));
	switch (op) {
	case 0x04:
		get.extent_count = room;
		return cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(test_ep, NULL,
								   &get, ret);
	case 0x07:
		add->selection_policy = CXLMI_GFD_SELECTION_FREE;
		add->length = GFD_256MB;
		add->max_rsp_extents = room;
		return cxlmi_cmd_memdev_gfd_dc_add(test_ep, NULL, add, ret);
	default:
		rel->flags = CXLMI_GFD_REMOVAL_TAG_BASED;
		rel->length = GFD_256MB;
		rel->max_rsp_extents = room;
		return cxlmi_cmd_memdev_gfd_dc_release(test_ep, NULL, rel, ret);
	}
}

static const int gfd_extent_ops[] = { 0x04, 0x07, 0x08 };

/*
 * More extents than asked for, in a reply that holds them: refused, the
 * count 0, and nothing written past the room asked for
 */
static int test_cmd_memdev_gfd_extent_list_too_many(void)
{
	uint8_t rsp[GFD_EXTENT_LIST_SZ(3)], ret_buf[GFD_EXTENT_LIST_SZ(3)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	size_t len, i, k;
	int rc;

	len = gfd_extent_list_rsp(rsp, 3, 3);
	for (i = 0; i < 3; i++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, gfd_extent_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		rc = gfd_extent_cmd(gfd_extent_ops[i], 2, ret);
		teardown();

		ASSERT_EQ(rc, -EOVERFLOW, "more extents than requested");
		ASSERT_EQ(ret->extents_returned, 0, "extents reported");
		for (k = 0; k < 2 * GFD_EXTENT_SZ; k++)
			ASSERT_EQ(((uint8_t *)ret->extents)[k], 0x5a,
				  "extents written for a refused reply");
	}
	return 0;
}

/* Fewer extents than the reply reports */
static int test_cmd_memdev_gfd_extent_list_short(void)
{
	uint8_t rsp[GFD_EXTENT_LIST_SZ(2)], ret_buf[GFD_EXTENT_LIST_SZ(4)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	size_t len, i;
	int rc;

	len = gfd_extent_list_rsp(rsp, 2, 2);
	for (i = 0; i < 3; i++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, gfd_extent_ops[i],
					CXLMI_RET_SUCCESS, rsp, len - 1);
		rc = gfd_extent_cmd(gfd_extent_ops[i], 4, ret);
		teardown();

		ASSERT_EQ(rc, -EPROTO, "extents missing from the response");
		ASSERT_EQ(ret->extents_returned, 0, "extents reported");
	}
	return 0;
}

/*
 * A reply longer than the room asked for, whose count is within it: the
 * bytes after the extents it reports are fields appended by a later
 * revision (CXL r4.0 Section 8.2.10), cut off by the strict mock, as
 * MCTP gives the command no more than its buffer holds, and by the other
 */
static int test_cmd_memdev_gfd_extent_list_long(void)
{
	uint8_t rsp[GFD_EXTENT_LIST_SZ(3)], ret_buf[GFD_EXTENT_LIST_SZ(2)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	size_t len, i;
	int rc;

	len = gfd_extent_list_rsp(rsp, 3, 2);
	for (i = 0; i < 3; i++) {
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GFD_SET, gfd_extent_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		rc = gfd_extent_cmd(gfd_extent_ops[i], 2, ret);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");
		if (gfd_extent_list_check(ret, 2)) {
			teardown();
			return 1;
		}

		cxlmi_mock_set_strict(test_ep, false);
		cxlmi_mock_set_response(test_ep, GFD_SET, gfd_extent_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		rc = gfd_extent_cmd(gfd_extent_ops[i], 2, ret);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
		if (gfd_extent_list_check(ret, 2))
			return 1;
	}
	return 0;
}

/*
 * A count past what a response carries is sent brought down to that, in
 * 4904h Extent Count and 4907h/4908h Max Response Extent List Size
 */
static int test_cmd_memdev_gfd_extent_list_huge_count(void)
{
	uint8_t rsp[GFD_EXTENT_LIST_SZ(2)], ret_buf[GFD_EXTENT_LIST_SZ(2)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	uint8_t payload[64];
	size_t payload_size, len, i;
	int rc;

	len = gfd_extent_list_rsp(rsp, 2, 2);
	for (i = 0; i < 3; i++) {
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, gfd_extent_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		/* times the size of an extent, this does not fit in 32 bits */
		rc = gfd_extent_cmd(gfd_extent_ops[i], 0xffffffff, ret);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_TRUE(read_le32(&payload[gfd_extent_ops[i] == 4 ? 4 : 0x20]) ==
			    GFD_EXTENT_MAX, "the count sent brought down");
		if (gfd_extent_list_check(ret, 2))
			return 1;
	}
	return 0;
}

/* extent @n of a 4907h/4908h request, every reserved bit and byte set */
static void gfd_req_extent(struct cxlmi_cmd_memdev_gfd_extent *x, int n)
{
	int k;

	memset(x, 0xff, sizeof(*x));
	x->start_dpa = 0x2000000000ULL * (n + 1) | 0x3f;
	x->len = 0x20000000ULL << n;
	for (k = 0; k < 0x10; k++)
		x->tag[k] = 0x30 + n * 0x10 + k;
	x->shared_seq = 0x0a0b + n;
}

/* extent @n of gfd_req_extent() on the wire, at @e */
static int gfd_req_extent_check(const uint8_t *e, int n)
{
	int k;

	ASSERT_TRUE(read_le64(&e[0x00]) == 0x2000000000ULL * (n + 1),
		    "Starting DPA bits 5:0 must be 0");
	ASSERT_TRUE(read_le64(&e[0x08]) == 0x20000000ULL << n, "Length");
	for (k = 0; k < 0x10; k++)
		ASSERT_EQ(e[0x10 + k], 0x30 + n * 0x10 + k, "Tag");
	ASSERT_EQ(read_le16(&e[0x20]), 0x0a0b + n, "Shared Extent Sequence");
	for (k = 0x22; k < 0x28; k++)
		ASSERT_EQ(e[k], 0, "bytes 22h-27h must be 0");
	return 0;
}

/*
 * GFD Dynamic Capacity Add (4907h): the request of Tables 8-365 and
 * 8-230, Prescriptive with 2 extents, and the response of Table 8-366
 */
static int test_cmd_memdev_gfd_dc_add(void)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_add_req, req, 2);
	uint8_t rsp[GFD_EXTENT_LIST_SZ(3)], ret_buf[GFD_EXTENT_LIST_SZ(3)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	uint8_t payload[256], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len;
	int k, rc;

	memset(req_buf, 0xff, sizeof(req_buf));
	req->grp_id = 0x0201;
	/* bits 7:4 are reserved */
	req->selection_policy = 0xf0 | CXLMI_GFD_SELECTION_PRESCRIPTIVE;
	req->region_num = 0;
	req->length = 0;
	memset(req->tag, 0, sizeof(req->tag));
	req->extent_count = 2;
	req->max_rsp_extents = 3;
	gfd_req_extent(&req->extents[0], 0);
	gfd_req_extent(&req->extents[1], 1);
	len = gfd_extent_list_rsp(rsp, 3, 3);

	ASSERT_EQ(sizeof(*req), 0x24, "the request header is 24h bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x07, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_gfd_dc_add(test_ep, NULL, req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x07, "command should be 07h");
	ASSERT_EQ(payload_size, 0x24 + 2 * GFD_EXTENT_SZ,
		  "request payload is 24h + 28h per extent");
	ASSERT_EQ(read_le16(&payload[0x00]), 0x0201, "GrpID");
	ASSERT_EQ(payload[0x02], CXLMI_GFD_SELECTION_PRESCRIPTIVE,
		  "Selection Policy bits 7:4 must be 0");
	ASSERT_EQ(payload[0x03], 0, "Region Number");
	ASSERT_TRUE(read_le64(&payload[0x04]) == 0, "Length");
	for (k = 0x0c; k < 0x1c; k++)
		ASSERT_EQ(payload[k], 0, "Tag");
	ASSERT_TRUE(read_le32(&payload[0x1c]) == 2, "Extent Count");
	ASSERT_TRUE(read_le32(&payload[0x20]) == 3,
		    "Max Response Extent List Size");
	for (k = 0; k < 2; k++)
		if (gfd_req_extent_check(&payload[0x24 + k * GFD_EXTENT_SZ], k))
			return 1;
	return gfd_extent_list_check(ret, 3);
}

/*
 * The fields reserved under a policy are sent as given: Region Number,
 * Length and Tag for Prescriptive, Length for Enable Shared Access; and
 * Extent Count and the extents under the other policies
 */
static int test_cmd_memdev_gfd_dc_add_as_given(void)
{
	static const uint8_t pol[] = { CXLMI_GFD_SELECTION_FREE,
				       CXLMI_GFD_SELECTION_CONTIGUOUS,
				       CXLMI_GFD_SELECTION_PRESCRIPTIVE,
				       CXLMI_GFD_SELECTION_ENABLE_SHARED_ACCESS };
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_add_req, req, 1);
	uint8_t rsp[GFD_EXTENT_LIST_SZ(0)], ret_buf[GFD_EXTENT_LIST_SZ(1)];
	uint8_t payload[128];
	size_t payload_size, i;
	int k, rc;

	gfd_extent_list_rsp(rsp, 0, 0);
	for (i = 0; i < sizeof(pol); i++) {
		memset(req_buf, 0, sizeof(req_buf));
		req->selection_policy = pol[i];
		req->region_num = 7;
		req->length = 0x0102030405060708ULL;
		for (k = 0; k < 0x10; k++)
			req->tag[k] = 0xc0 + k;
		req->extent_count = 1;
		req->max_rsp_extents = 1;
		gfd_req_extent(&req->extents[0], 0);

		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x07,
					CXLMI_RET_SUCCESS, rsp, sizeof(rsp));
		rc = cxlmi_cmd_memdev_gfd_dc_add(test_ep, NULL, req,
						 (void *)ret_buf);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(payload_size, 0x24 + GFD_EXTENT_SZ, "one extent sent");
		ASSERT_EQ(payload[0x02], pol[i], "Selection Policy");
		ASSERT_EQ(payload[0x03], 7, "Region Number as given");
		ASSERT_TRUE(read_le64(&payload[0x04]) == 0x0102030405060708ULL,
			    "Length as given");
		for (k = 0; k < 0x10; k++)
			ASSERT_EQ(payload[0x0c + k], 0xc0 + k, "Tag as given");
		ASSERT_TRUE(read_le32(&payload[0x1c]) == 1,
			    "Extent Count as given");
		if (gfd_req_extent_check(&payload[0x24], 0))
			return 1;
	}
	return 0;
}

/*
 * A reserved Selection Policy, 4h-Fh, is sent as given, for the GFD to
 * answer: the library refuses no encoding. Bits 7:4 still go out as 0.
 */
static int test_cmd_memdev_gfd_dc_add_reserved_policy(void)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_add_req, req, 0);
	uint8_t ret_buf[GFD_EXTENT_LIST_SZ(1)], payload[64];
	size_t payload_size;
	unsigned int sent;
	int pol, rc;

	for (pol = 4; pol <= 15; pol++) {
		memset(req_buf, 0, sizeof(req_buf));
		req->selection_policy = 0xf0 | pol;
		req->max_rsp_extents = 1;
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x07,
					CXLMI_RET_INPUT, NULL, 0);
		rc = cxlmi_cmd_memdev_gfd_dc_add(test_ep, NULL, req,
						 (void *)ret_buf);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_INPUT, "the GFD's answer");
		ASSERT_EQ(sent, 1, "a reserved Selection Policy sent");
		ASSERT_EQ(payload_size, 0x24, "the request");
		ASSERT_EQ(payload[0x02], pol, "the policy as given, bits 7:4 0");
	}
	return 0;
}

/* More extents than a request carries are refused, and nothing is sent */
static int test_cmd_memdev_gfd_dc_too_many_extents(void)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_add_req, add, 0);
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_release_req, rel, 0);
	uint8_t ret_buf[GFD_EXTENT_LIST_SZ(1)];
	static const uint32_t counts[] = { (CCI_PAYLOAD_MAX - 0x24) / GFD_EXTENT_SZ + 1,
					   0xffffffff };
	unsigned int sent;
	size_t i;
	int rc;

	for (i = 0; i < 2; i++) {
		memset(add_buf, 0, sizeof(add_buf));
		memset(rel_buf, 0, sizeof(rel_buf));
		add->selection_policy = CXLMI_GFD_SELECTION_PRESCRIPTIVE;
		add->extent_count = counts[i];
		rel->flags = CXLMI_GFD_REMOVAL_PRESCRIPTIVE;
		rel->extent_count = counts[i];

		ASSERT_EQ(setup(), 0, "setup failed");
		rc = cxlmi_cmd_memdev_gfd_dc_add(test_ep, NULL, add,
						 (void *)ret_buf);
		ASSERT_EQ(rc, -EINVAL, "4907h: extents past a request");
		rc = cxlmi_cmd_memdev_gfd_dc_release(test_ep, NULL, rel,
						     (void *)ret_buf);
		ASSERT_EQ(rc, -EINVAL, "4908h: extents past a request");
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		teardown();
		ASSERT_EQ(sent, 0, "nothing sent");
	}
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_gfd_dc_add_error(void)
{
	uint8_t ret_buf[GFD_EXTENT_LIST_SZ(1)];
	size_t i;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x07, CXLMI_RET_RESOURCEEXHAUSTED,
				NULL, 0);
	rc = gfd_extent_cmd(0x07, 1, (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_RESOURCEEXHAUSTED, "expected Resources Exhausted");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * GFD Dynamic Capacity Release (4908h): the request of Tables 8-367 and
 * 8-230, Prescriptive with 2 extents, and the response of Table 8-368
 */
static int test_cmd_memdev_gfd_dc_release(void)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_release_req, req, 2);
	uint8_t rsp[GFD_EXTENT_LIST_SZ(1)], ret_buf[GFD_EXTENT_LIST_SZ(1)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	uint8_t payload[256], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len;
	int k, rc;

	memset(req_buf, 0xff, sizeof(req_buf));
	req->grp_id = 0x0403;
	/* bits 4 and 7:6 are reserved */
	req->flags = 0xf0 | CXLMI_GFD_REMOVAL_PRESCRIPTIVE;
	req->length = 0;
	memset(req->tag, 0, sizeof(req->tag));
	req->extent_count = 2;
	req->max_rsp_extents = 1;
	gfd_req_extent(&req->extents[0], 0);
	gfd_req_extent(&req->extents[1], 1);
	len = gfd_extent_list_rsp(rsp, 1, 1);

	ASSERT_EQ(sizeof(*req), 0x24, "the request header is 24h bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x08, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_gfd_dc_release(test_ep, NULL, req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x08, "command should be 08h");
	ASSERT_EQ(payload_size, 0x24 + 2 * GFD_EXTENT_SZ,
		  "request payload is 24h + 28h per extent");
	ASSERT_EQ(read_le16(&payload[0x00]), 0x0403, "GrpID");
	ASSERT_EQ(payload[0x02], CXLMI_GFD_RELEASE_SANITIZE |
		  CXLMI_GFD_REMOVAL_PRESCRIPTIVE,
		  "Flags bits 4 and 7:6 must be 0");
	ASSERT_EQ(payload[0x03], 0, "byte 3h must be 0");
	ASSERT_TRUE(read_le64(&payload[0x04]) == 0, "Length");
	for (k = 0x0c; k < 0x1c; k++)
		ASSERT_EQ(payload[k], 0, "Tag");
	ASSERT_TRUE(read_le32(&payload[0x1c]) == 2, "Extent Count");
	ASSERT_TRUE(read_le32(&payload[0x20]) == 1,
		    "Max Response Extent List Size");
	for (k = 0; k < 2; k++)
		if (gfd_req_extent_check(&payload[0x24 + k * GFD_EXTENT_SZ], k))
			return 1;
	return gfd_extent_list_check(ret, 1);
}

/*
 * Length and Tag, reserved for Prescriptive, are sent as given; so are
 * Extent Count and the extents for Tag-based. Sanitize on Release is
 * sent with either policy.
 */
static int test_cmd_memdev_gfd_dc_release_as_given(void)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_release_req, req, 1);
	uint8_t rsp[GFD_EXTENT_LIST_SZ(0)], ret_buf[GFD_EXTENT_LIST_SZ(1)];
	uint8_t payload[128];
	size_t payload_size;
	int pol, k, rc;

	gfd_extent_list_rsp(rsp, 0, 0);
	for (pol = 0; pol <= 1; pol++) {
		memset(req_buf, 0, sizeof(req_buf));
		req->flags = CXLMI_GFD_RELEASE_SANITIZE | pol;
		req->length = 0x1112131415161718ULL;
		for (k = 0; k < 0x10; k++)
			req->tag[k] = 0xd0 + k;
		req->extent_count = 1;
		gfd_req_extent(&req->extents[0], 0);

		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x08,
					CXLMI_RET_SUCCESS, rsp, sizeof(rsp));
		rc = cxlmi_cmd_memdev_gfd_dc_release(test_ep, NULL, req,
						     (void *)ret_buf);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(payload_size, 0x24 + GFD_EXTENT_SZ, "one extent sent");
		ASSERT_EQ(payload[0x02], CXLMI_GFD_RELEASE_SANITIZE | pol,
			  "Flags");
		ASSERT_TRUE(read_le64(&payload[0x04]) == 0x1112131415161718ULL,
			    "Length as given");
		for (k = 0; k < 0x10; k++)
			ASSERT_EQ(payload[0x0c + k], 0xd0 + k, "Tag as given");
		ASSERT_TRUE(read_le32(&payload[0x1c]) == 1,
			    "Extent Count as given");
		if (gfd_req_extent_check(&payload[0x24], 0))
			return 1;
	}
	return 0;
}

/*
 * A reserved Removal Policy, 2h-Fh, is sent as given, for the GFD to
 * answer. Bits 4 and 7:6 still go out as 0.
 */
static int test_cmd_memdev_gfd_dc_release_reserved_policy(void)
{
	GFD_DC_REQ(cxlmi_cmd_memdev_gfd_dc_release_req, req, 0);
	uint8_t ret_buf[GFD_EXTENT_LIST_SZ(1)], payload[64];
	size_t payload_size;
	unsigned int sent;
	int pol, rc;

	for (pol = 2; pol <= 15; pol++) {
		memset(req_buf, 0, sizeof(req_buf));
		req->flags = 0xd0 | CXLMI_GFD_RELEASE_SANITIZE | pol;
		req->max_rsp_extents = 1;
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x08,
					CXLMI_RET_INPUT, NULL, 0);
		rc = cxlmi_cmd_memdev_gfd_dc_release(test_ep, NULL, req,
						     (void *)ret_buf);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_INPUT, "the GFD's answer");
		ASSERT_EQ(sent, 1, "a reserved Removal Policy sent");
		ASSERT_EQ(payload_size, 0x24, "the request");
		ASSERT_EQ(payload[0x02], CXLMI_GFD_RELEASE_SANITIZE | pol,
			  "the policy as given, bits 4 and 7:6 0");
	}
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_gfd_dc_release_error(void)
{
	uint8_t ret_buf[GFD_EXTENT_LIST_SZ(1)];
	size_t i;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x08, CXLMI_RET_INPUT, NULL, 0);
	rc = gfd_extent_cmd(0x08, 1, (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * A GFD is reached by crawling out to its PID, or to a port of the
 * switch at a PID: the mock records the tunnel a 49h list command went
 * through
 */
static int test_gfd_tunnel_routing(void)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req req = {0};
	uint8_t rsp[GFD_EXTENT_LIST_SZ(0)], ret_buf[GFD_EXTENT_LIST_SZ(1)];
	DEFINE_CXLMI_TUNNEL(pid, { CXLMI_TUNNEL_HOP_PBR_PID, 0x456 });
	DEFINE_CXLMI_TUNNEL(port, { CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },
			    { CXLMI_TUNNEL_HOP_PBR_PORT, 3 });
	struct cxlmi_tunnel_info ti;
	int rc;

	req.extent_count = 1;
	gfd_extent_list_rsp(rsp, 0, 0);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x04, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));

	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(test_ep, &pid, &req,
							 (void *)ret_buf);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "through a PID");
	ASSERT_EQ(cxlmi_mock_get_last_tunnel(test_ep, &ti), 0, "get failed");
	ASSERT_TRUE(cxlmi_tunnel_equal(&ti, &pid), "the PID tunnel");

	cxlmi_mock_set_response(test_ep, GFD_SET, 0x04, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));

	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(test_ep, &port, &req,
							 (void *)ret_buf);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "through a port at a PID");
	cxlmi_mock_get_last_tunnel(test_ep, &ti);
	teardown();
	ASSERT_TRUE(cxlmi_tunnel_equal(&ti, &port), "the PID and port tunnel");
	return 0;
}

/*
 * GFD Dynamic Capacity Add (4907h): each multi-byte field of the request
 * and of the response, byte by byte
 */
static int test_endian_gfd_dc_add(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_gfd_dc_add_req) +
			sizeof(struct cxlmi_cmd_memdev_gfd_extent)] = {0};
	struct cxlmi_cmd_memdev_gfd_dc_add_req *req = (void *)req_buf;
	uint8_t wire[0x18 + 0x28] = {0}, ret_buf[sizeof(wire)];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)ret_buf;
	static const uint8_t len_le[] = { 0x08, 0x07, 0x06, 0x05,
					  0x04, 0x03, 0x02, 0x01 };
	uint8_t payload[128];
	size_t payload_size = sizeof(payload);
	int i, rc;

	req->grp_id = 0x1234;
	req->selection_policy = CXLMI_GFD_SELECTION_PRESCRIPTIVE;
	req->length = 0x0102030405060708ULL;
	req->extent_count = 1;
	req->max_rsp_extents = 0x01;
	req->extents[0].start_dpa = 0x0102030405060740ULL;
	req->extents[0].len = 0x0102030405060708ULL;
	req->extents[0].shared_seq = 0xabcd;

	/* GrpID 5678h, Total Extent Count DEADBEEFh, one extent */
	wire[0x00] = 0x78; wire[0x01] = 0x56;
	wire[0x08] = 0x01;
	wire[0x0c] = 0xef; wire[0x0d] = 0xbe; wire[0x0e] = 0xad; wire[0x0f] = 0xde;
	memcpy(&wire[0x18], len_le, 8);
	wire[0x18] = 0x40;
	memcpy(&wire[0x20], len_le, 8);
	wire[0x38] = 0xcd; wire[0x39] = 0xab;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x49, 0x07, CXLMI_RET_SUCCESS, wire,
				sizeof(wire));
	rc = cxlmi_cmd_memdev_gfd_dc_add(test_ep, NULL, req, ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload[0x00], 0x34, "GrpID byte 0");
	ASSERT_EQ(payload[0x01], 0x12, "GrpID byte 1");
	for (i = 0; i < 8; i++)
		ASSERT_EQ(payload[0x04 + i], len_le[i], "Length byte order");
	ASSERT_EQ(payload[0x1c], 0x01, "Extent Count byte 0");
	ASSERT_EQ(payload[0x1d] | payload[0x1e] | payload[0x1f], 0,
		  "Extent Count bytes 1-3");
	ASSERT_EQ(payload[0x24], 0x40, "Starting DPA byte 0");
	for (i = 1; i < 8; i++)
		ASSERT_EQ(payload[0x24 + i], len_le[i],
			  "Starting DPA byte order");
	for (i = 0; i < 8; i++)
		ASSERT_EQ(payload[0x2c + i], len_le[i],
			  "extent Length byte order");
	ASSERT_EQ(payload[0x44], 0xcd, "Shared Extent Sequence byte 0");
	ASSERT_EQ(payload[0x45], 0xab, "Shared Extent Sequence byte 1");

	ASSERT_EQ(ret->grp_id, 0x5678, "GrpID decoded");
	ASSERT_TRUE(ret->total_extents == 0xdeadbeef, "Total Extent Count");
	ASSERT_TRUE(ret->extents[0].start_dpa == 0x0102030405060740ULL,
		    "Starting DPA decoded");
	ASSERT_TRUE(ret->extents[0].len == 0x0102030405060708ULL,
		    "extent Length decoded");
	ASSERT_EQ(ret->extents[0].shared_seq, 0xabcd,
		  "Shared Extent Sequence decoded");
	return 0;
}

/*
 * GFD Dynamic Capacity Add Reference (4909h) and Remove Reference
 * (490Ah): the Tag of Tables 8-369 and 8-370 sent as given; the response
 * is a header
 */
static int test_cmd_memdev_gfd_dc_reference(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_add_reference_req add;
	struct cxlmi_cmd_memdev_gfd_dc_remove_reference_req rem;
	uint8_t payload[32], cmd_set, cmd;
	size_t payload_size;
	int op, k, rc;

	ASSERT_EQ(sizeof(add), 0x10, "the 4909h request is 10h bytes");
	ASSERT_EQ(sizeof(rem), 0x10, "the 490Ah request is 10h bytes");
	for (k = 0; k < 0x10; k++) {
		add.tag[k] = 0x80 + k;
		rem.tag[k] = 0x40 + k;
	}
	for (op = 0x09; op <= 0x0a; op++) {
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GFD_SET, op, CXLMI_RET_SUCCESS,
					NULL, 0);
		if (op == 0x09)
			rc = cxlmi_cmd_memdev_gfd_dc_add_reference(test_ep, NULL,
								   &add);
		else
			rc = cxlmi_cmd_memdev_gfd_dc_remove_reference(test_ep,
								      NULL, &rem);
		cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
		ASSERT_EQ(cmd, op, "command");
		ASSERT_EQ(payload_size, 0x10, "request payload is 10h bytes");
		for (k = 0; k < 0x10; k++)
			ASSERT_EQ(payload[k], (op == 0x09 ? 0x80 : 0x40) + k, "Tag");
	}
	return 0;
}

/* A return code is returned as is */
static int test_cmd_memdev_gfd_dc_reference_error(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_add_reference_req add = {0};
	struct cxlmi_cmd_memdev_gfd_dc_remove_reference_req rem = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x09, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_gfd_dc_add_reference(test_ep, NULL, &add);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "4909h: expected Invalid Input");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0a, CXLMI_RET_BUSY, NULL, 0);
	rc = cxlmi_cmd_memdev_gfd_dc_remove_reference(test_ep, NULL, &rem);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_BUSY, "490Ah: expected Busy");
	return 0;
}

/* the fixed part of a List Tags response (Table 8-372), and a tag */
#define GFD_TAGS_HDR_SZ 0x0c
#define GFD_TAG_SZ 0x14
#define GFD_TAGS_SZ(n) (GFD_TAGS_HDR_SZ + (n) * GFD_TAG_SZ)

/*
 * A GFD Dynamic Capacity List Tags response of @n tags, at @r: every
 * reserved bit and byte set, the reserved u32 at 8h among them
 */
static size_t gfd_tags_rsp(uint8_t *r, int n)
{
	int i, k;

	memset(r, 0xff, GFD_TAGS_SZ(n));
	write_le32(&r[0], 0x01020304);		/* Generation Number */
	write_le32(&r[4], 0x00000a0b);		/* Total Number of Tags */
	for (i = 0; i < n; i++) {
		uint8_t *t = &r[GFD_TAGS_SZ(i)];

		for (k = 0; k < 0x10; k++)
			t[k] = 0x10 * (i + 1) + k;
		t[0x10] = 0xfe | (i & 1);	/* bits 7:1 reserved */
	}
	return GFD_TAGS_SZ(n);
}

/* the decoded response of gfd_tags_rsp() with @n tags */
static int gfd_tags_check(const struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret,
			  uint32_t n)
{
	uint32_t i;
	int k;

	ASSERT_TRUE(ret->generation_num == 0x01020304, "Generation Number");
	ASSERT_TRUE(ret->total_num_tags == 0x0a0b, "Total Number of Tags");
	ASSERT_TRUE(ret->num_tags_returned == n,
		    "the count of tags the length gives");
	for (i = 0; i < n; i++) {
		const struct cxlmi_cmd_memdev_gfd_tag_info *t = &ret->tags_list[i];

		for (k = 0; k < 0x10; k++)
			ASSERT_EQ(t->tag[k], 0x10 * (i + 1) + k, "Tag");
		ASSERT_EQ(t->flags, i & 1, "Flags bits 7:1 must be cleared");
		ASSERT_EQ(t->rsvd[0] | t->rsvd[1] | t->rsvd[2], 0,
			  "bytes 11h-13h must be cleared");
	}
	return 0;
}

/*
 * GFD Dynamic Capacity List Tags (490Bh): the request of Table 8-371,
 * and the response of Tables 8-372 and 8-373 decoded, the count of tags
 * given by its length
 */
static int test_cmd_memdev_gfd_dc_list_tags(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req;
	uint8_t rsp[GFD_TAGS_SZ(2)], ret_buf[GFD_TAGS_SZ(3)];
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret = (void *)ret_buf;
	uint8_t payload[16], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len, i;
	int rc;

	req.start_idx = 0x01020304;
	req.max_tags = 3;
	len = gfd_tags_rsp(rsp, 2);

	ASSERT_EQ(sizeof(req), 8, "the request is 8 bytes");
	ASSERT_EQ(sizeof(*ret), GFD_TAGS_HDR_SZ, "the response header is 0Ch");
	ASSERT_EQ(sizeof(ret->tags_list[0]), GFD_TAG_SZ, "a tag is 14h");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x0b, "command should be 0Bh");
	ASSERT_EQ(payload_size, 8, "request payload is 8 bytes");
	ASSERT_TRUE(read_le32(&payload[0]) == 0x01020304, "Starting Index");
	ASSERT_TRUE(read_le32(&payload[4]) == 3, "Max Tags");
	if (gfd_tags_check(ret, 2))
		return 1;
	for (i = 0; i < GFD_TAG_SZ; i++)
		ASSERT_EQ(((uint8_t *)&ret->tags_list[2])[i], 0x5a,
			  "wrote past the tags returned");
	return 0;
}

/* Max Tags 0: the Generation Number and the total, no tag */
static int test_cmd_memdev_gfd_dc_list_tags_zero(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t rsp[GFD_TAGS_SZ(0)], ret_buf[GFD_TAGS_SZ(0)];
	uint8_t payload[16];
	size_t payload_size = sizeof(payload), len;
	int rc;

	len = gfd_tags_rsp(rsp, 0);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req,
					       (void *)ret_buf);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(read_le32(&payload[4]) == 0, "Max Tags 0 sent");
	return gfd_tags_check((void *)ret_buf, 0);
}

/*
 * The count is the response's length, whatever the reserved u32 at 8h
 * holds: 0, 1 and 4 tags in room for 4
 */
static int test_cmd_memdev_gfd_dc_list_tags_count(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t rsp[GFD_TAGS_SZ(4)], ret_buf[GFD_TAGS_SZ(4)];
	static const int ns[] = { 0, 1, 4 };
	size_t i, len;
	int rc;

	req.max_tags = 4;
	for (i = 0; i < sizeof(ns) / sizeof(ns[0]); i++) {
		len = gfd_tags_rsp(rsp, ns[i]);
		write_le32(&rsp[8], 2);		/* not the count */
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b,
					CXLMI_RET_SUCCESS, rsp, len);
		rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req,
						       (void *)ret_buf);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		if (gfd_tags_check((void *)ret_buf, ns[i]))
			return 1;
	}
	return 0;
}

/* A response with part of a tag at its end, or cut in its header */
static int test_cmd_memdev_gfd_dc_list_tags_remainder(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t rsp[GFD_TAGS_SZ(2)], ret_buf[GFD_TAGS_SZ(2)];
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret = (void *)ret_buf;
	static const size_t lens[] = { GFD_TAGS_HDR_SZ + 0x13,
				       GFD_TAGS_SZ(1) + 1, GFD_TAGS_HDR_SZ - 1 };
	size_t i;
	int rc;

	req.max_tags = 2;
	gfd_tags_rsp(rsp, 2);
	for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b,
					CXLMI_RET_SUCCESS, rsp, lens[i]);
		rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req, ret);
		teardown();
		ASSERT_EQ(rc, -EPROTO, "a response not of whole tags");
		ASSERT_EQ(ret->num_tags_returned, 0, "tags reported");
	}
	return 0;
}

/*
 * More tags than asked for: both mocks cut the reply to the room asked
 * for, as MCTP and the ioctl do, and the byte past count tags shows it
 * longer: -EOVERFLOW, as for any list of more entries than were asked
 * for, by one tag or by a byte of one
 */
static int test_cmd_memdev_gfd_dc_list_tags_long(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t rsp[GFD_TAGS_SZ(3)], ret_buf[GFD_TAGS_SZ(2)];
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret = (void *)ret_buf;
	size_t len;
	int rc;

	req.max_tags = 2;
	len = gfd_tags_rsp(rsp, 3);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req,
					       (void *)ret_buf);
	ASSERT_EQ(rc, -EOVERFLOW, "strict, a third tag");

	cxlmi_mock_set_strict(test_ep, false);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, -EOVERFLOW, "a third tag, cut to the room");
	ASSERT_EQ(ret->num_tags_returned, 0, "tags reported");

	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_SUCCESS, rsp,
				GFD_TAGS_SZ(2) + 1);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req, ret);
	teardown();
	ASSERT_EQ(rc, -EOVERFLOW, "a byte of a third tag");
	return 0;
}

/* A Max Tags past what a response carries is sent brought down */
static int test_cmd_memdev_gfd_dc_list_tags_huge_count(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t rsp[GFD_TAGS_SZ(2)], ret_buf[GFD_TAGS_SZ(2)];
	uint8_t payload[16];
	size_t payload_size = sizeof(payload), len;
	int rc;

	/* times the size of a tag, this does not fit in 32 bits */
	req.max_tags = 0xffffffff;
	len = gfd_tags_rsp(rsp, 2);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req,
					       (void *)ret_buf);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(read_le32(&payload[4]) ==
		    (CCI_PAYLOAD_MAX - GFD_TAGS_HDR_SZ) / GFD_TAG_SZ,
		    "Max Tags sent brought down");
	return gfd_tags_check((void *)ret_buf, 2);
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_gfd_dc_list_tags_error(void)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t ret_buf[GFD_TAGS_SZ(1)];
	size_t i;
	int rc;

	req.max_tags = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0b, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(test_ep, NULL, &req,
					       (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected Unsupported");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/* the fixed part of a Get GFD SAT Entry response (Table 8-375) */
#define GFD_SAT_HDR_SZ 6
#define GFD_SAT_SZ(n) (GFD_SAT_HDR_SZ + (n) * 4)

/*
 * A Get GFD SAT Entry response reporting @returned entries, @n of them
 * there, at @r: entry i is 80000000h | (i + 1) << 8 | (i + 1), with the
 * reserved bytes set
 */
static size_t gfd_sat_rsp(uint8_t *r, int n, uint16_t returned)
{
	int i;

	r[0] = 0xff;
	r[1] = 0xff;
	write_le16(&r[2], returned);	/* Number of SAT Entries Returned */
	write_le16(&r[4], 0x0123);	/* Starting RPID Index */
	for (i = 0; i < n; i++)
		write_le32(&r[GFD_SAT_SZ(i)],
			   0x80000000 | (i + 1) << 8 | (i + 1));
	return GFD_SAT_SZ(n);
}

/* the decoded response of gfd_sat_rsp() with @n entries */
static int gfd_sat_check(const struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret,
			 uint16_t n)
{
	uint16_t i;

	ASSERT_EQ(ret->rsvd[0] | ret->rsvd[1], 0, "bytes 0h-1h must be cleared");
	ASSERT_EQ(ret->entries_returned, n, "Number of SAT Entries Returned");
	ASSERT_EQ(ret->start_rpid_index, 0x0123, "Starting RPID Index");
	for (i = 0; i < n; i++)
		ASSERT_TRUE(ret->grp_acc_vec[i] ==
			    (0x80000000u | (i + 1) << 8 | (i + 1)),
			    "GrpAccVec as the GFD gives it, from 6h");
	return 0;
}

/*
 * Get GFD SAT Entry (490Ch): the request of Table 8-374, and the
 * response of Tables 8-375 and 8-376 decoded, the list read at 6h
 */
static int test_cmd_memdev_get_gfd_sat_entry(void)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req;
	uint8_t rsp[GFD_SAT_SZ(2)], ret_buf[GFD_SAT_SZ(3)];
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret = (void *)ret_buf;
	uint8_t payload[16], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len, i;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.sat_entry_count = 3;
	req.start_rpid_index = 0x0123;
	len = gfd_sat_rsp(rsp, 2, 2);

	ASSERT_EQ(sizeof(req), 6, "the request is 6 bytes");
	ASSERT_EQ(sizeof(*ret), GFD_SAT_HDR_SZ, "the list is at 6h");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x0c, "command should be 0Ch");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0] | payload[1], 0, "bytes 0h-1h must be 0");
	ASSERT_EQ(read_le16(&payload[2]), 3, "SAT Entry Count");
	ASSERT_EQ(read_le16(&payload[4]), 0x0123, "Starting RPID Index");
	if (gfd_sat_check(ret, 2))
		return 1;
	for (i = 0; i < 4; i++)
		ASSERT_EQ(((uint8_t *)&ret->grp_acc_vec[2])[i], 0x5a,
			  "wrote past the entries returned");
	return 0;
}

/*
 * Table 8-375 prints the list at 5h: an entry read from there would take
 * the high byte of the Starting RPID Index
 */
static int test_cmd_memdev_get_gfd_sat_entry_d2(void)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req = {0};
	uint8_t rsp[GFD_SAT_SZ(1)] = {0}, ret_buf[GFD_SAT_SZ(1)];
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret = (void *)ret_buf;
	int rc;

	req.sat_entry_count = 1;
	write_le16(&rsp[2], 1);
	write_le16(&rsp[4], 0xab00);
	write_le32(&rsp[6], 0x00000007);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret->start_rpid_index, 0xab00, "Starting RPID Index");
	ASSERT_TRUE(ret->grp_acc_vec[0] == 7, "the entry at 6h, not 5h");
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gfd_sat_entry_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req = {0};
	uint8_t ret_buf[GFD_SAT_SZ(1)];
	size_t i;
	int rc;

	req.sat_entry_count = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req,
						(void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * More entries than asked for, in a reply that holds them: refused, the
 * count 0 and the entries untouched
 */
static int test_cmd_memdev_get_gfd_sat_entry_too_many(void)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req = {0};
	uint8_t rsp[GFD_SAT_SZ(3)], ret_buf[GFD_SAT_SZ(3)];
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret = (void *)ret_buf;
	size_t len, i;
	int rc;

	req.sat_entry_count = 2;
	len = gfd_sat_rsp(rsp, 3, 3);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested");
	ASSERT_EQ(ret->entries_returned, 0, "entries reported");
	for (i = 0; i < 8; i++)
		ASSERT_EQ(((uint8_t *)ret->grp_acc_vec)[i], 0x5a,
			  "entries written for a refused reply");
	return 0;
}

/* Fewer entries than the reply reports */
static int test_cmd_memdev_get_gfd_sat_entry_short(void)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req = {0};
	uint8_t rsp[GFD_SAT_SZ(2)], ret_buf[GFD_SAT_SZ(4)];
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret = (void *)ret_buf;
	size_t len;
	int rc;

	req.sat_entry_count = 4;
	len = gfd_sat_rsp(rsp, 2, 2);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_SUCCESS, rsp,
				len - 1);
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "entries missing from the response");
	ASSERT_EQ(ret->entries_returned, 0, "entries reported");
	return 0;
}

/*
 * A reply longer than the room asked for, whose count is within it: cut
 * off by the strict mock, as MCTP gives the command no more than its
 * buffer holds (CXL r4.0 Section 8.2.10), and by the other
 */
static int test_cmd_memdev_get_gfd_sat_entry_long(void)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req = {0};
	uint8_t rsp[GFD_SAT_SZ(3)], ret_buf[GFD_SAT_SZ(2)];
	size_t len;
	int rc;

	req.sat_entry_count = 2;
	len = gfd_sat_rsp(rsp, 3, 2);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req,
						(void *)ret_buf);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");
	if (gfd_sat_check((void *)ret_buf, 2)) {
		teardown();
		return 1;
	}

	cxlmi_mock_set_strict(test_ep, false);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0c, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(test_ep, NULL, &req,
						(void *)ret_buf);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
	return gfd_sat_check((void *)ret_buf, 2);
}

/* A Set GFD SAT Entry request with room for @n updates */
#define SET_GFD_SAT_REQ(req, n)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_sat_entry_req) + \
			  (n) * sizeof(struct cxlmi_cmd_memdev_gfd_sat_update)]; \
	struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *req =		\
		(struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *)req##_buf

/*
 * Set GFD SAT Entry (490Dh): the request of Tables 8-377 and 8-378, the
 * RPID bits 15:12 sent as 0, the GrpAccVec as given, Notify RPID among
 * them; the response is a header
 */
static int test_cmd_memdev_set_gfd_sat_entry(void)
{
	SET_GFD_SAT_REQ(req, 2);
	uint8_t payload[32], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(sizeof(*req), 2, "the request header is 2 bytes");
	ASSERT_EQ(sizeof(req->updates[0]), 6, "an update is 6 bytes");
	req->sat_update_count = 2;
	req->updates[0].rpid = 0xf123;
	req->updates[0].grp_acc_vec = CXLMI_GFD_SAT_NOTIFY_RPID | 0x7fff0005;
	req->updates[1].rpid = 0x0456;
	req->updates[1].grp_acc_vec = 0x00000003;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0d, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_set_gfd_sat_entry(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x0d, "command should be 0Dh");
	ASSERT_EQ(payload_size, 2 + 2 * 6, "request payload is 2 + 6 per update");
	ASSERT_EQ(read_le16(&payload[0]), 2, "SAT Update Count");
	ASSERT_EQ(read_le16(&payload[2]), 0x0123, "RPID bits 15:12 must be 0");
	ASSERT_TRUE(read_le32(&payload[4]) == 0xffff0005,
		    "GrpAccVec and Notify RPID as given");
	ASSERT_EQ(read_le16(&payload[8]), 0x0456, "second RPID");
	ASSERT_TRUE(read_le32(&payload[10]) == 3, "second GrpAccVec");
	return 0;
}

/* A return code is returned as is */
static int test_cmd_memdev_set_gfd_sat_entry_error(void)
{
	SET_GFD_SAT_REQ(req, 1);
	int rc;

	req->sat_update_count = 1;
	req->updates[0].rpid = 1;
	req->updates[0].grp_acc_vec = 1;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0d, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_set_gfd_sat_entry(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* A QoS payload of Table 8-379 at @r, every reserved bit set */
static void gfd_qos_control_rsp(uint8_t *r)
{
	r[0] = 0xfe;			/* bits 7:2 reserved, 1 set, 0 clear */
	r[1] = 10;			/* Egress Moderate Percentage */
	r[2] = 25;			/* Egress Severe Percentage */
	r[3] = 8;			/* Backpressure Sample Interval */
	write_le16(&r[4], 0x1234);	/* ReqCmpBasis */
	r[6] = 64;			/* Completion Collection Interval */
}

/* Get GFD QoS Control (490Eh): the response of Table 8-379 decoded */
static int test_cmd_memdev_get_gfd_qos_control(void)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp ret;
	uint8_t rsp[7], cmd_set, cmd, payload[8];
	size_t payload_size = sizeof(payload);
	int rc;

	gfd_qos_control_rsp(rsp);
	ASSERT_EQ(sizeof(ret), 7, "the response is 7 bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0e, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_memdev_get_gfd_qos_control(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x0e, "command should be 0Eh");
	ASSERT_EQ(payload_size, 0, "the request has no payload");
	ASSERT_EQ(ret.qos_telemetry_control,
		  CXLMI_GFD_QOS_TEMP_THROUGHPUT_REDUCTION_EN,
		  "QoS Telemetry Control bits 7:2 must be cleared");
	ASSERT_EQ(ret.egress_moderate_percentage, 10, "Egress Moderate");
	ASSERT_EQ(ret.egress_severe_percentage, 25, "Egress Severe");
	ASSERT_EQ(ret.backpressure_sample_interval, 8,
		  "Backpressure Sample Interval");
	ASSERT_EQ(ret.recmpbasis, 0x1234, "ReqCmpBasis");
	ASSERT_EQ(ret.completion_collection_interval, 64,
		  "Completion Collection Interval");
	return 0;
}

/* A return code is returned as is, nothing written; a short reply refused */
static int test_cmd_memdev_get_gfd_qos_control_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp ret;
	const uint8_t *b = (const uint8_t *)&ret;
	uint8_t rsp[7];
	size_t i;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0e, CXLMI_RET_INTERNAL,
				NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_qos_control(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "expected Internal Error");
	for (i = 0; i < sizeof(ret); i++)
		ASSERT_EQ(b[i], 0x5a, "output written for a failed command");

	gfd_qos_control_rsp(rsp);
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0e, CXLMI_RET_SUCCESS, rsp,
				6);
	rc = cxlmi_cmd_memdev_get_gfd_qos_control(test_ep, NULL, &ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "a 6-byte reply");
	return 0;
}

/*
 * Set GFD QoS Control (490Fh): the request of Table 8-379, reserved bits
 * sent as 0, and the response decoded
 */
static int test_cmd_memdev_set_gfd_qos_control(void)
{
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req req;
	struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp ret;
	uint8_t rsp[7], cmd_set, cmd, payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	req.qos_telemetry_control = 0xfd;
	req.egress_moderate_percentage = 11;
	req.egress_severe_percentage = 26;
	req.backpressure_sample_interval = 9;
	req.recmpbasis = 0xabcd;
	req.completion_collection_interval = 65;
	gfd_qos_control_rsp(rsp);

	ASSERT_EQ(sizeof(req), 7, "the request is 7 bytes");
	ASSERT_EQ(sizeof(ret), 7, "the response is 7 bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0f, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_set_gfd_qos_control(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x0f, "command should be 0Fh");
	ASSERT_EQ(payload_size, 7, "request payload is 7 bytes");
	ASSERT_EQ(payload[0], CXLMI_GFD_QOS_EGRESS_PORT_CONGESTION_EN,
		  "QoS Telemetry Control bits 7:2 must be 0");
	ASSERT_EQ(payload[1], 11, "Egress Moderate");
	ASSERT_EQ(payload[2], 26, "Egress Severe");
	ASSERT_EQ(payload[3], 9, "Backpressure Sample Interval");
	ASSERT_EQ(read_le16(&payload[4]), 0xabcd, "ReqCmpBasis");
	ASSERT_EQ(payload[6], 65, "Completion Collection Interval");

	ASSERT_EQ(ret.qos_telemetry_control,
		  CXLMI_GFD_QOS_TEMP_THROUGHPUT_REDUCTION_EN,
		  "returned bits 7:2 must be cleared");
	ASSERT_EQ(ret.recmpbasis, 0x1234, "returned ReqCmpBasis");
	ASSERT_EQ(ret.completion_collection_interval, 64,
		  "returned Completion Collection Interval");
	return 0;
}

/* A return code is returned as is, nothing written; a short reply refused */
static int test_cmd_memdev_set_gfd_qos_control_error(void)
{
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req req = {0};
	struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp ret;
	const uint8_t *b = (const uint8_t *)&ret;
	uint8_t rsp[7];
	size_t i;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0f, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_set_gfd_qos_control(test_ep, NULL, &req, &ret);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret); i++)
		ASSERT_EQ(b[i], 0x5a, "output written for a failed command");

	gfd_qos_control_rsp(rsp);
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0f, CXLMI_RET_SUCCESS, rsp,
				6);
	rc = cxlmi_cmd_memdev_set_gfd_qos_control(test_ep, NULL, &req, &ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "a 6-byte reply");
	return 0;
}

/* Get GFD QoS Status (4910h): the response of Table 8-380 */
static int test_cmd_memdev_get_gfd_qos_status(void)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp ret;
	uint8_t rsp[1] = { 42 }, cmd_set, cmd;
	int rc;

	ASSERT_EQ(sizeof(ret), 1, "the response is 1 byte");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x10, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_get_gfd_qos_status(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, NULL, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x10, "command should be 10h");
	ASSERT_EQ(ret.backpressure_avg_percentage, 42,
		  "Backpressure Average Percentage");
	return 0;
}

/* A return code is returned as is, nothing written; an empty reply refused */
static int test_cmd_memdev_get_gfd_qos_status_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp ret = { 0x5a };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x10, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_qos_status(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected Unsupported");
	ASSERT_EQ(ret.backpressure_avg_percentage, 0x5a,
		  "output written for a failed command");

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x10, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_get_gfd_qos_status(test_ep, NULL, &ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "a reply with no payload");
	return 0;
}

/*
 * A QoS BW Limit payload (Tables 8-382, 8-383) reporting @num RPIDs, @n
 * fractions of them there, at @r: Start RPID F123h, bits 15:12 reserved
 */
static size_t gfd_bw_limit_rsp(uint8_t *r, int n, uint16_t num)
{
	int i;

	write_le16(&r[0], num);
	write_le16(&r[2], 0xf123);
	for (i = 0; i < n; i++)
		r[4 + i] = 0x10 + i;
	return 4 + n;
}

/* the decoded payload of gfd_bw_limit_rsp() with @n fractions */
static int gfd_bw_limit_check(const struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *ret,
			      uint16_t n)
{
	uint16_t i;

	ASSERT_EQ(ret->num_rpids, n, "Number of RPIDs");
	ASSERT_EQ(ret->start_rpid, 0x123, "Start RPID bits 15:12 must be cleared");
	for (i = 0; i < n; i++)
		ASSERT_EQ(ret->qos_limit_fraction[i], 0x10 + i,
			  "QoS Limit Fraction");
	return 0;
}

/*
 * Get GFD QoS BW Limit (4911h): the request of Table 8-381, and the
 * response of Table 8-382 decoded
 */
static int test_cmd_memdev_get_gfd_qos_bw_limit(void)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req req;
	uint8_t rsp[4 + 2], ret_buf[4 + 3], payload[8], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len;
	int rc;

	req.num_rpids = 3;
	req.start_rpid = 0xf456;
	len = gfd_bw_limit_rsp(rsp, 2, 2);

	ASSERT_EQ(sizeof(req), 4, "the request is 4 bytes");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x11, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_memdev_get_gfd_qos_bw_limit(test_ep, NULL, &req,
						   (void *)ret_buf);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x11, "command should be 11h");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(read_le16(&payload[0]), 3, "Number of RPIDs");
	ASSERT_EQ(read_le16(&payload[2]), 0x456,
		  "Start RPID bits 15:12 must be 0");
	if (gfd_bw_limit_check((void *)ret_buf, 2))
		return 1;
	ASSERT_EQ(ret_buf[6], 0x5a, "wrote past the fractions returned");
	return 0;
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gfd_qos_bw_limit_error(void)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req req = { 1, 0 };
	uint8_t ret_buf[4 + 1];
	size_t i;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x11, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_memdev_get_gfd_qos_bw_limit(test_ep, NULL, &req,
						   (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/* the two QoS BW Limit commands, by opcode, with room for @room RPIDs */
static int gfd_bw_cmd(int op, uint16_t room, void *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req get = { room, 0 };
	uint8_t set_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req) + 8] = {0};
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *set = (void *)set_buf;

	if (op == 0x11)
		return cxlmi_cmd_memdev_get_gfd_qos_bw_limit(test_ep, NULL, &get,
							     ret);
	set->num_rpids = room;
	return cxlmi_cmd_memdev_set_gfd_qos_bw_limit(test_ep, NULL, set, ret);
}

/*
 * More fractions than asked for, in a reply that holds them: refused, the
 * count 0 and the fractions untouched; fewer than the reply reports:
 * refused; a reply longer than the room, whose count is within it: cut
 * off by the strict mock too, as MCTP gives the command no more than its
 * buffer holds (CXL r4.0 Section 8.2.10)
 */
static int test_cmd_memdev_gfd_qos_bw_limit_bounds(void)
{
	uint8_t rsp[4 + 3], ret_buf[4 + 3];
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *ret = (void *)ret_buf;
	int op, rc;

	for (op = 0x11; op <= 0x12; op++) {
		gfd_bw_limit_rsp(rsp, 3, 3);
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GFD_SET, op, CXLMI_RET_SUCCESS,
					rsp, 4 + 3);
		rc = gfd_bw_cmd(op, 2, ret);
		ASSERT_EQ(rc, -EOVERFLOW, "more fractions than asked for");
		ASSERT_EQ(ret->num_rpids, 0, "fractions reported");
		ASSERT_EQ(ret_buf[4] & ret_buf[5], 0x5a,
			  "fractions written for a refused reply");

		gfd_bw_limit_rsp(rsp, 2, 2);
		cxlmi_mock_set_response(test_ep, GFD_SET, op, CXLMI_RET_SUCCESS,
					rsp, 4 + 1);
		rc = gfd_bw_cmd(op, 3, ret);
		ASSERT_EQ(rc, -EPROTO, "fractions missing from the reply");
		ASSERT_EQ(ret->num_rpids, 0, "fractions reported");

		gfd_bw_limit_rsp(rsp, 3, 2);
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GFD_SET, op, CXLMI_RET_SUCCESS,
					rsp, 4 + 3);
		rc = gfd_bw_cmd(op, 2, ret);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");
		cxlmi_mock_set_strict(test_ep, false);
		cxlmi_mock_set_response(test_ep, GFD_SET, op, CXLMI_RET_SUCCESS,
					rsp, 4 + 3);
		rc = gfd_bw_cmd(op, 2, ret);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
		if (gfd_bw_limit_check(ret, 2))
			return 1;
	}
	return 0;
}

/*
 * Set GFD QoS BW Limit (4912h): the request of Table 8-383, and its
 * response decoded
 */
/*
 * The result of a Set command is the setting as the device took it, and is
 * optional: with NULL the command is sent, and its status is the return.
 */
static int test_cmd_set_null_result(void)
{
	struct cxlmi_cmd_set_response_msg_limit_req lim = { .limit = 8 };
	struct cxlmi_cmd_fmapi_set_qos_control_req ctl = {0};
	struct cxlmi_cmd_fmapi_set_ld_allocations_req alloc = {0};
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req gctl = {0};
	uint8_t bw_buf[sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req) + 1] = {0};
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *bw = (void *)bw_buf;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *bwl = (void *)bw_buf;
	uint8_t gbw_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req) + 1] = {0};
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *gbw = (void *)gbw_buf;
	uint8_t pl[8] = {0};
	int rc[7];

	ASSERT_EQ(setup(), 0, "setup failed");
	pl[0] = 8;
	cxlmi_mock_set_response(test_ep, 0x00, 0x04, CXLMI_RET_SUCCESS, pl, 1);
	rc[0] = cxlmi_cmd_set_response_msg_limit(test_ep, NULL, &lim, NULL);
	memset(pl, 0, sizeof(pl));
	cxlmi_mock_set_response(test_ep, 0x54, 0x04, CXLMI_RET_SUCCESS, pl,
				sizeof(struct cxlmi_cmd_fmapi_set_qos_control_rsp));
	rc[1] = cxlmi_cmd_fmapi_set_qos_control(test_ep, NULL, &ctl, NULL);
	cxlmi_mock_set_response(test_ep, 0x54, 0x02, CXLMI_RET_SUCCESS, pl,
				sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp));
	rc[2] = cxlmi_cmd_fmapi_set_ld_allocations(test_ep, NULL, &alloc, NULL);
	pl[0] = 1;	/* one LD, then its fraction (Tables 7-56, 7-59) */
	bw->number_ld = 1;
	cxlmi_mock_set_response(test_ep, 0x54, 0x07, CXLMI_RET_SUCCESS, pl, 3);
	rc[3] = cxlmi_cmd_fmapi_set_qos_allocated_bw(test_ep, NULL, bw, NULL);
	cxlmi_mock_set_response(test_ep, 0x54, 0x09, CXLMI_RET_SUCCESS, pl, 3);
	rc[4] = cxlmi_cmd_fmapi_set_qos_bw_limit(test_ep, NULL, bwl, NULL);
	memset(pl, 0, sizeof(pl));
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x0f, CXLMI_RET_SUCCESS, pl, 7);
	rc[5] = cxlmi_cmd_memdev_set_gfd_qos_control(test_ep, NULL, &gctl, NULL);
	pl[0] = 1;	/* one RPID, then its fraction */
	gbw->num_rpids = 1;
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x12, CXLMI_RET_SUCCESS, pl, 5);
	rc[6] = cxlmi_cmd_memdev_set_gfd_qos_bw_limit(test_ep, NULL, gbw, NULL);
	/* a failed command is still its status */
	cxlmi_mock_set_response(test_ep, 0x00, 0x04, CXLMI_RET_INPUT, NULL, 0);
	lim.limit = 1;
	rc[0] |= cxlmi_cmd_set_response_msg_limit(test_ep, NULL, &lim, NULL) !=
		 CXLMI_RET_INPUT;
	teardown();

	ASSERT_EQ(rc[0], 0, "Set Response Message Limit");
	ASSERT_EQ(rc[1], 0, "Set QoS Control");
	ASSERT_EQ(rc[2], 0, "Set LD Allocations");
	ASSERT_EQ(rc[3], 0, "Set QoS Allocated BW");
	ASSERT_EQ(rc[4], 0, "Set QoS BW Limit");
	ASSERT_EQ(rc[5], 0, "Set GFD QoS Control");
	ASSERT_EQ(rc[6], 0, "Set GFD QoS BW Limit");
	return 0;
}

static int test_cmd_memdev_set_gfd_qos_bw_limit(void)
{
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req) + 3];
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *req = (void *)req_buf;
	uint8_t rsp[4 + 3], ret_buf[4 + 3], payload[16], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len;
	int rc;

	ASSERT_EQ(sizeof(*req), 4, "the request header is 4 bytes");
	req->num_rpids = 3;
	req->start_rpid = 0xf789;
	req->qos_limit_fraction[0] = 0x80;
	req->qos_limit_fraction[1] = 0x00;
	req->qos_limit_fraction[2] = 0xff;
	len = gfd_bw_limit_rsp(rsp, 3, 3);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x12, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_set_gfd_qos_bw_limit(test_ep, NULL, req,
						   (void *)ret_buf);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x12, "command should be 12h");
	ASSERT_EQ(payload_size, 4 + 3, "request payload is 4 + 1 per RPID");
	ASSERT_EQ(read_le16(&payload[0]), 3, "Number of RPIDs");
	ASSERT_EQ(read_le16(&payload[2]), 0x789,
		  "Start RPID bits 15:12 must be 0");
	ASSERT_EQ(payload[4], 0x80, "QoS Limit Fraction 0");
	ASSERT_EQ(payload[5], 0x00, "QoS Limit Fraction 1");
	ASSERT_EQ(payload[6], 0xff, "QoS Limit Fraction 2");
	return gfd_bw_limit_check((void *)ret_buf, 3);
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_set_gfd_qos_bw_limit_error(void)
{
	uint8_t ret_buf[4 + 2];
	size_t i;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x12, CXLMI_RET_INTERNAL,
				NULL, 0);
	rc = gfd_bw_cmd(0x12, 2, ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "expected Internal Error");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/* the fixed part of a Get GDT Configuration response, and a GDT entry */
#define GDT_HDR_SZ 8
#define GDT_ENTRY_SZ 0x20
#define GDT_RSP_SZ(n) (GDT_HDR_SZ + (n) * GDT_ENTRY_SZ)

/* GDT entry @n (Table 8-386) at @e, every reserved bit and byte set */
static void gdt_entry(uint8_t *e, int n)
{
	memset(e, 0xff, GDT_ENTRY_SZ);
	e[0x00] = 0x10 + n;			/* GDT Index */
	e[0x01] = 0xfe | (n & 1);		/* V, bits 7:1 reserved */
	e[0x02] = 0xfe | !(n & 1);		/* Coh, bits 7:1 reserved */
	write_le64(&e[0x04], 0x0102030405060700ULL + n * 0x40 + 0x3f);
	write_le64(&e[0x0c], 0x1112131415161700ULL + n * 0x40 + 0x3f);
	write_le64(&e[0x14], 0x40000000ULL * (n + 1) + 0x3f);
	e[0x1c] = 0xf0 | (n + 1);		/* Intlv, bits 7:4 reserved */
	e[0x1d] = 0xf0 | (n + 2);		/* Gran, bits 7:4 reserved */
	e[0x1e] = n;				/* Way */
}

/* the decoded entry @n of gdt_entry() */
static int gdt_entry_check(const struct cxlmi_cmd_memdev_gdt_entry *e, int n)
{
	ASSERT_EQ(e->gdt_index, 0x10 + n, "GDT Index");
	ASSERT_EQ(e->valid, n & 1, "V bits 7:1 must be cleared");
	ASSERT_EQ(e->coh, !(n & 1), "Coh bits 7:1 must be cleared");
	ASSERT_EQ(e->rsvd, 0, "byte 3h must be cleared");
	ASSERT_TRUE(e->hpa_base == 0x0102030405060700ULL + n * 0x40,
		    "HPABase bits 5:0 must be cleared");
	ASSERT_TRUE(e->dpa_base == 0x1112131415161700ULL + n * 0x40,
		    "DPABase bits 5:0 must be cleared");
	ASSERT_TRUE(e->dpa_len == 0x40000000ULL * (n + 1),
		    "DPALen bits 5:0 must be cleared");
	ASSERT_EQ(e->intlv, n + 1, "Intlv bits 7:4 must be cleared");
	ASSERT_EQ(e->gran, n + 2, "Gran bits 7:4 must be cleared");
	ASSERT_EQ(e->way, n, "Way");
	ASSERT_EQ(e->rsvd2, 0, "byte 1Fh must be cleared");
	return 0;
}

/* A Get GDT Configuration response reporting @returned entries, @n there */
static size_t gdt_config_rsp(uint8_t *r, int n, uint8_t returned)
{
	int i;

	memset(r, 0xff, GDT_HDR_SZ);
	write_le16(&r[0], 0xf123);		/* RPID, bits 15:12 reserved */
	r[4] = 2;				/* Starting GDT Index */
	r[5] = returned;			/* Returned GDT Count */
	r[6] = 8;				/* Total GDT Count */
	for (i = 0; i < n; i++)
		gdt_entry(&r[GDT_RSP_SZ(i)], i);
	return GDT_RSP_SZ(n);
}

/* the decoded response of gdt_config_rsp() with @n entries */
static int gdt_config_check(const struct cxlmi_cmd_memdev_get_gdt_config_rsp *ret,
			    uint8_t n)
{
	int i;

	ASSERT_EQ(ret->rpid, 0x123, "RPID bits 15:12 must be cleared");
	ASSERT_EQ(ret->rsvd[0] | ret->rsvd[1], 0, "bytes 2h-3h must be cleared");
	ASSERT_EQ(ret->start_gdt_index, 2, "Starting GDT Index");
	ASSERT_EQ(ret->gdt_returned, n, "Returned GDT Count");
	ASSERT_EQ(ret->total_gdt, 8, "Total GDT Count");
	ASSERT_EQ(ret->rsvd2, 0, "byte 7h must be cleared");
	for (i = 0; i < n; i++)
		if (gdt_entry_check(&ret->entries[i], i))
			return 1;
	return 0;
}

/*
 * Get GDT Configuration (4913h): the request of Table 8-384, and the
 * response of Tables 8-385 and 8-386 decoded, the entries at 8h
 */
static int test_cmd_memdev_get_gdt_config(void)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req req;
	uint8_t rsp[GDT_RSP_SZ(2)], ret_buf[GDT_RSP_SZ(3)];
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *ret = (void *)ret_buf;
	uint8_t payload[16], cmd_set, cmd;
	size_t payload_size = sizeof(payload), len, i;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.rpid = 0xf456;
	req.gdt_count = 3;
	req.start_gdt_index = 2;
	len = gdt_config_rsp(rsp, 2, 2);

	ASSERT_EQ(sizeof(req), 6, "the request is 6 bytes");
	ASSERT_EQ(sizeof(*ret), GDT_HDR_SZ, "the entries are at 8h");
	ASSERT_EQ(sizeof(ret->entries[0]), GDT_ENTRY_SZ, "an entry is 20h");
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x13, "command should be 13h");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(read_le16(&payload[0]), 0x456, "RPID bits 15:12 must be 0");
	ASSERT_EQ(payload[2] | payload[3], 0, "bytes 2h-3h must be 0");
	ASSERT_EQ(payload[4], 3, "GDT Count");
	ASSERT_EQ(payload[5], 2, "Starting GDT Index");
	if (gdt_config_check(ret, 2))
		return 1;
	for (i = 0; i < GDT_ENTRY_SZ; i++)
		ASSERT_EQ(((uint8_t *)&ret->entries[2])[i], 0x5a,
			  "wrote past the entries returned");
	return 0;
}

/* GDT Count 0: the Total GDT Count, and no entry */
static int test_cmd_memdev_get_gdt_config_zero(void)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req req = {0};
	uint8_t rsp[GDT_RSP_SZ(0)], ret_buf[GDT_RSP_SZ(0)];
	size_t len;
	int rc;

	len = gdt_config_rsp(rsp, 0, 0);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req,
					     (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	return gdt_config_check((void *)ret_buf, 0);
}

/* A return code is returned as is, and nothing is written */
static int test_cmd_memdev_get_gdt_config_error(void)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req req = {0};
	uint8_t ret_buf[GDT_RSP_SZ(1)];
	size_t i;
	int rc;

	req.gdt_count = 1;
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_UNSUPPORTED,
				NULL, 0);
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req,
					     (void *)ret_buf);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected Unsupported");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/*
 * More entries than asked for, in a reply that holds them: refused, the
 * count 0, the entries untouched; fewer than the reply reports: refused;
 * a reply longer than the room, whose count is within it: cut off by the
 * strict mock too, as MCTP gives the command no more than its buffer
 * holds (CXL r4.0 Section 8.2.10)
 */
static int test_cmd_memdev_get_gdt_config_bounds(void)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req req = {0};
	uint8_t rsp[GDT_RSP_SZ(3)], ret_buf[GDT_RSP_SZ(3)];
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *ret = (void *)ret_buf;
	size_t len, i;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");

	req.gdt_count = 2;
	len = gdt_config_rsp(rsp, 3, 3);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, -EOVERFLOW, "more entries than asked for");
	ASSERT_EQ(ret->gdt_returned, 0, "entries reported");
	for (i = 0; i < 2 * GDT_ENTRY_SZ; i++)
		ASSERT_EQ(((uint8_t *)ret->entries)[i], 0x5a,
			  "entries written for a refused reply");

	req.gdt_count = 3;
	len = gdt_config_rsp(rsp, 2, 2);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_SUCCESS, rsp,
				len - 1);
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, -EPROTO, "entries missing from the reply");
	ASSERT_EQ(ret->gdt_returned, 0, "entries reported");

	req.gdt_count = 2;
	len = gdt_config_rsp(rsp, 3, 2);
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");
	cxlmi_mock_set_strict(test_ep, false);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x13, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &req, ret);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
	return gdt_config_check(ret, 2);
}

/* A Set GDT Configuration request with room for @n entries */
#define SET_GDT_REQ(req, n)						\
	uint8_t req##_buf[sizeof(struct cxlmi_cmd_memdev_set_gdt_config_req) + \
			  (n) * sizeof(struct cxlmi_cmd_memdev_gdt_entry)]; \
	struct cxlmi_cmd_memdev_set_gdt_config_req *req =		\
		(struct cxlmi_cmd_memdev_set_gdt_config_req *)req##_buf

/*
 * Set GDT Configuration (4914h): the request of Tables 8-387 and 8-386,
 * the entries at 6h, reserved bits and bytes sent as 0, each entry's GDT
 * Index as given
 */
static int test_cmd_memdev_set_gdt_config(void)
{
	SET_GDT_REQ(req, 2);
	uint8_t payload[128], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int n, rc;

	ASSERT_EQ(sizeof(*req), 6, "the entries are at 6h");
	memset(req_buf, 0xff, sizeof(req_buf));
	req->rpid = 0xf789;
	req->gdt_count = 2;
	req->start_gdt_index = 4;
	for (n = 0; n < 2; n++) {
		struct cxlmi_cmd_memdev_gdt_entry *e = &req->entries[n];

		e->gdt_index = 0x30 + n;
		e->valid = 0xfe | (n & 1);
		e->coh = 0xfe | !(n & 1);
		e->hpa_base = 0x2122232425262700ULL + n * 0x40 + 0x3f;
		e->dpa_base = 0x3132333435363700ULL + n * 0x40 + 0x3f;
		e->dpa_len = 0x80000000ULL * (n + 1) + 0x3f;
		e->intlv = 0xf0 | (n + 3);
		e->gran = 0xf0 | (n + 4);
		e->way = n + 1;
	}

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x14, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_memdev_set_gdt_config(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GFD_SET, "command set should be 49h");
	ASSERT_EQ(cmd, 0x14, "command should be 14h");
	ASSERT_EQ(payload_size, 6 + 2 * GDT_ENTRY_SZ,
		  "request payload is 6 + 20h per entry");
	ASSERT_EQ(read_le16(&payload[0]), 0x789, "RPID bits 15:12 must be 0");
	ASSERT_EQ(payload[2] | payload[3], 0, "bytes 2h-3h must be 0");
	ASSERT_EQ(payload[4], 2, "GDT Count");
	ASSERT_EQ(payload[5], 4, "Starting GDT Index");
	for (n = 0; n < 2; n++) {
		const uint8_t *e = &payload[6 + n * GDT_ENTRY_SZ];

		ASSERT_EQ(e[0x00], 0x30 + n, "GDT Index as given");
		ASSERT_EQ(e[0x01], n & 1, "V bits 7:1 must be 0");
		ASSERT_EQ(e[0x02], !(n & 1), "Coh bits 7:1 must be 0");
		ASSERT_EQ(e[0x03], 0, "byte 3h must be 0");
		ASSERT_TRUE(read_le64(&e[0x04]) ==
			    0x2122232425262700ULL + n * 0x40,
			    "HPABase bits 5:0 must be 0");
		ASSERT_TRUE(read_le64(&e[0x0c]) ==
			    0x3132333435363700ULL + n * 0x40,
			    "DPABase bits 5:0 must be 0");
		ASSERT_TRUE(read_le64(&e[0x14]) == 0x80000000ULL * (n + 1),
			    "DPALen bits 5:0 must be 0");
		ASSERT_EQ(e[0x1c], n + 3, "Intlv bits 7:4 must be 0");
		ASSERT_EQ(e[0x1d], n + 4, "Gran bits 7:4 must be 0");
		ASSERT_EQ(e[0x1e], n + 1, "Way");
		ASSERT_EQ(e[0x1f], 0, "byte 1Fh must be 0");
	}
	return 0;
}

/* A return code is returned as is */
static int test_cmd_memdev_set_gdt_config_error(void)
{
	SET_GDT_REQ(req, 1);
	int rc;

	memset(req_buf, 0, sizeof(req_buf));
	req->gdt_count = 1;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x14,
				CXLMI_RET_RESOURCEEXHAUSTED, NULL, 0);
	rc = cxlmi_cmd_memdev_set_gdt_config(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_RESOURCEEXHAUSTED, "expected Resources Exhausted");
	return 0;
}

/*
 * Get and Set GDT Configuration (4913h, 4914h): the 64-bit fields of a
 * GDT entry, at 8h + 4h in the response and 6h + 4h in the request, byte
 * by byte
 */
static int test_endian_gdt_config(void)
{
	static const uint8_t le[] = { 0x40, 0x07, 0x06, 0x05,
				      0x04, 0x03, 0x02, 0x01 };
	uint8_t req_buf[sizeof(struct cxlmi_cmd_memdev_set_gdt_config_req) +
			sizeof(struct cxlmi_cmd_memdev_gdt_entry)] = {0};
	struct cxlmi_cmd_memdev_set_gdt_config_req *set = (void *)req_buf;
	struct cxlmi_cmd_memdev_get_gdt_config_req get = {0};
	uint8_t wire[8 + 0x20] = {0}, ret_buf[sizeof(wire)];
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *ret = (void *)ret_buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload);
	int i, rc;

	get.rpid = 0x0234;
	get.gdt_count = 1;
	wire[0] = 0x34; wire[1] = 0x02;
	wire[5] = 1;
	for (i = 0; i < 8; i++) {
		wire[8 + 0x04 + i] = le[i];
		wire[8 + 0x0c + i] = le[i];
		wire[8 + 0x14 + i] = le[i];
	}

	set->rpid = 0x0234;
	set->gdt_count = 1;
	set->entries[0].hpa_base = 0x0102030405060740ULL;
	set->entries[0].dpa_base = 0x0102030405060740ULL;
	set->entries[0].dpa_len = 0x0102030405060740ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x49, 0x13, CXLMI_RET_SUCCESS, wire,
				sizeof(wire));
	rc = cxlmi_cmd_memdev_get_gdt_config(test_ep, NULL, &get, ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4913h failed");
	cxlmi_mock_set_response(test_ep, 0x49, 0x14, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_memdev_set_gdt_config(test_ep, NULL, set);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4914h failed");
	ASSERT_EQ(ret->rpid, 0x0234, "RPID decoded");
	ASSERT_TRUE(ret->entries[0].hpa_base == 0x0102030405060740ULL,
		    "HPABase decoded");
	ASSERT_TRUE(ret->entries[0].dpa_base == 0x0102030405060740ULL,
		    "DPABase decoded");
	ASSERT_TRUE(ret->entries[0].dpa_len == 0x0102030405060740ULL,
		    "DPALen decoded");
	ASSERT_EQ(payload[0], 0x34, "RPID byte 0");
	ASSERT_EQ(payload[1], 0x02, "RPID byte 1");
	for (i = 0; i < 8; i++) {
		ASSERT_EQ(payload[6 + 0x04 + i], le[i], "HPABase byte order");
		ASSERT_EQ(payload[6 + 0x0c + i], le[i], "DPABase byte order");
		ASSERT_EQ(payload[6 + 0x14 + i], le[i], "DPALen byte order");
	}
	return 0;
}

/*
 * The Global Memory Access Endpoint (GAE) command set (58h), CXL r4.0
 * Section 7.7.14 and Table 8-397: a host's commands to its GAE.
 */
#define GAE_SET 0x58

/* An Identify GAE result (Table 7-159) with room for @n vPPBs */
#define GAE_ID_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_gae_vppb_info))

/*
 * An Identify GAE response (Table 7-159) of @n vPPB entries reporting
 * @count, every reserved bit and byte set; returns its length
 */
static size_t identify_gae_rsp(uint8_t *r, unsigned int n, uint8_t count)
{
	unsigned int i;

	write_le16(&r[0], 0xffff);	/* bit 15 reserved */
	write_le16(&r[2], 0x1234);	/* Total Number of Supported Threads */
	write_le16(&r[4], 0x0567);	/* Number of Available Threads */
	r[6] = 1;			/* Start vPPB Instance */
	r[7] = count;			/* Number of vPPBs */
	for (i = 0; i < n; i++) {
		write_le16(&r[8 + 4 * i], 0x100 * (i + 1));
		r[8 + 4 * i + 2] = 0xff;
		r[8 + 4 * i + 3] = 0xff;
	}
	return 8 + 4 * n;
}

/*
 * Identify GAE (5800h): the 2-byte request of Table 7-158, and the
 * response of Tables 7-159 and 7-160 decoded, bit 15 of the PID support
 * word and the reserved bytes of each entry cleared.
 */
static int test_cmd_fmapi_identify_gae(void)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .start_vppb = 1,
							.num_vppbs = 2 };
	uint8_t ret_buf[GAE_ID_SZ(3)], rsp[GAE_ID_SZ(2)], payload[16];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	len = identify_gae_rsp(rsp, 2, 2);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x00, "command should be 00h");
	ASSERT_EQ(payload_size, 2, "request payload is 2 bytes");
	ASSERT_EQ(payload[0], 1, "Start vPPB Instance at 0h");
	ASSERT_EQ(payload[1], 2, "Number of vPPBs at 1h");

	ASSERT_EQ(ret->pid_support, 0x7fff, "bit 15 not cleared");
	ASSERT_EQ(ret->pid_support & CXLMI_GAE_ENABLED_PIDS_MASK, 0xfff,
		  "Total Number of Supported Enabled PIDs");
	ASSERT_TRUE(ret->pid_support & CXLMI_GAE_EGRESS_VENDPREFIXL0_SUPPORTED,
		    "bit 12");
	ASSERT_TRUE(ret->pid_support & CXLMI_GAE_INGRESS_VENDPREFIXL0_SUPPORTED,
		    "bit 13");
	ASSERT_TRUE(ret->pid_support & CXLMI_GAE_GFAM_GIM_CONFIG_SUPPORTED,
		    "bit 14");
	ASSERT_EQ(ret->total_threads, 0x1234, "Total Number of Supported Threads");
	ASSERT_EQ(ret->available_threads, 0x0567, "Number of Available Threads");
	ASSERT_EQ(ret->start_vppb, 1, "Start vPPB Instance");
	ASSERT_EQ(ret->num_vppbs, 2, "Number of vPPBs");
	for (i = 0; i < 2; i++) {
		ASSERT_EQ(ret->vppb_list[i].num_fast_segments, 0x100 * (i + 1),
			  "Number of FAST Segments");
		ASSERT_EQ(ret->vppb_list[i].rsvd[0], 0, "reserved byte 2h");
		ASSERT_EQ(ret->vppb_list[i].rsvd[1], 0, "reserved byte 3h");
	}
	for (i = GAE_ID_SZ(2); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the vPPBs returned");
	return 0;
}

/* Invalid Input passes through, the output untouched */
static int test_cmd_fmapi_identify_gae_error(void)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .num_vppbs = 1 };
	uint8_t ret_buf[GAE_ID_SZ(1)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t i;
	int rc;

	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x00, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");
	return 0;
}

/* More vPPBs reported than asked for, while the bytes fit */
static int test_cmd_fmapi_identify_gae_too_many(void)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .num_vppbs = 2 };
	uint8_t ret_buf[GAE_ID_SZ(3)], rsp[GAE_ID_SZ(2)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t len, i;
	int rc;

	len = identify_gae_rsp(rsp, 2, 3);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EOVERFLOW, "more vPPBs than requested");
	ASSERT_EQ(ret->num_vppbs, 0, "vPPBs reported");
	for (i = GAE_ID_SZ(0); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "vPPBs written for a refused reply");
	return 0;
}

/* Fewer vPPB entries than the reply reports */
static int test_cmd_fmapi_identify_gae_short(void)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .num_vppbs = 2 };
	uint8_t ret_buf[GAE_ID_SZ(2)], rsp[GAE_ID_SZ(2)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t len;
	int rc;

	len = identify_gae_rsp(rsp, 2, 2);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				len - 1);
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &req, ret);
	teardown();

	ASSERT_EQ(rc, -EPROTO, "vPPBs missing from the response");
	ASSERT_EQ(ret->num_vppbs, 0, "vPPBs reported");
	return 0;
}

/*
 * A reply longer than the room asked for, whose count is within it: cut
 * off by the strict mock too, as MCTP gives the command no more than its
 * buffer holds (CXL r4.0 Section 8.2.10), the vPPBs it reports within
 * the room
 */
static int test_cmd_fmapi_identify_gae_long(void)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .num_vppbs = 2 };
	uint8_t ret_buf[GAE_ID_SZ(2)], rsp[GAE_ID_SZ(3)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t len;
	int rc;

	len = identify_gae_rsp(rsp, 3, 2);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");

	cxlmi_mock_set_strict(test_ep, false);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &req, ret);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
	ASSERT_EQ(ret->num_vppbs, 2, "Number of vPPBs");
	ASSERT_EQ(ret->vppb_list[1].num_fast_segments, 0x200, "second vPPB");
	return 0;
}

/*
 * The two byte vectors of the GAE set, the response of Table 7-162 or
 * 7-165: Get PID Interrupt Vector (5801h) and Get PID Access Vectors
 * (5802h). A result with room for @n bytes.
 */
#define GAE_VEC_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp) + (n))

static const uint8_t gae_vec_ops[] = { 0x01, 0x02 };

/* Send 58h command @op for @count bytes from @start into @ret */
static int gae_vec_cmd(uint8_t op, uint32_t start, uint32_t count,
		       uint8_t flags, void *ret)
{
	if (op == 0x01) {
		struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req req = {
			.start_byte = start, .num_bytes = count, .flags = flags,
		};

		return cxlmi_cmd_fmapi_get_pid_interrupt_vector(test_ep, NULL,
								&req, ret);
	} else {
		struct cxlmi_cmd_fmapi_get_pid_access_vectors_req req = {
			.start_byte = start, .num_bytes = count,
		};

		return cxlmi_cmd_fmapi_get_pid_access_vectors(test_ep, NULL,
							      &req, ret);
	}
}

/* A Number of Bytes of @count, then @n bytes A0h, A1h, ...; its length */
static size_t gae_vec_rsp(uint8_t *r, uint32_t count, unsigned int n)
{
	unsigned int i;

	write_le32(&r[0], count);
	for (i = 0; i < n; i++)
		r[4 + i] = 0xa0 + i;
	return 4 + n;
}

/*
 * Get PID Interrupt Vector (5801h): the 9-byte request of Table 7-161,
 * the reserved bits 7:1 of byte 8h cleared; and the Vector Data of Table
 * 7-162 at 4h
 */
static int test_cmd_fmapi_get_pid_interrupt_vector(void)
{
	uint8_t ret_buf[GAE_VEC_SZ(8)], rsp[GAE_VEC_SZ(6)], payload[16];
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp *ret =
		(void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	len = gae_vec_rsp(rsp, 6, 6);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x01, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = gae_vec_cmd(0x01, 0x01020304, 8, 0xff, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x01, "command should be 01h");
	ASSERT_EQ(payload_size, 9, "request payload is 9 bytes");
	ASSERT_EQ(read_le32(&payload[0]), 0x01020304, "Start Byte at 0h");
	ASSERT_EQ(read_le32(&payload[4]), 8, "Number of Bytes at 4h");
	ASSERT_EQ(payload[8], CXLMI_GAE_PID_IRQ_CLEAR_ON_READ,
		  "Clear on Read, bits 7:1 reserved");

	ASSERT_EQ(ret->num_bytes, 6, "Number of Bytes");
	for (i = 0; i < 6; i++)
		ASSERT_EQ(ret->vector_data[i], 0xa0 + i, "Vector Data");
	ASSERT_EQ(ret->vector_data[6], 0x5a, "wrote past the bytes returned");
	return 0;
}

/*
 * Get PID Access Vectors (5802h): Table 7-164 prints Number of Bytes at
 * 1h (D11); the request is 8 bytes, Number of Bytes at 4h
 */
static int test_cmd_fmapi_get_pid_access_vectors_d11(void)
{
	uint8_t ret_buf[GAE_VEC_SZ(4)], rsp[GAE_VEC_SZ(4)], payload[16];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret =
		(void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	len = gae_vec_rsp(rsp, 4, 4);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x02, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = gae_vec_cmd(0x02, CXLMI_GAE_VTV_OFFSET + 0x1fc, 4, 0, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x02, "command should be 02h");
	ASSERT_EQ(payload_size, 8, "request payload is 8 bytes");
	ASSERT_EQ(read_le32(&payload[0]), 0x3fc, "Start Byte at 0h");
	ASSERT_EQ(read_le32(&payload[4]), 4, "Number of Bytes at 4h, not 1h");

	ASSERT_EQ(ret->num_bytes, 4, "Number of Bytes");
	for (i = 0; i < 4; i++)
		ASSERT_EQ(ret->vector_data[i], 0xa0 + i, "Vector Data");
	return 0;
}

/* Invalid Input passes through, the output untouched */
static int test_cmd_fmapi_gae_vector_error(void)
{
	uint8_t ret_buf[GAE_VEC_SZ(1)];
	size_t i, k;
	int rc;

	for (i = 0; i < sizeof(gae_vec_ops); i++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GAE_SET, gae_vec_ops[i],
					CXLMI_RET_INPUT, NULL, 0);
		rc = gae_vec_cmd(gae_vec_ops[i], 0x400, 1, 0, ret_buf);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
		for (k = 0; k < sizeof(ret_buf); k++)
			ASSERT_EQ(ret_buf[k], 0x5a,
				  "output written for a failed command");
	}
	return 0;
}

/*
 * More bytes reported than asked for, one more or several, while they fit:
 * the buffer untouched
 */
static int test_cmd_fmapi_gae_vector_too_many(void)
{
	static const uint32_t reported[] = { 5, 8 };
	uint8_t ret_buf[GAE_VEC_SZ(8)], rsp[GAE_VEC_SZ(4)];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret =
		(void *)ret_buf;
	size_t len, i, j, k;
	int rc;

	for (j = 0; j < sizeof(reported) / sizeof(reported[0]); j++) {
		len = gae_vec_rsp(rsp, reported[j], 4);
		for (i = 0; i < sizeof(gae_vec_ops); i++) {
			memset(ret_buf, 0x5a, sizeof(ret_buf));
			ASSERT_EQ(setup(), 0, "setup failed");
			cxlmi_mock_set_response(test_ep, GAE_SET,
						gae_vec_ops[i],
						CXLMI_RET_SUCCESS, rsp, len);
			rc = gae_vec_cmd(gae_vec_ops[i], 0, 4, 0, ret);
			teardown();

			ASSERT_EQ(rc, -EOVERFLOW, "more bytes than requested");
			ASSERT_EQ(ret->num_bytes, 0, "bytes reported");
			for (k = GAE_VEC_SZ(0); k < sizeof(ret_buf); k++)
				ASSERT_EQ(ret_buf[k], 0x5a,
					  "bytes written for a refused reply");
		}
	}
	return 0;
}

/* Fewer bytes than the reply reports */
static int test_cmd_fmapi_gae_vector_short(void)
{
	uint8_t ret_buf[GAE_VEC_SZ(8)], rsp[GAE_VEC_SZ(8)];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret =
		(void *)ret_buf;
	size_t len, i;
	int rc;

	len = gae_vec_rsp(rsp, 8, 7);
	for (i = 0; i < sizeof(gae_vec_ops); i++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GAE_SET, gae_vec_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		rc = gae_vec_cmd(gae_vec_ops[i], 0, 8, 0, ret);
		teardown();

		ASSERT_EQ(rc, -EPROTO, "bytes missing from the response");
		ASSERT_EQ(ret->num_bytes, 0, "bytes reported");
	}
	return 0;
}

/*
 * A reply longer than the room asked for, whose count is within it: cut
 * off by the strict mock too, as MCTP gives the command no more than its
 * buffer holds (CXL r4.0 Section 8.2.10)
 */
static int test_cmd_fmapi_gae_vector_long(void)
{
	uint8_t ret_buf[GAE_VEC_SZ(4)], rsp[GAE_VEC_SZ(6)];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret =
		(void *)ret_buf;
	size_t len, i;
	int rc;

	len = gae_vec_rsp(rsp, 4, 6);
	for (i = 0; i < sizeof(gae_vec_ops); i++) {
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GAE_SET, gae_vec_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		rc = gae_vec_cmd(gae_vec_ops[i], 0, 4, 0, ret);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");

		cxlmi_mock_set_strict(test_ep, false);
		cxlmi_mock_set_response(test_ep, GAE_SET, gae_vec_ops[i],
					CXLMI_RET_SUCCESS, rsp, len);
		rc = gae_vec_cmd(gae_vec_ops[i], 0, 4, 0, ret);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
		ASSERT_EQ(ret->num_bytes, 4, "Number of Bytes");
		ASSERT_EQ(ret->vector_data[3], 0xa3, "Vector Data");
	}
	return 0;
}

/*
 * 0xffffffff bytes do not fit in one CCI message: no more are asked for
 * than do, CCI_PAYLOAD_MAX - 4
 */
static int test_cmd_fmapi_gae_vector_huge_count(void)
{
	uint8_t ret_buf[GAE_VEC_SZ(1)], payload[16];
	size_t payload_size, i;
	int rc;

	for (i = 0; i < sizeof(gae_vec_ops); i++) {
		payload_size = sizeof(payload);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GAE_SET, gae_vec_ops[i],
					CXLMI_RET_INPUT, NULL, 0);
		rc = gae_vec_cmd(gae_vec_ops[i], 0, 0xffffffff, 0, ret_buf);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
		ASSERT_EQ(read_le32(&payload[4]), CCI_PAYLOAD_MAX - 4,
			  "Number of Bytes not limited to one message");
	}
	return 0;
}

/* A Get FAST/IDT Capabilities response (Table 7-168) of @n PIDs; its length */
static size_t fast_idt_caps_rsp(uint8_t *r, unsigned int n)
{
	unsigned int i;

	memset(r, 0xff, 0x1a);
	r[0] = 3;				/* vPPB Instance */
	write_le16(&r[1], 0x0400);		/* Number of Segments */
	/* 3h: FSegSz, bits 7:3 reserved */
	write_le16(&r[4], 0x0123);		/* Number of IDT */
	r[6] = n;				/* vPPB PID List Length */
	/* 7h: VendPrefixL0 enables, bits 7:2 reserved; 8h-9h reserved */
	write_le64(&r[0x0a], 0x1122334455667788ULL);	/* Fabric Base */
	write_le64(&r[0x12], 0x99aabbccddeeff00ULL);	/* Fabric Limit */
	for (i = 0; i < n; i++)
		write_le16(&r[0x1a + 2 * i], 0xf000 | i);
	return 0x1a + 2 * n;
}

/*
 * Get FAST/IDT Capabilities (5803h): the 4-byte request of Table 7-167,
 * reserved bytes sent as 0; the response of Table 7-168 decoded, the
 * unaligned Fabric Base and Limit at Ah and 12h, the PIDs at 1Ah, and
 * every reserved bit cleared; the PIDs past the list length 0.
 */
static int test_cmd_fmapi_get_fast_idt_caps(void)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req req;
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp ret;
	uint8_t rsp[0x1a + 2 * 2], payload[16];
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vppb_instance = 3;
	len = fast_idt_caps_rsp(rsp, 2);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x03, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x03, "command should be 03h");
	ASSERT_EQ(payload_size, 4, "request payload is 4 bytes");
	ASSERT_EQ(payload[0], 3, "vPPB Instance at 0h");
	for (i = 1; i < 4; i++)
		ASSERT_EQ(payload[i], 0, "reserved request byte");

	ASSERT_EQ(ret.vppb_instance, 3, "vPPB Instance");
	ASSERT_EQ(ret.num_segments, 0x0400, "Number of Segments");
	ASSERT_EQ(ret.fast_segment_size, 0x07, "FSegSz, bits 7:3 reserved");
	ASSERT_EQ(ret.num_idt, 0x0123, "Number of IDT");
	ASSERT_EQ(ret.vppb_pid_list_len, 2, "vPPB PID List Length");
	ASSERT_EQ(ret.vendprefixl0, CXLMI_VENDPREFIXL0_EGRESS_REQ |
		  CXLMI_VENDPREFIXL0_INGRESS_REQ, "VendPrefixL0, bits 7:2 reserved");
	ASSERT_EQ(ret.rsvd[0], 0, "reserved byte 8h");
	ASSERT_EQ(ret.rsvd[1], 0, "reserved byte 9h");
	ASSERT_EQ(ret.fabric_base, 0x1122334455667788ULL, "Fabric Base at Ah");
	ASSERT_EQ(ret.fabric_limit, 0x99aabbccddeeff00ULL, "Fabric Limit at 12h");
	ASSERT_EQ(ret.vppb_pid[0], 0x000, "PID 0, bits 15:12 reserved");
	ASSERT_EQ(ret.vppb_pid[1], 0x001, "PID 1, bits 15:12 reserved");
	for (i = 2; i < 0xff; i++)
		ASSERT_EQ(ret.vppb_pid[i], 0, "a PID past the list length");
	return 0;
}

/* Invalid Input passes through, the output untouched */
static int test_cmd_fmapi_get_fast_idt_caps_error(void)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp ret;
	int rc;

	memset(&ret, 0x5a, sizeof(ret));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x03, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret.vppb_instance, 0x5a, "output written for a failed command");
	ASSERT_EQ(ret.vppb_pid[0xfe], 0x5a5a, "output written for a failed command");
	return 0;
}

/* The longest list, 255 PIDs: 218h bytes, the whole of the result */
static int test_cmd_fmapi_get_fast_idt_caps_max(void)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp ret;
	uint8_t rsp[0x1a + 2 * 0xff];
	size_t len, i;
	int rc;

	_Static_assert(sizeof(ret) == 0x218, "5803h result is 218h bytes");
	len = fast_idt_caps_rsp(rsp, 0xff);
	ASSERT_EQ(len, 0x218, "a reply of 218h bytes");

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x03, CXLMI_RET_SUCCESS, rsp,
				len);
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(test_ep, NULL, &req, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.vppb_pid_list_len, 0xff, "vPPB PID List Length");
	for (i = 0; i < 0xff; i++)
		ASSERT_EQ(ret.vppb_pid[i], i, "vPPB PID");
	return 0;
}

/* A list cut short of its length, and a reply cut inside 1Ah */
static int test_cmd_fmapi_get_fast_idt_caps_short(void)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp ret;
	uint8_t rsp[0x1a + 2 * 2];
	size_t len;
	int rc;

	len = fast_idt_caps_rsp(rsp, 2);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x03, CXLMI_RET_SUCCESS, rsp,
				len - 1);
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(test_ep, NULL, &req, &ret);
	ASSERT_EQ(rc, -EPROTO, "PIDs missing from the response");
	ASSERT_EQ(ret.vppb_pid_list_len, 0, "PIDs reported");

	cxlmi_mock_set_response(test_ep, GAE_SET, 0x03, CXLMI_RET_SUCCESS, rsp,
				0x19);
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(test_ep, NULL, &req, &ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "a reply cut inside its fixed part");
	return 0;
}

/*
 * Set FAST/IDT Configuration (5804h): the 14h-byte request of Table
 * 7-170, FabricBase at 4h and FabricLimit at Ch, unlike 570Dh; reserved
 * bits and bytes sent as 0
 */
static int test_cmd_fmapi_set_fast_idt_config(void)
{
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req req;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vppb_instance = 2;
	req.fabric_base = 0x0102030405060708ULL;
	req.fabric_limit = 0x1112131415161718ULL;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x04, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_fast_idt_config(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x04, "command should be 04h");
	ASSERT_EQ(payload_size, 0x14, "request payload is 14h bytes");
	ASSERT_EQ(payload[0], 2, "vPPB Instance at 0h");
	ASSERT_EQ(payload[1], 0x07, "FSegSz, bits 7:3 reserved");
	ASSERT_EQ(payload[2], 0x03, "VendPrefixL0 enables, bits 7:2 reserved");
	ASSERT_EQ(payload[3], 0, "reserved byte 3h");
	ASSERT_EQ(read_le64(&payload[4]), 0x0102030405060708ULL,
		  "FabricBase at 4h");
	ASSERT_EQ(read_le64(&payload[0x0c]), 0x1112131415161718ULL,
		  "FabricLimit at Ch");
	return 0;
}

static int test_cmd_fmapi_set_fast_idt_config_error(void)
{
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req req = {0};
	int rc;

	req.fabric_base = 0x1000;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x04, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_fast_idt_config(test_ep, NULL, &req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/* A Get FAST Segment Entries result (Table 7-172) with room for @n entries */
#define FAST_SEG_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp) + \
	 (n) * sizeof(struct cxlmi_cmd_fmapi_fast_segment_entry))

/*
 * A Get FAST Segment Entries response of @n entries reporting @count,
 * every reserved bit set; its length
 */
static size_t fast_seg_rsp(uint8_t *r, unsigned int n, uint16_t count)
{
	unsigned int i;

	write_le16(&r[0], count);
	write_le16(&r[2], 0x0010);		/* Starting Segment Index */
	for (i = 0; i < n; i++) {
		uint8_t *e = &r[4 + 8 * i];

		memset(e, 0xff, 8);
		e[0] = 0xfc | ((i + 1) & 3);	/* Valid, GIM Segment */
		e[1] = 0xf0 | (i + 1);		/* Intlv */
		e[2] = 0xf0 | (i + 2);		/* Gran */
		write_le16(&e[4], 0xf000 | (0x100 + i));	/* DPID/IX */
	}
	return 4 + 8 * n;
}

/*
 * Get FAST Segment Entries (5805h): the 6-byte request of Table 7-171, and
 * each entry of Table 7-173 decoded, its reserved bits cleared
 */
static int test_cmd_fmapi_get_fast_segment_entries(void)
{
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req req;
	uint8_t ret_buf[FAST_SEG_SZ(3)], rsp[FAST_SEG_SZ(2)], payload[16];
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *ret =
		(void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vppb_instance = 1;
	req.seg_count = 2;
	req.start_seg_index = 0x0010;
	len = fast_seg_rsp(rsp, 2, 2);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x05, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_fast_segment_entries(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x05, "command should be 05h");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 1, "vPPB Instance at 0h");
	ASSERT_EQ(payload[1], 0, "reserved byte 1h");
	ASSERT_EQ(read_le16(&payload[2]), 2, "Seg Count at 2h");
	ASSERT_EQ(read_le16(&payload[4]), 0x0010, "Starting Segment Index at 4h");

	ASSERT_EQ(ret->seg_count, 2, "Seg Count");
	ASSERT_EQ(ret->start_seg_index, 0x0010, "Starting Segment Index");
	for (i = 0; i < 2; i++) {
		struct cxlmi_cmd_fmapi_fast_segment_entry *e =
			&ret->segment_list[i];

		ASSERT_EQ(e->valid, (i + 1) & 3,
			  "Valid and GIM Segment, bits 7:2 reserved");
		ASSERT_EQ(e->intlv, i + 1, "Intlv, bits 7:4 reserved");
		ASSERT_EQ(e->gran, i + 2, "Gran, bits 7:4 reserved");
		ASSERT_EQ(e->rsvd, 0, "reserved byte 3h");
		ASSERT_EQ(e->dpid_ix, 0x100 + i, "DPID/IX, bits 15:12 reserved");
		ASSERT_EQ(e->rsvd2[0], 0, "reserved byte 6h");
		ASSERT_EQ(e->rsvd2[1], 0, "reserved byte 7h");
	}
	ASSERT_EQ(ret->segment_list[1].valid, CXLMI_FAST_SEG_GIM, "GIM Segment");
	for (i = FAST_SEG_SZ(2); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the entries returned");
	return 0;
}

/* An IDT result (Table 7-176) with room for @n DPIDs */
#define IDT_DPID_SZ(n) \
	(sizeof(struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp) + 2 * (n))

/*
 * A Get IDT DPID Entries response of @n DPIDs reporting @count, the
 * reserved bits of each set; its length
 */
static size_t idt_dpid_rsp(uint8_t *r, unsigned int n, uint16_t count)
{
	unsigned int i;

	write_le16(&r[0], count);
	write_le16(&r[2], 0x0020);		/* Starting IDT Entry Index */
	for (i = 0; i < n; i++)
		write_le16(&r[4 + 2 * i], 0xf000 | (0x200 + i));
	return 4 + 2 * n;
}

/*
 * Get IDT DPID Entries (5807h): the 6-byte request of Table 7-175, and the
 * DPIDs of Table 7-176, bits 15:12 cleared
 */
static int test_cmd_fmapi_get_idt_dpid_entries(void)
{
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req req;
	uint8_t ret_buf[IDT_DPID_SZ(3)], rsp[IDT_DPID_SZ(2)], payload[16];
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *ret = (void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vppb_instance = 1;
	req.idt_entry_count = 2;
	req.start_idt_entry_index = 0x0020;
	len = idt_dpid_rsp(rsp, 2, 2);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x07, CXLMI_RET_SUCCESS, rsp,
				len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_idt_dpid_entries(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x07, "command should be 07h");
	ASSERT_EQ(payload_size, 6, "request payload is 6 bytes");
	ASSERT_EQ(payload[0], 1, "vPPB Instance at 0h");
	ASSERT_EQ(payload[1], 0, "reserved byte 1h");
	ASSERT_EQ(read_le16(&payload[2]), 2, "IDT Entry Count at 2h");
	ASSERT_EQ(read_le16(&payload[4]), 0x0020,
		  "Starting IDT Entry Index at 4h");

	ASSERT_EQ(ret->idt_entry_count, 2, "IDT Entry Count");
	ASSERT_EQ(ret->start_idt_entry_index, 0x0020, "Starting IDT Entry Index");
	ASSERT_EQ(ret->idt_dpid[0], 0x200, "DPID, bits 15:12 reserved");
	ASSERT_EQ(ret->idt_dpid[1], 0x201, "DPID, bits 15:12 reserved");
	for (i = IDT_DPID_SZ(2); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the entries returned");
	return 0;
}

/*
 * The two lists of the GAE set read by a u16 count: Get FAST Segment
 * Entries (5805h) and Get IDT DPID Entries (5807h)
 */
static const uint8_t gae_list_ops[] = { 0x05, 0x07 };

/* Send 58h command @op for @count entries into @ret; *count is at 0h */
static int gae_list_cmd(uint8_t op, uint16_t count, void *ret)
{
	if (op == 0x05) {
		struct cxlmi_cmd_fmapi_get_fast_segment_entries_req req = {
			.seg_count = count,
		};

		return cxlmi_cmd_fmapi_get_fast_segment_entries(test_ep, NULL,
								&req, ret);
	} else {
		struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req req = {
			.idt_entry_count = count,
		};

		return cxlmi_cmd_fmapi_get_idt_dpid_entries(test_ep, NULL, &req,
							    ret);
	}
}

/* The response of @op: @n entries, reporting @count; its length */
static size_t gae_list_rsp(uint8_t op, uint8_t *r, unsigned int n,
			   uint16_t count)
{
	return op == 0x05 ? fast_seg_rsp(r, n, count) :
		idt_dpid_rsp(r, n, count);
}

/* The count at 0h of a result of either: both are u16 */
static uint16_t gae_list_count(const uint8_t *ret_buf)
{
	return ((const struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *)
		ret_buf)->idt_entry_count;
}

/* The room for @n entries of @op */
static size_t gae_list_sz(uint8_t op, unsigned int n)
{
	return op == 0x05 ? FAST_SEG_SZ(n) : IDT_DPID_SZ(n);
}

/* Invalid Input passes through, the output untouched */
static int test_cmd_fmapi_gae_list_error(void)
{
	uint8_t ret_buf[FAST_SEG_SZ(1)];
	size_t i, k;
	int rc;

	for (i = 0; i < sizeof(gae_list_ops); i++) {
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GAE_SET, gae_list_ops[i],
					CXLMI_RET_INPUT, NULL, 0);
		rc = gae_list_cmd(gae_list_ops[i], 1, ret_buf);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
		for (k = 0; k < sizeof(ret_buf); k++)
			ASSERT_EQ(ret_buf[k], 0x5a,
				  "output written for a failed command");
	}
	return 0;
}

/* More entries reported than asked for, while they fit */
static int test_cmd_fmapi_gae_list_too_many(void)
{
	uint8_t ret_buf[FAST_SEG_SZ(3)], rsp[FAST_SEG_SZ(2)];
	size_t len, i, k;
	int rc;

	for (i = 0; i < sizeof(gae_list_ops); i++) {
		uint8_t op = gae_list_ops[i];

		len = gae_list_rsp(op, rsp, 2, 3);
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GAE_SET, op, CXLMI_RET_SUCCESS,
					rsp, len);
		rc = gae_list_cmd(op, 2, ret_buf);
		teardown();

		ASSERT_EQ(rc, -EOVERFLOW, "more entries than requested");
		ASSERT_EQ(gae_list_count(ret_buf), 0, "entries reported");
		for (k = gae_list_sz(op, 0); k < sizeof(ret_buf); k++)
			ASSERT_EQ(ret_buf[k], 0x5a,
				  "entries written for a refused reply");
	}
	return 0;
}

/* Fewer entries than the reply reports */
static int test_cmd_fmapi_gae_list_short(void)
{
	uint8_t ret_buf[FAST_SEG_SZ(2)], rsp[FAST_SEG_SZ(2)];
	size_t len, i;
	int rc;

	for (i = 0; i < sizeof(gae_list_ops); i++) {
		uint8_t op = gae_list_ops[i];

		len = gae_list_rsp(op, rsp, 2, 2);
		memset(ret_buf, 0x5a, sizeof(ret_buf));
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, GAE_SET, op, CXLMI_RET_SUCCESS,
					rsp, len - 1);
		rc = gae_list_cmd(op, 2, ret_buf);
		teardown();

		ASSERT_EQ(rc, -EPROTO, "entries missing from the response");
		ASSERT_EQ(gae_list_count(ret_buf), 0, "entries reported");
	}
	return 0;
}

/*
 * A reply longer than the room asked for, whose count is within it: cut
 * off by the strict mock too, as MCTP gives the command no more than its
 * buffer holds (CXL r4.0 Section 8.2.10)
 */
static int test_cmd_fmapi_gae_list_long(void)
{
	uint8_t ret_buf[FAST_SEG_SZ(2)], rsp[FAST_SEG_SZ(3)];
	size_t len, i;
	int rc;

	for (i = 0; i < sizeof(gae_list_ops); i++) {
		uint8_t op = gae_list_ops[i];

		len = gae_list_rsp(op, rsp, 3, 2);
		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_strict(test_ep, true);
		cxlmi_mock_set_response(test_ep, GAE_SET, op, CXLMI_RET_SUCCESS,
					rsp, len);
		rc = gae_list_cmd(op, 2, ret_buf);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "strict, cut off");

		cxlmi_mock_set_strict(test_ep, false);
		cxlmi_mock_set_response(test_ep, GAE_SET, op, CXLMI_RET_SUCCESS,
					rsp, len);
		rc = gae_list_cmd(op, 2, ret_buf);
		teardown();
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "clamped");
		ASSERT_EQ(gae_list_count(ret_buf), 2, "entries reported");
	}
	return 0;
}

/*
 * Set FAST Segment Entries (5806h): the request of Table 7-174, the list
 * at 6h, each entry's reserved bits and bytes sent as 0
 */
static int test_cmd_fmapi_set_fast_segment_entries(void)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_set_fast_segment_entries_req) +
		    2 * sizeof(struct cxlmi_cmd_fmapi_fast_segment_entry)];
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *req = (void *)buf;
	uint8_t payload[64];
	size_t payload_size = sizeof(payload), i;
	uint8_t cmd_set, cmd;
	int rc;

	memset(buf, 0xff, sizeof(buf));
	req->vppb_instance = 4;
	req->seg_count = 2;
	req->start_seg_index = 0x0102;
	req->segment_list[0].valid = CXLMI_FAST_SEG_VALID | 0xfc;
	req->segment_list[0].dpid_ix = 0xf123;
	req->segment_list[1].valid = CXLMI_FAST_SEG_VALID | CXLMI_FAST_SEG_GIM;
	req->segment_list[1].intlv = 0x12;
	req->segment_list[1].gran = 0x34;
	req->segment_list[1].dpid_ix = 0x0456;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x06, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_fast_segment_entries(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x06, "command should be 06h");
	ASSERT_EQ(payload_size, 6 + 2 * 8, "request payload is 6h + 8h * 2");
	ASSERT_EQ(payload[0], 4, "vPPB Instance at 0h");
	ASSERT_EQ(payload[1], 0, "reserved byte 1h");
	ASSERT_EQ(read_le16(&payload[2]), 2, "Seg Count at 2h");
	ASSERT_EQ(read_le16(&payload[4]), 0x0102, "Starting Segment Index at 4h");
	ASSERT_EQ(payload[6], CXLMI_FAST_SEG_VALID, "Valid, bits 7:2 reserved");
	ASSERT_EQ(payload[7], 0x0f, "Intlv, bits 7:4 reserved");
	ASSERT_EQ(payload[8], 0x0f, "Gran, bits 7:4 reserved");
	ASSERT_EQ(payload[9], 0, "reserved byte 3h");
	ASSERT_EQ(read_le16(&payload[10]), 0x123, "DPID/IX, bits 15:12 reserved");
	ASSERT_EQ(payload[12], 0, "reserved byte 6h");
	ASSERT_EQ(payload[13], 0, "reserved byte 7h");
	ASSERT_EQ(payload[14], CXLMI_FAST_SEG_VALID | CXLMI_FAST_SEG_GIM,
		  "Valid and GIM Segment");
	ASSERT_EQ(payload[15], 0x02, "Intlv");
	ASSERT_EQ(payload[16], 0x04, "Gran");
	ASSERT_EQ(read_le16(&payload[18]), 0x456, "DPID/IX");
	for (i = 0; i < 2; i++)
		ASSERT_EQ(payload[20 + i], 0, "reserved byte");
	return 0;
}

/* Invalid Input, e.g. a DPID that the GMV or VTV does not enable */
static int test_cmd_fmapi_set_fast_segment_entries_error(void)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_set_fast_segment_entries_req) +
		    sizeof(struct cxlmi_cmd_fmapi_fast_segment_entry)] = {0};
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *req = (void *)buf;
	int rc;

	req->seg_count = 1;
	req->segment_list[0].valid = CXLMI_FAST_SEG_VALID;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x06, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_fast_segment_entries(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * Set IDT DPID Entries (5808h): the request of Table 7-177, 2 reserved
 * bytes at 6h and the DPIDs at 8h, bits 15:12 sent as 0
 */
static int test_cmd_fmapi_set_idt_dpid_entries(void)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req) +
		    2 * sizeof(uint16_t)];
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *req = (void *)buf;
	uint8_t payload[32];
	size_t payload_size = sizeof(payload);
	uint8_t cmd_set, cmd;
	int rc;

	memset(buf, 0xff, sizeof(buf));
	req->vppb_instance = 5;
	req->idt_entry_count = 2;
	req->start_idt_entry_index = 0x0304;
	req->idt_dpid[0] = 0xf123;
	req->idt_dpid[1] = 0x0456;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x08, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_idt_dpid_entries(test_ep, NULL, req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x08, "command should be 08h");
	ASSERT_EQ(payload_size, 8 + 2 * 2, "request payload is 8h + 2h * 2");
	ASSERT_EQ(payload[0], 5, "vPPB Instance at 0h");
	ASSERT_EQ(payload[1], 0, "reserved byte 1h");
	ASSERT_EQ(read_le16(&payload[2]), 2, "IDT Entry Count at 2h");
	ASSERT_EQ(read_le16(&payload[4]), 0x0304,
		  "Starting IDT Entry Index at 4h");
	ASSERT_EQ(payload[6], 0, "reserved byte 6h");
	ASSERT_EQ(payload[7], 0, "reserved byte 7h");
	ASSERT_EQ(read_le16(&payload[8]), 0x123, "DPID at 8h, bits 15:12 reserved");
	ASSERT_EQ(read_le16(&payload[10]), 0x456, "DPID at Ah");
	return 0;
}

static int test_cmd_fmapi_set_idt_dpid_entries_error(void)
{
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req) +
		    sizeof(uint16_t)] = {0};
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *req = (void *)buf;
	int rc;

	req->idt_entry_count = 1;
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x08, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_set_idt_dpid_entries(test_ep, NULL, req);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * The GAE Management command set (59h), CXL r4.0 Section 7.7.15 and Table
 * 8-397: the FM's commands to the GAE of a VCS.
 */
#define GAE_MGMT_SET 0x59

/*
 * Identify VCS GAE (5900h): the 3-byte request of Table 7-184, VCS ID
 * first; the response is that of 5800h, Table 7-159, decoded the same way
 */
static int test_cmd_fmapi_identify_vcs_gae(void)
{
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req req = { .vcs_id = 7,
							    .start_vppb = 1,
							    .num_vppbs = 2 };
	uint8_t ret_buf[GAE_ID_SZ(3)], rsp[GAE_ID_SZ(2)], payload[16];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	len = identify_gae_rsp(rsp, 2, 2);
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x00, CXLMI_RET_SUCCESS,
				rsp, len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(test_ep, NULL, &req, ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_MGMT_SET, "command set should be 59h");
	ASSERT_EQ(cmd, 0x00, "command should be 00h");
	ASSERT_EQ(payload_size, 3, "request payload is 3 bytes");
	ASSERT_EQ(payload[0], 7, "VCS ID at 0h");
	ASSERT_EQ(payload[1], 1, "Start vPPB Instance at 1h");
	ASSERT_EQ(payload[2], 2, "Number of vPPBs at 2h");

	ASSERT_EQ(ret->pid_support, 0x7fff, "bit 15 not cleared");
	ASSERT_EQ(ret->total_threads, 0x1234, "Total Number of Supported Threads");
	ASSERT_EQ(ret->available_threads, 0x0567, "Number of Available Threads");
	ASSERT_EQ(ret->start_vppb, 1, "Start vPPB Instance");
	ASSERT_EQ(ret->num_vppbs, 2, "Number of vPPBs");
	for (i = 0; i < 2; i++) {
		ASSERT_EQ(ret->vppb_list[i].num_fast_segments, 0x100 * (i + 1),
			  "Number of FAST Segments");
		ASSERT_EQ(ret->vppb_list[i].rsvd[0], 0, "reserved byte 2h");
		ASSERT_EQ(ret->vppb_list[i].rsvd[1], 0, "reserved byte 3h");
	}
	for (i = GAE_ID_SZ(2); i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "wrote past the vPPBs returned");
	return 0;
}

/* Invalid Input, more vPPBs than asked for, and fewer than reported */
static int test_cmd_fmapi_identify_vcs_gae_errors(void)
{
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req req = { .num_vppbs = 2 };
	uint8_t ret_buf[GAE_ID_SZ(3)], rsp[GAE_ID_SZ(2)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)ret_buf;
	size_t len, i;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x00, CXLMI_RET_INPUT,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	for (i = 0; i < sizeof(ret_buf); i++)
		ASSERT_EQ(ret_buf[i], 0x5a, "output written for a failed command");

	len = identify_gae_rsp(rsp, 2, 3);
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x00, CXLMI_RET_SUCCESS,
				rsp, len);
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(test_ep, NULL, &req, ret);
	ASSERT_EQ(rc, -EOVERFLOW, "more vPPBs than requested");
	ASSERT_EQ(ret->num_vppbs, 0, "vPPBs reported");

	len = identify_gae_rsp(rsp, 2, 2);
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x00, CXLMI_RET_SUCCESS,
				rsp, len - 1);
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(test_ep, NULL, &req, ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "vPPBs missing from the response");
	ASSERT_EQ(ret->num_vppbs, 0, "vPPBs reported");
	return 0;
}

/*
 * Get VCS PID Access Vectors (5901h): the 12-byte request of Table 7-185,
 * VCS ID, 3 reserved bytes sent as 0, Start Byte at 4h and Number of Bytes
 * at 8h; the response is that of 5802h
 */
static int test_cmd_fmapi_get_vcs_pid_access_vectors(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req req;
	uint8_t ret_buf[GAE_VEC_SZ(8)], rsp[GAE_VEC_SZ(6)], payload[16];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret =
		(void *)ret_buf;
	size_t payload_size = sizeof(payload), len, i;
	uint8_t cmd_set, cmd;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vcs_id = 3;
	req.start_byte = CXLMI_GAE_VTV_OFFSET;
	req.num_bytes = 8;
	len = gae_vec_rsp(rsp, 6, 6);

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x01, CXLMI_RET_SUCCESS,
				rsp, len);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(test_ep, NULL, &req,
							ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_MGMT_SET, "command set should be 59h");
	ASSERT_EQ(cmd, 0x01, "command should be 01h");
	ASSERT_EQ(payload_size, 12, "request payload is 12 bytes");
	ASSERT_EQ(payload[0], 3, "VCS ID at 0h");
	for (i = 1; i < 4; i++)
		ASSERT_EQ(payload[i], 0, "reserved request byte");
	ASSERT_EQ(read_le32(&payload[4]), 0x200, "Start Byte at 4h");
	ASSERT_EQ(read_le32(&payload[8]), 8, "Number of Bytes at 8h");

	ASSERT_EQ(ret->num_bytes, 6, "Number of Bytes");
	for (i = 0; i < 6; i++)
		ASSERT_EQ(ret->vector_data[i], 0xa0 + i, "Vector Data");
	ASSERT_EQ(ret->vector_data[6], 0x5a, "wrote past the bytes returned");
	return 0;
}

/*
 * Invalid Input, more bytes than asked for, fewer than reported, and a
 * Number of Bytes no CCI message holds: the request clamped
 */
static int test_cmd_fmapi_get_vcs_pid_access_vectors_errors(void)
{
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req req = {
		.num_bytes = 4,
	};
	uint8_t ret_buf[GAE_VEC_SZ(8)], rsp[GAE_VEC_SZ(8)], payload[16];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret =
		(void *)ret_buf;
	size_t payload_size = sizeof(payload), len;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x01, CXLMI_RET_INPUT,
				NULL, 0);
	memset(ret_buf, 0x5a, sizeof(ret_buf));
	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(test_ep, NULL, &req,
							ret);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(ret_buf[0], 0x5a, "output written for a failed command");

	len = gae_vec_rsp(rsp, 8, 4);
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x01, CXLMI_RET_SUCCESS,
				rsp, len);
	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(test_ep, NULL, &req,
							ret);
	ASSERT_EQ(rc, -EOVERFLOW, "more bytes than requested");
	ASSERT_EQ(ret->num_bytes, 0, "bytes reported");

	req.num_bytes = 8;
	len = gae_vec_rsp(rsp, 8, 7);
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x01, CXLMI_RET_SUCCESS,
				rsp, len);
	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(test_ep, NULL, &req,
							ret);
	ASSERT_EQ(rc, -EPROTO, "bytes missing from the response");
	ASSERT_EQ(ret->num_bytes, 0, "bytes reported");

	/* a u32 count past what one message holds is sent clamped */
	req.num_bytes = 0xffffffff;
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x01, CXLMI_RET_INPUT,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(test_ep, NULL, &req,
							ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
				    &payload_size);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	ASSERT_EQ(read_le32(&payload[8]), CCI_PAYLOAD_MAX - 4,
		  "Number of Bytes not limited to one message");
	return 0;
}

/* Send a Configure VCS PID Access of @op for PID @pid; its payload */
static int configure_vcs_pid_access(uint8_t op, uint16_t pid, uint8_t *payload,
				    size_t *payload_size)
{
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req req;
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vcs_id = 2;
	req.pid_operation = 0x8000 | (op << CXLMI_GAE_PID_OP_SHIFT) | pid;
	req.latency_base_unit = 0x0102030405060708ULL;
	req.latency_entry = 0x1112;
	req.bw_base_unit = 0x2122232425262728ULL;
	req.bw_entry = 0x3132;

	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x02, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_vcs_pid_access(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, payload_size);
	return rc;
}

/*
 * Configure VCS PID Access (5902h): the 18h-byte request of Table 7-186,
 * PID and Operation in the word at 2h with bit 15 cleared, the HMAT fields
 * at 4h, Ch, Eh and 16h
 */
static int test_cmd_fmapi_configure_vcs_pid_access(void)
{
	uint8_t payload[64], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	rc = configure_vcs_pid_access(CXLMI_GAE_PID_OP_UPDATE_LATENCY_BW, 0x0abc,
				      payload, &payload_size);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, NULL, NULL);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_MGMT_SET, "command set should be 59h");
	ASSERT_EQ(cmd, 0x02, "command should be 02h");
	ASSERT_EQ(payload_size, 0x18, "request payload is 18h bytes");
	ASSERT_EQ(payload[0], 2, "VCS ID at 0h");
	ASSERT_EQ(payload[1], 0, "reserved byte 1h");
	ASSERT_EQ(read_le16(&payload[2]), 0x4abc,
		  "PID bits 11:0, Operation 14:12, bit 15 reserved");
	ASSERT_EQ(read_le64(&payload[4]), 0x0102030405060708ULL,
		  "Latency Entry Base Unit at 4h");
	ASSERT_EQ(read_le16(&payload[0x0c]), 0x1112, "Latency Entry at Ch");
	ASSERT_EQ(read_le64(&payload[0x0e]), 0x2122232425262728ULL,
		  "BW Entry Base Unit at Eh");
	ASSERT_EQ(read_le16(&payload[0x16]), 0x3132, "BW Entry at 16h");
	return 0;
}

/*
 * The HMAT fields are reserved for the disable operations, 1 and 3, and
 * are sent as given (as 5706h); and for an enable, 0 and 2. The reserved
 * Operations, 5-7, are sent as given too, for the switch to answer.
 */
static int test_cmd_fmapi_configure_vcs_pid_access_as_given(void)
{
	uint8_t payload[64], op;
	size_t payload_size;
	unsigned int before, sent;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	for (op = 0; op <= 7; op++) {
		payload_size = sizeof(payload);
		cxlmi_mock_get_stats(test_ep, &before, NULL);
		rc = configure_vcs_pid_access(op, 0x123, payload,
					      &payload_size);
		cxlmi_mock_get_stats(test_ep, &sent, NULL);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(sent, before + 1, "the Operation sent");
		ASSERT_EQ(read_le16(&payload[2]),
			  (op << CXLMI_GAE_PID_OP_SHIFT) | 0x123,
			  "PID and Operation as given, bit 15 0");
		ASSERT_EQ(read_le64(&payload[4]), 0x0102030405060708ULL,
			  "Latency Entry Base Unit sent as given");
		ASSERT_EQ(read_le16(&payload[0x0c]), 0x1112,
			  "Latency Entry sent as given");
		ASSERT_EQ(read_le64(&payload[0x0e]), 0x2122232425262728ULL,
			  "BW Entry Base Unit sent as given");
		ASSERT_EQ(read_le16(&payload[0x16]), 0x3132,
			  "BW Entry sent as given");
	}
	teardown();
	return 0;
}

static int test_cmd_fmapi_configure_vcs_pid_access_error(void)
{
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req req = {0};
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x02, CXLMI_RET_INPUT,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_vcs_pid_access(test_ep, NULL, &req);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * Get VendPrefixL0 State (5903h): the 1-byte request of Table 7-187, the
 * 1-byte response of Table 7-188 with bits 7:2 cleared
 */
static int test_cmd_fmapi_get_vendprefixl0_state(void)
{
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req req = { .vcs_id = 5 };
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp ret;
	uint8_t rsp[1] = { 0xfe }, payload[8], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x03, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	ret.vendprefixl0 = 0x5a;
	rc = cxlmi_cmd_fmapi_get_vendprefixl0_state(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_MGMT_SET, "command set should be 59h");
	ASSERT_EQ(cmd, 0x03, "command should be 03h");
	ASSERT_EQ(payload_size, 1, "request payload is 1 byte");
	ASSERT_EQ(payload[0], 5, "VCS ID at 0h");
	ASSERT_EQ(ret.vendprefixl0, CXLMI_VENDPREFIXL0_INGRESS_REQ,
		  "bits 7:2 reserved");

	rsp[0] = 0x01;
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x03, CXLMI_RET_SUCCESS,
				rsp, sizeof(rsp));
	rc = cxlmi_cmd_fmapi_get_vendprefixl0_state(test_ep, NULL, &req, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(ret.vendprefixl0, CXLMI_VENDPREFIXL0_EGRESS_REQ, "bit 0");

	/* Unsupported: the switch does not support VendPrefixL0 */
	ret.vendprefixl0 = 0x5a;
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x03,
				CXLMI_RET_UNSUPPORTED, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_vendprefixl0_state(test_ep, NULL, &req, &ret);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_UNSUPPORTED, "expected Unsupported");
	ASSERT_EQ(ret.vendprefixl0, 0x5a, "output written for a failed command");
	return 0;
}

/*
 * Set VendPrefixL0 State (5904h): the 3-byte request of Table 7-189,
 * reserved byte 1h and bits 7:2 of 2h sent as 0
 */
static int test_cmd_fmapi_set_vendprefixl0_state(void)
{
	struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req req;
	uint8_t payload[8], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	memset(&req, 0xff, sizeof(req));
	req.vcs_id = 6;
	req.vendprefixl0 = 0xfd;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x04, CXLMI_RET_SUCCESS,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_set_vendprefixl0_state(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_MGMT_SET, "command set should be 59h");
	ASSERT_EQ(cmd, 0x04, "command should be 04h");
	ASSERT_EQ(payload_size, 3, "request payload is 3 bytes");
	ASSERT_EQ(payload[0], 6, "VCS ID at 0h");
	ASSERT_EQ(payload[1], 0, "reserved byte 1h");
	ASSERT_EQ(payload[2], CXLMI_VENDPREFIXL0_EGRESS_REQ,
		  "enables, bits 7:2 reserved");

	cxlmi_mock_set_response(test_ep, GAE_MGMT_SET, 0x04, CXLMI_RET_INPUT,
				NULL, 0);
	rc = cxlmi_cmd_fmapi_set_vendprefixl0_state(test_ep, NULL, &req);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "expected Invalid Input");
	return 0;
}

/*
 * Configure VCS PID Access (5902h): the PID/Operation word and the four
 * HMAT fields, at their odd offsets 4h, Ch, Eh and 16h, little-endian byte
 * by byte
 */
static int test_endian_configure_vcs_pid_access(void)
{
	static const uint8_t want[0x18] = {
		0x09, 0x00, 0x21, 0x43,
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
		0x0b, 0x0a,
		0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
		0x1b, 0x1a,
	};
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req req = {
		.vcs_id = 9,
		.pid_operation = (CXLMI_GAE_PID_OP_UPDATE_LATENCY_BW <<
				  CXLMI_GAE_PID_OP_SHIFT) | 0x321,
		.latency_base_unit = 0x0102030405060708ULL,
		.latency_entry = 0x0a0b,
		.bw_base_unit = 0x1112131415161718ULL,
		.bw_entry = 0x1a1b,
	};
	uint8_t payload[64];
	size_t payload_size = sizeof(payload), i;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x59, 0x02, CXLMI_RET_SUCCESS, NULL, 0);
	rc = cxlmi_cmd_fmapi_configure_vcs_pid_access(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5902h failed");
	ASSERT_EQ(payload_size, sizeof(want), "request payload is 18h bytes");
	for (i = 0; i < sizeof(want); i++)
		ASSERT_EQ(payload[i], want[i], "5902h request byte");
	return 0;
}

/*
 * Proxy GFD Management Command (5809h): the 16h-byte request of Table
 * 7-178, the PID's reserved bits 15:12 cleared, the addresses and sizes
 * sent as given; the 3-byte response of Table 7-179, CSN bits 7:3 cleared
 */
static int test_cmd_fmapi_proxy_gfd_mgmt_cmd(void)
{
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.pbr_id = 0xf123,
		.request_addr = 0x1122334455667788ULL,
		.request_size = 0x10,
		.response_addr = 0x99aabbccddeeff00ULL,
		.max_response_size = 0x400,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp ret;
	uint8_t rsp[3] = { 0xfd, 0x34, 0x12 }, payload[32], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, GAE_SET, "command set should be 58h");
	ASSERT_EQ(cmd, 0x09, "command should be 09h");
	ASSERT_EQ(payload_size, 0x16, "request payload is 16h bytes");
	ASSERT_EQ(read_le16(&payload[0]), 0x123, "PBR-ID, bits 15:12 reserved");
	ASSERT_TRUE(read_le64(&payload[2]) == 0x1122334455667788ULL,
		    "Request Address at 2h");
	ASSERT_EQ(read_le16(&payload[0x0a]), 0x10, "Request Size at Ah");
	ASSERT_TRUE(read_le64(&payload[0x0c]) == 0x99aabbccddeeff00ULL,
		    "Response Address at Ch");
	ASSERT_EQ(read_le16(&payload[0x14]), 0x400,
		  "Maximum Response Size at 14h");
	ASSERT_EQ(ret.csn, 5, "Command Sequence Number, bits 7:3 reserved");
	ASSERT_EQ(ret.available_threads, 0x1234, "Number of Available Threads");
	return 0;
}

/*
 * Neither message can be shorter than a CCI message header, 12 bytes:
 * -EINVAL, nothing sent. Sizes above the 1024-byte flow are the GAE's.
 */
static int test_cmd_fmapi_proxy_gfd_mgmt_cmd_short_hdr(void)
{
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.request_size = 12, .max_response_size = 12,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp ret;
	uint8_t rsp[3] = { 0 };
	unsigned int before, sent;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_get_stats(test_ep, &before, NULL);
	req.request_size = 11;
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	ASSERT_EQ(rc, -EINVAL, "a request shorter than its header");
	req.request_size = 12;
	req.max_response_size = 11;
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	ASSERT_EQ(rc, -EINVAL, "no room for a response header");
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	ASSERT_EQ(sent, before, "a size under a header sent");

	req.max_response_size = 12;
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "two bare headers");

	req.request_size = 0xffff;
	req.max_response_size = 0xffff;
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "sizes above 400h are the GAE's");
	return 0;
}

/*
 * The admission errors of 5809h pass through, the output untouched:
 * Invalid Input (a thread for the PID outstanding) and Resources Exhausted
 */
static int test_cmd_fmapi_proxy_gfd_mgmt_cmd_error(void)
{
	static const uint16_t rcs[] = { CXLMI_RET_INPUT, CXLMI_RET_RESOURCEEXHAUSTED };
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.request_size = 12, .max_response_size = 12,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp ret;
	uint8_t rsp[2] = { 0 };
	size_t i;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	for (i = 0; i < 2; i++) {
		memset(&ret, 0x5a, sizeof(ret));
		cxlmi_mock_set_response(test_ep, GAE_SET, 0x09, rcs[i], NULL, 0);
		rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req,
							&ret);
		ASSERT_EQ(rc, rcs[i], "the admission error");
		ASSERT_EQ(ret.csn, 0x5a, "output written for a failed command");
	}

	/* a reply short of its 3 bytes */
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "a short reply");
	return 0;
}

/*
 * Get Proxy Thread Status (580Ah) and Cancel Proxy Thread (580Bh): the
 * Thread Handle of Tables 7-180 and 7-182, CXLMI_GAE_PROXY_THREAD(), with
 * bit 15 sent as 0; the responses of Tables 7-181 and 7-183
 */
static int test_cmd_fmapi_proxy_thread(void)
{
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req sreq;
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp sret;
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req creq;
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp cret;
	uint8_t srsp[4] = { 0xff, 0xff, 0x07, 0x00 }, crsp[2] = { 0x08, 0x00 };
	uint8_t payload[8], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(CXLMI_GAE_PROXY_THREAD(0xabc, 5), 0x5abc, "PID and CSN");
	ASSERT_EQ(CXLMI_GAE_PROXY_THREAD(0xfabc, 0xd), 0x5abc,
		  "PID and CSN, masked");

	sreq.thread = 0x8000 | CXLMI_GAE_PROXY_THREAD(0x123, 7);
	creq.thread = sreq.thread;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x0a, CXLMI_RET_SUCCESS, srsp,
				sizeof(srsp));
	memset(&sret, 0x5a, sizeof(sret));
	rc = cxlmi_cmd_fmapi_get_proxy_thread_status(test_ep, NULL, &sreq,
						     &sret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "580Ah failed");
	ASSERT_EQ(cmd_set << 8 | cmd, 0x580a, "opcode 580Ah");
	ASSERT_EQ(payload_size, 2, "request payload is 2 bytes");
	ASSERT_EQ(read_le16(payload), 0x7123, "Thread Handle, bit 15 reserved");
	ASSERT_EQ(sret.in_progress, CXLMI_GAE_PROXY_IN_PROGRESS,
		  "In Progress, bits 7:1 reserved");
	ASSERT_EQ(sret.rsvd, 0, "reserved byte 1h");
	ASSERT_EQ(sret.available_threads, 7, "Number of Available Threads");

	payload_size = sizeof(payload);
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x0b, CXLMI_RET_SUCCESS, crsp,
				sizeof(crsp));
	rc = cxlmi_cmd_fmapi_cancel_proxy_thread(test_ep, NULL, &creq, &cret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "580Bh failed");
	ASSERT_EQ(cmd_set << 8 | cmd, 0x580b, "opcode 580Bh");
	ASSERT_EQ(payload_size, 2, "request payload is 2 bytes");
	ASSERT_EQ(read_le16(payload), 0x7123, "Thread Handle, bit 15 reserved");
	ASSERT_EQ(cret.available_threads, 8, "Number of Available Threads");

	/* errors pass through */
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x0a, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_get_proxy_thread_status(test_ep, NULL, &sreq,
						     &sret);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "580Ah Invalid Input");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x0b, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_fmapi_cancel_proxy_thread(test_ep, NULL, &creq, &cret);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "580Bh Invalid Input");

	/* short replies */
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x0a, CXLMI_RET_SUCCESS, srsp,
				3);
	rc = cxlmi_cmd_fmapi_get_proxy_thread_status(test_ep, NULL, &sreq,
						     &sret);
	ASSERT_EQ(rc, -EPROTO, "580Ah short reply");
	cxlmi_mock_set_response(test_ep, GAE_SET, 0x0b, CXLMI_RET_SUCCESS, crsp,
				1);
	rc = cxlmi_cmd_fmapi_cancel_proxy_thread(test_ep, NULL, &creq, &cret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "580Bh short reply");
	return 0;
}

/*
 * The GAE of the proxy sequence, played by a mock handler: on 5809h it
 * reads the CCI request at Request Address, a pointer in this process,
 * and writes an Identify GFD response at Response Address; 580Ah answers
 * In Progress once, then done.
 */
static struct {
	uint8_t reply[16];
	size_t reply_size;
	unsigned int polls;
	uint16_t thread;
	uint16_t inner_opcode;
	uint8_t inner_tag;
} gae;

static void gae_handler(struct cxlmi_endpoint *ep,
			const struct cxlmi_mock_req *req,
			struct cxlmi_mock_rsp *rsp, void *priv)
{
	const uint8_t *pl = req->payload;
	const struct cxlmi_cci_msg *msg;
	struct cxlmi_cci_msg *out;
	uint16_t size;

	(void)ep; (void)priv;
	rsp->action = CXLMI_MOCK_REPLY;
	rsp->rc = CXLMI_RET_SUCCESS;
	rsp->payload = gae.reply;
	switch (req->command_set << 8 | req->command) {
	case 0x5809:
		msg = (const void *)(uintptr_t)read_le64(&pl[2]);
		out = (void *)(uintptr_t)read_le64(&pl[0x0c]);
		size = read_le16(&pl[0x14]);
		gae.inner_tag = msg->tag;
		gae.inner_opcode = msg->command_set << 8 | msg->command;
		gae.thread = CXLMI_GAE_PROXY_THREAD(read_le16(pl), 3);
		/*
		 * a response header (Figure 7-19) and Identify GFD's first
		 * 12 bytes
		 */
		memset(out, 0, size);
		out->category = 1;		/* response */
		out->tag = msg->tag;
		out->command = msg->command;
		out->command_set = msg->command_set;
		out->pl_length[0] = 0x0c;
		write_le16(out->payload, 0x1e98);	/* GFD Vendor ID */
		gae.reply[0] = 3;		/* CSN */
		write_le16(&gae.reply[1], 1);
		gae.reply_size = 3;
		break;
	case 0x580a:
		gae.polls++;
		gae.reply[0] = gae.polls < 2;	/* In Progress */
		gae.reply[1] = 0;
		write_le16(&gae.reply[2], 2);
		gae.reply_size = 4;
		break;
	default:
		rsp->action = CXLMI_MOCK_PASS;
		break;
	}
	rsp->payload_size = gae.reply_size;
}

/*
 * The documented sequence, from a host: build a CCI message for the GFD
 * (Identify GFD, 4900h) in memory the GAE can reach, send 5809h, wait for
 * 580Ah to report the thread done, and read the GFD's response from the
 * response buffer
 */
static int test_cmd_fmapi_proxy_sequence(void)
{
	static uint8_t buf[2 * CXLMI_GAE_PROXY_MAX_MSG];
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.pbr_id = 0x045,
		.request_addr = (uintptr_t)buf,
		.request_size = 12,
		.response_addr = (uintptr_t)&buf[CXLMI_GAE_PROXY_MAX_MSG],
		.max_response_size = CXLMI_GAE_PROXY_MAX_MSG,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp started;
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req status_req;
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp status;
	const struct cxlmi_cci_msg *rmsg =
		(const void *)&buf[CXLMI_GAE_PROXY_MAX_MSG];
	struct cxlmi_cci_msg *msg = (void *)buf;
	int rc, polls = 0;

	memset(&gae, 0, sizeof(gae));
	memset(buf, 0, sizeof(buf));
	msg->tag = 0x21;
	msg->command = 0x00;			/* Identify GFD, 4900h */
	msg->command_set = 0x49;

	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_mock_set_handler(test_ep, gae_handler, NULL), 0,
		  "handler");
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &started);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5809h failed");
	ASSERT_EQ(started.csn, 3, "the thread's CSN");

	status_req.thread = CXLMI_GAE_PROXY_THREAD(req.pbr_id, started.csn);
	do {
		rc = cxlmi_cmd_fmapi_get_proxy_thread_status(test_ep, NULL,
							     &status_req,
							     &status);
		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "580Ah failed");
	} while ((status.in_progress & CXLMI_GAE_PROXY_IN_PROGRESS) &&
		 ++polls < 10);
	teardown();

	ASSERT_EQ(gae.thread, status_req.thread, "the thread polled");
	ASSERT_EQ(gae.polls, 2, "polled until done");
	ASSERT_EQ(gae.inner_opcode, 0x4900, "the GAE read the request");
	ASSERT_EQ(gae.inner_tag, 0x21, "and its tag");
	ASSERT_EQ(rmsg->category, 1, "a response");
	ASSERT_EQ(rmsg->tag, 0x21, "the response's tag");
	ASSERT_EQ(rmsg->command_set << 8 | rmsg->command, 0x4900,
		  "the response's opcode");
	ASSERT_EQ(rmsg->pl_length[0], 0x0c, "the response's payload length");
	ASSERT_EQ(le16_to_cpu(rmsg->return_code), CXLMI_RET_SUCCESS,
		  "the GFD's return code");
	ASSERT_EQ(read_le16(rmsg->payload), 0x1e98, "GFD Vendor ID");
	return 0;
}

/*
 * Proxy GFD Management Command (5809h): the unaligned u64 addresses at 2h
 * and Ch and the u16 sizes, little-endian byte by byte; and the unaligned
 * Number of Available Threads at 1h of the response
 */
static int test_endian_proxy_gfd_mgmt_cmd(void)
{
	static const uint8_t want[0x16] = {
		0x45, 0x00,
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
		0x34, 0x02,
		0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11,
		0x00, 0x04,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.pbr_id = 0x045,
		.request_addr = 0x0102030405060708ULL,
		.request_size = 0x0234,
		.response_addr = 0x1112131415161718ULL,
		.max_response_size = 0x0400,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp ret;
	uint8_t wire[3] = { 0x02, 0x01, 0x02 }, payload[64];
	size_t payload_size = sizeof(payload), i;
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x58, 0x09, CXLMI_RET_SUCCESS, wire,
				sizeof(wire));
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(test_ep, NULL, &req, &ret);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload, &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "5809h failed");
	ASSERT_EQ(payload_size, sizeof(want), "request payload is 16h bytes");
	for (i = 0; i < sizeof(want); i++)
		ASSERT_EQ(payload[i], want[i], "5809h request byte");
	ASSERT_EQ(ret.csn, 2, "CSN");
	ASSERT_EQ(ret.available_threads, 0x0201, "Number of Available Threads");
	return 0;
}

/*
 * Get GAM Buffer (0109h): an Events command (01h) with no input and the
 * 8-byte output of CXL r4.0 Table 8-242: Valid, Buffer Overflow, the
 * address bits 51:5 and the Head Index kept, reserved bits 4:2 and 55:52
 * cleared
 */
static int test_cmd_get_gam_buffer(void)
{
	struct cxlmi_cmd_get_gam_buffer_rsp ret;
	uint8_t rsp[8], payload[8], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	uint64_t v = CXLMI_GAM_BUFFER_VALID | 0x123456789a0ULL |
		     (0x7fULL << CXLMI_GAM_BUFFER_INDEX_SHIFT);
	int rc, i;

	for (i = 0; i < 8; i++)
		rsp[i] = (uint8_t)(v >> (8 * i));

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, 0x01, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	memset(&ret, 0x5a, sizeof(ret));
	rc = cxlmi_cmd_get_gam_buffer(test_ep, NULL, &ret);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x01, "command set should be 01h");
	ASSERT_EQ(cmd, 0x09, "command should be 09h");
	ASSERT_EQ(payload_size, 0, "no input payload");
	ASSERT_TRUE(ret.gam_buffer == v, "the value as the GAE gave it");
	ASSERT_TRUE(ret.gam_buffer & CXLMI_GAM_BUFFER_VALID, "Valid");
	ASSERT_TRUE(!(ret.gam_buffer & CXLMI_GAM_BUFFER_OVERFLOW),
		    "no Buffer Overflow");
	ASSERT_TRUE((ret.gam_buffer & CXLMI_GAM_BUFFER_ADDR_MASK) ==
		    0x123456789a0ULL, "GAM Buffer Address[51:5]");
	ASSERT_EQ(CXLMI_GAM_BUFFER_INDEX(ret.gam_buffer), 0x7f, "Head Index");
	return 0;
}

/* every bit set on the wire: the reserved bits 4:2 and 55:52 come back 0 */
static int test_cmd_get_gam_buffer_masks(void)
{
	struct cxlmi_cmd_get_gam_buffer_rsp ret;
	uint8_t rsp[8];
	int rc;

	memset(rsp, 0xff, sizeof(rsp));
	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, 0x01, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_get_gam_buffer(test_ep, NULL, &ret);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_TRUE(ret.gam_buffer == 0xff0fffffffffffe3ULL,
		    "bits 4:2 and 55:52 are reserved");
	ASSERT_TRUE(ret.gam_buffer & CXLMI_GAM_BUFFER_OVERFLOW,
		    "Buffer Overflow");
	ASSERT_EQ(CXLMI_GAM_BUFFER_INDEX(ret.gam_buffer), 0xff, "Head Index");
	return 0;
}

/* a return code passes through, the output untouched; a short reply */
static int test_cmd_get_gam_buffer_error(void)
{
	struct cxlmi_cmd_get_gam_buffer_rsp ret;
	uint8_t rsp[7] = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	memset(&ret, 0x5a, sizeof(ret));
	cxlmi_mock_set_response(test_ep, 0x01, 0x09, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_get_gam_buffer(test_ep, NULL, &ret);
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "the return code");
	ASSERT_TRUE(ret.gam_buffer == 0x5a5a5a5a5a5a5a5aULL,
		    "output written for a failed command");

	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, 0x01, 0x09, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_get_gam_buffer(test_ep, NULL, &ret);
	teardown();
	ASSERT_EQ(rc, -EPROTO, "a reply short of 8 bytes");
	return 0;
}

/*
 * Set GAM Buffer (010Ah): the 8-byte input of CXL r4.0 Table 8-243,
 * little-endian, and no output
 */
static int test_cmd_set_gam_buffer(void)
{
	struct cxlmi_cmd_set_gam_buffer_req req = {
		.gam_buffer = CXLMI_GAM_BUFFER_VALID |
			      CXLMI_GAM_BUFFER_CLEAR_OVERFLOW |
			      0xfedcba98760ULL |
			      (0x81ULL << CXLMI_GAM_BUFFER_INDEX_SHIFT),
	};
	uint8_t payload[16], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, 0x01, 0x0a, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_set_gam_buffer(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x01, "command set should be 01h");
	ASSERT_EQ(cmd, 0x0a, "command should be 0Ah");
	ASSERT_EQ(payload_size, 8, "request payload is 8 bytes");
	ASSERT_TRUE(read_le64(payload) == 0x81000fedcba98763ULL,
		    "Valid, Clear Overflow, address and Tail Index");
	return 0;
}

/* every bit set by the caller: the reserved bits 4:2 and 55:52 sent as 0 */
static int test_cmd_set_gam_buffer_masks(void)
{
	struct cxlmi_cmd_set_gam_buffer_req req = { .gam_buffer = ~0ULL };
	uint8_t payload[16];
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x0a, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_set_gam_buffer(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(payload_size, 8, "request payload is 8 bytes");
	ASSERT_TRUE(read_le64(payload) == 0xff0fffffffffffe3ULL,
		    "bits 4:2 and 55:52 are reserved");
	ASSERT_TRUE(req.gam_buffer == ~0ULL, "the caller's input changed");
	return 0;
}

/* a return code of 010Ah passes through */
static int test_cmd_set_gam_buffer_error(void)
{
	struct cxlmi_cmd_set_gam_buffer_req req = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x0a, CXLMI_RET_INTERNAL, NULL,
				0);
	rc = cxlmi_cmd_set_gam_buffer(test_ep, NULL, &req);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_INTERNAL, "the return code");
	return 0;
}

/*
 * GFD Enhanced Event Notification (0107h): the 28h-byte input of CXL r4.0
 * Table 8-238, little-endian. PBR_ID and RPID keep bits 11:0 (a PID is 12
 * bits, Table 3-10), Memory Req Opcode bits 3:0, Flags bits 5:1; byte 1Bh
 * is reserved. Event, the type and the GrpID go as given, and so does the
 * trigger of GFD Extent List Change, which Table 8-240 has no row for.
 */
static int test_cmd_gfd_enhanced_event_notification(void)
{
	struct cxlmi_cmd_gfd_enhanced_event_notification_req req = {
		.pbr_id = 0xf123,
		.events = 0xffff,
		.notification_type = CXLMI_GFD_NOTIFY_TYPE_EXTENT_LIST_CHANGE,
		.trigger = 0xff,
		.rpid = 0xf456,
		.dpa = 0x1122334455667788ULL,
		.hpa = 0x99aabbccddeeff00ULL,
		.grp_id = 0xbeef,
		.mem_req_opcode = 0xf7,
		.rsvd = 0xff,
		.flags = 0xffff,
		.event_record_handle = 0x1234,
		.timestamp = 0x0102030405060708ULL,
	};
	uint8_t payload[0x40], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, 0x01, 0x07, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_gfd_enhanced_event_notification(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x01, "command set should be 01h");
	ASSERT_EQ(cmd, 0x07, "command should be 07h");
	ASSERT_EQ(payload_size, 0x28, "request payload is 28h bytes");
	ASSERT_EQ(read_le16(&payload[0x00]), 0x123, "PBR_ID, bits 15:12");
	ASSERT_EQ(read_le16(&payload[0x02]), 0x801f,
		  "Event, bits 14:5 reserved");
	ASSERT_EQ(payload[0x04], 0x0a, "GFD Notification Type");
	ASSERT_EQ(payload[0x05], 0xff, "Notification Type Trigger, as given");
	ASSERT_EQ(read_le16(&payload[0x06]), 0x456, "RPID, bits 15:12");
	ASSERT_TRUE(read_le64(&payload[0x08]) == 0x1122334455667788ULL,
		    "DPA at 8h");
	ASSERT_TRUE(read_le64(&payload[0x10]) == 0x99aabbccddeeff00ULL,
		    "HPA at 10h");
	ASSERT_EQ(read_le16(&payload[0x18]), 0xbeef, "GrpID, as given");
	ASSERT_EQ(payload[0x1a], 0x07, "Memory Req Opcode, bits 7:4");
	ASSERT_EQ(payload[0x1b], 0, "byte 1Bh is reserved");
	ASSERT_EQ(read_le16(&payload[0x1c]), 0x003e,
		  "Flags, bits 0 and 15:6 reserved");
	ASSERT_EQ(read_le16(&payload[0x1e]), 0x1234, "Event Record Handle");
	ASSERT_TRUE(read_le64(&payload[0x20]) == 0x0102030405060708ULL,
		    "Timestamp at 20h");
	ASSERT_EQ(req.pbr_id, 0xf123, "the caller's input changed");
	return 0;
}

/*
 * the Notification Type Trigger: of FFh, the bits that CXL r4.0 Table
 * 8-240 defines for the type; a type with no row there, Extent List
 * Change or a reserved one, has it as given
 */
static int test_cmd_gfd_enhanced_event_notification_trigger(void)
{
	static const struct {
		uint8_t type;
		uint8_t trigger;
	} t[] = {
		{ CXLMI_GFD_NOTIFY_TYPE_NO_OP, 0x00 },
		{ CXLMI_GFD_NOTIFY_TYPE_STANDARD_EVENT, 0x00 },
		{ CXLMI_GFD_NOTIFY_TYPE_ACCESS_ERROR, 0x0f },
		{ CXLMI_GFD_NOTIFY_TYPE_UNRECOGNIZED_REQUEST, 0x03 },
		{ CXLMI_GFD_NOTIFY_TYPE_UNEXPECTED_PACKET, 0x00 },
		{ CXLMI_GFD_NOTIFY_TYPE_INVALID_INPUT, 0x00 },
		{ CXLMI_GFD_NOTIFY_TYPE_PERSISTENT_FLUSH_FAILURE, 0x07 },
		{ CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_NON_FATAL, 0x0f },
		{ CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_FATAL, 0x03 },
		{ CXLMI_GFD_NOTIFY_TYPE_HEALTH_ALERTS, 0x1f },
		{ CXLMI_GFD_NOTIFY_TYPE_EXTENT_LIST_CHANGE, 0xff },
		{ 0x0b, 0xff },
		{ 0xff, 0xff },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		struct cxlmi_cmd_gfd_enhanced_event_notification_req req = {
			.notification_type = t[i].type,
			.trigger = 0xff,
		};
		uint8_t payload[0x40];
		size_t payload_size = sizeof(payload);
		int rc;

		ASSERT_EQ(setup(), 0, "setup failed");
		cxlmi_mock_set_response(test_ep, 0x01, 0x07,
					CXLMI_RET_SUCCESS, NULL, 0);
		rc = cxlmi_cmd_gfd_enhanced_event_notification(test_ep, NULL,
							       &req);
		cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
					    &payload_size);
		teardown();

		ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
		ASSERT_EQ(payload_size, 0x28, "request payload is 28h bytes");
		ASSERT_EQ(payload[0x04], t[i].type, "the type, as given");
		if (payload[0x05] != t[i].trigger) {
			fprintf(stderr,
				"\n    ASSERT FAILED: type %02xh: trigger %02xh, expected %02xh\n",
				t[i].type, payload[0x05], t[i].trigger);
			return 1;
		}
		ASSERT_EQ(req.trigger, 0xff, "the caller's input changed");
	}
	return 0;
}

/* the PBR_ID of the GFD that sends it: F123h goes out as 123h */
static int test_cmd_gfd_enhanced_event_notification_pbr_id(void)
{
	struct cxlmi_cmd_gfd_enhanced_event_notification_req req = {
		.pbr_id = 0xf123,
	};
	uint8_t payload[0x40];
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x07, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_gfd_enhanced_event_notification(test_ep, NULL, &req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(read_le16(&payload[0]), 0x123, "PBR_ID F123h sent as 123h");
	return 0;
}

/* a return code passes through: Retry Required, Table 8-215 */
static int test_cmd_gfd_enhanced_event_notification_error(void)
{
	struct cxlmi_cmd_gfd_enhanced_event_notification_req req = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x07, CXLMI_RET_RETRY, NULL, 0);
	rc = cxlmi_cmd_gfd_enhanced_event_notification(test_ep, NULL, &req);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_RETRY, "the return code");
	return 0;
}

/*
 * GFD to GAE Enhanced Event Notification (0108h): the 20h-byte input of
 * CXL r4.0 Table 8-241, also the layout of a GAM Buffer entry. PBR_ID and
 * RPID keep bits 11:0, Memory Req Opcode bits 3:0; of the Flags, bits 2,
 * 3 and 5, and bit 1, hardwired to 1.
 */
static int test_cmd_gfd_to_gae_enhanced_event_notification(void)
{
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req req = {
		.pbr_id = 0xf123,
		.notification_type = CXLMI_GFD_NOTIFY_TYPE_ACCESS_ERROR,
		.mem_req_opcode = 0xf5,
		.flags = 0xffff,
		.rpid = 0xf456,
		.dpa = 0x1122334455667788ULL,
		.hpa = 0x99aabbccddeeff00ULL,
		.timestamp = 0x0102030405060708ULL,
	};
	uint8_t payload[0x40], cmd_set, cmd;
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(sizeof(req), CXLMI_GAM_ENTRY_SIZE,
		  "the payload is a GAM Buffer entry");

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_strict(test_ep, true);
	cxlmi_mock_set_response(test_ep, 0x01, 0x08, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_gfd_to_gae_enhanced_event_notification(test_ep, NULL,
								&req);
	cxlmi_mock_get_last_command(test_ep, &cmd_set, &cmd, payload,
				    &payload_size);
	teardown();

	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(cmd_set, 0x01, "command set should be 01h");
	ASSERT_EQ(cmd, 0x08, "command should be 08h");
	ASSERT_EQ(payload_size, 0x20, "request payload is 20h bytes");
	ASSERT_EQ(read_le16(&payload[0x00]), 0x123, "PBR_ID, bits 15:12");
	ASSERT_EQ(payload[0x02], 0x02, "GFD Notification Type");
	ASSERT_EQ(payload[0x03], 0x05, "Memory Req Opcode, bits 7:4");
	ASSERT_EQ(read_le16(&payload[0x04]), 0x002e,
		  "Flags, bits 0, 4 and 15:6 reserved");
	ASSERT_EQ(read_le16(&payload[0x06]), 0x456, "RPID, bits 15:12");
	ASSERT_TRUE(read_le64(&payload[0x08]) == 0x1122334455667788ULL,
		    "DPA at 8h");
	ASSERT_TRUE(read_le64(&payload[0x10]) == 0x99aabbccddeeff00ULL,
		    "HPA at 10h");
	ASSERT_TRUE(read_le64(&payload[0x18]) == 0x0102030405060708ULL,
		    "Timestamp at 18h");
	return 0;
}

/* Flags bit 1 is hardwired to 1: sent so with no flag given */
static int test_cmd_gfd_to_gae_enhanced_event_notification_bit1(void)
{
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req req = {
		.pbr_id = 0xf123,
		.flags = CXLMI_GFD_NOTIFY_DPA_VALID,
	};
	uint8_t payload[0x40];
	size_t payload_size = sizeof(payload);
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x08, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_gfd_to_gae_enhanced_event_notification(test_ep, NULL,
								&req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
				    &payload_size);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(read_le16(&payload[0]), 0x123, "PBR_ID F123h sent as 123h");
	ASSERT_EQ(read_le16(&payload[4]),
		  CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED | CXLMI_GFD_NOTIFY_DPA_VALID,
		  "bit 1 set, DPA Valid kept");
	ASSERT_EQ(req.flags, CXLMI_GFD_NOTIFY_DPA_VALID,
		  "the caller's input changed");

	req.flags = 0;
	cxlmi_mock_set_response(test_ep, 0x01, 0x08, CXLMI_RET_SUCCESS, NULL,
				0);
	rc = cxlmi_cmd_gfd_to_gae_enhanced_event_notification(test_ep, NULL,
								&req);
	cxlmi_mock_get_last_command(test_ep, NULL, NULL, payload,
				    &payload_size);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "command failed");
	ASSERT_EQ(read_le16(&payload[4]), 0x0002, "bit 1 alone");
	return 0;
}

/* a return code passes through */
static int test_cmd_gfd_to_gae_enhanced_event_notification_error(void)
{
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req req = { 0 };
	int rc;

	ASSERT_EQ(setup(), 0, "setup failed");
	cxlmi_mock_set_response(test_ep, 0x01, 0x08, CXLMI_RET_INPUT, NULL, 0);
	rc = cxlmi_cmd_gfd_to_gae_enhanced_event_notification(test_ep, NULL,
								&req);
	teardown();
	ASSERT_EQ(rc, CXLMI_RET_INPUT, "the return code");
	return 0;
}

/*
 * A GAM Buffer entry as a GAE writes it, little-endian in host memory,
 * read into the 0108h struct, as a host does (Section 7.7.2.7): each field
 * at its Table 8-241 offset
 */
static int test_gam_entry_layout(void)
{
	static const uint8_t entry[CXLMI_GAM_ENTRY_SIZE] = {
		0x00, 0x02, 0x0a, 0x00, 0x02, 0x00, 0x10, 0x00,
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
		0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99,
		0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
	};
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req e;

	memcpy(&e, entry, sizeof(e));
	ASSERT_EQ(le16_to_cpu(e.pbr_id), 0x200, "PBR_ID at 0h");
	ASSERT_EQ(e.notification_type, CXLMI_GFD_NOTIFY_TYPE_EXTENT_LIST_CHANGE,
		  "GFD Notification Type at 2h");
	ASSERT_EQ(e.mem_req_opcode, 0, "Memory Req Opcode at 3h");
	ASSERT_EQ(le16_to_cpu(e.flags), CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED,
		  "Flags at 4h");
	ASSERT_EQ(le16_to_cpu(e.rpid), 0x010, "RPID at 6h");
	ASSERT_TRUE(le64_to_cpu(e.dpa) == 0x1122334455667788ULL, "DPA at 8h");
	ASSERT_TRUE(le64_to_cpu(e.hpa) == 0x99aabbccddeeff00ULL, "HPA at 10h");
	ASSERT_TRUE(le64_to_cpu(e.timestamp) == 0x0102030405060708ULL,
		    "Timestamp at 18h");
	return 0;
}

/*
 * The GFD commands (49h, 01h) are not FM-API commands (CXL r4.0 Table
 * 8-308, Table 8-215): an endpoint without FM-API sends them, and so are
 * the GAM Buffer commands a GAE takes (01h). The GAE commands (58h) and
 * the GAE Management commands (59h) are (Table 8-397): it does not. One
 * row per command set this file covers, and in 58h one for the FAST/IDT
 * commands too.
 */
static int test_gfam_fmapi_gate(void)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp id;
	struct cxlmi_cmd_fmapi_identify_gae_req gae_req = { 0 };
	struct cxlmi_cmd_fmapi_identify_gae_rsp gae;
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req fast_idt = { 0 };
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req vcs_gae_req = { 0 };
	struct cxlmi_cmd_get_gam_buffer_rsp gam_buffer;
	uint8_t rsp[IDENTIFY_GFD_SZ], gam[8];
	unsigned int sent, before;
	int rc;

	identify_gfd_rsp(rsp, 1, 2, 3);
	ASSERT_EQ(setup(), 0, "setup failed");
	ASSERT_EQ(cxlmi_endpoint_disable_fmapi(test_ep), 0, "disable FM-API");

	/* 49h: Identify GFD */
	cxlmi_mock_get_stats(test_ep, &before, NULL);
	cxlmi_mock_set_response(test_ep, GFD_SET, 0x00, CXLMI_RET_SUCCESS, rsp,
				sizeof(rsp));
	rc = cxlmi_cmd_memdev_identify_gfd(test_ep, NULL, &id);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "4900h without FM-API");
	ASSERT_EQ(sent, before + 1, "4900h sent without FM-API");

	/* 01h: Get GAM Buffer */
	before = sent;
	memset(gam, 0, sizeof(gam));
	cxlmi_mock_set_response(test_ep, 0x01, 0x09, CXLMI_RET_SUCCESS, gam,
				sizeof(gam));
	rc = cxlmi_cmd_get_gam_buffer(test_ep, NULL, &gam_buffer);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	ASSERT_EQ(rc, CXLMI_RET_SUCCESS, "0109h without FM-API");
	ASSERT_EQ(sent, before + 1, "0109h sent without FM-API");

	/* 58h: Identify GAE */
	before = sent;
	rc = cxlmi_cmd_fmapi_identify_gae(test_ep, NULL, &gae_req, &gae);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	ASSERT_EQ(rc, -EOPNOTSUPP, "5800h without FM-API");
	ASSERT_EQ(sent, before, "5800h sent without FM-API");

	/* 58h: Set FAST/IDT Configuration */
	rc = cxlmi_cmd_fmapi_set_fast_idt_config(test_ep, NULL, &fast_idt);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	ASSERT_EQ(rc, -EOPNOTSUPP, "5804h without FM-API");
	ASSERT_EQ(sent, before, "5804h sent without FM-API");

	/* 59h: Identify VCS GAE */
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(test_ep, NULL, &vcs_gae_req, &gae);
	cxlmi_mock_get_stats(test_ep, &sent, NULL);
	ASSERT_EQ(rc, -EOPNOTSUPP, "5900h without FM-API");
	ASSERT_EQ(sent, before, "5900h sent without FM-API");

	teardown();
	return 0;
}

/* ============================================================
 * Entry counts: a reply holds every entry its count says
 * ============================================================ */

/*
 * A command whose reply says how many entries follow a fixed part of
 * @fixed bytes: its count, @count_len bytes at @count_off, of entries of
 * @entry bytes, then @tail bytes of fields after them. @call runs the
 * command on @ep, asking for @n entries (or room for them), and returns
 * its return code, and in *@got the count the caller was given.
 */
struct count_case {
	const char *name;
	uint8_t set, cmd;
	size_t fixed, entry, tail;
	size_t count_off, count_len;
	uint32_t n;
	int (*call)(struct cxlmi_endpoint *ep, uint32_t n, uint32_t *got);
};

/* the caller's buffer, for any of the commands */
static uint8_t count_ret[0x10000];

/* the reply of @c, of @len bytes, its count @c->n: rc, and *@got */
static int count_case_run(const struct count_case *c, bool strict,
			  size_t len, uint32_t *got)
{
	uint8_t *pl;
	int rc;

	*got = 0xdeadbeef;
	pl = calloc(1, len);
	if (!pl || setup()) {
		free(pl);
		return -ENOMEM;
	}
	for (size_t i = 0; i < c->count_len; i++)
		pl[c->count_off + i] = (c->n >> (8 * i)) & 0xff;
	cxlmi_mock_set_strict(test_ep, strict);
	cxlmi_mock_set_response(test_ep, c->set, c->cmd, CXLMI_RET_SUCCESS,
				pl, len);
	memset(count_ret, 0xff, sizeof(count_ret));
	rc = c->call(test_ep, c->n, got);
	teardown();
	free(pl);
	return rc;
}

/*
 * A reply that holds fewer entries (or fields after them) than its count
 * says is malformed: -EPROTO, and a count of none for the caller, not
 * entries of 0 from the zeroed rest of the buffer. One that holds them
 * all is taken, and so is one with bytes after them, fields appended by a
 * later revision (CXL r4.0 Section 8.2.10). Over the strict mock, which
 * checks a reply as MCTP does, and the default one, which takes it as the
 * ioctl does, without the command's minimum.
 */
static int check_count_cases(const struct count_case *cases, size_t num)
{
	int failed = 0;

	for (size_t i = 0; i < num; i++) {
		const struct count_case *c = &cases[i];
		size_t full = c->fixed + c->n * c->entry + c->tail;
		const struct {
			const char *what;
			size_t len;
			bool ok;
		} lens[] = {
			{ "one entry fewer", full - c->entry, false },
			{ "one byte short", full - 1, false },
			{ "every entry", full, true },
			{ "bytes appended", full + 8, true },
		};

		for (int strict = 0; strict < 2; strict++) {
			for (size_t j = 0; j < ARRAY_SIZE(lens); j++) {
				uint32_t got;
				int rc;

				rc = count_case_run(c, strict, lens[j].len, &got);
				if (lens[j].ok ? (rc == 0 && got == c->n) :
				    (rc == -EPROTO && (strict || got == 0)))
					continue;
				fprintf(stderr,
					"\n    %s, %s, %s mock: rc %d, count %u\n",
					c->name, lens[j].what,
					strict ? "strict" : "default", rc, got);
				failed = 1;
			}
		}
	}
	return failed;
}

static int count_call_event_records(struct cxlmi_endpoint *ep, uint32_t n,
				    uint32_t *got)
{
	struct cxlmi_cmd_get_event_records_req req = { .event_log = 0 };
	struct cxlmi_cmd_get_event_records_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_get_event_records(ep, NULL, &req, ret, n);
	*got = ret->record_count;
	return rc;
}

static int count_call_supported_logs(struct cxlmi_endpoint *ep, uint32_t n,
				     uint32_t *got)
{
	struct cxlmi_cmd_get_supported_logs_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_get_supported_logs(ep, NULL, ret, n);
	*got = ret->num_supported_log_entries;
	return rc;
}

static int count_call_supported_logs_sublist(struct cxlmi_endpoint *ep,
					     uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req req = {
		.max_supported_log_entries = n,
	};
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_get_supported_logs_sublist(ep, NULL, &req, ret);
	*got = ret->num_supported_log_entries;
	return rc;
}

static int count_call_supported_features(struct cxlmi_endpoint *ep,
					 uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_get_supported_features_req req = {
		.count = n * 0x30,
	};
	struct cxlmi_cmd_get_supported_features_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_get_supported_features(ep, NULL, &req, ret);
	*got = ret->num_supported_feature_entries;
	return rc;
}

/*
 * The generic command set's lists (CXL r4.0 Tables 8-232, 8-249, 8-273
 * and 8-275): Event Record Count records of 80h bytes (Table 8-221),
 * Number of Supported Log Entries entries of 14h (Table 8-250), Number of
 * Supported Feature Entries entries of 30h (Table 8-276).
 */
static int test_counts_generic(void)
{
	static const struct count_case cases[] = {
		{ "0100h", 0x01, 0x00, 0x20, 0x80, 0, 0x14, 2, 2,
		  count_call_event_records },
		{ "0400h", 0x04, 0x00, 0x08, 0x14, 0, 0x00, 2, 2,
		  count_call_supported_logs },
		{ "0405h", 0x04, 0x05, 0x08, 0x14, 0, 0x00, 1, 2,
		  count_call_supported_logs_sublist },
		{ "0500h", 0x05, 0x00, 0x08, 0x30, 0, 0x00, 2, 2,
		  count_call_supported_features },
	};

	return check_count_cases(cases, ARRAY_SIZE(cases));
}

static int count_call_media_ops_discovery(struct cxlmi_endpoint *ep,
					  uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req req = {
		.discovery_osa.num_ops = n,
	};
	struct cxlmi_cmd_memdev_media_operations_discovery_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_memdev_media_operations_discovery(ep, NULL, &req, ret);
	*got = ret->num_supported_ops;
	return rc;
}

static int count_call_dc_config(struct cxlmi_endpoint *ep, uint32_t n,
				uint32_t *got)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = { .region_cnt = n };
	struct cxlmi_cmd_memdev_get_dc_config_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_memdev_get_dc_config(ep, NULL, &req, ret);
	*got = ret->regions_returned;
	return rc;
}

static int count_call_dc_extent_list(struct cxlmi_endpoint *ep, uint32_t n,
				     uint32_t *got)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {
		.extent_count = n,
	};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_memdev_get_dc_extent_list(ep, NULL, &req, ret);
	*got = ret->num_extents_returned;
	return rc;
}

/*
 * The memory device command set's lists: Media Operation Discovery's
 * Number of Supported Operations entries of 2 bytes (CXL r4.0 Tables
 * 8-333, 8-334); Get Dynamic Capacity Configuration's Regions Returned
 * configurations of 28h, then the four 4-byte counts (Tables 8-346,
 * 8-347); Get Dynamic Capacity Extent List's Returned Extent Count
 * extents of 28h (Tables 8-349, 8-230).
 */
static int test_counts_memdev(void)
{
	static const struct count_case cases[] = {
		{ "4402h", 0x44, 0x02, 0x0c, 0x02, 0, 0x0a, 2, 2,
		  count_call_media_ops_discovery },
		{ "4800h", 0x48, 0x00, 0x08, 0x28, 0x10, 0x01, 1, 2,
		  count_call_dc_config },
		{ "4801h", 0x48, 0x01, 0x10, 0x28, 0, 0x00, 4, 2,
		  count_call_dc_extent_list },
	};

	return check_count_cases(cases, ARRAY_SIZE(cases));
}

/* the caller's request, for commands that send a list */
static uint8_t count_req[0x1000];

static int count_call_phys_port_state(struct cxlmi_endpoint *ep, uint32_t n,
				      uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req =
		(void *)count_req;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret =
		(void *)count_ret;
	int rc;

	memset(count_req, 0, sizeof(count_req));
	req->num_ports = n;
	for (uint32_t i = 0; i < n; i++)
		req->ports[i] = i;
	rc = cxlmi_cmd_fmapi_get_phys_port_state(ep, NULL, req, ret);
	*got = ret->num_ports;
	return rc;
}

static int count_call_set_ld_allocations(struct cxlmi_endpoint *ep,
					 uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *req =
		(void *)count_req;
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret =
		(void *)count_ret;
	int rc;

	memset(count_req, 0, sizeof(count_req));
	req->number_ld = n;
	rc = cxlmi_cmd_fmapi_set_ld_allocations(ep, NULL, req, ret);
	*got = ret->number_ld;
	return rc;
}

static int count_call_get_qos_allocated_bw(struct cxlmi_endpoint *ep,
					   uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = {
		.number_ld = n,
	};
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(ep, NULL, &req, ret);
	*got = ret->number_ld;
	return rc;
}

static int count_call_set_qos_allocated_bw(struct cxlmi_endpoint *ep,
					   uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *req =
		(void *)count_req;
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret =
		(void *)count_ret;
	int rc;

	memset(count_req, 0, sizeof(count_req));
	req->number_ld = n;
	rc = cxlmi_cmd_fmapi_set_qos_allocated_bw(ep, NULL, req, ret);
	*got = ret->number_ld;
	return rc;
}

static int count_call_get_qos_bw_limit(struct cxlmi_endpoint *ep,
				       uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = { .number_ld = n };
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(ep, NULL, &req, ret);
	*got = ret->number_ld;
	return rc;
}

static int count_call_set_qos_bw_limit(struct cxlmi_endpoint *ep,
				       uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *req = (void *)count_req;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret = (void *)count_ret;
	int rc;

	memset(count_req, 0, sizeof(count_req));
	req->number_ld = n;
	rc = cxlmi_cmd_fmapi_set_qos_bw_limit(ep, NULL, req, ret);
	*got = ret->number_ld;
	return rc;
}

/*
 * The physical switch and MLD component command sets' lists: Get
 * Physical Port State's Number of Ports, "Number of port information
 * blocks returned", of 10h (CXL r4.0 Tables 7-20, 7-21); Set LD
 * Allocations' Number of LDs blocks of 10h (Tables 7-51, 7-49); and the
 * Number of LDs fractions, of a byte, of Get and Set QoS Allocated BW and
 * QoS BW Limit (Tables 7-55, 7-56, 7-58, 7-59). For all but 5101h, the
 * library asks for no fewer than it sends: over the strict mock, as over
 * MCTP, a reply with fewer already failed. 5101h takes fewer blocks than
 * it asked for, but not fewer than its count.
 */
static int test_counts_fmapi_switch_mld(void)
{
	static const struct count_case cases[] = {
		{ "5101h", 0x51, 0x01, 0x04, 0x10, 0, 0x00, 1, 2,
		  count_call_phys_port_state },
		{ "5402h", 0x54, 0x02, 0x04, 0x10, 0, 0x00, 1, 2,
		  count_call_set_ld_allocations },
		{ "5406h", 0x54, 0x06, 0x02, 0x01, 0, 0x00, 1, 2,
		  count_call_get_qos_allocated_bw },
		{ "5407h", 0x54, 0x07, 0x02, 0x01, 0, 0x00, 1, 2,
		  count_call_set_qos_allocated_bw },
		{ "5408h", 0x54, 0x08, 0x02, 0x01, 0, 0x00, 1, 2,
		  count_call_get_qos_bw_limit },
		{ "5409h", 0x54, 0x09, 0x02, 0x01, 0, 0x00, 1, 2,
		  count_call_set_qos_bw_limit },
	};

	return check_count_cases(cases, ARRAY_SIZE(cases));
}

static int count_call_multiheaded_info(struct cxlmi_endpoint *ep,
				       uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {
		.ld_map_list_limit = n,
	};
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_get_multiheaded_info(ep, NULL, &req, ret);
	*got = ret->ld_map_len;
	return rc;
}

static int count_call_head_info(struct cxlmi_endpoint *ep, uint32_t n,
				uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = { .num_heads = n };
	struct cxlmi_cmd_fmapi_get_head_info_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_get_head_info(ep, NULL, &req, ret);
	*got = ret->num_heads;
	return rc;
}

/*
 * The MHD command set's lists: Get Multi-Headed Info's LD Map Length,
 * "Number of LD Map entries returned", of a byte (CXL r4.0 Table 7-61);
 * Get Head Info's Number of Heads, "Number of head information blocks
 * returned", of 9 bytes (Tables 7-63, 7-64).
 */
static int test_counts_mhd(void)
{
	static const struct count_case cases[] = {
		{ "5500h", 0x55, 0x00, 0x08, 0x01, 0, 0x05, 1, 3,
		  count_call_multiheaded_info },
		{ "5501h", 0x55, 0x01, 0x04, 0x09, 0, 0x00, 1, 2,
		  count_call_head_info },
	};

	return check_count_cases(cases, ARRAY_SIZE(cases));
}

static int count_call_host_dc_region_config(struct cxlmi_endpoint *ep,
					    uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {
		.region_cnt = n,
	};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(ep, NULL, &req, ret);
	*got = ret->regions_returned;
	return rc;
}

static int count_call_dc_region_extent_lists(struct cxlmi_endpoint *ep,
					 uint32_t n, uint32_t *got)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {
		.extent_count = n,
	};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret =
		(void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(ep, NULL, &req, ret);
	*got = ret->extents_returned;
	return rc;
}

static int count_call_dc_list_tags(struct cxlmi_endpoint *ep, uint32_t n,
				   uint32_t *got)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = { .tags_count = n };
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret = (void *)count_ret;
	int rc;

	rc = cxlmi_cmd_fmapi_dc_list_tags(ep, NULL, &req, ret);
	*got = ret->num_tags_returned;
	return rc;
}

/*
 * The DCD management command set's lists: Get Host DC Region
 * Configuration's Number of Regions Returned, "The number of entries in
 * the Region Configuration List", of 28h, then the four 4-byte counts
 * (CXL r4.0 Tables 7-67, 7-68); Get DC Region Extent Lists' Returned
 * Extent Count extents of 28h (Tables 7-71, 8-230); Dynamic Capacity List
 * Tags' Number of Tags Returned tags of 54h (Tables 7-77, 7-78).
 */
static int test_counts_dcd(void)
{
	static const struct count_case cases[] = {
		{ "5601h", 0x56, 0x01, 0x04, 0x28, 0x10, 0x03, 1, 2,
		  count_call_host_dc_region_config },
		{ "5603h", 0x56, 0x03, 0x18, 0x28, 0, 0x08, 4, 2,
		  count_call_dc_region_extent_lists },
		{ "5608h", 0x56, 0x08, 0x10, 0x54, 0, 0x08, 4, 2,
		  count_call_dc_list_tags },
	};

	return check_count_cases(cases, ARRAY_SIZE(cases));
}

int main(void)
{
	printf("==========================================================\n");
	printf("libcxlmi Mock Transport Unit Tests\n");
	printf("==========================================================\n");

	TEST_SUITE("Mock Infrastructure");
	RUN_TEST(test_mock_create_close);
	RUN_TEST(test_mock_no_response_returns_unsupported);
	RUN_TEST(test_mock_stats_tracking);
	RUN_TEST(test_mock_clear_responses);
	RUN_TEST(test_mock_payload_size_zero_when_no_payload);
	RUN_TEST(test_mock_room_for_none_errno);
	RUN_TEST(test_mock_response_sequence);
	RUN_TEST(test_mock_response_sequence_helper);

	TEST_SUITE("Mock Wire Format");
	RUN_TEST(test_mock_strict_fixed_length);
	RUN_TEST(test_mock_strict_min_length);
	RUN_TEST(test_mock_strict_return_code);
	RUN_TEST(test_mock_strict_room_for_none);
	RUN_TEST(test_longer_reply_fixed);
	RUN_TEST(test_longer_reply_no_output);
	RUN_TEST(test_longer_reply_list);
	RUN_TEST(test_response_fmapi_port_state_fewer_blocks);
	RUN_TEST(test_response_fmapi_switch_reserved_zeroed);
	RUN_TEST(test_longer_reply_list_within_room);
	RUN_TEST(test_longer_reply_requested_length);
	RUN_TEST(test_requested_length_limit);
	RUN_TEST(test_longer_reply_data);

	TEST_SUITE("Mock Handler");
	RUN_TEST(test_mock_handler_pass);
	RUN_TEST(test_mock_handler_reply_too_long);
	RUN_TEST(test_mock_handler_reply);
	RUN_TEST(test_mock_handler_lost);
	RUN_TEST(test_mock_handler_bad);
	RUN_TEST(test_mock_handler_unknown);
	RUN_TEST(test_mock_handler_delay);
	RUN_TEST(test_mock_handler_delay_timeout);
	RUN_TEST(test_errno_not_consulted);
	RUN_TEST(test_errno_not_consulted_full_log);

	TEST_SUITE("Event Notifications");
	RUN_TEST(test_notify_invalid);
	RUN_TEST(test_notify_enable);
	RUN_TEST(test_notify_listener_first);
	RUN_TEST(test_notify_enable_refused);
	RUN_TEST(test_notify_deliver);
	RUN_TEST(test_notify_fifo);
	RUN_TEST(test_notify_malformed);
	RUN_TEST(test_notify_long_payload);
	RUN_TEST(test_notify_fmapi_type);
	RUN_TEST(test_notify_enable_nested);
	RUN_TEST(test_notify_reentrancy);
	RUN_TEST(test_notify_during_command);
	RUN_TEST(test_notify_bounded);
	RUN_TEST(test_notify_disable);
	RUN_TEST(test_notify_disable_reserved);
	RUN_TEST(test_notify_reenable);
	RUN_TEST(test_notify_get_enabled);
	RUN_TEST(test_notify_close);

	TEST_SUITE("Return Codes");
	RUN_TEST(test_retcode_spec_values);
	RUN_TEST(test_retcode_tostr_spec);
	RUN_TEST(test_retcode_tostr_unknown);

	TEST_SUITE("Event Record, Log and Feature UUIDs");
	RUN_TEST(test_uuid_constants_spec);
	RUN_TEST(test_event_record_uuid_to_type);
	RUN_TEST(test_event_record_type_tostr_unknown);

	TEST_SUITE("Generic Component Commands (Info/Status)");
	RUN_TEST(test_cmd_identify);
	RUN_TEST(test_cmd_bg_op_status);
	RUN_TEST(test_cmd_get_response_msg_limit);
	RUN_TEST(test_cmd_set_response_msg_limit);
	RUN_TEST(test_cmd_request_bg_op_abort);

	TEST_SUITE("Events Commands");
	RUN_TEST(test_cmd_get_event_records);
	RUN_TEST(test_cmd_clear_event_records);
	RUN_TEST(test_cmd_get_event_interrupt_policy);
	RUN_TEST(test_cmd_set_event_interrupt_policy);
	RUN_TEST(test_event_notify_bits);
	RUN_TEST(test_cmd_get_mctp_event_interrupt_policy);
	RUN_TEST(test_cmd_set_mctp_event_interrupt_policy);
	RUN_TEST(test_cmd_set_mctp_event_interrupt_policy_payload);
	RUN_TEST(test_mock_last_tunnel);
	RUN_TEST(test_mock_bad_tunnel_path);
	RUN_TEST(test_tunnel_macros);
	RUN_TEST(test_tunnel_compare);
	RUN_TEST(test_tunnel_equal);
	RUN_TEST(test_mock_fmapi_toggle_return);
	RUN_TEST(test_mock_fmapi_disable);
	RUN_TEST(test_mock_probe);
	RUN_TEST(test_mock_mctp_addr);
	RUN_TEST(test_mock_endpoint_getters);
	RUN_TEST(test_endpoint_getters_no_endpoint);
	RUN_TEST(test_transport_values);
	RUN_TEST(test_scan_mctp_without_dbus);
	RUN_TEST(test_open_scan_no_context);
	RUN_TEST(test_endpoint_userdata);
	RUN_TEST(test_mock_timeout);
	RUN_TEST(test_cmd_event_notification);
	RUN_TEST(test_cmd_get_gam_buffer);
	RUN_TEST(test_cmd_get_gam_buffer_masks);
	RUN_TEST(test_cmd_get_gam_buffer_error);
	RUN_TEST(test_cmd_set_gam_buffer);
	RUN_TEST(test_cmd_set_gam_buffer_masks);
	RUN_TEST(test_cmd_set_gam_buffer_error);
	RUN_TEST(test_cmd_gfd_enhanced_event_notification);
	RUN_TEST(test_cmd_gfd_enhanced_event_notification_trigger);
	RUN_TEST(test_cmd_gfd_enhanced_event_notification_pbr_id);
	RUN_TEST(test_cmd_gfd_enhanced_event_notification_error);
	RUN_TEST(test_cmd_gfd_to_gae_enhanced_event_notification);
	RUN_TEST(test_cmd_gfd_to_gae_enhanced_event_notification_bit1);
	RUN_TEST(test_cmd_gfd_to_gae_enhanced_event_notification_error);
	RUN_TEST(test_gam_entry_layout);

	TEST_SUITE("Firmware Update Commands");
	RUN_TEST(test_cmd_get_fw_info);
	RUN_TEST(test_cmd_transfer_fw);
	RUN_TEST(test_cmd_transfer_fw_1mib);
	RUN_TEST(test_cmd_transfer_fw_payload_length);
	RUN_TEST(test_cmd_set_feature_payload_length);
	RUN_TEST(test_cmd_memdev_set_lsa_payload_length);
	RUN_TEST(test_cmd_memdev_security_send_payload_length);
	RUN_TEST(test_cmd_vendor_specific_payload_length);
	RUN_TEST(test_cmd_activate_fw);

	TEST_SUITE("Timestamp Commands");
	RUN_TEST(test_cmd_get_timestamp);
	RUN_TEST(test_cmd_set_timestamp);

	TEST_SUITE("Logs Commands");
	RUN_TEST(test_cmd_get_supported_logs);
	RUN_TEST(test_cmd_get_log);
	RUN_TEST(test_cmd_get_log_cel);
	RUN_TEST(test_cmd_get_log_capabilities);
	RUN_TEST(test_cmd_clear_log);
	RUN_TEST(test_cmd_populate_log);
	RUN_TEST(test_cmd_get_supported_logs_sublist);

	TEST_SUITE("Features Commands");
	RUN_TEST(test_cmd_get_supported_features);
	RUN_TEST(test_cmd_get_feature);
	RUN_TEST(test_cmd_get_feature_large_count);
	RUN_TEST(test_cmd_get_feature_longer_reply);
	RUN_TEST(test_cmd_get_feature_shorter_reply);
	RUN_TEST(test_cmd_set_feature);

	TEST_SUITE("Maintenance Commands");
	RUN_TEST(test_cmd_perform_maintenance);
	RUN_TEST(test_cmd_perform_maintenance_no_params);
	RUN_TEST(test_cmd_perform_maintenance_background);
	RUN_TEST(test_cmd_perform_maintenance_too_large);

	TEST_SUITE("PBR Component Commands");
	RUN_TEST(test_cmd_identify_pbr_component);
	RUN_TEST(test_cmd_identify_pbr_component_error);
	RUN_TEST(test_cmd_claim_ownership);
	RUN_TEST(test_cmd_claim_ownership_rejected);
	RUN_TEST(test_payload_read_cdat);
	RUN_TEST(test_cmd_read_cdat);
	RUN_TEST(test_cmd_read_cdat_short);
	RUN_TEST(test_cmd_read_cdat_inconsistent);
	RUN_TEST(test_cmd_read_cdat_more_than_asked);
	RUN_TEST(test_cmd_read_cdat_too_large);
	RUN_TEST(test_cmd_read_cdat_no_header);
	RUN_TEST(test_cmd_read_cdat_zero);
	RUN_TEST(test_cmd_read_cdat_count_limit);
	RUN_TEST(test_cmd_read_cdat_error);

	TEST_SUITE("Memory Device Commands");
	RUN_TEST(test_cmd_memdev_identify);
	RUN_TEST(test_cmd_memdev_get_partition_info);
	RUN_TEST(test_cmd_memdev_set_partition_info);
	RUN_TEST(test_cmd_memdev_get_lsa);
	RUN_TEST(test_cmd_memdev_set_lsa);

	TEST_SUITE("Health Info/Alerts Commands");
	RUN_TEST(test_cmd_memdev_get_health_info);
	RUN_TEST(test_cmd_memdev_get_alert_config);
	RUN_TEST(test_cmd_memdev_set_alert_config);
	RUN_TEST(test_cmd_memdev_get_shutdown_state);
	RUN_TEST(test_cmd_memdev_set_shutdown_state);

	TEST_SUITE("Media and Poison Commands");
	RUN_TEST(test_cmd_get_poison_list);
	RUN_TEST(test_cmd_memdev_inject_poison);
	RUN_TEST(test_cmd_memdev_clear_poison);
	RUN_TEST(test_cmd_get_scan_media_capabilities);
	RUN_TEST(test_cmd_scan_media);
	RUN_TEST(test_cmd_get_scan_media_results);

	TEST_SUITE("Sanitize Commands");
	RUN_TEST(test_cmd_memdev_sanitize);
	RUN_TEST(test_cmd_memdev_secure_erase);
	RUN_TEST(test_cmd_memdev_media_operations_discovery);
	RUN_TEST(test_cmd_memdev_media_operations_sanitize);

	TEST_SUITE("Security Commands");
	RUN_TEST(test_memdev_field_defines);
	RUN_TEST(test_cmd_memdev_get_security_state);
	RUN_TEST(test_cmd_memdev_set_passphrase);
	RUN_TEST(test_cmd_memdev_disable_passphrase);
	RUN_TEST(test_cmd_memdev_unlock);
	RUN_TEST(test_cmd_memdev_freeze_security_state);
	RUN_TEST(test_cmd_memdev_passphrase_secure_erase);
	RUN_TEST(test_cmd_memdev_security_send);

	TEST_SUITE("SLD QoS Commands");
	RUN_TEST(test_cmd_memdev_get_sld_qos_control);
	RUN_TEST(test_cmd_memdev_set_sld_qos_control);
	RUN_TEST(test_cmd_memdev_get_sld_qos_status);

	TEST_SUITE("DCD Config Commands");
	RUN_TEST(test_cmd_memdev_get_dc_config);
	RUN_TEST(test_cmd_memdev_get_dc_config_region_count);
	RUN_TEST(test_cmd_memdev_get_dc_extent_list);
	RUN_TEST(test_cmd_memdev_add_dc_response);
	RUN_TEST(test_cmd_memdev_release_dc);

	TEST_SUITE("GFD Component Management Commands");
	RUN_TEST(test_cmd_memdev_identify_gfd);
	RUN_TEST(test_cmd_memdev_identify_gfd_units);
	RUN_TEST(test_cmd_memdev_identify_gfd_error);
	RUN_TEST(test_cmd_memdev_identify_gfd_length);
	RUN_TEST(test_cmd_memdev_get_gfd_status);
	RUN_TEST(test_cmd_memdev_get_gfd_status_error);
	RUN_TEST(test_cmd_memdev_get_gfd_status_length);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_config);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_config_error);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_config_too_many);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_config_max);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_config_trailing);
	RUN_TEST(test_cmd_memdev_set_gfd_dc_region_config);
	RUN_TEST(test_cmd_memdev_set_gfd_dc_region_config_decode_len);
	RUN_TEST(test_cmd_memdev_set_gfd_dc_region_config_error);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_extent_lists);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_extent_lists_zero);
	RUN_TEST(test_cmd_memdev_get_gfd_dc_region_extent_lists_error);
	RUN_TEST(test_cmd_memdev_gfd_extent_list_too_many);
	RUN_TEST(test_cmd_memdev_gfd_extent_list_short);
	RUN_TEST(test_cmd_memdev_gfd_extent_list_long);
	RUN_TEST(test_cmd_memdev_gfd_extent_list_huge_count);
	RUN_TEST(test_cmd_memdev_get_gfd_dmp_config);
	RUN_TEST(test_cmd_memdev_get_gfd_dmp_config_error);
	RUN_TEST(test_cmd_memdev_get_gfd_dmp_config_too_many);
	RUN_TEST(test_cmd_memdev_get_gfd_dmp_config_max);
	RUN_TEST(test_cmd_memdev_get_gfd_dmp_config_short);
	RUN_TEST(test_cmd_memdev_set_gfd_dmp_config);
	RUN_TEST(test_cmd_memdev_set_gfd_dmp_config_decode_len);
	RUN_TEST(test_cmd_memdev_set_gfd_dmp_config_error);
	RUN_TEST(test_cmd_memdev_gfd_dc_add);
	RUN_TEST(test_cmd_memdev_gfd_dc_add_as_given);
	RUN_TEST(test_cmd_memdev_gfd_dc_add_reserved_policy);
	RUN_TEST(test_cmd_memdev_gfd_dc_add_error);
	RUN_TEST(test_cmd_memdev_gfd_dc_release);
	RUN_TEST(test_cmd_memdev_gfd_dc_release_as_given);
	RUN_TEST(test_cmd_memdev_gfd_dc_release_reserved_policy);
	RUN_TEST(test_cmd_memdev_gfd_dc_release_error);
	RUN_TEST(test_cmd_memdev_gfd_dc_too_many_extents);
	RUN_TEST(test_cmd_memdev_gfd_dc_reference);
	RUN_TEST(test_cmd_memdev_gfd_dc_reference_error);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags_zero);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags_count);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags_remainder);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags_long);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags_huge_count);
	RUN_TEST(test_cmd_memdev_gfd_dc_list_tags_error);
	RUN_TEST(test_cmd_memdev_get_gfd_sat_entry);
	RUN_TEST(test_cmd_memdev_get_gfd_sat_entry_d2);
	RUN_TEST(test_cmd_memdev_get_gfd_sat_entry_error);
	RUN_TEST(test_cmd_memdev_get_gfd_sat_entry_too_many);
	RUN_TEST(test_cmd_memdev_get_gfd_sat_entry_short);
	RUN_TEST(test_cmd_memdev_get_gfd_sat_entry_long);
	RUN_TEST(test_cmd_memdev_set_gfd_sat_entry);
	RUN_TEST(test_cmd_memdev_set_gfd_sat_entry_error);
	RUN_TEST(test_cmd_memdev_get_gfd_qos_control);
	RUN_TEST(test_cmd_memdev_get_gfd_qos_control_error);
	RUN_TEST(test_cmd_memdev_set_gfd_qos_control);
	RUN_TEST(test_cmd_memdev_set_gfd_qos_control_error);
	RUN_TEST(test_cmd_memdev_get_gfd_qos_status);
	RUN_TEST(test_cmd_memdev_get_gfd_qos_status_error);
	RUN_TEST(test_cmd_memdev_get_gfd_qos_bw_limit);
	RUN_TEST(test_cmd_memdev_get_gfd_qos_bw_limit_error);
	RUN_TEST(test_cmd_memdev_gfd_qos_bw_limit_bounds);
	RUN_TEST(test_cmd_set_null_result);
	RUN_TEST(test_cmd_memdev_set_gfd_qos_bw_limit);
	RUN_TEST(test_cmd_memdev_set_gfd_qos_bw_limit_error);
	RUN_TEST(test_cmd_memdev_get_gdt_config);
	RUN_TEST(test_cmd_memdev_get_gdt_config_zero);
	RUN_TEST(test_cmd_memdev_get_gdt_config_error);
	RUN_TEST(test_cmd_memdev_get_gdt_config_bounds);
	RUN_TEST(test_cmd_memdev_set_gdt_config);
	RUN_TEST(test_cmd_memdev_set_gdt_config_error);
	RUN_TEST(test_gfd_tunnel_routing);
	RUN_TEST(test_gfam_fmapi_gate);

	TEST_SUITE("FM-API Physical Switch Commands");
	RUN_TEST(test_cmd_fmapi_identify_sw_device);
	RUN_TEST(test_cmd_fmapi_get_phys_port_state);
	RUN_TEST(test_cmd_fmapi_phys_port_control);
	RUN_TEST(test_cmd_fmapi_send_ppb_cxlio_config_request);
	RUN_TEST(test_cmd_fmapi_get_domain_validation_sv_state);
	RUN_TEST(test_cmd_fmapi_set_domain_validation_sv);
	RUN_TEST(test_cmd_fmapi_get_vcs_domain_validation_sv_state);
	RUN_TEST(test_cmd_fmapi_get_domain_validation_sv);

	TEST_SUITE("FM-API Virtual Switch Commands");
	RUN_TEST(test_cmd_fmapi_get_vcs_info_request);
	RUN_TEST(test_cmd_fmapi_get_vcs_info_blocks);
	RUN_TEST(test_cmd_fmapi_get_vcs_info_invalid_vcs);
	RUN_TEST(test_cmd_fmapi_get_vcs_info_bound_pid);
	RUN_TEST(test_cmd_fmapi_get_vcs_info_bad_length);
	RUN_TEST(test_cmd_fmapi_get_vcs_info_zero_input);
	RUN_TEST(test_cmd_fmapi_bind_vppb);
	RUN_TEST(test_cmd_fmapi_unbind_vppb);
	RUN_TEST(test_cmd_fmapi_generate_aer_event);

	TEST_SUITE("FM-API MLD Port Commands");
	RUN_TEST(test_cmd_fmapi_send_ld_cxlio_config_request);
	RUN_TEST(test_cmd_fmapi_send_ld_cxlio_mem_request);

	TEST_SUITE("FM-API MLD Components Commands");
	RUN_TEST(test_cmd_fmapi_get_ld_info);
	RUN_TEST(test_cmd_fmapi_get_ld_allocations);
	RUN_TEST(test_cmd_fmapi_set_ld_allocations);
	RUN_TEST(test_cmd_fmapi_get_qos_control);
	RUN_TEST(test_cmd_fmapi_set_qos_control);
	RUN_TEST(test_cmd_fmapi_get_qos_status);
	RUN_TEST(test_cmd_fmapi_get_qos_allocated_bw);
	RUN_TEST(test_cmd_fmapi_set_qos_allocated_bw);
	RUN_TEST(test_cmd_fmapi_get_qos_bw_limit);
	RUN_TEST(test_cmd_fmapi_set_qos_bw_limit);

	TEST_SUITE("FM-API Multi-Headed Commands");
	RUN_TEST(test_cmd_fmapi_get_multiheaded_info);
	RUN_TEST(test_cmd_fmapi_get_multiheaded_info_too_many);
	RUN_TEST(test_cmd_fmapi_get_multiheaded_info_empty);
	RUN_TEST(test_cmd_fmapi_get_multiheaded_info_cut_short);
	RUN_TEST(test_cmd_fmapi_get_head_info);

	TEST_SUITE("FM-API DCD Management Commands");
	RUN_TEST(test_cmd_fmapi_get_dcd_info);
	RUN_TEST(test_cmd_fmapi_get_host_dc_region_config);
	RUN_TEST(test_cmd_fmapi_get_host_dc_region_config_region_count);
	RUN_TEST(test_cmd_fmapi_set_dc_region_config);
	RUN_TEST(test_cmd_fmapi_set_dc_region_config_payload);
	RUN_TEST(test_cmd_fmapi_get_dc_region_extent_lists);
	RUN_TEST(test_cmd_fmapi_get_dc_region_extent_lists_too_many);
	RUN_TEST(test_cmd_fmapi_get_dc_region_extent_lists_huge_count);
	RUN_TEST(test_cmd_fmapi_initiate_dc_add);
	RUN_TEST(test_cmd_fmapi_initiate_dc_release);
	RUN_TEST(test_cmd_fmapi_dc_add_reference);
	RUN_TEST(test_cmd_fmapi_dc_remove_reference);
	RUN_TEST(test_cmd_fmapi_dc_list_tags);
	RUN_TEST(test_cmd_fmapi_dc_list_tags_too_many);
	RUN_TEST(test_cmd_fmapi_dc_list_tags_huge_count);
	RUN_TEST(test_cmd_fmapi_dc_list_tags_error);
	RUN_TEST(test_cmd_list_too_many);
	RUN_TEST(test_cmd_list_too_many_more);
	RUN_TEST(test_cmd_list_capacity);
	RUN_TEST(test_cmd_memdev_security_receive);
	RUN_TEST(test_cmd_memdev_security_receive_exact);
	RUN_TEST(test_cmd_memdev_security_receive_too_long);
	RUN_TEST(test_cmd_memdev_security_receive_protocols);
	RUN_TEST(test_cmd_memdev_security_receive_empty);
	RUN_TEST(test_cmd_memdev_security_receive_retcode);
	RUN_TEST(test_cmd_memdev_security_receive_einval);
	RUN_TEST(test_cmd_memdev_security_receive_max);
	RUN_TEST(test_cmd_vendor_specific);
	RUN_TEST(test_cmd_vendor_specific_variable);
	RUN_TEST(test_mock_strict_reply_header);
	RUN_TEST(test_cmd_vendor_specific_empty_reply);
	RUN_TEST(test_cmd_vendor_specific_too_short);
	RUN_TEST(test_cmd_vendor_specific_too_long);
	RUN_TEST(test_cmd_vendor_specific_fixed);
	RUN_TEST(test_cmd_vendor_specific_no_output);
	RUN_TEST(test_cmd_vendor_specific_device_error);
	RUN_TEST(test_cmd_vendor_specific_largest_buffer);
	RUN_TEST(test_cmd_vendor_specific_bad_args);

	TEST_SUITE("FM-API PBR Switch Commands");
	RUN_TEST(test_cmd_fmapi_identify_pbr_switch);
	RUN_TEST(test_cmd_fmapi_identify_pbr_switch_error);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_port);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_error);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_bad_args);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_reserved_type);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_max);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_too_long);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_no_header);
	RUN_TEST(test_cmd_fmapi_fabric_crawl_out_short_message);
	RUN_TEST(test_cmd_fmapi_get_pbr_link_partner_info);
	RUN_TEST(test_cmd_fmapi_get_pbr_link_partner_info_error);
	RUN_TEST(test_cmd_fmapi_get_pbr_link_partner_info_too_many);
	RUN_TEST(test_cmd_fmapi_get_pbr_link_partner_info_short);
	RUN_TEST(test_cmd_fmapi_get_pid_target_list);
	RUN_TEST(test_cmd_fmapi_get_pid_target_list_error);
	RUN_TEST(test_cmd_fmapi_get_pid_target_list_too_many);
	RUN_TEST(test_cmd_fmapi_get_pid_target_list_short);
	RUN_TEST(test_cmd_fmapi_configure_pid_assignment);
	RUN_TEST(test_cmd_fmapi_configure_pid_assignment_error);
	RUN_TEST(test_cmd_fmapi_configure_pid_assignment_reserved_op);
	RUN_TEST(test_cmd_fmapi_get_pid_binding);
	RUN_TEST(test_cmd_fmapi_get_pid_binding_error);
	RUN_TEST(test_cmd_fmapi_get_pid_binding_background);
	RUN_TEST(test_cmd_fmapi_configure_pid_binding);
	RUN_TEST(test_cmd_fmapi_configure_pid_binding_error);
	RUN_TEST(test_cmd_fmapi_configure_pid_binding_background);
	RUN_TEST(test_cmd_fmapi_configure_pid_binding_reserved_op);
	RUN_TEST(test_cmd_fmapi_get_table_descriptors);
	RUN_TEST(test_cmd_fmapi_get_table_descriptors_error);
	RUN_TEST(test_cmd_fmapi_get_table_descriptors_too_many);
	RUN_TEST(test_cmd_fmapi_get_table_descriptors_short);
	RUN_TEST(test_cmd_fmapi_get_table_descriptors_no_header);
	RUN_TEST(test_cmd_fmapi_get_table_descriptors_max);
	RUN_TEST(test_cmd_fmapi_get_drt);
	RUN_TEST(test_cmd_fmapi_get_drt_error);
	RUN_TEST(test_cmd_fmapi_get_drt_too_many);
	RUN_TEST(test_cmd_fmapi_get_drt_short);
	RUN_TEST(test_cmd_fmapi_get_drt_no_header);
	RUN_TEST(test_cmd_fmapi_set_drt);
	RUN_TEST(test_cmd_fmapi_set_drt_error);
	RUN_TEST(test_cmd_fmapi_set_drt_reserved_type);
	RUN_TEST(test_cmd_fmapi_get_rgt);
	RUN_TEST(test_cmd_fmapi_get_rgt_error);
	RUN_TEST(test_cmd_fmapi_get_rgt_too_many);
	RUN_TEST(test_cmd_fmapi_get_rgt_short);
	RUN_TEST(test_cmd_fmapi_get_rgt_no_header);
	RUN_TEST(test_cmd_fmapi_set_rgt);
	RUN_TEST(test_cmd_fmapi_set_rgt_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_idt_caps);
	RUN_TEST(test_cmd_fmapi_get_ldst_idt_caps_error);
	RUN_TEST(test_cmd_fmapi_set_ldst_idt_config);
	RUN_TEST(test_cmd_fmapi_set_ldst_idt_config_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_segment_entries);
	RUN_TEST(test_cmd_fmapi_get_ldst_segment_entries_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_segment_entries_too_many);
	RUN_TEST(test_cmd_fmapi_get_ldst_segment_entries_short);
	RUN_TEST(test_cmd_fmapi_set_ldst_segment_entries);
	RUN_TEST(test_cmd_fmapi_set_ldst_segment_entries_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_idt_dpid_entries);
	RUN_TEST(test_cmd_fmapi_get_ldst_idt_dpid_entries_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_idt_dpid_entries_too_many);
	RUN_TEST(test_cmd_fmapi_get_ldst_idt_dpid_entries_short);
	RUN_TEST(test_cmd_fmapi_set_ldst_idt_dpid_entries);
	RUN_TEST(test_cmd_fmapi_set_ldst_idt_dpid_entries_error);
	RUN_TEST(test_cmd_fmapi_get_cid_rerouter_entries);
	RUN_TEST(test_cmd_fmapi_get_cid_rerouter_entries_error);
	RUN_TEST(test_cmd_fmapi_get_cid_rerouter_entries_too_many);
	RUN_TEST(test_cmd_fmapi_get_cid_rerouter_entries_short);
	RUN_TEST(test_cmd_fmapi_set_cid_rerouter_entries);
	RUN_TEST(test_cmd_fmapi_set_cid_rerouter_entries_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_access_vector);
	RUN_TEST(test_cmd_fmapi_get_ldst_access_vector_error);
	RUN_TEST(test_cmd_fmapi_get_ldst_access_vector_too_many);
	RUN_TEST(test_cmd_fmapi_get_ldst_access_vector_short);
	RUN_TEST(test_cmd_fmapi_get_ldst_access_vector_max);
	RUN_TEST(test_cmd_fmapi_get_vcs_ldst_access_vector);
	RUN_TEST(test_cmd_fmapi_get_vcs_ldst_access_vector_error);
	RUN_TEST(test_cmd_fmapi_get_vcs_ldst_access_vector_too_many);
	RUN_TEST(test_cmd_fmapi_configure_vcs_ldst_access);
	RUN_TEST(test_cmd_fmapi_configure_vcs_ldst_access_error);
	RUN_TEST(test_cmd_fmapi_configure_vcs_ldst_access_reserved_op);

	TEST_SUITE("FM-API GAE Commands");
	RUN_TEST(test_cmd_fmapi_identify_gae);
	RUN_TEST(test_cmd_fmapi_identify_gae_error);
	RUN_TEST(test_cmd_fmapi_identify_gae_too_many);
	RUN_TEST(test_cmd_fmapi_identify_gae_short);
	RUN_TEST(test_cmd_fmapi_identify_gae_long);
	RUN_TEST(test_cmd_fmapi_get_pid_interrupt_vector);
	RUN_TEST(test_cmd_fmapi_get_pid_access_vectors_d11);
	RUN_TEST(test_cmd_fmapi_gae_vector_error);
	RUN_TEST(test_cmd_fmapi_gae_vector_too_many);
	RUN_TEST(test_cmd_fmapi_gae_vector_short);
	RUN_TEST(test_cmd_fmapi_gae_vector_long);
	RUN_TEST(test_cmd_fmapi_gae_vector_huge_count);
	RUN_TEST(test_cmd_fmapi_get_fast_idt_caps);
	RUN_TEST(test_cmd_fmapi_get_fast_idt_caps_error);
	RUN_TEST(test_cmd_fmapi_get_fast_idt_caps_max);
	RUN_TEST(test_cmd_fmapi_get_fast_idt_caps_short);
	RUN_TEST(test_cmd_fmapi_set_fast_idt_config);
	RUN_TEST(test_cmd_fmapi_set_fast_idt_config_error);
	RUN_TEST(test_cmd_fmapi_get_fast_segment_entries);
	RUN_TEST(test_cmd_fmapi_get_idt_dpid_entries);
	RUN_TEST(test_cmd_fmapi_gae_list_error);
	RUN_TEST(test_cmd_fmapi_gae_list_too_many);
	RUN_TEST(test_cmd_fmapi_gae_list_short);
	RUN_TEST(test_cmd_fmapi_gae_list_long);
	RUN_TEST(test_cmd_fmapi_set_fast_segment_entries);
	RUN_TEST(test_cmd_fmapi_set_fast_segment_entries_error);
	RUN_TEST(test_cmd_fmapi_set_idt_dpid_entries);
	RUN_TEST(test_cmd_fmapi_set_idt_dpid_entries_error);
	RUN_TEST(test_cmd_fmapi_proxy_gfd_mgmt_cmd);
	RUN_TEST(test_cmd_fmapi_proxy_gfd_mgmt_cmd_short_hdr);
	RUN_TEST(test_cmd_fmapi_proxy_gfd_mgmt_cmd_error);
	RUN_TEST(test_cmd_fmapi_proxy_thread);
	RUN_TEST(test_cmd_fmapi_proxy_sequence);
	RUN_TEST(test_cmd_fmapi_identify_vcs_gae);
	RUN_TEST(test_cmd_fmapi_identify_vcs_gae_errors);
	RUN_TEST(test_cmd_fmapi_get_vcs_pid_access_vectors);
	RUN_TEST(test_cmd_fmapi_get_vcs_pid_access_vectors_errors);
	RUN_TEST(test_cmd_fmapi_configure_vcs_pid_access);
	RUN_TEST(test_cmd_fmapi_configure_vcs_pid_access_as_given);
	RUN_TEST(test_cmd_fmapi_configure_vcs_pid_access_error);
	RUN_TEST(test_cmd_fmapi_get_vendprefixl0_state);
	RUN_TEST(test_cmd_fmapi_set_vendprefixl0_state);

	TEST_SUITE("Error Code Handling");
	RUN_TEST(test_error_code_busy);
	RUN_TEST(test_error_code_invalid_input);
	RUN_TEST(test_error_code_internal);
	RUN_TEST(test_error_code_retry);
	RUN_TEST(test_error_code_media_disabled);
	RUN_TEST(test_error_code_abort);
	RUN_TEST(test_error_code_security);
	RUN_TEST(test_error_code_passphrase);
	RUN_TEST(test_error_code_mailbox_unsupported);
	RUN_TEST(test_error_code_payload_length);
	RUN_TEST(test_error_code_log);
	RUN_TEST(test_error_code_interrupted);
	RUN_TEST(test_error_code_fw_in_progress);
	RUN_TEST(test_error_code_fw_out_of_order);
	RUN_TEST(test_error_code_fw_auth);
	RUN_TEST(test_error_code_fw_slot);
	RUN_TEST(test_error_code_fw_rollback);
	RUN_TEST(test_error_code_fw_reset);
	RUN_TEST(test_error_code_invalid_handle);
	RUN_TEST(test_error_code_physical_address);
	RUN_TEST(test_error_code_poison_limit);
	RUN_TEST(test_error_code_media_failure);
	RUN_TEST(test_error_code_feature_version);
	RUN_TEST(test_error_code_feature_selection);
	RUN_TEST(test_error_code_feature_transfer_in_progress);
	RUN_TEST(test_error_code_feature_transfer_out_of_order);
	RUN_TEST(test_error_code_resource_exhausted);
	RUN_TEST(test_error_code_extent_list);
	RUN_TEST(test_error_code_transfer_out_of_order);
	RUN_TEST(test_error_code_no_bg_abort);
	RUN_TEST(test_error_code_background);

	TEST_SUITE("Error Sequence Handling");
	RUN_TEST(test_error_retry_then_success);
	RUN_TEST(test_error_busy_multiple_retries);
	RUN_TEST(test_error_with_partial_response);
	RUN_TEST(test_error_different_commands_different_errors);

	TEST_SUITE("Edge Cases - Variable-Length Responses");
	RUN_TEST(test_edge_get_supported_logs_empty);
	RUN_TEST(test_edge_get_supported_logs_multiple);
	RUN_TEST(test_edge_get_event_records_empty);
	RUN_TEST(test_edge_get_poison_list_empty);
	RUN_TEST(test_edge_get_poison_list_multiple);
	RUN_TEST(test_poison_list_full_mailbox);
	RUN_TEST(test_poison_list_request_encoding);
	RUN_TEST(test_poison_list_record_decode);
	RUN_TEST(test_poison_list_short_payload);
	RUN_TEST(test_scan_media_request_encoding);
	RUN_TEST(test_scan_media_results_record_decode);
	RUN_TEST(test_scan_media_results_short_payload);
	RUN_TEST(test_edge_get_dc_extent_list_empty);
	RUN_TEST(test_dc_extent_list_count_above_8);
	RUN_TEST(test_dc_extent_list_count_brought_down);
	RUN_TEST(test_edge_fmapi_get_ld_allocations_empty);
	RUN_TEST(test_edge_fmapi_get_ld_allocations_short);
	RUN_TEST(test_edge_fmapi_get_ld_allocations_multiple);
	RUN_TEST(test_edge_fmapi_get_phys_port_state_empty);
	RUN_TEST(test_edge_fmapi_get_qos_allocated_bw_empty);
	RUN_TEST(test_edge_fmapi_get_qos_bw_limit_empty);
	RUN_TEST(test_edge_get_supported_features_empty);
	RUN_TEST(test_edge_get_log_cel_empty);
	RUN_TEST(test_get_log_cel_exact_buffer);
	RUN_TEST(test_edge_get_scan_media_results_empty);

	TEST_SUITE("Edge Cases - Boundary Values");
	RUN_TEST(test_edge_identify_max_values);
	RUN_TEST(test_edge_timestamp_max_value);
	RUN_TEST(test_edge_timestamp_zero_value);
	RUN_TEST(test_edge_health_info_critical);
	RUN_TEST(test_edge_memdev_identify_max_capacity);
	RUN_TEST(test_edge_dc_config_max_regions);
	RUN_TEST(test_edge_qos_status_max_values);
	RUN_TEST(test_edge_fw_info_all_slots);
	RUN_TEST(test_edge_bg_op_status_max_values);
	RUN_TEST(test_edge_event_records_overflow);
	RUN_TEST(test_edge_poison_list_overflow);
	RUN_TEST(test_edge_response_msg_limit_boundaries);

	TEST_SUITE("Request Payload Verification");
	RUN_TEST(test_payload_set_response_msg_limit);
	RUN_TEST(test_payload_get_event_records);
	RUN_TEST(test_payload_set_event_interrupt_policy);
	RUN_TEST(test_payload_clear_event_records);
	RUN_TEST(test_payload_set_timestamp);
	RUN_TEST(test_payload_activate_fw);
	RUN_TEST(test_payload_get_log);
	RUN_TEST(test_payload_clear_log);
	RUN_TEST(test_payload_get_log_capabilities);
	RUN_TEST(test_payload_populate_log);
	RUN_TEST(test_payload_get_supported_logs_sublist);
	RUN_TEST(test_payload_set_partition_info);
	RUN_TEST(test_payload_memdev_get_lsa);
	RUN_TEST(test_payload_get_poison_list);
	RUN_TEST(test_payload_inject_poison);
	RUN_TEST(test_payload_clear_poison);
	RUN_TEST(test_payload_get_scan_media_capabilities);
	RUN_TEST(test_payload_scan_media);
	RUN_TEST(test_payload_set_alert_config);
	RUN_TEST(test_payload_set_shutdown_state);
	RUN_TEST(test_payload_get_dc_config);
	RUN_TEST(test_payload_set_sld_qos_control);
	RUN_TEST(test_payload_command_opcode);
	RUN_TEST(test_payload_fmapi_phys_port_control);
	RUN_TEST(test_payload_fmapi_bind_vppb);
	RUN_TEST(test_payload_fmapi_unbind_vppb);
	RUN_TEST(test_payload_fmapi_get_ld_allocations);
	RUN_TEST(test_payload_fmapi_set_qos_control);
	RUN_TEST(test_payload_transfer_fw);
	RUN_TEST(test_payload_memdev_set_lsa);
	RUN_TEST(test_payload_memdev_add_dc_response);
	RUN_TEST(test_payload_memdev_release_dc);
	RUN_TEST(test_payload_fmapi_set_ld_allocations);
	RUN_TEST(test_payload_fmapi_set_qos_allocated_bw);
	RUN_TEST(test_payload_fmapi_set_qos_bw_limit);
	RUN_TEST(test_payload_security_send);
	RUN_TEST(test_payload_media_operations_sanitize);
	RUN_TEST(test_payload_media_operations_sanitize_max_ranges);
	RUN_TEST(test_payload_media_operations_sanitize_too_many_ranges);
	RUN_TEST(test_payload_media_operations_sanitize_wrapping_count);
	RUN_TEST(test_payload_send_ld_cxlio_mem_request_layout);
	RUN_TEST(test_payload_send_ld_cxlio_mem_request_read);
	RUN_TEST(test_payload_send_ld_cxlio_mem_request_bad_return_size);
	RUN_TEST(test_payload_send_ld_cxlio_mem_request_write);
	RUN_TEST(test_payload_send_ld_cxlio_mem_request_past_4k);
	RUN_TEST(test_payload_memdev_get_dc_config_flags);
	RUN_TEST(test_payload_dc_response_max_extents);
	RUN_TEST(test_payload_dc_response_too_many_extents);
	RUN_TEST(test_payload_initiate_dc_max_extents);
	RUN_TEST(test_payload_initiate_dc_too_many_extents);
	RUN_TEST(test_payload_fmapi_get_phys_port_state);
	RUN_TEST(test_payload_set_feature);
	RUN_TEST(test_payload_get_feature);
	RUN_TEST(test_payload_memdev_set_passphrase);
	RUN_TEST(test_payload_memdev_disable_passphrase);
	RUN_TEST(test_payload_memdev_unlock);
	RUN_TEST(test_payload_memdev_passphrase_secure_erase);
	RUN_TEST(test_payload_memdev_get_dc_extent_list);
	RUN_TEST(test_payload_fmapi_get_qos_allocated_bw);
	RUN_TEST(test_payload_fmapi_get_qos_bw_limit);
	RUN_TEST(test_payload_fmapi_initiate_dc_add);
	RUN_TEST(test_payload_fmapi_initiate_dc_release);
	RUN_TEST(test_payload_initiate_dc_policy_length);
	RUN_TEST(test_payload_fmapi_send_ld_cxlio_mem_request);
	RUN_TEST(test_payload_event_notification);
	RUN_TEST(test_payload_event_notification_reserved);
	RUN_TEST(test_payload_set_mctp_event_interrupt_policy);
	RUN_TEST(test_payload_event_requests_reserved);
	RUN_TEST(test_payload_memdev_flags_reserved);
	RUN_TEST(test_payload_media_dpa_reserved);
	RUN_TEST(test_payload_dc_response_reserved);
	RUN_TEST(test_payload_fmapi_requests_reserved);
	RUN_TEST(test_payload_initiate_dc_reserved);
	RUN_TEST(test_payload_get_log_cel);
	RUN_TEST(test_payload_get_supported_features);
	RUN_TEST(test_payload_memdev_media_operations_discovery);
	RUN_TEST(test_payload_memdev_security_receive);
	RUN_TEST(test_payload_fmapi_get_multiheaded_info);
	RUN_TEST(test_payload_fmapi_get_head_info);
	RUN_TEST(test_payload_fmapi_send_ppb_cxlio_config_request);
	RUN_TEST(test_payload_fmapi_send_ld_cxlio_config_request);
	RUN_TEST(test_payload_fmapi_get_domain_validation_sv);
	RUN_TEST(test_payload_fmapi_set_domain_validation_sv);
	RUN_TEST(test_payload_fmapi_get_vcs_domain_validation_sv_state);
	RUN_TEST(test_payload_fmapi_get_host_dc_region_config);
	RUN_TEST(test_payload_fmapi_set_dc_region_config);
	RUN_TEST(test_payload_fmapi_get_dc_region_extent_lists);
	RUN_TEST(test_payload_fmapi_dc_add_reference);
	RUN_TEST(test_payload_fmapi_dc_remove_reference);
	RUN_TEST(test_payload_fmapi_dc_list_tags);
	RUN_TEST(test_payload_vendor_specific);

	TEST_SUITE("Response Payload Verification");
	RUN_TEST(test_response_identify);
	RUN_TEST(test_response_bg_op_status);
	RUN_TEST(test_response_get_timestamp);
	RUN_TEST(test_response_memdev_identify);
	RUN_TEST(test_response_memdev_get_partition_info);
	RUN_TEST(test_response_memdev_get_health_info);
	RUN_TEST(test_response_memdev_get_alert_config);
	RUN_TEST(test_response_fmapi_identify_sw_device);
	RUN_TEST(test_response_fmapi_get_ld_info);
	RUN_TEST(test_response_fmapi_get_qos_status);
	RUN_TEST(test_response_get_fw_info);
	RUN_TEST(test_response_memdev_get_poison_list);
	RUN_TEST(test_response_get_event_records);
	RUN_TEST(test_response_get_supported_logs);
	RUN_TEST(test_response_get_response_msg_limit);
	RUN_TEST(test_response_memdev_get_shutdown_state);
	RUN_TEST(test_response_memdev_get_security_state);
	RUN_TEST(test_response_memdev_get_sld_qos_control);
	RUN_TEST(test_response_memdev_get_sld_qos_status);
	RUN_TEST(test_response_fmapi_get_qos_control);
	RUN_TEST(test_response_get_scan_media_capabilities);
	RUN_TEST(test_response_get_scan_media_results);
	RUN_TEST(test_response_memdev_get_dc_config);
	RUN_TEST(test_response_fmapi_get_ld_allocations);
	RUN_TEST(test_response_fmapi_get_qos_allocated_bw);
	RUN_TEST(test_response_fmapi_get_qos_bw_limit);
	RUN_TEST(test_response_get_event_interrupt_policy);
	RUN_TEST(test_cxl20_get_event_interrupt_policy);
	RUN_TEST(test_cxl20_set_event_interrupt_policy);
	RUN_TEST(test_cxl20_memdev_identify);
	RUN_TEST(test_memdev_identify_half_field);
	RUN_TEST(test_response_get_mctp_event_interrupt_policy);
	RUN_TEST(test_response_get_log_capabilities);
	RUN_TEST(test_response_get_supported_logs_sublist);
	RUN_TEST(test_response_get_supported_features);
	RUN_TEST(test_response_get_feature);
	RUN_TEST(test_response_memdev_get_dc_extent_list);
	RUN_TEST(test_response_fmapi_get_phys_port_state);
	RUN_TEST(test_response_fmapi_port_state_packed_fields);
	RUN_TEST(test_response_fmapi_head_info_link_fields);
	RUN_TEST(test_payload_cxlio_config_transaction_fields);
	RUN_TEST(test_dc_region_attributes);
	RUN_TEST(test_response_fmapi_get_dcd_info);
	RUN_TEST(test_response_fmapi_get_multiheaded_info);
	RUN_TEST(test_response_fmapi_get_head_info);
	RUN_TEST(test_response_fmapi_get_host_dc_region_config);
	RUN_TEST(test_response_fmapi_get_dc_region_extent_lists);
	RUN_TEST(test_response_fmapi_dc_list_tags);
	RUN_TEST(test_response_memdev_media_operations_discovery);
	RUN_TEST(test_response_fmapi_get_domain_validation_sv_state);
	RUN_TEST(test_response_fmapi_get_vcs_domain_validation_sv_state);
	RUN_TEST(test_response_fmapi_get_domain_validation_sv);
	RUN_TEST(test_response_fmapi_send_ppb_cxlio_config_request);
	RUN_TEST(test_response_fmapi_send_ld_cxlio_config_request);
	RUN_TEST(test_response_fmapi_send_ld_cxlio_mem_request);
	RUN_TEST(test_response_fmapi_set_ld_allocations);
	RUN_TEST(test_response_fmapi_set_qos_control);
	RUN_TEST(test_response_fmapi_set_qos_allocated_bw);
	RUN_TEST(test_response_fmapi_set_qos_bw_limit);
	RUN_TEST(test_response_get_log_cel);

	TEST_SUITE("Endianness Verification");
	RUN_TEST(test_endian_identify_16bit);
	RUN_TEST(test_endian_identify_64bit);
	RUN_TEST(test_endian_set_timestamp_request);
	RUN_TEST(test_endian_get_timestamp_response);
	RUN_TEST(test_endian_get_log_request);
	RUN_TEST(test_endian_memdev_identify_capacity);
	RUN_TEST(test_endian_bg_op_status);
	RUN_TEST(test_endian_event_records_timestamps);
	RUN_TEST(test_endian_inject_poison_request);
	RUN_TEST(test_endian_supported_logs_size);
	RUN_TEST(test_endian_set_feature_request);
	RUN_TEST(test_endian_partition_info);
	RUN_TEST(test_endian_health_info);
	RUN_TEST(test_endian_get_alert_config);
	RUN_TEST(test_endian_set_alert_config_request);
	RUN_TEST(test_negative_temperature_health_info);
	RUN_TEST(test_negative_temperature_get_alert_config);
	RUN_TEST(test_negative_temperature_set_alert_config);
	RUN_TEST(test_endian_fmapi_get_dcd_info);
	RUN_TEST(test_endian_get_poison_list_request);
	RUN_TEST(test_endian_get_poison_list_response);
	RUN_TEST(test_endian_scan_media_request);
	RUN_TEST(test_endian_get_scan_media_results);
	RUN_TEST(test_endian_get_supported_features_request);
	RUN_TEST(test_endian_get_supported_features_response);
	RUN_TEST(test_endian_memdev_get_dc_config);
	RUN_TEST(test_endian_get_dc_extent_list_request);
	RUN_TEST(test_endian_get_dc_extent_list_response);
	RUN_TEST(test_endian_get_event_records);
	RUN_TEST(test_endian_fmapi_get_dc_region_extent_lists_request);
	RUN_TEST(test_endian_fmapi_get_dc_region_extent_lists_response);
	RUN_TEST(test_endian_fmapi_get_host_dc_region_config_request);
	RUN_TEST(test_endian_fmapi_get_host_dc_region_config_response);
	RUN_TEST(test_endian_fmapi_initiate_dc_add_request);
	RUN_TEST(test_endian_fmapi_initiate_dc_release_request);
	RUN_TEST(test_endian_get_log_cel);
	RUN_TEST(test_endian_fmapi_dc_list_tags_request);
	RUN_TEST(test_endian_fmapi_dc_list_tags_response);
	RUN_TEST(test_endian_get_scan_media_capabilities_request);
	RUN_TEST(test_endian_get_scan_media_capabilities_response);
	RUN_TEST(test_endian_fmapi_set_ld_allocations_request);
	RUN_TEST(test_endian_fmapi_set_ld_allocations_response);
	RUN_TEST(test_endian_gfd_dc_add);
	RUN_TEST(test_endian_gdt_config);
	RUN_TEST(test_endian_configure_vcs_pid_access);
	RUN_TEST(test_endian_proxy_gfd_mgmt_cmd);

	TEST_SUITE("Entry Counts");
	RUN_TEST(test_counts_generic);
	RUN_TEST(test_counts_memdev);
	RUN_TEST(test_counts_fmapi_switch_mld);
	RUN_TEST(test_counts_mhd);
	RUN_TEST(test_counts_dcd);

	printf("\n==========================================================\n");
	printf("Results: %d passed, %d failed, %d total\n",
	       tests_passed, tests_failed, tests_run);
	printf("==========================================================\n");

	return tests_failed > 0 ? 1 : 0;
}
