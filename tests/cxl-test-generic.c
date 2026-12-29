// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * CXL Generic Command Set unit tests for libcxlmi
 *
 * Tests generic commands (CXL r4.0 Section 8.2.10) against a CXL device.
 * Supports tunneling through a CXL switch with -p <port> option.
 */

#include "test-common.h"

/*
 * The room given for a list the request cannot limit: the caller's to
 * choose, and no limit of the library or of the specification
 */
#define MAX_SUPPORTED_EVENT_RECORDS 20

TEST_DECLARE_COUNTERS;
TEST_DECLARE_TUNNEL_CONFIG;

/*
 * Device Info and Status Commands
 */

static void test_identify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_identify(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("identify", rc_str(rc));
		return;
	}

	TEST_PASS("identify");
	if (verbose) {
		printf("           vendor_id: 0x%04x\n", rsp.vendor_id);
		printf("           device_id: 0x%04x\n", rsp.device_id);
		printf("           subsys_vendor_id: 0x%04x\n", rsp.subsys_vendor_id);
		printf("           subsys_id: 0x%04x\n", rsp.subsys_id);
		printf("           serial_num: 0x%016" PRIx64 "\n", rsp.serial_num);
		printf("           component_type: %u\n", rsp.component_type);
	}
}

static void test_bg_op_status(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_bg_op_status_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_bg_op_status(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("bg_op_status", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("bg_op_status", rc_str(rc));
		return;
	}

	TEST_PASS("bg_op_status");
	if (verbose) {
		printf("           status: %u\n", rsp.status);
		printf("           opcode: 0x%04x\n", rsp.opcode);
		printf("           returncode: %u\n", rsp.returncode);
		printf("           vendor_ext_status: 0x%04x\n", rsp.vendor_ext_status);
	}
}

static void test_get_response_msg_limit(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_response_msg_limit_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_response_msg_limit(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_response_msg_limit", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_response_msg_limit", rc_str(rc));
		return;
	}

	TEST_PASS("get_response_msg_limit");
	if (verbose)
		printf("           limit: %u bytes\n", rsp.limit);
}

static void test_set_response_msg_limit(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_response_msg_limit_rsp get_rsp = {0};
	struct cxlmi_cmd_set_response_msg_limit_req set_req = {0};
	struct cxlmi_cmd_set_response_msg_limit_rsp set_rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_response_msg_limit(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_response_msg_limit", "get not supported");
		return;
	}

	set_req.limit = get_rsp.limit;
	rc = cxlmi_cmd_set_response_msg_limit(ep, get_tunnel_info(), &set_req, &set_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_response_msg_limit", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_response_msg_limit", rc_str(rc));
		return;
	}

	TEST_PASS("set_response_msg_limit");
}

static void test_request_bg_op_abort(struct cxlmi_endpoint *ep)
{
	int rc;

	rc = cxlmi_cmd_request_bg_op_abort(ep, get_tunnel_info());
	if (is_unsupported(rc)) {
		TEST_SKIP("request_bg_op_abort", "not supported");
		return;
	}
	if (rc && rc != CXLMI_RET_NO_BGABORT) {
		TEST_FAIL("request_bg_op_abort", rc_str(rc));
		return;
	}

	TEST_PASS("request_bg_op_abort");
}

/*
 * Timestamp Commands
 */

static void test_get_timestamp(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_timestamp_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_timestamp(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_timestamp", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_timestamp", rc_str(rc));
		return;
	}

	TEST_PASS("get_timestamp");
	if (verbose)
		printf("           timestamp: %" PRIu64 "\n", rsp.timestamp);
}

static void test_set_timestamp(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_timestamp_rsp get_rsp = {0};
	struct cxlmi_cmd_set_timestamp_req set_req = {0};
	int rc;

	rc = cxlmi_cmd_get_timestamp(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_timestamp", "not supported");
		return;
	}

	set_req.timestamp = get_rsp.timestamp;
	rc = cxlmi_cmd_set_timestamp(ep, get_tunnel_info(), &set_req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_timestamp", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_timestamp", rc_str(rc));
		return;
	}

	TEST_PASS("set_timestamp");
}

/*
 * Event Commands
 */

static void test_get_event_records(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_event_records_req req = {0};
	struct cxlmi_cmd_get_event_records_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + MAX_SUPPORTED_EVENT_RECORDS *
		     sizeof(rsp->records[0]));
	if (!rsp) {
		TEST_FAIL("get_event_records", "allocation failed");
		return;
	}

	req.event_log = 0;
	rc = cxlmi_cmd_get_event_records(ep, get_tunnel_info(), &req, rsp,
					 MAX_SUPPORTED_EVENT_RECORDS);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_event_records", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_event_records", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_event_records");
	if (verbose) {
		printf("           flags: 0x%02x\n", rsp->flags);
		printf("           overflow_err_count: %u\n", rsp->overflow_err_count);
		printf("           record_count: %u\n", rsp->record_count);
	}
	free(rsp);
}

/* Get Event Records Flags, CXL r4.0 Table 8-232 */
#define EVENT_RECORDS_OVERFLOW		(1 << 0)
/* Clear Event Records Flags, CXL r4.0 Table 8-233 */
#define CLEAR_ALL_EVENTS		(1 << 0)

/*
 * Clear All Events "is only allowed when the Event Log has overflowed;
 * otherwise, the device shall return Invalid Input" (CXL r4.0 Table
 * 8-233): clear all of the log only if Get Event Records says it has.
 * Otherwise clear the oldest record by its handle (records are returned
 * oldest first, Section 8.2.10.2.2, and "Events shall be cleared in
 * temporal order"), or, with no record to clear, send an empty list of
 * handles. If the log cannot be read (Linux refuses Get Event Records
 * over the ioctl), Clear Event Records is still sent, with an empty list
 * of handles, which clears nothing.
 */
static void test_clear_event_records(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_event_records_req get = {0};
	struct cxlmi_cmd_get_event_records_rsp *log;
	struct cxlmi_cmd_clear_event_records_req *req;
	bool log_read;
	int rc;

	log = calloc(1, sizeof(*log) + MAX_SUPPORTED_EVENT_RECORDS *
		     sizeof(log->records[0]));
	req = calloc(1, sizeof(*req) + sizeof(req->handles[0]));
	if (!log || !req) {
		TEST_FAIL("clear_event_records", "allocation failed");
		free(log);
		free(req);
		return;
	}
	get.event_log = 0;
	rc = cxlmi_cmd_get_event_records(ep, get_tunnel_info(), &get, log,
					 MAX_SUPPORTED_EVENT_RECORDS);
	if (rc && !is_unsupported(rc)) {
		TEST_FAIL("clear_event_records", rc_str(rc));
		goto out;
	}
	log_read = !rc;

	req->event_log = 0;
	if (!log_read) {
		/* the log is not known: clear nothing */
	} else if (log->flags & EVENT_RECORDS_OVERFLOW) {
		req->clear_flags = CLEAR_ALL_EVENTS;
	} else if (log->record_count) {
		req->nr_recs = 1;
		req->handles[0] = log->records[0].handle;
	}

	rc = cxlmi_cmd_clear_event_records(ep, get_tunnel_info(), req);
	if (is_unsupported(rc)) {
		TEST_SKIP("clear_event_records", "not supported");
		goto out;
	}
	if (rc) {
		TEST_FAIL("clear_event_records", rc_str(rc));
		goto out;
	}

	TEST_PASS("clear_event_records");
	if (verbose)
		printf("           cleared: %s\n",
		       req->clear_flags ? "all (overflow)" :
		       req->nr_recs ? "the oldest record" :
		       log_read ? "none (log empty)" : "none (log not read)");
out:
	free(log);
	free(req);
}

static void test_get_event_interrupt_policy(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_event_interrupt_policy_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_event_interrupt_policy(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_event_interrupt_policy", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_event_interrupt_policy", rc_str(rc));
		return;
	}

	TEST_PASS("get_event_interrupt_policy");
	if (verbose) {
		printf("           informational_settings: 0x%02x\n",
		       rsp.informational_settings);
		printf("           warning_settings: 0x%02x\n",
		       rsp.warning_settings);
		printf("           failure_settings: 0x%02x\n",
		       rsp.failure_settings);
		printf("           fatal_settings: 0x%02x\n",
		       rsp.fatal_settings);
		printf("           dcd_settings: 0x%02x\n",
		       rsp.dcd_settings);
	}
}

static void test_set_event_interrupt_policy(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_event_interrupt_policy_rsp get_rsp = {0};
	struct cxlmi_cmd_set_event_interrupt_policy_req set_req = {0};
	int rc;

	rc = cxlmi_cmd_get_event_interrupt_policy(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_event_interrupt_policy", "get not supported");
		return;
	}

	set_req.informational_settings = get_rsp.informational_settings;
	set_req.warning_settings = get_rsp.warning_settings;
	set_req.failure_settings = get_rsp.failure_settings;
	set_req.fatal_settings = get_rsp.fatal_settings;
	set_req.dcd_settings = get_rsp.dcd_settings;

	rc = cxlmi_cmd_set_event_interrupt_policy(ep, get_tunnel_info(), &set_req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_event_interrupt_policy", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_event_interrupt_policy", rc_str(rc));
		return;
	}

	TEST_PASS("set_event_interrupt_policy");
}

/*
 * Firmware Commands
 */

static void test_get_fw_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_fw_info_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_fw_info(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_fw_info", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_fw_info", rc_str(rc));
		return;
	}

	TEST_PASS("get_fw_info");
	if (verbose) {
		printf("           slots_supported: %u\n", rsp.slots_supported);
		printf("           slot_info: 0x%02x (active=%u, staged=%u)\n",
		       rsp.slot_info, rsp.slot_info & 0x7, (rsp.slot_info >> 3) & 0x7);
		printf("           caps: 0x%02x\n", rsp.caps);
		if (rsp.slots_supported >= 1)
			printf("           slot1_fw_rev: %.16s\n", rsp.fw_rev1);
		if (rsp.slots_supported >= 2)
			printf("           slot2_fw_rev: %.16s\n", rsp.fw_rev2);
		if (rsp.slots_supported >= 3)
			printf("           slot3_fw_rev: %.16s\n", rsp.fw_rev3);
		if (rsp.slots_supported >= 4)
			printf("           slot4_fw_rev: %.16s\n", rsp.fw_rev4);
	}
}

static void test_transfer_fw(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_fw_info_rsp fw_info = {0};
	struct cxlmi_cmd_transfer_fw_req *req;
	uint8_t slot;
	int rc;

	/* Get FW info to find a valid slot */
	rc = cxlmi_cmd_get_fw_info(ep, get_tunnel_info(), &fw_info);
	if (is_unsupported(rc)) {
		TEST_SKIP("transfer_fw", "get_fw_info not supported");
		return;
	}

	/*
	 * Use the slot after the active one: the Slot "Shall not be the
	 * active FW slot" (CXL r4.0 Table 8-245)
	 */
	if (fw_info.slots_supported < 2) {
		TEST_SKIP("transfer_fw", "no slot but the active one");
		return;
	}
	slot = ((fw_info.slot_info & 0x7) % fw_info.slots_supported) + 1;

	req = calloc(1, sizeof(*req) + 128);
	if (!req) {
		TEST_FAIL("transfer_fw", "allocation failed");
		return;
	}

	req->action = 0; /* Full FW Transfer */
	req->slot = slot;
	req->offset = 0;

	rc = cxlmi_cmd_transfer_fw(ep, get_tunnel_info(), req, 128);
	if (is_unsupported(rc)) {
		TEST_SKIP("transfer_fw", "not supported");
		free(req);
		return;
	}
	if (rc) {
		TEST_FAIL("transfer_fw", rc_str(rc));
		free(req);
		return;
	}

	TEST_PASS("transfer_fw");
	free(req);
}

static void test_activate_fw(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_fw_info_rsp fw_info = {0};
	struct cxlmi_cmd_activate_fw_req req = {0};
	const char *revs[4];
	int rc, i;

	rc = cxlmi_cmd_get_fw_info(ep, get_tunnel_info(), &fw_info);
	if (is_unsupported(rc)) {
		TEST_SKIP("activate_fw", "get_fw_info not supported");
		return;
	}

	/*
	 * Stage, for the next reset, a slot that holds FW and is not the
	 * active one: the Slot "Shall not be the active FW slot" (CXL r4.0
	 * Table 8-246)
	 */
	revs[0] = fw_info.fw_rev1;
	revs[1] = fw_info.fw_rev2;
	revs[2] = fw_info.fw_rev3;
	revs[3] = fw_info.fw_rev4;
	for (i = 1; i <= fw_info.slots_supported && i <= 4; i++)
		if (i != (fw_info.slot_info & 0x7) && revs[i - 1][0])
			break;
	if (i > fw_info.slots_supported || i > 4) {
		TEST_SKIP("activate_fw", "no FW in a slot but the active one");
		return;
	}
	req.action = 1; /* On the next reset */
	req.slot = i;

	rc = cxlmi_cmd_activate_fw(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("activate_fw", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("activate_fw", rc_str(rc));
		return;
	}

	TEST_PASS("activate_fw");
}

/*
 * Log Commands
 */

static void test_get_supported_logs(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_supported_logs_rsp *rsp;
	int rc, i;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->entries[0]));
	if (!rsp) {
		TEST_FAIL("get_supported_logs", "allocation failed");
		return;
	}

	rc = cxlmi_cmd_get_supported_logs(ep, get_tunnel_info(), rsp, 16);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_supported_logs", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_supported_logs", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_supported_logs");
	if (verbose) {
		printf("           num_supported_log_entries: %u\n",
		       rsp->num_supported_log_entries);
		for (i = 0; i < rsp->num_supported_log_entries; i++) {
			printf("             [%d] uuid: ", i);
			for (int j = 0; j < 16; j++)
				printf("%02x", rsp->entries[i].uuid[j]);
			printf(", size: %u\n", rsp->entries[i].log_size);
		}
	}
	free(rsp);
}

static void test_get_supported_logs_sublist(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req req = {0};
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->entries[0]));
	if (!rsp) {
		TEST_FAIL("get_supported_logs_sublist", "allocation failed");
		return;
	}

	req.max_supported_log_entries = 16;
	req.start_log_entry_index = 0;

	rc = cxlmi_cmd_get_supported_logs_sublist(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_supported_logs_sublist", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_supported_logs_sublist", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_supported_logs_sublist");
	if (verbose) {
		printf("           num_supported_log_entries: %u\n",
		       rsp->num_supported_log_entries);
		printf("           total_num_supported_log_entries: %u\n",
		       rsp->total_num_supported_log_entries);
	}
	free(rsp);
}

static void test_get_log_cel(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_supported_logs_rsp *gsl;
	struct cxlmi_cmd_get_log_req req = {0};
	struct cxlmi_cmd_get_log_cel_rsp *cel;
	size_t cel_size = 0;
	int rc, i;

	gsl = calloc(1, sizeof(*gsl) + 16 * sizeof(gsl->entries[0]));
	if (!gsl) {
		TEST_FAIL("get_log_cel", "allocation failed");
		return;
	}

	rc = cxlmi_cmd_get_supported_logs(ep, get_tunnel_info(), gsl, 16);
	if (rc) {
		TEST_SKIP("get_log_cel", "failed to get supported logs");
		free(gsl);
		return;
	}

	for (i = 0; i < gsl->num_supported_log_entries; i++) {
		if (memcmp(gsl->entries[i].uuid, CEL_UUID, 16) == 0) {
			cel_size = gsl->entries[i].log_size;
			break;
		}
	}
	free(gsl);

	if (cel_size == 0) {
		TEST_SKIP("get_log_cel", "CEL not available");
		return;
	}

	cel = calloc(1, sizeof(*cel) + cel_size);
	if (!cel) {
		TEST_FAIL("get_log_cel", "allocation failed");
		return;
	}

	memcpy(req.uuid, CEL_UUID, 16);
	req.offset = 0;
	req.length = cel_size;

	rc = cxlmi_cmd_get_log_cel(ep, get_tunnel_info(), &req, cel);
	if (rc) {
		TEST_FAIL("get_log_cel", rc_str(rc));
		free(cel);
		return;
	}

	TEST_PASS("get_log_cel");
	if (verbose) {
		int num_cmds = cel_size / sizeof(*cel);
		printf("           cel_entries: %d\n", num_cmds);
		for (i = 0; i < num_cmds; i++) {
			printf("             [%3d] opcode: 0x%04x, effect: 0x%04x\n",
			       i, cel[i].opcode, cel[i].command_effect);
		}
	}
	free(cel);
}

static void test_get_log_capabilities(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_log_capabilities_req req = {0};
	struct cxlmi_cmd_get_log_capabilities_rsp rsp = {0};
	int rc;

	memcpy(req.uuid, CEL_UUID, 16);

	rc = cxlmi_cmd_get_log_capabilities(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_log_capabilities", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_log_capabilities", rc_str(rc));
		return;
	}

	TEST_PASS("get_log_capabilities");
	if (verbose)
		printf("           parameter_flags: 0x%08x\n", rsp.parameter_flags);
}

static void test_clear_log(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_clear_log_req req = {0};
	int rc;

	memcpy(req.uuid, VENDOR_DEBUG_UUID, 16);

	rc = cxlmi_cmd_clear_log(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("clear_log", "not supported");
		return;
	}
	if (rc == CXLMI_RET_LOG) {
		TEST_SKIP("clear_log", "log not available");
		return;
	}
	if (rc) {
		TEST_FAIL("clear_log", rc_str(rc));
		return;
	}

	TEST_PASS("clear_log");
}

static void test_populate_log(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_populate_log_req req = {0};
	int retries = 3;
	int rc;

	memcpy(req.uuid, VENDOR_DEBUG_UUID, 16);

	do {
		rc = cxlmi_cmd_populate_log(ep, get_tunnel_info(), &req);

		/* If device is busy with another bg op, wait and retry */
		if (rc == CXLMI_RET_BUSY) {
			if (!wait_for_bg_done(ep, get_tunnel_info(), 5000)) {
				/* If bg_op_status not supported, just sleep */
				usleep(500000);
			}
			retries--;
			continue;
		}
		break;
	} while (retries > 0);

	if (is_unsupported(rc)) {
		TEST_SKIP("populate_log", "not supported");
		return;
	}
	if (rc == CXLMI_RET_LOG) {
		TEST_SKIP("populate_log", "log not available");
		return;
	}
	if (rc == CXLMI_RET_BUSY) {
		TEST_SKIP("populate_log", "device busy timeout");
		return;
	}
	if (is_bg_success(rc)) {
		TEST_PASS("populate_log");
		return;
	}
	TEST_FAIL("populate_log", rc_str(rc));
}

/*
 * Feature Commands
 */

static void test_get_supported_features(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_supported_features_req req = {0};
	struct cxlmi_cmd_get_supported_features_rsp *rsp;
	int rc, i;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->supported_feature_entries[0]));
	if (!rsp) {
		TEST_FAIL("get_supported_features", "allocation failed");
		return;
	}

	/*
	 * Count is in bytes, and may or may not include the 8-byte header
	 * (libcxlmi.h): the header and 16 entries asks for no more than the 16
	 * allocated under either reading
	 */
	req.count = sizeof(*rsp) +
		16 * sizeof(rsp->supported_feature_entries[0]);
	req.starting_feature_index = 0;

	rc = cxlmi_cmd_get_supported_features(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_supported_features", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_supported_features", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_supported_features");
	if (verbose) {
		printf("           num_supported_feature_entries: %u\n",
		       rsp->num_supported_feature_entries);
		printf("           device_supported_features: 0x%04x\n",
		       rsp->device_supported_features);
		for (i = 0; i < rsp->num_supported_feature_entries; i++) {
			printf("             [%d] uuid: ", i);
			for (int j = 0; j < 16; j++)
				printf("%02x", rsp->supported_feature_entries[i].feature_id[j]);
			printf("\n                  get_size: %u, set_size: %u, flags: 0x%08x\n",
			       rsp->supported_feature_entries[i].get_feature_size,
			       rsp->supported_feature_entries[i].set_feature_size,
			       rsp->supported_feature_entries[i].attribute_flags);
		}
	}
	free(rsp);
}

static void test_get_feature(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_supported_features_req sf_req = {0};
	struct cxlmi_cmd_get_supported_features_rsp *sf_rsp;
	struct cxlmi_cmd_get_feature_req req = {0};
	struct cxlmi_cmd_get_feature_rsp *rsp;
	int rc;

	sf_rsp = calloc(1, sizeof(*sf_rsp) + 16 * sizeof(sf_rsp->supported_feature_entries[0]));
	if (!sf_rsp) {
		TEST_FAIL("get_feature", "allocation failed");
		return;
	}

	/*
	 * Count is in bytes, and may or may not include the 8-byte header
	 * (libcxlmi.h): the header and 16 entries asks for no more than the 16
	 * allocated under either reading
	 */
	sf_req.count = sizeof(*sf_rsp) +
		16 * sizeof(sf_rsp->supported_feature_entries[0]);
	sf_req.starting_feature_index = 0;

	rc = cxlmi_cmd_get_supported_features(ep, get_tunnel_info(), &sf_req, sf_rsp);
	if (is_unsupported(rc) || sf_rsp->num_supported_feature_entries == 0) {
		TEST_SKIP("get_feature", "no features supported");
		free(sf_rsp);
		return;
	}

	rsp = calloc(1, sizeof(*rsp) + sf_rsp->supported_feature_entries[0].get_feature_size);
	if (!rsp) {
		TEST_FAIL("get_feature", "allocation failed");
		free(sf_rsp);
		return;
	}

	memcpy(req.feature_id, sf_rsp->supported_feature_entries[0].feature_id, 16);
	req.offset = 0;
	req.count = sf_rsp->supported_feature_entries[0].get_feature_size;
	req.selection = 0;

	rc = cxlmi_cmd_get_feature(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_feature", "not supported");
		free(rsp);
		free(sf_rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_feature", rc_str(rc));
		free(rsp);
		free(sf_rsp);
		return;
	}

	TEST_PASS("get_feature");
	if (verbose) {
		printf("           feature_uuid: "
		       "%02x%02x%02x%02x-%02x%02x-%02x%02x-"
		       "%02x%02x-%02x%02x%02x%02x%02x%02x\n",
		       req.feature_id[0], req.feature_id[1],
		       req.feature_id[2], req.feature_id[3],
		       req.feature_id[4], req.feature_id[5],
		       req.feature_id[6], req.feature_id[7],
		       req.feature_id[8], req.feature_id[9],
		       req.feature_id[10], req.feature_id[11],
		       req.feature_id[12], req.feature_id[13],
		       req.feature_id[14], req.feature_id[15]);
		printf("           data_size: %u bytes\n", req.count);
	}
	free(rsp);
	free(sf_rsp);
}

/*
 * Set Feature (0502h) of the Device Patrol Scrub Control Feature with its
 * current values, which changes nothing. Its Feature Data is not what Get
 * Feature reads: 4 readable bytes (CXL r4.0 Table 8-389), 2 writable ones
 * (Table 8-390), so they are built from the readable ones. The Scrub Cycle
 * is reserved, and sent as 0, when the device is not Patrol Scrub Cycle
 * Change Capable (Table 8-390).
 */
static void test_set_feature(struct cxlmi_endpoint *ep)
{
	static const uint8_t scrub_uuid[16] = CXLMI_FEATURE_UUID_PATROL_SCRUB;
	struct cxlmi_cmd_get_supported_features_req sf_req = {0};
	struct cxlmi_cmd_get_supported_features_rsp *sf_rsp;
	struct cxlmi_cmd_get_feature_req get_req = {0};
	struct cxlmi_cmd_get_feature_rsp *get_rsp = NULL;
	struct cxlmi_cmd_set_feature_req *set_req = NULL;
	const uint8_t *cur;
	int rc, i;

	sf_rsp = calloc(1, sizeof(*sf_rsp) + 16 * sizeof(sf_rsp->supported_feature_entries[0]));
	if (!sf_rsp) {
		TEST_FAIL("set_feature", "allocation failed");
		return;
	}

	/*
	 * Count is in bytes, and may or may not include the 8-byte header
	 * (libcxlmi.h): the header and 16 entries asks for no more than the 16
	 * allocated under either reading
	 */
	sf_req.count = sizeof(*sf_rsp) +
		16 * sizeof(sf_rsp->supported_feature_entries[0]);
	sf_req.starting_feature_index = 0;

	rc = cxlmi_cmd_get_supported_features(ep, get_tunnel_info(), &sf_req, sf_rsp);
	if (is_unsupported(rc) || sf_rsp->num_supported_feature_entries == 0) {
		TEST_SKIP("set_feature", "no features supported");
		goto out;
	}

	for (i = 0; i < sf_rsp->num_supported_feature_entries && i < 16; i++) {
		if (!memcmp(sf_rsp->supported_feature_entries[i].feature_id,
			    scrub_uuid, sizeof(scrub_uuid)))
			break;
	}
	if (i >= sf_rsp->num_supported_feature_entries || i >= 16) {
		TEST_SKIP("set_feature", "no Patrol Scrub Control Feature listed");
		goto out;
	}
	/* Table 8-388: Get Feature Size 4, Set Feature Size 2 */
	if (sf_rsp->supported_feature_entries[i].get_feature_size != 4 ||
	    sf_rsp->supported_feature_entries[i].set_feature_size != 2) {
		TEST_SKIP("set_feature", "Patrol Scrub sizes are not Table 8-388's");
		goto out;
	}

	get_rsp = calloc(1, sizeof(*get_rsp) + 4);
	set_req = calloc(1, sizeof(*set_req) + 2);
	if (!get_rsp || !set_req) {
		TEST_FAIL("set_feature", "allocation failed");
		goto out;
	}

	memcpy(get_req.feature_id, scrub_uuid, sizeof(scrub_uuid));
	get_req.offset = 0;
	get_req.count = 4;
	get_req.selection = 0;		/* Current Value */

	rc = cxlmi_cmd_get_feature(ep, get_tunnel_info(), &get_req, get_rsp);
	if (rc || get_rsp->num_bytes != 4) {
		TEST_SKIP("set_feature", "failed to get current value");
		goto out;
	}
	cur = get_rsp->feature_data;

	memcpy(set_req->feature_id, scrub_uuid, sizeof(scrub_uuid));
	set_req->set_feature_flags = 0;	/* Full Data Transfer */
	set_req->offset = 0;
	set_req->version = sf_rsp->supported_feature_entries[i].set_feature_version;
	/* Scrub Cycle Change Request: Cycle Support Bits[7:0], if Capable */
	set_req->feature_data[0] = (cur[0] & 0x1) ? cur[1] : 0;
	/* Scrub Flags Bit[0]: Patrol Scrub Enable(d) */
	set_req->feature_data[1] = cur[3] & 0x1;

	rc = cxlmi_cmd_set_feature(ep, get_tunnel_info(), set_req, 2);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_feature", "not supported");
		goto out;
	}
	if (rc) {
		TEST_FAIL("set_feature", rc_str(rc));
		goto out;
	}

	TEST_PASS("set_feature");
	if (verbose)
		printf("           patrol scrub: cycle %u h, %s\n",
		       set_req->feature_data[0],
		       set_req->feature_data[1] ? "enabled" : "disabled");
out:
	free(set_req);
	free(get_rsp);
	free(sf_rsp);
}

/*
 * Maintenance Commands
 */

/* Class 00h Subclass 00h is the spec's No operation (Table 8-292) */
static void test_perform_maintenance(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_perform_maintenance_req req = {
		.maint_op_class = 0x00,
		.maint_op_subclass = 0x00,
	};
	int rc;

	rc = cxlmi_cmd_perform_maintenance(ep, get_tunnel_info(), &req, 0);
	if (is_unsupported(rc)) {
		TEST_SKIP("perform_maintenance", "not supported");
		return;
	}
	/* an operation the device does not support is Invalid Input */
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("perform_maintenance", "no operation not supported");
		return;
	}
	/* another background operation is running, possibly the kernel's */
	if (rc == CXLMI_RET_BUSY) {
		TEST_SKIP("perform_maintenance", "device busy");
		return;
	}
	if (rc) {
		TEST_FAIL("perform_maintenance", rc_str(rc));
		return;
	}

	TEST_PASS("perform_maintenance");
}

/*
 * PBR Component Commands
 */

static void test_identify_pbr_component(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_pbr_component_rsp rsp;
	int rc;

	memset(&rsp, 0, sizeof(rsp));
	rc = cxlmi_cmd_identify_pbr_component(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify_pbr_component", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("identify_pbr_component", rc_str(rc));
		return;
	}

	TEST_PASS("identify_pbr_component");
	if (verbose)
		printf("           pid: 0x%03x, primary FM pid: 0x%03x, secondary FM pid: 0x%03x\n",
		       rsp.pid, rsp.primary_fm_pid, rsp.secondary_fm_pid);
}

/*
 * Claim Ownership changes who owns the device, so only send what a device
 * must refuse: registering with a PID of FFFh "shall result in an Invalid
 * Input failure return code" (CXL r4.0 8.2.10.8.2).
 */
static void test_claim_ownership(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_claim_ownership_req req = {
		.operation = 0x00,	/* Register Primary FM and assign PID */
		.fm_pid = 0xfff,
		.assigned_pid = 0xfff,
	};
	struct cxlmi_cmd_claim_ownership_rsp rsp;
	int rc;

	rc = cxlmi_cmd_claim_ownership(ep, get_tunnel_info(), &req, &rsp);
	if (rc == CXLMI_RET_INPUT) {
		TEST_PASS("claim_ownership");
		return;
	}
	if (is_unsupported(rc)) {
		TEST_SKIP("claim_ownership", "not supported");
		return;
	}
	TEST_FAIL("claim_ownership", rc ? rc_str(rc) :
		  "a PID of FFFh was accepted");
}

static void test_read_cdat(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_read_cdat_req req = { .start_byte = 0, .num_bytes = 64 };
	struct cxlmi_cmd_identify_pbr_component_rsp id;
	struct cxlmi_cmd_read_cdat_rsp *rsp;
	bool pbr;
	int rc;

	/*
	 * Target PID is valid only for PBR switches (CXL r4.0 Table 8-306).
	 * On a PBR component, ask for the component's own PID; elsewhere the
	 * field is unused and stays 0.
	 */
	pbr = cxlmi_cmd_identify_pbr_component(ep, get_tunnel_info(), &id) == 0;
	if (pbr)
		req.target_pid = id.pid;

	rsp = calloc(1, sizeof(*rsp) + req.num_bytes);
	if (!rsp) {
		TEST_FAIL("read_cdat", "out of memory");
		return;
	}

	rc = cxlmi_cmd_read_cdat(ep, get_tunnel_info(), &req, rsp);
	if (rc == -EPROTO) {
		TEST_FAIL("read_cdat", "malformed reply");
		goto out;
	}
	if (is_unsupported(rc)) {
		TEST_SKIP("read_cdat", "not supported");
		goto out;
	}
	/*
	 * The spec does not say which Target PID names a PBR component itself,
	 * and a read-only test cannot assign one.
	 */
	if (pbr && rc == CXLMI_RET_INPUT) {
		TEST_SKIP("read_cdat", "no CDAT for the component's own PID");
		goto out;
	}
	if (rc) {
		TEST_FAIL("read_cdat", rc_str(rc));
		goto out;
	}
	if (rsp->num_bytes > req.num_bytes ||
	    rsp->num_bytes > rsp->total_cdat_size) {
		TEST_FAIL("read_cdat", "more bytes returned than asked or held");
		goto out;
	}

	TEST_PASS("read_cdat");
	if (verbose)
		printf("           total_cdat_size: %llu, num_bytes: %llu\n",
		       (unsigned long long)rsp->total_cdat_size,
		       (unsigned long long)rsp->num_bytes);
out:
	free(rsp);
}

static void test_get_mctp_event_interrupt_policy(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_mctp_event_interrupt_policy(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_mctp_event_interrupt_policy", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_mctp_event_interrupt_policy", rc_str(rc));
		return;
	}

	TEST_PASS("get_mctp_event_interrupt_policy");
	if (verbose)
		printf("           event_interrupt_settings: 0x%04x\n",
		       rsp.event_interrupt_settings);
}

static void test_set_mctp_event_interrupt_policy(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp get_rsp = {0};
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req set_req = {0};
	int rc;

	rc = cxlmi_cmd_get_mctp_event_interrupt_policy(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_mctp_event_interrupt_policy", "get not supported");
		return;
	}

	/* Set same policy (safe operation) */
	set_req.event_interrupt_settings = get_rsp.event_interrupt_settings;

	rc = cxlmi_cmd_set_mctp_event_interrupt_policy(ep, get_tunnel_info(),
						       &set_req, NULL);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_mctp_event_interrupt_policy", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_mctp_event_interrupt_policy", rc_str(rc));
		return;
	}

	TEST_PASS("set_mctp_event_interrupt_policy");
}

/*
 * Event Notification (0106h) is sent by a component, never to one: "Any
 * commands of this type received by a CXL component's MCTP-based CCI shall
 * be silently discarded" (CXL r4.0 Section 8.2.10.2.8), and it is
 * prohibited on the mailboxes (PMB, Table 8-215). So the test sends it to
 * the component's own MCTP-based CCI and passes when no reply comes
 * (-ETIMEDOUT); any reply, Success or a CXL return code, fails. On a
 * mailbox it is not sent. Through a tunnel it is not sent either: what the
 * tunnelling component answers for a command that gets no response is not
 * defined.
 */
static void test_event_notification(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_event_notification_req req = {0};
	int rc;

	if (cxlmi_endpoint_get_transport(ep) != CXLMI_TRANSPORT_MCTP) {
		TEST_SKIP("event_notification",
			  "prohibited on a mailbox, not sent");
		return;
	}
	if (get_tunnel_info()) {
		TEST_SKIP("event_notification",
			  "through a tunnel, the outcome is not defined");
		return;
	}

	/* No events: the content does not matter, it is to be discarded */
	req.event = 0;

	rc = cxlmi_cmd_event_notification(ep, NULL, &req);
	if (rc == -ETIMEDOUT) {
		TEST_PASS("event_notification");
		if (verbose)
			printf("           discarded: no reply\n");
		return;
	}
	if (rc >= 0) {
		char why[96];

		snprintf(why, sizeof(why), "answered (%s), not discarded",
			 rc ? rc_str(rc) : "Success");
		TEST_FAIL("event_notification", why);
		return;
	}

	TEST_FAIL("event_notification", rc_str(rc));
}

/*
 * Get GAM Buffer (0109h), which only a GAE takes: read only. Set GAM Buffer
 * needs host memory the GAE can write, and is left to cxl-test-gfam.
 */
static void test_get_gam_buffer(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_gam_buffer_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_get_gam_buffer(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gam_buffer", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gam_buffer", rc_str(rc));
		return;
	}

	TEST_PASS("get_gam_buffer");
	if (verbose)
		printf("           valid: %d, overflow: %d, address: 0x%" PRIx64
		       ", head index: %u\n",
		       !!(rsp.gam_buffer & CXLMI_GAM_BUFFER_VALID),
		       !!(rsp.gam_buffer & CXLMI_GAM_BUFFER_OVERFLOW),
		       (uint64_t)(rsp.gam_buffer & CXLMI_GAM_BUFFER_ADDR_MASK),
		       CXLMI_GAM_BUFFER_INDEX(rsp.gam_buffer));
}

static void test_get_log(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_supported_logs_rsp *gsl;
	struct cxlmi_cmd_get_log_req req = {0};
	uint8_t *log_data;
	int rc;

	gsl = calloc(1, sizeof(*gsl) + 16 * sizeof(gsl->entries[0]));
	if (!gsl) {
		TEST_FAIL("get_log", "allocation failed");
		return;
	}

	rc = cxlmi_cmd_get_supported_logs(ep, get_tunnel_info(), gsl, 16);
	if (is_unsupported(rc) || gsl->num_supported_log_entries == 0) {
		TEST_SKIP("get_log", "no logs available");
		free(gsl);
		return;
	}

	/* Try to read first available log */
	log_data = calloc(1, gsl->entries[0].log_size);
	if (!log_data) {
		TEST_FAIL("get_log", "allocation failed");
		free(gsl);
		return;
	}

	memcpy(req.uuid, gsl->entries[0].uuid, 16);
	req.offset = 0;
	req.length = gsl->entries[0].log_size;

	rc = cxlmi_cmd_get_log(ep, get_tunnel_info(), &req, log_data);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_log", "not supported");
		free(log_data);
		free(gsl);
		return;
	}
	if (rc) {
		TEST_FAIL("get_log", rc_str(rc));
		free(log_data);
		free(gsl);
		return;
	}

	TEST_PASS("get_log");
	if (verbose) {
		printf("           log_uuid: "
		       "%02x%02x%02x%02x-%02x%02x-%02x%02x-"
		       "%02x%02x-%02x%02x%02x%02x%02x%02x\n",
		       req.uuid[0], req.uuid[1], req.uuid[2], req.uuid[3],
		       req.uuid[4], req.uuid[5], req.uuid[6], req.uuid[7],
		       req.uuid[8], req.uuid[9], req.uuid[10], req.uuid[11],
		       req.uuid[12], req.uuid[13], req.uuid[14], req.uuid[15]);
		printf("           log_size: %u bytes\n", req.length);
	}
	free(log_data);
	free(gsl);
}

static void run_tests(struct cxlmi_endpoint *ep)
{
	printf("\n[Generic Command Set]\n");

	/* Device Info and Status */
	test_identify(ep);
	test_bg_op_status(ep);
	test_get_response_msg_limit(ep);
	test_set_response_msg_limit(ep);
	test_request_bg_op_abort(ep);

	/* Timestamp */
	test_get_timestamp(ep);
	test_set_timestamp(ep);

	/* Events */
	test_get_event_records(ep);
	test_clear_event_records(ep);
	test_get_event_interrupt_policy(ep);
	test_set_event_interrupt_policy(ep);
	test_get_mctp_event_interrupt_policy(ep);
	test_set_mctp_event_interrupt_policy(ep);
	test_event_notification(ep);
	test_get_gam_buffer(ep);

	/* Firmware */
	test_get_fw_info(ep);
	test_transfer_fw(ep);
	test_activate_fw(ep);

	/* Logs */
	test_get_supported_logs(ep);
	test_get_supported_logs_sublist(ep);
	test_get_log(ep);
	test_get_log_cel(ep);
	test_get_log_capabilities(ep);
	test_clear_log(ep);
	test_populate_log(ep);

	/* Features */
	test_get_supported_features(ep);
	test_get_feature(ep);
	test_set_feature(ep);

	/* Maintenance */
	test_perform_maintenance(ep);

	/* PBR Components */
	test_identify_pbr_component(ep);
	test_claim_ownership(ep);
	test_read_cdat(ep);
}

static void usage(const char *progname)
{
	fprintf(stderr, "Usage: %s [options] <target>\n", progname);
	print_target_usage();
	print_tunnel_usage();
	fprintf(stderr, "\nGeneral Options:\n");
	fprintf(stderr, "  -v, --verbose         Show detailed response data\n");
	fprintf(stderr, "  -h, --help            Show this help\n");
	fprintf(stderr, "\nExamples:\n");
	fprintf(stderr, "  %s mctp:50              Direct to device at MCTP addr 50\n", progname);
	fprintf(stderr, "  %s -p 2 mctp:50         Via switch port 2 to Type3 device\n", progname);
	fprintf(stderr, "  %s -p 2 -l 0 mctp:50     Via switch port 2 to MLD LD0 (two hops)\n", progname);
}

int main(int argc, char **argv)
{
	struct cxlmi_ctx *ctx;
	struct cxlmi_endpoint *ep;
	const char *target = NULL;
	int rc = 1;
	int argidx;

	for (argidx = 1; argidx < argc; argidx++) {
		int consumed;

		if (strcmp(argv[argidx], "-h") == 0 ||
		    strcmp(argv[argidx], "--help") == 0) {
			usage(argv[0]);
			return 0;
		}
		if (strcmp(argv[argidx], "-v") == 0 ||
		    strcmp(argv[argidx], "--verbose") == 0) {
			verbose = true;
			continue;
		}
		consumed = parse_tunnel_arg(argc, argv, argidx);
		if (consumed) {
			argidx += consumed - 1;
			continue;
		}
		if (argv[argidx][0] == '-') {
			fprintf(stderr, "Unknown option: %s\n", argv[argidx]);
			usage(argv[0]);
			return 1;
		}
		target = argv[argidx];
	}

	if (!target) {
		usage(argv[0]);
		return 1;
	}

	printf("========================================\n");
	printf("  libcxlmi Generic Command Set Tests\n");
	printf("========================================\n");
	printf("Target: %s\n", target);
	print_tunnel_config();

	ctx = cxlmi_new_ctx(stdout, LOG_WARNING);
	if (!ctx) {
		fprintf(stderr, "Failed to create context\n");
		return 1;
	}

	ep = open_endpoint(ctx, target);
	if (!ep) {
		fprintf(stderr, "Failed to open endpoint: %s\n", target);
		cxlmi_free_ctx(ctx);
		return 1;
	}

	run_tests(ep);

	TEST_PRINT_RESULTS();
	rc = TEST_EXIT_CODE();
	cxlmi_close(ep);
	cxlmi_free_ctx(ctx);
	return rc;
}
