// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * CXL Memory Device Command Set unit tests for libcxlmi
 *
 * Tests memdev commands (CXL r4.0 Section 8.2.10.9) against a CXL device.
 * Supports tunneling through a CXL switch with -p <port> option.
 */

#include "test-common.h"

/*
 * The room given for a list the request cannot limit: the caller's to
 * choose, and no limit of the library or of the specification
 */
#define MAX_POISON_RECORDS 256
#define MAX_SCAN_MEDIA_RECORDS 256

TEST_DECLARE_COUNTERS;
TEST_DECLARE_TUNNEL_CONFIG;

/*
 * Identify and Capacity Commands
 */

static void test_identify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_identify_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_identify(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("identify", rc_str(rc));
		return;
	}

	/* Basic sanity checks */
	if (rsp.total_capacity == 0) {
		TEST_FAIL("identify", "zero total capacity");
		return;
	}

	TEST_PASS("identify");
	if (verbose) {
		printf("           total_capacity: %" PRIu64 " MB\n",
		       rsp.total_capacity * 256);
		printf("           volatile_capacity: %" PRIu64 " MB\n",
		       rsp.volatile_capacity * 256);
		printf("           persistent_capacity: %" PRIu64 " MB\n",
		       rsp.persistent_capacity * 256);
		printf("           lsa_size: %u bytes\n", rsp.lsa_size);
		printf("           inject_poison_limit: %u\n", rsp.inject_poison_limit);
	}
}

static void test_get_partition_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_partition_info_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_partition_info(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_partition_info", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_partition_info", rc_str(rc));
		return;
	}

	TEST_PASS("get_partition_info");
	if (verbose) {
		printf("           active_vmem: %" PRIu64 " MB\n",
		       rsp.active_vmem * 256);
		printf("           active_pmem: %" PRIu64 " MB\n",
		       rsp.active_pmem * 256);
		printf("           next_vmem: %" PRIu64 " MB\n",
		       rsp.next_vmem * 256);
		printf("           next_pmem: %" PRIu64 " MB\n",
		       rsp.next_pmem * 256);
	}
}

/*
 * Label Storage Area Commands
 */

static void test_get_lsa(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_identify_rsp id = {0};
	struct cxlmi_cmd_memdev_get_lsa_req req = {0};
	uint8_t *lsa_data;
	size_t lsa_size;
	int rc;

	/* First get LSA size from identify */
	rc = cxlmi_cmd_memdev_identify(ep, get_tunnel_info(), &id);
	if (rc) {
		TEST_SKIP("get_lsa", "failed to get LSA size");
		return;
	}

	lsa_size = id.lsa_size;
	if (lsa_size == 0) {
		TEST_SKIP("get_lsa", "no LSA available");
		return;
	}

	/* Read first 256 bytes or full LSA if smaller */
	if (lsa_size > 256)
		lsa_size = 256;

	lsa_data = calloc(1, lsa_size);
	if (!lsa_data) {
		TEST_FAIL("get_lsa", "allocation failed");
		return;
	}

	req.offset = 0;
	req.length = lsa_size;

	rc = cxlmi_cmd_memdev_get_lsa(ep, get_tunnel_info(), &req, lsa_data);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_lsa", "not supported");
		free(lsa_data);
		return;
	}
	if (rc) {
		TEST_FAIL("get_lsa", rc_str(rc));
		free(lsa_data);
		return;
	}

	TEST_PASS("get_lsa");
	if (verbose) {
		printf("           total_lsa_size: %u\n", id.lsa_size);
		printf("           read_offset: %u\n", req.offset);
		printf("           read_length: %zu\n", lsa_size);
	}
	free(lsa_data);
}

/*
 * Health and Alert Commands
 */

static void test_get_health_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_health_info_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_health_info(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_health_info", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_health_info", rc_str(rc));
		return;
	}

	TEST_PASS("get_health_info");
	if (verbose) {
		printf("           health_status: 0x%02x\n", rsp.health_status);
		printf("           media_status: 0x%02x\n", rsp.media_status);
		printf("           additional_status: 0x%02x\n", rsp.additional_status);
		printf("           life_used: %u%%\n", rsp.life_used);
		printf("           device_temperature: %d C\n", rsp.device_temperature);
		printf("           dirty_shutdown_count: %u\n", rsp.dirty_shutdown_count);
		printf("           corrected_volatile_error_count: %u\n",
		       rsp.corrected_volatile_error_count);
		printf("           corrected_persistent_error_count: %u\n",
		       rsp.corrected_persistent_error_count);
	}
}

static void test_get_alert_config(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_alert_config_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_alert_config(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_alert_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_alert_config", rc_str(rc));
		return;
	}

	TEST_PASS("get_alert_config");
	if (verbose) {
		printf("           valid_alerts: 0x%02x\n", rsp.valid_alerts);
		printf("           programmable_alerts: 0x%02x\n", rsp.programmable_alerts);
		printf("           life_used_critical_threshold: %u%%\n",
		       rsp.life_used_critical_alert_threshold);
		printf("           life_used_warning_threshold: %u%%\n",
		       rsp.life_used_programmable_warning_threshold);
		printf("           over_temp_critical_threshold: %d C\n",
		       rsp.device_over_temperature_critical_alert_threshold);
		printf("           under_temp_critical_threshold: %d C\n",
		       rsp.device_under_temperature_critical_alert_threshold);
	}
}

static void test_set_alert_config(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_alert_config_rsp get_rsp = {0};
	struct cxlmi_cmd_memdev_set_alert_config_req set_req = {0};
	int rc;

	/* Get current config */
	rc = cxlmi_cmd_memdev_get_alert_config(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_alert_config", "get not supported");
		return;
	}

	/* Set same warning thresholds (safe operation) */
	set_req.life_used_programmable_warning_threshold =
		get_rsp.life_used_programmable_warning_threshold;
	set_req.device_over_temperature_programmable_warning_threshold =
		get_rsp.device_over_temperature_programmable_warning_threshold;
	set_req.device_under_temperature_programmable_warning_threshold =
		get_rsp.device_under_temperature_programmable_warning_threshold;
	set_req.corrected_volatile_mem_error_programmable_warning_threshold =
		get_rsp.corrected_volatile_mem_error_programmable_warning_threshold;
	set_req.corrected_persistent_mem_error_programmable_warning_threshold =
		get_rsp.corrected_persistent_mem_error_programmable_warning_threshold;

	rc = cxlmi_cmd_memdev_set_alert_config(ep, get_tunnel_info(), &set_req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_alert_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_alert_config", rc_str(rc));
		return;
	}

	TEST_PASS("set_alert_config");
}

static void test_get_shutdown_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_shutdown_state_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_shutdown_state(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_shutdown_state", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_shutdown_state", rc_str(rc));
		return;
	}

	TEST_PASS("get_shutdown_state");
	if (verbose)
		printf("           state: 0x%02x\n", rsp.state);
}

/*
 * Poison Commands
 */

static void test_get_poison_list(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_poison_list_req req = {0};
	struct cxlmi_cmd_memdev_get_poison_list_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     MAX_POISON_RECORDS * sizeof(rsp->records[0]));
	if (!rsp) {
		TEST_FAIL("get_poison_list", "allocation failed");
		return;
	}

	req.get_poison_list_phy_addr = 0;
	req.get_poison_list_phy_addr_len = 0x10000 / CXLMI_MEDIA_LEN_UNIT; /* 64 KiB */

	rc = cxlmi_cmd_memdev_get_poison_list(ep, get_tunnel_info(), &req, rsp,
					      MAX_POISON_RECORDS);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_poison_list", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_poison_list", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_poison_list");
	if (verbose) {
		printf("           poison_list_flags: 0x%02x\n",
		       rsp->poison_list_flags);
		printf("           media_error_record_count: %u\n",
		       rsp->media_error_record_count);
	}
	free(rsp);
}

static void test_inject_clear_poison(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_identify_rsp id = {0};
	struct cxlmi_cmd_memdev_inject_poison_req inject = {0};
	struct cxlmi_cmd_memdev_clear_poison_req clear = {0};
	int rc;

	/* Check if poison injection is supported */
	rc = cxlmi_cmd_memdev_identify(ep, get_tunnel_info(), &id);
	if (rc) {
		TEST_SKIP("inject_poison", "failed to check caps");
		return;
	}

	if (id.inject_poison_limit == 0) {
		TEST_SKIP("inject_poison", "poison injection not supported");
		return;
	}

	/* Inject poison at a test address */
	inject.inject_poison_phy_addr = 0x1000;
	rc = cxlmi_cmd_memdev_inject_poison(ep, get_tunnel_info(), &inject);
	if (is_unsupported(rc)) {
		TEST_SKIP("inject_poison", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("inject_poison", rc_str(rc));
		return;
	}

	/* Clear the poison */
	clear.clear_poison_phy_addr = 0x1000;
	memset(clear.clear_poison_write_data, 0, 64);

	rc = cxlmi_cmd_memdev_clear_poison(ep, get_tunnel_info(), &clear);
	if (rc) {
		TEST_FAIL("clear_poison", rc_str(rc));
		return;
	}

	TEST_PASS("inject_poison");
	TEST_PASS("clear_poison");
}

/*
 * Media Scan Commands
 */

static void test_get_scan_media_caps(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req req = {0};
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp rsp = {0};
	int rc;

	req.get_scan_media_capabilities_start_physaddr = 0;
	req.get_scan_media_capabilities_physaddr_length = 0x10000 / CXLMI_MEDIA_LEN_UNIT; /* 64 KiB */

	rc = cxlmi_cmd_memdev_get_scan_media_capabilities(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_scan_media_caps", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_scan_media_caps", rc_str(rc));
		return;
	}

	TEST_PASS("get_scan_media_caps");
	if (verbose)
		printf("           estimated_scan_media_time: %u ms\n",
		       rsp.estimated_scan_media_time);
}

/*
 * QoS Commands
 */

static void test_get_sld_qos_control(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_sld_qos_control_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_sld_qos_control(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_sld_qos_control", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_sld_qos_control", rc_str(rc));
		return;
	}

	TEST_PASS("get_sld_qos_control");
	if (verbose) {
		printf("           qos_telemetry_control: 0x%02x\n",
		       rsp.qos_telemetry_control);
		printf("           egress_moderate_percentage: %u%%\n",
		       rsp.egress_moderate_percentage);
		printf("           egress_severe_percentage: %u%%\n",
		       rsp.egress_severe_percentage);
		printf("           backpressure_sample_interval: %u\n",
		       rsp.backpressure_sample_interval);
	}
}

static void test_set_sld_qos_control(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_sld_qos_control_rsp get_rsp = {0};
	struct cxlmi_cmd_memdev_set_sld_qos_control_req set_req = {0};
	int rc;

	/* Get current config */
	rc = cxlmi_cmd_memdev_get_sld_qos_control(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_sld_qos_control", "get not supported");
		return;
	}

	/* Set same config (safe operation) */
	set_req.qos_telemetry_control = get_rsp.qos_telemetry_control;
	set_req.egress_moderate_percentage = get_rsp.egress_moderate_percentage;
	set_req.egress_severe_percentage = get_rsp.egress_severe_percentage;
	set_req.backpressure_sample_interval = get_rsp.backpressure_sample_interval;

	rc = cxlmi_cmd_memdev_set_sld_qos_control(ep, get_tunnel_info(), &set_req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_sld_qos_control", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_sld_qos_control", rc_str(rc));
		return;
	}

	TEST_PASS("set_sld_qos_control");
}

static void test_get_sld_qos_status(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_sld_qos_status_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_sld_qos_status(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_sld_qos_status", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_sld_qos_status", rc_str(rc));
		return;
	}

	TEST_PASS("get_sld_qos_status");
	if (verbose)
		printf("           backpressure_avg_percentage: %u%%\n",
		       rsp.backpressure_avg_percentage);
}

/*
 * Security Commands
 */

static void test_get_security_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_security_state_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_security_state(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_security_state", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_security_state", rc_str(rc));
		return;
	}

	TEST_PASS("get_security_state");
	if (verbose)
		printf("           security_state: 0x%08x\n", rsp.security_state);
}

/*
 * Dynamic Capacity Commands
 */

static void test_get_dc_config(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_dc_config_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_config_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp));
	if (!rsp) {
		TEST_FAIL("get_dc_config", "allocation failed");
		return;
	}

	req.region_cnt = 8;
	req.start_region_id = 0;

	rc = cxlmi_cmd_memdev_get_dc_config(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_dc_config", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_dc_config", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_dc_config");
	if (verbose) {
		printf("           num_regions: %u\n", rsp->num_regions);
		printf("           regions_returned: %u\n", rsp->regions_returned);
		printf("           num_extents_supported: %u\n", rsp->num_extents_supported);
		printf("           num_extents_available: %u\n", rsp->num_extents_available);
		printf("           num_tags_supported: %u\n", rsp->num_tags_supported);
		printf("           num_tags_available: %u\n", rsp->num_tags_available);
	}
	free(rsp);
}

static void test_get_dc_extent_list(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 8 * sizeof(rsp->extents[0]));
	if (!rsp) {
		TEST_FAIL("get_dc_extent_list", "allocation failed");
		return;
	}

	req.extent_count = 8;
	req.start_extent_index = 0;

	rc = cxlmi_cmd_memdev_get_dc_extent_list(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_dc_extent_list", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_dc_extent_list", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_dc_extent_list");
	if (verbose) {
		printf("           num_extents_returned: %u\n",
		       rsp->num_extents_returned);
		printf("           total_num_extents: %u\n",
		       rsp->total_num_extents);
		printf("           generation_num: %u\n",
		       rsp->generation_num);
	}
	free(rsp);
}

/*
 * Destructive Commands
 */

static void test_set_partition_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_partition_info_rsp get_rsp = {0};
	struct cxlmi_cmd_memdev_set_partition_info_req req = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_partition_info(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_partition_info", "get not supported");
		return;
	}

	/* Set same volatile capacity (safe operation) */
	req.volatile_capacity = get_rsp.active_vmem;
	req.flags = 0;

	rc = cxlmi_cmd_memdev_set_partition_info(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_partition_info", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_partition_info", rc_str(rc));
		return;
	}

	TEST_PASS("set_partition_info");
}

static void test_set_lsa(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_identify_rsp id = {0};
	struct cxlmi_cmd_memdev_get_lsa_req get_req = {0};
	struct cxlmi_cmd_memdev_set_lsa_req *set_req;
	uint8_t *lsa_data;
	size_t lsa_size;
	int rc;

	/* First get LSA size from identify */
	rc = cxlmi_cmd_memdev_identify(ep, get_tunnel_info(), &id);
	if (rc) {
		TEST_SKIP("set_lsa", "failed to get LSA size");
		return;
	}

	lsa_size = id.lsa_size;
	if (lsa_size == 0) {
		TEST_SKIP("set_lsa", "no LSA available");
		return;
	}

	/* Read first 256 bytes or full LSA if smaller */
	if (lsa_size > 256)
		lsa_size = 256;

	lsa_data = calloc(1, lsa_size);
	if (!lsa_data) {
		TEST_FAIL("set_lsa", "allocation failed");
		return;
	}

	get_req.offset = 0;
	get_req.length = lsa_size;

	rc = cxlmi_cmd_memdev_get_lsa(ep, get_tunnel_info(), &get_req, lsa_data);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_lsa", "get not supported");
		free(lsa_data);
		return;
	}
	if (rc) {
		TEST_SKIP("set_lsa", "failed to read LSA");
		free(lsa_data);
		return;
	}

	/* Write back the same data (safe operation) */
	set_req = calloc(1, sizeof(*set_req) + lsa_size);
	if (!set_req) {
		TEST_FAIL("set_lsa", "allocation failed");
		free(lsa_data);
		return;
	}

	set_req->offset = 0;
	memcpy(set_req->data, lsa_data, lsa_size);

	rc = cxlmi_cmd_memdev_set_lsa(ep, get_tunnel_info(), set_req, lsa_size);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_lsa", "not supported");
		free(set_req);
		free(lsa_data);
		return;
	}
	if (rc) {
		TEST_FAIL("set_lsa", rc_str(rc));
		free(set_req);
		free(lsa_data);
		return;
	}

	TEST_PASS("set_lsa");
	free(set_req);
	free(lsa_data);
}

static void test_set_shutdown_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_shutdown_state_rsp get_rsp = {0};
	struct cxlmi_cmd_memdev_set_shutdown_state_req req = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_shutdown_state(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_shutdown_state", "get not supported");
		return;
	}

	/* Set same state (safe operation) */
	req.state = get_rsp.state;

	rc = cxlmi_cmd_memdev_set_shutdown_state(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_shutdown_state", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_shutdown_state", rc_str(rc));
		return;
	}

	TEST_PASS("set_shutdown_state");
}

static void test_scan_media(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_scan_media_req req = {0};
	int retries = 3;
	int rc;

	req.scan_media_physaddr = 0;
	req.scan_media_physaddr_length = 0x10000 / CXLMI_MEDIA_LEN_UNIT; /* 64 KiB */
	req.scan_media_flags = 0;

	do {
		rc = cxlmi_cmd_memdev_scan_media(ep, get_tunnel_info(), &req);
		if (rc == CXLMI_RET_BUSY) {
			if (!wait_for_bg_done(ep, get_tunnel_info(), 5000))
				usleep(500000);
			retries--;
			continue;
		}
		break;
	} while (retries > 0);

	if (is_unsupported(rc)) {
		TEST_SKIP("scan_media", "not supported");
		return;
	}
	if (rc == CXLMI_RET_BUSY) {
		TEST_SKIP("scan_media", "device busy timeout");
		return;
	}
	if (is_bg_success(rc)) {
		TEST_PASS("scan_media");
		return;
	}
	TEST_FAIL("scan_media", rc_str(rc));
}

static void test_get_scan_media_results(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     MAX_SCAN_MEDIA_RECORDS * sizeof(rsp->records[0]));
	if (!rsp) {
		TEST_FAIL("get_scan_media_results", "allocation failed");
		return;
	}

	rc = cxlmi_cmd_memdev_get_scan_media_results(ep, get_tunnel_info(), rsp,
						     MAX_SCAN_MEDIA_RECORDS);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_scan_media_results", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_scan_media_results", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_scan_media_results");
	if (verbose) {
		printf("           scan_media_flags: 0x%02x\n",
		       rsp->scan_media_flags);
		printf("           media_error_record_count: %u\n",
		       rsp->media_error_record_count);
	}
	free(rsp);
}

static void test_sanitize(struct cxlmi_endpoint *ep)
{
	int retries = 3;
	int rc;

	do {
		rc = cxlmi_cmd_memdev_sanitize(ep, get_tunnel_info());
		if (rc == CXLMI_RET_BUSY) {
			if (!wait_for_bg_done(ep, get_tunnel_info(), 5000))
				usleep(500000);
			retries--;
			continue;
		}
		break;
	} while (retries > 0);

	if (is_unsupported(rc)) {
		TEST_SKIP("sanitize", "not supported");
		return;
	}
	if (rc == CXLMI_RET_BUSY) {
		TEST_SKIP("sanitize", "device busy timeout");
		return;
	}
	if (is_bg_success(rc)) {
		TEST_PASS("sanitize");
		return;
	}
	TEST_FAIL("sanitize", rc_str(rc));
}

static void test_secure_erase(struct cxlmi_endpoint *ep)
{
	int retries = 3;
	int rc;

	do {
		rc = cxlmi_cmd_memdev_secure_erase(ep, get_tunnel_info());
		if (rc == CXLMI_RET_BUSY) {
			if (!wait_for_bg_done(ep, get_tunnel_info(), 5000))
				usleep(500000);
			retries--;
			continue;
		}
		break;
	} while (retries > 0);

	if (is_unsupported(rc)) {
		TEST_SKIP("secure_erase", "not supported");
		return;
	}
	if (rc == CXLMI_RET_BUSY) {
		TEST_SKIP("secure_erase", "device busy timeout");
		return;
	}
	if (is_bg_success(rc)) {
		TEST_PASS("secure_erase");
		return;
	}
	TEST_FAIL("secure_erase", rc_str(rc));
}

static void test_media_operations_discovery(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req req = {0};
	struct cxlmi_cmd_memdev_media_operations_discovery_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->entry[0]));
	if (!rsp) {
		TEST_FAIL("media_operations_discovery", "allocation failed");
		return;
	}

	req.media_operation_class = CXLMI_MEDIA_OP_CLASS_GENERAL;
	req.media_operation_subclass = CXLMI_MEDIA_OP_SUBCLASS_DISCOVERY;
	req.dpa_range_count = 0;
	req.discovery_osa.start_index = 0;
	req.discovery_osa.num_ops = 16;

	rc = cxlmi_cmd_memdev_media_operations_discovery(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("media_operations_discovery", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("media_operations_discovery", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("media_operations_discovery");
	if (verbose) {
		printf("           dpa_range_granularity: %" PRIu64 "\n",
		       rsp->dpa_range_granularity);
		printf("           total_supported_ops: %u\n",
		       rsp->total_supported_ops);
		printf("           num_supported_ops: %u\n",
		       rsp->num_supported_ops);
	}
	free(rsp);
}

static void test_media_operations_sanitize(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req;
	int retries = 3;
	int rc;

	req = calloc(1, sizeof(*req) + sizeof(req->dpa_range_list[0]));
	if (!req) {
		TEST_FAIL("media_operations_sanitize", "allocation failed");
		return;
	}

	req->media_operation_class = CXLMI_MEDIA_OP_CLASS_SANITIZE;
	req->media_operation_subclass = CXLMI_MEDIA_OP_SUBCLASS_SANITIZE;
	req->dpa_range_count = 1;
	req->dpa_range_list[0].starting_dpa = 0;
	req->dpa_range_list[0].length = 0x10000;

	do {
		rc = cxlmi_cmd_memdev_media_operations_sanitize(ep, get_tunnel_info(), req);
		if (rc == CXLMI_RET_BUSY) {
			if (!wait_for_bg_done(ep, get_tunnel_info(), 5000))
				usleep(500000);
			retries--;
			continue;
		}
		break;
	} while (retries > 0);

	if (is_unsupported(rc)) {
		TEST_SKIP("media_operations_sanitize", "not supported");
		free(req);
		return;
	}
	if (rc == CXLMI_RET_BUSY) {
		TEST_SKIP("media_operations_sanitize", "device busy timeout");
		free(req);
		return;
	}
	if (is_bg_success(rc)) {
		TEST_PASS("media_operations_sanitize");
		free(req);
		return;
	}
	TEST_FAIL("media_operations_sanitize", rc_str(rc));
	free(req);
}

static void test_freeze_security_state(struct cxlmi_endpoint *ep)
{
	int rc;

	rc = cxlmi_cmd_memdev_freeze_security_state(ep, get_tunnel_info());
	if (is_unsupported(rc)) {
		TEST_SKIP("freeze_security_state", "not supported");
		return;
	}
	if (rc == CXLMI_RET_SECURITY) {
		TEST_SKIP("freeze_security_state", "invalid security state");
		return;
	}
	if (rc) {
		TEST_FAIL("freeze_security_state", rc_str(rc));
		return;
	}

	TEST_PASS("freeze_security_state");
}

static void test_add_dc_response(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_add_dc_response_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (!req) {
		TEST_FAIL("add_dc_response", "allocation failed");
		return;
	}

	req->updated_extent_list_size = 0;
	req->flags = 0;

	rc = cxlmi_cmd_memdev_add_dc_response(ep, get_tunnel_info(), req);
	if (is_unsupported(rc)) {
		TEST_SKIP("add_dc_response", "not supported");
		free(req);
		return;
	}
	if (rc) {
		TEST_FAIL("add_dc_response", rc_str(rc));
		free(req);
		return;
	}

	TEST_PASS("add_dc_response");
	free(req);
}

/*
 * Release the first extent the device lists: the Updated Extent List Size
 * "Shall be > 0" (CXL r4.0 Table 8-352), and an extent the device did not
 * add is refused.
 */
static void test_release_dc(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req list_req = {0};
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *list;
	struct cxlmi_cmd_memdev_release_dc_req *req;
	int rc;

	list = calloc(1, sizeof(*list) + sizeof(list->extents[0]));
	req = calloc(1, sizeof(*req) + sizeof(req->extents[0]));
	if (!list || !req) {
		TEST_FAIL("release_dc", "allocation failed");
		free(list);
		free(req);
		return;
	}

	list_req.extent_count = 1;
	rc = cxlmi_cmd_memdev_get_dc_extent_list(ep, get_tunnel_info(),
						 &list_req, list);
	if (is_unsupported(rc)) {
		TEST_SKIP("release_dc", "get_dc_extent_list not supported");
		free(list);
		free(req);
		return;
	}
	if (rc || list->num_extents_returned == 0) {
		TEST_SKIP("release_dc", rc ? rc_str(rc) : "no extent to release");
		free(list);
		free(req);
		return;
	}

	req->updated_extent_list_size = 1;
	req->flags = 0;
	req->extents[0].start_dpa = list->extents[0].start_dpa;
	req->extents[0].len = list->extents[0].len;
	free(list);

	rc = cxlmi_cmd_memdev_release_dc(ep, get_tunnel_info(), req);
	if (is_unsupported(rc)) {
		TEST_SKIP("release_dc", "not supported");
		free(req);
		return;
	}
	if (rc) {
		TEST_FAIL("release_dc", rc_str(rc));
		free(req);
		return;
	}

	TEST_PASS("release_dc");
	free(req);
}

static void test_set_passphrase(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_set_passphrase_req req = {0};
	int rc;

	/* Try to set the master passphrase with null values - typically requires existing passphrase */
	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_MASTER;

	rc = cxlmi_cmd_memdev_set_passphrase(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_passphrase", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_passphrase", rc_str(rc));
		return;
	}

	TEST_PASS("set_passphrase");
}

static void test_disable_passphrase(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_disable_passphrase_req req = {0};
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_MASTER;

	rc = cxlmi_cmd_memdev_disable_passphrase(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("disable_passphrase", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("disable_passphrase", rc_str(rc));
		return;
	}

	TEST_PASS("disable_passphrase");
}

static void test_unlock(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_unlock_req req = {0};
	int rc;

	/* Try unlock with null passphrase */
	rc = cxlmi_cmd_memdev_unlock(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("unlock", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("unlock", rc_str(rc));
		return;
	}

	TEST_PASS("unlock");
}

static void test_passphrase_secure_erase(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_passphrase_secure_erase_req req = {0};
	int rc;

	req.passphrase_type = CXLMI_PASSPHRASE_TYPE_MASTER;

	rc = cxlmi_cmd_memdev_passphrase_secure_erase(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("passphrase_secure_erase", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("passphrase_secure_erase", rc_str(rc));
		return;
	}

	TEST_PASS("passphrase_secure_erase");
}

static void test_security_send(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_security_send_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (!req) {
		TEST_FAIL("security_send", "allocation failed");
		return;
	}

	req->security_protocol = 0;
	req->sp_specific = 0;

	rc = cxlmi_cmd_memdev_security_send(ep, get_tunnel_info(), req, 0);
	if (is_unsupported(rc)) {
		TEST_SKIP("security_send", "not supported");
		free(req);
		return;
	}
	if (rc) {
		TEST_FAIL("security_send", rc_str(rc));
		free(req);
		return;
	}

	TEST_PASS("security_send");
	free(req);
}

static void test_security_receive(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_security_receive_req req = {0};
	/*
	 * One byte under 256, the smallest mailbox payload the Linux driver
	 * accepts (drivers/cxl/pci.c; CXL r4.0 Table 8-204 defers the
	 * Payload Size to the PCIe MMB): the library asks for one byte more
	 * than the buffer, and the mailbox ioctl fails with EINVAL above the
	 * payload size.
	 */
	uint8_t rsp_buf[255] = {0};
	size_t size = sizeof(rsp_buf);
	int rc;

	/* Security Protocol 00h: the security protocols supported */
	req.security_protocol = 0;
	req.sp_specific = 0;

	rc = cxlmi_cmd_memdev_security_receive(ep, get_tunnel_info(), &req,
					       rsp_buf, &size);
	if (rc == -EOVERFLOW) {
		TEST_FAIL("security_receive", "reply longer than the buffer");
		return;
	}
	if (rc == -EPROTO) {
		TEST_FAIL("security_receive", "malformed reply");
		return;
	}
	if (rc == -EPERM) {
		TEST_SKIP("security_receive",
			  "refused by the kernel (raw_allow_all not set)");
		return;
	}
	if (rc == -EINVAL) {
		TEST_SKIP("security_receive",
			  "buffer not under the mailbox payload size");
		return;
	}
	if (is_unsupported(rc)) {
		TEST_SKIP("security_receive", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("security_receive", rc_str(rc));
		return;
	}
	if (size > sizeof(rsp_buf)) {
		TEST_FAIL("security_receive", "reply longer than the buffer");
		return;
	}

	TEST_PASS("security_receive");
}

/*
 * GFD Component Management Commands (49h), read only: what a GFD
 * (Component Type 04h) answers instead of the memory device commands.
 * Reached through the -P PID of a GFD claimed by the FM, as it is
 * Unsupported until then (CXL r4.0 Section 7.7.12.2).
 */

static void test_identify_gfd(struct cxlmi_endpoint *ep,
			      struct cxlmi_cmd_memdev_identify_gfd_rsp *rsp)
{
	int rc;

	memset(rsp, 0, sizeof(*rsp));
	rc = cxlmi_cmd_memdev_identify_gfd(ep, get_tunnel_info(), rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify_gfd", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("identify_gfd", rc_str(rc));
		return;
	}
	if (rsp->num_dmps < 1 || rsp->num_dmps > 4 ||
	    rsp->num_dc_regions < 1 || rsp->num_dc_regions > 8) {
		TEST_FAIL("identify_gfd", "DMP or DC Region count out of range");
		return;
	}

	TEST_PASS("identify_gfd");
	if (verbose) {
		printf("           num_dmps: %u\n", rsp->num_dmps);
		printf("           num_dc_regions: %u\n", rsp->num_dc_regions);
		printf("           num_grp_ids: %u\n", rsp->num_grp_ids);
		printf("           add_capacity_policies: 0x%x\n",
		       rsp->add_capacity_policies);
		printf("           release_capacity_policies: 0x%x\n",
		       rsp->release_capacity_policies);
		printf("           total_dynamic_capacity: 0x%llx\n",
		       (unsigned long long)rsp->total_dynamic_capacity);
	}
}

static void test_get_gfd_status(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_status_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_memdev_get_gfd_status(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_status", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_status", rc_str(rc));
		return;
	}

	TEST_PASS("get_gfd_status");
	if (verbose) {
		printf("           status: 0x%x\n", rsp.status);
		printf("           link_mode: %u\n", rsp.link_mode);
		printf("           ltssm_state: %u\n", rsp.ltssm_state);
	}
}

/* as many regions as Identify GFD reports */
static void test_get_gfd_dc_region_config(struct cxlmi_endpoint *ep,
		const struct cxlmi_cmd_memdev_identify_gfd_rsp *id)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp rsp;
	int rc;

	req.region_cnt = id->num_dc_regions;
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(ep, get_tunnel_info(),
						       &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_dc_region_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_dc_region_config", rc_str(rc));
		return;
	}

	TEST_PASS("get_gfd_dc_region_config");
	if (verbose) {
		printf("           num_regions: %u\n", rsp.num_regions);
		printf("           regions_returned: %u\n",
		       rsp.regions_returned);
		printf("           num_extents_available: %u\n",
		       rsp.num_extents_available);
		printf("           num_tags_available: %u\n",
		       rsp.num_tags_available);
	}
}

/*
 * As many DMPs as Identify GFD reports. Decode Length is read as a count
 * of 256 MB units, which a Get then Set cannot tell from bytes: check it
 * against what else is known in bytes, each DMP's Length ("expected to be
 * the same as DMP Decode Length", CXL r4.0 Table 8-363), and their sum
 * against the Total Dynamic Capacity of Identify GFD.
 */
static void test_get_gfd_dmp_config(struct cxlmi_endpoint *ep,
		const struct cxlmi_cmd_memdev_identify_gfd_rsp *id)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp rsp;
	uint64_t sum = 0;
	int i, rc;

	req.dmp_cnt = id->num_dmps;
	rc = cxlmi_cmd_memdev_get_gfd_dmp_config(ep, get_tunnel_info(), &req,
						 &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_dmp_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_dmp_config", rc_str(rc));
		return;
	}
	for (i = 0; i < rsp.dmps_returned; i++) {
		if (rsp.dmp_configs[i].decode_len != rsp.dmp_configs[i].len) {
			TEST_FAIL("get_gfd_dmp_config",
				  "a DMP Decode Length is not its Length");
			return;
		}
		sum += rsp.dmp_configs[i].len;
	}
	if (rsp.dmps_returned == id->num_dmps &&
	    sum != id->total_dynamic_capacity) {
		TEST_FAIL("get_gfd_dmp_config",
			  "the DMP Lengths do not add up to the Total Dynamic Capacity");
		return;
	}

	TEST_PASS("get_gfd_dmp_config");
	if (verbose) {
		printf("           num_dmps: %u\n", rsp.num_dmps);
		printf("           dmps_returned: %u\n", rsp.dmps_returned);
		for (i = 0; i < rsp.dmps_returned; i++)
			printf("           dmp %u: base 0x%llx len 0x%llx\n",
			       rsp.dmp_configs[i].dmp_index,
			       (unsigned long long)rsp.dmp_configs[i].base,
			       (unsigned long long)rsp.dmp_configs[i].len);
	}
}

/* Memory Group 0: its totals, and no extent */
static void test_get_gfd_dc_region_extent_lists(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req req = {0};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp rsp;
	int rc;

	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, get_tunnel_info(),
							 &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_dc_region_extent_lists", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_dc_region_extent_lists", rc_str(rc));
		return;
	}
	if (rsp.extents_returned) {
		TEST_FAIL("get_gfd_dc_region_extent_lists",
			  "extents returned when none were asked for");
		return;
	}

	TEST_PASS("get_gfd_dc_region_extent_lists");
	if (verbose) {
		printf("           grp_id: %u\n", rsp.grp_id);
		printf("           total_extents: %u\n", rsp.total_extents);
		printf("           list_generation_num: %u\n",
		       rsp.list_generation_num);
	}
}

/* the Generation Number and the total of the tags, and no tag */
static void test_gfd_dc_list_tags(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp rsp;
	int rc;

	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(ep, get_tunnel_info(), &req,
					       &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("gfd_dc_list_tags", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("gfd_dc_list_tags", rc_str(rc));
		return;
	}
	if (rsp.num_tags_returned) {
		TEST_FAIL("gfd_dc_list_tags",
			  "tags returned when none were asked for");
		return;
	}

	TEST_PASS("gfd_dc_list_tags");
	if (verbose) {
		printf("           generation_num: %u\n", rsp.generation_num);
		printf("           total_num_tags: %u\n", rsp.total_num_tags);
	}
}

/* the SAT entry of RPID 0 */
static void test_get_gfd_sat_entry(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req req = {0};
	uint8_t buf[sizeof(struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp) +
		    sizeof(uint32_t)];
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *rsp = (void *)buf;
	int rc;

	req.sat_entry_count = 1;
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(ep, get_tunnel_info(), &req,
						rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_sat_entry", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_sat_entry", rc_str(rc));
		return;
	}

	TEST_PASS("get_gfd_sat_entry");
	if (verbose && rsp->entries_returned)
		printf("           rpid %u: grp_acc_vec 0x%08x\n",
		       rsp->start_rpid_index, rsp->grp_acc_vec[0]);
}

static void test_get_gfd_qos_control(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp rsp;
	int rc;

	rc = cxlmi_cmd_memdev_get_gfd_qos_control(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_qos_control", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_qos_control", rc_str(rc));
		return;
	}

	TEST_PASS("get_gfd_qos_control");
	if (verbose) {
		printf("           qos_telemetry_control: 0x%x\n",
		       rsp.qos_telemetry_control);
		printf("           egress_moderate_percentage: %u\n",
		       rsp.egress_moderate_percentage);
		printf("           egress_severe_percentage: %u\n",
		       rsp.egress_severe_percentage);
		printf("           recmpbasis: %u\n", rsp.recmpbasis);
	}
}

static void test_get_gfd_qos_status(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp rsp;
	int rc;

	rc = cxlmi_cmd_memdev_get_gfd_qos_status(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_qos_status", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_qos_status", rc_str(rc));
		return;
	}

	TEST_PASS("get_gfd_qos_status");
	if (verbose)
		printf("           backpressure_avg_percentage: %u\n",
		       rsp.backpressure_avg_percentage);
}

/* the limit of RPID 0 */
static void test_get_gfd_qos_bw_limit(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req req = {0};
	uint8_t buf[sizeof(struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp) + 1];
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *rsp = (void *)buf;
	int rc;

	req.num_rpids = 1;
	rc = cxlmi_cmd_memdev_get_gfd_qos_bw_limit(ep, get_tunnel_info(), &req,
						   rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gfd_qos_bw_limit", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gfd_qos_bw_limit", rc_str(rc));
		return;
	}

	TEST_PASS("get_gfd_qos_bw_limit");
	if (verbose && rsp->num_rpids)
		printf("           rpid %u: qos_limit_fraction %u\n",
		       rsp->start_rpid, rsp->qos_limit_fraction[0]);
}

/*
 * The Total GDT Count of RPID 0. A host's command, which a GFD refuses on
 * its FM interface: Unsupported is a SKIP.
 */
static void test_get_gdt_config(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req req = {0};
	struct cxlmi_cmd_memdev_get_gdt_config_rsp rsp;
	int rc;

	rc = cxlmi_cmd_memdev_get_gdt_config(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_gdt_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_gdt_config", rc_str(rc));
		return;
	}

	TEST_PASS("get_gdt_config");
	if (verbose)
		printf("           total_gdt: %u\n", rsp.total_gdt);
}

static void run_gfd_tests(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp id;

	printf("\n[GFD Component Management Command Set]\n");

	test_identify_gfd(ep, &id);
	test_get_gfd_status(ep);
	test_get_gfd_dc_region_config(ep, &id);
	test_get_gfd_dc_region_extent_lists(ep);
	test_gfd_dc_list_tags(ep);
	test_get_gfd_sat_entry(ep);
	test_get_gfd_qos_control(ep);
	test_get_gfd_qos_status(ep);
	test_get_gfd_qos_bw_limit(ep);
	test_get_gdt_config(ep);
	test_get_gfd_dmp_config(ep, &id);
}

/* a GFD, by the Component Type of Identify (0001h): 04h */
static bool is_gfd(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp id = {0};

	return !cxlmi_cmd_identify(ep, get_tunnel_info(), &id) &&
		id.component_type == 0x04;
}

static void run_tests(struct cxlmi_endpoint *ep)
{
	if (is_gfd(ep)) {
		run_gfd_tests(ep);
		return;
	}

	printf("\n[Memory Device Command Set]\n");

	/* Identify and Capacity */
	test_identify(ep);
	test_get_partition_info(ep);

	/* Label Storage Area */
	test_get_lsa(ep);

	/* Health and Alert */
	test_get_health_info(ep);
	test_get_alert_config(ep);
	test_set_alert_config(ep);
	test_get_shutdown_state(ep);

	/* Poison */
	test_get_poison_list(ep);
	test_inject_clear_poison(ep);

	/* Media Scan */
	test_get_scan_media_caps(ep);

	/* QoS */
	test_get_sld_qos_control(ep);
	test_set_sld_qos_control(ep);
	test_get_sld_qos_status(ep);

	/* Security */
	test_get_security_state(ep);

	/* Dynamic Capacity */
	test_get_dc_config(ep);
	test_get_dc_extent_list(ep);

	/* Destructive Commands */
	test_set_partition_info(ep);
	test_set_lsa(ep);
	test_set_shutdown_state(ep);
	test_scan_media(ep);
	test_get_scan_media_results(ep);
	test_sanitize(ep);
	test_secure_erase(ep);
	test_media_operations_discovery(ep);
	test_media_operations_sanitize(ep);
	test_freeze_security_state(ep);
	test_add_dc_response(ep);
	test_release_dc(ep);

	/* Security Commands (destructive) */
	test_set_passphrase(ep);
	test_disable_passphrase(ep);
	test_unlock(ep);
	test_passphrase_secure_erase(ep);
	test_security_send(ep);
	test_security_receive(ep);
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
	printf("  libcxlmi Memory Device Command Tests\n");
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
