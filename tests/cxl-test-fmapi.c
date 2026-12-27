// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * CXL FM-API Command Set unit tests for libcxlmi
 *
 * Tests FM-API commands (CXL r4.0 Section 7.6.7) against a CXL FM device.
 * Supports tunneling through a CXL switch with -p <port> option.
 */

#include "test-common.h"

TEST_DECLARE_COUNTERS;
TEST_DECLARE_TUNNEL_CONFIG;

/*
 * Physical Switch Commands
 */

static void test_identify_sw_device(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_identify_sw_device(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify_sw_device", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("identify_sw_device", rc_str(rc));
		return;
	}

	TEST_PASS("identify_sw_device");
	if (verbose) {
		printf("           ingress_port_id: %u\n", rsp.ingress_port_id);
		printf("           num_physical_ports: %u\n", rsp.num_physical_ports);
		printf("           num_vcs: %u\n", rsp.num_vcs);
		printf("           num_total_vppb: %u\n", rsp.num_total_vppb);
		printf("           num_active_vppb: %u\n", rsp.num_active_vppb);
		printf("           num_hdm_decoder_per_usp: %u\n", rsp.num_hdm_decoder_per_usp);
	}
}

static void test_get_phys_port_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp id = {0};
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *rsp;
	int rc, num_active_ports, port_idx;

	/* First get number of ports from identify */
	rc = cxlmi_cmd_fmapi_identify_sw_device(ep, get_tunnel_info(), &id);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_phys_port_state", "identify not supported");
		return;
	}

	/* Count active ports from bitmask */
	num_active_ports = 0;
	for (int i = 0; i < 256; i++) {
		if (id.active_port_bitmask[i / 8] & (1 << (i % 8)))
			num_active_ports++;
	}

	if (num_active_ports == 0) {
		TEST_SKIP("get_phys_port_state", "no active ports");
		return;
	}

	req = calloc(1, sizeof(*req) + num_active_ports);
	rsp = calloc(1, sizeof(*rsp) + num_active_ports * sizeof(rsp->ports[0]));
	if (!req || !rsp) {
		TEST_FAIL("get_phys_port_state", "allocation failed");
		free(req);
		free(rsp);
		return;
	}

	/* Request only active ports based on bitmask */
	req->num_ports = num_active_ports;
	port_idx = 0;
	for (int i = 0; i < 256 && port_idx < num_active_ports; i++) {
		if (id.active_port_bitmask[i / 8] & (1 << (i % 8)))
			req->ports[port_idx++] = i;
	}

	rc = cxlmi_cmd_fmapi_get_phys_port_state(ep, get_tunnel_info(), req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_phys_port_state", "not supported");
		free(req);
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_phys_port_state", rc_str(rc));
		free(req);
		free(rsp);
		return;
	}

	TEST_PASS("get_phys_port_state");
	if (verbose) {
		printf("           num_ports: %u\n", rsp->num_ports);
		for (int i = 0; i < rsp->num_ports; i++) {
			printf("             [%d] port_id: %u, state: %u, type: %u\n",
			       i, rsp->ports[i].port_id,
			       rsp->ports[i].config_state,
			       rsp->ports[i].conn_dev_type);
			printf("                  link: width=%u/%u, speed=%u/%u, ltssm=0x%02x\n",
			       rsp->ports[i].negotiated_link_width,
			       rsp->ports[i].max_link_width,
			       rsp->ports[i].current_link_speed,
			       rsp->ports[i].max_link_speed,
			       rsp->ports[i].ltssm_state);
		}
	}
	free(req);
	free(rsp);
}

static void test_phys_port_control(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_phys_port_control_req req = {0};
	int rc;

	/*
	 * Assert PERST# on port 0: CXL r4.0 Table 7-22 has no no-op, its
	 * opcodes are 00h Assert PERST#, 01h Deassert PERST# and 02h Reset PPB
	 */
	req.ppb_id = 0;
	req.port_opcode = 0;

	rc = cxlmi_cmd_fmapi_phys_port_control(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("phys_port_control", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("phys_port_control", rc_str(rc));
		return;
	}

	TEST_PASS("phys_port_control");
}

static void test_send_ppb_cxlio_config_request(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp rsp = {0};
	int rc;

	/* Read the Dword at config space offset 0, Vendor and Device ID */
	req.ppb_id = 0;
	CXLMI_CXLIO_FIELDS_SET(req.transaction_fields,
			       CXLMI_CXLIO_FIRST_DW_BE_MASK);
	req.transaction_data = 0;

	rc = cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("send_ppb_cxlio_config_request", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("send_ppb_cxlio_config_request", rc_str(rc));
		return;
	}

	TEST_PASS("send_ppb_cxlio_config_request");
	if (verbose)
		printf("           return_data: 0x%08x\n", rsp.return_data);
}

/*
 * Domain Validation Commands
 */

static void test_get_domain_validation_sv_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_get_domain_validation_sv_state(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_domain_validation_sv_state", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_domain_validation_sv_state", rc_str(rc));
		return;
	}

	TEST_PASS("get_domain_validation_sv_state");
	if (verbose)
		printf("           secret_value_state: 0x%02x\n",
		       rsp.secret_value_state);
}

static void test_set_domain_validation_sv(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_set_domain_validation_sv_req req = {0};
	int rc;

	/* Set a test secret value UUID (safe operation - zeros) */
	memset(req.secret_value_uuid, 0, sizeof(req.secret_value_uuid));

	rc = cxlmi_cmd_fmapi_set_domain_validation_sv(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_domain_validation_sv", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_domain_validation_sv", rc_str(rc));
		return;
	}

	TEST_PASS("set_domain_validation_sv");
}

static void test_get_vcs_domain_validation_sv_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req req = {0};
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp rsp = {0};
	int rc;

	req.vcs_id = 0;

	rc = cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_vcs_domain_validation_sv_state", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_vcs_domain_validation_sv_state", rc_str(rc));
		return;
	}

	TEST_PASS("get_vcs_domain_validation_sv_state");
	if (verbose)
		printf("           secret_value_state: 0x%02x\n",
		       rsp.secret_value_state);
}

static void test_get_domain_validation_sv(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_req req = {0};
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp rsp = {0};
	int rc;

	req.vcs_id = 0;

	rc = cxlmi_cmd_fmapi_get_domain_validation_sv(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_domain_validation_sv", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_domain_validation_sv", rc_str(rc));
		return;
	}

	TEST_PASS("get_domain_validation_sv");
	if (verbose) {
		printf("           secret_value_uuid: "
		       "%02x%02x%02x%02x-%02x%02x-%02x%02x-"
		       "%02x%02x-%02x%02x%02x%02x%02x%02x\n",
		       rsp.secret_value_uuid[0], rsp.secret_value_uuid[1],
		       rsp.secret_value_uuid[2], rsp.secret_value_uuid[3],
		       rsp.secret_value_uuid[4], rsp.secret_value_uuid[5],
		       rsp.secret_value_uuid[6], rsp.secret_value_uuid[7],
		       rsp.secret_value_uuid[8], rsp.secret_value_uuid[9],
		       rsp.secret_value_uuid[10], rsp.secret_value_uuid[11],
		       rsp.secret_value_uuid[12], rsp.secret_value_uuid[13],
		       rsp.secret_value_uuid[14], rsp.secret_value_uuid[15]);
	}
}

/*
 * Virtual Switch Commands
 */

static void test_bind_vppb(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_bind_vppb_req req = {0};
	int rc;

	req.vcs_id = 0;
	req.vppb_id = 0;
	req.port_id = 0;
	req.ld_id = 0;

	rc = cxlmi_cmd_fmapi_bind_vppb(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("bind_vppb", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("bind_vppb", rc_str(rc));
		return;
	}

	TEST_PASS("bind_vppb");
}

static void test_unbind_vppb(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_unbind_vppb_req req = {0};
	int rc;

	req.vcs_id = 0;
	req.vppb_id = 0;
	req.option = 0; /* Wait for port Link Down */

	rc = cxlmi_cmd_fmapi_unbind_vppb(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("unbind_vppb", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("unbind_vppb", rc_str(rc));
		return;
	}

	TEST_PASS("unbind_vppb");
}

/* A Correctable Receiver Error (bit 0) on the USP of VCS 0 */
static void test_generate_aer_event(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_generate_aer_event_req req = {0};
	int rc;

	req.vcs_id = 0;
	req.vppb_instance = 0;
	req.aer_error = 0;	/* Severity 0, Correctable Error Status bit 0 */

	rc = cxlmi_cmd_fmapi_generate_aer_event(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("generate_aer_event", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("generate_aer_event", rc_str(rc));
		return;
	}

	TEST_PASS("generate_aer_event");
}

/*
 * MLD Port Commands
 */

static void test_send_ld_cxlio_config_request(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp rsp = {0};
	int rc;

	req.ppb_id = 0;
	req.ld_id = 0;
	/* Read the Dword at config space offset 0, Vendor and Device ID */
	CXLMI_CXLIO_FIELDS_SET(req.transaction_fields,
			       CXLMI_CXLIO_FIRST_DW_BE_MASK);
	req.transaction_data = 0;

	rc = cxlmi_cmd_fmapi_send_ld_cxlio_config_request(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("send_ld_cxlio_config_request", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("send_ld_cxlio_config_request", rc_str(rc));
		return;
	}

	TEST_PASS("send_ld_cxlio_config_request");
	if (verbose)
		printf("           return_data: 0x%08x\n", rsp.return_data);
}

static void test_send_ld_cxlio_mem_request(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req req = {0};
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp rsp = {0};
	int rc;

	req.port_id = 0;
	req.ld_id = 0;
	req.transaction_len = 0;
	req.transaction_addr = 0;

	rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("send_ld_cxlio_mem_request", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("send_ld_cxlio_mem_request", rc_str(rc));
		return;
	}

	TEST_PASS("send_ld_cxlio_mem_request");
	if (verbose)
		printf("           return_size: %u\n", rsp.return_size);
}

/*
 * MLD Component Commands
 */

static void test_get_ld_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ld_info_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_get_ld_info(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_ld_info", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_ld_info", rc_str(rc));
		return;
	}

	TEST_PASS("get_ld_info");
	if (verbose) {
		printf("           memory_size: %" PRIu64 " MB\n",
		       rsp.memory_size * 256);
		printf("           ld_count: %u\n", rsp.ld_count);
	}
}

static void test_get_ld_allocations(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {0};
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->ld_allocation_list[0]));
	if (!rsp) {
		TEST_FAIL("get_ld_allocations", "allocation failed");
		return;
	}

	req.start_ld_id = 0;
	req.ld_allocation_list_limit = 16;

	rc = cxlmi_cmd_fmapi_get_ld_allocations(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_ld_allocations", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_ld_allocations", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_ld_allocations");
	if (verbose) {
		printf("           number_ld: %u\n", rsp->number_ld);
		printf("           memory_granularity: %u\n", rsp->memory_granularity);
		printf("           ld_allocation_list_len: %u\n",
		       rsp->ld_allocation_list_len);
	}
	free(rsp);
}

static void test_set_ld_allocations(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req get_req = {0};
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *get_rsp;
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *set_req;
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *set_rsp;
	int rc;

	get_rsp = calloc(1, sizeof(*get_rsp) + 16 * sizeof(get_rsp->ld_allocation_list[0]));
	if (!get_rsp) {
		TEST_FAIL("set_ld_allocations", "allocation failed");
		return;
	}

	get_req.start_ld_id = 0;
	get_req.ld_allocation_list_limit = 16;

	rc = cxlmi_cmd_fmapi_get_ld_allocations(ep, get_tunnel_info(), &get_req, get_rsp);
	if (is_unsupported(rc) || get_rsp->number_ld == 0) {
		TEST_SKIP("set_ld_allocations", "get not supported or no LDs");
		free(get_rsp);
		return;
	}

	/* Set same allocations (safe operation) */
	set_req = calloc(1, sizeof(*set_req) + get_rsp->number_ld * sizeof(set_req->ld_allocation_list[0]));
	set_rsp = calloc(1, sizeof(*set_rsp) + get_rsp->number_ld * sizeof(set_rsp->ld_allocation_list[0]));
	if (!set_req || !set_rsp) {
		TEST_FAIL("set_ld_allocations", "allocation failed");
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}

	set_req->number_ld = get_rsp->number_ld;
	set_req->start_ld_id = 0;
	memcpy(set_req->ld_allocation_list, get_rsp->ld_allocation_list,
	       get_rsp->number_ld * sizeof(get_rsp->ld_allocation_list[0]));

	rc = cxlmi_cmd_fmapi_set_ld_allocations(ep, get_tunnel_info(), set_req, set_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_ld_allocations", "not supported");
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("set_ld_allocations", rc_str(rc));
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}

	TEST_PASS("set_ld_allocations");
	free(get_rsp);
	free(set_req);
	free(set_rsp);
}

/*
 * QoS Commands
 */

static void test_get_qos_control(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_control_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_get_qos_control(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_qos_control", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_qos_control", rc_str(rc));
		return;
	}

	TEST_PASS("get_qos_control");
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

static void test_set_qos_control(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_control_rsp get_rsp = {0};
	struct cxlmi_cmd_fmapi_set_qos_control_req req = {0};
	struct cxlmi_cmd_fmapi_set_qos_control_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_get_qos_control(ep, get_tunnel_info(), &get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_qos_control", "get not supported");
		return;
	}

	/* Set same values (safe operation) */
	req.qos_telemetry_control = get_rsp.qos_telemetry_control;
	req.egress_moderate_percentage = get_rsp.egress_moderate_percentage;
	req.egress_severe_percentage = get_rsp.egress_severe_percentage;
	req.backpressure_sample_interval = get_rsp.backpressure_sample_interval;
	req.completion_collection_interval = get_rsp.completion_collection_interval;

	rc = cxlmi_cmd_fmapi_set_qos_control(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_qos_control", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_qos_control", rc_str(rc));
		return;
	}

	TEST_PASS("set_qos_control");
	if (verbose) {
		printf("           qos_telemetry_control: 0x%02x\n",
		       rsp.qos_telemetry_control);
		printf("           egress_moderate_percentage: %u\n",
		       rsp.egress_moderate_percentage);
		printf("           egress_severe_percentage: %u\n",
		       rsp.egress_severe_percentage);
		printf("           backpressure_sample_interval: %u\n",
		       rsp.backpressure_sample_interval);
		printf("           completion_collection_interval: %u\n",
		       rsp.completion_collection_interval);
	}
}

static void test_get_qos_status(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_status_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_get_qos_status(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_qos_status", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_qos_status", rc_str(rc));
		return;
	}

	TEST_PASS("get_qos_status");
	if (verbose)
		printf("           backpressure_avg_percentage: %u%%\n",
		       rsp.backpressure_avg_percentage);
}

static void test_get_qos_allocated_bw(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req req = {0};
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->qos_allocation_fraction[0]));
	if (!rsp) {
		TEST_FAIL("get_qos_allocated_bw", "allocation failed");
		return;
	}

	req.number_ld = 16;
	req.start_ld_id = 0;

	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_qos_allocated_bw", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_qos_allocated_bw", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_qos_allocated_bw");
	if (verbose) {
		printf("           number_ld: %u\n", rsp->number_ld);
		printf("           start_ld_id: %u\n", rsp->start_ld_id);
	}
	free(rsp);
}

static void test_set_qos_allocated_bw(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req get_req = {0};
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *get_rsp;
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *set_req;
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *set_rsp;
	int rc;

	get_rsp = calloc(1, sizeof(*get_rsp) + 16 * sizeof(get_rsp->qos_allocation_fraction[0]));
	if (!get_rsp) {
		TEST_FAIL("set_qos_allocated_bw", "allocation failed");
		return;
	}

	get_req.number_ld = 16;
	get_req.start_ld_id = 0;

	rc = cxlmi_cmd_fmapi_get_qos_allocated_bw(ep, get_tunnel_info(), &get_req, get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_qos_allocated_bw", "get not supported");
		free(get_rsp);
		return;
	}

	set_req = calloc(1, sizeof(*set_req) + get_rsp->number_ld * sizeof(set_req->qos_allocation_fraction[0]));
	set_rsp = calloc(1, sizeof(*set_rsp) + get_rsp->number_ld * sizeof(set_rsp->qos_allocation_fraction[0]));
	if (!set_req || !set_rsp) {
		TEST_FAIL("set_qos_allocated_bw", "allocation failed");
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}

	set_req->number_ld = get_rsp->number_ld;
	set_req->start_ld_id = 0;
	memcpy(set_req->qos_allocation_fraction, get_rsp->qos_allocation_fraction,
	       get_rsp->number_ld * sizeof(get_rsp->qos_allocation_fraction[0]));

	rc = cxlmi_cmd_fmapi_set_qos_allocated_bw(ep, get_tunnel_info(), set_req, set_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_qos_allocated_bw", "not supported");
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("set_qos_allocated_bw", rc_str(rc));
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}

	TEST_PASS("set_qos_allocated_bw");
	if (verbose) {
		printf("           number_ld: %u\n", set_rsp->number_ld);
		printf("           start_ld_id: %u\n", set_rsp->start_ld_id);
	}
	free(get_rsp);
	free(set_req);
	free(set_rsp);
}

static void test_get_qos_bw_limit(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req req = {0};
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->qos_limit_fraction[0]));
	if (!rsp) {
		TEST_FAIL("get_qos_bw_limit", "allocation failed");
		return;
	}

	req.number_ld = 16;
	req.start_ld_id = 0;

	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_qos_bw_limit", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_qos_bw_limit", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_qos_bw_limit");
	if (verbose) {
		printf("           number_ld: %u\n", rsp->number_ld);
		printf("           start_ld_id: %u\n", rsp->start_ld_id);
	}
	free(rsp);
}

static void test_set_qos_bw_limit(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req get_req = {0};
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *get_rsp;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *set_req;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *set_rsp;
	int rc;

	get_rsp = calloc(1, sizeof(*get_rsp) + 16 * sizeof(get_rsp->qos_limit_fraction[0]));
	if (!get_rsp) {
		TEST_FAIL("set_qos_bw_limit", "allocation failed");
		return;
	}

	get_req.number_ld = 16;
	get_req.start_ld_id = 0;

	rc = cxlmi_cmd_fmapi_get_qos_bw_limit(ep, get_tunnel_info(), &get_req, get_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_qos_bw_limit", "get not supported");
		free(get_rsp);
		return;
	}

	set_req = calloc(1, sizeof(*set_req) + get_rsp->number_ld * sizeof(set_req->qos_limit_fraction[0]));
	set_rsp = calloc(1, sizeof(*set_rsp) + get_rsp->number_ld * sizeof(set_rsp->qos_limit_fraction[0]));
	if (!set_req || !set_rsp) {
		TEST_FAIL("set_qos_bw_limit", "allocation failed");
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}

	set_req->number_ld = get_rsp->number_ld;
	set_req->start_ld_id = 0;
	memcpy(set_req->qos_limit_fraction, get_rsp->qos_limit_fraction,
	       get_rsp->number_ld * sizeof(get_rsp->qos_limit_fraction[0]));

	rc = cxlmi_cmd_fmapi_set_qos_bw_limit(ep, get_tunnel_info(), set_req, set_rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_qos_bw_limit", "not supported");
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("set_qos_bw_limit", rc_str(rc));
		free(get_rsp);
		free(set_req);
		free(set_rsp);
		return;
	}

	TEST_PASS("set_qos_bw_limit");
	if (verbose) {
		printf("           number_ld: %u\n", set_rsp->number_ld);
		printf("           start_ld_id: %u\n", set_rsp->start_ld_id);
	}
	free(get_rsp);
	free(set_req);
	free(set_rsp);
}

/*
 * Multi-Headed Device Commands
 */

static void test_get_multiheaded_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req req = {0};
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16); /* Allow for ld_map array */
	if (!rsp) {
		TEST_FAIL("get_multiheaded_info", "allocation failed");
		return;
	}

	req.start_ld_id = 0;
	req.ld_map_list_limit = 8;

	rc = cxlmi_cmd_fmapi_get_multiheaded_info(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_multiheaded_info", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_multiheaded_info", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_multiheaded_info");
	if (verbose) {
		printf("           num_heads: %u\n", rsp->num_heads);
		printf("           num_lds: %u\n", rsp->num_lds);
	}
	free(rsp);
}

static void test_get_head_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_head_info_req req = {0};
	struct cxlmi_cmd_fmapi_get_head_info_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 8 * sizeof(rsp->head_info_list[0]));
	if (!rsp) {
		TEST_FAIL("get_head_info", "allocation failed");
		return;
	}

	req.start_head = 0;
	req.num_heads = 8;

	rc = cxlmi_cmd_fmapi_get_head_info(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_head_info", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_head_info", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_head_info");
	if (verbose)
		printf("           num_heads: %u\n", rsp->num_heads);
	free(rsp);
}

/*
 * Dynamic Capacity Commands
 */

static void test_get_dcd_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_dcd_info_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_get_dcd_info(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_dcd_info", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_dcd_info", rc_str(rc));
		return;
	}

	TEST_PASS("get_dcd_info");
	if (verbose) {
		printf("           num_hosts: %u\n", rsp.num_hosts);
		printf("           num_supported_dc_regions: %u\n",
		       rsp.num_supported_dc_regions);
		printf("           total_dynamic_capacity: %" PRIu64 " MB\n",
		       rsp.total_dynamic_capacity >> 20);
	}
}

static void test_get_host_dc_region_config(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req req = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp rsp = {0};
	int rc;

	req.host_id = 0;
	req.region_cnt = 8;
	req.start_region_id = 0;

	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_host_dc_region_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("get_host_dc_region_config", rc_str(rc));
		return;
	}

	TEST_PASS("get_host_dc_region_config");
	if (verbose) {
		printf("           host_id: %u\n", rsp.host_id);
		printf("           num_regions: %u\n", rsp.num_regions);
		printf("           regions_returned: %u\n", rsp.regions_returned);
	}
}

/*
 * Set region 0 to the configuration it has: a Region Block Size of 0 is
 * not one of those the device supports (CXL r4.0 Table 7-69), and any
 * other may be refused while the region holds extents.
 */
static void test_set_dc_region_config(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req get = {0};
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp cur = {0};
	struct cxlmi_cmd_fmapi_set_dc_region_config_req req = {0};
	int rc;

	get.host_id = 0;
	get.region_cnt = 1;
	get.start_region_id = 0;
	rc = cxlmi_cmd_fmapi_get_host_dc_region_config(ep, get_tunnel_info(),
						       &get, &cur);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_dc_region_config",
			  "get_host_dc_region_config not supported");
		return;
	}
	if (rc || cur.regions_returned == 0 ||
	    cur.region_configs[0].block_size == 0) {
		TEST_SKIP("set_dc_region_config",
			  rc ? rc_str(rc) : "no region 0 to set");
		return;
	}

	req.region_id = 0;
	req.block_size = cur.region_configs[0].block_size;
	req.sanitize_on_release = cur.region_configs[0].attributes2 &
				  CXLMI_DC_REGION_SANITIZE_ON_RELEASE;

	rc = cxlmi_cmd_fmapi_set_dc_region_config(ep, get_tunnel_info(), &req,
						  NULL);
	if (is_unsupported(rc)) {
		TEST_SKIP("set_dc_region_config", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("set_dc_region_config", rc_str(rc));
		return;
	}

	TEST_PASS("set_dc_region_config");
}

static void test_get_dc_region_extent_lists(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req req = {0};
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 8 * sizeof(rsp->extents[0]));
	if (!rsp) {
		TEST_FAIL("get_dc_region_extent_lists", "allocation failed");
		return;
	}

	req.host_id = 0;
	req.extent_count = 8;
	req.start_extent_index = 0;

	rc = cxlmi_cmd_fmapi_get_dc_region_extent_lists(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_dc_region_extent_lists", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("get_dc_region_extent_lists", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("get_dc_region_extent_lists");
	if (verbose) {
		printf("           host_id: %u\n", rsp->host_id);
		printf("           extents_returned: %u\n", rsp->extents_returned);
		printf("           total_extents: %u\n", rsp->total_extents);
	}
	free(rsp);
}

/*
 * Initiate Dynamic Capacity Add (5604h) and Release (5605h) are sent with a
 * Length of 0, which "Shall be > 0" (CXL r4.0 Tables 7-72 and 7-73): a
 * device fails them, with Invalid Input where the specification names a
 * code, so no capacity is added or released. Any CXL return code passes;
 * Success fails.
 */
static void test_initiate_dc_add_zero_length(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (!req) {
		TEST_FAIL("initiate_dc_add_zero_length", "allocation failed");
		return;
	}

	req->host_id = 0;
	req->selection_policy = 0;	/* Free */
	req->region_num = 0;
	req->length = 0;
	req->extent_count = 0;

	rc = cxlmi_cmd_fmapi_initiate_dc_add(ep, get_tunnel_info(), req);
	if (is_unsupported(rc)) {
		TEST_SKIP("initiate_dc_add_zero_length", "not supported");
		free(req);
		return;
	}
	if (rc == 0) {
		TEST_FAIL("initiate_dc_add_zero_length",
			  "an add of Length 0 succeeded");
		free(req);
		return;
	}
	if (rc < 0) {
		TEST_FAIL("initiate_dc_add_zero_length", rc_str(rc));
		free(req);
		return;
	}

	TEST_PASS("initiate_dc_add_zero_length");
	if (verbose)
		printf("           refused: %s\n", rc_str(rc));
	free(req);
}

/*
 * The release is Tag-based, of an all-zero Tag: a Tag that matches no
 * allocated capacity is Invalid Input as well (Section 7.6.7.6.6)
 */
static void test_initiate_dc_release_zero_length(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (!req) {
		TEST_FAIL("initiate_dc_release_zero_length", "allocation failed");
		return;
	}

	req->host_id = 0;
	req->flags = 0;			/* Tag-based */
	req->length = 0;
	req->extent_count = 0;

	rc = cxlmi_cmd_fmapi_initiate_dc_release(ep, get_tunnel_info(), req);
	if (is_unsupported(rc)) {
		TEST_SKIP("initiate_dc_release_zero_length", "not supported");
		free(req);
		return;
	}
	if (rc == 0) {
		TEST_FAIL("initiate_dc_release_zero_length",
			  "a release of Length 0 succeeded");
		free(req);
		return;
	}
	if (rc < 0) {
		TEST_FAIL("initiate_dc_release_zero_length", rc_str(rc));
		free(req);
		return;
	}

	TEST_PASS("initiate_dc_release_zero_length");
	if (verbose)
		printf("           refused: %s\n", rc_str(rc));
	free(req);
}

static void test_dc_add_reference(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_dc_add_reference_req req = {0};
	int rc;

	/* tag[0x10] is the only field - zeroed by default */
	memset(req.tag, 0, sizeof(req.tag));

	rc = cxlmi_cmd_fmapi_dc_add_reference(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("dc_add_reference", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("dc_add_reference", rc_str(rc));
		return;
	}

	TEST_PASS("dc_add_reference");
}

static void test_dc_remove_reference(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_dc_remove_reference_req req = {0};
	int rc;

	/* tag[0x10] is the only field - zeroed by default */
	memset(req.tag, 0, sizeof(req.tag));

	rc = cxlmi_cmd_fmapi_dc_remove_reference(ep, get_tunnel_info(), &req);
	if (is_unsupported(rc)) {
		TEST_SKIP("dc_remove_reference", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("dc_remove_reference", rc_str(rc));
		return;
	}

	TEST_PASS("dc_remove_reference");
}

static void test_dc_list_tags(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req req = {0};
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 16 * sizeof(rsp->tags_list[0]));
	if (!rsp) {
		TEST_FAIL("dc_list_tags", "allocation failed");
		return;
	}

	req.start_idx = 0;
	req.tags_count = 16;

	rc = cxlmi_cmd_fmapi_dc_list_tags(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("dc_list_tags", "not supported");
		free(rsp);
		return;
	}
	if (rc) {
		TEST_FAIL("dc_list_tags", rc_str(rc));
		free(rsp);
		return;
	}

	TEST_PASS("dc_list_tags");
	if (verbose) {
		printf("           generation_num: %u\n", rsp->generation_num);
		printf("           total_num_tags: %u\n", rsp->total_num_tags);
		printf("           num_tags_returned: %u\n", rsp->num_tags_returned);
	}
	free(rsp);
}

/*
 * PBR Switch Commands: only the read-only ones. Fabric Crawl Out and the
 * Configure/Set commands change the fabric, and are not sent.
 */

static void test_identify_pbr_switch(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp rsp = {0};
	int rc;

	rc = cxlmi_cmd_fmapi_identify_pbr_switch(ep, get_tunnel_info(), &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify_pbr_switch", "not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("identify_pbr_switch", rc_str(rc));
		return;
	}
	/* "This value shall be greater than 0." (Table 7-114) */
	if (rsp.num_drts == 0) {
		TEST_FAIL("identify_pbr_switch", "Number of DRTs is 0");
		return;
	}

	TEST_PASS("identify_pbr_switch");
	if (verbose) {
		printf("           gae_support_map: 0x%016llx\n",
		       (unsigned long long)rsp.gae_support_map);
		printf("           num_drts: %u\n", rsp.num_drts);
		printf("           num_rgts: %u\n", rsp.num_rgts);
		printf("           routing_modes_supported: 0x%02x\n",
		       rsp.routing_modes_supported);
	}
}

static void test_get_pbr_link_partner_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp id = {0};
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *req;
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *rsp;
	int rc, num_active_ports = 0, port_idx = 0;

	rc = cxlmi_cmd_fmapi_identify_sw_device(ep, get_tunnel_info(), &id);
	if (rc) {
		TEST_SKIP("get_pbr_link_partner_info", "identify switch failed");
		return;
	}

	for (int i = 0; i < 256; i++) {
		if (id.active_port_bitmask[i / 8] & (1 << (i % 8)))
			num_active_ports++;
	}
	if (num_active_ports == 0) {
		TEST_SKIP("get_pbr_link_partner_info", "no active ports");
		return;
	}
	/* Number of Ports is one byte */
	if (num_active_ports > 255)
		num_active_ports = 255;

	req = calloc(1, sizeof(*req) + num_active_ports);
	rsp = calloc(1, sizeof(*rsp) +
		     num_active_ports * sizeof(rsp->link_partner_info_list[0]));
	if (!req || !rsp) {
		TEST_FAIL("get_pbr_link_partner_info", "allocation failed");
		free(req);
		free(rsp);
		return;
	}

	req->num_ports = num_active_ports;
	for (int i = 0; i < 256 && port_idx < num_active_ports; i++) {
		if (id.active_port_bitmask[i / 8] & (1 << (i % 8)))
			req->port_id_list[port_idx++] = i;
	}

	rc = cxlmi_cmd_fmapi_get_pbr_link_partner_info(ep, get_tunnel_info(),
						       req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_pbr_link_partner_info", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_pbr_link_partner_info",
			  "an active port is not a PBR link");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_pbr_link_partner_info", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_pbr_link_partner_info");
	if (verbose) {
		printf("           num_ports: %u\n", rsp->num_ports);
		for (int i = 0; i < rsp->num_ports; i++) {
			struct cxlmi_cmd_fmapi_link_partner_info_block *b =
				&rsp->link_partner_info_list[i];

			printf("             [%d] port_id: %u, far_end_port_id: %u, pid: 0x%03x, device_type: %u\n",
			       i, b->port_id, b->far_end_port_id,
			       b->pid_device_type & 0xfff,
			       b->pid_device_type >> 12);
		}
	}
out:
	free(req);
	free(rsp);
}

/* Targets asked for per Get PID Target List: the test lists them all */
#define PID_TARGETS_PER_CALL 16

static void test_get_pid_target_list(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_pid_target_list_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *rsp;
	unsigned int listed = 0;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     PID_TARGETS_PER_CALL * sizeof(rsp->target_list[0]));
	if (!rsp) {
		TEST_FAIL("get_pid_target_list", "allocation failed");
		return;
	}

	do {
		req.start_index = listed;
		req.num_targets = PID_TARGETS_PER_CALL;
		rc = cxlmi_cmd_fmapi_get_pid_target_list(ep, get_tunnel_info(),
							 &req, rsp);
		if (is_unsupported(rc)) {
			TEST_SKIP("get_pid_target_list", "not supported");
			goto out;
		}
		if (rc) {
			TEST_FAIL("get_pid_target_list", rc_str(rc));
			goto out;
		}

		if (verbose) {
			if (listed == 0)
				printf("           total_num_targets: %u\n",
				       rsp->total_num_targets);
			for (int i = 0; i < rsp->num_targets; i++) {
				struct cxlmi_cmd_fmapi_pid_target *t =
					&rsp->target_list[i];

				printf("             [%u] target_id: %u, type: %u, instance: %u, vcs: %u, port: %u, pid: 0x%03x\n",
				       listed + i, t->target_id, t->target_type,
				       t->instance_id, t->vcs_id,
				       t->phys_port_id, t->pid);
			}
		}
		listed += rsp->num_targets;
	} while (rsp->num_targets && listed < rsp->total_num_targets);

	if (listed > rsp->total_num_targets) {
		TEST_FAIL("get_pid_target_list",
			  "more targets listed than the total");
		goto out;
	}

	TEST_PASS("get_pid_target_list");
out:
	free(rsp);
}

static void test_get_pid_binding(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_pid_binding_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp rsp = {0};
	int rc;

	/* the first vPPB of VCS 0 */
	req.target_vcs = 0;
	req.target_vppb = 0;

	rc = cxlmi_cmd_fmapi_get_pid_binding(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_pid_binding", "not supported");
		return;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_pid_binding", "VCS 0 vPPB 0 cannot be queried");
		return;
	}
	if (rc == CXLMI_RET_BACKGROUND) {
		TEST_SKIP("get_pid_binding", "run in the background");
		return;
	}
	if (rc) {
		TEST_FAIL("get_pid_binding", rc_str(rc));
		return;
	}

	TEST_PASS("get_pid_binding");
	if (verbose) {
		printf("           pid: 0x%03x\n", rsp.pid);
		printf("           latency_entry_base_unit: %llu\n",
		       (unsigned long long)rsp.latency_entry_base_unit);
		printf("           latency_entry: %u\n", rsp.latency_entry);
		printf("           bw_entry_base_unit: %llu\n",
		       (unsigned long long)rsp.bw_entry_base_unit);
		printf("           bw_entry: %u\n", rsp.bw_entry);
	}
}

/* Descriptors asked for per Get Table Descriptors: the test lists them all */
#define TABLE_DESCS_PER_CALL 16

static void test_get_table_descriptors(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req req = {0};
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *rsp;
	unsigned int listed = 0;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     TABLE_DESCS_PER_CALL * sizeof(rsp->table_descriptors_list[0]));
	if (!rsp) {
		TEST_FAIL("get_table_descriptors", "allocation failed");
		return;
	}

	/* the response carries no total: list until a short page */
	do {
		req.start_index = listed;
		req.num_descriptors = TABLE_DESCS_PER_CALL;
		rc = cxlmi_cmd_fmapi_get_table_descriptors(ep, get_tunnel_info(),
							   &req, rsp);
		if (is_unsupported(rc)) {
			TEST_SKIP("get_table_descriptors", "not supported");
			goto out;
		}
		/* a Start Index past the last descriptor */
		if (rc == CXLMI_RET_INPUT && listed)
			break;
		if (rc) {
			TEST_FAIL("get_table_descriptors", rc_str(rc));
			goto out;
		}

		if (verbose) {
			for (int i = 0; i < rsp->num_descriptors; i++) {
				struct cxlmi_cmd_fmapi_table_descriptor *d =
					&rsp->table_descriptors_list[i];

				printf("             [%u] %s %u, active ports:",
				       listed + i,
				       d->table_type == 0 ? "DRT" :
				       d->table_type == 1 ? "RGT" : "reserved",
				       d->table_index);
				for (int p = 0; p < 0x20 * 8; p++)
					if (d->active_port_mask[p / 8] & (1 << (p % 8)))
						printf(" %d", p);
				printf("\n");
			}
		}
		listed += rsp->num_descriptors;
	} while (rsp->num_descriptors == TABLE_DESCS_PER_CALL &&
		 listed < 0x10000);

	TEST_PASS("get_table_descriptors");
out:
	free(rsp);
}

/* DRT and RGT entries read from the start of table 0 */
#define ROUTING_ENTRIES_PER_CALL 16

static void test_get_drt(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_drt_req req = {0};
	struct cxlmi_cmd_fmapi_get_drt_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     ROUTING_ENTRIES_PER_CALL * sizeof(rsp->drt_entry_list[0]));
	if (!rsp) {
		TEST_FAIL("get_drt", "allocation failed");
		return;
	}

	req.drt_index = 0;
	req.num_entries = ROUTING_ENTRIES_PER_CALL;
	req.start_entry = 0;

	rc = cxlmi_cmd_fmapi_get_drt(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_drt", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_drt", "DRT 0 cannot be read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_drt", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_drt");
	if (verbose) {
		printf("           drt_index: %u, rgt_index: %u, start_entry: %u\n",
		       rsp->drt_index, rsp->rgt_index, rsp->start_entry);
		for (int i = 0; i < rsp->num_entries; i++)
			printf("             [%u] type: %u, target: %u\n",
			       rsp->start_entry + i,
			       rsp->drt_entry_list[i].entry_type,
			       rsp->drt_entry_list[i].routing_target);
	}
out:
	free(rsp);
}

static void test_get_rgt(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_rgt_req req = {0};
	struct cxlmi_cmd_fmapi_get_rgt_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     ROUTING_ENTRIES_PER_CALL * sizeof(rsp->rgt_entry_list[0]));
	if (!rsp) {
		TEST_FAIL("get_rgt", "allocation failed");
		return;
	}

	req.rgt_index = 0;
	req.num_entries = ROUTING_ENTRIES_PER_CALL;
	req.start_entry = 0;

	rc = cxlmi_cmd_fmapi_get_rgt(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_rgt", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_rgt", "RGT 0 cannot be read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_rgt", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_rgt");
	if (verbose) {
		printf("           rgt_index: %u, start_entry: %u\n",
		       rsp->rgt_index, rsp->start_entry);
		for (int i = 0; i < rsp->num_entries; i++) {
			struct cxlmi_cmd_fmapi_rgt_entry *e = &rsp->rgt_entry_list[i];

			printf("             [%u] ports: %u %u %u %u %u %u %u %u, valid: %u, primary: %u, mode: %u, mix: %u\n",
			       rsp->start_entry + i,
			       e->egress_port[0], e->egress_port[1],
			       e->egress_port[2], e->egress_port[3],
			       e->egress_port[4], e->egress_port[5],
			       e->egress_port[6], e->egress_port[7],
			       e->highest_entry & 0x7,
			       (e->highest_entry >> 3) & 0x7,
			       e->dynamic_routing & 0x7,
			       (e->dynamic_routing >> 3) & 0x7);
		}
	}
out:
	free(rsp);
}

static void test_get_ldst_idt_caps(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp rsp = {0};
	int rc;

	/* the USP */
	req.vppb_instance = 0;

	rc = cxlmi_cmd_fmapi_get_ldst_idt_caps(ep, get_tunnel_info(), &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_ldst_idt_caps", "not supported");
		return;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_ldst_idt_caps", "vPPB 0 cannot be queried");
		return;
	}
	if (rc) {
		TEST_FAIL("get_ldst_idt_caps", rc_str(rc));
		return;
	}

	TEST_PASS("get_ldst_idt_caps");
	if (verbose) {
		printf("           vppb_instance: %u\n", rsp.vppb_instance);
		printf("           num_segments: %u\n", rsp.num_segments);
		printf("           ldst_segment_size: %u\n", rsp.ldst_segment_size);
		printf("           num_idt: %u\n", rsp.num_idt);
		printf("           num_cid_rerouters: %u\n", rsp.num_cid_rerouters);
		printf("           local_pid: 0x%03x\n", rsp.local_pid);
		printf("           fabric_base: 0x%llx\n",
		       (unsigned long long)rsp.fabric_base);
		printf("           fabric_limit: 0x%llx\n",
		       (unsigned long long)rsp.fabric_limit);
	}
}

/* LDST segment, IDT and Re-Router entries read from the start of the USP's */
#define LDST_ENTRIES_PER_CALL 16

static void test_get_ldst_segment_entries(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     LDST_ENTRIES_PER_CALL * sizeof(rsp->segment_list[0]));
	if (!rsp) {
		TEST_FAIL("get_ldst_segment_entries", "allocation failed");
		return;
	}

	req.vppb_instance = 0;
	req.seg_count = LDST_ENTRIES_PER_CALL;
	req.start_seg_index = 0;

	rc = cxlmi_cmd_fmapi_get_ldst_segment_entries(ep, get_tunnel_info(),
						      &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_ldst_segment_entries", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_ldst_segment_entries",
			  "vPPB 0 has no LDST segments to read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_ldst_segment_entries", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_ldst_segment_entries");
	if (verbose) {
		for (int i = 0; i < rsp->seg_count; i++) {
			struct cxlmi_cmd_fmapi_ldst_segment_entry *s =
				&rsp->segment_list[i];

			printf("             [%u] valid: 0x%x, intlv: %u, gran: %u, dpid/ix: 0x%03x\n",
			       rsp->start_seg_index + i, s->valid, s->intlv,
			       s->gran, s->dpid_ix);
		}
	}
out:
	free(rsp);
}

static void test_get_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     LDST_ENTRIES_PER_CALL * sizeof(rsp->idt_dpid[0]));
	if (!rsp) {
		TEST_FAIL("get_ldst_idt_dpid_entries", "allocation failed");
		return;
	}

	req.vppb_instance = 0;
	req.idt_entry_count = LDST_ENTRIES_PER_CALL;
	req.start_idt_entry_index = 0;

	rc = cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(ep, get_tunnel_info(),
						       &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_ldst_idt_dpid_entries", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_ldst_idt_dpid_entries",
			  "vPPB 0 has no LDST IDT entries to read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_ldst_idt_dpid_entries", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_ldst_idt_dpid_entries");
	if (verbose) {
		for (int i = 0; i < rsp->idt_entry_count; i++)
			printf("             [%u] dpid: 0x%03x\n",
			       rsp->start_idt_entry_index + i, rsp->idt_dpid[i]);
	}
out:
	free(rsp);
}

static void test_get_cid_rerouter_entries(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req req = {0};
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) +
		     LDST_ENTRIES_PER_CALL * sizeof(rsp->entry_list[0]));
	if (!rsp) {
		TEST_FAIL("get_cid_rerouter_entries", "allocation failed");
		return;
	}

	req.vppb_instance = 0;
	req.entry_count = LDST_ENTRIES_PER_CALL;
	req.start_entry_index = 0;

	rc = cxlmi_cmd_fmapi_get_cid_rerouter_entries(ep, get_tunnel_info(),
						      &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_cid_rerouter_entries", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_cid_rerouter_entries",
			  "vPPB 0 has no Re-Router entries to read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_cid_rerouter_entries", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_cid_rerouter_entries");
	if (verbose) {
		for (int i = 0; i < rsp->entry_count; i++) {
			struct cxlmi_cmd_fmapi_cid_rerouter_entry *e =
				&rsp->entry_list[i];

			printf("             [%u] pid: 0x%03x, segment: %s%u, bdf: %02x:%02x.%u\n",
			       rsp->start_entry_index + i, e->dpid & 0xfff,
			       e->dpid & (1 << 12) ? "" : "(off) ",
			       e->requester_segment, e->requester_bus,
			       e->requester_devfn >> 3, e->requester_devfn & 0x7);
		}
	}
out:
	free(rsp);
}

/* CXL r4.0 Table 7-155: the LDST Access Vector is 200h bytes */
#define LDST_ACCESS_VECTOR_SZ 0x200

static void print_ldst_access_vector(struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *rsp)
{
	printf("           num_bytes: %u, enabled PIDs:", rsp->num_bytes);
	for (unsigned int b = 0; b < rsp->num_bytes * 8; b++)
		if (rsp->vector_data[b / 8] & (1 << (b % 8)))
			printf(" 0x%03x", b);
	printf("\n");
}

static void test_get_ldst_access_vector(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + LDST_ACCESS_VECTOR_SZ);
	if (!rsp) {
		TEST_FAIL("get_ldst_access_vector", "allocation failed");
		return;
	}

	req.start_byte = 0;
	req.num_bytes = LDST_ACCESS_VECTOR_SZ;

	rc = cxlmi_cmd_fmapi_get_ldst_access_vector(ep, get_tunnel_info(),
						    &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_ldst_access_vector", "not supported");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_ldst_access_vector", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_ldst_access_vector");
	if (verbose)
		print_ldst_access_vector(rsp);
out:
	free(rsp);
}

static void test_get_vcs_ldst_access_vector(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req req = {0};
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + LDST_ACCESS_VECTOR_SZ);
	if (!rsp) {
		TEST_FAIL("get_vcs_ldst_access_vector", "allocation failed");
		return;
	}

	req.vcs_id = 0;
	req.start_byte = 0;
	req.num_bytes = LDST_ACCESS_VECTOR_SZ;

	rc = cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(ep, get_tunnel_info(),
							&req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_vcs_ldst_access_vector", "not supported");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_vcs_ldst_access_vector", "VCS 0 cannot be queried");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_vcs_ldst_access_vector", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_vcs_ldst_access_vector");
	if (verbose)
		print_ldst_access_vector(rsp);
out:
	free(rsp);
}

/*
 * The GAE commands (58h) are a host's, to the GAE of its switch: each SKIPs
 * on an endpoint that is not one, which answers Unsupported.
 */
static void test_identify_gae(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = {0};
	struct cxlmi_cmd_fmapi_identify_gae_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + sizeof(rsp->vppb_list[0]));
	if (!rsp) {
		TEST_FAIL("identify_gae", "allocation failed");
		return;
	}

	/* vPPB 0, the GAE itself */
	req.start_vppb = 0;
	req.num_vppbs = 1;

	rc = cxlmi_cmd_fmapi_identify_gae(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify_gae", "not a GAE");
		goto out;
	}
	if (rc) {
		TEST_FAIL("identify_gae", rc_str(rc));
		goto out;
	}

	TEST_PASS("identify_gae");
	if (verbose) {
		printf("           enabled PIDs: %u, threads: %u of %u available\n",
		       rsp->pid_support & CXLMI_GAE_ENABLED_PIDS_MASK,
		       rsp->available_threads, rsp->total_threads);
		for (int i = 0; i < rsp->num_vppbs; i++)
			printf("             [%u] FAST segments: %u\n",
			       rsp->start_vppb + i,
			       rsp->vppb_list[i].num_fast_segments);
	}
out:
	free(rsp);
}

static void print_pid_vector(const char *name, uint32_t start, uint32_t n,
			     const uint8_t *data)
{
	printf("           %s, %u bytes, PIDs set:", name, n);
	for (unsigned int b = 0; b < n * 8; b++)
		if (data[b / 8] & (1 << (b % 8)))
			printf(" 0x%03x", (start * 8 + b) & 0xfff);
	printf("\n");
}

static void test_get_pid_interrupt_vector(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + CXLMI_GAE_PID_VECTOR_SIZE);
	if (!rsp) {
		TEST_FAIL("get_pid_interrupt_vector", "allocation failed");
		return;
	}

	/* the whole vector, and without Clear on Read: it is left as it is */
	req.start_byte = 0;
	req.num_bytes = CXLMI_GAE_PID_VECTOR_SIZE;
	req.flags = 0;

	rc = cxlmi_cmd_fmapi_get_pid_interrupt_vector(ep, get_tunnel_info(),
						      &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_pid_interrupt_vector", "not a GAE");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_pid_interrupt_vector", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_pid_interrupt_vector");
	if (verbose)
		print_pid_vector("PID Interrupt Vector", 0, rsp->num_bytes,
				 rsp->vector_data);
out:
	free(rsp);
}

/*
 * The GMV: the first half of the PID Access Vectors. 200h bytes and a
 * 4-byte header fit a 1024-byte message.
 */
static void test_get_pid_access_vectors(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + CXLMI_GAE_PID_VECTOR_SIZE);
	if (!rsp) {
		TEST_FAIL("get_pid_access_vectors", "allocation failed");
		return;
	}

	req.start_byte = CXLMI_GAE_GMV_OFFSET;
	req.num_bytes = CXLMI_GAE_PID_VECTOR_SIZE;

	rc = cxlmi_cmd_fmapi_get_pid_access_vectors(ep, get_tunnel_info(),
						    &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_pid_access_vectors", "not a GAE");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_pid_access_vectors", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_pid_access_vectors");
	if (verbose)
		print_pid_vector("GFD Mapping Vector", 0, rsp->num_bytes,
				 rsp->vector_data);
out:
	free(rsp);
}

static void test_get_fast_idt_caps(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req req = {0};
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp rsp;
	int rc;

	req.vppb_instance = 0;
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(ep, get_tunnel_info(), &req,
					       &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_fast_idt_caps", "not a GAE");
		return;
	}
	if (rc) {
		TEST_FAIL("get_fast_idt_caps", rc_str(rc));
		return;
	}

	TEST_PASS("get_fast_idt_caps");
	if (verbose) {
		printf("           segments: %u, FSegSz: %u, IDT entries: %u, VendPrefixL0: 0x%x\n",
		       rsp.num_segments, rsp.fast_segment_size, rsp.num_idt,
		       rsp.vendprefixl0);
		printf("           fabric base: 0x%016llx, limit: 0x%016llx\n",
		       (unsigned long long)rsp.fabric_base,
		       (unsigned long long)rsp.fabric_limit);
		for (int i = 0; i < rsp.vppb_pid_list_len; i++)
			printf("             PID 0x%03x\n", rsp.vppb_pid[i]);
	}
}

static void test_get_fast_segment_entries(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req req = {0};
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + sizeof(rsp->segment_list[0]));
	if (!rsp) {
		TEST_FAIL("get_fast_segment_entries", "allocation failed");
		return;
	}

	req.vppb_instance = 0;
	req.seg_count = 1;
	req.start_seg_index = 0;

	rc = cxlmi_cmd_fmapi_get_fast_segment_entries(ep, get_tunnel_info(),
						      &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_fast_segment_entries", "not a GAE");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_fast_segment_entries",
			  "the GAE has no FAST segment to read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_fast_segment_entries", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_fast_segment_entries");
	if (verbose) {
		for (int i = 0; i < rsp->seg_count; i++) {
			struct cxlmi_cmd_fmapi_fast_segment_entry *e =
				&rsp->segment_list[i];

			printf("             [%u] valid: 0x%x, intlv: %u, gran: %u, dpid/ix: 0x%03x\n",
			       rsp->start_seg_index + i, e->valid, e->intlv,
			       e->gran, e->dpid_ix);
		}
	}
out:
	free(rsp);
}

static void test_get_idt_dpid_entries(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req req = {0};
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + sizeof(rsp->idt_dpid[0]));
	if (!rsp) {
		TEST_FAIL("get_idt_dpid_entries", "allocation failed");
		return;
	}

	req.vppb_instance = 0;
	req.idt_entry_count = 1;
	req.start_idt_entry_index = 0;

	rc = cxlmi_cmd_fmapi_get_idt_dpid_entries(ep, get_tunnel_info(), &req,
						  rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_idt_dpid_entries", "not a GAE");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_idt_dpid_entries",
			  "the GAE has no IDT entry to read");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_idt_dpid_entries", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_idt_dpid_entries");
	if (verbose) {
		for (int i = 0; i < rsp->idt_entry_count; i++)
			printf("             [%u] dpid: 0x%03x\n",
			       rsp->start_idt_entry_index + i, rsp->idt_dpid[i]);
	}
out:
	free(rsp);
}

/*
 * The status of the GAE's proxy thread for PID 0, CSN 0: none is expected
 * to be in progress
 */
static void test_get_proxy_thread_status(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req req = {0};
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp rsp;
	int rc;

	req.thread = CXLMI_GAE_PROXY_THREAD(0, 0);
	rc = cxlmi_cmd_fmapi_get_proxy_thread_status(ep, get_tunnel_info(),
						     &req, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_proxy_thread_status", "not a GAE");
		return;
	}
	if (rc) {
		TEST_FAIL("get_proxy_thread_status", rc_str(rc));
		return;
	}

	TEST_PASS("get_proxy_thread_status");
	if (verbose)
		printf("           in progress: %u, available threads: %u\n",
		       rsp.in_progress & CXLMI_GAE_PROXY_IN_PROGRESS,
		       rsp.available_threads);
}

/*
 * The GAE Management commands (59h) are the FM's, to a PBR switch: each
 * SKIPs on an endpoint that is not one, which answers Unsupported.
 */
static void test_identify_vcs_gae(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req req = {0};
	struct cxlmi_cmd_fmapi_identify_gae_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + sizeof(rsp->vppb_list[0]));
	if (!rsp) {
		TEST_FAIL("identify_vcs_gae", "allocation failed");
		return;
	}

	req.vcs_id = 0;
	req.start_vppb = 0;
	req.num_vppbs = 1;

	rc = cxlmi_cmd_fmapi_identify_vcs_gae(ep, get_tunnel_info(), &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("identify_vcs_gae", "not a PBR switch");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("identify_vcs_gae", "VCS 0 has no GAE");
		goto out;
	}
	if (rc) {
		TEST_FAIL("identify_vcs_gae", rc_str(rc));
		goto out;
	}

	TEST_PASS("identify_vcs_gae");
	if (verbose)
		printf("           enabled PIDs: %u, threads: %u of %u available, vPPBs: %u\n",
		       rsp->pid_support & CXLMI_GAE_ENABLED_PIDS_MASK,
		       rsp->available_threads, rsp->total_threads,
		       rsp->num_vppbs);
out:
	free(rsp);
}

/* The first 40h bytes of VCS 0's GMV */
static void test_get_vcs_pid_access_vectors(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req req = {0};
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *rsp;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + 0x40);
	if (!rsp) {
		TEST_FAIL("get_vcs_pid_access_vectors", "allocation failed");
		return;
	}

	req.vcs_id = 0;
	req.start_byte = CXLMI_GAE_GMV_OFFSET;
	req.num_bytes = 0x40;

	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(ep, get_tunnel_info(),
							&req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_vcs_pid_access_vectors", "not a PBR switch");
		goto out;
	}
	if (rc == CXLMI_RET_INPUT) {
		TEST_SKIP("get_vcs_pid_access_vectors", "VCS 0 has no GAE");
		goto out;
	}
	if (rc) {
		TEST_FAIL("get_vcs_pid_access_vectors", rc_str(rc));
		goto out;
	}

	TEST_PASS("get_vcs_pid_access_vectors");
	if (verbose)
		print_pid_vector("GFD Mapping Vector", 0, rsp->num_bytes,
				 rsp->vector_data);
out:
	free(rsp);
}

static void test_get_vendprefixl0_state(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req req = {0};
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp rsp;
	int rc;

	req.vcs_id = 0;
	rc = cxlmi_cmd_fmapi_get_vendprefixl0_state(ep, get_tunnel_info(), &req,
						    &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("get_vendprefixl0_state",
			  "no PBR switch with VendPrefixL0");
		return;
	}
	if (rc) {
		TEST_FAIL("get_vendprefixl0_state", rc_str(rc));
		return;
	}

	TEST_PASS("get_vendprefixl0_state");
	if (verbose)
		printf("           VendPrefixL0 enables: 0x%x\n", rsp.vendprefixl0);
}

/*
 * Tunneling Tests - Exercise commands through switch/MLD tunneling
 *
 * These tests verify that commands can be properly tunneled:
 * - Through a CXL Switch to downstream devices (DEFINE_CXLMI_TUNNEL_SWITCH)
 * - To an LD within an MLD (DEFINE_CXLMI_TUNNEL_MLD)
 * - Two hops: through switch to an LD in an MLD (DEFINE_CXLMI_TUNNEL_SWITCH_MLD)
 */

/* Why the tests that need a switch port skip, when there is none */
static const char *no_tunnel_port_reason = "no tunnel port configured";

/*
 * The tunnel tests build their paths from -p and -l only. Without the
 * hops -P and -m add, they would go to another component than the one
 * those options name.
 */
static bool skip_tunnel_test(const char *name)
{
	if (tunnel_pid < 0 && !tunnel_mhd)
		return false;
	TEST_SKIP(name, "-P and -m are not taken by the tunnel tests");
	return true;
}

static void test_tunnel_switch_identify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp rsp = {0};
	DEFINE_CXLMI_TUNNEL_SWITCH(ti, tunnel_port);
	int rc;

	if (skip_tunnel_test("tunnel_switch_identify"))
		return;
	if (tunnel_port < 0) {
		TEST_SKIP("tunnel_switch_identify", no_tunnel_port_reason);
		return;
	}

	rc = cxlmi_cmd_identify(ep, &ti, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("tunnel_switch_identify", "tunneling not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("tunnel_switch_identify", rc_str(rc));
		return;
	}

	TEST_PASS("tunnel_switch_identify");
	if (verbose) {
		printf("           [via port %d] vendor_id: 0x%04x\n",
		       tunnel_port, rsp.vendor_id);
		printf("           [via port %d] device_id: 0x%04x\n",
		       tunnel_port, rsp.device_id);
		printf("           [via port %d] component_type: %u\n",
		       tunnel_port, rsp.component_type);
	}
}

static void test_tunnel_switch_get_health_info(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_health_info_rsp rsp = {0};
	DEFINE_CXLMI_TUNNEL_SWITCH(ti, tunnel_port);
	int rc;

	if (skip_tunnel_test("tunnel_switch_get_health_info"))
		return;
	if (tunnel_port < 0) {
		TEST_SKIP("tunnel_switch_get_health_info", no_tunnel_port_reason);
		return;
	}

	rc = cxlmi_cmd_memdev_get_health_info(ep, &ti, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("tunnel_switch_get_health_info", "not supported via tunnel");
		return;
	}
	if (rc) {
		TEST_FAIL("tunnel_switch_get_health_info", rc_str(rc));
		return;
	}

	TEST_PASS("tunnel_switch_get_health_info");
	if (verbose) {
		printf("           [via port %d] health_status: 0x%02x\n",
		       tunnel_port, rsp.health_status);
		printf("           [via port %d] device_temperature: %d C\n",
		       tunnel_port, rsp.device_temperature);
	}
}

static void test_tunnel_mld_identify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp rsp = {0};
	DEFINE_CXLMI_TUNNEL_MLD(ti, tunnel_ld);
	int rc;

	if (skip_tunnel_test("tunnel_mld_identify"))
		return;
	if (tunnel_ld < 0) {
		TEST_SKIP("tunnel_mld_identify", "no tunnel LD configured");
		return;
	}
	/*
	 * A single hop to an LD needs the endpoint to be the MLD: a switch
	 * takes the LD-ID as an Egress Port ID (CXL r4.0 Section 7.6.7.3.1).
	 * Through a switch, tunnel_switch_mld_identify is the test.
	 */
	if (tunnel_port >= 0) {
		TEST_SKIP("tunnel_mld_identify", "the endpoint is a switch, not an MLD");
		return;
	}

	rc = cxlmi_cmd_identify(ep, &ti, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("tunnel_mld_identify", "MLD tunneling not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("tunnel_mld_identify", rc_str(rc));
		return;
	}

	TEST_PASS("tunnel_mld_identify");
	if (verbose) {
		printf("           [via LD %d] vendor_id: 0x%04x\n",
		       tunnel_ld, rsp.vendor_id);
		printf("           [via LD %d] device_id: 0x%04x\n",
		       tunnel_ld, rsp.device_id);
	}
}

static void test_tunnel_switch_mld_identify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_identify_rsp rsp = {0};
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(ti, tunnel_port, tunnel_ld);
	int rc;

	if (skip_tunnel_test("tunnel_switch_mld_identify"))
		return;
	if (tunnel_port < 0) {
		TEST_SKIP("tunnel_switch_mld_identify", no_tunnel_port_reason);
		return;
	}
	if (tunnel_ld < 0) {
		TEST_SKIP("tunnel_switch_mld_identify", "no tunnel LD configured");
		return;
	}

	rc = cxlmi_cmd_identify(ep, &ti, &rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("tunnel_switch_mld_identify", "two-hop tunneling not supported");
		return;
	}
	if (rc) {
		TEST_FAIL("tunnel_switch_mld_identify", rc_str(rc));
		return;
	}

	TEST_PASS("tunnel_switch_mld_identify");
	if (verbose) {
		printf("           [via port %d, LD %d] vendor_id: 0x%04x\n",
		       tunnel_port, tunnel_ld, rsp.vendor_id);
		printf("           [via port %d, LD %d] device_id: 0x%04x\n",
		       tunnel_port, tunnel_ld, rsp.device_id);
	}
}

static void run_tunnel_tests(struct cxlmi_endpoint *ep)
{
	printf("\n[Tunneling Tests]\n");

	/* Test tunneling through switch to downstream device */
	test_tunnel_switch_identify(ep);
	test_tunnel_switch_get_health_info(ep);

	/* Test tunneling to LD within MLD */
	test_tunnel_mld_identify(ep);

	/* Test two-hop tunneling: switch -> MLD -> LD */
	test_tunnel_switch_mld_identify(ep);
}

/*
 * Auto-detect tunnel targets by querying the switch
 *
 * When no tunneling option was given, this queries the switch for a DSP
 * with an MLD attached, and takes that port and its LD 0 as the targets
 * of the tunnel tests.
 */
static void auto_detect_tunnel_targets(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp id = {0};
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *rsp;
	int rc, num_active_ports, port_idx;

	/* Skip auto-detection if any tunneling option was given */
	if (get_tunnel_info())
		return;

	rc = cxlmi_cmd_fmapi_identify_sw_device(ep, get_tunnel_info(), &id);
	if (rc)
		return;

	/* Count active ports from bitmask */
	num_active_ports = 0;
	for (int i = 0; i < 256; i++) {
		if (id.active_port_bitmask[i / 8] & (1 << (i % 8)))
			num_active_ports++;
	}

	if (num_active_ports == 0)
		return;

	req = calloc(1, sizeof(*req) + num_active_ports);
	rsp = calloc(1, sizeof(*rsp) + num_active_ports * sizeof(rsp->ports[0]));
	if (!req || !rsp) {
		free(req);
		free(rsp);
		return;
	}

	/* Request only active ports based on bitmask */
	req->num_ports = num_active_ports;
	port_idx = 0;
	for (int i = 0; i < 256 && port_idx < num_active_ports; i++) {
		if (id.active_port_bitmask[i / 8] & (1 << (i % 8)))
			req->ports[port_idx++] = i;
	}

	rc = cxlmi_cmd_fmapi_get_phys_port_state(ep, get_tunnel_info(), req, rsp);
	if (rc) {
		free(req);
		free(rsp);
		return;
	}

	/*
	 * Find the first DSP with an MLD attached: a switch tunnels only to
	 * its MLD Ports (CXL r4.0 Section 7.6.7.3.1). Of byte 1, only
	 * Bits[3:0] are the Current Port Configuration State, 3h being DSP,
	 * and Connected Device Type 05h is a Type 3 MLD (Table 7-21).
	 */
	no_tunnel_port_reason = "no MLD port found";
	for (int i = 0; i < rsp->num_ports; i++) {
		if ((rsp->ports[i].config_state & 0xf) != 3 ||
		    rsp->ports[i].conn_dev_type != 5)
			continue;

		tunnel_port = rsp->ports[i].port_id;
		/* An MLD has at least one LD (Table 8-54), so an LD 0 */
		tunnel_ld = 0;
		if (verbose)
			printf("  Auto-detected MLD port %d (Supported LD Count %u), LD %d\n",
			       tunnel_port, rsp->ports[i].supported_ld_count,
			       tunnel_ld);
		break;
	}

	free(req);
	free(rsp);
}

static void run_tests(struct cxlmi_endpoint *ep)
{
	printf("\n[FM-API Command Set]\n");

	/* Physical Switch Commands */
	test_identify_sw_device(ep);
	test_get_phys_port_state(ep);
	test_phys_port_control(ep);
	test_send_ppb_cxlio_config_request(ep);

	/* Domain Validation Commands */
	test_get_domain_validation_sv_state(ep);
	test_set_domain_validation_sv(ep);
	test_get_vcs_domain_validation_sv_state(ep);
	test_get_domain_validation_sv(ep);

	/* Virtual Switch Commands */
	test_bind_vppb(ep);
	test_unbind_vppb(ep);
	test_generate_aer_event(ep);

	/* MLD Port Commands */
	test_send_ld_cxlio_config_request(ep);
	test_send_ld_cxlio_mem_request(ep);

	/* MLD Component Commands */
	test_get_ld_info(ep);
	test_get_ld_allocations(ep);
	test_set_ld_allocations(ep);

	/* QoS Commands */
	test_get_qos_control(ep);
	test_set_qos_control(ep);
	test_get_qos_status(ep);
	test_get_qos_allocated_bw(ep);
	test_set_qos_allocated_bw(ep);
	test_get_qos_bw_limit(ep);
	test_set_qos_bw_limit(ep);

	/* Multi-Headed Device Commands */
	test_get_multiheaded_info(ep);
	test_get_head_info(ep);

	/* Dynamic Capacity Commands */
	test_get_dcd_info(ep);
	test_get_host_dc_region_config(ep);
	test_set_dc_region_config(ep);
	test_get_dc_region_extent_lists(ep);
	test_initiate_dc_add_zero_length(ep);
	test_initiate_dc_release_zero_length(ep);
	test_dc_add_reference(ep);
	test_dc_remove_reference(ep);
	test_dc_list_tags(ep);

	/* PBR Switch Commands */
	test_identify_pbr_switch(ep);
	test_get_pbr_link_partner_info(ep);
	test_get_pid_target_list(ep);
	test_get_pid_binding(ep);
	test_get_table_descriptors(ep);
	test_get_drt(ep);
	test_get_rgt(ep);
	test_get_ldst_idt_caps(ep);
	test_get_ldst_segment_entries(ep);
	test_get_ldst_idt_dpid_entries(ep);
	test_get_cid_rerouter_entries(ep);
	test_get_ldst_access_vector(ep);
	test_get_vcs_ldst_access_vector(ep);

	/* GAE Commands */
	test_identify_gae(ep);
	test_get_pid_interrupt_vector(ep);
	test_get_pid_access_vectors(ep);
	test_get_fast_idt_caps(ep);
	test_get_fast_segment_entries(ep);
	test_get_idt_dpid_entries(ep);
	test_get_proxy_thread_status(ep);

	/* GAE Management Commands */
	test_identify_vcs_gae(ep);
	test_get_vcs_pid_access_vectors(ep);
	test_get_vendprefixl0_state(ep);

	/* Auto-detect tunnel targets and run tunneling tests */
	auto_detect_tunnel_targets(ep);
	run_tunnel_tests(ep);
}

static void usage(const char *progname)
{
	fprintf(stderr, "Usage: %s [options] <target>\n", progname);
	print_target_usage();
	print_tunnel_usage();
	fprintf(stderr, "\nGeneral Options:\n");
	fprintf(stderr, "  -v, --verbose         Show detailed response data\n");
	fprintf(stderr, "  -h, --help            Show this help\n");
	fprintf(stderr, "\nNotes:\n");
	fprintf(stderr, "  If no tunneling options specified, auto-detection is attempted.\n");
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
	printf("  libcxlmi FM-API Command Set Tests\n");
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
