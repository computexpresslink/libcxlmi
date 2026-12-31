// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <ccan/array_size/array_size.h>
#include <ccan/minmax/minmax.h>
#include <ccan/endian/endian.h>

#include <libcxlmi.h>

#include "private.h"

#define CXL_CAPACITY_MULTIPLIER   (256 * 1024 * 1024)

/*
 * The largest payload the library sends or asks for: 1 MiB, the largest
 * mailbox payload. A mailbox's Payload Size is a power of two, and Linux
 * caps it at 1 MiB (drivers/cxl/pci.c), so a payload of 1 MiB is one a
 * mailbox can carry whole. The CCI message's Message Payload Length is a
 * 21-bit field (CXL r4.0 Table 7-16), so this is not the field's limit.
 */
#define CCI_MAX_PAYLOAD 0x100000

/*
 * Whether a request of @hdr bytes followed by @data_sz bytes of caller data
 * fits in Message Payload Length[20:0] (CXL r4.0 Table 7-16). A longer one
 * cannot be encoded, as the field would carry its length cut to 21 bits;
 * nor can one whose size wraps a size_t. Whether the component takes that
 * much is its own to say (Section 8.2.10, Invalid Payload Length).
 */
static bool cci_req_data_fits(struct cxlmi_endpoint *ep, const char *what,
			      size_t hdr, size_t data_sz)
{
	if (data_sz <= CXLMI_CCI_PL_LENGTH_MAX - hdr)
		return true;

	cxlmi_msg(ep->ctx, LOG_ERR,
		  "%s: %zu bytes of data do not fit in a request\n",
		  what, data_sz);
	return false;
}

/*
 * Whether a response of @hdr bytes followed by the @data_sz bytes of data
 * the caller asks for is one the library asks for (CCI_MAX_PAYLOAD): the
 * response buffer is sized by their sum, which more would wrap in a 32-bit
 * size_t, leaving the buffer shorter than what is read from it.
 */
static bool cci_rsp_data_fits(struct cxlmi_endpoint *ep, const char *what,
			      size_t hdr, uint32_t data_sz)
{
	if (data_sz <= CCI_MAX_PAYLOAD - hdr)
		return true;

	cxlmi_msg(ep->ctx, LOG_ERR,
		  "%s: %u bytes of data do not fit in a response\n",
		  what, data_sz);
	return false;
}

/*
 * A 2's complement 16-bit field (the temperatures of CXL r4.0 Tables 8-315
 * to 8-317), byte-swapped as the unsigned value of its bits: converting a
 * uint16_t above 7FFFh to int16_t is implementation-defined, copying the
 * bits is not.
 */
static inline int16_t le16_to_cpu_s16(int16_t le_val)
{
	uint16_t u;
	int16_t v;

	memcpy(&u, &le_val, sizeof(u));
	u = le16_to_cpu(u);
	memcpy(&v, &u, sizeof(v));
	return v;
}

static inline int16_t cpu_to_le16_s16(int16_t val)
{
	uint16_t u;
	int16_t le_val;

	memcpy(&u, &val, sizeof(u));
	u = cpu_to_le16(u);
	memcpy(&le_val, &u, sizeof(le_val));
	return le_val;
}

CXLMI_EXPORT int cxlmi_cmd_identify(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_identify_rsp *ret)
{
	int rc;
	ssize_t rsp_sz;
	struct cxlmi_cmd_identify_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 18);

	arm_cci_request(ep, &req, 0, INFOSTAT, IS_IDENTIFY);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_identify_rsp *)rsp->payload;

	ret->vendor_id = le16_to_cpu(rsp_pl->vendor_id);
	ret->device_id = le16_to_cpu(rsp_pl->device_id);
	ret->subsys_vendor_id = le16_to_cpu(rsp_pl->subsys_vendor_id);
	ret->subsys_id = le16_to_cpu(rsp_pl->subsys_id);
	ret->serial_num = le64_to_cpu(rsp_pl->serial_num);
	ret->max_msg_size = rsp_pl->max_msg_size;
	ret->component_type = rsp_pl->component_type;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_bg_op_status(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_bg_op_status_rsp *ret)
{
	struct cxlmi_cmd_bg_op_status_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);

	arm_cci_request(ep, &req, 0, INFOSTAT, BACKGROUND_OPERATION_STATUS);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_bg_op_status_rsp *)rsp->payload;
	ret->status = rsp_pl->status;
	ret->opcode = le16_to_cpu(rsp_pl->opcode);
	ret->returncode = le16_to_cpu(rsp_pl->returncode);
	ret->vendor_ext_status = le16_to_cpu(rsp_pl->vendor_ext_status);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_get_response_msg_limit(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_get_response_msg_limit_rsp *ret)
{
	struct cxlmi_cmd_get_response_msg_limit_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	arm_cci_request(ep, &req, 0, INFOSTAT, GET_RESP_MSG_LIMIT);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_response_msg_limit_rsp *)rsp->payload;
	ret->limit = rsp_pl->limit;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_set_response_msg_limit(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_set_response_msg_limit_req *in,
					  struct cxlmi_cmd_set_response_msg_limit_rsp *ret)
{
	struct cxlmi_cmd_set_response_msg_limit_req *req_pl;
	struct cxlmi_cmd_set_response_msg_limit_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), INFOSTAT, SET_RESP_MSG_LIMIT);

	req_pl = (struct cxlmi_cmd_set_response_msg_limit_req *)req->payload;
	req_pl->limit = in->limit;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_set_response_msg_limit_rsp *)rsp->payload;
	ret->limit = rsp_pl->limit;
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_request_bg_op_abort(struct cxlmi_endpoint *ep,
					       struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_cci_msg req, rsp;

	arm_cci_request(ep, &req, 0, INFOSTAT, BACKGROUND_OPERATION_ABORT);

	return send_cmd_cci(ep, ti, &req, sizeof(req),
			    &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * A response says how many list entries it holds. The response buffer and
 * the caller's are sized for the number that was asked for, so a device
 * that claims more would have the copy run past both. Such a response
 * fails the command with -EOVERFLOW, which tells it from a malformed one
 * (-EPROTO). The count is checked before the response's length, so a
 * count past what was asked for is EOVERFLOW whether or not the response
 * holds that many entries.
 */
static bool cci_list_fits(struct cxlmi_endpoint *ep, const char *what,
			  uint32_t returned, uint32_t asked)
{
	if (returned <= asked)
		return true;

	cxlmi_msg(ep->ctx, LOG_ERR, "%u %s returned, room for %u\n",
		  returned, what, asked);
	return false;
}

/*
 * A response says how many entries (or bytes) follow its fixed part of
 * @fixed bytes, each of @entry bytes, and @tail bytes of fields after
 * them. A reply that does not hold them all is malformed: it fails the
 * command with -EPROTO, and is not read as entries of 0 from the zeroed
 * rest of the buffer. Bytes after them are fields appended by a later
 * revision (CXL r4.0 Section 8.2.10), and are not looked at. Checked
 * after cci_list_fits(), so that a count past what was asked for is
 * -EOVERFLOW; the payload length is of what the reply holds, cut to the
 * buffer, which has room for the count asked for. Divided, not
 * multiplied, so that no count wraps the size.
 */
static bool cci_list_held(struct cxlmi_endpoint *ep, const char *what,
			  const struct cxlmi_cci_msg *rsp, size_t fixed,
			  size_t entry, uint32_t count, size_t tail)
{
	size_t pl_len = cci_msg_pl_length(rsp);

	if (pl_len >= fixed + tail && (pl_len - fixed - tail) / entry >= count)
		return true;

	cxlmi_msg(ep->ctx, LOG_ERR, "%u %s reported in a %zu byte reply\n",
		  count, what, pl_len);
	return false;
}

/*
 * Size of a response message made of a fixed part and of up to @count
 * entries. A count that is more than a message can carry is brought down
 * to what fits, as the multiplication would otherwise wrap a 32-bit size_t
 * and leave the buffer shorter than the entries read from it.
 */
static size_t cci_rsp_size(size_t fixed, size_t entry, uint32_t *count)
{
	uint32_t max = (CCI_MAX_PAYLOAD - fixed) / entry;

	if (*count > max)
		*count = max;

	return sizeof(struct cxlmi_cci_msg) + fixed + *count * entry;
}

/*
 * Size of a response message of a list the request cannot limit: a fixed
 * part of @fixed bytes, then entries of @entry bytes, of which the caller
 * has room for @room. *@count is set to the entries the message has room
 * for: @room, brought down to what a message carries.
 */
static size_t cci_rsp_room(size_t fixed, size_t entry, size_t room,
			   uint32_t *count)
{
	*count = room < CCI_MAX_PAYLOAD ? room : CCI_MAX_PAYLOAD;

	return cci_rsp_size(fixed, entry, count);
}

CXLMI_EXPORT int cxlmi_cmd_get_event_records(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_get_event_records_req *in,
				     struct cxlmi_cmd_get_event_records_rsp *ret,
				     size_t max_records)
{
	struct cxlmi_cmd_get_event_records_rsp *rsp_pl;
	struct cxlmi_cmd_get_event_records_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz, rsp_sz_min, req_sz;
	uint32_t room;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->records) != 0x80);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x20);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), EVENTS, GET_RECORDS);
	req_pl = (struct cxlmi_cmd_get_event_records_req *)req->payload;
	req_pl->event_log = in->event_log;

	/*
	 * The device returns as many records as fit in its output payload
	 * (CXL r4.0 Section 8.2.10.2.2): make room for what the caller has.
	 */
	rsp_sz = cci_rsp_room(sizeof(*rsp_pl), sizeof(*rsp_pl->records),
			      max_records, &room);
	rsp_sz_min = sizeof(*rsp) + sizeof(struct cxlmi_cmd_get_event_records_rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_event_records_rsp *)rsp->payload;
	ret->flags = rsp_pl->flags;
	ret->overflow_err_count = le16_to_cpu(rsp_pl->overflow_err_count);
	ret->first_overflow_timestamp =
		le64_to_cpu(rsp_pl->first_overflow_timestamp);
	ret->last_overflow_timestamp =
		le64_to_cpu(rsp_pl->last_overflow_timestamp);
	ret->record_count = le16_to_cpu(rsp_pl->record_count);
	if (!cci_list_fits(ep, "event records", ret->record_count, room)) {
		ret->record_count = 0;
		return -EOVERFLOW;
	}
	/* 20h, then Event Record Count records of 80h (Tables 8-232, 8-221) */
	if (!cci_list_held(ep, "event records", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->records), ret->record_count, 0)) {
		ret->record_count = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->record_count; i++) {
		memcpy(ret->records[i].uuid, rsp_pl->records[i].uuid, 0x10);
		ret->records[i].length = rsp_pl->records[i].length;
		memcpy(ret->records[i].flags, rsp_pl->records[i].flags,
		       sizeof(rsp_pl->records[i].flags));
		ret->records[i].handle = le16_to_cpu(rsp_pl->records[i].handle);
		ret->records[i].related_handle =
			le16_to_cpu(rsp_pl->records[i].related_handle);
		ret->records[i].timestamp =
			le64_to_cpu(rsp_pl->records[i].timestamp);
		ret->records[i].maint_op_class =
			rsp_pl->records[i].maint_op_class;
		ret->records[i].maint_op_subclass =
			rsp_pl->records[i].maint_op_subclass;
		ret->records[i].ld_id = le16_to_cpu(rsp_pl->records[i].ld_id);
		ret->records[i].head_id = rsp_pl->records[i].head_id;
		memcpy(ret->records[i].data, rsp_pl->records[i].data,
		       sizeof(rsp_pl->records[i].data));
	}

	return rc;
}

/* CXL r4.0 Table 8-233 01h: Clear All Events is bit 0, bits 7:1 are reserved */
#define CLEAR_EVENT_FLAGS_DEFINED	0x01

CXLMI_EXPORT int cxlmi_cmd_clear_event_records(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_clear_event_records_req *in)
{
	struct cxlmi_cmd_clear_event_records_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	ssize_t req_sz, handles_sz = (in->nr_recs) * sizeof(*(in->handles));
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);

	req_sz = sizeof(*req_pl) + handles_sz + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + handles_sz, EVENTS, CLEAR_RECORDS);
	req_pl = (struct cxlmi_cmd_clear_event_records_req *)req->payload;

	req_pl->event_log = in->event_log;
	req_pl->clear_flags = in->clear_flags & CLEAR_EVENT_FLAGS_DEFINED;
	req_pl->nr_recs = in->nr_recs;
	for (i = 0; i < in->nr_recs; i++)
		req_pl->handles[i] = cpu_to_le16(in->handles[i]);

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

CXLMI_EXPORT int
cxlmi_cmd_get_event_interrupt_policy(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_get_event_interrupt_policy_rsp *ret)
{
	struct cxlmi_cmd_get_event_interrupt_policy_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 5);

	arm_cci_request(ep, &req, 0, EVENTS, GET_EVENT_IRQ_POL);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/*
	 * A CXL 2.0 device's reply ends before the Dynamic Capacity byte; as
	 * the rest of the buffer is zeroed, dcd_settings reads 0 (CXL r4.0
	 * Section 8.2.10: "software ... can use the 0 value or the payload
	 * size to detect components that do not support the new field")
	 */
	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz,
			  rsp_sz - sizeof(rsp_pl->dcd_settings));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_event_interrupt_policy_rsp *)rsp->payload;
	ret->informational_settings = rsp_pl->informational_settings;
	ret->warning_settings = rsp_pl->warning_settings;
	ret->failure_settings = rsp_pl->failure_settings;
	ret->fatal_settings = rsp_pl->fatal_settings;
	ret->dcd_settings = rsp_pl->dcd_settings;

	return rc;
}

/*
 * CXL r4.0 Table 8-235: Interrupt Mode is bits 1:0 of each settings byte,
 * and FW Interrupt Message Number bits 7:4 of the four Event Log ones;
 * bits 3:2, and bits 7:2 of the Dynamic Capacity one, are reserved
 */
#define LOG_IRQ_SETTINGS_DEFINED	0xf3
#define DCD_IRQ_SETTINGS_DEFINED	0x03

CXLMI_EXPORT int
cxlmi_cmd_set_event_interrupt_policy(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_set_event_interrupt_policy_req *in)
{
	struct cxlmi_cmd_set_event_interrupt_policy_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, pl_sz;
	uint8_t dcd_settings;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 5);

	dcd_settings = in->dcd_settings & DCD_IRQ_SETTINGS_DEFINED;

	/*
	 * The Dynamic Capacity byte is not part of the Minimum Input Payload
	 * Length (CXL r4.0 Table 8-235), and a component treats what is not
	 * sent as 0 (Section 8.2.10). Left out when it is 0, the request is
	 * one a CXL 2.0 device, which has no such byte, takes as well.
	 */
	pl_sz = sizeof(*in);
	if (!dcd_settings)
		pl_sz -= sizeof(in->dcd_settings);

	req_sz = sizeof(*req) + pl_sz;
	req = calloc(1, sizeof(*req) + sizeof(*in));
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, pl_sz, EVENTS, SET_EVENT_IRQ_POL);

	req_pl = (struct cxlmi_cmd_set_event_interrupt_policy_req *)req->payload;
	req_pl->informational_settings =
		in->informational_settings & LOG_IRQ_SETTINGS_DEFINED;
	req_pl->warning_settings = in->warning_settings & LOG_IRQ_SETTINGS_DEFINED;
	req_pl->failure_settings = in->failure_settings & LOG_IRQ_SETTINGS_DEFINED;
	req_pl->fatal_settings = in->fatal_settings & LOG_IRQ_SETTINGS_DEFINED;
	req_pl->dcd_settings = dcd_settings;

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

CXLMI_EXPORT int
cxlmi_cmd_get_mctp_event_interrupt_policy(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp *ret)
{
	struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	arm_cci_request(ep, &req, 0, EVENTS, GET_MCTP_EVENT_IRQ_POL);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp *)rsp->payload;
	ret->event_interrupt_settings = le16_to_cpu(rsp_pl->event_interrupt_settings);

	return rc;
}

CXLMI_EXPORT int
cxlmi_cmd_set_mctp_event_interrupt_policy(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_set_mctp_event_interrupt_policy_req *in,
			  struct cxlmi_cmd_set_mctp_event_interrupt_policy_rsp *ret)
{
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_req *req_pl;
	struct cxlmi_cmd_set_mctp_event_interrupt_policy_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl) != 2);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), EVENTS, SET_MCTP_EVENT_IRQ_POL);

	req_pl = (struct cxlmi_cmd_set_mctp_event_interrupt_policy_req *)req->payload;
	/* Reserved message bits should be cleared by the sender */
	req_pl->event_interrupt_settings =
		cpu_to_le16(in->event_interrupt_settings &
			    CXLMI_EVENT_NOTIFY_DEFINED);

	/*
	 * The output payload is the policy as set, in the same layout as the
	 * input (Table 8-236): a successful response without it is not one
	 * Table 8-236 allows, and fails -EPROTO.
	 */
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_set_mctp_event_interrupt_policy_rsp *)rsp->payload;
	ret->event_interrupt_settings =
		le16_to_cpu(rsp_pl->event_interrupt_settings);
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_event_notification(struct cxlmi_endpoint *ep,
				      struct cxlmi_tunnel_info *ti,
				      struct cxlmi_cmd_event_notification_req *in)
{
	struct cxlmi_cmd_event_notification_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), EVENTS, NOTIFICATION);

	req_pl = (struct cxlmi_cmd_event_notification_req *)req->payload;
	/* Reserved message bits should be cleared by the sender */
	req_pl->event = cpu_to_le16(in->event & CXLMI_EVENT_NOTIFY_DEFINED);

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

/* A PBR PID is bits 11:0 of its 16-bit field; bits 15:12 are reserved */
#define CXLMI_PBR_PID_MASK 0x0fff

/* Table 8-238 1Ch: bits 5:1; Table 8-241 04h: bits 3:1 and 5 */
#define GFD_NOTIFY_FLAGS	0x003e
#define GFD_TO_GAE_NOTIFY_FLAGS	0x002e

/*
 * CXL r4.0 Table 8-240: the bits of the Notification Type Trigger that are
 * defined for each GFD Notification Type, the others being reserved. A type
 * with no row in the table, GFD Extent List Change or a reserved encoding,
 * has no bit that the table reserves: its trigger goes as given.
 */
static uint8_t gfd_notify_trigger_defined(uint8_t type)
{
	static const uint8_t defined[] = {
		[CXLMI_GFD_NOTIFY_TYPE_NO_OP]			= 0x00,
		[CXLMI_GFD_NOTIFY_TYPE_STANDARD_EVENT]		= 0x00,
		[CXLMI_GFD_NOTIFY_TYPE_ACCESS_ERROR]		= 0x0f,
		[CXLMI_GFD_NOTIFY_TYPE_UNRECOGNIZED_REQUEST]	= 0x03,
		[CXLMI_GFD_NOTIFY_TYPE_UNEXPECTED_PACKET]	= 0x00,
		[CXLMI_GFD_NOTIFY_TYPE_INVALID_INPUT]		= 0x00,
		[CXLMI_GFD_NOTIFY_TYPE_PERSISTENT_FLUSH_FAILURE] = 0x07,
		[CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_NON_FATAL]	= 0x0f,
		[CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_FATAL]	= 0x03,
		[CXLMI_GFD_NOTIFY_TYPE_HEALTH_ALERTS]		= 0x1f,
	};

	if (type >= ARRAY_SIZE(defined))
		return 0xff;
	return defined[type];
}

CXLMI_EXPORT int cxlmi_cmd_gfd_enhanced_event_notification(
	struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_gfd_enhanced_event_notification_req *in)
{
	struct cxlmi_cmd_gfd_enhanced_event_notification_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x28);
	CXLMI_BUILD_BUG_ON(GFD_NOTIFY_FLAGS !=
			   (CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED |
			    CXLMI_GFD_NOTIFY_DPA_VALID |
			    CXLMI_GFD_NOTIFY_HPA_VALID |
			    CXLMI_GFD_NOTIFY_GRPID_VALID |
			    CXLMI_GFD_NOTIFY_MEM_REQ_OPCODE_VALID));

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), EVENTS,
			GFD_ENHANCED_NOTIFICATION);

	req_pl = (struct cxlmi_cmd_gfd_enhanced_event_notification_req *)
		req->payload;
	req_pl->pbr_id = cpu_to_le16(in->pbr_id & CXLMI_PBR_PID_MASK);
	req_pl->events = cpu_to_le16(in->events & CXLMI_EVENT_NOTIFY_DEFINED);
	req_pl->notification_type = in->notification_type;
	req_pl->trigger = in->trigger &
		gfd_notify_trigger_defined(in->notification_type);
	req_pl->rpid = cpu_to_le16(in->rpid & CXLMI_PBR_PID_MASK);
	req_pl->dpa = cpu_to_le64(in->dpa);
	req_pl->hpa = cpu_to_le64(in->hpa);
	req_pl->grp_id = cpu_to_le16(in->grp_id);
	req_pl->mem_req_opcode =
		in->mem_req_opcode & CXLMI_GFD_NOTIFY_MEM_REQ_OPCODE_MASK;
	req_pl->flags = cpu_to_le16(in->flags & GFD_NOTIFY_FLAGS);
	req_pl->event_record_handle = cpu_to_le16(in->event_record_handle);
	req_pl->timestamp = cpu_to_le64(in->timestamp);

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_gfd_to_gae_enhanced_event_notification(
	struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req *in)
{
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != CXLMI_GAM_ENTRY_SIZE);
	CXLMI_BUILD_BUG_ON(GFD_TO_GAE_NOTIFY_FLAGS !=
			   (CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED |
			    CXLMI_GFD_NOTIFY_DPA_VALID |
			    CXLMI_GFD_NOTIFY_HPA_VALID |
			    CXLMI_GFD_NOTIFY_MEM_REQ_OPCODE_VALID));

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), EVENTS,
			GFD_TO_GAE_ENHANCED_NOTIFICATION);

	req_pl = (struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req *)
		req->payload;
	req_pl->pbr_id = cpu_to_le16(in->pbr_id & CXLMI_PBR_PID_MASK);
	req_pl->notification_type = in->notification_type;
	req_pl->mem_req_opcode =
		in->mem_req_opcode & CXLMI_GFD_NOTIFY_MEM_REQ_OPCODE_MASK;
	/* Request Associated is hardwired to 1 */
	req_pl->flags = cpu_to_le16((in->flags & GFD_TO_GAE_NOTIFY_FLAGS) |
				    CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED);
	req_pl->rpid = cpu_to_le16(in->rpid & CXLMI_PBR_PID_MASK);
	req_pl->dpa = cpu_to_le64(in->dpa);
	req_pl->hpa = cpu_to_le64(in->hpa);
	req_pl->timestamp = cpu_to_le64(in->timestamp);

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

/*
 * The bits of a GAM Buffer value, Tables 8-242 and 8-243: Valid, Buffer
 * Overflow or Clear Overflow, the address bits 51:5 and the index bits
 * 63:56; not the reserved bits 4:2 and 55:52
 */
#define GAM_BUFFER_DEFINED	0xff0fffffffffffe3ULL

CXLMI_EXPORT int cxlmi_cmd_get_gam_buffer(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_get_gam_buffer_rsp *ret)
{
	struct cxlmi_cmd_get_gam_buffer_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);
	CXLMI_BUILD_BUG_ON(GAM_BUFFER_DEFINED !=
			   (CXLMI_GAM_BUFFER_VALID | CXLMI_GAM_BUFFER_OVERFLOW |
			    CXLMI_GAM_BUFFER_ADDR_MASK |
			    0xffULL << CXLMI_GAM_BUFFER_INDEX_SHIFT));

	arm_cci_request(ep, &req, 0, EVENTS, GET_GAM_BUFFER);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_gam_buffer_rsp *)rsp->payload;
	ret->gam_buffer = le64_to_cpu(rsp_pl->gam_buffer) & GAM_BUFFER_DEFINED;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_set_gam_buffer(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_set_gam_buffer_req *in)
{
	struct cxlmi_cmd_set_gam_buffer_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), EVENTS, SET_GAM_BUFFER);

	req_pl = (struct cxlmi_cmd_set_gam_buffer_req *)req->payload;
	req_pl->gam_buffer = cpu_to_le64(in->gam_buffer & GAM_BUFFER_DEFINED);

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_get_fw_info(struct cxlmi_endpoint *ep,
				       struct cxlmi_tunnel_info *ti,
				       struct cxlmi_cmd_get_fw_info_rsp *ret)
{
	struct cxlmi_cmd_get_fw_info_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x50);

	arm_cci_request(ep, &req, 0, FIRMWARE_UPDATE, GET_INFO);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_fw_info_rsp *)rsp->payload;
	ret->slots_supported = rsp_pl->slots_supported;
	ret->slot_info = rsp_pl->slot_info;
	ret->caps = rsp_pl->caps;
	memcpy(ret->fw_rev1, rsp_pl->fw_rev1, sizeof(rsp_pl->fw_rev1));
	memcpy(ret->fw_rev2, rsp_pl->fw_rev2, sizeof(rsp_pl->fw_rev2));
	memcpy(ret->fw_rev3, rsp_pl->fw_rev3, sizeof(rsp_pl->fw_rev3));
	memcpy(ret->fw_rev4, rsp_pl->fw_rev4, sizeof(rsp_pl->fw_rev4));

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_transfer_fw(struct cxlmi_endpoint *ep,
				       struct cxlmi_tunnel_info *ti,
				       struct cxlmi_cmd_transfer_fw_req *in,
				       size_t data_sz)
{
	struct cxlmi_cmd_transfer_fw_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	ssize_t req_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x80);

	if (!cci_req_data_fits(ep, "Transfer FW", sizeof(*req_pl), data_sz))
		return -EINVAL;

	req_sz = sizeof(*req_pl) + data_sz + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + data_sz, FIRMWARE_UPDATE, TRANSFER);
	req_pl = (struct cxlmi_cmd_transfer_fw_req *)req->payload;

	req_pl->action = in->action;
	req_pl->slot = in->slot;
	req_pl->offset = cpu_to_le32(in->offset);
	memcpy(req_pl->data, in->data, data_sz);

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_activate_fw(struct cxlmi_endpoint *ep,
				       struct cxlmi_tunnel_info *ti,
				       struct cxlmi_cmd_activate_fw_req *in)
{
	struct cxlmi_cmd_activate_fw_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), FIRMWARE_UPDATE, ACTIVATE);

	req_pl = (struct cxlmi_cmd_activate_fw_req *)req->payload;
	req_pl->action = in->action;
	req_pl->slot = in->slot;

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_get_timestamp(struct cxlmi_endpoint *ep,
					 struct cxlmi_tunnel_info *ti,
					 struct cxlmi_cmd_get_timestamp_rsp *ret)
{
	struct cxlmi_cmd_get_timestamp_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);

	arm_cci_request(ep, &req, 0, TIMESTAMP, GET);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_timestamp_rsp *)rsp->payload;
	ret->timestamp = le64_to_cpu(rsp_pl->timestamp);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_set_timestamp(struct cxlmi_endpoint *ep,
					 struct cxlmi_tunnel_info *ti,
					 struct cxlmi_cmd_set_timestamp_req *in)
{
	struct cxlmi_cmd_set_timestamp_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), TIMESTAMP, SET);

	req_pl = (struct cxlmi_cmd_set_timestamp_req *)req->payload;
	req_pl->timestamp = cpu_to_le64(in->timestamp);

	return send_cmd_cci(ep, ti, req, req_sz,
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_get_supported_logs(struct cxlmi_endpoint *ep,
				      struct cxlmi_tunnel_info *ti,
				      struct cxlmi_cmd_get_supported_logs_rsp *ret,
				      size_t max_entries)
{
	struct cxlmi_cmd_get_supported_logs_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp;
	uint32_t room;
	int rc, i;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->entries) != 0x14);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);

	arm_cci_request(ep, &req, 0, LOGS, GET_SUPPORTED);

	/* the list is the device's (CXL r4.0 Table 8-249) */
	rsp_sz = cci_rsp_room(sizeof(*rsp_pl), sizeof(*rsp_pl->entries),
			      max_entries, &room);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_supported_logs_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->num_supported_log_entries =
		le16_to_cpu(rsp_pl->num_supported_log_entries);
	if (!cci_list_fits(ep, "log entries", ret->num_supported_log_entries,
			   room)) {
		ret->num_supported_log_entries = 0;
		return -EOVERFLOW;
	}
	/* 8, then entries of 14h (Tables 8-249, 8-250) */
	if (!cci_list_held(ep, "log entries", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->entries),
			   ret->num_supported_log_entries, 0)) {
		ret->num_supported_log_entries = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->num_supported_log_entries; i++) {
		memcpy(ret->entries[i].uuid, rsp_pl->entries[i].uuid,
		       sizeof(rsp_pl->entries[i].uuid));
		ret->entries[i].log_size =
			le32_to_cpu(rsp_pl->entries[i].log_size);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_get_log(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_get_log_req *in,
				   void *ret)
{
	struct cxlmi_cmd_get_log_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg  *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x18);

	if (!cci_rsp_data_fits(ep, "Get Log", 0, in->length))
		return -EINVAL;

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), LOGS, GET_LOG);
	req_pl = (struct cxlmi_cmd_get_log_req *)req->payload;

	memcpy(req_pl->uuid, in->uuid, sizeof(in->uuid));
	req_pl->offset = cpu_to_le32(in->offset);
	req_pl->length = cpu_to_le32(in->length);

	rsp_sz = sizeof(*rsp) + in->length;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	memcpy(ret, rsp->payload, in->length);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_get_log_cel(struct cxlmi_endpoint *ep,
				       struct cxlmi_tunnel_info *ti,
				       struct cxlmi_cmd_get_log_req *in,
				       struct cxlmi_cmd_get_log_cel_rsp *ret)
{
	struct cxlmi_cmd_get_log_req *req_pl;
	struct cxlmi_cmd_get_log_cel_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg  *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x18);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	if (!cci_rsp_data_fits(ep, "Get Log", 0, in->length))
		return -EINVAL;

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), LOGS, GET_LOG);
	req_pl = (struct cxlmi_cmd_get_log_req *)req->payload;

	memcpy(req_pl->uuid, in->uuid, sizeof(in->uuid));
	req_pl->offset = cpu_to_le32(in->offset);
	req_pl->length = cpu_to_le32(in->length);

	rsp_sz = sizeof(*rsp) + in->length;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_log_cel_rsp *)rsp->payload;

	/* whole entries alone: @ret may be of no more than Length bytes */
	for (i = 0; i < in->length / sizeof(*rsp_pl); i++) {
		ret[i].opcode = le16_to_cpu(rsp_pl[i].opcode);
		ret[i].command_effect =
			le16_to_cpu(rsp_pl[i].command_effect);
	}

	return rc;
}

CXLMI_EXPORT
int cxlmi_cmd_get_log_capabilities(struct cxlmi_endpoint *ep,
			   struct cxlmi_tunnel_info *ti,
			   struct cxlmi_cmd_get_log_capabilities_req *in,
			   struct cxlmi_cmd_get_log_capabilities_rsp *ret)
{
	struct cxlmi_cmd_get_log_capabilities_req *req_pl;
	struct cxlmi_cmd_get_log_capabilities_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), LOGS, GET_LOG_CAPS);
	req_pl = (struct cxlmi_cmd_get_log_capabilities_req *)req->payload;

	memcpy(req_pl->uuid, in->uuid, sizeof(in->uuid));

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_log_capabilities_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->parameter_flags = le32_to_cpu(rsp_pl->parameter_flags);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_clear_log(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_clear_log_req *in)
{
	struct cxlmi_cmd_clear_log_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), LOGS, CLEAR_LOG);

	req_pl = (struct cxlmi_cmd_clear_log_req *)req->payload;
	memcpy(req_pl->uuid, in->uuid, sizeof(in->uuid));

	return send_cmd_cci(ep, ti, req, req_sz,
			  &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_populate_log(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_populate_log_req *in)
{
	struct cxlmi_cmd_populate_log_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), LOGS, POPULATE_LOG);

	req_pl = (struct cxlmi_cmd_populate_log_req *)req->payload;
	memcpy(req_pl->uuid, in->uuid, sizeof(in->uuid));

	return send_cmd_cci(ep, ti, req, req_sz,
			  &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int
cxlmi_cmd_get_supported_logs_sublist(struct cxlmi_endpoint *ep,
		     struct cxlmi_tunnel_info *ti,
		     struct cxlmi_cmd_get_supported_logs_sublist_req *in,
		     struct cxlmi_cmd_get_supported_logs_sublist_rsp *ret)
{
	struct cxlmi_cmd_get_supported_logs_sublist_req *req_pl;
	struct cxlmi_cmd_get_supported_logs_sublist_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->entries) != 0x14);
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), LOGS, GET_SUPPORTED_SUBLIST);
	req_pl = (struct cxlmi_cmd_get_supported_logs_sublist_req *)req->payload;

	req_pl->max_supported_log_entries = in->max_supported_log_entries;
	req_pl->start_log_entry_index = in->start_log_entry_index;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) +
		in->max_supported_log_entries * sizeof(*rsp_pl->entries);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/* up to Maximum Supported Log Entries, which a device need not fill */
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_supported_logs_sublist_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->num_supported_log_entries = rsp_pl->num_supported_log_entries;
	ret->total_num_supported_log_entries =
		le16_to_cpu(rsp_pl->total_num_supported_log_entries);
	ret->start_log_entry_index = rsp_pl->start_log_entry_index;
	if (!cci_list_fits(ep, "log entries", ret->num_supported_log_entries,
			   in->max_supported_log_entries)) {
		ret->num_supported_log_entries = 0;
		return -EOVERFLOW;
	}
	/* 8, then entries of 14h (Tables 8-273, 8-250) */
	if (!cci_list_held(ep, "log entries", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->entries),
			   ret->num_supported_log_entries, 0)) {
		ret->num_supported_log_entries = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->num_supported_log_entries; i++) {
		memcpy(ret->entries[i].uuid, rsp_pl->entries[i].uuid,
		       sizeof(rsp_pl->entries[i].uuid));
		ret->entries[i].log_size =
			le32_to_cpu(rsp_pl->entries[i].log_size);
	}

	return rc;
}


CXLMI_EXPORT int cxlmi_cmd_get_supported_features(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_get_supported_features_req *in,
	struct cxlmi_cmd_get_supported_features_rsp *ret)
{
	struct cxlmi_cmd_get_supported_features_req *req_pl;
	struct cxlmi_cmd_get_supported_features_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz_min, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(ret->supported_feature_entries[0]) != 0x30);

	if (!cci_rsp_data_fits(ep, "Get Supported Features", sizeof(*rsp_pl),
			       in->count))
		return -EINVAL;

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), FEATURES, GET_SUPPORTED_FEATURES);
	req_pl = (struct cxlmi_cmd_get_supported_features_req *)req->payload;
	req_pl->count = cpu_to_le32(in->count);
	req_pl->starting_feature_index = cpu_to_le16(in->starting_feature_index);

	/*
	 * Per CXL r4.0 Table 8-274: in->count = # bytes of the supported
	 * Feature data to return in the output payload, NOT # of
	 * supported_feature_entries to return.
	 */
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) + in->count;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_get_supported_features_rsp *)rsp->payload;

	ret->num_supported_feature_entries = le16_to_cpu(rsp_pl->num_supported_feature_entries);
	ret->device_supported_features = le16_to_cpu(rsp_pl->device_supported_features);
	/*
	 * Count is in bytes. Whether it includes the 8-byte header is not
	 * said (Table 8-274): room for as many entries as it holds without
	 * the header covers either reading.
	 */
	if (!cci_list_fits(ep, "feature entries",
			   ret->num_supported_feature_entries,
			   in->count / sizeof(rsp_pl->supported_feature_entries[0]))) {
		ret->num_supported_feature_entries = 0;
		return -EOVERFLOW;
	}
	/*
	 * 8, then entries of 30h, of which "the device shall return all the
	 * bytes defined in Table 8-276" (Table 8-275)
	 */
	if (!cci_list_held(ep, "feature entries", rsp, sizeof(*rsp_pl),
			   sizeof(rsp_pl->supported_feature_entries[0]),
			   ret->num_supported_feature_entries, 0)) {
		ret->num_supported_feature_entries = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->num_supported_feature_entries; i++) {
		memcpy(&ret->supported_feature_entries[i].feature_id,
			   &rsp_pl->supported_feature_entries[i].feature_id,
			   sizeof(rsp_pl->supported_feature_entries[i].feature_id));
		ret->supported_feature_entries[i].feature_index =
			le16_to_cpu(rsp_pl->supported_feature_entries[i].feature_index);
		ret->supported_feature_entries[i].get_feature_size =
			le16_to_cpu(rsp_pl->supported_feature_entries[i].get_feature_size);
		ret->supported_feature_entries[i].set_feature_size =
			le16_to_cpu(rsp_pl->supported_feature_entries[i].set_feature_size);
		ret->supported_feature_entries[i].attribute_flags =
			le32_to_cpu(rsp_pl->supported_feature_entries[i].attribute_flags);
		ret->supported_feature_entries[i].get_feature_version =
			(rsp_pl->supported_feature_entries[i].get_feature_version);
		ret->supported_feature_entries[i].set_feature_version =
			(rsp_pl->supported_feature_entries[i].set_feature_version);
		ret->supported_feature_entries[i].set_feature_effects =
			le16_to_cpu(rsp_pl->supported_feature_entries[i].set_feature_effects);
	}
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_get_feature(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_get_feature_req *in,
	struct cxlmi_cmd_get_feature_rsp *ret)
{
	struct cxlmi_cmd_get_feature_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz_min, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 21);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	req_pl = (struct cxlmi_cmd_get_feature_req *)req->payload;
	memcpy(req_pl->feature_id, in->feature_id, 0x10);
	req_pl->offset = cpu_to_le16(in->offset);
	req_pl->count = cpu_to_le16(in->count);
	req_pl->selection = in->selection;
	arm_cci_request(ep, req, sizeof(*req_pl), FEATURES, GET_FEATURE);

	/*
	 * The device returns fewer than Count bytes when Offset + Count runs
	 * past the end of the Feature, so take anything up to Count. The
	 * buffer is zeroed, so bytes not returned read as zero.
	 */
	rsp_sz_min = sizeof(*rsp);
	rsp_sz = sizeof(*rsp) + in->count;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	/* the bytes returned, up to the Count asked for */
	ret->num_bytes = min_t(size_t, cci_msg_pl_length(rsp), in->count);
	memcpy(ret->feature_data, rsp->payload, in->count);
	return rc;
}

/* CXL r4.0 Table 8-280 10h: Action is bits 2:0, Saved across Reset bit 3 */
#define SET_FEATURE_FLAGS_DEFINED	0x0000000fU

CXLMI_EXPORT int cxlmi_cmd_set_feature(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_set_feature_req *in,
	size_t feature_data_sz)
{
	struct cxlmi_cmd_set_feature_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x20);

	if (!cci_req_data_fits(ep, "Set Feature", sizeof(*req_pl),
			       feature_data_sz))
		return -EINVAL;

	req_sz = sizeof(*req) + sizeof(*req_pl) + feature_data_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;
	req_pl = (struct cxlmi_cmd_set_feature_req *)req->payload;
	memcpy(req_pl->feature_id, in->feature_id, 0x10);

	req_pl->set_feature_flags = cpu_to_le32(in->set_feature_flags &
						SET_FEATURE_FLAGS_DEFINED);
	req_pl->offset = cpu_to_le16(in->offset);
	req_pl->version = in->version;
	memcpy(req_pl->feature_data, in->feature_data, feature_data_sz);
	arm_cci_request(ep, req, sizeof(*req_pl) + feature_data_sz, FEATURES, SET_FEATURE);

	rsp_sz = sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	return send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
}

CXLMI_EXPORT int cxlmi_cmd_perform_maintenance(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_perform_maintenance_req *in,
	size_t params_sz)
{
	struct cxlmi_cmd_perform_maintenance_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);

	if (params_sz > CCI_MAX_PAYLOAD - sizeof(*req_pl)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Perform Maintenance: %zu bytes of parameters do not fit in a request\n",
			  params_sz);
		return -EINVAL;
	}

	req_sz = sizeof(*req) + sizeof(*req_pl) + params_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + params_sz,
			MAINTENANCE, PERFORM_MAINTENANCE);

	req_pl = (struct cxlmi_cmd_perform_maintenance_req *)req->payload;
	req_pl->maint_op_class = in->maint_op_class;
	req_pl->maint_op_subclass = in->maint_op_subclass;
	if (params_sz)
		memcpy(req_pl->params, in->params, params_sz);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_identify_pbr_component(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_identify_pbr_component_rsp *ret)
{
	struct cxlmi_cmd_identify_pbr_component_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x26);

	arm_cci_request(ep, &req, 0, PBR_COMPONENT, IDENTIFY_PBR_COMPONENT);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_identify_pbr_component_rsp *)rsp->payload;
	ret->pid = le16_to_cpu(rsp_pl->pid) & CXLMI_PBR_PID_MASK;
	ret->primary_fm_pid = le16_to_cpu(rsp_pl->primary_fm_pid) &
			      CXLMI_PBR_PID_MASK;
	memcpy(ret->primary_fm_uuid, rsp_pl->primary_fm_uuid,
	       sizeof(ret->primary_fm_uuid));
	ret->secondary_fm_pid = le16_to_cpu(rsp_pl->secondary_fm_pid) &
				CXLMI_PBR_PID_MASK;
	memcpy(ret->secondary_fm_uuid, rsp_pl->secondary_fm_uuid,
	       sizeof(ret->secondary_fm_uuid));

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_claim_ownership(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_claim_ownership_req *in,
	struct cxlmi_cmd_claim_ownership_rsp *ret)
{
	struct cxlmi_cmd_claim_ownership_req *req_pl;
	struct cxlmi_cmd_claim_ownership_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x15);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x24);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_COMPONENT, CLAIM_OWNERSHIP);
	req_pl = (struct cxlmi_cmd_claim_ownership_req *)req->payload;
	req_pl->operation = in->operation;
	req_pl->fm_pid = cpu_to_le16(in->fm_pid & CXLMI_PBR_PID_MASK);
	memcpy(req_pl->uuid, in->uuid, sizeof(req_pl->uuid));
	req_pl->assigned_pid = cpu_to_le16(in->assigned_pid & CXLMI_PBR_PID_MASK);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_claim_ownership_rsp *)rsp->payload;
	ret->primary_fm_pid = le16_to_cpu(rsp_pl->primary_fm_pid) &
			      CXLMI_PBR_PID_MASK;
	memcpy(ret->primary_fm_uuid, rsp_pl->primary_fm_uuid,
	       sizeof(ret->primary_fm_uuid));
	ret->secondary_fm_pid = le16_to_cpu(rsp_pl->secondary_fm_pid) &
				CXLMI_PBR_PID_MASK;
	memcpy(ret->secondary_fm_uuid, rsp_pl->secondary_fm_uuid,
	       sizeof(ret->secondary_fm_uuid));

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_read_cdat(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_read_cdat_req *in,
	struct cxlmi_cmd_read_cdat_rsp *ret)
{
	struct cxlmi_cmd_read_cdat_req *req_pl;
	struct cxlmi_cmd_read_cdat_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint64_t num_bytes;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x14);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x10);

	/* the response must hold the 10h-byte header and the data asked for */
	if (in->num_bytes > CCI_MAX_PAYLOAD - sizeof(*rsp_pl)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Read CDAT: %llu bytes do not fit in a response\n",
			  (unsigned long long)in->num_bytes);
		return -EINVAL;
	}

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_COMPONENT, READ_CDAT);

	req_pl = (struct cxlmi_cmd_read_cdat_req *)req->payload;
	req_pl->target_pid = cpu_to_le16(in->target_pid &
					 CXLMI_PBR_PID_MASK);
	req_pl->start_byte = cpu_to_le64(in->start_byte);
	req_pl->num_bytes = cpu_to_le64(in->num_bytes);

	/* the device may return less CDAT data than asked for */
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = rsp_sz_min + in->num_bytes;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_read_cdat_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_bytes = le64_to_cpu(rsp_pl->num_bytes);

	/* more than was asked for, whether the reply carries it or not */
	if (num_bytes > in->num_bytes) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Read CDAT: %llu bytes returned, %llu asked\n",
			  (unsigned long long)num_bytes,
			  (unsigned long long)in->num_bytes);
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) || num_bytes > pl_len - sizeof(*rsp_pl)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Read CDAT: %llu bytes reported in a %zu byte reply\n",
			  (unsigned long long)num_bytes, pl_len);
		return -EPROTO;
	}

	ret->total_cdat_size = le64_to_cpu(rsp_pl->total_cdat_size);
	ret->num_bytes = num_bytes;
	memcpy(ret->cdat_data, rsp_pl->cdat_data, num_bytes);
	memset(ret->cdat_data + num_bytes, 0, in->num_bytes - num_bytes);

	return rc;
}

/*
 * The Identify Memory Device output payload, Table 8-309: struct
 * cxlmi_cmd_memdev_identify_rsp returns its 3-byte field at 3Ch as a
 * uint32_t.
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

CXLMI_EXPORT int cxlmi_cmd_memdev_identify(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_identify_rsp *ret)
{
	struct memdev_identify_pl *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl) != 0x45);
	CXLMI_BUILD_BUG_ON(offsetof(struct memdev_identify_pl,
				    poison_list_max_mer) != 0x3c);

	arm_cci_request(ep, &req, 0, IDENTIFY, MEMORY_DEVICE);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/*
	 * A CXL 2.0 device's reply ends before the Dynamic Capacity Event Log
	 * Size, which then reads 0, as with Get Event Interrupt Policy. One
	 * that ends inside it is neither, and is refused.
	 */
	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz,
			  rsp_sz - sizeof(rsp_pl->dc_event_log_size));
	if (rc)
		return rc;
	if (cci_msg_pl_length(rsp) == sizeof(*rsp_pl) - 1) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Identify Memory Device: a %zu byte reply ends inside the Dynamic Capacity Event Log Size\n",
			  sizeof(*rsp_pl) - 1);
		return -EPROTO;
	}

	rsp_pl = (struct memdev_identify_pl *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	memcpy(ret->fw_revision, rsp_pl->fw_revision,
	       sizeof(rsp_pl->fw_revision));
	ret->total_capacity = le64_to_cpu(rsp_pl->total_capacity);
	ret->volatile_capacity = le64_to_cpu(rsp_pl->volatile_capacity);
	ret->persistent_capacity = le64_to_cpu(rsp_pl->persistent_capacity);
	ret->partition_align = le64_to_cpu(rsp_pl->partition_align);
	ret->info_event_log_size = le16_to_cpu(rsp_pl->info_event_log_size);
	ret->warning_event_log_size = le16_to_cpu(rsp_pl->warning_event_log_size);
	ret->failure_event_log_size = le16_to_cpu(rsp_pl->failure_event_log_size);
	ret->fatal_event_log_size = le16_to_cpu(rsp_pl->fatal_event_log_size);
	ret->lsa_size = le32_to_cpu(rsp_pl->lsa_size);
	ret->poison_list_max_mer = get_le24(rsp_pl->poison_list_max_mer);
	ret->inject_poison_limit = le16_to_cpu(rsp_pl->inject_poison_limit);
	ret->poison_caps = rsp_pl->poison_caps;
	ret->qos_telemetry_caps = rsp_pl->qos_telemetry_caps;
	ret->dc_event_log_size = le16_to_cpu(rsp_pl->dc_event_log_size);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_partition_info(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_memdev_get_partition_info_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_partition_info_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 32);

	arm_cci_request(ep, &req, 0, CCLS, GET_PARTITION_INFO);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_partition_info_rsp *)rsp->payload;
	ret->active_vmem = le64_to_cpu(rsp_pl->active_vmem);
	ret->active_pmem = le64_to_cpu(rsp_pl->active_pmem);
	ret->next_vmem = le64_to_cpu(rsp_pl->next_vmem);
	ret->next_pmem = le64_to_cpu(rsp_pl->next_pmem);

	return rc;
}

/* CXL r4.0 Table 8-311 08h: Immediate is bit 0, bits 7:1 are reserved */
#define SET_PARTITION_FLAGS_DEFINED	0x01

CXLMI_EXPORT int cxlmi_cmd_memdev_set_partition_info(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_memdev_set_partition_info_req *in)
{
	struct cxlmi_cmd_memdev_set_partition_info_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 9);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), CCLS, SET_PARTITION_INFO);

	req_pl = (struct cxlmi_cmd_memdev_set_partition_info_req *)req->payload;
	req_pl->volatile_capacity = cpu_to_le64(in->volatile_capacity);
	req_pl->flags = in->flags & SET_PARTITION_FLAGS_DEFINED;

	return send_cmd_cci(ep, ti, req, req_sz,
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_lsa(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_memdev_get_lsa_req *in,
					  void *ret)
{
	struct cxlmi_cmd_memdev_get_lsa_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	if (!cci_rsp_data_fits(ep, "Get LSA", 0, in->length))
		return -EINVAL;

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), CCLS, GET_LSA);
	req_pl = (struct cxlmi_cmd_memdev_get_lsa_req *)req->payload;
	req_pl->offset = cpu_to_le32(in->offset);
	req_pl->length = cpu_to_le32(in->length);

	rsp_sz = sizeof(*rsp) + in->length;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	/* Copy the LSA data from response payload to return buffer */
	memcpy(ret, rsp->payload, in->length);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_lsa(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_memdev_set_lsa_req *in,
					  size_t data_sz)
{
	struct cxlmi_cmd_memdev_set_lsa_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	if (!cci_req_data_fits(ep, "Set LSA", sizeof(*req_pl), data_sz))
		return -EINVAL;

	req_pl_sz = sizeof(*req_pl) + data_sz;
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, CCLS, SET_LSA);

	req_pl = (struct cxlmi_cmd_memdev_set_lsa_req *)req->payload;
	req_pl->offset = cpu_to_le32(in->offset);
	memcpy(req_pl->data, in->data, data_sz);

	return send_cmd_cci(ep, ti, req, req_sz,
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_health_info(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_memdev_get_health_info_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_health_info_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 18);

	arm_cci_request(ep, &req, 0, HEALTH_INFO_ALERTS, GET_HEALTH_INFO);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_health_info_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->health_status = rsp_pl->health_status;
	ret->media_status = rsp_pl->media_status;
	ret->additional_status = rsp_pl->additional_status;
	ret->life_used = rsp_pl->life_used;
	ret->device_temperature = le16_to_cpu_s16(rsp_pl->device_temperature);
	ret->dirty_shutdown_count = le32_to_cpu(rsp_pl->dirty_shutdown_count);
	ret->corrected_volatile_error_count =
		le32_to_cpu(rsp_pl->corrected_volatile_error_count);
	ret->corrected_persistent_error_count =
		le32_to_cpu(rsp_pl->corrected_persistent_error_count);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_alert_config(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_get_alert_config_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_alert_config_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 16);

	arm_cci_request(ep, &req, 0, HEALTH_INFO_ALERTS, GET_ALERT_CONFIG);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_alert_config_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->valid_alerts = rsp_pl->valid_alerts;
	ret->programmable_alerts = rsp_pl->programmable_alerts;
	ret->life_used_critical_alert_threshold =
		rsp_pl->life_used_critical_alert_threshold;
	ret->life_used_programmable_warning_threshold =
		rsp_pl->life_used_programmable_warning_threshold;
	ret->device_over_temperature_critical_alert_threshold =
		le16_to_cpu_s16(rsp_pl->device_over_temperature_critical_alert_threshold);
	ret->device_under_temperature_critical_alert_threshold =
		le16_to_cpu_s16(rsp_pl->device_under_temperature_critical_alert_threshold);
	ret->device_over_temperature_programmable_warning_threshold =
		le16_to_cpu_s16(rsp_pl->device_over_temperature_programmable_warning_threshold);
	ret->device_under_temperature_programmable_warning_threshold =
		le16_to_cpu_s16(rsp_pl->device_under_temperature_programmable_warning_threshold);
	ret->corrected_volatile_mem_error_programmable_warning_threshold =
		le16_to_cpu(rsp_pl->corrected_volatile_mem_error_programmable_warning_threshold);
	ret->corrected_persistent_mem_error_programmable_warning_threshold =
		le16_to_cpu(rsp_pl->corrected_persistent_mem_error_programmable_warning_threshold);

	return rc;
}

/*
 * CXL r4.0 Table 8-317 00h and 01h: bits 4:0 of Valid and Enable Alert
 * Actions are the five thresholds, bits 7:5 are reserved
 */
#define ALERT_ACTIONS_DEFINED	0x1f

CXLMI_EXPORT int cxlmi_cmd_memdev_set_alert_config(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_set_alert_config_req *in)
{
	struct cxlmi_cmd_memdev_set_alert_config_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 12);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), HEALTH_INFO_ALERTS, SET_ALERT_CONFIG);

	req_pl = (struct cxlmi_cmd_memdev_set_alert_config_req *)req->payload;

	req_pl->valid_alert_actions = in->valid_alert_actions &
				     ALERT_ACTIONS_DEFINED;
	req_pl->enable_alert_actions = in->enable_alert_actions &
				      ALERT_ACTIONS_DEFINED;
	req_pl->life_used_programmable_warning_threshold =
		in->life_used_programmable_warning_threshold;
	req_pl->device_over_temperature_programmable_warning_threshold =
		cpu_to_le16_s16(in->device_over_temperature_programmable_warning_threshold);
	req_pl->device_under_temperature_programmable_warning_threshold =
		cpu_to_le16_s16(in->device_under_temperature_programmable_warning_threshold);
	req_pl->corrected_volatile_mem_error_programmable_warning_threshold =
		cpu_to_le16(in->corrected_volatile_mem_error_programmable_warning_threshold);
	req_pl->corrected_persistent_mem_error_programmable_warning_threshold =
		cpu_to_le16(in->corrected_persistent_mem_error_programmable_warning_threshold);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_shutdown_state(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_get_shutdown_state_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_shutdown_state_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	arm_cci_request(ep, &req, 0, HEALTH_INFO_ALERTS, GET_SHUTDOWN_STATE);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_shutdown_state_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->state = rsp_pl->state;

	return rc;
}

/* CXL r4.0 Table 8-319: Dirty is bit 0, bits 7:1 are reserved */
#define SHUTDOWN_STATE_DEFINED	0x01

CXLMI_EXPORT int cxlmi_cmd_memdev_set_shutdown_state(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_set_shutdown_state_req *in)
{
	struct cxlmi_cmd_memdev_set_shutdown_state_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), HEALTH_INFO_ALERTS, SET_SHUTDOWN_STATE);

	req_pl = (struct cxlmi_cmd_memdev_set_shutdown_state_req *)req->payload;

	req_pl->state = in->state & SHUTDOWN_STATE_DEFINED;

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int
cxlmi_cmd_memdev_get_poison_list(struct cxlmi_endpoint *ep,
		     struct cxlmi_tunnel_info *ti,
		     struct cxlmi_cmd_memdev_get_poison_list_req *in,
		     struct cxlmi_cmd_memdev_get_poison_list_rsp *ret,
		     size_t max_records)
{
	struct cxlmi_cmd_memdev_get_poison_list_req *req_pl;
	struct cxlmi_cmd_memdev_get_poison_list_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	size_t pl_len;
	uint32_t room;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(rsp_pl->records[0]) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x20);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), MEDIA_AND_POISON, GET_POISON_LIST);
	req_pl = (struct cxlmi_cmd_memdev_get_poison_list_req *)req->payload;

	/* Restart Request is bit 0; bits 5:1 are reserved (Table 8-320) */
	req_pl->get_poison_list_phy_addr =
		cpu_to_le64(in->get_poison_list_phy_addr &
			    (CXLMI_MEDIA_DPA_MASK | CXLMI_POISON_LIST_RESTART_REQUEST));
	req_pl->get_poison_list_phy_addr_len = cpu_to_le64(in->get_poison_list_phy_addr_len);

	/* the request limits the range, not the count (Table 8-320) */
	rsp_sz = cci_rsp_room(sizeof(*rsp_pl), sizeof(rsp_pl->records[0]),
			      max_records, &room);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/* 20h + Media Error Record Count * 10h bytes (Table 8-321) */
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_poison_list_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->poison_list_flags = rsp_pl->poison_list_flags;
	ret->overflow_timestamp =
		le64_to_cpu(rsp_pl->overflow_timestamp);
	ret->media_error_record_count = le16_to_cpu(rsp_pl->media_error_record_count);
	if (!cci_list_fits(ep, "media error records",
			   ret->media_error_record_count, room)) {
		ret->media_error_record_count = 0;
		return -EOVERFLOW;
	}
	pl_len = cci_msg_pl_length(rsp);
	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(rsp_pl->records[0]) <
	    ret->media_error_record_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u media error records reported in a %zu byte reply\n",
			  ret->media_error_record_count, pl_len);
		ret->media_error_record_count = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->media_error_record_count; i++) {
		ret->records[i].media_error_address =
			le64_to_cpu(rsp_pl->records[i].media_error_address);
		ret->records[i].media_error_length =
			le32_to_cpu(rsp_pl->records[i].media_error_length);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_inject_poison(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_inject_poison_req *in)
{
	struct cxlmi_cmd_memdev_inject_poison_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), MEDIA_AND_POISON, INJECT_POISON);

	req_pl = (struct cxlmi_cmd_memdev_inject_poison_req *)req->payload;

	req_pl->inject_poison_phy_addr =
		cpu_to_le64(in->inject_poison_phy_addr & CXLMI_MEDIA_DPA_MASK);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_clear_poison(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_clear_poison_req *in)
{
	struct cxlmi_cmd_memdev_clear_poison_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 72);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), MEDIA_AND_POISON, CLEAR_POISON);

	req_pl = (struct cxlmi_cmd_memdev_clear_poison_req *)req->payload;

	req_pl->clear_poison_phy_addr =
		cpu_to_le64(in->clear_poison_phy_addr & CXLMI_MEDIA_DPA_MASK);
	memcpy(req_pl->clear_poison_write_data, in->clear_poison_write_data,
	       sizeof(in->clear_poison_write_data));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_scan_media_capabilities(struct cxlmi_endpoint *ep,
				       struct cxlmi_tunnel_info *ti,
				       struct cxlmi_cmd_memdev_get_scan_media_capabilities_req *in,
				       struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_req *req_pl;
	struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t req_sz, rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), MEDIA_AND_POISON, GET_SCAN_MEDIA_CAPABILITIES);

	req_pl = (struct cxlmi_cmd_memdev_get_scan_media_capabilities_req *)req->payload;
	req_pl->get_scan_media_capabilities_start_physaddr =
		cpu_to_le64(in->get_scan_media_capabilities_start_physaddr &
			    CXLMI_MEDIA_DPA_MASK);
	req_pl->get_scan_media_capabilities_physaddr_length =
		cpu_to_le64(in->get_scan_media_capabilities_physaddr_length);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp *)rsp->payload;

	memset(ret, 0, sizeof(*ret));
	ret->estimated_scan_media_time = le32_to_cpu(rsp_pl->estimated_scan_media_time);
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_scan_media(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_memdev_scan_media_req *in)
{
	struct cxlmi_cmd_memdev_scan_media_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 17);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), MEDIA_AND_POISON, SCAN_MEDIA);

	req_pl = (struct cxlmi_cmd_memdev_scan_media_req *)req->payload;
	req_pl->scan_media_physaddr =
		cpu_to_le64(in->scan_media_physaddr & CXLMI_MEDIA_DPA_MASK);
	req_pl->scan_media_physaddr_length = cpu_to_le64(in->scan_media_physaddr_length);
	/* a byte (Table 8-327): no byte order */
	req_pl->scan_media_flags = in->scan_media_flags &
				  CXLMI_SCAN_MEDIA_NO_EVENT_LOG;

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_scan_media_results(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_memdev_get_scan_media_results_rsp *ret,
				     size_t max_records)
{
	struct cxlmi_cmd_memdev_get_scan_media_results_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	uint32_t room;
	int i, rc;
	ssize_t rsp_sz;
	size_t pl_len;

	CXLMI_BUILD_BUG_ON(sizeof(rsp_pl->records[0]) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x20);

	arm_cci_request(ep, &req, 0, MEDIA_AND_POISON, GET_SCAN_MEDIA_RESULTS);
	/* the request has no input payload (Section 8.2.10.9.4.6) */
	rsp_sz = cci_rsp_room(sizeof(*rsp_pl), sizeof(rsp_pl->records[0]),
			      max_records, &room);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/* 20h + Media Error Record Count * 10h bytes (Table 8-328) */
	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_scan_media_results_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->scan_media_restart_physaddr =
		le64_to_cpu(rsp_pl->scan_media_restart_physaddr);
	ret->scan_media_restart_physaddr_length =
		le64_to_cpu(rsp_pl->scan_media_restart_physaddr_length);
	ret->scan_media_flags = rsp_pl->scan_media_flags;
	ret->media_error_record_count = le16_to_cpu(rsp_pl->media_error_record_count);
	if (!cci_list_fits(ep, "media error records", ret->media_error_record_count,
			   room)) {
		ret->media_error_record_count = 0;
		return -EOVERFLOW;
	}
	pl_len = cci_msg_pl_length(rsp);
	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(rsp_pl->records[0]) <
	    ret->media_error_record_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u media error records reported in a %zu byte reply\n",
			  ret->media_error_record_count, pl_len);
		ret->media_error_record_count = 0;
		return -EPROTO;
	}
	for (i = 0; i < ret->media_error_record_count; i++) {
		ret->records[i].media_error_address =
			le64_to_cpu(rsp_pl->records[i].media_error_address);
		ret->records[i].media_error_length =
			le32_to_cpu(rsp_pl->records[i].media_error_length);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_sanitize(struct cxlmi_endpoint *ep,
					   struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_cci_msg req, rsp;

	arm_cci_request(ep, &req, 0, SANITIZE, SANITIZE_OP);

	return send_cmd_cci(ep, ti, &req, sizeof(req),
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_secure_erase(struct cxlmi_endpoint *ep,
					       struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_cci_msg req, rsp;

	arm_cci_request(ep, &req, 0, SANITIZE, SECURE_ERASE);

	return send_cmd_cci(ep, ti, &req, sizeof(req),
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT
int cxlmi_cmd_memdev_media_operations_discovery(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_memdev_media_operations_discovery_req *in,
			struct cxlmi_cmd_memdev_media_operations_discovery_rsp *ret)
{
	struct cxlmi_cmd_memdev_media_operations_discovery_req *req_pl;
	struct cxlmi_cmd_memdev_media_operations_discovery_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 12);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->entry) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0xc);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), SANITIZE, MEDIA_OPERATIONS);

	req_pl = (struct cxlmi_cmd_memdev_media_operations_discovery_req *)req->payload;
	req_pl->media_operation_class = in->media_operation_class;
	req_pl->media_operation_subclass = in->media_operation_subclass;
	req_pl->dpa_range_count = cpu_to_le32(in->dpa_range_count);
	req_pl->discovery_osa.start_index = cpu_to_le16(in->discovery_osa.start_index);
	req_pl->discovery_osa.num_ops = cpu_to_le16(in->discovery_osa.num_ops);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) +
		 in->discovery_osa.num_ops * sizeof(*rsp_pl->entry);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_media_operations_discovery_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->dpa_range_granularity = le64_to_cpu(rsp_pl->dpa_range_granularity);
	ret->total_supported_ops = le16_to_cpu(rsp_pl->total_supported_ops);
	ret->num_supported_ops = le16_to_cpu(rsp_pl->num_supported_ops);
	if (!cci_list_fits(ep, "media operations", ret->num_supported_ops,
			   in->discovery_osa.num_ops)) {
		ret->num_supported_ops = 0;
		return -EOVERFLOW;
	}
	/* 0Ch, then entries of 2 bytes (Tables 8-333, 8-334) */
	if (!cci_list_held(ep, "media operations", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->entry), ret->num_supported_ops, 0)) {
		ret->num_supported_ops = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->num_supported_ops; i++) {
		ret->entry[i].media_op_class = rsp_pl->entry[i].media_op_class;
		ret->entry[i].media_op_subclass = rsp_pl->entry[i].media_op_subclass;
	}

	return rc;
}

CXLMI_EXPORT
int cxlmi_cmd_memdev_media_operations_sanitize(struct cxlmi_endpoint *ep,
			       struct cxlmi_tunnel_info *ti,
			       struct cxlmi_cmd_memdev_media_operations_sanitize_req *in)
{
	struct cxlmi_cmd_memdev_media_operations_sanitize_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in->dpa_range_list) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	/*
	 * Refuse more ranges than one request can carry before sizing it:
	 * the multiplication would otherwise wrap a 32-bit size_t, leaving
	 * the request shorter than the ranges written into it.
	 */
	if (in->dpa_range_count > (CCI_MAX_PAYLOAD - sizeof(*req_pl)) /
				  sizeof(*in->dpa_range_list)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Media Operations: %u DPA ranges do not fit in a request\n",
			  in->dpa_range_count);
		return -EINVAL;
	}

	req_pl_sz = sizeof(*req_pl) +
		    in->dpa_range_count * sizeof(*in->dpa_range_list);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, SANITIZE, MEDIA_OPERATIONS);

	req_pl = (struct cxlmi_cmd_memdev_media_operations_sanitize_req *)req->payload;
	req_pl->media_operation_class = in->media_operation_class;
	req_pl->media_operation_subclass = in->media_operation_subclass;
	req_pl->dpa_range_count = cpu_to_le32(in->dpa_range_count);

	for (i = 0; i < in->dpa_range_count; i++) {
		/* Bits[5:0] of Starting DPA are reserved (Table 8-330) */
		req_pl->dpa_range_list[i].starting_dpa =
			cpu_to_le64(in->dpa_range_list[i].starting_dpa &
				    CXLMI_MEDIA_DPA_MASK);
		req_pl->dpa_range_list[i].length =
			cpu_to_le64(in->dpa_range_list[i].length);
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_security_state(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_get_security_state_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_security_state_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	arm_cci_request(ep, &req, 0, PERSISTENT_MEM, GET_SECURITY_STATE);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_security_state_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->security_state = le32_to_cpu(rsp_pl->security_state);

	return rc;
}

CXLMI_EXPORT int
cxlmi_cmd_memdev_set_passphrase(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_set_passphrase_req *in)
{
	struct cxlmi_cmd_memdev_set_passphrase_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x60);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), PERSISTENT_MEM, SET_PASSPHRASE);

	req_pl = (struct cxlmi_cmd_memdev_set_passphrase_req *)req->payload;
	req_pl->passphrase_type = in->passphrase_type;
	memcpy(req_pl->current_passphrase,
	       in->current_passphrase, sizeof(in->current_passphrase));
	memcpy(req_pl->new_passphrase,
	       in->new_passphrase, sizeof(in->new_passphrase));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int
cxlmi_cmd_memdev_disable_passphrase(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_memdev_disable_passphrase_req *in)
{
	struct cxlmi_cmd_memdev_disable_passphrase_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x40);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), PERSISTENT_MEM, DISABLE_PASSPHRASE);

	req_pl = (struct cxlmi_cmd_memdev_disable_passphrase_req *)req->payload;
	req_pl->passphrase_type = in->passphrase_type;
	memcpy(req_pl->passphrase, in->passphrase, sizeof(in->passphrase));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_unlock(struct cxlmi_endpoint *ep,
					 struct cxlmi_tunnel_info *ti,
					 struct cxlmi_cmd_memdev_unlock_req *in)
{
	struct cxlmi_cmd_memdev_unlock_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x20);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), PERSISTENT_MEM, UNLOCK);

	req_pl = (struct cxlmi_cmd_memdev_unlock_req *)req->payload;
	memcpy(req_pl->current_passphrase,
	       in->current_passphrase, sizeof(in->current_passphrase));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_freeze_security_state(struct cxlmi_endpoint *ep,
							struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_cci_msg req, rsp;

	arm_cci_request(ep, &req, 0, PERSISTENT_MEM, FREEZE_SECURITY_STATE);

	return send_cmd_cci(ep, ti, &req, sizeof(req),
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int
cxlmi_cmd_memdev_passphrase_secure_erase(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_memdev_passphrase_secure_erase_req *in)
{
	struct cxlmi_cmd_memdev_passphrase_secure_erase_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x40);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), PERSISTENT_MEM,
			PASSPHRASE_SECURE_ERASE);

	req_pl = (struct cxlmi_cmd_memdev_passphrase_secure_erase_req *)req->payload;
	req_pl->passphrase_type = in->passphrase_type;
	memcpy(req_pl->passphrase, in->passphrase, sizeof(in->passphrase));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int
cxlmi_cmd_memdev_security_send(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_security_send_req *in,
			      size_t data_sz)
{
	struct cxlmi_cmd_memdev_security_send_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	if (!cci_req_data_fits(ep, "Security Send", sizeof(*req_pl), data_sz))
		return -EINVAL;

	req_pl_sz = sizeof(*req_pl) + data_sz;
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, SECURITY, SECURITY_SEND);

	req_pl = (struct cxlmi_cmd_memdev_security_send_req *)req->payload;

	req_pl->security_protocol = in->security_protocol;
	req_pl->sp_specific = cpu_to_le16(in->sp_specific);
	memcpy(req_pl->data, in->data, data_sz);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * Security Receive (4601h), CXL r4.0 Section 8.2.10.9.7.2: a passthrough
 * of security protocol data, whose format "is dependent on the Security
 * Protocol" (see the SFSC), so any Security Protocol is sent as given and
 * its Data returned as is. The output payload (Table 8-342) "Varies", and
 * the input payload (Table 8-341) has no allocation length: the device
 * sends what it has, whatever the room for it.
 */
CXLMI_EXPORT int
cxlmi_cmd_memdev_security_receive(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_security_receive_req *in,
			      void *ret, size_t *ret_size)
{
	struct cxlmi_cmd_memdev_security_receive_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, room, rsp_len;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);

	if (!in || !ret_size || !ret != !*ret_size ||
	    *ret_size > CXLMI_CCI_PL_LENGTH_MAX) {
		return -EINVAL;
	}
	room = *ret_size;

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), SECURITY, SECURITY_RECEIVE);
	req_pl = (struct cxlmi_cmd_memdev_security_receive_req *)req->payload;

	req_pl->security_protocol = in->security_protocol;
	req_pl->sp_specific = cpu_to_le16(in->sp_specific);

	/*
	 * One byte more than @ret holds, as no Data is longer than Message
	 * Payload Length can give (Table 7-16): the mailbox ioctl copies no
	 * more than it is asked for, so a reply that does not fit in @ret
	 * would otherwise pass for one that fills it.
	 */
	rsp_sz = sizeof(*rsp) + room + (room < CXLMI_CCI_PL_LENGTH_MAX);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, sizeof(*rsp));
	if (rc)
		return rc;

	/*
	 * A well-formed reply, checked by the transport, whose Data does not
	 * fit: not malformed, but there is no room for it.
	 */
	rsp_len = cci_msg_pl_length(rsp);
	if (rsp_len > room) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Security Receive: Data longer than the %zu bytes of room\n",
			  room);
		return -EOVERFLOW;
	}

	if (room) {
		memcpy(ret, rsp->payload, rsp_len);
		memset((uint8_t *)ret + rsp_len, 0, room - rsp_len);
	}
	*ret_size = rsp_len;

	return 0;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_sld_qos_control(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_memdev_get_sld_qos_control_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_sld_qos_control_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	arm_cci_request(ep, &req, 0, SLD_QOS_TELEMETRY, GET_SLD_QOS_CONTROL);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_sld_qos_control_rsp *)rsp->payload;

	ret->qos_telemetry_control = rsp_pl->qos_telemetry_control;
	ret->egress_moderate_percentage = rsp_pl->egress_moderate_percentage;
	ret->egress_severe_percentage = rsp_pl->egress_severe_percentage;
	ret->backpressure_sample_interval = rsp_pl->backpressure_sample_interval;

	return rc;
}

/*
 * QoS Telemetry Control, CXL r4.0 Tables 8-343 and 7-52: Egress Port
 * Congestion Enable is bit 0, Temporary Throughput Reduction Enable bit 1,
 * bits 7:2 are reserved
 */
#define QOS_TELEMETRY_CONTROL_DEFINED	(CXLMI_SLD_QOS_EGRESS_PORT_CONGESTION | \
					 CXLMI_SLD_QOS_TEMP_THROUGHPUT_REDUCTION)

CXLMI_EXPORT int cxlmi_cmd_memdev_set_sld_qos_control(struct cxlmi_endpoint *ep,
				      struct cxlmi_tunnel_info *ti,
				      struct cxlmi_cmd_memdev_set_sld_qos_control_req *in)
{
	struct cxlmi_cmd_memdev_set_sld_qos_control_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	ssize_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			SLD_QOS_TELEMETRY, SET_SLD_QOS_CONTROL);
	req_pl = (struct cxlmi_cmd_memdev_set_sld_qos_control_req *)req->payload;

	req_pl->qos_telemetry_control = in->qos_telemetry_control &
				      QOS_TELEMETRY_CONTROL_DEFINED;
	req_pl->egress_moderate_percentage = in->egress_moderate_percentage;
	req_pl->egress_severe_percentage = in->egress_severe_percentage;
	req_pl->backpressure_sample_interval = in->backpressure_sample_interval;

	return send_cmd_cci(ep, ti, req, req_sz,
			    &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_sld_qos_status(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_memdev_get_sld_qos_status_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_sld_qos_status_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	arm_cci_request(ep, &req, 0, SLD_QOS_TELEMETRY, GET_SLD_QOS_STATUS);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_sld_qos_status_rsp *)rsp->payload;

	ret->backpressure_avg_percentage = rsp_pl->backpressure_avg_percentage;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_dc_extent_list(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_memdev_get_dc_extent_list_req *in,
				     struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_dc_extent_list_req *req_pl;
	struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz, rsp_sz_min;
	uint32_t count;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(rsp_pl->extents[0]) != 0x28);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	/*
	 * The caller's Extent Count, "the maximum number of extents to return"
	 * (Table 8-348), brought down only past what a response carries. 0 asks
	 * for none: "the device shall return the Total Extent Count and Extent
	 * List Generation Number without returning any extent data".
	 */
	count = in->extent_count;
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->extents[0]), &count);

	arm_cci_request(ep, req, sizeof(*req_pl), DCD_CONFIG, GET_DYN_CAP_EXTENT_LIST);
	req_pl = (struct cxlmi_cmd_memdev_get_dc_extent_list_req *)req->payload;
	req_pl->extent_count = cpu_to_le32(count);
	req_pl->start_extent_index = cpu_to_le32(in->start_extent_index);

	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->num_extents_returned = le32_to_cpu(rsp_pl->num_extents_returned);
	ret->total_num_extents = le32_to_cpu(rsp_pl->total_num_extents);
	ret->generation_num = le32_to_cpu(rsp_pl->generation_num);
	if (!cci_list_fits(ep, "extents", ret->num_extents_returned, count)) {
		ret->num_extents_returned = 0;
		return -EOVERFLOW;
	}
	/* 10h, then extents of 28h (Tables 8-349, 8-230) */
	if (!cci_list_held(ep, "extents", rsp, sizeof(*rsp_pl),
			   sizeof(rsp_pl->extents[0]),
			   ret->num_extents_returned, 0)) {
		ret->num_extents_returned = 0;
		return -EPROTO;
	}

	for (i = 0; i < (int)ret->num_extents_returned; i++) {
		ret->extents[i].start_dpa = le64_to_cpu(rsp_pl->extents[i].start_dpa);
		ret->extents[i].len = le64_to_cpu(rsp_pl->extents[i].len);
		memcpy(ret->extents[i].tag, rsp_pl->extents[i].tag, 0x10);
		ret->extents[i].shared_seq = le16_to_cpu(rsp_pl->extents[i].shared_seq);
	}

	return rc;
}

/*
 * Refuse more extents than one request can carry, before sizing it: the
 * size would otherwise wrap a 32-bit size_t, leaving the request shorter
 * than the extents written into it, or be more than the largest payload
 * (CCI_MAX_PAYLOAD), and past 2^21 bytes more than the 21-bit Message
 * Payload Length can describe.
 */
static bool dc_extents_too_many(struct cxlmi_endpoint *ep, const char *cmd,
				uint32_t count, size_t hdr_sz, size_t extent_sz)
{
	if (count <= (CCI_MAX_PAYLOAD - hdr_sz) / extent_sz)
		return false;

	cxlmi_msg(ep->ctx, LOG_ERR, "%s: %u extents do not fit in a request\n",
		  cmd, count);
	return true;
}

/* CXL r4.0 Tables 8-350 and 8-352 4h: More is bit 0, bits 7:1 are reserved */
#define DC_RESPONSE_FLAGS_DEFINED	CXLMI_DC_RESPONSE_MORE
/*
 * The Starting DPA of an extent, Tables 8-230 and 8-351: bits 63:6, with
 * bits 5:0 reserved
 */
#define DC_EXTENT_DPA_MASK		(~0x3fULL)

CXLMI_EXPORT int cxlmi_cmd_memdev_add_dc_response(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_memdev_add_dc_response_req *in)
{
       struct cxlmi_cmd_memdev_add_dc_response_req *req_pl;
       _cleanup_free_ struct cxlmi_cci_msg *req = NULL;
       struct cxlmi_cci_msg rsp;
       size_t req_sz, req_pl_sz;
       uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(in->extents[0]) != 0x18);

       if (dc_extents_too_many(ep, "Add Dynamic Capacity Response",
			       in->updated_extent_list_size, sizeof(*req_pl),
			       sizeof(in->extents[0])))
	       return -EINVAL;

       req_pl_sz = sizeof(*req_pl) +
	       in->updated_extent_list_size * sizeof(in->extents[0]);
       req_sz = sizeof(*req) + req_pl_sz;
       req = calloc(1, req_sz);
       if (!req)
	       return -ENOMEM;

       arm_cci_request(ep, req, req_pl_sz, DCD_CONFIG, ADD_DYN_CAP_RSP);
       req_pl = (struct cxlmi_cmd_memdev_add_dc_response_req *)req->payload;
       req_pl->updated_extent_list_size = cpu_to_le32(in->updated_extent_list_size);
       req_pl->flags = in->flags & DC_RESPONSE_FLAGS_DEFINED;

       for (i = 0; i < in->updated_extent_list_size; i++) {
	       req_pl->extents[i].start_dpa =
		       cpu_to_le64(in->extents[i].start_dpa & DC_EXTENT_DPA_MASK);
	       req_pl->extents[i].len = cpu_to_le64(in->extents[i].len);
       }

       return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_release_dc(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_memdev_release_dc_req *in)
{
	struct cxlmi_cmd_memdev_release_dc_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;
	uint32_t i;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(in->extents[0]) != 0x18);

	if (dc_extents_too_many(ep, "Release Dynamic Capacity",
				in->updated_extent_list_size, sizeof(*req_pl),
				sizeof(in->extents[0])))
		return -EINVAL;

	req_pl_sz = sizeof(*req_pl) +
		in->updated_extent_list_size * sizeof(in->extents[0]);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, DCD_CONFIG, RELEASE_DYN_CAP);
	req_pl = (struct cxlmi_cmd_memdev_release_dc_req *)req->payload;
	req_pl->updated_extent_list_size = cpu_to_le32(in->updated_extent_list_size);
	req_pl->flags = in->flags & DC_RESPONSE_FLAGS_DEFINED;

	for (i = 0; i < in->updated_extent_list_size; i++) {
		req_pl->extents[i].start_dpa =
			cpu_to_le64(in->extents[i].start_dpa & DC_EXTENT_DPA_MASK);
		req_pl->extents[i].len = cpu_to_le64(in->extents[i].len);
	}

	rc = send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));

	return rc;
}

/*
 * CXL r4.0 Table 8-353: the Add Capacity Selection Policies are bits 3:0
 * (bit 3 "Must be 0", kept as returned), the Release Capacity Removal
 * Policies bits 1:0, the QoS Telemetry Capability bits 1:0
 */
#define CXLMI_GFD_ADD_POLICY_MASK	0x000f
#define CXLMI_GFD_RELEASE_POLICY_MASK	0x0003
#define CXLMI_GFD_QOS_CAP_MASK		0x03

CXLMI_EXPORT int cxlmi_cmd_memdev_identify_gfd(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_identify_gfd_rsp *ret)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x94);

	arm_cci_request(ep, &req, 0, GFD_MANAGEMENT, GFD_IDENTIFY);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_identify_gfd_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->num_dmps = rsp_pl->num_dmps;
	ret->num_dc_regions = rsp_pl->num_dc_regions;
	ret->num_grp_ids = le16_to_cpu(rsp_pl->num_grp_ids);
	ret->add_capacity_policies = le16_to_cpu(rsp_pl->add_capacity_policies) &
		CXLMI_GFD_ADD_POLICY_MASK;
	ret->qos_telemetry_caps = rsp_pl->qos_telemetry_caps &
		CXLMI_GFD_QOS_CAP_MASK;
	ret->release_capacity_policies =
		le16_to_cpu(rsp_pl->release_capacity_policies) &
		CXLMI_GFD_RELEASE_POLICY_MASK;
	ret->sanitize_on_release_mask = rsp_pl->sanitize_on_release_mask;
	/* in multiples of 256 MB, Table 8-353 0Ch */
	ret->total_dynamic_capacity =
		le64_to_cpu(rsp_pl->total_dynamic_capacity) *
		CXL_CAPACITY_MULTIPLIER;
	/* valid only below the region and DMP counts, copied as they are */
	for (i = 0; i < 8; i++)
		ret->region_blk_sz_mask[i] =
			le64_to_cpu(rsp_pl->region_blk_sz_mask[i]);
	for (i = 0; i < 4; i++)
		ret->dmp_blk_sz_mask[i] = le64_to_cpu(rsp_pl->dmp_blk_sz_mask[i]);
	ret->volatile_only_capacity =
		le64_to_cpu(rsp_pl->volatile_only_capacity) *
		CXL_CAPACITY_MULTIPLIER;
	ret->persistent_only_capacity =
		le64_to_cpu(rsp_pl->persistent_only_capacity) *
		CXL_CAPACITY_MULTIPLIER;

	return rc;
}

/*
 * CXL r4.0 Table 8-354: bit 4 of the status byte is reserved; the
 * Negotiated Link Mode is bits 3:0; the Link State Flags bits 3:0
 */
#define CXLMI_GFD_STATUS_MASK		0xef
#define CXLMI_GFD_LINK_STATE_MASK	0x000f

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_status_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_status_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x0b);

	arm_cci_request(ep, &req, 0, GFD_MANAGEMENT, GFD_GET_STATUS);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_status_rsp *)rsp->payload;

	ret->status = rsp_pl->status & CXLMI_GFD_STATUS_MASK;
	ret->link_mode = rsp_pl->link_mode & CXLMI_GFD_LINK_MODE_MASK;
	ret->max_link_width = rsp_pl->max_link_width & CXLMI_LINK_FIELD_MASK;
	ret->negotiated_link_width = rsp_pl->negotiated_link_width &
		CXLMI_LINK_FIELD_MASK;
	ret->supported_link_speeds = rsp_pl->supported_link_speeds &
		CXLMI_LINK_FIELD_MASK;
	ret->max_link_speed = rsp_pl->max_link_speed & CXLMI_LINK_FIELD_MASK;
	ret->current_link_speed = rsp_pl->current_link_speed &
		CXLMI_LINK_FIELD_MASK;
	ret->ltssm_state = rsp_pl->ltssm_state;
	ret->first_negotiated_lane = rsp_pl->first_negotiated_lane;
	ret->link_state_flags = le16_to_cpu(rsp_pl->link_state_flags) &
		CXLMI_GFD_LINK_STATE_MASK;

	return rc;
}

/*
 * CXL r4.0 Tables 8-357 and 8-363: the memory attributes are bits 6:2 of
 * 20h, Sanitize on Release bit 0 of 24h
 */
#define CXLMI_GFD_CONFIG_ATTR_MASK	0x7c
#define CXLMI_GFD_CONFIG_SANITIZE_MASK	0x01

/* Decode Length, in bytes, as the GFD takes it, in 256 MB units */
static int gfd_decode_len_units(struct cxlmi_endpoint *ep, const char *cmd,
				uint64_t bytes, uint64_t *units)
{
	if (bytes % CXL_CAPACITY_MULTIPLIER) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%s: Decode Length %#llx is not a multiple of 256 MB\n",
			  cmd, (unsigned long long)bytes);
		return -EINVAL;
	}
	*units = bytes / CXL_CAPACITY_MULTIPLIER;
	return 0;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_dc_region_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req *req_pl;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp *rsp_pl;
	struct cxlmi_cmd_memdev_gfd_dc_region_config *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len, hdr_sz;
	leint32_t counters[4];
	uint8_t n, asked;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x154);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 0x28);
	CXLMI_BUILD_BUG_ON(sizeof(counters) != 0x10);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_GET_DC_REGION_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req *)req->payload;
	/* a count past the 8 regions a GFD has is the GFD's to refuse */
	req_pl->region_cnt = in->region_cnt;
	req_pl->start_region_id = in->start_region_id;

	/* room for 8 regions and the counters; the header and none at least */
	hdr_sz = offsetof(struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp,
			  region_configs);
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz_min = sizeof(*rsp) + hdr_sz;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	n = rsp_pl->regions_returned;
	asked = min_t(uint8_t, in->region_cnt, ARRAY_SIZE(ret->region_configs));

	/* neither the response nor the caller has room for more */
	if (!cci_list_fits(ep, "GFD DC regions", n, asked)) {
		ret->regions_returned = 0;
		return -EOVERFLOW;
	}
	/* the regions, then the four counters at 4h + 28h * N */
	if (pl_len < hdr_sz + n * sizeof(*src) + sizeof(counters)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u GFD DC regions reported in a %zu byte reply\n",
			  n, pl_len);
		ret->regions_returned = 0;
		return -EPROTO;
	}

	memset(ret, 0, sizeof(*ret));
	ret->num_regions = rsp_pl->num_regions;
	ret->regions_returned = n;
	for (i = 0; i < n; i++) {
		src = &rsp_pl->region_configs[i];
		dst = &ret->region_configs[i];
		dst->base = le64_to_cpu(src->base);
		dst->decode_len = le64_to_cpu(src->decode_len) *
			CXL_CAPACITY_MULTIPLIER;
		dst->region_len = le64_to_cpu(src->region_len);
		dst->block_size = le64_to_cpu(src->block_size);
		dst->attributes = src->attributes & CXLMI_GFD_CONFIG_ATTR_MASK;
		dst->sanitize_on_release = src->sanitize_on_release &
			CXLMI_GFD_CONFIG_SANITIZE_MASK;
	}
	memcpy(counters, (uint8_t *)rsp_pl + hdr_sz + n * sizeof(*src),
	       sizeof(counters));
	ret->num_extents_supported = le32_to_cpu(counters[0]);
	ret->num_extents_available = le32_to_cpu(counters[1]);
	ret->num_tags_supported = le32_to_cpu(counters[2]);
	ret->num_tags_available = le32_to_cpu(counters[3]);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_gfd_dc_region_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req *in)
{
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	uint64_t decode_len;
	size_t req_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x28);

	rc = gfd_decode_len_units(ep, "Set GFD DC Region Configuration",
				  in->decode_len, &decode_len);
	if (rc)
		return rc;

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_SET_DC_REGION_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req *)req->payload;
	req_pl->region_id = in->region_id;
	req_pl->block_size = cpu_to_le64(in->block_size);
	req_pl->sanitize_on_release = in->sanitize_on_release &
		CXLMI_GFD_CONFIG_SANITIZE_MASK;
	req_pl->base = cpu_to_le64(in->base);
	req_pl->decode_len = cpu_to_le64(decode_len);
	req_pl->region_len = cpu_to_le64(in->region_len);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_dmp_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req *req_pl;
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp *rsp_pl;
	struct cxlmi_cmd_memdev_gfd_dmp_config *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len, hdr_sz;
	uint8_t n, asked;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0xa4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 0x28);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_GET_DMP_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_get_gfd_dmp_config_req *)req->payload;
	/* a count past the 4 DMPs a GFD has is the GFD's to refuse */
	req_pl->dmp_cnt = in->dmp_cnt;
	req_pl->start_dmp_index = in->start_dmp_index;

	hdr_sz = offsetof(struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp,
			  dmp_configs);
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz_min = sizeof(*rsp) + hdr_sz;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	n = rsp_pl->dmps_returned;
	asked = min_t(uint8_t, in->dmp_cnt, ARRAY_SIZE(ret->dmp_configs));

	/* neither the response nor the caller has room for more */
	if (!cci_list_fits(ep, "GFD DMP configurations", n, asked)) {
		ret->dmps_returned = 0;
		return -EOVERFLOW;
	}
	if (pl_len < hdr_sz + n * sizeof(*src)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u GFD DMP configurations reported in a %zu byte reply\n",
			  n, pl_len);
		ret->dmps_returned = 0;
		return -EPROTO;
	}

	memset(ret, 0, sizeof(*ret));
	ret->num_dmps = rsp_pl->num_dmps;
	ret->dmps_returned = n;
	for (i = 0; i < n; i++) {
		src = &rsp_pl->dmp_configs[i];
		dst = &ret->dmp_configs[i];
		dst->base = le64_to_cpu(src->base);
		dst->decode_len = le64_to_cpu(src->decode_len) *
			CXL_CAPACITY_MULTIPLIER;
		dst->len = le64_to_cpu(src->len);
		dst->block_size = le64_to_cpu(src->block_size);
		dst->attributes = src->attributes & CXLMI_GFD_CONFIG_ATTR_MASK;
		dst->dmp_index = src->dmp_index;
		dst->sanitize_on_release = src->sanitize_on_release &
			CXLMI_GFD_CONFIG_SANITIZE_MASK;
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_gfd_dmp_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *in)
{
	struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *req_pl;
	struct cxlmi_cmd_memdev_gfd_dmp_config *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;
	uint64_t decode_len;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(in->dmp_configs[0]) != 0x28);
	/* an 8-bit DMP Count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xff * sizeof(in->dmp_configs[0]) >
			   CCI_MAX_PAYLOAD);

	for (i = 0; i < in->dmp_cnt; i++) {
		rc = gfd_decode_len_units(ep, "Set GFD DMP Configuration",
					  in->dmp_configs[i].decode_len,
					  &decode_len);
		if (rc)
			return rc;
	}

	req_pl_sz = sizeof(*req_pl) + in->dmp_cnt * sizeof(in->dmp_configs[0]);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, GFD_MANAGEMENT, GFD_SET_DMP_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *)req->payload;
	req_pl->dmp_cnt = in->dmp_cnt;
	req_pl->start_dmp_index = in->start_dmp_index;
	for (i = 0; i < in->dmp_cnt; i++) {
		src = &in->dmp_configs[i];
		dst = &req_pl->dmp_configs[i];
		dst->base = cpu_to_le64(src->base);
		/* each a multiple of 256 MB, checked above */
		dst->decode_len = cpu_to_le64(src->decode_len /
					      CXL_CAPACITY_MULTIPLIER);
		dst->len = cpu_to_le64(src->len);
		dst->block_size = cpu_to_le64(src->block_size);
		/* the GFD's own, which the command does not set: as given */
		dst->attributes = src->attributes & CXLMI_GFD_CONFIG_ATTR_MASK;
		dst->dmp_index = src->dmp_index;
		dst->sanitize_on_release = src->sanitize_on_release &
			CXLMI_GFD_CONFIG_SANITIZE_MASK;
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/* CXL r4.0 Table 8-230: bits 5:0 of the Starting DPA are reserved */
#define CXLMI_GFD_EXTENT_DPA_MASK	(~0x3fULL)
/* CXL r4.0 Table 8-365 02h: the Selection Policy is bits 3:0 */
#define CXLMI_GFD_SELECTION_POLICY_MASK	0x0f
/* CXL r4.0 Table 8-367 02h: the Removal Policy, and Sanitize on Release */
#define CXLMI_GFD_RELEASE_FLAGS_MASK	\
	(CXLMI_GFD_REMOVAL_POLICY_MASK | CXLMI_GFD_RELEASE_SANITIZE)

/*
 * The extent list response of 4904h, 4907h and 4908h (CXL r4.0 Tables
 * 8-360, 8-366, 8-368), in @rsp, into @ret, which has room for @room
 * extents
 */
static int gfd_extent_list_parse(struct cxlmi_endpoint *ep,
		struct cxlmi_cci_msg *rsp, uint32_t room,
		struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *rsp_pl;
	struct cxlmi_cmd_memdev_gfd_extent *src, *dst;
	size_t pl_len = cci_msg_pl_length(rsp);
	uint32_t i, n;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *)rsp->payload;
	n = le32_to_cpu(rsp_pl->extents_returned);

	/* neither the response nor the caller has room for more */
	if (!cci_list_fits(ep, "GFD extents", n, room)) {
		ret->extents_returned = 0;
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) + (size_t)n * sizeof(*src)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u GFD extents reported in a %zu byte reply\n",
			  n, pl_len);
		ret->extents_returned = 0;
		return -EPROTO;
	}

	memset(ret, 0, sizeof(*ret));
	ret->grp_id = le16_to_cpu(rsp_pl->grp_id);
	ret->start_extent_index = le32_to_cpu(rsp_pl->start_extent_index);
	ret->extents_returned = n;
	ret->total_extents = le32_to_cpu(rsp_pl->total_extents);
	ret->list_generation_num = le32_to_cpu(rsp_pl->list_generation_num);
	for (i = 0; i < n; i++) {
		src = &rsp_pl->extents[i];
		dst = &ret->extents[i];
		memset(dst, 0, sizeof(*dst));
		dst->start_dpa = le64_to_cpu(src->start_dpa) &
			CXLMI_GFD_EXTENT_DPA_MASK;
		dst->len = le64_to_cpu(src->len);
		memcpy(dst->tag, src->tag, sizeof(dst->tag));
		dst->shared_seq = le16_to_cpu(src->shared_seq);
	}

	return 0;
}

/* @n extents of a 4907h or 4908h request, from @src into @dst */
static void gfd_extents_copy(struct cxlmi_cmd_memdev_gfd_extent *dst,
			     const struct cxlmi_cmd_memdev_gfd_extent *src,
			     uint32_t n)
{
	uint32_t i;

	for (i = 0; i < n; i++) {
		dst[i].start_dpa = cpu_to_le64(src[i].start_dpa &
					       CXLMI_GFD_EXTENT_DPA_MASK);
		dst[i].len = cpu_to_le64(src[i].len);
		memcpy(dst[i].tag, src[i].tag, sizeof(dst[i].tag));
		dst[i].shared_seq = cpu_to_le16(src[i].shared_seq);
	}
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min;
	uint32_t count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x0c);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x18);
	CXLMI_BUILD_BUG_ON(sizeof(ret->extents[0]) != 0x28);

	/* a count past what a response carries is sent brought down */
	count = in->extent_count;
	rsp_sz = cci_rsp_size(sizeof(*ret), sizeof(ret->extents[0]), &count);
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_GET_DC_REGION_EXTENT_LISTS);
	req_pl = (struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req *)req->payload;
	req_pl->grp_id = cpu_to_le16(in->grp_id);
	req_pl->extent_count = cpu_to_le32(count);
	req_pl->start_extent_index = cpu_to_le32(in->start_extent_index);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	return gfd_extent_list_parse(ep, rsp, count, ret);
}

CXLMI_EXPORT int cxlmi_cmd_memdev_gfd_dc_add(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_add_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret)
{
	struct cxlmi_cmd_memdev_gfd_dc_add_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, req_pl_sz, rsp_sz, rsp_sz_min;
	uint32_t count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x24);
	CXLMI_BUILD_BUG_ON(sizeof(in->extents[0]) != 0x28);

	/* sent as given whatever the policy, not only for Prescriptive */
	if (dc_extents_too_many(ep, "GFD Dynamic Capacity Add",
				in->extent_count, sizeof(*req_pl),
				sizeof(in->extents[0])))
		return -EINVAL;

	/* a count past what a response carries is sent brought down */
	count = in->max_rsp_extents;
	rsp_sz = cci_rsp_size(sizeof(*ret), sizeof(ret->extents[0]), &count);
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_pl_sz = sizeof(*req_pl) + in->extent_count * sizeof(in->extents[0]);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, GFD_MANAGEMENT, GFD_DC_ADD);
	req_pl = (struct cxlmi_cmd_memdev_gfd_dc_add_req *)req->payload;
	req_pl->grp_id = cpu_to_le16(in->grp_id);
	/* a reserved policy too, for the GFD to answer; bits 7:4 are reserved */
	req_pl->selection_policy = in->selection_policy &
				   CXLMI_GFD_SELECTION_POLICY_MASK;
	/* reserved under some policies: sent as given */
	req_pl->region_num = in->region_num;
	req_pl->length = cpu_to_le64(in->length);
	memcpy(req_pl->tag, in->tag, sizeof(req_pl->tag));
	req_pl->extent_count = cpu_to_le32(in->extent_count);
	req_pl->max_rsp_extents = cpu_to_le32(count);
	gfd_extents_copy(req_pl->extents, in->extents, in->extent_count);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	return gfd_extent_list_parse(ep, rsp, count, ret);
}

CXLMI_EXPORT int cxlmi_cmd_memdev_gfd_dc_release(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_release_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret)
{
	struct cxlmi_cmd_memdev_gfd_dc_release_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, req_pl_sz, rsp_sz, rsp_sz_min;
	uint32_t count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x24);
	CXLMI_BUILD_BUG_ON(sizeof(in->extents[0]) != 0x28);

	/* sent as given whatever the policy, not only for Prescriptive */
	if (dc_extents_too_many(ep, "GFD Dynamic Capacity Release",
				in->extent_count, sizeof(*req_pl),
				sizeof(in->extents[0])))
		return -EINVAL;

	/* a count past what a response carries is sent brought down */
	count = in->max_rsp_extents;
	rsp_sz = cci_rsp_size(sizeof(*ret), sizeof(ret->extents[0]), &count);
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_pl_sz = sizeof(*req_pl) + in->extent_count * sizeof(in->extents[0]);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, GFD_MANAGEMENT, GFD_DC_RELEASE);
	req_pl = (struct cxlmi_cmd_memdev_gfd_dc_release_req *)req->payload;
	req_pl->grp_id = cpu_to_le16(in->grp_id);
	/* a reserved policy too, for the GFD to answer */
	req_pl->flags = in->flags & CXLMI_GFD_RELEASE_FLAGS_MASK;
	/* reserved for Prescriptive: sent as given */
	req_pl->length = cpu_to_le64(in->length);
	memcpy(req_pl->tag, in->tag, sizeof(req_pl->tag));
	req_pl->extent_count = cpu_to_le32(in->extent_count);
	req_pl->max_rsp_extents = cpu_to_le32(count);
	gfd_extents_copy(req_pl->extents, in->extents, in->extent_count);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	return gfd_extent_list_parse(ep, rsp, count, ret);
}

/* CXL r4.0 Table 8-373 10h: FM Holds Reference is bit 0 */
#define CXLMI_GFD_TAG_FLAGS_MASK	CXLMI_GFD_TAG_FM_HOLDS_REFERENCE

/* CXL r4.0 Table 8-379 0h: the QoS Telemetry Control bits 1:0 */
#define CXLMI_GFD_QOS_CONTROL_MASK	\
	(CXLMI_GFD_QOS_EGRESS_PORT_CONGESTION_EN |	\
	 CXLMI_GFD_QOS_TEMP_THROUGHPUT_REDUCTION_EN)

/* the QoS payload of Table 8-379, at @src, into @dst, of the same layout */
#define GFD_QOS_CONTROL_COPY(dst, src, conv16)				\
	do {								\
		(dst)->qos_telemetry_control =				\
			(src)->qos_telemetry_control &			\
			CXLMI_GFD_QOS_CONTROL_MASK;			\
		(dst)->egress_moderate_percentage =			\
			(src)->egress_moderate_percentage;		\
		(dst)->egress_severe_percentage =			\
			(src)->egress_severe_percentage;		\
		(dst)->backpressure_sample_interval =			\
			(src)->backpressure_sample_interval;		\
		(dst)->recmpbasis = conv16((src)->recmpbasis);		\
		(dst)->completion_collection_interval =			\
			(src)->completion_collection_interval;		\
	} while (0)

/* 4909h and 490Ah, which take a Tag and return nothing */
static int gfd_dc_reference(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti, uint8_t cmd,
			    const uint8_t *tag)
{
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	req_sz = sizeof(*req) + 0x10;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, 0x10, GFD_MANAGEMENT, cmd);
	memcpy(req->payload, tag, 0x10);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_gfd_dc_add_reference(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_add_reference_req *in)
{
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	return gfd_dc_reference(ep, ti, GFD_DC_ADD_REFERENCE, in->tag);
}

CXLMI_EXPORT int cxlmi_cmd_memdev_gfd_dc_remove_reference(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_remove_reference_req *in)
{
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	return gfd_dc_reference(ep, ti, GFD_DC_REMOVE_REFERENCE, in->tag);
}

CXLMI_EXPORT int cxlmi_cmd_memdev_gfd_dc_list_tags(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req *in,
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req *req_pl;
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *rsp_pl;
	struct cxlmi_cmd_memdev_gfd_tag_info *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, n;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x0c);
	CXLMI_BUILD_BUG_ON(sizeof(ret->tags_list[0]) != 0x14);

	/*
	 * A count past what a response carries is sent brought down. One
	 * byte more than count tags: see below.
	 */
	count = in->max_tags;
	rsp_sz = cci_rsp_size(sizeof(*ret), sizeof(ret->tags_list[0]), &count) + 1;
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_DC_LIST_TAGS);
	req_pl = (struct cxlmi_cmd_memdev_gfd_dc_list_tags_req *)req->payload;
	req_pl->start_idx = cpu_to_le32(in->start_idx);
	req_pl->max_tags = cpu_to_le32(count);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	/*
	 * The response does not count its tags (8h is Reserved): its length
	 * does, so that a field appended after the Tags List could not be
	 * told from tags, and there is none to accept (CXL r4.0 Section
	 * 8.2.10). The buffer has room for one byte more than count tags:
	 * a receive path cuts a longer reply to the buffer, and the ioctl
	 * returns no more than it is asked for, so a reply of more tags than
	 * Max Tags is still seen as one. The ioctl does return less than the
	 * header.
	 */
	rsp_pl = (struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	if (pl_len > sizeof(*rsp_pl) + (size_t)count * sizeof(*src)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "a %zu byte GFD tag list, more than %u tags\n",
			  pl_len, count);
		ret->num_tags_returned = 0;
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) % sizeof(*src)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "a %zu byte GFD tag list is not of whole tags\n",
			  pl_len);
		ret->num_tags_returned = 0;
		return -EPROTO;
	}
	n = (pl_len - sizeof(*rsp_pl)) / sizeof(*src);

	ret->generation_num = le32_to_cpu(rsp_pl->generation_num);
	ret->total_num_tags = le32_to_cpu(rsp_pl->total_num_tags);
	ret->num_tags_returned = n;
	for (i = 0; i < n; i++) {
		src = &rsp_pl->tags_list[i];
		dst = &ret->tags_list[i];
		memset(dst, 0, sizeof(*dst));
		memcpy(dst->tag, src->tag, sizeof(dst->tag));
		dst->flags = src->flags & CXLMI_GFD_TAG_FLAGS_MASK;
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_sat_entry(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req *in,
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req *req_pl;
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t count;
	uint16_t i, n;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	/* the list at 6h: Table 8-375 prints 5h, inside the RPID Index */
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(ret->grp_acc_vec[0]) != 4);

	/* a 16-bit count always fits in a response */
	count = in->sat_entry_count;
	rsp_sz = cci_rsp_size(sizeof(*ret), sizeof(ret->grp_acc_vec[0]), &count);
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_GET_SAT_ENTRY);
	req_pl = (struct cxlmi_cmd_memdev_get_gfd_sat_entry_req *)req->payload;
	req_pl->sat_entry_count = cpu_to_le16(in->sat_entry_count);
	req_pl->start_rpid_index = cpu_to_le16(in->start_rpid_index);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	n = le16_to_cpu(rsp_pl->entries_returned);

	/* neither the response nor the caller has room for more */
	if (!cci_list_fits(ep, "GFD SAT entries", n, count)) {
		ret->entries_returned = 0;
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) + n * sizeof(rsp_pl->grp_acc_vec[0])) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u GFD SAT entries reported in a %zu byte reply\n",
			  n, pl_len);
		ret->entries_returned = 0;
		return -EPROTO;
	}

	memset(ret, 0, sizeof(*ret));
	ret->entries_returned = n;
	ret->start_rpid_index = le16_to_cpu(rsp_pl->start_rpid_index);
	/* the GFD's Number of Memory Groups is not known here: as given */
	for (i = 0; i < n; i++)
		ret->grp_acc_vec[i] = le32_to_cpu(rsp_pl->grp_acc_vec[i]);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_gfd_sat_entry(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *in)
{
	struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;
	uint16_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(in->updates[0]) != 6);
	/* a 16-bit count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->updates[0]) >
			   CCI_MAX_PAYLOAD);

	req_pl_sz = sizeof(*req_pl) + in->sat_update_count * sizeof(in->updates[0]);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, GFD_MANAGEMENT, GFD_SET_SAT_ENTRY);
	req_pl = (struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *)req->payload;
	req_pl->sat_update_count = cpu_to_le16(in->sat_update_count);
	for (i = 0; i < in->sat_update_count; i++) {
		req_pl->updates[i].rpid = cpu_to_le16(in->updates[i].rpid &
						      CXLMI_PBR_PID_MASK);
		/* bits NG-1:0 and Notify RPID; NG is not known here */
		req_pl->updates[i].grp_acc_vec =
			cpu_to_le32(in->updates[i].grp_acc_vec);
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_qos_control(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	struct cxlmi_cci_msg req;
	size_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 7);

	arm_cci_request(ep, &req, 0, GFD_MANAGEMENT, GFD_GET_QOS_CONTROL);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp *)rsp->payload;
	GFD_QOS_CONTROL_COPY(ret, rsp_pl, le16_to_cpu);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_gfd_qos_control(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req *in,
	struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp *ret)
{
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req *req_pl;
	struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 7);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 7);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_SET_QOS_CONTROL);
	req_pl = (struct cxlmi_cmd_memdev_set_gfd_qos_control_req *)req->payload;
	/* a value out of its range is the GFD's to refuse */
	GFD_QOS_CONTROL_COPY(req_pl, in, cpu_to_le16);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp *)rsp->payload;
	GFD_QOS_CONTROL_COPY(ret, rsp_pl, le16_to_cpu);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_qos_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	struct cxlmi_cci_msg req;
	size_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	arm_cci_request(ep, &req, 0, GFD_MANAGEMENT, GFD_GET_QOS_STATUS);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp *)rsp->payload;
	ret->backpressure_avg_percentage = rsp_pl->backpressure_avg_percentage;

	return rc;
}

/*
 * The QoS BW Limit response of 4911h and 4912h (CXL r4.0 Tables 8-382,
 * 8-383), in @rsp: its Number of RPIDs and Start RPID into @num_rpids
 * and @start_rpid, and its fractions into @fractions, which has room for
 * @room
 */
static int gfd_bw_limit_parse(struct cxlmi_endpoint *ep,
			      struct cxlmi_cci_msg *rsp, uint16_t room,
			      uint16_t *num_rpids, uint16_t *start_rpid,
			      uint8_t *fractions)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *rsp_pl;
	size_t pl_len = cci_msg_pl_length(rsp);
	uint16_t n;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *)rsp->payload;
	n = le16_to_cpu(rsp_pl->num_rpids);

	/* neither the response nor the caller has room for more */
	if (!cci_list_fits(ep, "QoS Limit Fractions", n, room)) {
		*num_rpids = 0;
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) + n) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u QoS Limit Fractions reported in a %zu byte reply\n",
			  n, pl_len);
		*num_rpids = 0;
		return -EPROTO;
	}

	*num_rpids = n;
	*start_rpid = le16_to_cpu(rsp_pl->start_rpid) & CXLMI_PBR_PID_MASK;
	memcpy(fractions, rsp_pl->qos_limit_fraction, n);
	return 0;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gfd_qos_bw_limit(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req *in,
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min;
	uint16_t num_rpids, start_rpid;
	uint32_t count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	/* a 16-bit count always fits in a response */
	count = in->num_rpids;
	rsp_sz = cci_rsp_size(sizeof(*ret), 1, &count);
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_GET_QOS_BW_LIMIT);
	req_pl = (struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req *)req->payload;
	req_pl->num_rpids = cpu_to_le16(in->num_rpids);
	req_pl->start_rpid = cpu_to_le16(in->start_rpid & CXLMI_PBR_PID_MASK);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rc = gfd_bw_limit_parse(ep, rsp, count, &num_rpids, &start_rpid,
				ret->qos_limit_fraction);
	ret->num_rpids = num_rpids;
	if (!rc)
		ret->start_rpid = start_rpid;
	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_gfd_qos_bw_limit(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *in,
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp *ret)
{
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, req_pl_sz, rsp_sz, rsp_sz_min;
	uint16_t num_rpids, start_rpid;
	uint32_t count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	/* a 16-bit count always fits in a request */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff > CCI_MAX_PAYLOAD);

	count = in->num_rpids;
	rsp_sz = cci_rsp_size(sizeof(*ret), 1, &count);
	rsp_sz_min = sizeof(*rsp) + sizeof(*ret);

	req_pl_sz = sizeof(*req_pl) + in->num_rpids;
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, GFD_MANAGEMENT,
			GFD_SET_QOS_BW_LIMIT);
	req_pl = (struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *)req->payload;
	req_pl->num_rpids = cpu_to_le16(in->num_rpids);
	req_pl->start_rpid = cpu_to_le16(in->start_rpid & CXLMI_PBR_PID_MASK);
	memcpy(req_pl->qos_limit_fraction, in->qos_limit_fraction,
	       in->num_rpids);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc || !ret)
		return rc;

	rc = gfd_bw_limit_parse(ep, rsp, count, &num_rpids, &start_rpid,
				ret->qos_limit_fraction);
	ret->num_rpids = num_rpids;
	if (!rc)
		ret->start_rpid = start_rpid;
	return rc;
}

/*
 * A GDT entry (CXL r4.0 Table 8-386) off the wire, from @src into @dst,
 * its reserved bits and bytes cleared
 */
static void gdt_entry_from_wire(struct cxlmi_cmd_memdev_gdt_entry *dst,
				const struct cxlmi_cmd_memdev_gdt_entry *src)
{
	memset(dst, 0, sizeof(*dst));
	dst->gdt_index = src->gdt_index;
	dst->valid = src->valid & CXLMI_GDT_ENTRY_VALID;
	dst->coh = src->coh & CXLMI_GDT_ENTRY_COH;
	dst->hpa_base = le64_to_cpu(src->hpa_base) & CXLMI_GDT_ADDR_MASK;
	dst->dpa_base = le64_to_cpu(src->dpa_base) & CXLMI_GDT_ADDR_MASK;
	dst->dpa_len = le64_to_cpu(src->dpa_len) & CXLMI_GDT_ADDR_MASK;
	dst->intlv = src->intlv & CXLMI_GDT_INTLV_MASK;
	dst->gran = src->gran & CXLMI_GDT_GRAN_MASK;
	dst->way = src->way;
}

/* A GDT entry onto the wire, into @dst, zeroed: its reserved bits 0 */
static void gdt_entry_to_wire(struct cxlmi_cmd_memdev_gdt_entry *dst,
			      const struct cxlmi_cmd_memdev_gdt_entry *src)
{
	dst->gdt_index = src->gdt_index;
	dst->valid = src->valid & CXLMI_GDT_ENTRY_VALID;
	dst->coh = src->coh & CXLMI_GDT_ENTRY_COH;
	dst->hpa_base = cpu_to_le64(src->hpa_base & CXLMI_GDT_ADDR_MASK);
	dst->dpa_base = cpu_to_le64(src->dpa_base & CXLMI_GDT_ADDR_MASK);
	dst->dpa_len = cpu_to_le64(src->dpa_len & CXLMI_GDT_ADDR_MASK);
	dst->intlv = src->intlv & CXLMI_GDT_INTLV_MASK;
	dst->gran = src->gran & CXLMI_GDT_GRAN_MASK;
	dst->way = src->way;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_gdt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gdt_config_req *in,
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req *req_pl;
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint8_t i, n;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(ret->entries[0]) != 0x20);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GFD_MANAGEMENT,
			GFD_GET_GDT_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_get_gdt_config_req *)req->payload;
	req_pl->rpid = cpu_to_le16(in->rpid & CXLMI_PBR_PID_MASK);
	/* a count past the 8 the spec allows is the GFD's to refuse */
	req_pl->gdt_count = in->gdt_count;
	req_pl->start_gdt_index = in->start_gdt_index;

	/* an 8-bit count always fits in a response */
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) +
		in->gdt_count * sizeof(rsp_pl->entries[0]);
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_gdt_config_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	n = rsp_pl->gdt_returned;

	/* neither the response nor the caller has room for more */
	if (!cci_list_fits(ep, "GDT entries", n, in->gdt_count)) {
		ret->gdt_returned = 0;
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) + n * sizeof(rsp_pl->entries[0])) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u GDT entries reported in a %zu byte reply\n",
			  n, pl_len);
		ret->gdt_returned = 0;
		return -EPROTO;
	}

	memset(ret, 0, sizeof(*ret));
	ret->rpid = le16_to_cpu(rsp_pl->rpid) & CXLMI_PBR_PID_MASK;
	ret->start_gdt_index = rsp_pl->start_gdt_index;
	ret->gdt_returned = n;
	ret->total_gdt = rsp_pl->total_gdt;
	for (i = 0; i < n; i++)
		gdt_entry_from_wire(&ret->entries[i], &rsp_pl->entries[i]);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_memdev_set_gdt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gdt_config_req *in)
{
	struct cxlmi_cmd_memdev_set_gdt_config_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, req_pl_sz;
	uint8_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(in->entries[0]) != 0x20);

	req_pl_sz = sizeof(*req_pl) + in->gdt_count * sizeof(in->entries[0]);
	req_sz = sizeof(*req) + req_pl_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_sz, GFD_MANAGEMENT, GFD_SET_GDT_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_set_gdt_config_req *)req->payload;
	req_pl->rpid = cpu_to_le16(in->rpid & CXLMI_PBR_PID_MASK);
	req_pl->gdt_count = in->gdt_count;
	req_pl->start_gdt_index = in->start_gdt_index;
	/* each entry's GDT Index as given */
	for (i = 0; i < in->gdt_count; i++)
		gdt_entry_to_wire(&req_pl->entries[i], &in->entries[i]);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_identify_sw_device(struct cxlmi_endpoint *ep,
						    struct cxlmi_tunnel_info *ti,
						    struct cxlmi_cmd_fmapi_identify_sw_device_rsp *ret)
{
	int rc;
	ssize_t rsp_sz;
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x49);

	arm_cci_request(ep, &req, 0, PHYSICAL_SWITCH, IDENTIFY_SWITCH_DEVICE);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_identify_sw_device_rsp *)rsp->payload;

	memset(ret, 0, sizeof(*ret));
	ret->ingress_port_id = rsp_pl->ingress_port_id;
	ret->num_physical_ports = rsp_pl->num_physical_ports;
	ret->num_vcs = rsp_pl->num_vcs;
	memcpy(ret->active_port_bitmask, rsp_pl->active_port_bitmask,
	       sizeof(rsp_pl->active_port_bitmask));
	memcpy(ret->active_vcs_bitmask, rsp_pl->active_vcs_bitmask,
	       sizeof(rsp_pl->active_vcs_bitmask));
	ret->num_total_vppb = le16_to_cpu(rsp_pl->num_total_vppb);
	ret->num_active_vppb = le16_to_cpu(rsp_pl->num_active_vppb);
	ret->num_hdm_decoder_per_usp = rsp_pl->num_hdm_decoder_per_usp;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_phys_port_state(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_fmapi_get_phys_port_state_req *in,
				     struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_phys_port_state_req *req_pl;
	struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->ports) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + in->num_ports + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + in->num_ports,
			PHYSICAL_SWITCH, GET_PHYSICAL_PORT_STATE);
	req_pl = (struct cxlmi_cmd_fmapi_get_phys_port_state_req *)req->payload;

	req_pl->num_ports = in->num_ports;
	for (i = 0; i < in->num_ports; i++)
		req_pl->ports[i] = in->ports[i];

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) +
		in->num_ports * sizeof(*rsp_pl->ports);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/*
	 * Number of Ports is "Number of port information blocks returned"
	 * (Table 7-20), apart from the number requested (Table 7-19): the
	 * reply's own count says how many blocks it holds.
	 */
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	if (!cci_list_fits(ep, "ports", rsp_pl->num_ports, in->num_ports))
		return -EOVERFLOW;
	/* 4, then blocks of 10h (Tables 7-20, 7-21) */
	if (!cci_list_held(ep, "ports", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->ports), rsp_pl->num_ports, 0))
		return -EPROTO;

	ret->num_ports = rsp_pl->num_ports;
	for (i = 0; i < rsp_pl->num_ports; i++) {
		memset(&ret->ports[i], 0, sizeof(ret->ports[i]));
		ret->ports[i].port_id = rsp_pl->ports[i].port_id;
		ret->ports[i].config_state = rsp_pl->ports[i].config_state;
		ret->ports[i].conn_dev_mode = rsp_pl->ports[i].conn_dev_mode;
		ret->ports[i].conn_dev_type = rsp_pl->ports[i].conn_dev_type;
		ret->ports[i].supported_cxl_modes =
			rsp_pl->ports[i].supported_cxl_modes;
		ret->ports[i].max_link_width = rsp_pl->ports[i].max_link_width;
		ret->ports[i].negotiated_link_width =
			rsp_pl->ports[i].negotiated_link_width;
		ret->ports[i].supported_link_speeds_vector =
			rsp_pl->ports[i].supported_link_speeds_vector;
		ret->ports[i].max_link_speed = rsp_pl->ports[i].max_link_speed;
		ret->ports[i].current_link_speed =
			rsp_pl->ports[i].current_link_speed;
		ret->ports[i].ltssm_state = rsp_pl->ports[i].ltssm_state;
		ret->ports[i].first_lane_num = rsp_pl->ports[i].first_lane_num;
		ret->ports[i].link_state = le16_to_cpu(rsp_pl->ports[i].link_state);
		ret->ports[i].supported_ld_count = rsp_pl->ports[i].supported_ld_count;
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_phys_port_control(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_fmapi_phys_port_control_req *in)
{
	struct cxlmi_cmd_fmapi_phys_port_control_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in),
			PHYSICAL_SWITCH, PHYSICAL_PORT_CONTROL);

	req_pl = (struct cxlmi_cmd_fmapi_phys_port_control_req *)req->payload;

	req_pl->ppb_id = in->ppb_id;
	req_pl->port_opcode = in->port_opcode;

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * The CXL.io field at 1h, CXL r4.0 Tables 7-23 and 7-41: Register Number,
 * Extended Register Number, First Dword Byte Enable and Transaction Type;
 * bits 22:16 are reserved. And Table 7-43: First and Last Dword Byte
 * Enable and Transaction Type; bits 11:0 and 22:20 are reserved.
 */
#define CXLIO_CONFIG_FIELDS_DEFINED	0x80ffffU
#define CXLIO_MEM_FIELDS_DEFINED	0x8ff000U

CXLMI_EXPORT
int cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req *in,
				  struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp *ret)
{
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req *req_pl;
	struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(CXLIO_CONFIG_FIELDS_DEFINED !=
			   (CXLMI_CXLIO_REG_NUM_MASK |
			    CXLMI_CXLIO_EXT_REG_NUM_MASK |
			    CXLMI_CXLIO_FIRST_DW_BE_MASK |
			    CXLMI_CXLIO_TRANSACTION_WRITE));
	CXLMI_BUILD_BUG_ON(CXLIO_MEM_FIELDS_DEFINED !=
			   (CXLMI_CXLIO_FIRST_DW_BE_MASK |
			    CXLMI_CXLIO_LAST_DW_BE_MASK |
			    CXLMI_CXLIO_TRANSACTION_WRITE));

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			PHYSICAL_SWITCH, SEND_PPB_CXLIO_CONFIG_REQ);
	req_pl = (struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req *)req->payload;

	req_pl->ppb_id = in->ppb_id;
	CXLMI_CXLIO_FIELDS_SET(req_pl->transaction_fields,
			       CXLMI_CXLIO_FIELDS_GET(in->transaction_fields) &
			       CXLIO_CONFIG_FIELDS_DEFINED);
	req_pl->transaction_data = cpu_to_le32(in->transaction_data);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp *)rsp->payload;
	ret->return_data = le32_to_cpu(rsp_pl->return_data);

	return rc;
}

CXLMI_EXPORT int
cxlmi_cmd_fmapi_get_domain_validation_sv_state(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp *ret)
{
	int rc;
	ssize_t rsp_sz;
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	arm_cci_request(ep, &req, 0,
			PHYSICAL_SWITCH, GET_DOMAIN_VALIDATION_SV_STATE);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp *)rsp->payload;

	ret->secret_value_state = rsp_pl->secret_value_state;

	return rc;
}

CXLMI_EXPORT int
cxlmi_cmd_fmapi_set_domain_validation_sv(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_set_domain_validation_sv_req *in)
{
	struct cxlmi_cmd_fmapi_set_domain_validation_sv_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in),
			PHYSICAL_SWITCH, SET_DOMAIN_VALIDATION_SV);

	req_pl = (struct cxlmi_cmd_fmapi_set_domain_validation_sv_req *)req->payload;

	memcpy(req_pl->secret_value_uuid, in->secret_value_uuid,
	       sizeof(req_pl->secret_value_uuid));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int
cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req *in,
			    struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req *req_pl;
	struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			PHYSICAL_SWITCH, GET_VCS_DOMAIN_VALIDATION_SV_STATE);
	req_pl = (struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req *)req->payload;

	req_pl->vcs_id = in->vcs_id;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->secret_value_state = rsp_pl->secret_value_state;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_domain_validation_sv(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_get_domain_validation_sv_req *in,
			    struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_req *req_pl;
	struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x10);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			PHYSICAL_SWITCH, GET_DOMAIN_VALIDATION_SV);
	req_pl = (struct cxlmi_cmd_fmapi_get_domain_validation_sv_req *)req->payload;

	req_pl->vcs_id = in->vcs_id;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	memcpy(ret->secret_value_uuid, rsp_pl->secret_value_uuid,
	       sizeof(rsp_pl->secret_value_uuid));

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_vcs_info(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_get_vcs_info_req *in,
			    struct cxlmi_cmd_fmapi_get_vcs_info_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_vcs_info_req *req_pl;
	struct cxlmi_cmd_fmapi_get_vcs_info_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_pl_sz, pl_len, off;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 3);
	CXLMI_BUILD_BUG_ON(sizeof(struct cxlmi_cmd_fmapi_vppb_info) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(struct cxlmi_cmd_fmapi_vcs_info_block) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	/* Table 7-32: both "shall have a minimum value of 1" */
	if (!in->vppb_list_limit || !in->num_vcs)
		return -EINVAL;

	req_sz = sizeof(*req) + sizeof(*req_pl) + in->num_vcs;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + in->num_vcs,
			VIRTUAL_SWITCH, GET_VCS_INFO);
	req_pl = (struct cxlmi_cmd_fmapi_get_vcs_info_req *)req->payload;

	req_pl->start_vppb = in->start_vppb;
	req_pl->vppb_list_limit = in->vppb_list_limit;
	req_pl->num_vcs = in->num_vcs;
	memcpy(req_pl->vcs_id_list, in->vcs_id_list, in->num_vcs);

	/* At most Number of VCSs blocks of at most vPPB List Limit entries */
	rsp_pl_sz = sizeof(*rsp_pl) + in->num_vcs *
		(sizeof(struct cxlmi_cmd_fmapi_vcs_info_block) +
		 in->vppb_list_limit * sizeof(struct cxlmi_cmd_fmapi_vppb_info));
	rsp_sz = sizeof(*rsp) + rsp_pl_sz;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_vcs_info_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	if (pl_len < sizeof(*rsp_pl))
		goto bad_reply;
	/* more VCSs than asked for, whether the reply carries them or not */
	if (rsp_pl->num_vcs > in->num_vcs) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Get VCS Info: %u VCSs returned, %u asked\n",
			  rsp_pl->num_vcs, in->num_vcs);
		return -EOVERFLOW;
	}
	if (pl_len > rsp_pl_sz)
		goto bad_reply;

	/*
	 * Table 7-34: each block is 4 bytes and min(vPPB List Limit, Number
	 * of vPPBs) 4-byte entries. The blocks must lie within the reply, so
	 * cxlmi_fmapi_vcs_info_block() stays within it. A block read past
	 * the reply is still within @rsp, which has room for num_vcs blocks
	 * of vPPB List Limit entries, and fails the check below. Bytes after
	 * the blocks are fields appended by a later revision (CXL r4.0
	 * Section 8.2.10): not returned.
	 */
	off = sizeof(*rsp_pl);
	for (int i = 0; i < rsp_pl->num_vcs; i++) {
		struct cxlmi_cmd_fmapi_vcs_info_block *b;

		b = (struct cxlmi_cmd_fmapi_vcs_info_block *)
			((uint8_t *)rsp_pl + off);
		off += sizeof(*b) + sizeof(b->vppbs[0]) *
			CXLMI_VCS_INFO_NUM_ENTRIES(b, in->vppb_list_limit);
	}
	if (off > pl_len)
		goto bad_reply;

	memcpy(ret, rsp_pl, off);
	memset((uint8_t *)ret + off, 0, rsp_pl_sz - off);
	return 0;

bad_reply:
	cxlmi_msg(ep->ctx, LOG_ERR,
		  "Get VCS Info: %zu byte reply does not hold the VCS blocks it reports\n",
		  pl_len);
	return -EPROTO;
}

CXLMI_EXPORT struct cxlmi_cmd_fmapi_vcs_info_block *
cxlmi_fmapi_vcs_info_block(struct cxlmi_cmd_fmapi_get_vcs_info_rsp *rsp,
			   uint8_t vppb_list_limit, unsigned int index)
{
	uint8_t *p = rsp->vcs_info_list;

	if (index >= rsp->num_vcs)
		return NULL;
	while (index--) {
		struct cxlmi_cmd_fmapi_vcs_info_block *b = (void *)p;

		p += sizeof(*b) + sizeof(b->vppbs[0]) *
			CXLMI_VCS_INFO_NUM_ENTRIES(b, vppb_list_limit);
	}
	return (struct cxlmi_cmd_fmapi_vcs_info_block *)p;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_bind_vppb(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_bind_vppb_req *in)
{

	struct cxlmi_cmd_fmapi_bind_vppb_req *req_pl;
	struct cxlmi_cci_msg rsp;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	ssize_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), VIRTUAL_SWITCH, BIND_VPPB);

	req_pl = (struct cxlmi_cmd_fmapi_bind_vppb_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->vppb_id = in->vppb_id;
	req_pl->port_id = in->port_id;
	req_pl->ld_id = cpu_to_le16(in->ld_id);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/* CXL r4.0 Table 7-36 2h: Unbind Option is bits 3:0, bits 7:4 are reserved */
#define UNBIND_OPTION_DEFINED	0x0f

CXLMI_EXPORT int cxlmi_cmd_fmapi_unbind_vppb(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_unbind_vppb_req *in)
{

	struct cxlmi_cmd_fmapi_unbind_vppb_req *req_pl;
	struct cxlmi_cci_msg rsp;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	ssize_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 3);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), VIRTUAL_SWITCH, UNBIND_VPPB);

	req_pl = (struct cxlmi_cmd_fmapi_unbind_vppb_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->vppb_id = in->vppb_id;
	req_pl->option = in->option & UNBIND_OPTION_DEFINED;

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * CXL r4.0 Table 7-37 4h: AER Error bits 4:0 are the error's bit position,
 * bit 31 the Severity; bits 30:5 are reserved
 */
#define AER_ERROR_DEFINED	0x8000001fU

CXLMI_EXPORT int cxlmi_cmd_fmapi_generate_aer_event(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_generate_aer_event_req *in)
{
	struct cxlmi_cmd_fmapi_generate_aer_event_req *req_pl;
	struct cxlmi_cci_msg rsp;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x28);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), VIRTUAL_SWITCH,
			GENERATE_AER_EVENT);

	req_pl = (struct cxlmi_cmd_fmapi_generate_aer_event_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->aer_error = cpu_to_le32(in->aer_error & AER_ERROR_DEFINED);
	memcpy(req_pl->aer_header, in->aer_header, sizeof(req_pl->aer_header));

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT
int cxlmi_cmd_fmapi_send_ld_cxlio_config_request(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req *in,
				  struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp *ret)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req *req_pl;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 12);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), MLD_PORT, SEND_LD_CXLIO_CONFIG_REQ);
	req_pl = (struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req *)req->payload;

	req_pl->ppb_id = in->ppb_id;
	CXLMI_CXLIO_FIELDS_SET(req_pl->transaction_fields,
			       CXLMI_CXLIO_FIELDS_GET(in->transaction_fields) &
			       CXLIO_CONFIG_FIELDS_DEFINED);
	req_pl->ld_id = cpu_to_le16(in->ld_id);
	req_pl->transaction_data = cpu_to_le32(in->transaction_data);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp *)rsp->payload;
	ret->return_data = le32_to_cpu(rsp_pl->return_data);

	return rc;
}

CXLMI_EXPORT
int cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *in,
				  struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret)
{
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req_pl;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	size_t pl_len;
	uint16_t wr_len, rd_len, return_size;
	bool write;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	/* Bit[23] of the field at 01h: the Transaction Type, 1 for a write */
	write = CXLMI_CXLIO_FIELDS_GET(in->transaction_fields) &
		CXLMI_CXLIO_TRANSACTION_WRITE;
	/*
	 * Transaction Data is "Write data. Valid only for write transactions"
	 * (Table 7-43): a read sends none. Transaction Length is "up to a
	 * maximum of 4 KB (1000h)", for the device to enforce: any 16-bit
	 * length fits in a request, and it is sent as given, with that many
	 * bytes of data, or room for that many bytes of Return Data.
	 */
	wr_len = write ? in->transaction_len : 0;
	rd_len = write ? 0 : in->transaction_len;

	req_sz = sizeof(*req_pl) + sizeof(*req) + wr_len;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + wr_len, MLD_PORT, SEND_LD_CXLIO_MEM_REQ);
	req_pl = (struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *)req->payload;

	req_pl->port_id = in->port_id;
	CXLMI_CXLIO_FIELDS_SET(req_pl->transaction_fields,
			       CXLMI_CXLIO_FIELDS_GET(in->transaction_fields) &
			       CXLIO_MEM_FIELDS_DEFINED);
	req_pl->ld_id = cpu_to_le16(in->ld_id);
	req_pl->transaction_len = cpu_to_le16(in->transaction_len);
	req_pl->transaction_addr = cpu_to_le64(in->transaction_addr);
	memcpy(req_pl->transaction_data, in->transaction_data, wr_len);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) + rd_len;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/*
	 * Table 7-44: Return Data is "Read data. Valid only for read
	 * transactions", and Return Size the "Number of successfully
	 * transferred bytes": a write's reply has none, a read's may be short.
	 */
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *)rsp->payload;
	return_size = le16_to_cpu(rsp_pl->return_size);

	/* Return Data is read data, and valid only for a read */
	if (!write) {
		pl_len = cci_msg_pl_length(rsp);
		if (return_size > rd_len) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Send LD CXL.io Memory Request: %u bytes returned, %u asked\n",
				  return_size, rd_len);
			return -EOVERFLOW;
		}
		if (pl_len < sizeof(*rsp_pl) ||
		    return_size > pl_len - sizeof(*rsp_pl)) {
			cxlmi_msg(ep->ctx, LOG_ERR,
				  "Send LD CXL.io Memory Request: %u bytes returned in a %zu byte reply\n",
				  return_size, pl_len);
			return -EPROTO;
		}
		memcpy(ret->return_data, rsp_pl->return_data, return_size);
	}
	ret->return_size = return_size;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_ld_info(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_get_ld_info_rsp *ret)
{
	int rc;
	ssize_t rsp_sz;
	struct cxlmi_cmd_fmapi_get_ld_info_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 11);

	arm_cci_request(ep, &req, 0, MLD_COMPONENTS, GET_LD_INFO);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_ld_info_rsp *)rsp->payload;

	ret->memory_size = le64_to_cpu(rsp_pl->memory_size);
	ret->ld_count = le16_to_cpu(rsp_pl->ld_count);
	ret->qos_telemetry_capability = rsp_pl->qos_telemetry_capability;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_ld_allocations(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_get_ld_allocations_req *in,
			    struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_ld_allocations_req *req_pl;
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	size_t pl_len;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->ld_allocation_list) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			MLD_COMPONENTS, GET_LD_ALLOCATIONS);
	req_pl = (struct cxlmi_cmd_fmapi_get_ld_allocations_req *)req->payload;

	req_pl->start_ld_id = in->start_ld_id;
	req_pl->ld_allocation_list_limit = in->ld_allocation_list_limit;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl) +
		 in->ld_allocation_list_limit * sizeof(*rsp_pl->ld_allocation_list);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/*
	 * Table 7-48: the List Length "is the lesser of the request's LD
	 * Allocation List Limit and the response's Number of LDs", so the
	 * reply may hold fewer entries than the limit.
	 */
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + sizeof(*rsp_pl));
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);

	ret->number_ld = rsp_pl->number_ld;
	ret->memory_granularity = rsp_pl->memory_granularity;
	ret->start_ld_id = rsp_pl->start_ld_id;
	ret->ld_allocation_list_len = rsp_pl->ld_allocation_list_len;
	if (!cci_list_fits(ep, "LD allocations", ret->ld_allocation_list_len,
			   in->ld_allocation_list_limit)) {
		ret->ld_allocation_list_len = 0;
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*rsp_pl->ld_allocation_list) <
	    ret->ld_allocation_list_len) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u LD allocations reported in a %zu byte reply\n",
			  ret->ld_allocation_list_len, pl_len);
		ret->ld_allocation_list_len = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->ld_allocation_list_len; i++) {
		ret->ld_allocation_list[i].range_1_allocation_mult =
			le64_to_cpu(rsp_pl->ld_allocation_list[i].range_1_allocation_mult);
		ret->ld_allocation_list[i].range_2_allocation_mult =
			le64_to_cpu(rsp_pl->ld_allocation_list[i].range_2_allocation_mult);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_ld_allocations(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_fmapi_set_ld_allocations_req *in,
			    struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret)
{
	struct cxlmi_cmd_fmapi_set_ld_allocations_req *req_pl;
	struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + sizeof(*req) +
		in->number_ld * sizeof(*in->ld_allocation_list);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) +
			in->number_ld * sizeof(*in->ld_allocation_list),
			MLD_COMPONENTS, SET_LD_ALLOCATIONS);
	req_pl = (struct cxlmi_cmd_fmapi_set_ld_allocations_req *)req->payload;

	req_pl->number_ld = in->number_ld;
	req_pl->start_ld_id = in->start_ld_id;

	for (i = 0; i < req_pl->number_ld; i++) {
		req_pl->ld_allocation_list[i].range_1_allocation_mult =
			cpu_to_le64(in->ld_allocation_list[i].range_1_allocation_mult);
		req_pl->ld_allocation_list[i].range_2_allocation_mult =
			cpu_to_le64(in->ld_allocation_list[i].range_2_allocation_mult);
	}

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->number_ld * sizeof(*in->ld_allocation_list);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *)rsp->payload;

	ret->number_ld = rsp_pl->number_ld;
	ret->start_ld_id = rsp_pl->start_ld_id;
	if (!cci_list_fits(ep, "LD entries", ret->number_ld,
			   in->number_ld)) {
		ret->number_ld = 0;
		return -EOVERFLOW;
	}
	/* 4, then blocks of 10h (Tables 7-51, 7-49) */
	if (!cci_list_held(ep, "LD entries", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->ld_allocation_list), ret->number_ld,
			   0)) {
		ret->number_ld = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->number_ld; i++) {
		ret->ld_allocation_list[i].range_1_allocation_mult =
			le64_to_cpu(rsp_pl->ld_allocation_list[i].range_1_allocation_mult);
		ret->ld_allocation_list[i].range_2_allocation_mult =
			le64_to_cpu(rsp_pl->ld_allocation_list[i].range_2_allocation_mult);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_qos_control(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_get_qos_control_rsp *ret)
{
	struct  cxlmi_cmd_fmapi_get_qos_control_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 7);

	arm_cci_request(ep, &req, 0, MLD_COMPONENTS, GET_QOS_CONTROL);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_qos_control_rsp *)rsp->payload;

	ret->qos_telemetry_control = rsp_pl->qos_telemetry_control;
	ret->egress_moderate_percentage = rsp_pl->egress_moderate_percentage;
	ret->egress_severe_percentage = rsp_pl->egress_severe_percentage;
	ret->backpressure_sample_interval = rsp_pl->backpressure_sample_interval;
	ret->recmpbasis = le16_to_cpu(rsp_pl->recmpbasis);
	ret->completion_collection_interval = rsp_pl->completion_collection_interval;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_qos_control(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_set_qos_control_req *in,
					  struct cxlmi_cmd_fmapi_set_qos_control_rsp *ret)
{
	struct cxlmi_cmd_fmapi_set_qos_control_req *req_pl;
	struct cxlmi_cmd_fmapi_set_qos_control_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 7);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 7);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			MLD_COMPONENTS, SET_QOS_CONTROL);
	req_pl = (struct cxlmi_cmd_fmapi_set_qos_control_req *)req->payload;

	req_pl->qos_telemetry_control = in->qos_telemetry_control &
				      QOS_TELEMETRY_CONTROL_DEFINED;
	req_pl->egress_moderate_percentage = in->egress_moderate_percentage;
	req_pl->egress_severe_percentage = in->egress_severe_percentage;
	req_pl->backpressure_sample_interval = in->backpressure_sample_interval;
	req_pl->recmpbasis = cpu_to_le16(in->recmpbasis);
	req_pl->completion_collection_interval = in->completion_collection_interval;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_set_qos_control_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->qos_telemetry_control = rsp_pl->qos_telemetry_control;
	ret->egress_moderate_percentage = rsp_pl->egress_moderate_percentage;
	ret->egress_severe_percentage = rsp_pl->egress_severe_percentage;
	ret->backpressure_sample_interval = rsp_pl->backpressure_sample_interval;
	ret->recmpbasis = le16_to_cpu(rsp_pl->recmpbasis);
	ret->completion_collection_interval = rsp_pl->completion_collection_interval;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_qos_status(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_get_qos_status_rsp *ret)
{
	struct  cxlmi_cmd_fmapi_get_qos_status_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	arm_cci_request(ep, &req, 0, MLD_COMPONENTS, GET_QOS_STATUS);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_qos_status_rsp *)rsp->payload;

	ret->backpressure_avg_percentage = rsp_pl->backpressure_avg_percentage;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_qos_allocated_bw(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req *in,
					  struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req *req_pl;
	struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			MLD_COMPONENTS, GET_QOS_ALLOCATED_BW);
	req_pl = (struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req *)req->payload;

	req_pl->number_ld = in->number_ld;
	req_pl->start_ld_id = in->start_ld_id;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->number_ld * sizeof(*ret->qos_allocation_fraction);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *)rsp->payload;

	ret->number_ld = rsp_pl->number_ld;
	ret->start_ld_id = rsp_pl->start_ld_id;
	if (!cci_list_fits(ep, "LD entries", ret->number_ld,
			   in->number_ld)) {
		ret->number_ld = 0;
		return -EOVERFLOW;
	}
	/* 2, then a byte per LD (Table 7-55) */
	if (!cci_list_held(ep, "LD entries", rsp, sizeof(*rsp_pl), 1,
			   ret->number_ld, 0)) {
		ret->number_ld = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->number_ld; i++)
		ret->qos_allocation_fraction[i] = rsp_pl->qos_allocation_fraction[i];

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_qos_allocated_bw(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *in,
					  struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret)
{
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *req_pl;
	struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	req_sz = sizeof(*req_pl) + sizeof(*req) +
		in->number_ld * sizeof(*ret->qos_allocation_fraction);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) +
			in->number_ld * sizeof(*in->qos_allocation_fraction),
			MLD_COMPONENTS, SET_QOS_ALLOCATED_BW);
	req_pl = (struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *)req->payload;

	req_pl->number_ld = in->number_ld;
	req_pl->start_ld_id = in->start_ld_id;
	for (i = 0; i < in->number_ld; i++)
		req_pl->qos_allocation_fraction[i] = in->qos_allocation_fraction[i];

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->number_ld * sizeof(*ret->qos_allocation_fraction);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *)rsp->payload;

	ret->number_ld = rsp_pl->number_ld;
	ret->start_ld_id = rsp_pl->start_ld_id;
	if (!cci_list_fits(ep, "LD entries", ret->number_ld,
			   in->number_ld)) {
		ret->number_ld = 0;
		return -EOVERFLOW;
	}
	/* 2, then a byte per LD (Table 7-56) */
	if (!cci_list_held(ep, "LD entries", rsp, sizeof(*rsp_pl), 1,
			   ret->number_ld, 0)) {
		ret->number_ld = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->number_ld; i++)
		ret->qos_allocation_fraction[i] = rsp_pl->qos_allocation_fraction[i];

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_qos_bw_limit(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_get_qos_bw_limit_req *in,
					  struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_req *req_pl;
	struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl),
			MLD_COMPONENTS, GET_QOS_BW_LIMIT);
	req_pl = (struct cxlmi_cmd_fmapi_get_qos_bw_limit_req *)req->payload;

	req_pl->number_ld = in->number_ld;
	req_pl->start_ld_id = in->start_ld_id;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->number_ld * sizeof(*ret->qos_limit_fraction);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *)rsp->payload;

	ret->number_ld = rsp_pl->number_ld;
	ret->start_ld_id = rsp_pl->start_ld_id;
	if (!cci_list_fits(ep, "LD entries", ret->number_ld,
			   in->number_ld)) {
		ret->number_ld = 0;
		return -EOVERFLOW;
	}
	/* 2, then a byte per LD (Table 7-58) */
	if (!cci_list_held(ep, "LD entries", rsp, sizeof(*rsp_pl), 1,
			   ret->number_ld, 0)) {
		ret->number_ld = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->number_ld; i++)
		ret->qos_limit_fraction[i] = rsp_pl->qos_limit_fraction[i];

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_qos_bw_limit(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *in,
					  struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret)
{
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *req_pl;
	struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int i, rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	req_sz = sizeof(*req_pl) + sizeof(*req) +
		in->number_ld * sizeof(*ret->qos_limit_fraction);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) +
			in->number_ld * sizeof(*in->qos_limit_fraction),
			MLD_COMPONENTS, SET_QOS_BW_LIMIT);
	req_pl = (struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *)req->payload;

	req_pl->number_ld = in->number_ld;
	req_pl->start_ld_id = in->start_ld_id;
	for (i = 0; i < in->number_ld; i++)
		req_pl->qos_limit_fraction[i] = in->qos_limit_fraction[i];

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->number_ld * sizeof(*ret->qos_limit_fraction);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *)rsp->payload;

	ret->number_ld = rsp_pl->number_ld;
	ret->start_ld_id = rsp_pl->start_ld_id;
	if (!cci_list_fits(ep, "LD entries", ret->number_ld,
			   in->number_ld)) {
		ret->number_ld = 0;
		return -EOVERFLOW;
	}
	/* 2, then a byte per LD (Table 7-59) */
	if (!cci_list_held(ep, "LD entries", rsp, sizeof(*rsp_pl), 1,
			   ret->number_ld, 0)) {
		ret->number_ld = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->number_ld; i++)
		ret->qos_limit_fraction[i] = rsp_pl->qos_limit_fraction[i];

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_multiheaded_info(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_get_multiheaded_info_req *in,
					  struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_multiheaded_info_req *req_pl;
	struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz, min_rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), MHD, GET_MHD_INFO);
	req_pl = (struct cxlmi_cmd_fmapi_get_multiheaded_info_req *)req->payload;

	req_pl->start_ld_id = in->start_ld_id;
	req_pl->ld_map_list_limit = in->ld_map_list_limit;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->ld_map_list_limit * sizeof(*rsp_pl->ld_map);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/*
	 * LD Map Length = Min (LD Map List Limit, (Number of LDs - Start LD
	 * ID)) (CXL r4.0 Table 7-61): none, for a Start LD ID of Number of
	 * LDs, which Section 7.6.7.5.1 does not make Invalid Input
	 */
	min_rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp);
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, min_rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *)rsp->payload;

	ret->num_lds = rsp_pl->num_lds;
	ret->num_heads = rsp_pl->num_heads;
	ret->start_ld_id = rsp_pl->start_ld_id;
	ret->ld_map_len = rsp_pl->ld_map_len;
	if (!cci_list_fits(ep, "LD map entries", ret->ld_map_len,
			   in->ld_map_list_limit)) {
		ret->ld_map_len = 0;
		return -EOVERFLOW;
	}
	/* 8, then LD Map Length entries of a byte (Table 7-61) */
	if (!cci_list_held(ep, "LD map entries", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->ld_map), ret->ld_map_len, 0)) {
		ret->ld_map_len = 0;
		return -EPROTO;
	}

	memcpy(ret->ld_map, rsp_pl->ld_map,
	       ret->ld_map_len * sizeof(*rsp_pl->ld_map));

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_head_info(struct cxlmi_endpoint *ep,
					  struct cxlmi_tunnel_info *ti,
					  struct cxlmi_cmd_fmapi_get_head_info_req *in,
					  struct cxlmi_cmd_fmapi_get_head_info_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_head_info_req *req_pl;
	struct cxlmi_cmd_fmapi_get_head_info_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl->head_info_list) != 9);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req_pl) + sizeof(*req);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), MHD, GET_HEAD_INFO);
	req_pl = (struct cxlmi_cmd_fmapi_get_head_info_req *)req->payload;

	req_pl->start_head = in->start_head;
	req_pl->num_heads = in->num_heads;

	rsp_sz = sizeof(*rsp_pl) + sizeof(*rsp) +
		in->num_heads * sizeof(*rsp_pl->head_info_list);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_head_info_rsp *)rsp->payload;
	ret->num_heads = rsp_pl->num_heads;
	if (!cci_list_fits(ep, "heads", ret->num_heads,
			   in->num_heads)) {
		ret->num_heads = 0;
		return -EOVERFLOW;
	}
	/* 4, then blocks of 9 bytes (Tables 7-63, 7-64) */
	if (!cci_list_held(ep, "heads", rsp, sizeof(*rsp_pl),
			   sizeof(*rsp_pl->head_info_list), ret->num_heads, 0)) {
		ret->num_heads = 0;
		return -EPROTO;
	}
	memcpy(ret->head_info_list, rsp_pl->head_info_list,
	       ret->num_heads * sizeof(*rsp_pl->head_info_list));

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_dcd_info(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_get_dcd_info_rsp *ret)
{
	struct cxlmi_cci_msg req;
	struct cxlmi_cmd_fmapi_get_dcd_info_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	int rc;
	ssize_t rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 84);

	arm_cci_request(ep, &req, 0, DCD_MANAGEMENT, GET_DCD_INFO);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	memset(ret, 0, sizeof(*ret));
	rsp_pl = (struct cxlmi_cmd_fmapi_get_dcd_info_rsp *)rsp->payload;

	ret->num_hosts = rsp_pl->num_hosts;
	ret->num_supported_dc_regions = rsp_pl->num_supported_dc_regions;
	ret->capacity_selection_policies = le16_to_cpu(rsp_pl->capacity_selection_policies);
	ret->capacity_removal_policies = le16_to_cpu(rsp_pl->capacity_removal_policies);
	ret->sanitize_on_release_config_mask = rsp_pl->sanitize_on_release_config_mask;
	ret->total_dynamic_capacity =
		le64_to_cpu(rsp_pl->total_dynamic_capacity) * CXL_CAPACITY_MULTIPLIER;

	/* All masks copied here but only the first {num_supported_dc_regions} are valid */
	ret->region_0_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_0_supported_blk_sz_mask);
	ret->region_1_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_1_supported_blk_sz_mask);
	ret->region_2_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_2_supported_blk_sz_mask);
	ret->region_3_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_3_supported_blk_sz_mask);
	ret->region_4_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_4_supported_blk_sz_mask);
	ret->region_5_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_5_supported_blk_sz_mask);
	ret->region_6_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_6_supported_blk_sz_mask);
	ret->region_7_supported_blk_sz_mask =
			le64_to_cpu(rsp_pl->region_7_supported_blk_sz_mask);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_host_dc_region_config(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_get_host_dc_region_config_req *in,
				    struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_req *req_pl;
	struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz, rsp_sz_min;
	int i, rc;
	void *p;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 340);
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);

	req_sz = sizeof(*req) + sizeof(*req_pl);

	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), DCD_MANAGEMENT, GET_HOST_DC_REGION_CONFIG);
	req_pl = (struct cxlmi_cmd_fmapi_get_host_dc_region_config_req *)req->payload;
	req_pl->host_id = cpu_to_le16(in->host_id);
	req_pl->region_cnt = in->region_cnt;
	req_pl->start_region_id = in->start_region_id;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz_min = rsp_sz - sizeof(rsp_pl->region_configs[0]) * 8;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->host_id = le16_to_cpu(rsp_pl->host_id);
	ret->num_regions = rsp_pl->num_regions;
	ret->regions_returned = rsp_pl->regions_returned;
	/* no more than were asked for, nor than the 8 there is room for */
	if (!cci_list_fits(ep, "DC regions", ret->regions_returned,
			   min_t(uint8_t, in->region_cnt,
				 ARRAY_SIZE(ret->region_configs)))) {
		ret->regions_returned = 0;
		return -EOVERFLOW;
	}
	/* 4, the configurations of 28h, then the four counts (Table 7-67) */
	if (!cci_list_held(ep, "DC regions", rsp,
			   offsetof(struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp,
				    region_configs),
			   sizeof(rsp_pl->region_configs[0]),
			   ret->regions_returned, 4 * sizeof(uint32_t))) {
		ret->regions_returned = 0;
		return -EPROTO;
	}
	for (i = 0; i < ret->regions_returned; i++) {
		ret->region_configs[i].base = le64_to_cpu(rsp_pl->region_configs[i].base);
		ret->region_configs[i].decode_len =
			le64_to_cpu(rsp_pl->region_configs[i].decode_len) * CXL_CAPACITY_MULTIPLIER;
		ret->region_configs[i].region_len = le64_to_cpu(rsp_pl->region_configs[i].region_len);
		ret->region_configs[i].block_size = le64_to_cpu(rsp_pl->region_configs[i].block_size);
		ret->region_configs[i].attributes1 = rsp_pl->region_configs[i].attributes1;
		ret->region_configs[i].attributes2 = rsp_pl->region_configs[i].attributes2;
	}
	p = (void *)&rsp_pl->region_configs[i];
	ret->num_extents_supported = le32_to_cpu(*(uint32_t *)p);
	p += sizeof(uint32_t);
	ret->num_extents_available = le32_to_cpu(*(uint32_t *)p);
	p += sizeof(uint32_t);
	ret->num_tags_supported = le32_to_cpu(*(uint32_t *)p);
	p += sizeof(uint32_t);
	ret->num_tags_available = le32_to_cpu(*(uint32_t *)p);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_dc_region_config(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_set_dc_region_config_req *in,
				    struct cxlmi_cmd_fmapi_set_dc_region_config_rsp *ret)
{
	struct cxlmi_cmd_fmapi_set_dc_region_config_req *req_pl;
	struct cxlmi_cmd_fmapi_set_dc_region_config_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc = 0;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 16);
	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl) != 16);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), DCD_MANAGEMENT, SET_DC_REGION_CONFIG);

	req_pl = (struct cxlmi_cmd_fmapi_set_dc_region_config_req *)req->payload;
	req_pl->region_id = in->region_id;
	req_pl->block_size = cpu_to_le64(in->block_size);
	/* Sanitize on Release is bit 0, bits 7:1 are reserved (Table 7-69) */
	req_pl->sanitize_on_release = in->sanitize_on_release & 0x01;

	/*
	 * Table 7-69 is the "Request and Response Payload": a successful
	 * reply has the 16 bytes, and one without them fails -EPROTO.
	 */
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc || !ret)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_set_dc_region_config_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));
	ret->region_id = rsp_pl->region_id;
	ret->block_size = le64_to_cpu(rsp_pl->block_size);
	ret->sanitize_on_release = rsp_pl->sanitize_on_release;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_dc_region_extent_lists(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req *in,
				    struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req *req_pl;
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, min_rsp_sz;
	uint32_t i, count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 12);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x18);
	CXLMI_BUILD_BUG_ON(sizeof(rsp_pl->extents[0]) != 0x28);

	req_sz = sizeof(*req) + sizeof(*in);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*in), DCD_MANAGEMENT, GET_DC_REGION_EXTENT_LISTS);
	req_pl = (struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req *)req->payload;
	req_pl->host_id = cpu_to_le16(in->host_id);
	req_pl->extent_count = cpu_to_le32(in->extent_count);
	req_pl->start_extent_index = cpu_to_le32(in->start_extent_index);

	min_rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	count = in->extent_count;
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->extents[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, min_rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *) rsp->payload;
	ret->host_id = le16_to_cpu(rsp_pl->host_id);
	ret->start_extent_index = le32_to_cpu(rsp_pl->start_extent_index);
	ret->extents_returned = le32_to_cpu(rsp_pl->extents_returned);
	ret->total_extents = le32_to_cpu(rsp_pl->total_extents);
	ret->list_generation_num = le32_to_cpu(rsp_pl->list_generation_num);

	/* neither the response nor the caller has room for more */
	if (ret->extents_returned > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u extents returned, %u requested\n",
			  ret->extents_returned, count);
		ret->extents_returned = 0;
		return -EOVERFLOW;
	}
	/* 18h, then extents of 28h (Tables 7-71, 8-230) */
	if (!cci_list_held(ep, "extents", rsp, sizeof(*rsp_pl),
			   sizeof(rsp_pl->extents[0]), ret->extents_returned,
			   0)) {
		ret->extents_returned = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->extents_returned; i++) {
		ret->extents[i].start_dpa = le64_to_cpu(rsp_pl->extents[i].start_dpa);
		ret->extents[i].len = le64_to_cpu(rsp_pl->extents[i].len);
		memcpy(ret->extents[i].tag, rsp_pl->extents[i].tag, 0x10);
		ret->extents[i].shared_seq = le16_to_cpu(rsp_pl->extents[i].shared_seq);
	}

	return rc;
}

/*
 * CXL r4.0 Tables 7-72 and 7-73 2h: the Selection or Removal Policy is
 * bits 3:0; Forced Removal and Sanitize on Release are bits 4 and 5 of
 * 5605h's Flags. Bits 7:4 of 5604h's byte, and bits 7:6 of 5605h's, are
 * reserved.
 */
#define DC_POLICY_MASK			0x0f
#define DC_RELEASE_FLAGS_DEFINED	0x3f
#define DC_ADD_PRESCRIPTIVE		0x2
#define DC_RELEASE_PRESCRIPTIVE		0x1

/*
 * Extent Count (1Ch) and the Extent List (20h) of 5604h and 5605h are
 * "Present only when the Selection [Removal] Policy is set to
 * Prescriptive" (CXL r4.0 Tables 7-72 and 7-73): the request of another
 * policy ends at 1Ch. Extents the caller gives with another policy are
 * sent as given, Extent Count with them, for the device to answer.
 */
static bool dc_init_has_list(uint8_t policy, uint8_t prescriptive,
			     uint32_t extent_count)
{
	return policy == prescriptive || extent_count;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_initiate_dc_add(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_fmapi_initiate_dc_add_req *in)
{
	struct cxlmi_cmd_fmapi_initiate_dc_add_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, req_pl_size;
	uint32_t i;
	bool list;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x20);
	CXLMI_BUILD_BUG_ON(sizeof(*in->extents) != 0x28);

	if (dc_extents_too_many(ep, "Initiate Dynamic Capacity Add",
				in->extent_count, sizeof(*req_pl),
				sizeof(*in->extents)))
		return -EINVAL;

	list = dc_init_has_list(in->selection_policy & DC_POLICY_MASK,
				DC_ADD_PRESCRIPTIVE, in->extent_count);
	req_pl_size = list ?
		sizeof(*req_pl) + in->extent_count * sizeof(*in->extents) :
		offsetof(struct cxlmi_cmd_fmapi_initiate_dc_add_req, extent_count);
	req_sz = sizeof(*req) + req_pl_size;

	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_size, DCD_MANAGEMENT, INITIATE_DC_ADD);
	req_pl = (struct cxlmi_cmd_fmapi_initiate_dc_add_req *)req->payload;
	req_pl->host_id = cpu_to_le16(in->host_id);
	req_pl->selection_policy = in->selection_policy & DC_POLICY_MASK;
	req_pl->region_num = in->region_num;
	req_pl->length = cpu_to_le64(in->length);
	memcpy(req_pl->tag, in->tag, 0x10);
	if (list)
		req_pl->extent_count = cpu_to_le32(in->extent_count);

	for (i = 0; i < in->extent_count; i++) {
		req_pl->extents[i].start_dpa =
			cpu_to_le64(in->extents[i].start_dpa & DC_EXTENT_DPA_MASK);
		req_pl->extents[i].len = cpu_to_le64(in->extents[i].len);
		memcpy(req_pl->extents[i].tag, in->extents[i].tag, 0x10);
		req_pl->extents[i].shared_seq = cpu_to_le16(in->extents[i].shared_seq);
	}

	rsp_sz = sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;
	return send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_initiate_dc_release(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_fmapi_initiate_dc_release_req *in)
{
	struct cxlmi_cmd_fmapi_initiate_dc_release_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, req_pl_size;
	uint32_t i;
	bool list;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x20);
	CXLMI_BUILD_BUG_ON(sizeof(*in->extents) != 0x28);

	if (dc_extents_too_many(ep, "Initiate Dynamic Capacity Release",
				in->extent_count, sizeof(*req_pl),
				sizeof(*in->extents)))
		return -EINVAL;

	list = dc_init_has_list(in->flags & DC_POLICY_MASK,
				DC_RELEASE_PRESCRIPTIVE, in->extent_count);
	req_pl_size = list ?
		sizeof(*req_pl) + in->extent_count * sizeof(*in->extents) :
		offsetof(struct cxlmi_cmd_fmapi_initiate_dc_release_req, extent_count);
	req_sz = sizeof(*req) + req_pl_size;

	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, req_pl_size, DCD_MANAGEMENT, INITIATE_DC_RELEASE);
	req_pl = (struct cxlmi_cmd_fmapi_initiate_dc_release_req *)req->payload;
	req_pl->host_id = cpu_to_le16(in->host_id);
	req_pl->flags = in->flags & DC_RELEASE_FLAGS_DEFINED;
	req_pl->length = cpu_to_le64(in->length);
	memcpy(req_pl->tag, in->tag, 0x10);
	if (list)
		req_pl->extent_count = cpu_to_le32(in->extent_count);

	for (i = 0; i < in->extent_count; i++) {
		req_pl->extents[i].start_dpa =
			cpu_to_le64(in->extents[i].start_dpa & DC_EXTENT_DPA_MASK);
		req_pl->extents[i].len = cpu_to_le64(in->extents[i].len);
		memcpy(req_pl->extents[i].tag, in->extents[i].tag, 0x10);
		req_pl->extents[i].shared_seq = cpu_to_le16(in->extents[i].shared_seq);
	}

	rsp_sz = sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;
	return send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_dc_add_reference(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_fmapi_dc_add_reference_req *in)
{
	struct cxlmi_cmd_fmapi_dc_add_reference_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), DCD_MANAGEMENT, DC_ADD_REFERENCE);
	req_pl = (struct cxlmi_cmd_fmapi_dc_add_reference_req *)req->payload;
	memcpy(req_pl->tag, in->tag, 0x10);

	rsp_sz = sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	return send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_dc_remove_reference(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_fmapi_dc_remove_reference_req *in)
{
	struct cxlmi_cmd_fmapi_dc_remove_reference_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x10);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), DCD_MANAGEMENT, DC_REMOVE_REFERENCE);
	req_pl = (struct cxlmi_cmd_fmapi_dc_remove_reference_req *)req->payload;
	memcpy(req_pl->tag, in->tag, 0x10);

	rsp_sz = sizeof(*rsp);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	return send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_dc_list_tags(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_fmapi_dc_list_tags_req *in,
				struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret)
{
	struct cxlmi_cmd_fmapi_dc_list_tags_req *req_pl;
	struct cxlmi_cmd_fmapi_dc_list_tags_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, min_rsp_sz;
	uint32_t i, count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x08);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x10);
	CXLMI_BUILD_BUG_ON(sizeof(rsp_pl->tags_list[0]) != 0x54);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), DCD_MANAGEMENT, DC_LIST_TAGS);
	req_pl = (struct cxlmi_cmd_fmapi_dc_list_tags_req *)req->payload;
	req_pl->start_idx = cpu_to_le32(in->start_idx);
	req_pl->tags_count = cpu_to_le32(in->tags_count);

	count = in->tags_count;
	min_rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->tags_list[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, min_rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_dc_list_tags_rsp *)rsp->payload;
	ret->generation_num = le32_to_cpu(rsp_pl->generation_num);
	ret->total_num_tags = le32_to_cpu(rsp_pl->total_num_tags);
	ret->num_tags_returned = le32_to_cpu(rsp_pl->num_tags_returned);
	ret->validity_bitmap = rsp_pl->validity_bitmap;

	/* neither the response nor the caller has room for more */
	if (ret->num_tags_returned > count) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%u tags returned, %u requested\n",
			  ret->num_tags_returned, count);
		ret->num_tags_returned = 0;
		return -EOVERFLOW;
	}
	/* 10h, then tags of 54h (Tables 7-77, 7-78) */
	if (!cci_list_held(ep, "tags", rsp, sizeof(*rsp_pl),
			   sizeof(rsp_pl->tags_list[0]), ret->num_tags_returned,
			   0)) {
		ret->num_tags_returned = 0;
		return -EPROTO;
	}

	for (i = 0; i < ret->num_tags_returned; i++) {
		memcpy(&ret->tags_list[i].tag, &rsp_pl->tags_list[i].tag, 0x10);
		ret->tags_list[i].flags = rsp_pl->tags_list[i].flags;
		memcpy(&ret->tags_list[i].ref_bitmap, &rsp_pl->tags_list[i].ref_bitmap, 0x20);
		memcpy(&ret->tags_list[i].pending_ref_bitmap,
			&rsp_pl->tags_list[i].pending_ref_bitmap, 0x20);
	}

	return rc;
}

/* CXL r4.0 Table 7-114 Bh: bits 2:0, 6 and 7 are defined, 5:3 reserved */
#define PBR_ROUTING_MODES_DEFINED	0xc7

CXLMI_EXPORT int cxlmi_cmd_fmapi_identify_pbr_switch(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp *ret)
{
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp *rsp_pl;
	struct cxlmi_cci_msg req;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x0c);

	arm_cci_request(ep, &req, 0, PBR_SWITCH, IDENTIFY_PBR_SWITCH);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, &req, sizeof(req), rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp *)rsp->payload;
	ret->gae_support_map = le64_to_cpu(rsp_pl->gae_support_map);
	ret->num_drts = rsp_pl->num_drts;
	ret->num_rgts = rsp_pl->num_rgts;
	ret->rsvd = 0;
	ret->routing_modes_supported = rsp_pl->routing_modes_supported &
				       PBR_ROUTING_MODES_DEFINED;

	return rc;
}

/* CXL r4.0 Table 7-115: Target Type encodings */
#define CXLMI_CRAWL_OUT_TARGET_PORT	0x0
#define CXLMI_CRAWL_OUT_TARGET_PID	0x1
#define CXLMI_CRAWL_OUT_TARGET_TYPE_MASK 0x0f
#define CXLMI_CRAWL_OUT_PORT_MASK	0x00ff

CXLMI_EXPORT int cxlmi_cmd_fmapi_fabric_crawl_out(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_fabric_crawl_out_req *in,
	struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *ret,
	size_t ret_msg_size)
{
	struct cxlmi_cmd_fmapi_fabric_crawl_out_req *req_pl;
	struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint8_t target_type;
	uint16_t target, len;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	target_type = in->target_type & CXLMI_CRAWL_OUT_TARGET_TYPE_MASK;
	switch (target_type) {
	case CXLMI_CRAWL_OUT_TARGET_PORT:
		target = in->target & CXLMI_CRAWL_OUT_PORT_MASK;
		break;
	case CXLMI_CRAWL_OUT_TARGET_PID:
		target = in->target & CXLMI_PBR_PID_MASK;
		break;
	default:
		/*
		 * A reserved Target Type, for the switch to answer: Target has
		 * no layout then, and is sent as given
		 */
		target = in->target;
		break;
	}

	/* the management command is a CCI message, header and all */
	if (in->command_size < sizeof(struct cxlmi_cci_msg)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Fabric Crawl Out: a %u byte command has no CCI message header\n",
			  in->command_size);
		return -EINVAL;
	}

	if (ret_msg_size > CCI_MAX_PAYLOAD - sizeof(*rsp_pl)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Fabric Crawl Out: %zu bytes do not fit in a response\n",
			  ret_msg_size);
		return -EINVAL;
	}

	/* a 16-bit Command Size always fits under CCI_MAX_PAYLOAD */
	req_sz = sizeof(*req) + sizeof(*req_pl) + in->command_size;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + in->command_size,
			PBR_SWITCH, FABRIC_CRAWL_OUT);
	req_pl = (struct cxlmi_cmd_fmapi_fabric_crawl_out_req *)req->payload;
	req_pl->target = cpu_to_le16(target);
	req_pl->target_type = target_type;
	req_pl->command_size = cpu_to_le16(in->command_size);
	memcpy(req_pl->management_command, in->management_command,
	       in->command_size);

	/* the size of the response message depends on the tunneled command */
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = rsp_sz_min + ret_msg_size;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	len = pl_len >= sizeof(*rsp_pl) ? le16_to_cpu(rsp_pl->response_length) : 0;

	/* more than the caller has room for, carried or not */
	if (len > ret_msg_size) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Fabric Crawl Out: a %u byte response message, room for %zu\n",
			  len, ret_msg_size);
		return -EOVERFLOW;
	}
	if (pl_len < sizeof(*rsp_pl) || len > pl_len - sizeof(*rsp_pl)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Fabric Crawl Out: a %u byte response message in a %zu byte reply\n",
			  len, pl_len);
		return -EPROTO;
	}
	/*
	 * "Response message formatted in the CCI Message Format" (CXL r4.0
	 * Table 7-116): at least its header (Table 7-16), which holds the
	 * tunneled command's return code
	 */
	if (len < sizeof(struct cxlmi_cci_msg)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Fabric Crawl Out: a %u byte response message, shorter than a CCI message header\n",
			  len);
		return -EPROTO;
	}

	ret->response_length = len;
	memset(ret->rsvd, 0, sizeof(ret->rsvd));
	memcpy(ret->response_message, rsp_pl->response_message, len);
	memset(ret->response_message + len, 0, ret_msg_size - len);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_pbr_link_partner_info(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *in,
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *req_pl;
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_link_partner_info_block *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, num_ports;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 0x36);

	/* an 8-bit Number of Ports always fits under CCI_MAX_PAYLOAD */
	req_sz = sizeof(*req) + sizeof(*req_pl) + in->num_ports;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + in->num_ports,
			PBR_SWITCH, GET_PBR_LINK_PARTNER_INFO);
	req_pl = (struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *)req->payload;
	req_pl->num_ports = in->num_ports;
	memcpy(req_pl->port_id_list, in->port_id_list, in->num_ports);

	count = in->num_ports;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl),
			      sizeof(rsp_pl->link_partner_info_list[0]), &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_ports = rsp_pl->num_ports;
	memset(ret->rsvd, 0, sizeof(ret->rsvd));

	/* neither the response nor the caller has room for more */
	if (num_ports > count) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%u ports returned, %u requested\n",
			  num_ports, count);
		ret->num_ports = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < num_ports) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u ports reported in a %zu byte reply\n",
			  num_ports, pl_len);
		ret->num_ports = 0;
		return -EPROTO;
	}

	ret->num_ports = num_ports;
	for (i = 0; i < num_ports; i++) {
		src = &rsp_pl->link_partner_info_list[i];
		dst = &ret->link_partner_info_list[i];

		dst->port_id = src->port_id;
		dst->far_end_port_id = src->far_end_port_id;
		/* bits 15:12 are the Device Type, not reserved */
		dst->pid_device_type = le16_to_cpu(src->pid_device_type);
		memcpy(dst->link_partner_id, src->link_partner_id,
		       sizeof(dst->link_partner_id));
		dst->std_fc_vc_list = src->std_fc_vc_list;
		dst->uio_fc_vc_list = src->uio_fc_vc_list;
		memcpy(dst->primary_fm_uuid, src->primary_fm_uuid,
		       sizeof(dst->primary_fm_uuid));
		memcpy(dst->secondary_fm_uuid, src->secondary_fm_uuid,
		       sizeof(dst->secondary_fm_uuid));
	}

	return rc;
}

/* CXL r4.0 Table 7-122: Target Type is bits 2:0 */
#define CXLMI_PID_TARGET_TYPE_MASK	0x07

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_pid_target_list(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_target_list_req *in,
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_pid_target_list_req *req_pl;
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_pid_target *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, num_targets;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 8);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_PID_TARGET_LIST);
	req_pl = (struct cxlmi_cmd_fmapi_get_pid_target_list_req *)req->payload;
	req_pl->start_index = cpu_to_le16(in->start_index);
	req_pl->num_targets = cpu_to_le16(in->num_targets);

	count = in->num_targets;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->target_list[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_targets = le16_to_cpu(rsp_pl->num_targets);

	/* neither the response nor the caller has room for more */
	if (num_targets > count) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%u targets returned, %u requested\n",
			  num_targets, count);
		ret->num_targets = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < num_targets) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u targets reported in a %zu byte reply\n",
			  num_targets, pl_len);
		ret->num_targets = 0;
		return -EPROTO;
	}

	ret->total_num_targets = le16_to_cpu(rsp_pl->total_num_targets);
	ret->num_targets = num_targets;
	for (i = 0; i < num_targets; i++) {
		src = &rsp_pl->target_list[i];
		dst = &ret->target_list[i];

		dst->target_id = le16_to_cpu(src->target_id);
		dst->target_type = src->target_type & CXLMI_PID_TARGET_TYPE_MASK;
		dst->instance_id = src->instance_id;
		dst->vcs_id = src->vcs_id;
		dst->phys_port_id = src->phys_port_id;
		dst->pid = le16_to_cpu(src->pid) & CXLMI_PBR_PID_MASK;
	}

	return rc;
}

/*
 * CXL r4.0 Tables 7-123 and 7-127: Operation is bits 2:0, 0h or 1h, the
 * other encodings reserved; bits 7:3 are reserved
 */
#define CXLMI_PID_OPERATION_MASK	0x07

CXLMI_EXPORT int cxlmi_cmd_fmapi_configure_pid_assignment(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_pid_assignment_req *in)
{
	struct cxlmi_cmd_fmapi_configure_pid_assignment_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint8_t operation;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(in->pid_assignment_list[0]) != 5);
	/* a 16-bit Number of Targets always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->pid_assignment_list[0]) >
			   CCI_MAX_PAYLOAD);

	/* a reserved Operation too, for the switch to answer */
	operation = in->operation & CXLMI_PID_OPERATION_MASK;

	list_sz = (size_t)in->num_targets * sizeof(in->pid_assignment_list[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz,
			PBR_SWITCH, CONFIGURE_PID_ASSIGNMENT);
	req_pl = (struct cxlmi_cmd_fmapi_configure_pid_assignment_req *)req->payload;
	req_pl->operation = operation;
	req_pl->num_targets = cpu_to_le16(in->num_targets);
	for (i = 0; i < in->num_targets; i++) {
		req_pl->pid_assignment_list[i].pid =
			cpu_to_le16(in->pid_assignment_list[i].pid & CXLMI_PBR_PID_MASK);
		req_pl->pid_assignment_list[i].target_id =
			cpu_to_le16(in->pid_assignment_list[i].target_id);
		req_pl->pid_assignment_list[i].instance_id =
			in->pid_assignment_list[i].instance_id;
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_pid_binding(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_binding_req *in,
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_pid_binding_req *req_pl;
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x18);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_PID_BINDING);
	req_pl = (struct cxlmi_cmd_fmapi_get_pid_binding_req *)req->payload;
	req_pl->target_vcs = in->target_vcs;
	/* reserved for a Host ES VCS, which only the switch can tell */
	req_pl->target_vppb = in->target_vppb;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	/* a command run in the background returns no payload */
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_pid_binding_rsp *)rsp->payload;
	ret->pid = le16_to_cpu(rsp_pl->pid) & CXLMI_PBR_PID_MASK;
	memset(ret->rsvd, 0, sizeof(ret->rsvd));
	ret->latency_entry_base_unit = le64_to_cpu(rsp_pl->latency_entry_base_unit);
	ret->latency_entry = le16_to_cpu(rsp_pl->latency_entry);
	ret->bw_entry_base_unit = le64_to_cpu(rsp_pl->bw_entry_base_unit);
	ret->bw_entry = le16_to_cpu(rsp_pl->bw_entry);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_configure_pid_binding(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_pid_binding_req *in)
{
	struct cxlmi_cmd_fmapi_configure_pid_binding_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	uint8_t operation;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x1c);

	/* a reserved Operation too, for the switch to answer */
	operation = in->operation & CXLMI_PID_OPERATION_MASK;

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, CONFIGURE_PID_BINDING);
	req_pl = (struct cxlmi_cmd_fmapi_configure_pid_binding_req *)req->payload;
	req_pl->operation = operation;
	req_pl->target_vcs = in->target_vcs;
	/*
	 * Target vPPB, and the latency and bandwidth fields, are reserved for
	 * some binding targets, which only the switch can tell: send as given.
	 */
	req_pl->target_vppb = in->target_vppb;
	req_pl->pid = cpu_to_le16(in->pid & CXLMI_PBR_PID_MASK);
	req_pl->latency_entry_base_unit = cpu_to_le64(in->latency_entry_base_unit);
	req_pl->latency_entry = cpu_to_le16(in->latency_entry);
	req_pl->bw_entry_base_unit = cpu_to_le64(in->bw_entry_base_unit);
	req_pl->bw_entry = cpu_to_le16(in->bw_entry);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/* CXL r4.0 Tables 7-130 and 7-133: Table Type and Entry Type are bits 1:0 */
#define CXLMI_TABLE_TYPE_MASK		0x03
#define CXLMI_DRT_ENTRY_TYPE_MASK	0x03
/*
 * CXL r4.0 Table 7-137: bytes 8h and 9h each carry two 3-bit fields in
 * bits 5:0
 */
#define CXLMI_RGT_ENTRY_FIELDS_MASK	0x3f
/* CXL r4.0 Tables 7-140 and 7-141: LDST Segment Size is bits 2:0 */
#define CXLMI_LDST_SEG_SIZE_MASK	0x07

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_table_descriptors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_table_descriptors_req *in,
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_table_descriptors_req *req_pl;
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_table_descriptor *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, num_descriptors;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 0x27);

	/* 0xffff descriptors do not fit in a message: ask for no more than do */
	count = in->num_descriptors;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->table_descriptors_list[0]),
			      &count);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_TABLE_DESCRIPTORS);
	req_pl = (struct cxlmi_cmd_fmapi_get_table_descriptors_req *)req->payload;
	req_pl->start_index = cpu_to_le16(in->start_index);
	req_pl->num_descriptors = cpu_to_le16(count);

	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_descriptors = le16_to_cpu(rsp_pl->num_descriptors);

	/* neither the response nor the caller has room for more */
	if (num_descriptors > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u descriptors returned, %u requested\n",
			  num_descriptors, count);
		ret->num_descriptors = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < num_descriptors) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u descriptors reported in a %zu byte reply\n",
			  num_descriptors, pl_len);
		ret->num_descriptors = 0;
		return -EPROTO;
	}

	ret->start_index = le16_to_cpu(rsp_pl->start_index);
	ret->num_descriptors = num_descriptors;
	for (i = 0; i < num_descriptors; i++) {
		src = &rsp_pl->table_descriptors_list[i];
		dst = &ret->table_descriptors_list[i];

		dst->table_type = src->table_type & CXLMI_TABLE_TYPE_MASK;
		dst->table_index = le16_to_cpu(src->table_index);
		memcpy(dst->active_port_mask, src->active_port_mask,
		       sizeof(dst->active_port_mask));
		memset(dst->rsvd, 0, sizeof(dst->rsvd));
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_drt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_drt_req *in,
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_drt_req *req_pl;
	struct cxlmi_cmd_fmapi_get_drt_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_drt_entry *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, num_entries;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 2);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_DRT);
	req_pl = (struct cxlmi_cmd_fmapi_get_drt_req *)req->payload;
	req_pl->drt_index = in->drt_index;
	req_pl->num_entries = cpu_to_le16(in->num_entries);
	req_pl->start_entry = cpu_to_le16(in->start_entry);

	count = in->num_entries;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->drt_entry_list[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_drt_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_entries = le16_to_cpu(rsp_pl->num_entries);

	/* neither the response nor the caller has room for more */
	if (num_entries > count) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%u DRT entries returned, %u requested\n",
			  num_entries, count);
		ret->num_entries = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < num_entries) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u DRT entries reported in a %zu byte reply\n",
			  num_entries, pl_len);
		ret->num_entries = 0;
		return -EPROTO;
	}

	ret->drt_index = rsp_pl->drt_index;
	ret->rsvd = 0;
	ret->num_entries = num_entries;
	ret->start_entry = le16_to_cpu(rsp_pl->start_entry);
	ret->rgt_index = rsp_pl->rgt_index;
	ret->rsvd2 = 0;
	for (i = 0; i < num_entries; i++) {
		src = &rsp_pl->drt_entry_list[i];
		dst = &ret->drt_entry_list[i];

		dst->entry_type = src->entry_type & CXLMI_DRT_ENTRY_TYPE_MASK;
		dst->routing_target = src->routing_target;
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_drt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_drt_req *in)
{
	struct cxlmi_cmd_fmapi_set_drt_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(in->drt_entry_list[0]) != 2);
	/* a 16-bit Number of Entries always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->drt_entry_list[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->num_entries * sizeof(in->drt_entry_list[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz, PBR_SWITCH, SET_DRT);
	req_pl = (struct cxlmi_cmd_fmapi_set_drt_req *)req->payload;
	req_pl->drt_index = in->drt_index;
	req_pl->num_entries = cpu_to_le16(in->num_entries);
	req_pl->start_entry = cpu_to_le16(in->start_entry);
	for (i = 0; i < in->num_entries; i++) {
		req_pl->drt_entry_list[i].entry_type =
			in->drt_entry_list[i].entry_type & CXLMI_DRT_ENTRY_TYPE_MASK;
		req_pl->drt_entry_list[i].routing_target =
			in->drt_entry_list[i].routing_target;
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_rgt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_rgt_req *in,
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_rgt_req *req_pl;
	struct cxlmi_cmd_fmapi_get_rgt_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_rgt_entry *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, num_entries;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 0x0c);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_RGT);
	req_pl = (struct cxlmi_cmd_fmapi_get_rgt_req *)req->payload;
	req_pl->rgt_index = in->rgt_index;
	req_pl->num_entries = cpu_to_le16(in->num_entries);
	req_pl->start_entry = cpu_to_le16(in->start_entry);

	count = in->num_entries;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->rgt_entry_list[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_rgt_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_entries = le16_to_cpu(rsp_pl->num_entries);

	/* neither the response nor the caller has room for more */
	if (num_entries > count) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%u RGT entries returned, %u requested\n",
			  num_entries, count);
		ret->num_entries = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < num_entries) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u RGT entries reported in a %zu byte reply\n",
			  num_entries, pl_len);
		ret->num_entries = 0;
		return -EPROTO;
	}

	ret->rgt_index = rsp_pl->rgt_index;
	ret->rsvd = 0;
	ret->num_entries = num_entries;
	ret->start_entry = le16_to_cpu(rsp_pl->start_entry);
	for (i = 0; i < num_entries; i++) {
		src = &rsp_pl->rgt_entry_list[i];
		dst = &ret->rgt_entry_list[i];

		memcpy(dst->egress_port, src->egress_port, sizeof(dst->egress_port));
		dst->highest_entry = src->highest_entry & CXLMI_RGT_ENTRY_FIELDS_MASK;
		dst->dynamic_routing = src->dynamic_routing &
				       CXLMI_RGT_ENTRY_FIELDS_MASK;
		memset(dst->rsvd, 0, sizeof(dst->rsvd));
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_rgt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_rgt_req *in)
{
	struct cxlmi_cmd_fmapi_set_rgt_req *req_pl;
	struct cxlmi_cmd_fmapi_rgt_entry *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(in->rgt_entry_list[0]) != 0x0c);
	/* a 16-bit Number of Entries always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->rgt_entry_list[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->num_entries * sizeof(in->rgt_entry_list[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz, PBR_SWITCH, SET_RGT);
	req_pl = (struct cxlmi_cmd_fmapi_set_rgt_req *)req->payload;
	req_pl->rgt_index = in->rgt_index;
	req_pl->num_entries = cpu_to_le16(in->num_entries);
	req_pl->start_entry = cpu_to_le16(in->start_entry);
	for (i = 0; i < in->num_entries; i++) {
		src = &in->rgt_entry_list[i];
		dst = &req_pl->rgt_entry_list[i];

		memcpy(dst->egress_port, src->egress_port, sizeof(dst->egress_port));
		dst->highest_entry = src->highest_entry & CXLMI_RGT_ENTRY_FIELDS_MASK;
		/* the reserved Dynamic Routing Modes are left to the switch */
		dst->dynamic_routing = src->dynamic_routing &
				       CXLMI_RGT_ENTRY_FIELDS_MASK;
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_ldst_idt_caps(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req *req_pl;
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x1a);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_LDST_IDT_CAPS);
	req_pl = (struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp *)rsp->payload;
	ret->vppb_instance = rsp_pl->vppb_instance;
	ret->num_segments = le16_to_cpu(rsp_pl->num_segments);
	ret->ldst_segment_size = rsp_pl->ldst_segment_size & CXLMI_LDST_SEG_SIZE_MASK;
	ret->num_idt = le16_to_cpu(rsp_pl->num_idt);
	ret->num_cid_rerouters = le16_to_cpu(rsp_pl->num_cid_rerouters);
	ret->local_pid = le16_to_cpu(rsp_pl->local_pid) & CXLMI_PBR_PID_MASK;
	ret->fabric_base = le64_to_cpu(rsp_pl->fabric_base);
	ret->fabric_limit = le64_to_cpu(rsp_pl->fabric_limit);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_ldst_idt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_idt_config_req *in)
{
	struct cxlmi_cmd_fmapi_set_ldst_idt_config_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x12);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, SET_LDST_IDT_CONFIG);
	req_pl = (struct cxlmi_cmd_fmapi_set_ldst_idt_config_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->ldst_segment_size = in->ldst_segment_size & CXLMI_LDST_SEG_SIZE_MASK;
	/* alignment and FabricLimit > FabricBase are left to the switch */
	req_pl->fabric_base = cpu_to_le64(in->fabric_base);
	req_pl->fabric_limit = cpu_to_le64(in->fabric_limit);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * CXL r4.0 Table 7-144: Valid is bits 1:0, Intlv and Gran bits 3:0, and
 * DPID/IX bits 11:0
 */
#define CXLMI_LDST_SEG_VALID_MASK	0x03
#define CXLMI_LDST_SEG_INTLV_MASK	0x0f
#define CXLMI_LDST_SEG_GRAN_MASK	0x0f

/* Copy an LDST Segment Entry, clearing its reserved bits and bytes */
static void ldst_segment_entry_copy(struct cxlmi_cmd_fmapi_ldst_segment_entry *dst,
				    const struct cxlmi_cmd_fmapi_ldst_segment_entry *src,
				    uint16_t dpid_ix)
{
	dst->valid = src->valid & CXLMI_LDST_SEG_VALID_MASK;
	dst->intlv = src->intlv & CXLMI_LDST_SEG_INTLV_MASK;
	dst->gran = src->gran & CXLMI_LDST_SEG_GRAN_MASK;
	dst->rsvd = 0;
	dst->dpid_ix = dpid_ix;
	memset(dst->rsvd2, 0, sizeof(dst->rsvd2));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_ldst_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_ldst_segment_entry *src;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, seg_count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 8);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_LDST_SEGMENT_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->seg_count = cpu_to_le16(in->seg_count);
	req_pl->start_seg_index = cpu_to_le16(in->start_seg_index);

	count = in->seg_count;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->segment_list[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	seg_count = le16_to_cpu(rsp_pl->seg_count);

	/* neither the response nor the caller has room for more */
	if (seg_count > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u LDST segment entries returned, %u requested\n",
			  seg_count, count);
		ret->seg_count = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < seg_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u LDST segment entries reported in a %zu byte reply\n",
			  seg_count, pl_len);
		ret->seg_count = 0;
		return -EPROTO;
	}

	ret->seg_count = seg_count;
	ret->start_seg_index = le16_to_cpu(rsp_pl->start_seg_index);
	for (i = 0; i < seg_count; i++) {
		src = &rsp_pl->segment_list[i];
		ldst_segment_entry_copy(&ret->segment_list[i], src,
					le16_to_cpu(src->dpid_ix) & CXLMI_PBR_PID_MASK);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_ldst_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *in)
{
	struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_ldst_segment_entry *src;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(in->segment_list[0]) != 8);
	/* a 16-bit Seg Count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->segment_list[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->seg_count * sizeof(in->segment_list[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz,
			PBR_SWITCH, SET_LDST_SEGMENT_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->seg_count = cpu_to_le16(in->seg_count);
	req_pl->start_seg_index = cpu_to_le16(in->start_seg_index);
	/* reserved Interleave Mode and Granularity encodings are left to the switch */
	for (i = 0; i < in->seg_count; i++) {
		src = &in->segment_list[i];
		ldst_segment_entry_copy(&req_pl->segment_list[i], src,
					cpu_to_le16(src->dpid_ix & CXLMI_PBR_PID_MASK));
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, idt_entry_count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_LDST_IDT_DPID_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->idt_entry_count = cpu_to_le16(in->idt_entry_count);
	req_pl->start_idt_entry_index = cpu_to_le16(in->start_idt_entry_index);

	count = in->idt_entry_count;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->idt_dpid[0]), &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	idt_entry_count = le16_to_cpu(rsp_pl->idt_entry_count);

	/* neither the response nor the caller has room for more */
	if (idt_entry_count > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u LDST IDT entries returned, %u requested\n",
			  idt_entry_count, count);
		ret->idt_entry_count = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(rsp_pl->idt_dpid[0]) < idt_entry_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u LDST IDT entries reported in a %zu byte reply\n",
			  idt_entry_count, pl_len);
		ret->idt_entry_count = 0;
		return -EPROTO;
	}

	ret->idt_entry_count = idt_entry_count;
	ret->start_idt_entry_index = le16_to_cpu(rsp_pl->start_idt_entry_index);
	for (i = 0; i < idt_entry_count; i++)
		ret->idt_dpid[i] = le16_to_cpu(rsp_pl->idt_dpid[i]) & CXLMI_PBR_PID_MASK;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *in)
{
	struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	/* a 16-bit LDST IDT Entry Count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->idt_dpid[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->idt_entry_count * sizeof(in->idt_dpid[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz,
			PBR_SWITCH, SET_LDST_IDT_DPID_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->idt_entry_count = cpu_to_le16(in->idt_entry_count);
	req_pl->start_idt_entry_index = cpu_to_le16(in->start_idt_entry_index);
	for (i = 0; i < in->idt_entry_count; i++)
		req_pl->idt_dpid[i] = cpu_to_le16(in->idt_dpid[i] & CXLMI_PBR_PID_MASK);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * CXL r4.0 Table 7-151: the DPID is the PID in bits 11:0 and Enable PCIe
 * Segment in bit 12
 */
#define CXLMI_CID_REROUTER_DPID_MASK	0x1fff

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_cid_rerouter_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req *in,
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, entry_count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 5);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_CID_REROUTER_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->entry_count = cpu_to_le16(in->entry_count);
	req_pl->start_entry_index = cpu_to_le16(in->start_entry_index);

	count = in->entry_count;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->entry_list[0]), &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	entry_count = le16_to_cpu(rsp_pl->entry_count);

	/* neither the response nor the caller has room for more */
	if (entry_count > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u Completer ID-Based Re-Router entries returned, %u requested\n",
			  entry_count, count);
		ret->entry_count = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < entry_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u Completer ID-Based Re-Router entries reported in a %zu byte reply\n",
			  entry_count, pl_len);
		ret->entry_count = 0;
		return -EPROTO;
	}

	ret->entry_count = entry_count;
	ret->start_entry_index = le16_to_cpu(rsp_pl->start_entry_index);
	for (i = 0; i < entry_count; i++) {
		src = &rsp_pl->entry_list[i];
		dst = &ret->entry_list[i];

		dst->dpid = le16_to_cpu(src->dpid) & CXLMI_CID_REROUTER_DPID_MASK;
		dst->requester_segment = src->requester_segment;
		dst->requester_bus = src->requester_bus;
		dst->requester_devfn = src->requester_devfn;
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_cid_rerouter_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *in)
{
	struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry *src, *dst;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(in->entry_list[0]) != 5);
	/* a 16-bit Entry Count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->entry_list[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->entry_count * sizeof(in->entry_list[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz,
			PBR_SWITCH, SET_CID_REROUTER_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->entry_count = cpu_to_le16(in->entry_count);
	req_pl->start_entry_index = cpu_to_le16(in->start_entry_index);
	for (i = 0; i < in->entry_count; i++) {
		src = &in->entry_list[i];
		dst = &req_pl->entry_list[i];

		dst->dpid = cpu_to_le16(src->dpid & CXLMI_CID_REROUTER_DPID_MASK);
		dst->requester_segment = src->requester_segment;
		dst->requester_bus = src->requester_bus;
		dst->requester_devfn = src->requester_devfn;
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * The response of Get (VCS) LDST Access Vector (CXL r4.0 Table 7-154), Get
 * PID Interrupt Vector (Table 7-162) and Get (VCS) PID Access Vectors
 * (Table 7-165): a u32 Number of Bytes, then that many bytes of the vector.
 * Each command has a struct of its own with this layout.
 */
struct byte_vector_rsp {
	uint32_t num_bytes;
	uint8_t data[];
} __attribute__((packed));

#define BYTE_VECTOR_RSP_CHECK(ret, member)				\
	CXLMI_BUILD_BUG_ON(sizeof(*(ret)) != sizeof(struct byte_vector_rsp) || \
			   offsetof(__typeof__(*(ret)), member) !=	\
			   offsetof(struct byte_vector_rsp, data))

/*
 * Send a request for an excerpt of a byte vector, armed for at most @count
 * bytes of it, and copy the response to @ret, a struct with the layout of
 * struct byte_vector_rsp. @what names the vector in logs.
 */
static int get_byte_vector(struct cxlmi_endpoint *ep,
			   struct cxlmi_tunnel_info *ti,
			   struct cxlmi_cci_msg *req, size_t req_sz,
			   uint32_t count, const char *what, void *ret_buf)
{
	struct byte_vector_rsp *rsp_pl, *ret = ret_buf;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t rsp_sz, rsp_sz_min, pl_len;
	uint32_t n;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*rsp_pl) != 4);

	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = rsp_sz_min + count;
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct byte_vector_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	n = le32_to_cpu(rsp_pl->num_bytes);

	/* neither the response nor the caller has room for more */
	if (n > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u %s bytes returned, %u requested\n",
			  n, what, count);
		ret->num_bytes = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) || pl_len - sizeof(*rsp_pl) < n) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u %s bytes reported in a %zu byte reply\n",
			  n, what, pl_len);
		ret->num_bytes = 0;
		return -EPROTO;
	}

	ret->num_bytes = n;
	memcpy(ret->data, rsp_pl->data, n);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_ldst_access_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;
	uint32_t count;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	BYTE_VECTOR_RSP_CHECK(ret, vector_data);

	/* a 32-bit Number of Bytes may not fit: ask for no more than does */
	count = in->num_bytes;
	cci_rsp_size(sizeof(*ret), sizeof(ret->vector_data[0]), &count);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, GET_LDST_ACCESS_VECTOR);
	req_pl = (struct cxlmi_cmd_fmapi_get_ldst_access_vector_req *)req->payload;
	req_pl->start_byte = cpu_to_le32(in->start_byte);
	req_pl->num_bytes = cpu_to_le32(count);

	return get_byte_vector(ep, ti, req, req_sz, count, "LDST Access Vector",
			       ret);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;
	uint32_t count;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x0c);
	BYTE_VECTOR_RSP_CHECK(ret, vector_data);

	/* a 32-bit Number of Bytes may not fit: ask for no more than does */
	count = in->num_bytes;
	cci_rsp_size(sizeof(*ret), sizeof(ret->vector_data[0]), &count);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH,
			GET_VCS_LDST_ACCESS_VECTOR);
	req_pl = (struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->start_byte = cpu_to_le32(in->start_byte);
	req_pl->num_bytes = cpu_to_le32(count);

	return get_byte_vector(ep, ti, req, req_sz, count, "LDST Access Vector",
			       ret);
}

/*
 * CXL r4.0 Table 7-157: the PID is bits 11:0 and the Operation bits 14:12,
 * 0h (enable) or 1h (disable), the other encodings reserved; bit 15 is
 * reserved
 */
#define CXLMI_LDST_ACCESS_OP_SHIFT	12
#define CXLMI_LDST_ACCESS_OP_MASK	0x07

CXLMI_EXPORT int cxlmi_cmd_fmapi_configure_vcs_ldst_access(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req *in)
{
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	uint16_t operation;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);

	/* a reserved Operation too, for the switch to answer */
	operation = (in->pid_operation >> CXLMI_LDST_ACCESS_OP_SHIFT) &
		    CXLMI_LDST_ACCESS_OP_MASK;

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), PBR_SWITCH, CONFIGURE_VCS_LDST_ACCESS);
	req_pl = (struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->pid_operation = cpu_to_le16((in->pid_operation & CXLMI_PBR_PID_MASK) |
					    operation << CXLMI_LDST_ACCESS_OP_SHIFT);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/* CXL r4.0 Table 7-159: bit 15 of the PID support word is reserved */
#define CXLMI_GAE_PID_SUPPORT_MASK	0x7fff

/*
 * Send an Identify (VCS) GAE request, armed for at most @count vPPBs, and
 * copy the response of CXL r4.0 Table 7-159 to @ret
 */
static int identify_gae(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
			struct cxlmi_cci_msg *req, size_t req_sz, uint8_t count,
			struct cxlmi_cmd_fmapi_identify_gae_rsp *ret)
{
	struct cxlmi_cmd_fmapi_identify_gae_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, num_vppbs;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 8);
	CXLMI_BUILD_BUG_ON(sizeof(ret->vppb_list[0]) != 4);

	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = rsp_sz_min + (size_t)count * sizeof(rsp_pl->vppb_list[0]);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_identify_gae_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	num_vppbs = rsp_pl->num_vppbs;

	/* neither the response nor the caller has room for more */
	if (num_vppbs > count) {
		cxlmi_msg(ep->ctx, LOG_ERR, "%u vPPBs returned, %u requested\n",
			  num_vppbs, count);
		ret->num_vppbs = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(rsp_pl->vppb_list[0]) < num_vppbs) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u vPPBs reported in a %zu byte reply\n",
			  num_vppbs, pl_len);
		ret->num_vppbs = 0;
		return -EPROTO;
	}

	ret->pid_support = le16_to_cpu(rsp_pl->pid_support) &
			   CXLMI_GAE_PID_SUPPORT_MASK;
	ret->total_threads = le16_to_cpu(rsp_pl->total_threads);
	ret->available_threads = le16_to_cpu(rsp_pl->available_threads);
	ret->start_vppb = rsp_pl->start_vppb;
	ret->num_vppbs = num_vppbs;
	for (i = 0; i < num_vppbs; i++) {
		ret->vppb_list[i].num_fast_segments =
			le16_to_cpu(rsp_pl->vppb_list[i].num_fast_segments);
		memset(ret->vppb_list[i].rsvd, 0, sizeof(ret->vppb_list[i].rsvd));
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_identify_gae(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_gae_req *in,
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret)
{
	struct cxlmi_cmd_fmapi_identify_gae_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_IDENTIFY);
	req_pl = (struct cxlmi_cmd_fmapi_identify_gae_req *)req->payload;
	req_pl->start_vppb = in->start_vppb;
	req_pl->num_vppbs = in->num_vppbs;

	return identify_gae(ep, ti, req, req_sz, in->num_vppbs, ret);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_pid_interrupt_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req *in,
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;
	uint32_t count;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 9);
	BYTE_VECTOR_RSP_CHECK(ret, vector_data);

	/* a 32-bit Number of Bytes may not fit: ask for no more than does */
	count = in->num_bytes;
	cci_rsp_size(sizeof(*ret), sizeof(ret->vector_data[0]), &count);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_GET_PID_IRQ_VECTOR);
	req_pl = (struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req *)req->payload;
	req_pl->start_byte = cpu_to_le32(in->start_byte);
	req_pl->num_bytes = cpu_to_le32(count);
	req_pl->flags = in->flags & CXLMI_GAE_PID_IRQ_CLEAR_ON_READ;

	return get_byte_vector(ep, ti, req, req_sz, count,
			       "PID Interrupt Vector", ret);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_pid_access_vectors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req *in,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;
	uint32_t count;

	/* Number of Bytes at 4h: Table 7-164 prints it at 1h */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	BYTE_VECTOR_RSP_CHECK(ret, vector_data);

	/* a 32-bit Number of Bytes may not fit: ask for no more than does */
	count = in->num_bytes;
	cci_rsp_size(sizeof(*ret), sizeof(ret->vector_data[0]), &count);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_GET_PID_ACCESS_VECTORS);
	req_pl = (struct cxlmi_cmd_fmapi_get_pid_access_vectors_req *)req->payload;
	req_pl->start_byte = cpu_to_le32(in->start_byte);
	req_pl->num_bytes = cpu_to_le32(count);

	return get_byte_vector(ep, ti, req, req_sz, count,
			       "PID Access Vectors", ret);
}

/* CXL r4.0 Table 7-168 07h, Table 7-170 02h: bits 7:2 are reserved */
#define CXLMI_VENDPREFIXL0_MASK	0x03

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_fast_idt_caps(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req *in,
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req *req_pl;
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len, list_off;
	uint32_t i, n;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 4);
	/* a u8 list length: the result has room for the longest list */
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x1a + 2 * 0xff);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_GET_FAST_IDT_CAPS);
	req_pl = (struct cxlmi_cmd_fmapi_get_fast_idt_caps_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;

	list_off = offsetof(struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp, vppb_pid);
	rsp_sz_min = sizeof(*rsp) + list_off;
	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	n = rsp_pl->vppb_pid_list_len;

	if (pl_len < list_off || (pl_len - list_off) / 2 < n) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u vPPB PIDs reported in a %zu byte reply\n",
			  n, pl_len);
		ret->vppb_pid_list_len = 0;
		return -EPROTO;
	}

	ret->vppb_instance = rsp_pl->vppb_instance;
	ret->num_segments = le16_to_cpu(rsp_pl->num_segments);
	ret->fast_segment_size = rsp_pl->fast_segment_size &
				 CXLMI_FAST_SEG_SIZE_MASK;
	ret->num_idt = le16_to_cpu(rsp_pl->num_idt);
	ret->vppb_pid_list_len = n;
	ret->vendprefixl0 = rsp_pl->vendprefixl0 & CXLMI_VENDPREFIXL0_MASK;
	memset(ret->rsvd, 0, sizeof(ret->rsvd));
	ret->fabric_base = le64_to_cpu(rsp_pl->fabric_base);
	ret->fabric_limit = le64_to_cpu(rsp_pl->fabric_limit);
	for (i = 0; i < 0xff; i++)
		ret->vppb_pid[i] = i < n ?
			le16_to_cpu(rsp_pl->vppb_pid[i]) & CXLMI_PBR_PID_MASK : 0;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_fast_idt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req *in)
{
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	/* FabricBase at 4h, unlike 570Dh */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x14);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_SET_FAST_IDT_CONFIG);
	req_pl = (struct cxlmi_cmd_fmapi_set_fast_idt_config_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->fast_segment_size = in->fast_segment_size & CXLMI_FAST_SEG_SIZE_MASK;
	req_pl->vendprefixl0 = in->vendprefixl0 & CXLMI_VENDPREFIXL0_MASK;
	/* alignment and FabricLimit > FabricBase are left to the GAE */
	req_pl->fabric_base = cpu_to_le64(in->fabric_base);
	req_pl->fabric_limit = cpu_to_le64(in->fabric_limit);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

/*
 * CXL r4.0 Table 7-173: Valid Entry and GIM Segment are bits 1:0, Intlv and
 * Gran bits 3:0, and DPID/IX bits 11:0
 */
#define CXLMI_FAST_SEG_VALID_MASK	0x03
#define CXLMI_FAST_SEG_INTLV_MASK	0x0f
#define CXLMI_FAST_SEG_GRAN_MASK	0x0f

/*
 * Copy a FAST Segment Entry, clearing its reserved bits and bytes; the
 * twin of ldst_segment_entry_copy(), of the same layout
 */
static void fast_segment_entry_copy(struct cxlmi_cmd_fmapi_fast_segment_entry *dst,
				    const struct cxlmi_cmd_fmapi_fast_segment_entry *src,
				    uint16_t dpid_ix)
{
	dst->valid = src->valid & CXLMI_FAST_SEG_VALID_MASK;
	dst->intlv = src->intlv & CXLMI_FAST_SEG_INTLV_MASK;
	dst->gran = src->gran & CXLMI_FAST_SEG_GRAN_MASK;
	dst->rsvd = 0;
	dst->dpid_ix = dpid_ix;
	memset(dst->rsvd2, 0, sizeof(dst->rsvd2));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_fast_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req *in,
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *rsp_pl;
	struct cxlmi_cmd_fmapi_fast_segment_entry *src;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, seg_count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);
	CXLMI_BUILD_BUG_ON(sizeof(*src) != 8);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_GET_FAST_SEGMENT_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_get_fast_segment_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->seg_count = cpu_to_le16(in->seg_count);
	req_pl->start_seg_index = cpu_to_le16(in->start_seg_index);

	count = in->seg_count;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->segment_list[0]),
			      &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	seg_count = le16_to_cpu(rsp_pl->seg_count);

	/* neither the response nor the caller has room for more */
	if (seg_count > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u FAST segment entries returned, %u requested\n",
			  seg_count, count);
		ret->seg_count = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(*src) < seg_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u FAST segment entries reported in a %zu byte reply\n",
			  seg_count, pl_len);
		ret->seg_count = 0;
		return -EPROTO;
	}

	ret->seg_count = seg_count;
	ret->start_seg_index = le16_to_cpu(rsp_pl->start_seg_index);
	for (i = 0; i < seg_count; i++) {
		src = &rsp_pl->segment_list[i];
		fast_segment_entry_copy(&ret->segment_list[i], src,
					le16_to_cpu(src->dpid_ix) & CXLMI_PBR_PID_MASK);
	}

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_fast_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *in)
{
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_fast_segment_entry *src;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	/* the list at 6h */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(in->segment_list[0]) != 8);
	/* a 16-bit Seg Count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->segment_list[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->seg_count * sizeof(in->segment_list[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz,
			GAE, GAE_SET_FAST_SEGMENT_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->seg_count = cpu_to_le16(in->seg_count);
	req_pl->start_seg_index = cpu_to_le16(in->start_seg_index);
	/* reserved Interleave Mode and Granularity encodings are left to the GAE */
	for (i = 0; i < in->seg_count; i++) {
		src = &in->segment_list[i];
		fast_segment_entry_copy(&req_pl->segment_list[i], src,
					cpu_to_le16(src->dpid_ix & CXLMI_PBR_PID_MASK));
	}

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req *in,
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req *req_pl;
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz, rsp_sz_min, pl_len;
	uint32_t i, count, idt_entry_count;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 6);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_GET_IDT_DPID_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->idt_entry_count = cpu_to_le16(in->idt_entry_count);
	req_pl->start_idt_entry_index = cpu_to_le16(in->start_idt_entry_index);

	count = in->idt_entry_count;
	rsp_sz_min = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp_sz = cci_rsp_size(sizeof(*rsp_pl), sizeof(rsp_pl->idt_dpid[0]), &count);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *)rsp->payload;
	pl_len = cci_msg_pl_length(rsp);
	idt_entry_count = le16_to_cpu(rsp_pl->idt_entry_count);

	/* neither the response nor the caller has room for more */
	if (idt_entry_count > count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u IDT entries returned, %u requested\n",
			  idt_entry_count, count);
		ret->idt_entry_count = 0;
		return -EOVERFLOW;
	}

	if (pl_len < sizeof(*rsp_pl) ||
	    (pl_len - sizeof(*rsp_pl)) / sizeof(rsp_pl->idt_dpid[0]) < idt_entry_count) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "%u IDT entries reported in a %zu byte reply\n",
			  idt_entry_count, pl_len);
		ret->idt_entry_count = 0;
		return -EPROTO;
	}

	ret->idt_entry_count = idt_entry_count;
	ret->start_idt_entry_index = le16_to_cpu(rsp_pl->start_idt_entry_index);
	for (i = 0; i < idt_entry_count; i++)
		ret->idt_dpid[i] = le16_to_cpu(rsp_pl->idt_dpid[i]) & CXLMI_PBR_PID_MASK;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *in)
{
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz, list_sz;
	uint32_t i;

	/* the DPIDs at 8h */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 8);
	/* a 16-bit IDT Entry Count always fits under CCI_MAX_PAYLOAD */
	CXLMI_BUILD_BUG_ON(sizeof(*in) + 0xffff * sizeof(in->idt_dpid[0]) >
			   CCI_MAX_PAYLOAD);

	list_sz = (size_t)in->idt_entry_count * sizeof(in->idt_dpid[0]);
	req_sz = sizeof(*req) + sizeof(*req_pl) + list_sz;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl) + list_sz,
			GAE, GAE_SET_IDT_DPID_ENTRIES);
	req_pl = (struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *)req->payload;
	req_pl->vppb_instance = in->vppb_instance;
	req_pl->idt_entry_count = cpu_to_le16(in->idt_entry_count);
	req_pl->start_idt_entry_index = cpu_to_le16(in->start_idt_entry_index);
	for (i = 0; i < in->idt_entry_count; i++)
		req_pl->idt_dpid[i] = cpu_to_le16(in->idt_dpid[i] & CXLMI_PBR_PID_MASK);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req *in,
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp *ret)
{
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req *req_pl;
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	/* the u64 addresses at 2h and Ch */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x16);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 3);

	/* each is a CCI message, as 5701h's Command Size */
	if (in->request_size < sizeof(struct cxlmi_cci_msg) ||
	    in->max_response_size < sizeof(struct cxlmi_cci_msg)) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "Proxy GFD Management Command: %u byte request, %u byte response: a CCI message is at least %zu\n",
			  in->request_size, in->max_response_size,
			  sizeof(struct cxlmi_cci_msg));
		return -EINVAL;
	}

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_PROXY_GFD_MGMT_CMD);
	req_pl = (struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req *)req->payload;
	req_pl->pbr_id = cpu_to_le16(in->pbr_id & CXLMI_PBR_PID_MASK);
	/* the caller's bus addresses, and sizes above 400h, are the GAE's */
	req_pl->request_addr = cpu_to_le64(in->request_addr);
	req_pl->request_size = cpu_to_le16(in->request_size);
	req_pl->response_addr = cpu_to_le64(in->response_addr);
	req_pl->max_response_size = cpu_to_le16(in->max_response_size);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp *)rsp->payload;
	ret->csn = rsp_pl->csn & CXLMI_GAE_PROXY_CSN_MASK;
	ret->available_threads = le16_to_cpu(rsp_pl->available_threads);

	return rc;
}

/* CXL r4.0 Tables 7-180 and 7-182: bit 15 of the Thread Handle is reserved */
#define CXLMI_GAE_PROXY_THREAD_MASK	0x7fff

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_proxy_thread_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req *in,
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req *req_pl;
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 4);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_GET_PROXY_THREAD_STATUS);
	req_pl = (struct cxlmi_cmd_fmapi_get_proxy_thread_status_req *)req->payload;
	req_pl->thread = cpu_to_le16(in->thread & CXLMI_GAE_PROXY_THREAD_MASK);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp *)rsp->payload;
	ret->in_progress = rsp_pl->in_progress & CXLMI_GAE_PROXY_IN_PROGRESS;
	ret->rsvd = 0;
	ret->available_threads = le16_to_cpu(rsp_pl->available_threads);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_cancel_proxy_thread(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req *in,
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp *ret)
{
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req *req_pl;
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 2);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE, GAE_CANCEL_PROXY_THREAD);
	req_pl = (struct cxlmi_cmd_fmapi_cancel_proxy_thread_req *)req->payload;
	req_pl->thread = cpu_to_le16(in->thread & CXLMI_GAE_PROXY_THREAD_MASK);

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp *)rsp->payload;
	ret->available_threads = le16_to_cpu(rsp_pl->available_threads);

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_identify_vcs_gae(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req *in,
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret)
{
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 3);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE_MANAGEMENT,
			VCS_GAE_IDENTIFY);
	req_pl = (struct cxlmi_cmd_fmapi_identify_vcs_gae_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->start_vppb = in->start_vppb;
	req_pl->num_vppbs = in->num_vppbs;

	/* the response of 5800h, Table 7-159 */
	return identify_gae(ep, ti, req, req_sz, in->num_vppbs, ret);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req *in,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	size_t req_sz;
	uint32_t count;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 12);
	BYTE_VECTOR_RSP_CHECK(ret, vector_data);

	/* a 32-bit Number of Bytes may not fit: ask for no more than does */
	count = in->num_bytes;
	cci_rsp_size(sizeof(*ret), sizeof(ret->vector_data[0]), &count);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE_MANAGEMENT,
			VCS_GAE_GET_PID_ACCESS_VECTORS);
	req_pl = (struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->start_byte = cpu_to_le32(in->start_byte);
	req_pl->num_bytes = cpu_to_le32(count);

	/* the response of 5802h, Table 7-165 */
	return get_byte_vector(ep, ti, req, req_sz, count,
			       "VCS PID Access Vectors", ret);
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_configure_vcs_pid_access(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req *in)
{
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	/* the HMAT fields at 4h, Ch, Eh and 16h */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 0x18);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE_MANAGEMENT,
			VCS_GAE_CONFIGURE_PID_ACCESS);
	req_pl = (struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	/* bit 15 is reserved; a reserved Operation is for the switch to answer */
	req_pl->pid_operation = cpu_to_le16(in->pid_operation & 0x7fff);
	/* reserved for operations 1 and 3: sent as given, as 5706h */
	req_pl->latency_base_unit = cpu_to_le64(in->latency_base_unit);
	req_pl->latency_entry = cpu_to_le16(in->latency_entry);
	req_pl->bw_base_unit = cpu_to_le64(in->bw_base_unit);
	req_pl->bw_entry = cpu_to_le16(in->bw_entry);

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_get_vendprefixl0_state(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req *in,
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp *ret)
{
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req *req_pl;
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz, rsp_sz;
	int rc;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 1);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 1);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE_MANAGEMENT,
			VCS_GAE_GET_VENDPREFIXL0);
	req_pl = (struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp *)rsp->payload;
	ret->vendprefixl0 = rsp_pl->vendprefixl0 & CXLMI_VENDPREFIXL0_MASK;

	return rc;
}

CXLMI_EXPORT int cxlmi_cmd_fmapi_set_vendprefixl0_state(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req *in)
{
	struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req *req_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	struct cxlmi_cci_msg rsp;
	size_t req_sz;

	CXLMI_BUILD_BUG_ON(sizeof(*in) != 3);

	req_sz = sizeof(*req) + sizeof(*req_pl);
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), GAE_MANAGEMENT,
			VCS_GAE_SET_VENDPREFIXL0);
	req_pl = (struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req *)req->payload;
	req_pl->vcs_id = in->vcs_id;
	req_pl->vendprefixl0 = in->vendprefixl0 & CXLMI_VENDPREFIXL0_MASK;

	return send_cmd_cci(ep, ti, req, req_sz, &rsp, sizeof(rsp), sizeof(rsp));
}

CXLMI_EXPORT int cxlmi_cmd_memdev_get_dc_config(struct cxlmi_endpoint *ep,
		struct cxlmi_tunnel_info *ti,
		struct cxlmi_cmd_memdev_get_dc_config_req *in,
		struct cxlmi_cmd_memdev_get_dc_config_rsp *ret)
{
	struct cxlmi_cmd_memdev_get_dc_config_req *req_pl;
	struct cxlmi_cmd_memdev_get_dc_config_rsp *rsp_pl;
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	ssize_t req_sz, rsp_sz, rsp_sz_min;
	int i, rc;
	void *p;

	/* a region's configuration, and the response with the most, 8 */
	CXLMI_BUILD_BUG_ON(sizeof(*in) != 2);
	CXLMI_BUILD_BUG_ON(sizeof(rsp_pl->region_configs[0]) != 0x28);
	CXLMI_BUILD_BUG_ON(sizeof(*ret) != 0x158);

	req_sz = sizeof(*req) + sizeof(*req_pl);

	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;

	arm_cci_request(ep, req, sizeof(*req_pl), DCD_CONFIG, GET_DC_CONFIG);
	req_pl = (struct cxlmi_cmd_memdev_get_dc_config_req *)req->payload;
	req_pl->region_cnt = in->region_cnt;
	req_pl->start_region_id = in->start_region_id;

	rsp_sz = sizeof(*rsp) + sizeof(*rsp_pl);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rsp_sz_min = rsp_sz - sizeof(rsp_pl->region_configs[0]) * 8;
	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz, rsp_sz_min);
	if (rc)
		return rc;

	rsp_pl = (struct cxlmi_cmd_memdev_get_dc_config_rsp *)rsp->payload;
	memset(ret, 0, sizeof(*ret));

	ret->num_regions = rsp_pl->num_regions;
	ret->regions_returned = rsp_pl->regions_returned;
	/* no more than were asked for, nor than the 8 there is room for */
	if (!cci_list_fits(ep, "DC regions", ret->regions_returned,
			   min_t(uint8_t, in->region_cnt,
				 ARRAY_SIZE(ret->region_configs)))) {
		ret->regions_returned = 0;
		return -EOVERFLOW;
	}
	/* 8, the configurations of 28h, then the four counts (Table 8-346) */
	if (!cci_list_held(ep, "DC regions", rsp,
			   offsetof(struct cxlmi_cmd_memdev_get_dc_config_rsp,
				    region_configs),
			   sizeof(rsp_pl->region_configs[0]),
			   ret->regions_returned, 4 * sizeof(uint32_t))) {
		ret->regions_returned = 0;
		return -EPROTO;
	}
	for (i = 0; i < ret->regions_returned; i++) {
		ret->region_configs[i].base = le64_to_cpu(rsp_pl->region_configs[i].base);
		ret->region_configs[i].decode_len =
			le64_to_cpu(rsp_pl->region_configs[i].decode_len) * CXL_CAPACITY_MULTIPLIER;
		ret->region_configs[i].region_len = le64_to_cpu(rsp_pl->region_configs[i].region_len);
		ret->region_configs[i].block_size = le64_to_cpu(rsp_pl->region_configs[i].block_size);
		ret->region_configs[i].dsmadhandle = le32_to_cpu(rsp_pl->region_configs[i].dsmadhandle);
		ret->region_configs[i].flags = rsp_pl->region_configs[i].flags;
	}
	p = (void *)&rsp_pl->region_configs[i];
	ret->num_extents_supported = le32_to_cpu(*(uint32_t *)p);
	p += sizeof(uint32_t);
	ret->num_extents_available = le32_to_cpu(*(uint32_t *)p);
	p += sizeof(uint32_t);
	ret->num_tags_supported = le32_to_cpu(*(uint32_t *)p);
	p += sizeof(uint32_t);
	ret->num_tags_available = le32_to_cpu(*(uint32_t *)p);

	return rc;
}

/* Vendor-specific commands */

CXLMI_EXPORT int cxlmi_cmd_vendor_specific(struct cxlmi_endpoint *ep,
					   struct cxlmi_tunnel_info *ti,
					   uint16_t opcode,
					   const void *in, size_t in_size,
					   void *ret, size_t ret_min,
					   size_t *ret_size)
{
	_cleanup_free_ struct cxlmi_cci_msg *req = NULL;
	_cleanup_free_ struct cxlmi_cci_msg *rsp = NULL;
	size_t req_sz = sizeof(*req);
	size_t rsp_sz = sizeof(*rsp);
	size_t ret_max = 0, rsp_len;
	int rc;

	/* C000h-FFFFh describe vendor-specific commands */
	if (opcode < 0xC000)
		goto einval;

	if (!in != !in_size)
		goto einval;
	if (!cci_req_data_fits(ep, "vendor command", 0, in_size))
		goto einval;
	/*
	 * No output payload is longer than Message Payload Length can give,
	 * 1FFFFFh bytes (Table 7-16), as for Security Receive: a larger
	 * *ret_size would only size the room for the reply past what any
	 * reply needs, or wrap it.
	 */
	if (ret) {
		if (!ret_size || !*ret_size || ret_min > *ret_size ||
		    *ret_size > CXLMI_CCI_PL_LENGTH_MAX)
			goto einval;
		ret_max = *ret_size;
	} else if (ret_size || ret_min) {
		goto einval;
	}

	req_sz += in_size;
	req = calloc(1, req_sz);
	if (!req)
		return -ENOMEM;
	arm_cci_request(ep, req, in_size, opcode >> 8, opcode & 0xFF);
	if (in)
		memcpy(req->payload, in, in_size);

	/*
	 * The library knows nothing of a vendor command's output payload,
	 * so it cannot tell a field appended to it (CXL r4.0 Section 8.2.10)
	 * from data: the caller's range is all there is to check against. One
	 * byte more than ret_max, as no Data is longer than Message Payload
	 * Length can give (Table 7-16): a receive path cuts a longer reply
	 * to the buffer, and the ioctl copies no more than it is asked for,
	 * so a reply that does not fit would otherwise pass for one that
	 * fills it.
	 */
	rsp_sz += ret_max + (ret_max < CXLMI_CCI_PL_LENGTH_MAX);
	rsp = calloc(1, rsp_sz);
	if (!rsp)
		return -ENOMEM;

	rc = send_cmd_cci(ep, ti, req, req_sz, rsp, rsp_sz,
			  sizeof(*rsp) + ret_min);
	if (rc)
		return rc;

	/*
	 * Not every transport fails a reply shorter than the minimum: the
	 * default mock does not impose it.
	 */
	rsp_len = cci_msg_pl_length(rsp);
	if (rsp_len < ret_min) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "vendor command %04x: %zu byte reply, expected %zu to %zu\n",
			  opcode, rsp_len, ret_min, ret_max);
		return -EPROTO;
	}
	/*
	 * A well-formed reply, checked by the transport, that does not fit:
	 * not malformed, but there is no room for it.
	 */
	if (rsp_len > ret_max) {
		cxlmi_msg(ep->ctx, LOG_ERR,
			  "vendor command %04x: reply longer than the %zu bytes of room\n",
			  opcode, ret_max);
		return -EOVERFLOW;
	}
	if (!ret)
		return 0;

	memcpy(ret, rsp->payload, rsp_len);
	memset((uint8_t *)ret + rsp_len, 0, ret_max - rsp_len);
	*ret_size = rsp_len;

	return 0;

einval:
	return -EINVAL;
}
