// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * The commands the fuzz targets send: every cxlmi_cmd_*() that parses a
 * response, and those whose response is a header alone, with a fixed-size
 * input. Each output buffer is allocated with exactly the room libcxlmi.h
 * (or, where it says nothing, the struct of api-types.h) gives it, so that
 * a library writing past it is caught by AddressSanitizer.
 *
 * The inputs are passed as void *, and the outputs are read by field only
 * where a caller has to (Get Virtual CXL Switch Info), so that renaming a
 * field of a payload does not touch this file.
 */
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <libcxlmi.h>

#include "fuzz.h"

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

/* the size of element 0 of the array member @m of struct @t */
#define ELEM(t, m)	sizeof(((struct t *)0)->m[0])

/* the size of the Media Error Records of 4300h and 4305h (Table 8-322) */
_Static_assert(sizeof(struct cxlmi_media_error_record) == 0x10,
	       "a Media Error Record is 10h bytes");

/*
 * Commands with a fixed-size output and no input.
 */
#define FZ_OUT_LIST(X)							\
	X(0x0001, cxlmi_cmd_identify, cxlmi_cmd_identify_rsp)		\
	X(0x0002, cxlmi_cmd_bg_op_status, cxlmi_cmd_bg_op_status_rsp)	\
	X(0x0003, cxlmi_cmd_get_response_msg_limit,			\
	  cxlmi_cmd_get_response_msg_limit_rsp)				\
	X(0x0102, cxlmi_cmd_get_event_interrupt_policy,		\
	  cxlmi_cmd_get_event_interrupt_policy_rsp)			\
	X(0x0104, cxlmi_cmd_get_mctp_event_interrupt_policy,		\
	  cxlmi_cmd_get_mctp_event_interrupt_policy_rsp)		\
	X(0x0109, cxlmi_cmd_get_gam_buffer, cxlmi_cmd_get_gam_buffer_rsp) \
	X(0x0200, cxlmi_cmd_get_fw_info, cxlmi_cmd_get_fw_info_rsp)	\
	X(0x0300, cxlmi_cmd_get_timestamp, cxlmi_cmd_get_timestamp_rsp) \
	X(0x0700, cxlmi_cmd_identify_pbr_component,			\
	  cxlmi_cmd_identify_pbr_component_rsp)				\
	X(0x4000, cxlmi_cmd_memdev_identify,				\
	  cxlmi_cmd_memdev_identify_rsp)				\
	X(0x4100, cxlmi_cmd_memdev_get_partition_info,			\
	  cxlmi_cmd_memdev_get_partition_info_rsp)			\
	X(0x4200, cxlmi_cmd_memdev_get_health_info,			\
	  cxlmi_cmd_memdev_get_health_info_rsp)				\
	X(0x4201, cxlmi_cmd_memdev_get_alert_config,			\
	  cxlmi_cmd_memdev_get_alert_config_rsp)			\
	X(0x4203, cxlmi_cmd_memdev_get_shutdown_state,			\
	  cxlmi_cmd_memdev_get_shutdown_state_rsp)			\
	X(0x4500, cxlmi_cmd_memdev_get_security_state,			\
	  cxlmi_cmd_memdev_get_security_state_rsp)			\
	X(0x4700, cxlmi_cmd_memdev_get_sld_qos_control,		\
	  cxlmi_cmd_memdev_get_sld_qos_control_rsp)			\
	X(0x4702, cxlmi_cmd_memdev_get_sld_qos_status,			\
	  cxlmi_cmd_memdev_get_sld_qos_status_rsp)			\
	X(0x4900, cxlmi_cmd_memdev_identify_gfd,			\
	  cxlmi_cmd_memdev_identify_gfd_rsp)				\
	X(0x4901, cxlmi_cmd_memdev_get_gfd_status,			\
	  cxlmi_cmd_memdev_get_gfd_status_rsp)				\
	X(0x490e, cxlmi_cmd_memdev_get_gfd_qos_control,		\
	  cxlmi_cmd_memdev_get_gfd_qos_control_rsp)			\
	X(0x4910, cxlmi_cmd_memdev_get_gfd_qos_status,			\
	  cxlmi_cmd_memdev_get_gfd_qos_status_rsp)			\
	X(0x5100, cxlmi_cmd_fmapi_identify_sw_device,			\
	  cxlmi_cmd_fmapi_identify_sw_device_rsp)			\
	X(0x5104, cxlmi_cmd_fmapi_get_domain_validation_sv_state,	\
	  cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp)		\
	X(0x5400, cxlmi_cmd_fmapi_get_ld_info,				\
	  cxlmi_cmd_fmapi_get_ld_info_rsp)				\
	X(0x5403, cxlmi_cmd_fmapi_get_qos_control,			\
	  cxlmi_cmd_fmapi_get_qos_control_rsp)				\
	X(0x5405, cxlmi_cmd_fmapi_get_qos_status,			\
	  cxlmi_cmd_fmapi_get_qos_status_rsp)				\
	X(0x5600, cxlmi_cmd_fmapi_get_dcd_info,			\
	  cxlmi_cmd_fmapi_get_dcd_info_rsp)				\
	X(0x5700, cxlmi_cmd_fmapi_identify_pbr_switch,			\
	  cxlmi_cmd_fmapi_identify_pbr_switch_rsp)

/*
 * Commands with a fixed-size input and output.
 */
#define FZ_INOUT_LIST(X)						\
	X(0x0004, cxlmi_cmd_set_response_msg_limit,			\
	  cxlmi_cmd_set_response_msg_limit_req,				\
	  cxlmi_cmd_set_response_msg_limit_rsp)				\
	X(0x0105, cxlmi_cmd_set_mctp_event_interrupt_policy,		\
	  cxlmi_cmd_set_mctp_event_interrupt_policy_req,		\
	  cxlmi_cmd_set_mctp_event_interrupt_policy_rsp)		\
	X(0x0402, cxlmi_cmd_get_log_capabilities,			\
	  cxlmi_cmd_get_log_capabilities_req,				\
	  cxlmi_cmd_get_log_capabilities_rsp)				\
	X(0x0701, cxlmi_cmd_claim_ownership,				\
	  cxlmi_cmd_claim_ownership_req,				\
	  cxlmi_cmd_claim_ownership_rsp)				\
	X(0x4303, cxlmi_cmd_memdev_get_scan_media_capabilities,	\
	  cxlmi_cmd_memdev_get_scan_media_capabilities_req,		\
	  cxlmi_cmd_memdev_get_scan_media_capabilities_rsp)		\
	X(0x4800, cxlmi_cmd_memdev_get_dc_config,			\
	  cxlmi_cmd_memdev_get_dc_config_req,				\
	  cxlmi_cmd_memdev_get_dc_config_rsp)				\
	X(0x490f, cxlmi_cmd_memdev_set_gfd_qos_control,		\
	  cxlmi_cmd_memdev_set_gfd_qos_control_req,			\
	  cxlmi_cmd_memdev_set_gfd_qos_control_rsp)			\
	X(0x5103, cxlmi_cmd_fmapi_send_ppb_cxlio_config_request,	\
	  cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req,		\
	  cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp)		\
	X(0x5106, cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state,	\
	  cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req,	\
	  cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp)	\
	X(0x5107, cxlmi_cmd_fmapi_get_domain_validation_sv,		\
	  cxlmi_cmd_fmapi_get_domain_validation_sv_req,			\
	  cxlmi_cmd_fmapi_get_domain_validation_sv_rsp)			\
	X(0x5301, cxlmi_cmd_fmapi_send_ld_cxlio_config_request,	\
	  cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req,		\
	  cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp)		\
	X(0x5404, cxlmi_cmd_fmapi_set_qos_control,			\
	  cxlmi_cmd_fmapi_set_qos_control_req,				\
	  cxlmi_cmd_fmapi_set_qos_control_rsp)				\
	X(0x5601, cxlmi_cmd_fmapi_get_host_dc_region_config,	\
	  cxlmi_cmd_fmapi_get_host_dc_region_config_req,		\
	  cxlmi_cmd_fmapi_get_host_dc_region_config_rsp)		\
	X(0x5602, cxlmi_cmd_fmapi_set_dc_region_config,		\
	  cxlmi_cmd_fmapi_set_dc_region_config_req,			\
	  cxlmi_cmd_fmapi_set_dc_region_config_rsp)			\
	X(0x5705, cxlmi_cmd_fmapi_get_pid_binding,			\
	  cxlmi_cmd_fmapi_get_pid_binding_req,				\
	  cxlmi_cmd_fmapi_get_pid_binding_rsp)				\
	X(0x570c, cxlmi_cmd_fmapi_get_ldst_idt_caps,			\
	  cxlmi_cmd_fmapi_get_ldst_idt_caps_req,			\
	  cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp)			\
	/* a PID list of up to FFh, in a fixed 218h-byte result */	\
	X(0x5803, cxlmi_cmd_fmapi_get_fast_idt_caps,			\
	  cxlmi_cmd_fmapi_get_fast_idt_caps_req,			\
	  cxlmi_cmd_fmapi_get_fast_idt_caps_rsp)			\
	/* sizes under 12 fail with EINVAL, unsent */			\
	X(0x5809, cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd,			\
	  cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req,			\
	  cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp)			\
	X(0x580a, cxlmi_cmd_fmapi_get_proxy_thread_status,		\
	  cxlmi_cmd_fmapi_get_proxy_thread_status_req,			\
	  cxlmi_cmd_fmapi_get_proxy_thread_status_rsp)			\
	X(0x580b, cxlmi_cmd_fmapi_cancel_proxy_thread,			\
	  cxlmi_cmd_fmapi_cancel_proxy_thread_req,			\
	  cxlmi_cmd_fmapi_cancel_proxy_thread_rsp)			\
	X(0x5903, cxlmi_cmd_fmapi_get_vendprefixl0_state,		\
	  cxlmi_cmd_fmapi_get_vendprefixl0_state_req,			\
	  cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp)

/*
 * Commands with a fixed-size input and no output: only the response
 * header is looked at.
 */
#define FZ_IN_LIST(X)							\
	X(0x0103, cxlmi_cmd_set_event_interrupt_policy,		\
	  cxlmi_cmd_set_event_interrupt_policy_req)			\
	X(0x0106, cxlmi_cmd_event_notification,			\
	  cxlmi_cmd_event_notification_req)				\
	X(0x0107, cxlmi_cmd_gfd_enhanced_event_notification,		\
	  cxlmi_cmd_gfd_enhanced_event_notification_req)		\
	X(0x0108, cxlmi_cmd_gfd_to_gae_enhanced_event_notification,	\
	  cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req)	\
	X(0x010a, cxlmi_cmd_set_gam_buffer, cxlmi_cmd_set_gam_buffer_req) \
	X(0x0202, cxlmi_cmd_activate_fw, cxlmi_cmd_activate_fw_req)	\
	X(0x0301, cxlmi_cmd_set_timestamp, cxlmi_cmd_set_timestamp_req) \
	X(0x0403, cxlmi_cmd_clear_log, cxlmi_cmd_clear_log_req)	\
	X(0x0404, cxlmi_cmd_populate_log, cxlmi_cmd_populate_log_req)	\
	X(0x4101, cxlmi_cmd_memdev_set_partition_info,			\
	  cxlmi_cmd_memdev_set_partition_info_req)			\
	X(0x4202, cxlmi_cmd_memdev_set_alert_config,			\
	  cxlmi_cmd_memdev_set_alert_config_req)			\
	X(0x4204, cxlmi_cmd_memdev_set_shutdown_state,			\
	  cxlmi_cmd_memdev_set_shutdown_state_req)			\
	X(0x4301, cxlmi_cmd_memdev_inject_poison,			\
	  cxlmi_cmd_memdev_inject_poison_req)				\
	X(0x4302, cxlmi_cmd_memdev_clear_poison,			\
	  cxlmi_cmd_memdev_clear_poison_req)				\
	X(0x4304, cxlmi_cmd_memdev_scan_media,				\
	  cxlmi_cmd_memdev_scan_media_req)				\
	X(0x4501, cxlmi_cmd_memdev_set_passphrase,			\
	  cxlmi_cmd_memdev_set_passphrase_req)				\
	X(0x4502, cxlmi_cmd_memdev_disable_passphrase,			\
	  cxlmi_cmd_memdev_disable_passphrase_req)			\
	X(0x4503, cxlmi_cmd_memdev_unlock, cxlmi_cmd_memdev_unlock_req) \
	X(0x4505, cxlmi_cmd_memdev_passphrase_secure_erase,		\
	  cxlmi_cmd_memdev_passphrase_secure_erase_req)			\
	X(0x4701, cxlmi_cmd_memdev_set_sld_qos_control,		\
	  cxlmi_cmd_memdev_set_sld_qos_control_req)			\
	X(0x4903, cxlmi_cmd_memdev_set_gfd_dc_region_config,		\
	  cxlmi_cmd_memdev_set_gfd_dc_region_config_req)		\
	X(0x4909, cxlmi_cmd_memdev_gfd_dc_add_reference,		\
	  cxlmi_cmd_memdev_gfd_dc_add_reference_req)			\
	X(0x490a, cxlmi_cmd_memdev_gfd_dc_remove_reference,		\
	  cxlmi_cmd_memdev_gfd_dc_remove_reference_req)		\
	X(0x5102, cxlmi_cmd_fmapi_phys_port_control,			\
	  cxlmi_cmd_fmapi_phys_port_control_req)			\
	X(0x5105, cxlmi_cmd_fmapi_set_domain_validation_sv,		\
	  cxlmi_cmd_fmapi_set_domain_validation_sv_req)			\
	X(0x5201, cxlmi_cmd_fmapi_bind_vppb, cxlmi_cmd_fmapi_bind_vppb_req) \
	X(0x5202, cxlmi_cmd_fmapi_unbind_vppb,				\
	  cxlmi_cmd_fmapi_unbind_vppb_req)				\
	X(0x5203, cxlmi_cmd_fmapi_generate_aer_event,			\
	  cxlmi_cmd_fmapi_generate_aer_event_req)			\
	X(0x5706, cxlmi_cmd_fmapi_configure_pid_binding,		\
	  cxlmi_cmd_fmapi_configure_pid_binding_req)			\
	X(0x570d, cxlmi_cmd_fmapi_set_ldst_idt_config,			\
	  cxlmi_cmd_fmapi_set_ldst_idt_config_req)			\
	X(0x5716, cxlmi_cmd_fmapi_configure_vcs_ldst_access,		\
	  cxlmi_cmd_fmapi_configure_vcs_ldst_access_req)		\
	X(0x5804, cxlmi_cmd_fmapi_set_fast_idt_config,			\
	  cxlmi_cmd_fmapi_set_fast_idt_config_req)			\
	/* Operation 5-7 fails with EINVAL, unsent */			\
	X(0x5902, cxlmi_cmd_fmapi_configure_vcs_pid_access,		\
	  cxlmi_cmd_fmapi_configure_vcs_pid_access_req)			\
	X(0x5904, cxlmi_cmd_fmapi_set_vendprefixl0_state,		\
	  cxlmi_cmd_fmapi_set_vendprefixl0_state_req)

/* Commands with neither input nor output */
#define FZ_NONE_LIST(X)							\
	X(0x0005, cxlmi_cmd_request_bg_op_abort)			\
	X(0x4400, cxlmi_cmd_memdev_sanitize)				\
	X(0x4401, cxlmi_cmd_memdev_secure_erase)			\
	X(0x4504, cxlmi_cmd_memdev_freeze_security_state)

#define DEF_OUT(op, fn, rsp)						\
static size_t ret_##fn(const void *in, const uint8_t *p)		\
{									\
	(void)in; (void)p;						\
	return sizeof(struct rsp);					\
}									\
static int call_##fn(struct cxlmi_endpoint *ep,				\
		     struct cxlmi_tunnel_info *ti, void *in, void *ret,	\
		     const uint8_t *p)					\
{									\
	(void)in; (void)p;						\
	return fn(ep, ti, ret);						\
}

#define DEF_INOUT(op, fn, req, rsp)					\
static size_t in_##fn(const uint8_t *p)					\
{									\
	(void)p;							\
	return sizeof(struct req);					\
}									\
static size_t ret_##fn(const void *in, const uint8_t *p)		\
{									\
	(void)in; (void)p;						\
	return sizeof(struct rsp);					\
}									\
static int call_##fn(struct cxlmi_endpoint *ep,				\
		     struct cxlmi_tunnel_info *ti, void *in, void *ret,	\
		     const uint8_t *p)					\
{									\
	(void)p;							\
	return fn(ep, ti, in, ret);					\
}

#define DEF_IN(op, fn, req)						\
static size_t in_##fn(const uint8_t *p)					\
{									\
	(void)p;							\
	return sizeof(struct req);					\
}									\
static int call_##fn(struct cxlmi_endpoint *ep,				\
		     struct cxlmi_tunnel_info *ti, void *in, void *ret,	\
		     const uint8_t *p)					\
{									\
	(void)ret; (void)p;						\
	return fn(ep, ti, in);						\
}

#define DEF_NONE(op, fn)						\
static int call_##fn(struct cxlmi_endpoint *ep,				\
		     struct cxlmi_tunnel_info *ti, void *in, void *ret,	\
		     const uint8_t *p)					\
{									\
	(void)in; (void)ret; (void)p;					\
	return fn(ep, ti);						\
}

FZ_OUT_LIST(DEF_OUT)
FZ_INOUT_LIST(DEF_INOUT)
FZ_IN_LIST(DEF_IN)
FZ_NONE_LIST(DEF_NONE)

#define ENT_OUT(op, fn, rsp) \
	{ op, #fn, NULL, NULL, ret_##fn, call_##fn, NULL },
#define ENT_INOUT(op, fn, req, rsp) \
	{ op, #fn, in_##fn, NULL, ret_##fn, call_##fn, NULL },
#define ENT_IN(op, fn, req) \
	{ op, #fn, in_##fn, NULL, NULL, call_##fn, NULL },
#define ENT_NONE(op, fn) \
	{ op, #fn, NULL, NULL, NULL, call_##fn, NULL },

/*
 * Commands whose input sets the size of their output. Each count is set
 * from the parameters, bounded, after the input is filled.
 */

/* a variable-size command: its input and output sizes, and its call */
#define VAR_IN(fn, expr)						\
static size_t in_##fn(const uint8_t *p)					\
{									\
	(void)p;							\
	return (expr);							\
}
#define VAR_FIX(fn, T, body)						\
static void fix_##fn(void *vin, const uint8_t *p)			\
{									\
	struct T *in = vin;						\
	(void)in; (void)p;						\
	body;								\
}
#define VAR_RET(fn, T, expr)						\
static size_t ret_##fn(const void *vin, const uint8_t *p)		\
{									\
	const struct T *in = vin;					\
	(void)in; (void)p;						\
	return (expr);							\
}
#define VAR_CALL(fn)							\
static int call_##fn(struct cxlmi_endpoint *ep,				\
		     struct cxlmi_tunnel_info *ti, void *in, void *ret,	\
		     const uint8_t *p)					\
{									\
	(void)p;							\
	return fn(ep, ti, in, ret);					\
}
#define VAR(op, fn) { op, #fn, in_##fn, fix_##fn, ret_##fn, call_##fn, NULL }

/* 0100h: room for MAX_SUPPORTED_EVENT_RECORDS records */
VAR_IN(cxlmi_cmd_get_event_records,
       sizeof(struct cxlmi_cmd_get_event_records_req))
VAR_FIX(cxlmi_cmd_get_event_records, cxlmi_cmd_get_event_records_req, )
VAR_RET(cxlmi_cmd_get_event_records, cxlmi_cmd_get_event_records_req,
	sizeof(struct cxlmi_cmd_get_event_records_rsp) +
	MAX_SUPPORTED_EVENT_RECORDS *
	ELEM(cxlmi_cmd_get_event_records_rsp, records))
static int call_cxlmi_cmd_get_event_records(struct cxlmi_endpoint *ep,
					    struct cxlmi_tunnel_info *ti,
					    void *in, void *ret,
					    const uint8_t *p)
{
	(void)p;
	return cxlmi_cmd_get_event_records(ep, ti, in, ret,
					   MAX_SUPPORTED_EVENT_RECORDS);
}

/* 0400h: room for MAX_SUPPORTED_LOGS entries */
static size_t ret_get_supported_logs(const void *in, const uint8_t *p)
{
	(void)in; (void)p;
	return sizeof(struct cxlmi_cmd_get_supported_logs_rsp) +
		MAX_SUPPORTED_LOGS *
		ELEM(cxlmi_cmd_get_supported_logs_rsp, entries);
}
static int call_get_supported_logs(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti, void *in,
				   void *ret, const uint8_t *p)
{
	(void)in; (void)p;
	return cxlmi_cmd_get_supported_logs(ep, ti, ret,
					    MAX_SUPPORTED_LOGS);
}

/* 0401h: the log is Length bytes */
#define LOG_LEN(p)	(FZ_P16(p, 0) % 0x2001)
VAR_IN(cxlmi_cmd_get_log, sizeof(struct cxlmi_cmd_get_log_req))
VAR_FIX(cxlmi_cmd_get_log, cxlmi_cmd_get_log_req, in->length = LOG_LEN(p))
VAR_RET(cxlmi_cmd_get_log, cxlmi_cmd_get_log_req, in->length)
VAR_CALL(cxlmi_cmd_get_log)

/*
 * 0401h, the CEL: Length / 4 entries. The library zeroes one entry
 * whatever the Length, so a Length under 4 gets room for one.
 */
VAR_IN(cxlmi_cmd_get_log_cel, sizeof(struct cxlmi_cmd_get_log_req))
VAR_FIX(cxlmi_cmd_get_log_cel, cxlmi_cmd_get_log_req, in->length = LOG_LEN(p))
VAR_RET(cxlmi_cmd_get_log_cel, cxlmi_cmd_get_log_req,
	(in->length < sizeof(struct cxlmi_cmd_get_log_cel_rsp) ?
	 sizeof(struct cxlmi_cmd_get_log_cel_rsp) :
	 in->length / sizeof(struct cxlmi_cmd_get_log_cel_rsp) *
	 sizeof(struct cxlmi_cmd_get_log_cel_rsp)))
VAR_CALL(cxlmi_cmd_get_log_cel)

/* 0405h: room for Maximum Supported Log Entries */
VAR_IN(cxlmi_cmd_get_supported_logs_sublist,
       sizeof(struct cxlmi_cmd_get_supported_logs_sublist_req))
VAR_FIX(cxlmi_cmd_get_supported_logs_sublist,
	cxlmi_cmd_get_supported_logs_sublist_req,
	in->max_supported_log_entries = p[0])
VAR_RET(cxlmi_cmd_get_supported_logs_sublist,
	cxlmi_cmd_get_supported_logs_sublist_req,
	sizeof(struct cxlmi_cmd_get_supported_logs_sublist_rsp) +
	in->max_supported_log_entries *
	ELEM(cxlmi_cmd_get_supported_logs_sublist_rsp, entries))
VAR_CALL(cxlmi_cmd_get_supported_logs_sublist)

/* 0500h: room for Count / 30h entries */
VAR_IN(cxlmi_cmd_get_supported_features,
       sizeof(struct cxlmi_cmd_get_supported_features_req))
VAR_FIX(cxlmi_cmd_get_supported_features,
	cxlmi_cmd_get_supported_features_req,
	in->count = FZ_P16(p, 0) % (8 + 32 * 0x30 + 1))
VAR_RET(cxlmi_cmd_get_supported_features,
	cxlmi_cmd_get_supported_features_req,
	sizeof(struct cxlmi_cmd_get_supported_features_rsp) +
	in->count /
	ELEM(cxlmi_cmd_get_supported_features_rsp, supported_feature_entries) *
	ELEM(cxlmi_cmd_get_supported_features_rsp, supported_feature_entries))
VAR_CALL(cxlmi_cmd_get_supported_features)

/* 0501h: room for Count bytes of feature_data */
VAR_IN(cxlmi_cmd_get_feature, sizeof(struct cxlmi_cmd_get_feature_req))
VAR_FIX(cxlmi_cmd_get_feature, cxlmi_cmd_get_feature_req,
	in->count = FZ_P16(p, 0) % 0x2001)
VAR_RET(cxlmi_cmd_get_feature, cxlmi_cmd_get_feature_req,
	sizeof(struct cxlmi_cmd_get_feature_rsp) + in->count)
VAR_CALL(cxlmi_cmd_get_feature)

/*
 * 0702h: room for Number of Bytes of cdat_data. A parameter asks for one
 * more than fits in a response, which fails with EINVAL; then there is
 * room for none.
 */
#define CDAT_TOO_BIG	(CCI_PAYLOAD_MAX - 0x10 + 1)
VAR_IN(cxlmi_cmd_read_cdat, sizeof(struct cxlmi_cmd_read_cdat_req))
VAR_FIX(cxlmi_cmd_read_cdat, cxlmi_cmd_read_cdat_req,
	in->num_bytes = (p[2] & 1) ? CDAT_TOO_BIG + p[3] :
		FZ_P16(p, 0) % 0x1001)
VAR_RET(cxlmi_cmd_read_cdat, cxlmi_cmd_read_cdat_req,
	sizeof(struct cxlmi_cmd_read_cdat_rsp) +
	(in->num_bytes >= CDAT_TOO_BIG ? 0 : in->num_bytes))
VAR_CALL(cxlmi_cmd_read_cdat)

/* 4102h: Length bytes */
VAR_IN(cxlmi_cmd_memdev_get_lsa, sizeof(struct cxlmi_cmd_memdev_get_lsa_req))
VAR_FIX(cxlmi_cmd_memdev_get_lsa, cxlmi_cmd_memdev_get_lsa_req,
	in->length = FZ_P16(p, 0) % 0x2001)
VAR_RET(cxlmi_cmd_memdev_get_lsa, cxlmi_cmd_memdev_get_lsa_req, in->length)
VAR_CALL(cxlmi_cmd_memdev_get_lsa)

/* 4300h: room for MAX_POISON_RECORDS records */
VAR_IN(cxlmi_cmd_memdev_get_poison_list,
       sizeof(struct cxlmi_cmd_memdev_get_poison_list_req))
VAR_FIX(cxlmi_cmd_memdev_get_poison_list,
	cxlmi_cmd_memdev_get_poison_list_req, )
VAR_RET(cxlmi_cmd_memdev_get_poison_list,
	cxlmi_cmd_memdev_get_poison_list_req,
	sizeof(struct cxlmi_cmd_memdev_get_poison_list_rsp) +
	MAX_POISON_RECORDS * sizeof(struct cxlmi_media_error_record))
static int call_cxlmi_cmd_memdev_get_poison_list(struct cxlmi_endpoint *ep,
						 struct cxlmi_tunnel_info *ti,
						 void *in, void *ret,
						 const uint8_t *p)
{
	(void)p;
	return cxlmi_cmd_memdev_get_poison_list(ep, ti, in, ret,
						MAX_POISON_RECORDS);
}

/* 4305h: room for MAX_SCAN_MEDIA_RECORDS records */
static size_t ret_get_scan_media_results(const void *in, const uint8_t *p)
{
	(void)in; (void)p;
	return sizeof(struct cxlmi_cmd_memdev_get_scan_media_results_rsp) +
		MAX_SCAN_MEDIA_RECORDS *
		sizeof(struct cxlmi_media_error_record);
}
static int call_get_scan_media_results(struct cxlmi_endpoint *ep,
				       struct cxlmi_tunnel_info *ti, void *in,
				       void *ret, const uint8_t *p)
{
	(void)in; (void)p;
	return cxlmi_cmd_memdev_get_scan_media_results(ep, ti, ret,
						       MAX_SCAN_MEDIA_RECORDS);
}

/* 4402h: room for discovery_osa.num_ops entries */
VAR_IN(cxlmi_cmd_memdev_media_operations_discovery,
       sizeof(struct cxlmi_cmd_memdev_media_operations_discovery_req))
VAR_FIX(cxlmi_cmd_memdev_media_operations_discovery,
	cxlmi_cmd_memdev_media_operations_discovery_req,
	in->discovery_osa.num_ops = FZ_P16(p, 0) % 257)
VAR_RET(cxlmi_cmd_memdev_media_operations_discovery,
	cxlmi_cmd_memdev_media_operations_discovery_req,
	sizeof(struct cxlmi_cmd_memdev_media_operations_discovery_rsp) +
	in->discovery_osa.num_ops *
	ELEM(cxlmi_cmd_memdev_media_operations_discovery_rsp, entry))
VAR_CALL(cxlmi_cmd_memdev_media_operations_discovery)

/*
 * 4601h: *ret_size bytes of room, from 0 (ret NULL) up, mostly small so
 * that replies longer than the room are common. Any Security Protocol.
 */
#define SR_ROOM(p)	(FZ_P8(p, 2) & 1 ? FZ_P8(p, 3) % 17 :	\
			 FZ_P16(p, 3) % 0x401)
static size_t in_security_receive(const uint8_t *p)
{
	(void)p;
	return sizeof(struct cxlmi_cmd_memdev_security_receive_req);
}
static size_t ret_security_receive(const void *in, const uint8_t *p)
{
	(void)in;
	return SR_ROOM(p);
}
static int call_security_receive(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti, void *in,
				 void *ret, const uint8_t *p)
{
	size_t room = SR_ROOM(p), size = room;
	int rc;

	rc = cxlmi_cmd_memdev_security_receive(ep, ti, in, room ? ret : NULL,
					       &size);
	/* the Data it says it returned fits where it went */
	if (!rc && size > room)
		abort();
	/* and the size is not changed when it did not succeed */
	if (rc && size != room)
		abort();
	return rc;
}

/* 4801h: room for Extent Count extents, as many as a response carries */
/* the extents after the 10h bytes of 4801h in the largest payload */
#define DC_EXTENTS_MAX	((CCI_PAYLOAD_MAX - 0x10) / 0x28)
VAR_IN(cxlmi_cmd_memdev_get_dc_extent_list,
       sizeof(struct cxlmi_cmd_memdev_get_dc_extent_list_req))
VAR_FIX(cxlmi_cmd_memdev_get_dc_extent_list,
	cxlmi_cmd_memdev_get_dc_extent_list_req,
	in->extent_count = FZ_P16(p, 0) | (p[2] & 1 ? 0x80000000u : 0))
VAR_RET(cxlmi_cmd_memdev_get_dc_extent_list,
	cxlmi_cmd_memdev_get_dc_extent_list_req,
	sizeof(struct cxlmi_cmd_memdev_get_dc_extent_list_rsp) +
	(in->extent_count > DC_EXTENTS_MAX ? DC_EXTENTS_MAX : in->extent_count) *
	ELEM(cxlmi_cmd_memdev_get_dc_extent_list_rsp, extents))
VAR_CALL(cxlmi_cmd_memdev_get_dc_extent_list)

/*
 * 4902h, 4905h: a fixed response, room for 8 regions or 4 DMPs, whatever
 * the count asked for
 */
VAR_IN(cxlmi_cmd_memdev_get_gfd_dc_region_config,
       sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req))
VAR_FIX(cxlmi_cmd_memdev_get_gfd_dc_region_config,
	cxlmi_cmd_memdev_get_gfd_dc_region_config_req, in->region_cnt = p[0])
VAR_RET(cxlmi_cmd_memdev_get_gfd_dc_region_config,
	cxlmi_cmd_memdev_get_gfd_dc_region_config_req,
	sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp))
VAR_CALL(cxlmi_cmd_memdev_get_gfd_dc_region_config)

VAR_IN(cxlmi_cmd_memdev_get_gfd_dmp_config,
       sizeof(struct cxlmi_cmd_memdev_get_gfd_dmp_config_req))
VAR_FIX(cxlmi_cmd_memdev_get_gfd_dmp_config,
	cxlmi_cmd_memdev_get_gfd_dmp_config_req, in->dmp_cnt = p[0])
VAR_RET(cxlmi_cmd_memdev_get_gfd_dmp_config,
	cxlmi_cmd_memdev_get_gfd_dmp_config_req,
	sizeof(struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp))
VAR_CALL(cxlmi_cmd_memdev_get_gfd_dmp_config)

/* 4906h: DMP Count (up to 4) DMP configurations in, nothing out */
#define GFD_DMPS(p)	(FZ_P8(p, 0) % 5)
VAR_IN(cxlmi_cmd_memdev_set_gfd_dmp_config,
       sizeof(struct cxlmi_cmd_memdev_set_gfd_dmp_config_req) +
       GFD_DMPS(p) * ELEM(cxlmi_cmd_memdev_set_gfd_dmp_config_req, dmp_configs))
/* half the time whole 256 MB Decode Lengths, which are sent */
VAR_FIX(cxlmi_cmd_memdev_set_gfd_dmp_config,
	cxlmi_cmd_memdev_set_gfd_dmp_config_req,
	in->dmp_cnt = GFD_DMPS(p);
	for (unsigned int i = 0; i < in->dmp_cnt && !(p[1] & 1); i++)
		in->dmp_configs[i].decode_len &= ~0xfffffffULL)
static int call_cxlmi_cmd_memdev_set_gfd_dmp_config(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	(void)ret; (void)p;
	return cxlmi_cmd_memdev_set_gfd_dmp_config(ep, ti, in);
}

/* 4904h: room for Extent Count extents */
#define GFD_EXTENTS(p)	(FZ_P8(p, 0) % 65)
VAR_IN(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists,
       sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req))
VAR_FIX(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists,
	cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req,
	in->extent_count = GFD_EXTENTS(p))
VAR_RET(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists,
	cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req,
	sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp) +
	in->extent_count *
	ELEM(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp, extents))
VAR_CALL(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists)

/*
 * 4907h, 4908h: Extent Count (up to 8) extents in, room for Max Response
 * Extent List Size (up to 64) out; the policy as the input has it, since a
 * reserved one is sent too
 */
#define GFD_REQ_EXTENTS(p)	(FZ_P8(p, 1) % 9)
#define GFD_RSP_EXTENTS(p)	(FZ_P8(p, 2) % 65)
VAR_IN(cxlmi_cmd_memdev_gfd_dc_add,
       sizeof(struct cxlmi_cmd_memdev_gfd_dc_add_req) +
       GFD_REQ_EXTENTS(p) * ELEM(cxlmi_cmd_memdev_gfd_dc_add_req, extents))
VAR_FIX(cxlmi_cmd_memdev_gfd_dc_add, cxlmi_cmd_memdev_gfd_dc_add_req,
	in->extent_count = GFD_REQ_EXTENTS(p);
	in->max_rsp_extents = GFD_RSP_EXTENTS(p))
VAR_RET(cxlmi_cmd_memdev_gfd_dc_add, cxlmi_cmd_memdev_gfd_dc_add_req,
	sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp) +
	in->max_rsp_extents *
	ELEM(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp, extents))
VAR_CALL(cxlmi_cmd_memdev_gfd_dc_add)

VAR_IN(cxlmi_cmd_memdev_gfd_dc_release,
       sizeof(struct cxlmi_cmd_memdev_gfd_dc_release_req) +
       GFD_REQ_EXTENTS(p) * ELEM(cxlmi_cmd_memdev_gfd_dc_release_req, extents))
VAR_FIX(cxlmi_cmd_memdev_gfd_dc_release, cxlmi_cmd_memdev_gfd_dc_release_req,
	in->extent_count = GFD_REQ_EXTENTS(p);
	in->max_rsp_extents = GFD_RSP_EXTENTS(p))
VAR_RET(cxlmi_cmd_memdev_gfd_dc_release, cxlmi_cmd_memdev_gfd_dc_release_req,
	sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp) +
	in->max_rsp_extents *
	ELEM(cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp, extents))
VAR_CALL(cxlmi_cmd_memdev_gfd_dc_release)

/* 490Bh: room for Max Tags tags */
VAR_IN(cxlmi_cmd_memdev_gfd_dc_list_tags,
       sizeof(struct cxlmi_cmd_memdev_gfd_dc_list_tags_req))
VAR_FIX(cxlmi_cmd_memdev_gfd_dc_list_tags,
	cxlmi_cmd_memdev_gfd_dc_list_tags_req, in->max_tags = FZ_P8(p, 0) % 65)
VAR_RET(cxlmi_cmd_memdev_gfd_dc_list_tags,
	cxlmi_cmd_memdev_gfd_dc_list_tags_req,
	sizeof(struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp) +
	in->max_tags * ELEM(cxlmi_cmd_memdev_gfd_dc_list_tags_rsp, tags_list))
VAR_CALL(cxlmi_cmd_memdev_gfd_dc_list_tags)

/* 5101h: Number of Ports port IDs in, as many blocks out */
VAR_IN(cxlmi_cmd_fmapi_get_phys_port_state,
       sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_req) + p[0])
VAR_FIX(cxlmi_cmd_fmapi_get_phys_port_state,
	cxlmi_cmd_fmapi_get_phys_port_state_req, in->num_ports = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_phys_port_state,
	cxlmi_cmd_fmapi_get_phys_port_state_req,
	sizeof(struct cxlmi_cmd_fmapi_get_phys_port_state_rsp) +
	in->num_ports * ELEM(cxlmi_cmd_fmapi_get_phys_port_state_rsp, ports))
VAR_CALL(cxlmi_cmd_fmapi_get_phys_port_state)

/*
 * 5200h: Number of VCSs VCS IDs in; room for 4 + Number of VCSs * (4 +
 * 4 * vPPB List Limit) bytes out. Either 0 fails with EINVAL.
 */
#define VCS_NUM(p)	(FZ_P8(p, 0) % 17)
#define VCS_LIMIT(p)	(FZ_P8(p, 1) % 33)
VAR_IN(cxlmi_cmd_fmapi_get_vcs_info,
       sizeof(struct cxlmi_cmd_fmapi_get_vcs_info_req) + VCS_NUM(p))
VAR_FIX(cxlmi_cmd_fmapi_get_vcs_info, cxlmi_cmd_fmapi_get_vcs_info_req,
	in->num_vcs = VCS_NUM(p); in->vppb_list_limit = VCS_LIMIT(p))
VAR_RET(cxlmi_cmd_fmapi_get_vcs_info, cxlmi_cmd_fmapi_get_vcs_info_req,
	4 + in->num_vcs * (4 + 4 * in->vppb_list_limit))
VAR_CALL(cxlmi_cmd_fmapi_get_vcs_info)

/* walk the blocks, as a caller does, and read every vPPB entry */
static void check_vcs_info(const void *vin, const void *vret,
			   const uint8_t *p)
{
	const struct cxlmi_cmd_fmapi_get_vcs_info_req *in = vin;
	struct cxlmi_cmd_fmapi_get_vcs_info_rsp *rsp = (void *)vret;
	struct cxlmi_cmd_fmapi_vcs_info_block *b;
	unsigned int i;

	(void)p;
	for (i = 0; (b = cxlmi_fmapi_vcs_info_block(rsp, in->vppb_list_limit,
						    i)); i++) {
		size_t n = CXLMI_VCS_INFO_NUM_ENTRIES(b, in->vppb_list_limit);

		fz_read_all(b->vppbs, n * sizeof(b->vppbs[0]));
	}
	if (i > in->num_vcs)
		abort();	/* more blocks than asked for */
}

/*
 * 5302h: Transaction Length bytes of data, in for a write, out for a
 * read; room for both, whichever it is
 */
#define MEMREQ_LEN(p)	(FZ_P16(p, 0) % 0x1101)
VAR_IN(cxlmi_cmd_fmapi_send_ld_cxlio_mem_request,
       sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) +
       MEMREQ_LEN(p))
VAR_FIX(cxlmi_cmd_fmapi_send_ld_cxlio_mem_request,
	cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req,
	in->transaction_len = MEMREQ_LEN(p))
VAR_RET(cxlmi_cmd_fmapi_send_ld_cxlio_mem_request,
	cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req,
	sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) +
	MEMREQ_LEN(p))
VAR_CALL(cxlmi_cmd_fmapi_send_ld_cxlio_mem_request)

/* 5401h: room for LD Allocation List Limit entries */
VAR_IN(cxlmi_cmd_fmapi_get_ld_allocations,
       sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_req))
VAR_FIX(cxlmi_cmd_fmapi_get_ld_allocations,
	cxlmi_cmd_fmapi_get_ld_allocations_req,
	in->ld_allocation_list_limit = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_ld_allocations,
	cxlmi_cmd_fmapi_get_ld_allocations_req,
	sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
	in->ld_allocation_list_limit *
	ELEM(cxlmi_cmd_fmapi_get_ld_allocations_rsp, ld_allocation_list))
VAR_CALL(cxlmi_cmd_fmapi_get_ld_allocations)

/* 5402h: Number of LDs entries in, and room for as many out */
VAR_IN(cxlmi_cmd_fmapi_set_ld_allocations,
       sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_req) +
       p[0] * ELEM(cxlmi_cmd_fmapi_set_ld_allocations_req, ld_allocation_list))
VAR_FIX(cxlmi_cmd_fmapi_set_ld_allocations,
	cxlmi_cmd_fmapi_set_ld_allocations_req, in->number_ld = p[0])
VAR_RET(cxlmi_cmd_fmapi_set_ld_allocations,
	cxlmi_cmd_fmapi_set_ld_allocations_req,
	sizeof(struct cxlmi_cmd_fmapi_set_ld_allocations_rsp) +
	in->number_ld *
	ELEM(cxlmi_cmd_fmapi_set_ld_allocations_rsp, ld_allocation_list))
VAR_CALL(cxlmi_cmd_fmapi_set_ld_allocations)

/* 5406h-5409h: a byte per LD, Number of LDs of them */
VAR_IN(cxlmi_cmd_fmapi_get_qos_allocated_bw,
       sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req))
VAR_FIX(cxlmi_cmd_fmapi_get_qos_allocated_bw,
	cxlmi_cmd_fmapi_get_qos_allocated_bw_req, in->number_ld = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_qos_allocated_bw,
	cxlmi_cmd_fmapi_get_qos_allocated_bw_req,
	sizeof(struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp) +
	in->number_ld)
VAR_CALL(cxlmi_cmd_fmapi_get_qos_allocated_bw)

VAR_IN(cxlmi_cmd_fmapi_set_qos_allocated_bw,
       sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req) + p[0])
VAR_FIX(cxlmi_cmd_fmapi_set_qos_allocated_bw,
	cxlmi_cmd_fmapi_set_qos_allocated_bw_req, in->number_ld = p[0])
VAR_RET(cxlmi_cmd_fmapi_set_qos_allocated_bw,
	cxlmi_cmd_fmapi_set_qos_allocated_bw_req,
	sizeof(struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp) +
	in->number_ld)
VAR_CALL(cxlmi_cmd_fmapi_set_qos_allocated_bw)

VAR_IN(cxlmi_cmd_fmapi_get_qos_bw_limit,
       sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_req))
VAR_FIX(cxlmi_cmd_fmapi_get_qos_bw_limit,
	cxlmi_cmd_fmapi_get_qos_bw_limit_req, in->number_ld = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_qos_bw_limit,
	cxlmi_cmd_fmapi_get_qos_bw_limit_req,
	sizeof(struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp) + in->number_ld)
VAR_CALL(cxlmi_cmd_fmapi_get_qos_bw_limit)

VAR_IN(cxlmi_cmd_fmapi_set_qos_bw_limit,
       sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_req) + p[0])
VAR_FIX(cxlmi_cmd_fmapi_set_qos_bw_limit,
	cxlmi_cmd_fmapi_set_qos_bw_limit_req, in->number_ld = p[0])
VAR_RET(cxlmi_cmd_fmapi_set_qos_bw_limit,
	cxlmi_cmd_fmapi_set_qos_bw_limit_req,
	sizeof(struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp) + in->number_ld)
VAR_CALL(cxlmi_cmd_fmapi_set_qos_bw_limit)

/* 5500h: room for LD Map List Limit entries */
VAR_IN(cxlmi_cmd_fmapi_get_multiheaded_info,
       sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_req))
VAR_FIX(cxlmi_cmd_fmapi_get_multiheaded_info,
	cxlmi_cmd_fmapi_get_multiheaded_info_req,
	in->ld_map_list_limit = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_multiheaded_info,
	cxlmi_cmd_fmapi_get_multiheaded_info_req,
	sizeof(struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp) +
	in->ld_map_list_limit *
	ELEM(cxlmi_cmd_fmapi_get_multiheaded_info_rsp, ld_map))
VAR_CALL(cxlmi_cmd_fmapi_get_multiheaded_info)

/* 5501h: room for Number of Heads entries */
VAR_IN(cxlmi_cmd_fmapi_get_head_info,
       sizeof(struct cxlmi_cmd_fmapi_get_head_info_req))
VAR_FIX(cxlmi_cmd_fmapi_get_head_info, cxlmi_cmd_fmapi_get_head_info_req,
	in->num_heads = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_head_info, cxlmi_cmd_fmapi_get_head_info_req,
	sizeof(struct cxlmi_cmd_fmapi_get_head_info_rsp) +
	in->num_heads * ELEM(cxlmi_cmd_fmapi_get_head_info_rsp, head_info_list))
VAR_CALL(cxlmi_cmd_fmapi_get_head_info)

/* 5603h: room for Extent Count extents */
VAR_IN(cxlmi_cmd_fmapi_get_dc_region_extent_lists,
       sizeof(struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req))
VAR_FIX(cxlmi_cmd_fmapi_get_dc_region_extent_lists,
	cxlmi_cmd_fmapi_get_dc_region_extent_lists_req,
	in->extent_count = FZ_P16(p, 0) % 65)
VAR_RET(cxlmi_cmd_fmapi_get_dc_region_extent_lists,
	cxlmi_cmd_fmapi_get_dc_region_extent_lists_req,
	sizeof(struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp) +
	in->extent_count *
	ELEM(cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp, extents))
VAR_CALL(cxlmi_cmd_fmapi_get_dc_region_extent_lists)

/* 5608h: room for Tags Count tags */
VAR_IN(cxlmi_cmd_fmapi_dc_list_tags,
       sizeof(struct cxlmi_cmd_fmapi_dc_list_tags_req))
VAR_FIX(cxlmi_cmd_fmapi_dc_list_tags, cxlmi_cmd_fmapi_dc_list_tags_req,
	in->tags_count = FZ_P16(p, 0) % 65)
VAR_RET(cxlmi_cmd_fmapi_dc_list_tags, cxlmi_cmd_fmapi_dc_list_tags_req,
	sizeof(struct cxlmi_cmd_fmapi_dc_list_tags_rsp) +
	in->tags_count * ELEM(cxlmi_cmd_fmapi_dc_list_tags_rsp, tags_list))
VAR_CALL(cxlmi_cmd_fmapi_dc_list_tags)

/*
 * 5701h: Command Size bytes of management command in; room for
 * ret_msg_size bytes of response message out. A parameter asks for one
 * byte more than fits in a response, which fails with EINVAL; then there
 * is room for none.
 */
#define CRAWL_TOO_BIG	(CCI_PAYLOAD_MAX - 4 + 1)
#define CRAWL_CMD(p)	(FZ_P16(p, 0) % 0x201)
#define CRAWL_RET(p)	((p[4] & 1) ? CRAWL_TOO_BIG + p[5] : \
			 FZ_P16(p, 2) % 0x401)
VAR_IN(cxlmi_cmd_fmapi_fabric_crawl_out,
       sizeof(struct cxlmi_cmd_fmapi_fabric_crawl_out_req) + CRAWL_CMD(p))
VAR_FIX(cxlmi_cmd_fmapi_fabric_crawl_out,
	cxlmi_cmd_fmapi_fabric_crawl_out_req, in->command_size = CRAWL_CMD(p))
VAR_RET(cxlmi_cmd_fmapi_fabric_crawl_out,
	cxlmi_cmd_fmapi_fabric_crawl_out_req,
	sizeof(struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp) +
	(CRAWL_RET(p) >= CRAWL_TOO_BIG ? 0 : CRAWL_RET(p)))
static int call_cxlmi_cmd_fmapi_fabric_crawl_out(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	return cxlmi_cmd_fmapi_fabric_crawl_out(ep, ti, in, ret, CRAWL_RET(p));
}

/* 5702h: Number of Ports port IDs in, as many blocks out */
VAR_IN(cxlmi_cmd_fmapi_get_pbr_link_partner_info,
       sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req) + p[0])
VAR_FIX(cxlmi_cmd_fmapi_get_pbr_link_partner_info,
	cxlmi_cmd_fmapi_get_pbr_link_partner_info_req, in->num_ports = p[0])
VAR_RET(cxlmi_cmd_fmapi_get_pbr_link_partner_info,
	cxlmi_cmd_fmapi_get_pbr_link_partner_info_req,
	sizeof(struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp) +
	in->num_ports *
	ELEM(cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp,
	     link_partner_info_list))
VAR_CALL(cxlmi_cmd_fmapi_get_pbr_link_partner_info)

/* 5703h, 5707h, 5708h, 570Ah, 570Eh, 5710h, 5712h: a count of entries */
#define COUNTED(fn, req, rsp, field, list)				\
VAR_IN(fn, sizeof(struct req))						\
VAR_FIX(fn, req, in->field = FZ_P16(p, 0) % 257)			\
VAR_RET(fn, req, sizeof(struct rsp) + in->field * ELEM(rsp, list))	\
VAR_CALL(fn)

COUNTED(cxlmi_cmd_fmapi_get_pid_target_list,
	cxlmi_cmd_fmapi_get_pid_target_list_req,
	cxlmi_cmd_fmapi_get_pid_target_list_rsp, num_targets, target_list)
COUNTED(cxlmi_cmd_fmapi_get_table_descriptors,
	cxlmi_cmd_fmapi_get_table_descriptors_req,
	cxlmi_cmd_fmapi_get_table_descriptors_rsp, num_descriptors,
	table_descriptors_list)
COUNTED(cxlmi_cmd_fmapi_get_drt, cxlmi_cmd_fmapi_get_drt_req,
	cxlmi_cmd_fmapi_get_drt_rsp, num_entries, drt_entry_list)
COUNTED(cxlmi_cmd_fmapi_get_rgt, cxlmi_cmd_fmapi_get_rgt_req,
	cxlmi_cmd_fmapi_get_rgt_rsp, num_entries, rgt_entry_list)
COUNTED(cxlmi_cmd_fmapi_get_ldst_segment_entries,
	cxlmi_cmd_fmapi_get_ldst_segment_entries_req,
	cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp, seg_count,
	segment_list)
COUNTED(cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries,
	cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req,
	cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp, idt_entry_count,
	idt_dpid)
COUNTED(cxlmi_cmd_fmapi_get_cid_rerouter_entries,
	cxlmi_cmd_fmapi_get_cid_rerouter_entries_req,
	cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp, entry_count,
	entry_list)

/* 490Ch: room for SAT Entry Count entries */
COUNTED(cxlmi_cmd_memdev_get_gfd_sat_entry,
	cxlmi_cmd_memdev_get_gfd_sat_entry_req,
	cxlmi_cmd_memdev_get_gfd_sat_entry_rsp, sat_entry_count, grp_acc_vec)

/* 490Dh: SAT Update Count (up to 256) updates in, nothing out */
#define GFD_SAT_UPDATES(p)	(FZ_P16(p, 0) % 257)
VAR_IN(cxlmi_cmd_memdev_set_gfd_sat_entry,
       sizeof(struct cxlmi_cmd_memdev_set_gfd_sat_entry_req) +
       GFD_SAT_UPDATES(p) * ELEM(cxlmi_cmd_memdev_set_gfd_sat_entry_req, updates))
VAR_FIX(cxlmi_cmd_memdev_set_gfd_sat_entry,
	cxlmi_cmd_memdev_set_gfd_sat_entry_req,
	in->sat_update_count = GFD_SAT_UPDATES(p))
static int call_cxlmi_cmd_memdev_set_gfd_sat_entry(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	(void)ret; (void)p;
	return cxlmi_cmd_memdev_set_gfd_sat_entry(ep, ti, in);
}

/* 4911h: room for Number of RPIDs fractions */
COUNTED(cxlmi_cmd_memdev_get_gfd_qos_bw_limit,
	cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req,
	cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp, num_rpids,
	qos_limit_fraction)

/* 4912h: Number of RPIDs (up to 256) fractions in, as many out */
#define GFD_BW_RPIDS(p)	(FZ_P16(p, 0) % 257)
VAR_IN(cxlmi_cmd_memdev_set_gfd_qos_bw_limit,
       sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req) +
       GFD_BW_RPIDS(p) *
       ELEM(cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req, qos_limit_fraction))
VAR_FIX(cxlmi_cmd_memdev_set_gfd_qos_bw_limit,
	cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req,
	in->num_rpids = GFD_BW_RPIDS(p))
VAR_RET(cxlmi_cmd_memdev_set_gfd_qos_bw_limit,
	cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req,
	sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp) +
	in->num_rpids *
	ELEM(cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp, qos_limit_fraction))
VAR_CALL(cxlmi_cmd_memdev_set_gfd_qos_bw_limit)

/* 4913h: room for GDT Count (up to 8) entries */
VAR_IN(cxlmi_cmd_memdev_get_gdt_config,
       sizeof(struct cxlmi_cmd_memdev_get_gdt_config_req))
VAR_FIX(cxlmi_cmd_memdev_get_gdt_config, cxlmi_cmd_memdev_get_gdt_config_req,
	in->gdt_count = FZ_P8(p, 0) % 9)
VAR_RET(cxlmi_cmd_memdev_get_gdt_config, cxlmi_cmd_memdev_get_gdt_config_req,
	sizeof(struct cxlmi_cmd_memdev_get_gdt_config_rsp) +
	in->gdt_count * ELEM(cxlmi_cmd_memdev_get_gdt_config_rsp, entries))
VAR_CALL(cxlmi_cmd_memdev_get_gdt_config)

/* 4914h: GDT Count (up to 8) entries in, nothing out */
#define GDT_ENTRIES(p)	(FZ_P8(p, 0) % 9)
VAR_IN(cxlmi_cmd_memdev_set_gdt_config,
       sizeof(struct cxlmi_cmd_memdev_set_gdt_config_req) +
       GDT_ENTRIES(p) * ELEM(cxlmi_cmd_memdev_set_gdt_config_req, entries))
VAR_FIX(cxlmi_cmd_memdev_set_gdt_config, cxlmi_cmd_memdev_set_gdt_config_req,
	in->gdt_count = GDT_ENTRIES(p))
static int call_cxlmi_cmd_memdev_set_gdt_config(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	(void)ret; (void)p;
	return cxlmi_cmd_memdev_set_gdt_config(ep, ti, in);
}

/* 5714h, 5715h: room for Number of Bytes bytes */
#define LAV_BYTES(p)	((p[2] & 1) ? 0x100000u + FZ_P16(p, 0) : \
			 FZ_P16(p, 0) % 0x1001)
#define LAV_ROOM(n)	((n) > CCI_PAYLOAD_MAX - 4 ? CCI_PAYLOAD_MAX - 4 : (n))
VAR_IN(cxlmi_cmd_fmapi_get_ldst_access_vector,
       sizeof(struct cxlmi_cmd_fmapi_get_ldst_access_vector_req))
VAR_FIX(cxlmi_cmd_fmapi_get_ldst_access_vector,
	cxlmi_cmd_fmapi_get_ldst_access_vector_req,
	in->num_bytes = LAV_BYTES(p))
VAR_RET(cxlmi_cmd_fmapi_get_ldst_access_vector,
	cxlmi_cmd_fmapi_get_ldst_access_vector_req,
	sizeof(struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp) +
	LAV_ROOM(in->num_bytes))
VAR_CALL(cxlmi_cmd_fmapi_get_ldst_access_vector)

VAR_IN(cxlmi_cmd_fmapi_get_vcs_ldst_access_vector,
       sizeof(struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req))
VAR_FIX(cxlmi_cmd_fmapi_get_vcs_ldst_access_vector,
	cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req,
	in->num_bytes = LAV_BYTES(p))
VAR_RET(cxlmi_cmd_fmapi_get_vcs_ldst_access_vector,
	cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req,
	sizeof(struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp) +
	LAV_ROOM(in->num_bytes))
VAR_CALL(cxlmi_cmd_fmapi_get_vcs_ldst_access_vector)

/* 5800h: room for Number of vPPBs entries */
VAR_IN(cxlmi_cmd_fmapi_identify_gae,
       sizeof(struct cxlmi_cmd_fmapi_identify_gae_req))
VAR_FIX(cxlmi_cmd_fmapi_identify_gae, cxlmi_cmd_fmapi_identify_gae_req,
	in->num_vppbs = p[0])
VAR_RET(cxlmi_cmd_fmapi_identify_gae, cxlmi_cmd_fmapi_identify_gae_req,
	sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) +
	in->num_vppbs * ELEM(cxlmi_cmd_fmapi_identify_gae_rsp, vppb_list))
VAR_CALL(cxlmi_cmd_fmapi_identify_gae)

/* 5801h, 5802h: room for Number of Bytes bytes, as 5714h */
VAR_IN(cxlmi_cmd_fmapi_get_pid_interrupt_vector,
       sizeof(struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req))
VAR_FIX(cxlmi_cmd_fmapi_get_pid_interrupt_vector,
	cxlmi_cmd_fmapi_get_pid_interrupt_vector_req,
	in->num_bytes = LAV_BYTES(p))
VAR_RET(cxlmi_cmd_fmapi_get_pid_interrupt_vector,
	cxlmi_cmd_fmapi_get_pid_interrupt_vector_req,
	sizeof(struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp) +
	LAV_ROOM(in->num_bytes))
VAR_CALL(cxlmi_cmd_fmapi_get_pid_interrupt_vector)

VAR_IN(cxlmi_cmd_fmapi_get_pid_access_vectors,
       sizeof(struct cxlmi_cmd_fmapi_get_pid_access_vectors_req))
VAR_FIX(cxlmi_cmd_fmapi_get_pid_access_vectors,
	cxlmi_cmd_fmapi_get_pid_access_vectors_req,
	in->num_bytes = LAV_BYTES(p))
VAR_RET(cxlmi_cmd_fmapi_get_pid_access_vectors,
	cxlmi_cmd_fmapi_get_pid_access_vectors_req,
	sizeof(struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp) +
	LAV_ROOM(in->num_bytes))
VAR_CALL(cxlmi_cmd_fmapi_get_pid_access_vectors)

/* 5900h: as 5800h */
VAR_IN(cxlmi_cmd_fmapi_identify_vcs_gae,
       sizeof(struct cxlmi_cmd_fmapi_identify_vcs_gae_req))
VAR_FIX(cxlmi_cmd_fmapi_identify_vcs_gae,
	cxlmi_cmd_fmapi_identify_vcs_gae_req, in->num_vppbs = p[0])
VAR_RET(cxlmi_cmd_fmapi_identify_vcs_gae,
	cxlmi_cmd_fmapi_identify_vcs_gae_req,
	sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) +
	in->num_vppbs * ELEM(cxlmi_cmd_fmapi_identify_gae_rsp, vppb_list))
VAR_CALL(cxlmi_cmd_fmapi_identify_vcs_gae)

/* 5901h: as 5802h */
VAR_IN(cxlmi_cmd_fmapi_get_vcs_pid_access_vectors,
       sizeof(struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req))
VAR_FIX(cxlmi_cmd_fmapi_get_vcs_pid_access_vectors,
	cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req,
	in->num_bytes = LAV_BYTES(p))
VAR_RET(cxlmi_cmd_fmapi_get_vcs_pid_access_vectors,
	cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req,
	sizeof(struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp) +
	LAV_ROOM(in->num_bytes))
VAR_CALL(cxlmi_cmd_fmapi_get_vcs_pid_access_vectors)

/* 5805h, 5807h: a count of entries */
COUNTED(cxlmi_cmd_fmapi_get_fast_segment_entries,
	cxlmi_cmd_fmapi_get_fast_segment_entries_req,
	cxlmi_cmd_fmapi_get_fast_segment_entries_rsp, seg_count, segment_list)
COUNTED(cxlmi_cmd_fmapi_get_idt_dpid_entries,
	cxlmi_cmd_fmapi_get_idt_dpid_entries_req,
	cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp, idt_entry_count, idt_dpid)

/* 5806h, 5808h: a count (up to 256) of entries in, nothing out */
#define GAE_SET_ENTRIES(p)	(FZ_P16(p, 0) % 257)
VAR_IN(cxlmi_cmd_fmapi_set_fast_segment_entries,
       sizeof(struct cxlmi_cmd_fmapi_set_fast_segment_entries_req) +
       GAE_SET_ENTRIES(p) *
       ELEM(cxlmi_cmd_fmapi_set_fast_segment_entries_req, segment_list))
VAR_FIX(cxlmi_cmd_fmapi_set_fast_segment_entries,
	cxlmi_cmd_fmapi_set_fast_segment_entries_req,
	in->seg_count = GAE_SET_ENTRIES(p))
static int call_cxlmi_cmd_fmapi_set_fast_segment_entries(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	(void)ret; (void)p;
	return cxlmi_cmd_fmapi_set_fast_segment_entries(ep, ti, in);
}

VAR_IN(cxlmi_cmd_fmapi_set_idt_dpid_entries,
       sizeof(struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req) +
       GAE_SET_ENTRIES(p) *
       ELEM(cxlmi_cmd_fmapi_set_idt_dpid_entries_req, idt_dpid))
VAR_FIX(cxlmi_cmd_fmapi_set_idt_dpid_entries,
	cxlmi_cmd_fmapi_set_idt_dpid_entries_req,
	in->idt_entry_count = GAE_SET_ENTRIES(p))
static int call_cxlmi_cmd_fmapi_set_idt_dpid_entries(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	(void)ret; (void)p;
	return cxlmi_cmd_fmapi_set_idt_dpid_entries(ep, ti, in);
}

/* 0104h, through the Event Notification API */
static size_t ret_notify_get_enabled(const void *in, const uint8_t *p)
{
	(void)in; (void)p;
	return sizeof(uint16_t);
}
static int call_notify_get_enabled(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti, void *in,
				   void *ret, const uint8_t *p)
{
	(void)ti; (void)in; (void)p;
	return cxlmi_notify_get_enabled(ep, ret);
}

/*
 * C000h-FFFFh: in_size bytes in; *ret_size bytes of room out, of which
 * ret_min at least are wanted. ret is NULL when there is no room.
 */
#define VS_IN(p)	(FZ_P8(p, 2) % 65)
#define VS_ROOM(p)	(FZ_P16(p, 3) % 0x401)
static size_t in_vendor_specific(const uint8_t *p)
{
	return VS_IN(p);
}
static size_t ret_vendor_specific(const void *in, const uint8_t *p)
{
	(void)in;
	return VS_ROOM(p);
}
static int call_vendor_specific(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti, void *in,
				void *ret, const uint8_t *p)
{
	size_t room = VS_ROOM(p), ret_min, size = room;
	uint16_t opcode = 0xc000 | (FZ_P16(p, 0) & 0x3fff);
	int rc;

	ret_min = room ? FZ_P16(p, 5) % (room + 1) : 0;
	rc = cxlmi_cmd_vendor_specific(ep, ti, opcode, VS_IN(p) ? in : NULL,
				       VS_IN(p), room ? ret : NULL, ret_min,
				       room ? &size : NULL);
	/* the output payload it says it returned fits where it went */
	if (!rc && room && (size > room || size < ret_min))
		abort();
	return rc;
}

const struct fz_cmd fz_cmds[] = {
	FZ_OUT_LIST(ENT_OUT)
	FZ_INOUT_LIST(ENT_INOUT)
	FZ_IN_LIST(ENT_IN)
	FZ_NONE_LIST(ENT_NONE)

	VAR(0x0100, cxlmi_cmd_get_event_records),
	{ 0x0400, "cxlmi_cmd_get_supported_logs", NULL, NULL,
	  ret_get_supported_logs, call_get_supported_logs, NULL },
	VAR(0x0401, cxlmi_cmd_get_log),
	VAR(0x0401, cxlmi_cmd_get_log_cel),
	VAR(0x0405, cxlmi_cmd_get_supported_logs_sublist),
	VAR(0x0500, cxlmi_cmd_get_supported_features),
	VAR(0x0501, cxlmi_cmd_get_feature),
	VAR(0x0702, cxlmi_cmd_read_cdat),
	VAR(0x4102, cxlmi_cmd_memdev_get_lsa),
	VAR(0x4300, cxlmi_cmd_memdev_get_poison_list),
	{ 0x4305, "cxlmi_cmd_memdev_get_scan_media_results", NULL, NULL,
	  ret_get_scan_media_results, call_get_scan_media_results, NULL },
	VAR(0x4402, cxlmi_cmd_memdev_media_operations_discovery),
	{ 0x4601, "cxlmi_cmd_memdev_security_receive", in_security_receive,
	  NULL, ret_security_receive, call_security_receive, NULL },
	VAR(0x4801, cxlmi_cmd_memdev_get_dc_extent_list),
	VAR(0x4902, cxlmi_cmd_memdev_get_gfd_dc_region_config),
	VAR(0x4904, cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists),
	VAR(0x4905, cxlmi_cmd_memdev_get_gfd_dmp_config),
	{ 0x4906, "cxlmi_cmd_memdev_set_gfd_dmp_config",
	  in_cxlmi_cmd_memdev_set_gfd_dmp_config,
	  fix_cxlmi_cmd_memdev_set_gfd_dmp_config, NULL,
	  call_cxlmi_cmd_memdev_set_gfd_dmp_config, NULL },
	VAR(0x4907, cxlmi_cmd_memdev_gfd_dc_add),
	VAR(0x4908, cxlmi_cmd_memdev_gfd_dc_release),
	VAR(0x490b, cxlmi_cmd_memdev_gfd_dc_list_tags),
	VAR(0x490c, cxlmi_cmd_memdev_get_gfd_sat_entry),
	{ 0x490d, "cxlmi_cmd_memdev_set_gfd_sat_entry",
	  in_cxlmi_cmd_memdev_set_gfd_sat_entry,
	  fix_cxlmi_cmd_memdev_set_gfd_sat_entry, NULL,
	  call_cxlmi_cmd_memdev_set_gfd_sat_entry, NULL },
	VAR(0x4911, cxlmi_cmd_memdev_get_gfd_qos_bw_limit),
	VAR(0x4912, cxlmi_cmd_memdev_set_gfd_qos_bw_limit),
	VAR(0x4913, cxlmi_cmd_memdev_get_gdt_config),
	{ 0x4914, "cxlmi_cmd_memdev_set_gdt_config",
	  in_cxlmi_cmd_memdev_set_gdt_config,
	  fix_cxlmi_cmd_memdev_set_gdt_config, NULL,
	  call_cxlmi_cmd_memdev_set_gdt_config, NULL },
	VAR(0x5101, cxlmi_cmd_fmapi_get_phys_port_state),
	{ 0x5200, "cxlmi_cmd_fmapi_get_vcs_info",
	  in_cxlmi_cmd_fmapi_get_vcs_info, fix_cxlmi_cmd_fmapi_get_vcs_info,
	  ret_cxlmi_cmd_fmapi_get_vcs_info, call_cxlmi_cmd_fmapi_get_vcs_info,
	  check_vcs_info },
	VAR(0x5302, cxlmi_cmd_fmapi_send_ld_cxlio_mem_request),
	VAR(0x5401, cxlmi_cmd_fmapi_get_ld_allocations),
	VAR(0x5402, cxlmi_cmd_fmapi_set_ld_allocations),
	VAR(0x5406, cxlmi_cmd_fmapi_get_qos_allocated_bw),
	VAR(0x5407, cxlmi_cmd_fmapi_set_qos_allocated_bw),
	VAR(0x5408, cxlmi_cmd_fmapi_get_qos_bw_limit),
	VAR(0x5409, cxlmi_cmd_fmapi_set_qos_bw_limit),
	VAR(0x5500, cxlmi_cmd_fmapi_get_multiheaded_info),
	VAR(0x5501, cxlmi_cmd_fmapi_get_head_info),
	VAR(0x5603, cxlmi_cmd_fmapi_get_dc_region_extent_lists),
	VAR(0x5608, cxlmi_cmd_fmapi_dc_list_tags),
	VAR(0x5701, cxlmi_cmd_fmapi_fabric_crawl_out),
	VAR(0x5702, cxlmi_cmd_fmapi_get_pbr_link_partner_info),
	VAR(0x5703, cxlmi_cmd_fmapi_get_pid_target_list),
	VAR(0x5707, cxlmi_cmd_fmapi_get_table_descriptors),
	VAR(0x5708, cxlmi_cmd_fmapi_get_drt),
	VAR(0x570a, cxlmi_cmd_fmapi_get_rgt),
	VAR(0x570e, cxlmi_cmd_fmapi_get_ldst_segment_entries),
	VAR(0x5710, cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries),
	VAR(0x5712, cxlmi_cmd_fmapi_get_cid_rerouter_entries),
	VAR(0x5714, cxlmi_cmd_fmapi_get_ldst_access_vector),
	VAR(0x5715, cxlmi_cmd_fmapi_get_vcs_ldst_access_vector),
	VAR(0x5800, cxlmi_cmd_fmapi_identify_gae),
	VAR(0x5801, cxlmi_cmd_fmapi_get_pid_interrupt_vector),
	VAR(0x5802, cxlmi_cmd_fmapi_get_pid_access_vectors),
	VAR(0x5805, cxlmi_cmd_fmapi_get_fast_segment_entries),
	{ 0x5806, "cxlmi_cmd_fmapi_set_fast_segment_entries",
	  in_cxlmi_cmd_fmapi_set_fast_segment_entries,
	  fix_cxlmi_cmd_fmapi_set_fast_segment_entries, NULL,
	  call_cxlmi_cmd_fmapi_set_fast_segment_entries, NULL },
	VAR(0x5807, cxlmi_cmd_fmapi_get_idt_dpid_entries),
	{ 0x5808, "cxlmi_cmd_fmapi_set_idt_dpid_entries",
	  in_cxlmi_cmd_fmapi_set_idt_dpid_entries,
	  fix_cxlmi_cmd_fmapi_set_idt_dpid_entries, NULL,
	  call_cxlmi_cmd_fmapi_set_idt_dpid_entries, NULL },
	VAR(0x5900, cxlmi_cmd_fmapi_identify_vcs_gae),
	VAR(0x5901, cxlmi_cmd_fmapi_get_vcs_pid_access_vectors),
	{ 0x0104, "cxlmi_notify_get_enabled", NULL, NULL,
	  ret_notify_get_enabled, call_notify_get_enabled, NULL },
	{ 0xc000, "cxlmi_cmd_vendor_specific", in_vendor_specific, NULL,
	  ret_vendor_specific, call_vendor_specific, NULL },
};

const size_t fz_ncmds = sizeof(fz_cmds) / sizeof(fz_cmds[0]);

volatile uint8_t fz_sink;

static FILE *fz_log;

struct cxlmi_ctx *fz_new_ctx(void)
{
	struct cxlmi_ctx *ctx;

	fz_log = fopen("/dev/null", "w");
	ctx = cxlmi_new_ctx(fz_log ? fz_log : stderr, LOG_DEBUG);
	if (!ctx)
		abort();
	return ctx;
}

void fz_free_ctx(struct cxlmi_ctx *ctx)
{
	cxlmi_free_ctx(ctx);
	if (fz_log)
		fclose(fz_log);
	fz_log = NULL;
}

void fz_copy(struct fz *f, void *buf, size_t len)
{
	size_t n = len < f->n ? len : f->n;

	if (n)
		memcpy(buf, f->p, n);
	if (len > n)
		memset((uint8_t *)buf + n, 0, len - n);
	f->p += n;
	f->n -= n;
}

static const struct fz_cmd *fz_select(uint16_t opcode, uint8_t variant)
{
	size_t i, n = 0;

	for (i = 0; i < fz_ncmds; i++)
		if (fz_cmds[i].opcode == opcode)
			n++;
	if (!n)
		return &fz_cmds[opcode % fz_ncmds];
	variant %= n;
	for (i = 0; i < fz_ncmds; i++)
		if (fz_cmds[i].opcode == opcode && !variant--)
			return &fz_cmds[i];
	return NULL;	/* not reached */
}

bool fz_call_prepare(struct fz *f, struct fz_call *c)
{
	uint16_t opcode = fz_u16(f);
	uint8_t variant = fz_u8(f);

	*c = (struct fz_call){ .cmd = fz_select(opcode, variant) };
	fz_copy(f, c->p, sizeof(c->p));

	c->in_size = c->cmd->in_size ? c->cmd->in_size(c->p) : 0;
	if (c->in_size) {
		c->in = malloc(c->in_size);
		if (!c->in)
			return false;
		fz_copy(f, c->in, c->in_size);
		if (c->cmd->fix_in)
			c->cmd->fix_in(c->in, c->p);
	}

	c->ret_size = c->cmd->ret_size ? c->cmd->ret_size(c->in, c->p) : 0;
	if (c->cmd->ret_size) {
		/* malloc(0) too: a buffer of no room, which ASan checks */
		c->ret = malloc(c->ret_size);
		if (!c->ret && c->ret_size)
			return false;
		if (c->ret_size)
			memset(c->ret, 0xbe, c->ret_size);
	}
	return true;
}

int fz_rc(int rc)
{
	if (rc < -4095 || rc > 0xffff)
		abort();
	return rc;
}

int fz_call_run(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		struct fz_call *c)
{
	int rc = fz_rc(c->cmd->call(ep, ti, c->in, c->ret, c->p));

	if (!rc && c->cmd->check)
		c->cmd->check(c->in, c->ret, c->p);
	return rc;
}

void fz_call_free(struct fz_call *c)
{
	free(c->in);
	free(c->ret);
	*c = (struct fz_call){ 0 };
}
