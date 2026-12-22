// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */
#ifndef LIBCXLMI_API_TYPES_H
#define LIBCXLMI_API_TYPES_H

#include <stdint.h>
#include <stdbool.h>

/* CXL r4.0 Figure 7-19 and Table 7-16: CCI Message Format */
struct cxlmi_cci_msg {
	uint8_t category;
	uint8_t tag;
	uint8_t rsv1;
	uint8_t command;
	uint8_t command_set;
	uint8_t pl_length[3]; /* 21 bit little endian, BO bit at bit 23 */
	uint16_t return_code;
	uint16_t vendor_ext_status;
	uint8_t payload[];
} __attribute__ ((packed));

/* CXL r4.0 Section 8.2.10.1.1: Identify (Opcode 0001h) */
struct cxlmi_cmd_identify_rsp {
	uint16_t vendor_id;
	uint16_t device_id;
	uint16_t subsys_vendor_id;
	uint16_t subsys_id;
	uint64_t serial_num;
	uint8_t max_msg_size;
	uint8_t component_type;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.1.2: Background Operation Status (Opcode 0002h) */
struct cxlmi_cmd_bg_op_status_rsp {
	uint8_t status;
	uint8_t rsvd;
	uint16_t opcode;
	uint16_t returncode;
	uint16_t vendor_ext_status;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.1.3: Get Response Message Limit (Opcode 0003h) */
struct cxlmi_cmd_get_response_msg_limit_rsp {
	uint8_t limit;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.1.4: Set Response Message Limit (Opcode 0004h) */
struct cxlmi_cmd_set_response_msg_limit_req {
	uint8_t limit;
} __attribute__((packed));

struct cxlmi_cmd_set_response_msg_limit_rsp {
	uint8_t limit;
} __attribute__((packed));

/*
 * Common Event Record Format
 * CXL r4.0 Section 8.2.10.2.1: Event Records; Table 8-221
 *
 * Get Event Records (0100h) returns handle, related_handle, timestamp and
 * ld_id in CPU byte order, and the bytes of flags as the device sent
 * them. data, the Event Record Data at 30h, whose "Format depends on the
 * Event Record Identifier", is returned as the device sent it too: its
 * multi-byte fields are little-endian, as the table of the record uuid
 * names lays them out.
 */
struct cxlmi_event_record {
	uint8_t uuid[0x10];
	uint8_t length;
	uint8_t flags[3];
	uint16_t handle;
	uint16_t related_handle;
	uint64_t timestamp;
	uint8_t maint_op_class;
	uint8_t maint_op_subclass;
	uint16_t ld_id;
	uint8_t head_id;
	uint8_t reserved[0xb];
	uint8_t data[0x50];
} __attribute__((packed));

/*
 * Event Record Identifiers (the uuid of struct cxlmi_event_record) that
 * CXL r4.0 defines: Table 8-221 lists them, and each record's table sets
 * it. Each is an initializer for a uint8_t[16], in the byte order of the
 * payload, which is that of the UUID as written:
 *
 *	static const uint8_t dram[16] = CXLMI_EVENT_UUID_DRAM;
 *
 * Vendor Specific Event Records (Table 8-228) use a UUID of their own.
 * cxlmi_event_record_uuid_to_type() tells them apart.
 */

/*
 * General Media Event Record, Table 8-224:
 * fbcd0a77-c260-417f-85a9-088b1621eba6
 */
#define CXLMI_EVENT_UUID_GENERAL_MEDIA \
	{ 0xfb, 0xcd, 0x0a, 0x77, 0xc2, 0x60, 0x41, 0x7f, \
	  0x85, 0xa9, 0x08, 0x8b, 0x16, 0x21, 0xeb, 0xa6 }

/*
 * DRAM Event Record, Table 8-225:
 * 601dcbb3-9c06-4eab-b8af-4e9bfb5c9624
 */
#define CXLMI_EVENT_UUID_DRAM \
	{ 0x60, 0x1d, 0xcb, 0xb3, 0x9c, 0x06, 0x4e, 0xab, \
	  0xb8, 0xaf, 0x4e, 0x9b, 0xfb, 0x5c, 0x96, 0x24 }

/*
 * Memory Module Event Record, Table 8-226:
 * fe927475-dd59-4339-a586-79bab113b774
 */
#define CXLMI_EVENT_UUID_MEMORY_MODULE \
	{ 0xfe, 0x92, 0x74, 0x75, 0xdd, 0x59, 0x43, 0x39, \
	  0xa5, 0x86, 0x79, 0xba, 0xb1, 0x13, 0xb7, 0x74 }

/*
 * Memory Sparing Event Record, Table 8-227:
 * e71f3a40-2d29-4092-8a39-4d1c966c7c65
 */
#define CXLMI_EVENT_UUID_MEMORY_SPARING \
	{ 0xe7, 0x1f, 0x3a, 0x40, 0x2d, 0x29, 0x40, 0x92, \
	  0x8a, 0x39, 0x4d, 0x1c, 0x96, 0x6c, 0x7c, 0x65 }

/*
 * Physical Switch Event Record, Table 7-79:
 * 77cf9271-9c02-470b-9fe4-bc7b75f2da97
 */
#define CXLMI_EVENT_UUID_PHYSICAL_SWITCH \
	{ 0x77, 0xcf, 0x92, 0x71, 0x9c, 0x02, 0x47, 0x0b, \
	  0x9f, 0xe4, 0xbc, 0x7b, 0x75, 0xf2, 0xda, 0x97 }

/*
 * Virtual Switch Event Record, Table 7-80:
 * 40d26425-3396-4c4d-a5da-3d47263af425
 */
#define CXLMI_EVENT_UUID_VIRTUAL_SWITCH \
	{ 0x40, 0xd2, 0x64, 0x25, 0x33, 0x96, 0x4c, 0x4d, \
	  0xa5, 0xda, 0x3d, 0x47, 0x26, 0x3a, 0xf4, 0x25 }

/*
 * MLD Port Event Record, Table 7-81:
 * 8dc44363-0c96-4710-b7bf-04bb99534c3f
 */
#define CXLMI_EVENT_UUID_MLD_PORT \
	{ 0x8d, 0xc4, 0x43, 0x63, 0x0c, 0x96, 0x47, 0x10, \
	  0xb7, 0xbf, 0x04, 0xbb, 0x99, 0x53, 0x4c, 0x3f }

/*
 * Dynamic Capacity Event Record, Table 8-229:
 * ca95afa7-f183-4018-8c2f-95268e101a2a
 */
#define CXLMI_EVENT_UUID_DYNAMIC_CAPACITY \
	{ 0xca, 0x95, 0xaf, 0xa7, 0xf1, 0x83, 0x40, 0x18, \
	  0x8c, 0x2f, 0x95, 0x26, 0x8e, 0x10, 0x1a, 0x2a }

/* CXL r4.0 Section 8.2.10.2.2: Get Event Records (Opcode 0100h) */
struct cxlmi_cmd_get_event_records_req {
	uint8_t event_log;
} __attribute__((packed));

struct cxlmi_cmd_get_event_records_rsp {
	uint8_t flags;
	uint8_t reserved1;
	uint16_t overflow_err_count;
	uint64_t first_overflow_timestamp;
	uint64_t last_overflow_timestamp;
	uint16_t record_count;
	uint8_t reserved2[0xa];
	struct cxlmi_event_record records[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.2.3: Clear Event Records (Opcode 0101h) */
struct cxlmi_cmd_clear_event_records_req {
	uint8_t event_log;
	uint8_t clear_flags;
	uint8_t nr_recs;
	uint8_t reserved[3];
	uint16_t handles[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.2.4: Get Event Interrupt Policy (Opcode 0102h) */
struct cxlmi_cmd_get_event_interrupt_policy_rsp {
	uint8_t informational_settings;
	uint8_t warning_settings;
	uint8_t failure_settings;
	uint8_t fatal_settings;
	uint8_t dcd_settings;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.2.5: Set Event Interrupt Policy (Opcode 0103h) */
struct cxlmi_cmd_set_event_interrupt_policy_req {
	uint8_t informational_settings;
	uint8_t warning_settings;
	uint8_t failure_settings;
	uint8_t fatal_settings;
	uint8_t dcd_settings;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.2.6: Get MCTP Event Interrupt Policy (Opcode 0104h)
 * The bits of event_interrupt_settings: enum cxlmi_event_notify
 */
struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp {
	uint16_t event_interrupt_settings;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.2.7: Set MCTP Event Interrupt Policy (Opcode 0105h)
 * The bits of event_interrupt_settings: enum cxlmi_event_notify
 */
struct cxlmi_cmd_set_mctp_event_interrupt_policy_req {
	uint16_t event_interrupt_settings;
} __attribute__((packed));

/* the output payload, Table 8-236 too: the policy as set */
struct cxlmi_cmd_set_mctp_event_interrupt_policy_rsp {
	uint16_t event_interrupt_settings;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.2.8: Event Notification (Opcode 0106h) */
struct cxlmi_cmd_event_notification_req {
	uint16_t event;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.2.9: GFD Enhanced Event Notification (Opcode
 * 0107h), Table 8-238. events: enum cxlmi_event_notify (the layout of Table
 * 8-237); notification_type: enum cxlmi_gfd_notification_type (Table
 * 8-239); trigger: by type, Table 8-240; pbr_id and rpid: bits 11:0, a PID
 * being 12 bits (Table 3-10); mem_req_opcode: bits 3:0 (Table 3-35);
 * flags: CXLMI_GFD_NOTIFY_*, bits 5:1.
 */
struct cxlmi_cmd_gfd_enhanced_event_notification_req {
	uint16_t pbr_id;
	uint16_t events;
	uint8_t notification_type;
	uint8_t trigger;
	uint16_t rpid;
	uint64_t dpa;
	uint64_t hpa;
	uint16_t grp_id;
	uint8_t mem_req_opcode;
	uint8_t rsvd;
	uint16_t flags;
	uint16_t event_record_handle;
	uint64_t timestamp;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.2.10: GFD to GAE Enhanced Event Notification
 * (Opcode 0108h), Table 8-241. Also the 32-byte payload of a GAM VDM
 * (Section 3.1.11.6), which a GAE writes to each GAM Buffer entry (Section
 * 7.7.2.7), little-endian in host memory. notification_type: enum
 * cxlmi_gfd_notification_type; pbr_id and rpid: bits 11:0;
 * mem_req_opcode: bits 3:0; flags: CXLMI_GFD_NOTIFY_*, bits 3:1 and 5, bit
 * 1 hardwired to 1.
 */
struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req {
	uint16_t pbr_id;
	uint8_t notification_type;
	uint8_t mem_req_opcode;
	uint16_t flags;
	uint16_t rpid;
	uint64_t dpa;
	uint64_t hpa;
	uint64_t timestamp;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.2.11: Get GAM Buffer (Opcode 0109h), Table 8-242.
 * Valid (bit 0), Buffer Overflow (bit 1), GAM Buffer Address[51:5] and the
 * Head Index (bits 63:56): CXLMI_GAM_BUFFER_*. Bits 4:2 and 55:52 are
 * reserved.
 */
struct cxlmi_cmd_get_gam_buffer_rsp {
	uint64_t gam_buffer;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.2.12: Set GAM Buffer (Opcode 010Ah), Table 8-243.
 * Valid (bit 0), Clear Overflow (bit 1), GAM Buffer Address[51:5] and the
 * Tail Index (bits 63:56): CXLMI_GAM_BUFFER_*. Bits 4:2 and 55:52 are
 * reserved.
 */
struct cxlmi_cmd_set_gam_buffer_req {
	uint64_t gam_buffer;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.3.1: Get FW Info (Opcode 0200h) */
struct cxlmi_cmd_get_fw_info_rsp {
	uint8_t slots_supported;
	uint8_t slot_info;
	uint8_t caps;
	uint8_t rsvd[0xd];
	char fw_rev1[0x10];
	char fw_rev2[0x10];
	char fw_rev3[0x10];
	char fw_rev4[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.3.2: Transfer FW (Opcode 0201h) */
struct cxlmi_cmd_transfer_fw_req {
	uint8_t action;
	uint8_t slot;
	uint8_t rsvd1[2];
	uint32_t offset;
	uint8_t rsvd2[0x78];
	uint8_t data[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.3.3: Activate FW (Opcode 0202h) */
struct cxlmi_cmd_activate_fw_req {
	uint8_t action;
	uint8_t slot;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.4.1: Get Timestamp (Opcode 0300h) */
struct cxlmi_cmd_get_timestamp_rsp {
	uint64_t timestamp;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.4.2: Set Timestamp (Opcode 0301h) */
struct cxlmi_cmd_set_timestamp_req {
	uint64_t timestamp;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.5.1: Get Supported Logs (Opcode 0400h) */
struct cxlmi_supported_log_entry {
	uint8_t uuid[0x10];
	uint32_t log_size;
} __attribute__((packed));

/*
 * Log Identifiers (the uuid of struct cxlmi_supported_log_entry and of
 * the log commands) that CXL r4.0 Table 8-250 defines, as initializers
 * for a uint8_t[16] in the byte order of the payload, that of the UUID
 * as written. cxlmi_log_uuid_tostr() names them.
 */

/*
 * Command Effects Log (CEL), Section 8.2.10.5.2.1:
 * 0da9c0b5-bf41-4b78-8f79-96b1623b3f17
 */
#define CXLMI_LOG_UUID_CEL \
	{ 0x0d, 0xa9, 0xc0, 0xb5, 0xbf, 0x41, 0x4b, 0x78, \
	  0x8f, 0x79, 0x96, 0xb1, 0x62, 0x3b, 0x3f, 0x17 }

/*
 * Vendor Debug Log, Section 8.2.10.5.2.2:
 * 5e1819d9-11a9-400c-811f-d60719403d86
 */
#define CXLMI_LOG_UUID_VENDOR_DEBUG \
	{ 0x5e, 0x18, 0x19, 0xd9, 0x11, 0xa9, 0x40, 0x0c, \
	  0x81, 0x1f, 0xd6, 0x07, 0x19, 0x40, 0x3d, 0x86 }

/*
 * Component State Dump Log, Section 8.2.10.5.2.3:
 * b3fab4cf-01b6-4332-943e-5e9962f23567
 */
#define CXLMI_LOG_UUID_COMPONENT_STATE_DUMP \
	{ 0xb3, 0xfa, 0xb4, 0xcf, 0x01, 0xb6, 0x43, 0x32, \
	  0x94, 0x3e, 0x5e, 0x99, 0x62, 0xf2, 0x35, 0x67 }

/*
 * DDR5 Error Check Scrub (ECS) Log, Section 8.2.10.5.2.4:
 * f1720d60-a7a9-4306-a003-11948f9e077c
 */
#define CXLMI_LOG_UUID_DDR5_ECS \
	{ 0xf1, 0x72, 0x0d, 0x60, 0xa7, 0xa9, 0x43, 0x06, \
	  0xa0, 0x03, 0x11, 0x94, 0x8f, 0x9e, 0x07, 0x7c }

/*
 * Media Test Capability Log, Section 8.2.10.5.2.5:
 * e6dfa32c-d13e-4a5c-8ca8-99bebbf731a4
 */
#define CXLMI_LOG_UUID_MEDIA_TEST_CAPABILITY \
	{ 0xe6, 0xdf, 0xa3, 0x2c, 0xd1, 0x3e, 0x4a, 0x5c, \
	  0x8c, 0xa8, 0x99, 0xbe, 0xbb, 0xf7, 0x31, 0xa4 }

/*
 * Media Test Results Short Log, Section 8.2.10.5.2.6:
 * 2c255522-8ce4-11ec-b909-0242ac120002
 */
#define CXLMI_LOG_UUID_MEDIA_TEST_RESULTS_SHORT \
	{ 0x2c, 0x25, 0x55, 0x22, 0x8c, 0xe4, 0x11, 0xec, \
	  0xb9, 0x09, 0x02, 0x42, 0xac, 0x12, 0x00, 0x02 }

/*
 * Media Test Results Long Log, Section 8.2.10.5.2.6:
 * c1fe0b3e-7a00-448e-a24e-a6aabbfe587a
 */
#define CXLMI_LOG_UUID_MEDIA_TEST_RESULTS_LONG \
	{ 0xc1, 0xfe, 0x0b, 0x3e, 0x7a, 0x00, 0x44, 0x8e, \
	  0xa2, 0x4e, 0xa6, 0xaa, 0xbb, 0xfe, 0x58, 0x7a }

struct cxlmi_cmd_get_supported_logs_rsp {
	uint16_t num_supported_log_entries;
	uint8_t reserved[6];
	struct cxlmi_supported_log_entry entries[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.5.2: Get Log (Opcode 0401h) */
struct cxlmi_cmd_get_log_req {
	uint8_t uuid[0x10];
	uint32_t offset;
	uint32_t length;
} __attribute__((packed));

struct cxlmi_cmd_get_log_rsp {
	uint16_t opcode;
	uint16_t command_effect;
} __attribute__((packed));

struct cxlmi_cmd_get_log_cel_rsp {
	uint16_t opcode;
	uint16_t command_effect;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.5.3: Get Log Capabilities (Opcode 0402h) */
struct cxlmi_cmd_get_log_capabilities_req {
	uint8_t uuid[0x10];
} __attribute__((packed));

struct cxlmi_cmd_get_log_capabilities_rsp {
	uint32_t parameter_flags;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.5.4: Clear Log (Opcode 0403h) */
struct cxlmi_cmd_clear_log_req {
	uint8_t uuid[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.5.5: Populate Log (Opcode 0404h) */
struct cxlmi_cmd_populate_log_req {
	uint8_t uuid[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.5.6: Get Supported Logs Sub-List (Opcode 0405h) */
struct cxlmi_cmd_get_supported_logs_sublist_req {
	uint8_t max_supported_log_entries;
	uint8_t start_log_entry_index;
} __attribute__((packed));

struct cxlmi_cmd_get_supported_logs_sublist_rsp {
	uint8_t num_supported_log_entries;
	uint8_t rsvd1;
	uint16_t total_num_supported_log_entries;
	uint8_t start_log_entry_index;
	uint8_t rsvd2[0x3];
	struct cxlmi_supported_log_entry entries[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.6.1 Get Supported Features (Opcode 0500h) */
struct cxlmi_cmd_get_supported_features_req {
	uint32_t count;
	uint16_t starting_feature_index;
	uint8_t rsvd[2];
} __attribute__((packed));

struct cxlmi_cmd_get_supported_features_rsp {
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
	} __attribute__((packed)) supported_feature_entries[];
} __attribute__((packed));

/*
 * Feature Identifiers (the feature_id of Get Supported Features, Get
 * Feature and Set Feature) that CXL r4.0 defines, as initializers for a
 * uint8_t[16] in the byte order of the payload, that of the UUID as
 * written. The maintenance features are those of Table 8-292; Device
 * Built-in Test has none. cxlmi_feature_uuid_tostr() names them. Set
 * Feature's all-Fs identifier (Table 8-280) stands for the Feature whose
 * data is being transferred, and names none.
 */

/*
 * Metabits Storage Feature, Table 8-281:
 * 3568da82-e69c-4518-95a2-446fe34ea865
 */
#define CXLMI_FEATURE_UUID_METABITS_STORAGE \
	{ 0x35, 0x68, 0xda, 0x82, 0xe6, 0x9c, 0x45, 0x18, \
	  0x95, 0xa2, 0x44, 0x6f, 0xe3, 0x4e, 0xa8, 0x65 }

/*
 * sPPR Feature, Tables 8-292 and 8-294:
 * 892ba475-fad8-474e-9d3e-692c917568bb
 */
#define CXLMI_FEATURE_UUID_SPPR \
	{ 0x89, 0x2b, 0xa4, 0x75, 0xfa, 0xd8, 0x47, 0x4e, \
	  0x9d, 0x3e, 0x69, 0x2c, 0x91, 0x75, 0x68, 0xbb }

/*
 * hPPR Feature, Tables 8-292 and 8-297:
 * 80ea4521-786f-4127-afb1-ec7459fb0e24
 */
#define CXLMI_FEATURE_UUID_HPPR \
	{ 0x80, 0xea, 0x45, 0x21, 0x78, 0x6f, 0x41, 0x27, \
	  0xaf, 0xb1, 0xec, 0x74, 0x59, 0xfb, 0x0e, 0x24 }

/*
 * Cacheline Memory Sparing Feature, Tables 8-292 and 8-300:
 * 96c33386-91dd-44c7-9ecb-fdaf6503bac4
 */
#define CXLMI_FEATURE_UUID_CACHELINE_SPARING \
	{ 0x96, 0xc3, 0x33, 0x86, 0x91, 0xdd, 0x44, 0xc7, \
	  0x9e, 0xcb, 0xfd, 0xaf, 0x65, 0x03, 0xba, 0xc4 }

/*
 * Row Memory Sparing Feature, Tables 8-292 and 8-300:
 * 450ebf67-b135-4f97-a498-c2d57f279bed
 */
#define CXLMI_FEATURE_UUID_ROW_SPARING \
	{ 0x45, 0x0e, 0xbf, 0x67, 0xb1, 0x35, 0x4f, 0x97, \
	  0xa4, 0x98, 0xc2, 0xd5, 0x7f, 0x27, 0x9b, 0xed }

/*
 * Bank Memory Sparing Feature, Tables 8-292 and 8-300:
 * 78b79636-90ac-4b64-a4ef-faac5d18a863
 */
#define CXLMI_FEATURE_UUID_BANK_SPARING \
	{ 0x78, 0xb7, 0x96, 0x36, 0x90, 0xac, 0x4b, 0x64, \
	  0xa4, 0xef, 0xfa, 0xac, 0x5d, 0x18, 0xa8, 0x63 }

/*
 * Rank Memory Sparing Feature, Tables 8-292 and 8-300:
 * 34dbaff5-0552-4281-8f76-da0b5e7a76a7
 */
#define CXLMI_FEATURE_UUID_RANK_SPARING \
	{ 0x34, 0xdb, 0xaf, 0xf5, 0x05, 0x52, 0x42, 0x81, \
	  0x8f, 0x76, 0xda, 0x0b, 0x5e, 0x7a, 0x76, 0xa7 }

/*
 * Device Patrol Scrub Control Feature, Table 8-388:
 * 96dad7d6-fde8-482b-a733-75774e06db8a
 */
#define CXLMI_FEATURE_UUID_PATROL_SCRUB \
	{ 0x96, 0xda, 0xd7, 0xd6, 0xfd, 0xe8, 0x48, 0x2b, \
	  0xa7, 0x33, 0x75, 0x77, 0x4e, 0x06, 0xdb, 0x8a }

/*
 * DDR5 ECS Control Feature, Table 8-391:
 * e5b13f22-2328-4a14-b8ba-b9691e893386
 */
#define CXLMI_FEATURE_UUID_DDR5_ECS \
	{ 0xe5, 0xb1, 0x3f, 0x22, 0x23, 0x28, 0x4a, 0x14, \
	  0xb8, 0xba, 0xb9, 0x69, 0x1e, 0x89, 0x33, 0x86 }

/*
 * Advanced Programmable Corrected Volatile Memory Error Threshold Feature,
 * Table 8-394:
 * 1478ad9d-ce00-4733-9db8-f392a4c2d0cc
 */
#define CXLMI_FEATURE_UUID_CVME_THRESHOLD \
	{ 0x14, 0x78, 0xad, 0x9d, 0xce, 0x00, 0x47, 0x33, \
	  0x9d, 0xb8, 0xf3, 0x92, 0xa4, 0xc2, 0xd0, 0xcc }

/* CXL r4.0 Section 8.2.10.6.2: Get Feature (Opcode 0501h) */
struct cxlmi_cmd_get_feature_req {
	uint8_t feature_id[0x10];
	uint16_t offset;
	uint16_t count;
	uint8_t selection;
} __attribute__((packed));

/*
 * The most feature data one Get Feature returns: a limit of the library,
 * not of the spec. Read larger features in parts, with Offset.
 *
 * The output payload is the Feature Data alone (CXL r4.0 Table 8-279), so
 * this is not it byte for byte: num_bytes is the number of bytes of
 * Feature Data returned, which the CCI message's payload length gives.
 */
#define CXLMI_MAX_FEATURE_DATA_SIZE (1 << 11)
struct cxlmi_cmd_get_feature_rsp {
	uint16_t num_bytes;
	uint8_t feature_data[CXLMI_MAX_FEATURE_DATA_SIZE];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.6.3 Set Feature (Opcode 0502h) */
struct cxlmi_cmd_set_feature_req {
	uint8_t feature_id[0x10];
	uint32_t set_feature_flags;
	uint16_t offset;
	uint8_t version;
	uint8_t rsvd[9];
	uint8_t feature_data[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.7.1: Perform Maintenance (Opcode 0600h) */
struct cxlmi_cmd_perform_maintenance_req {
	uint8_t maint_op_class;
	uint8_t maint_op_subclass;
	uint8_t params[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.8.1: Identify PBR Component (Opcode 0700h) */
struct cxlmi_cmd_identify_pbr_component_rsp {
	uint16_t pid;
	uint16_t primary_fm_pid;
	uint8_t primary_fm_uuid[0x10];
	uint16_t secondary_fm_pid;
	uint8_t secondary_fm_uuid[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.8.2: Claim Ownership (Opcode 0701h) */
struct cxlmi_cmd_claim_ownership_req {
	uint8_t operation;
	uint16_t fm_pid;
	uint8_t uuid[0x10];
	uint16_t assigned_pid;
} __attribute__((packed));

struct cxlmi_cmd_claim_ownership_rsp {
	uint16_t primary_fm_pid;
	uint8_t primary_fm_uuid[0x10];
	uint16_t secondary_fm_pid;
	uint8_t secondary_fm_uuid[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.8.3: Read CDAT (Opcode 0702h) */
struct cxlmi_cmd_read_cdat_req {
	uint16_t target_pid;
	uint8_t rsvd[2];
	uint64_t start_byte;
	uint64_t num_bytes;
} __attribute__((packed));

struct cxlmi_cmd_read_cdat_rsp {
	uint64_t total_cdat_size;
	uint64_t num_bytes;
	uint8_t cdat_data[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.1.1: Identify Memory Device (Opcode 4000h),
 * Table 8-309, in CPU order. poison_list_max_mer is the 3-byte Poison
 * List Maximum Media Error Records at 3Ch, so this is not the output
 * payload byte for byte.
 */
struct cxlmi_cmd_memdev_identify_rsp {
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
	uint32_t poison_list_max_mer;
	uint16_t inject_poison_limit;
	uint8_t poison_caps;
	uint8_t qos_telemetry_caps;
	uint16_t dc_event_log_size;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.2.1: Get Partition Info (Opcode 4100h) */
struct cxlmi_cmd_memdev_get_partition_info_rsp {
	uint64_t active_vmem;
	uint64_t active_pmem;
	uint64_t next_vmem;
	uint64_t next_pmem;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.2.2: Set Partition Info (Opcode 4101h) */
struct cxlmi_cmd_memdev_set_partition_info_req {
	uint64_t volatile_capacity;
	uint8_t flags;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.2.3: Get LSA (Opcode 4102h) */
struct cxlmi_cmd_memdev_get_lsa_req {
	uint32_t offset;
	uint32_t length;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.2.4: Set LSA (Opcode 4103h) */
struct cxlmi_cmd_memdev_set_lsa_req {
	uint32_t offset;
	uint32_t rsvd;
	uint8_t data[];
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-315: Device Temperature is in degrees Celsius, as a 2's
 * complement value, and "Returns 7FFFh if not implemented".
 */
#define CXLMI_DEVICE_TEMPERATURE_NOT_IMPLEMENTED 0x7FFF

/* CXL r4.0 Section 8.2.10.9.3.1: Get Health Info (Opcode 4200h) */
struct cxlmi_cmd_memdev_get_health_info_rsp {
	uint8_t health_status;
	uint8_t media_status;
	uint8_t additional_status;
	uint8_t life_used;
	int16_t device_temperature;
	uint32_t dirty_shutdown_count;
	uint32_t corrected_volatile_error_count;
	uint32_t corrected_persistent_error_count;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.3.2: Get Alert Configuration (Opcode 4201h)
 * The temperature thresholds are in degrees Celsius, as 2's complement
 * values (CXL r4.0 Table 8-316).
 */
struct cxlmi_cmd_memdev_get_alert_config_rsp {
	uint8_t valid_alerts;
	uint8_t programmable_alerts;
	uint8_t life_used_critical_alert_threshold;
	uint8_t life_used_programmable_warning_threshold;
	int16_t device_over_temperature_critical_alert_threshold;
	int16_t device_under_temperature_critical_alert_threshold;
	int16_t device_over_temperature_programmable_warning_threshold;
	int16_t device_under_temperature_programmable_warning_threshold;
	uint16_t corrected_volatile_mem_error_programmable_warning_threshold;
	uint16_t corrected_persistent_mem_error_programmable_warning_threshold;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.3.3: Set Alert Configuration (Opcode 4202h)
 * The temperature thresholds (CXL r4.0 Table 8-317) are those Get Alert
 * Config reports: degrees Celsius, as 2's complement values (Table 8-316).
 */
struct cxlmi_cmd_memdev_set_alert_config_req {
	uint8_t valid_alert_actions;
	uint8_t enable_alert_actions;
	uint8_t life_used_programmable_warning_threshold;
	uint8_t rsvd1;
	int16_t device_over_temperature_programmable_warning_threshold;
	int16_t device_under_temperature_programmable_warning_threshold;
	uint16_t corrected_volatile_mem_error_programmable_warning_threshold;
	uint16_t corrected_persistent_mem_error_programmable_warning_threshold;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.3.4: Get Shutdown State (Opcode 4203h) */
struct cxlmi_cmd_memdev_get_shutdown_state_rsp {
	uint8_t state;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.3.5: Set Shutdown State (Opcode 4204h) */
struct cxlmi_cmd_memdev_set_shutdown_state_req {
	uint8_t state;
} __attribute__((packed));

/*
 * The Media and Poison Management commands, 4300h to 4305h (CXL r4.0
 * Tables 8-320 to 8-328), give a DPA in Bits[63:6] of a qword, "Bits[7:6]:
 * DPA[7:6] ... Bits[63:56]: DPA[63:56]", so 64-byte aligned, with flags or
 * Reserved bits in Bits[5:0]; and a length "in units of 64 bytes". libcxlmi
 * sends and returns both as they are on the wire, but for the reserved bits
 * of a qword it sends, which go out as 0: CXLMI_MEDIA_DPA_MASK takes the DPA
 * out of the qword, and a length of n is n * CXLMI_MEDIA_LEN_UNIT bytes.
 */
#define CXLMI_MEDIA_DPA_MASK	((uint64_t)~0x3fULL)
#define CXLMI_MEDIA_LEN_UNIT	64

/*
 * CXL r4.0 Section 8.2.10.9.4.1: Get Poison List (Opcode 4300h),
 * Table 8-320: Get Poison List Input Payload
 */
struct cxlmi_cmd_memdev_get_poison_list_req {
	uint64_t get_poison_list_phy_addr;     /* Bits[5:0] Poison List Flags, Bits[63:6] DPA */
	uint64_t get_poison_list_phy_addr_len; /* units of CXLMI_MEDIA_LEN_UNIT */
} __attribute__((packed));

/* Table 8-320, 00h Poison List Flags: "Bit[0]: Restart Request" */
#define CXLMI_POISON_LIST_RESTART_REQUEST	((uint64_t)1 << 0)

/*
 * CXL r4.0 Section 8.2.10.9.4.1, Table 8-322: Media Error Record, of
 * Get Poison List (4300h) and Get Scan Media Results (4305h)
 */
struct cxlmi_media_error_record {
	uint64_t media_error_address;	/* Bits[2:0] Error Source, Bits[63:6] DPA */
	uint32_t media_error_length;	/* units of CXLMI_MEDIA_LEN_UNIT, nonzero */
	uint8_t rsvd[4];
} __attribute__((packed));

/* Table 8-322, Media Error Address "Bits[2:0]: Error Source" */
#define CXLMI_MEDIA_ERROR_SOURCE_MASK		0x7
#define CXLMI_MEDIA_ERROR_SOURCE_UNKNOWN	0x0
#define CXLMI_MEDIA_ERROR_SOURCE_EXTERNAL	0x1
#define CXLMI_MEDIA_ERROR_SOURCE_INTERNAL	0x2
#define CXLMI_MEDIA_ERROR_SOURCE_INJECTED	0x3
#define CXLMI_MEDIA_ERROR_SOURCE_VENDOR		0x7

/* CXL r4.0 Table 8-321: Get Poison List Output Payload */
struct cxlmi_cmd_memdev_get_poison_list_rsp {
	uint8_t poison_list_flags;
	uint8_t rsv1;
	uint64_t overflow_timestamp;
	uint16_t media_error_record_count;
	uint8_t rsv2[0x14];
	struct cxlmi_media_error_record records[];
} __attribute__((packed));

/* Table 8-321, 00h Poison List Flags */
#define CXLMI_POISON_LIST_MORE_RECORDS			(1 << 0)
#define CXLMI_POISON_LIST_OVERFLOW			(1 << 1)
#define CXLMI_POISON_LIST_SCAN_MEDIA_IN_PROGRESS	(1 << 2)
#define CXLMI_POISON_LIST_RESTART_ACK			(1 << 3)

/* CXL r4.0 Section 8.2.10.9.4.2: Inject Poison (Opcode 4301h), Table 8-323 */
struct cxlmi_cmd_memdev_inject_poison_req {
	uint64_t inject_poison_phy_addr;	/* Bits[63:6] DPA */
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.4.3: Clear Poison (Opcode 4302h), Table 8-324 */
struct cxlmi_cmd_memdev_clear_poison_req {
	uint64_t clear_poison_phy_addr;		/* Bits[63:6] DPA */
	uint8_t clear_poison_write_data[64];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.4.4 Get Scan Media Capabilities (Opcode 4303h),
 * Tables 8-325 and 8-326
 */
struct cxlmi_cmd_memdev_get_scan_media_capabilities_req {
	uint64_t get_scan_media_capabilities_start_physaddr;	/* Bits[63:6] DPA */
	uint64_t get_scan_media_capabilities_physaddr_length;	/* units of CXLMI_MEDIA_LEN_UNIT */
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp {
	uint32_t estimated_scan_media_time;	/* milliseconds */
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.4.5 Scan Media (Opcode 4304h), Table 8-327 */
struct cxlmi_cmd_memdev_scan_media_req {
	uint64_t scan_media_physaddr;		/* Bits[63:6] DPA */
	uint64_t scan_media_physaddr_length;	/* units of CXLMI_MEDIA_LEN_UNIT */
	uint8_t scan_media_flags;
} __attribute__((packed));

/* Table 8-327, 10h Scan Media Flags: "Bit[0]: No Event Log" */
#define CXLMI_SCAN_MEDIA_NO_EVENT_LOG	(1 << 0)

/*
 * CXL r4.0 Section 8.2.10.9.4.6: Get Scan Media Results (Opcode 4305h),
 * Table 8-328
 */
struct cxlmi_cmd_memdev_get_scan_media_results_rsp {
	uint64_t scan_media_restart_physaddr;		/* Bits[63:6] DPA */
	uint64_t scan_media_restart_physaddr_length;	/* units of CXLMI_MEDIA_LEN_UNIT */
	uint8_t scan_media_flags;
	uint8_t rsvd1;
	uint16_t media_error_record_count;
	uint8_t rsvd2[12];
	struct cxlmi_media_error_record records[];
} __attribute__((packed));

/* Table 8-328, 10h Scan Media Flags */
#define CXLMI_SCAN_MEDIA_MORE_RECORDS		(1 << 0)
#define CXLMI_SCAN_MEDIA_STOPPED_PREMATURELY	(1 << 1)

/* CXL r4.0 Section 8.2.10.9.5.3: Media Operation (Opcode 4402h) */
/* CXL r4.0 Table 8-331: Media Operation Classes and Subclasses */
#define CXLMI_MEDIA_OP_CLASS_GENERAL		0x00
#define CXLMI_MEDIA_OP_SUBCLASS_DISCOVERY	0x00	/* of General */
#define CXLMI_MEDIA_OP_CLASS_SANITIZE		0x01
#define CXLMI_MEDIA_OP_SUBCLASS_SANITIZE	0x00	/* of Sanitize */
#define CXLMI_MEDIA_OP_SUBCLASS_ZERO		0x01	/* of Sanitize */

struct cxlmi_cmd_memdev_media_operations_discovery_req {
	uint8_t media_operation_class;
	uint8_t media_operation_subclass;
	uint8_t rsvd[2];
	uint32_t dpa_range_count;
	struct {
		uint16_t start_index;
		uint16_t num_ops;
	} __attribute__((packed)) discovery_osa;
} __attribute__((packed));

struct cxlmi_cmd_memdev_media_ops_supported_list_entry {
	uint8_t media_op_class;
	uint8_t media_op_subclass;
} __attribute__((packed));

struct cxlmi_cmd_memdev_media_operations_discovery_rsp {
	uint64_t dpa_range_granularity;
	uint16_t total_supported_ops;
	uint16_t num_supported_ops;
	struct cxlmi_cmd_memdev_media_ops_supported_list_entry entry[];
} __attribute__((packed));

struct cxlmi_cmd_memdev_media_ops_dpa_range_list_entry {
    uint64_t starting_dpa;
    uint64_t length;
} __attribute__((packed));

struct cxlmi_cmd_memdev_media_operations_sanitize_req {
	uint8_t media_operation_class;
	uint8_t media_operation_subclass;
	uint8_t rsvd[2];
	uint32_t dpa_range_count;
	struct cxlmi_cmd_memdev_media_ops_dpa_range_list_entry dpa_range_list[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.6.1: Get Security State (Opcode 4500h) */
struct cxlmi_cmd_memdev_get_security_state_rsp {
	uint32_t security_state;
} __attribute__((packed));

/* CXL r4.0 Table 8-335: Security State, bits 31:6 reserved */
#define CXLMI_SECURITY_STATE_USER_PASS_SET	(1 << 0)
#define CXLMI_SECURITY_STATE_MASTER_PASS_SET	(1 << 1)
#define CXLMI_SECURITY_STATE_LOCKED		(1 << 2)
#define CXLMI_SECURITY_STATE_FROZEN		(1 << 3)
/* User and Master Passphrase Attempt Count Reached */
#define CXLMI_SECURITY_STATE_USER_PLIMIT	(1 << 4)
#define CXLMI_SECURITY_STATE_MASTER_PLIMIT	(1 << 5)

/* CXL r4.0 Tables 8-336, 8-337 and 8-339: Passphrase Type */
#define CXLMI_PASSPHRASE_TYPE_MASTER	0x00
#define CXLMI_PASSPHRASE_TYPE_USER	0x01

/* CXL r4.0 Section 8.2.10.9.6.2: Set Passphrase (Opcode 4501h) */
struct cxlmi_cmd_memdev_set_passphrase_req {
	uint8_t passphrase_type;
	uint8_t rsvd[0x1F];
	uint8_t current_passphrase[0x20];
	uint8_t new_passphrase[0x20];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.6.3: Disable Passphrase (Opcode 4502h) */
struct cxlmi_cmd_memdev_disable_passphrase_req {
	uint8_t passphrase_type;
	uint8_t rsvd[0x1F];
	uint8_t passphrase[0x20];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.6.4: Unlock (Opcode 4503h) */
struct cxlmi_cmd_memdev_unlock_req {
	uint8_t current_passphrase[0x20];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.6.6: Passphrase Secure Erase (Opcode 4505h) */
struct cxlmi_cmd_memdev_passphrase_secure_erase_req {
	uint8_t passphrase_type;
	uint8_t rsvd[0x1F];
	uint8_t passphrase[0x20];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.7.1: Security Send (Opcode 4600h) */
struct cxlmi_cmd_memdev_security_send_req {
       uint8_t security_protocol;
       uint16_t sp_specific;
       uint8_t rsvd[0x5];
       uint8_t data[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.7.2: Security Receive (Opcode 4601h) */
struct cxlmi_cmd_memdev_security_receive_req {
       uint8_t security_protocol;
       uint16_t sp_specific;
       uint8_t rsvd[0x5];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.8.1: Get SLD QoS Control (Opcode 4700h) */
struct cxlmi_cmd_memdev_get_sld_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.8.2: Set SLD QoS Control (Opcode 4701h) */
struct cxlmi_cmd_memdev_set_sld_qos_control_req {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
} __attribute__((packed));

/* CXL r4.0 Table 8-343: QoS Telemetry Control, bits 7:2 reserved */
#define CXLMI_SLD_QOS_EGRESS_PORT_CONGESTION	(1 << 0)
#define CXLMI_SLD_QOS_TEMP_THROUGHPUT_REDUCTION	(1 << 1)

/* CXL r4.0 Section 8.2.10.9.8.3: Get SLD QoS Status (Opcode 4702h) */
struct cxlmi_cmd_memdev_get_sld_qos_status_rsp {
	uint8_t backpressure_avg_percentage;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.9.1 Get Dynamic Capacity Configuration (Opcode
 * 4800h), Tables 8-345 and 8-346; each region_configs[] is a DC Region
 * Configuration, Table 8-347. decode_len is in bytes: the device returns
 * Region Decode Length "in multiples of 256 MB", converted.
 */
/* Note: The region config structure array is fixed to hold 8 regions */
struct cxlmi_cmd_memdev_get_dc_config_req {
	uint8_t region_cnt;
	uint8_t start_region_id;
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_dc_config_rsp {
	uint8_t num_regions;
	uint8_t regions_returned;
	uint8_t rsvd1[6];
	struct {
		uint64_t base;
		uint64_t decode_len;
		uint64_t region_len;
		uint64_t block_size;
		uint32_t dsmadhandle;
		uint8_t flags;
		uint8_t rsvd2[3];
	} __attribute__((packed)) region_configs[8];
	uint32_t num_extents_supported;
	uint32_t num_extents_available;
	uint32_t num_tags_supported;
	uint32_t num_tags_available;
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-347, DC Region Configuration, 24h "Flags": "Bit[0]:
 * Sanitize on Release", "Bits[7:1]: Reserved". The same bit is Bit[0] of
 * Get Host DC Region Configuration's attributes2 (Table 7-68, 24h) and of
 * Set DC Region Configuration's sanitize_on_release (Table 7-69, Ch), both
 * "As defined in Table 8-347".
 */
#define CXLMI_DC_REGION_SANITIZE_ON_RELEASE	(1 << 0)

/* CXL r4.0 Section 8.2.10.9.9.2 Get Dynamic Capacity Extent List (Opcode 4801h) */
struct cxlmi_cmd_memdev_get_dc_extent_list_req {
       uint32_t extent_count;
       uint32_t start_extent_index;
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_dc_extent_list_rsp {
       uint32_t num_extents_returned;
       uint32_t total_num_extents;
       uint32_t generation_num;
       uint8_t rsvd[4];
       struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[0x6];
       } __attribute__((packed)) extents[];
} __attribute__((packed));

/*
 * CXL r4.0 Tables 8-350 and 8-352, the Flags of Add Dynamic Capacity
 * Response and Release Dynamic Capacity: bit 0 More, bits 7:1 reserved
 */
#define CXLMI_DC_RESPONSE_MORE	(1 << 0)

/* CXL r4.0 Section 8.2.10.9.9.3 Add Dynamic Capacity Response (Opcode 4802h) */
struct cxlmi_cmd_memdev_add_dc_response_req {
	uint32_t updated_extent_list_size;
	uint8_t flags;
	uint8_t rsvd1[3];
	struct {
		uint64_t start_dpa;
		uint64_t len;
		uint8_t rsvd[8];
	} __attribute__((packed)) extents[];
} __attribute__((packed));

/* CXL r4.0 Section 8.2.10.9.9.4 Release Dynamic Capacity (Opcode 4803h) */
struct cxlmi_cmd_memdev_release_dc_req {
	uint32_t updated_extent_list_size;
	uint8_t flags;
	uint8_t rsvd1[3];
	struct {
		uint64_t start_dpa;
		uint64_t len;
		uint8_t rsvd[8];
	} __attribute__((packed)) extents[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.1 Identify GFD (Opcode 4900h), Table 8-353.
 * The capacities are in bytes: the GFD reports them in multiples of 256
 * MB, as Get DCD Info (5600h) does. Table 8-353 has no row for 7Ch-8Bh,
 * between Volatile Only Capacity (74h, 8 bytes) and Persistent Only
 * Capacity (8Ch): they are taken as reserved. The block size masks are
 * valid below num_dc_regions and num_dmps.
 */
struct cxlmi_cmd_memdev_identify_gfd_rsp {
	uint8_t num_dmps;
	uint8_t num_dc_regions;
	uint16_t num_grp_ids;
	uint16_t add_capacity_policies;
	uint8_t qos_telemetry_caps;
	uint8_t rsvd;
	uint16_t release_capacity_policies;
	uint8_t sanitize_on_release_mask;
	uint8_t rsvd2;
	uint64_t total_dynamic_capacity;
	uint64_t region_blk_sz_mask[8];
	uint64_t dmp_blk_sz_mask[4];
	uint64_t volatile_only_capacity;
	uint8_t rsvd3[0x10];
	uint64_t persistent_only_capacity;
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-353 04h, Supported Add Capacity Selection Policies,
 * bits 3:0 (bit 3 "Must be 0"), and 08h, Supported Release Capacity
 * Removal Policies, bits 1:0
 */
#define CXLMI_GFD_ADD_POLICY_FREE		(1 << 0)
#define CXLMI_GFD_ADD_POLICY_CONTIGUOUS		(1 << 1)
#define CXLMI_GFD_ADD_POLICY_PRESCRIPTIVE	(1 << 2)
#define CXLMI_GFD_RELEASE_POLICY_TAG_BASED	(1 << 0)
#define CXLMI_GFD_RELEASE_POLICY_PRESCRIPTIVE	(1 << 1)
/* CXL r4.0 Table 8-353 06h, QoS Telemetry Capability, bits 1:0 */
#define CXLMI_GFD_QOS_CAP_EGRESS_PORT_CONGESTION	(1 << 0)
#define CXLMI_GFD_QOS_CAP_TEMP_THROUGHPUT_REDUCTION	(1 << 1)

/* CXL r4.0 Section 8.2.10.9.10.2 Get GFD Status (Opcode 4901h), Table 8-354 */
struct cxlmi_cmd_memdev_get_gfd_status_rsp {
	uint8_t status;
	uint8_t link_mode;
	uint8_t max_link_width;
	uint8_t negotiated_link_width;
	uint8_t supported_link_speeds;
	uint8_t max_link_speed;
	uint8_t current_link_speed;
	uint8_t ltssm_state;
	uint8_t first_negotiated_lane;
	uint16_t link_state_flags;
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-354 0h: Device Fatal (bit 0), FW Halt (bit 1), Media
 * Status (bits 3:2: 0 Not Ready, 1 Ready, 2 Error, 3 Disabled) and Reset
 * Needed (bits 7:5: 0 none, 1 Cold, 2 Warm, 3 Hot, 4 CXL Reset); 1h,
 * Negotiated Link Mode, bits 3:0. The link width and speed fields (2h-6h)
 * are bits 5:0, CXLMI_LINK_FIELD_MASK; the Link State Flags (9h) bits 3:0.
 */
#define CXLMI_GFD_STATUS_DEVICE_FATAL		(1 << 0)
#define CXLMI_GFD_STATUS_FW_HALT		(1 << 1)
#define CXLMI_GFD_STATUS_MEDIA_SHIFT		2
#define CXLMI_GFD_STATUS_MEDIA_MASK		0x3
#define CXLMI_GFD_STATUS_RESET_NEEDED_SHIFT	5
#define CXLMI_GFD_STATUS_RESET_NEEDED_MASK	0x7
#define CXLMI_GFD_LINK_MODE_MASK		0x0f

/*
 * CXL r4.0 Section 8.2.10.9.10.3 Get GFD DC Region Configuration (Opcode
 * 4902h), Tables 8-355 and 8-356. A GFD has at most 8 regions: the
 * response has room for 8. The four counters follow the regions returned
 * on the wire, at 4h + 28h * regions_returned; here they are after the 8.
 */
struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req {
	uint8_t rsvd[2];
	uint8_t region_cnt;
	uint8_t start_region_id;
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-357, GFD DC Region Configuration. Base, Decode Length,
 * Length and Block Size "As defined in Table 8-347": decode_len is in
 * bytes here, a multiple of 256 MB on the wire. attributes is bits 6:2,
 * CXLMI_DC_REGION_ATTR1_*; sanitize_on_release bit 0,
 * CXLMI_DC_REGION_SANITIZE_ON_RELEASE.
 */
struct cxlmi_cmd_memdev_gfd_dc_region_config {
	uint64_t base;
	uint64_t decode_len;
	uint64_t region_len;
	uint64_t block_size;
	uint8_t attributes;
	uint8_t rsvd[3];
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp {
	uint8_t rsvd[2];
	uint8_t num_regions;
	uint8_t regions_returned;
	struct cxlmi_cmd_memdev_gfd_dc_region_config region_configs[8];
	uint32_t num_extents_supported;
	uint32_t num_extents_available;
	uint32_t num_tags_supported;
	uint32_t num_tags_available;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.4 Set GFD DC Region Configuration (Opcode
 * 4903h), Table 8-358. decode_len is in bytes, a multiple of 256 MB.
 */
struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req {
	uint8_t region_id;
	uint8_t rsvd[3];
	uint64_t block_size;
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
	uint64_t base;
	uint64_t decode_len;
	uint64_t region_len;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.6 Get GFD DMP Configuration (Opcode 4905h),
 * Tables 8-361 and 8-362. A GFD has at most 4 DMPs (Table 8-353 00h): the
 * response has room for 4.
 */
struct cxlmi_cmd_memdev_get_gfd_dmp_config_req {
	uint8_t rsvd[2];
	uint8_t dmp_cnt;
	uint8_t start_dmp_index;
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-363, GFD DMP Configuration: as Table 8-357, with the
 * DMP Index at 21h. decode_len is in bytes, a multiple of 256 MB on the
 * wire.
 */
struct cxlmi_cmd_memdev_gfd_dmp_config {
	uint64_t base;
	uint64_t decode_len;
	uint64_t len;
	uint64_t block_size;
	uint8_t attributes;
	uint8_t dmp_index;
	uint8_t rsvd[2];
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp {
	uint8_t rsvd[2];
	uint8_t num_dmps;
	uint8_t dmps_returned;
	struct cxlmi_cmd_memdev_gfd_dmp_config dmp_configs[4];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.7 Set GFD DMP Configuration (Opcode 4906h),
 * Table 8-364: dmp_cnt entries of Table 8-363
 */
struct cxlmi_cmd_memdev_set_gfd_dmp_config_req {
	uint8_t rsvd[2];
	uint8_t dmp_cnt;
	uint8_t start_dmp_index;
	struct cxlmi_cmd_memdev_gfd_dmp_config dmp_configs[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.5 Get GFD DC Region Extent Lists (Opcode
 * 4904h), Table 8-359. Extent Count 0 asks for the totals only.
 */
struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req {
	uint16_t grp_id;
	uint8_t rsvd[2];
	uint32_t extent_count;
	uint32_t start_extent_index;
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-230, Dynamic Capacity Extent, of a GFD's lists. Bits
 * 5:0 of the Starting DPA are reserved.
 */
struct cxlmi_cmd_memdev_gfd_extent {
	uint64_t start_dpa;
	uint64_t len;
	uint8_t tag[0x10];
	uint16_t shared_seq;
	uint8_t rsvd[6];
} __attribute__((packed));

/*
 * CXL r4.0 Tables 8-360, 8-366 and 8-368: the response of 4904h, and of
 * GFD Dynamic Capacity Add (4907h) and Release (4908h), which share its
 * layout
 */
struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp {
	uint16_t grp_id;
	uint8_t rsvd[2];
	uint32_t start_extent_index;
	uint32_t extents_returned;
	uint32_t total_extents;
	uint32_t list_generation_num;
	uint8_t rsvd2[4];
	struct cxlmi_cmd_memdev_gfd_extent extents[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.8 GFD Dynamic Capacity Add (Opcode 4907h),
 * Table 8-365. selection_policy is bits 3:0, enum
 * cxlmi_gfd_selection_policy. Extent Count and the Extent List are
 * "present only when the Selection Policy is set to Prescriptive"; Extent
 * Count and Max Response Extent List Size are at 1Ch and 20h whatever the
 * policy, and the request carries extent_count extents.
 */
struct cxlmi_cmd_memdev_gfd_dc_add_req {
	uint16_t grp_id;
	uint8_t selection_policy;
	uint8_t region_num;
	uint64_t length;
	uint8_t tag[0x10];
	uint32_t extent_count;
	uint32_t max_rsp_extents;
	struct cxlmi_cmd_memdev_gfd_extent extents[];
} __attribute__((packed));

enum cxlmi_gfd_selection_policy {
	CXLMI_GFD_SELECTION_FREE = 0,
	CXLMI_GFD_SELECTION_CONTIGUOUS = 1,
	CXLMI_GFD_SELECTION_PRESCRIPTIVE = 2,
	CXLMI_GFD_SELECTION_ENABLE_SHARED_ACCESS = 3,
};

/*
 * CXL r4.0 Section 8.2.10.9.10.9 GFD Dynamic Capacity Release (Opcode
 * 4908h), Table 8-367 (titled "Initiate Dynamic Capacity Release Request
 * Payload"). flags is the Removal Policy, bits 3:0, and Sanitize on
 * Release, bit 5. Extent Count and the list as for 4907h.
 */
struct cxlmi_cmd_memdev_gfd_dc_release_req {
	uint16_t grp_id;
	uint8_t flags;
	uint8_t rsvd;
	uint64_t length;
	uint8_t tag[0x10];
	uint32_t extent_count;
	uint32_t max_rsp_extents;
	struct cxlmi_cmd_memdev_gfd_extent extents[];
} __attribute__((packed));

#define CXLMI_GFD_REMOVAL_POLICY_MASK		0x0f
#define CXLMI_GFD_REMOVAL_TAG_BASED		0x0
#define CXLMI_GFD_REMOVAL_PRESCRIPTIVE		0x1
#define CXLMI_GFD_RELEASE_SANITIZE		(1 << 5)

/*
 * CXL r4.0 Section 8.2.10.9.10.10 GFD Dynamic Capacity Add Reference
 * (Opcode 4909h), Table 8-369
 */
struct cxlmi_cmd_memdev_gfd_dc_add_reference_req {
	uint8_t tag[0x10];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.11 GFD Dynamic Capacity Remove Reference
 * (Opcode 490Ah), Table 8-370
 */
struct cxlmi_cmd_memdev_gfd_dc_remove_reference_req {
	uint8_t tag[0x10];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.12 GFD Dynamic Capacity List Tags (Opcode
 * 490Bh), Tables 8-371 to 8-373. Max Tags 0 asks for the Generation
 * Number and the total only. The response has no count of the tags it
 * returns, Bytes 8h-Bh being Reserved: the library puts there the count
 * the response's length gives, num_tags_returned.
 */
struct cxlmi_cmd_memdev_gfd_dc_list_tags_req {
	uint32_t start_idx;
	uint32_t max_tags;
} __attribute__((packed));

struct cxlmi_cmd_memdev_gfd_tag_info {
	uint8_t tag[0x10];
	uint8_t flags;
	uint8_t rsvd[3];
} __attribute__((packed));

struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp {
	uint32_t generation_num;
	uint32_t total_num_tags;
	uint32_t num_tags_returned;
	struct cxlmi_cmd_memdev_gfd_tag_info tags_list[];
} __attribute__((packed));

#define CXLMI_GFD_TAG_FM_HOLDS_REFERENCE	(1 << 0)

/*
 * CXL r4.0 Section 8.2.10.9.10.13 Get GFD SAT Entry (Opcode 490Ch),
 * Tables 8-374 to 8-376. Each SAT entry is a GrpAccVec, bit k for
 * Memory Group k, of the Number of Memory Groups (NG) bits of Identify
 * GFD; it is returned as the GFD gives it. Table 8-375 prints the list
 * at 5h, inside the Starting RPID Index at 4h-5h: it is at 6h, the only
 * offset that overlaps nothing.
 */
struct cxlmi_cmd_memdev_get_gfd_sat_entry_req {
	uint8_t rsvd[2];
	uint16_t sat_entry_count;
	uint16_t start_rpid_index;
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp {
	uint8_t rsvd[2];
	uint16_t entries_returned;
	uint16_t start_rpid_index;
	uint32_t grp_acc_vec[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.14 Set GFD SAT Entry (Opcode 490Dh),
 * Tables 8-377 and 8-378. rpid is bits 11:0. grp_acc_vec is bits NG-1:0,
 * and bit 31, CXLMI_GFD_SAT_NOTIFY_RPID, has the GFD send the RPID a GFD
 * Asynchronous Message.
 */
struct cxlmi_cmd_memdev_gfd_sat_update {
	uint16_t rpid;
	uint32_t grp_acc_vec;
} __attribute__((packed));

struct cxlmi_cmd_memdev_set_gfd_sat_entry_req {
	uint16_t sat_update_count;
	struct cxlmi_cmd_memdev_gfd_sat_update updates[];
} __attribute__((packed));

#define CXLMI_GFD_SAT_NOTIFY_RPID	(1U << 31)

/*
 * CXL r4.0 Section 8.2.10.9.10.15 Get GFD QoS Control (Opcode 490Eh),
 * Table 8-379, the payload of 490Fh too. qos_telemetry_control is bits
 * 1:0, CXLMI_GFD_QOS_*_EN.
 */
struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
} __attribute__((packed));

#define CXLMI_GFD_QOS_EGRESS_PORT_CONGESTION_EN		(1 << 0)
#define CXLMI_GFD_QOS_TEMP_THROUGHPUT_REDUCTION_EN	(1 << 1)

/*
 * CXL r4.0 Section 8.2.10.9.10.16 Set GFD QoS Control (Opcode 490Fh),
 * Table 8-379: the request, and the response, the resulting parameters
 */
struct cxlmi_cmd_memdev_set_gfd_qos_control_req {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
} __attribute__((packed));

struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.17 Get GFD QoS Status (Opcode 4910h),
 * Table 8-380
 */
struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp {
	uint8_t backpressure_avg_percentage;
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.18 Get GFD QoS BW Limit (Opcode 4911h),
 * Tables 8-381 and 8-382. start_rpid is bits 11:0. A QoS Limit Fraction
 * is the fraction of ReqCmpBasis times 256, one byte per RPID.
 */
struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req {
	uint16_t num_rpids;
	uint16_t start_rpid;
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp {
	uint16_t num_rpids;
	uint16_t start_rpid;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.19 Set GFD QoS BW Limit (Opcode 4912h),
 * Table 8-383: the request, and the response, the resulting limits
 */
struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req {
	uint16_t num_rpids;
	uint16_t start_rpid;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));

struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp {
	uint16_t num_rpids;
	uint16_t start_rpid;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));

/*
 * CXL r4.0 Table 8-386, GDT Entry Format. valid is bit 0,
 * CXLMI_GDT_ENTRY_VALID; coh is bit 0, CXLMI_GDT_ENTRY_COH; bits 5:0 of
 * hpa_base, dpa_base and dpa_len are reserved (CXLMI_GDT_ADDR_MASK);
 * intlv is bits 3:0, an encoding of Table 7-84, and gran bits 3:0, of
 * Table 7-85.
 */
struct cxlmi_cmd_memdev_gdt_entry {
	uint8_t gdt_index;
	uint8_t valid;
	uint8_t coh;
	uint8_t rsvd;
	uint64_t hpa_base;
	uint64_t dpa_base;
	uint64_t dpa_len;
	uint8_t intlv;
	uint8_t gran;
	uint8_t way;
	uint8_t rsvd2;
} __attribute__((packed));

#define CXLMI_GDT_ENTRY_VALID	(1 << 0)
#define CXLMI_GDT_ENTRY_COH	(1 << 0)
#define CXLMI_GDT_ADDR_MASK	(~0x3fULL)
#define CXLMI_GDT_INTLV_MASK	0x0f
#define CXLMI_GDT_GRAN_MASK	0x0f

/*
 * CXL r4.0 Section 8.2.10.9.10.20 Get GDT Configuration (Opcode 4913h),
 * Tables 8-384 and 8-385. rpid is bits 11:0. GDT Count 0 asks for the
 * Total GDT Count only. The entries are at 8h.
 */
struct cxlmi_cmd_memdev_get_gdt_config_req {
	uint16_t rpid;
	uint8_t rsvd[2];
	uint8_t gdt_count;
	uint8_t start_gdt_index;
} __attribute__((packed));

struct cxlmi_cmd_memdev_get_gdt_config_rsp {
	uint16_t rpid;
	uint8_t rsvd[2];
	uint8_t start_gdt_index;
	uint8_t gdt_returned;
	uint8_t total_gdt;
	uint8_t rsvd2;
	struct cxlmi_cmd_memdev_gdt_entry entries[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 8.2.10.9.10.21 Set GDT Configuration (Opcode 4914h),
 * Table 8-387. rpid is bits 11:0. The entries are at 6h, unlike in the
 * response of 4913h.
 */
struct cxlmi_cmd_memdev_set_gdt_config_req {
	uint16_t rpid;
	uint8_t rsvd[2];
	uint8_t gdt_count;
	uint8_t start_gdt_index;
	struct cxlmi_cmd_memdev_gdt_entry entries[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.1: Identify Switch Device (Opcode 5100h) */
struct cxlmi_cmd_fmapi_identify_sw_device_rsp {
	uint8_t ingress_port_id;
	uint8_t rsv1;
	uint8_t num_physical_ports;
	uint8_t num_vcs;
	uint8_t active_port_bitmask[32];
	uint8_t active_vcs_bitmask[32];
	uint16_t num_total_vppb;
	uint16_t num_active_vppb;
	uint8_t num_hdm_decoder_per_usp;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.2: Get Physical Port State (Opcode 5101h) */
struct cxlmi_cmd_fmapi_get_phys_port_state_req {
	uint8_t num_ports; /* TODO: check may get too large for MCTP message size */
	uint8_t ports[];
} __attribute__((packed));

/* CXL r4.0 Table 7-21: Get Physical Port State Port Information Block Format */
struct cxlmi_cmd_fmapi_port_state_info_block {
	uint8_t port_id;
	uint8_t config_state;
	uint8_t conn_dev_mode;
	uint8_t rsv1;
	uint8_t conn_dev_type;
	uint8_t supported_cxl_modes;
	uint8_t max_link_width;
	uint8_t negotiated_link_width;
	uint8_t supported_link_speeds_vector;
	uint8_t max_link_speed;
	uint8_t current_link_speed;
	uint8_t ltssm_state;
	uint8_t first_lane_num;
	uint16_t link_state;
	uint8_t supported_ld_count;
} __attribute__((packed));

/*
 * CXL r4.0 Table 7-21, the packed bytes of a Port Information Block:
 * - config_state, 1h: "Bits[3:0]: Current Port Configuration State",
 *   "Bit[4]: GAE Support", "Bits[7:5]: Reserved".
 * - conn_dev_mode, 2h: "Bits[3:0]: Connected Device Mode",
 *   "Bits[7:4]: Reserved".
 * - supported_cxl_modes, 5h: "Supported CXL Modes", a bitmask,
 *   "Bits[7:5]: Reserved for future CXL use", undefined when 00h.
 * - max_link_width to current_link_speed, 6h to Ah: each "Bits[5:0]",
 *   with "Bits[7:6]: Reserved"; so are those of Get Head Info (Table 7-64).
 */
#define CXLMI_PORT_CONFIG_STATE_MASK	0x0f
#define CXLMI_PORT_GAE_SUPPORT		(1 << 4)
#define CXLMI_CONN_DEV_MODE_MASK	0x0f
#define CXLMI_CXL_MODE_RCD		(1 << 0)
#define CXLMI_CXL_MODE_68B_FLIT_VH	(1 << 1)
#define CXLMI_CXL_MODE_256B_FLIT	(1 << 2)
#define CXLMI_CXL_MODE_LO_256B_FLIT	(1 << 3)
#define CXLMI_CXL_MODE_PBR		(1 << 4)
#define CXLMI_LINK_FIELD_MASK		0x3f

struct cxlmi_cmd_fmapi_get_phys_port_state_rsp {
	uint8_t num_ports;
	uint8_t rsv1[3];
	struct cxlmi_cmd_fmapi_port_state_info_block ports[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.3: Physical Port Control (Opcode 5102h) */
struct cxlmi_cmd_fmapi_phys_port_control_req {
	uint8_t ppb_id;
	uint8_t port_opcode;
} __attribute__((packed));

/*
 * The 3-byte field at 1h of the CXL.io requests, little-endian: Bits[7:0]
 * of the value are transaction_fields[0], Bits[23:16] transaction_fields[2].
 * - Send PPB CXL.io Configuration Request (5103h), CXL r4.0 Table 7-23, and
 *   Send LD CXL.io Configuration Request (5301h), Table 7-41: "Bits[7:0]:
 *   Register Number", "Bits[11:8]: Extended Register Number", "Bits[15:12]:
 *   First Dword Byte Enable", "Bits[22:16]: Reserved", "Bit[23]: Transaction
 *   Type: 0 = Read, 1 = Write".
 * - Send LD CXL.io Memory Request (5302h), Table 7-43: "Bits[11:0]:
 *   Reserved", "Bits[15:12]: First Dword Byte Enable", "Bits[19:16]: Last
 *   Dword Byte Enable", "Bits[22:20]: Reserved", "Bit[23]: Transaction Type".
 * CXLMI_CXLIO_FIELDS_SET() and CXLMI_CXLIO_FIELDS_GET() store and load the
 * value.
 */
#define CXLMI_CXLIO_REG_NUM_MASK	0x0000ffU
#define CXLMI_CXLIO_EXT_REG_NUM_MASK	0x000f00U
#define CXLMI_CXLIO_EXT_REG_NUM_SHIFT	8
#define CXLMI_CXLIO_FIRST_DW_BE_MASK	0x00f000U
#define CXLMI_CXLIO_FIRST_DW_BE_SHIFT	12
#define CXLMI_CXLIO_LAST_DW_BE_MASK	0x0f0000U
#define CXLMI_CXLIO_LAST_DW_BE_SHIFT	16
#define CXLMI_CXLIO_TRANSACTION_WRITE	0x800000U

#define CXLMI_CXLIO_FIELDS_GET(f)					\
	((uint32_t)(f)[0] | (uint32_t)(f)[1] << 8 | (uint32_t)(f)[2] << 16)

#define CXLMI_CXLIO_FIELDS_SET(f, v) do {				\
	uint32_t cxlmi_v_ = (v);					\
	(f)[0] = (uint8_t)cxlmi_v_;					\
	(f)[1] = (uint8_t)(cxlmi_v_ >> 8);				\
	(f)[2] = (uint8_t)(cxlmi_v_ >> 16);				\
} while (0)

/*
 * CXL r4.0 Section 7.6.7.1.4: Send PPB CXL.io Configuration Request
 * (Opcode 5103h), Table 7-23
 */
struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req {
	uint8_t ppb_id;
	uint8_t transaction_fields[0x3];
	uint32_t transaction_data;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp {
	uint32_t return_data;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.5: Get Domain Validation SV State (Opcode 5104h) */
struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp {
	uint8_t secret_value_state;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.6: Set Domain Validation SV (Opcode 5105h) */
struct cxlmi_cmd_fmapi_set_domain_validation_sv_req {
	uint8_t secret_value_uuid[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.7: Get VCS Domain Validation SV State (Opcode 5106h) */
struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req {
	uint8_t vcs_id;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp {
	uint8_t secret_value_state;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.1.8: Get Domain Validation SV (Opcode 5107h) */
struct cxlmi_cmd_fmapi_get_domain_validation_sv_req {
	uint8_t vcs_id;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp {
	uint8_t secret_value_uuid[0x10];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.2.1: Get Virtual CXL Switch Info (Opcode 5200h) */
struct cxlmi_cmd_fmapi_get_vcs_info_req {
	uint8_t start_vppb;
	uint8_t vppb_list_limit;
	uint8_t num_vcs;
	uint8_t vcs_id_list[];
} __attribute__((packed));

/*
 * Table 7-34, bytes 4 through 7: one vPPB entry. Bytes 5 and 6 are one
 * field: for Binding Status 04h (Bound PID, PBR switches) bits 11:0 are
 * the Bound PID, which CXLMI_VPPB_BOUND_PID() gives.
 */
struct cxlmi_cmd_fmapi_vppb_info {
	uint8_t binding_status;
	uint8_t bound_port_id;
	uint8_t bound_ld_id;
	uint8_t rsv1;
} __attribute__((packed));

#define CXLMI_VPPB_BOUND_PID(vppb) \
	((uint16_t)((vppb)->bound_port_id | ((vppb)->bound_ld_id & 0x0f) << 8))

/*
 * Table 7-34: a VCS information block. It holds
 * CXLMI_VCS_INFO_NUM_ENTRIES(block, vPPB List Limit) vPPB entries, so
 * blocks differ in size: find them with cxlmi_fmapi_vcs_info_block().
 */
struct cxlmi_cmd_fmapi_vcs_info_block {
	uint8_t vcs_id;
	uint8_t vcs_state;
	uint8_t usp_id;
	uint8_t num_vppbs;
	struct cxlmi_cmd_fmapi_vppb_info vppbs[];
} __attribute__((packed));

/* vPPB List Entry Count = min(vPPB List Limit, Number of vPPBs) */
#define CXLMI_VCS_INFO_NUM_ENTRIES(block, vppb_list_limit) \
	((block)->num_vppbs < (vppb_list_limit) ? \
	 (block)->num_vppbs : (vppb_list_limit))

/* Table 7-33: VCS Information List holds Number of VCSs blocks */
struct cxlmi_cmd_fmapi_get_vcs_info_rsp {
	uint8_t num_vcs;
	uint8_t rsv1[3];
	uint8_t vcs_info_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.2.2: Bind vPPB (Opcode 5201h) */
struct cxlmi_cmd_fmapi_bind_vppb_req {
	uint8_t vcs_id;
	uint8_t vppb_id;
	uint8_t port_id;
	uint8_t rsv1;
	uint16_t ld_id;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.2.3: Unbind vPPB (Opcode 5202h) */
struct cxlmi_cmd_fmapi_unbind_vppb_req {
	uint8_t vcs_id;
	uint8_t vppb_id;
	uint8_t option;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.2.4: Generate AER Event (Opcode 5203h) */
struct cxlmi_cmd_fmapi_generate_aer_event_req {
	uint8_t vcs_id;
	uint8_t vppb_instance;
	uint8_t rsvd[2];
	uint32_t aer_error;
	uint8_t aer_header[0x20];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.6.7.3.2: Send LD CXL.io Configuration Request
 * (Opcode 5301h), Table 7-41
 */
struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req {
	uint8_t ppb_id;
	uint8_t transaction_fields[0x3];
	uint16_t ld_id;
	uint8_t rsvd[0x2];
	uint32_t transaction_data;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp {
	uint32_t return_data;
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.6.7.3.3: Send LD CXL.io Memory Request (Opcode 5302h),
 * Table 7-43. The table gives the field at 01h a Length of 2, but its bits
 * run to Bit[23] and LD ID is at 04h: it is 3 bytes.
 */
struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req {
	uint8_t port_id;
	uint8_t transaction_fields[0x3];
	uint16_t ld_id;
	uint16_t transaction_len;
	uint64_t transaction_addr;
	uint8_t transaction_data[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp {
	uint16_t return_size;
	uint8_t rsvd[0x2];
	uint8_t return_data[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.1: Get LD Info (Opcode 5400h) */
struct cxlmi_cmd_fmapi_get_ld_info_rsp {
	uint64_t memory_size;
	uint16_t ld_count;
	uint8_t qos_telemetry_capability;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.2: Get LD Allocations (Opcode 5401h) */
struct cxlmi_cmd_fmapi_get_ld_allocations_req {
	uint8_t start_ld_id;
	uint8_t ld_allocation_list_limit;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_ld_allocations_list {
	uint64_t range_1_allocation_mult;
	uint64_t range_2_allocation_mult;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_ld_allocations_rsp {
	uint8_t number_ld;
	uint8_t memory_granularity;
	uint8_t start_ld_id;
	uint8_t ld_allocation_list_len;
	struct cxlmi_cmd_fmapi_ld_allocations_list ld_allocation_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.3: Set LD Allocations (Opcode 5402h) */
struct cxlmi_cmd_fmapi_set_ld_allocations_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t rsvd[2];
	struct cxlmi_cmd_fmapi_ld_allocations_list ld_allocation_list[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_set_ld_allocations_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t rsvd[2];
	struct cxlmi_cmd_fmapi_ld_allocations_list ld_allocation_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.4: Get QoS Control (Opcode 5403h) */
struct cxlmi_cmd_fmapi_get_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.5: Set QoS Control (Opcode 5404h) */
struct cxlmi_cmd_fmapi_set_qos_control_req {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_set_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.6: Get QoS Status (Opcode 5405h) */
struct cxlmi_cmd_fmapi_get_qos_status_rsp {
	uint8_t backpressure_avg_percentage;
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.7: Get QoS Allocated BW (Opcode 5406h) */
struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_allocation_fraction[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.8: Set QoS Allocated BW (Opcode 5407h) */
struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_allocation_fraction[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_allocation_fraction[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.9: Get QoS BW Limit (Opcode 5408h) */
struct cxlmi_cmd_fmapi_get_qos_bw_limit_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.4.10: Set QoS BW Limit (Opcode 5409h) */
struct cxlmi_cmd_fmapi_set_qos_bw_limit_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.5.1: Get Multi-Headed Info (Opcode 5500h) */
struct cxlmi_cmd_fmapi_get_multiheaded_info_req {
	uint8_t start_ld_id;
	uint8_t ld_map_list_limit;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp {
	uint8_t num_lds;
	uint8_t num_heads;
	uint8_t rsvd1[2];
	uint8_t start_ld_id;
	uint8_t ld_map_len;
	uint8_t rsvd2[2];
	uint8_t ld_map[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.5.2: Get Head Info (Opcode 5501h) */
struct cxlmi_cmd_fmapi_get_head_info_req {
	uint8_t start_head;
	uint8_t num_heads;
} __attribute__((packed));

/* CXL r4.0 Table 7-64: Get Head Info Head Information Block Format */
struct cxlmi_cmd_fmapi_get_head_info_blkfmt {
	uint8_t port_num;
	uint8_t max_link_width;
	uint8_t negotiated_link_width;
	uint8_t supported_link_speeds_vector;
	uint8_t max_link_speed;
	uint8_t current_link_speed;
	uint8_t ltssm_state;
	uint8_t first_negotiated_lane_num;
	uint8_t link_state_flags;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_head_info_rsp {
	uint8_t num_heads;
	uint8_t rsvd[0x3];
	struct cxlmi_cmd_fmapi_get_head_info_blkfmt head_info_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.6.7.6.1: Get DCD Info (Opcode 5600h) */
struct cxlmi_cmd_fmapi_get_dcd_info_rsp {
	uint8_t num_hosts;
	uint8_t num_supported_dc_regions;
	uint8_t rsvd1[0x2];
	uint16_t capacity_selection_policies;
	uint8_t rsvd2[0x2];
	uint16_t capacity_removal_policies;
	uint8_t sanitize_on_release_config_mask;
	uint8_t rsvd3;
	/* in bytes: the device's multiples of 256 MB, converted */
	uint64_t total_dynamic_capacity;
	/* region_x_blk_sz_mask only valid if x < num_supported_dc_regions */
	uint64_t region_0_supported_blk_sz_mask;
	uint64_t region_1_supported_blk_sz_mask;
	uint64_t region_2_supported_blk_sz_mask;
	uint64_t region_3_supported_blk_sz_mask;
	uint64_t region_4_supported_blk_sz_mask;
	uint64_t region_5_supported_blk_sz_mask;
	uint64_t region_6_supported_blk_sz_mask;
	uint64_t region_7_supported_blk_sz_mask;
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.6.7.6.2 Get Host DC Region Configuration (Opcode 5601h),
 * Tables 7-66 and 7-67. decode_len is in bytes: the device returns Region
 * Decode Length "in multiples of 256 MB" (Table 7-68, as Table 8-347),
 * converted.
 */
/* Note: The region configs structure array is fixed to hold 8 regions */
struct cxlmi_cmd_fmapi_get_host_dc_region_config_req {
	uint16_t host_id;
	uint8_t region_cnt;
	uint8_t start_region_id;
}__attribute__((packed));

struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp {
	uint16_t host_id;
	uint8_t num_regions;
	uint8_t regions_returned;
	struct {
		uint64_t base;
		uint64_t decode_len;
		uint64_t region_len;
		uint64_t block_size;
		uint8_t attributes1;
		uint8_t rsvd[3];
		uint8_t attributes2;
		uint8_t rsvd2[3];
	} __attribute__((packed)) region_configs[8]; /* CXL r4.0 Table 7-68 */
	uint32_t num_extents_supported;
	uint32_t num_extents_available;
	uint32_t num_tags_supported;
	uint32_t num_tags_available;
}__attribute__((packed));

/*
 * CXL r4.0 Table 7-68, 20h "Attributes1": "Bits[1:0]: Reserved", Bits[6:2]
 * these, each "As defined in the Flags field of Device Scoped Memory
 * Affinity Structure defined in" the CDAT Specification, "Bit[7]:
 * Reserved". "More than one bit may be set at a time." Attributes2, 24h,
 * holds CXLMI_DC_REGION_SANITIZE_ON_RELEASE.
 */
#define CXLMI_DC_REGION_ATTR1_NONVOLATILE		(1 << 2)
#define CXLMI_DC_REGION_ATTR1_SHARABLE			(1 << 3)
#define CXLMI_DC_REGION_ATTR1_HW_MANAGED_COHERENCY	(1 << 4)
#define CXLMI_DC_REGION_ATTR1_IC_SPECIFIC_DC_MANAGEMENT	(1 << 5)
#define CXLMI_DC_REGION_ATTR1_READ_ONLY			(1 << 6)

/*
 * CXL r4.0 Section 7.6.7.6.3 Set DC Region Configuration (Opcode 5602h),
 * Table 7-69. The byte at Ch is "Bit[0]: Sanitize on Release: As defined
 * in Table 8-347", "Bits[7:1]: Reserved", that the section calls "the
 * Sanitize on Release field": CXLMI_DC_REGION_SANITIZE_ON_RELEASE.
 */
struct cxlmi_cmd_fmapi_set_dc_region_config_req {
	uint8_t region_id;
	uint8_t rsvd[3];
	uint64_t block_size;
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
}__attribute__((packed));

/* the response payload, Table 7-69 too */
struct cxlmi_cmd_fmapi_set_dc_region_config_rsp {
	uint8_t region_id;
	uint8_t rsvd[3];
	uint64_t block_size;
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
}__attribute__((packed));

/* CXL r4.0 Section 7.6.7.6.4 Get DC Region Extent Lists (Opcode 5603h) */
struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req {
	uint16_t host_id;
	uint8_t rsvd[2];
	uint32_t extent_count;
	uint32_t start_extent_index;
}__attribute__((packed));

struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp {
	uint16_t host_id;
	uint8_t rsvd1[2];
	uint32_t start_extent_index;
	uint32_t extents_returned;
	uint32_t total_extents;
	uint32_t list_generation_num;
	uint8_t rsvd2[4];
	struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[6];
       } __attribute__((packed)) extents[];
}__attribute__((packed));

/* CXL r4.0 Section 7.6.7.6.5 Initiate Dynamic Capacity Add (Opcode 5604h) */
struct cxlmi_cmd_fmapi_initiate_dc_add_req {
	uint16_t host_id;
	uint8_t selection_policy;
	uint8_t region_num;
	uint64_t length;
	uint8_t tag[0x10];
	uint32_t extent_count;
	struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[6];
       } __attribute__((packed)) extents[];
}__attribute__((packed));

/* CXL r4.0 Section 7.6.7.6.6 Initiate Dynamic Capacity Release (Opcode 5605h) */
struct cxlmi_cmd_fmapi_initiate_dc_release_req {
	uint16_t host_id;
	uint8_t flags;
	uint8_t rsvd;
	uint64_t length;
	uint8_t tag[0x10];
	uint32_t extent_count;
	struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[6];
       } __attribute__((packed)) extents[];
}__attribute__((packed));

/*
 * CXL r4.0 Section 7.6.7.6.7 Dynamic Capacity Add Reference (Opcode 5606h),
 * Table 7-74
 */
struct cxlmi_cmd_fmapi_dc_add_reference_req {
	uint8_t tag[0x10];
}__attribute__((packed));

/*
 * CXL r4.0 Section 7.6.7.6.8 Dynamic Capacity Remove Reference
 * (Opcode 5607h), Table 7-75
 */
struct cxlmi_cmd_fmapi_dc_remove_reference_req {
	uint8_t tag[0x10];
}__attribute__((packed));

/* CXL r4.0 Section 7.6.7.6.9 Dynamic Capacity List Tags (Opcode 5608h) */
struct cxlmi_cmd_fmapi_dc_list_tags_req {
	uint32_t start_idx;
	uint32_t tags_count;
}__attribute__((packed));

struct cxlmi_cmd_fmapi_dc_list_tags_rsp {
	uint32_t generation_num;
	uint32_t total_num_tags;
	uint32_t num_tags_returned;
	uint8_t validity_bitmap;
	uint8_t rsvd[3];
	struct {
		uint8_t tag[0x10];
		uint8_t flags;
		uint8_t rsvd[3];
		uint8_t ref_bitmap[0x20];
		uint8_t pending_ref_bitmap[0x20];
	} __attribute__((packed)) tags_list[];
}__attribute__((packed));

/* CXL r4.0 Section 7.7.13.1: Identify PBR Switch (Opcode 5700h) */
struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp {
	uint64_t gae_support_map;
	uint8_t num_drts;
	uint8_t num_rgts;
	uint8_t rsvd;
	uint8_t routing_modes_supported;
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.2: Fabric Crawl Out (Opcode 5701h) */
struct cxlmi_cmd_fmapi_fabric_crawl_out_req {
	uint16_t target;
	uint8_t target_type;
	uint8_t rsvd;
	uint16_t command_size;
	uint8_t management_command[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp {
	uint16_t response_length;
	uint8_t rsvd[2];
	uint8_t response_message[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.3: Get PBR Link Partner Info (Opcode 5702h) */
struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req {
	uint8_t num_ports;
	uint8_t port_id_list[];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_link_partner_info_block {
	uint8_t port_id;
	uint8_t far_end_port_id;
	uint16_t pid_device_type; /* PID bits 11:0, Device Type bits 15:12 */
	uint8_t link_partner_id[0x10];
	uint8_t std_fc_vc_list;
	uint8_t uio_fc_vc_list;
	uint8_t primary_fm_uuid[0x10];
	uint8_t secondary_fm_uuid[0x10];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp {
	uint8_t num_ports;
	uint8_t rsvd[3];
	struct cxlmi_cmd_fmapi_link_partner_info_block link_partner_info_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.4: Get PID Target List (Opcode 5703h) */
struct cxlmi_cmd_fmapi_get_pid_target_list_req {
	uint16_t start_index;
	uint16_t num_targets;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_pid_target {
	uint16_t target_id;
	uint8_t target_type;
	uint8_t instance_id;
	uint8_t vcs_id;
	uint8_t phys_port_id;
	uint16_t pid;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_pid_target_list_rsp {
	uint16_t total_num_targets;
	uint16_t num_targets;
	struct cxlmi_cmd_fmapi_pid_target target_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.5: Configure PID Assignment (Opcode 5704h) */
struct cxlmi_cmd_fmapi_pid_assignment {
	uint16_t pid;
	uint16_t target_id;
	uint8_t instance_id;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_configure_pid_assignment_req {
	uint8_t operation;
	uint8_t rsvd;
	uint16_t num_targets;
	struct cxlmi_cmd_fmapi_pid_assignment pid_assignment_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.6: Get PID Binding (Opcode 5705h) */
struct cxlmi_cmd_fmapi_get_pid_binding_req {
	uint8_t target_vcs;
	uint8_t target_vppb;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_pid_binding_rsp {
	uint16_t pid;
	uint8_t rsvd[2];
	uint64_t latency_entry_base_unit;
	uint16_t latency_entry;
	uint64_t bw_entry_base_unit;
	uint16_t bw_entry;
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.7: Configure PID Binding (Opcode 5706h) */
struct cxlmi_cmd_fmapi_configure_pid_binding_req {
	uint8_t operation;
	uint8_t target_vcs;
	uint8_t target_vppb;
	uint8_t rsvd;
	uint16_t pid;
	uint8_t rsvd2[2];
	uint64_t latency_entry_base_unit;
	uint16_t latency_entry;
	uint64_t bw_entry_base_unit;
	uint16_t bw_entry;
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.8: Get Table Descriptors (Opcode 5707h) */
struct cxlmi_cmd_fmapi_get_table_descriptors_req {
	uint16_t start_index;
	uint16_t num_descriptors;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_table_descriptor {
	uint8_t table_type;
	uint16_t table_index;
	uint8_t active_port_mask[0x20];
	uint8_t rsvd[4];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_table_descriptors_rsp {
	uint16_t start_index;
	uint16_t num_descriptors;
	struct cxlmi_cmd_fmapi_table_descriptor table_descriptors_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.9: Get DRT (Opcode 5708h) */
struct cxlmi_cmd_fmapi_get_drt_req {
	uint8_t drt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_drt_entry {
	uint8_t entry_type;
	uint8_t routing_target;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_drt_rsp {
	uint8_t drt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	uint8_t rgt_index;
	uint8_t rsvd2;
	struct cxlmi_cmd_fmapi_drt_entry drt_entry_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.10: Set DRT (Opcode 5709h) */
struct cxlmi_cmd_fmapi_set_drt_req {
	uint8_t drt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	struct cxlmi_cmd_fmapi_drt_entry drt_entry_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.11: Get RGT (Opcode 570Ah) */
struct cxlmi_cmd_fmapi_get_rgt_req {
	uint8_t rgt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_rgt_entry {
	uint8_t egress_port[8];
	uint8_t highest_entry;
	uint8_t dynamic_routing;
	uint8_t rsvd[2];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_rgt_rsp {
	uint8_t rgt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	struct cxlmi_cmd_fmapi_rgt_entry rgt_entry_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.12: Set RGT (Opcode 570Bh) */
struct cxlmi_cmd_fmapi_set_rgt_req {
	uint8_t rgt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	struct cxlmi_cmd_fmapi_rgt_entry rgt_entry_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.13: Get LDST/IDT Capabilities (Opcode 570Ch) */
struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req {
	uint8_t vppb_instance;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp {
	uint8_t vppb_instance;
	uint16_t num_segments;
	uint8_t ldst_segment_size;
	uint16_t num_idt;
	uint16_t num_cid_rerouters;
	uint16_t local_pid;
	uint64_t fabric_base;
	uint64_t fabric_limit;
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.14: Set LDST/IDT Configuration (Opcode 570Dh) */
struct cxlmi_cmd_fmapi_set_ldst_idt_config_req {
	uint8_t vppb_instance;
	uint8_t ldst_segment_size;
	uint64_t fabric_base;
	uint64_t fabric_limit;
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.15: Get LDST Segment Entries (Opcode 570Eh) */
struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_ldst_segment_entry {
	uint8_t valid;
	uint8_t intlv;
	uint8_t gran;
	uint8_t rsvd;
	uint16_t dpid_ix;
	uint8_t rsvd2[2];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp {
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_ldst_segment_entry segment_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.16: Set LDST Segment Entries (Opcode 570Fh) */
struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_ldst_segment_entry segment_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.17: Get LDST IDT DPID Entries (Opcode 5710h) */
struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp {
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint16_t idt_dpid[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.18: Set LDST IDT DPID Entries (Opcode 5711h) */
struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint8_t rsvd2[2];
	uint16_t idt_dpid[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.13.19: Get Completer ID-Based Re-Router Entries
 * (Opcode 5712h)
 */
struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t entry_count;
	uint16_t start_entry_index;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_cid_rerouter_entry {
	uint16_t dpid; /* PID bits 11:0, Enable PCIe Segment bit 12 */
	uint8_t requester_segment;
	uint8_t requester_bus;
	uint8_t requester_devfn; /* Function bits 2:0, Device bits 7:3 */
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp {
	uint16_t entry_count;
	uint16_t start_entry_index;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry entry_list[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.13.20: Set Completer ID-Based Re-Router Entries
 * (Opcode 5713h)
 */
struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t entry_count;
	uint16_t start_entry_index;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry entry_list[];
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.21: Get LDST Access Vector (Opcode 5714h) */
struct cxlmi_cmd_fmapi_get_ldst_access_vector_req {
	uint32_t start_byte;
	uint32_t num_bytes;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.13.22: Get VCS LDST Access Vector (Opcode 5715h);
 * the response is struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp
 */
struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req {
	uint8_t vcs_id;
	uint8_t rsvd[3];
	uint32_t start_byte;
	uint32_t num_bytes;
} __attribute__((packed));

/* CXL r4.0 Section 7.7.13.23: Configure VCS LDST Access (Opcode 5716h) */
struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req {
	uint8_t vcs_id;
	uint8_t rsvd;
	uint16_t pid_operation; /* PID bits 11:0, Operation bits 14:12 */
} __attribute__((packed));


/*
 * CXL r4.0 Section 7.7.14.1 Identify GAE (Opcode 5800h), Table 7-158.
 * vPPB Instance 0 is the GAE; 1 and above are the DSP vPPBs.
 */
struct cxlmi_cmd_fmapi_identify_gae_req {
	uint8_t start_vppb;
	uint8_t num_vppbs;
} __attribute__((packed));

/* CXL r4.0 Table 7-160, vPPB Global Memory Support Info */
struct cxlmi_cmd_fmapi_gae_vppb_info {
	uint16_t num_fast_segments;
	uint8_t rsvd[2];
} __attribute__((packed));

/*
 * CXL r4.0 Table 7-159: the response of Identify GAE (5800h) and of
 * Identify VCS GAE (5900h). pid_support is the Total Number of Supported
 * Enabled PIDs (bits 11:0, CXLMI_GAE_ENABLED_PIDS_MASK) and the
 * CXLMI_GAE_*_SUPPORTED bits 14:12.
 */
struct cxlmi_cmd_fmapi_identify_gae_rsp {
	uint16_t pid_support;
	uint16_t total_threads;
	uint16_t available_threads;
	uint8_t start_vppb;
	uint8_t num_vppbs;
	struct cxlmi_cmd_fmapi_gae_vppb_info vppb_list[];
} __attribute__((packed));

#define CXLMI_GAE_ENABLED_PIDS_MASK			0x0fff
#define CXLMI_GAE_EGRESS_VENDPREFIXL0_SUPPORTED		(1 << 12)
#define CXLMI_GAE_INGRESS_VENDPREFIXL0_SUPPORTED	(1 << 13)
#define CXLMI_GAE_GFAM_GIM_CONFIG_SUPPORTED		(1 << 14)

/*
 * CXL r4.0 Section 7.7.14.2 Get PID Interrupt Vector (Opcode 5801h),
 * Tables 7-161 to 7-163. The vector is 200h bytes, bit n for PID n.
 */
struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req {
	uint32_t start_byte;
	uint32_t num_bytes;
	uint8_t flags;
} __attribute__((packed));

#define CXLMI_GAE_PID_IRQ_CLEAR_ON_READ	(1 << 0)
#define CXLMI_GAE_PID_VECTOR_SIZE	0x200

struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.14.3 Get PID Access Vectors (Opcode 5802h), Tables
 * 7-164 to 7-166. Table 7-164 prints Number of Bytes at 1h, over Start
 * Byte: it is at 4h, as in 5714h and 5801h. The PID Access Vector is the
 * GFD Mapping Vector (GMV) at 000h-1FFh and the VendPrefixL0 Target Vector
 * (VTV) at 200h-3FFh.
 */
struct cxlmi_cmd_fmapi_get_pid_access_vectors_req {
	uint32_t start_byte;
	uint32_t num_bytes;
} __attribute__((packed));

/* CXL r4.0 Table 7-165: also the response of 5901h */
struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
} __attribute__((packed));

#define CXLMI_GAE_GMV_OFFSET			0x000
#define CXLMI_GAE_VTV_OFFSET			0x200
#define CXLMI_GAE_PID_ACCESS_VECTORS_SIZE	0x400


/*
 * The VendPrefixL0 enables of a vPPB or a VCS: CXL r4.0 Table 7-168 07h,
 * Table 7-170 02h, Table 7-188 00h and Table 7-189 02h. Bits 7:2 are
 * reserved.
 */
#define CXLMI_VENDPREFIXL0_EGRESS_REQ	(1 << 0)	/* Egress Request/Ingress Completion */
#define CXLMI_VENDPREFIXL0_INGRESS_REQ	(1 << 1)	/* Ingress Request */

/* FSegSz, CXL r4.0 Table 7-83: bits 2:0 of the FAST Segment Size */
#define CXLMI_FAST_SEG_SIZE_MASK	0x07

/*
 * CXL r4.0 Section 7.7.14.4 Get FAST/IDT Capabilities (Opcode 5803h),
 * Tables 7-167 to 7-169. In the request, vPPB Instance 0 is the GAE; in
 * the response, the USP. The vPPB PID list is vppb_pid_list_len PIDs, bits
 * 11:0, at 1Ah: a u8 count, so at most FFh. Table 7-169 prints the length
 * of an entry as "2d": it is 2 bytes. Unlike 570Ch, bytes 6h-9h are the
 * PID list length, the VendPrefixL0 enables and 2 reserved bytes.
 */
struct cxlmi_cmd_fmapi_get_fast_idt_caps_req {
	uint8_t vppb_instance;
	uint8_t rsvd[3];
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp {
	uint8_t vppb_instance;
	uint16_t num_segments;
	uint8_t fast_segment_size;
	uint16_t num_idt;
	uint8_t vppb_pid_list_len;
	uint8_t vendprefixl0;
	uint8_t rsvd[2];
	uint64_t fabric_base;
	uint64_t fabric_limit;
	uint16_t vppb_pid[0xff];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.14.5 Set FAST/IDT Configuration (Opcode 5804h),
 * Table 7-170. Unlike 570Dh, a VendPrefixL0 byte and a reserved one come
 * before FabricBase, which is at 4h.
 */
struct cxlmi_cmd_fmapi_set_fast_idt_config_req {
	uint8_t vppb_instance;
	uint8_t fast_segment_size;
	uint8_t vendprefixl0;
	uint8_t rsvd;
	uint64_t fabric_base;
	uint64_t fabric_limit;
} __attribute__((packed));

/*
 * CXL r4.0 Table 7-173, FAST Segment Entry Format. valid is bit 0 Valid
 * Entry and bit 1 GIM Segment (CXLMI_FAST_SEG_*); intlv (Table 7-84) and
 * gran (Table 7-85) are bits 3:0; dpid_ix is bits 11:0, the DPID if intlv
 * is 0, else the index of the IDT entry of the first GFD of the
 * interleave set.
 */
struct cxlmi_cmd_fmapi_fast_segment_entry {
	uint8_t valid;
	uint8_t intlv;
	uint8_t gran;
	uint8_t rsvd;
	uint16_t dpid_ix;
	uint8_t rsvd2[2];
} __attribute__((packed));

#define CXLMI_FAST_SEG_VALID	(1 << 0)
#define CXLMI_FAST_SEG_GIM	(1 << 1)

/*
 * CXL r4.0 Section 7.7.14.6 Get FAST Segment Entries (Opcode 5805h),
 * Tables 7-171 and 7-172
 */
struct cxlmi_cmd_fmapi_get_fast_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp {
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_fast_segment_entry segment_list[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.14.7 Set FAST Segment Entries (Opcode 5806h), Table
 * 7-174: the list is at 6h
 */
struct cxlmi_cmd_fmapi_set_fast_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_fast_segment_entry segment_list[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.14.8 Get IDT DPID Entries (Opcode 5807h), Tables
 * 7-175 and 7-176. Each DPID is bits 11:0.
 */
struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp {
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint16_t idt_dpid[];
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.14.9 Set IDT DPID Entries (Opcode 5808h), Table
 * 7-177: 2 reserved bytes at 6h, the DPIDs at 8h
 */
struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint8_t rsvd2[2];
	uint16_t idt_dpid[];
} __attribute__((packed));


/*
 * CXL r4.0 Section 7.7.14.10 Proxy GFD Management Command (Opcode 5809h),
 * Tables 7-178 and 7-179, and the proxy flow of Section 3.1.11.1. pbr_id
 * is the PID of the target GFD, bits 11:0. The request and the response
 * are CCI messages (Figure 7-19, header included, little-endian) in host
 * memory, at bus addresses the GAE can reach; the flow carries at most
 * CXLMI_GAE_PROXY_MAX_MSG bytes of each, in DWORDs. Table 7-178 describes
 * Maximum Response Size as the size "at Request Address": the Response
 * Address is meant. csn is the Command Sequence Number, bits 2:0, which
 * with the PID names the proxy thread for 580Ah and 580Bh.
 */
struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req {
	uint16_t pbr_id;
	uint64_t request_addr;
	uint16_t request_size;
	uint64_t response_addr;
	uint16_t max_response_size;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp {
	uint8_t csn;
	uint16_t available_threads;
} __attribute__((packed));

#define CXLMI_GAE_PROXY_CSN_MASK	0x07
/*
 * A CCI message of up to 1024 bytes, header included, each way: a command
 * "of size up to 1024B" (CXL r4.0 Section 3.1.11.1, step 4a), and a
 * response of the length that the DCReq-Last VDM's SeqLen gives, in
 * DWORDs, at most 256 (Sections 3.1.11.4 and 3.1.11.5, Table 3-8)
 */
#define CXLMI_GAE_PROXY_MAX_MSG		0x400

/*
 * The Thread Handle of a proxy thread, CXL r4.0 Tables 7-180 and 7-182:
 * the target PID in bits 11:0, the Command Sequence Number in bits 14:12
 */
#define CXLMI_GAE_PROXY_THREAD(pid, csn) \
	((uint16_t)(((pid) & 0x0fff) | \
		    (((csn) & CXLMI_GAE_PROXY_CSN_MASK) << 12)))

/*
 * CXL r4.0 Section 7.7.14.11 Get Proxy Thread Status (Opcode 580Ah),
 * Tables 7-180 and 7-181. thread is a CXLMI_GAE_PROXY_THREAD(); in_progress
 * is bit 0, set while the GAE tracks the thread.
 */
struct cxlmi_cmd_fmapi_get_proxy_thread_status_req {
	uint16_t thread;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp {
	uint8_t in_progress;
	uint8_t rsvd;
	uint16_t available_threads;
} __attribute__((packed));

#define CXLMI_GAE_PROXY_IN_PROGRESS	(1 << 0)

/*
 * CXL r4.0 Section 7.7.14.12 Cancel Proxy Thread (Opcode 580Bh), Tables
 * 7-182 and 7-183
 */
struct cxlmi_cmd_fmapi_cancel_proxy_thread_req {
	uint16_t thread;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp {
	uint16_t available_threads;
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.15.1 Identify VCS GAE (Opcode 5900h), Table 7-184.
 * The response is that of Identify GAE, Table 7-159:
 * struct cxlmi_cmd_fmapi_identify_gae_rsp.
 */
struct cxlmi_cmd_fmapi_identify_vcs_gae_req {
	uint8_t vcs_id;
	uint8_t start_vppb;
	uint8_t num_vppbs;
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.15.2 Get VCS PID Access Vectors (Opcode 5901h),
 * Table 7-185. The response is that of Get PID Access Vectors, Table
 * 7-165: struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp.
 */
struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req {
	uint8_t vcs_id;
	uint8_t rsvd[3];
	uint32_t start_byte;
	uint32_t num_bytes;
} __attribute__((packed));

/*
 * CXL r4.0 Section 7.7.15.3 Configure VCS PID Access (Opcode 5902h), Table
 * 7-186. pid_operation is the PID in bits 11:0 and the Operation in bits
 * 14:12 (enum cxlmi_gae_pid_operation); bit 15 is reserved. The four ACPI
 * HMAT fields are reserved for operations 1 and 3, and are sent as given.
 */
struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req {
	uint8_t vcs_id;
	uint8_t rsvd;
	uint16_t pid_operation;
	uint64_t latency_base_unit;
	uint16_t latency_entry;
	uint64_t bw_base_unit;
	uint16_t bw_entry;
} __attribute__((packed));

enum cxlmi_gae_pid_operation {
	CXLMI_GAE_PID_OP_ENABLE_GMV = 0,
	CXLMI_GAE_PID_OP_DISABLE_GMV = 1,
	CXLMI_GAE_PID_OP_ENABLE_VTV = 2,
	CXLMI_GAE_PID_OP_DISABLE_VTV = 3,
	CXLMI_GAE_PID_OP_UPDATE_LATENCY_BW = 4,
};

#define CXLMI_GAE_PID_OP_SHIFT	12
#define CXLMI_GAE_PID_OP_MASK	0x07

/*
 * CXL r4.0 Section 7.7.15.4 Get VendPrefixL0 State (Opcode 5903h), Tables
 * 7-187 and 7-188, and Section 7.7.15.5 Set VendPrefixL0 State (Opcode
 * 5904h), Table 7-189. vendprefixl0 is the CXLMI_VENDPREFIXL0_* enables of
 * the VCS; bits 7:2 are reserved.
 */
struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req {
	uint8_t vcs_id;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp {
	uint8_t vendprefixl0;
} __attribute__((packed));

struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req {
	uint8_t vcs_id;
	uint8_t rsvd;
	uint8_t vendprefixl0;
} __attribute__((packed));

#endif
