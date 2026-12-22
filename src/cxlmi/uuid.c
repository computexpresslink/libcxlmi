// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * The UUIDs CXL r4.0 defines for event records, logs and features, and
 * their names. The tables are built from the CXLMI_*_UUID_* constants of
 * the public header, so that what the library compares against is what
 * its users send.
 */
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <ccan/array_size/array_size.h>

#include <libcxlmi.h>

#include "private.h"

struct uuid_name {
	uint8_t uuid[16];
	const char *name;
};

static const struct {
	uint8_t uuid[16];
	enum cxlmi_event_record_type type;
} event_records[] = {
	{ CXLMI_EVENT_UUID_GENERAL_MEDIA, CXLMI_EVENT_RECORD_GENERAL_MEDIA },
	{ CXLMI_EVENT_UUID_DRAM, CXLMI_EVENT_RECORD_DRAM },
	{ CXLMI_EVENT_UUID_MEMORY_MODULE, CXLMI_EVENT_RECORD_MEMORY_MODULE },
	{ CXLMI_EVENT_UUID_MEMORY_SPARING, CXLMI_EVENT_RECORD_MEMORY_SPARING },
	{ CXLMI_EVENT_UUID_PHYSICAL_SWITCH, CXLMI_EVENT_RECORD_PHYSICAL_SWITCH },
	{ CXLMI_EVENT_UUID_VIRTUAL_SWITCH, CXLMI_EVENT_RECORD_VIRTUAL_SWITCH },
	{ CXLMI_EVENT_UUID_MLD_PORT, CXLMI_EVENT_RECORD_MLD_PORT },
	{ CXLMI_EVENT_UUID_DYNAMIC_CAPACITY,
	  CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY },
};

/* CXL r4.0 Table 8-250 */
static const struct uuid_name logs[] = {
	{ CXLMI_LOG_UUID_CEL, "Command Effects Log (CEL)" },
	{ CXLMI_LOG_UUID_VENDOR_DEBUG, "Vendor Debug Log" },
	{ CXLMI_LOG_UUID_COMPONENT_STATE_DUMP, "Component State Dump Log" },
	{ CXLMI_LOG_UUID_DDR5_ECS, "DDR5 Error Check Scrub (ECS) Log" },
	{ CXLMI_LOG_UUID_MEDIA_TEST_CAPABILITY, "Media Test Capability Log" },
	{ CXLMI_LOG_UUID_MEDIA_TEST_RESULTS_SHORT,
	  "Media Test Results Short Log" },
	{ CXLMI_LOG_UUID_MEDIA_TEST_RESULTS_LONG,
	  "Media Test Results Long Log" },
};

/*
 * The names of the tables of their Supported Feature Entries; the memory
 * sparing ones add the subclass of Table 8-292, whose "Cacheline — Memory
 * Sparing" is written without its em dash.
 */
static const struct uuid_name features[] = {
	{ CXLMI_FEATURE_UUID_METABITS_STORAGE, "Metabits Storage Feature" },
	{ CXLMI_FEATURE_UUID_SPPR, "sPPR Feature" },
	{ CXLMI_FEATURE_UUID_HPPR, "hPPR Feature" },
	{ CXLMI_FEATURE_UUID_CACHELINE_SPARING,
	  "Cacheline Memory Sparing Feature" },
	{ CXLMI_FEATURE_UUID_ROW_SPARING, "Row Memory Sparing Feature" },
	{ CXLMI_FEATURE_UUID_BANK_SPARING, "Bank Memory Sparing Feature" },
	{ CXLMI_FEATURE_UUID_RANK_SPARING, "Rank Memory Sparing Feature" },
	{ CXLMI_FEATURE_UUID_PATROL_SCRUB,
	  "Device Patrol Scrub Control Feature" },
	{ CXLMI_FEATURE_UUID_DDR5_ECS, "DDR5 ECS Control Feature" },
	{ CXLMI_FEATURE_UUID_CVME_THRESHOLD,
	  "Advanced Programmable Corrected Volatile Memory Error Threshold Feature" },
};

CXLMI_EXPORT enum cxlmi_event_record_type
cxlmi_event_record_uuid_to_type(const uint8_t uuid[16])
{
	size_t i;

	if (!uuid)
		return CXLMI_EVENT_RECORD_UNKNOWN;

	for (i = 0; i < ARRAY_SIZE(event_records); i++)
		if (!memcmp(uuid, event_records[i].uuid, 16))
			return event_records[i].type;

	return CXLMI_EVENT_RECORD_UNKNOWN;
}

CXLMI_EXPORT const char *
cxlmi_event_record_type_tostr(enum cxlmi_event_record_type type)
{
	/*
	 * One case for each enumerator, and no default: -Wswitch then warns
	 * of one that has no string.
	 */
	switch (type) {
	case CXLMI_EVENT_RECORD_UNKNOWN:
		break;
	case CXLMI_EVENT_RECORD_GENERAL_MEDIA:
		return "General Media Event Record";
	case CXLMI_EVENT_RECORD_DRAM:
		return "DRAM Event Record";
	case CXLMI_EVENT_RECORD_MEMORY_MODULE:
		return "Memory Module Event Record";
	case CXLMI_EVENT_RECORD_MEMORY_SPARING:
		return "Memory Sparing Event Record";
	case CXLMI_EVENT_RECORD_PHYSICAL_SWITCH:
		return "Physical Switch Event Record";
	case CXLMI_EVENT_RECORD_VIRTUAL_SWITCH:
		return "Virtual Switch Event Record";
	case CXLMI_EVENT_RECORD_MLD_PORT:
		return "MLD Port Event Record";
	case CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY:
		return "Dynamic Capacity Event Record";
	}

	return "unknown event record";
}

static const char *uuid_name(const struct uuid_name *table, size_t n,
			     const uint8_t uuid[16])
{
	size_t i;

	if (!uuid) {
		errno = EINVAL;
		return NULL;
	}

	for (i = 0; i < n; i++)
		if (!memcmp(uuid, table[i].uuid, 16))
			return table[i].name;

	errno = ENOENT;
	return NULL;
}

CXLMI_EXPORT const char *cxlmi_log_uuid_tostr(const uint8_t uuid[16])
{
	return uuid_name(logs, ARRAY_SIZE(logs), uuid);
}

CXLMI_EXPORT const char *cxlmi_feature_uuid_tostr(const uint8_t uuid[16])
{
	return uuid_name(features, ARRAY_SIZE(features), uuid);
}
