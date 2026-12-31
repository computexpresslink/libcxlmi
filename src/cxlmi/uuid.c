// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * The UUIDs CXL r4.0 defines for event records, and the names of the
 * records. The table is built from the CXLMI_EVENT_UUID_* constants of the
 * public header, so that what the library compares against is what its
 * users send.
 */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <ccan/array_size/array_size.h>

#include <libcxlmi.h>

#include "private.h"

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
