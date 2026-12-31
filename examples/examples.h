// SPDX-License-Identifier: LGPL-2.1-or-later
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <assert.h>

#include <libcxlmi.h>

#define MiB (1024 * 1024)
#define MIN(a, b) ((a) < (b) ? (a) : (b))

const uint8_t cel_uuid[0x10] = CXLMI_LOG_UUID_CEL;

/* room for more logs than the 7 CXL r4.0 Table 8-250 defines */
const int maxlogs = 10;

typedef enum CxlExtentSelectionPolicy {
    CXL_EXTENT_SELECTION_POLICY_FREE,
    CXL_EXTENT_SELECTION_POLICY_CONTIGUOUS,
    CXL_EXTENT_SELECTION_POLICY_PRESCRIPTIVE,
    CXL_EXTENT_SELECTION_POLICY_ENABLE_SHARED_ACCESS,
    CXL_EXTENT_SELECTION_POLICY__MAX,
} CxlExtentSelectionPolicy;

typedef enum CxlExtentRemovalPolicy {
    CXL_EXTENT_REMOVAL_POLICY_TAG_BASED,
    CXL_EXTENT_REMOVAL_POLICY_PRESCRIPTIVE,
    CXL_EXTENT_REMOVAL_POLICY__MAX,
} CxlExtentRemovalPolicy;

typedef struct {
    uint64_t start_dpa;
    uint64_t len;
} extent;

typedef enum physical_port_control_opcode {
    ASSERT_PERST = 0x00,
    DEASSERT_PERST = 0x01,
    RESET_PPB = 0x02,
    MAX_PPC_OPCODE
} physical_port_control_opcode;

static int parse_supported_logs(struct cxlmi_cmd_get_supported_logs_rsp *pl,
				size_t *cel_size)
{
	int i, j;

	*cel_size = 0;
	printf("Get Supported Logs Response %d\n",
	       pl->num_supported_log_entries);

	for (i = 0; i < pl->num_supported_log_entries; i++) {
		if (!memcmp(pl->entries[i].uuid, cel_uuid, sizeof(cel_uuid)))
			*cel_size = pl->entries[i].log_size;
		/* the Log Identifier, as CXL r4.0 Table 8-250 writes it */
		printf("\t");
		for (j = 0; j < 16; j++)
			printf("%s%02x", j == 4 || j == 6 || j == 8 || j == 10 ?
			       "-" : "", pl->entries[i].uuid[j]);
		printf(" available%s\n",
		       memcmp(pl->entries[i].uuid, cel_uuid, sizeof(cel_uuid)) ?
		       "" : " (CEL)");
	}
	if (*cel_size == 0) {
		return -1;
	}
	return 0;
}

/*
 * The most log data to ask Get Log for at once: a reply of 256 bytes fits
 * any CCI, the smallest Response Message Limit (CXL r4.0 Table 8-218) and
 * the smallest mailbox Linux takes
 */
#define LOG_PAGE_SIZE 256

/*
 * Read the CEL of @cel_size bytes, as Get Supported Logs gives it, into
 * *@cel, which the caller frees: its cel_size / 4 entries. The log may be
 * more than a reply carries, so it is read a page at a time, moving the
 * Offset on each time (CXL r4.0 Section 8.2.10.5.2).
 */
static int read_cel(struct cxlmi_endpoint *ep, size_t cel_size,
		    struct cxlmi_cmd_get_log_cel_rsp **cel)
{
	struct cxlmi_cmd_get_log_req in;
	struct cxlmi_cmd_get_log_cel_rsp *ret;
	size_t offset;
	int rc = 0;

	ret = calloc(cel_size / sizeof(*ret) + 1, sizeof(*ret));
	if (!ret)
		return -1;

	memcpy(in.uuid, cel_uuid, sizeof(in.uuid));
	for (offset = 0; offset < cel_size; offset += in.length) {
		in.offset = offset;
		in.length = MIN(cel_size - offset, LOG_PAGE_SIZE);
		rc = cxlmi_cmd_get_log_cel(ep, NULL, &in,
					   &ret[offset / sizeof(*ret)]);
		if (rc) {
			free(ret);
			return rc;
		}
	}
	*cel = ret;
	return 0;
}

static int support_opcode(struct cxlmi_endpoint *ep, size_t cel_size,
		uint16_t opcode, bool *supported)
{
	struct cxlmi_cmd_get_log_cel_rsp *ret;
	size_t i;
	int rc;

	rc = read_cel(ep, cel_size, &ret);
	if (rc)
		return rc;

	for (i = 0; i < cel_size / sizeof(*ret); i++) {
		if (opcode == ret[i].opcode) {
			*supported = true;
			break;
		}
	}
	free(ret);
	return 0;
}

static inline bool ep_supports_op(struct cxlmi_endpoint *ep, uint16_t opcode)
{
	int rc;
	size_t cel_size;
	struct cxlmi_cmd_get_supported_logs_rsp *gsl;
	bool op_support = false;

	gsl = calloc(1, sizeof(*gsl) + maxlogs * sizeof(*gsl->entries));
	if (!gsl)
		return op_support;

	rc = cxlmi_cmd_get_supported_logs(ep, NULL, gsl, maxlogs);
	if (rc) {
		free(gsl);
		return op_support;
	}

	rc = parse_supported_logs(gsl, &cel_size);
	if (rc) {
		free(gsl);
		return op_support;
	}

	/* we know there is a CEL */
	(void)support_opcode(ep, cel_size, opcode, &op_support);

	free(gsl);
	return op_support;
}
