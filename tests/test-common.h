/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Common test infrastructure for libcxlmi unit tests
 *
 * This header provides shared macros, helper functions, and utilities
 * used across all CXL command set test programs.
 */

#ifndef TEST_COMMON_H
#define TEST_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <libcxlmi.h>

/*
 * Test counters and options - declare in each test file with TEST_DECLARE_COUNTERS
 */
#define TEST_DECLARE_COUNTERS \
	static int tests_run = 0; \
	static int tests_passed = 0; \
	static int tests_failed = 0; \
	static int tests_skipped = 0; \
	static bool verbose = false

/*
 * Tunneling configuration - declare in each test file with TEST_DECLARE_TUNNEL_CONFIG
 *
 * The options add hops to the path, in this order: -P, -p, -m, -l.
 *   No options:           Direct command (no tunneling)
 *   -p <port>:            Through a switch port (DEFINE_CXLMI_TUNNEL_SWITCH)
 *   -l <ld>:              To an LD in an MLD (DEFINE_CXLMI_TUNNEL_MLD)
 *   -p <port> -l <ld>:    Through a switch port to an LD (DEFINE_CXLMI_TUNNEL_SWITCH_MLD)
 *   -m:                   To the LD Pool CCI of an MHD (DEFINE_CXLMI_TUNNEL_MHD)
 *   -p <port> -m:         Through a switch port to the LD Pool CCI of an MHD
 *   -P <pid>:             Fabric Crawl Out to the component with PBR-ID <pid>
 */
#define TEST_DECLARE_TUNNEL_CONFIG \
	static int tunnel_port = -1; \
	static int tunnel_ld = -1; \
	static int tunnel_pid = -1; \
	static bool tunnel_mhd = false; \
	\
	static struct cxlmi_tunnel_info *get_tunnel_info(void) \
	{ \
		static struct cxlmi_tunnel_info ti; \
		int n = 0; \
		\
		memset(&ti, 0, sizeof(ti)); \
		if (tunnel_pid >= 0) \
			ti.hops[n++] = (struct cxlmi_tunnel_hop) { \
				CXLMI_TUNNEL_HOP_PBR_PID, (uint16_t)tunnel_pid }; \
		if (tunnel_port >= 0) \
			ti.hops[n++] = (struct cxlmi_tunnel_hop) { \
				CXLMI_TUNNEL_HOP_PORT, (uint16_t)tunnel_port }; \
		if (tunnel_mhd) \
			ti.hops[n++] = (struct cxlmi_tunnel_hop) { \
				CXLMI_TUNNEL_HOP_LD_POOL, 0 }; \
		if (tunnel_ld >= 0) \
			ti.hops[n++] = (struct cxlmi_tunnel_hop) { \
				CXLMI_TUNNEL_HOP_LD, (uint16_t)tunnel_ld }; \
		/* No tunneling options = direct command */ \
		return n ? &ti : NULL; \
	} \
	\
	static void print_tunnel_config(void) \
	{ \
		if (tunnel_pid < 0 && tunnel_port < 0 && !tunnel_mhd && \
		    tunnel_ld < 0) \
			return; \
		printf("Tunneling:"); \
		if (tunnel_pid >= 0) \
			printf(" PBR-ID %d ->", tunnel_pid); \
		if (tunnel_port >= 0) \
			printf(" switch port %d ->", tunnel_port); \
		if (tunnel_mhd) \
			printf(" MHD LD Pool CCI ->"); \
		if (tunnel_ld >= 0) \
			printf(" LD %d ->", tunnel_ld); \
		printf(" command\n"); \
	} \
	\
	static int parse_tunnel_arg(int argc, char **argv, int argidx) \
	{ \
		if ((strcmp(argv[argidx], "-p") == 0 || \
		     strcmp(argv[argidx], "--port") == 0) && argidx + 1 < argc) { \
			tunnel_port = atoi(argv[argidx + 1]); \
			return 2; \
		} \
		if ((strcmp(argv[argidx], "-l") == 0 || \
		     strcmp(argv[argidx], "--ld") == 0) && argidx + 1 < argc) { \
			tunnel_ld = atoi(argv[argidx + 1]); \
			return 2; \
		} \
		if ((strcmp(argv[argidx], "-P") == 0 || \
		     strcmp(argv[argidx], "--pid") == 0) && argidx + 1 < argc) { \
			tunnel_pid = strtol(argv[argidx + 1], NULL, 0); \
			return 2; \
		} \
		if (strcmp(argv[argidx], "-m") == 0 || \
		    strcmp(argv[argidx], "--mhd") == 0) { \
			tunnel_mhd = true; \
			return 1; \
		} \
		return 0; \
	}

/*
 * Print usage for common tunneling options
 */
static inline void print_tunnel_usage(void)
{
	fprintf(stderr, "\nTunneling options:\n");
	fprintf(stderr, "  -P, --pid <pid>       Fabric Crawl Out to the component with this PBR-ID\n");
	fprintf(stderr, "  -p, --port <num>      Tunnel through this switch port\n");
	fprintf(stderr, "  -m, --mhd             Tunnel to the LD Pool CCI of an MHD\n");
	fprintf(stderr, "  -l, --ld <num>        Tunnel to this LD of an MLD\n");
	fprintf(stderr, "  The hops are taken in that order: e.g. -p 2 -l 1 is port 2, then LD 1\n");
}

/*
 * Test result macros
 */
#define TEST_PASS(name) do { \
	printf("  [PASS] %s\n", name); \
	tests_passed++; \
	tests_run++; \
} while (0)

#define TEST_FAIL(name, reason) do { \
	printf("  [FAIL] %s: %s\n", name, reason); \
	tests_failed++; \
	tests_run++; \
} while (0)

#define TEST_SKIP(name, reason) do { \
	printf("  [SKIP] %s: %s\n", name, reason); \
	tests_skipped++; \
} while (0)

static const uint8_t CEL_UUID[16] = CXLMI_LOG_UUID_CEL;
static const uint8_t VENDOR_DEBUG_UUID[16] = CXLMI_LOG_UUID_VENDOR_DEBUG;

/*
 * Check if return code indicates command not supported: the device's
 * return codes for a command it does not take, or the kernel's refusal to
 * send it. The kernel refuses with an errno of its own, which may be
 * EPERM, ENOTTY, EBUSY, EINVAL or ETIMEDOUT under QEMU, and is not told
 * apart here. A reply that libcxlmi cannot read (-EPROTO) or that lists
 * more than was asked for (-EOVERFLOW) is the device's fault, not a
 * command it lacks: that is a failure.
 */
static inline bool is_unsupported(int rc)
{
	if (rc == CXLMI_RET_UNSUPPORTED ||
	    rc == CXLMI_RET_MBUNSUPPORTED)
		return true;
	return rc < 0 && rc != -EPROTO && rc != -EOVERFLOW;
}

/*
 * The Volatile Capacity that Set Partition Info (4101h) takes to leave the
 * partitioning as it is: "The amount of partitionable capacity that shall
 * be allocated to volatile capacity" (CXL r4.0 Table 8-311). That is not
 * Get Partition Info's Active Volatile Capacity, which "is the sum of the
 * device's Volatile Only capacity and the capacity that is partitioned for
 * volatile use" (Table 8-310), but that less Identify Memory Device's
 * Volatile Only Capacity. All three are in multiples of 256 MB.
 *
 * Returns NULL with the capacity in @vol, or why there is none to write:
 * one of the two could not be read, the device has no partitionable
 * capacity (Partition Alignment 0), or a change is pending, which the
 * same partitioning again would undo.
 */
static inline const char *partition_same_volatile(struct cxlmi_endpoint *ep,
						  struct cxlmi_tunnel_info *ti,
						  uint64_t *vol)
{
	struct cxlmi_cmd_memdev_get_partition_info_rsp part = {0};
	struct cxlmi_cmd_memdev_identify_rsp id = {0};

	if (cxlmi_cmd_memdev_identify(ep, ti, &id))
		return "identify failed";
	if (!id.partition_align)
		return "no partitionable capacity";
	if (cxlmi_cmd_memdev_get_partition_info(ep, ti, &part))
		return "get failed";
	if (part.next_vmem || part.next_pmem)
		return "a partition change is pending";
	if (part.active_vmem < id.volatile_capacity)
		return "less volatile capacity than is volatile only";
	*vol = part.active_vmem - id.volatile_capacity;
	return NULL;
}

/*
 * The State that Set Shutdown State (4204h) takes to leave the Shutdown
 * State as it is: the one Get Shutdown State (4203h) gives, "The current
 * Shutdown State" (CXL r4.0 Table 8-318). A Get that failed gives none,
 * and 0 in its place is "clean" (Table 8-319): written to a device whose
 * state is "dirty", its Dirty Shutdown Count is not incremented at the
 * next Conventional Reset.
 *
 * Returns NULL with the state in @state, or why there is none to write.
 */
static inline const char *shutdown_state_same(struct cxlmi_endpoint *ep,
					      struct cxlmi_tunnel_info *ti,
					      uint8_t *state)
{
	struct cxlmi_cmd_memdev_get_shutdown_state_rsp rsp = {0};
	int rc = cxlmi_cmd_memdev_get_shutdown_state(ep, ti, &rsp);

	if (is_unsupported(rc))
		return "get not supported";
	if (rc)
		return "get failed";
	*state = rsp.state;
	return NULL;
}

/*
 * Convert return code to string for error messages
 */
static inline const char *rc_str(int rc)
{
	if (rc < 0)
		return strerror(-rc);
	return cxlmi_cmd_retcode_tostr(rc);
}

/*
 * Wait for the background operation on the CCI that @ti leads to (NULL:
 * @ep's own) to finish: Background Operation Status (CXL r4.0 Table
 * 8-217) Bit[0] is whether one is in progress, Bits[7:1] its Percentage
 * Complete, so a finished one reads C8h and one that never ran 00h.
 *
 * Returns true once none is in progress; false if one still is at
 * @timeout_ms, or if the status cannot be read, which does not say it is
 * done.
 */
static inline bool wait_for_bg_done(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    int timeout_ms)
{
	struct cxlmi_cmd_bg_op_status_rsp rsp = {0};
	int elapsed = 0;

	while (elapsed < timeout_ms) {
		if (cxlmi_cmd_bg_op_status(ep, ti, &rsp))
			return false;
		if (!(rsp.status & 0x1))
			return true;
		usleep(100000); /* 100ms */
		elapsed += 100;
	}
	return false; /* Timeout */
}

/*
 * Check if return code indicates success for a background operation command
 *
 * Background operations may return:
 *   0                    - Completed synchronously
 *   CXLMI_RET_BACKGROUND - Started as background operation (success)
 */
static inline bool is_bg_success(int rc)
{
	return (rc == 0 || rc == CXLMI_RET_BACKGROUND);
}

/*
 * Print usage information for transport target specification
 */
static inline void print_target_usage(void)
{
	fprintf(stderr, "\nTarget (one of):\n");
	fprintf(stderr, "  <device>              CXL memory device name for ioctl (e.g., mem0)\n");
	fprintf(stderr, "  mctp:<net>,<eid>      MCTP endpoint (e.g., mctp:1,0x1a)\n");
}

/*
 * Open an endpoint supporting both ioctl and MCTP transports
 *
 * Target format:
 *   <device>         - ioctl transport (e.g., "mem0")
 *   mctp:<net>,<eid> - MCTP transport (e.g., "mctp:1,0x1a")
 */
static inline struct cxlmi_endpoint *open_endpoint(struct cxlmi_ctx *ctx,
						   const char *target)
{
	unsigned int net;
	unsigned int eid;

	/* Check for MCTP transport: mctp:<net>,<eid> */
	if (strncmp(target, "mctp:", 5) == 0) {
		if (sscanf(target + 5, "%u,%i", &net, &eid) != 2) {
			fprintf(stderr, "Invalid MCTP target format: %s\n", target);
			fprintf(stderr, "Expected: mctp:<net>,<eid>\n");
			return NULL;
		}
		return cxlmi_open_mctp(ctx, net, (uint8_t)eid);
	}

	/* Default to ioctl transport */
	return cxlmi_open(ctx, target);
}

/*
 * Print test results summary
 */
#define TEST_PRINT_RESULTS() do { \
	printf("\n========================================\n"); \
	printf("  Results: %d passed, %d failed, %d skipped\n", \
	       tests_passed, tests_failed, tests_skipped); \
	printf("========================================\n"); \
} while (0)

/*
 * Get test exit code:
 *   0 = success (at least one pass, no failures)
 *   1 = failure (at least one failure)
 *   2 = skipped (no passes, no failures - all tests skipped)
 */
#define TEST_EXIT_CODE() \
	(tests_failed > 0 ? 1 : (tests_passed > 0 ? 0 : 2))

/*
 * Common main() structure helper - starts test program
 *
 * Use this macro at the start of main() to handle common argument
 * parsing and initialization. Sets up ctx and ep variables.
 */
#define TEST_MAIN_START(test_name, usage_func) \
	struct cxlmi_ctx *ctx; \
	struct cxlmi_endpoint *ep; \
	const char *target = NULL; \
	int rc = 1; \
	int argidx; \
	\
	for (argidx = 1; argidx < argc; argidx++) { \
		if (strcmp(argv[argidx], "-h") == 0 || \
		    strcmp(argv[argidx], "--help") == 0) { \
			usage_func(argv[0]); \
			return 0; \
		} \
		if (strcmp(argv[argidx], "-v") == 0 || \
		    strcmp(argv[argidx], "--verbose") == 0) { \
			verbose = true; \
			continue; \
		} \
		if (argv[argidx][0] == '-') { \
			fprintf(stderr, "Unknown option: %s\n", argv[argidx]); \
			usage_func(argv[0]); \
			return 1; \
		} \
		target = argv[argidx]; \
	} \
	\
	if (!target) { \
		usage_func(argv[0]); \
		return 1; \
	} \
	\
	printf("========================================\n"); \
	printf("  libcxlmi %s Tests\n", test_name); \
	printf("========================================\n"); \
	printf("Target: %s\n", target); \
	\
	ctx = cxlmi_new_ctx(stdout, LOG_WARNING); \
	if (!ctx) { \
		fprintf(stderr, "Failed to create context\n"); \
		return 1; \
	} \
	\
	ep = open_endpoint(ctx, target); \
	if (!ep) { \
		fprintf(stderr, "Failed to open endpoint: %s\n", target); \
		cxlmi_free_ctx(ctx); \
		return 1; \
	}

/*
 * Common main() structure helper - ends test program
 *
 * Use this macro at the end of main() after run_tests(ep).
 */
#define TEST_MAIN_END() \
	TEST_PRINT_RESULTS(); \
	rc = TEST_EXIT_CODE(); \
	cxlmi_close(ep); \
	cxlmi_free_ctx(ctx); \
	return rc

#endif /* TEST_COMMON_H */
