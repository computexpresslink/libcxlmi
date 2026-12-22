// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * G-FAM hardware scenario for libcxlmi
 *
 * Runs the G-FAM commands end to end against a PBR fabric with a G-FAM
 * Device (GFD) and a host's Global Memory Access Endpoint (GAE), CXL r4.0
 * Sections 7.7.2, 7.7.14 and 7.7.15, by every path a fabric has to them:
 *
 *  - fm: on the FM's endpoint, the GFD's FM Interface by Fabric Crawl Out
 *    (5701h) to its PID, and the GAE Management Command Set (59h) on the
 *    PBR switch;
 *  - gae: on the GAE's endpoint, the GAE Command Set (58h) and the GAM
 *    Buffer (0109h, 010Ah), with a GFD Async Message (GAM) received in this
 *    process's memory;
 *  - raw: Proxy GFD Management (5809h-580Bh) by hand, to the GFD's Host
 *    Interface;
 *  - hop: the library's proxy tunnel hop (CXLMI_TUNNEL_HOP_GAE_PROXY),
 *    every command of the Host Interface through the GAE.
 *
 * Each test is named after its opcode and path. What a GFD's Host
 * Interface may leave out (Table 8-308, "O") is skipped with the reason
 * when the GFD does not have it, as are the commands only a GFD sends.
 *
 * FABRIC-CHANGING: run only on a test fabric. It adds and releases dynamic
 * capacity, writes the GFD's DMP, region, SAT, QoS and GDT configuration
 * (and writes back what it read), the GAE's FAST, IDT, GAM Buffer and
 * VendPrefixL0 state, and disables the GFD in the GAE's GFD Mapping Vector
 * for a while. The FM must already own the fabric: the switch and the GFDs
 * claimed, their PIDs and the host's routed, and the GFDs (and an unused
 * PID, for Resources Exhausted) enabled in the GAE's GFD Mapping Vector.
 *
 * The host side needs root: the GAE reads and writes host memory by DMA,
 * at bus addresses taken from /proc/self/pagemap, which assumes no IOMMU
 * (as in a QEMU guest); it also sets Bus Master Enable on the GAE's PCI
 * function.
 *
 * Without a GFD, or a GAE, that side is skipped: the run exits 2 if all of
 * it was skipped.
 */

#include "test-common.h"

#include <fcntl.h>
#include <dirent.h>
#include <time.h>
#include <endian.h>
#include <sys/mman.h>

TEST_DECLARE_COUNTERS;

#define PAGE		4096
/* page A: the raw proxy requests, and a response area for each thread */
#define REQ_OFF(i)	(0x100 * (i))
#define RSP_OFF(i)	(0x400 * ((i) + 1))
#define RSP_ROOM	0x400
#define SENTINEL	0xa5
#define FABRIC_BASE	0x10000000000ULL	/* 1 TB */
#define SEG_SIZE	(64ULL << 30)		/* FSegSz 0: 64 GB */
#define ADD_LEN		(1ULL << 30)		/* 1 GB of dynamic capacity */
#define MAX_EXTENTS	12
#define MAX_TAGS	8
#define CDAT_LEN	0x100
#define MiB		(1ULL << 20)

static struct {
	const char *fm, *gae, *gae_pci;
	int gfd, gfd2, host_pid, spare_pid;
	unsigned int delay_ms;
} opt = {
	.gfd = -1, .gfd2 = -1, .host_pid = 0x010, .spare_pid = 0x2ff,
	.delay_ms = 3000,
};

/*
 * What the fabric was configured with (--expect), checked where given; -1
 * where not. The names are those of QEMU's cxl-gfd and GAE properties.
 */
static struct expect {
	const char *name;
	long long v;
} expect[] = {
	{ "num-dmps", -1 },
	{ "dmp-size", -1 },		/* MiB */
	{ "num-regions", -1 },
	{ "num-grpids", -1 },
	{ "max-extents", -1 },
	{ "max-tags", -1 },
	{ "gdt-per-rpid", -1 },
	{ "gae-threads", -1 },
	{ "gae-max-pids", -1 },
	{ "gae-fast-segments", -1 },
	{ "gae-idt-entries", -1 },
	{ "gam-entries", -1 },
};

enum {
	X_DMPS, X_DMP_SIZE, X_REGIONS, X_GRPIDS, X_EXTENTS, X_TAGS, X_GDT,
	X_THREADS, X_MAX_PIDS, X_FAST_SEGS, X_IDT, X_GAM,
};

/* whether @x was not given, or is @v */
static bool as_expected(int x, long long v)
{
	return expect[x].v < 0 || expect[x].v == v;
}

static const uint8_t tag_t1[0x10] = "libcxlmi gfam T1";

/* what the FM side found, for the host side to check against */
static struct {
	bool up;
	struct cxlmi_cmd_identify_rsp ident;
	struct cxlmi_cmd_memdev_identify_gfd_rsp id;
	struct cxlmi_cmd_memdev_get_gfd_status_rsp status;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp regions;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *added;
	uint8_t cdat[CDAT_LEN];
	uint32_t cdat_len;
	uint64_t cdat_total;
	bool cdat_ok;
	uint16_t grp;
} fm;

static struct {
	bool up;
	uint8_t *a, *b;			/* the proxy page, the GAM page */
	uint64_t a_bus, b_bus;
	uint16_t not_in_gmv;
	/* from Identify GAE, whose response has a vPPB list after them */
	uint16_t pid_support, total_threads;
	uint16_t vppb0_segments;
} host;

static struct cxlmi_tunnel_info gfd_ti;

static bool expect_rc(const char *name, int rc, int want)
{
	char msg[128];

	if (rc == want) {
		TEST_PASS(name);
		return true;
	}
	snprintf(msg, sizeof(msg), "%s, expected %s", rc_str(rc),
		 want ? rc_str(want) : "Success");
	TEST_FAIL(name, msg);
	return false;
}

static bool check(const char *name, bool ok, const char *why)
{
	if (ok)
		TEST_PASS(name);
	else
		TEST_FAIL(name, why);
	return ok;
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(unsigned int ms)
{
	struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };

	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

static bool vec_bit(const uint8_t *vec, unsigned int bit)
{
	return vec[bit / 8] & (1 << (bit % 8));
}

/*
 * FM side, on the FM's endpoint, crawling out to the GFD by PID
 */

/*
 * Identify, then Identify GFD. The gate is Identify (0001h), which a GFD
 * answers even unclaimed (CXL r4.0 Section 7.7.12.2): nothing at the PID
 * that answers it as a GFD (component type 04h) skips the FM side. Past the
 * gate, Identify GFD must succeed: a GFD that the FM has not claimed fails
 * it.
 */
static bool fm_identify(struct cxlmi_endpoint *ep)
{
	const struct cxlmi_cmd_memdev_identify_gfd_rsp *id = &fm.id;
	uint64_t dmp_size = (uint64_t)expect[X_DMP_SIZE].v * MiB;
	bool masks = true;
	int rc, i;

	rc = cxlmi_cmd_identify(ep, &gfd_ti, &fm.ident);
	if (rc || fm.ident.component_type != 0x04) {
		TEST_SKIP("0001h fm: identify", "no GFD at that PID");
		return false;
	}
	TEST_PASS("0001h fm: identify (a GFD, component type 04h)");

	rc = cxlmi_cmd_memdev_identify_gfd(ep, &gfd_ti, &fm.id);
	if (!expect_rc("4900h fm: identify_gfd", rc, 0))
		return false;
	if (verbose)
		printf("           DMPs %u, DC regions %u, GrpIDs %u, total %"
		       PRIu64 " bytes, volatile %" PRIu64 ", persistent %"
		       PRIu64 "\n", id->num_dmps, id->num_dc_regions,
		       id->num_grp_ids, id->total_dynamic_capacity,
		       id->volatile_only_capacity,
		       id->persistent_only_capacity);
	check("4900h fm: DMP, region and Memory Group counts as configured",
	      id->num_dmps >= 1 && id->num_dmps <= 4 &&
	      id->num_dc_regions >= 1 && id->num_dc_regions <= 8 &&
	      id->num_grp_ids >= 1 &&
	      as_expected(X_DMPS, id->num_dmps) &&
	      as_expected(X_REGIONS, id->num_dc_regions) &&
	      as_expected(X_GRPIDS, id->num_grp_ids),
	      "a count out of range, or not as configured");
	check("4900h fm: total capacity is the DMPs'",
	      expect[X_DMPS].v < 0 || expect[X_DMP_SIZE].v < 0 ||
	      id->total_dynamic_capacity ==
	      (uint64_t)expect[X_DMPS].v * dmp_size,
	      "not num-dmps x dmp-size");
	/* Table 8-353 04h: bit 3 "Must be 0"; the scenario uses Free */
	check("4900h fm: policies (Free add, Tag-based release)",
	      !(id->add_capacity_policies & ~0x7) &&
	      (id->add_capacity_policies & CXLMI_GFD_ADD_POLICY_FREE) &&
	      (id->release_capacity_policies &
	       CXLMI_GFD_RELEASE_POLICY_TAG_BASED),
	      "a reserved policy, or one the scenario needs is missing");
	/* Bits 5:0 and 63:52 "shall be 0", and one size at least */
	for (i = 0; i < id->num_dc_regions && i < 8; i++)
		masks &= id->region_blk_sz_mask[i] &&
			!(id->region_blk_sz_mask[i] & 0xfff000000000003fULL);
	for (i = 0; i < id->num_dmps && i < 4; i++)
		masks &= id->dmp_blk_sz_mask[i] &&
			!(id->dmp_blk_sz_mask[i] & 0xfff000000000003fULL);
	check("4900h fm: block size masks", masks,
	      "a mask is 0, or has bits 5:0 or 63:52 set");
	check("4900h fm: volatile and persistent capacity within the total",
	      id->volatile_only_capacity + id->persistent_only_capacity <=
	      id->total_dynamic_capacity, "more than the total");
	return true;
}

/* Get GFD Status: a GFD that answers commands, its media ready */
static void fm_status(struct cxlmi_endpoint *ep)
{
	const struct cxlmi_cmd_memdev_get_gfd_status_rsp *s = &fm.status;
	int rc;

	rc = cxlmi_cmd_memdev_get_gfd_status(ep, &gfd_ti, &fm.status);
	if (!expect_rc("4901h fm: get_gfd_status", rc, 0))
		return;
	check("4901h fm: media ready, no fatal error, no FW halt",
	      !(s->status & (CXLMI_GFD_STATUS_DEVICE_FATAL |
			     CXLMI_GFD_STATUS_FW_HALT)) &&
	      (s->status >> CXLMI_GFD_STATUS_MEDIA_SHIFT &
	       CXLMI_GFD_STATUS_MEDIA_MASK) == 1,
	      "Device Fatal, FW Halt, or media not Ready");
	check("4901h fm: link within its maximum",
	      (s->negotiated_link_width & CXLMI_LINK_FIELD_MASK) <=
	      (s->max_link_width & CXLMI_LINK_FIELD_MASK) &&
	      (s->current_link_speed & CXLMI_LINK_FIELD_MASK) <=
	      (s->max_link_speed & CXLMI_LINK_FIELD_MASK),
	      "a negotiated width or a speed above the maximum");
}

static int get_dmps(struct cxlmi_endpoint *ep,
		    struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp *rsp)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req req = {
		.dmp_cnt = fm.id.num_dmps,
	};

	memset(rsp, 0, sizeof(*rsp));
	return cxlmi_cmd_memdev_get_gfd_dmp_config(ep, &gfd_ti, &req, rsp);
}

/*
 * DMPs: as configured, their lengths add up to the total, their media
 * attributes to the volatile and persistent capacities, and a write-back
 * of what was read changes nothing
 */
static void fm_dmps(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp rsp, again;
	struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *set;
	uint64_t dmp_size = (uint64_t)expect[X_DMP_SIZE].v * MiB;
	uint64_t sum = 0, pm = 0, vm = 0;
	bool units = true, layout = true;
	const struct cxlmi_cmd_memdev_gfd_dmp_config *d;
	int rc, i;

	rc = get_dmps(ep, &rsp);
	if (!expect_rc("4905h fm: get_gfd_dmp_config", rc, 0))
		return;
	for (i = 0; i < rsp.dmps_returned && i < 4; i++) {
		d = &rsp.dmp_configs[i];
		sum += d->len;
		if (d->attributes & CXLMI_DC_REGION_ATTR1_NONVOLATILE)
			pm += d->len;
		else
			vm += d->len;
		units &= d->decode_len == d->len;
		layout &= d->dmp_index == i && d->block_size &&
			(fm.id.dmp_blk_sz_mask[i] & d->block_size) &&
			(expect[X_DMP_SIZE].v < 0 ||
			 (d->base == i * dmp_size && d->len == dmp_size));
	}
	check("4905h fm: every DMP returned", rsp.num_dmps == fm.id.num_dmps &&
	      rsp.dmps_returned == fm.id.num_dmps, "not Identify GFD's count");
	check("4905h fm: DMP index, base, length and block size", layout,
	      "a DMP not where configured, or with a block size its mask lacks");
	check("4905h fm: dmp decode length is the DMP length", units,
	      "a Decode Length differs from its DMP Length");
	check("4905h fm: dmp lengths add up to the total capacity",
	      sum == fm.id.total_dynamic_capacity,
	      "the DMPs do not make up Total Dynamic Capacity");
	check("4905h fm: NonVolatile DMPs make up Persistent Only Capacity",
	      pm == fm.id.persistent_only_capacity &&
	      vm == fm.id.volatile_only_capacity,
	      "the DMPs' attributes do not match Identify GFD's capacities");

	set = calloc(1, sizeof(*set) +
		     rsp.dmps_returned * sizeof(set->dmp_configs[0]));
	if (!set) {
		TEST_FAIL("4906h fm: set_gfd_dmp_config", "out of memory");
		return;
	}
	set->dmp_cnt = rsp.dmps_returned;
	set->start_dmp_index = 0;
	memcpy(set->dmp_configs, rsp.dmp_configs,
	       rsp.dmps_returned * sizeof(set->dmp_configs[0]));
	rc = cxlmi_cmd_memdev_set_gfd_dmp_config(ep, &gfd_ti, set);
	expect_rc("4906h fm: set_gfd_dmp_config (as read)", rc, 0);
	free(set);

	rc = get_dmps(ep, &again);
	if (expect_rc("4905h fm: get_gfd_dmp_config (after 4906h)", rc, 0))
		check("4906h fm: the DMPs are unchanged",
		      !memcmp(&again, &rsp, sizeof(rsp)), "they changed");
}

static int get_regions(struct cxlmi_endpoint *ep,
		       struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp *rsp)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {
		.region_cnt = fm.id.num_dc_regions,
	};

	memset(rsp, 0, sizeof(*rsp));
	return cxlmi_cmd_memdev_get_gfd_dc_region_config(ep, &gfd_ti, &req,
							 rsp);
}

/*
 * DC regions: each in a DMP, with its block size ("On a GFD, DC Region
 * block size and memory attributes shall align with those of the DMP that
 * sources the media capacity", Section 8.2.10.9.10.6), so another block
 * size is Invalid Input; a write-back of what was read changes nothing
 */
/*
 * A power-of-2 block size, other than the region's, that its Supported
 * Block Size Mask has and that divides its base and length: the largest
 * smaller one, else the smallest larger one; 0 if there is none
 */
static uint64_t other_block_size(uint64_t mask,
				 const struct cxlmi_cmd_memdev_gfd_dc_region_config *r)
{
	uint64_t s;

	if (!r->block_size)
		return 0;
	for (s = r->block_size >> 1; s >= 0x40; s >>= 1)
		if (mask & s)
			return s;
	for (s = r->block_size << 1; s && s <= r->region_len; s <<= 1)
		if ((mask & s) && !(r->base % s) && !(r->region_len % s))
			return s;
	return 0;
}

static void fm_regions(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp *rsp = &fm.regions;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp again;
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp dmps;
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req set = { 0 };
	const struct cxlmi_cmd_memdev_gfd_dc_region_config *r;
	bool in_dmp = true, found;
	int rc, i, j, last, checked = 0;
	uint64_t other;

	rc = get_regions(ep, rsp);
	if (!expect_rc("4902h fm: get_gfd_dc_region_config", rc, 0))
		return;
	if (!check("4902h fm: every DC region returned",
		   rsp->num_regions == fm.id.num_dc_regions &&
		   rsp->regions_returned == fm.id.num_dc_regions,
		   "not Identify GFD's count"))
		return;
	check("4902h fm: extents and tags as configured",
	      as_expected(X_EXTENTS, rsp->num_extents_supported) &&
	      as_expected(X_TAGS, rsp->num_tags_supported) &&
	      rsp->num_extents_available <= rsp->num_extents_supported &&
	      rsp->num_tags_available <= rsp->num_tags_supported,
	      "a count not as configured, or more available than supported");

	rc = get_dmps(ep, &dmps);
	for (i = 0; !rc && i < rsp->regions_returned && i < 8; i++) {
		r = &rsp->region_configs[i];
		if (!r->region_len)
			continue;
		found = false;
		for (j = 0; j < dmps.dmps_returned && j < 4; j++) {
			const struct cxlmi_cmd_memdev_gfd_dmp_config *d =
				&dmps.dmp_configs[j];

			found |= r->base >= d->base &&
				r->base + r->region_len <= d->base + d->len &&
				r->block_size == d->block_size;
		}
		in_dmp &= found && r->decode_len >= r->region_len &&
			(fm.id.region_blk_sz_mask[i] & r->block_size);
		checked++;
	}
	check("4902h fm: each region lies in a DMP, with its block size",
	      !rc && checked && in_dmp,
	      "no region configured, a region outside its DMP, or of another block size");

	/*
	 * The last configured region other than region 0, which the scenario
	 * adds capacity to. First a block size the region supports and that
	 * divides its base and length, but not its DMP's, so that only "DC
	 * Region block size ... shall align with those of the DMP" (Section
	 * 8.2.10.9.10.6) is broken; then the region as read.
	 */
	for (last = rsp->regions_returned - 1; last > 0; last--)
		if (last < 8 && rsp->region_configs[last].region_len)
			break;
	if (!last) {
		TEST_SKIP("4903h fm: set_gfd_dc_region_config",
			  "no region but region 0 is configured");
		return;
	}
	r = &rsp->region_configs[last];
	set.region_id = last;
	set.sanitize_on_release = r->sanitize_on_release;
	set.base = r->base;
	set.decode_len = r->decode_len;
	set.region_len = r->region_len;
	other = other_block_size(fm.id.region_blk_sz_mask[last], r);
	if (other) {
		set.block_size = other;
		rc = cxlmi_cmd_memdev_set_gfd_dc_region_config(ep, &gfd_ti, &set);
		expect_rc("4903h fm: set_gfd_dc_region_config (not the DMP block size)",
			  rc, CXLMI_RET_INPUT);
	} else {
		TEST_SKIP("4903h fm: set_gfd_dc_region_config (not the DMP block size)",
			  "the region supports no other block size that fits it");
	}

	set.block_size = r->block_size;
	rc = cxlmi_cmd_memdev_set_gfd_dc_region_config(ep, &gfd_ti, &set);
	expect_rc("4903h fm: set_gfd_dc_region_config (as read)", rc, 0);
	rc = get_regions(ep, &again);
	if (expect_rc("4902h fm: get_gfd_dc_region_config (after 4903h)", rc, 0))
		check("4903h fm: the regions are unchanged",
		      !memcmp(&again, rsp, sizeof(again)), "they changed");
}

static struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *extent_rsp(void)
{
	return calloc(1, sizeof(struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp) +
		      MAX_EXTENTS * sizeof(struct cxlmi_cmd_memdev_gfd_extent));
}

/*
 * 1 GB to a Memory Group, from region 0, tagged T1, where the GFD finds
 * it; the extent list shows it, and the region counters went down
 */
static void fm_add(struct cxlmi_endpoint *ep)
{
	const struct cxlmi_cmd_memdev_gfd_dc_region_config *r0 =
		&fm.regions.region_configs[0];
	struct cxlmi_cmd_memdev_gfd_dc_add_req add = {
		.selection_policy = CXLMI_GFD_SELECTION_FREE,
		.region_num = 0,
		.length = ADD_LEN,
		.max_rsp_extents = MAX_EXTENTS,
	};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req get = {
		.extent_count = 1,
	};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *rsp, *a;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp after;
	bool in_region = true;
	uint64_t sum = 0;
	unsigned int i;
	int rc;

	a = fm.added = extent_rsp();
	rsp = extent_rsp();
	if (!a || !rsp) {
		TEST_FAIL("4907h fm: gfd_dc_add", "out of memory");
		goto out;
	}
	add.grp_id = fm.grp;
	memcpy(add.tag, tag_t1, sizeof(add.tag));
	rc = cxlmi_cmd_memdev_gfd_dc_add(ep, &gfd_ti, &add, a);
	if (!expect_rc("4907h fm: gfd_dc_add (Free, 1 GB, T1)", rc, 0))
		goto out;
	for (i = 0; i < a->extents_returned; i++) {
		const struct cxlmi_cmd_memdev_gfd_extent *e = &a->extents[i];

		sum += e->len;
		in_region &= e->start_dpa >= r0->base &&
			e->start_dpa + e->len <= r0->base + r0->region_len &&
			!(e->len % r0->block_size) &&
			!memcmp(e->tag, tag_t1, sizeof(tag_t1));
	}
	check("4907h fm: the extents added are 1 GB of region 0, tagged T1",
	      a->grp_id == fm.grp && a->extents_returned >= 1 &&
	      a->extents_returned == a->total_extents && sum == ADD_LEN &&
	      in_region, "not 1 GB of T1 in region 0 for the group");
	rc = get_regions(ep, &after);
	if (expect_rc("4902h fm: get_gfd_dc_region_config (after 4907h)", rc, 0))
		check("4907h fm: the extents and the tag are taken",
		      after.num_extents_available + a->total_extents ==
		      fm.regions.num_extents_available &&
		      after.num_tags_available + 1 ==
		      fm.regions.num_tags_available,
		      "the available extents or tags did not go down");

	get.grp_id = fm.grp;
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, &gfd_ti, &get,
							 rsp);
	if (expect_rc("4904h fm: get_gfd_dc_region_extent_lists (count 1)", rc, 0))
		check("4904h fm: the extent list is the add's",
		      rsp->grp_id == fm.grp && rsp->extents_returned == 1 &&
		      rsp->total_extents == a->total_extents &&
		      rsp->list_generation_num == a->list_generation_num &&
		      !memcmp(&rsp->extents[0], &a->extents[0],
			      sizeof(rsp->extents[0])),
		      "not the extents, or the generation, of the add");
out:
	free(rsp);
}

/*
 * Give the host's PID access to the Memory Group, and have the GFD notify
 * it: a GAM to the host's GAE. The SAT entry reads back.
 */
static void fm_sat_notify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *set;
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req get = {
		.sat_entry_count = 1,
	};
	uint8_t buf[sizeof(struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp) +
		    sizeof(uint32_t)];
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *got = (void *)buf;
	uint32_t groups = fm.id.num_grp_ids >= 32 ? ~0U :
		(1U << fm.id.num_grp_ids) - 1;
	int rc;

	set = calloc(1, sizeof(*set) + sizeof(set->updates[0]));
	if (!set) {
		TEST_FAIL("490Dh fm: set_gfd_sat_entry", "out of memory");
		return;
	}
	set->sat_update_count = 1;
	set->updates[0].rpid = opt.host_pid;
	set->updates[0].grp_acc_vec = (1U << fm.grp) | CXLMI_GFD_SAT_NOTIFY_RPID;
	rc = cxlmi_cmd_memdev_set_gfd_sat_entry(ep, &gfd_ti, set);
	expect_rc("490Dh fm: set_gfd_sat_entry (host's PID, Notify RPID)", rc, 0);
	free(set);

	get.start_rpid_index = opt.host_pid;
	memset(buf, 0, sizeof(buf));
	rc = cxlmi_cmd_memdev_get_gfd_sat_entry(ep, &gfd_ti, &get, got);
	if (expect_rc("490Ch fm: get_gfd_sat_entry (host's PID)", rc, 0))
		check("490Ch fm: the host's PID has access to the group alone",
		      got->entries_returned == 1 &&
		      got->start_rpid_index == opt.host_pid &&
		      (got->grp_acc_vec[0] & groups) == 1U << fm.grp,
		      "not the GrpAccVec set");
}

static int list_tags(struct cxlmi_endpoint *ep,
		     struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *tags,
		     const struct cxlmi_cmd_memdev_gfd_tag_info **t1)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {
		.max_tags = MAX_TAGS,
	};
	unsigned int i;
	int rc;

	*t1 = NULL;
	memset(tags, 0, sizeof(*tags) + MAX_TAGS * sizeof(tags->tags_list[0]));
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(ep, &gfd_ti, &req, tags);
	for (i = 0; !rc && i < tags->num_tags_returned && i < MAX_TAGS; i++)
		if (!memcmp(tags->tags_list[i].tag, tag_t1, sizeof(tag_t1)))
			*t1 = &tags->tags_list[i];
	return rc;
}

/* Tags, references, and the release of T1 */
static void fm_tags_release(struct cxlmi_endpoint *ep)
{
	const struct cxlmi_cmd_memdev_gfd_tag_info *t1;
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *tags;
	struct cxlmi_cmd_memdev_gfd_dc_add_reference_req addref;
	struct cxlmi_cmd_memdev_gfd_dc_remove_reference_req rmref;
	struct cxlmi_cmd_memdev_gfd_dc_release_req rel = {
		.flags = CXLMI_GFD_REMOVAL_TAG_BASED,
		.length = ADD_LEN,
		.max_rsp_extents = MAX_EXTENTS,
	};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req get = { 0 };
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *rsp;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp after;
	int rc;

	tags = calloc(1, sizeof(*tags) + MAX_TAGS * sizeof(tags->tags_list[0]));
	rsp = extent_rsp();
	if (!tags || !rsp) {
		TEST_FAIL("490Bh fm: gfd_dc_list_tags", "out of memory");
		goto out;
	}
	rc = list_tags(ep, tags, &t1);
	if (expect_rc("490Bh fm: gfd_dc_list_tags", rc, 0))
		check("490Bh fm: T1 listed, with no FM reference",
		      tags->total_num_tags >= 1 &&
		      tags->num_tags_returned ==
		      (tags->total_num_tags < MAX_TAGS ?
		       tags->total_num_tags : MAX_TAGS) &&
		      t1 && !(t1->flags & CXLMI_GFD_TAG_FM_HOLDS_REFERENCE),
		      "T1 not listed, a count wrong, or a reference held");

	memcpy(addref.tag, tag_t1, sizeof(tag_t1));
	rc = cxlmi_cmd_memdev_gfd_dc_add_reference(ep, &gfd_ti, &addref);
	expect_rc("4909h fm: gfd_dc_add_reference (T1)", rc, 0);
	rc = list_tags(ep, tags, &t1);
	if (expect_rc("490Bh fm: gfd_dc_list_tags (after 4909h)", rc, 0))
		check("4909h fm: the FM holds a reference on T1",
		      t1 && (t1->flags & CXLMI_GFD_TAG_FM_HOLDS_REFERENCE),
		      "no reference");

	memcpy(rmref.tag, tag_t1, sizeof(tag_t1));
	rc = cxlmi_cmd_memdev_gfd_dc_remove_reference(ep, &gfd_ti, &rmref);
	expect_rc("490Ah fm: gfd_dc_remove_reference (T1)", rc, 0);
	rc = list_tags(ep, tags, &t1);
	if (expect_rc("490Bh fm: gfd_dc_list_tags (after 490Ah)", rc, 0))
		check("490Ah fm: the FM's reference on T1 is gone",
		      t1 && !(t1->flags & CXLMI_GFD_TAG_FM_HOLDS_REFERENCE),
		      "still a reference");

	rel.grp_id = fm.grp;
	memcpy(rel.tag, tag_t1, sizeof(tag_t1));
	/*
	 * The response lists "all DC Extents that are mapped to the Memory
	 * Group ID after this command was executed" (Section 8.2.10.9.10.9):
	 * none, T1 being all the group had
	 */
	rc = cxlmi_cmd_memdev_gfd_dc_release(ep, &gfd_ti, &rel, rsp);
	if (expect_rc("4908h fm: gfd_dc_release (Tag-based, T1, 1 GB)", rc, 0))
		check("4908h fm: no extent left in the group",
		      rsp->grp_id == fm.grp && rsp->extents_returned == 0 &&
		      rsp->total_extents == 0, "extents remain");

	get.grp_id = fm.grp;
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, &gfd_ti, &get,
							 rsp);
	if (expect_rc("4904h fm: get_gfd_dc_region_extent_lists (after 4908h)", rc,
		      0))
		check("4908h fm: no extent left", rsp->total_extents == 0,
		      "extents left after the release");
	rc = get_regions(ep, &after);
	if (expect_rc("4902h fm: get_gfd_dc_region_config (after 4908h)", rc, 0))
		check("4908h fm: the extents and the tag are free again",
		      after.num_extents_available ==
		      fm.regions.num_extents_available &&
		      after.num_tags_available ==
		      fm.regions.num_tags_available,
		      "not back to what they were before the add");
out:
	free(tags);
	free(rsp);
}

/* QoS: other values set and read back, then what was read restored */
static void fm_qos(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp ctl, again;
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req set_ctl = {
		.qos_telemetry_control = CXLMI_GFD_QOS_EGRESS_PORT_CONGESTION_EN,
		.egress_moderate_percentage = 30,
		.egress_severe_percentage = 60,
		.backpressure_sample_interval = 7,
		.recmpbasis = 0x1234,
		.completion_collection_interval = 9,
	};
	struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp set_ctl_rsp;
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp status;
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req bw_req = {
		.num_rpids = 1,
	};
	uint8_t bw_buf[sizeof(struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp) + 1];
	uint8_t set_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req) + 1];
	uint8_t set_rsp_buf[sizeof(struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp) + 1];
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *bw = (void *)bw_buf;
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *set_bw = (void *)set_buf;
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp *set_bw_rsp =
		(void *)set_rsp_buf;
	uint8_t was;
	int rc;

	_Static_assert(sizeof(set_ctl) == sizeof(ctl), "one layout");
	_Static_assert(sizeof(set_ctl_rsp) == sizeof(ctl), "one layout");
	rc = cxlmi_cmd_memdev_get_gfd_qos_control(ep, &gfd_ti, &ctl);
	if (expect_rc("490Eh fm: get_gfd_qos_control", rc, 0)) {
		rc = cxlmi_cmd_memdev_set_gfd_qos_control(ep, &gfd_ti, &set_ctl,
							  &set_ctl_rsp);
		if (expect_rc("490Fh fm: set_gfd_qos_control (new values)", rc,
			      0))
			check("490Fh fm: the response has the values set",
			      !memcmp(&set_ctl_rsp, &set_ctl, sizeof(set_ctl)),
			      "not what was set");
		rc = cxlmi_cmd_memdev_get_gfd_qos_control(ep, &gfd_ti, &again);
		if (expect_rc("490Eh fm: get_gfd_qos_control (after 490Fh)", rc,
			      0))
			check("490Fh fm: the values read back",
			      !memcmp(&again, &set_ctl, sizeof(set_ctl)),
			      "not what was set");
		memcpy(&set_ctl, &ctl, sizeof(ctl));
		rc = cxlmi_cmd_memdev_set_gfd_qos_control(ep, &gfd_ti, &set_ctl,
							  &set_ctl_rsp);
		expect_rc("490Fh fm: set_gfd_qos_control (restored)", rc, 0);
	}

	rc = cxlmi_cmd_memdev_get_gfd_qos_status(ep, &gfd_ti, &status);
	if (expect_rc("4910h fm: get_gfd_qos_status", rc, 0))
		check("4910h fm: a Backpressure Average Percentage",
		      status.backpressure_avg_percentage <= 100,
		      "more than 100%");

	bw_req.start_rpid = opt.host_pid;
	rc = cxlmi_cmd_memdev_get_gfd_qos_bw_limit(ep, &gfd_ti, &bw_req, bw);
	if (!expect_rc("4911h fm: get_gfd_qos_bw_limit (host's PID)", rc, 0))
		return;
	check("4911h fm: one RPID, the host's", bw->num_rpids == 1 &&
	      bw->start_rpid == opt.host_pid, "not what was asked for");
	was = bw->qos_limit_fraction[0];

	set_bw->num_rpids = 1;
	set_bw->start_rpid = opt.host_pid;
	set_bw->qos_limit_fraction[0] = (uint8_t)(was + 0x40);
	rc = cxlmi_cmd_memdev_set_gfd_qos_bw_limit(ep, &gfd_ti, set_bw,
						   set_bw_rsp);
	if (expect_rc("4912h fm: set_gfd_qos_bw_limit (a new fraction)", rc, 0))
		check("4912h fm: the response has the fraction set",
		      set_bw_rsp->num_rpids == 1 &&
		      set_bw_rsp->start_rpid == opt.host_pid &&
		      set_bw_rsp->qos_limit_fraction[0] ==
		      set_bw->qos_limit_fraction[0], "not what was set");
	rc = cxlmi_cmd_memdev_get_gfd_qos_bw_limit(ep, &gfd_ti, &bw_req, bw);
	if (expect_rc("4911h fm: get_gfd_qos_bw_limit (after 4912h)", rc, 0))
		check("4912h fm: the fraction reads back",
		      bw->qos_limit_fraction[0] ==
		      set_bw->qos_limit_fraction[0], "not what was set");
	set_bw->qos_limit_fraction[0] = was;
	rc = cxlmi_cmd_memdev_set_gfd_qos_bw_limit(ep, &gfd_ti, set_bw,
						   set_bw_rsp);
	expect_rc("4912h fm: set_gfd_qos_bw_limit (restored)", rc, 0);
}

/*
 * GDT Configuration is the host's: Prohibited on the FM Interface (Table
 * 8-308, "GFD FM Interface ... P" for 4913h and 4914h), so Unsupported
 */
static void fm_gdt(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req get = {
		.rpid = (uint16_t)opt.host_pid,
	};
	struct cxlmi_cmd_memdev_get_gdt_config_rsp got;
	struct cxlmi_cmd_memdev_set_gdt_config_req set = {
		.rpid = (uint16_t)opt.host_pid,
	};
	int rc;

	rc = cxlmi_cmd_memdev_get_gdt_config(ep, &gfd_ti, &get, &got);
	expect_rc("4913h fm: get_gdt_config (Prohibited on the FM Interface)",
		  rc, CXLMI_RET_UNSUPPORTED);
	rc = cxlmi_cmd_memdev_set_gdt_config(ep, &gfd_ti, &set);
	expect_rc("4914h fm: set_gdt_config (Prohibited on the FM Interface)",
		  rc, CXLMI_RET_UNSUPPORTED);
}

/*
 * Read CDAT on the FM Interface: the GFD's own CDAT, for the host side.
 * "Number of Bytes: Size in bytes of returned CDAT Data" (Table 8-307)
 * may be less than asked for: read the rest from Start Byte on.
 */
static void fm_cdat(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_read_cdat_req req = {
		.target_pid = (uint16_t)opt.gfd,
	};
	uint8_t buf[sizeof(struct cxlmi_cmd_read_cdat_rsp) + CDAT_LEN];
	struct cxlmi_cmd_read_cdat_rsp *cdat = (void *)buf;
	char why[64];
	uint32_t len;
	int rc;

	fm.cdat_len = 0;
	do {
		req.start_byte = fm.cdat_len;
		req.num_bytes = CDAT_LEN - fm.cdat_len;
		rc = cxlmi_cmd_read_cdat(ep, &gfd_ti, &req, cdat);
		snprintf(why, sizeof(why), "0702h fm: read_cdat (from byte %u)",
			 fm.cdat_len);
		if (!expect_rc(why, rc, 0))
			return;
		if (!check("0702h fm: CDAT Data within what was asked",
			   cdat->num_bytes &&
			   cdat->num_bytes <= CDAT_LEN - fm.cdat_len &&
			   cdat->total_cdat_size <= CDAT_LEN,
			   "none, or more than asked, or a CDAT larger than read"))
			return;
		memcpy(fm.cdat + fm.cdat_len, cdat->cdat_data, cdat->num_bytes);
		fm.cdat_len += cdat->num_bytes;
	} while (fm.cdat_len < cdat->total_cdat_size);
	fm.cdat_total = cdat->total_cdat_size;

	memcpy(&len, fm.cdat, sizeof(len));
	fm.cdat_ok = check("0702h fm: the CDAT is self-consistent",
			   fm.cdat_len >= 4 && fm.cdat_len == fm.cdat_total &&
			   le32toh(len) == fm.cdat_total,
			   "its header Length is not its Total CDAT Size");
}

static int vcs_gmv(struct cxlmi_endpoint *ep, unsigned int pid, bool *set)
{
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req req = {
		.vcs_id = 0, .start_byte = CXLMI_GAE_GMV_OFFSET + pid / 8,
		.num_bytes = 1,
	};
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp) + 1];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *vec = (void *)buf;
	int rc;

	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(ep, NULL, &req, vec);
	if (!rc)
		*set = vec->num_bytes == 1 && vec_bit(vec->vector_data, pid % 8);
	return rc;
}

static int gmv_op(struct cxlmi_endpoint *ep, unsigned int pid,
		  enum cxlmi_gae_pid_operation op)
{
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req cfg = {
		.vcs_id = 0,
		.latency_base_unit = 1000, .latency_entry = 100,
		.bw_base_unit = 1000, .bw_entry = 100,
	};

	cfg.pid_operation = pid | op << CXLMI_GAE_PID_OP_SHIFT;
	return cxlmi_cmd_fmapi_configure_vcs_pid_access(ep, NULL, &cfg);
}

/*
 * GAE Management, to the PBR switch itself: VCS 0, the host's. What the
 * FM sees of the GAE is what the host sees.
 */
static void fm_gae_management(struct cxlmi_endpoint *ep,
			      struct cxlmi_endpoint *gae)
{
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req id_req = {
		.vcs_id = 0, .start_vppb = 0, .num_vppbs = 1,
	};
	uint8_t id_buf[sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) +
		       sizeof(struct cxlmi_cmd_fmapi_gae_vppb_info)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *id = (void *)id_buf;
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req vec_req = {
		.vcs_id = 0, .num_bytes = 0x40,
	};
	uint8_t vec_buf[sizeof(struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp) +
			0x40];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *vec = (void *)vec_buf;
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req hvec_req = {
		.num_bytes = 0x40,
	};
	uint8_t hvec_buf[sizeof(vec_buf)];
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *hvec =
		(void *)hvec_buf;
	int rc;

	rc = cxlmi_cmd_fmapi_identify_vcs_gae(ep, NULL, &id_req, id);
	if (expect_rc("5900h fm: identify_vcs_gae (VCS 0)", rc, 0) && host.up)
		check("5900h fm: the GAE the host identifies",
		      id->pid_support == host.pid_support &&
		      id->total_threads == host.total_threads &&
		      id->start_vppb == 0 && id->num_vppbs == 1 &&
		      id->vppb_list[0].num_fast_segments ==
		      host.vppb0_segments, "differs from Identify GAE (5800h)");

	vec_req.start_byte = CXLMI_GAE_GMV_OFFSET + opt.gfd / 8;
	rc = cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(ep, NULL, &vec_req,
							vec);
	if (expect_rc("5901h fm: get_vcs_pid_access_vectors (VCS 0)", rc, 0)) {
		check("5901h fm: the GFD is in VCS 0's GMV",
		      vec->num_bytes == 0x40 &&
		      vec_bit(vec->vector_data, opt.gfd % 8),
		      "the GFD's GMV bit is clear");
		if (gae) {
			hvec_req.start_byte = vec_req.start_byte;
			rc = cxlmi_cmd_fmapi_get_pid_access_vectors(gae, NULL,
								    &hvec_req,
								    hvec);
			check("5901h fm: the GMV the host reads (5802h)",
			      !rc && !memcmp(hvec_buf, vec_buf, sizeof(vec_buf)),
			      "differs from Get PID Access Vectors");
		}
	}

	rc = gmv_op(ep, opt.gfd, CXLMI_GAE_PID_OP_UPDATE_LATENCY_BW);
	expect_rc("5902h fm: configure_vcs_pid_access (update latency and bandwidth)",
		  rc, 0);
}

/*
 * VendPrefixL0: what the FM sets, the host's GAE reports as supported
 * (Table 7-159 bits 13:12, "as configured by the FM for this host with the
 * Set VendPrefixL0 State command"), and may enable
 */
static void fm_vendprefixl0(struct cxlmi_endpoint *ep,
			    struct cxlmi_endpoint *gae)
{
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req get = { .vcs_id = 0 };
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp state;
	struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req set = { .vcs_id = 0 };
	const uint8_t both = CXLMI_VENDPREFIXL0_EGRESS_REQ |
		CXLMI_VENDPREFIXL0_INGRESS_REQ;
	struct cxlmi_cmd_fmapi_identify_gae_req id_req = { .num_vppbs = 1 };
	uint8_t id_buf[sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) +
		       sizeof(struct cxlmi_cmd_fmapi_gae_vppb_info)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *id = (void *)id_buf;
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req caps_req = { 0 };
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp caps;
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req cfg = {
		.fast_segment_size = 0,
		.fabric_base = FABRIC_BASE,
		.fabric_limit = FABRIC_BASE + 16 * SEG_SIZE,
	};
	uint8_t was;
	int rc;

	rc = cxlmi_cmd_fmapi_get_vendprefixl0_state(ep, NULL, &get, &state);
	if (!expect_rc("5903h fm: get_vendprefixl0_state (VCS 0)", rc, 0))
		return;
	check("5903h fm: no reserved bit", !(state.vendprefixl0 & ~both),
	      "bits 7:2 set");
	was = state.vendprefixl0;

	set.vendprefixl0 = both;
	rc = cxlmi_cmd_fmapi_set_vendprefixl0_state(ep, NULL, &set);
	expect_rc("5904h fm: set_vendprefixl0_state (both)", rc, 0);
	rc = cxlmi_cmd_fmapi_get_vendprefixl0_state(ep, NULL, &get, &state);
	if (expect_rc("5903h fm: get_vendprefixl0_state (after 5904h)", rc, 0))
		check("5904h fm: the state reads back",
		      state.vendprefixl0 == both, "not what was set");

	if (gae) {
		rc = cxlmi_cmd_fmapi_identify_gae(gae, NULL, &id_req, id);
		if (expect_rc("5800h gae: identify_gae (after 5904h)", rc, 0))
			check("5904h fm: the host's GAE supports VendPrefixL0",
			      (id->pid_support &
			       (CXLMI_GAE_EGRESS_VENDPREFIXL0_SUPPORTED |
				CXLMI_GAE_INGRESS_VENDPREFIXL0_SUPPORTED)) ==
			      (CXLMI_GAE_EGRESS_VENDPREFIXL0_SUPPORTED |
			       CXLMI_GAE_INGRESS_VENDPREFIXL0_SUPPORTED),
			      "Identify GAE bits 13:12 are not set");
		cfg.vendprefixl0 = both;
		rc = cxlmi_cmd_fmapi_set_fast_idt_config(gae, NULL, &cfg);
		expect_rc("5804h gae: set_fast_idt_config (VendPrefixL0 enabled)",
			  rc, 0);
		rc = cxlmi_cmd_fmapi_get_fast_idt_caps(gae, NULL, &caps_req,
						       &caps);
		if (expect_rc("5803h gae: get_fast_idt_caps (after 5804h)", rc, 0))
			check("5804h gae: the host enabled VendPrefixL0",
			      caps.vendprefixl0 == both, "not enabled");
		cfg.vendprefixl0 = 0;
		rc = cxlmi_cmd_fmapi_set_fast_idt_config(gae, NULL, &cfg);
		expect_rc("5804h gae: set_fast_idt_config (VendPrefixL0 disabled)",
			  rc, 0);
	}

	set.vendprefixl0 = was;
	rc = cxlmi_cmd_fmapi_set_vendprefixl0_state(ep, NULL, &set);
	expect_rc("5904h fm: set_vendprefixl0_state (restored)", rc, 0);
}

/*
 * Host side, on the GAE's endpoint
 */

/* a 4 KB page this process and the GAE share: locked, and its bus address */
static void *dma_page(uint64_t *bus)
{
	uint64_t entry;
	void *va;
	int fd;

	va = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
		  MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
	if (va == MAP_FAILED) {
		TEST_FAIL("gae: DMA page", strerror(errno));
		return NULL;
	}
	memset(va, 0, PAGE);
	if (mlock(va, PAGE)) {
		TEST_FAIL("gae: DMA page", "mlock failed: needs root");
		goto fail;
	}
	fd = open("/proc/self/pagemap", O_RDONLY);
	if (fd < 0) {
		TEST_FAIL("gae: DMA page", "cannot open /proc/self/pagemap");
		goto fail;
	}
	if (pread(fd, &entry, sizeof(entry),
		  (off_t)((uintptr_t)va / PAGE) * sizeof(entry)) !=
	    sizeof(entry)) {
		close(fd);
		TEST_FAIL("gae: DMA page", "cannot read /proc/self/pagemap");
		goto fail;
	}
	close(fd);
	/* bit 63: present; bits 54:0: the PFN, 0 without CAP_SYS_ADMIN */
	if (!(entry & (1ULL << 63)) || !(entry & ((1ULL << 55) - 1))) {
		TEST_FAIL("gae: DMA page",
			  "no physical address in /proc/self/pagemap: needs root");
		goto fail;
	}
	*bus = (entry & ((1ULL << 55) - 1)) * PAGE;
	return va;
fail:
	munmap(va, PAGE);
	return NULL;
}

/*
 * Bus Master Enable on the GAE's PCI function, which the GAE needs to reach
 * host memory: --gae-pci, or else the QEMU CXL Switch Mailbox CCI
 * (19E5h:A123h), if there is just one
 */
static bool pci_read_id(const char *dev, const char *file, unsigned int *v)
{
	char path[512], buf[32];
	int fd;
	ssize_t n;

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/%s", dev, file);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	*v = strtoul(buf, NULL, 0);
	return true;
}

static void gae_bus_master(void)
{
	char found[256] = "", path[512];
	unsigned int vendor, device;
	struct dirent *d;
	uint16_t cmd;
	int n = 0, fd;
	DIR *dir;

	if (opt.gae_pci) {
		snprintf(found, sizeof(found), "%s", opt.gae_pci);
	} else {
		dir = opendir("/sys/bus/pci/devices");
		while (dir && (d = readdir(dir))) {
			if (d->d_name[0] == '.' ||
			    !pci_read_id(d->d_name, "vendor", &vendor) ||
			    !pci_read_id(d->d_name, "device", &device) ||
			    vendor != 0x19e5 || device != 0xa123)
				continue;
			snprintf(found, sizeof(found), "%s", d->d_name);
			n++;
		}
		if (dir)
			closedir(dir);
		if (n != 1) {
			printf("  [NOTE] Bus Master Enable not set: %s; see --gae-pci\n",
			       n ? "more than one GAE function" :
			       "no GAE function found");
			return;
		}
	}

	snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/config", found);
	fd = open(path, O_RDWR);
	if (fd < 0 || pread(fd, &cmd, sizeof(cmd), 4) != sizeof(cmd)) {
		TEST_FAIL("gae: bus master enable", "cannot read its config space");
		if (fd >= 0)
			close(fd);
		return;
	}
	cmd = htole16(le16toh(cmd) | (1 << 2));
	if (pwrite(fd, &cmd, sizeof(cmd), 4) != sizeof(cmd))
		TEST_FAIL("gae: bus master enable", "cannot write its config space");
	else
		TEST_PASS("gae: bus master enable");
	close(fd);
}

/* Identify GAE, the gate: no GAE skips the host side */
static bool host_identify(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .num_vppbs = 1 };
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) +
		    sizeof(struct cxlmi_cmd_fmapi_gae_vppb_info)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *rsp = (void *)buf;
	int rc;

	rc = cxlmi_cmd_fmapi_identify_gae(ep, NULL, &req, rsp);
	if (is_unsupported(rc)) {
		TEST_SKIP("5800h gae: identify_gae", "not a GAE");
		return false;
	}
	if (!expect_rc("5800h gae: identify_gae", rc, 0))
		return false;
	host.pid_support = rsp->pid_support;
	host.total_threads = rsp->total_threads;
	host.vppb0_segments = rsp->vppb_list[0].num_fast_segments;
	if (verbose)
		printf("           PIDs %u, threads %u/%u, vPPB 0 FAST segments %u\n",
		       rsp->pid_support & CXLMI_GAE_ENABLED_PIDS_MASK,
		       rsp->available_threads, rsp->total_threads,
		       host.vppb0_segments);
	check("5800h gae: PIDs, threads and FAST segments as configured",
	      rsp->start_vppb == 0 && rsp->num_vppbs == 1 &&
	      as_expected(X_MAX_PIDS,
			  rsp->pid_support & CXLMI_GAE_ENABLED_PIDS_MASK) &&
	      as_expected(X_THREADS, rsp->total_threads) &&
	      as_expected(X_FAST_SEGS, host.vppb0_segments) &&
	      !(rsp->pid_support & 0x8000),
	      "not as configured, or bit 15 set");
	check("5800h gae: proxy threads all available",
	      rsp->total_threads >= 1 &&
	      rsp->available_threads == rsp->total_threads,
	      "a proxy thread is in use, or there is none");
	return true;
}

/*
 * The GFDs and the spare PID are in the GMV, nothing in the VTV; a PID that
 * is not in the GMV, for the FAST
 */
static void host_access_vectors(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req req = {
		.start_byte = CXLMI_GAE_GMV_OFFSET,
		.num_bytes = CXLMI_GAE_PID_VECTOR_SIZE,
	};
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *rsp;
	unsigned int pid, n = 0;
	bool vtv_empty = true;
	int rc;

	rsp = calloc(1, sizeof(*rsp) + CXLMI_GAE_PID_VECTOR_SIZE);
	if (!rsp) {
		TEST_FAIL("5802h gae: get_pid_access_vectors", "out of memory");
		return;
	}
	rc = cxlmi_cmd_fmapi_get_pid_access_vectors(ep, NULL, &req, rsp);
	if (expect_rc("5802h gae: get_pid_access_vectors (GMV)", rc, 0) &&
	    check("5802h gae: the GFDs and the spare PID are in the GMV",
		  rsp->num_bytes == CXLMI_GAE_PID_VECTOR_SIZE &&
		  vec_bit(rsp->vector_data, opt.gfd) &&
		  (opt.gfd2 < 0 || vec_bit(rsp->vector_data, opt.gfd2)) &&
		  vec_bit(rsp->vector_data, opt.spare_pid),
		  "a GMV bit is clear")) {
		for (pid = 0; pid < CXLMI_GAE_PID_VECTOR_SIZE * 8; pid++)
			n += vec_bit(rsp->vector_data, pid);
		check("5802h gae: no more PIDs enabled than supported",
		      n <= (host.pid_support & CXLMI_GAE_ENABLED_PIDS_MASK),
		      "more than Identify GAE's Total Number of Supported Enabled PIDs");
		/* not FFFh, which is reserved (Section 7.7.6.5) */
		for (pid = 1; pid < 0xfff; pid++)
			if (!vec_bit(rsp->vector_data, pid) &&
			    pid != (unsigned int)opt.host_pid)
				break;
		host.not_in_gmv = pid;
	}

	req.start_byte = CXLMI_GAE_VTV_OFFSET;
	memset(rsp, 0, sizeof(*rsp) + CXLMI_GAE_PID_VECTOR_SIZE);
	rc = cxlmi_cmd_fmapi_get_pid_access_vectors(ep, NULL, &req, rsp);
	if (expect_rc("5802h gae: get_pid_access_vectors (VTV)", rc, 0)) {
		for (pid = 0; pid < CXLMI_GAE_PID_VECTOR_SIZE; pid++)
			vtv_empty &= !rsp->vector_data[pid];
		check("5802h gae: the VTV is empty",
		      rsp->num_bytes == CXLMI_GAE_PID_VECTOR_SIZE && vtv_empty,
		      "a VTV bit is set, which the FM did not enable");
	}
	free(rsp);
}

/* FAST/IDT: a FAST at 1 TB, segment 0 to the GFD, IDT entry 0 */
static void host_fast_idt(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req caps_req = { 0 };
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp caps;
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req cfg = {
		.fast_segment_size = 0,
		.fabric_base = FABRIC_BASE,
		.fabric_limit = FABRIC_BASE + 16 * SEG_SIZE,
	};
	uint8_t seg_buf[sizeof(struct cxlmi_cmd_fmapi_set_fast_segment_entries_req) +
			sizeof(struct cxlmi_cmd_fmapi_fast_segment_entry)];
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *seg = (void *)seg_buf;
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req get_seg = {
		.seg_count = 2,
	};
	uint8_t got_seg_buf[sizeof(struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp) +
			    2 * sizeof(struct cxlmi_cmd_fmapi_fast_segment_entry)];
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *got_seg =
		(void *)got_seg_buf;
	uint8_t idt_buf[sizeof(struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req) +
			sizeof(uint16_t)];
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *idt = (void *)idt_buf;
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req get_idt = {
		.idt_entry_count = 1,
	};
	uint8_t get_buf[sizeof(struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp) +
			sizeof(uint16_t)];
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *got = (void *)get_buf;
	bool host_pid = false;
	int rc, i;

	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(ep, NULL, &caps_req, &caps);
	if (expect_rc("5803h gae: get_fast_idt_caps (vPPB 0)", rc, 0)) {
		for (i = 0; i < caps.vppb_pid_list_len; i++)
			host_pid |= (caps.vppb_pid[i] & 0xfff) == opt.host_pid;
		check("5803h gae: FAST and IDT as configured, the host's PID",
		      caps.vppb_instance == 0 &&
		      caps.num_segments == host.vppb0_segments &&
		      as_expected(X_IDT, caps.num_idt) && host_pid,
		      "not as configured, or the Host Edge Port's PID missing");
	}
	rc = cxlmi_cmd_fmapi_set_fast_idt_config(ep, NULL, &cfg);
	expect_rc("5804h gae: set_fast_idt_config (64 GB segments at 1 TB)", rc,
		  0);
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(ep, NULL, &caps_req, &caps);
	if (expect_rc("5803h gae: get_fast_idt_caps (after 5804h)", rc, 0))
		check("5804h gae: the FAST configuration reads back",
		      (caps.fast_segment_size & CXLMI_FAST_SEG_SIZE_MASK) == 0 &&
		      caps.fabric_base == cfg.fabric_base &&
		      caps.fabric_limit == cfg.fabric_limit,
		      "not what was set");

	memset(seg_buf, 0, sizeof(seg_buf));
	seg->seg_count = 1;
	seg->segment_list[0].valid = CXLMI_FAST_SEG_VALID;
	seg->segment_list[0].dpid_ix = opt.gfd;
	rc = cxlmi_cmd_fmapi_set_fast_segment_entries(ep, NULL, seg);
	expect_rc("5806h gae: set_fast_segment_entries (segment 0 to the GFD)",
		  rc, 0);
	if (host.not_in_gmv) {
		seg->segment_list[0].dpid_ix = host.not_in_gmv;
		rc = cxlmi_cmd_fmapi_set_fast_segment_entries(ep, NULL, seg);
		/*
		 * "if the requester is not authorized to access the specified
		 * ID, as advertised by the GMV or VTV" (Section 7.7.14.7)
		 */
		expect_rc("5806h gae: set_fast_segment_entries (a PID not in the GMV)",
			  rc, CXLMI_RET_INPUT);
	}
	memset(got_seg_buf, 0, sizeof(got_seg_buf));
	rc = cxlmi_cmd_fmapi_get_fast_segment_entries(ep, NULL, &get_seg,
						      got_seg);
	if (expect_rc("5805h gae: get_fast_segment_entries (0 and 1)", rc, 0))
		check("5805h gae: segment 0 is the GFD's, segment 1 not valid",
		      got_seg->seg_count == 2 && got_seg->start_seg_index == 0 &&
		      (got_seg->segment_list[0].valid & CXLMI_FAST_SEG_VALID) &&
		      !(got_seg->segment_list[0].valid & CXLMI_FAST_SEG_GIM) &&
		      got_seg->segment_list[0].intlv == 0 &&
		      (got_seg->segment_list[0].dpid_ix & 0xfff) == opt.gfd &&
		      !(got_seg->segment_list[1].valid & CXLMI_FAST_SEG_VALID),
		      "not what was set");

	memset(idt_buf, 0, sizeof(idt_buf));
	idt->idt_entry_count = 1;
	idt->idt_dpid[0] = opt.gfd;
	rc = cxlmi_cmd_fmapi_set_idt_dpid_entries(ep, NULL, idt);
	expect_rc("5808h gae: set_idt_dpid_entries (entry 0 to the GFD)", rc, 0);
	rc = cxlmi_cmd_fmapi_get_idt_dpid_entries(ep, NULL, &get_idt, got);
	if (expect_rc("5807h gae: get_idt_dpid_entries", rc, 0))
		check("5807h gae: IDT entry 0 is the GFD",
		      got->idt_entry_count == 1 && got->idt_dpid[0] == opt.gfd,
		      "not what was set");
}

static int gam_buffer_set(struct cxlmi_endpoint *ep, bool valid,
			  uint8_t tail)
{
	struct cxlmi_cmd_set_gam_buffer_req req = { 0 };

	if (valid)
		req.gam_buffer = CXLMI_GAM_BUFFER_VALID |
			CXLMI_GAM_BUFFER_CLEAR_OVERFLOW |
			(host.b_bus & CXLMI_GAM_BUFFER_ADDR_MASK) |
			(uint64_t)tail << CXLMI_GAM_BUFFER_INDEX_SHIFT;
	return cxlmi_cmd_set_gam_buffer(ep, NULL, &req);
}

/* The GAM Buffer, page B, Tail 0 */
static void host_gam_buffer(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_get_gam_buffer_rsp rsp;
	int rc;

	rc = gam_buffer_set(ep, true, 0);
	expect_rc("010Ah gae: set_gam_buffer (Valid, Tail 0)", rc, 0);
	rc = cxlmi_cmd_get_gam_buffer(ep, NULL, &rsp);
	if (expect_rc("0109h gae: get_gam_buffer", rc, 0))
		check("0109h gae: the GAM Buffer is set, and empty",
		      (rsp.gam_buffer & CXLMI_GAM_BUFFER_VALID) &&
		      (rsp.gam_buffer & CXLMI_GAM_BUFFER_ADDR_MASK) ==
		      (host.b_bus & CXLMI_GAM_BUFFER_ADDR_MASK) &&
		      !(rsp.gam_buffer & CXLMI_GAM_BUFFER_OVERFLOW) &&
		      CXLMI_GAM_BUFFER_INDEX(rsp.gam_buffer) == 0,
		      "not Valid at the address set, overflowed, or not empty");
}

/*
 * After Set GFD SAT Entry: the GFD's GAM, an Extent List Change for the
 * host's PID, is in entry 0. The entry is the payload of GFD to GAE
 * Enhanced Event Notification (Table 8-241), little-endian.
 */
static void host_gam_entry(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req e;
	struct cxlmi_cmd_get_gam_buffer_rsp rsp;
	uint64_t deadline = now_ms() + 2 * opt.delay_ms;
	bool rest_clear = true;
	int rc, i;

	for (;;) {
		rc = cxlmi_cmd_get_gam_buffer(ep, NULL, &rsp);
		if (rc || CXLMI_GAM_BUFFER_INDEX(rsp.gam_buffer) != 0 ||
		    now_ms() > deadline)
			break;
		usleep(10000);
	}
	if (!expect_rc("0109h gae: get_gam_buffer (polled)", rc, 0) ||
	    !check("0109h gae: one GAM received",
		   CXLMI_GAM_BUFFER_INDEX(rsp.gam_buffer) == 1 &&
		   !(rsp.gam_buffer & CXLMI_GAM_BUFFER_OVERFLOW),
		   "the Head Index is not 1, or the buffer overflowed"))
		return;

	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	memcpy(&e, (const void *)host.b, sizeof(e));
	check("0109h gae: the GAM is the GFD's Extent List Change for this host",
	      (le16toh(e.pbr_id) & 0xfff) == opt.gfd &&
	      e.notification_type == CXLMI_GFD_NOTIFY_TYPE_EXTENT_LIST_CHANGE &&
	      le16toh(e.flags) == CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED &&
	      (le16toh(e.rpid) & 0xfff) == opt.host_pid,
	      "PBR_ID, type, Flags or RPID");
	for (i = 0x20; i < PAGE; i++)
		rest_clear &= !host.b[i];
	check("0109h gae: nothing past the one entry", rest_clear,
	      "the GAE wrote past entry 0");
	if (verbose)
		printf("           PBR_ID %03x, type %02x, flags %04x, RPID %03x\n",
		       le16toh(e.pbr_id), e.notification_type,
		       le16toh(e.flags), le16toh(e.rpid));

	rc = gam_buffer_set(ep, true, 1);
	expect_rc("010Ah gae: set_gam_buffer (Tail 1)", rc, 0);
	rc = cxlmi_cmd_get_gam_buffer(ep, NULL, &rsp);
	if (expect_rc("0109h gae: get_gam_buffer (after Tail 1)", rc, 0))
		check("010Ah gae: Head stays at 1, the buffer valid",
		      (rsp.gam_buffer & CXLMI_GAM_BUFFER_VALID) &&
		      CXLMI_GAM_BUFFER_INDEX(rsp.gam_buffer) == 1,
		      "Head moved, or the buffer is not valid");
}

/* The GFD sent a GAM: its bit in the PID Interrupt Vector, cleared */
static void host_pid_interrupts(struct cxlmi_endpoint *ep)
{
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req req = {
		.num_bytes = CXLMI_GAE_PID_VECTOR_SIZE,
		.flags = CXLMI_GAE_PID_IRQ_CLEAR_ON_READ,
	};
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp *rsp;
	bool others = false;
	int rc, i;

	rsp = calloc(1, sizeof(*rsp) + CXLMI_GAE_PID_VECTOR_SIZE);
	if (!rsp) {
		TEST_FAIL("5801h gae: get_pid_interrupt_vector", "out of memory");
		return;
	}
	rc = cxlmi_cmd_fmapi_get_pid_interrupt_vector(ep, NULL, &req, rsp);
	if (expect_rc("5801h gae: get_pid_interrupt_vector (Clear on Read)", rc,
		      0)) {
		for (i = 0; i < CXLMI_GAE_PID_VECTOR_SIZE * 8; i++)
			others |= i != opt.gfd && vec_bit(rsp->vector_data, i);
		check("5801h gae: the GFD's interrupt bit alone is set",
		      rsp->num_bytes == CXLMI_GAE_PID_VECTOR_SIZE &&
		      vec_bit(rsp->vector_data, opt.gfd) && !others,
		      "it is clear, or another is set");
	}
	req.flags = 0;
	rc = cxlmi_cmd_fmapi_get_pid_interrupt_vector(ep, NULL, &req, rsp);
	if (expect_rc("5801h gae: get_pid_interrupt_vector (again)", rc, 0))
		check("5801h gae: the GFD's interrupt bit was cleared",
		      !vec_bit(rsp->vector_data, opt.gfd), "it is still set");
	free(rsp);
}

/* the CCI request message of @opcode with @pl_len bytes of @pl, Figure 7-19 */
static size_t cci_request(uint8_t *at, uint8_t tag, uint16_t opcode,
			  const void *pl, size_t pl_len)
{
	struct cxlmi_cci_msg *m = (struct cxlmi_cci_msg *)at;

	memset(m, 0, sizeof(*m));
	m->tag = tag;
	m->command = opcode & 0xff;
	m->command_set = opcode >> 8;
	m->pl_length[0] = pl_len & 0xff;
	m->pl_length[1] = (pl_len >> 8) & 0xff;
	if (pl_len)
		memcpy(m->payload, pl, pl_len);
	return sizeof(*m) + pl_len;
}

static int proxy_send(struct cxlmi_endpoint *ep, int i, uint16_t pid,
		      uint16_t opcode, const void *pl, size_t pl_len,
		      uint8_t *csn, uint16_t *available)
{
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.pbr_id = pid,
		.request_addr = host.a_bus + REQ_OFF(i),
		.response_addr = host.a_bus + RSP_OFF(i),
		.max_response_size = RSP_ROOM,
	};
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp rsp;
	int rc;

	req.request_size = cci_request(host.a + REQ_OFF(i), 0x40 + i, opcode,
				       pl, pl_len);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	rc = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(ep, NULL, &req, &rsp);
	if (!rc) {
		*csn = rsp.csn;
		if (available)
			*available = rsp.available_threads;
	}
	return rc;
}

static int proxy_start(struct cxlmi_endpoint *ep, int i, uint16_t pid,
		       uint8_t *csn, uint16_t *available)
{
	return proxy_send(ep, i, pid, 0x4900, NULL, 0, csn, available);
}

static int proxy_status(struct cxlmi_endpoint *ep, uint16_t thread,
			bool *in_progress, uint16_t *available)
{
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req req = {
		.thread = thread,
	};
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp rsp;
	int rc;

	rc = cxlmi_cmd_fmapi_get_proxy_thread_status(ep, NULL, &req, &rsp);
	if (!rc) {
		*in_progress = rsp.in_progress & CXLMI_GAE_PROXY_IN_PROGRESS;
		if (available)
			*available = rsp.available_threads;
	}
	return rc;
}

static int proxy_cancel(struct cxlmi_endpoint *ep, uint16_t thread,
			uint16_t *available)
{
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req req = {
		.thread = thread,
	};
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp rsp;
	int rc;

	rc = cxlmi_cmd_fmapi_cancel_proxy_thread(ep, NULL, &req, &rsp);
	if (!rc && available)
		*available = rsp.available_threads;
	return rc;
}

/*
 * Wait for a thread, at most twice the proxy delay: 0, -ETIMEDOUT or rc.
 * A thread that does not complete is cancelled, so that the GAE writes
 * nothing later and the steps after it can start threads to the GFD.
 */
static int proxy_wait(struct cxlmi_endpoint *ep, uint16_t thread)
{
	uint64_t deadline = now_ms() + 2 * opt.delay_ms;
	bool busy = true;
	int rc;

	for (;;) {
		rc = proxy_status(ep, thread, &busy, NULL);
		if (rc || !busy)
			return rc;
		if (now_ms() > deadline)
			break;
		usleep(10000);
	}
	rc = proxy_cancel(ep, thread, NULL);
	if (rc)
		printf("  [NOTE] cancel_proxy_thread of %04x: %s\n", thread,
		       rc_str(rc));
	return -ETIMEDOUT;
}

/* the response message at response area @i, and its payload length */
static const struct cxlmi_cci_msg *proxy_rsp(int i, uint32_t *pl_len)
{
	const struct cxlmi_cci_msg *m = (const void *)(host.a + RSP_OFF(i));

	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	*pl_len = m->pl_length[0] | m->pl_length[1] << 8 |
		(m->pl_length[2] & 0x1f) << 16;
	return m;
}

/* the proxied Identify GFD response at response area @i, as crawl-out's */
static bool proxy_identify_ok(int i)
{
	struct cxlmi_cmd_memdev_identify_gfd_rsp id;
	const struct cxlmi_cci_msg *m;
	uint32_t pl_len;

	m = proxy_rsp(i, &pl_len);
	if (m->category != 1 || m->tag != 0x40 + i || m->command_set != 0x49 ||
	    m->command != 0 || le16toh(m->return_code) != 0 ||
	    pl_len != sizeof(id))
		return false;
	if (!fm.up)
		return true;
	memcpy(&id, m->payload, sizeof(id));
	return id.num_dmps == fm.id.num_dmps &&
		id.num_dc_regions == fm.id.num_dc_regions &&
		le16toh(id.num_grp_ids) == fm.id.num_grp_ids &&
		le16toh(id.add_capacity_policies) ==
		fm.id.add_capacity_policies &&
		le16toh(id.release_capacity_policies) ==
		fm.id.release_capacity_policies &&
		le64toh(id.total_dynamic_capacity) * (256 * MiB) ==
		fm.id.total_dynamic_capacity;
}

/*
 * Proxy GFD Management Command by hand: two threads at once, and the
 * GAE's admission errors while they are in progress
 */
static void host_proxy_raw(struct cxlmi_endpoint *ep)
{
	uint8_t csn0 = 0, csn1 = 0, csn2;
	uint16_t t0, avail = 0;
	bool busy = false, second = false;
	int rc;

	memset(host.a, 0, PAGE);
	rc = proxy_start(ep, 0, opt.gfd, &csn0, &avail);
	if (!expect_rc("5809h raw: proxy_gfd_mgmt_cmd (Identify GFD)", rc, 0))
		return;
	check("5809h raw: a thread taken", avail == host.total_threads - 1,
	      "Number of Available Threads is not one less");
	t0 = CXLMI_GAE_PROXY_THREAD(opt.gfd, csn0);
	rc = proxy_status(ep, t0, &busy, &avail);
	if (expect_rc("580Ah raw: get_proxy_thread_status", rc, 0))
		check("580Ah raw: the thread is in progress",
		      busy && avail == host.total_threads - 1,
		      "done already (is the proxy delay long enough?), or the threads miscounted");

	/* "Only one proxy request may be outstanding per target PID" */
	rc = proxy_start(ep, 1, opt.gfd, &csn2, NULL);
	expect_rc("5809h raw: proxy_gfd_mgmt_cmd (a second to the same GFD)", rc,
		  CXLMI_RET_INPUT);

	if (opt.gfd2 >= 0 && host.total_threads == 2) {
		rc = proxy_start(ep, 1, opt.gfd2, &csn1, &avail);
		second = expect_rc("5809h raw: proxy_gfd_mgmt_cmd (the second GFD)",
				   rc, 0);
		check("5809h raw: no thread left", !second || avail == 0,
		      "Number of Available Threads is not 0");
		/* no thread is left: to a PID in the GMV, with no GFD */
		rc = proxy_start(ep, 2, opt.spare_pid, &csn2, NULL);
		expect_rc("5809h raw: proxy_gfd_mgmt_cmd (no thread left)", rc,
			  CXLMI_RET_RESOURCEEXHAUSTED);
	} else {
		TEST_SKIP("5809h raw: proxy_gfd_mgmt_cmd (the second GFD)",
			  "needs --gfd2 and a GAE of 2 proxy threads");
	}

	rc = proxy_wait(ep, t0);
	if (expect_rc("580Ah raw: get_proxy_thread_status (until done)", rc, 0))
		check("5809h raw: the proxied Identify GFD is crawl-out's",
		      proxy_identify_ok(0), "its response differs");
	if (second) {
		rc = proxy_wait(ep, CXLMI_GAE_PROXY_THREAD(opt.gfd2, csn1));
		if (expect_rc("580Ah raw: get_proxy_thread_status (second GFD)",
			      rc, 0))
			check("5809h raw: the second GFD's response",
			      proxy_identify_ok(1), "a bad response");
	}
	rc = proxy_status(ep, t0, &busy, &avail);
	if (expect_rc("580Ah raw: get_proxy_thread_status (a done thread)", rc,
		      0))
		check("580Ah raw: not tracked once done, every thread free",
		      !busy && avail == host.total_threads,
		      "still in progress, or a thread not freed");
}

/* a GDT entry @idx mapping @blocks blocks of region 0 at FABRIC_BASE */
static void gdt_entry(struct cxlmi_cmd_memdev_gdt_entry *e, uint8_t idx,
		      bool valid, unsigned int block)
{
	const struct cxlmi_cmd_memdev_gfd_dc_region_config *r0 =
		&fm.regions.region_configs[0];

	memset(e, 0, sizeof(*e));
	e->gdt_index = idx;
	if (!valid)
		return;
	e->valid = CXLMI_GDT_ENTRY_VALID;
	e->hpa_base = FABRIC_BASE + block * r0->block_size;
	e->dpa_base = r0->base + block * r0->block_size;
	e->dpa_len = r0->block_size;
}

static void gdt_set_req(struct cxlmi_cmd_memdev_set_gdt_config_req *set,
			uint16_t rpid, uint8_t idx, bool valid)
{
	memset(set, 0, sizeof(*set) + sizeof(set->entries[0]));
	set->rpid = rpid;
	set->gdt_count = 1;
	set->start_gdt_index = idx;
	gdt_entry(&set->entries[0], idx, valid, idx);
}

static int hop_get_gdt(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		       uint8_t idx, struct cxlmi_cmd_memdev_get_gdt_config_rsp *got)
{
	struct cxlmi_cmd_memdev_get_gdt_config_req get = {
		.rpid = (uint16_t)opt.host_pid, .gdt_count = 1,
		.start_gdt_index = idx,
	};

	memset(got, 0, sizeof(*got) + sizeof(got->entries[0]));
	return cxlmi_cmd_memdev_get_gdt_config(ep, ti, &get, got);
}

/* what the host reads through the hop is what the FM reads */
static void host_hop_reads(struct cxlmi_endpoint *ep,
			   struct cxlmi_tunnel_info *ti)
{
	struct cxlmi_cmd_identify_rsp ident;
	struct cxlmi_cmd_memdev_identify_gfd_rsp id;
	struct cxlmi_cmd_memdev_get_gfd_status_rsp status;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp regions;
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req extent_req = {
		.extent_count = MAX_EXTENTS,
	};
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *extent_list;
	struct cxlmi_cmd_read_cdat_req cdat_req = {
		.target_pid = (uint16_t)opt.gfd, .num_bytes = CDAT_LEN,
	};
	uint8_t cdat_buf[sizeof(struct cxlmi_cmd_read_cdat_rsp) + CDAT_LEN];
	struct cxlmi_cmd_read_cdat_rsp *cdat = (void *)cdat_buf;
	uint8_t data[CDAT_LEN];
	char why[160];
	uint32_t len, i, got = 0;
	int rc;

	rc = cxlmi_cmd_identify(ep, ti, &ident);
	if (expect_rc("0001h hop: identify", rc, 0))
		check("0001h hop: the GFD that the FM identifies",
		      ident.component_type == 0x04 &&
		      (!fm.up || ident.serial_num == fm.ident.serial_num),
		      "not a GFD, or another serial number");

	rc = cxlmi_cmd_memdev_identify_gfd(ep, ti, &id);
	if (expect_rc("4900h hop: identify_gfd", rc, 0) && fm.up)
		check("4900h hop: as the FM reads it",
		      !memcmp(&id, &fm.id, sizeof(id)), "it differs");

	rc = cxlmi_cmd_memdev_get_gfd_status(ep, ti, &status);
	if (expect_rc("4901h hop: get_gfd_status", rc, 0) && fm.up)
		check("4901h hop: as the FM reads it",
		      !memcmp(&status, &fm.status, sizeof(status)),
		      "it differs");

	if (fm.up) {
		struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req req = {
			.region_cnt = fm.id.num_dc_regions,
		};

		memset(&regions, 0, sizeof(regions));
		rc = cxlmi_cmd_memdev_get_gfd_dc_region_config(ep, ti, &req,
							       &regions);
		if (expect_rc("4902h hop: get_gfd_dc_region_config", rc, 0))
			check("4902h hop: as the FM reads it (with T1 added)",
			      !memcmp(regions.region_configs,
				      fm.regions.region_configs,
				      sizeof(regions.region_configs)) &&
			      regions.regions_returned ==
			      fm.regions.regions_returned &&
			      regions.num_extents_available +
			      fm.added->total_extents ==
			      fm.regions.num_extents_available,
			      "it differs");

		/* the host has access to the group by its SAT entry */
		extent_list = extent_rsp();
		if (extent_list) {
			extent_req.grp_id = fm.grp;
			rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep,
				ti, &extent_req, extent_list);
			if (expect_rc("4904h hop: get_gfd_dc_region_extent_lists (the host's group)",
				      rc, 0))
				check("4904h hop: T1's extents, as the FM added them",
				      extent_list->grp_id == fm.grp &&
				      extent_list->total_extents ==
				      fm.added->total_extents &&
				      extent_list->extents_returned ==
				      fm.added->extents_returned &&
				      !memcmp(extent_list->extents, fm.added->extents,
					      extent_list->extents_returned *
					      sizeof(extent_list->extents[0])),
				      "not the extents of the add");
			free(extent_list);
		}
	} else {
		TEST_SKIP("4902h hop: get_gfd_dc_region_config",
			  "needs the FM side, to compare with");
		TEST_SKIP("4904h hop: get_gfd_dc_region_extent_lists",
			  "needs the FM side, for capacity and the SAT entry");
	}

	/*
	 * Read CDAT returns "Number of Bytes: Size in bytes of returned CDAT
	 * Data" (Table 8-307), which may be less than asked for: a GFD's
	 * response fits the room the GAE gives it, the Maximum Response Size
	 * of the proxy (Table 7-178). Read the rest from Start Byte on.
	 */
	do {
		cdat_req.start_byte = got;
		cdat_req.num_bytes = CDAT_LEN - got;
		rc = cxlmi_cmd_read_cdat(ep, ti, &cdat_req, cdat);
		snprintf(why, sizeof(why), "0702h hop: read_cdat (from byte %u)",
			 got);
		if (!expect_rc(why, rc, 0))
			return;
		if (!check("0702h hop: CDAT Data within what was asked",
			   cdat->num_bytes && cdat->num_bytes <= CDAT_LEN - got &&
			   cdat->total_cdat_size <= CDAT_LEN,
			   "none, or more than asked, or a CDAT larger than read"))
			return;
		memcpy(data + got, cdat->cdat_data, cdat->num_bytes);
		got += cdat->num_bytes;
	} while (got < cdat->total_cdat_size);

	memcpy(&len, data, sizeof(len));
	for (i = 0; fm.cdat_ok && i < got && i < fm.cdat_len; i++)
		if (data[i] != fm.cdat[i])
			break;
	snprintf(why, sizeof(why),
		 "Total CDAT Size %" PRIu64 " (FM %" PRIu64 "), %u bytes (FM %u), "
		 "header Length %u, first difference at %u",
		 cdat->total_cdat_size, fm.cdat_total, got, fm.cdat_len,
		 le32toh(len), i);
	check("0702h hop: the CDAT the FM reads",
	      got >= 4 && le32toh(len) == got &&
	      (!fm.cdat_ok ||
	       (cdat->total_cdat_size == fm.cdat_total &&
		got == fm.cdat_len && i == got)), why);
}

/*
 * The GDT of the host's own RPID through the hop: set and read back; the
 * totals; another RPID's, refused
 */
static void host_hop_gdt(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti)
{
	uint8_t set_buf[sizeof(struct cxlmi_cmd_memdev_set_gdt_config_req) +
			sizeof(struct cxlmi_cmd_memdev_gdt_entry)];
	struct cxlmi_cmd_memdev_set_gdt_config_req *set = (void *)set_buf;
	struct cxlmi_cmd_memdev_get_gdt_config_req totals = {
		.rpid = (uint16_t)opt.host_pid,
	};
	uint8_t get_buf[sizeof(struct cxlmi_cmd_memdev_get_gdt_config_rsp) +
			sizeof(struct cxlmi_cmd_memdev_gdt_entry)];
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *got = (void *)get_buf;
	const struct cxlmi_cmd_memdev_gdt_entry *e = &set->entries[0];
	int rc;

	memset(get_buf, 0, sizeof(get_buf));
	rc = cxlmi_cmd_memdev_get_gdt_config(ep, ti, &totals, got);
	if (expect_rc("4913h hop: get_gdt_config (totals)", rc, 0))
		check("4913h hop: the GDT entries of an RPID, as configured",
		      got->rpid == opt.host_pid && got->gdt_returned == 0 &&
		      got->total_gdt >= 1 && got->total_gdt <= 8 &&
		      as_expected(X_GDT, got->total_gdt),
		      "not 1 to 8 (Section 7.7.2.4), or not as configured");

	gdt_set_req(set, opt.host_pid, 0, true);
	rc = cxlmi_cmd_memdev_set_gdt_config(ep, ti, set);
	expect_rc("4914h hop: set_gdt_config (own RPID, entry 0)", rc, 0);

	rc = hop_get_gdt(ep, ti, 0, got);
	if (expect_rc("4913h hop: get_gdt_config (own RPID, entry 0)", rc, 0))
		check("4914h hop: the GDT entry reads back",
		      got->rpid == opt.host_pid && got->gdt_returned == 1 &&
		      got->start_gdt_index == 0 &&
		      got->entries[0].gdt_index == 0 &&
		      (got->entries[0].valid & CXLMI_GDT_ENTRY_VALID) &&
		      got->entries[0].hpa_base == e->hpa_base &&
		      got->entries[0].dpa_base == e->dpa_base &&
		      got->entries[0].dpa_len == e->dpa_len &&
		      got->entries[0].intlv == 0,
		      "not what was set");

	/*
	 * The spec does not say whether a host may set another RPID's GDT
	 * (gfam-spec-notes D23; Section 8.2.10.9.10.21 lists no such Invalid
	 * Input): a GFD may keep it to the requester's own, with Invalid
	 * Input, or take it, and then the entry is cleared again
	 */
	set->rpid = opt.host_pid + 1;
	rc = cxlmi_cmd_memdev_set_gdt_config(ep, ti, set);
	if (!check("4914h hop: set_gdt_config (another RPID)",
		   rc == 0 || rc == CXLMI_RET_INPUT, rc_str(rc)))
		return;
	printf("  [NOTE] 4914h hop: another RPID's GDT %s\n",
	       rc ? "refused (Invalid Input)" : "taken");
	if (!rc) {
		gdt_set_req(set, opt.host_pid + 1, 0, false);
		rc = cxlmi_cmd_memdev_set_gdt_config(ep, ti, set);
		expect_rc("4914h hop: set_gdt_config (another RPID, entry 0 cleared)",
			  rc, 0);
	}
}

/*
 * What the Host Interface may leave out (Table 8-308, "GFD Host
 * Interface ... O"): read through the hop, it is Unsupported or it works.
 * Its writes are not sent: they would change the GFD if it took them.
 */
static void host_hop_optional(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti)
{
	static const struct {
		const char *name;
	} writes[] = {
		{ "4903h hop: set_gfd_dc_region_config" },
		{ "4906h hop: set_gfd_dmp_config" },
		{ "4907h hop: gfd_dc_add" },
		{ "4908h hop: gfd_dc_release" },
		{ "4909h hop: gfd_dc_add_reference" },
		{ "490Ah hop: gfd_dc_remove_reference" },
		{ "490Dh hop: set_gfd_sat_entry" },
		{ "490Fh hop: set_gfd_qos_control" },
		{ "4912h hop: set_gfd_qos_bw_limit" },
	};
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req dmp_req = { .dmp_cnt = 1 };
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp dmp;
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req tags_req = { 0 };
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp tags;
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req sat_req = {
		.sat_entry_count = 1, .start_rpid_index = (uint16_t)opt.host_pid,
	};
	uint8_t sat_buf[sizeof(struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp) +
			sizeof(uint32_t)];
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp ctl;
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp status;
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req bw_req = {
		.num_rpids = 1, .start_rpid = (uint16_t)opt.host_pid,
	};
	uint8_t bw_buf[sizeof(struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp) + 1];
	const char *why = "Optional on the Host Interface (Table 8-308): this GFD "
		"does not have it";
	struct {
		const char *name;
		int rc;
	} reads[6];
	size_t i;

	reads[0].name = "4905h hop: get_gfd_dmp_config";
	reads[0].rc = cxlmi_cmd_memdev_get_gfd_dmp_config(ep, ti, &dmp_req, &dmp);
	reads[1].name = "490Bh hop: gfd_dc_list_tags";
	reads[1].rc = cxlmi_cmd_memdev_gfd_dc_list_tags(ep, ti, &tags_req, &tags);
	reads[2].name = "490Ch hop: get_gfd_sat_entry";
	reads[2].rc = cxlmi_cmd_memdev_get_gfd_sat_entry(ep, ti, &sat_req,
							 (void *)sat_buf);
	reads[3].name = "490Eh hop: get_gfd_qos_control";
	reads[3].rc = cxlmi_cmd_memdev_get_gfd_qos_control(ep, ti, &ctl);
	reads[4].name = "4910h hop: get_gfd_qos_status";
	reads[4].rc = cxlmi_cmd_memdev_get_gfd_qos_status(ep, ti, &status);
	reads[5].name = "4911h hop: get_gfd_qos_bw_limit";
	reads[5].rc = cxlmi_cmd_memdev_get_gfd_qos_bw_limit(ep, ti, &bw_req,
							    (void *)bw_buf);
	for (i = 0; i < sizeof(reads) / sizeof(reads[0]); i++) {
		if (reads[i].rc == CXLMI_RET_UNSUPPORTED)
			TEST_SKIP(reads[i].name, why);
		else
			expect_rc(reads[i].name, reads[i].rc, 0);
	}
	for (i = 0; i < sizeof(writes) / sizeof(writes[0]); i++)
		TEST_SKIP(writes[i].name, "not sent: a write that is Optional on "
			  "the Host Interface (Table 8-308); sent on the FM "
			  "Interface instead");
}

/*
 * Through the library's proxy hop: every command of the Host Interface
 * (Table 8-308, "GFD Host Interface ... M": 4900h, 4901h, 4902h, 4904h,
 * 4913h, 4914h; Table 8-215: 0001h, 0702h), compared with the FM's view
 */
static void host_proxy_hop(struct cxlmi_endpoint *ep)
{
	struct cxlmi_tunnel_info ti = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, (uint16_t)opt.gfd });
	int rc;

	memset(host.a, 0, PAGE);
	rc = cxlmi_endpoint_set_proxy_buffer(ep, host.a, host.a_bus,
					     CXLMI_PROXY_BUFFER_SIZE);
	if (!expect_rc("hop: set_proxy_buffer", rc, 0))
		return;

	host_hop_reads(ep, &ti);
	if (fm.up)
		host_hop_gdt(ep, &ti);
	else
		TEST_SKIP("4914h hop: set_gdt_config",
			  "needs the FM side, for a DC region");
	host_hop_optional(ep, &ti);

	rc = cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
	expect_rc("hop: set_proxy_buffer (none)", rc, 0);
}

/*
 * The GFD pulls the request with a UCPull, which the GAE refuses once the
 * GFD is disabled in the GMV (CXL r4.0 Section 3.1.11.1: "If at any point
 * the GAE disables the GFD access vector, ... any UCPull shall be replied
 * to with a DML-Fail VDM"): a proxied Set GDT Configuration, the GFD
 * disabled in the GMV before it is due, never reaches the GFD. The thread stays In Progress until it is cancelled, the
 * response area is not written, and the entry, read back once the GFD is
 * enabled again, was not set.
 */
static void host_proxy_order(struct cxlmi_endpoint *ep,
			     struct cxlmi_endpoint *fm_ep)
{
	struct cxlmi_tunnel_info ti = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, (uint16_t)opt.gfd });
	uint8_t set_buf[sizeof(struct cxlmi_cmd_memdev_set_gdt_config_req) +
			sizeof(struct cxlmi_cmd_memdev_gdt_entry)];
	struct cxlmi_cmd_memdev_set_gdt_config_req *set = (void *)set_buf;
	uint8_t get_buf[sizeof(struct cxlmi_cmd_memdev_get_gdt_config_rsp) +
			sizeof(struct cxlmi_cmd_memdev_gdt_entry)];
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *got = (void *)get_buf;
	bool busy = false, in_gmv = true, untouched = true;
	uint16_t thread, avail = 0;
	uint8_t csn = 0;
	int rc, i;

	if (!fm_ep || !fm.up) {
		TEST_SKIP("5809h raw: proxied 4914h, GFD disabled in the GMV",
			  "needs the FM side, to disable the GFD");
		return;
	}

	/* entry 1, which nothing set */
	gdt_set_req(set, opt.host_pid, 1, true);
	memset(host.a, 0, PAGE);
	memset(host.a + RSP_OFF(0), SENTINEL, RSP_ROOM);
	rc = proxy_send(ep, 0, opt.gfd, 0x4914, set_buf, sizeof(set_buf), &csn,
			NULL);
	if (!expect_rc("5809h raw: proxy_gfd_mgmt_cmd (Set GDT Configuration)",
		       rc, 0))
		return;
	thread = CXLMI_GAE_PROXY_THREAD(opt.gfd, csn);

	rc = gmv_op(fm_ep, opt.gfd, CXLMI_GAE_PID_OP_DISABLE_GMV);
	expect_rc("5902h fm: configure_vcs_pid_access (disable the GFD)", rc, 0);
	rc = vcs_gmv(fm_ep, opt.gfd, &in_gmv);
	if (expect_rc("5901h fm: get_vcs_pid_access_vectors (after the disable)",
		      rc, 0))
		check("5902h fm: the GFD is out of the GMV", !in_gmv,
		      "its bit is still set");

	sleep_ms(2 * opt.delay_ms);
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	for (i = 0; i < RSP_ROOM; i++)
		untouched &= host.a[RSP_OFF(0) + i] == SENTINEL;
	check("5809h raw: nothing written once the GFD is disabled", untouched,
	      "the response area was written");
	rc = proxy_status(ep, thread, &busy, NULL);
	if (expect_rc("580Ah raw: get_proxy_thread_status (GFD disabled)", rc, 0))
		check("580Ah raw: the thread is still in progress", busy,
		      "it completed without a response");
	rc = proxy_cancel(ep, thread, &avail);
	if (expect_rc("580Bh raw: cancel_proxy_thread (GFD disabled)", rc, 0))
		check("580Bh raw: the thread is free", avail ==
		      host.total_threads, "not every thread is available");

	rc = gmv_op(fm_ep, opt.gfd, CXLMI_GAE_PID_OP_ENABLE_GMV);
	expect_rc("5902h fm: configure_vcs_pid_access (enable the GFD again)",
		  rc, 0);
	rc = vcs_gmv(fm_ep, opt.gfd, &in_gmv);
	if (expect_rc("5901h fm: get_vcs_pid_access_vectors (after the enable)",
		      rc, 0))
		check("5902h fm: the GFD is in the GMV again", in_gmv,
		      "its bit is clear");

	memset(host.a, 0, PAGE);
	rc = cxlmi_endpoint_set_proxy_buffer(ep, host.a, host.a_bus,
					     CXLMI_PROXY_BUFFER_SIZE);
	if (!expect_rc("hop: set_proxy_buffer", rc, 0))
		return;
	rc = hop_get_gdt(ep, &ti, 1, got);
	if (expect_rc("4913h hop: get_gdt_config (entry 1)", rc, 0))
		check("5809h raw: the disabled GFD never took the Set GDT Configuration",
		      got->gdt_returned == 1 && got->entries[0].gdt_index == 1 &&
		      !(got->entries[0].valid & CXLMI_GDT_ENTRY_VALID),
		      "entry 1 is valid: the GAE sent the request");
	rc = cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
	expect_rc("hop: set_proxy_buffer (none)", rc, 0);
}

/* A thread cancelled before it completes writes nothing */
static void host_proxy_cancel(struct cxlmi_endpoint *ep)
{
	uint8_t csn = 0;
	uint16_t thread, avail = 0;
	bool untouched = true, busy = true;
	int rc, i;

	memset(host.a, 0, PAGE);
	memset(host.a + RSP_OFF(0), SENTINEL, RSP_ROOM);
	rc = proxy_start(ep, 0, opt.gfd, &csn, NULL);
	if (!expect_rc("5809h raw: proxy_gfd_mgmt_cmd (to cancel)", rc, 0))
		return;
	thread = CXLMI_GAE_PROXY_THREAD(opt.gfd, csn);
	rc = proxy_cancel(ep, thread, &avail);
	if (!expect_rc("580Bh raw: cancel_proxy_thread", rc, 0))
		return;
	check("580Bh raw: the thread is free", avail == host.total_threads,
	      "not every thread is available");

	sleep_ms(2 * opt.delay_ms);
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	for (i = 0; i < RSP_ROOM; i++)
		untouched &= host.a[RSP_OFF(0) + i] == SENTINEL;
	check("580Bh raw: nothing written after the cancel", untouched,
	      "the response area was written");
	rc = proxy_status(ep, thread, &busy, NULL);
	if (expect_rc("580Ah raw: get_proxy_thread_status (cancelled)", rc, 0))
		check("580Ah raw: the cancelled thread is done", !busy,
		      "still in progress");
}

/* What no GFD, or no QEMU, path carries */
static void not_covered(void)
{
	TEST_SKIP("0107h -: gfd_enhanced_event_notification",
		  "sent by a GFD to its FM, which no path carries (gfam-spec-notes D9): mock tests only");
	TEST_SKIP("0108h -: gfd_to_gae_enhanced_event_notification",
		  "sent by a GFD to a GAE as a GAM, which this program reads from the GAM Buffer (0109h gae): mock tests only");
	TEST_SKIP("49xxh direct: a GFD's own MCTP CCI",
		  "optional (Section 7.7.2.3), and no fabric here has one: fake-transport tests only");
}

static struct cxlmi_endpoint *open_ep(struct cxlmi_ctx *ctx, const char *who,
				      const char *target)
{
	struct cxlmi_endpoint *ep;
	char name[64];
	int rc;

	snprintf(name, sizeof(name), "%s: open %s", who, target);
	ep = open_endpoint(ctx, target);
	if (!ep) {
		TEST_SKIP(name, "cannot open the endpoint");
		return NULL;
	}
	/* the GAE and GAE Management command sets are FM-API */
	rc = cxlmi_endpoint_enable_fmapi(ep);
	if (rc) {
		TEST_FAIL(name, rc_str(rc));
		cxlmi_close(ep);
		return NULL;
	}
	return ep;
}

static void usage(const char *progname)
{
	fprintf(stderr, "Usage: %s [options] --gfd <pid> [--fm <target>] [--gae <target>]\n",
		progname);
	fprintf(stderr, "\nRuns the G-FAM commands against a test fabric. FABRIC-CHANGING:\n");
	fprintf(stderr, "run only on a test fabric. The host side needs root.\n");
	fprintf(stderr, "\nOptions:\n");
	fprintf(stderr, "  --fm <target>           The FM's endpoint, a PBR switch\n");
	fprintf(stderr, "  --gae <target>          The host's GAE endpoint\n");
	fprintf(stderr, "  --gfd <pid>             The PID of a claimed, routed GFD\n");
	fprintf(stderr, "  --gfd2 <pid>            The PID of a second one (optional)\n");
	fprintf(stderr, "  --host-pid <pid>        The host's PID (default 0x010)\n");
	fprintf(stderr, "  --spare-pid <pid>       A PID in the host's GMV with no GFD\n");
	fprintf(stderr, "                          (default 0x2ff)\n");
	fprintf(stderr, "  --proxy-delay-ms <ms>   How long the GAE takes to proxy a\n");
	fprintf(stderr, "                          command (default 3000; over MCTP,\n");
	fprintf(stderr, "                          at most 3000)\n");
	fprintf(stderr, "  --gae-pci <bdf>         The GAE's PCI function, to set Bus\n");
	fprintf(stderr, "                          Master Enable on\n");
	fprintf(stderr, "  --expect <name>=<n>,... What the fabric was configured with,\n");
	fprintf(stderr, "                          to check against: num-dmps,\n");
	fprintf(stderr, "                          dmp-size (MiB), num-regions,\n");
	fprintf(stderr, "                          num-grpids, max-extents, max-tags,\n");
	fprintf(stderr, "                          gdt-per-rpid, gae-threads,\n");
	fprintf(stderr, "                          gae-max-pids, gae-fast-segments,\n");
	fprintf(stderr, "                          gae-idt-entries, gam-entries\n");
	fprintf(stderr, "  -v, --verbose           Show detailed response data\n");
	fprintf(stderr, "  -h, --help              Show this help\n");
	print_target_usage();
	fprintf(stderr, "\nExample:\n");
	fprintf(stderr, "  %s --fm mctp:1,11 --gae mctp:1,8 --gfd 0x200 --gfd2 0x201\n",
		progname);
}

/* @list: name=value, comma separated */
static bool parse_expect(const char *list)
{
	char *copy = strdup(list), *item, *save = NULL, *eq, *end;
	bool ok = copy != NULL;
	size_t i;

	for (item = copy ? strtok_r(copy, ",", &save) : NULL; ok && item;
	     item = strtok_r(NULL, ",", &save)) {
		eq = strchr(item, '=');
		if (!eq)
			ok = false;
		else
			*eq = '\0';
		for (i = 0; ok && i < sizeof(expect) / sizeof(expect[0]); i++)
			if (!strcmp(item, expect[i].name))
				break;
		if (!ok || i == sizeof(expect) / sizeof(expect[0])) {
			ok = false;
			break;
		}
		expect[i].v = strtoll(eq + 1, &end, 0);
		ok = *end == '\0' && expect[i].v >= 0;
	}
	free(copy);
	return ok;
}

static bool parse(int argc, char **argv)
{
	int i;

	for (i = 1; i < argc; i++) {
		const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;

		if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) {
			verbose = true;
			continue;
		}
		if (!v)
			return false;
		if (!strcmp(a, "--fm"))
			opt.fm = v;
		else if (!strcmp(a, "--gae"))
			opt.gae = v;
		else if (!strcmp(a, "--gae-pci"))
			opt.gae_pci = v;
		else if (!strcmp(a, "--gfd"))
			opt.gfd = strtol(v, NULL, 0);
		else if (!strcmp(a, "--gfd2"))
			opt.gfd2 = strtol(v, NULL, 0);
		else if (!strcmp(a, "--host-pid"))
			opt.host_pid = strtol(v, NULL, 0);
		else if (!strcmp(a, "--spare-pid"))
			opt.spare_pid = strtol(v, NULL, 0);
		else if (!strcmp(a, "--proxy-delay-ms"))
			opt.delay_ms = strtoul(v, NULL, 0);
		else if (!strcmp(a, "--expect")) {
			if (!parse_expect(v))
				return false;
		} else
			return false;
		i++;
	}
	return opt.gfd >= 0 && opt.gfd < 0xfff && opt.gfd2 < 0xfff &&
		opt.host_pid >= 0 && opt.host_pid < 0xfff &&
		opt.spare_pid >= 0 && opt.spare_pid < 0xfff &&
		(opt.fm || opt.gae);
}

int main(int argc, char **argv)
{
	struct cxlmi_endpoint *fm_ep = NULL, *gae_ep = NULL;
	struct cxlmi_ctx *ctx;
	unsigned int timeout;
	int i, rc;

	for (i = 1; i < argc; i++)
		if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage(argv[0]);
			return 0;
		}
	if (!parse(argc, argv)) {
		usage(argv[0]);
		return 1;
	}

	printf("========================================\n");
	printf("  libcxlmi G-FAM Scenario\n");
	printf("========================================\n");
	printf("FM: %s, GAE: %s, GFD: PID %03x", opt.fm ? opt.fm : "none",
	       opt.gae ? opt.gae : "none", opt.gfd);
	if (opt.gfd2 >= 0)
		printf(", %03x", opt.gfd2);
	printf("\n");

	ctx = cxlmi_new_ctx(stdout, LOG_WARNING);
	if (!ctx) {
		fprintf(stderr, "Failed to create context\n");
		return 1;
	}
	gfd_ti = (struct cxlmi_tunnel_info)CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_PBR_PID, (uint16_t)opt.gfd });

	printf("\n[FM: the GFD, by Fabric Crawl Out]\n");
	if (opt.fm)
		fm_ep = open_ep(ctx, "fm", opt.fm);
	else
		TEST_SKIP("fm", "no --fm");
	if (fm_ep && fm_identify(fm_ep)) {
		fm.up = true;
		fm.grp = fm.id.num_grp_ids > 3 ? 3 : fm.id.num_grp_ids - 1;
		fm_status(fm_ep);
		fm_dmps(fm_ep);
		fm_regions(fm_ep);
		fm_add(fm_ep);
		fm_cdat(fm_ep);
		fm_gdt(fm_ep);
	}

	printf("\n[Host: the GAE]\n");
	if (opt.gae)
		gae_ep = open_ep(ctx, "gae", opt.gae);
	else
		TEST_SKIP("gae", "no --gae");
	if (gae_ep && host_identify(gae_ep)) {
		/*
		 * one timeout bounds each command, and the wait for a proxied
		 * one, checked between its polls
		 */
		timeout = 2 * opt.delay_ms;
		if (timeout < 3000)
			timeout = 3000;
		rc = cxlmi_endpoint_set_timeout(gae_ep, timeout);
		if (!expect_rc("gae: timeout of twice the proxy delay", rc, 0))
			goto done;
		host.a = dma_page(&host.a_bus);
		host.b = host.a ? dma_page(&host.b_bus) : NULL;
		if (host.a && host.b) {
			host.up = true;
			gae_bus_master();
			host_access_vectors(gae_ep);
			host_fast_idt(gae_ep);
			host_gam_buffer(gae_ep);
		}
	}

	if (fm.up) {
		printf("\n[FM: the GFD notifies the host]\n");
		fm_sat_notify(fm_ep);
	}
	if (host.up) {
		printf("\n[Host: the GAM]\n");
		if (fm.up) {
			host_gam_entry(gae_ep);
			host_pid_interrupts(gae_ep);
		} else {
			TEST_SKIP("0109h gae: the GAM", "needs the FM side");
		}

		printf("\n[Host: the GFD's Host Interface, through the proxy hop]\n");
		host_proxy_hop(gae_ep);
		printf("\n[Host: Proxy GFD Management by hand]\n");
		host_proxy_raw(gae_ep);
		host_proxy_order(gae_ep, fm.up ? fm_ep : NULL);
		host_proxy_cancel(gae_ep);
	}

	if (fm.up) {
		printf("\n[FM: tags, release, QoS]\n");
		fm_tags_release(fm_ep);
		fm_qos(fm_ep);
	}
	if (fm_ep) {
		printf("\n[FM: GAE Management]\n");
		fm_gae_management(fm_ep, host.up ? gae_ep : NULL);
		fm_vendprefixl0(fm_ep, host.up ? gae_ep : NULL);
	}

	printf("\n[Not covered here]\n");
	not_covered();

done:
	if (host.up) {
		/* the GAE must not write the GAM page once it is gone */
		rc = gam_buffer_set(gae_ep, false, 0);
		expect_rc("010Ah gae: set_gam_buffer (not Valid)", rc, 0);
	}
	if (host.a)
		munmap(host.a, PAGE);
	if (host.b)
		munmap(host.b, PAGE);
	if (gae_ep)
		cxlmi_close(gae_ep);
	if (fm_ep)
		cxlmi_close(fm_ep);
	free(fm.added);
	cxlmi_free_ctx(ctx);

	TEST_PRINT_RESULTS();
	return TEST_EXIT_CODE();
}
