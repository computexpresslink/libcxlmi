// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Tests of the direct and tunnelled send paths of both transports, the
 * Linux mailbox ioctl and MCTP, against the fake component in
 * fake-transport.c. A case that runs over both transports must give the
 * same result on each.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>

#include <libcxlmi.h>
#include <cxlmi/mock.h>

#include "fake-transport.h"
#include "test-common.h"

/* The endpoint's timeout, in ms */
static unsigned int ep_timeout(struct cxlmi_endpoint *ep)
{
	unsigned int ms = 0;

	cxlmi_endpoint_get_timeout(ep, &ms);
	return ms;
}

/* the cxl-test-* programs' -P, -p, -l and -m options */
TEST_DECLARE_TUNNEL_CONFIG;

#define SENTINEL 9999	/* not an errno value: errno was not set */

enum { T_IOCTL, T_MCTP, T_NR };
static const char *const tname[T_NR] = { "ioctl", "mctp" };

struct env {
	struct cxlmi_ctx *ctx;
	FILE *log;
	struct cxlmi_endpoint *ep[T_NR];
};

static int checks, failures;

static void check(bool ok, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void check(bool ok, const char *fmt, ...)
{
	va_list ap;

	checks++;
	if (ok)
		return;
	failures++;
	printf("FAIL: ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

/*
 * The tunnel paths every tunnel test runs over: 5300h hops, 5701h hops,
 * both in one path, and the longest path the library takes.
 */
static const struct {
	const char *name;
	struct cxlmi_tunnel_info ti;
} tunnels[] = {
	{ "SWITCH(3)", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 3 }) },
	{ "MLD(5)", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD, 5 }) },
	{ "SWITCH_MLD(2,1)",
	  CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 2 }, { CXLMI_TUNNEL_HOP_LD, 1 }) },
	{ "MHD", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD_POOL, 0 }) },
	{ "port 2 -> LD Pool -> LD 1",
	  CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 2 }, { CXLMI_TUNNEL_HOP_LD_POOL, 0 },
				   { CXLMI_TUNNEL_HOP_LD, 1 }) },
	{ "PID ABCh", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 0xabc }) },
	{ "PID 123h -> PBR port 7 -> LD 1",
	  CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },
				   { CXLMI_TUNNEL_HOP_PBR_PORT, 7 }, { CXLMI_TUNNEL_HOP_LD, 1 }) },
	{ "8 hops",
	  CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 0xfff },
				   { CXLMI_TUNNEL_HOP_PBR_PORT, 255 }, { CXLMI_TUNNEL_HOP_PORT, 0 },
				   { CXLMI_TUNNEL_HOP_PORT, 255 }, { CXLMI_TUNNEL_HOP_LD_POOL, 0 },
				   { CXLMI_TUNNEL_HOP_LD, 0 }, { CXLMI_TUNNEL_HOP_LD, 255 },
				   { CXLMI_TUNNEL_HOP_PBR_PID, 0 }) },
};
#define NR_TUNNELS (sizeof(tunnels) / sizeof(tunnels[0]))

/* the most Message Payload over MCTP, DSP0234 and DSP0281 1.0.0, 7.5 */
#define MCTP_PL_MAX 1024
/* the timing tests run over the first ones only: what they test is per hop 0 */
#define NR_TIMED_TUNNELS 4

static int nhops(const struct cxlmi_tunnel_info *ti)
{
	int n = 0;

	while (n < CXLMI_TUNNEL_MAX_HOPS && ti->hops[n].type)
		n++;
	return n;
}

static bool crawl_out(const struct cxlmi_tunnel_hop *h)
{
	return h->type == CXLMI_TUNNEL_HOP_PBR_PORT ||
		h->type == CXLMI_TUNNEL_HOP_PBR_PID;
}

/* the Command Size of hop @d's request, carrying Identify (12 bytes) */
static unsigned int command_size(const struct cxlmi_tunnel_info *ti, int d)
{
	if (d == nhops(ti) - 1)
		return 12;
	return 12 + (crawl_out(&ti->hops[d + 1]) ? 6 : 4) +
		command_size(ti, d + 1);
}

/*
 * Each hop's request is the command and Target Type of its hop type, with
 * its ID (0 for the LD Pool CCI, whose "Port or LD ID" is "Valid only
 * when Target Type is 0"), and a Command Size of what it carries; and
 * nothing is tunnelled past the last.
 */
static bool hops_sent(const struct cxlmi_tunnel_info *ti)
{
	int n = nhops(ti), d;

	for (d = 0; d < n; d++) {
		const struct cxlmi_tunnel_hop *h = &ti->hops[d];
		const struct fake_hop *f = &fake.hop[d];
		int type = h->type == CXLMI_TUNNEL_HOP_LD_POOL ||
			h->type == CXLMI_TUNNEL_HOP_PBR_PID;

		if (!f->seen || f->opcode != (crawl_out(h) ? 0x5701 : 0x5300) ||
		    f->id != h->id || f->target_type != type ||
		    f->command_size != command_size(ti, d))
			return false;
	}
	return !fake.hop[n].seen;
}

/* @log: where the library logs, at LOG_ERR; NULL for a temporary file */
static void env_open(struct env *e, FILE *log, int eid)
{
	memset(e, 0, sizeof(*e));
	e->log = log ? log : tmpfile();
	if (!e->log) {
		perror("tmpfile");
		exit(1);
	}
	e->ctx = cxlmi_new_ctx(e->log, LOG_ERR);
	if (!e->ctx) {
		perror("cxlmi_new_ctx");
		exit(1);
	}
	/* nothing to probe: send nothing until a test asks */
	cxlmi_set_probe_enabled(e->ctx, false);

	e->ep[T_IOCTL] = cxlmi_open(e->ctx, "fake0");
	e->ep[T_MCTP] = cxlmi_open_mctp(e->ctx, 1, eid);
	if (!e->ep[T_IOCTL] || !e->ep[T_MCTP] ||
	    cxlmi_endpoint_enable_fmapi(e->ep[T_MCTP])) {
		printf("FAIL: cannot open the fake endpoints (open %d, socket %d hits)\n",
		       fake.open_hits, fake.socket_hits);
		exit(1);
	}
}

static void env_close(struct env *e)
{
	cxlmi_close(e->ep[T_IOCTL]);
	cxlmi_close(e->ep[T_MCTP]);
	cxlmi_free_ctx(e->ctx);
	fclose(e->log);
}

/* Identify (0001h) into a zeroed @id */
static int identify(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		    struct cxlmi_cmd_identify_rsp *id)
{
	memset(id, 0, sizeof(*id));
	return cxlmi_cmd_identify(ep, ti, id);
}

/* the payload fake-transport.c fills in: bytes 1, 2, 3, ... */
static bool identify_parsed(const struct cxlmi_cmd_identify_rsp *id)
{
	return id->vendor_id == 0x0201 && id->device_id == 0x0403 &&
		id->component_type == 18;
}

/* sent directly: with no path, or with a path of no hops, a zeroed one */
static void test_direct(struct env *e)
{
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_tunnel_info zero;
	int t, rc, z;

	for (t = 0; t < T_NR; t++) {
		for (z = 0; z < 2; z++) {
			memset(&zero, 0, sizeof(zero));
			fake_reset();
			rc = identify(e->ep[t], z ? &zero : NULL, &id);
			check(rc == 0 && identify_parsed(&id) &&
			      fake.top_opcode == 0x0001 &&
			      fake.inner_depth == 0 &&
			      !fake.hop[0].seen && !fake.bad_request,
			      "%s direct Identify, %s: rc=%d opcode=%04x depth=%d",
			      tname[t], z ? "zeroed path" : "no path", rc,
			      fake.top_opcode, fake.inner_depth);
		}
	}
}

/* a command sent directly fails, or starts in the background */
static void test_direct_error(struct env *e)
{
	static const uint16_t codes[] = {
		CXLMI_RET_INPUT, CXLMI_RET_UNSUPPORTED, CXLMI_RET_BACKGROUND,
	};
	struct cxlmi_cmd_identify_rsp id;
	int t, rc;
	size_t c;

	for (t = 0; t < T_NR; t++) {
		for (c = 0; c < sizeof(codes) / sizeof(codes[0]); c++) {
			fake_reset();
			fake.inner_rc = codes[c];
			rc = identify(e->ep[t], NULL, &id);
			check(rc == codes[c] && fake.inner_depth == 0,
			      "%s direct Identify returns %u: rc=%d",
			      tname[t], codes[c], rc);
		}
	}
}

/*
 * A reply whose length is the command's to choose: the caller gets the
 * length of the payload the component sent (Table 7-16, Message Payload
 * Length).
 */
static void test_variable_length(struct env *e)
{
	uint8_t out[64];
	size_t i, n, sz;
	int t, rc;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti;
			const char *name = "direct";
			bool bytes = true;

			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				name = tunnels[i].name;
			}
			fake_reset();
			fake.inner_pl_len = 10;
			memset(out, 0xff, sizeof(out));
			sz = sizeof(out);
			rc = cxlmi_cmd_vendor_specific(e->ep[t],
					i < NR_TUNNELS ? &ti : NULL, 0xc000,
					NULL, 0, out, 0, &sz);
			for (n = 0; n < sizeof(out); n++)
				bytes = bytes && out[n] == (n < 10 ? n + 1 : 0);
			check(rc == 0 && sz == 10 && bytes &&
			      fake.inner_opcode == 0xc000 && !fake.bad_request,
			      "%s %s, vendor command with a 10 byte reply: rc=%d size=%zu",
			      tname[t], name, rc, sz);
		}
	}
}

/*
 * The 5300h and 5701h requests carry the target and Command Size of Table
 * 7-39 and Table 7-115, and the command runs at the last hop's target.
 */
static void test_tunnel_success(struct env *e)
{
	struct cxlmi_cmd_identify_rsp id;
	int t, rc;
	size_t i;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;
			uint16_t top = crawl_out(&ti.hops[0]) ? 0x5701 : 0x5300;

			fake_reset();
			rc = identify(e->ep[t], &ti, &id);
			check(rc == 0 && identify_parsed(&id) &&
			      fake.top_opcode == top && hops_sent(&ti) &&
			      fake.inner_opcode == 0x0001 &&
			      fake.inner_depth == nhops(&ti) && !fake.bad_request,
			      "%s %s Identify: rc=%d top=%04x depth=%d hop0 id=%u type=%u size=%u",
			      tname[t], tunnels[i].name, rc, fake.top_opcode,
			      fake.inner_depth, fake.hop[0].id,
			      fake.hop[0].target_type,
			      fake.hop[0].command_size);
		}
	}
}

/*
 * The MCTP message type each request goes out with, as the fake records
 * it from the address of each sendto(): a command of the CXL CCI command
 * set sent directly, on the CCI socket (08h); a tunnelled one, wrapped in
 * a 5300h or 5701h, on the FM API socket (07h).
 */
static void test_message_type(struct env *e)
{
	struct cxlmi_tunnel_info pid = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_PBR_PID, 0x123 });
	struct cxlmi_cmd_identify_rsp id;
	int rc;

	fake_reset();
	rc = identify(e->ep[T_MCTP], NULL, &id);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x08 &&
	      !strcmp(fake.trace, "send(0001) "),
	      "mctp direct Identify: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	fake_reset();
	rc = identify(e->ep[T_MCTP], &pid, &id);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x07 &&
	      !strcmp(fake.trace, "send(5701) ") &&
	      fake.inner_opcode == 0x0001,
	      "mctp Identify through PID 123h: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);
}

/*
 * The G-FAM commands over MCTP: the GFD Component Management set (49h)
 * is a command set of the CXL CCI (CXL r4.0 Table 8-308), not of the FM
 * API (Table 8-397), so a 49xxh command sent directly goes out as 08h; to
 * a GFD through a PBR switch it is carried by a 5701h, as 07h. One row
 * per command.
 */
/*
 * 4904h crawled out twice, to PID 45h and on to its port 3: the inner
 * reply is checked as a direct one, its extents against the room asked
 * for and against its length
 */
static void test_gfam_two_hops(struct cxlmi_endpoint *ep)
{
	struct cxlmi_tunnel_info ti = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_PBR_PID, 0x45 },
		{ CXLMI_TUNNEL_HOP_PBR_PORT, 3 });
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req req = {0};
	uint8_t buf[0x18 + 2 * 0x28];
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret =
		(void *)buf;
	uint8_t pl[0x18 + 2 * 0x28];
	int rc;

	memset(pl, 0, sizeof(pl));
	pl[0x08] = 2;			/* Returned Extent Count */
	pl[0x0c] = 2;			/* Total Extent Count */
	pl[0x18 + 0x28 + 0x08] = 0x40;	/* second extent: Length 40h */
	req.extent_count = 2;

	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = 0x18 + 2 * 0x28;
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, &ti, &req, ret);
	check(rc == 0 && ret->extents_returned == 2 &&
	      ret->extents[1].len == 0x40 && fake.send_types == 1 &&
	      fake.send_type[0] == 0x07 && !strcmp(fake.trace, "send(5701) ") &&
	      fake.hop[0].opcode == 0x5701 && fake.hop[0].target_type == 1 &&
	      fake.hop[0].id == 0x45 && fake.hop[1].opcode == 0x5701 &&
	      fake.hop[1].target_type == 0 && fake.hop[1].id == 3 &&
	      !fake.hop[2].seen &&
	      /* a 0Ch-byte 4904h request, in a 5701h request of 6 bytes */
	      fake.hop[1].command_size == 12 + 0x0c &&
	      fake.hop[0].command_size == 12 + 6 + 12 + 0x0c &&
	      fake.inner_opcode == 0x4904 && fake.inner_depth == 2 &&
	      !fake.bad_request,
	      "mctp 4904h through PID 45h, port 3: rc=%d, %u extents, trace %s, inner %04x at %d",
	      rc, ret->extents_returned, fake.send_types ? fake.trace : "",
	      fake.inner_opcode, fake.inner_depth);

	/* 3 extents reported when 2 were asked for */
	fake_reset();
	pl[0x08] = 3;
	fake.inner_pl = pl;
	fake.inner_pl_len = 0x18 + 0x28 + 1;
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, &ti, &req, ret);
	check(rc == -EOVERFLOW,
	      "mctp 4904h through PID 45h, port 3, 3 extents of 2: rc=%d", rc);

	/* 2 extents reported, in a reply cut inside the second */
	fake_reset();
	pl[0x08] = 2;
	fake.inner_pl = pl;
	fake.inner_pl_len = 0x18 + 0x28 + 1;
	rc = cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(ep, &ti, &req, ret);
	check(rc == -EPROTO && ret->extents_returned == 0,
	      "mctp 4904h through PID 45h, port 3, a cut reply: rc=%d", rc);
}

/*
 * 490Bh does not count the tags it returns: the count is its length, as
 * the reply header gives it over MCTP, and the kernel's out.size over the
 * ioctl. A length that is not of whole tags is refused.
 */
static void test_gfam_list_tags_length(struct env *e)
{
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req = {0};
	uint8_t buf[0x0c + 4 * 0x14];
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret = (void *)buf;
	uint8_t pl[0x0c + 5 * 0x14];
	int t, rc;

	memset(pl, 0, sizeof(pl));
	pl[0x04] = 9;			/* Total Number of Tags */
	pl[0x08] = 4;			/* Reserved: not the count */
	pl[0x0c + 0x14 + 0x10] = 1;	/* second tag: FM Holds Reference */
	req.max_tags = 4;

	for (t = 0; t < T_NR; t++) {
		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = 0x0c + 2 * 0x14;
		rc = cxlmi_cmd_memdev_gfd_dc_list_tags(e->ep[t], NULL, &req, ret);
		check(rc == 0 && ret->num_tags_returned == 2 &&
		      ret->total_num_tags == 9 &&
		      ret->tags_list[1].flags == CXLMI_GFD_TAG_FM_HOLDS_REFERENCE,
		      "%s 490Bh, 2 tags of 4: rc=%d, %u returned", tname[t], rc,
		      ret->num_tags_returned);

		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = 0x0c + 0x14 + 0x13;
		rc = cxlmi_cmd_memdev_gfd_dc_list_tags(e->ep[t], NULL, &req, ret);
		check(rc == -EPROTO && ret->num_tags_returned == 0,
		      "%s 490Bh, a reply of 1 tag and part of another: rc=%d",
		      tname[t], rc);

		/* cut in its header */
		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = 0x0b;
		rc = cxlmi_cmd_memdev_gfd_dc_list_tags(e->ep[t], NULL, &req, ret);
		check(rc == -EPROTO, "%s 490Bh, a reply cut in its header: rc=%d",
		      tname[t], rc);
	}

	/*
	 * More tags than Max Tags: the ioctl copies no more than it is
	 * asked for, one byte past 4 tags, and that byte shows it; MCTP
	 * receives the reply whole, and gives the command as much
	 */
	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(e->ep[T_IOCTL], NULL, &req, ret);
	check(rc == -EOVERFLOW && ret->num_tags_returned == 0 &&
	      fake.send_out_size == 0x0c + 4 * 0x14 + 1,
	      "ioctl 490Bh, 5 tags for a Max Tags of 4: rc=%d, out.size %u",
	      rc, fake.send_out_size);
	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	rc = cxlmi_cmd_memdev_gfd_dc_list_tags(e->ep[T_MCTP], NULL, &req, ret);
	check(rc == -EOVERFLOW && ret->num_tags_returned == 0,
	      "mctp 490Bh, 5 tags for a Max Tags of 4: rc=%d", rc);

	/*
	 * Max Tags tags that fill the mailbox, of 512 bytes: the byte past
	 * them is not asked for, as the kernel refuses a raw out.size past
	 * the payload size and copies no more of any command
	 */
	{
		static uint8_t full[512], big[512];
		struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *r = (void *)big;
		struct cxlmi_cmd_memdev_gfd_dc_list_tags_req req25 = {
			.max_tags = 25,
		};
		/* its own endpoint: payload_max is read once for each */
		struct cxlmi_endpoint *ep = cxlmi_open(e->ctx, "fake9");

		check(ep != NULL, "490Bh: cannot open fake9");
		if (!ep)
			return;
		fake_reset();
		fake.payload_max = "512\n";
		fake.inner_pl = full;
		fake.inner_pl_len = sizeof(full);
		rc = cxlmi_cmd_memdev_gfd_dc_list_tags(ep, NULL, &req25, r);
		check(rc == 0 && r->num_tags_returned == 25 &&
		      fake.send_out_size == 512,
		      "ioctl 490Bh, 25 tags in a 512 byte mailbox: rc=%d, %u tags, out.size %u",
		      rc, r->num_tags_returned, fake.send_out_size);
		cxlmi_close(ep);
	}
}

/*
 * The GAE command set (58h) is of the FM API (CXL r4.0 Table 8-397): over
 * MCTP, Identify GAE goes out as 07h; over the ioctl, it is sent once the
 * endpoint has FM-API, and not before.
 */
static void test_gae_message_types(struct env *e)
{
	struct cxlmi_cmd_fmapi_identify_gae_req req = { .num_vppbs = 1 };
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req vcs_req = { .num_vppbs = 1 };
	uint8_t buf[sizeof(struct cxlmi_cmd_fmapi_identify_gae_rsp) +
		    sizeof(struct cxlmi_cmd_fmapi_gae_vppb_info)];
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret = (void *)buf;
	struct cxlmi_endpoint *ioctl_ep = e->ep[T_IOCTL];
	/* one vPPB, of 300h FAST segments */
	static const uint8_t pl[] = { 0, 0, 0, 0, 0, 0, 0, 1, 0, 3, 0, 0 };
	static const uint8_t fast_idt_pl[0x1a] = { 0 };
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req caps_req = { 0 };
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp caps;
	int rc, hits;

	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	rc = cxlmi_cmd_fmapi_identify_gae(e->ep[T_MCTP], NULL, &req, ret);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x07 &&
	      !strcmp(fake.trace, "send(5800) ") && fake.inner_depth == 0,
	      "mctp direct Identify GAE: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	fake_reset();
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_fmapi_identify_gae(ioctl_ep, NULL, &req, ret);
	check(rc == -EOPNOTSUPP && fake.ioctl_hits == hits,
	      "ioctl Identify GAE, FM-API off: rc=%d, %d ioctls", rc,
	      fake.ioctl_hits - hits);

	if (cxlmi_endpoint_enable_fmapi(ioctl_ep)) {
		check(false, "cannot enable FM-API on the ioctl endpoint");
		return;
	}
	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_fmapi_identify_gae(ioctl_ep, NULL, &req, ret);
	check(rc == 0 && fake.ioctl_hits == hits + 1 &&
	      fake.top_opcode == 0x5800 && fake.inner_depth == 0 &&
	      ret->num_vppbs == 1 &&
	      ret->vppb_list[0].num_fast_segments == 0x300,
	      "ioctl Identify GAE, FM-API on: rc=%d, opcode %04x, %u vPPBs",
	      rc, fake.top_opcode, ret->num_vppbs);

	/* 5900h, the GAE Management set: FM-API too */
	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(ioctl_ep, NULL, &vcs_req, ret);
	check(rc == 0 && fake.ioctl_hits == hits + 1 &&
	      fake.top_opcode == 0x5900 && fake.inner_depth == 0 &&
	      ret->num_vppbs == 1 &&
	      ret->vppb_list[0].num_fast_segments == 0x300,
	      "ioctl Identify VCS GAE, FM-API on: rc=%d, opcode %04x, %u vPPBs",
	      rc, fake.top_opcode, ret->num_vppbs);
	cxlmi_endpoint_disable_fmapi(ioctl_ep);

	fake_reset();
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(ioctl_ep, NULL, &vcs_req, ret);
	check(rc == -EOPNOTSUPP && fake.ioctl_hits == hits,
	      "ioctl Identify VCS GAE, FM-API off: rc=%d, %d ioctls", rc,
	      fake.ioctl_hits - hits);

	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	rc = cxlmi_cmd_fmapi_identify_vcs_gae(e->ep[T_MCTP], NULL, &vcs_req, ret);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x07 &&
	      !strcmp(fake.trace, "send(5900) ") && fake.inner_depth == 0,
	      "mctp direct Identify VCS GAE: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	/* 5803h: a FAST/IDT command, type 07h too; no PIDs */
	fake_reset();
	fake.inner_pl = fast_idt_pl;
	fake.inner_pl_len = sizeof(fast_idt_pl);
	rc = cxlmi_cmd_fmapi_get_fast_idt_caps(e->ep[T_MCTP], NULL, &caps_req,
					       &caps);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x07 &&
	      !strcmp(fake.trace, "send(5803) ") && caps.vppb_pid_list_len == 0,
	      "mctp direct Get FAST/IDT Capabilities: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);
}

static void test_gfam_message_types(struct env *e)
{
	struct cxlmi_tunnel_info pid = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_PBR_PID, 0x123 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_cmd_get_gam_buffer_rsp gam;
	struct cxlmi_cmd_set_gam_buffer_req set_gam = { 0 };
	struct cxlmi_cmd_gfd_enhanced_event_notification_req enh = { 0 };
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req to_gae = {
		0
	};
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	int rc;

	/* 4900h, direct */
	fake_reset();
	fake.inner_pl_len = sizeof(gfd);
	rc = cxlmi_cmd_memdev_identify_gfd(ep, NULL, &gfd);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x08 &&
	      !strcmp(fake.trace, "send(4900) ") && fake.inner_depth == 0,
	      "mctp direct Identify GFD: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	/* 4900h, crawled out to PID 123h */
	fake_reset();
	fake.inner_pl_len = sizeof(gfd);
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &pid, &gfd);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x07 &&
	      !strcmp(fake.trace, "send(5701) ") && hops_sent(&pid) &&
	      fake.hop[0].target_type == 1 && fake.hop[0].id == 0x123 &&
	      fake.inner_opcode == 0x4900 && !fake.bad_request,
	      "mctp Identify GFD through PID 123h: rc=%d, %d sent, type %02xh, trace %s, inner %04x",
	      rc, fake.send_types, fake.send_type[0], fake.trace,
	      fake.inner_opcode);

	/*
	 * 0109h and 010Ah, to a GAE: Events commands (01h), not FM-API, so
	 * type 08h
	 */
	fake_reset();
	fake.inner_pl_len = sizeof(gam);
	rc = cxlmi_cmd_get_gam_buffer(ep, NULL, &gam);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x08 &&
	      !strcmp(fake.trace, "send(0109) ") && fake.inner_depth == 0,
	      "mctp direct Get GAM Buffer: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	fake_reset();
	fake.inner_pl_len = 0;
	rc = cxlmi_cmd_set_gam_buffer(ep, NULL, &set_gam);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x08 &&
	      !strcmp(fake.trace, "send(010a) ") && fake.inner_depth == 0,
	      "mctp direct Set GAM Buffer: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	/* 0107h and 0108h, Events commands too: type 08h */
	fake_reset();
	fake.inner_pl_len = 0;
	rc = cxlmi_cmd_gfd_enhanced_event_notification(ep, NULL, &enh);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x08 &&
	      !strcmp(fake.trace, "send(0107) ") && fake.inner_depth == 0,
	      "mctp direct GFD Enhanced Event Notification: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	fake_reset();
	fake.inner_pl_len = 0;
	rc = cxlmi_cmd_gfd_to_gae_enhanced_event_notification(ep, NULL,
							       &to_gae);
	check(rc == 0 && fake.send_types == 1 && fake.send_type[0] == 0x08 &&
	      !strcmp(fake.trace, "send(0108) ") && fake.inner_depth == 0,
	      "mctp direct GFD to GAE Enhanced Event Notification: rc=%d, %d sent, type %02xh, trace %s",
	      rc, fake.send_types, fake.send_type[0], fake.trace);

	test_gfam_two_hops(ep);
	test_gfam_list_tags_length(e);
	test_gae_message_types(e);
}

/*
 * The errno a transport fails with is returned, negated, whatever it is:
 * EPERM too, which is -1. Before each command errno is set to another
 * value, which a library that read errno, or returned -1 for any failure,
 * would return or be taken to return. Over MCTP, either sendto() fails or,
 * the request sent, recvfrom() of the reply.
 */
static void test_transport_errno_passthrough(struct env *e)
{
	static const struct {
		int err, preset;
	} errs[] = {
		{ EPERM, EINVAL },
		{ EINVAL, EPERM },
		{ EACCES, EPERM },
	};
	struct cxlmi_cmd_identify_rsp id;
	size_t i, k;
	int t, rc;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti;
			const char *name = "direct";

			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				name = tunnels[i].name;
			}
			for (k = 0; k < sizeof(errs) / sizeof(errs[0]); k++) {
				fake_reset();
				if (t == T_IOCTL)
					fake.ioctl_errno = errs[k].err;
				else
					fake.sendto_errno = errs[k].err;
				memset(&id, 0, sizeof(id));
				errno = errs[k].preset;
				rc = cxlmi_cmd_identify(e->ep[t],
						i < NR_TUNNELS ? &ti : NULL,
						&id);
				check(rc == -errs[k].err,
				      "%s %s, send fails with %s: rc=%d",
				      tname[t], name, strerror(errs[k].err),
				      rc);
				if (t != T_MCTP)
					continue;

				fake_reset();
				fake.reply_recv_errno = errs[k].err;
				errno = errs[k].preset;
				rc = cxlmi_cmd_identify(e->ep[t],
						i < NR_TUNNELS ? &ti : NULL,
						&id);
				check(rc == -errs[k].err,
				      "%s %s, receive fails with %s: rc=%d",
				      tname[t], name, strerror(errs[k].err),
				      rc);
			}
		}
	}
}

/* the ioctl failing, or the MCTP socket refusing the request */
static void test_transport_errno(struct env *e)
{
	struct cxlmi_cmd_identify_rsp id;
	int t, rc;
	size_t i;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti;
			const char *name = "direct";

			fake_reset();
			if (t == T_IOCTL)
				fake.ioctl_errno = EIO;
			else
				fake.sendto_errno = EIO;
			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				name = tunnels[i].name;
			}
			rc = identify(e->ep[t], i < NR_TUNNELS ? &ti : NULL,
				      &id);
			check(rc == -EIO,
			      "%s %s, send fails with EIO: rc=%d",
			      tname[t], name, rc);
		}
	}
}

/*
 * The kernel's retval holds a 16-bit mailbox return code (CXL r4.0 Table
 * 8-208). A wider value is not one: it is a malformed reply, not a return
 * code past 0xFFFF, nor, past INT_MAX, a negative result.
 */
static void test_ioctl_retval_width(struct env *e)
{
	static const uint32_t vals[] = { 0x10000, 0x80000001, 0xffffffff };
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i, v;

	for (v = 0; v < sizeof(vals) / sizeof(vals[0]); v++) {
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti;
			const char *name = "direct";

			fake_reset();
			fake.ioctl_retval = vals[v];
			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				name = tunnels[i].name;
			}
			rc = identify(e->ep[T_IOCTL],
				      i < NR_TUNNELS ? &ti : NULL, &id);
			check(rc == -EPROTO,
			      "ioctl %s, retval %#x: rc=%d",
			      name, vals[v], rc);
		}
	}
}

/*
 * sendto() takes only part of the request: nothing was sent, as far as
 * the caller can tell, and the command fails with -EIO.
 */
static void test_short_send(struct env *e)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		fake_reset();
		fake.sendto_short = 5;
		rc = identify(e->ep[T_MCTP], &ti, &id);
		check(rc == -EIO,
		      "mctp %s, sendto() sends 5 bytes: rc=%d",
		      tunnels[i].name, rc);
	}
}

/*
 * A reply with another tag inside a reply to this request is malformed
 * (Table 7-16: "Response messages shall use the tag number from the
 * corresponding Request message"). The kernel builds and checks the
 * outermost ioctl message itself.
 *
 * Over MCTP, an outermost reply with another tag is the reply to another
 * request, one that came too late: it is discarded, and with no other reply
 * the command times out (see test_late_reply()).
 */
static void test_wrong_tag(struct env *e)
{
	unsigned int timeout = ep_timeout(e->ep[T_MCTP]);
	struct cxlmi_cmd_identify_rsp id;
	int t, rc, d, want;
	size_t i;

	cxlmi_endpoint_set_timeout(e->ep[T_MCTP], 50);
	for (t = 0; t < T_NR; t++) {
		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			for (d = t == T_IOCTL; d <= nhops(&ti); d++) {
				want = t == T_MCTP && !d ? -ETIMEDOUT : -EPROTO;
				fake_reset();
				fake.tag_xor[d] = 0x40;
				rc = identify(e->ep[t], &ti, &id);
				check(rc == want,
				      "%s %s, wrong tag at depth %d: rc=%d",
				      tname[t], tunnels[i].name, d, rc);
			}
		}
	}
	cxlmi_endpoint_set_timeout(e->ep[T_MCTP], timeout);
}

/*
 * Each request message of a tunneled command, every hop's and the
 * command's own, has a new Message Tag from one command to the next: a
 * caller that sends a command again after it timed out retransmits it,
 * and "New Message Tags shall be used every time that a request is
 * retransmitted" (CXL r4.0 Section 9.20.2). Over the ioctl, the kernel
 * builds the outermost message.
 */
static void test_hop_tags(struct env *e)
{
	struct cxlmi_cmd_identify_rsp id;
	uint8_t tags[2][FAKE_MAX_DEPTH];
	int t, rc, d, k, n;
	size_t i;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			n = nhops(&ti);
			for (k = 0; k < 2; k++) {
				fake_reset();
				rc = identify(e->ep[t], &ti, &id);
				check(rc == 0, "%s %s, send %d: rc=%d",
				      tname[t], tunnels[i].name, k, rc);
				for (d = 0; d < n; d++)
					tags[k][d] = fake.hop[d].tag;
				tags[k][n] = fake.inner_tag;
			}
			for (d = t == T_IOCTL; d <= n; d++)
				check(tags[0][d] != tags[1][d],
				      "%s %s, depth %d: tag %02x sent again",
				      tname[t], tunnels[i].name, d,
				      tags[0][d]);
		}
	}
}

/*
 * A reply that comes after the command timed out stays queued on the
 * socket. The next command must skip it, as a reply to another request
 * (its tag is another one), and take its own reply: "Requesters may discard
 * responses that arrive after the command timeout period has lapsed"
 * (CXL r4.0 Section 9.20.2). Direct and tunnelled alike, and every later
 * command works too.
 */
static void test_late_reply(struct env *e)
{
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	unsigned int timeout = ep_timeout(ep);
	struct cxlmi_cmd_identify_rsp id;
	int rc, n;
	size_t i;

	check(cxlmi_endpoint_set_timeout(ep, 50) == 0, "cannot set the timeout");
	/* i == NR_TIMED_TUNNELS: sent directly */
	for (i = 0; i <= NR_TIMED_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti, *tip = NULL;
		const char *name = "direct";

		if (i < NR_TIMED_TUNNELS) {
			ti = tunnels[i].ti;
			tip = &ti;
			name = tunnels[i].name;
		}

		fake_reset();
		fake.hold_reply = 1;
		rc = identify(ep, tip, &id);
		check(rc == -ETIMEDOUT,
		      "mctp %s, reply held back: rc=%d", name, rc);

		for (n = 0; n < 2; n++) {
			fake_reset();
			rc = identify(ep, tip, &id);
			check(rc == 0 && identify_parsed(&id),
			      "mctp %s, command %d after a late reply: rc=%d",
			      name, n + 1, rc);
		}

		/*
		 * a late reply longer than the command's buffer: it is
		 * taken off the socket whole, not a piece at a time
		 */
		fake_reset();
		fake.hold_reply = 1;
		fake.inner_pl_len = 3000;
		rc = identify(ep, tip, &id);
		check(rc == -ETIMEDOUT,
		      "mctp %s, long reply held back: rc=%d", name, rc);
		for (n = 0; n < 2; n++) {
			fake_reset();
			rc = identify(ep, tip, &id);
			check(rc == 0 && identify_parsed(&id),
			      "mctp %s, command %d after a long late reply: rc=%d",
			      name, n + 1, rc);
		}

		/* a late reply too short for a CCI header: its tag is enough */
		fake_reset();
		fake.hold_reply = 1;
		fake.reply_len = 4;
		rc = identify(ep, tip, &id);
		check(rc == -ETIMEDOUT,
		      "mctp %s, short reply held back: rc=%d", name, rc);
		fake_reset();
		rc = identify(ep, tip, &id);
		check(rc == 0 && identify_parsed(&id),
		      "mctp %s, command after a short late reply: rc=%d",
		      name, rc);
	}
	cxlmi_endpoint_set_timeout(ep, timeout);
}

/* the commands of test_late_reply_tag_reused(), and the socket each is on */
enum { K_IDENTIFY, K_TIMESTAMP, K_SWITCH, K_TUNNEL, K_NR };
static const char *const kname[K_NR] = {
	"Identify (08h)", "Get Timestamp (08h)",
	"Identify Switch Device (07h)", "Identify through SWITCH(3) (07h)",
};

/*
 * Send the command @kind, answered with a payload of @mark bytes. *@tag is
 * the Message Tag of the request sent on the socket, and *@got the first
 * byte of the payload the command returned.
 */
static int send_marked(struct cxlmi_endpoint *ep, int kind, uint8_t mark,
		       uint8_t *tag, uint8_t *got)
{
	struct cxlmi_tunnel_info ti = tunnels[0].ti;
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp sw = { 0 };
	struct cxlmi_cmd_get_timestamp_rsp ts = { 0 };
	struct cxlmi_cmd_identify_rsp id = { 0 };
	uint8_t pl[0x49];
	int rc;

	memset(pl, mark, sizeof(pl));
	fake.inner_pl = pl;
	switch (kind) {
	case K_TIMESTAMP:
		fake.inner_pl_len = 8;
		rc = cxlmi_cmd_get_timestamp(ep, NULL, &ts);
		*got = ts.timestamp & 0xff;
		break;
	case K_SWITCH:
		fake.inner_pl_len = sizeof(sw);
		rc = cxlmi_cmd_fmapi_identify_sw_device(ep, NULL, &sw);
		*got = sw.ingress_port_id;
		break;
	default:
		rc = cxlmi_cmd_identify(ep, kind == K_TUNNEL ? &ti : NULL, &id);
		*got = id.vendor_id & 0xff;
		break;
	}
	*tag = kind == K_TUNNEL ? fake.hop[0].tag : fake.inner_tag;
	fake.inner_pl = NULL;
	return rc;
}

/*
 * A reply that comes after its command timed out, when no command waits on
 * its socket, stays queued there. The Message Tag has 8 bits, and the two
 * sockets of an endpoint take theirs from one counter: by the time a later
 * request on that socket has the late reply's tag again, the reply must be
 * gone, or it is taken as the answer, and with the same opcode its payload
 * is returned as the command's. So what is queued on a socket when a
 * request is sent on it is discarded: "Requesters may discard responses
 * that arrive after the command timeout period has lapsed" (CXL r4.0
 * Section 9.20.2).
 *
 * @late times out, and its reply comes; @filler is sent until the next
 * request of @again has the tag @late had, and @again must get its own
 * reply, as must the command after it. With @after, the late reply comes
 * only once the fillers, on its own socket, are answered.
 */
static void late_reply_tag_reused(struct cxlmi_endpoint *ep, int late,
				  int filler, int again, bool after)
{
	uint8_t late_tag, tag, got;
	int rc, n, step = again == K_TUNNEL ? 2 : 1;

	fake_reset();
	fake.hold_reply = 1;
	rc = send_marked(ep, late, 0x11, &late_tag, &got);
	check(rc == -ETIMEDOUT, "mctp %s, reply held back: rc=%d",
	      kname[late], rc);
	if (!after)
		check(fake_send_held() == 0, "mctp %s: no reply was held",
		      kname[late]);

	/* a tunnelled command takes a tag for itself, then its hop's */
	tag = late_tag;
	for (n = 0; n < 256 && (uint8_t)(tag + step) != late_tag; n++) {
		fake_reset();
		fake.keep_held = after;
		rc = send_marked(ep, filler, 0x22, &tag, &got);
		if (rc || got != 0x22)
			break;
	}
	check(rc == 0 && got == 0x22 && (uint8_t)(tag + step) == late_tag,
	      "mctp %s, %d of %s after it: rc=%d, payload %02x, tag %02x of %02x",
	      kname[late], n, kname[filler], rc, got, tag, late_tag);
	if (after)
		check(fake_send_held() == 0, "mctp %s: no reply was held",
		      kname[late]);

	fake_reset();
	rc = send_marked(ep, again, 0x33, &tag, &got);
	check(tag == late_tag, "mctp %s after %s: tag %02x, not %02x again",
	      kname[again], kname[late], tag, late_tag);
	check(rc == 0 && got == 0x33,
	      "mctp %s with the tag of a late reply to %s, %s: rc=%d, payload %02x, not %02x",
	      kname[again], kname[late],
	      after ? "queued last" : "queued first", rc, got, 0x33);

	fake_reset();
	rc = send_marked(ep, again, 0x44, &tag, &got);
	check(rc == 0 && got == 0x44,
	      "mctp %s, the command after: rc=%d, payload %02x, not %02x",
	      kname[again], rc, got, 0x44);
}

static void test_late_reply_tag_reused(struct env *e)
{
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	unsigned int timeout = ep_timeout(ep);

	check(cxlmi_endpoint_set_timeout(ep, 50) == 0, "cannot set the timeout");
	/* queued on one socket while the other sends: either way round */
	late_reply_tag_reused(ep, K_IDENTIFY, K_SWITCH, K_IDENTIFY, false);
	late_reply_tag_reused(ep, K_SWITCH, K_IDENTIFY, K_SWITCH, false);
	/* the reply to a hop, which carries the command's */
	late_reply_tag_reused(ep, K_TUNNEL, K_IDENTIFY, K_TUNNEL, false);
	/* its tag alone: it answers another opcode */
	late_reply_tag_reused(ep, K_IDENTIFY, K_SWITCH, K_TIMESTAMP, false);
	/* on one socket: it comes after the last command that would skip it */
	late_reply_tag_reused(ep, K_IDENTIFY, K_IDENTIFY, K_IDENTIFY, true);
	late_reply_tag_reused(ep, K_TUNNEL, K_SWITCH, K_TUNNEL, true);
	cxlmi_endpoint_set_timeout(ep, timeout);
}

/*
 * Replies to other requests that keep coming do not make a command wait
 * past its timeout, counted from when it was sent; once they stop, the
 * next command skips those still queued and takes its own reply.
 */
static void test_stream_of_other_replies(struct env *e)
{
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	unsigned int timeout = ep_timeout(ep);
	struct cxlmi_cmd_identify_rsp id;
	struct timespec t0, t1;
	int rc;
	long ms;
	size_t i;

	check(cxlmi_endpoint_set_timeout(ep, 100) == 0, "cannot set the timeout");
	/* i == NR_TIMED_TUNNELS: sent directly */
	for (i = 0; i <= NR_TIMED_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti, *tip = NULL;
		const char *name = "direct";

		if (i < NR_TIMED_TUNNELS) {
			ti = tunnels[i].ti;
			tip = &ti;
			name = tunnels[i].name;
		}

		fake_reset();
		fake.stream_ms = 600;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		rc = identify(ep, tip, &id);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		ms = (t1.tv_sec - t0.tv_sec) * 1000 +
			(t1.tv_nsec - t0.tv_nsec) / 1000000;
		fake_wait();
		check(rc == -ETIMEDOUT && ms >= 90 && ms < 400,
		      "mctp %s, a stream of other replies: rc=%d after %ld ms",
		      name, rc, ms);

		fake_reset();
		rc = identify(ep, tip, &id);
		check(rc == 0 && identify_parsed(&id),
		      "mctp %s, command after a stream of other replies: rc=%d",
		      name, rc);
	}
	cxlmi_endpoint_set_timeout(ep, timeout);
}

/*
 * The paths a command can take: over MCTP directly or through each tunnel,
 * and over the ioctl through each tunnel. Over all of them a reply's length
 * is checked against what the command allows (a direct ioctl only warns).
 */
#define NR_PATHS (1 + 2 * NR_TUNNELS)

static struct cxlmi_endpoint *path(struct env *e, size_t p,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_tunnel_info **tip, char *name,
				   size_t name_sz)
{
	int t = p <= NR_TUNNELS ? T_MCTP : T_IOCTL;
	size_t i = p == 0 ? NR_TUNNELS : (p - 1) % NR_TUNNELS;

	*tip = NULL;
	if (i < NR_TUNNELS) {
		*ti = tunnels[i].ti;
		*tip = ti;
	}
	snprintf(name, name_sz, "%s %s", t == T_MCTP ? "mctp" : "ioctl",
		 i < NR_TUNNELS ? tunnels[i].name : "direct");
	return e->ep[t];
}

static void put_le16(uint8_t *p, uint16_t v)
{
	p[0] = v & 0xff;
	p[1] = v >> 8;
}

/*
 * Get LD Allocations (5401h), Table 7-48: LD Allocation List Length "is the
 * lesser of the request's LD Allocation List Limit and the response's
 * Number of LDs", so the reply may hold fewer entries than asked for.
 */
static void test_ld_allocations_length(struct env *e)
{
	uint8_t pl[4 + 2 * 16], buf[sizeof(struct cxlmi_cmd_fmapi_get_ld_allocations_rsp) +
				    8 * sizeof(struct cxlmi_cmd_fmapi_ld_allocations_list)];
	struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret = (void *)buf;
	struct cxlmi_cmd_fmapi_get_ld_allocations_req req = {
		.start_ld_id = 0, .ld_allocation_list_limit = 8,
	};
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	char name[64];
	size_t p, i;
	int rc;

	memset(pl, 0, sizeof(pl));
	pl[0] = 2;	/* Number of LDs */
	pl[3] = 2;	/* LD Allocation List Length */
	for (i = 0; i < 2 * 16; i++)
		pl[4 + i] = i + 1;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));
		cxlmi_endpoint_enable_fmapi(ep);

		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = sizeof(pl);
		memset(buf, 0, sizeof(buf));
		rc = cxlmi_cmd_fmapi_get_ld_allocations(ep, tip, &req, ret);
		check(rc == 0 && ret->ld_allocation_list_len == 2 &&
		      ret->ld_allocation_list[1].range_2_allocation_mult ==
		      0x201f1e1d1c1b1a19ULL,
		      "%s, 2 LD allocations of 8 asked: rc=%d len=%u",
		      name, rc, ret->ld_allocation_list_len);

		/* a List Length the reply has no room for */
		fake_reset();
		pl[3] = 3;
		fake.inner_pl = pl;
		fake.inner_pl_len = sizeof(pl);
		rc = cxlmi_cmd_fmapi_get_ld_allocations(ep, tip, &req, ret);
		check(rc == -EPROTO,
		      "%s, 3 LD allocations in a reply with 2: rc=%d",
		      name, rc);
		pl[3] = 2;
	}
	cxlmi_endpoint_disable_fmapi(e->ep[T_IOCTL]);
}

/*
 * Set DC Region Configuration (5602h): Table 7-69 is the "Request and
 * Response Payload", so a successful reply has its 16 bytes, or more
 * (Section 8.2.10). One with fewer fails -EPROTO, on every path.
 */
static void test_set_dc_region_config_length(struct env *e)
{
	struct cxlmi_cmd_fmapi_set_dc_region_config_req req = {
		.region_id = 1, .block_size = 0x10000000,
	};
	static const struct {
		size_t len;
		int rc;
	} c[] = { { 16, 0 }, { 17, 0 }, { 15, -EPROTO }, { 0, -EPROTO } };
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	size_t p, n;
	char name[64];
	int rc;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));
		cxlmi_endpoint_enable_fmapi(ep);
		for (n = 0; n < sizeof(c) / sizeof(c[0]); n++) {
			fake_reset();
			fake.inner_pl_len = c[n].len;
			rc = cxlmi_cmd_fmapi_set_dc_region_config(ep, tip, &req, NULL);
			check(rc == c[n].rc, "%s, Set DC Region Configuration, %zu byte reply: rc=%d, expected %d",
			      name, c[n].len, rc, c[n].rc);
		}
	}
	cxlmi_endpoint_disable_fmapi(e->ep[T_IOCTL]);
}

/*
 * Security Receive (4601h), Table 8-342: the output payload "Varies", and
 * Table 8-341 gives the device no allocation length. For Security
 * Protocol 00h, a device that supports 3 protocols sends 6 reserved bytes,
 * a 2 byte length and 3 protocol IDs. A protocol other than 00h is passed
 * through as is.
 */
static int security_receive(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti, uint8_t proto,
			    uint8_t *buf, size_t *size)
{
	struct cxlmi_cmd_memdev_security_receive_req req = {
		.security_protocol = proto,
	};

	return cxlmi_cmd_memdev_security_receive(ep, ti, &req, buf, size);
}

static bool all_bytes(const uint8_t *p, size_t n, uint8_t v)
{
	while (n--)
		if (*p++ != v)
			return false;
	return true;
}

static void test_security_receive_length(struct env *e)
{
	static const uint8_t pl[] = { 0, 0, 0, 0, 0, 0, 0, 3, 0x00, 0xea, 0xef };
	static const uint8_t protos[] = { 0x00, 0xea, 0xef };
	const size_t rooms[] = { 264, sizeof(pl) };
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	uint8_t ret[300];
	char name[64];
	size_t p, i, r, size;
	int rc, skew;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));

		/* a reply shorter than the buffer, and one that fills it */
		for (r = 0; r < sizeof(rooms) / sizeof(rooms[0]); r++) {
			for (i = 0; i < sizeof(protos); i++) {
				fake_reset();
				fake.inner_pl = pl;
				fake.inner_pl_len = sizeof(pl);
				memset(ret, 0xaa, sizeof(ret));
				size = rooms[r];
				rc = security_receive(ep, tip, protos[i], ret,
						      &size);
				check(rc == 0 && size == sizeof(pl) &&
				      !memcmp(ret, pl, sizeof(pl)) &&
				      all_bytes(ret + sizeof(pl),
						rooms[r] - sizeof(pl), 0) &&
				      all_bytes(ret + rooms[r],
						sizeof(ret) - rooms[r], 0xaa) &&
				      fake.inner_opcode == 0x4601,
				      "%s, Security Receive protocol %02xh, %zu byte reply in %zu: rc=%d size=%zu",
				      name, protos[i], sizeof(pl), rooms[r],
				      rc, size);
			}
		}

		/* a reply longer than the buffer, by 1 byte and by many */
		for (r = 1; r <= 9; r += 8) {
			fake_reset();
			fake.inner_pl = pl;
			fake.inner_pl_len = sizeof(pl);
			memset(ret, 0xaa, sizeof(ret));
			size = sizeof(pl) - r;
			rc = security_receive(ep, tip, 0, ret, &size);
			check(rc == -EOVERFLOW &&
			      size == sizeof(pl) - r &&
			      all_bytes(ret, sizeof(ret), 0xaa),
			      "%s, Security Receive, %zu byte reply in %zu: rc=%d size=%zu",
			      name, sizeof(pl), sizeof(pl) - r, rc, size);
		}

		/*
		 * a reply one byte longer than the buffer whose Message
		 * Payload Length (Table 7-16) is not its length: malformed
		 */
		for (skew = -1; skew <= 1; skew += 2) {
			fake_reset();
			fake.inner_pl = pl;
			fake.inner_pl_len = sizeof(pl);
			fake.pl_skew[tip ? nhops(tip) : 0] = skew;
			memset(ret, 0xaa, sizeof(ret));
			size = sizeof(pl) - 1;
			rc = security_receive(ep, tip, 0, ret, &size);
			check(rc == -EPROTO && size == sizeof(pl) - 1 &&
			      all_bytes(ret, sizeof(ret), 0xaa),
			      "%s, Security Receive, %zu byte reply in %zu, Payload Length %+d: rc=%d",
			      name, sizeof(pl), sizeof(pl) - 1, skew, rc);
		}

		/* an empty reply, with no buffer */
		fake_reset();
		fake.inner_pl_len = 0;
		size = 0;
		rc = security_receive(ep, tip, 0, NULL, &size);
		check(rc == 0 && size == 0,
		      "%s, Security Receive, empty reply, no buffer: rc=%d size=%zu",
		      name, rc, size);

		/* a return code: the buffer and its size as they were */
		fake_reset();
		fake.inner_rc = CXLMI_RET_UNSUPPORTED;
		memset(ret, 0xaa, sizeof(ret));
		size = sizeof(ret);
		rc = security_receive(ep, tip, 0, ret, &size);
		check(rc == CXLMI_RET_UNSUPPORTED && size == sizeof(ret) &&
		      all_bytes(ret, sizeof(ret), 0xaa),
		      "%s, Security Receive, Unsupported: rc=%d size=%zu",
		      name, rc, size);
	}

	/*
	 * Directly over the ioctl, which NR_PATHS leaves out: the kernel
	 * copies no more than it is asked for, so the library asks for one
	 * byte more than the buffer holds, to tell a reply that fills the
	 * buffer from one that does not fit.
	 */
	ep = e->ep[T_IOCTL];
	fake_reset();
	fake.inner_pl = pl;
	fake.inner_pl_len = sizeof(pl);
	memset(ret, 0xaa, sizeof(ret));
	size = sizeof(pl);
	rc = security_receive(ep, NULL, 0xea, ret, &size);
	check(rc == 0 && size == sizeof(pl) && !memcmp(ret, pl, sizeof(pl)) &&
	      all_bytes(ret + sizeof(pl), sizeof(ret) - sizeof(pl), 0xaa) &&
	      fake.top_opcode == 0x4601,
	      "ioctl direct, Security Receive, %zu byte reply in %zu: rc=%d size=%zu",
	      sizeof(pl), sizeof(pl), rc, size);
	for (r = 1; r <= 9; r += 8) {
		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = sizeof(pl);
		memset(ret, 0xaa, sizeof(ret));
		size = sizeof(pl) - r;
		rc = security_receive(ep, NULL, 0, ret, &size);
		check(rc == -EOVERFLOW && size == sizeof(pl) - r &&
		      all_bytes(ret, sizeof(ret), 0xaa),
		      "ioctl direct, Security Receive, %zu byte reply in %zu: rc=%d size=%zu",
		      sizeof(pl), sizeof(pl) - r, rc, size);
	}
	/*
	 * a buffer the size of the mailbox payload: the byte past it is
	 * not asked for, as the kernel refuses more than the payload size
	 * of a raw command and copies no more of any
	 */
	{
		static uint8_t mbox[FAKE_PAYLOAD_SIZE];

		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = sizeof(pl);
		size = sizeof(mbox);
		rc = security_receive(ep, NULL, 0, mbox, &size);
		check(rc == 0 && size == sizeof(pl) &&
		      fake.send_out_size == FAKE_PAYLOAD_SIZE,
		      "ioctl direct, Security Receive, buffer of the mailbox payload size: rc=%d size=%zu out=%u",
		      rc, size, fake.send_out_size);
	}
}

/*
 * A vendor command (C000h-FFFFh) whose reply is longer than the buffer:
 * the library cannot tell a field appended to it (CXL r4.0 Section
 * 8.2.10) from the rest. A well-formed one fails with -EOVERFLOW, and the
 * buffer and its size are left alone, by one byte or by many; one whose
 * Message Payload Length (Table 7-16) is not its length is malformed:
 * -EPROTO.
 */
static void test_vendor_long_reply(struct env *e)
{
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	uint8_t out[32];
	char name[64];
	size_t p, sz, out_sz;
	int rc, d, skew;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));
		d = tip ? nhops(tip) : 0;

		/* by one byte, and by many */
		for (sz = 11; sz <= 20; sz += 9) {
			fake_reset();
			fake.inner_pl_len = sz;
			memset(out, 0xaa, sizeof(out));
			out_sz = 10;
			rc = cxlmi_cmd_vendor_specific(ep, tip, 0xc000, NULL, 0,
						       out, 0, &out_sz);
			check(rc == -EOVERFLOW && out_sz == 10 &&
			      out[0] == 0xaa,
			      "%s, vendor command, %zu byte reply in 10: rc=%d size=%zu",
			      name, sz, rc, out_sz);
		}

		/* a reply that says it is a byte shorter or longer */
		for (skew = -1; skew <= 1; skew += 2) {
			fake_reset();
			fake.inner_pl_len = 11;
			fake.pl_skew[d] = skew;
			out_sz = 10;
			rc = cxlmi_cmd_vendor_specific(ep, tip, 0xc000, NULL, 0,
						       out, 0, &out_sz);
			check(rc == -EPROTO && out_sz == 10,
			      "%s, vendor command, 11 byte reply, Payload Length %+d: rc=%d",
			      name, skew, rc);
		}
	}
}

/*
 * DSP0234 and DSP0281 1.0.0, Section 7.5: a CXL message over MCTP has at
 * most 1024 bytes of Message Payload. A reply received on an MCTP socket
 * with more fails -EPROTO; the payload counted is that of the message on
 * the socket, the outermost of a tunnel, 4 + 0Ch bytes longer at each hop
 * (Tables 7-40 and 7-116, Table 7-16). The ioctl has no such limit. A
 * request is sent whatever its size: the component answers one too long.
 */
static void test_mctp_message_size(struct env *e)
{
	static uint8_t in[1100], out[2048];
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	char name[64];
	size_t p, out_sz, fit;
	int rc, extra, mctp;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));
		mctp = ep == e->ep[T_MCTP];
		/* the reply's payload, at the socket, past the command's */
		fit = MCTP_PL_MAX -
			(mctp && tip ? nhops(tip) * (4 + 0x0c) : 0);

		for (extra = 0; extra <= 1; extra++) {
			fake_reset();
			fake.inner_pl_len = fit + extra;
			out_sz = sizeof(out);
			rc = cxlmi_cmd_vendor_specific(ep, tip, 0xc000, NULL, 0,
						       out, 0, &out_sz);
			if (mctp && extra)
				check(rc == -EPROTO,
				      "%s, vendor command, reply payload of %d at the socket: rc=%d",
				      name, MCTP_PL_MAX + extra, rc);
			else
				check(rc == 0 && out_sz == fit + extra,
				      "%s, vendor command, %zu byte reply: rc=%d size=%zu",
				      name, fit + extra, rc, out_sz);
		}

		/* sent as it is, 1100 bytes of payload and more */
		fake_reset();
		fake.inner_pl_len = 0;
		rc = cxlmi_cmd_vendor_specific(ep, tip, 0xc000, in,
					       sizeof(in), NULL, 0, NULL);
		check(rc == 0 && fake.inner_opcode == 0xc000 &&
		      !fake.bad_request,
		      "%s, vendor command, %zu byte request sent: rc=%d",
		      name, sizeof(in), rc);
	}
}

/*
 * DSP0234 and DSP0281 1.0.0, Section 7.4.1: a CXL message over MCTP has
 * no message integrity check and "shall set the Integrity Check (IC) bit
 * to 0b". The kernel delivers a reply by its tag, whatever its type byte:
 * one with the IC bit set (87h, 88h), or of the other CXL type (07h for
 * 08h), is not a reply to the request, and fails -EPROTO, directly and as
 * the outer reply of a tunnel. The ioctl has no type.
 */
static void test_mctp_reply_type(struct env *e)
{
	static const uint8_t xors[] = { 0x80, 0x0f, 0x8f };
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	uint8_t out[16];
	char name[64];
	size_t p, x, out_sz;
	int rc, mctp;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));
		mctp = ep == e->ep[T_MCTP];

		for (x = 0; x < sizeof(xors); x++) {
			fake_reset();
			fake.inner_pl_len = 3;
			fake.reply_type_xor = xors[x];
			out_sz = sizeof(out);
			rc = cxlmi_cmd_vendor_specific(ep, tip, 0xc000, NULL, 0,
						       out, 0, &out_sz);
			if (mctp)
				check(rc == -EPROTO && fake.send_types == 1,
				      "%s, reply of type %02xh to %02xh: rc=%d",
				      name, fake.send_type[0] ^ xors[x],
				      fake.send_type[0], rc);
			else
				check(rc == 0 && out_sz == 3,
				      "%s, type ignored: rc=%d size=%zu",
				      name, rc, out_sz);
		}

		/* and the next command, its reply of the right type, works */
		fake_reset();
		fake.inner_pl_len = 3;
		out_sz = sizeof(out);
		rc = cxlmi_cmd_vendor_specific(ep, tip, 0xc000, NULL, 0, out, 0,
					       &out_sz);
		check(rc == 0 && out_sz == 3, "%s, after: rc=%d size=%zu",
		      name, rc, out_sz);
	}

	/* an FM-API command sent directly, on its 07h socket */
	for (x = 0; x <= sizeof(xors); x++) {
		struct cxlmi_cmd_fmapi_identify_sw_device_rsp sw;

		fake_reset();
		fake.inner_pl_len = sizeof(sw);
		fake.reply_type_xor = x < sizeof(xors) ? xors[x] : 0;
		rc = cxlmi_cmd_fmapi_identify_sw_device(e->ep[T_MCTP], NULL, &sw);
		check((x < sizeof(xors) ? rc == -EPROTO : rc == 0) &&
		      fake.send_types == 1 && fake.send_type[0] == 0x07,
		      "mctp direct 5100h, reply of type %02xh to %02xh: rc=%d",
		      0x07 ^ fake.reply_type_xor, fake.send_type[0], rc);
	}
}

/*
 * Send LD CXL.io Memory Request (5302h), Table 7-44: Return Data is "Read
 * data. Valid only for read transactions", and Return Size the "Number of
 * successfully transferred bytes": a write's reply has none, a read's may
 * have fewer bytes than asked for.
 */
static void test_cxlio_mem_request_length(struct env *e)
{
	uint8_t reqbuf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req) + 64];
	uint8_t retbuf[sizeof(struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp) + 64];
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *req = (void *)reqbuf;
	struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret = (void *)retbuf;
	uint8_t pl[4 + 32];
	struct cxlmi_tunnel_info ti, *tip;
	struct cxlmi_endpoint *ep;
	char name[64];
	size_t p, i;
	int rc;

	for (i = 0; i < sizeof(pl); i++)
		pl[i] = i;

	for (p = 0; p < NR_PATHS; p++) {
		ep = path(e, p, &ti, &tip, name, sizeof(name));
		cxlmi_endpoint_enable_fmapi(ep);

		/* a write of 64 bytes: the reply is Return Size alone */
		memset(reqbuf, 0, sizeof(reqbuf));
		CXLMI_CXLIO_FIELDS_SET(req->transaction_fields,
				       CXLMI_CXLIO_TRANSACTION_WRITE);
		req->transaction_len = 64;
		put_le16(pl, 64);
		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = 4;
		memset(retbuf, 0, sizeof(retbuf));
		rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(ep, tip, req, ret);
		check(rc == 0 && ret->return_size == 64,
		      "%s, CXL.io write of 64 bytes: rc=%d size=%u",
		      name, rc, ret->return_size);

		/* a read of 64 bytes of which 32 were transferred */
		CXLMI_CXLIO_FIELDS_SET(req->transaction_fields, 0);
		put_le16(pl, 32);
		pl[2] = pl[3] = 0;
		fake_reset();
		fake.inner_pl = pl;
		fake.inner_pl_len = sizeof(pl);
		memset(retbuf, 0, sizeof(retbuf));
		rc = cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(ep, tip, req, ret);
		check(rc == 0 && ret->return_size == 32 &&
		      !memcmp(ret->return_data, pl + 4, 32),
		      "%s, CXL.io read of 32 of 64 bytes: rc=%d size=%u",
		      name, rc, ret->return_size);
	}
	cxlmi_endpoint_disable_fmapi(e->ep[T_IOCTL]);
}

/*
 * The MCTP timeout: by default above the component's 2 s (CXL r4.0 Section
 * 9.20.2: requesters must also allow for the round trip), and up to the 6 s
 * for which the kernel keeps a request's tag; a value it refuses is an
 * error, -EINVAL, and leaves the timeout as it was. The ioctl
 * transport does not use it, so takes any.
 */
static void test_timeout_limits(struct env *e)
{
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	unsigned int timeout = ep_timeout(ep);
	int rc;

	check(timeout > 2000 && timeout <= 6000,
	      "mctp default timeout %u ms", timeout);

	rc = cxlmi_endpoint_set_timeout(ep, 2500);
	check(rc == 0 && ep_timeout(ep) == 2500,
	      "mctp timeout 2500 ms: rc=%d", rc);
	rc = cxlmi_endpoint_set_timeout(ep, 6000);
	check(rc == 0 && ep_timeout(ep) == 6000,
	      "mctp timeout 6000 ms: rc=%d", rc);
	rc = cxlmi_endpoint_set_timeout(ep, 6001);
	check(rc == -EINVAL && ep_timeout(ep) == 6000,
	      "mctp timeout 6001 ms: rc=%d, now %u", rc,
	      ep_timeout(ep));
	rc = cxlmi_endpoint_set_timeout(ep, 0x80000000u);
	check(rc == -EINVAL && ep_timeout(ep) == 6000,
	      "mctp timeout 2^31 ms: rc=%d", rc);
	rc = cxlmi_endpoint_set_timeout(ep, 0);
	check(rc == 0 && ep_timeout(ep) == 0,
	      "mctp timeout 0 (none): rc=%d", rc);
	cxlmi_endpoint_set_timeout(ep, timeout);

	ep = e->ep[T_IOCTL];
	timeout = ep_timeout(ep);
	rc = cxlmi_endpoint_set_timeout(ep, 10000);
	check(rc == 0 && ep_timeout(ep) == 10000,
	      "ioctl timeout 10000 ms: rc=%d", rc);
	cxlmi_endpoint_set_timeout(ep, timeout);
}

/* a Response Length (Table 7-40) that disagrees with what was received */
static void test_response_length(struct env *e, int t)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc, d, skew;
	size_t i;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		for (d = 0; d < nhops(&ti); d++) {
			for (skew = -1; skew <= 1; skew += 2) {
				fake_reset();
				fake.len_skew[d] = skew;
				rc = identify(e->ep[t], &ti, &id);
				check(rc == -EPROTO,
				      "%s %s, Response Length %+d at depth %d: rc=%d",
				      tname[t], tunnels[i].name, skew, d,
				      rc);
			}
		}
	}
}

/*
 * Bytes after a hop's Response Message: Response Length is the "Number of
 * valid bytes in Response Message" (Tables 7-40 and 7-116), and bytes
 * after it are fields appended by a later revision (Section 8.2.10), to
 * be ignored, at any depth
 */
static void test_hop_tail(struct env *e, int t)
{
	static const size_t tails[] = { 1, 7, 300 };
	struct cxlmi_cmd_identify_rsp id;
	size_t i, k;
	int rc, d;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		for (d = 0; d < nhops(&ti); d++) {
			for (k = 0; k < sizeof(tails) / sizeof(tails[0]); k++) {
				fake_reset();
				fake.hop_tail[d] = tails[k];
				memset(&id, 0, sizeof(id));
				rc = identify(e->ep[t], &ti, &id);
				check(rc == 0 && identify_parsed(&id),
				      "%s %s, %zu bytes after the Response Message at depth %d: rc=%d",
				      tname[t], tunnels[i].name, tails[k], d,
				      rc);
			}
			/* with them, a Response Length past the bytes */
			fake_reset();
			fake.hop_tail[d] = 7;
			fake.len_skew[d] = 8;
			rc = identify(e->ep[t], &ti, &id);
			check(rc == -EPROTO,
			      "%s %s, Response Length past the bytes after it at depth %d: rc=%d",
			      tname[t], tunnels[i].name, d, rc);
		}
	}
}

/* a reply cut short, inside the headers */
static void test_truncated(struct env *e, int t)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i;
	long cut;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		for (cut = 2; cut <= 15; cut += 13) {
			fake_reset();
			fake.reply_len = cut;
			rc = identify(e->ep[t], &ti, &id);
			check(rc == -EPROTO,
			      "%s %s, reply cut to %ld bytes: rc=%d",
			      tname[t], tunnels[i].name, cut, rc);
		}
	}
}

/* a successful Identify with a payload shorter than its 18 bytes */
static void test_short_payload(struct env *e, int t)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		fake_reset();
		fake.inner_pl_len = 10;
		rc = identify(e->ep[t], &ti, &id);
		check(rc == -EPROTO,
		      "%s %s, short Identify payload: rc=%d",
		      tname[t], tunnels[i].name, rc);
	}
}

/*
 * A successful Identify with a payload longer than its 18 bytes: fields a
 * later revision appends (CXL r4.0 Section 8.2.10), which the command
 * ignores, by one byte, by many, more than an AF_MCTP read of the
 * command's own size would take, and up to the 256 bytes "the Identify
 * Output Payload shall never exceed" (Table 8-216). Every hop's Response
 * Length still adds up. Over MCTP, directly and through each tunnel, and
 * over the ioctl: directly, where it copies no more than it is asked for,
 * and through each tunnel, whose response it is asked for as much of as
 * the mailbox holds (payload_max). A reply longer than an MCTP message
 * may carry: test_mctp_message_size().
 */
static void test_long_payload(struct env *e)
{
	static const size_t extra[] = { 1, 100, 256 - 18 };
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i, x;

	for (x = 0; x < sizeof(extra) / sizeof(extra[0]); x++) {
		/* i == NR_TUNNELS: sent directly */
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti, *tip = NULL;
			const char *name = "direct";

			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				tip = &ti;
				name = tunnels[i].name;
			}
			fake_reset();
			fake.inner_pl_len = 18 + extra[x];
			rc = identify(e->ep[T_MCTP], tip, &id);
			check(rc == 0 && identify_parsed(&id) &&
			      !fake.bad_request && (!tip || hops_sent(tip)),
			      "mctp %s, Identify payload of 18 + %zu bytes: rc=%d",
			      name, extra[x], rc);
		}

		fake_reset();
		fake.inner_pl_len = 18 + extra[x];
		rc = identify(e->ep[T_IOCTL], NULL, &id);
		check(rc == 0 && identify_parsed(&id),
		      "ioctl direct, Identify payload of 18 + %zu bytes: rc=%d",
		      extra[x], rc);

		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			fake_reset();
			fake.inner_pl_len = 18 + extra[x];
			rc = identify(e->ep[T_IOCTL], &ti, &id);
			check(rc == 0 && identify_parsed(&id) &&
			      fake.send_out_size == FAKE_PAYLOAD_SIZE &&
			      hops_sent(&ti),
			      "ioctl %s, Identify payload of 18 + %zu bytes: rc=%d, out.size %u",
			      tunnels[i].name, extra[x], rc,
			      fake.send_out_size);
		}
	}
}

/*
 * Over the ioctl, a tunnel's response is asked for as much of as the
 * mailbox holds: the memdev's payload_max, read once, at the first
 * tunnelled command; the kernel refuses a raw command that asks for
 * more (drivers/cxl/core/mbox.c). One that cannot be read, or is not a
 * size, fails the command, and nothing is sent; it is read again at the
 * next. A response longer than payload_max is cut off by the kernel,
 * and its Response Lengths no longer add up.
 */
static void test_ioctl_tunnel_payload_max(void)
{
	struct cxlmi_tunnel_info ti = tunnels[0].ti;
	static const char *const bad[] = { "\n", "x\n", "0\n", "-1\n",
					   " 4096\n", "4096x\n", "",
					   "2097152\n",
					   "99999999999999999999999\n" };
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_endpoint *ep;
	struct cxlmi_ctx *ctx;
	int rc, hits;
	size_t i;

	ctx = cxlmi_new_ctx(stderr, LOG_CRIT);
	check(ctx != NULL, "payload_max: no context");
	if (!ctx)
		return;
	cxlmi_set_probe_enabled(ctx, false);
	fake_reset();
	ep = cxlmi_open(ctx, "mem7");
	check(ep != NULL, "payload_max: cannot open mem7");
	if (!ep)
		goto out;
	check(cxlmi_endpoint_enable_fmapi(ep) == 0,
	      "payload_max: cannot enable FM-API");

	hits = fake.ioctl_hits;
	fake_reset();
	fake.payload_max_errno = EACCES;
	rc = identify(ep, &ti, &id);
	check(rc == -EACCES && fake.ioctl_hits == hits,
	      "payload_max that cannot be read: rc=%d", rc);

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		hits = fake.ioctl_hits;
		fake_reset();
		fake.payload_max = bad[i];
		rc = identify(ep, &ti, &id);
		check(rc == -EINVAL && fake.ioctl_hits == hits,
		      "payload_max of \"%s\": rc=%d", bad[i], rc);
	}

	fake_reset();
	fake.payload_max = "256\n";
	rc = identify(ep, &ti, &id);
	check(rc == 0 && identify_parsed(&id) && fake.send_out_size == 256 &&
	      fake.payload_max_hits == 1,
	      "payload_max of 256: rc=%d, out.size %u", rc,
	      fake.send_out_size);

	/* read once: a later change is not seen */
	fake_reset();
	fake.inner_pl_len = 256;
	rc = identify(ep, &ti, &id);
	check(rc == -EPROTO && fake.send_out_size == 256 &&
	      fake.payload_max_hits == 0,
	      "a response longer than payload_max: rc=%d, out.size %u", rc,
	      fake.send_out_size);

	/* not read for a command sent directly */
	cxlmi_close(ep);
	fake_reset();
	ep = cxlmi_open(ctx, "mem7");
	check(ep != NULL, "payload_max: cannot open mem7 again");
	if (!ep)
		goto out;
	fake_reset();
	fake.payload_max_errno = EACCES;
	rc = identify(ep, NULL, &id);
	check(rc == 0 && fake.payload_max_hits == 0,
	      "payload_max read for a direct command: rc=%d", rc);
	cxlmi_close(ep);
out:
	cxlmi_free_ctx(ctx);
}

/*
 * A longer reply is checked whole: a Message Payload Length that is not
 * its length, at the command or at any hop, or a Response Length that is
 * not, fails it with -EPROTO, as for a reply of the command's own size.
 * Over MCTP, and over the ioctl through each tunnel, where the kernel
 * builds the outermost message itself.
 */
static void test_long_payload_lengths(struct env *e)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc, d, skew;
	size_t i;

	/* i == NR_TUNNELS: sent directly */
	for (i = 0; i <= NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti, *tip = NULL;
		const char *name = "direct";
		int n = 0;

		if (i < NR_TUNNELS) {
			ti = tunnels[i].ti;
			tip = &ti;
			name = tunnels[i].name;
			n = nhops(&ti);
		}
		for (d = 0; d <= n; d++) {
			for (skew = -1; skew <= 1; skew += 2) {
				fake_reset();
				fake.inner_pl_len = 18 + 100;
				fake.pl_skew[d] = skew;
				rc = identify(e->ep[T_MCTP], tip, &id);
				check(rc == -EPROTO,
				      "mctp %s, long reply, Payload Length %+d at depth %d: rc=%d",
				      name, skew, d, rc);
				if (d == n)
					continue;
				fake_reset();
				fake.inner_pl_len = 18 + 100;
				fake.len_skew[d] = skew;
				rc = identify(e->ep[T_MCTP], tip, &id);
				check(rc == -EPROTO,
				      "mctp %s, long reply, Response Length %+d at depth %d: rc=%d",
				      name, skew, d, rc);
			}
		}
	}

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;
		int n = nhops(&ti);

		for (d = 0; d <= n; d++) {
			for (skew = -1; skew <= 1; skew += 2) {
				if (d) {
					fake_reset();
					fake.inner_pl_len = 18 + 100;
					fake.pl_skew[d] = skew;
					rc = identify(e->ep[T_IOCTL], &ti, &id);
					check(rc == -EPROTO,
					      "ioctl %s, long reply, Payload Length %+d at depth %d: rc=%d",
					      tunnels[i].name, skew, d, rc);
				}
				if (d == n)
					continue;
				fake_reset();
				fake.inner_pl_len = 18 + 100;
				fake.len_skew[d] = skew;
				rc = identify(e->ep[T_IOCTL], &ti, &id);
				check(rc == -EPROTO,
				      "ioctl %s, long reply, Response Length %+d at depth %d: rc=%d",
				      tunnels[i].name, skew, d, rc);
			}
		}
	}
}

/*
 * The tunnelled command fails: its reply is the CCI message header with a
 * Return Code (Table 7-16) and no payload, or a short one. The caller gets
 * that Return Code.
 */
static void test_inner_error(struct env *e, int t)
{
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i, pl;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		for (pl = 0; pl <= 4; pl += 4) {
			fake_reset();
			fake.inner_rc = CXLMI_RET_UNSUPPORTED;
			fake.inner_err_pl_len = pl;
			rc = identify(e->ep[t], &ti, &id);
			check(rc == CXLMI_RET_UNSUPPORTED &&
			      fake.inner_depth == nhops(&ti),
			      "%s %s, tunnelled command Unsupported, %zu byte payload: rc=%d",
			      tname[t], tunnels[i].name, pl, rc);
		}
	}
}

/*
 * A reply that fails is framed as any other: its Message Payload is as
 * long as its Message Payload Length says (CXL r4.0 Table 7-16), whatever
 * its Return Code. A failed reply whose Message Payload Length is not the
 * length of its payload, at the command or at a hop that fails, fails with
 * -EPROTO, not with its Return Code. Over MCTP at every depth; over the
 * ioctl inside the tunnel, the kernel checks the outermost message.
 */
static void test_error_payload_length(struct env *e)
{
	static const uint16_t codes[] = {
		CXLMI_RET_RETRY, CXLMI_RET_UNSUPPORTED, CXLMI_RET_BACKGROUND,
	};
	struct cxlmi_cmd_identify_rsp id;
	int rc, t, d, skew;
	size_t i, c, pl;

	for (t = 0; t < 2; t++) {
		int ep = t ? T_IOCTL : T_MCTP;

		/* i == NR_TUNNELS: sent directly */
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti, *tip = NULL;
			const char *name = "direct";
			int n = 0;

			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				tip = &ti;
				name = tunnels[i].name;
				n = nhops(&ti);
			} else if (ep == T_IOCTL) {
				continue;
			}
			for (d = ep == T_IOCTL ? 1 : 0; d <= n; d++) {
			for (c = 0; c < sizeof(codes) / sizeof(codes[0]); c++) {
			for (pl = 0; pl <= (d == n ? 4 : 0); pl += 4) {
			for (skew = -1; skew <= 1; skew += 2) {
				if (!pl && skew < 0)
					continue;
				fake_reset();
				if (d == n) {
					fake.inner_rc = codes[c];
					fake.inner_err_pl_len = pl;
				} else {
					fake.rc_at_depth[d] = codes[c];
				}
				fake.pl_skew[d] = skew;
				rc = identify(e->ep[ep], tip, &id);
				check(rc == -EPROTO,
				      "%s %s, Return Code %#x with %zu byte payload, Payload Length %+d at depth %d: rc=%d",
				      tname[ep], name, codes[c], pl, skew, d, rc);
			}
			}
			}
			}
		}
	}
}

/*
 * The 5300h or 5701h at depth @d itself fails (0: the one the library
 * sends; 1: the one inside it; ...), or reports Background Command
 * Started. The caller gets that return code, as for any command.
 * Background Command Started is not one of their return codes (CXL r4.0
 * 7.6.7.3.1, 7.7.13.2), but a component or the kernel could still report
 * it, and the caller must then see that code, not -1.
 */
static void test_tunnel_error(struct env *e, int t, int d)
{
	static const uint16_t codes[] = {
		CXLMI_RET_INPUT, CXLMI_RET_UNSUPPORTED, CXLMI_RET_BACKGROUND,
	};
	struct cxlmi_cmd_identify_rsp id;
	int rc;
	size_t i, c;

	for (i = 0; i < NR_TUNNELS; i++) {
		struct cxlmi_tunnel_info ti = tunnels[i].ti;

		if (d >= nhops(&ti))
			continue;
		for (c = 0; c < sizeof(codes) / sizeof(codes[0]); c++) {
			fake_reset();
			fake.rc_at_depth[d] = codes[c];
			rc = identify(e->ep[t], &ti, &id);
			check(rc == codes[c] && fake.inner_depth == -1,
			      "%s %s, hop at depth %d returns %u: rc=%d",
			      tname[t], tunnels[i].name, d, codes[c], rc);
		}
	}
}

/* send_cmd_cci() refuses, before sending anything, and says why */
static void test_refused(struct env *e)
{
	static const struct {
		const char *name;
		struct cxlmi_tunnel_info ti;
	} bad[] = {
		{ "port 256", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 256 }) },
		{ "PID 1000h", CXLMI_TUNNEL_INITIALIZER(
			{ CXLMI_TUNNEL_HOP_PORT, 1 }, { CXLMI_TUNNEL_HOP_PBR_PID, 0x1000 }) },
		{ "hop type 9", CXLMI_TUNNEL_INITIALIZER({ 9, 1 }) },
	};
	/* a vendor command too large for a 16-bit Command Size */
	size_t big_sz = 0x10000;
	uint8_t *big = calloc(1, big_sz);
	struct cxlmi_cmd_fmapi_identify_sw_device_rsp sw;
	struct cxlmi_cmd_identify_rsp id;
	uint8_t out[16];
	size_t out_sz, i;
	int t, rc, hits;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
			struct cxlmi_tunnel_info ti = bad[i].ti;

			fake_reset();
			hits = fake.ioctl_hits + fake.sendto_hits;
			rc = identify(e->ep[t], &ti, &id);
			check(rc == -EINVAL &&
			      fake.ioctl_hits + fake.sendto_hits == hits,
			      "%s tunnel path %s: rc=%d, %d sent",
			      tname[t], bad[i].name, rc,
			      fake.ioctl_hits + fake.sendto_hits - hits);
		}

		for (i = 0; i < NR_TUNNELS && big; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			fake_reset();
			hits = fake.ioctl_hits + fake.sendto_hits;
			out_sz = sizeof(out);
			rc = cxlmi_cmd_vendor_specific(e->ep[t], &ti, 0xc000,
						       big, big_sz, out, 0,
						       &out_sz);
			check(rc == -E2BIG &&
			      fake.ioctl_hits + fake.sendto_hits == hits,
			      "%s %s, %zu byte command, larger than a Command Size: rc=%d, %d sent",
			      tname[t], tunnels[i].name, big_sz, rc,
			      fake.ioctl_hits + fake.sendto_hits - hits);
		}

		/*
		 * A command that fits the last hop's Command Size, exactly,
		 * but not inside the hop before it: 12 + 0xFFF3 = 0xFFFF.
		 */
		for (i = 0; i < NR_TUNNELS && big; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			if (nhops(&ti) < 2)
				continue;
			fake_reset();
			hits = fake.ioctl_hits + fake.sendto_hits;
			out_sz = sizeof(out);
			rc = cxlmi_cmd_vendor_specific(e->ep[t], &ti, 0xc000,
						       big, 0xffff - 12, out, 0,
						       &out_sz);
			check(rc == -E2BIG &&
			      fake.ioctl_hits + fake.sendto_hits == hits,
			      "%s %s, a 0xFFFF byte command, too large for the hop before the last: rc=%d, %d sent",
			      tname[t], tunnels[i].name, rc,
			      fake.ioctl_hits + fake.sendto_hits - hits);
		}

		/* an FM-API command (5100h) without FM-API */
		cxlmi_endpoint_disable_fmapi(e->ep[t]);
		fake_reset();
		hits = fake.ioctl_hits + fake.sendto_hits;
		rc = cxlmi_cmd_fmapi_identify_sw_device(e->ep[t], NULL, &sw);
		check(rc == -EOPNOTSUPP &&
		      fake.ioctl_hits + fake.sendto_hits == hits,
		      "%s FM-API command, endpoint without FM-API: rc=%d",
		      tname[t], rc);
		if (t == T_MCTP)
			cxlmi_endpoint_enable_fmapi(e->ep[t]);
	}
	free(big);
}

/*
 * Over MCTP each hop is a Tunnel Management Command (5300h) or a Fabric
 * Crawl Out (5701h), an FM-API command, whatever it carries: without FM-API there is nothing to send
 * it on. Try an endpoint that never had FM-API, and one that had it
 * disabled.
 */
static void test_refused_mctp_tunnel(struct env *e)
{
	struct cxlmi_endpoint *eps[2];
	struct cxlmi_cmd_identify_rsp id;
	int rc, hits, n;
	size_t i;

	eps[0] = cxlmi_open_mctp(e->ctx, 1, 10);
	eps[1] = e->ep[T_MCTP];
	if (!eps[0]) {
		check(false, "cannot open a second MCTP endpoint");
		return;
	}
	cxlmi_endpoint_disable_fmapi(eps[1]);

	for (n = 0; n < 2; n++) {
		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			fake_reset();
			hits = fake.sendto_hits;
			rc = identify(eps[n], &ti, &id);
			check(rc == -EOPNOTSUPP &&
			      fake.sendto_hits == hits,
			      "mctp %s, endpoint %s FM-API: rc=%d, %d sent",
			      tunnels[i].name,
			      n ? "with disabled" : "never with", rc,
			      fake.sendto_hits - hits);
		}
	}

	cxlmi_endpoint_enable_fmapi(eps[1]);
	cxlmi_close(eps[0]);
}

/* the lines the library logged since @mark, the log's offset back then */
static int log_lines(struct env *e, long mark, char *buf, size_t sz)
{
	size_t n;
	int lines = 0;
	char *p;

	fflush(e->log);
	fseek(e->log, mark, SEEK_SET);
	n = fread(buf, 1, sz - 1, e->log);
	buf[n] = '\0';
	fseek(e->log, 0, SEEK_END);
	for (p = buf; *p; p++)
		lines += *p == '\n';
	return lines;
}

/*
 * A malformed reply (a wrong tag) at each level the library parses below
 * the outermost: -1, EPROTO, and one line in the log says what is wrong,
 * over both transports.
 */
static void test_logging_malformed(struct env *e, int t, size_t i,
				   char *buf, size_t sz)
{
	struct cxlmi_tunnel_info ti = tunnels[i].ti;
	struct cxlmi_cmd_identify_rsp id;
	int rc, d, lines;
	long mark;

	/*
	 * From depth 1: the kernel checks the outermost ioctl message, and
	 * over MCTP an outermost reply with another tag is not malformed but
	 * another request's (test_wrong_tag()).
	 */
	for (d = 1; d <= nhops(&ti); d++) {
		fake_reset();
		fake.tag_xor[d] = 0x40;
		mark = ftell(e->log);
		rc = identify(e->ep[t], &ti, &id);
		lines = log_lines(e, mark, buf, sz);
		check(rc == -EPROTO && strstr(buf, "wrong tag") &&
		      lines == 1,
		      "%s %s, wrong tag at depth %d: rc=%d, logged %d lines \"%s\"",
		      tname[t], tunnels[i].name, d, rc, lines, buf);
	}
}

/*
 * Background Command Started is a success (Table 8-208): returned, not
 * logged. A failure is logged once, as over MCTP.
 */
static void test_logging(struct env *e)
{
	/* the request, then 128 bytes of image */
	uint8_t fw[sizeof(struct cxlmi_cmd_transfer_fw_req) + 128];
	struct cxlmi_cmd_identify_rsp id;
	char buf[1024];
	int t, rc, lines, d;
	size_t i;
	long mark;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			/* Transfer FW (0201h) has no output payload */
			fake_reset();
			fake.inner_rc = CXLMI_RET_BACKGROUND;
			memset(fw, 0, sizeof(fw));
			mark = ftell(e->log);
			rc = cxlmi_cmd_transfer_fw(e->ep[t], &ti,
				(struct cxlmi_cmd_transfer_fw_req *)fw,
				sizeof(fw) - sizeof(struct cxlmi_cmd_transfer_fw_req));
			lines = log_lines(e, mark, buf, sizeof(buf));
			check(rc == CXLMI_RET_BACKGROUND &&
			      fake.inner_opcode == 0x0201 && lines == 0,
			      "%s %s, Transfer FW started in the background: rc=%d, logged \"%s\"",
			      tname[t], tunnels[i].name, rc, buf);

			fake_reset();
			fake.inner_rc = CXLMI_RET_INPUT;
			mark = ftell(e->log);
			rc = identify(e->ep[t], &ti, &id);
			lines = log_lines(e, mark, buf, sizeof(buf));
			check(rc == CXLMI_RET_INPUT && lines == 1,
			      "%s %s, tunnelled command Invalid Input: rc=%d, logged %d lines \"%s\"",
			      tname[t], tunnels[i].name, rc, lines, buf);

			/* the 5300h or 5701h the library sends */
			fake_reset();
			fake.rc_at_depth[0] = CXLMI_RET_BACKGROUND;
			mark = ftell(e->log);
			rc = identify(e->ep[t], &ti, &id);
			lines = log_lines(e, mark, buf, sizeof(buf));
			check(rc == CXLMI_RET_BACKGROUND && lines == 0,
			      "%s %s, hop 0 Background Command Started: rc=%d, logged \"%s\"",
			      tname[t], tunnels[i].name, rc, buf);

			fake_reset();
			fake.rc_at_depth[0] = CXLMI_RET_INPUT;
			mark = ftell(e->log);
			rc = identify(e->ep[t], &ti, &id);
			lines = log_lines(e, mark, buf, sizeof(buf));
			check(rc == CXLMI_RET_INPUT && lines == 1,
			      "%s %s, hop 0 Invalid Input: rc=%d, logged %d lines \"%s\"",
			      tname[t], tunnels[i].name, rc, lines, buf);

			test_logging_malformed(e, t, i, buf, sizeof(buf));

			for (d = 1; d < nhops(&ti); d++) {
				fake_reset();
				fake.rc_at_depth[d] = CXLMI_RET_INPUT;
				mark = ftell(e->log);
				rc = identify(e->ep[t], &ti, &id);
				lines = log_lines(e, mark, buf, sizeof(buf));
				check(rc == CXLMI_RET_INPUT && lines == 1,
				      "%s %s, hop %d Invalid Input: rc=%d, logged %d lines \"%s\"",
				      tname[t], tunnels[i].name, d, rc, lines,
				      buf);
			}
		}
	}
}

/*
 * The cxl-test-* options build the paths of the DEFINE_CXLMI_TUNNEL_*()
 * macros: -m DEFINE_CXLMI_TUNNEL_MHD, -p and -l DEFINE_CXLMI_TUNNEL_SWITCH_MLD,
 * and -P, -p, -m and -l each add a hop, in that order.
 */
static void test_cxl_test_options(struct env *e)
{
	static const struct {
		const char *args;
		struct cxlmi_tunnel_info ti;
	} cases[] = {
		{ "-m", CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_LD_POOL, 0 }) },
		{ "-p 2 -l 1",
		  CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PORT, 2 }, { CXLMI_TUNNEL_HOP_LD, 1 }) },
		{ "-l 1 -m -p 2 -P 0x123",
		  CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },
					   { CXLMI_TUNNEL_HOP_PORT, 2 }, { CXLMI_TUNNEL_HOP_LD_POOL, 0 },
					   { CXLMI_TUNNEL_HOP_LD, 1 }) },
	};
	DEFINE_CXLMI_TUNNEL_MHD(mhd);
	DEFINE_CXLMI_TUNNEL_SWITCH_MLD(sw_ld, 2, 1);
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_tunnel_info *ti;
	char args[64], *argv[16] = { NULL }, *tok;
	int argc, a, n, t, rc;
	size_t i;

	(void)print_tunnel_config;
	check(cxlmi_tunnel_equal(&mhd, &cases[0].ti) &&
	      cxlmi_tunnel_equal(&sw_ld, &cases[1].ti),
	      "the DEFINE_CXLMI_TUNNEL_*() macros give other paths");

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		tunnel_port = tunnel_ld = tunnel_pid = -1;
		tunnel_mhd = false;
		snprintf(args, sizeof(args), "%s", cases[i].args);
		argc = 0;
		argv[argc++] = "cxl-test";
		for (tok = strtok(args, " "); tok; tok = strtok(NULL, " "))
			argv[argc++] = tok;
		for (a = 1; a < argc; a += n) {
			n = parse_tunnel_arg(argc, argv, a);
			if (!n)
				break;
		}
		ti = get_tunnel_info();
		check(a == argc && ti && cxlmi_tunnel_equal(ti, &cases[i].ti),
		      "%s: not parsed into its path", cases[i].args);
		if (!ti)
			continue;
		for (t = 0; t < T_NR; t++) {
			fake_reset();
			rc = identify(e->ep[t], ti, &id);
			check(rc == 0 && hops_sent(ti) && identify_parsed(&id) &&
			      !fake.bad_request,
			      "%s %s: rc=%d", tname[t], cases[i].args, rc);
		}
	}
	tunnel_port = tunnel_ld = tunnel_pid = -1;
	tunnel_mhd = false;
}

/*
 * A log FILE whose every write fails (ENOSPC): an error the library
 * returns, or the errno it sets, must survive its own logging.
 */
static FILE *full_log(void)
{
	FILE *fp = fopen("/dev/full", "w");

	if (!fp) {
		perror("/dev/full");
		exit(1);
	}
	setvbuf(fp, NULL, _IONBF, 0);
	return fp;
}

/*
 * cxlmi_endpoint_enable_fmapi() and cxlmi_endpoint_disable_fmapi() return
 * 0, or a negative errno: -EINVAL for no endpoint, and that of socket()
 * when the FM-API socket of an MCTP endpoint cannot be opened, which the
 * library's own logging, here at LOG_DEBUG to a full log, must not lose.
 * Enabling FM-API that is on, or disabling it when off, does nothing and
 * succeeds.
 */
static void test_fmapi_toggle(struct env *e)
{
	FILE *log = full_log();
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(log, LOG_DEBUG);
	struct cxlmi_endpoint *ep;
	int rc, hits;
	bool was;

	if (!ctx) {
		check(false, "cannot create a context");
		fclose(log);
		return;
	}
	cxlmi_set_probe_enabled(ctx, false);
	ep = cxlmi_open_mctp(ctx, 1, 30);
	if (!ep) {
		check(false, "cannot open an MCTP endpoint");
		cxlmi_free_ctx(ctx);
		fclose(log);
		return;
	}

	fake_reset();
	fake.socket_errno = EMFILE;
	rc = cxlmi_endpoint_enable_fmapi(ep);
	check(rc == -EMFILE && !cxlmi_endpoint_has_fmapi(ep),
	      "enable FM-API, socket() fails with EMFILE: rc=%d, FM-API %s",
	      rc, cxlmi_endpoint_has_fmapi(ep) ? "on" : "off");

	fake_reset();
	rc = cxlmi_endpoint_enable_fmapi(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep),
	      "enable FM-API: rc=%d", rc);
	hits = fake.socket_hits;
	rc = cxlmi_endpoint_enable_fmapi(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep) &&
	      fake.socket_hits == hits,
	      "enable FM-API that is on: rc=%d, %d sockets opened",
	      rc, fake.socket_hits - hits);

	rc = cxlmi_endpoint_disable_fmapi(ep);
	check(rc == 0 && !cxlmi_endpoint_has_fmapi(ep),
	      "disable FM-API: rc=%d", rc);
	rc = cxlmi_endpoint_disable_fmapi(ep);
	check(rc == 0 && !cxlmi_endpoint_has_fmapi(ep),
	      "disable FM-API that is off: rc=%d", rc);

	/* an ioctl endpoint has no socket to open; left as it was */
	was = cxlmi_endpoint_has_fmapi(e->ep[T_IOCTL]);
	rc = cxlmi_endpoint_disable_fmapi(e->ep[T_IOCTL]);
	check(rc == 0, "ioctl, disable FM-API: rc=%d", rc);
	rc = cxlmi_endpoint_enable_fmapi(e->ep[T_IOCTL]);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(e->ep[T_IOCTL]),
	      "ioctl, enable FM-API: rc=%d", rc);
	if (!was)
		cxlmi_endpoint_disable_fmapi(e->ep[T_IOCTL]);

	rc = cxlmi_endpoint_enable_fmapi(NULL);
	check(rc == -EINVAL, "enable FM-API, no endpoint: rc=%d", rc);
	rc = cxlmi_endpoint_disable_fmapi(NULL);
	check(rc == -EINVAL, "disable FM-API, no endpoint: rc=%d", rc);

	cxlmi_free_ctx(ctx);
	fclose(log);
}

/*
 * Each endpoint tells how it is reached, the device of an ioctl one, and
 * a description of where it is
 */
static void test_endpoint_getters(struct env *e)
{
	struct cxlmi_endpoint *ep;
	const char *name;
	char *desc;
	int err, rc;

	ep = e->ep[T_IOCTL];
	rc = cxlmi_endpoint_get_transport(ep);
	check(rc == CXLMI_TRANSPORT_IOCTL, "ioctl, transport %d", rc);
	name = cxlmi_endpoint_get_devname(ep);
	check(name && !strcmp(name, "fake0"), "ioctl, devname %s",
	      name ? name : "(null)");
	desc = cxlmi_endpoint_desc(ep);
	check(desc && !strcmp(desc, "ioctl: fake0"), "ioctl, desc %s",
	      desc ? desc : "(null)");
	free(desc);

	ep = e->ep[T_MCTP];
	rc = cxlmi_endpoint_get_transport(ep);
	check(rc == CXLMI_TRANSPORT_MCTP, "mctp, transport %d", rc);
	errno = SENTINEL;
	name = cxlmi_endpoint_get_devname(ep);
	err = errno;
	check(!name && err == EINVAL, "mctp, devname %s errno=%d",
	      name ? name : "(null)", err);
	desc = cxlmi_endpoint_desc(ep);
	check(desc && !strcmp(desc, "mctp: net 1 eid 8"), "mctp, desc %s",
	      desc ? desc : "(null)");
	free(desc);

	/* each endpoint has its own userdata */
	for (int t = 0; t < T_NR; t++) {
		check(!cxlmi_endpoint_get_userdata(e->ep[t]),
		      "%s, userdata before any was set", tname[t]);
		cxlmi_endpoint_set_userdata(e->ep[t], (void *)&tname[t]);
	}
	for (int t = 0; t < T_NR; t++) {
		check(cxlmi_endpoint_get_userdata(e->ep[t]) == &tname[t],
		      "%s, userdata", tname[t]);
		cxlmi_endpoint_set_userdata(e->ep[t], NULL);
	}
}

/*
 * A mock endpoint and an MCTP one are told apart however the data of one
 * reads as the other's: here an MCTP network that is the bytes "MOCK".
 */
static void test_mctp_beside_mock(void)
{
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(stderr, LOG_ERR);
	struct cxlmi_endpoint *mock, *ep;
	int rc;

	if (!ctx) {
		check(false, "cannot create a context");
		return;
	}
	cxlmi_set_probe_enabled(ctx, false);
	mock = cxlmi_open_mock(ctx);
	check(mock != NULL, "cannot open a mock endpoint");
	ep = cxlmi_open_mctp(ctx, 0x4D4F434B, 0);
	check(ep != NULL, "mctp beside a mock: not opened, errno=%d", errno);
	if (ep) {
		rc = cxlmi_endpoint_get_transport(ep);
		check(rc == CXLMI_TRANSPORT_MCTP,
		      "mctp beside a mock: transport %d", rc);
	}
	if (mock) {
		rc = cxlmi_endpoint_get_transport(mock);
		check(rc == CXLMI_TRANSPORT_MOCK,
		      "mock beside mctp: transport %d", rc);
	}
	cxlmi_free_ctx(ctx);
}

/* the endpoints of @ctx */
static int nr_endpoints(struct cxlmi_ctx *ctx)
{
	struct cxlmi_endpoint *ep;
	int n = 0;

	cxlmi_for_each_endpoint(ctx, ep)
		n++;
	return n;
}

/* what was logged to @log since @mark, or "" */
static const char *logged(FILE *log, long mark, char *buf, size_t sz)
{
	size_t n;

	fflush(log);
	fseek(log, mark, SEEK_SET);
	n = fread(buf, 1, sz - 1, log);
	buf[n] = '\0';
	fseek(log, 0, SEEK_END);
	return buf;
}

/*
 * Opening an endpoint that is open fails with EEXIST, having opened
 * nothing: the device node, or a socket.
 */
static void test_open_twice(struct env *e)
{
	struct cxlmi_endpoint *ep;
	unsigned int net;
	uint8_t eid;
	int err, hits;

	hits = fake.open_hits;
	errno = SENTINEL;
	ep = cxlmi_open(e->ctx, "fake0");
	err = errno;
	check(!ep && err == EEXIST && fake.open_hits == hits,
	      "ioctl, open twice: ep %p errno=%d, %d opens", (void *)ep, err,
	      fake.open_hits - hits);

	if (cxlmi_endpoint_get_mctp_addr(e->ep[T_MCTP], &net, &eid)) {
		check(false, "no MCTP address");
		return;
	}
	hits = fake.socket_hits;
	errno = SENTINEL;
	ep = cxlmi_open_mctp(e->ctx, net, eid);
	err = errno;
	check(!ep && err == EEXIST && fake.socket_hits == hits,
	      "mctp, open twice: ep %p errno=%d, %d sockets", (void *)ep, err,
	      fake.socket_hits - hits);
	check(nr_endpoints(e->ctx) == T_NR, "%d endpoints, expected %d",
	      nr_endpoints(e->ctx), T_NR);
}

/*
 * The functions that return a pointer report an error in errno, which the
 * library's own logging must not change, here at LOG_DEBUG to a log whose
 * every write fails: an endpoint that is open (EEXIST), and a device node
 * whose open() fails (ENOENT).
 */
static void test_pointer_errno_logged(void)
{
	FILE *log = full_log();
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(log, LOG_DEBUG);
	struct cxlmi_endpoint *ep, *ep2;
	int err;

	if (!ctx) {
		check(false, "cannot create a context");
		fclose(log);
		return;
	}
	cxlmi_set_probe_enabled(ctx, false);
	fake_reset();
	ep = cxlmi_open(ctx, "fake0");
	check(ep != NULL, "full log, open: errno=%d", errno);
	errno = SENTINEL;
	ep2 = cxlmi_open(ctx, "fake0");
	err = errno;
	check(!ep2 && err == EEXIST, "full log, ioctl, open twice: errno=%d",
	      err);

	ep = cxlmi_open_mctp(ctx, 1, 50);
	check(ep != NULL, "full log, open_mctp: errno=%d", errno);
	errno = SENTINEL;
	ep2 = cxlmi_open_mctp(ctx, 1, 50);
	err = errno;
	check(!ep2 && err == EEXIST, "full log, mctp, open twice: errno=%d",
	      err);

	fake.open_errno = ENOENT;
	errno = SENTINEL;
	ep2 = cxlmi_open(ctx, "fake1");
	err = errno;
	check(!ep2 && err == ENOENT, "full log, open() fails: errno=%d", err);
	fake_reset();

	cxlmi_free_ctx(ctx);
	fclose(log);
}

/*
 * cxlmi_scan() opens each character device in /dev/cxl that is not
 * open, and returns how many it opened. A rescan opens what has
 * appeared since, and leaves alone, without a word, what is open.
 */
static void test_scan(void)
{
	char dir[] = "/tmp/cxlmi-scan-XXXXXX", path[PATH_MAX], buf[1024];
	static const char *const files[] = { "mem0", "mem1", "mem2" };
	FILE *log = tmpfile(), *f;
	struct cxlmi_ctx *ctx;
	size_t i;
	long mark;
	int rc;

	if (!log || !mkdtemp(dir)) {
		check(false, "cannot make a fake /dev/cxl: %s", strerror(errno));
		if (log)
			fclose(log);
		return;
	}
	for (i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
		f = fopen(path, "w");
		if (f)
			fclose(f);
	}
	/* not a character device: skipped */
	snprintf(path, sizeof(path), "%s/sub", dir);
	mkdir(path, 0700);

	fake_reset();
	fake.cxl_dir = dir;
	ctx = cxlmi_new_ctx(log, LOG_ERR);
	if (!ctx) {
		check(false, "cannot create a context");
		goto out;
	}
	cxlmi_set_probe_enabled(ctx, false);

	rc = cxlmi_scan(ctx);
	check(rc == 2 && nr_endpoints(ctx) == 2,
	      "scan: rc=%d, %d endpoints", rc, nr_endpoints(ctx));

	rc = cxlmi_scan(ctx);
	check(rc == 0 && nr_endpoints(ctx) == 2,
	      "rescan: rc=%d, %d endpoints", rc, nr_endpoints(ctx));
	check(!*logged(log, 0, buf, sizeof(buf)), "rescan logged: %s", buf);

	snprintf(path, sizeof(path), "%s/%s", dir, files[2]);
	f = fopen(path, "w");
	if (f)
		fclose(f);
	rc = cxlmi_scan(ctx);
	check(rc == 1 && nr_endpoints(ctx) == 3,
	      "scan after hotplug: rc=%d, %d endpoints", rc,
	      nr_endpoints(ctx));
	cxlmi_free_ctx(ctx);

	/* one opened by hand is not opened again */
	ctx = cxlmi_new_ctx(log, LOG_ERR);
	if (!ctx) {
		check(false, "cannot create a context");
		goto out;
	}
	cxlmi_set_probe_enabled(ctx, false);
	check(cxlmi_open(ctx, "mem1") != NULL, "cannot open mem1");
	fflush(log);
	mark = ftell(log);
	rc = cxlmi_scan(ctx);
	check(rc == 2 && nr_endpoints(ctx) == 3,
	      "scan after a manual open: rc=%d, %d endpoints", rc,
	      nr_endpoints(ctx));
	check(!*logged(log, mark, buf, sizeof(buf)),
	      "scan after a manual open logged: %s", buf);
	cxlmi_free_ctx(ctx);

	/* a /dev/cxl that cannot be read: the negative errno of opendir() */
	snprintf(path, sizeof(path), "%s/%s", dir, files[0]);
	fake.cxl_dir = path;
	ctx = cxlmi_new_ctx(log, LOG_CRIT);
	if (ctx) {
		rc = cxlmi_scan(ctx);
		check(rc == -ENOTDIR && !nr_endpoints(ctx),
		      "scan, /dev/cxl not a directory: rc=%d", rc);
		cxlmi_free_ctx(ctx);
	}

	/* no /dev/cxl: no CXL devices */
	fake.cxl_dir = NULL;
	ctx = cxlmi_new_ctx(log, LOG_ERR);
	if (ctx) {
		rc = cxlmi_scan(ctx);
		check(rc == 0 && !nr_endpoints(ctx),
		      "scan, no /dev/cxl: rc=%d", rc);
		cxlmi_free_ctx(ctx);
	}
out:
	fake.cxl_dir = NULL;
	for (i = 0; i < 3; i++) {
		snprintf(path, sizeof(path), "%s/%s", dir, files[i]);
		unlink(path);
	}
	snprintf(path, sizeof(path), "%s/sub", dir);
	rmdir(path);
	rmdir(dir);
	fclose(log);
}

/* an Identify payload (0001h) with Component Type @type, at byte 11h */
static const uint8_t *identify_pl(uint8_t type)
{
	static uint8_t pl[18];

	memset(pl, 0, sizeof(pl));
	pl[0x11] = type;
	return pl;
}

static const char *onoff(struct cxlmi_endpoint *ep)
{
	return cxlmi_endpoint_has_fmapi(ep) ? "on" : "off";
}

/*
 * A probe that fails when an MCTP endpoint is opened does not fail the
 * open, and leaves FM-API off: FM-API commands, and tunnelled ones, are
 * refused. cxlmi_endpoint_probe() probes again: it returns the return code
 * Identify was answered with, or a negative errno, and retries nothing; once
 * Identify succeeds with a Switch or a Type 3 Device, FM-API is on, with
 * one FM-API socket however often it is probed.
 */
static void test_probe_open_failed(void)
{
	static const uint16_t codes[] = {
		CXLMI_RET_RETRY, CXLMI_RET_INTERNAL, CXLMI_RET_BUSY,
	};
	FILE *log = tmpfile();
	struct cxlmi_ctx *ctx = log ? cxlmi_new_ctx(log, LOG_INFO) : NULL;
	struct cxlmi_tunnel_info ti = tunnels[0].ti;
	struct cxlmi_cmd_identify_rsp id;
	struct cxlmi_endpoint *ep;
	int rc, hits, lines;
	char buf[4096] = "", *p;
	long mark;
	size_t i, n;

	if (!ctx) {
		check(false, "cannot create a context");
		if (log)
			fclose(log);
		return;
	}
	cxlmi_set_probe_enabled(ctx, true);

	fake_reset();
	fake.inner_rc = CXLMI_RET_RETRY;
	hits = fake.socket_hits;
	ep = cxlmi_open_mctp(ctx, 1, 40);
	if (!ep) {
		check(false, "open, Identify answered with Retry Required: errno=%d",
		      errno);
		goto out;
	}
	check(fake.inner_opcode == 0x0001 && !cxlmi_endpoint_has_fmapi(ep) &&
	      fake.socket_hits == hits + 1,
	      "open, Identify answered with Retry Required: opcode %04x, FM-API %s, %d sockets opened",
	      fake.inner_opcode, onoff(ep), fake.socket_hits - hits);
	n = fseek(log, 0, SEEK_SET) ? 0 : fread(buf, 1, sizeof(buf) - 1, log);
	buf[n] = '\0';
	check(strstr(buf, "cxlmi_endpoint_probe") != NULL,
	      "open, failed probe: the log does not say how to probe again: %s",
	      buf);

	/* FM-API is off: a tunnelled command is refused, nothing is sent */
	fake_reset();
	rc = identify(ep, &ti, &id);
	check(rc == -EOPNOTSUPP && fake.inner_opcode == -1,
	      "tunnel after a failed probe: rc=%d", rc);

	for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
		fake_reset();
		fake.inner_rc = codes[i];
		hits = fake.socket_hits;
		rc = cxlmi_endpoint_probe(ep);
		check(rc == codes[i] && !cxlmi_endpoint_has_fmapi(ep) &&
		      fake.inner_opcode == 0x0001 && fake.socket_hits == hits,
		      "probe, Identify answered with %04x: rc=%d, FM-API %s, %d sockets opened",
		      codes[i], rc, onoff(ep), fake.socket_hits - hits);
	}

	fake_reset();
	fake.inner_pl = identify_pl(0x00);
	hits = fake.socket_hits;
	rc = cxlmi_endpoint_probe(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep) &&
	      fake.socket_hits == hits + 1,
	      "probe, a Switch: rc=%d, FM-API %s, %d sockets opened",
	      rc, onoff(ep), fake.socket_hits - hits);

	fake_reset();
	rc = identify(ep, &ti, &id);
	check(rc == 0 && identify_parsed(&id) && hops_sent(&ti),
	      "tunnel after a probe: rc=%d", rc);

	/* probing again opens no second FM-API socket */
	fake_reset();
	fake.inner_pl = identify_pl(0x00);
	hits = fake.socket_hits;
	rc = cxlmi_endpoint_probe(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep) &&
	      fake.socket_hits == hits,
	      "probe again: rc=%d, FM-API %s, %d sockets opened",
	      rc, onoff(ep), fake.socket_hits - hits);

	/* a failed probe leaves FM-API on */
	fake_reset();
	fake.inner_rc = CXLMI_RET_RETRY;
	rc = cxlmi_endpoint_probe(ep);
	check(rc == CXLMI_RET_RETRY && cxlmi_endpoint_has_fmapi(ep),
	      "probe fails with FM-API on: rc=%d, FM-API %s",
	      rc, onoff(ep));

	/*
	 * Identify answers, but the FM-API socket cannot be opened (the
	 * second socket(), after the CCI one): the Switch is logged, and the
	 * failure once, as cxlmi_endpoint_enable_fmapi() logs it, not again
	 * as a failed probe
	 */
	fflush(log);
	mark = ftell(log);
	fake_reset();
	fake.inner_pl = identify_pl(0x00);
	fake.socket_errno = EMFILE;
	fake.socket_nth = 2;
	ep = cxlmi_open_mctp(ctx, 1, 43);
	if (!ep) {
		check(false, "open, socket() fails after Identify: errno=%d",
		      errno);
		goto out;
	}
	fflush(log);
	fseek(log, mark, SEEK_SET);
	n = fread(buf, 1, sizeof(buf) - 1, log);
	buf[n] = '\0';
	fseek(log, 0, SEEK_END);
	for (lines = 0, p = buf; *p; p++)
		lines += *p == '\n';
	check(!cxlmi_endpoint_has_fmapi(ep) && lines == 2 &&
	      strstr(buf, "detected a CXL Switch") != NULL &&
	      strstr(buf, strerror(EMFILE)) != NULL &&
	      strstr(buf, "probe failed") == NULL,
	      "open, socket() fails after Identify: FM-API %s, logged %d lines \"%s\"",
	      onoff(ep), lines, buf);
out:
	cxlmi_free_ctx(ctx);
	fclose(log);
}

/*
 * With probing disabled, cxlmi_endpoint_probe() probes all the same. A
 * timeout is -ETIMEDOUT, and the late reply does not spoil the next
 * probe. A GFD or a reserved Component Type does not enable FM-API, nor
 * does it disable what the application enabled; a Type 3 Device enables
 * FM-API that was disabled. The errno of socket() is returned. On
 * an ioctl endpoint, nothing is sent, and FM-API is enabled.
 */
static void test_probe(struct env *e)
{
	static const uint8_t no_fmapi[] = { 0x04, 0x12, 0xff };
	struct cxlmi_ctx *ctx = cxlmi_new_ctx(e->log, LOG_ERR);
	struct cxlmi_endpoint *ep, *io = e->ep[T_IOCTL];
	int rc, hits;
	bool was;
	size_t i;

	if (!ctx) {
		check(false, "cannot create a context");
		return;
	}
	cxlmi_set_probe_enabled(ctx, false);
	hits = fake.sendto_hits;
	ep = cxlmi_open_mctp(ctx, 1, 41);
	if (!ep) {
		check(false, "cannot open an MCTP endpoint");
		cxlmi_free_ctx(ctx);
		return;
	}
	check(fake.sendto_hits == hits && !cxlmi_endpoint_has_fmapi(ep),
	      "open, probing disabled: %d sent, FM-API %s",
	      fake.sendto_hits - hits, onoff(ep));

	check(cxlmi_endpoint_set_timeout(ep, 50) == 0, "cannot set the timeout");
	fake_reset();
	fake.hold_reply = 1;
	rc = cxlmi_endpoint_probe(ep);
	check(rc == -ETIMEDOUT && !cxlmi_endpoint_has_fmapi(ep),
	      "probe, no reply: rc=%d, FM-API %s", rc, onoff(ep));

	for (i = 0; i < sizeof(no_fmapi); i++) {
		fake_reset();
		fake.inner_pl = identify_pl(no_fmapi[i]);
		hits = fake.socket_hits;
		rc = cxlmi_endpoint_probe(ep);
		check(rc == 0 && fake.inner_opcode == 0x0001 &&
		      !cxlmi_endpoint_has_fmapi(ep) && fake.socket_hits == hits,
		      "probe, Component Type %02xh: rc=%d, FM-API %s, %d sockets opened",
		      no_fmapi[i], rc, onoff(ep), fake.socket_hits - hits);
	}

	fake_reset();
	fake.socket_errno = EMFILE;
	fake.inner_pl = identify_pl(0x03);
	rc = cxlmi_endpoint_probe(ep);
	check(rc == -EMFILE && !cxlmi_endpoint_has_fmapi(ep),
	      "probe, a Type 3 Device, socket() fails: rc=%d, FM-API %s",
	      rc, onoff(ep));

	fake_reset();
	fake.inner_pl = identify_pl(0x03);
	rc = cxlmi_endpoint_probe(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep),
	      "probe, a Type 3 Device: rc=%d, FM-API %s",
	      rc, onoff(ep));

	/* what the application enabled, a GFD does not disable */
	fake_reset();
	fake.inner_pl = identify_pl(0x04);
	rc = cxlmi_endpoint_probe(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep),
	      "probe, a GFD, FM-API on: rc=%d, FM-API %s",
	      rc, onoff(ep));

	/* what the application disabled, the probe enables */
	cxlmi_endpoint_disable_fmapi(ep);
	fake_reset();
	fake.inner_pl = identify_pl(0x03);
	rc = cxlmi_endpoint_probe(ep);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(ep),
	      "probe, a Type 3 Device, FM-API disabled: rc=%d, FM-API %s",
	      rc, onoff(ep));

	/* ioctl: nothing is sent, as when it is opened; FM-API is enabled */
	was = cxlmi_endpoint_has_fmapi(io);
	cxlmi_endpoint_disable_fmapi(io);
	fake_reset();
	hits = fake.ioctl_hits;
	rc = cxlmi_endpoint_probe(io);
	check(rc == 0 && cxlmi_endpoint_has_fmapi(io) &&
	      fake.ioctl_hits == hits,
	      "ioctl, probe: rc=%d, FM-API %s, %d sent",
	      rc, onoff(io), fake.ioctl_hits - hits);
	if (!was)
		cxlmi_endpoint_disable_fmapi(io);

	rc = cxlmi_endpoint_probe(NULL);
	check(rc == -EINVAL, "probe, no endpoint: rc=%d",
	      rc);

	cxlmi_free_ctx(ctx);
}

/*
 * A GFD (Component Type 04h) is a type CXL defines, without FM-API: the
 * probe says it found one, and not that it is unsupported, as it does for
 * a reserved type.
 */
static void test_probe_gfd(void)
{
	static const struct {
		uint8_t type;
		const char *want, *not;
	} cases[] = {
		{ 0x04, "detected a GFD", "unsupported" },
		{ 0x12, "unsupported", "GFD" },
	};
	struct cxlmi_endpoint *ep;
	struct cxlmi_ctx *ctx;
	char buf[1024];
	FILE *log;
	size_t i, n;
	int rc;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		log = tmpfile();
		ctx = log ? cxlmi_new_ctx(log, LOG_INFO) : NULL;
		if (!ctx) {
			check(false, "cannot create a context");
			if (log)
				fclose(log);
			return;
		}
		cxlmi_set_probe_enabled(ctx, false);
		ep = cxlmi_open_mctp(ctx, 1, 42);
		fake_reset();
		fake.inner_pl = identify_pl(cases[i].type);
		rc = ep ? cxlmi_endpoint_probe(ep) : -1;
		n = fseek(log, 0, SEEK_SET) ? 0 :
		    fread(buf, 1, sizeof(buf) - 1, log);
		buf[n] = '\0';
		check(rc == 0 && !cxlmi_endpoint_has_fmapi(ep) &&
		      strstr(buf, cases[i].want) && !strstr(buf, cases[i].not),
		      "probe, Component Type %02xh: rc=%d, FM-API %s, log: %s",
		      cases[i].type, rc, ep ? onoff(ep) : "-", buf);
		/* a GFD's own commands go out on the CCI socket, as 08h */
		if (ep && cases[i].type == 0x04) {
			struct cxlmi_cmd_fmapi_identify_gae_req gae_req = { 0 };
			struct cxlmi_cmd_fmapi_identify_vcs_gae_req vcs_gae_req = { 0 };
			struct cxlmi_cmd_fmapi_identify_gae_rsp gae;
			struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;

			fake_reset();
			fake.inner_pl_len = sizeof(gfd);
			rc = cxlmi_cmd_memdev_identify_gfd(ep, NULL, &gfd);
			check(rc == 0 && fake.send_types == 1 &&
			      fake.send_type[0] == 0x08 &&
			      fake.inner_opcode == 0x4900,
			      "a GFD, FM-API off, Identify GFD: rc=%d, %d sent, type %02xh",
			      rc, fake.send_types, fake.send_type[0]);

			/* the GAE set is FM-API: not sent */
			fake_reset();
			rc = cxlmi_cmd_fmapi_identify_gae(ep, NULL, &gae_req,
							  &gae);
			check(rc == -EOPNOTSUPP && fake.send_types == 0 &&
			      !fake.trace[0],
			      "a GFD, FM-API off, Identify GAE: rc=%d, %d sent, trace %s",
			      rc, fake.send_types, fake.trace);

			/* nor is the GAE Management set */
			fake_reset();
			rc = cxlmi_cmd_fmapi_identify_vcs_gae(ep, NULL,
							      &vcs_gae_req,
							      &gae);
			check(rc == -EOPNOTSUPP && fake.send_types == 0 &&
			      !fake.trace[0],
			      "a GFD, FM-API off, Identify VCS GAE: rc=%d, %d sent, trace %s",
			      rc, fake.send_types, fake.trace);
		}
		cxlmi_free_ctx(ctx);
		fclose(log);
	}
}

/*
 * Only cxlmi_set_probe_enabled() turns the probe off: a new context
 * probes whatever the environment says.
 */
static void test_probe_env(void)
{
	static const char *const values[] = { "0", "false", "disabled" };
	const char *was = getenv("LIBCXLMI_PROBE_ENABLED");
	char *saved = was ? strdup(was) : NULL;
	struct cxlmi_endpoint *ep;
	struct cxlmi_ctx *ctx;
	size_t i;

	if (was && !saved) {
		check(false, "cannot save LIBCXLMI_PROBE_ENABLED");
		return;
	}

	for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
		if (setenv("LIBCXLMI_PROBE_ENABLED", values[i], 1)) {
			check(false, "cannot set LIBCXLMI_PROBE_ENABLED");
			break;
		}
		ctx = cxlmi_new_ctx(stderr, LOG_ERR);
		if (!ctx) {
			check(false, "cannot create a context");
			break;
		}
		fake_reset();
		fake.inner_pl = identify_pl(0x03);
		ep = cxlmi_open_mctp(ctx, 1, 44);
		check(ep && fake.inner_opcode == 0x0001 &&
		      cxlmi_endpoint_has_fmapi(ep),
		      "open, LIBCXLMI_PROBE_ENABLED=%s: %s, opcode %04x, FM-API %s",
		      values[i], ep ? "opened" : "not opened",
		      fake.inner_opcode & 0xffff, ep ? onoff(ep) : "-");
		cxlmi_free_ctx(ctx);
	}

	if (saved)
		setenv("LIBCXLMI_PROBE_ENABLED", saved, 1);
	else
		unsetenv("LIBCXLMI_PROBE_ENABLED");
	free(saved);
}

/*
 * The proxy hop, CXLMI_TUNNEL_HOP_GAE_PROXY: a command to a GFD sent from a
 * host through its GAE in Proxy GFD Management Command (5809h), CXL r4.0
 * Section 7.7.14.10, its completion polled with Get Proxy Thread Status
 * (580Ah), against the fake in GAE mode. The proxy buffer is memory of
 * this process, its bus address its address plus FAKE_GAE_BUS_OFFSET: the
 * fake GAE reads and writes it there.
 */
static uint8_t proxy_buf[0x1000] __attribute__((aligned(8)));

static int proxy_set(struct cxlmi_endpoint *ep, size_t len)
{
	return cxlmi_endpoint_set_proxy_buffer(ep, proxy_buf,
					       (uintptr_t)proxy_buf +
					       FAKE_GAE_BUS_OFFSET, len);
}

static long ms_between(const struct timespec *a, const struct timespec *b)
{
	return (b->tv_sec - a->tv_sec) * 1000 +
		(b->tv_nsec - a->tv_nsec) / 1000000;
}

/* the buffer's checks, and a path with the hop anywhere but alone */
static void test_gae_proxy_args(struct env *e)
{
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	struct cxlmi_tunnel_info paths[] = {
		CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_PBR_PID, 1 },
					 { CXLMI_TUNNEL_HOP_GAE_PROXY, 2 }),
		CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_GAE_PROXY, 2 },
					 { CXLMI_TUNNEL_HOP_LD, 1 }),
		CXLMI_TUNNEL_INITIALIZER({ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x1000 }),
	};
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	size_t i;
	int rc;

	check(cxlmi_endpoint_set_proxy_buffer(NULL, proxy_buf,
					      (uintptr_t)proxy_buf,
					      sizeof(proxy_buf)) == -EINVAL,
	      "proxy buffer: no endpoint");
	check(cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0x1000,
					      sizeof(proxy_buf)) == -EINVAL,
	      "proxy buffer: a length without a buffer");
	check(cxlmi_endpoint_set_proxy_buffer(ep, proxy_buf,
					      (uintptr_t)proxy_buf, 0) ==
	      -EINVAL, "proxy buffer: a buffer without a length");
	check(proxy_set(ep, CXLMI_PROXY_BUFFER_MIN - 1) == -EINVAL,
	      "proxy buffer: no room for a response header");
	check(cxlmi_endpoint_set_proxy_buffer(ep, proxy_buf,
					      (uintptr_t)proxy_buf + 2,
					      0x800) == -EINVAL,
	      "proxy buffer: a bus address not a multiple of 4");
	check(cxlmi_endpoint_set_proxy_buffer(ep, proxy_buf + 1,
					      (uintptr_t)proxy_buf, 0x800) ==
	      -EINVAL, "proxy buffer: a buffer not a multiple of 4");
	check(cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0) == 0,
	      "proxy buffer: none");

	/* no buffer: nothing sent */
	fake_reset();
	fake.gae = 1;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == -EINVAL && !fake.trace[0],
	      "proxy hop, no buffer: rc=%d, trace %s", rc, fake.trace);

	check(proxy_set(ep, CXLMI_PROXY_BUFFER_SIZE) == 0, "proxy buffer");
	for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		fake_reset();
		fake.gae = 1;
		rc = cxlmi_cmd_memdev_identify_gfd(ep, &paths[i], &gfd);
		check(rc == -EINVAL && !fake.trace[0],
		      "proxy hop path %zu: rc=%d, trace %s", i, rc, fake.trace);
	}
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
}

/*
 * A GFD command through the proxy, over MCTP and over the ioctl: the
 * request in the buffer, 5809h with its addresses and sizes, 580Ah until
 * the thread is done, and the GFD's response taken from the buffer
 */
static void test_gae_proxy_success(struct env *e)
{
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	struct cxlmi_endpoint *ioctl_ep = e->ep[T_IOCTL];
	const uint8_t *req = proxy_buf;
	int rc, hits, i, types_ok = 1;

	if (proxy_set(ep, CXLMI_PROXY_BUFFER_SIZE)) {
		check(false, "proxy buffer");
		return;
	}
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = 2;
	fake.inner_pl_len = sizeof(gfd);
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	for (i = 0; i < fake.send_types; i++)
		types_ok &= fake.send_type[i] == 0x07;
	check(rc == 0 && types_ok && fake.send_types == 4 &&
	      !strcmp(fake.trace,
		      "send(5809) send(580a) send(580a) send(580a) ") &&
	      fake.inner_opcode == 0x4900 && fake.inner_depth == 1 &&
	      !fake.bad_request && !fake.gae_cancels,
	      "mctp proxy Identify GFD: rc=%d, %d sent, trace %s, inner %04x at %d",
	      rc, fake.send_types, fake.trace, fake.inner_opcode,
	      fake.inner_depth);
	check(fake.gae_pbr_id == 0x45 &&
	      fake.gae_request_addr ==
	      (uintptr_t)proxy_buf + FAKE_GAE_BUS_OFFSET &&
	      fake.gae_request_size == 12 &&
	      fake.gae_response_addr ==
	      (uintptr_t)proxy_buf + FAKE_GAE_BUS_OFFSET +
	      CXLMI_PROXY_BUFFER_RSP_OFFSET &&
	      fake.gae_max_response_size == CXLMI_GAE_PROXY_MAX_MSG &&
	      fake.gae_polled == fake.gae_thread,
	      "mctp proxy 5809h: PID %03x, request %u bytes, room %u, thread %04x polled %04x",
	      fake.gae_pbr_id, fake.gae_request_size,
	      fake.gae_max_response_size, fake.gae_thread, fake.gae_polled);
	/* the request the GAE read: a CCI request for 4900h, no payload */
	check(req[0] == 0 && req[3] == 0x00 && req[4] == 0x49 &&
	      !req[5] && !req[6] && !req[7],
	      "mctp proxy: the request in the buffer");
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);

	/* over the ioctl: FM-API off, 5809h is not sent */
	if (proxy_set(ioctl_ep, CXLMI_PROXY_BUFFER_SIZE)) {
		check(false, "ioctl proxy buffer");
		return;
	}
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = sizeof(gfd);
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_identify_gfd(ioctl_ep, &proxy, &gfd);
	check(rc == -EOPNOTSUPP && fake.ioctl_hits == hits,
	      "ioctl proxy, FM-API off: rc=%d, %d ioctls", rc,
	      fake.ioctl_hits - hits);

	if (cxlmi_endpoint_enable_fmapi(ioctl_ep)) {
		check(false, "cannot enable FM-API on the ioctl endpoint");
		return;
	}
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = sizeof(gfd);
	hits = fake.ioctl_hits;
	rc = cxlmi_cmd_memdev_identify_gfd(ioctl_ep, &proxy, &gfd);
	check(rc == 0 && fake.ioctl_hits == hits + 2 &&
	      fake.gae_starts == 1 && fake.gae_polls == 1 &&
	      fake.top_opcode == 0x580a && fake.inner_opcode == 0x4900 &&
	      fake.inner_depth == 1 && !fake.bad_request,
	      "ioctl proxy Identify GFD: rc=%d, %d ioctls, %d started, %d polls",
	      rc, fake.ioctl_hits - hits, fake.gae_starts, fake.gae_polls);
	cxlmi_endpoint_disable_fmapi(ioctl_ep);
	cxlmi_endpoint_set_proxy_buffer(ioctl_ep, NULL, 0, 0);
}

/*
 * Return codes: the GFD's, in the response in the buffer, as for any
 * command; and 5809h's own, returned as they are, neither retried nor
 * followed by a poll or a cancel
 */
static void test_gae_proxy_errors(struct env *e)
{
	static const uint16_t admission[] = { CXLMI_RET_INPUT,
					      CXLMI_RET_RESOURCEEXHAUSTED };
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	size_t i;
	int rc;

	if (proxy_set(ep, CXLMI_PROXY_BUFFER_SIZE)) {
		check(false, "proxy buffer");
		return;
	}
	fake_reset();
	fake.gae = 1;
	fake.inner_rc = CXLMI_RET_INPUT;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == CXLMI_RET_INPUT &&
	      !strcmp(fake.trace, "send(5809) send(580a) ") &&
	      !fake.gae_cancels,
	      "proxy, the GFD fails the command: rc=%d, trace %s", rc,
	      fake.trace);

	for (i = 0; i < sizeof(admission) / sizeof(admission[0]); i++) {
		fake_reset();
		fake.gae = 1;
		fake.gae_rc = admission[i];
		rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
		check(rc == admission[i] && !strcmp(fake.trace, "send(5809) ") &&
		      fake.inner_opcode == -1,
		      "proxy, 5809h fails with %04x: rc=%d, trace %s",
		      admission[i], rc, fake.trace);
	}

	/* 580Ah fails: the thread is cancelled, and its error returned */
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = -1;
	fake.gae_poll_rc = CXLMI_RET_INTERNAL;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == CXLMI_RET_INTERNAL &&
	      !strcmp(fake.trace, "send(5809) send(580a) send(580b) ") &&
	      fake.gae_cancelled == fake.gae_thread,
	      "proxy, 580Ah fails: rc=%d, trace %s, cancelled %04x of %04x",
	      rc, fake.trace, fake.gae_cancelled, fake.gae_thread);
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
}

/*
 * A thread still in progress at the endpoint's timeout: -ETIMEDOUT, in
 * about that time, and 580Bh, so the GAE neither writes the buffer later
 * nor refuses the next command to the GFD
 */
static void test_gae_proxy_timeout(struct env *e)
{
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	unsigned int timeout = ep_timeout(ep);
	const uint8_t *rsp = proxy_buf + CXLMI_PROXY_BUFFER_RSP_OFFSET;
	struct timespec t0, t1;
	size_t len, i;
	long ms;
	int rc, zero = 1;

	if (proxy_set(ep, CXLMI_PROXY_BUFFER_SIZE) ||
	    cxlmi_endpoint_set_timeout(ep, 100)) {
		check(false, "proxy buffer, timeout");
		return;
	}
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = -1;
	fake.inner_pl_len = sizeof(gfd);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	ms = ms_between(&t0, &t1);
	len = strlen(fake.trace);
	for (i = 0; i < 12; i++)
		zero &= !rsp[i];
	check(rc == -ETIMEDOUT && ms >= 100 && ms < 1000 &&
	      fake.gae_polls > 1 && len > 11 &&
	      !strcmp(fake.trace + len - 11, "send(580b) ") &&
	      !strncmp(fake.trace, "send(5809) send(580a) ", 22) &&
	      fake.gae_cancels == 1 && fake.gae_cancelled == fake.gae_thread &&
	      fake.gae_wrote == -1 && zero,
	      "proxy timeout: rc=%d after %ld ms, %d polls, %d cancels, wrote %ld, trace %.60s",
	      rc, ms, fake.gae_polls, fake.gae_cancels, fake.gae_wrote,
	      fake.trace);

	/* the thread is gone: the next command to the GFD runs */
	fake.gae_busy = 0;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == 0 && fake.gae_starts == 2,
	      "proxy after a cancelled thread: rc=%d, %d started", rc,
	      fake.gae_starts);

	/* 580Bh fails too: the timeout is what is returned */
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = -1;
	fake.gae_cancel_rc = CXLMI_RET_INTERNAL;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == -ETIMEDOUT && fake.gae_cancels == 1,
	      "proxy timeout, 580Bh fails: rc=%d, %d cancels", rc,
	      fake.gae_cancels);

	cxlmi_endpoint_set_timeout(ep, timeout);
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
}

/*
 * A timeout past INT_MAX ms, which the ioctl endpoint takes, is waited for
 * like any other: a thread that is In Progress twice is polled until it is
 * done, not cancelled at the first poll.
 */
static void test_gae_proxy_long_timeout(struct env *e)
{
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_endpoint *ep = e->ep[T_IOCTL];
	unsigned int timeout = ep_timeout(ep);
	int rc;

	if (proxy_set(ep, CXLMI_PROXY_BUFFER_SIZE) ||
	    cxlmi_endpoint_enable_fmapi(ep) ||
	    cxlmi_endpoint_set_timeout(ep, 0x80000000u)) {
		check(false, "proxy buffer, FM-API, timeout");
		return;
	}
	check(ep_timeout(ep) == 0x80000000u,
	      "ioctl timeout 2^31 ms: %u", ep_timeout(ep));
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = 2;
	fake.inner_pl_len = sizeof(gfd);
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == 0 && fake.gae_polls == 3 && !fake.gae_cancels,
	      "proxy, timeout 2^31 ms: rc=%d, %d polls, %d cancels", rc,
	      fake.gae_polls, fake.gae_cancels);

	cxlmi_endpoint_set_timeout(ep, timeout);
	cxlmi_endpoint_disable_fmapi(ep);
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
}

/*
 * A response in the buffer that does not answer the request, or does not
 * add up, or none at all: -EPROTO, as a reply received directly; the
 * thread is done, so nothing is cancelled
 */
static void test_gae_proxy_malformed(struct env *e)
{
	static const char *const what[] = {
		"another tag", "another opcode", "a request", "nothing written",
		"a payload past the room", "a short payload",
	};
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	size_t i;
	int rc;

	if (proxy_set(ep, CXLMI_PROXY_BUFFER_SIZE)) {
		check(false, "proxy buffer");
		return;
	}
	for (i = 0; i < sizeof(what) / sizeof(what[0]); i++) {
		/* a stale response left from before must not be taken */
		memset(proxy_buf + CXLMI_PROXY_BUFFER_RSP_OFFSET, 0, 0x400);
		proxy_buf[CXLMI_PROXY_BUFFER_RSP_OFFSET] = 1;
		fake_reset();
		fake.gae = 1;
		fake.inner_pl_len = sizeof(gfd);
		switch (i) {
		case 0: fake.gae_tag_xor = 0x40; break;
		case 1: fake.gae_cmd_xor = 0x01; break;
		case 2: fake.gae_as_request = 1; break;
		case 3: fake.gae_write_len = 0; break;
		case 4: fake.gae_pl_skew = 0x400; break;
		default: fake.inner_pl_len = sizeof(gfd) - 4; break;
		}
		rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
		check(rc == -EPROTO && !fake.gae_cancels,
		      "proxy response, %s: rc=%d, %d cancels", what[i], rc,
		      fake.gae_cancels);
	}
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
}

/*
 * Each message is at most 400h bytes, header included (CXL r4.0 Section
 * 3.1.11.1), and the response at most the room the buffer has: a request
 * of 400h bytes is sent, one of 401h is not (-E2BIG); Maximum Response
 * Size is all of the room, in DWORDs, at most 400h, so that a response
 * longer than the command needs (CXL r4.0 Section 8.2.10) is written
 * whole; a command that needs more than that is not sent. Request Size
 * is the request's own length.
 */
static void test_gae_proxy_sizes(struct env *e)
{
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	static uint8_t in[0x400], out[0x1000];
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	uint8_t *small;
	size_t out_size;
	int rc;

	if (proxy_set(ep, sizeof(proxy_buf))) {
		check(false, "proxy buffer");
		return;
	}

	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0;
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, in, 0x400 - 12,
				       NULL, 0, NULL);
	check(rc == 0 && fake.gae_request_size == 0x400 && !fake.bad_request,
	      "proxy, a 400h-byte request: rc=%d, Request Size %x", rc,
	      fake.gae_request_size);

	fake_reset();
	fake.gae = 1;
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, in, 0x400 - 11,
				       NULL, 0, NULL);
	check(rc == -E2BIG && !fake.trace[0],
	      "proxy, a 401h-byte request: rc=%d, trace %s", rc, fake.trace);

	/* an odd request is sent as long as it is; its room rounded up */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x13;
	out_size = 0x13;
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, in, 3, out, 0x13,
				       &out_size);
	check(rc == 0 && out_size == 0x13 && fake.gae_request_size == 15 &&
	      fake.gae_max_response_size == 0x400 && !fake.bad_request,
	      "proxy, odd sizes: rc=%d, %zu bytes back, Request Size %u, Maximum Response Size %x",
	      rc, out_size, fake.gae_request_size,
	      fake.gae_max_response_size);

	/*
	 * a vendor response one byte longer than the command has room for:
	 * written whole, and refused as well formed, but with no room for
	 * it, as on every path; not written past the room
	 */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x14;
	out_size = 0x13;
	memset(out, 0x5a, 0x14);
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, in, 3, out, 0x13,
				       &out_size);
	check(rc == -EOVERFLOW && fake.gae_wrote == 0x20 && out[0x13] == 0x5a,
	      "proxy, a vendor response a byte past the room: rc=%d, %ld written, %zu bytes back",
	      rc, fake.gae_wrote, out_size);
	/*
	 * and one many bytes longer, still within the GAE's room: written
	 * whole, -EOVERFLOW; one past the GAE's room is cut by the GFD at
	 * Maximum Response Size (Section 3.1.11.1, step 6), and cannot be
	 * checked whole: -EPROTO
	 */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x100;
	out_size = 0x13;
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, in, 3, out, 0x13,
				       &out_size);
	check(rc == -EOVERFLOW && fake.gae_wrote == 12 + 0x100 &&
	      out_size == 0x13 && out[0x13] == 0x5a,
	      "proxy, a vendor response 100h bytes long in 13h: rc=%d, %ld written, %zu bytes back",
	      rc, fake.gae_wrote, out_size);
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x400 - 11;
	out_size = 0x13;
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, in, 3, out, 0x13,
				       &out_size);
	check(rc == -EPROTO && fake.gae_wrote == 0x400 && out_size == 0x13,
	      "proxy, a vendor response past the GAE's room: rc=%d, %ld written",
	      rc, fake.gae_wrote);

	/*
	 * Security Receive Data a byte longer than the buffer, whole: as for
	 * a vendor command, -EOVERFLOW, nothing written. (Table 8-308 makes
	 * 4601h Prohibited on a GFD's Host Interface, so a GFD should fail it;
	 * the length is checked the same way whatever the transport.)
	 */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x14;
	out_size = 0x13;
	memset(out, 0x5a, 0x14);
	{
		struct cxlmi_cmd_memdev_security_receive_req sr = { 0 };

		rc = cxlmi_cmd_memdev_security_receive(ep, &proxy, &sr, out,
						       &out_size);
	}
	check(rc == -EOVERFLOW && out_size == 0x13 && out[0] == 0x5a &&
	      fake.inner_opcode == 0x4601,
	      "proxy, Security Receive Data a byte past the room: rc=%d, %zu bytes back",
	      rc, out_size);

	/*
	 * Identify GFD of 94h bytes and more, fields appended by a later
	 * revision (CXL r4.0 Section 8.2.10): taken, up to the end of the
	 * room; past it, the GFD cuts it at Maximum Response Size ("up to
	 * total length of Max_Rsp_Len", Section 3.1.11.1, step 6) and it
	 * cannot be checked whole: -EPROTO
	 */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x400 - 12;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == 0 && fake.gae_wrote == 0x400 && !fake.bad_request,
	      "proxy, an Identify GFD response of the whole room: rc=%d, %ld written",
	      rc, fake.gae_wrote);
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x400 - 11;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == -EPROTO && fake.gae_wrote == 0x400,
	      "proxy, an Identify GFD response past the room: rc=%d, %ld written",
	      rc, fake.gae_wrote);
	/* and one in between */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = sizeof(gfd) + 0x40;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == 0 && fake.gae_wrote == 12 + sizeof(gfd) + 0x40,
	      "proxy, an Identify GFD response 40h bytes longer: rc=%d", rc);

	/* room for more than 400h asked: 400h */
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x400 - 12;
	out_size = sizeof(out);
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, NULL, 0, out, 0,
				       &out_size);
	check(rc == 0 && out_size == 0x400 - 12 &&
	      fake.gae_max_response_size == 0x400,
	      "proxy, the largest response: rc=%d, %zu bytes, Maximum Response Size %x",
	      rc, out_size, fake.gae_max_response_size);

	/* a command that needs more than 400h */
	fake_reset();
	fake.gae = 1;
	out_size = sizeof(out);
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, NULL, 0, out,
				       0x400 - 11, &out_size);
	check(rc == -E2BIG && !fake.trace[0],
	      "proxy, a response of at least 401h: rc=%d, trace %s", rc,
	      fake.trace);

	/* a buffer with room for less than Identify GFD's A0h bytes */
	proxy_set(ep, CXLMI_PROXY_BUFFER_RSP_OFFSET + 12 + sizeof(gfd) - 1);
	fake_reset();
	fake.gae = 1;
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == -E2BIG && !fake.trace[0],
	      "proxy, a buffer short of the response: rc=%d, trace %s", rc,
	      fake.trace);

	/* and with just the room: the room it has, in DWORDs */
	proxy_set(ep, CXLMI_PROXY_BUFFER_RSP_OFFSET + 12 + sizeof(gfd) + 3);
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = sizeof(gfd);
	rc = cxlmi_cmd_memdev_identify_gfd(ep, &proxy, &gfd);
	check(rc == 0 && fake.gae_max_response_size == 12 + sizeof(gfd),
	      "proxy, a buffer of just the room: rc=%d, Maximum Response Size %x",
	      rc, fake.gae_max_response_size);

	/*
	 * a response that says it is longer than the room, of a command with
	 * room for more: not read past the buffer, which is no longer than set
	 */
	small = malloc(CXLMI_PROXY_BUFFER_MIN + 0x14);
	if (!small) {
		check(false, "malloc");
		return;
	}
	check(cxlmi_endpoint_set_proxy_buffer(ep, small,
					      (uintptr_t)small +
					      FAKE_GAE_BUS_OFFSET,
					      CXLMI_PROXY_BUFFER_MIN + 0x14) == 0,
	      "proxy, a small heap buffer");
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = 0x10;
	fake.gae_pl_skew = 0x300;
	out_size = sizeof(out);
	rc = cxlmi_cmd_vendor_specific(ep, &proxy, 0xc000, NULL, 0, out, 0,
				       &out_size);
	check(rc == -EPROTO && fake.gae_max_response_size == 0x20,
	      "proxy, a response past a small room: rc=%d, Maximum Response Size %x",
	      rc, fake.gae_max_response_size);
	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
	free(small);

	cxlmi_endpoint_set_proxy_buffer(ep, NULL, 0, 0);
}

/*
 * The Message Category byte of a reply: bits[3:0] are the category, and
 * bits[7:4] reserved (CXL r4.0 Table 7-16), which "the receiver should
 * ignore" (Table 1-1, Reserved). A response with them set is taken, at
 * every depth over both transports (the ioctl's own message, depth 0, is
 * the kernel's to check), and in the response a GAE writes for a proxied
 * command. A reserved category, bits[3:0] neither Request nor Response,
 * is still refused.
 */
static void test_category_reserved(struct env *e)
{
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_cmd_identify_rsp id;
	int t, rc, d;
	size_t i;

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i <= NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = { 0 };
			const char *name = "direct";

			if (i < NR_TUNNELS) {
				ti = tunnels[i].ti;
				name = tunnels[i].name;
			}
			for (d = t == T_IOCTL; d <= nhops(&ti); d++) {
				fake_reset();
				fake.category_or[d] = 0xf0;
				rc = identify(e->ep[t], &ti, &id);
				check(rc == 0 && identify_parsed(&id),
				      "%s %s, category bits[7:4] set at depth %d: rc=%d",
				      tname[t], name, d, rc);

				fake_reset();
				fake.category_or[d] = 0x02;
				rc = identify(e->ep[t], &ti, &id);
				check(rc == -EPROTO,
				      "%s %s, reserved category 3h at depth %d: rc=%d",
				      tname[t], name, d, rc);
			}
		}
	}

	if (proxy_set(e->ep[T_MCTP], CXLMI_PROXY_BUFFER_SIZE)) {
		check(false, "proxy buffer");
		return;
	}
	for (d = 0; d < 2; d++) {
		fake_reset();
		fake.gae = 1;
		fake.inner_pl_len = sizeof(gfd);
		fake.category_or[d] = 0xf0;
		rc = cxlmi_cmd_memdev_identify_gfd(e->ep[T_MCTP], &proxy, &gfd);
		check(rc == 0 && fake.gae_starts == 1,
		      "proxy, category bits[7:4] set at depth %d: rc=%d", d,
		      rc);
	}
	cxlmi_endpoint_set_proxy_buffer(e->ep[T_MCTP], NULL, 0, 0);
}

/* the last status of @ep, or -1 if none; *bo and *vs set to it */
static int last_status(struct cxlmi_endpoint *ep, bool *bo, uint16_t *vs)
{
	*bo = false;
	*vs = 0;
	return cxlmi_endpoint_get_last_status(ep, bo, vs);
}

/*
 * The Background Operation bit and Vendor Specific Extended Status of a
 * reply (CXL r4.0 Table 7-16) are those of the reply whose return code
 * the command returned: of the command's own reply, success or not, at
 * the end of any tunnel; of the hop that failed, through a tunnel; of the
 * GFD's response through a GAE. A command sent directly over the ioctl,
 * which returns no CCI header, a malformed reply, and an error before any
 * reply came have none (-ENODATA). Each command replaces the last one's.
 */
static void test_reply_status(struct env *e)
{
	struct cxlmi_tunnel_info proxy = CXLMI_TUNNEL_INITIALIZER(
		{ CXLMI_TUNNEL_HOP_GAE_PROXY, 0x45 });
	struct cxlmi_cmd_memdev_identify_gfd_rsp gfd;
	struct cxlmi_cmd_identify_rsp id;
	uint16_t vs;
	int t, rc, st, d, n;
	bool bo;
	size_t i;

	rc = cxlmi_endpoint_get_last_status(NULL, &bo, &vs);
	check(rc == -EINVAL, "last status of no endpoint: rc=%d", rc);

	/* directly: over MCTP, the reply's; over the ioctl, none */
	for (t = 0; t < T_NR; t++) {
		uint16_t codes[] = { 0, CXLMI_RET_INPUT, CXLMI_RET_BACKGROUND };

		for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
			fake_reset();
			fake.inner_rc = codes[i];
			fake.bo[0] = codes[i] == CXLMI_RET_BACKGROUND;
			fake.vendor_status[0] = 0xbe00 + i;
			rc = identify(e->ep[t], NULL, &id);
			st = last_status(e->ep[t], &bo, &vs);
			if (t == T_MCTP)
				check(rc == codes[i] && st == 0 &&
				      bo == fake.bo[0] && vs == 0xbe00 + i,
				      "mctp direct, return code %u: rc=%d, status %d, BO %d, VSES %04x",
				      codes[i], rc, st, bo, vs);
			else
				check(rc == codes[i] && st == -ENODATA,
				      "ioctl direct, return code %u: rc=%d, status %d",
				      codes[i], rc, st);
		}
	}

	for (t = 0; t < T_NR; t++) {
		for (i = 0; i < NR_TUNNELS; i++) {
			struct cxlmi_tunnel_info ti = tunnels[i].ti;

			n = nhops(&ti);
			/* every reply carries its own; the command's is given */
			fake_reset();
			for (d = 0; d <= n; d++) {
				fake.vendor_status[d] = 0x1000 + d;
				fake.bo[d] = d != n;
			}
			fake.inner_rc = CXLMI_RET_INPUT;
			rc = identify(e->ep[t], &ti, &id);
			st = last_status(e->ep[t], &bo, &vs);
			check(rc == CXLMI_RET_INPUT && st == 0 && !bo &&
			      vs == 0x1000 + n,
			      "%s %s, the command's status: rc=%d, status %d, BO %d, VSES %04x",
			      tname[t], tunnels[i].name, rc, st, bo, vs);

			/* a hop that fails gives its own */
			for (d = t == T_IOCTL; d < n; d++) {
				int k;

				fake_reset();
				for (k = 0; k <= n; k++)
					fake.vendor_status[k] = 0x2000 + k;
				fake.bo[d] = 1;
				fake.rc_at_depth[d] = CXLMI_RET_BUSY;
				rc = identify(e->ep[t], &ti, &id);
				st = last_status(e->ep[t], &bo, &vs);
				check(rc == CXLMI_RET_BUSY && st == 0 && bo &&
				      vs == 0x2000 + d,
				      "%s %s, hop %d fails: rc=%d, status %d, BO %d, VSES %04x",
				      tname[t], tunnels[i].name, d, rc, st, bo,
				      vs);
			}

			/* a malformed reply has none */
			fake_reset();
			fake.vendor_status[n] = 0x3000;
			fake.pl_skew[n] = 1;
			rc = identify(e->ep[t], &ti, &id);
			st = last_status(e->ep[t], &bo, &vs);
			check(rc == -EPROTO && st == -ENODATA,
			      "%s %s, malformed: rc=%d, status %d", tname[t],
			      tunnels[i].name, rc, st);
		}
	}

	/* none from an error before any reply */
	fake_reset();
	identify(e->ep[T_MCTP], NULL, &id);
	fake_reset();
	fake.sendto_errno = EIO;
	rc = identify(e->ep[T_MCTP], NULL, &id);
	st = last_status(e->ep[T_MCTP], &bo, &vs);
	check(rc == -EIO && st == -ENODATA,
	      "mctp, send fails: rc=%d, status %d", rc, st);

	/* through a GAE, the GFD's */
	if (proxy_set(e->ep[T_MCTP], CXLMI_PROXY_BUFFER_SIZE)) {
		check(false, "proxy buffer");
		return;
	}
	fake_reset();
	fake.gae = 1;
	fake.inner_pl_len = sizeof(gfd);
	fake.vendor_status[0] = 0x4000;
	fake.vendor_status[1] = 0x4001;
	fake.bo[1] = 1;
	rc = cxlmi_cmd_memdev_identify_gfd(e->ep[T_MCTP], &proxy, &gfd);
	st = last_status(e->ep[T_MCTP], &bo, &vs);
	check(rc == 0 && st == 0 && bo && vs == 0x4001,
	      "proxy: rc=%d, status %d, BO %d, VSES %04x", rc, st, bo, vs);

	/* the GAE's, when it fails the proxy command */
	fake_reset();
	fake.gae = 1;
	fake.gae_rc = CXLMI_RET_RESOURCEEXHAUSTED;
	fake.vendor_status[0] = 0x4100;
	rc = cxlmi_cmd_memdev_identify_gfd(e->ep[T_MCTP], &proxy, &gfd);
	st = last_status(e->ep[T_MCTP], &bo, &vs);
	check(rc == CXLMI_RET_RESOURCEEXHAUSTED && st == 0 && vs == 0x4100,
	      "proxy refused: rc=%d, status %d, VSES %04x", rc, st, vs);

	/*
	 * none from a GFD response refused, or none written: not that of
	 * the GAE commands sent before it
	 */
	for (d = 0; d < 6; d++) {
		memset(proxy_buf + CXLMI_PROXY_BUFFER_RSP_OFFSET, 0, 0x400);
		fake_reset();
		fake.gae = 1;
		fake.inner_pl_len = sizeof(gfd);
		fake.vendor_status[0] = 0x4200;
		fake.vendor_status[1] = 0x4201;
		switch (d) {
		case 0: fake.gae_tag_xor = 0x40; break;
		case 1: fake.gae_cmd_xor = 0x01; break;
		case 2: fake.gae_as_request = 1; break;
		case 3: fake.gae_write_len = 0; break;
		case 4: fake.gae_pl_skew = 0x400; break;
		default: fake.inner_pl_len = sizeof(gfd) - 4; break;
		}
		rc = cxlmi_cmd_memdev_identify_gfd(e->ep[T_MCTP], &proxy, &gfd);
		st = last_status(e->ep[T_MCTP], &bo, &vs);
		check(rc == -EPROTO && st == -ENODATA,
		      "proxy response malformed, case %d: rc=%d, status %d, VSES %04x",
		      d, rc, st, vs);
	}

	/* none from a proxy thread that timed out, and was cancelled */
	n = ep_timeout(e->ep[T_MCTP]);
	cxlmi_endpoint_set_timeout(e->ep[T_MCTP], 50);
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = -1;
	fake.inner_pl_len = sizeof(gfd);
	fake.vendor_status[0] = 0x4300;
	rc = cxlmi_cmd_memdev_identify_gfd(e->ep[T_MCTP], &proxy, &gfd);
	st = last_status(e->ep[T_MCTP], &bo, &vs);
	check(rc == -ETIMEDOUT && st == -ENODATA,
	      "proxy timeout: rc=%d, status %d, VSES %04x", rc, st, vs);
	cxlmi_endpoint_set_timeout(e->ep[T_MCTP], n);

	/* Get Proxy Thread Status refused: its own, not the cancel's */
	fake_reset();
	fake.gae = 1;
	fake.gae_poll_rc = CXLMI_RET_INTERNAL;
	fake.inner_pl_len = sizeof(gfd);
	fake.vendor_status[0] = 0x4400;
	fake.gae_cancel_vendor_status = 0x4401;
	rc = cxlmi_cmd_memdev_identify_gfd(e->ep[T_MCTP], &proxy, &gfd);
	st = last_status(e->ep[T_MCTP], &bo, &vs);
	check(rc == CXLMI_RET_INTERNAL && st == 0 && vs == 0x4400 &&
	      fake.gae_cancels == 1,
	      "proxy poll refused: rc=%d, status %d, VSES %04x, %d cancels",
	      rc, st, vs, fake.gae_cancels);
	cxlmi_endpoint_set_proxy_buffer(e->ep[T_MCTP], NULL, 0, 0);

	/* either may be NULL */
	fake_reset();
	identify(e->ep[T_MCTP], NULL, &id);
	rc = cxlmi_endpoint_get_last_status(e->ep[T_MCTP], NULL, NULL);
	check(rc == 0, "last status, no pointers: rc=%d", rc);
}

/*
 * "Only one proxy request may be outstanding per target PID regardless of
 * the number of available proxy threads", and the GAE tracks the Command
 * Sequence Number "on a per-Target PID basis" (CXL r4.0 Section
 * 7.7.14.10): a second PID starts its own thread while the first's is
 * outstanding, with a thread fewer available; the first again is Invalid
 * Input, until its thread is cancelled.
 */
static void test_gae_proxy_per_pid(struct env *e)
{
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req req = {
		.request_addr = (uintptr_t)proxy_buf + FAKE_GAE_BUS_OFFSET,
		.request_size = 12,
		.response_addr = (uintptr_t)proxy_buf + FAKE_GAE_BUS_OFFSET +
				 CXLMI_PROXY_BUFFER_RSP_OFFSET,
		.max_response_size = CXLMI_GAE_PROXY_MAX_MSG,
	};
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req cancel;
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp cancelled;
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp a, b, again;
	struct cxlmi_endpoint *ep = e->ep[T_MCTP];
	int rc_a, rc_b, rc_again, rc_cancel, rc_after;

	/* an Identify GFD (4900h) request, as the GFD would get it */
	memset(proxy_buf, 0, 12);
	proxy_buf[4] = 0x49;
	fake_reset();
	fake.gae = 1;
	fake.gae_busy = -1;
	cxlmi_endpoint_enable_fmapi(ep);
	req.pbr_id = 0x45;
	rc_a = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(ep, NULL, &req, &a);
	req.pbr_id = 0x46;
	rc_b = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(ep, NULL, &req, &b);
	req.pbr_id = 0x45;
	rc_again = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(ep, NULL, &req, &again);
	cancel.thread = CXLMI_GAE_PROXY_THREAD(0x45, a.csn);
	rc_cancel = cxlmi_cmd_fmapi_cancel_proxy_thread(ep, NULL, &cancel,
							&cancelled);
	rc_after = cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(ep, NULL, &req, &again);
	check(rc_a == 0 && rc_b == 0 && a.csn == b.csn &&
	      a.available_threads == 7 && b.available_threads == 6 &&
	      rc_again == CXLMI_RET_INPUT && rc_cancel == 0 &&
	      cancelled.available_threads == 7 && rc_after == 0 &&
	      again.csn == ((a.csn + 1) & 7) && again.available_threads == 6,
	      "proxy per PID: rc %d %d, again %d, cancel %d, after %d; CSN %u %u %u; available %u %u %u",
	      rc_a, rc_b, rc_again, rc_cancel, rc_after, a.csn, b.csn,
	      again.csn, a.available_threads, b.available_threads,
	      again.available_threads);
}

static void test_gae_proxy(struct env *e)
{
	test_gae_proxy_args(e);
	test_gae_proxy_success(e);
	test_gae_proxy_errors(e);
	test_gae_proxy_timeout(e);
	test_gae_proxy_long_timeout(e);
	test_gae_proxy_malformed(e);
	test_gae_proxy_sizes(e);
	test_gae_proxy_per_pid(e);
}

int main(void)
{
	struct env e;
	int d;

	fake_reset();
	env_open(&e, NULL, 8);

	test_direct(&e);
	test_timeout_limits(&e);
	test_direct_error(&e);
	test_variable_length(&e);
	test_tunnel_success(&e);
	test_message_type(&e);
	test_gfam_message_types(&e);
	test_gae_proxy(&e);
	test_transport_errno(&e);
	test_transport_errno_passthrough(&e);
	test_ioctl_retval_width(&e);
	test_short_send(&e);
	test_wrong_tag(&e);
	test_category_reserved(&e);
	test_hop_tags(&e);
	test_reply_status(&e);
	test_late_reply(&e);
	test_late_reply_tag_reused(&e);
	test_ld_allocations_length(&e);
	test_set_dc_region_config_length(&e);
	test_security_receive_length(&e);
	test_vendor_long_reply(&e);
	test_mctp_message_size(&e);
	test_mctp_reply_type(&e);
	test_cxlio_mem_request_length(&e);
	test_stream_of_other_replies(&e);
	test_response_length(&e, T_MCTP);
	test_response_length(&e, T_IOCTL);
	test_hop_tail(&e, T_MCTP);
	test_hop_tail(&e, T_IOCTL);
	test_short_payload(&e, T_MCTP);
	test_short_payload(&e, T_IOCTL);
	test_long_payload(&e);
	test_long_payload_lengths(&e);
	test_ioctl_tunnel_payload_max();
	test_truncated(&e, T_MCTP);
	test_truncated(&e, T_IOCTL);
	test_inner_error(&e, T_MCTP);
	test_inner_error(&e, T_IOCTL);
	test_error_payload_length(&e);
	for (d = 0; d < CXLMI_TUNNEL_MAX_HOPS; d++) {
		test_tunnel_error(&e, T_MCTP, d);
		test_tunnel_error(&e, T_IOCTL, d);
	}
	test_refused(&e);
	test_refused_mctp_tunnel(&e);
	test_fmapi_toggle(&e);
	test_probe_open_failed();
	test_probe(&e);
	test_probe_gfd();
	test_probe_env();
	test_logging(&e);
	test_cxl_test_options(&e);
	test_endpoint_getters(&e);
	test_open_twice(&e);

	env_close(&e);

	test_mctp_beside_mock();
	test_scan();

	test_pointer_errno_logged();

	env_open(&e, full_log(), 9);
	test_transport_errno(&e);
	test_transport_errno_passthrough(&e);
	test_short_send(&e);
	test_wrong_tag(&e);
	env_close(&e);

	check(!fake.bad_header_hits,
	      "%d requests had a Message Category, Return Code or Vendor Specific Extended Status that must be 0",
	      fake.bad_header_hits);

	/* the library must have reached the fake through each entry point */
	check(fake.open_hits && fake.ioctl_hits && fake.socket_hits &&
	      fake.sendto_hits,
	      "interposition: open %d, ioctl %d, socket %d, sendto %d hits",
	      fake.open_hits, fake.ioctl_hits, fake.socket_hits,
	      fake.sendto_hits);

	printf("%d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
