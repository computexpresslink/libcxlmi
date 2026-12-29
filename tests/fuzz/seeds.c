// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * The seeds of the fuzz targets: inputs that get each command to its
 * parser, made from the table of fuzz-cmds.c, so that they keep up with
 * it. replay.c runs them before its files, and fuzz-seeds writes them out
 * for libFuzzer to start from.
 */
#include <stdio.h>
#include <string.h>

#include "fuzz.h"

#define SEED_MAX 0x2000

struct seed {
	uint8_t buf[SEED_MAX];
	size_t n;
};

static void put8(struct seed *s, uint8_t v)
{
	if (s->n < sizeof(s->buf))
		s->buf[s->n++] = v;
}

static void put16(struct seed *s, uint16_t v)
{
	put8(s, v & 0xff);
	put8(s, v >> 8);
}

static void put_zeros(struct seed *s, size_t n)
{
	while (n--)
		put8(s, 0);
}

/* the parameters every seed's command is sent with: counts of 2 */
static const uint8_t params[FZ_PARAMS] = { 2, 1 };

/* a reply record, see fuzz.h; @payload of @len bytes, or zeroes if NULL */
static void put_record(struct seed *s, uint8_t ctl, uint16_t rc,
		       uint16_t len, const uint8_t *payload, size_t pl_len)
{
	put8(s, ctl);
	put16(s, rc);
	put16(s, len);
	if (payload) {
		size_t i;

		for (i = 0; i < pl_len; i++)
			put8(s, payload[i]);
	} else {
		put_zeros(s, pl_len);
	}
}

/* the command @c, as struct fz_call reads it */
static void put_call(struct seed *s, const struct fz_cmd *c)
{
	uint8_t variant = 0;
	size_t i;

	for (i = 0; &fz_cmds[i] != c; i++)
		if (fz_cmds[i].opcode == c->opcode)
			variant++;
	put16(s, c->opcode);
	put8(s, variant);
	for (i = 0; i < FZ_PARAMS; i++)
		put8(s, params[i]);
	put_zeros(s, c->in_size ? c->in_size(params) : 0);
}

static const struct fz_cmd *find(uint16_t opcode)
{
	size_t i;

	for (i = 0; i < fz_ncmds; i++)
		if (fz_cmds[i].opcode == opcode)
			return &fz_cmds[i];
	return NULL;
}

static void emit(fz_seed_fn fn, void *priv, const struct seed *s,
		 const char *fmt, const char *a, const char *b)
{
	char name[160];

	snprintf(name, sizeof(name), fmt, a, b);
	fn(name, s->buf, s->n, priv);
}

/*
 * Replies listing 2 entries, for the commands with a count of entries in
 * their response header: where the count is, and the sizes of the header
 * and of an entry (the tables of CXL r4.0 cited).
 */
static const struct {
	uint16_t opcode;
	uint8_t count_off, count_size, hdr, entry;
} lists[] = {
	{ 0x0100, 0x14, 2, 0x20, 0x80 },	/* Table 8-232 */
	{ 0x0400, 0x00, 2, 0x08, 0x14 },	/* Table 8-249 */
	{ 0x4300, 0x0a, 2, 0x20, 0x10 },	/* Table 8-321 */
	{ 0x4305, 0x12, 2, 0x20, 0x10 },	/* Table 8-328 */
	{ 0x4801, 0x00, 4, 0x10, 0x28 },	/* Table 8-349 */
	{ 0x5401, 0x03, 1, 0x04, 0x10 },	/* Table 7-48 */
	{ 0x5703, 0x02, 2, 0x04, 0x08 },	/* Table 7-121 */
};

static int seeds_cmd(fz_seed_fn fn, void *priv)
{
	static struct seed s;
	uint8_t pl[0x200];
	size_t i;
	int n = 0;

	for (i = 0; i < fz_ncmds; i++) {
		const struct fz_cmd *c = &fz_cmds[i];

		/* the shortest reply the command takes */
		s.n = 0;
		put_call(&s, c);
		put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);
		emit(fn, priv, &s, "%s-min%s", c->name, "");
		n++;

		/* a longer one, where the command takes it */
		s.n = 0;
		put_call(&s, c);
		put_record(&s, FZ_REC_REPLY, 0, 0xffff, NULL, 0);
		emit(fn, priv, &s, "%s-long%s", c->name, "");
		n++;

		/* a return code other than Success */
		s.n = 0;
		put_call(&s, c);
		put_record(&s, FZ_REC_REPLY | FZ_REC_RC, CXLMI_RET_INPUT, 0,
			   NULL, 0);
		emit(fn, priv, &s, "%s-rc%s", c->name, "");
		n++;
	}

	for (i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
		const struct fz_cmd *c = find(lists[i].opcode);
		size_t len = lists[i].hdr + 2 * lists[i].entry;

		if (!c || len > sizeof(pl))
			continue;
		memset(pl, 0, sizeof(pl));
		pl[lists[i].count_off] = 2;
		s.n = 0;
		put_call(&s, c);
		put_record(&s, FZ_REC_RAW_LEN, 0, len, pl, len);
		emit(fn, priv, &s, "%s-list2%s", c->name, "");
		n++;
	}

	/* Get VCS Info: 2 VCSs of a vPPB each (Tables 7-33 and 7-34) */
	{
		const struct fz_cmd *c = find(0x5200);
		static const uint8_t vcs[] = {
			2, 0, 0, 0,
			0, 1, 0, 1, 0, 0, 0, 0,
			1, 1, 0, 1, 0, 0, 0, 0,
		};

		if (c) {
			s.n = 0;
			put_call(&s, c);
			put_record(&s, FZ_REC_RAW_LEN, 0, sizeof(vcs), vcs,
				   sizeof(vcs));
			emit(fn, priv, &s, "%s-list2%s", c->name, "");
			n++;
		}
	}
	return n;
}

/* the paths the tunnel seeds take, as fuzz-tunnel.c reads them */
static const struct {
	const char *name;
	uint8_t n;
	struct cxlmi_tunnel_hop hops[CXLMI_TUNNEL_MAX_HOPS];
} paths[] = {
	{ "direct", 0, { { 0, 0 } } },
	{ "port3", 1, { { CXLMI_TUNNEL_HOP_PORT, 3 } } },
	{ "ld5", 1, { { CXLMI_TUNNEL_HOP_LD, 5 } } },
	{ "port2-ld1", 2,
	  { { CXLMI_TUNNEL_HOP_PORT, 2 }, { CXLMI_TUNNEL_HOP_LD, 1 } } },
	{ "ldpool", 1, { { CXLMI_TUNNEL_HOP_LD_POOL, 0 } } },
	{ "pid-abc", 1, { { CXLMI_TUNNEL_HOP_PBR_PID, 0xabc } } },
	{ "pid-pbrport-ld", 3,
	  { { CXLMI_TUNNEL_HOP_PBR_PID, 0x123 },
	    { CXLMI_TUNNEL_HOP_PBR_PORT, 7 }, { CXLMI_TUNNEL_HOP_LD, 1 } } },
	{ "8hops", 8,
	  { { CXLMI_TUNNEL_HOP_PBR_PID, 0xfff },
	    { CXLMI_TUNNEL_HOP_PBR_PORT, 255 }, { CXLMI_TUNNEL_HOP_PORT, 0 },
	    { CXLMI_TUNNEL_HOP_LD, 1 }, { CXLMI_TUNNEL_HOP_PORT, 2 },
	    { CXLMI_TUNNEL_HOP_LD_POOL, 0 }, { CXLMI_TUNNEL_HOP_LD, 3 },
	    { CXLMI_TUNNEL_HOP_PORT, 4 } } },
};

/* commands whose whole response is the struct they return */
static const uint16_t tunnel_cmds[] = {
	0x0001,	/* Identify */
	0x0200,	/* Get FW Info */
	0x0401,	/* Get Log, of Length bytes */
	0x4200,	/* Get Health Info */
	0x5100,	/* Identify Switch Device, FM-API */
	0x5400,	/* Get LD Info, FM-API */
};

static void put_path(struct seed *s, int p)
{
	int i;

	put8(s, paths[p].n);
	for (i = 0; i < paths[p].n; i++) {
		put8(s, paths[p].hops[i].type);
		put16(s, paths[p].hops[i].id);
	}
}

static int seeds_tunnel(fz_seed_fn fn, void *priv)
{
	static struct seed s;
	size_t i, p;
	int n = 0;

	for (i = 0; i < sizeof(tunnel_cmds) / sizeof(tunnel_cmds[0]); i++) {
		const struct fz_cmd *c = find(tunnel_cmds[i]);
		size_t len;

		if (!c)
			continue;
		if (c->in_size) {
			/* Get Log: its Length is set from the parameters */
			uint8_t in[64] = { 0 };

			c->fix_in(in, params);
			len = c->ret_size(in, params);
		} else {
			len = c->ret_size(NULL, params);
		}

		for (p = 0; p < sizeof(paths) / sizeof(paths[0]); p++) {
			s.n = 0;
			put_path(&s, p);
			put_call(&s, c);
			/* Success, each hop's reply well-formed: knobs of 0 */
			put8(&s, FZ_REC_RAW_LEN);
			put16(&s, 0);
			put16(&s, len);
			put_zeros(&s, 2 * paths[p].n);
			put_zeros(&s, len);
			emit(fn, priv, &s, "%s-%s", c->name, paths[p].name);
			n++;
		}
	}

	/* the other ways an ioctl ends, through one hop and none */
	for (p = 0; p < 2; p++) {
		static const uint8_t ctl[] = { 4, 5, 6 };
		const struct fz_cmd *c = find(0x0001);

		if (!c)
			continue;
		for (i = 0; i < sizeof(ctl); i++) {
			s.n = 0;
			put_path(&s, p);
			put_call(&s, c);
			put8(&s, ctl[i]);
			put16(&s, ctl[i] == 6 ? CXLMI_RET_BUSY : 0);
			put16(&s, 0x20);
			put_zeros(&s, 0x20);
			emit(fn, priv, &s, "ioctl-ctl%c-%s",
			     (const char[]){ '0' + ctl[i], 0 }, paths[p].name);
			n++;
		}
	}
	return n;
}

/* an Event Notification request (Table 8-237), Informational */
static const uint8_t notification[] = {
	0, 0x03, 0, 0x06, 0x01, 2, 0, 0, 0, 0, 0, 0,
	0x01, 0x00,
};

static void put_notify_op(struct seed *s, uint8_t type, const uint8_t *msg,
			  size_t len)
{
	size_t i;

	put8(s, 0);	/* send */
	put8(s, type);
	put8(s, 3);	/* tag */
	put16(s, len);
	for (i = 0; i < len; i++)
		put8(s, msg[i]);
}

static int seeds_notify(fz_seed_fn fn, void *priv)
{
	static struct seed s;
	uint8_t bad[sizeof(notification)];
	int n = 0;

	/* enable; a notification; process; disable */
	s.n = 0;
	put8(&s, 0);
	put16(&s, CXLMI_EVENT_NOTIFY_INFO);
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0105h */
	put_notify_op(&s, 0x08, notification, sizeof(notification));
	put8(&s, 2);	/* process */
	put8(&s, 4);	/* stop */
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0104h */
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0105h */
	emit(fn, priv, &s, "notify-%s%s", "one", "");
	n++;

	/* the handler gets the event records, 2 of them */
	s.n = 0;
	put8(&s, 2);
	put16(&s, 0x801f);	/* every bit Table 8-236 defines */
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0105h */
	put_notify_op(&s, 0x08, notification, sizeof(notification));
	put8(&s, 2);	/* process: 0100h */
	{
		uint8_t pl[0x20 + 2 * 0x80] = { 0 };

		pl[0x14] = 2;
		put_record(&s, FZ_REC_RAW_LEN, 0, sizeof(pl), pl, sizeof(pl));
	}
	put8(&s, 4);	/* stop */
	emit(fn, priv, &s, "notify-%s%s", "records", "");
	n++;

	/* on the FM-API message type, and enabled again */
	s.n = 0;
	put8(&s, 1);
	put16(&s, CXLMI_EVENT_NOTIFY_WARN);
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0105h */
	put_notify_op(&s, 0x07, notification, sizeof(notification));
	put8(&s, 3 + 5 * CXLMI_EVENT_NOTIFY_FAIL);	/* get, enable */
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0104h */
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0105h */
	put8(&s, 2);
	emit(fn, priv, &s, "notify-%s%s", "fmapi", "");
	n++;

	/* not a notification: a response, and one too short */
	s.n = 0;
	put8(&s, 0);
	put16(&s, CXLMI_EVENT_NOTIFY_INFO);
	put_record(&s, FZ_REC_REPLY, 0, 0, NULL, 0);	/* 0105h */
	memcpy(bad, notification, sizeof(bad));
	bad[0] = 1;
	put_notify_op(&s, 0x08, bad, sizeof(bad));
	put_notify_op(&s, 0x08, notification, sizeof(notification) - 1);
	put8(&s, 2);
	emit(fn, priv, &s, "notify-%s%s", "dropped", "");
	n++;

	/* enable refused */
	s.n = 0;
	put8(&s, 0);
	put16(&s, CXLMI_EVENT_NOTIFY_INFO);
	put_record(&s, FZ_REC_REPLY | FZ_REC_RC, CXLMI_RET_UNSUPPORTED, 0,
		   NULL, 0);
	emit(fn, priv, &s, "notify-%s%s", "refused", "");
	n++;

	return n;
}

int fz_seeds(const char *target, fz_seed_fn fn, void *priv)
{
	if (!strcmp(target, "cmd"))
		return seeds_cmd(fn, priv);
	if (!strcmp(target, "tunnel"))
		return seeds_tunnel(fn, priv);
	if (!strcmp(target, "notify"))
		return seeds_notify(fn, priv);
	return -1;
}
