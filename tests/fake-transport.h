/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * This file is part of libcxlmi.
 *
 * A fake CXL component behind both of libcxlmi's transports: the Linux
 * mailbox ioctl and AF_MCTP sockets. See fake-transport.c.
 */
#ifndef FAKE_TRANSPORT_H
#define FAKE_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

/*
 * depth 0 is the request the library sends; each 5300h or 5701h nests one
 * deeper
 */
#define FAKE_MAX_DEPTH 10

/*
 * one Tunnel Management Command (5300h) or Fabric Crawl Out (5701h)
 * request, as received at some depth
 */
struct fake_hop {
	int seen;
	uint16_t opcode;	/* 0x5300 or 0x5701 */
	uint16_t id;		/* Port or LD ID; 5701h: Target */
	uint8_t target_type;	/* bits[3:0] of its byte */
	uint16_t command_size;	/* decoded little-endian */
};

struct fake_cxl {
	/* which entry points were reached: proves the interposition works */
	int open_hits;
	int ioctl_hits;
	int socket_hits;
	int sendto_hits;
	/* requests with a header field set that must be 0 in a request */
	int bad_header_hits;

	/* script, cleared by fake_reset() */
	int ioctl_errno;	/* the ioctl fails with this errno */
	int sendto_errno;	/* sendto() on a fake MCTP socket fails */
	/* if > 0, sendto() sends only this many bytes, and gets no reply */
	size_t sendto_short;
	/* the 5300h at this depth fails with this return code, no payload */
	uint16_t rc_at_depth[FAKE_MAX_DEPTH];
	/* added to the Response Length of the 5300h at this depth */
	int len_skew[FAKE_MAX_DEPTH];
	/* xor'ed into the tag of the reply at this depth */
	uint8_t tag_xor[FAKE_MAX_DEPTH];
	uint16_t inner_rc;	/* return code of the tunnelled command */
	size_t inner_pl_len;	/* its payload length on success */
	/* if set, its payload on success, else bytes 1, 2, 3, ... */
	const uint8_t *inner_pl;
	size_t inner_err_pl_len; /* its payload length on failure */
	/* if >= 0, cut the whole reply to this many bytes */
	long reply_len;
	/*
	 * Hold this reply back, so the command times out, and send it just
	 * before the reply to the next command on the socket: a reply that
	 * came too late. fake_reset() does not drop a held reply.
	 */
	int hold_reply;
	/*
	 * If > 0, send no reply, but for this many ms a reply with another
	 * tag every 20 ms, from a child process: replies to other requests
	 * that keep coming. fake_wait() waits for the child.
	 */
	int stream_ms;

	/* what the fake saw for the last command */
	uint16_t top_opcode;
	struct fake_hop hop[FAKE_MAX_DEPTH];
	int inner_opcode;
	int inner_depth;
	/*
	 * a request whose lengths did not add up, e.g. a 5300h Command Size,
	 * or with a header field set that must be 0 in a request
	 */
	int bad_request;
};

extern struct fake_cxl fake;

/* clear the script and the capture; keep the hit counters */
void fake_reset(void);

/* wait for the child sending fake.stream_ms replies, if any */
void fake_wait(void);

#endif /* FAKE_TRANSPORT_H */
