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

/* the mailbox payload size, and payload_max by default */
#define FAKE_PAYLOAD_SIZE 4096

/* an AF_MCTP address, as a fake MCTP socket was given or gives one */
struct fake_addr {
	int set;
	unsigned int net;
	uint8_t eid;
	uint8_t type;
	uint8_t tag;
};

/*
 * depth 0 is the request the library sends; each 5300h or 5701h nests one
 * deeper
 */
#define FAKE_MAX_DEPTH 10

/*
 * The bus address of this process's memory, to the fake GAE: its address
 * plus this, so that a test can tell the bus address the library sends
 * from the pointer it writes through
 */
#define FAKE_GAE_BUS_OFFSET 0x1000000000000ULL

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
	uint8_t tag;		/* its Message Tag */
};

/* an entry of CXL_MEM_QUERY_COMMANDS, struct cxl_command_info */
struct fake_cmd_info {
	uint32_t id;
	uint32_t flags;		/* FAKE_CMD_ENABLED, FAKE_CMD_EXCLUSIVE */
	uint32_t size_in;	/* FAKE_VARIABLE: any */
	uint32_t size_out;	/* FAKE_VARIABLE: any */
};

#define FAKE_CMD_ENABLED	(1u << 0)
#define FAKE_CMD_EXCLUSIVE	(1u << 1)
#define FAKE_VARIABLE		0xffffffffu
#define FAKE_MAX_CMDS		64

struct fake_cxl {
	/* which entry points were reached: proves the interposition works */
	int open_hits;
	int ioctl_hits;
	int socket_hits;
	int sendto_hits;
	/* requests with a header field set that must be 0 in a request */
	int bad_header_hits;
	int connect_hits;
	int bind_hits;

	int query_hits;		/* CXL_MEM_QUERY_COMMANDS on a fake fd */

	/* script, cleared by fake_reset() */
	int open_errno;		/* open() of a /dev/cxl/ node fails with this */
	/*
	 * /sys/bus/cxl/devices/<name>/payload_max reads as this text (NULL:
	 * that of the fake's payload size), or its open() fails with
	 * payload_max_errno; payload_max_hits counts the opens
	 */
	const char *payload_max;
	int payload_max_errno;
	int payload_max_hits;
	int ioctl_errno;	/* the ioctl fails with this errno */
	/*
	 * The kernel's named commands: CXL_MEM_QUERY_COMMANDS lists the
	 * query_n entries of query[], as the kernel lists every slot of its
	 * table, ID 0 for one it has no command for; a named command is
	 * checked against the entry of its ID, as the kernel does, and sent
	 * with the opcode the kernel has for that ID. With query_n 0, the
	 * query gives 0 entries.
	 */
	int query_errno;	/* CXL_MEM_QUERY_COMMANDS fails with this */
	unsigned int query_n;
	struct fake_cmd_info query[FAKE_MAX_CMDS];
	/* the query gives no flags, as before Linux 6.3; the send checks them */
	int query_no_flags;
	/*
	 * the kernel refuses raw commands (EPERM): built without
	 * CONFIG_CXL_MEM_RAW_COMMANDS, or locked down
	 */
	int raw_eperm;
	/* if non-zero, the ioctl succeeds with this retval and no payload */
	uint32_t ioctl_retval;
	int socket_errno;	/* socket(AF_MCTP, ...) fails with this errno ... */
	int socket_nth;		/* ... the nth since fake_reset(), or all if 0 */
	int sendto_errno;	/* sendto() on a fake MCTP socket fails */
	int connect_errno;	/* connect() on a fake MCTP socket fails */
	int bind_errno;		/* bind() on one fails ... */
	int bind_nth;		/* ... the nth since fake_reset(), or all if 0 */
	int ack_errno;		/* sendto() on a fake listener fails */
	int recv_errno;		/* recvfrom() on a fake listener fails ... */
	int recv_nth;		/* ... the nth since fake_reset(), or all if 0 */
	/* recvfrom() of a reply on a fake MCTP socket drops it, and fails */
	int reply_recv_errno;
	/* if > 0, sendto() sends only this many bytes, and gets no reply */
	size_t sendto_short;
	/* the 5300h at this depth fails with this return code, no payload */
	uint16_t rc_at_depth[FAKE_MAX_DEPTH];
	/* added to the Response Length of the 5300h at this depth */
	int len_skew[FAKE_MAX_DEPTH];
	/*
	 * bytes appended after the Response Message of the 5300h or 5701h
	 * response at this depth, past its Response Length
	 */
	size_t hop_tail[FAKE_MAX_DEPTH];
	/* xor'ed into the tag of the reply at this depth */
	uint8_t tag_xor[FAKE_MAX_DEPTH];
	/* or'ed into the Message Category byte of the reply at this depth */
	uint8_t category_or[FAKE_MAX_DEPTH];
	/*
	 * the Background Operation bit and Vendor Specific Extended Status
	 * of the reply at this depth
	 */
	uint8_t bo[FAKE_MAX_DEPTH];
	uint16_t vendor_status[FAKE_MAX_DEPTH];
	/* added to the Message Payload Length of the reply at this depth */
	int pl_skew[FAKE_MAX_DEPTH];
	uint16_t inner_rc;	/* return code of the tunnelled command */
	size_t inner_pl_len;	/* its payload length on success */
	/* if set, its payload on success, else bytes 1, 2, 3, ... */
	const uint8_t *inner_pl;
	size_t inner_err_pl_len; /* its payload length on failure */
	/* if >= 0, cut the whole reply to this many bytes */
	long reply_len;
	/*
	 * xor'ed into the MCTP message type a reply comes with, as
	 * recvfrom() gives it: 0x80 sets its Integrity Check bit, which the
	 * kernel does not look at to deliver a reply (by its tag)
	 */
	uint8_t reply_type_xor;
	/*
	 * Hold this reply back, so the command times out, and send it just
	 * before the reply to the next command on the socket: a reply that
	 * came too late. fake_reset() does not drop a held reply.
	 */
	int hold_reply;
	/*
	 * A held reply is not sent before the reply to the next command on
	 * the socket: only fake_send_held() sends it.
	 */
	int keep_held;
	/*
	 * If > 0, send no reply, but for this many ms a reply with another
	 * tag every 20 ms, from a child process: replies to other requests
	 * that keep coming. fake_wait() waits for the child.
	 */
	int stream_ms;
	/*
	 * If set, a directory that stands for /dev/cxl: opendir("/dev/cxl")
	 * opens it, and stat("/dev/cxl/<name>") is that of a character
	 * device for a regular file <name> in it, else that of <name>. If
	 * not, there is no /dev/cxl (ENOENT).
	 */
	const char *cxl_dir;

	/*
	 * GAE mode: the component answers Proxy GFD Management Command
	 * (5809h), Get Proxy Thread Status (580Ah) and Cancel Proxy Thread
	 * (580Bh) as a GAE does, CXL r4.0 Section 7.7.14.10-12, as the
	 * request the library sends (depth 0). 5809h reads the CCI request at
	 * its Request Address, FAKE_GAE_BUS_OFFSET above a pointer in this
	 * process, and answers it as any command, at depth 1 (an address
	 * below FAKE_GAE_BUS_OFFSET is a bad request, refused with Invalid
	 * Input); that response is written at the Response
	 * Address, at most Maximum Response Size bytes of it, when 580Ah first
	 * reports the thread done, and is dropped by 580Bh. Of its 8 threads,
	 * one is outstanding per target PID: a 5809h to a PID while its
	 * thread is fails with Invalid Input, and one when all 8 are with
	 * Resources Exhausted. The Command Sequence Number counts per PID.
	 */
	int gae;
	int gae_busy;		/* 580Ah reports In Progress this often; < 0 always */
	uint16_t gae_rc;	/* if set, 5809h fails with this return code */
	uint16_t gae_poll_rc;	/* if set, 580Ah fails with this */
	uint16_t gae_cancel_rc;	/* if set, 580Bh fails with this */
	/* if set, the Vendor Specific Extended Status of the 580Bh reply */
	uint16_t gae_cancel_vendor_status;
	long gae_write_len;	/* if >= 0, write at most this many bytes */
	int gae_pl_skew;	/* added to the Payload Length written */
	uint8_t gae_tag_xor;	/* xor'ed into the Message Tag written */
	uint8_t gae_cmd_xor;	/* xor'ed into the Command written */
	int gae_as_request;	/* write it with Message Category Request */
	/* what the GAE saw */
	int gae_starts;		/* 5809h */
	int gae_polls;		/* 580Ah */
	int gae_cancels;	/* 580Bh */
	uint16_t gae_pbr_id;
	uint64_t gae_request_addr;
	uint16_t gae_request_size;
	uint64_t gae_response_addr;
	uint16_t gae_max_response_size;
	uint16_t gae_thread;	/* the Thread Handle 5809h started */
	uint16_t gae_polled;	/* that of the last 580Ah */
	uint16_t gae_cancelled;	/* that of the last 580Bh */
	long gae_wrote;		/* bytes of the response written, or -1 */

	/* what the fake saw for the last command */
	uint16_t top_opcode;
	/* the last CXL_MEM_SEND_COMMAND: its ID, sizes and first bytes in */
	uint32_t send_id;
	uint32_t send_in_size;
	uint32_t send_out_size;
	uint8_t send_in[16];
	struct fake_hop hop[FAKE_MAX_DEPTH];
	int inner_opcode;
	int inner_depth;
	uint8_t inner_tag;	/* the Message Tag of the command */
	/*
	 * a request whose lengths did not add up, e.g. a 5300h Command Size,
	 * or with a header field set that must be 0 in a request
	 */
	int bad_request;

	/*
	 * socket(), connect(), bind() and sendto() on fake MCTP sockets, in
	 * order: "socket(<flags>)", "connect(<net>,<eid>,<type>,<tag>)",
	 * "bind(<net>,<eid>,<type>)", "send(<opcode>)" and "ack" (a sendto()
	 * on a listener), each followed by a space
	 */
	char trace[1024];
	/*
	 * the MCTP message type of each request sendto() sent on a fake MCTP
	 * socket that is not a listener, in order, as the "send(<opcode>)"
	 * of the trace: 07h for the FM API, 08h for the CXL CCI command set
	 * (the library's MCTP_TYPE_CXL_FMAPI and MCTP_TYPE_CXL_CCI); the
	 * first FAKE_MAX_SENDS of them, of send_types in all
	 */
#define FAKE_MAX_SENDS 64
	uint8_t send_type[FAKE_MAX_SENDS];
	int send_types;
	/* what was sent on a listener, the last time */
	int ack_hits;
	int ack_flags;
	struct fake_addr ack_addr;
	uint8_t ack[64];
	size_t ack_len;
};

extern struct fake_cxl fake;

/* clear the script and the capture; keep the hit counters */
void fake_reset(void);

/* wait for the child sending fake.stream_ms replies, if any */
void fake_wait(void);

/*
 * Send the reply fake.hold_reply held back, now: it came too late, with no
 * command waiting, and stays queued on its socket. Returns 0, or -1 with
 * errno ENOENT if no reply is held.
 */
int fake_send_held(void);

/*
 * Queue @msg on the fake MCTP socket bound for @type most recently, as a
 * request from (@net, @eid) with MCTP tag @tag (Tag Owner as given).
 * Returns 0, or -1 with errno ENOENT if no socket is bound for @type.
 */
int fake_notify(unsigned int net, uint8_t eid, uint8_t type, uint8_t tag,
		const void *msg, size_t len);

#endif /* FAKE_TRANSPORT_H */
