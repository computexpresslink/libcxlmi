/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * This file is part of libcxlmi.
 *
 * What the fuzz targets share: reading a fuzz input, the table of the
 * commands they send (fuzz-cmds.c), the reply records a mock endpoint's
 * handler answers with (fuzz-mock.c), and the seeds (seeds.c).
 *
 * Every multi-byte number in an input is little-endian, read a byte at a
 * time, so that an input means the same on any host. An input that runs
 * out reads as zeroes.
 */
#ifndef CXLMI_FUZZ_H
#define CXLMI_FUZZ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <libcxlmi.h>
#include <cxlmi/mock.h>

/* what each target defines, for libFuzzer and for replay.c */
int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* the largest reply payload an input makes */
#define FZ_MAX_PAYLOAD 0x10000

struct fz {
	const uint8_t *p;
	size_t n;
};

static inline uint8_t fz_u8(struct fz *f)
{
	if (!f->n)
		return 0;
	f->n--;
	return *f->p++;
}

static inline uint16_t fz_u16(struct fz *f)
{
	uint16_t v = fz_u8(f);

	return v | (uint16_t)fz_u8(f) << 8;
}

/*
 * Copy @len bytes of the input to @buf, zero-filling what the input does
 * not have.
 */
void fz_copy(struct fz *f, void *buf, size_t len);

/*
 * Read @len bytes at @p, for AddressSanitizer or Valgrind to check that
 * they can be: a buffer the library hands out, or one it fills in.
 */
extern volatile uint8_t fz_sink;

static inline void fz_read_all(const void *p, size_t len)
{
	const uint8_t *b = p;
	uint8_t sum = 0;
	size_t i;

	for (i = 0; i < len; i++)
		sum += b[i];
	fz_sink = sum;
}

/*
 * A command of the table: how to size its input and output, and send it.
 * @p is the input's 8 parameter bytes, which set the counts and sizes
 * that the input and output buffers depend on: they are bounded, so that
 * each buffer can be allocated with exactly the room the library is
 * documented to need, and no more. AddressSanitizer then catches the
 * library writing past it.
 */
struct fz_cmd {
	uint16_t opcode;
	const char *name;
	/* bytes of input to allocate, 0 for none */
	size_t (*in_size)(const uint8_t *p);
	/* set the counts of the input from @p, after it is filled */
	void (*fix_in)(void *in, const uint8_t *p);
	/* bytes of output to allocate, 0 for none */
	size_t (*ret_size)(const void *in, const uint8_t *p);
	int (*call)(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		    void *in, void *ret, const uint8_t *p);
	/* looks at a successful output, as a caller would (may be NULL) */
	void (*check)(const void *in, const void *ret, const uint8_t *p);
};

extern const struct fz_cmd fz_cmds[];
extern const size_t fz_ncmds;

#define FZ_PARAMS 8

/* parameter @i of @p, little-endian */
#define FZ_P8(p, i)	((uint32_t)(p)[i])
#define FZ_P16(p, i)	(FZ_P8(p, i) | FZ_P8(p, (i) + 1) << 8)

/*
 * A command as an input asks for it:
 *   [opcode LE16][variant][8 parameter bytes][the input buffer's bytes]
 * The command is the variant'th of the table's commands with that opcode,
 * or, if none has it, the (opcode modulo the table's size)th: an input
 * keeps its meaning if the table is reordered.
 */
struct fz_call {
	const struct fz_cmd *cmd;
	uint8_t p[FZ_PARAMS];
	void *in, *ret;
	size_t in_size, ret_size;
};

/*
 * What an int function of the library returns: 0, a CXL return code
 * (16 bits) or a negative errno (-1 to -4095), never anything else.
 * Returns @rc, or aborts.
 */
int fz_rc(int rc);

/* Returns false if a buffer cannot be allocated */
bool fz_call_prepare(struct fz *f, struct fz_call *c);
/* The command's result, checked with fz_rc() */
int fz_call_run(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		struct fz_call *c);
void fz_call_free(struct fz_call *c);

/*
 * The replies of a mock endpoint (fuzz-mock.c). Each request the endpoint
 * is sent takes the next reply record of the input:
 *
 *   [ctl][return code LE16][length LE16][payload: length bytes]
 *
 * ctl bits 2:0 say what to do: 0-4 reply, with the return code if ctl bit
 * 6 is set and Success if not; 5 reply, spoiled as &enum cxlmi_mock_bad
 * (ctl bits 5:3) % 5 says; 6 do not reply; 7 pass it on to the queued
 * responses, of which there are none. With ctl bit 7 clear, the payload
 * is (rsp_min + length % (rsp_room - rsp_min + 1)) bytes, which the
 * command takes; with it set, it is length bytes, which it may not. When
 * the input has no records left, the reply is Unsupported.
 */
#define FZ_REC_REPLY		0
#define FZ_REC_BAD		5
#define FZ_REC_LOST		6
#define FZ_REC_PASS		7
#define FZ_REC_RC		0x40
#define FZ_REC_RAW_LEN		0x80

void fz_mock_handler(struct cxlmi_endpoint *ep,
		     const struct cxlmi_mock_req *req,
		     struct cxlmi_mock_rsp *rsp, void *priv);

/* the input the handler reads from: set before each command */
extern struct fz *fz_mock_input;

/*
 * Seeds (seeds.c): valid inputs, made from the table so that they keep up
 * with it. fz_seed() calls @fn for each seed of target @target ("cmd",
 * "tunnel" or "notify"); returns the number of seeds, or -1 if no target
 * has that name.
 */
typedef void (*fz_seed_fn)(const char *name, const uint8_t *data,
			   size_t size, void *priv);
int fz_seeds(const char *target, fz_seed_fn fn, void *priv);

/* The name of the target this executable fuzzes, for replay.c */
extern const char fz_target[];

/*
 * The context a target makes once, which logs every message, at LOG_DEBUG,
 * to /dev/null: the library's messages about the worst of replies are
 * formatted all the same. fz_cleanup(), which each target defines, frees
 * it, for replay.c to leave nothing behind; libFuzzer never calls it.
 */
struct cxlmi_ctx *fz_new_ctx(void);
void fz_free_ctx(struct cxlmi_ctx *ctx);
void fz_cleanup(void);

#endif /* CXLMI_FUZZ_H */
