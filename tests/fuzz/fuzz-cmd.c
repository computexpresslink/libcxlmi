// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Fuzz the parsing of command responses: a command of the table in
 * fuzz-cmds.c is sent to a mock endpoint whose handler replies with what
 * the input says. A reply goes through the checks of the MCTP transport
 * (the mock sends it as one), then to the command's parser.
 *
 * Input: [command, see struct fz_call][reply records, see fuzz.h]
 *
 * A command that sends more than one request (none does today) takes a
 * record for each.
 */
#include <stdio.h>
#include <stdlib.h>

#include "fuzz.h"

const char fz_target[] = "cmd";

static struct cxlmi_ctx *ctx;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;

	ctx = fz_new_ctx();
	return 0;
}

void fz_cleanup(void)
{
	fz_free_ctx(ctx);
	ctx = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct fz f = { data, size };
	struct cxlmi_endpoint *ep;
	struct fz_call c;

	/* an endpoint of its own for each input: no state is carried over */
	ep = cxlmi_open_mock(ctx);
	if (!ep)
		abort();
	if (cxlmi_mock_set_handler(ep, fz_mock_handler, NULL))
		abort();

	if (fz_call_prepare(&f, &c)) {
		fz_mock_input = &f;
		fz_call_run(ep, NULL, &c);
		fz_mock_input = NULL;
	}
	fz_call_free(&c);
	cxlmi_close(ep);
	return 0;
}
