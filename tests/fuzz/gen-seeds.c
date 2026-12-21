// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Write the seeds of a fuzz target (seeds.c) to a directory, a file each,
 * for libFuzzer to start from.
 *
 * Usage: fuzz-seeds <cmd|tunnel|notify> <directory>
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "fuzz.h"

static const char *dir;
static int failed;

static void write_seed(const char *name, const uint8_t *data, size_t size,
		       void *priv)
{
	char path[4096];
	FILE *fp;

	(void)priv;
	snprintf(path, sizeof(path), "%s/%s", dir, name);
	fp = fopen(path, "wb");
	if (!fp || fwrite(data, 1, size, fp) != size) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		failed = 1;
	}
	if (fp && fclose(fp)) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		failed = 1;
	}
}

int main(int argc, char **argv)
{
	int n;

	if (argc != 3) {
		fprintf(stderr, "usage: %s <cmd|tunnel|notify> <directory>\n",
			argv[0]);
		return 2;
	}
	dir = argv[2];
	if (mkdir(dir, 0777) && errno != EEXIST) {
		fprintf(stderr, "%s: %s\n", dir, strerror(errno));
		return 1;
	}
	n = fz_seeds(argv[1], write_seed, NULL);
	if (n < 0) {
		fprintf(stderr, "no fuzz target %s\n", argv[1]);
		return 2;
	}
	printf("%d seeds of %s in %s\n", n, argv[1], dir);
	return failed;
}
