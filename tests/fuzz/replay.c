// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Run a fuzz target's inputs without libFuzzer: for any compiler, and
 * under AddressSanitizer or Valgrind. Runs the target's seeds (seeds.c),
 * then each file named, and each file of each directory named, in sorted
 * order; names that begin with '.' are skipped.
 *
 * Usage: fuzz-<target>-replay [--no-seeds] [file or directory]...
 *
 * A crash is the target's own (an abort or a sanitizer report); anything
 * else exits 0.
 */
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "fuzz.h"

static unsigned int nseeds, nfiles;

static void run_seed(const char *name, const uint8_t *data, size_t size,
		     void *priv)
{
	(void)name;
	(void)priv;
	LLVMFuzzerTestOneInput(data, size);
	nseeds++;
}

static int run_file(const char *path)
{
	uint8_t *buf = NULL;
	size_t size = 0, cap = 0;
	FILE *fp;

	fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return -1;
	}
	for (;;) {
		if (size == cap) {
			uint8_t *p;

			cap = cap ? 2 * cap : 4096;
			p = realloc(buf, cap);
			if (!p) {
				free(buf);
				fclose(fp);
				return -1;
			}
			buf = p;
		}
		size += fread(buf + size, 1, cap - size, fp);
		/* short of filling it: the end of the file, or an error */
		if (size < cap)
			break;
	}
	if (ferror(fp)) {
		fprintf(stderr, "%s: read error\n", path);
		free(buf);
		fclose(fp);
		return -1;
	}
	fclose(fp);

	/* a copy of exactly its size, so that a read past it is caught */
	{
		uint8_t *data = malloc(size ? size : 1);

		if (!data) {
			free(buf);
			return -1;
		}
		if (size)
			memcpy(data, buf, size);
		free(buf);
		LLVMFuzzerTestOneInput(data, size);
		free(data);
	}
	nfiles++;
	return 0;
}

static int cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static int run_dir(const char *dir)
{
	char **names = NULL;
	size_t n = 0, cap = 0, i;
	struct dirent *de;
	int rc = 0;
	DIR *d;

	d = opendir(dir);
	if (!d) {
		fprintf(stderr, "%s: %s\n", dir, strerror(errno));
		return -1;
	}
	while ((de = readdir(d))) {
		if (de->d_name[0] == '.')
			continue;
		if (n == cap) {
			char **p;

			cap = cap ? 2 * cap : 64;
			p = realloc(names, cap * sizeof(*names));
			if (!p) {
				rc = -1;
				break;
			}
			names = p;
		}
		names[n] = malloc(strlen(dir) + strlen(de->d_name) + 2);
		if (!names[n]) {
			rc = -1;
			break;
		}
		sprintf(names[n], "%s/%s", dir, de->d_name);
		n++;
	}
	closedir(d);

	if (!rc && n)
		qsort(names, n, sizeof(*names), cmp);
	for (i = 0; i < n; i++) {
		if (!rc && run_file(names[i]))
			rc = -1;
		free(names[i]);
	}
	free(names);
	return rc;
}

int main(int argc, char **argv)
{
	int i, seeds = 1, rc = 0;
	struct stat st;

	LLVMFuzzerInitialize(&argc, &argv);

	for (i = 1; i < argc; i++)
		if (!strcmp(argv[i], "--no-seeds"))
			seeds = 0;

	if (seeds && fz_seeds(fz_target, run_seed, NULL) < 0) {
		fprintf(stderr, "no seeds for target %s\n", fz_target);
		return 1;
	}

	for (i = 1; i < argc && !rc; i++) {
		if (!strcmp(argv[i], "--no-seeds"))
			continue;
		if (stat(argv[i], &st)) {
			fprintf(stderr, "%s: %s\n", argv[i], strerror(errno));
			rc = 1;
		} else if (S_ISDIR(st.st_mode)) {
			rc = run_dir(argv[i]) ? 1 : 0;
		} else {
			rc = run_file(argv[i]) ? 1 : 0;
		}
	}

	printf("fuzz-%s: %u seeds, %u files\n", fz_target, nseeds, nfiles);
	fz_cleanup();
	return rc;
}
