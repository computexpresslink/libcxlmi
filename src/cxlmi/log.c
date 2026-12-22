// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 *
 * Authors: Hannes Reinecke <hare@suse.de>
 *
 * This file implements basic logging functionality.
 */
#include <sys/types.h>
#include <errno.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdbool.h>
#include <syslog.h>
#include <unistd.h>
#include <time.h>
#include <string.h>
#define LOG_FUNCNAME 1
#include "private.h"
#include "log.h"

#ifndef LOG_CLOCK
#define LOG_CLOCK CLOCK_MONOTONIC
#endif

static void __attribute__((format(printf, 4, 0)))
cxlmi_vmsg(struct cxlmi_ctx *c, int lvl,
	   const char *func, const char *format, va_list ap)
{
	FILE *fp = stderr;
	char pidbuf[16];
	char timebuf[32];
	static const char *const formats[] = {
		"%s%s%s",
		"%s%s%s: ",
		"%s<%s>%s ",
		"%s<%s> %s: ",
		"[%s] %s%s ",
		"[%s]%s %s: ",
		"[%s] <%s>%s ",
		"[%s] <%s> %s: ",
	};
	_cleanup_free_ char *header = NULL;
	_cleanup_free_ char *message = NULL;
	int idx = 0;

	if (c)
		fp = c->fp;

	if (c && lvl > c->log_level)
		return;
	if (!c && lvl > CXLMI_DEFAULT_LOGLEVEL)
		return;

	if (c && c->log_timestamp) {
		struct timespec now;

		clock_gettime(LOG_CLOCK, &now);
		snprintf(timebuf, sizeof(timebuf), "%6ld.%06ld",
			 (long)now.tv_sec, now.tv_nsec / 1000);
		idx |= 1 << 2;
	} else
		*timebuf = '\0';

	*pidbuf = '\0';

	if (func)
		idx |= 1 << 0;

	if (asprintf(&header, formats[idx],
		     timebuf, pidbuf, func ? func : "") == -1)
		header = NULL;

	if (vasprintf(&message, format, ap) == -1)
		message = NULL;

	fprintf(fp, "libcxlmi: %s%s",
		header ? header : "<error>",
		message ? message : "<error>");
}

/*
 * The functions that return a pointer log on their error paths after
 * setting errno for their own caller: a failing write to the log must not
 * change it. (Those that return an int return their error instead.)
 */
void __attribute__((format(printf, 4, 5)))
cxlmi__msg(struct cxlmi_ctx *c, int lvl,
	   const char *func, const char *format, ...)
{
	int errno_save = errno;
	va_list ap;

	va_start(ap, format);
	cxlmi_vmsg(c, lvl, func, format, ap);
	va_end(ap);
	errno = errno_save;
}
