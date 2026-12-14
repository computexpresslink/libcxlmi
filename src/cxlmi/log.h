// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */

#ifndef LIBCXLMI_LOG_H
#define LIBCXLMI_LOG_H

/* The log levels cxlmi_new_ctx() takes are syslog's, LOG_ERR and so on */
#include <syslog.h>

/* A log level for cxlmi_new_ctx(), and the one used without a context */
#define CXLMI_DEFAULT_LOGLEVEL LOG_NOTICE

#endif
