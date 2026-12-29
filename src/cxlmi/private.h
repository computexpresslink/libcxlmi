// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */
#ifndef _LIBCXLMI_PRIVATE_H
#define _LIBCXLMI_PRIVATE_H

#include <stdio.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <linux/types.h>

#if HAVE_LINUX_MCTP_H
#include <linux/mctp.h>
#endif

#include <ccan/list/list.h>

#include <libcxlmi.h>
#include "api-types.h"

#define CXLMI_EXPORT __attribute__ ((visibility("default")))

#define CXLMI_BUILD_BUG_ON_ZERO(e) ((int)(sizeof(struct { int:(-!!(e)); })))
#define CXLMI_BUILD_BUG_MSG(c, msg) _Static_assert(!(c), msg)
#define CXLMI_BUILD_BUG_ON(c) CXLMI_BUILD_BUG_MSG(c, "not expecting: " #c)

/*
 * When the size of an allocated object is needed, and sizeof()
 * is not an option, use the best available mechanism to find it.
 */
#ifdef HAVE_GCC_DYN_OBJSZ
#define __struct_size(p)	__builtin_dynamic_object_size(p, 0)
#define __member_size(p)	__builtin_dynamic_object_size(p, 1)
#else
#define __struct_size(p)	__builtin_object_size(p, 0)
#define __member_size(p)	__builtin_object_size(p, 1)
#endif

/* Are two types/vars the same type (ignoring qualifiers)? */
#define __same_type(a, b) __builtin_types_compatible_p(typeof(a), typeof(b))

/* &a[0] degrades to a pointer: a different type from an array */
#define __must_be_array(a)  CXLMI_BUILD_BUG_ON_ZERO(__same_type((a), &(a)[0]))

/*
 * This returns a constant expression while determining if an argument is
 * a constant expression, most importantly without evaluating the argument.
 * Glory to Martin Uecker <Martin.Uecker@med.uni-goettingen.de>
 */
#define __is_constexpr(x) \
	(sizeof(int) == sizeof(*(8 ? ((void *)((long)(x) * 0l)) : (int *)8)))

/*
 * flex_array_size() - Calculate size of a flexible array member
 *                     within an enclosing structure.
 * @p: Pointer to the structure.
 * @member: Name of the flexible array member.
 * @count: Number of elements in the array.
 *
 * Calculates size of a flexible array of @count number of @member
 * elements, at the end of structure @p.
 *
 * Return: number of bytes needed or SIZE_MAX on overflow.
 */
#define flex_array_size(p, member, count)				\
	__builtin_choose_expr(__is_constexpr(count),			\
		(count) * sizeof(*(p)->member) + __must_be_array((p)->member),	\
		size_mul(count, sizeof(*(p)->member) + __must_be_array((p)->member)))


#define __must_check __attribute__((__warn_unused_result__))

/*
 * Allows for effectively applying __must_check to a macro so we can have
 * both the type-agnostic benefits of the macros while also being able to
 * enforce that the return value is, in fact, checked.
 */
static inline bool __must_check __must_check_overflow(bool overflow)
{
	return  __builtin_expect(!!(overflow), 0);
}

#define check_mul_overflow(a, b, d)				\
	__must_check_overflow(__builtin_mul_overflow(a, b, d))
/*
 * size_mul() - Calculate size_t multiplication with saturation at SIZE_MAX
 * @factor1: first factor
 * @factor2: second factor
 *
 * Returns: calculate @factor1 * @factor2, both promoted to size_t,
 * with any overflow causing the return value to be SIZE_MAX. The
 * lvalue must be size_t to avoid implicit type conversion.
 */
static inline size_t __must_check size_mul(size_t factor1, size_t factor2)
{
	size_t bytes;

	if (check_mul_overflow(factor1, factor2, &bytes))
		return SIZE_MAX;

	return bytes;
}

#define check_add_overflow(a, b, d)	\
	__must_check_overflow(__builtin_add_overflow(a, b, d))
/*
 * size_add() - Calculate size_t addition with saturation at SIZE_MAX
 * @addend1: first addend
 * @addend2: second addend
 *
 * Returns: calculate @addend1 + @addend2, both promoted to size_t,
 * with any overflow causing the return value to be SIZE_MAX. The
 * lvalue must be size_t to avoid implicit type conversion.
 */
static inline size_t __must_check size_add(size_t addend1, size_t addend2)
{
	size_t bytes;

	if (check_add_overflow(addend1, addend2, &bytes))
		return SIZE_MAX;

	return bytes;
}

/*
 * struct_size() - Calculate size of structure with trailing flexible array.
 * @p: Pointer to the structure.
 * @member: Name of the array member.
 * @count: Number of elements in the array.
 *
 * Calculates size of memory needed for structure of @p followed by an
 * array of @count number of @member elements.
 *
 * Return: number of bytes needed or SIZE_MAX on overflow.
 */
#define struct_size(p, member, count)					\
	__builtin_choose_expr(__is_constexpr(count),			\
		sizeof(*(p)) + flex_array_size(p, member, count),	\
		size_add(sizeof(*(p)), flex_array_size(p, member, count)))


static inline void freep(void *p)
{
	free(*(void **)p);
}
#define _cleanup_free_ __attribute__((cleanup(freep)))

/*
 * pstrcpy:
 * @buf: buffer to copy string into
 * @buf_size: size of @buf in bytes
 * @str: string to copy
 *
 * Copy @str into @buf, including the trailing NUL, but do not
 * write more than @buf_size bytes. The resulting buffer is
 * always NUL terminated (even if the source string was too long).
 * If @buf_size is zero or negative then no bytes are copied.
 *
 * This function is similar to strncpy(), but avoids two of that
 * function's problems:
 *  * if @str fits in the buffer, pstrcpy() does not zero-fill the
 *    remaining space at the end of @buf
 *  * if @str is too long, pstrcpy() will copy the first @buf_size-1
 *    bytes and then add a NUL
 */
static inline void pstrcpy(char *buf, int buf_size, const char *str)
{
	int c;
	char *q = buf;

	if (buf_size <= 0)
		return;

	for(;;) {
		c = *str++;
		if (c == 0 || q >= buf + buf_size - 1)
			break;
		*q++ = c;
	}
	*q = '\0';
}

enum {
    INFOSTAT    = 0x00,
	#define IS_IDENTIFY                    0x1
	#define BACKGROUND_OPERATION_STATUS    0x2
	#define GET_RESP_MSG_LIMIT             0x3
	#define SET_RESP_MSG_LIMIT             0x4
	#define BACKGROUND_OPERATION_ABORT     0x5
    EVENTS      = 0x01,
	#define GET_RECORDS            0x0
	#define CLEAR_RECORDS          0x1
	#define GET_EVENT_IRQ_POL      0x2
	#define SET_EVENT_IRQ_POL      0x3
	#define GET_MCTP_EVENT_IRQ_POL 0x4
	#define SET_MCTP_EVENT_IRQ_POL 0x5
	#define NOTIFICATION           0x6
	#define GFD_ENHANCED_NOTIFICATION         0x7
	#define GFD_TO_GAE_ENHANCED_NOTIFICATION  0x8
	#define GET_GAM_BUFFER         0x9
	#define SET_GAM_BUFFER         0xa
    FIRMWARE_UPDATE = 0x02,
	#define GET_INFO      0x0
	#define TRANSFER      0x1
	#define ACTIVATE      0x2
    TIMESTAMP   = 0x03,
	#define GET           0x0
	#define SET           0x1
    LOGS        = 0x04,
	#define GET_SUPPORTED 0x0
	#define GET_LOG       0x1
	#define GET_LOG_CAPS  0x2
	#define CLEAR_LOG     0x3
	#define POPULATE_LOG  0x4
	#define GET_SUPPORTED_SUBLIST  0x5
	FEATURES	= 0x05,
	#define GET_SUPPORTED_FEATURES 0x0
	#define GET_FEATURE 0x1
	#define SET_FEATURE 0x2
	MAINTENANCE	= 0x06,
	#define PERFORM_MAINTENANCE 0x0
	PBR_COMPONENT	= 0x07,
	#define IDENTIFY_PBR_COMPONENT 0x0
	#define CLAIM_OWNERSHIP 0x1
	#define READ_CDAT 0x2
    IDENTIFY    = 0x40,
	#define MEMORY_DEVICE 0x0
    CCLS        = 0x41,
	#define GET_PARTITION_INFO     0x0
	#define SET_PARTITION_INFO     0x1
	#define GET_LSA                0x2
	#define SET_LSA                0x3
    HEALTH_INFO_ALERTS = 0x42,
	#define GET_HEALTH_INFO        0x0
	#define GET_ALERT_CONFIG       0x1
	#define SET_ALERT_CONFIG       0x2
	#define GET_SHUTDOWN_STATE     0x3
	#define SET_SHUTDOWN_STATE     0x4
    MEDIA_AND_POISON = 0x43,
	#define GET_POISON_LIST        0x0
	#define INJECT_POISON          0x1
	#define CLEAR_POISON           0x2
	#define GET_SCAN_MEDIA_CAPABILITIES 0x3
	#define SCAN_MEDIA             0x4
	#define GET_SCAN_MEDIA_RESULTS 0x5
    SANITIZE    = 0x44,
	#define SANITIZE_OP   0x0
	#define SECURE_ERASE  0x1
	#define MEDIA_OPERATIONS 0x2
    PERSISTENT_MEM = 0x45,
	#define GET_SECURITY_STATE        0x0
	#define SET_PASSPHRASE            0x1
	#define DISABLE_PASSPHRASE        0x2
	#define UNLOCK                    0x3
	#define FREEZE_SECURITY_STATE     0x4
	#define PASSPHRASE_SECURE_ERASE   0x5
    SECURITY = 0x46,
	#define SECURITY_SEND           0x00
	#define SECURITY_RECEIVE        0x01
    SLD_QOS_TELEMETRY = 0x47,
	#define GET_SLD_QOS_CONTROL        0x0
	#define SET_SLD_QOS_CONTROL        0x1
	#define GET_SLD_QOS_STATUS         0x2
    DCD_CONFIG  = 0x48,
	#define GET_DC_CONFIG           0x0
	#define GET_DYN_CAP_EXTENT_LIST 0x1
	#define ADD_DYN_CAP_RSP         0x2
	#define RELEASE_DYN_CAP         0x3
    GFD_MANAGEMENT = 0x49,
	#define GFD_IDENTIFY                   0x0
	#define GFD_GET_STATUS                 0x1
	#define GFD_GET_DC_REGION_CONFIG       0x2
	#define GFD_SET_DC_REGION_CONFIG       0x3
	#define GFD_GET_DC_REGION_EXTENT_LISTS 0x4
	#define GFD_GET_DMP_CONFIG             0x5
	#define GFD_SET_DMP_CONFIG             0x6
	#define GFD_DC_ADD                     0x7
	#define GFD_DC_RELEASE                 0x8
	#define GFD_DC_ADD_REFERENCE           0x9
	#define GFD_DC_REMOVE_REFERENCE        0xA
	#define GFD_DC_LIST_TAGS               0xB
	#define GFD_GET_SAT_ENTRY              0xC
	#define GFD_SET_SAT_ENTRY              0xD
	#define GFD_GET_QOS_CONTROL            0xE
	#define GFD_SET_QOS_CONTROL            0xF
	#define GFD_GET_QOS_STATUS             0x10
	#define GFD_GET_QOS_BW_LIMIT           0x11
	#define GFD_SET_QOS_BW_LIMIT           0x12
	#define GFD_GET_GDT_CONFIG             0x13
	#define GFD_SET_GDT_CONFIG             0x14
    PHYSICAL_SWITCH = 0x51,
	#define IDENTIFY_SWITCH_DEVICE      0x0
	#define GET_PHYSICAL_PORT_STATE     0x1
	#define PHYSICAL_PORT_CONTROL       0x2
	#define SEND_PPB_CXLIO_CONFIG_REQ   0x3
	#define GET_DOMAIN_VALIDATION_SV_STATE     0x4
	#define SET_DOMAIN_VALIDATION_SV           0x5
	#define GET_VCS_DOMAIN_VALIDATION_SV_STATE 0x6
	#define GET_DOMAIN_VALIDATION_SV           0x7
    VIRTUAL_SWITCH = 0x52,
	#define GET_VCS_INFO  0x0
	#define BIND_VPPB     0x1
	#define UNBIND_VPPB   0x2
	#define GENERATE_AER_EVENT 0x3
    MLD_PORT = 0x53,
	#define TUNNEL_MANAGEMENT_COMMAND     0x0
	#define SEND_LD_CXLIO_CONFIG_REQ      0x1
	#define SEND_LD_CXLIO_MEM_REQ         0x2
    MLD_COMPONENTS = 0x54,
	#define GET_LD_INFO            0x0
	#define GET_LD_ALLOCATIONS     0x1
	#define SET_LD_ALLOCATIONS     0x2
	#define GET_QOS_CONTROL        0x3
	#define SET_QOS_CONTROL        0x4
	#define GET_QOS_STATUS         0x5
	#define GET_QOS_ALLOCATED_BW   0x6
	#define SET_QOS_ALLOCATED_BW   0x7
	#define GET_QOS_BW_LIMIT       0x8
	#define SET_QOS_BW_LIMIT       0x9
    MHD = 0x55,
	#define GET_MHD_INFO 0x0
	#define GET_HEAD_INFO 0x1
    DCD_MANAGEMENT = 0x56,
	#define GET_DCD_INFO                0x0
	#define GET_HOST_DC_REGION_CONFIG   0x1
	#define SET_DC_REGION_CONFIG        0x2
	#define GET_DC_REGION_EXTENT_LISTS  0x3
	#define INITIATE_DC_ADD             0x4
	#define INITIATE_DC_RELEASE         0x5
	#define DC_ADD_REFERENCE            0x6
	#define DC_REMOVE_REFERENCE         0x7
	#define DC_LIST_TAGS                0x8
    PBR_SWITCH = 0x57,
	#define IDENTIFY_PBR_SWITCH         0x0
	#define FABRIC_CRAWL_OUT            0x1
	#define GET_PBR_LINK_PARTNER_INFO   0x2
	#define GET_PID_TARGET_LIST         0x3
	#define CONFIGURE_PID_ASSIGNMENT    0x4
	#define GET_PID_BINDING             0x5
	#define CONFIGURE_PID_BINDING       0x6
	#define GET_TABLE_DESCRIPTORS       0x7
	#define GET_DRT                     0x8
	#define SET_DRT                     0x9
	#define GET_RGT                     0xa
	#define SET_RGT                     0xb
	#define GET_LDST_IDT_CAPS           0xc
	#define SET_LDST_IDT_CONFIG         0xd
	#define GET_LDST_SEGMENT_ENTRIES    0xe
	#define SET_LDST_SEGMENT_ENTRIES    0xf
	#define GET_LDST_IDT_DPID_ENTRIES   0x10
	#define SET_LDST_IDT_DPID_ENTRIES   0x11
	#define GET_CID_REROUTER_ENTRIES    0x12
	#define SET_CID_REROUTER_ENTRIES    0x13
	#define GET_LDST_ACCESS_VECTOR      0x14
	#define GET_VCS_LDST_ACCESS_VECTOR  0x15
	#define CONFIGURE_VCS_LDST_ACCESS   0x16
    GAE = 0x58,
	#define GAE_IDENTIFY                0x0
	#define GAE_GET_PID_IRQ_VECTOR      0x1
	#define GAE_GET_PID_ACCESS_VECTORS  0x2
	#define GAE_GET_FAST_IDT_CAPS       0x3
	#define GAE_SET_FAST_IDT_CONFIG     0x4
	#define GAE_GET_FAST_SEGMENT_ENTRIES 0x5
	#define GAE_SET_FAST_SEGMENT_ENTRIES 0x6
	#define GAE_GET_IDT_DPID_ENTRIES    0x7
	#define GAE_SET_IDT_DPID_ENTRIES    0x8
	#define GAE_PROXY_GFD_MGMT_CMD      0x9
	#define GAE_GET_PROXY_THREAD_STATUS 0xa
	#define GAE_CANCEL_PROXY_THREAD     0xb
    GAE_MANAGEMENT = 0x59,
	#define VCS_GAE_IDENTIFY            0x0
	#define VCS_GAE_GET_PID_ACCESS_VECTORS 0x1
	#define VCS_GAE_CONFIGURE_PID_ACCESS 0x2
	#define VCS_GAE_GET_VENDPREFIXL0    0x3
	#define VCS_GAE_SET_VENDPREFIXL0    0x4
};

#if !defined(AF_MCTP)
#define AF_MCTP 45
#endif /* !AF_MCTP */

#if !HAVE_LINUX_MCTP_H
/* As of kernel v5.15, these AF_MCTP-related definitions are provided by
 * linux/mctp.h. Keep this fallback to fail gracefully upon older standard
 * includes.
 * These were all introduced in the same version as AF_MCTP was defined,
 * so we can key off the presence of that.
 */

typedef __u8			mctp_eid_t;

struct mctp_addr {
	mctp_eid_t		s_addr;
};

struct sockaddr_mctp {
	unsigned short int	smctp_family;
	__u16			__smctp_pad0;
	unsigned int		smctp_network;
	struct mctp_addr	smctp_addr;
	__u8			smctp_type;
	__u8			smctp_tag;
	__u8			__smctp_pad1;
};

#define MCTP_NET_ANY		0x0

#define MCTP_ADDR_NULL		0x00
#define MCTP_ADDR_ANY		0xff

#define MCTP_TAG_MASK		0x07
#define MCTP_TAG_OWNER		0x08

#endif /* !HAVE_LINUX_MCTP_H */

#define CXL_MCTP_CATEGORY_REQ 0
#define CXL_MCTP_CATEGORY_RSP 1
/* bits[3:0] of the Message Category byte, CXL r4.0 Table 7-16 */
#define CXL_MCTP_CATEGORY_MASK 0x0f

struct cxlmi_transport_mctp {
	int	nid;
	uint8_t	eid;
	int	sd;
	int	fmapi_sd;
	struct sockaddr_mctp addr;
	struct sockaddr_mctp fmapi_addr;
	uint8_t tag;
};

#define MCTP_TYPE_CXL_FMAPI 0x7
#define MCTP_TYPE_CXL_CCI   0x8

struct cxlmi_ctx {
	FILE *fp;
	int log_level;

	bool log_timestamp;
	struct list_head endpoints; /* all opened endpoints */
	bool probe_enabled; /* probe upon open, default yes */
};

/*
 * Set a minimum time between receiving a response from one command and
 * sending the next request. Some devices may ignore new commands sent too soon
 * after the previous request, so manually insert a delay
 */
#define CXLMI_QUIRK_MIN_INTER_COMMAND_TIME	(1 << 0)

struct cxlmi_notify;

/*
 * The status a reply's CCI message header carries besides its Return Code
 * (CXL r4.0 Table 7-16): set by sanity_check_mctp_rsp() for each reply it
 * checks, so that it is that of the last reply checked, and cleared by
 * send_cmd_cci() before a command is sent and when one fails with an errno
 */
/*
 * Every bit of enum cxlmi_event_notify that CXL r4.0 Tables 8-236 and
 * 8-237 define; Bits[14:5] are Reserved. It is the library's, and no part
 * of its API: it grows with the bits a later revision defines.
 */
#define CXLMI_EVENT_NOTIFY_DEFINED					\
	(CXLMI_EVENT_NOTIFY_INFO | CXLMI_EVENT_NOTIFY_WARN |		\
	 CXLMI_EVENT_NOTIFY_FAIL | CXLMI_EVENT_NOTIFY_FATAL |		\
	 CXLMI_EVENT_NOTIFY_DCD | CXLMI_EVENT_NOTIFY_BG_OP)

struct cxlmi_reply_status {
	bool valid;
	bool bo;
	uint16_t vendor_status;
};

/*
 * The command IDs of the Linux mailbox ioctl's named commands, those of
 * the enum in include/uapi/linux/cxl_mem.h, which only grows at its end.
 * They are spelled out here: the header the library is built with can be
 * older than the kernel it runs on, and the poison and scan media ones
 * were renamed CXL_MEM_DEPRECATED_ID_* in Linux 6.4.
 */
enum {
	CXLMI_IOCTL_ID_INVALID = 0,
	CXLMI_IOCTL_ID_IDENTIFY = 1,
	CXLMI_IOCTL_ID_RAW = 2,
	CXLMI_IOCTL_ID_GET_SUPPORTED_LOGS = 3,
	CXLMI_IOCTL_ID_GET_FW_INFO = 4,
	CXLMI_IOCTL_ID_GET_PARTITION_INFO = 5,
	CXLMI_IOCTL_ID_GET_LSA = 6,
	CXLMI_IOCTL_ID_GET_HEALTH_INFO = 7,
	CXLMI_IOCTL_ID_GET_LOG = 8,
	CXLMI_IOCTL_ID_SET_PARTITION_INFO = 9,
	CXLMI_IOCTL_ID_SET_LSA = 10,
	CXLMI_IOCTL_ID_GET_ALERT_CONFIG = 11,
	CXLMI_IOCTL_ID_SET_ALERT_CONFIG = 12,
	CXLMI_IOCTL_ID_GET_SHUTDOWN_STATE = 13,
	CXLMI_IOCTL_ID_SET_SHUTDOWN_STATE = 14,
	CXLMI_IOCTL_ID_GET_POISON = 15,
	CXLMI_IOCTL_ID_INJECT_POISON = 16,
	CXLMI_IOCTL_ID_CLEAR_POISON = 17,
	CXLMI_IOCTL_ID_GET_SCAN_MEDIA_CAPS = 18,
	CXLMI_IOCTL_ID_SCAN_MEDIA = 19,
	CXLMI_IOCTL_ID_GET_SCAN_MEDIA = 20,
	CXLMI_IOCTL_ID_GET_TIMESTAMP = 21,
	CXLMI_IOCTL_ID_GET_LOG_CAPS = 22,
	CXLMI_IOCTL_ID_CLEAR_LOG = 23,
	CXLMI_IOCTL_ID_GET_SUP_LOG_SUBLIST = 24,
	CXLMI_IOCTL_ID_NR	/* one past the last the library knows */
};

/* a named command the kernel listed for an ioctl endpoint */
struct cxlmi_ioctl_named {
	bool listed;
	uint32_t size_in;	/* the input size it takes, ~0: any */
};

struct cxlmi_endpoint {
	struct cxlmi_ctx *ctx;
	enum cxlmi_transport transport;

	/* mctp */
	void *transport_data;

	/* ioctl (primary mbox) */
	int fd;
	char *devname;
	/*
	 * by command ID, those of the kernel's named commands that
	 * CXL_MEM_QUERY_COMMANDS listed at open: their opcodes are sent by
	 * that ID, any other as a raw command
	 */
	struct cxlmi_ioctl_named ioctl_named[CXLMI_IOCTL_ID_NR];
	/* the memdev's payload_max, once read; 0 until then */
	size_t ioctl_payload_max;

	bool has_fmapi;

	struct list_node entry;
	unsigned int timeout_ms;
	unsigned long quirks;

	/* inter-command delay, for CXLMI_QUIRK_MIN_INTER_COMMAND_TIME */
	unsigned int inter_command_us;
	struct timespec last_resp_time;
	bool last_resp_time_valid;

	/* the Event Notification listener, once cxlmi_notify_enable() opens it */
	struct cxlmi_notify *notify;

	/* the application's, from cxlmi_endpoint_set_userdata(): never freed */
	void *userdata;

	/* the proxy buffer, from cxlmi_endpoint_set_proxy_buffer() */
	void *proxy_va;
	uint64_t proxy_bus_addr;
	size_t proxy_len;

	/*
	 * the next Message Tag of a request sent other than directly over
	 * MCTP, which has its own: one through a tunnel, or to the mock
	 */
	uint8_t tag;

	/* the last reply's status, for cxlmi_endpoint_get_last_status() */
	struct cxlmi_reply_status last_status;
};

#if (LOG_FUNCNAME == 1)
#define __cxlmi_log_func __func__
#else
#define __cxlmi_log_func NULL
#endif

void __attribute__((format(printf, 4, 5)))
cxlmi__msg(struct cxlmi_ctx *c, int lvl, const char *func, const char *format, ...);

/* Messages above this level are compiled out */
#define MAX_LOGLEVEL LOG_DEBUG

#define cxlmi_msg(c, lvl, format, ...)					\
	do {								\
		if ((lvl) <= MAX_LOGLEVEL)				\
			cxlmi__msg(c, lvl, __cxlmi_log_func,		\
				   format, ##__VA_ARGS__);		\
	} while (0)


/*
 * CXL r4.0 Table 7-16: Message Payload Length is 21 bits. Bytes 5-6
 * hold bits [15:0]; byte 7 holds bits [20:16] in its low five bits,
 * with the Background Operation flag in bit 7.
 */
#define CXLMI_CCI_PL_LENGTH_HI_MASK	0x1f
/* byte 7 Bit[7], of pl_length[2]: Background Operation (BO) */
#define CXLMI_CCI_BO			0x80
/* the longest payload that Message Payload Length[20:0] can give */
#define CXLMI_CCI_PL_LENGTH_MAX		0x1fffff
/*
 * The longest Message Payload of a CXL message over MCTP: DSP0234 and
 * DSP0281 1.0.0, Section 7.5, "a maximum of 1024 bytes for the CXL ...
 * message payload"
 */
#define CXLMI_MCTP_PL_MAX		1024

/* a 3-byte little-endian field, such as a count, in CPU order */
static inline uint32_t get_le24(const uint8_t *p)
{
	return p[0] | (p[1] << 8) | ((uint32_t)p[2] << 16);
}

static inline uint32_t cci_msg_pl_length(const struct cxlmi_cci_msg *msg)
{
	return msg->pl_length[0] | (msg->pl_length[1] << 8) |
	       ((msg->pl_length[2] & CXLMI_CCI_PL_LENGTH_HI_MASK) << 16);
}

static inline void cci_msg_set_pl_length(struct cxlmi_cci_msg *msg,
					 size_t pl_length)
{
	msg->pl_length[0] = pl_length & 0xff;
	msg->pl_length[1] = (pl_length >> 8) & 0xff;
	msg->pl_length[2] = (pl_length >> 16) & CXLMI_CCI_PL_LENGTH_HI_MASK;
}

/*
 * The functions below are shared by the library's files, so cannot be
 * static. Hidden visibility keeps them out of what the shared library
 * exports, but in the static archive they are global, and part of each
 * program that links it: give them the library's prefix, cxlmi__ for what
 * is not its API, so that they cannot collide with a name of the program,
 * or of another library it links. ccan's get it in config.h (meson.build).
 * The archive-symbols test checks the archive defines no other global.
 * These are object-like macros: an identifier of the same name anywhere
 * in a file that includes this header, a struct member or a local too,
 * is renamed with them, so do not use these names for anything else.
 */
#define arm_cci_request		cxlmi__arm_cci_request
#define send_cmd_cci		cxlmi__send_cmd_cci
#define sanity_check_mctp_rsp	cxlmi__sanity_check_mctp_rsp
#define cci_rsp_deliver		cxlmi__cci_rsp_deliver
#define notify_close		cxlmi__notify_close
#define notify_mock_inject	cxlmi__notify_mock_inject
#define send_mock_cmd		cxlmi__send_mock_cmd
#define mock_get_mctp_addr	cxlmi__mock_get_mctp_addr
#define mock_record_ack		cxlmi__mock_record_ack
#define mock_close		cxlmi__mock_close

/* for commands.c */
struct cxlmi_tunnel_info;
void arm_cci_request(struct cxlmi_endpoint *ep, struct cxlmi_cci_msg *req,
		     size_t req_pl_sz, uint8_t cmdset, uint8_t cmd);
int send_cmd_cci(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		 struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		 struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		 size_t rsp_msg_sz_min);

/*
 * for mock.c: check a reply as the MCTP transport receives it, the whole
 * len bytes of it; -EPROTO if it fails. Then give the command as much of
 * it as its buffer holds.
 */
int sanity_check_mctp_rsp(struct cxlmi_endpoint *ep,
			  struct cxlmi_cci_msg *req, struct cxlmi_cci_msg *rsp,
			  size_t len, size_t min_length);
void cci_rsp_deliver(struct cxlmi_cci_msg *rsp, size_t rsp_sz,
		     const struct cxlmi_cci_msg *whole, size_t len);

/* for notify.c: the Event Notification listener of an endpoint */
void notify_close(struct cxlmi_endpoint *ep);
int notify_mock_inject(struct cxlmi_endpoint *ep, uint8_t mctp_type,
		       uint8_t mctp_tag, const void *msg, size_t len);

/* for the mock transport, mock.c: the mock API is in cxlmi/mock.h */
bool cxlmi_is_mock_endpoint(const struct cxlmi_endpoint *ep);
int send_mock_cmd(struct cxlmi_endpoint *ep, struct cxlmi_tunnel_info *ti,
		  struct cxlmi_cci_msg *req_msg, size_t req_msg_sz,
		  struct cxlmi_cci_msg *rsp_msg, size_t rsp_msg_sz,
		  size_t rsp_msg_sz_min);
/* The MCTP address a test gave a mock endpoint: -EINVAL if none */
int mock_get_mctp_addr(const struct cxlmi_endpoint *ep, unsigned int *net,
		       uint8_t *eid);
/* Record a response the Event Notification listener of @ep sent */
void mock_record_ack(struct cxlmi_endpoint *ep, uint8_t mctp_type,
		     uint8_t mctp_tag, const void *msg, size_t len);
void mock_close(struct cxlmi_endpoint *ep);

#endif /* _LIBCXLMI_PRIVATE_H */
