// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libcxlmi.
 */
#ifndef LIBCXLMI_H
#define LIBCXLMI_H

#include <stddef.h>
#include <stdio.h>

#include "cxlmi/api-types.h"
#include "cxlmi/log.h"

#ifdef __cplusplus
extern "C" {
#endif

struct cxlmi_ctx;
struct cxlmi_endpoint;

/**
 * cxlmi_new_ctx() - Create top-level context handle.
 * @fp:		File descriptor for logging messages
 * @log_level:	Logging level to use (standard syslog)
 *
 * Create the top-level library handle for tracking subsequent
 * endpoint objects.
 *
 * Return: new context object, or NULL with errno set to ENOMEM.
 *
 * See &cxlmi_free_ctx.
 */
struct cxlmi_ctx *cxlmi_new_ctx(FILE *fp, int log_level);

/**
 * cxlmi_free_ctx() - Free context object.
 * @ctx: context to free
 *
 * This function automatically closes and frees all endpoints that were
 * created under this context. It is safe to call this function even if
 * endpoints have not been explicitly closed with cxlmi_close().
 *
 * See &cxlmi_new_ctx.
 */
void cxlmi_free_ctx(struct cxlmi_ctx *ctx);

/**
 * cxlmi_open_mctp() - Create an endpoint using a MCTP connection.
 * @ctx: library context object to create under
 * @netid: MCTP network ID on this system
 * @eid: MCTP endpoint ID
 *
 * Transport-specific endpoint initialization for connected endpoints.
 *
 * Return: New endpoint object for @netid & @eid, or NULL with errno set:
 * EINVAL for no @ctx, EEXIST if @ctx has that endpoint open, that of
 * socket(2), such as EAFNOSUPPORT for a kernel without AF_MCTP, or ENOMEM.
 *
 * See &cxlmi_close
 */
struct cxlmi_endpoint *cxlmi_open_mctp(struct cxlmi_ctx *ctx,
				       unsigned int net, uint8_t eid);

/**
 * cxlmi_scan_mctp() - look for MCTP-connected CXL endpoints.
 * @ctx: library context object to create under
 *
 * Description: This function queries the system MCTP daemon ("mctpd") over
 * D-Bus, to find MCTP endpoints that report support for CXL over MCTP.
 *
 * This requires libcxlmi to be compiled with D-Bus support; if not, this
 * returns -EOPNOTSUPP.
 *
 * Both the OpenBMC D-Bus names (mctpd up to v1.1) and the Code Construct
 * ones (mctpd v2.0 and later) are tried, starting with the one selected by
 * the mctpd build option.
 *
 * This may be called again on the same context, eg. to pick up endpoints
 * that have appeared since: endpoints that are already open are left alone.
 *
 * Return: The number of MCTP endpoints opened by this scan, or a negative
 * errno: -EINVAL for no @ctx, -EOPNOTSUPP without D-Bus support,
 * -ECONNREFUSED if there is no system bus or no mctpd on it, -ETIMEDOUT if
 * mctpd does not answer in time, -EACCES if the bus does not let the
 * caller ask, -EIO for another D-Bus error, -ENOMEM, -EPROTO for a reply
 * that is not what mctpd sends, -ENOENT for a CXL endpoint without an EID
 * or NetworkId, or that of cxlmi_open_mctp() for one that cannot be
 * opened. The scan stops at the first such endpoint.
 *
 * See &cxlmi_open_mctp
 */
int cxlmi_scan_mctp(struct cxlmi_ctx *ctx);

/**
 * cxlmi_open() - Create an endpoint to send commands over a Mailbox.
 * @ctx: library context object to create under
 * @devname: cxl device to open (/under dev/cxl/<device>)
 *
 * Mailbox-specific (ioctl) endpoint initialization.
 *
 * Return: New endpoint object for @devname, or NULL with errno set: EINVAL
 * for no @ctx or @devname, EEXIST if @ctx has @devname open, that of
 * open(2), or ENOMEM.
 *
 * See &cxlmi_close
 */
struct cxlmi_endpoint *cxlmi_open(struct cxlmi_ctx *ctx, const char *devname);

/**
 * cxlmi_scan() - look for ioctl-connected CXL endpoints.
 * @ctx: library context object to create under
 *
 * Description: This function scans the /dev/cxl/ directory to find CXL
 * devices that can be accessed via ioctl interface. Each found device
 * will be opened using cxlmi_open().
 *
 * This may be called again on the same context, eg. to pick up devices
 * that have appeared since: devices that are already open are left alone.
 *
 * Return: The number of ioctl endpoints opened by this scan, 0 if there
 * is no /dev/cxl/, or a negative errno: -EINVAL for no @ctx, or that of
 * opendir(3) if /dev/cxl/ cannot be read.
 * A device that cannot be opened is skipped, and not counted.
 *
 * See &cxlmi_open
 */
int cxlmi_scan(struct cxlmi_ctx *ctx);

/**
 * cxlmi_close() - Close an endpoint connection and release resources
 *
 * @ep: Endpoint object to close
 *
 * See &cxlmi_open, &cxlmi_open_mctp
 */
void cxlmi_close(struct cxlmi_endpoint *ep);

/**
 * cxlmi_set_probe_enabled() - enable/disable the probe for new endpoints
 * @ctx: &cxlmi_ctx object
 * @enabled: whether to probe new endpoints
 *
 * Controls whether newly-created endpoints are probed upon creation.
 * Defaults to enabled, which results in some initial messaging with the
 * endpoint to determine model-specific details, such as CXL component type.
 *
 * Probing an endpoint is what cxlmi_endpoint_probe() does, but a probe that
 * fails when the endpoint is opened does not fail the open: the endpoint is
 * opened with FM-API off, until a probe succeeds or
 * cxlmi_endpoint_enable_fmapi() enables it. With probing disabled, an
 * endpoint is opened with FM-API off, and nothing is sent to it.
 */
void cxlmi_set_probe_enabled(struct cxlmi_ctx *ctx, bool enabled);

/**
 * cxlmi_endpoint_probe() - probe an endpoint now
 * @ep: endpoint object
 *
 * Probes @ep as when it is opened with probing enabled, whatever
 * cxlmi_set_probe_enabled() was set to: over MCTP, it sends Identify (CXL
 * r4.0 Section 8.2.10.1.1), and if the Component Type is a Switch (00h) or
 * a Type 3 Device (03h), enables FM-API, as cxlmi_endpoint_enable_fmapi()
 * does, also if it was disabled. A GFD (04h) or a reserved type leaves
 * FM-API as it was. On an endpoint opened with cxlmi_open(), nothing is
 * sent and FM-API is enabled, as when it is opened: Identify is prohibited
 * on the mailboxes of a Type 1/2/3 Device (Table 8-215, PMB), and which
 * component a mailbox is of is not known to the library.
 *
 * The probe only enables FM-API: one that fails leaves it as it was, and
 * it is not retried. "A component that is not ready to process commands
 * shall return Retry Required" (Section 8.2.10.1.1), and after a command
 * timeout "the requester may retransmit the request" (Section 9.20.2):
 * whether and when to probe again is up to the application.
 *
 * Return: 0 on success, the return code Identify was answered with if not
 * Success, such as CXLMI_RET_RETRY or CXLMI_RET_INTERNAL, or a negative
 * errno: -EINVAL for no @ep, -ETIMEDOUT if no reply came within the
 * endpoint's timeout, that of a failed send or a malformed reply, such as
 * -EPROTO, or that of socket(2) if the FM-API socket cannot be opened.
 */
int cxlmi_endpoint_probe(struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_get_timeout - get the current timeout value for CXL
 * responses
 * @ep: endpoint object
 *
 * Returns the current timeout value, in milliseconds, for this endpoint.
 * For no @ep, it returns 0 with errno set to EINVAL: an unsigned value
 * cannot be a negative errno.
 */
unsigned int cxlmi_endpoint_get_timeout(struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_set_timeout - set a timeout for CXL responses
 * @ep: endpoint object
 * @timeout_ms: Timeout for responses, given in milliseconds; 0 waits for ever
 *
 * Over MCTP the default is 3000 ms: a component has 2 s to start its reply
 * (CXL r4.0 Section 9.20.2), and the requester must allow for the round
 * trip as well. The maximum is 6000 ms, for which the kernel keeps a
 * request's tag: a reply that comes later is dropped by the kernel. So over
 * MCTP, 0 waits for ever for a reply that was lost, where 6000 ms waits as
 * long as one can still come.
 *
 * Return: 0, or -EINVAL if @ep is NULL or, over MCTP, @timeout_ms is above
 * the maximum; the timeout is then left as it was.
 *
 * Over MCTP, a command waits at most this long from when it is sent. A reply
 * that comes after its command timed out is skipped by a later command, as
 * a reply to another request: it does not count as that command's reply.
 */
int cxlmi_endpoint_set_timeout(struct cxlmi_endpoint *ep,
			       unsigned int timeout_ms);

/**
 * cxlmi_endpoint_set_proxy_buffer - give a GAE endpoint memory to proxy
 * commands through
 * @ep: endpoint object, a switch Mailbox CCI operating as a GAE
 * @va: the buffer, as this process reaches it, or NULL for none
 * @bus_addr: the buffer, as the GAE reaches it: its bus address, a
 *	multiple of 4
 * @len: its size, at least CXLMI_PROXY_BUFFER_MIN bytes, or 0 for none
 *
 * A command sent through a %CXLMI_TUNNEL_HOP_GAE_PROXY hop goes to the
 * G-FAM Device the hop names in a Proxy GFD Management Command (5809h),
 * CXL r4.0 Section 7.7.14.10: the library writes its request, a CCI
 * message, at the start of the buffer, and the GAE writes the GFD's
 * response at CXLMI_PROXY_BUFFER_RSP_OFFSET. The buffer must be memory
 * the GAE can read and write by DMA at @bus_addr, coherent with this
 * process's view of it at @va, for as long as it is set: the library can
 * neither get such memory nor check it. Each message is at most
 * CXLMI_GAE_PROXY_MAX_MSG bytes, header included: a command "of size up
 * to 1024B" (Section 3.1.11.1), and a response of the length the
 * DCReq-Last VDM's SeqLen gives, at most 256 DWORDs (Sections 3.1.11.4
 * and 3.1.11.5). A
 * buffer of CXLMI_PROXY_BUFFER_SIZE bytes has room for the largest
 * response; a smaller one limits the responses the GFD may return.
 *
 * The counts of a list command, such as the Extent Count of 4904h or the
 * Max Tags of 490Bh, are not brought down to what the room holds: the
 * caller asks for no more than fits. With CXLMI_PROXY_BUFFER_SIZE, a 4904h
 * response holds at most 24 extents, (400h - 0Ch - 18h) / 28h. The GAE is
 * given all of the room as Maximum Response Size, so that a response
 * longer than the command knows, with fields appended by a later revision
 * (CXL r4.0 Section 8.2.10), is written whole, and taken. The GFD sends a
 * response "up to total length of Max_Rsp_Len" (Section 3.1.11.1, step
 * 6): one whose header says it is longer than the room was cut, cannot be
 * checked, and fails with -EPROTO, if the GFD does not refuse the command
 * itself (CXL r4.0 does not say which it does).
 *
 * A proxied command is sent as follows, and fails as each step says:
 *
 * 1. Its request is checked to fit the buffer, and the response it needs
 *    at least: if not, -E2BIG, and nothing is sent.
 * 2. The request is written, the response header cleared, and 5809h sent.
 *    A return code of 5809h, such as Invalid Input (a proxy thread to the
 *    GFD is already outstanding) or Resources Exhausted, is returned as
 *    it is: it is not retried.
 * 3. Get Proxy Thread Status (580Ah) is sent until the thread is no longer
 *    in progress, or until the endpoint's timeout, counted from the reply
 *    to 5809h, has passed (0 waits for ever); the command then fails with
 *    -ETIMEDOUT. The timeout is checked between polls, and each 580Ah may
 *    take up to the timeout of its own, as may the 580Bh that follows: a
 *    proxied command that times out can take two to three times as long.
 * 4. The response, as long as its header says, is checked as one
 *    received from the GFD directly would be: one that does not answer
 *    the request (its tag, opcode or category), that is shorter than the
 *    command needs, or longer than the room given, fails with -EPROTO, as
 *    does none at all. The GFD's return code
 *    is returned as for any command. Over the ioctl the tag of every
 *    request is 0, so the check cannot tell a late response of an earlier
 *    thread to the same opcode, whose 580Bh failed, from this command's.
 *
 * If the thread was started but not seen to complete, because of the
 * timeout or a failed 580Ah, a Cancel Proxy Thread (580Bh) is sent before
 * the command fails with that error: the GAE then discards the thread, so
 * that it neither writes the buffer later nor refuses the next command to
 * the GFD as a second outstanding thread. The GFD may or may not have run
 * the command. If 580Bh fails too, which is logged, the GAE may still
 * write the buffer until the thread completes.
 *
 * Commands to one endpoint are not to be sent concurrently, as for any
 * endpoint; with a proxy buffer, its memory too is used by one at a time.
 *
 * Return: 0; or -EINVAL for no @ep, a @va without a @len or a @len without
 * a @va, a @len that is less than CXLMI_PROXY_BUFFER_MIN, or a @va or
 * @bus_addr that is not a multiple of 4. The buffer is then left as it was.
 */
int cxlmi_endpoint_set_proxy_buffer(struct cxlmi_endpoint *ep, void *va,
				    uint64_t bus_addr, size_t len);

/*
 * The proxy buffer of cxlmi_endpoint_set_proxy_buffer(): the request at 0,
 * the response at CXLMI_PROXY_BUFFER_RSP_OFFSET. At least a response
 * header (12 bytes) must fit, and CXLMI_PROXY_BUFFER_SIZE fits the largest
 * response.
 */
#define CXLMI_PROXY_BUFFER_RSP_OFFSET	0x400
#define CXLMI_PROXY_BUFFER_MIN		(CXLMI_PROXY_BUFFER_RSP_OFFSET + 12)
#define CXLMI_PROXY_BUFFER_SIZE		0x800

/**
 * cxlmi_endpoint_get_mctp_addr - get the MCTP address of an endpoint
 * @ep: endpoint object
 * @net: MCTP network the endpoint was opened on (may be NULL)
 * @eid: its Endpoint ID (may be NULL)
 *
 * The address a message from the endpoint comes from, such as an MCTP
 * Event Notification it sends: what tells which endpoint sent it. An
 * endpoint opened on MCTP_NET_ANY (0) reports 0, where a message from it
 * comes from the network the kernel chose: 0 then matches any network.
 *
 * Return: 0 for an endpoint reached over MCTP, or -EINVAL for one that is
 * not, such as one opened with cxlmi_open().
 */
int cxlmi_endpoint_get_mctp_addr(struct cxlmi_endpoint *ep,
				 unsigned int *net, uint8_t *eid);

/**
 * cxlmi_endpoint_get_last_status - get the status of the last reply
 * @ep: endpoint object
 * @bo: set to the Background Operation (BO) bit of the reply (may be NULL)
 * @vendor_status: set to its Vendor Specific Extended Status (may be NULL)
 *
 * The BO bit and Vendor Specific Extended Status of the CCI message header
 * (CXL r4.0 Table 7-16, as defined for the Mailbox Status register in
 * Section 8.2.9.4.6) of the reply to the last command sent on @ep: of the
 * reply whose Return Code the command returned, whether it succeeded or
 * not. Of a tunneled command, that is the command's own reply, or the
 * reply of the hop that failed; of a command proxied through a GAE, the
 * GFD's response, or the reply of the GAE command that failed.
 *
 * A reply the transport took, whose payload the command then refuses
 * (-EPROTO, -EOVERFLOW), still has them.
 *
 * Return: 0; -EINVAL for no @ep; or -ENODATA if the last command had no
 * such reply: none was sent yet; it failed with an errno before a reply
 * came, or the transport refused its reply (it is not a response to the
 * command, or its length does not add up); or it was sent directly over
 * the Linux mailbox ioctl, which returns no more than the return code (so
 * does it for the first hop of a tunnel: through one whose first hop
 * fails, there is none either). A mock endpoint has them only in strict
 * mode (cxlmi_mock_set_strict()).
 */
int cxlmi_endpoint_get_last_status(const struct cxlmi_endpoint *ep, bool *bo,
				   uint16_t *vendor_status);

/**
 * enum cxlmi_transport - How an endpoint is reached
 * @CXLMI_TRANSPORT_IOCTL: The primary mailbox of a Linux CXL memory device,
 *	through the kernel's ioctl: opened with cxlmi_open() or cxlmi_scan().
 * @CXLMI_TRANSPORT_MCTP: CXL over MCTP, on AF_MCTP sockets: opened with
 *	cxlmi_open_mctp() or cxlmi_scan_mctp().
 * @CXLMI_TRANSPORT_MOCK: A mock endpoint, opened with cxlmi_open_mock()
 *	of <cxlmi/mock.h>.
 */
enum cxlmi_transport {
	CXLMI_TRANSPORT_IOCTL = 0,
	CXLMI_TRANSPORT_MCTP = 1,
	CXLMI_TRANSPORT_MOCK = 2,
};

/**
 * cxlmi_endpoint_get_transport - get how an endpoint is reached
 * @ep: endpoint object
 *
 * A mock endpoint is %CXLMI_TRANSPORT_MOCK, also once
 * cxlmi_mock_set_mctp_addr() has given it an MCTP address.
 *
 * Return: the &enum cxlmi_transport of @ep, or -EINVAL for no @ep.
 */
int cxlmi_endpoint_get_transport(const struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_get_devname - get the device an ioctl endpoint was opened on
 * @ep: endpoint object
 *
 * The name under /dev/cxl/ that cxlmi_open() was given, or that
 * cxlmi_scan() found, such as "mem0". It is valid until @ep is closed.
 *
 * Return: the device name, or NULL with errno set to EINVAL for no @ep or
 * an endpoint that is not %CXLMI_TRANSPORT_IOCTL.
 */
const char *cxlmi_endpoint_get_devname(const struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_desc - describe an endpoint, for people
 * @ep: endpoint object
 *
 * The transport, then where the endpoint is on it:
 *
 * - "ioctl: <devname>", e.g. "ioctl: mem0"
 * - "mctp: net <net> eid <eid>", e.g. "mctp: net 1 eid 9", in decimal, as
 *   cxlmi_endpoint_get_mctp_addr() reports them
 * - "mock: net <net> eid <eid>" for a mock endpoint that
 *   cxlmi_mock_set_mctp_addr() gave an address, else "mock endpoint"
 *
 * The string is allocated during the call: the caller free()s it. errno is
 * left as it was unless it fails, so that it can name the endpoint in a
 * log of an error.
 *
 * Return: the description, or NULL with errno set: EINVAL for no @ep, or
 * ENOMEM.
 */
char *cxlmi_endpoint_desc(const struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_set_userdata - attach application data to an endpoint
 * @ep: endpoint object
 * @data: the application's data, or NULL
 *
 * Keeps @data with @ep, for cxlmi_endpoint_get_userdata(), such as the
 * application's own state for the endpoint: an endpoint found with
 * cxlmi_for_each_endpoint(), or given to a &cxlmi_notify_handler_t, then
 * leads to it. Setting it again replaces it. With no @ep it does nothing.
 *
 * libcxlmi never reads, writes or frees @data. cxlmi_close() and
 * cxlmi_free_ctx() drop it with the endpoint: release it first, e.g. for
 * each endpoint of cxlmi_for_each_endpoint() before cxlmi_free_ctx().
 */
void cxlmi_endpoint_set_userdata(struct cxlmi_endpoint *ep, void *data);

/**
 * cxlmi_endpoint_get_userdata - get the application data of an endpoint
 * @ep: endpoint object
 *
 * Return: what cxlmi_endpoint_set_userdata() last set, NULL if it was not
 * called; or NULL with errno set to EINVAL for no @ep.
 */
void *cxlmi_endpoint_get_userdata(const struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_has_fmapi - determine whether or not the underlying
 * the library can send FM-API commands.
 * @ep: endpoint object
 *
 * Returns true if FM-API is enabled on this endpoint: by its probe (see
 * cxlmi_endpoint_probe()) or by cxlmi_endpoint_enable_fmapi(). Otherwise,
 * including after a probe that failed, false.
 **/
bool cxlmi_endpoint_has_fmapi(struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_enable_fmapi - attempt to enable FM-API command set.
 * @ep: endpoint object
 *
 * Allows FM-API commands to be used, without asking the component whether
 * it supports them, as cxlmi_endpoint_probe() does: for an endpoint opened
 * with probing disabled, or whose probe failed, when the application knows
 * the component has FM-API. On an MCTP endpoint this opens the socket
 * FM-API commands are sent on.
 * On an endpoint with FM-API already enabled, it does nothing.
 *
 * Return: 0 on success, also if FM-API was already enabled, or a negative
 * errno: -EINVAL for no @ep, or that of socket(2) if the FM-API socket of
 * an MCTP endpoint cannot be opened, such as -EAFNOSUPPORT for a kernel
 * without AF_MCTP or -EMFILE.
 **/
int cxlmi_endpoint_enable_fmapi(struct cxlmi_endpoint *ep);

/**
 * cxlmi_endpoint_disable_fmapi - disable the FM-API command set.
 * @ep: endpoint object
 *
 * On an MCTP endpoint this closes the FM-API socket. On an endpoint with
 * FM-API already disabled, it does nothing.
 *
 * Return: 0 on success, also if FM-API was already disabled, or -EINVAL
 * for no @ep.
 **/
int cxlmi_endpoint_disable_fmapi(struct cxlmi_endpoint *ep);


/**
 * cxlmi_first_endpoint - Start endpoint iterator
 * @ctx: &cxlmi_ctx object
 *
 * Return: first endpoint object under this context, or NULL if no endpoints
 *         are present. This library does not guarantee any order upon endpoint
 *         enumeration.
 *
 * See: &cxlmi_next_endpoint, &cxlmi_for_each_endpoint
 */
struct cxlmi_endpoint *cxlmi_first_endpoint(struct cxlmi_ctx *ctx);

/**
 * cxlmi_next_endpoint - Continue endpoint iterator
 * @ctx: &cxlmi_ctx object
 * @ep: &cxlmi_endpoint current position of iterator
 *
 * Return: next endpoint object after @e under this root, or NULL
 *         if no further endpoints are present.
 *
 * See: &cxlmi_first_endpoint, &cxlmi_for_each_endpoint
 */
 struct cxlmi_endpoint *cxlmi_next_endpoint(struct cxlmi_ctx *ctx,
					    struct cxlmi_endpoint *ep);
/**
 * cxlmi_for_each_endpoint - Iterator for endpoints.
 * @m: &cxlmi_ctx containing endpoints
 * @e: &cxlmi_endpoint object, set on each iteration
 */
#define cxlmi_for_each_endpoint(m, e)			\
	for (e = cxlmi_first_endpoint(m); e != NULL;	\
	     e = cxlmi_next_endpoint(m, e))

/**
 * cxlmi_for_each_endpoint_safe - Iterator for endpoints, allowing
 * deletion during traversal
 * @m: &cxlmi_ctx containing endpoints
 * @e: &cxlmi_endpoint object, set on each iteration
 * @_e: &cxlmi_endpoint object used as temporary storage
 */
#define cxlmi_for_each_endpoint_safe(m, e, _e)				\
	for (e = cxlmi_first_endpoint(m), _e = cxlmi_next_endpoint(m, e); \
	     e != NULL;							\
	     e = _e, _e = cxlmi_next_endpoint(m, e))

/**
 * enum cxlmi_cmd_retcode - CXL-defined Command Return Codes
 * @CXLMI_RET_SUCCESS: 0000h Success: the command successfully completed.
 * @CXLMI_RET_BACKGROUND: 0001h Background Command Started: the background
 *	command successfully started.
 * @CXLMI_RET_INPUT: 0002h Invalid Input: a command input was invalid.
 * @CXLMI_RET_UNSUPPORTED: 0003h Unsupported: the command is not supported.
 * @CXLMI_RET_INTERNAL: 0004h Internal Error: the command was not completed
 *	because of an internal device error.
 * @CXLMI_RET_RETRY: 0005h Retry Required: the command was not completed
 *	because of a temporary error. An optional single retry may resolve
 *	the issue.
 * @CXLMI_RET_BUSY: 0006h Busy: the device is currently busy processing a
 *	background operation. Wait until background command completes and
 *	then retry the command.
 * @CXLMI_RET_MEDIADISABLED: 0007h Media Disabled: the command could not be
 *	completed because it requires media access and media is disabled.
 * @CXLMI_RET_FWINPROGRESS: 0008h FW Transfer in Progress: only one FW package
 *	can be transferred at a time. Complete the current FW package transfer
 *	before starting a new one.
 * @CXLMI_RET_FWOOO: 0009h FW Transfer Out of Order: the FW package transfer
 *	was aborted because the FW package content was transferred out of
 *	order.
 * @CXLMI_RET_FWAUTH: 000Ah FW Verification Failed: the FW package was not
 *	saved to the device because the FW package verification failed.
 * @CXLMI_RET_FWSLOT: 000Bh Invalid Slot: the FW slot specified is not
 *	supported or not valid for the requested operation.
 * @CXLMI_RET_FWROLLBACK: 000Ch Activation Failed, FW Rolled Back: the new FW
 *	failed to activate and rolled back to the previous active FW.
 * @CXLMI_RET_FWRESET: 000Dh Activation Failed, Cold Reset Required: the new
 *	FW failed to activate. A Cold Reset is required.
 * @CXLMI_RET_HANDLE: 000Eh Invalid Handle: one or more Event Record Handles
 *	were invalid or specified out of order.
 * @CXLMI_RET_PADDR: 000Fh Invalid Physical Address: the physical address
 *	specified is invalid.
 * @CXLMI_RET_POISONLMT: 0010h Inject Poison Limit Reached: the device's limit
 *	on allowed poison injection has been reached. Clear injected poison
 *	requests before attempting to inject more.
 * @CXLMI_RET_MEDIAFAILURE: 0011h Permanent Media Failure: the device could not
 *	clear poison because of a permanent issue with the media.
 * @CXLMI_RET_ABORT: 0012h Aborted: the background command was aborted by the
 *	device, either on its own or as a result of a Request Abort Background
 *	Operation command.
 * @CXLMI_RET_SECURITY: 0013h Invalid Security State: the command is invalid
 *	in the current security state.
 * @CXLMI_RET_PASSPHRASE: 0014h Incorrect Passphrase: the passphrase does not
 *	match the currently set passphrase.
 * @CXLMI_RET_MBUNSUPPORTED: 0015h Unsupported Mailbox or CCI: the command is
 *	not supported on the mailbox or CCI it was issued on.
 * @CXLMI_RET_PAYLOADLEN: 0016h Invalid Payload Length: the input payload
 *	length specified for the command is invalid or exceeds the
 *	component's Maximum Supported Message Size. The device is required to
 *	perform this check prior to processing any command defined in the
 *	specification. The library does not check a request against that
 *	size (see cxlmi_cmd_identify()).
 * @CXLMI_RET_LOG: 0017h Invalid Log: the log page is not supported or not
 *	valid.
 * @CXLMI_RET_INTERRUPTED: 0018h Interrupted: the command could not be
 *	successfully completed because of an asynchronous event.
 * @CXLMI_RET_FEATUREVERSION: 0019h Unsupported Feature Version: the Feature
 *	version in the input payload is not supported.
 * @CXLMI_RET_FEATURESELVALUE: 001Ah Unsupported Feature Selection Value: the
 *	selection value in the input payload is not supported.
 * @CXLMI_RET_FEATURETRANSFERIP: 001Bh Feature Transfer in Progress: only one
 *	Feature data can be transferred at a time for each Feature. Complete
 *	the current Feature data transfer before starting a new one.
 * @CXLMI_RET_FEATURETRANSFEROOO: 001Ch Feature Transfer Out of Order: the
 *	Feature data transfer was aborted because the Feature data content
 *	was transferred out of order.
 * @CXLMI_RET_RESOURCEEXHAUSTED: 001Dh Resources Exhausted: the Device cannot
 *	perform the operation because resources are exhausted.
 * @CXLMI_RET_EXTENT_LIST: 001Eh Invalid Extent List: the Dynamic Capacity
 *	Extent List contains invalid starting DPA and length that are not
 *	contained within the Extent List the device is maintaining.
 * @CXLMI_RET_TRANSFEROOO: 001Fh Transfer Out of Order: the input parameters
 *	data transfer was aborted because it occurred out of order.
 * @CXLMI_RET_NO_BGABORT: 0020h Request Abort Not Supported by Background
 *	Operation: the ongoing background operation does not support the
 *	Request Abort command.
 *
 * The values of CXL r4.0 Table 8-208, which a device returns on the wire.
 * A device conforming to a later revision may return a code not listed here.
 */
enum cxlmi_cmd_retcode {
	CXLMI_RET_SUCCESS = 0x00,
	CXLMI_RET_BACKGROUND = 0x01,
	CXLMI_RET_INPUT = 0x02,
	CXLMI_RET_UNSUPPORTED = 0x03,
	CXLMI_RET_INTERNAL = 0x04,
	CXLMI_RET_RETRY = 0x05,
	CXLMI_RET_BUSY = 0x06,
	CXLMI_RET_MEDIADISABLED = 0x07,
	CXLMI_RET_FWINPROGRESS = 0x08,
	CXLMI_RET_FWOOO = 0x09,
	CXLMI_RET_FWAUTH = 0x0a,
	CXLMI_RET_FWSLOT = 0x0b,
	CXLMI_RET_FWROLLBACK = 0x0c,
	CXLMI_RET_FWRESET = 0x0d,
	CXLMI_RET_HANDLE = 0x0e,
	CXLMI_RET_PADDR = 0x0f,
	CXLMI_RET_POISONLMT = 0x10,
	CXLMI_RET_MEDIAFAILURE = 0x11,
	CXLMI_RET_ABORT = 0x12,
	CXLMI_RET_SECURITY = 0x13,
	CXLMI_RET_PASSPHRASE = 0x14,
	CXLMI_RET_MBUNSUPPORTED = 0x15,
	CXLMI_RET_PAYLOADLEN = 0x16,
	CXLMI_RET_LOG = 0x17,
	CXLMI_RET_INTERRUPTED = 0x18,
	CXLMI_RET_FEATUREVERSION = 0x19,
	CXLMI_RET_FEATURESELVALUE = 0x1a,
	CXLMI_RET_FEATURETRANSFERIP = 0x1b,
	CXLMI_RET_FEATURETRANSFEROOO = 0x1c,
	CXLMI_RET_RESOURCEEXHAUSTED = 0x1d,
	CXLMI_RET_EXTENT_LIST = 0x1e,
	CXLMI_RET_TRANSFEROOO = 0x1f,
	CXLMI_RET_NO_BGABORT = 0x20,
};

/**
 * cxlmi_cmd_retcode_tostr - Convert a CXL-defined return code to a string
 * @code: &cxlmi_cmd_retcode return code.
 *
 * Returned string is const, and should not be free()ed.
 *
 * A command's negative return is not a return code but a negative errno:
 * check for it before calling this, and use strerror(-rc) for it. Of
 * those, -EPROTO is a reply that is malformed (one that is not a response
 * to the command, or that does not hold what it says it holds) and
 * -EOVERFLOW a reply that lists more entries, or bytes, than were asked
 * for or than the result has room for: the list count is checked before
 * the reply's length, so such a reply is -EOVERFLOW whether or not it
 * carries that many.
 *
 * Return: a string describing the return code. For a code CXL r4.0 Table
 * 8-208 does not define, such as one of a later revision or a negative
 * value, the string "unknown return code". Never NULL.
 */
const char *cxlmi_cmd_retcode_tostr(enum cxlmi_cmd_retcode code);

/**
 * enum cxlmi_event_record_type - The format of an event record
 * @CXLMI_EVENT_RECORD_UNKNOWN: an Event Record Identifier CXL r4.0 does not
 *	define: a Vendor Specific Event Record (Table 8-228), or one of a
 *	later revision
 * @CXLMI_EVENT_RECORD_GENERAL_MEDIA: General Media Event Record
 *	(&CXLMI_EVENT_UUID_GENERAL_MEDIA, Table 8-224)
 * @CXLMI_EVENT_RECORD_DRAM: DRAM Event Record (&CXLMI_EVENT_UUID_DRAM,
 *	Table 8-225)
 * @CXLMI_EVENT_RECORD_MEMORY_MODULE: Memory Module Event Record
 *	(&CXLMI_EVENT_UUID_MEMORY_MODULE, Table 8-226)
 * @CXLMI_EVENT_RECORD_MEMORY_SPARING: Memory Sparing Event Record
 *	(&CXLMI_EVENT_UUID_MEMORY_SPARING, Table 8-227)
 * @CXLMI_EVENT_RECORD_PHYSICAL_SWITCH: Physical Switch Event Record
 *	(&CXLMI_EVENT_UUID_PHYSICAL_SWITCH, Table 7-79)
 * @CXLMI_EVENT_RECORD_VIRTUAL_SWITCH: Virtual Switch Event Record
 *	(&CXLMI_EVENT_UUID_VIRTUAL_SWITCH, Table 7-80)
 * @CXLMI_EVENT_RECORD_MLD_PORT: MLD Port Event Record
 *	(&CXLMI_EVENT_UUID_MLD_PORT, Table 7-81)
 * @CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY: Dynamic Capacity Event Record
 *	(&CXLMI_EVENT_UUID_DYNAMIC_CAPACITY, Table 8-229)
 *
 * One for each Event Record Identifier of CXL r4.0 Table 8-221. The values
 * are fixed: a type a later revision adds is appended, and none is
 * renumbered.
 */
enum cxlmi_event_record_type {
	CXLMI_EVENT_RECORD_UNKNOWN = 0,
	CXLMI_EVENT_RECORD_GENERAL_MEDIA = 1,
	CXLMI_EVENT_RECORD_DRAM = 2,
	CXLMI_EVENT_RECORD_MEMORY_MODULE = 3,
	CXLMI_EVENT_RECORD_MEMORY_SPARING = 4,
	CXLMI_EVENT_RECORD_PHYSICAL_SWITCH = 5,
	CXLMI_EVENT_RECORD_VIRTUAL_SWITCH = 6,
	CXLMI_EVENT_RECORD_MLD_PORT = 7,
	CXLMI_EVENT_RECORD_DYNAMIC_CAPACITY = 8,
};

/**
 * cxlmi_event_record_uuid_to_type - The format of an event record
 * @uuid: its Event Record Identifier, 16 bytes in payload order: the uuid
 *	of &struct cxlmi_event_record, whether a memory device's or one of the
 *	FM-API event records a switch returns.
 *
 * Return: the &enum cxlmi_event_record_type @uuid identifies, or
 * CXLMI_EVENT_RECORD_UNKNOWN for one CXL r4.0 does not define, such as a
 * vendor's, and for a NULL @uuid.
 */
enum cxlmi_event_record_type cxlmi_event_record_uuid_to_type(
					const uint8_t uuid[16]);

/**
 * cxlmi_event_record_type_tostr - Name an event record format
 * @type: &enum cxlmi_event_record_type
 *
 * Returned string is const, and should not be free()ed.
 *
 * Return: the name CXL r4.0 Table 8-221 gives the format, such as
 * "General Media Event Record"; for CXLMI_EVENT_RECORD_UNKNOWN, or a value
 * that is not an enumerator, "unknown event record". Never NULL.
 */
const char *cxlmi_event_record_type_tostr(enum cxlmi_event_record_type type);

/**
 * cxlmi_log_uuid_tostr - Name a log
 * @uuid: its Log Identifier, 16 bytes in payload order
 *
 * Returned string is const, and should not be free()ed.
 *
 * Return: the name CXL r4.0 Table 8-250 gives the log @uuid identifies,
 * such as "Command Effects Log (CEL)". NULL with errno set to ENOENT for a
 * Log Identifier it does not define, or to EINVAL for a NULL @uuid.
 */
const char *cxlmi_log_uuid_tostr(const uint8_t uuid[16]);

/**
 * cxlmi_feature_uuid_tostr - Name a feature
 * @uuid: its Feature Identifier, 16 bytes in payload order
 *
 * Returned string is const, and should not be free()ed.
 *
 * Return: the name CXL r4.0 gives the feature @uuid identifies, such as
 * "Device Patrol Scrub Control Feature" (see the CXLMI_FEATURE_UUID_*
 * constants). NULL with errno set to ENOENT for a Feature Identifier it
 * does not define, such as a vendor's, or to EINVAL for a NULL @uuid.
 */
const char *cxlmi_feature_uuid_tostr(const uint8_t uuid[16]);

/**
 * enum cxlmi_tunnel_hop_type - How one hop of a tunnel reaches its target
 * @CXLMI_TUNNEL_HOP_NONE: no hop: the path ends here
 * @CXLMI_TUNNEL_HOP_PORT: Tunnel Management Command (5300h), Target Type
 *	0h, to the egress port @id (0-255) of a switch, an MLD Port: the
 *	FM-owned LD of the MLD on that port
 * @CXLMI_TUNNEL_HOP_LD: Tunnel Management Command (5300h), Target Type 0h,
 *	to LD-ID @id (0-255) of an MLD
 * @CXLMI_TUNNEL_HOP_LD_POOL: Tunnel Management Command (5300h), Target
 *	Type 1h, to the LD Pool CCI of a Multi-Headed Device; @id is 0
 * @CXLMI_TUNNEL_HOP_PBR_PORT: Fabric Crawl Out (5701h), Target Type 0h, out
 *	port @id (0-255) of a PBR switch, to the component on its far end
 * @CXLMI_TUNNEL_HOP_PBR_PID: Fabric Crawl Out (5701h), Target Type 1h, to
 *	the component of a PBR fabric with PID @id (0-FFFh)
 * @CXLMI_TUNNEL_HOP_GAE_PROXY: Proxy GFD Management Command (5809h), from a
 *	host through the GAE of its switch, to the G-FAM Device with PID @id
 *	(0-FFFh). It must be the only hop of the path, and the endpoint, the
 *	GAE, must have a proxy buffer: see cxlmi_endpoint_set_proxy_buffer().
 *
 * CXL r4.0 Table 7-39, Table 7-115 and Table 7-178.
 */
enum cxlmi_tunnel_hop_type {
	CXLMI_TUNNEL_HOP_NONE = 0,
	CXLMI_TUNNEL_HOP_PORT = 1,
	CXLMI_TUNNEL_HOP_LD = 2,
	CXLMI_TUNNEL_HOP_LD_POOL = 3,
	CXLMI_TUNNEL_HOP_PBR_PORT = 4,
	CXLMI_TUNNEL_HOP_PBR_PID = 5,
	CXLMI_TUNNEL_HOP_GAE_PROXY = 6,
};

/**
 * struct cxlmi_tunnel_hop - One hop of a tunnel
 * @type: &enum cxlmi_tunnel_hop_type
 * @id: the target, as @type says
 */
struct cxlmi_tunnel_hop {
	uint8_t type;
	uint16_t id;
};

#define CXLMI_TUNNEL_MAX_HOPS 8

/**
 * struct cxlmi_tunnel_info - The path a command is tunneled through
 * @hops: the hops, the first sent to the endpoint
 *
 * The endpoint forwards the command to the target of @hops[0], which
 * forwards it to the target of @hops[1], and so on: the command runs at
 * the target of the last hop. Each hop wraps the command in a Tunnel
 * Management Command (5300h) or a Fabric Crawl Out (5701h), CXL r4.0
 * Sections 7.6.7.3.1 and 7.7.13.2, and each reply is unwrapped and
 * checked. A %CXLMI_TUNNEL_HOP_GAE_PROXY hop is a path of its own, the
 * only hop: see cxlmi_endpoint_set_proxy_buffer().
 *
 * The path ends at the first hop of type %CXLMI_TUNNEL_HOP_NONE, and the
 * hops after it must be 0. A zeroed struct, like a NULL one, sends the
 * command to the endpoint itself. A path the library can't send, e.g. an
 * @id too large for its type, fails the command with -EINVAL before
 * anything is sent.
 *
 * Components limit how many hops they forward through (three for a
 * Multi-Headed Device, two for Fabric Crawl Out) and answer Unsupported
 * past that; the library does not enforce those limits.
 *
 * The response to the first hop is received whole, however much longer
 * than the command asks for its own reply is (fields appended by a later
 * revision, CXL r4.0 Section 8.2.10). A hop's Response Length, the
 * "Number of valid bytes in Response Message" (Tables 7-40 and 7-116),
 * may not be more than the bytes received, and bytes after the message
 * it counts are ignored. Over the Linux mailbox ioctl, it is asked for as
 * much as the mailbox holds, the memdev's
 * /sys/bus/cxl/devices/memX/payload_max, read the first time a command
 * needs it and kept: if it cannot be read, the command fails with that
 * negative errno, or -EINVAL if it is not a payload size, before anything
 * is sent.
 *
 * Declare one with the DEFINE_CXLMI_TUNNEL*() macros below; their hops
 * may be variables, e.g. one hop further than a component already
 * reached.
 */
struct cxlmi_tunnel_info {
	struct cxlmi_tunnel_hop hops[CXLMI_TUNNEL_MAX_HOPS];
};

/*
 * A path from its hops, each a { type, id } pair, first hop first:
 *
 *   DEFINE_CXLMI_TUNNEL(t, { CXLMI_TUNNEL_HOP_PBR_PID, 0x12 },
 *			    { CXLMI_TUNNEL_HOP_LD, 1 });
 *
 * In C++, a type or id that is a variable must be cast, as a narrowing
 * conversion is an error there: { (uint8_t)type, (uint16_t)id }.
 */
#define CXLMI_TUNNEL_INITIALIZER(...)	{ { __VA_ARGS__ } }

#define DEFINE_CXLMI_TUNNEL(name, ...)					\
	struct cxlmi_tunnel_info name = CXLMI_TUNNEL_INITIALIZER(__VA_ARGS__)

/**
 * Tunneling Commands to an LD in an MLD.
 *
 * @name: tunnel variable name
 * @ld: Logical Device (LD) id within an MLD
 */
#define DEFINE_CXLMI_TUNNEL_MLD(name, ld)				\
	DEFINE_CXLMI_TUNNEL(name, { CXLMI_TUNNEL_HOP_LD, (uint16_t)(ld) })

/**
 * Tunneling Commands to an MLD through a CXL Switch.
 *
 * @name: tunnel variable name
 * @port: switch downstream port number
 */
#define DEFINE_CXLMI_TUNNEL_SWITCH(name, port)				\
	DEFINE_CXLMI_TUNNEL(name, { CXLMI_TUNNEL_HOP_PORT, (uint16_t)(port) })

/**
 * Tunneling Commands to an LD in an MLD through a CXL Switch.
 *
 * @name: tunnel variable name
 * @port: switch downstream port number (outer tunnel)
 * @ld: Logical Device (LD) id within an MLD (inner tunnel)
 */
#define DEFINE_CXLMI_TUNNEL_SWITCH_MLD(name, port, ld)			\
	DEFINE_CXLMI_TUNNEL(name, { CXLMI_TUNNEL_HOP_PORT, (uint16_t)(port) }, \
			    { CXLMI_TUNNEL_HOP_LD, (uint16_t)(ld) })

/**
 * Tunneling Commands to the LD Pool CCI in a Multi-Headed Device.
 *
 * @name: tunnel variable name
 */
#define DEFINE_CXLMI_TUNNEL_MHD(name)					\
	DEFINE_CXLMI_TUNNEL(name, { CXLMI_TUNNEL_HOP_LD_POOL, 0 })

/*
 * Inline tunnel specifiers for use directly in function calls, in C only:
 * they are compound literals, which C++ does not have. In C++, use the
 * DEFINE_CXLMI_TUNNEL*() macros.
 *
 * Usage:
 *   cxlmi_cmd_identify(ep, CXLMI_NO_TUNNEL, &rsp);
 *   cxlmi_cmd_memdev_identify(ep, CXLMI_TUNNEL_MLD(ld), &rsp);
 *   cxlmi_cmd_fmapi_get_ld_info(ep, CXLMI_TUNNEL_SWITCH(port), &rsp);
 *   cxlmi_cmd_memdev_identify(ep, CXLMI_TUNNEL_SWITCH_MLD(port, ld), &rsp);
 */
#define CXLMI_NO_TUNNEL  NULL

#ifndef __cplusplus
#define CXLMI_TUNNEL_MLD(ld)						\
	(&(struct cxlmi_tunnel_info)CXLMI_TUNNEL_INITIALIZER(		\
		{ CXLMI_TUNNEL_HOP_LD, (uint16_t)(ld) }))
#define CXLMI_TUNNEL_SWITCH(port)					\
	(&(struct cxlmi_tunnel_info)CXLMI_TUNNEL_INITIALIZER(		\
		{ CXLMI_TUNNEL_HOP_PORT, (uint16_t)(port) }))
#define CXLMI_TUNNEL_SWITCH_MLD(port, ld)				\
	(&(struct cxlmi_tunnel_info)CXLMI_TUNNEL_INITIALIZER(		\
		{ CXLMI_TUNNEL_HOP_PORT, (uint16_t)(port) },		\
		{ CXLMI_TUNNEL_HOP_LD, (uint16_t)(ld) }))
#define CXLMI_TUNNEL_MHD						\
	(&(struct cxlmi_tunnel_info)CXLMI_TUNNEL_INITIALIZER(		\
		{ CXLMI_TUNNEL_HOP_LD_POOL, 0 }))
#endif

/**
 * cxlmi_tunnel_equal() - Whether two paths are the same
 * @a: a path, or NULL
 * @b: a path, or NULL
 *
 * Compares every hop of @a and @b, its type and id. NULL, like
 * %CXLMI_NO_TUNNEL, is no tunnel, the same as a zeroed path.
 *
 * Return: true if @a and @b have the same hops, false otherwise.
 */
bool cxlmi_tunnel_equal(const struct cxlmi_tunnel_info *a,
			const struct cxlmi_tunnel_info *b);

/*
 * Definitions for Generic Component Commands, per CXL r4.0 Table 8-215.
 */

/**
 * cxlmi_cmd_identify() - Identify (0001h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: the component's IDs, Maximum Supported Message Size and Component
 *	Type.
 *
 * Maximum Supported Message Size is n, for 2^n bytes, n from 8 to 10:
 * the largest Message Payload of a request the component takes (CXL r4.0
 * Table 8-216), each CCI its own. The library does not check a request
 * against it: the component returns Invalid Payload Length for one that
 * exceeds it. A caller sizes to it the requests whose payload it chooses
 * the size of, such as Clear Event Records (0101h), Transfer FW (0201h),
 * Security Send (4600h) and vendor commands. Through a tunnel, the
 * payload of each hop's request is the message it carries, 0Ch bytes of
 * CCI message header (Table 7-16) and its payload, after a 4-byte header
 * for a Tunnel Management Command (5300h, Table 7-39) or a 6-byte one for
 * Fabric Crawl Out (5701h, Table 7-115): each hop adds 10h or 12h bytes
 * to the payload the component before it receives.
 *
 * Return: 0 on success, a CXL return code, or a negative errno.
 */
int cxlmi_cmd_identify(struct cxlmi_endpoint *ep,
		       struct cxlmi_tunnel_info *ti,
		       struct cxlmi_cmd_identify_rsp *ret);
int cxlmi_cmd_bg_op_status(struct cxlmi_endpoint *ep,
			   struct cxlmi_tunnel_info *ti,
			   struct cxlmi_cmd_bg_op_status_rsp *ret);
int cxlmi_cmd_get_response_msg_limit(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_get_response_msg_limit_rsp *ret);
int cxlmi_cmd_set_response_msg_limit(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_set_response_msg_limit_req *in,
			     struct cxlmi_cmd_set_response_msg_limit_rsp *ret);
int cxlmi_cmd_request_bg_op_abort(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti);

/*
 * A number of records a caller of cxlmi_cmd_get_event_records() may make
 * room for. It is the library's, not a limit of the specification.
 */
#define CXLMI_MAX_SUPPORTED_EVENT_RECORDS 20
/**
 * cxlmi_cmd_get_event_records() - Get Event Records (0100h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Event Log to read.
 * @ret: the output payload, with room for @max_records records.
 * @max_records: the number of records @ret has room for; 0 for none.
 *
 * The device returns as many records as fit in its output payload (CXL
 * r4.0 Section 8.2.10.2.2), and the request has no field to ask for
 * fewer. A device that returns more than @max_records fails the command
 * with -EOVERFLOW: the records stay in the Event Log until Clear Event
 * Records (0101h) clears them, so a retry with more room can read them.
 * More room than a message can carry is taken as the room a message
 * carries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW
 * if the device returns more than @max_records records, or -EPROTO if
 * fewer than it reports.
 */
int cxlmi_cmd_get_event_records(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_get_event_records_req *in,
				struct cxlmi_cmd_get_event_records_rsp *ret,
				size_t max_records);
/**
 * cxlmi_cmd_clear_event_records() - Clear Event Records (0101h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Event Log, Clear Event Flags (bit 0, Clear All Events), Number of
 *	Event Record Handles, and that many handles. Bits 7:1 of Clear Event
 *	Flags are reserved, and sent as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_clear_event_records(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_clear_event_records_req *in);
int cxlmi_cmd_get_event_interrupt_policy(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_get_event_interrupt_policy_rsp *ret);
/**
 * cxlmi_cmd_set_event_interrupt_policy() - Set Event Interrupt Policy
 * (0103h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the Interrupt Settings of each Event Log: Interrupt Mode in bits
 *	1:0, and for the four of 00h-03h the FW Interrupt Message Number in
 *	bits 7:4 (CXL r4.0 Table 8-235). Bits 3:2, and bits 7:2 of the
 *	Dynamic Capacity Event Log's, are reserved, and sent as 0. The
 *	Dynamic Capacity byte, not part of the Minimum Input Payload Length,
 *	is left out when it is 0 then.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_set_event_interrupt_policy(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_set_event_interrupt_policy_req *in);
/**
 * enum cxlmi_event_notify - MCTP event notification bits
 * @CXLMI_EVENT_NOTIFY_INFO:    Informational Event Log
 * @CXLMI_EVENT_NOTIFY_WARN:    Warning Event Log
 * @CXLMI_EVENT_NOTIFY_FAIL:    Failure Event Log
 * @CXLMI_EVENT_NOTIFY_FATAL:   Fatal Event Log
 * @CXLMI_EVENT_NOTIFY_DCD:     Dynamic Capacity Event Log
 * @CXLMI_EVENT_NOTIFY_BG_OP:   Background Operation completed
 * @CXLMI_EVENT_NOTIFY_DEFINED: Every bit CXL 4.0 defines; Bits[14:5] are
 *                              Reserved
 *
 * One layout for the Event Interrupt Settings of Get/Set MCTP Event
 * Interrupt Policy and the Event of Event Notification: CXL r4.0 Tables
 * 8-236 and 8-237.
 */
enum cxlmi_event_notify {
	CXLMI_EVENT_NOTIFY_INFO    = 1 << 0,
	CXLMI_EVENT_NOTIFY_WARN    = 1 << 1,
	CXLMI_EVENT_NOTIFY_FAIL    = 1 << 2,
	CXLMI_EVENT_NOTIFY_FATAL   = 1 << 3,
	CXLMI_EVENT_NOTIFY_DCD     = 1 << 4,
	CXLMI_EVENT_NOTIFY_BG_OP   = 1 << 15,
	CXLMI_EVENT_NOTIFY_DEFINED = 0x801f,
};

int cxlmi_cmd_get_mctp_event_interrupt_policy(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_get_mctp_event_interrupt_policy_rsp *ret);
/**
 * cxlmi_cmd_set_mctp_event_interrupt_policy() - Set MCTP Event Interrupt
 * Policy (0105h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the Event Interrupt Settings to set, &enum cxlmi_event_notify.
 *	Bits 14:5 are reserved, and sent as 0.
 * @ret: the output payload, the policy as set (CXL r4.0 Table 8-236), or
 *	NULL. A successful reply without it fails with -EPROTO.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_set_mctp_event_interrupt_policy(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_set_mctp_event_interrupt_policy_req *in,
			      struct cxlmi_cmd_set_mctp_event_interrupt_policy_rsp *ret);
/**
 * cxlmi_cmd_event_notification() - Event Notification (0106h).
 * @ep: endpoint, that of the agent the notification goes to
 * @ti: tunnel information, or NULL
 * @in: the Event bitmask, &enum cxlmi_event_notify. Bits 14:5 are
 *	reserved, and sent as 0.
 *
 * A notification that a component sends from its MCTP-based CCI to the
 * agent that set its MCTP Event Interrupt Policy, CXL r4.0 Section
 * 8.2.10.2.8: for code that plays a component, such as a test or an
 * emulator. "It is only sent by CXL components. Any commands of this type
 * received by a CXL component's MCTP-based CCI shall be silently
 * discarded." To receive it, see cxlmi_notify_enable().
 *
 * "The recipient of this message may optionally acknowledge a
 * notification by returning a response." The library waits for that
 * response as for any other: -ETIMEDOUT may mean that the notification
 * was delivered, but not acknowledged.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_event_notification(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_event_notification_req *in);

/**
 * enum cxlmi_gfd_notification_type - GFD Notification Type
 * @CXLMI_GFD_NOTIFY_TYPE_NO_OP: No-Op, for testing delivery; ignored
 * @CXLMI_GFD_NOTIFY_TYPE_STANDARD_EVENT: Standard Event Notification: new
 *	records in the Event logs of the Event field
 * @CXLMI_GFD_NOTIFY_TYPE_ACCESS_ERROR: GFD Access Error
 * @CXLMI_GFD_NOTIFY_TYPE_UNRECOGNIZED_REQUEST: GFD Unrecognized Request
 * @CXLMI_GFD_NOTIFY_TYPE_UNEXPECTED_PACKET: GFD Unexpected Packet
 * @CXLMI_GFD_NOTIFY_TYPE_INVALID_INPUT: GFD Invalid Input
 * @CXLMI_GFD_NOTIFY_TYPE_PERSISTENT_FLUSH_FAILURE: GFD Persistent Flush
 *	Failure
 * @CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_NON_FATAL: GFD Execution Failure:
 *	Non-Fatal
 * @CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_FATAL: GFD Execution Failure: Fatal
 * @CXLMI_GFD_NOTIFY_TYPE_HEALTH_ALERTS: GFD Health Alerts
 * @CXLMI_GFD_NOTIFY_TYPE_EXTENT_LIST_CHANGE: GFD Extent List Change: the
 *	host must read the GFD's Extent List again
 *
 * CXL r4.0 Table 8-239; 0Bh to FFh are reserved. The Notification Type
 * Trigger of each is in Table 8-240.
 */
enum cxlmi_gfd_notification_type {
	CXLMI_GFD_NOTIFY_TYPE_NO_OP			= 0x00,
	CXLMI_GFD_NOTIFY_TYPE_STANDARD_EVENT		= 0x01,
	CXLMI_GFD_NOTIFY_TYPE_ACCESS_ERROR		= 0x02,
	CXLMI_GFD_NOTIFY_TYPE_UNRECOGNIZED_REQUEST	= 0x03,
	CXLMI_GFD_NOTIFY_TYPE_UNEXPECTED_PACKET		= 0x04,
	CXLMI_GFD_NOTIFY_TYPE_INVALID_INPUT		= 0x05,
	CXLMI_GFD_NOTIFY_TYPE_PERSISTENT_FLUSH_FAILURE	= 0x06,
	CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_NON_FATAL	= 0x07,
	CXLMI_GFD_NOTIFY_TYPE_EXEC_FAILURE_FATAL	= 0x08,
	CXLMI_GFD_NOTIFY_TYPE_HEALTH_ALERTS		= 0x09,
	CXLMI_GFD_NOTIFY_TYPE_EXTENT_LIST_CHANGE	= 0x0a,
};

/*
 * The Flags of GFD Enhanced Event Notification (CXL r4.0 Table 8-238 1Ch)
 * and of GFD to GAE Enhanced Event Notification (Table 8-241 04h, where
 * Request Associated is hardwired to 1 and bit 4 is reserved), and the
 * Memory Req Opcode bits of both
 */
#define CXLMI_GFD_NOTIFY_REQUEST_ASSOCIATED	(1 << 1)
#define CXLMI_GFD_NOTIFY_DPA_VALID		(1 << 2)
#define CXLMI_GFD_NOTIFY_HPA_VALID		(1 << 3)
#define CXLMI_GFD_NOTIFY_GRPID_VALID		(1 << 4)
#define CXLMI_GFD_NOTIFY_MEM_REQ_OPCODE_VALID	(1 << 5)
#define CXLMI_GFD_NOTIFY_MEM_REQ_OPCODE_MASK	0x0f

/**
 * cxlmi_cmd_gfd_enhanced_event_notification() - GFD Enhanced Event
 *	Notification (0107h).
 * @ep: endpoint, that of the component the notification goes to
 * @ti: tunnel information, or NULL
 * @in: the notification. PBR_ID and RPID are sent with bits 11:0, Memory
 *	Req Opcode with bits 3:0, Flags with bits 5:1 (CXLMI_GFD_NOTIFY_*),
 *	Event with bits 4:0 and 15 (CXLMI_EVENT_NOTIFY_DEFINED), and byte
 *	1Bh as 0; the GFD Notification Type, the Notification Type Trigger
 *	and the GrpID as given.
 *
 * A request that a GFD sends to the FM, CXL r4.0 Section 8.2.10.2.9: for
 * code that plays a GFD, such as a test or an emulator. How it reaches an
 * FM is not specified, and libcxlmi does not receive it: cxlmi_notify
 * delivers only Event Notification (0106h).
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_gfd_enhanced_event_notification(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_gfd_enhanced_event_notification_req *in);

/**
 * cxlmi_cmd_gfd_to_gae_enhanced_event_notification() - GFD to GAE Enhanced
 *	Event Notification (0108h).
 * @ep: endpoint, that of the component the notification goes to
 * @ti: tunnel information, or NULL
 * @in: the notification. PBR_ID and RPID are sent with bits 11:0, Memory
 *	Req Opcode with bits 3:0, and Flags with bits 2, 3 and 5
 *	(CXLMI_GFD_NOTIFY_*) and bit 1, Request Associated, set.
 *
 * A notification that a GFD sends to a host's GAE, CXL r4.0 Section
 * 8.2.10.2.10: for code that plays a GFD, such as a test or an emulator.
 * A GAE receives it as a GAM VDM, not as a CCI command (Sections 3.1.11.6
 * and 7.7.2.7), and writes its payload to the GAM Buffer: the struct is
 * also the layout of a GAM Buffer entry, whose fields are little-endian
 * there. See cxlmi_cmd_get_gam_buffer().
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_gfd_to_gae_enhanced_event_notification(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_gfd_to_gae_enhanced_event_notification_req *in);
/*
 * The GAM Buffer value of Get and Set GAM Buffer, CXL r4.0 Tables 8-242 and
 * 8-243: Valid; Buffer Overflow (Get) or Clear Overflow (Set); GAM Buffer
 * Address[51:5]; and the Head Index (Get) or Tail Index (Set) in bits
 * 63:56. Each entry of the buffer is CXLMI_GAM_ENTRY_SIZE bytes.
 */
#define CXLMI_GAM_BUFFER_VALID		(1ULL << 0)
#define CXLMI_GAM_BUFFER_OVERFLOW	(1ULL << 1)	/* Get */
#define CXLMI_GAM_BUFFER_CLEAR_OVERFLOW	(1ULL << 1)	/* Set */
#define CXLMI_GAM_BUFFER_ADDR_MASK	0x000fffffffffffe0ULL	/* bits 51:5 */
#define CXLMI_GAM_BUFFER_INDEX_SHIFT	56	/* Get: Head; Set: Tail */
#define CXLMI_GAM_BUFFER_INDEX(v)	\
	((uint8_t)((v) >> CXLMI_GAM_BUFFER_INDEX_SHIFT))
#define CXLMI_GAM_ENTRY_SIZE		0x20

/**
 * cxlmi_cmd_get_gam_buffer() - Get GAM Buffer (0109h).
 * @ep: endpoint, a GAE: a switch Mailbox CCI, or its MCTP CCI
 * @ti: tunnel information, or NULL
 * @ret: the GAM Buffer value, CXLMI_GAM_BUFFER_*: Valid, Buffer Overflow,
 *	the GAM Buffer Address and the Head Index, the index at which the GAE
 *	writes the next entry. Reserved bits are returned as 0.
 *
 * The GAM Buffer is a circular buffer in host memory, of
 * CXLMI_GAM_ENTRY_SIZE-byte entries, into which the GAE writes the payload
 * of each GFD Async Message (GAM) VDM it receives, CXL r4.0 Sections
 * 3.1.11.6 and 7.7.2.7 (the text of Section 8.2.10.2.11 cites Section
 * 3.1.11.7 and Table 8-240 for them). An entry is the payload of GFD to
 * GAE Enhanced Event Notification, Table 8-241, little-endian. The buffer
 * is empty when the Head Index equals the Tail Index; the specification
 * does not say how many entries it has.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_get_gam_buffer(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_get_gam_buffer_rsp *ret);

/**
 * cxlmi_cmd_set_gam_buffer() - Set GAM Buffer (010Ah).
 * @ep: endpoint, a GAE: a switch Mailbox CCI, or its MCTP CCI
 * @ti: tunnel information, or NULL
 * @in: the GAM Buffer value, CXLMI_GAM_BUFFER_*: Valid, Clear Overflow,
 *	the GAM Buffer Address, a bus address the GAE writes to, and the
 *	Tail Index, the index up to which the host has read entries.
 *	Reserved bits are sent as 0.
 *
 * Sets where the GAE writes GAM entries, and moves the Tail Index past the
 * entries read, CXL r4.0 Section 7.7.2.7: an entry is not overwritten
 * until the Tail Index has moved past it. See cxlmi_cmd_get_gam_buffer().
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_set_gam_buffer(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_set_gam_buffer_req *in);

/**
 * enum cxlmi_notify_flags - Options of cxlmi_notify_enable()
 * @CXLMI_NOTIFY_FMAPI_TYPE: Also listen on MCTP message type 07h (CXL
 *                           FM-API), not only on 08h (CXL CCI); for an
 *                           endpoint with FM-API (cxlmi_endpoint_has_fmapi())
 *
 * Which message type a component sends Event Notification on is set by the
 * DMTF binding specifications; libcxlmi sends Set MCTP Event Interrupt
 * Policy on 08h, and listens there by default.
 */
enum cxlmi_notify_flags {
	CXLMI_NOTIFY_FMAPI_TYPE = 1 << 0,
};

/**
 * struct cxlmi_notification - A request a component sent this host
 * @size:        sizeof(struct cxlmi_notification) in the library that made
 *               it; a field that ends beyond it is not there
 * @opcode:      The request's Command Opcode: 0106h (Event Notification),
 *               the only one delivered without a flag that asks for others.
 *               Handlers must ignore an opcode they do not know.
 * @events:      For 0106h, its Event (CXL r4.0 Table 8-237), in host order:
 *               &enum cxlmi_event_notify. Reserved bits are passed on as
 *               received; ignore them.
 * @mctp_type:   The MCTP message type it came on, 08h or 07h
 * @payload:     The request's Message Payload, little-endian, as received
 * @payload_len: Its length: 2 for 0106h, or more from a component that
 *               appends fields (CXL r4.0 Section 8.2.10)
 *
 * Valid only during the call of the handler.
 */
struct cxlmi_notification {
	size_t size;
	uint16_t opcode;
	uint16_t events;
	uint8_t mctp_type;
	const void *payload;
	size_t payload_len;
};

/**
 * typedef cxlmi_notify_handler_t - Called for each notification
 * @ep:       The endpoint it came from
 * @n:        The notification
 * @userdata: What cxlmi_notify_process() was called with
 *
 * It is called from cxlmi_notify_process() only, after the notification
 * was acknowledged. It may send any command on any endpoint of the
 * context, @ep included, such as Get Event Records and Clear Event
 * Records, and may open endpoints. It must not free the context, nor close
 * @ep or any other endpoint whose cxlmi_notify_process() is running (one
 * whose handler called, directly or not, the cxlmi_notify_process() that
 * called this one). cxlmi_notify_enable(), cxlmi_notify_disable() and
 * cxlmi_notify_process() on @ep fail in it with -EBUSY.
 */
typedef void (*cxlmi_notify_handler_t)(struct cxlmi_endpoint *ep,
				       const struct cxlmi_notification *n,
				       void *userdata);

/**
 * struct cxlmi_notify_config - What cxlmi_notify_enable() sets up
 * @size:    The caller's sizeof(struct cxlmi_notify_config). A smaller
 *           size, down to that of the first release, is accepted: the
 *           fields it leaves out are taken as 0. A larger size is accepted
 *           if the bytes the library does not know are 0.
 * @flags:   &enum cxlmi_notify_flags; others are refused
 * @events:  The bits of &enum cxlmi_event_notify to enable; not 0, and no
 *           Reserved bit
 * @handler: Called for each notification; not NULL
 */
struct cxlmi_notify_config {
	size_t size;
	uint32_t flags;
	uint16_t events;
	cxlmi_notify_handler_t handler;
};

/**
 * cxlmi_notify_enable() - Have a component send this host Event
 * Notifications
 * @ep:  An endpoint reached over MCTP (or a mock one)
 * @cfg: What to enable, and the handler
 *
 * First opens the endpoint's listener: an AF_MCTP socket connect()ed to the
 * endpoint's network and EID and bound to MCTP_ADDR_ANY on that network,
 * for MCTP message type 08h (and 07h with %CXLMI_NOTIFY_FMAPI_TYPE). Then
 * sends Set MCTP Event Interrupt Policy (0105h) with @cfg->events, to the
 * endpoint itself, never through a tunnel. The component then sends its
 * notifications to this host (CXL r4.0 Section 8.2.10.2.7), and the
 * listener is open before it can send the first one.
 *
 * Called again on an enabled endpoint, the listener is kept (and the fd),
 * 0105h is sent with the new @cfg->events, and @cfg replaces the old one.
 * @cfg->flags must then equal those of the first call: other flags fail
 * with -EINVAL, and nothing is sent (disable first to change them). The
 * listener is kept as it is, also if FM-API was disabled on @ep since
 * (cxlmi_endpoint_disable_fmapi()). If the 0105h fails, the old
 * configuration stays.
 *
 * Only events after the 0105h are notified (Section 8.2.10.2.7): read every
 * enabled log once after this returns 0. A notification can be lost (on a
 * full socket buffer, or by a component that does not resend): read the
 * logs on a timer too.
 *
 * Return: 0 on success. The 0105h return code (&enum cxlmi_cmd_retcode) if
 * the component refused it, or a negative errno, and then the listener is
 * closed if this call opened it: -EINVAL (@ep or @cfg not valid: see
 * struct cxlmi_notify_config), -E2BIG (@cfg->size larger, with bytes not
 * 0), -EBUSY (from the handler of @ep), -EOPNOTSUPP (an ioctl endpoint; or
 * Linux before 6.17, whose AF_MCTP has no connect(): tell them apart with
 * cxlmi_endpoint_get_transport()), -EACCES (no CAP_NET_BIND_SERVICE),
 * -EADDRINUSE (another socket, in this or another process, already listens
 * to this endpoint on that type), -EAFNOSUPPORT (no AF_MCTP),
 * -ENOMEM/-EMFILE, or that of the 0105h (e.g. -ETIMEDOUT).
 */
int cxlmi_notify_enable(struct cxlmi_endpoint *ep,
			const struct cxlmi_notify_config *cfg);

/**
 * cxlmi_notify_get_fd() - The fd to poll for notifications of an endpoint
 * @ep: An endpoint cxlmi_notify_enable() succeeded on
 *
 * The fd is readable (POLLIN) while a message is pending: then call
 * cxlmi_notify_process(). It is level-triggered and may be added to an
 * epoll set. Do not read from it or close it. It is valid until
 * cxlmi_notify_disable(), cxlmi_close() of @ep or cxlmi_free_ctx(): take
 * it out of any poll or epoll set, and stop polling it in every thread,
 * before those. It is close-on-exec.
 *
 * Return: the fd, or -EINVAL (@ep NULL or not enabled).
 */
int cxlmi_notify_get_fd(struct cxlmi_endpoint *ep);

/**
 * cxlmi_notify_process() - Handle the notifications pending on an endpoint
 * @ep:       An endpoint cxlmi_notify_enable() succeeded on
 * @userdata: Passed to the handler
 *
 * Never blocks waiting for a message. Takes each pending message: a
 * well-formed Event Notification request (0106h) from the endpoint is
 * acknowledged at once (a response with its Message Tag and Success, CXL
 * r4.0 Section 8.2.10.2.8), and then given to the handler. Anything else is
 * dropped, unanswered. It returns when no message is left, or after 32 of
 * them; the fd then stays readable.
 *
 * Return: the number of notifications given to the handler (0 if none was
 * pending), or a negative errno: -EINVAL (@ep NULL or not enabled), -EBUSY
 * (called from the handler of @ep), or that of a failed receive. A receive
 * that fails after a notification was given to the handler ends the call,
 * which returns the number given: an error that lasts is returned by the
 * next call.
 */
int cxlmi_notify_process(struct cxlmi_endpoint *ep, void *userdata);

/**
 * cxlmi_notify_disable() - Stop the Event Notifications enabled on an
 * endpoint
 * @ep: An endpoint
 *
 * Reads the policy (0104h), and sends Set MCTP Event Interrupt Policy
 * (0105h) with the bits cxlmi_notify_enable() set cleared, the others kept
 * but the reserved Bits[14:5]; if the read fails, with none set. Then
 * closes the listener, dropping any notification still pending, whatever
 * the component answered. Never through a tunnel. On an endpoint not
 * enabled, sends nothing and returns 0.
 *
 * Return: 0; the 0105h return code, or a negative errno, if it failed;
 * else the 0104h return code, or a negative errno, if that failed (and
 * every bit was then cleared). -EINVAL (@ep NULL) or -EBUSY (from the
 * handler of @ep; nothing is done). The listener is closed in every case
 * but -EINVAL and -EBUSY.
 */
int cxlmi_notify_disable(struct cxlmi_endpoint *ep);

/**
 * cxlmi_notify_get_enabled() - The notifications a component has enabled
 * @ep:     An endpoint reached over MCTP (or a mock one), enabled or not
 * @events: Output: its Event Interrupt Settings, &enum cxlmi_event_notify
 *
 * Sends Get MCTP Event Interrupt Policy (0104h) to the endpoint itself.
 * Says what the component will notify, not that it notifies this host
 * (Section 8.2.10.2.7: the last requester of 0105h).
 *
 * Return: 0, the 0104h return code, or a negative errno: -EINVAL,
 * -EOPNOTSUPP (an ioctl endpoint), or that of the command.
 */
int cxlmi_notify_get_enabled(struct cxlmi_endpoint *ep, uint16_t *events);

int cxlmi_cmd_get_fw_info(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_get_fw_info_rsp *ret);
/**
 * cxlmi_cmd_transfer_fw() - Transfer FW (0201h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Action, Slot and Offset, followed by @data_sz bytes of the FW
 *	package, sent as given.
 * @data_sz: size of @in->data.
 *
 * "FW packages and all parts of each FW package shall be 128-byte
 * aligned", and Offset is "Expressed in multiples of 128 bytes" (CXL r4.0
 * Section 8.2.10.3.2, Table 8-245): the library checks neither, and the
 * device answers a part that is not.
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device runs the
 * transfer as a background operation; another CXL return code; or a
 * negative errno: -EINVAL if the request is longer than Message Payload
 * Length can give, 1FFFFFh bytes (Table 7-16).
 */
int cxlmi_cmd_transfer_fw(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_transfer_fw_req *in, size_t data_sz);
/*
 * Activate FW (0202h)
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device runs the
 * activation as a background operation; another CXL return code; or a
 * negative errno.
 */
int cxlmi_cmd_activate_fw(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_activate_fw_req *in);

int cxlmi_cmd_get_timestamp(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_get_timestamp_rsp *ret);
int cxlmi_cmd_set_timestamp(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_set_timestamp_req *in);

/*
 * A number of entries a caller of cxlmi_cmd_get_supported_logs() may make
 * room for: the logs CXL r4.0 Table 8-250 defines. It is the library's,
 * not a limit of the specification.
 */
#define CXLMI_MAX_SUPPORTED_LOGS 7
/**
 * cxlmi_cmd_get_supported_logs() - Get Supported Logs (0400h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: the output payload, with room for @max_entries entries.
 * @max_entries: the number of entries @ret has room for; 0 for none.
 *
 * The list is the device's (CXL r4.0 Table 8-249), and may hold logs
 * other than those Table 8-250 defines; the request has no field to ask
 * for fewer entries. A device that returns more than @max_entries fails the
 * command with -EOVERFLOW; a retry with more room reads them, or Get
 * Supported Logs Sub-List, cxlmi_cmd_get_supported_logs_sublist(), reads
 * the list in parts, where the component supports it (it is optional on
 * a mailbox, Table 8-215). More room than a message can carry is taken
 * as the room a message carries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW
 * if the device returns more than @max_entries entries, or -EPROTO if
 * fewer than it reports.
 */
int cxlmi_cmd_get_supported_logs(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_get_supported_logs_rsp *ret,
				 size_t max_entries);
int cxlmi_cmd_get_log(struct cxlmi_endpoint *ep,
		      struct cxlmi_tunnel_info *ti,
		      struct cxlmi_cmd_get_log_req *in,
		      void *ret);
int cxlmi_cmd_get_log_cel(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_get_log_req *in,
			  struct cxlmi_cmd_get_log_cel_rsp *ret);
int cxlmi_cmd_get_log_capabilities(struct cxlmi_endpoint *ep,
			   struct cxlmi_tunnel_info *ti,
			   struct cxlmi_cmd_get_log_capabilities_req *in,
			   struct cxlmi_cmd_get_log_capabilities_rsp *ret);
int cxlmi_cmd_clear_log(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_clear_log_req *in);
/*
 * Populate Log (0404h), which a device may run as a background operation
 * (CXL r4.0 Section 8.2.10.5.5)
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device runs it as a
 * background operation; another CXL return code; or a negative errno.
 */
int cxlmi_cmd_populate_log(struct cxlmi_endpoint *ep,
			   struct cxlmi_tunnel_info *ti,
			   struct cxlmi_cmd_populate_log_req *in);
/*
 * @ret has room for @in->max_supported_log_entries entries. A device that
 * returns more fails the command with -EOVERFLOW, and a reply that holds
 * fewer than it reports with -EPROTO.
 */
int cxlmi_cmd_get_supported_logs_sublist(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_get_supported_logs_sublist_req *in,
			  struct cxlmi_cmd_get_supported_logs_sublist_rsp *ret);
/*
 * @in->count is "Count in bytes of the supported Feature data to return in
 * the output payload. The device can return fewer bytes than requested, but
 * shall not return more bytes than requested." (CXL r4.0 Table 8-274). The
 * spec does not say whether that includes the 8 bytes of the output payload
 * before the Supported Feature Entries (Table 8-275). QEMU's emulated device
 * and the Linux driver count them in. For N entries of 30h bytes, pass
 * 8 + N * 30h and give @ret room for N entries: a device that counts the
 * header returns at most N entries, and so does one that does not, since 8
 * is less than 30h.
 *
 * @ret has room for @in->count / 30h entries. A device that reports more
 * fails the command with -EOVERFLOW, and a reply that holds fewer than it
 * reports with -EPROTO.
 */
int cxlmi_cmd_get_supported_features(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_get_supported_features_req *in,
	struct cxlmi_cmd_get_supported_features_rsp *ret);
/**
 * cxlmi_cmd_get_feature() - Get Feature (0501h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the Feature, Offset, Count and Selection.
 * @ret: the number of bytes of Feature Data returned, and the data. It
 *	must have room for @in->count bytes of feature_data.
 *
 * The command "returns the bytes specified in the input payload by the
 * Count payload field", and when Offset + Count runs past the Feature's
 * size, "the Device shall return the data from Offset to the maximum size
 * of the Feature" (CXL r4.0 Section 8.2.10.6.2): @ret->num_bytes is the
 * number of bytes returned, at most @in->count, and the rest of the
 * @in->count bytes of @ret->feature_data are zeroed. Read a Feature larger
 * than one response in parts, advancing Offset.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_get_feature(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_get_feature_req *in,
	struct cxlmi_cmd_get_feature_rsp *ret);
/**
 * cxlmi_cmd_set_feature() - Set Feature (0502h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the Feature, its flags, Offset and Version, followed by
 *	@feature_data_sz bytes of Feature Data, sent as given. Set Feature
 *	Flags bits 31:4 are reserved, and sent as 0.
 * @feature_data_sz: size of @in->feature_data.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL
 * if the request is longer than Message Payload Length can give, 1FFFFFh
 * bytes (CXL r4.0 Table 7-16).
 */
int cxlmi_cmd_set_feature(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_set_feature_req *in,
	size_t feature_data_sz);

/**
 * cxlmi_cmd_perform_maintenance() - Perform Maintenance (0600h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Maintenance Operation Class and Subclass, followed by @params_sz
 *	bytes of the operation's parameters (for example Table 8-285 for
 *	sPPR), sent as given: multi-byte fields must already be little-endian.
 * @params_sz: size of @in->params, 0 for an operation without parameters.
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device starts the
 * operation in the background, over MCTP or through a tunnel (sent
 * directly through the kernel's mailbox ioctl, the kernel handles a
 * background operation itself and does not report it started); another CXL return code; or a negative errno:
 * -EINVAL if the parameters do not fit in a request.
 */
int cxlmi_cmd_perform_maintenance(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_perform_maintenance_req *in,
	size_t params_sz);

/**
 * cxlmi_cmd_identify_pbr_component() - Identify PBR Component (0700h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: the component's PID and the PIDs and UUIDs of its primary and
 *	secondary FMs. Each PID is bits 11:0 of its field, FFFh if none is
 *	assigned or registered.
 *
 * Return: 0 on success; a CXL return code; or a negative errno on failure.
 */
int cxlmi_cmd_identify_pbr_component(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_identify_pbr_component_rsp *ret);

/**
 * cxlmi_cmd_claim_ownership() - Claim Ownership (0701h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Operation (00h Register Primary FM and assign PID, 01h Register
 *	Secondary FM, 02h Update PID, 03h Promote Secondary FM; 04h-FFh are
 *	reserved), sent as given; the PID and UUID of the requesting FM, used
 *	by operations 00h and 01h; and the PID to assign to the device, used
 *	by operations 00h and 02h. Each PID is bits 11:0 of its field; bits
 *	15:12 are sent as 0.
 * @ret: the PIDs and UUIDs of the primary and secondary FMs. Each PID is
 *	bits 11:0 of its field, FFFh if no FM is registered.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the device
 * refuses the operation; or a negative errno on failure.
 */
int cxlmi_cmd_claim_ownership(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_claim_ownership_req *in,
	struct cxlmi_cmd_claim_ownership_rsp *ret);

/**
 * cxlmi_cmd_read_cdat() - Read CDAT (0702h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Target PID (bits 11:0, used only by PBR switches), Start Byte and
 *	Number of Bytes of the CDAT to read.
 * @ret: Total CDAT Size, Number of Bytes returned, and the CDAT data. It
 *	must have room for @in->num_bytes bytes of cdat_data.
 *
 * The device may return fewer bytes than asked for: @ret->num_bytes is the
 * number returned, and the rest of the @in->num_bytes bytes are zeroed.
 * Read a CDAT larger than one response in pieces, advancing Start Byte,
 * until Total CDAT Size bytes have been read.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL if
 * @in->num_bytes does not fit in a response, -EOVERFLOW if the device
 * reports more bytes than @in->num_bytes, or -EPROTO if it reports more
 * bytes than it returned.
 */
int cxlmi_cmd_read_cdat(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_read_cdat_req *in,
	struct cxlmi_cmd_read_cdat_rsp *ret);

/*
 * Definitions for Memory Device Commands, per CXL r4.0 Table 8-308.
 */

/**
 * cxlmi_cmd_memdev_identify() - Identify Memory Device (4000h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: the output payload of CXL r4.0 Table 8-309, in CPU order.
 *
 * A CXL 2.0 device's reply is 43h bytes, without the Dynamic Capacity
 * Event Log Size, which then reads 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EPROTO
 * if the reply is shorter than 43h bytes, or is 44h bytes, ending inside
 * the Dynamic Capacity Event Log Size.
 */
int cxlmi_cmd_memdev_identify(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_identify_rsp *ret);

int cxlmi_cmd_memdev_get_partition_info(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_get_partition_info_rsp *ret);
/**
 * cxlmi_cmd_memdev_set_partition_info() - Set Partition Info (4101h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Volatile Capacity, and Flags: bit 0 Immediate; bits 7:1 are
 *	reserved, and sent as 0.
 *
 * The input payload is 9 bytes (CXL r4.0 Table 8-311). Over the Linux
 * mailbox ioctl it goes as 0Ah bytes, padded with a zero byte, the only
 * size the kernel takes for it.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_partition_info(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_set_partition_info_req *in);
int cxlmi_cmd_memdev_get_lsa(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_memdev_get_lsa_req *in,
			     void *ret);
/**
 * cxlmi_cmd_memdev_set_lsa() - Set LSA (4103h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Offset, followed by @data_sz bytes of data, sent as given.
 * @data_sz: size of @in->data.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL
 * if the request is longer than Message Payload Length can give, 1FFFFFh
 * bytes (CXL r4.0 Table 7-16).
 */
int cxlmi_cmd_memdev_set_lsa(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_memdev_set_lsa_req *in,
			     size_t data_sz);

int cxlmi_cmd_memdev_get_health_info(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_memdev_get_health_info_rsp *ret);
int cxlmi_cmd_memdev_get_alert_config(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_get_alert_config_rsp *ret);
/**
 * cxlmi_cmd_memdev_set_alert_config() - Set Alert Configuration (4202h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Valid and Enable Alert Actions, a bit for each of the five
 *	thresholds in bits 4:0, and the thresholds. Bits 7:5 of both are
 *	reserved, and sent as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_alert_config(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_set_alert_config_req *in);
int cxlmi_cmd_memdev_get_shutdown_state(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_get_shutdown_state_rsp *ret);
/**
 * cxlmi_cmd_memdev_set_shutdown_state() - Set Shutdown State (4204h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: State: bit 0 Dirty; bits 7:1 are reserved, and sent as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_shutdown_state(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_set_shutdown_state_req *in);

/*
 * A number of Media Error Records a caller of
 * cxlmi_cmd_memdev_get_poison_list() may make room for. It is the
 * library's, not a limit of the specification.
 */
#define CXLMI_MAX_POISON_RECORDS 256
/**
 * cxlmi_cmd_memdev_get_poison_list() - Get Poison List (4300h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Poison List Flags and Get Poison List Physical Address, and its
 *	Length, the range to read the Poison List of. Bits 5:1 of the
 *	first qword are reserved, and sent as 0.
 * @ret: the output payload, with room for @max_records Media Error
 *	 Records.
 * @max_records: the number of records @ret has room for; 0 for none.
 *
 * The request limits the range the records are of, not their number
 * (CXL r4.0 Table 8-320). A device that returns more than @max_records
 * fails the command with -EOVERFLOW. The device sent them, and if it has
 * more, the next request may carry on past them: Restart Request
 * (CXLMI_POISON_LIST_RESTART_REQUEST) reads the list from its first entry
 * again, where the device supports it (Table 8-321, Restart Ack). More
 * room than a message can carry is taken as the room a message carries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW
 * if the device returns more than @max_records records, or -EPROTO if
 * fewer than it reports.
 */
int cxlmi_cmd_memdev_get_poison_list(struct cxlmi_endpoint *ep,
					struct cxlmi_tunnel_info *ti,
					struct cxlmi_cmd_memdev_get_poison_list_req *in,
					struct cxlmi_cmd_memdev_get_poison_list_rsp *ret,
					size_t max_records);
/*
 * Inject Poison (4301h), Clear Poison (4302h), Get Scan Media
 * Capabilities (4303h) and Scan Media (4304h) send the DPA of @in with
 * bits 5:0, which are reserved, as 0; Scan Media sends bits 7:1 of Scan
 * Media Flags as 0 too.
 */
int cxlmi_cmd_memdev_inject_poison(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_inject_poison_req *in);
int cxlmi_cmd_memdev_clear_poison(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_memdev_clear_poison_req *in);
int cxlmi_cmd_memdev_get_scan_media_capabilities(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_memdev_get_scan_media_capabilities_req *in,
				  struct cxlmi_cmd_memdev_get_scan_media_capabilities_rsp *ret);
/*
 * Scan Media (4304h)
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device runs the scan
 * as a background operation; another CXL return code; or a negative
 * errno.
 */
int cxlmi_cmd_memdev_scan_media(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_memdev_scan_media_req *in);
/*
 * A number of Media Error Records a caller of
 * cxlmi_cmd_memdev_get_scan_media_results() may make room for. It is the
 * library's, not a limit of the specification.
 */
#define CXLMI_MAX_SCAN_MEDIA_RECORDS 256
/**
 * cxlmi_cmd_memdev_get_scan_media_results() - Get Scan Media Results
 * (4305h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: the output payload, with room for @max_records Media Error
 *	 Records.
 * @max_records: the number of records @ret has room for; 0 for none.
 *
 * The request has no input payload, so cannot limit the number of
 * records, and the list may take several calls, the device setting More
 * Media Error Records while it has more (CXL r4.0 Section 8.2.10.9.4.6).
 * A device that returns more than @max_records fails the command with
 * -EOVERFLOW: the device sent them, and the next call may return the
 * ones after them. More room than a message can carry is taken as the
 * room a message carries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW
 * if the device returns more than @max_records records, or -EPROTO if
 * fewer than it reports.
 */
int cxlmi_cmd_memdev_get_scan_media_results(struct cxlmi_endpoint *ep,
				     struct cxlmi_tunnel_info *ti,
				     struct cxlmi_cmd_memdev_get_scan_media_results_rsp *ret,
				     size_t max_records);

/*
 * Sanitize (4400h)
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device runs the
 * sanitize as a background operation; another CXL return code; or a
 * negative errno.
 */
int cxlmi_cmd_memdev_sanitize(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti);
int cxlmi_cmd_memdev_secure_erase(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti);
/*
 * Media Operation (4402h): @in's Media Operation Class and Subclass, and
 * its DPA Range Count, are sent as given. Discovery is Class 00h,
 * Subclass 00h, and "Requests shall always specify a DPA Range Count of
 * 0" (CXL r4.0 Table 8-331); the device answers Invalid Input otherwise.
 * Sanitize and Zero, Class 01h with Subclass 00h and 01h, take
 * cxlmi_cmd_memdev_media_operations_sanitize().
 *
 * @ret has room for @in->discovery_osa.num_ops entries. A device that
 * returns more fails the command with -EOVERFLOW, and a reply that holds
 * fewer than it reports with -EPROTO.
 */
int cxlmi_cmd_memdev_media_operations_discovery(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_memdev_media_operations_discovery_req *in,
			struct cxlmi_cmd_memdev_media_operations_discovery_rsp *ret);
/*
 * The Starting DPA of each DPA Range of @in goes out with bits 5:0, which
 * are reserved, as 0.
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the device runs it as a
 * background operation; another CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_media_operations_sanitize(struct cxlmi_endpoint *ep,
			       struct cxlmi_tunnel_info *ti,
			       struct cxlmi_cmd_memdev_media_operations_sanitize_req *in);

/**
 * cxlmi_cmd_memdev_security_send() - Security Send (4600h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Security Protocol and SP Specific, followed by @data_sz bytes of
 *	data, sent as given.
 * @data_sz: size of @in->data.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL
 * if the request is longer than Message Payload Length can give, 1FFFFFh
 * bytes (CXL r4.0 Table 7-16).
 */
int cxlmi_cmd_memdev_security_send(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_memdev_security_send_req *in,
				   size_t data_sz);
/**
 * cxlmi_cmd_memdev_security_receive() - Security Receive (4601h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Security Protocol and SP Specific, sent as given, whatever the
 *	Security Protocol.
 * @ret: Buffer for the Data, the output payload; NULL if and only if
 *	 *@ret_size is 0.
 * @ret_size: On entry the size of @ret in bytes, which is the longest Data
 *	      accepted, at most 1FFFFFh (a CCI message's Message Payload
 *	      Length is 21 bits, CXL r4.0 Table 7-16); on success, set to the
 *	      length of the Data the device returned. Not changed on failure.
 *
 * The Data's format depends on the Security Protocol (CXL r4.0 Section
 * 8.2.10.9.7.2, see the SFSC), and its length varies (Table 8-342). As
 * the request (Table 8-341) has no allocation length, the device cannot
 * be told the size of @ret, and returns its Data whatever that size is.
 * Data longer than *@ret_size fails the command with -EOVERFLOW: the reply
 * is well formed, but there is no room for it. The device sent it, so it
 * is lost to the caller, and whether it can be received again depends on
 * the Security Protocol. A malformed reply, such as one whose Message
 * Payload Length is not its length, or one a transport cut short before
 * the library could check it, fails with -EPROTO. On success, the bytes
 * of @ret past the Data are set to 0.
 *
 * The reply is received into room for one byte more than *@ret_size, to
 * tell Data that fills @ret from Data that does not fit, on every
 * transport. Over the Linux mailbox ioctl, no more is asked for than the
 * mailbox payload size, which /sys/bus/cxl/devices/memX/payload_max
 * gives, the most the kernel copies out, so a buffer of that size takes a
 * reply that fills the mailbox. The kernel also refuses
 * Security Passthrough (46h) sent directly as a raw command, with -EPERM,
 * unless its raw_allow_all debugfs option is set.
 *
 * Return: 0 on success; a CXL return code (&enum cxlmi_cmd_retcode) if the
 * device did not complete the command; a negative errno on any other
 * failure: -EINVAL if the arguments do not fit together (nothing is sent),
 * -EOVERFLOW if the Data is longer than *@ret_size, -EPROTO if the reply
 * is malformed.
 */
int cxlmi_cmd_memdev_security_receive(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      struct cxlmi_cmd_memdev_security_receive_req *in,
			      void *ret, size_t *ret_size);

int cxlmi_cmd_memdev_get_security_state(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_get_security_state_rsp *ret);
int cxlmi_cmd_memdev_set_passphrase(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_memdev_set_passphrase_req *in);
int cxlmi_cmd_memdev_disable_passphrase(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_disable_passphrase_req *in);
int cxlmi_cmd_memdev_unlock(struct cxlmi_endpoint *ep,
			    struct cxlmi_tunnel_info *ti,
			    struct cxlmi_cmd_memdev_unlock_req *in);
int cxlmi_cmd_memdev_freeze_security_state(struct cxlmi_endpoint *ep,
					   struct cxlmi_tunnel_info *ti);
int cxlmi_cmd_memdev_passphrase_secure_erase(struct cxlmi_endpoint *ep,
			     struct cxlmi_tunnel_info *ti,
			     struct cxlmi_cmd_memdev_passphrase_secure_erase_req *in);

int cxlmi_cmd_memdev_get_sld_qos_control(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_memdev_get_sld_qos_control_rsp *ret);
/**
 * cxlmi_cmd_memdev_set_sld_qos_control() - Set SLD QoS Control (4701h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: QoS Telemetry Control (CXLMI_SLD_QOS_*: bit 0 Egress Port Congestion
 *	Enable, bit 1 Temporary Throughput Reduction Enable; bits 7:2 are
 *	reserved, and sent as 0), Egress Moderate and Severe Percentage, and
 *	Backpressure Sample Interval.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_sld_qos_control(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_memdev_set_sld_qos_control_req *in);
int cxlmi_cmd_memdev_get_sld_qos_status(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_get_sld_qos_status_rsp *ret);

/*
 * @ret has room for 8 region configurations, as a DCD "shall report
 * between 1 and 8 regions" (CXL r4.0 Table 8-346 00h). A device that
 * returns more fails the command with -EOVERFLOW, and a reply that does
 * not hold the configurations it reports and the counts after them with
 * -EPROTO. Each Region Decode Length, "in multiples of 256 MB" (Table
 * 8-347 08h), is returned in bytes: the count of 256 MB units the device
 * returns, times 256 MB, as QEMU and Linux read it (the text is ambiguous:
 * see cxlmi_cmd_memdev_identify_gfd()).
 */
int cxlmi_cmd_memdev_get_dc_config(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_memdev_get_dc_config_req *in,
			struct cxlmi_cmd_memdev_get_dc_config_rsp *ret);
/*
 * @ret has room for @in->extent_count extents, the caller's: the device
 * returns at most that many, and fewer when the rest do not fit in its
 * response. An Extent Count past what a response can carry is sent
 * brought down to that. 0 asks for none, for the Total Extent Count and
 * Generation Number alone. A device that returns more extents than were
 * asked for fails the command with -EOVERFLOW, and a reply that holds
 * fewer than it reports with -EPROTO.
 */
int cxlmi_cmd_memdev_get_dc_extent_list(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_memdev_get_dc_extent_list_req *in,
			struct cxlmi_cmd_memdev_get_dc_extent_list_rsp *ret);
/*
 * Add Dynamic Capacity Response (4802h) and Release Dynamic Capacity
 * (4803h) send Flags bit 0, More (CXLMI_DC_RESPONSE_MORE), as given, and
 * Flags bits 7:1 and bits 5:0 of each Updated Extent's Starting DPA,
 * which are reserved, as 0 (CXL r4.0 Tables 8-350 to 8-352).
 */
int cxlmi_cmd_memdev_add_dc_response(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_memdev_add_dc_response_req *in);
int cxlmi_cmd_memdev_release_dc(struct cxlmi_endpoint *ep,
				struct cxlmi_tunnel_info *ti,
				struct cxlmi_cmd_memdev_release_dc_req *in);

/*
 * Definitions for the GFD Component Management commands (49h), per CXL r4.0
 * Section 8.2.10.9.10 and Table 8-308. A G-FAM device (GFD) takes them on its
 * FM Interface, reached by the FM through a PBR switch with Fabric Crawl Out
 * (5701h): @ti a CXLMI_TUNNEL_HOP_PBR_PORT hop before the GFD has a PID, a
 * CXLMI_TUNNEL_HOP_PBR_PID one after. A GFD is a PBR device, which "shall
 * accept only" Identify, Get Supported Logs, Get Log, Identify PBR
 * Component and Claim Ownership "from an FM that is not registered as the
 * primary FM", and fails all others (Section 7.7.12.2), these among them:
 * the FM sending them must be its primary FM (Claim Ownership, 0701h).
 * A GFD also takes them on its Host Interface, from a host through the
 * GAE of its switch (Proxy GFD Management Command, 5809h): @ti a
 * CXLMI_TUNNEL_HOP_GAE_PROXY hop. They are not FM-API commands: sent
 * directly, over MCTP they go out as CXL CCI messages.
 */

/**
 * cxlmi_cmd_memdev_identify_gfd() - Identify GFD (4900h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: the number of Device Media Partitions (DMPs, 1 to 4), of DC
 *	Regions (1 to 8) and of Memory Group IDs; the supported Add Capacity
 *	Selection Policies (CXLMI_GFD_ADD_POLICY_*, bits 3:0, bit 3 as the
 *	GFD returns it, though it must be 0) and Release Capacity Removal
 *	Policies (CXLMI_GFD_RELEASE_POLICY_*); the QoS Telemetry Capability
 *	(CXLMI_GFD_QOS_CAP_*); the Sanitize on Release Configuration Support
 *	Mask, a bit per region; the Supported Block Size Mask of each region
 *	and DMP, valid below the region and DMP counts; and the Total
 *	Dynamic, Volatile Only and Persistent Only Capacity, in bytes: the
 *	GFD reports them in multiples of 256 MB, read as a count of 256 MB
 *	units, as the other Dynamic Capacity commands are. CXL r4.0 is
 *	ambiguous here: "in multiples of 256 MB" may also mean a byte count,
 *	the reading Tables 8-347 08h and 8-363 10h give the related Decode
 *	Length. Reserved bits and bytes are returned as 0.
 *
 * CXL r4.0 Table 8-353 has no row for 7Ch-8Bh, between Volatile Only
 * Capacity (74h, 8 bytes) and Persistent Only Capacity (8Ch), likely an
 * erratum. The library follows the table as printed: 7Ch-8Bh are taken
 * as reserved, and the reply is 94h bytes. A GFD that puts Persistent
 * Only Capacity at 7Ch instead, in an 84h-byte reply, fails the command
 * with -EPROTO.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EPROTO if
 * the reply is shorter than 94h bytes.
 */
int cxlmi_cmd_memdev_identify_gfd(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_identify_gfd_rsp *ret);

/**
 * cxlmi_cmd_memdev_get_gfd_status() - Get GFD Status (4901h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: status, Device Fatal, FW Halt, Media Status and Reset Needed
 *	(CXLMI_GFD_STATUS_*); the Negotiated Link Mode
 *	(CXLMI_GFD_LINK_MODE_MASK); the Maximum and Negotiated Link Width,
 *	the Supported Link Speeds Vector and the Max and Current Link Speed
 *	(each CXLMI_LINK_FIELD_MASK, in the encoding of the PCIe Link
 *	Capabilities and Status registers); the LTSSM State, the First
 *	Negotiated Lane Number and the Link State Flags (bits 3:0). Reserved
 *	bits are returned as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EPROTO if
 * the reply is shorter than 0Bh bytes.
 */
int cxlmi_cmd_memdev_get_gfd_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_status_rsp *ret);

/**
 * cxlmi_cmd_memdev_get_gfd_dc_region_config() - Get GFD DC Region
 *	Configuration (4902h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Region Count, the most regions to return, sent as given, and
 *	Starting Region Index, the first to return. Reserved bytes are sent
 *	as 0.
 * @ret: Number of Available Regions, Number of Regions Returned, each
 *	region's configuration, and the Total Number of Supported Extents,
 *	Number of Available Extents, Total Number of Supported Tags and
 *	Number of Available Tags. Of a region: Base, Decode Length (in bytes;
 *	the GFD reports it in multiples of 256 MB, read as a count of 256 MB
 *	units), Length and Block Size; attributes (CXLMI_DC_REGION_ATTR1_*);
 *	and sanitize_on_release (CXLMI_DC_REGION_SANITIZE_ON_RELEASE).
 *	Reserved bits and bytes are returned as 0. It has room for 8 regions,
 *	the most a GFD has.
 *
 * CXL r4.0 is ambiguous about the unit of Decode Length: Table 8-347 08h
 * calls it "the device-assigned number of bytes of DPA ... in multiples of
 * 256 MB", and Table 8-363 10h expects DMP Length, in bytes, to be the
 * same as DMP Decode Length, both of which read it as a byte count.
 * libcxlmi reads it as a count of 256 MB units, as it does for Get Dynamic
 * Capacity Configuration (4800h) and Get Host DC Region Config (5601h), in
 * each GFD command that takes or returns a Decode Length: 4902h, 4903h,
 * 4905h and 4906h.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more regions than @in->region_cnt or than 8, or -EPROTO if
 * the reply is too short for the regions it reports and the counters after
 * them.
 */
int cxlmi_cmd_memdev_get_gfd_dc_region_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_config_rsp *ret);

/**
 * cxlmi_cmd_memdev_set_gfd_dc_region_config() - Set GFD DC Region
 *	Configuration (4903h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Region ID (0 to 7), Block Size, sanitize_on_release
 *	(CXLMI_DC_REGION_SANITIZE_ON_RELEASE), Base, Decode Length, in bytes,
 *	a multiple of 256 MB (sent as a count of 256 MB units, as Get GFD DC
 *	Region Configuration returns it), and Length. Reserved bits and bytes
 *	are sent as 0.
 *
 * The GFD fails the command with Unsupported if the Sanitize on Release
 * setting differs from the region's and is not configurable for it (the
 * Sanitize on Release Configuration Support Mask of Identify GFD).
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL if
 * the Decode Length is not a multiple of 256 MB (nothing is sent).
 */
int cxlmi_cmd_memdev_set_gfd_dc_region_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_dc_region_config_req *in);

/**
 * cxlmi_cmd_memdev_get_gfd_dmp_config() - Get GFD DMP Configuration (4905h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: DMP Count, the most Device Media Partition configurations to return,
 *	sent as given, and Starting DMP Index, the first to return. Reserved
 *	bytes are sent as 0.
 * @ret: Number of Available DMPs, Number of DMP Configurations Returned,
 *	and each DMP's Base, Decode Length (in bytes, as for Get GFD DC Region
 *	Configuration), Length, Block Size, attributes
 *	(CXLMI_DC_REGION_ATTR1_*), DMP Index and sanitize_on_release
 *	(CXLMI_DC_REGION_SANITIZE_ON_RELEASE). Reserved bits and bytes are
 *	returned as 0. It has room for 4 DMPs, the most a GFD has.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more DMPs than @in->dmp_cnt or than 4, or -EPROTO if fewer
 * than it reports.
 */
int cxlmi_cmd_memdev_get_gfd_dmp_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dmp_config_rsp *ret);

/**
 * cxlmi_cmd_memdev_set_gfd_dmp_config() - Set GFD DMP Configuration (4906h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: DMP Count, Starting DMP Index, and DMP Count DMP configurations:
 *	Base, Decode Length, in bytes, a multiple of 256 MB (sent as a count
 *	of 256 MB units, a reading of CXL r4.0 explained at Get GFD DC Region
 *	Configuration), Length, Block Size, attributes, DMP Index and
 *	sanitize_on_release. The command does not set the media attributes,
 *	which are the GFD's; they and the DMP Index, which CXL r4.0 does not
 *	say how the GFD weighs against Starting DMP Index, are sent as given.
 *	Reserved bits and bytes are sent as 0.
 *
 * Meant for the initial configuration of a GFD, or for a DMP whose DPA
 * range no GDT entry maps; the GFD fails it with Invalid Input if a Memory
 * Group is active in the range.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL if
 * a Decode Length is not a multiple of 256 MB (nothing is sent).
 */
int cxlmi_cmd_memdev_set_gfd_dmp_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_dmp_config_req *in);

/**
 * cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists() - Get GFD DC Region Extent
 *	Lists (4904h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: GrpID, the Memory Group whose extents to return; Extent Count, the
 *	most to return, 0 for the totals only; and Starting Extent Index.
 *	Reserved bytes are sent as 0.
 * @ret: GrpID, Starting Extent Index, Returned Extent Count, Total Extent
 *	Count, Extent List Generation Number, and the extents returned: each
 *	extent's Starting DPA (bits 5:0, reserved, returned as 0), Length,
 *	Tag and Shared Extent Sequence. Reserved bytes are returned as 0.
 *	The caller allocates it with room for @in->extent_count extents.
 *
 * An Extent Count past what a response can carry is sent brought down to
 * that.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more extents than asked for, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret);

/**
 * cxlmi_cmd_memdev_gfd_dc_add() - GFD Dynamic Capacity Add (4907h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: GrpID, the Memory Group to add to (created if new);
 *	selection_policy, enum cxlmi_gfd_selection_policy; Region Number;
 *	Length; Tag; Extent Count; Max Response Extent List Size, the most
 *	extents to return; and Extent Count extents, each with its Starting
 *	DPA (bits 5:0 are reserved), Length, Tag and Shared Extent Sequence.
 *	Region Number and Tag are reserved for Prescriptive, Length for
 *	Prescriptive and Enable Shared Access, and Extent Count and the
 *	extents are present only for Prescriptive (CXL r4.0 Table 8-365):
 *	all are sent as given, whatever the policy, and so is a reserved
 *	Selection Policy. Reserved bits and bytes are sent as 0.
 *	For Prescriptive, CXL r4.0 does not say what tag the capacity gets.
 * @ret: the Memory Group's extents after the add, as for Get GFD DC Region
 *	Extent Lists: all of them, unless more than Max Response Extent List
 *	Size. If Total Extent Count is more than Returned Extent Count, read
 *	the rest with cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists(). The
 *	caller allocates it with room for @in->max_rsp_extents extents.
 *
 * The GFD adds all of the capacity or none of it. A Max Response Extent
 * List Size past what a response can carry is sent brought down to that.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL if
 * the extents do not fit in a request (nothing is sent); -EOVERFLOW if the
 * GFD returns more extents than asked for, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_gfd_dc_add(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_add_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret);

/**
 * cxlmi_cmd_memdev_gfd_dc_release() - GFD Dynamic Capacity Release (4908h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: GrpID, the Memory Group to release capacity from; flags, the
 *	Removal Policy (CXLMI_GFD_REMOVAL_*, under
 *	CXLMI_GFD_REMOVAL_POLICY_MASK) and CXLMI_GFD_RELEASE_SANITIZE;
 *	Length; Tag, the capacity to release for Tag-based; Extent Count; Max
 *	Response Extent List Size; and Extent Count extents, as for
 *	cxlmi_cmd_memdev_gfd_dc_add(). Length and Tag are reserved for
 *	Prescriptive, and Extent Count and the extents are present only for
 *	Prescriptive (CXL r4.0 Table 8-367): all are sent as given, whatever
 *	the policy, and so is a reserved Removal Policy. Reserved bits and
 *	bytes are sent as 0.
 * @ret: the Memory Group's extents after the release, as for
 *	cxlmi_cmd_memdev_gfd_dc_add(). The caller allocates it with room for
 *	@in->max_rsp_extents extents.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL if
 * the extents do not fit in a request (nothing is sent); -EOVERFLOW if the
 * GFD returns more extents than asked for, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_gfd_dc_release(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_release_req *in,
	struct cxlmi_cmd_memdev_get_gfd_dc_region_extent_lists_rsp *ret);

/**
 * cxlmi_cmd_memdev_gfd_dc_add_reference() - GFD Dynamic Capacity Add
 *	Reference (4909h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Tag, of the sharable capacity the FM is to hold a reference on, so
 *	that it is neither sanitized, freed nor reallocated while no extent
 *	list maps it.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_gfd_dc_add_reference(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_add_reference_req *in);

/**
 * cxlmi_cmd_memdev_gfd_dc_remove_reference() - GFD Dynamic Capacity Remove
 *	Reference (490Ah).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Tag, of the sharable capacity whose reference the FM drops. With no
 *	extent list left that maps it, the capacity is freed, and sanitized
 *	if so set.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_gfd_dc_remove_reference(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_remove_reference_req *in);

/**
 * cxlmi_cmd_memdev_gfd_dc_list_tags() - GFD Dynamic Capacity List Tags
 *	(490Bh).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Starting Index, the first tag to return, and Max Tags, the most to
 *	return, 0 for the Generation Number and the total only.
 * @ret: Generation Number, Total Number of Tags, num_tags_returned, and
 *	the tags returned: each one's Tag and flags
 *	(CXLMI_GFD_TAG_FM_HOLDS_REFERENCE). The response does not count the
 *	tags it returns (Bytes 8h-Bh are Reserved): num_tags_returned is the
 *	count its length gives. Reserved bits and bytes are returned as 0.
 *	The caller allocates it with room for @in->max_tags tags.
 *
 * A Max Tags past what a response can carry is sent brought down to that.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EPROTO if
 * the response is not as long as some number of whole tags, -EOVERFLOW if
 * it is longer than Max Tags tags.
 */
int cxlmi_cmd_memdev_gfd_dc_list_tags(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_req *in,
	struct cxlmi_cmd_memdev_gfd_dc_list_tags_rsp *ret);

/**
 * cxlmi_cmd_memdev_get_gfd_sat_entry() - Get GFD SAT Entry (490Ch).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: SAT Entry Count, the most SAT entries to return (1 to 4096), and
 *	Starting RPID Index, the RPID of the first. Reserved bytes are sent
 *	as 0.
 * @ret: Number of SAT Entries Returned, Starting RPID Index, and a
 *	GrpAccVec for each RPID from it: bit k set if the RPID has access to
 *	Memory Group k. It is returned as the GFD gives it: the bits past the
 *	Number of Memory Groups of Identify GFD are reserved. The caller
 *	allocates it with room for @in->sat_entry_count entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more entries than asked for, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_get_gfd_sat_entry(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_req *in,
	struct cxlmi_cmd_memdev_get_gfd_sat_entry_rsp *ret);

/**
 * cxlmi_cmd_memdev_set_gfd_sat_entry() - Set GFD SAT Entry (490Dh).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: SAT Update Count, and as many updates: each an RPID (bits 11:0)
 *	and the GrpAccVec to give it, sent as given, with
 *	CXLMI_GFD_SAT_NOTIFY_RPID to have the GFD notify the RPID. Reserved
 *	bits are sent as 0.
 *
 * Each update is atomic, but not the command: one that fails may have made
 * some of the updates. Read them back with
 * cxlmi_cmd_memdev_get_gfd_sat_entry().
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_gfd_sat_entry(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_sat_entry_req *in);

/**
 * cxlmi_cmd_memdev_get_gfd_qos_control() - Get GFD QoS Control (490Eh).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: QoS Telemetry Control (CXLMI_GFD_QOS_*_EN), Egress Moderate and
 *	Severe Percentages, Backpressure Sample Interval, ReqCmpBasis and
 *	Completion Collection Interval. Reserved bits are returned as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_get_gfd_qos_control(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_qos_control_rsp *ret);

/**
 * cxlmi_cmd_memdev_set_gfd_qos_control() - Set GFD QoS Control (490Fh).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the parameters to set, as cxlmi_cmd_memdev_get_gfd_qos_control()
 *	returns them. Reserved bits are sent as 0; a value out of its range
 *	is the GFD's to refuse.
 * @ret: the parameters set, as the GFD returns them.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_gfd_qos_control(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_qos_control_req *in,
	struct cxlmi_cmd_memdev_set_gfd_qos_control_rsp *ret);

/**
 * cxlmi_cmd_memdev_get_gfd_qos_status() - Get GFD QoS Status (4910h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: Backpressure Average Percentage.
 *
 * Mandatory if the GFD supports Egress Port Congestion (the QoS Telemetry
 * Capabilities of Identify GFD).
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_get_gfd_qos_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_qos_status_rsp *ret);

/**
 * cxlmi_cmd_memdev_get_gfd_qos_bw_limit() - Get GFD QoS BW Limit (4911h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Number of RPIDs, at least 1, and Start RPID (bits 11:0). Reserved
 *	bits are sent as 0.
 * @ret: Number of RPIDs, Start RPID, and a QoS Limit Fraction for each
 *	RPID from it. Reserved bits are returned as 0. The caller allocates it
 *	with room for @in->num_rpids fractions.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more fractions than asked for, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_get_gfd_qos_bw_limit(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_req *in,
	struct cxlmi_cmd_memdev_get_gfd_qos_bw_limit_rsp *ret);

/**
 * cxlmi_cmd_memdev_set_gfd_qos_bw_limit() - Set GFD QoS BW Limit (4912h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Number of RPIDs, Start RPID (bits 11:0), and a QoS Limit Fraction
 *	for each RPID from it. Reserved bits are sent as 0.
 * @ret: the limits set, as for cxlmi_cmd_memdev_get_gfd_qos_bw_limit(). The
 *	caller allocates it with room for @in->num_rpids fractions.
 *
 * The GFD fails the command with Internal Error if it set the limits of
 * some of the RPIDs only.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more fractions than were sent, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_set_gfd_qos_bw_limit(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_req *in,
	struct cxlmi_cmd_memdev_set_gfd_qos_bw_limit_rsp *ret);

/**
 * cxlmi_cmd_memdev_get_gdt_config() - Get GDT Configuration (4913h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: RPID (bits 11:0), the host's PBR_ID; GDT Count, the most GDT
 *	entries to return (up to 8), 0 for the Total GDT Count only; and
 *	Starting GDT Index. Reserved bits and bytes are sent as 0.
 * @ret: RPID, Starting GDT Index, Returned GDT Count, Total GDT Count,
 *	and the entries returned: each one's GDT Index, valid
 *	(CXLMI_GDT_ENTRY_VALID), coh (CXLMI_GDT_ENTRY_COH), HPABase, DPABase,
 *	DPALen, Intlv, Gran and Way. Reserved bits and bytes are returned as
 *	0. The caller allocates it with room for @in->gdt_count entries.
 *
 * A host's command: a GFD refuses it on its FM interface with Unsupported.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GFD returns more entries than asked for, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_memdev_get_gdt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_get_gdt_config_req *in,
	struct cxlmi_cmd_memdev_get_gdt_config_rsp *ret);

/**
 * cxlmi_cmd_memdev_set_gdt_config() - Set GDT Configuration (4914h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: RPID (bits 11:0), GDT Count (1 to 8), Starting GDT Index, and GDT
 *	Count entries, as cxlmi_cmd_memdev_get_gdt_config() returns them. Each
 *	entry's GDT Index, which CXL r4.0 does not say how the GFD weighs
 *	against Starting GDT Index, is sent as given. Reserved bits and bytes
 *	are sent as 0.
 *
 * A host's command: a GFD refuses it on its FM interface with Unsupported.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_memdev_set_gdt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_memdev_set_gdt_config_req *in);

/*
 * Definitions for FM API Commands, per CXL r4.0 Table 8-397.
 */
int cxlmi_cmd_fmapi_identify_sw_device(struct cxlmi_endpoint *ep,
		       struct cxlmi_tunnel_info *ti,
		       struct cxlmi_cmd_fmapi_identify_sw_device_rsp *ret);
/*
 * @ret has room for @in->num_ports blocks. The reply's Number of Ports,
 * "Number of port information blocks returned" (CXL r4.0 Table 7-20), may
 * be fewer: @ret->num_ports is that many. A device that returns more fails
 * the command with -EOVERFLOW, and a reply that holds fewer than it
 * reports with -EPROTO.
 */
int cxlmi_cmd_fmapi_get_phys_port_state(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_phys_port_state_req *in,
			struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret);
int cxlmi_cmd_fmapi_phys_port_control(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_phys_port_control_req *in);
/*
 * Send PPB CXL.io Configuration Request (5103h) and Send LD CXL.io
 * Configuration Request (5301h) send bits 22:16 of the field at 1h, which
 * are reserved, as 0 (CXL r4.0 Tables 7-23 and 7-41).
 */
int cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(struct cxlmi_endpoint *ep,
			  struct cxlmi_tunnel_info *ti,
			  struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req *in,
			  struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp *ret);
int cxlmi_cmd_fmapi_get_domain_validation_sv_state(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp *ret);
int cxlmi_cmd_fmapi_set_domain_validation_sv(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_domain_validation_sv_req *in);
int cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req *in,
			struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp *ret);
int cxlmi_cmd_fmapi_get_domain_validation_sv(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_domain_validation_sv_req *in,
			struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_vcs_info() - Get Virtual CXL Switch Info (5200h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Start vPPB, vPPB List Limit and Number of VCSs, each at least 1,
 *	then that many VCS IDs.
 * @ret: room for 4 + @in->num_vcs * (4 + 4 * @in->vppb_list_limit) bytes.
 *
 * Each VCS information block in @ret holds
 * CXLMI_VCS_INFO_NUM_ENTRIES(block, @in->vppb_list_limit) vPPB entries,
 * so the blocks differ in size; cxlmi_fmapi_vcs_info_block() finds them.
 * On success the library has checked that the reply holds the blocks.
 * Bytes after them, fields appended by a later revision (CXL r4.0 Section
 * 8.2.10), are not returned: bytes of @ret past the blocks are set to 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EINVAL if
 * vPPB List Limit or Number of VCSs is 0, -EOVERFLOW if the reply's Number
 * of VCSs is more than @in->num_vcs, or -EPROTO if the reply does not hold
 * Number of VCSs blocks.
 */
int cxlmi_cmd_fmapi_get_vcs_info(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_fmapi_get_vcs_info_req *in,
				 struct cxlmi_cmd_fmapi_get_vcs_info_rsp *ret);

/**
 * cxlmi_fmapi_vcs_info_block() - A VCS information block in a Get Virtual
 * CXL Switch Info response.
 * @rsp: response filled by a successful cxlmi_cmd_fmapi_get_vcs_info()
 * @vppb_list_limit: the vPPB List Limit of its request
 * @index: the block, from 0
 *
 * Return: the block, or NULL if @index is not less than @rsp->num_vcs.
 */
struct cxlmi_cmd_fmapi_vcs_info_block *
cxlmi_fmapi_vcs_info_block(struct cxlmi_cmd_fmapi_get_vcs_info_rsp *rsp,
			   uint8_t vppb_list_limit, unsigned int index);
/*
 * Bind vPPB (5201h)
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the switch runs the bind
 * as a background operation; another CXL return code; or a negative
 * errno.
 */
int cxlmi_cmd_fmapi_bind_vppb(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_bind_vppb_req *in);
/*
 * Unbind vPPB (5202h) sends bits 7:4 of the Unbind Option byte, which are
 * reserved, as 0 (CXL r4.0 Table 7-36).
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the switch runs the
 * unbind as a background operation; another CXL return code; or a
 * negative errno.
 */
int cxlmi_cmd_fmapi_unbind_vppb(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_unbind_vppb_req *in);
/*
 * Generate AER Event (5203h): aer_error bits 4:0 are the bit position of
 * the error in the AER Correctable (Severity 0) or Uncorrectable (Severity
 * 1) Error Status register, bit 31 is the Severity, and bits 30:5, which
 * are reserved, are sent as 0; aer_header is the TLP header to place in
 * the AER registers, sent as given with no byte swapping.
 */
int cxlmi_cmd_fmapi_generate_aer_event(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_generate_aer_event_req *in);

int cxlmi_cmd_fmapi_send_ld_cxlio_config_request(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req *in,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp *ret);
/**
 * cxlmi_cmd_fmapi_send_ld_cxlio_mem_request() - Send LD CXL.io Memory
 * Request (5302h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the request, followed, for a write (Bit[23] of the field at 01h
 *	set), by @in->transaction_len bytes of Transaction Data. A read
 *	sends none: Transaction Data is "Valid only for write transactions"
 *	(CXL r4.0 Table 7-43). Transaction Length is sent as given, above
 *	its "maximum of 4 KB (1000h)" too: the device answers that. Bits
 *	11:0 and 22:20 of the field at 01h are reserved, and sent as 0.
 * @ret: Return Size, and for a read the Return Data: it must have room for
 *	@in->transaction_len bytes of return_data. For a write
 *	(Bit[23] of the field at 01h set), Return Data is not valid and is
 *	not copied.
 *
 * Return: the CXL return code, or a negative errno; -EOVERFLOW if a
 * read's Return Size is more than was asked for, -EPROTO if it is more than
 * the reply carries.
 */
int cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *in,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret);

int cxlmi_cmd_fmapi_get_ld_info(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_ld_info_rsp *ret);
int cxlmi_cmd_fmapi_get_ld_allocations(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_ld_allocations_req *in,
			struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret);
/*
 * Set LD Allocations, and Get and Set QoS Allocated BW and QoS BW Limit:
 * @ret has room for @in->number_ld entries. A device that returns more
 * fails the command with -EOVERFLOW, and a reply that holds fewer than it
 * reports with -EPROTO.
 */
int cxlmi_cmd_fmapi_set_ld_allocations(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_ld_allocations_req *in,
			struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret);
int cxlmi_cmd_fmapi_get_qos_control(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_get_qos_control_rsp *ret);
/*
 * Set QoS Control (5404h) sends bits 7:2 of QoS Telemetry Control, which
 * are reserved, as 0 (CXL r4.0 Table 7-52).
 */
int cxlmi_cmd_fmapi_set_qos_control(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_set_qos_control_req *in,
				    struct cxlmi_cmd_fmapi_set_qos_control_rsp *ret);
int cxlmi_cmd_fmapi_get_qos_status(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_fmapi_get_qos_status_rsp *ret);
int cxlmi_cmd_fmapi_get_qos_allocated_bw(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req *in,
			struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret);
int cxlmi_cmd_fmapi_set_qos_allocated_bw(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *in,
			struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret);
int cxlmi_cmd_fmapi_get_qos_bw_limit(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_qos_bw_limit_req *in,
			struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret);
int cxlmi_cmd_fmapi_set_qos_bw_limit(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *in,
			struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret);

/*
 * LD Map Length is Min(LD Map List Limit, Number of LDs - Start LD ID)
 * (CXL r4.0 Table 7-61). A device whose LD Map Length is more than
 * @in->ld_map_list_limit fails the command with -EOVERFLOW, and one whose
 * reply holds fewer LD Map entries than LD Map Length with -EPROTO. @ret
 * then holds Number of LDs, Number of Heads and Start LD ID as the device
 * returned them, an LD Map Length of 0 and none of the LD Map.
 */
int cxlmi_cmd_fmapi_get_multiheaded_info(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_get_multiheaded_info_req *in,
			 struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret);
/*
 * @ret has room for @in->num_heads blocks. A device that returns more
 * fails the command with -EOVERFLOW, and a reply that holds fewer than it
 * reports with -EPROTO.
 */
int cxlmi_cmd_fmapi_get_head_info(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_get_head_info_req *in,
			 struct cxlmi_cmd_fmapi_get_head_info_rsp *ret);

/*
 * Total Dynamic Capacity, "in multiples of 256 MB" (CXL r4.0 Table 7-65
 * 0Ch), is returned in bytes: the count of 256 MB units the device
 * returns, times 256 MB.
 */
int cxlmi_cmd_fmapi_get_dcd_info(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_dcd_info_rsp *ret);
/*
 * Get Host DC Region Configuration, Get DC Region Extent Lists and
 * Dynamic Capacity List Tags: @ret has room for 8 region configurations
 * (Number of Available Regions is as Get Dynamic Capacity Configuration
 * defines it, CXL r4.0 Table 7-67 2h: "between 1 and 8 regions"),
 * @in->extent_count extents, @in->tags_count tags. A device that returns
 * more fails the command with -EOVERFLOW, and a reply that holds fewer
 * than it reports (or, for the regions, not the counts after them) with
 * -EPROTO. Each Region Decode Length is returned in bytes, as Get
 * Dynamic Capacity Configuration returns it (Table 7-68 08h: "As defined
 * in Table 8-347").
 */
int cxlmi_cmd_fmapi_get_host_dc_region_config(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_host_dc_region_config_req *in,
			struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp *ret);
/**
 * cxlmi_cmd_fmapi_set_dc_region_config() - Set DC Region Configuration
 * (5602h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: the Region ID, Region Block Size and Sanitize on Release to set.
 *	Bits 7:1 of the Sanitize on Release byte are reserved, and sent as 0.
 * @ret: the response payload, in the request's layout (CXL r4.0 Table
 *	7-69), or NULL. A successful reply without all of it fails with
 *	-EPROTO.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_dc_region_config(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_dc_region_config_req *in,
			struct cxlmi_cmd_fmapi_set_dc_region_config_rsp *ret);
int cxlmi_cmd_fmapi_get_dc_region_extent_lists(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req *in,
	struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret);
/*
 * Initiate Dynamic Capacity Add (5604h) and Initiate Dynamic Capacity
 * Release (5605h) send bits 7:4 of the Selection Policy byte, bits 7:6 of
 * the release Flags, and bits 5:0 of each extent's Starting DPA, which are
 * reserved, as 0 (CXL r4.0 Tables 7-72, 7-73 and 8-230). The rest is sent
 * as given, whatever the policy: Extent Count and the extents too, which
 * the specification has present only for Prescriptive.
 */
int cxlmi_cmd_fmapi_initiate_dc_add(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_initiate_dc_add_req *in);
int cxlmi_cmd_fmapi_initiate_dc_release(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_initiate_dc_release_req *in);
int cxlmi_cmd_fmapi_dc_add_reference(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_dc_add_reference_req *in);
int cxlmi_cmd_fmapi_dc_remove_reference(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_dc_remove_reference_req *in);
int cxlmi_cmd_fmapi_dc_list_tags(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_dc_list_tags_req *in,
			struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret);

/**
 * cxlmi_cmd_fmapi_identify_pbr_switch() - Identify PBR Switch (5700h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @ret: GAE Support Map (bit n set if VCS n has a GAE instance), Number of
 *	DRTs, Number of RGTs, and the dynamic routing modes supported: bit 0
 *	Random, bit 1 Congestion Avoidance, bit 2 Advanced Congestion
 *	Avoidance, bit 6 Vendor-specific Routing Mode 1, bit 7 Vendor-specific
 *	Routing Mode 2; bits 5:3, reserved, are returned as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_identify_pbr_switch(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp *ret);

/**
 * cxlmi_cmd_fmapi_fabric_crawl_out() - Fabric Crawl Out (5701h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: Target Type (0h Port Number, 1h PBR-ID), Target (the egress port
 *	number in bits 7:0 for Target Type 0h, the target PID in bits 11:0
 *	for Target Type 1h; the other bits are sent as 0; a reserved Target
 *	Type, and Target with it, are sent as given), Command Size, and
 *	the Management Command: Command Size bytes of a complete request
 *	message in the CCI Message Format, header included, built by the
 *	caller.
 * @ret: Response Length, and the Response Message: the response in the
 *	CCI Message Format, header included. It must have room for
 *	@ret_msg_size bytes of response_message.
 * @ret_msg_size: the longest Response Message accepted, in bytes.
 *
 * The response message is returned as is: its header holds the return
 * code of the tunneled command, which may fail while Fabric Crawl Out
 * succeeds. The bytes of @ret->response_message past Response Length are
 * set to 0.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the target is
 * a nonexistent switch port or a PID with no valid DRT entry; or a
 * negative errno: -EINVAL if Command Size is less than a CCI message
 * header or @ret_msg_size does not fit in a response,
 * -EOVERFLOW if the Response Length is more than @ret_msg_size, or -EPROTO
 * if it is more than the switch returned or less than a CCI message header
 * (0Ch bytes).
 */
int cxlmi_cmd_fmapi_fabric_crawl_out(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_fabric_crawl_out_req *in,
	struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *ret,
	size_t ret_msg_size);

/**
 * cxlmi_cmd_fmapi_get_pbr_link_partner_info() - Get PBR Link Partner Info
 *	(5702h).
 * @ep: endpoint
 * @ti: tunnel information, or NULL
 * @in: Number of Ports, and the Port ID List of that many ports.
 * @ret: Number of Ports, and a Link Partner Info block for each, as
 *	reported in the latest Link Partner Info VDM received on the port.
 *	In each block, pid_device_type holds the PID in bits 11:0 and the
 *	Device Type in bits 15:12. It must have room for @in->num_ports
 *	blocks.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more blocks than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_pbr_link_partner_info(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *in,
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_pid_target_list() - Get PID Target List (5703h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: Start Index of the first target to return, and Number of Targets,
 *	the most targets to return.
 * @ret: Total Number of Targets the switch supports, Number of Targets
 *	returned, and a Target List entry for each: Target ID, Target Type
 *	(bits 2:0: 0h Fabric Port, 1h Host Edge Port, 2h Downstream Edge
 *	Port), Instance ID, VCS ID (valid only for a Host Edge Port),
 *	Physical Port ID, and the PID currently assigned (bits 11:0, FFFh if
 *	unassigned). Reserved bits are returned as 0. It must have room for
 *	@in->num_targets entries.
 *
 * The list does not include the PID assigned to the switch itself with
 * Claim Ownership.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more targets than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_pid_target_list(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_target_list_req *in,
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret);

/**
 * cxlmi_cmd_fmapi_configure_pid_assignment() - Configure PID Assignment
 *	(5704h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: Operation (bits 2:0: 0h Assign PID, 1h Clear PID), Number of
 *	Targets, and a PID Assignment List of that many entries: the PID
 *	(bits 11:0), the Target ID as reported by Get PID Target List, and
 *	the Instance ID. Reserved bits are sent as 0; a reserved Operation
 *	is sent as given.
 *
 * The switch does not update its DRT entries for the PIDs assigned or
 * cleared: use Set DRT for that.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if a target is
 * invalid or a PID is already assigned to another target in the switch;
 * or a negative errno.
 */
int cxlmi_cmd_fmapi_configure_pid_assignment(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_pid_assignment_req *in);

/**
 * cxlmi_cmd_fmapi_get_pid_binding() - Get PID Binding (5705h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: Target VCS, and Target vPPB (reserved when the binding target is a
 *	Host ES VCS).
 * @ret: the PID of the remote binding target (bits 11:0, FFFh if unbound),
 *	and the Latency Entry Base Unit, Latency Entry, BW Entry Base Unit
 *	and BW Entry of the path between host and target device, as in the
 *	ACPI HMAT System Locality Latency and Bandwidth Information
 *	Structure, valid only when the binding target is a Downstream ES VCS.
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the switch runs the
 * command in the background, in which case @ret is not written; another
 * CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_get_pid_binding(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_binding_req *in,
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp *ret);

/**
 * cxlmi_cmd_fmapi_configure_pid_binding() - Configure PID Binding (5706h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: Operation (bits 2:0: 0h Bind, 1h Unbind), Target VCS, Target vPPB
 *	(reserved when the binding target is a Downstream ES VCS), the PID of
 *	the remote binding target (bits 11:0), and the Latency Entry Base
 *	Unit, Latency Entry, BW Entry Base Unit and BW Entry of the path
 *	between host and target device, as in the ACPI HMAT System Locality
 *	Latency and Bandwidth Information Structure (reserved when the
 *	binding target is a Host ES VCS). Reserved bits and bytes are sent
 *	as 0; a reserved Operation, Target vPPB and the latency and
 *	bandwidth fields are sent as given.
 *
 * Return: 0 on success; CXLMI_RET_BACKGROUND if the switch runs the
 * command in the background; another CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_configure_pid_binding(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_pid_binding_req *in);

/**
 * cxlmi_cmd_fmapi_get_table_descriptors() - Get Table Descriptors (5707h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: Start Index of the first descriptor to return, and Number of
 *	Descriptors, the most descriptors to return. No more are asked for
 *	than fit in one CCI message.
 * @ret: Start Index, Number of Descriptors returned, and a descriptor of
 *	each DPID Routing Table or Routing Group Table: Table Type (bits 1:0:
 *	0h DRT, 1h RGT), Table Index, and the Active Port Mask, a bit per
 *	physical port that uses the table. Reserved bits and bytes are
 *	returned as 0. It must have room for @in->num_descriptors entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more descriptors than were requested, or -EPROTO if fewer
 * than it reports.
 */
int cxlmi_cmd_fmapi_get_table_descriptors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_table_descriptors_req *in,
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_drt() - Get DRT (5708h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: DRT Index of the DPID Routing Table to read, Number of Entries, the
 *	most entries to return, and Start Entry, the first to return.
 *	Reserved bytes are sent as 0.
 * @ret: DRT Index, Number of Entries returned, Start Entry, the Associated
 *	RGT Index, and each DRT entry: Entry Type (bits 1:0: 0h Invalid, 1h
 *	Physical Port number, 2h RGT index) and Routing Target, the physical
 *	port or RGT entry index. Reserved bits and bytes are returned as 0.
 *	It must have room for @in->num_entries entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_drt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_drt_req *in,
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_drt() - Set DRT (5709h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: DRT Index of the DPID Routing Table to configure, Number of
 *	Entries, Start Entry, and a DRT Entry List of that many entries, in
 *	the format of Get DRT. Reserved bits and bytes are sent as 0; the
 *	reserved Entry Type, 3h, is sent as given.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_drt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_drt_req *in);

/**
 * cxlmi_cmd_fmapi_get_rgt() - Get RGT (570Ah).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: RGT Index of the Routing Group Table to read, Number of Entries,
 *	the most entries to return, and Start Entry, the first to return.
 *	Reserved bytes are sent as 0.
 * @ret: RGT Index, Number of Entries returned, Start Entry, and each RGT
 *	entry: eight Egress Port physical port numbers; highest_entry, with
 *	the Highest Valid Entry (bits 2:0) and Highest Primary Entry (bits
 *	5:3) indices into them; and dynamic_routing, with the Dynamic Routing
 *	Mode (bits 2:0: 0h Random, 1h Congestion Avoidance, 2h Advanced
 *	Congestion Avoidance, 6h-7h vendor specific) and the Mix Setting
 *	(bits 5:3). Reserved bits and bytes are returned as 0. It must have
 *	room for @in->num_entries entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_rgt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_rgt_req *in,
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_rgt() - Set RGT (570Bh).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: RGT Index of the Routing Group Table to configure, Number of
 *	Entries, Start Entry, and an RGT Entry List of that many entries, in
 *	the format of Get RGT. Reserved bits and bytes are sent as 0; the
 *	Dynamic Routing Mode is sent as given.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_rgt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_rgt_req *in);

/**
 * cxlmi_cmd_fmapi_get_ldst_idt_caps() - Get LDST/IDT Capabilities (570Ch).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance: 0 for the USP, 1 and above for the DSP vPPBs in
 *	increasing Device Number, Function Number order.
 * @ret: vPPB Instance, Number of Segments (0 or a power of 2), LDST Segment
 *	Size (bits 2:0, LSegSz in the FSegSz encoding), Number of IDT
 *	entries, Number of Completer ID-Based Re-Router entries, the Local
 *	PID of the vPPB (bits 11:0, FFFh if unassigned), and the Fabric Base
 *	and Fabric Limit HPAs of the LDST. Reserved bits are returned as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_get_ldst_idt_caps(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_ldst_idt_config() - Set LDST/IDT Configuration
 *	(570Dh).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, LDST Segment Size (bits 2:0, LSegSz in the FSegSz
 *	encoding), and the FabricBase and FabricLimit HPAs of the LDST, both
 *	aligned to the segment size; a value of 0 disables the LDST/IDT
 *	decoder. Reserved bits are sent as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_ldst_idt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_idt_config_req *in);

/**
 * cxlmi_cmd_fmapi_get_ldst_segment_entries() - Get LDST Segment Entries
 *	(570Eh).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance (0 for the USP, 1 and above for the DSP vPPBs), Seg
 *	Count, the most entries to return, and Starting Segment Index, the
 *	first to return; segment 0 maps the HPA at FabricBase. Reserved bytes
 *	are sent as 0.
 * @ret: Seg Count returned, Starting Segment Index, and each LDST Segment
 *	Entry: valid (bit 0 Valid Entry, bit 1 Enable PCIe Segment), intlv
 *	(Interleave Mode, bits 3:0), gran (Interleave Granularity, bits 3:0),
 *	and dpid_ix (bits 11:0), the DPID if Interleave Mode is 0, else the
 *	index of the IDT entry of the first device in the interleave set.
 *	Reserved bits and bytes are returned as 0. It must have room for
 *	@in->seg_count entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_ldst_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_ldst_segment_entries() - Set LDST Segment Entries
 *	(570Fh).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, Seg Count, Starting Segment Index, and a Segment List
 *	of that many entries, in the format of Get LDST Segment Entries.
 *	Reserved bits and bytes are sent as 0; reserved Interleave Mode and
 *	Granularity encodings are sent as given.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if access to a
 * DPID is not enabled in the LDST Access Vector; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_ldst_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *in);

/**
 * cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries() - Get LDST IDT DPID Entries
 *	(5710h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, LDST IDT Entry Count, the most entries to return,
 *	and Starting LDST IDT Entry Index, the first to return. Reserved
 *	bytes are sent as 0.
 * @ret: LDST IDT Entry Count returned, Starting LDST IDT Entry Index, and
 *	the DPID (bits 11:0) of the target device of each IDT entry.
 *	Reserved bits are returned as 0. It must have room for
 *	@in->idt_entry_count entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries() - Set LDST IDT DPID Entries
 *	(5711h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, LDST IDT Entry Count, Starting LDST IDT Entry Index,
 *	and that many DPIDs (bits 11:0), from 8h. Reserved bits and bytes
 *	are sent as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *in);

/**
 * cxlmi_cmd_fmapi_get_cid_rerouter_entries() - Get Completer ID-Based
 *	Re-Router Entries (5712h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, Completer ID-Based Re-Router Entry Count, the most
 *	entries to return, and Starting Entry Index, the first to return.
 *	Reserved bytes are sent as 0.
 * @ret: Entry Count returned, Starting Entry Index, and each entry: dpid,
 *	the PID of the requester (bits 11:0) and Enable PCIe Segment (bit
 *	12); the Requester PCIe Segment, valid if Enable PCIe Segment is set;
 *	the Requester Bus Number; and requester_devfn, the Requester Function
 *	(bits 2:0) and Device (bits 7:3) Numbers. Reserved bits are returned
 *	as 0. It must have room for @in->entry_count entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_cid_rerouter_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req *in,
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_cid_rerouter_entries() - Set Completer ID-Based
 *	Re-Router Entries (5713h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, Completer ID-Based Re-Router Entry Count, Starting
 *	Entry Index, and an Entry List of that many entries, in the format
 *	of Get Completer ID-Based Re-Router Entries. Reserved bits and bytes
 *	are sent as 0.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if access to a
 * DPID is not enabled in the LDST Access Vector; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_cid_rerouter_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *in);

/**
 * cxlmi_cmd_fmapi_get_ldst_access_vector() - Get LDST Access Vector
 *	(5714h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: Start Byte, the offset into the LDST Access Vector (LAV), and
 *	Number of Bytes, the most bytes to return. No more are asked for
 *	than fit in one CCI message.
 * @ret: Number of Bytes returned, and the Vector Data from Start Byte: bit
 *	n of the LAV set if LDST and ID-Based Re-Router access to PID n is
 *	enabled. It must have room for @in->num_bytes bytes.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the byte range
 * exceeds the vector; or a negative errno: -EOVERFLOW if the switch returns
 * more bytes than were requested, or -EPROTO if fewer than it reports.
 */
int cxlmi_cmd_fmapi_get_ldst_access_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_vcs_ldst_access_vector() - Get VCS LDST Access
 *	Vector (5715h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID of the VCS to query, Start Byte and Number of Bytes, as for
 *	Get LDST Access Vector. Reserved bytes are sent as 0.
 * @ret: as for Get LDST Access Vector, the LAV of the VCS. It must have
 *	room for @in->num_bytes bytes.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the byte range
 * exceeds the vector; or a negative errno: -EOVERFLOW if the switch returns
 * more bytes than were requested, or -EPROTO if fewer than it reports.
 */
int cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret);

/**
 * cxlmi_cmd_fmapi_configure_vcs_ldst_access() - Configure VCS LDST Access
 *	(5716h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID of the VCS to configure, and pid_operation: the PID of the
 *	LDST or Completer ID-Based Re-Router target (bits 11:0) and the
 *	Operation (bits 14:12: 0h enables, 1h disables access to the PID in
 *	the LAV). Reserved bits and bytes are sent as 0; a reserved
 *	Operation is sent as given.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_configure_vcs_ldst_access(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req *in);

/*
 * The Global Memory Access Endpoint (GAE) command set (58h), CXL r4.0
 * Section 7.7.14 and Table 8-397: a host's commands to the GAE of its
 * switch, through the switch's Mailbox CCI (Switch Host Mailbox, MG) or
 * its MCTP-based CCI (P). They are FM-API commands: an endpoint without
 * FM-API fails them with -EOPNOTSUPP, and over MCTP they go out on the FM
 * API message type.
 */

/**
 * cxlmi_cmd_fmapi_identify_gae() - Identify GAE (5800h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: Start vPPB Instance (0 for the GAE, 1 and above for the DSP vPPBs
 *	in increasing Device Number, Function Number order) and Number of
 *	vPPBs, the most entries to return.
 * @ret: pid_support, the Total Number of Supported Enabled PIDs (bits
 *	11:0, CXLMI_GAE_ENABLED_PIDS_MASK) and the
 *	CXLMI_GAE_*_SUPPORTED bits; the Total Number of Supported and the
 *	Number of Available proxy threads; Start vPPB Instance, Number of
 *	vPPBs returned, and the Number of FAST Segments of each. Reserved
 *	bits and bytes are returned as 0. It must have room for
 *	@in->num_vppbs entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GAE returns more vPPBs than were requested, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_fmapi_identify_gae(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_gae_req *in,
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_pid_interrupt_vector() - Get PID Interrupt Vector
 *	(5801h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: Start Byte, the offset into the 200h-byte PID Interrupt Vector,
 *	Number of Bytes, the most bytes to return, and flags,
 *	CXLMI_GAE_PID_IRQ_CLEAR_ON_READ or 0; reserved bits are sent as 0.
 *	No more bytes are asked for than fit in one CCI message.
 * @ret: Number of Bytes returned, and the Vector Data from Start Byte: bit
 *	n of the vector set if the GAE received a GAM from PID n since it
 *	was last cleared. It must have room for @in->num_bytes bytes.
 *
 * Clear on Read clears the whole vector when the command completes, not
 * only the bytes returned (CXL r4.0 Table 7-161): a read of part of it
 * loses the bits of the rest, so read all 200h bytes to clear it. A reply
 * the library refuses (-EOVERFLOW, -EPROTO) has cleared it too.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GAE returns more bytes than were requested, or -EPROTO if fewer than it
 * reports.
 */
int cxlmi_cmd_fmapi_get_pid_interrupt_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req *in,
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_pid_access_vectors() - Get PID Access Vectors
 *	(5802h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: Start Byte, the offset into the 400h-byte PID Access Vector, and
 *	Number of Bytes, the most bytes to return. No more are asked for
 *	than fit in one CCI message. The request is 8 bytes, Number of Bytes
 *	at 4h, although CXL r4.0 Table 7-164 prints it at 1h.
 * @ret: Number of Bytes returned, and the Vector Data from Start Byte: the
 *	GFD Mapping Vector at CXLMI_GAE_GMV_OFFSET, bit n set if FAST access
 *	to PID n is enabled, and the VendPrefixL0 Target Vector at
 *	CXLMI_GAE_VTV_OFFSET, bit n set if VendPrefixL0 access to PID n is.
 *	It must have room for @in->num_bytes bytes.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the byte range
 * exceeds the vector; or a negative errno: -EOVERFLOW if the GAE returns more
 * bytes than were requested, or -EPROTO if fewer than it reports.
 */
int cxlmi_cmd_fmapi_get_pid_access_vectors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req *in,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_fast_idt_caps() - Get FAST/IDT Capabilities (5803h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance: 0 for the GAE, 1 and above for the DSP vPPBs in
 *	increasing Device Number, Function Number order. Reserved bytes are
 *	sent as 0.
 * @ret: vPPB Instance, Number of Segments (0 or a power of 2), FAST Segment
 *	Size (bits 2:0, FSegSz, CXLMI_FAST_SEG_SIZE_MASK), Number of IDT
 *	entries, the CXLMI_VENDPREFIXL0_* enables, the Fabric Base and
 *	Fabric Limit HPAs of the FAST, and vPPB PID List Length PIDs (bits
 *	11:0) assigned to the vPPB; the rest of vppb_pid is 0. Reserved bits
 *	and bytes are returned as 0.
 *
 * Re-read a vPPB's capabilities after a Presence Detect Changed or a Link
 * Up on it.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EPROTO if
 * the GAE returns fewer PIDs than it reports.
 */
int cxlmi_cmd_fmapi_get_fast_idt_caps(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req *in,
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_fast_idt_config() - Set FAST/IDT Configuration
 *	(5804h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance (0 for the USP), FAST Segment Size (bits 2:0, FSegSz),
 *	the CXLMI_VENDPREFIXL0_* enables, and the FabricBase and FabricLimit
 *	HPAs of the FAST, both aligned to the segment size, FabricLimit
 *	greater than FabricBase; a value of 0 disables the FAST/IDT decoder.
 *	Reserved bits and bytes are sent as 0; the alignment is the GAE's to
 *	check.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_fast_idt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req *in);

/**
 * cxlmi_cmd_fmapi_get_fast_segment_entries() - Get FAST Segment Entries
 *	(5805h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance (0 for the USP), Seg Count, the most entries to
 *	return, and Starting Segment Index, the first to return; segment 0
 *	maps the HPA at FabricBase. Reserved bytes are sent as 0.
 * @ret: Seg Count returned, Starting Segment Index, and each FAST Segment
 *	Entry: valid (CXLMI_FAST_SEG_VALID, CXLMI_FAST_SEG_GIM), intlv
 *	(Interleave Mode, bits 3:0), gran (Interleave Granularity, bits
 *	3:0), and dpid_ix (bits 11:0), the DPID if Interleave Mode is 0,
 *	else the index of the IDT entry of the first GFD in the interleave
 *	set. Reserved bits and bytes are returned as 0. It must have room
 *	for @in->seg_count entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GAE returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_fast_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req *in,
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_fast_segment_entries() - Set FAST Segment Entries
 *	(5806h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, Seg Count, Starting Segment Index, and a Segment List
 *	of that many entries, in the format of Get FAST Segment Entries.
 *	Reserved bits and bytes are sent as 0; reserved Interleave Mode and
 *	Granularity encodings are sent as given.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the DPID of a
 * G-FAM segment is not enabled in the GFD Mapping Vector, or that of a GIM
 * segment in the VendPrefixL0 Target Vector; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_fast_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *in);

/**
 * cxlmi_cmd_fmapi_get_idt_dpid_entries() - Get IDT DPID Entries (5807h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, IDT Entry Count, the most entries to return, and
 *	Starting IDT Entry Index, the first to return. Reserved bytes are
 *	sent as 0.
 * @ret: IDT Entry Count returned, Starting IDT Entry Index, and the DPID
 *	(bits 11:0) of the GFD of each IDT entry. Reserved bits are returned
 *	as 0. It must have room for @in->idt_entry_count entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the GAE returns more entries than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_get_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req *in,
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_idt_dpid_entries() - Set IDT DPID Entries (5808h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: vPPB Instance, IDT Entry Count, Starting IDT Entry Index, and that
 *	many DPIDs (bits 11:0), from 8h. Reserved bits and bytes are sent as
 *	0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *in);

/**
 * cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd() - Proxy GFD Management Command
 *	(5809h).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: PBR-ID, the PID (bits 11:0) of the target GFD; the bus address and
 *	size of the request, a CCI message (CXL r4.0 Figure 7-19, header
 *	included, little-endian); and the bus address and size of the room
 *	for the response, a CCI message too. Both are in host memory that
 *	the GAE can reach, which the caller owns; the addresses are sent as
 *	given. Reserved bits are sent as 0.
 * @ret: the Command Sequence Number of the proxy thread (bits 2:0) and
 *	the Number of Available Threads. Reserved bits are returned as 0.
 *
 * Success starts the proxy thread CXLMI_GAE_PROXY_THREAD(@in->pbr_id,
 * @ret->csn): it is done when cxlmi_cmd_fmapi_get_proxy_thread_status() no
 * longer reports it in progress, and the GFD's response is then in the
 * response buffer, its return code in its header. Only one thread may be
 * outstanding for a PID. Sizes above CXLMI_GAE_PROXY_MAX_MSG are left to
 * the GAE. To send a GFD command from a host without building the messages,
 * see %CXLMI_TUNNEL_HOP_GAE_PROXY.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if a thread for
 * the PID is outstanding or the GMV does not enable the PID, or Resources
 * Exhausted if no thread is available; or a negative errno: -EINVAL if
 * either size is less than a CCI message header (12 bytes), and nothing is
 * sent.
 */
int cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req *in,
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_proxy_thread_status() - Get Proxy Thread Status
 *	(580Ah).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: the Thread Handle, CXLMI_GAE_PROXY_THREAD(). Bit 15 is sent as 0.
 * @ret: In Progress (CXLMI_GAE_PROXY_IN_PROGRESS), set while the GAE
 *	tracks the thread, and the Number of Available Threads. Reserved bits
 *	and bytes are returned as 0.
 *
 * A thread not in progress has completed or been cancelled: it does not
 * tell whether the GFD's command succeeded, which the response in host
 * memory does.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_get_proxy_thread_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req *in,
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp *ret);

/**
 * cxlmi_cmd_fmapi_cancel_proxy_thread() - Cancel Proxy Thread (580Bh).
 * @ep: endpoint, a switch Mailbox CCI operating as a GAE
 * @ti: tunnel information, or NULL
 * @in: the Thread Handle, CXLMI_GAE_PROXY_THREAD(). Bit 15 is sent as 0.
 * @ret: the Number of Available Threads.
 *
 * The GAE stops tracking the thread and discards what belongs to it.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_cancel_proxy_thread(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req *in,
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp *ret);

/*
 * The GAE Management command set (59h), CXL r4.0 Section 7.7.15 and Table
 * 8-397: the FM's commands to the GAE of a VCS, through a PBR switch's
 * MCTP-based CCI (MG; 5903h and 5904h O). They are FM-API commands, as the
 * 58h set.
 */

/**
 * cxlmi_cmd_fmapi_identify_vcs_gae() - Identify VCS GAE (5900h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID, Start vPPB Instance (0 for the GAE, 1 and above for the DSP
 *	vPPBs) and Number of vPPBs, the most entries to return.
 * @ret: as for cxlmi_cmd_fmapi_identify_gae(), of the GAE of the VCS. It
 *	must have room for @in->num_vppbs entries.
 *
 * Return: 0 on success; a CXL return code; or a negative errno: -EOVERFLOW if
 * the switch returns more vPPBs than were requested, or -EPROTO if fewer than
 * it reports.
 */
int cxlmi_cmd_fmapi_identify_vcs_gae(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req *in,
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret);

/**
 * cxlmi_cmd_fmapi_get_vcs_pid_access_vectors() - Get VCS PID Access Vectors
 *	(5901h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID, Start Byte, the offset into the 400h-byte PID Access Vector,
 *	and Number of Bytes, the most bytes to return. No more are asked for
 *	than fit in one CCI message. Reserved bytes are sent as 0.
 * @ret: as for cxlmi_cmd_fmapi_get_pid_access_vectors(), of the GAE of the
 *	VCS. It must have room for @in->num_bytes bytes.
 *
 * Return: 0 on success; a CXL return code, Invalid Input if the byte range
 * exceeds the vector or the VCS has no GAE; or a negative errno: -EOVERFLOW
 * if the switch returns more bytes than were requested, or -EPROTO if fewer
 * than it reports.
 */
int cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req *in,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret);

/**
 * cxlmi_cmd_fmapi_configure_vcs_pid_access() - Configure VCS PID Access
 *	(5902h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID; the PID (bits 11:0) of a GFD or VendPrefixL0 target and the
 *	Operation (bits 14:12, enum cxlmi_gae_pid_operation, shifted by
 *	CXLMI_GAE_PID_OP_SHIFT): enable or disable the PID's access in the
 *	GMV or the VTV, or update its latency and bandwidth; and the ACPI
 *	HMAT Latency and Bandwidth Entry Base Units and Entries of the path
 *	from the host to the target. The HMAT fields are reserved for the
 *	two disable operations; they are sent as given, as is a reserved
 *	Operation (above 4). Bit 15 and reserved bytes are sent as 0.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_configure_vcs_pid_access(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req *in);

/**
 * cxlmi_cmd_fmapi_get_vendprefixl0_state() - Get VendPrefixL0 State (5903h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID of the VCS to which the GAE or vPPB belongs.
 * @ret: the CXLMI_VENDPREFIXL0_* enables of the VCS. Reserved bits are
 *	returned as 0.
 *
 * Only a PBR switch that supports VendPrefixL0 implements it.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_get_vendprefixl0_state(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req *in,
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp *ret);

/**
 * cxlmi_cmd_fmapi_set_vendprefixl0_state() - Set VendPrefixL0 State (5904h).
 * @ep: endpoint, a PBR switch
 * @ti: tunnel information, or NULL
 * @in: VCS ID, and the CXLMI_VENDPREFIXL0_* enables to set for it.
 *	Reserved bits and bytes are sent as 0.
 *
 * Only a PBR switch that supports VendPrefixL0 implements it.
 *
 * Return: 0 on success; a CXL return code; or a negative errno.
 */
int cxlmi_cmd_fmapi_set_vendprefixl0_state(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req *in);


/**
 * cxlmi_cmd_vendor_specific() - Send a vendor specific command.
 * @ep: Endpoint to send the command to.
 * @ti: Tunnel to send the command through, or NULL to send it directly.
 * @opcode: Command opcode, C000h to FFFFh.
 * @in: Input payload, or NULL if there is none.
 * @in_size: Size of @in in bytes; 0 if and only if @in is NULL, and at
 *	     most 1FFFFFh, as for @ret_size.
 * @ret: Buffer for the output payload, or NULL if none is expected.
 * @ret_min: The shortest output payload, in bytes, that is not an error;
 *	     0 if @ret is NULL.
 * @ret_size: NULL if @ret is NULL. Otherwise, on entry the size of @ret
 *	      in bytes, which is the longest output payload accepted, at
 *	      least @ret_min and at most 1FFFFFh (a CCI message's Message
 *	      Payload Length is 21 bits, CXL r4.0 Table 7-16); on success,
 *	      set to the size of the output payload the component returned.
 *	      Not changed on failure.
 *
 * The CCI message carries the length of its payload, so the output payload
 * may be anywhere from @ret_min to *@ret_size bytes. For an output payload
 * of fixed size, pass that size as both @ret_min and *@ret_size. On success,
 * the bytes of @ret past the output payload are set to 0.
 *
 * The library does not know the layout of a vendor command's output
 * payload, so it cannot tell a field appended to it (CXL r4.0 Section
 * 8.2.10) from the rest: a reply longer than *@ret_size, or any payload
 * when @ret is NULL, fails the command with -EOVERFLOW: it is well formed,
 * but there is no room for it. A malformed reply, such as one whose
 * Message Payload Length is not its length, or one a transport cut short
 * before the library could check it, fails with -EPROTO. The reply is
 * received into room for one byte more than *@ret_size, to tell one that
 * fills @ret from one that does not fit, on every transport. Over the
 * Linux mailbox ioctl, no more is asked for than the mailbox payload size,
 * which /sys/bus/cxl/devices/memX/payload_max gives, the most the kernel
 * copies out, so a buffer of that size takes a reply that fills the
 * mailbox.
 *
 * Return: 0 on success; a CXL return code (&enum cxlmi_cmd_retcode) if the
 * component did not complete the command; a negative errno on any other
 * failure, including a reply shorter than @ret_min or malformed (-EPROTO),
 * a reply longer than *@ret_size (-EOVERFLOW) and arguments that do not
 * fit together (-EINVAL).
 */
int cxlmi_cmd_vendor_specific(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      uint16_t opcode,
			      const void *in, size_t in_size,
			      void *ret, size_t ret_min, size_t *ret_size);

#ifdef __cplusplus
}
#endif
#endif
