The C000h-FFFFh opcode range describes vendor-specific commands, per the CXL
specification. They are sent with `cxlmi_cmd_vendor_specific()`, passing the
opcode and any input and output payload buffers:

   ```C
int cxlmi_cmd_vendor_specific(struct cxlmi_endpoint *ep,
			      struct cxlmi_tunnel_info *ti,
			      uint16_t opcode,
			      const void *in, size_t in_size,
			      void *ret, size_t ret_min, size_t *ret_size);
   ```

The CCI message carries the length of its payload, so a vendor command's
output payload need not have a fixed size. `*ret_size` is the size of `ret`
on entry, which is the longest output payload accepted, and on success it is
set to the size of the output payload the component returned. `ret_min` is
the shortest output payload that is not an error: a shorter one fails with
errno set to `EPROTO`. The bytes of `ret` past the output payload are set to
0. For an output payload of fixed size, pass that size as both `ret_min` and
`*ret_size`:

   ```C
   struct my_vendor_status st;
   size_t sz = sizeof(st);

   rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xC001, NULL, 0,
				  &st, sizeof(st), &sz);
   ```

and for one of variable size, the shortest that is valid and a buffer for
the longest:

   ```C
   uint8_t log[1024];
   size_t len = sizeof(log);

   rc = cxlmi_cmd_vendor_specific(ep, NULL, 0xC002, &req, sizeof(req),
				  log, 4, &len);
   /* on success, log[0] to log[len - 1] hold the reply */
   ```

A command with no output payload passes `ret` and `ret_size` as NULL and
`ret_min` as 0. An input buffer and its size must be given together, as must
an output buffer and its size, and `ret_min` may not exceed `*ret_size`, nor
be nonzero without an output buffer; otherwise, and for an opcode below
C000h, the command is not sent and errno is set to `EINVAL`.

Sent directly over the Linux mailbox ioctl, a reply longer than `*ret_size`
cannot be told apart from one of `*ret_size` bytes, as the kernel copies no
more than was asked for. Over MCTP, and through a tunnel, such a reply fails.
