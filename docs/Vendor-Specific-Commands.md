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
`-EPROTO`. The bytes of `ret` past the output payload are set to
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
an output buffer and its size, `ret_min` may not exceed `*ret_size`, nor be
nonzero without an output buffer, and `*ret_size` may not exceed 1FFFFFh, the
longest payload a CCI message can carry (CXL r4.0 Table 7-16); otherwise, and
for an opcode below C000h, the command is not sent and returns `-EINVAL`.

The library does not know the layout of a vendor command's output payload,
so it cannot tell a field appended to it (CXL r4.0 Section 8.2.10) from the
rest: a reply longer than `*ret_size`, or any payload when `ret` is NULL,
fails with `-EOVERFLOW`, on every transport: it is well formed, but there is
no room for it. A malformed reply, such as one whose Message Payload Length
is not its length, or one a transport cut short before the library could
check it, still fails with `-EPROTO`. The reply is received into room for
one byte more than `*ret_size`, to tell one that fills `ret` from one that
does not fit. Sent directly over the Linux mailbox ioctl, no more is asked for
than the mailbox payload size, the most the kernel copies out, so a reply that
fills the mailbox is taken in a buffer of that size. Through a tunnel over the
ioctl, the room of the tunnel responses carrying the reply may not exceed the
mailbox payload size, which `/sys/bus/cxl/devices/memX/payload_max` gives, or
the kernel fails the ioctl, and the command, with `-EINVAL`.
