#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
Example: Demonstrate tunneling commands through CXL topology

This example shows how to:
1. Create tunnel info structures
2. Send commands through CXL Switches
3. Send commands to Logical Devices in MLDs
4. Use multi-hop tunneling
"""

import sys
import cxlmi


def tunnel_path(*hops):
    """A tunnel path of (hop type, ID) hops, in the order they are taken"""
    ti = cxlmi.struct_cxlmi_tunnel_info()
    for n, (hop_type, hop_id) in enumerate(hops):
        ti.hops[n].type = hop_type
        ti.hops[n].id = hop_id
    return ti


def example_tunnel_to_mld(ep, ld_id):
    """Example: Tunnel identify command to an LD in an MLD"""
    print(f"\nTunneling to LD {ld_id} in MLD:")

    # Create MLD tunnel info
    ti = tunnel_path((cxlmi.CXLMI_TUNNEL_HOP_LD, ld_id))

    try:
        ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
        ret = cxlmi.cxlmi_cmd_identify(ep, ti, ident)

        print(f"  Vendor ID:    0x{ident.vendor_id:04x}")
        print(f"  Device ID:    0x{ident.device_id:04x}")
        print(f"  Serial:       0x{ident.serial_num:016x}")

    except RuntimeError as e:
        print(f"  Error: {e}")
    finally:
        return ret


def example_tunnel_to_switch_port(ep, port):
    """Example: Tunnel identify command through a switch port"""
    print(f"\nTunneling through Switch port {port}:")

    # Create Switch tunnel info
    ti = tunnel_path((cxlmi.CXLMI_TUNNEL_HOP_PORT, port))

    try:
        ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
        ret = cxlmi.cxlmi_cmd_identify(ep, ti, ident)

        print(f"  Vendor ID:    0x{ident.vendor_id:04x}")
        print(f"  Device ID:    0x{ident.device_id:04x}")

    except RuntimeError as e:
        print(f"  Error: {e}")
    finally:
        return ret


def example_tunnel_switch_to_mld(ep, port, ld_id):
    """Example: Multi-hop tunnel through switch to MLD"""
    print(f"\nTunneling through Switch port {port} to LD {ld_id}:")

    # Create Switch+MLD tunnel info (two hops)
    ti = tunnel_path((cxlmi.CXLMI_TUNNEL_HOP_PORT, port),
                     (cxlmi.CXLMI_TUNNEL_HOP_LD, ld_id))

    try:
        ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
        ret = cxlmi.cxlmi_cmd_identify(ep, ti, ident)

        print(f"  Vendor ID:    0x{ident.vendor_id:04x}")
        print(f"  Device ID:    0x{ident.device_id:04x}")

    except RuntimeError as e:
        print(f"  Error: {e}")
    finally:
        return ret


def example_tunnel_to_mhd(ep):
    """Example: Tunnel to LD Pool CCI in Multi-Headed Device"""
    print(f"\nTunneling to MHD LD Pool:")

    # Create MHD tunnel info
    ti = tunnel_path((cxlmi.CXLMI_TUNNEL_HOP_LD_POOL, 0))

    try:
        ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
        ret = cxlmi.cxlmi_cmd_identify(ep, ti, ident)

        print(f"  Vendor ID:    0x{ident.vendor_id:04x}")
        print(f"  Device ID:    0x{ident.device_id:04x}")

    except RuntimeError as e:
        print(f"  Error: {e}")
    finally:
        return ret


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <nid> <eid>")
        print()
        print("This example demonstrates different tunneling scenarios.")
        print("Note: Most commands will fail unless you have the appropriate")
        print("      CXL topology (MLD, Switch, etc.)")
        print()
        print(f"Example: {sys.argv[0]} 11 8")
        return 1

    nid = int(sys.argv[1])
    eid = int(sys.argv[2])

    ctx = cxlmi.cxlmi_new_ctx(None, 6)
    if not ctx:
        print("Failed to create context")
        return 1

    try:
        ep = cxlmi.cxlmi_open_mctp(ctx, nid, eid)
        if not ep:
            print(f"Failed to open MCTP EP: {nid}:{eid}")
            return 1

        try:
            print("CXL Command Tunneling Examples")
            print("=" * 50)

            # Example 1: Tunnel to LD in MLD
            example_tunnel_to_mld(ep, ld_id=0)
            example_tunnel_to_mld(ep, ld_id=1)

            # Example 2: Tunnel through Switch
            example_tunnel_to_switch_port(ep, port=0)
            example_tunnel_to_switch_port(ep, port=1)

            # Example 3: Multi-hop tunneling
            example_tunnel_switch_to_mld(ep, port=0, ld_id=0)

            # Example 4: MHD tunneling
            example_tunnel_to_mhd(ep)

            print("\nNote: Errors are expected if the device doesn't support")
            print("      the tunneling configuration being tested.")

        finally:
            cxlmi.cxlmi_close(ep)

    finally:
        cxlmi.cxlmi_free_ctx(ctx)

    return 0


if __name__ == '__main__':
    sys.exit(main())