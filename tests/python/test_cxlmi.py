#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""
Comprehensive test suite for libcxlmi Python bindings
"""

import unittest
import sys
import errno
import gc
import os
import syslog
import tempfile
import cxlmi
import ctypes

class TestVersion(unittest.TestCase):
    """The module says which libcxlmi it was made from"""

    def test_version(self):
        # the meson project version, which pkg-config gives for libcxlmi
        self.assertEqual(cxlmi.__version__, os.environ['CXLMI_VERSION'])
        self.assertNotIn('__version__', cxlmi.__all__)


class TestContext(unittest.TestCase):
    """Test context management functions"""

    def test_create_context(self):
        """Test creating a new context"""
        ctx = cxlmi.cxlmi_new_ctx(None, 6)  # LOG_INFO level
        self.assertIsNotNone(ctx)
        cxlmi.cxlmi_free_ctx(ctx)

    def test_context_probe_control(self):
        """Test probe enable/disable"""
        ctx = cxlmi.cxlmi_new_ctx(None, 6)
        self.assertIsNotNone(ctx)

        # Test probe control
        cxlmi.cxlmi_set_probe_enabled(ctx, False)
        cxlmi.cxlmi_set_probe_enabled(ctx, True)

        cxlmi.cxlmi_free_ctx(ctx)

class TestTunneling(unittest.TestCase):
    """Test building tunnel paths"""

    def path(self, *hops):
        ti = cxlmi.struct_cxlmi_tunnel_info()
        for n, (t, i) in enumerate(hops):
            ti.hops[n].type = t
            ti.hops[n].id = i
        return ti

    def test_tunnel_layout(self):
        """A hop is laid out as in C: type, a byte of padding, then id"""
        self.assertEqual(ctypes.sizeof(cxlmi.struct_cxlmi_tunnel_hop), 4)
        self.assertEqual(ctypes.sizeof(cxlmi.struct_cxlmi_tunnel_info),
                         4 * len(cxlmi.struct_cxlmi_tunnel_info().hops))
        self.assertEqual(cxlmi.struct_cxlmi_tunnel_hop.id.offset, 2)

    def test_tunnel_equal(self):
        """Two paths compare hop by hop; None is a zeroed path"""
        a = cxlmi.DEFINE_CXLMI_TUNNEL((cxlmi.CXLMI_TUNNEL_HOP_PORT, 3),
                                      (cxlmi.CXLMI_TUNNEL_HOP_LD, 1))
        b = cxlmi.DEFINE_CXLMI_TUNNEL_SWITCH_MLD(3, 1)
        self.assertTrue(cxlmi.cxlmi_tunnel_equal(a, b))
        self.assertFalse(cxlmi.cxlmi_tunnel_equal(
            a, cxlmi.DEFINE_CXLMI_TUNNEL_SWITCH_MLD(3, 2)))
        self.assertFalse(cxlmi.cxlmi_tunnel_equal(a, None))
        self.assertTrue(cxlmi.cxlmi_tunnel_equal(
            None, cxlmi.struct_cxlmi_tunnel_info()))
        self.assertTrue(cxlmi.cxlmi_tunnel_equal(None, None))

    def test_tunnel_mld(self):
        """An LD of an MLD: one hop"""
        ti = self.path((cxlmi.CXLMI_TUNNEL_HOP_LD, 5))
        self.assertEqual(ti.hops[0].type, cxlmi.CXLMI_TUNNEL_HOP_LD)
        self.assertEqual(ti.hops[0].id, 5)
        self.assertEqual(ti.hops[1].type, cxlmi.CXLMI_TUNNEL_HOP_NONE)

    def test_tunnel_switch_mld(self):
        """A switch port, then an LD: two hops"""
        ti = self.path((cxlmi.CXLMI_TUNNEL_HOP_PORT, 2),
                       (cxlmi.CXLMI_TUNNEL_HOP_LD, 4))
        self.assertEqual(ti.hops[0].type, cxlmi.CXLMI_TUNNEL_HOP_PORT)
        self.assertEqual(ti.hops[0].id, 2)
        self.assertEqual(ti.hops[1].type, cxlmi.CXLMI_TUNNEL_HOP_LD)
        self.assertEqual(ti.hops[1].id, 4)

    def test_tunnel_pbr(self):
        """Fabric Crawl Out to a PBR-ID, then the LD Pool CCI of an MHD"""
        ti = self.path((cxlmi.CXLMI_TUNNEL_HOP_PBR_PID, 0xabc),
                       (cxlmi.CXLMI_TUNNEL_HOP_LD_POOL, 0))
        self.assertEqual(ti.hops[0].id, 0xabc)
        self.assertEqual(ti.hops[1].type, cxlmi.CXLMI_TUNNEL_HOP_LD_POOL)
        self.assertEqual(len(ti.hops), 8)

class TestEndpointIteration(unittest.TestCase):
    """Test endpoint iteration functionality"""

    def test_empty_iteration(self):
        """Test iterating over context with no endpoints"""
        ctx = cxlmi.cxlmi_new_ctx(None, 6)
        self.assertIsNotNone(ctx)

        # Iterate using the C functions
        ep = cxlmi.cxlmi_first_endpoint(ctx)
        ep_list = []
        while ep:
            ep_list.append(ep)
            ep = cxlmi.cxlmi_next_endpoint(ctx, ep)

        self.assertIsInstance(ep_list, list)
        cxlmi.cxlmi_free_ctx(ctx)


class TestReturnCodes(unittest.TestCase):
    """Test that constants are properly exposed"""

    def test_return_code_constants(self):
        """Test return code enum values are accessible"""
        self.assertEqual(cxlmi.CXLMI_RET_SUCCESS, 0)
        self.assertEqual(cxlmi.CXLMI_RET_BACKGROUND, 1)
        self.assertEqual(cxlmi.CXLMI_RET_INPUT, 2)
        self.assertEqual(cxlmi.CXLMI_RET_UNSUPPORTED, 3)
        self.assertEqual(cxlmi.CXLMI_RET_INTERNAL, 4)
        self.assertEqual(cxlmi.CXLMI_RET_RETRY, 5)
        self.assertEqual(cxlmi.CXLMI_RET_BUSY, 6)
        self.assertEqual(cxlmi.CXLMI_RET_FWAUTH, 0x0A)
        self.assertEqual(cxlmi.CXLMI_RET_PADDR, 0x0F)
        self.assertEqual(cxlmi.CXLMI_RET_PASSPHRASE, 0x14)
        self.assertEqual(cxlmi.CXLMI_RET_EXTENT_LIST, 0x1E)
        self.assertEqual(cxlmi.CXLMI_RET_NO_BGABORT, 0x20)

    def tostr(self, code):
        ptr = cxlmi.cxlmi_cmd_retcode_tostr(code)
        self.assertTrue(ptr)
        return ctypes.cast(ptr, ctypes.c_char_p).value.decode('utf-8')

    def test_return_code_tostr(self):
        """Every code of CXL r4.0 Table 8-208 has its own string"""
        strs = [self.tostr(code) for code in range(0x21)]
        self.assertEqual(strs[cxlmi.CXLMI_RET_UNSUPPORTED],
                         "cmd is not supported")
        self.assertNotIn("unknown return code", strs)
        self.assertEqual(len(set(strs)), len(strs))

    def test_return_code_tostr_unknown(self):
        """A code Table 8-208 does not define is not NULL"""
        for code in (0x21, 0xFF, 0xFFFF, -1):
            self.assertEqual(self.tostr(code), "unknown return code")

class TestUUIDs(unittest.TestCase):
    """Test naming and classifying the UUIDs of CXL r4.0"""

    @staticmethod
    def uuid(s):
        return (ctypes.c_ubyte * 16)(*bytes.fromhex(s.replace('-', '')))

    @staticmethod
    def str(ptr):
        return ctypes.cast(ptr, ctypes.c_char_p).value.decode('utf-8')

    def test_event_record_uuid_to_type(self):
        """An event record's uuid gives its type and name (Table 8-221)"""
        rec = cxlmi.struct_cxlmi_event_record()
        rec.uuid = self.uuid('601dcbb3-9c06-4eab-b8af-4e9bfb5c9624')
        t = cxlmi.cxlmi_event_record_uuid_to_type(rec.uuid)
        self.assertEqual(t, cxlmi.CXLMI_EVENT_RECORD_DRAM)
        self.assertEqual(self.str(cxlmi.cxlmi_event_record_type_tostr(t)),
                         "DRAM Event Record")

        t = cxlmi.cxlmi_event_record_uuid_to_type(
            self.uuid('77cf9271-9c02-470b-9fe4-bc7b75f2da97'))
        self.assertEqual(t, cxlmi.CXLMI_EVENT_RECORD_PHYSICAL_SWITCH)

    def test_event_record_uuid_to_type_unknown(self):
        """A UUID Table 8-221 does not list is unknown, and named"""
        t = cxlmi.cxlmi_event_record_uuid_to_type(self.uuid('00' * 16))
        self.assertEqual(t, cxlmi.CXLMI_EVENT_RECORD_UNKNOWN)
        self.assertEqual(self.str(cxlmi.cxlmi_event_record_type_tostr(t)),
                         "unknown event record")

    def test_log_uuid_tostr(self):
        """A Log Identifier is named (Table 8-250), an unknown one not"""
        self.assertEqual(self.str(cxlmi.cxlmi_log_uuid_tostr(
            self.uuid('0da9c0b5-bf41-4b78-8f79-96b1623b3f17'))),
            "Command Effects Log (CEL)")
        self.assertFalse(cxlmi.cxlmi_log_uuid_tostr(self.uuid('00' * 16)))

    def test_feature_uuid_tostr(self):
        """A Feature Identifier is named (Table 8-292), an unknown one not"""
        self.assertEqual(self.str(cxlmi.cxlmi_feature_uuid_tostr(
            self.uuid('96C33386-91dd-44c7-9ecb-fdaf6503baC4'))),
            "Cacheline Memory Sparing Feature")
        self.assertFalse(cxlmi.cxlmi_feature_uuid_tostr(self.uuid('00' * 16)))

class TestFlexibleArrayStructures(unittest.TestCase):
    """Test that structures with flexible array members work correctly

    These structures have C99 flexible array members (e.g., uint8_t data[])
    at the end.
    """

    def test_event_records_response(self):
        """Test cxlmi_cmd_get_event_records_rsp with variable size records array"""
        num_records = 5
        # Allocate one contiguous buffer: rsp + N event records
        total_size = ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp) + \
                    num_records * ctypes.sizeof(cxlmi.struct_cxlmi_event_record)
        buf = ctypes.create_string_buffer(total_size)

        # Test regular fields first
        rsp = cxlmi.struct_cxlmi_cmd_get_event_records_rsp.from_buffer(buf)
        rsp.record_count = num_records

        self.assertEqual(rsp.record_count, num_records)

        # Create array of event records, then use from_buffer to create typed view of records
        records = cxlmi.struct_cxlmi_event_record * num_records
        rsp_records = records.from_buffer(buf, ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp))

        # Set fields for the 4th record (index 3) to some arbitrary test values
        idx = 3
        rsp_records[idx].length = 0x10
        rsp_records[idx].handle = 0x1111
        rsp_records[idx].related_handle = 0x2222
        rsp_records[idx].timestamp = 0xCAFEBABE12345678
        rsp_records[idx].maint_op_class = 7
        rsp_records[idx].maint_op_subclass = 8
        rsp_records[idx].ld_id = 0x0010
        rsp_records[idx].head_id = 0x04

        # Verify that the fields were set correctly
        self.assertEqual(rsp_records[idx].length, 0x10)
        self.assertEqual(rsp_records[idx].handle, 0x1111)
        self.assertEqual(rsp_records[idx].related_handle, 0x2222)
        self.assertEqual(rsp_records[idx].timestamp, 0xCAFEBABE12345678)
        self.assertEqual(rsp_records[idx].maint_op_class, 7)
        self.assertEqual(rsp_records[idx].maint_op_subclass, 8)
        self.assertEqual(rsp_records[idx].ld_id, 0x0010)
        self.assertEqual(rsp_records[idx].head_id, 0x04)

class TestNestedStructs(unittest.TestCase):
    """Test more complex nested structures"""

    def test_get_memdev_dc_config_rsp(self):
        """Test memdev get dc config response, which contains a fixed-size array
        of region_config structs"""
        rsp = cxlmi.struct_cxlmi_cmd_memdev_get_dc_config_rsp()

        config = rsp.region_configs[4]
        config.base = 0x1000
        config.decode_len = 0x10
        config.region_len = 0x2000
        config.block_size = 0x500
        config.dsmadhandle = 0x10
        config.flags = 0x16

        self.assertEqual(config.base, 0x1000)
        self.assertEqual(config.decode_len, 0x10)
        self.assertEqual(config.region_len, 0x2000)
        self.assertEqual(config.block_size, 0x500)
        self.assertEqual(config.dsmadhandle, 0x10)
        self.assertEqual(config.flags, 0x16)

class TestGenericComponentCommands(unittest.TestCase):
    """Test structure creation and field access"""

    def test_identify_structure(self):
        """Test cxlmi_cmd_identify structure"""
        ident = cxlmi.struct_cxlmi_cmd_identify_rsp()
        # Test that we can access fields
        ident.vendor_id = 0x1234
        ident.device_id = 0x5678
        ident.max_msg_size = 9
        ident.component_type = 0x03

        self.assertEqual(ident.vendor_id, 0x1234)
        self.assertEqual(ident.device_id, 0x5678)
        self.assertEqual(ident.max_msg_size, 9)
        self.assertEqual(ident.component_type, 0x03)

    def test_timestamp_structure(self):
        """Test timestamp structures"""
        ts_get = cxlmi.struct_cxlmi_cmd_get_timestamp_rsp()
        ts_set = cxlmi.struct_cxlmi_cmd_set_timestamp_req()

        # Test field access
        ts_set.timestamp = 1234567890
        self.assertEqual(ts_set.timestamp, 1234567890)

    def test_event_record_structure(self):
        """Test event record structure"""
        event = cxlmi.struct_cxlmi_event_record()

        event.length = 0x80
        event.handle = 0x1234
        event.related_handle = 0x5678
        event.timestamp = 0x123456789ABCDEF0
        event.maint_op_class = 0x01
        event.maint_op_subclass = 0x02
        event.ld_id = 0x0005  # CXL r4.0 Table 8-221: Logical Device ID
        event.head_id = 0x03   # CXL r4.0 Table 8-221: Head ID for MHD

        self.assertEqual(event.length, 0x80)
        self.assertEqual(event.handle, 0x1234)
        self.assertEqual(event.related_handle, 0x5678)
        self.assertEqual(event.timestamp, 0x123456789ABCDEF0)
        self.assertEqual(event.maint_op_class, 0x01)
        self.assertEqual(event.maint_op_subclass, 0x02)
        self.assertEqual(event.ld_id, 0x0005)
        self.assertEqual(event.head_id, 0x03)

    def test_fw_info_structure(self):
        """Test firmware info structure"""
        fw_info = cxlmi.struct_cxlmi_cmd_get_fw_info_rsp()

        fw_info.slots_supported = 4
        fw_info.slot_info = 0x01
        fw_info.caps = 0x03

        self.assertEqual(fw_info.slots_supported, 4)
        self.assertEqual(fw_info.slot_info, 0x01)
        self.assertEqual(fw_info.caps, 0x03)

    def test_get_log_request(self):
        """Test get log request structure"""
        req = cxlmi.struct_cxlmi_cmd_get_log_req()
        req.offset = 0
        req.length = 1024

        self.assertEqual(req.offset, 0)
        self.assertEqual(req.length, 1024)

    def test_event_records_request(self):
        """Test get event records request"""
        req = cxlmi.struct_cxlmi_cmd_get_event_records_req()
        req.event_log = 0x00  # Informational event log

        self.assertEqual(req.event_log, 0x00)

    def test_clear_event_records(self):
        """Test clear event records structure"""
        req = cxlmi.struct_cxlmi_cmd_clear_event_records_req()
        req.event_log = 0x00
        req.clear_flags = 0x01
        req.nr_recs = 5

        self.assertEqual(req.event_log, 0x00)
        self.assertEqual(req.clear_flags, 0x01)
        self.assertEqual(req.nr_recs, 5)


class TestMemdevCommands(unittest.TestCase):
    def test_memdev_identify_structure(self):
        """Test memory device identify structure"""
        memdev = cxlmi.struct_cxlmi_cmd_memdev_identify_rsp()

        # Test field access
        memdev.total_capacity = 0x1000000000
        memdev.volatile_capacity = 0x800000000
        memdev.persistent_capacity = 0x800000000

        self.assertEqual(memdev.total_capacity, 0x1000000000)
        self.assertEqual(memdev.volatile_capacity, 0x800000000)
        self.assertEqual(memdev.persistent_capacity, 0x800000000)

        # the 3-byte Poison List Maximum Media Error Records, as an integer
        memdev.poison_list_max_mer = 0xFFFFFF
        self.assertEqual(memdev.poison_list_max_mer, 0xFFFFFF)

    def test_health_info_structure(self):
        """Test health info structure"""
        health = cxlmi.struct_cxlmi_cmd_memdev_get_health_info_rsp()

        health.health_status = 0x00
        health.media_status = 0x00
        health.life_used = 50
        health.device_temperature = 30  # 30 C

        self.assertEqual(health.health_status, 0x00)
        self.assertEqual(health.media_status, 0x00)
        self.assertEqual(health.life_used, 50)
        self.assertEqual(health.device_temperature, 30)

        # 2's complement degrees Celsius (CXL r4.0 Table 8-315)
        health.device_temperature = -5
        self.assertEqual(health.device_temperature, -5)

    def test_partition_info_structure(self):
        """Test partition info structures"""
        get_part = cxlmi.struct_cxlmi_cmd_memdev_get_partition_info_rsp()
        set_part = cxlmi.struct_cxlmi_cmd_memdev_set_partition_info_req()

        set_part.volatile_capacity = 0x400000000
        set_part.flags = 0x01

        self.assertEqual(set_part.volatile_capacity, 0x400000000)
        self.assertEqual(set_part.flags, 0x01)

    def test_dc_extent_list_request(self):
        """Test DC extent list request"""
        req = cxlmi.struct_cxlmi_cmd_memdev_get_dc_extent_list_req()
        req.extent_count = 10
        req.start_extent_index = 0

        self.assertEqual(req.extent_count, 10)
        self.assertEqual(req.start_extent_index, 0)

    def test_poison_structures(self):
        """Test poison list structures"""
        poison_req = cxlmi.struct_cxlmi_cmd_memdev_get_poison_list_req()
        poison_inject = cxlmi.struct_cxlmi_cmd_memdev_inject_poison_req()
        poison_clear = cxlmi.struct_cxlmi_cmd_memdev_clear_poison_req()

        poison_req.get_poison_list_phy_addr = 0x1000
        poison_req.get_poison_list_phy_addr_len = 0x1000

        poison_inject.inject_poison_phy_addr = 0x2000
        poison_clear.clear_poison_phy_addr = 0x2000

        self.assertEqual(poison_req.get_poison_list_phy_addr, 0x1000)
        self.assertEqual(poison_inject.inject_poison_phy_addr, 0x2000)
        self.assertEqual(poison_clear.clear_poison_phy_addr, 0x2000)

    def test_passphrase_commands(self):
        """
        Test passphrase structures:
            - Set Passphrase (Opcode 4501h)
            - Disable Passphrase (Opcode 4502h)
        """
        set_pass = cxlmi.struct_cxlmi_cmd_memdev_set_passphrase_req()
        set_pass.current_passphrase[:] = b'current_pass'.ljust(32, b'\0')
        set_pass.new_passphrase[:] = b'new_pass'.ljust(32, b'\0')

        self.assertEqual(bytes(set_pass.current_passphrase), b'current_pass'.ljust(32, b'\0'))
        self.assertEqual(bytes(set_pass.new_passphrase), b'new_pass'.ljust(32, b'\0'))


    def test_qos_commands(self):
        """
        Test QoS structures:
            - Get SLD QoS Control (Opcode 4700h)
            - Set SLD QoS Control (Opcode 4701h)
            - Get SLD QoS Status (Opcode 4702h)
        """
        qos_get = cxlmi.struct_cxlmi_cmd_memdev_get_sld_qos_control_rsp()
        qos_set = cxlmi.struct_cxlmi_cmd_memdev_set_sld_qos_control_req()
        qos_status = cxlmi.struct_cxlmi_cmd_memdev_get_sld_qos_status_rsp()

        qos_set.qos_telemetry_control = 0x01
        qos_set.egress_moderate_percentage = 50
        qos_set.egress_severe_percentage = 75
        qos_set.backpressure_sample_interval = 10

        self.assertEqual(qos_set.qos_telemetry_control, 0x01)
        self.assertEqual(qos_set.egress_moderate_percentage, 50)
        self.assertEqual(qos_set.egress_severe_percentage, 75)
        self.assertEqual(qos_set.backpressure_sample_interval, 10)

    def test_scan_media(self):
        """Test Scan Media (Opcode 4304h)"""
        req = cxlmi.struct_cxlmi_cmd_memdev_scan_media_req()
        req.scan_media_physaddr = 0x1000
        req.scan_media_physaddr_length = 0x10000
        req.scan_media_flags = 0x00

        self.assertEqual(req.scan_media_physaddr, 0x1000)
        self.assertEqual(req.scan_media_physaddr_length, 0x10000)
        self.assertEqual(req.scan_media_flags, 0x00)

    def test_get_dc_config(self):
        """Test Get Dynamic Capacity Configuration (Opcode 4800h)"""
        dc_config_req = cxlmi.struct_cxlmi_cmd_memdev_get_dc_config_req()
        dc_config_rsp = cxlmi.struct_cxlmi_cmd_memdev_get_dc_config_rsp()

        dc_config_req.region_cnt = 2
        dc_config_req.start_region_id = 0

        self.assertEqual(dc_config_req.region_cnt, 2)
        self.assertEqual(dc_config_req.start_region_id, 0)

    def test_dc_extent_list(self):
        """Test Get Dynamic Capacity Extent List (Opcode 4801h)"""
        req = cxlmi.struct_cxlmi_cmd_memdev_get_dc_extent_list_req()
        req.extent_count = 10
        req.start_extent_index = 0

        self.assertEqual(req.extent_count, 10)
        self.assertEqual(req.start_extent_index, 0)


class TestFMAPICommands(unittest.TestCase):
    def test_fmapi_identify_structure(self):
        """Test FM-API identify switch device structure"""
        sw_ident = cxlmi.struct_cxlmi_cmd_fmapi_identify_sw_device_rsp()

        sw_ident.ingress_port_id = 0
        sw_ident.num_physical_ports = 8
        sw_ident.num_vcs = 2
        sw_ident.num_total_vppb = 16
        sw_ident.num_active_vppb = 8

        self.assertEqual(sw_ident.ingress_port_id, 0)
        self.assertEqual(sw_ident.num_physical_ports, 8)
        self.assertEqual(sw_ident.num_vcs, 2)
        self.assertEqual(sw_ident.num_total_vppb, 16)
        self.assertEqual(sw_ident.num_active_vppb, 8)

    def test_fmapi_get_ld_allocations_request(self):
        """Test FM-API get LD allocations request"""
        req = cxlmi.struct_cxlmi_cmd_fmapi_get_ld_allocations_req()
        req.start_ld_id = 0
        req.ld_allocation_list_limit = 16

        self.assertEqual(req.start_ld_id, 0)
        self.assertEqual(req.ld_allocation_list_limit, 16)

    def test_fmapi_bind_vppb(self):
        """Test FM-API bind vPPB structure"""
        req = cxlmi.struct_cxlmi_cmd_fmapi_bind_vppb_req()
        req.vcs_id = 1
        req.vppb_id = 5
        req.port_id = 3
        req.ld_id = 10

        self.assertEqual(req.vcs_id, 1)
        self.assertEqual(req.vppb_id, 5)
        self.assertEqual(req.port_id, 3)
        self.assertEqual(req.ld_id, 10)

    def test_fmapi_unbind_vppb(self):
        """Test FM-API unbind vPPB structure"""
        req = cxlmi.struct_cxlmi_cmd_fmapi_unbind_vppb_req()
        req.vcs_id = 1
        req.vppb_id = 5
        req.option = 0

        self.assertEqual(req.vcs_id, 1)
        self.assertEqual(req.vppb_id, 5)
        self.assertEqual(req.option, 0)

    def test_fmapi_phys_port_control(self):
        """Test FM-API physical port control"""
        req = cxlmi.struct_cxlmi_cmd_fmapi_phys_port_control_req()
        req.ppb_id = 2
        req.port_opcode = 0x01  # Example opcode

        self.assertEqual(req.ppb_id, 2)
        self.assertEqual(req.port_opcode, 0x01)


class TestVendorSpecific(unittest.TestCase):
    """cxlmi_cmd_vendor_specific() through the generated bindings, against
    a mock endpoint of cxlmi/mock.h, which they are generated from too.
    """

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = cxlmi.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def reply(self, opcode, data):
        buf = (ctypes.c_uint8 * len(data))(*data)
        rc = cxlmi.cxlmi_mock_set_response(self.ep, opcode >> 8,
                                           opcode & 0xff,
                                           cxlmi.CXLMI_RET_SUCCESS,
                                           buf, len(data))
        self.assertEqual(rc, 0)

    def test_variable_length_reply(self):
        """A reply shorter than the buffer gives its own length"""
        self.reply(0xC010, [1, 2, 3])
        out = (ctypes.c_uint8 * 16)()
        size = ctypes.c_size_t(ctypes.sizeof(out))
        rc = cxlmi.cxlmi_cmd_vendor_specific(self.ep, None, 0xC010, None, 0,
                                             out, 1, ctypes.byref(size))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(size.value, 3)
        self.assertEqual(list(out[:4]), [1, 2, 3, 0])

    def test_last_status(self):
        """The BO bit and Vendor Specific Extended Status of the last reply,
        by reference: a strict mock checks its replies as MCTP does, and
        has them; the default mock has none
        """
        bo = ctypes.c_bool(True)
        vs = ctypes.c_uint16(0xffff)
        self.assertEqual(cxlmi.cxlmi_endpoint_get_last_status(
            self.ep, ctypes.byref(bo), ctypes.byref(vs)), -errno.ENODATA)
        self.assertEqual(cxlmi.cxlmi_endpoint_get_last_status(
            None, ctypes.byref(bo), ctypes.byref(vs)), -errno.EINVAL)

        self.assertEqual(cxlmi.cxlmi_mock_set_strict(self.ep, True), 0)
        self.reply(0xC012, [1, 2])
        out = (ctypes.c_uint8 * 8)()
        size = ctypes.c_size_t(ctypes.sizeof(out))
        rc = cxlmi.cxlmi_cmd_vendor_specific(self.ep, None, 0xC012, None, 0,
                                             out, 0, ctypes.byref(size))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(cxlmi.cxlmi_endpoint_get_last_status(
            self.ep, ctypes.byref(bo), ctypes.byref(vs)), 0)
        self.assertFalse(bo.value)
        self.assertEqual(vs.value, 0)

    def test_reply_below_minimum(self):
        """A reply shorter than ret_min fails, leaving the size alone"""
        self.reply(0xC011, [1, 2])
        out = (ctypes.c_uint8 * 8)()
        size = ctypes.c_size_t(ctypes.sizeof(out))
        rc = cxlmi.cxlmi_cmd_vendor_specific(self.ep, None, 0xC011, None, 0,
                                             out, 4, ctypes.byref(size))
        self.assertEqual(rc, -errno.EPROTO)
        self.assertEqual(size.value, 8)

    def test_reply_above_buffer(self):
        """A reply longer than the buffer fails with EOVERFLOW, leaving it
        alone: the library cannot tell an appended field of a vendor payload
        from data
        """
        self.reply(0xC013, [1, 2, 3, 4, 5])
        out = (ctypes.c_uint8 * 4)()
        size = ctypes.c_size_t(ctypes.sizeof(out))
        rc = cxlmi.cxlmi_cmd_vendor_specific(self.ep, None, 0xC013, None, 0,
                                             out, 0, ctypes.byref(size))
        self.assertEqual(rc, -errno.EOVERFLOW)
        self.assertEqual(size.value, 4)
        self.assertEqual(list(out), [0, 0, 0, 0])

    def test_input_and_fixed_reply(self):
        """An input payload, and a reply of fixed size"""
        self.reply(0xC012, [9, 8, 7, 6])
        arg = (ctypes.c_uint8 * 2)(0xAB, 0xCD)
        out = (ctypes.c_uint8 * 4)()
        size = ctypes.c_size_t(4)
        rc = cxlmi.cxlmi_cmd_vendor_specific(self.ep, None, 0xC012,
                                             arg, ctypes.sizeof(arg),
                                             out, 4, ctypes.byref(size))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(size.value, 4)
        self.assertEqual(list(out), [9, 8, 7, 6])



class TestListCapacity(unittest.TestCase):
    """cxlmi_cmd_get_event_records() through the generated bindings, against
    a mock endpoint: the room for the records is the last argument.
    """

    HDR = 0x20
    REC = 0x80

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = cxlmi.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)
        self.req = cxlmi.struct_cxlmi_cmd_get_event_records_req()

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def reply(self, count):
        data = bytearray(self.HDR + count * self.REC)
        data[0x14] = count & 0xff          # Event Record Count
        data[0x15] = count >> 8
        for i in range(count):
            data[self.HDR + i * self.REC + 0x14] = i + 1   # Event Record Handle
        buf = (ctypes.c_uint8 * len(data)).from_buffer(data)
        rc = cxlmi.cxlmi_mock_set_response(self.ep, 0x01, 0x00,
                                           cxlmi.CXLMI_RET_SUCCESS,
                                           buf, len(data))
        self.assertEqual(rc, 0)

    def get(self, room):
        size = ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp) + \
            room * ctypes.sizeof(cxlmi.struct_cxlmi_event_record)
        buf = ctypes.create_string_buffer(size)
        rsp = cxlmi.struct_cxlmi_cmd_get_event_records_rsp.from_buffer(buf)
        rc = cxlmi.cxlmi_cmd_get_event_records(self.ep, None,
                                               ctypes.byref(self.req), rsp,
                                               room)
        return rc, rsp, buf

    def test_more_than_twenty(self):
        """21 records, for room for 21, are all returned"""
        self.reply(21)
        rc, rsp, buf = self.get(21)
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(rsp.record_count, 21)
        records = (cxlmi.struct_cxlmi_event_record * 21).from_buffer(
            buf, ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_event_records_rsp))
        self.assertEqual(records[20].handle, 21)

    def test_too_many(self):
        """More records than the room fail with EOVERFLOW"""
        self.reply(21)
        rc, rsp, _ = self.get(20)
        self.assertEqual(rc, -errno.EOVERFLOW)
        self.assertEqual(rsp.record_count, 0)


class TestGetFeature(unittest.TestCase):
    """cxlmi_cmd_get_feature() through the generated bindings, against a
    mock endpoint: num_bytes is the Feature Data returned.
    """

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = cxlmi.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def test_fewer_than_count(self):
        """8 bytes of Feature Data for a Count of 32"""
        data = bytearray(b'\xaa' * 8)
        buf = (ctypes.c_uint8 * len(data)).from_buffer(data)
        rc = cxlmi.cxlmi_mock_set_response(self.ep, 0x05, 0x01,
                                           cxlmi.CXLMI_RET_SUCCESS,
                                           buf, len(data))
        self.assertEqual(rc, 0)
        req = cxlmi.struct_cxlmi_cmd_get_feature_req()
        req.count = 32
        # room for Count bytes of feature_data, a flexible array
        hdr = ctypes.sizeof(cxlmi.struct_cxlmi_cmd_get_feature_rsp)
        buf = ctypes.create_string_buffer(hdr + req.count)
        rsp = cxlmi.struct_cxlmi_cmd_get_feature_rsp.from_buffer(buf)
        data = (ctypes.c_uint8 * req.count).from_buffer(buf, hdr)
        rc = cxlmi.cxlmi_cmd_get_feature(self.ep, None, ctypes.byref(req),
                                         ctypes.byref(rsp))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(rsp.num_bytes, 8)
        self.assertEqual(data[7], 0xaa)
        self.assertEqual(data[8], 0)


class TestSetOutputs(unittest.TestCase):
    """Set MCTP Event Interrupt Policy and Set DC Region Configuration
    return their output payloads through the generated bindings, against
    a mock endpoint, and take NULL for none.
    """

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = cxlmi.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def reply(self, cmdset, cmd, data):
        buf = (ctypes.c_uint8 * len(data)).from_buffer(data)
        rc = cxlmi.cxlmi_mock_set_response(self.ep, cmdset, cmd,
                                           cxlmi.CXLMI_RET_SUCCESS,
                                           buf, len(data))
        self.assertEqual(rc, 0)

    def test_mctp_event_interrupt_policy(self):
        """0105h returns the policy as set"""
        req = cxlmi.struct_cxlmi_cmd_set_mctp_event_interrupt_policy_req()
        req.event_interrupt_settings = 0x800f
        rsp = cxlmi.struct_cxlmi_cmd_set_mctp_event_interrupt_policy_rsp()
        self.reply(0x01, 0x05, bytearray(b'\x0f\x80'))
        rc = cxlmi.cxlmi_cmd_set_mctp_event_interrupt_policy(
            self.ep, None, ctypes.byref(req), ctypes.byref(rsp))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(rsp.event_interrupt_settings, 0x800f)
        self.reply(0x01, 0x05, bytearray(b'\x0f\x80'))
        rc = cxlmi.cxlmi_cmd_set_mctp_event_interrupt_policy(
            self.ep, None, ctypes.byref(req), None)
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(cxlmi.cxlmi_mock_set_strict(self.ep, True), 0)
        self.reply(0x01, 0x05, bytearray(b'\x0f'))
        rc = cxlmi.cxlmi_cmd_set_mctp_event_interrupt_policy(
            self.ep, None, ctypes.byref(req), ctypes.byref(rsp))
        self.assertEqual(rc, -errno.EPROTO)

    def test_dc_region_config(self):
        """5602h returns the configuration as set"""
        req = cxlmi.struct_cxlmi_cmd_fmapi_set_dc_region_config_req()
        req.region_id = 3
        req.block_size = 0x10000000
        rsp = cxlmi.struct_cxlmi_cmd_fmapi_set_dc_region_config_rsp()
        data = bytearray(16)
        data[0] = 3
        data[4:12] = (0x10000000).to_bytes(8, 'little')
        self.reply(0x56, 0x02, data)
        cxlmi.cxlmi_endpoint_enable_fmapi(self.ep)
        rc = cxlmi.cxlmi_cmd_fmapi_set_dc_region_config(
            self.ep, None, ctypes.byref(req), ctypes.byref(rsp))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(rsp.region_id, 3)
        self.assertEqual(rsp.block_size, 0x10000000)
        self.assertEqual(cxlmi.cxlmi_mock_set_strict(self.ep, True), 0)
        self.reply(0x56, 0x02, data[:15])
        rc = cxlmi.cxlmi_cmd_fmapi_set_dc_region_config(
            self.ep, None, ctypes.byref(req), ctypes.byref(rsp))
        self.assertEqual(rc, -errno.EPROTO)


class TestSecurityReceive(unittest.TestCase):
    """cxlmi_cmd_memdev_security_receive() through the generated bindings,
    against a mock endpoint: the buffer's size is passed by reference.
    """

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = cxlmi.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)
        self.req = cxlmi.struct_cxlmi_cmd_memdev_security_receive_req()
        self.req.security_protocol = 0xEA

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def reply(self, data):
        buf = (ctypes.c_uint8 * len(data))(*data)
        rc = cxlmi.cxlmi_mock_set_response(self.ep, 0x46, 0x01,
                                           cxlmi.CXLMI_RET_SUCCESS,
                                           buf, len(data))
        self.assertEqual(rc, 0)

    def test_short_reply(self):
        """A reply shorter than the buffer gives its own length"""
        self.reply([1, 2, 3])
        out = (ctypes.c_uint8 * 8)(*([0xAA] * 8))
        size = ctypes.c_size_t(ctypes.sizeof(out))
        rc = cxlmi.cxlmi_cmd_memdev_security_receive(self.ep, None,
                                                     ctypes.byref(self.req),
                                                     out, ctypes.byref(size))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(size.value, 3)
        self.assertEqual(list(out), [1, 2, 3, 0, 0, 0, 0, 0])

    def test_too_long_reply(self):
        """A reply longer than the buffer fails with EOVERFLOW, leaving the
        size alone"""
        self.reply([1, 2, 3, 4, 5])
        out = (ctypes.c_uint8 * 4)()
        size = ctypes.c_size_t(ctypes.sizeof(out))
        rc = cxlmi.cxlmi_cmd_memdev_security_receive(self.ep, None,
                                                     ctypes.byref(self.req),
                                                     out, ctypes.byref(size))
        self.assertEqual(rc, -errno.EOVERFLOW)
        self.assertEqual(size.value, 4)

    def test_empty_reply_no_buffer(self):
        """No buffer and a size of 0 take an empty reply"""
        self.reply([])
        size = ctypes.c_size_t(0)
        rc = cxlmi.cxlmi_cmd_memdev_security_receive(self.ep, None,
                                                     ctypes.byref(self.req),
                                                     None, ctypes.byref(size))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(size.value, 0)

class TestFmapiToggle(unittest.TestCase):
    """Enabling and disabling FM-API return 0, or a negative errno"""

    def setUp(self):
        self.lib = cxlmi._libraries['libcxlmi.so']
        self.lib.cxlmi_open_mock.restype = ctypes.POINTER(cxlmi.struct_cxlmi_endpoint)
        self.lib.cxlmi_open_mock.argtypes = [ctypes.POINTER(cxlmi.struct_cxlmi_ctx)]
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = self.lib.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def test_toggle(self):
        """0 on success, also when FM-API already is as asked"""
        self.assertEqual(cxlmi.cxlmi_endpoint_disable_fmapi(self.ep), 0)
        self.assertFalse(cxlmi.cxlmi_endpoint_has_fmapi(self.ep))
        self.assertEqual(cxlmi.cxlmi_endpoint_disable_fmapi(self.ep), 0)
        self.assertEqual(cxlmi.cxlmi_endpoint_enable_fmapi(self.ep), 0)
        self.assertTrue(cxlmi.cxlmi_endpoint_has_fmapi(self.ep))
        self.assertEqual(cxlmi.cxlmi_endpoint_enable_fmapi(self.ep), 0)

    def test_no_endpoint(self):
        """-EINVAL for no endpoint"""
        self.assertEqual(cxlmi.cxlmi_endpoint_enable_fmapi(None), -errno.EINVAL)
        self.assertEqual(cxlmi.cxlmi_endpoint_disable_fmapi(None), -errno.EINVAL)
        self.assertEqual(cxlmi.cxlmi_endpoint_probe(None), -errno.EINVAL)

    def test_probe(self):
        """a return code from Identify is returned; a Type 3 Device enables FM-API"""
        self.lib.cxlmi_mock_set_response.restype = ctypes.c_int
        self.lib.cxlmi_mock_set_response.argtypes = [
            ctypes.POINTER(cxlmi.struct_cxlmi_endpoint), ctypes.c_uint8,
            ctypes.c_uint8, ctypes.c_uint16, ctypes.c_void_p, ctypes.c_size_t]
        self.assertEqual(cxlmi.cxlmi_endpoint_disable_fmapi(self.ep), 0)
        self.lib.cxlmi_mock_set_response(self.ep, 0x00, 0x01,
                                         cxlmi.CXLMI_RET_RETRY, None, 0)
        self.assertEqual(cxlmi.cxlmi_endpoint_probe(self.ep),
                         cxlmi.CXLMI_RET_RETRY)
        self.assertFalse(cxlmi.cxlmi_endpoint_has_fmapi(self.ep))
        rsp = cxlmi.struct_cxlmi_cmd_identify_rsp()
        rsp.max_msg_size = 8    # 2^8, the least (Table 8-216)
        rsp.component_type = 0x03
        self.lib.cxlmi_mock_set_response(self.ep, 0x00, 0x01, 0,
                                         ctypes.byref(rsp), ctypes.sizeof(rsp))
        self.assertEqual(cxlmi.cxlmi_endpoint_probe(self.ep), 0)
        self.assertTrue(cxlmi.cxlmi_endpoint_has_fmapi(self.ep))


class TestEndpointGetters(unittest.TestCase):
    """How an endpoint is reached, and its description"""

    def setUp(self):
        self.lib = cxlmi._libraries['libcxlmi.so']
        self.lib.cxlmi_open_mock.restype = ctypes.POINTER(cxlmi.struct_cxlmi_endpoint)
        self.lib.cxlmi_open_mock.argtypes = [ctypes.POINTER(cxlmi.struct_cxlmi_ctx)]
        self.lib.cxlmi_mock_set_mctp_addr.argtypes = [
            ctypes.POINTER(cxlmi.struct_cxlmi_endpoint), ctypes.c_uint,
            ctypes.c_uint8]
        self.libc = ctypes.CDLL(None)
        self.libc.free.argtypes = [ctypes.c_void_p]
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = self.lib.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def desc(self, ep):
        ptr = cxlmi.cxlmi_endpoint_desc(ep)
        if not ptr:
            return None
        s = ctypes.cast(ptr, ctypes.c_char_p).value.decode('utf-8')
        self.libc.free(ctypes.cast(ptr, ctypes.c_void_p))
        return s

    def test_transport_values(self):
        """The transport numbers are ABI"""
        self.assertEqual(cxlmi.CXLMI_TRANSPORT_IOCTL, 0)
        self.assertEqual(cxlmi.CXLMI_TRANSPORT_MCTP, 1)
        self.assertEqual(cxlmi.CXLMI_TRANSPORT_MOCK, 2)

    def test_mock(self):
        """A mock endpoint: no device, described by its MCTP address"""
        self.assertEqual(cxlmi.cxlmi_endpoint_get_transport(self.ep),
                         cxlmi.CXLMI_TRANSPORT_MOCK)
        self.assertFalse(cxlmi.cxlmi_endpoint_get_devname(self.ep))
        self.assertEqual(self.desc(self.ep), "mock endpoint")
        self.assertEqual(self.lib.cxlmi_mock_set_mctp_addr(self.ep, 3, 0x42), 0)
        self.assertEqual(self.desc(self.ep), "mock: net 3 eid 66")

    def test_no_endpoint(self):
        """-EINVAL, or NULL, for no endpoint"""
        self.assertEqual(cxlmi.cxlmi_endpoint_get_transport(None), -errno.EINVAL)
        self.assertFalse(cxlmi.cxlmi_endpoint_get_devname(None))
        self.assertIsNone(self.desc(None))
        cxlmi.cxlmi_endpoint_set_userdata(None, None)
        self.assertFalse(cxlmi.cxlmi_endpoint_get_userdata(None))

    def test_userdata(self):
        """Userdata is given back as it was set"""
        self.assertFalse(cxlmi.cxlmi_endpoint_get_userdata(self.ep))
        data = ctypes.c_int(42)
        cxlmi.cxlmi_endpoint_set_userdata(self.ep, ctypes.byref(data))
        ptr = cxlmi.cxlmi_endpoint_get_userdata(self.ep)
        self.assertEqual(ctypes.cast(ptr, ctypes.c_void_p).value,
                         ctypes.addressof(data))
        self.assertEqual(ctypes.cast(ptr, ctypes.POINTER(ctypes.c_int))[0], 42)
        cxlmi.cxlmi_endpoint_set_userdata(self.ep, None)
        self.assertFalse(cxlmi.cxlmi_endpoint_get_userdata(self.ep))


class TestCMacros(unittest.TestCase):
    """The macros of the C headers, used as C uses them: the constants
    gen-bindings.py takes from the C preprocessor, and macros.py. Their
    values against C: test_parity.py."""

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)

    def tearDown(self):
        cxlmi.cxlmi_free_ctx(self.ctx)

    @staticmethod
    def str(ptr):
        return ctypes.cast(ptr, ctypes.c_char_p).value.decode('utf-8')

    def test_uuid_constants(self):
        """A UUID macro is a ctypes array, which the functions that name
        UUIDs take, and a struct's uuid field is set to"""
        self.assertEqual(self.str(cxlmi.cxlmi_log_uuid_tostr(
            cxlmi.CXLMI_LOG_UUID_CEL)), "Command Effects Log (CEL)")
        self.assertEqual(self.str(cxlmi.cxlmi_feature_uuid_tostr(
            cxlmi.CXLMI_FEATURE_UUID_PATROL_SCRUB)),
            "Device Patrol Scrub Control Feature")
        self.assertEqual(cxlmi.cxlmi_event_record_uuid_to_type(
            cxlmi.CXLMI_EVENT_UUID_DRAM), cxlmi.CXLMI_EVENT_RECORD_DRAM)

        req = cxlmi.struct_cxlmi_cmd_get_log_req()
        req.uuid = cxlmi.CXLMI_LOG_UUID_CEL
        self.assertEqual(bytes(req.uuid), bytes(cxlmi.CXLMI_LOG_UUID_CEL))
        self.assertEqual(bytes(req.uuid)[:4], bytes.fromhex('0da9c0b5'))

    def test_constants(self):
        """Constants of #define, as C has them"""
        self.assertEqual(cxlmi.CXLMI_TUNNEL_MAX_HOPS, 8)
        self.assertEqual(cxlmi.CXLMI_MAX_SUPPORTED_EVENT_RECORDS, 20)
        self.assertEqual(cxlmi.CXLMI_MEDIA_DPA_MASK, 0xffffffffffffffc0)
        self.assertIsNone(cxlmi.CXLMI_NO_TUNNEL)
        self.assertEqual(cxlmi.CXLMI_DEFAULT_LOGLEVEL, syslog.LOG_NOTICE)

    def open_mocks(self, n):
        eps = [cxlmi.cxlmi_open_mock(self.ctx) for _ in range(n)]
        self.assertTrue(all(eps))
        return eps

    def test_for_each_endpoint(self):
        """cxlmi_for_each_endpoint() gives each endpoint once, in the order
        of cxlmi_first_endpoint() and cxlmi_next_endpoint()"""
        self.assertEqual(list(cxlmi.cxlmi_for_each_endpoint(self.ctx)), [])
        eps = self.open_mocks(3)
        walk, ep = [], cxlmi.cxlmi_first_endpoint(self.ctx)
        while ep:
            walk.append(ctypes.addressof(ep.contents))
            ep = cxlmi.cxlmi_next_endpoint(self.ctx, ep)
        got = [ctypes.addressof(e.contents)
               for e in cxlmi.cxlmi_for_each_endpoint(self.ctx)]
        self.assertEqual(got, walk)
        self.assertEqual(sorted(got),
                         sorted(ctypes.addressof(e.contents) for e in eps))
        for ep in eps:
            cxlmi.cxlmi_close(ep)

    def test_for_each_endpoint_safe(self):
        """cxlmi_for_each_endpoint_safe() goes on past an endpoint the loop
        closes"""
        eps = self.open_mocks(3)
        n = 0
        for ep in cxlmi.cxlmi_for_each_endpoint_safe(self.ctx):
            cxlmi.cxlmi_close(ep)
            n += 1
        self.assertEqual(n, 3)
        self.assertFalse(cxlmi.cxlmi_first_endpoint(self.ctx))

    def test_tunnel_reaches_the_command(self):
        """A path of DEFINE_CXLMI_TUNNEL() is the one the command is sent
        through; CXLMI_NO_TUNNEL, None, is none"""
        ep = self.open_mocks(1)[0]
        ti = cxlmi.DEFINE_CXLMI_TUNNEL((cxlmi.CXLMI_TUNNEL_HOP_PORT, 2),
                                       (cxlmi.CXLMI_TUNNEL_HOP_LD, 1))
        rsp = cxlmi.struct_cxlmi_cmd_identify_rsp()
        cxlmi.cxlmi_cmd_identify(ep, ti, ctypes.byref(rsp))
        last = cxlmi.struct_cxlmi_tunnel_info()
        self.assertEqual(cxlmi.cxlmi_mock_get_last_tunnel(
            ep, ctypes.byref(last)), 0)
        self.assertEqual(bytes(last), bytes(ti))

        cxlmi.cxlmi_cmd_identify(ep, cxlmi.CXLMI_NO_TUNNEL,
                                 ctypes.byref(rsp))
        self.assertEqual(cxlmi.cxlmi_mock_get_last_tunnel(
            ep, ctypes.byref(last)), 0)
        self.assertEqual(bytes(last), bytes(cxlmi.struct_cxlmi_tunnel_info()))
        cxlmi.cxlmi_close(ep)


class TestCallbacks(unittest.TestCase):
    """Python functions as the library's callbacks: a mock endpoint's
    handler, and the Event Notification handler. The ctypes function object
    must outlive its use by the library: the test keeps only that, and
    collects the rest, before the library calls it."""

    def setUp(self):
        self.ctx = cxlmi.cxlmi_new_ctx(None, 3)  # LOG_ERR
        self.assertTrue(self.ctx)
        self.ep = cxlmi.cxlmi_open_mock(self.ctx)
        self.assertTrue(self.ep)
        self.seen = []
        self.notes = []
        self.keep = []
        self.policy = 0

    def tearDown(self):
        cxlmi.cxlmi_close(self.ep)
        cxlmi.cxlmi_free_ctx(self.ctx)

    def answer(self, ep, req, rsp, priv):
        """The component: 0104h and 0105h of its MCTP Event Interrupt
        Policy, and nothing else"""
        r = req.contents
        op = r.command_set << 8 | r.command
        self.seen.append(op)
        if op == 0x0105:
            self.policy = int.from_bytes(
                ctypes.string_at(r.payload, r.payload_size)[:2], 'little')
        elif op != 0x0104:
            return
        buf = (ctypes.c_uint8 * 2)(*self.policy.to_bytes(2, 'little'))
        self.keep.append(buf)
        rsp.contents.action = cxlmi.CXLMI_MOCK_REPLY
        rsp.contents.rc = cxlmi.CXLMI_RET_SUCCESS
        rsp.contents.payload = ctypes.addressof(buf)
        rsp.contents.payload_size = 2

    def note(self, ep, n, userdata):
        self.notes.append((n.contents.opcode, n.contents.events,
                           ctypes.cast(userdata, ctypes.c_void_p).value))

    def test_mock_handler(self):
        """The handler answers a command"""
        self.handler = cxlmi.cxlmi_mock_handler_t(self.answer)
        self.assertEqual(cxlmi.cxlmi_mock_set_handler(self.ep, self.handler,
                                                      None), 0)
        gc.collect()
        self.policy = 0x1234
        rsp = cxlmi.struct_cxlmi_cmd_get_mctp_event_interrupt_policy_rsp()
        rc = cxlmi.cxlmi_cmd_get_mctp_event_interrupt_policy(
            self.ep, None, ctypes.byref(rsp))
        self.assertEqual(rc, cxlmi.CXLMI_RET_SUCCESS)
        self.assertEqual(rsp.event_interrupt_settings, 0x1234)
        self.assertEqual(self.seen, [0x0104])

    def test_notification(self):
        """An Event Notification (0106h) the component sends is given to
        the notify handler, with the userdata of cxlmi_notify_process()"""
        self.handler = cxlmi.cxlmi_mock_handler_t(self.answer)
        cxlmi.cxlmi_mock_set_handler(self.ep, self.handler, None)
        self.on_note = cxlmi.cxlmi_notify_handler_t(self.note)
        cfg = cxlmi.struct_cxlmi_notify_config()
        cfg.size = ctypes.sizeof(cfg)
        cfg.events = cxlmi.CXLMI_EVENT_NOTIFY_WARN
        cfg.handler = self.on_note
        self.assertEqual(cxlmi.cxlmi_notify_enable(self.ep,
                                                   ctypes.byref(cfg)), 0)
        del cfg
        gc.collect()

        msg = bytes([0, 7, 0, 0x06, 0x01, 2, 0, 0, 0, 0, 0, 0]) + \
            cxlmi.CXLMI_EVENT_NOTIFY_WARN.to_bytes(2, 'little')
        buf = (ctypes.c_uint8 * len(msg)).from_buffer_copy(msg)
        self.assertEqual(cxlmi.cxlmi_mock_inject_request(
            self.ep, 8, 0, buf, len(msg)), 0)
        token = ctypes.c_int(0)
        self.assertGreaterEqual(cxlmi.cxlmi_notify_process(
            self.ep, ctypes.byref(token)), 0)
        self.assertEqual(self.notes, [(0x0106, cxlmi.CXLMI_EVENT_NOTIFY_WARN,
                                       ctypes.addressof(token))])
        self.assertEqual(cxlmi.cxlmi_notify_disable(self.ep), 0)

    def test_log_to_a_file(self):
        """cxlmi_new_ctx() logs to a FILE * of the C library's fopen()"""
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fopen.restype = ctypes.POINTER(cxlmi.struct__IO_FILE)
        libc.fopen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        libc.fclose.argtypes = [ctypes.POINTER(cxlmi.struct__IO_FILE)]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'cxlmi.log')
            fp = libc.fopen(path.encode(), b'w')
            self.assertTrue(fp)
            ctx = cxlmi.cxlmi_new_ctx(fp, syslog.LOG_DEBUG)
            self.assertTrue(ctx)
            # a vendor command the mock has no response for fails, and logs
            ep = cxlmi.cxlmi_open_mock(ctx)
            out = (ctypes.c_uint8 * 4)()
            size = ctypes.c_size_t(4)
            cxlmi.cxlmi_cmd_vendor_specific(ep, None, 0xC000, None, 0, out,
                                            0, ctypes.byref(size))
            cxlmi.cxlmi_close(ep)
            cxlmi.cxlmi_free_ctx(ctx)
            self.assertEqual(libc.fclose(fp), 0)
            with open(path) as f:
                self.assertIn('no response for cmd c0:00', f.read().lower())


def run_tests():
    """Run all tests"""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    # Every test class of the module, so that none is left out
    suite.addTests(loader.loadTestsFromModule(sys.modules[__name__]))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    sys.exit(run_tests())
