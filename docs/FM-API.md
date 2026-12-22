The following are the supported CXL commands belonging to the FM-API
command set, as per the latest specification.

<!--ts-->
* [Physical Switch (51h)](#physical-switch-51h)
   * [Identify Switch Device (5100h)](#identify-switch-device-5100h)
   * [Get Physical Port State (5101h)](#get-physical-port-state-5101h)
   * [Physical Port Control (5102h)](#physical-port-control-5102h)
   * [Send PPB CXL.io Configuration Request (5103h)](#send-ppb-cxlio-configuration-request-5103h)
   * [Get Domain Validation SV State (5104h)](#get-domain-validation-sv-state-5104h)
   * [Set Domain Validation SV (5105h)](#set-domain-validation-sv-5105h)
   * [Get VCS Domain Validation SV State (5106h)](#get-vcs-domain-validation-sv-state-5106h)
   * [Get Domain Validation SV (5107h)](#get-domain-validation-sv-5107h)
* [Virtual Switch (52h)](#virtual-switch-52h)
   * [Get Virtual CXL Switch Info (5200h)](#get-virtual-cxl-switch-info-5200h)
   * [Bind vPPB (5201h)](#bind-vppb-5201h)
   * [Unbind vPPB (5202h)](#unbind-vppb-5202h)
   * [Generate AER Event (5203h)](#generate-aer-event-5203h)
* [MLD Port (53h)](#mld-port-53h)
   * [Tunnel Management Command (5300h)](#tunnel-management-command-5300h)
   * [Send LD CXL.io Configuration Request (5301h)](#send-ld-cxlio-configuration-request-5301h)
   * [Send LD CXL.io Memory Request (5302h)](#send-ld-cxlio-memory-request-5302h)
* [MLD Components (54h)](#mld-components-54h)
   * [Get LD Info (5400h)](#get-ld-info-5400h)
   * [Get LD Allocations (5401h)](#get-ld-allocations-5401h)
   * [Set LD Allocations (5402h)](#set-ld-allocations-5402h)
   * [Get QoS Control (5403h)](#get-qos-control-5403h)
   * [Set QoS Control (5404h)](#set-qos-control-5404h)
   * [Get QoS Status (5405h)](#get-qos-status-5405h)
   * [Get QoS Allocated BW (5406h)](#get-qos-allocated-bw-5406h)
   * [Set QoS Allocated BW (5407h)](#set-qos-allocated-bw-5407h)
   * [Get QoS BW Limit (5408h)](#get-qos-bw-limit-5408h)
   * [Set QoS BW Limit (5409h)](#set-qos-bw-limit-5409h)
* [Multi-Headed Devices (55h)](#multi-headed-devices-55h)
   * [Get Multi-Headed Info (5500h)](#get-multi-headed-info-5500h)
   * [Get Head Info (5501h)](#get-head-info-5501h)
* [DCD Management (56h)](#dcd-management-56h)
   * [Get DCD Info (5600h)](#get-dcd-info-5600h)
   * [Get Host DC Region Configuration (5601h)](#get-host-dc-region-configuration-5601h)
   * [Set DC Region Configuration (5602h)](#set-dc-region-configuration-5602h)
   * [Get DC Region Extent Lists (5603h)](#get-dc-region-extent-lists-5603h)
   * [Initiate Dynamic Capacity Add (5604h)](#initiate-dynamic-capacity-add-5604h)
   * [Initiate Dynamic Capacity Release (5605h)](#initiate-dynamic-capacity-release-5605h)
   * [Dynamic Capacity Add Reference (5606h)](#dynamic-capacity-add-reference-5606h)
   * [Dynamic Capacity Remove Reference (5607h)](#dynamic-capacity-remove-reference-5607h)
   * [Dynamic Capacity List Tags (5608h)](#dynamic-capacity-list-tags-5608h)
* [PBR Switch (57h)](#pbr-switch-57h)
   * [Identify PBR Switch (5700h)](#identify-pbr-switch-5700h)
   * [Fabric Crawl Out (5701h)](#fabric-crawl-out-5701h)
   * [Get PBR Link Partner Info (5702h)](#get-pbr-link-partner-info-5702h)
   * [Get PID Target List (5703h)](#get-pid-target-list-5703h)
   * [Configure PID Assignment (5704h)](#configure-pid-assignment-5704h)
   * [Get PID Binding (5705h)](#get-pid-binding-5705h)
   * [Configure PID Binding (5706h)](#configure-pid-binding-5706h)
   * [Get Table Descriptors (5707h)](#get-table-descriptors-5707h)
   * [Get DRT (5708h)](#get-drt-5708h)
   * [Set DRT (5709h)](#set-drt-5709h)
   * [Get RGT (570Ah)](#get-rgt-570ah)
   * [Set RGT (570Bh)](#set-rgt-570bh)
   * [Get LDST/IDT Capabilities (570Ch)](#get-ldstidt-capabilities-570ch)
   * [Set LDST/IDT Configuration (570Dh)](#set-ldstidt-configuration-570dh)
   * [Get LDST Segment Entries (570Eh)](#get-ldst-segment-entries-570eh)
   * [Set LDST Segment Entries (570Fh)](#set-ldst-segment-entries-570fh)
   * [Get LDST IDT DPID Entries (5710h)](#get-ldst-idt-dpid-entries-5710h)
   * [Set LDST IDT DPID Entries (5711h)](#set-ldst-idt-dpid-entries-5711h)
   * [Get Completer ID-Based Re-Router Entries (5712h)](#get-completer-id-based-re-router-entries-5712h)
   * [Set Completer ID-Based Re-Router Entries (5713h)](#set-completer-id-based-re-router-entries-5713h)
   * [Get LDST Access Vector (5714h)](#get-ldst-access-vector-5714h)
   * [Get VCS LDST Access Vector (5715h)](#get-vcs-ldst-access-vector-5715h)
   * [Configure VCS LDST Access (5716h)](#configure-vcs-ldst-access-5716h)
* [Global Memory Access Endpoint (58h)](#global-memory-access-endpoint-58h)
   * [Identify GAE (5800h)](#identify-gae-5800h)
   * [Get PID Interrupt Vector (5801h)](#get-pid-interrupt-vector-5801h)
   * [Get PID Access Vectors (5802h)](#get-pid-access-vectors-5802h)
   * [Get FAST/IDT Capabilities (5803h)](#get-fastidt-capabilities-5803h)
   * [Set FAST/IDT Configuration (5804h)](#set-fastidt-configuration-5804h)
   * [Get FAST Segment Entries (5805h)](#get-fast-segment-entries-5805h)
   * [Set FAST Segment Entries (5806h)](#set-fast-segment-entries-5806h)
   * [Get IDT DPID Entries (5807h)](#get-idt-dpid-entries-5807h)
   * [Set IDT DPID Entries (5808h)](#set-idt-dpid-entries-5808h)
   * [Proxy GFD Management Command (5809h)](#proxy-gfd-management-command-5809h)
   * [Get Proxy Thread Status (580Ah)](#get-proxy-thread-status-580ah)
   * [Cancel Proxy Thread (580Bh)](#cancel-proxy-thread-580bh)
* [Global Memory Access Endpoint Management (59h)](#global-memory-access-endpoint-management-59h)
   * [Identify VCS GAE (5900h)](#identify-vcs-gae-5900h)
   * [Get VCS PID Access Vectors (5901h)](#get-vcs-pid-access-vectors-5901h)
   * [Configure VCS PID Access (5902h)](#configure-vcs-pid-access-5902h)
   * [Get VendPrefixL0 State (5903h)](#get-vendprefixl0-state-5903h)
   * [Set VendPrefixL0 State (5904h)](#set-vendprefixl0-state-5904h)

<!-- Created by https://github.com/ekalinin/github-markdown-toc -->
<!-- Added by: dave, at: Wed Apr 30 05:02:19 PM PDT 2025 -->

<!--te-->

# Physical Switch (51h)

## Identify Switch Device (5100h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_identify_sw_device_rsp {
	uint8_t ingress_port_id;
	uint8_t rsv1;
	uint8_t num_physical_ports;
	uint8_t num_vcs;
	uint8_t active_port_bitmask[32];
	uint8_t active_vcs_bitmask[32];
	uint16_t num_total_vppb;
	uint16_t num_active_vppb;
	uint8_t num_hdm_decoder_per_usp;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_identify_sw_device(struct cxlmi_endpoint *ep,
		       struct cxlmi_tunnel_info *ti,
		       struct cxlmi_cmd_fmapi_identify_sw_device_rsp *ret);
   ```

## Get Physical Port State (5101h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_phys_port_state_req {
	uint8_t num_ports;
	uint8_t ports[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_port_state_info_block {
	uint8_t port_id;
	uint8_t config_state;
	uint8_t conn_dev_mode;
	uint8_t rsv1;
	uint8_t conn_dev_type;
	uint8_t supported_cxl_modes;
	uint8_t max_link_width;
	uint8_t negotiated_link_width;
	uint8_t supported_link_speeds_vector;
	uint8_t max_link_speed;
	uint8_t current_link_speed;
	uint8_t ltssm_state;
	uint8_t first_lane_num;
	uint16_t link_state;
	uint8_t supported_ld_count;
};

struct cxlmi_cmd_fmapi_get_phys_port_state_rsp {
	uint8_t num_ports;
	uint8_t rsv1[3];
	struct cxlmi_cmd_fmapi_port_state_info_block ports[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_phys_port_state(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_phys_port_state_req *in,
			struct cxlmi_cmd_fmapi_get_phys_port_state_rsp *ret);
   ```

## Physical Port Control (5102h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_phys_port_control_req {
	uint8_t ppb_id;
	uint8_t port_opcode;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_phys_port_control(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_phys_port_control_req *in);
   ```

## Send PPB CXL.io Configuration Request (5103h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req {
	uint8_t ppb_id;
	uint8_t transaction_fields[0x3];
	uint32_t transaction_data;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp {
	uint32_t return_data;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_send_ppb_cxlio_config_request(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_req *in,
				  struct cxlmi_cmd_fmapi_send_ppb_cxlio_config_request_rsp *ret);
   ```

## Get Domain Validation SV State (5104h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp {
	uint8_t secret_value_state;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_domain_validation_sv_state(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_domain_validation_sv_state_rsp *ret);
   ```

## Set Domain Validation SV (5105h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_domain_validation_sv_req {
	uint8_t secret_value_uuid[0x10];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_domain_validation_sv(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_domain_validation_sv_req *in);
   ```

## Get VCS Domain Validation SV State (5106h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req {
	uint8_t vcs_id;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp {
	uint8_t secret_value_state;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_req *in,
			struct cxlmi_cmd_fmapi_get_vcs_domain_validation_sv_state_rsp *ret);
   ```

## Get Domain Validation SV (5107h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_domain_validation_sv_req {
	uint8_t vcs_id;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp {
	uint8_t secret_value_uuid[0x10];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_domain_validation_sv(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_domain_validation_sv_req *in,
			struct cxlmi_cmd_fmapi_get_domain_validation_sv_rsp *ret);
   ```

# Virtual Switch (52h)

## Get Virtual CXL Switch Info (5200h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_vcs_info_req {
	uint8_t start_vppb;
	uint8_t vppb_list_limit;
	uint8_t num_vcs;
	uint8_t vcs_id_list[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_vppb_info {
	uint8_t binding_status;
	uint8_t bound_port_id;
	uint8_t bound_ld_id;
	uint8_t rsv1;
};

struct cxlmi_cmd_fmapi_vcs_info_block {
	uint8_t vcs_id;
	uint8_t vcs_state;
	uint8_t usp_id;
	uint8_t num_vppbs;
	struct cxlmi_cmd_fmapi_vppb_info vppbs[];
};

struct cxlmi_cmd_fmapi_get_vcs_info_rsp {
	uint8_t num_vcs;
	uint8_t rsv1[3];
	uint8_t vcs_info_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_vcs_info(struct cxlmi_endpoint *ep,
				 struct cxlmi_tunnel_info *ti,
				 struct cxlmi_cmd_fmapi_get_vcs_info_req *in,
				 struct cxlmi_cmd_fmapi_get_vcs_info_rsp *ret);

struct cxlmi_cmd_fmapi_vcs_info_block *
cxlmi_fmapi_vcs_info_block(struct cxlmi_cmd_fmapi_get_vcs_info_rsp *rsp,
			   uint8_t vppb_list_limit, unsigned int index);
   ```

## Bind vPPB (5201h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_bind_vppb_req {
	uint8_t vcs_id;
	uint8_t vppb_id;
	uint8_t port_id;
	uint8_t rsv1;
	uint16_t ld_id;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_bind_vppb(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_bind_vppb_req *in);
   ```

## Unbind vPPB (5202h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_unbind_vppb_req {
	uint8_t vcs_id;
	uint8_t vppb_id;
	uint8_t option;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_unbind_vppb(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_unbind_vppb_req *in);
   ```

## Generate AER Event (5203h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_generate_aer_event_req {
	uint8_t vcs_id;
	uint8_t vppb_instance;
	uint8_t rsvd[2];
	uint32_t aer_error;
	uint8_t aer_header[0x20];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_generate_aer_event(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_generate_aer_event_req *in);
   ```

# MLD Port (53h)

## Tunnel Management Command (5300h)

A command is tunneled by passing the path to its target, a
`struct cxlmi_tunnel_info`, instead of NULL. Each hop of the path is a
Tunnel Management Command (5300h) or a Fabric Crawl Out (5701h), so the same
path can cross switch ports, LDs of an MLD, the LD Pool CCI of a
Multi-Headed Device, and a PBR fabric.

For more information refer to [Tunneling](Tunneling.md).

   ```C
enum cxlmi_tunnel_hop_type {
	CXLMI_TUNNEL_HOP_NONE = 0,
	CXLMI_TUNNEL_HOP_PORT = 1,	/* 5300h, Target Type 0h: switch port */
	CXLMI_TUNNEL_HOP_LD = 2,	/* 5300h, Target Type 0h: LD of an MLD */
	CXLMI_TUNNEL_HOP_LD_POOL = 3,	/* 5300h, Target Type 1h: LD Pool CCI */
	CXLMI_TUNNEL_HOP_PBR_PORT = 4,	/* 5701h, Target Type 0h: PBR switch port */
	CXLMI_TUNNEL_HOP_PBR_PID = 5,	/* 5701h, Target Type 1h: PBR-ID */
	CXLMI_TUNNEL_HOP_GAE_PROXY = 6,	/* 5809h: a GFD, from a host */
};

struct cxlmi_tunnel_hop {
	uint8_t type;
	uint16_t id;
} __attribute__((packed));

struct cxlmi_tunnel_info {
	struct cxlmi_tunnel_hop hops[CXLMI_TUNNEL_MAX_HOPS];
};

DEFINE_CXLMI_TUNNEL(name, ...)
DEFINE_CXLMI_TUNNEL_MLD(name, ld)
DEFINE_CXLMI_TUNNEL_SWITCH(name, port)
DEFINE_CXLMI_TUNNEL_SWITCH_MLD(name, port, ld)
DEFINE_CXLMI_TUNNEL_MHD(name)

int cxlmi_endpoint_set_proxy_buffer(struct cxlmi_endpoint *ep, void *va,
				    uint64_t bus_addr, size_t len);
   ```

## Send LD CXL.io Configuration Request (5301h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req {
	uint8_t ppb_id;
	uint8_t transaction_fields[0x3];
	uint16_t ld_id;
	uint8_t rsvd[0x2];
	uint32_t transaction_data;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp {
	uint32_t return_data;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_send_ld_cxlio_config_request(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_req *in,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_config_request_rsp *ret);
   ```

## Send LD CXL.io Memory Request (5302h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req {
	uint8_t port_id;
	uint8_t transaction_fields[0x3];
	uint16_t ld_id;
	uint16_t transaction_len;
	uint64_t transaction_addr;
	uint8_t transaction_data[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp {
	uint16_t return_size;
	uint8_t rsvd[0x2];
	uint8_t return_data[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_send_ld_cxlio_mem_request(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_req *in,
			 struct cxlmi_cmd_fmapi_send_ld_cxlio_mem_request_rsp *ret);
   ```

# MLD Components (54h)

## Get LD Info (5400h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_ld_info_rsp {
	uint64_t memory_size;
	uint16_t ld_count;
	uint8_t qos_telemetry_capability;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_ld_info(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_ld_info_rsp *ret);
   ```

## Get LD Allocations (5401h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_ld_allocations_req {
	uint8_t start_ld_id;
	uint8_t ld_allocation_list_limit;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_ld_allocations_list {
	uint64_t range_1_allocation_mult;
	uint64_t range_2_allocation_mult;
};

struct cxlmi_cmd_fmapi_get_ld_allocations_rsp {
	uint8_t number_ld;
	uint8_t memory_granularity;
	uint8_t start_ld_id;
	uint8_t ld_allocation_list_len;
	struct cxlmi_cmd_fmapi_ld_allocations_list ld_allocation_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_ld_allocations(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_ld_allocations_req *in,
			struct cxlmi_cmd_fmapi_get_ld_allocations_rsp *ret);
   ```

## Set LD Allocations (5402h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_ld_allocations_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t rsvd[2];
	struct cxlmi_cmd_fmapi_ld_allocations_list ld_allocation_list[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_set_ld_allocations_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t rsvd[2];
	struct cxlmi_cmd_fmapi_ld_allocations_list ld_allocation_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_ld_allocations(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_ld_allocations_req *in,
			struct cxlmi_cmd_fmapi_set_ld_allocations_rsp *ret);
   ```

## Get QoS Control (5403h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_qos_control(struct cxlmi_endpoint *ep,
				    struct cxlmi_tunnel_info *ti,
				    struct cxlmi_cmd_fmapi_get_qos_control_rsp *ret);
   ```

## Set QoS Control (5404h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_qos_control_req {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_set_qos_control_rsp {
	uint8_t qos_telemetry_control;
	uint8_t egress_moderate_percentage;
	uint8_t egress_severe_percentage;
	uint8_t backpressure_sample_interval;
	uint16_t recmpbasis;
	uint8_t completion_collection_interval;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_qos_control(struct cxlmi_endpoint *ep,
					struct cxlmi_tunnel_info *ti,
					struct cxlmi_cmd_fmapi_set_qos_control_req *in,
					struct cxlmi_cmd_fmapi_set_qos_control_rsp *ret);
   ```

## Get QoS Status (5405h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_qos_status_rsp {
	uint8_t backpressure_avg_percentage;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_qos_status(struct cxlmi_endpoint *ep,
				   struct cxlmi_tunnel_info *ti,
				   struct cxlmi_cmd_fmapi_get_qos_status_rsp *ret);
   ```

## Get QoS Allocated BW (5406h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_allocation_fraction[];
} __attribute__((packed));
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_qos_allocated_bw(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_qos_allocated_bw_req *in,
			struct cxlmi_cmd_fmapi_get_qos_allocated_bw_rsp *ret);
   ```

## Set QoS Allocated BW (5407h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_allocation_fraction[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_allocation_fraction[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_qos_allocated_bw(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_qos_allocated_bw_req *in,
			struct cxlmi_cmd_fmapi_set_qos_allocated_bw_rsp *ret);
   ```

## Get QoS BW Limit (5408h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_qos_bw_limit_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_limit_fraction[];
} __attribute__((packed));
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_qos_bw_limit(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_qos_bw_limit_req *in,
			struct cxlmi_cmd_fmapi_get_qos_bw_limit_rsp *ret);
   ```

## Set QoS BW Limit (5409h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_qos_bw_limit_req {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_limit_fraction[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp {
	uint8_t number_ld;
	uint8_t start_ld_id;
	uint8_t qos_limit_fraction[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_qos_bw_limit(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_qos_bw_limit_req *in,
			struct cxlmi_cmd_fmapi_set_qos_bw_limit_rsp *ret);
   ```

# Multi-Headed Devices (55h)

## Get Multi-Headed Info (5500h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_multiheaded_info_req {
	uint8_t start_ld_id;
	uint8_t ld_map_list_limit;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp {
	uint8_t num_lds;
	uint8_t num_heads;
	uint8_t rsvd1[2];
	uint8_t start_ld_id;
	uint8_t ld_map_len;
	uint8_t rsvd2[2];
	uint8_t ld_map[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_multiheaded_info(struct cxlmi_endpoint *ep,
			 struct cxlmi_tunnel_info *ti,
			 struct cxlmi_cmd_fmapi_get_multiheaded_info_req *in,
			 struct cxlmi_cmd_fmapi_get_multiheaded_info_rsp *ret);
  ```

## Get Head Info (5501h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_head_info_req {
       uint8_t start_head;
       uint8_t num_heads;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_head_info_blkfmt {
	uint8_t port_num;
	uint8_t max_link_width;
	uint8_t negotiated_link_width;
	uint8_t supported_link_speeds_vector;
	uint8_t max_link_speed;
	uint8_t current_link_speed;
	uint8_t ltssm_state;
	uint8_t first_negotiated_lane_num;
	uint8_t link_state_flags;
};

struct cxlmi_cmd_fmapi_get_head_info_rsp {
	uint8_t num_heads;
	uint8_t rsvd[0x3];
	struct cxlmi_cmd_fmapi_get_head_info_blkfmt head_info_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_head_info(struct cxlmi_endpoint *ep,
				  struct cxlmi_tunnel_info *ti,
				  struct cxlmi_cmd_fmapi_get_head_info_req *in,
				  struct cxlmi_cmd_fmapi_get_head_info_rsp *ret);
  ```

# DCD Management (56h)

## Get DCD Info (5600h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_dcd_info_rsp {
	uint8_t num_hosts;
	uint8_t num_supported_dc_regions;
	uint8_t rsvd1[0x2];
	uint16_t capacity_selection_policies;
	uint8_t rsvd2[0x2];
	uint16_t capacity_removal_policies;
	uint8_t sanitize_on_release_config_mask;
	uint8_t rsvd3;
	uint64_t total_dynamic_capacity;
	uint64_t region_0_supported_blk_sz_mask;
	uint64_t region_1_supported_blk_sz_mask;
	uint64_t region_2_supported_blk_sz_mask;
	uint64_t region_3_supported_blk_sz_mask;
	uint64_t region_4_supported_blk_sz_mask;
	uint64_t region_5_supported_blk_sz_mask;
	uint64_t region_6_supported_blk_sz_mask;
	uint64_t region_7_supported_blk_sz_mask;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_dcd_info(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_dcd_info_rsp *ret);
   ```

## Get Host DC Region Configuration (5601h)
Note that the returned number of DC region configurations
is limited by the library to 8. This is because of the
change of payload size in newer versions of the specification.

Input Payload:
```C
struct cxlmi_cmd_fmapi_get_host_dc_region_config_req {
	uint16_t host_id;
	uint8_t region_cnt;
	uint8_t start_region_id;
};
```
Return Payload:

   ```C
struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp {
	uint16_t host_id;
	uint8_t num_regions;
	uint8_t regions_returned;
	struct {
		uint64_t base;
		uint64_t decode_len;
		uint64_t region_len;
		uint64_t block_size;
		uint8_t attributes1;
		uint8_t rsvd[3];
		uint8_t attributes2;
		uint8_t rsvd2[3];
	} region_configs[8];
	uint32_t num_extents_supported;
	uint32_t num_extents_available;
	uint32_t num_tags_supported;
	uint32_t num_tags_available;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_host_dc_region_config(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_host_dc_region_config_req *in,
			struct cxlmi_cmd_fmapi_get_host_dc_region_config_rsp *ret);
   ```

## Set DC Region Configuration (5602h)
Input Payload:
```C
struct cxlmi_cmd_fmapi_set_dc_region_config_req {
	uint8_t region_id;
	uint8_t rsvd[3];
	uint64_t block_size;
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
};
```

Return Payload:
```C
struct cxlmi_cmd_fmapi_set_dc_region_config_rsp {
	uint8_t region_id;
	uint8_t rsvd[3];
	uint64_t block_size;
	uint8_t sanitize_on_release;
	uint8_t rsvd2[3];
};
```

Command name:
   ```C
int cxlmi_cmd_fmapi_set_dc_region_config(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_set_dc_region_config_req *in,
			struct cxlmi_cmd_fmapi_set_dc_region_config_rsp *ret);
   ```

## Get DC Region Extent Lists (5603h)
Input Payload:
```C
struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req {
	uint16_t host_id;
	uint8_t rsvd[2];
	uint32_t extent_count;
	uint32_t start_extent_index;
};
```
Return Payload:

   ```C
struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp {
	uint16_t host_id;
	uint8_t rsvd1[2];
	uint32_t start_extent_index;
	uint32_t extents_returned;
	uint32_t total_extents;
	uint32_t list_generation_num;
	uint8_t rsvd2[4];
	struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[0x6];
       } extents[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_dc_region_extent_lists(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_req *in,
			struct cxlmi_cmd_fmapi_get_dc_region_extent_lists_rsp *ret);
   ```

## Initiate Dynamic Capacity Add (5604h)
Input Payload:
```C
struct cxlmi_cmd_fmapi_initiate_dc_add_req {
	uint16_t host_id;
	uint8_t selection_policy;
	uint8_t region_num;
	uint64_t length;
	uint8_t tag[0x10];
	uint32_t extent_count;
	struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[0x6];
       } extents[];
};
```

Command name:

   ```C
int cxlmi_cmd_fmapi_initiate_dc_add(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_initiate_dc_add_req *in);
   ```

## Initiate Dynamic Capacity Release (5605h)
Input Payload:
```C
struct cxlmi_cmd_fmapi_initiate_dc_release_req {
	uint16_t host_id;
	uint8_t flags;
	uint8_t rsvd;
	uint64_t length;
	uint8_t tag[0x10];
	uint32_t extent_count;
	struct {
	       uint64_t start_dpa;
	       uint64_t len;
	       uint8_t tag[0x10];
	       uint16_t shared_seq;
	       uint8_t rsvd[0x6];
       } extents[];
};
```

Command name:

   ```C
int cxlmi_cmd_fmapi_initiate_dc_release(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_initiate_dc_release_req *in);
   ```

## Dynamic Capacity Add Reference (5606h)
Input Payload:
```C
struct cxlmi_cmd_fmapi_dc_add_reference_req {
	uint8_t tag[0x10];
};
```

Command name:

   ```C
int cxlmi_cmd_fmapi_dc_add_reference(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_dc_add_reference_req *in);
   ```

## Dynamic Capacity Remove Reference (5607h)
Input Payload:
```C
struct cxlmi_cmd_fmapi_dc_remove_reference_req {
	uint8_t tag[0x10];
};
```

Command name:

   ```C
int cxlmi_cmd_fmapi_dc_remove_reference(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_dc_remove_reference_req *in);
   ```


## Dynamic Capacity List Tags (5608h)
Input Payload:

   ```C
struct cxlmi_cmd_fmapi_dc_list_tags_req {
	uint32_t start_idx;
	uint32_t tags_count;
};
   ```

Output Payload:
   ```C
struct cxlmi_cmd_fmapi_dc_list_tags_rsp {
	uint32_t generation_num;
	uint32_t total_num_tags;
	uint32_t num_tags_returned;
	uint8_t validity_bitmap;
	uint8_t rsvd[3];
	struct {
		uint8_t tag[0x10];
		uint8_t flags;
		uint8_t rsvd[3];
		uint8_t ref_bitmap[0x20];
		uint8_t pending_ref_bitmap[0x20];
	} tags_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_dc_list_tags(struct cxlmi_endpoint *ep,
			struct cxlmi_tunnel_info *ti,
			struct cxlmi_cmd_fmapi_dc_list_tags_req *in,
			struct cxlmi_cmd_fmapi_dc_list_tags_rsp *ret);
   ```

# PBR Switch (57h)

## Identify PBR Switch (5700h)

Return payload:

   ```C
struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp {
	uint64_t gae_support_map;
	uint8_t num_drts;
	uint8_t num_rgts;
	uint8_t rsvd;
	uint8_t routing_modes_supported;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_identify_pbr_switch(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_pbr_switch_rsp *ret);
   ```

## Fabric Crawl Out (5701h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_fabric_crawl_out_req {
	uint16_t target;
	uint8_t target_type;
	uint8_t rsvd;
	uint16_t command_size;
	uint8_t management_command[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp {
	uint16_t response_length;
	uint8_t rsvd[2];
	uint8_t response_message[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_fabric_crawl_out(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_fabric_crawl_out_req *in,
	struct cxlmi_cmd_fmapi_fabric_crawl_out_rsp *ret,
	size_t ret_msg_size);
   ```

## Get PBR Link Partner Info (5702h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req {
	uint8_t num_ports;
	uint8_t port_id_list[];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_link_partner_info_block {
	uint8_t port_id;
	uint8_t far_end_port_id;
	uint16_t pid_device_type; /* PID bits 11:0, Device Type bits 15:12 */
	uint8_t link_partner_id[0x10];
	uint8_t std_fc_vc_list;
	uint8_t uio_fc_vc_list;
	uint8_t primary_fm_uuid[0x10];
	uint8_t secondary_fm_uuid[0x10];
};

struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp {
	uint8_t num_ports;
	uint8_t rsvd[3];
	struct cxlmi_cmd_fmapi_link_partner_info_block link_partner_info_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_pbr_link_partner_info(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_req *in,
	struct cxlmi_cmd_fmapi_get_pbr_link_partner_info_rsp *ret);
   ```

## Get PID Target List (5703h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_target_list_req {
	uint16_t start_index;
	uint16_t num_targets;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_pid_target {
	uint16_t target_id;
	uint8_t target_type;
	uint8_t instance_id;
	uint8_t vcs_id;
	uint8_t phys_port_id;
	uint16_t pid;
};

struct cxlmi_cmd_fmapi_get_pid_target_list_rsp {
	uint16_t total_num_targets;
	uint16_t num_targets;
	struct cxlmi_cmd_fmapi_pid_target target_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_pid_target_list(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_target_list_req *in,
	struct cxlmi_cmd_fmapi_get_pid_target_list_rsp *ret);
   ```

## Configure PID Assignment (5704h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_pid_assignment {
	uint16_t pid;
	uint16_t target_id;
	uint8_t instance_id;
};

struct cxlmi_cmd_fmapi_configure_pid_assignment_req {
	uint8_t operation;
	uint8_t rsvd;
	uint16_t num_targets;
	struct cxlmi_cmd_fmapi_pid_assignment pid_assignment_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_configure_pid_assignment(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_pid_assignment_req *in);
   ```

## Get PID Binding (5705h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_binding_req {
	uint8_t target_vcs;
	uint8_t target_vppb;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_binding_rsp {
	uint16_t pid;
	uint8_t rsvd[2];
	uint64_t latency_entry_base_unit;
	uint16_t latency_entry;
	uint64_t bw_entry_base_unit;
	uint16_t bw_entry;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_pid_binding(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_binding_req *in,
	struct cxlmi_cmd_fmapi_get_pid_binding_rsp *ret);
   ```

## Configure PID Binding (5706h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_configure_pid_binding_req {
	uint8_t operation;
	uint8_t target_vcs;
	uint8_t target_vppb;
	uint8_t rsvd;
	uint16_t pid;
	uint8_t rsvd2[2];
	uint64_t latency_entry_base_unit;
	uint16_t latency_entry;
	uint64_t bw_entry_base_unit;
	uint16_t bw_entry;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_configure_pid_binding(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_pid_binding_req *in);
   ```

## Get Table Descriptors (5707h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_table_descriptors_req {
	uint16_t start_index;
	uint16_t num_descriptors;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_table_descriptor {
	uint8_t table_type;
	uint16_t table_index;
	uint8_t active_port_mask[0x20];
	uint8_t rsvd[4];
};

struct cxlmi_cmd_fmapi_get_table_descriptors_rsp {
	uint16_t start_index;
	uint16_t num_descriptors;
	struct cxlmi_cmd_fmapi_table_descriptor table_descriptors_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_table_descriptors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_table_descriptors_req *in,
	struct cxlmi_cmd_fmapi_get_table_descriptors_rsp *ret);
   ```

## Get DRT (5708h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_drt_req {
	uint8_t drt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_drt_entry {
	uint8_t entry_type;
	uint8_t routing_target;
};

struct cxlmi_cmd_fmapi_get_drt_rsp {
	uint8_t drt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	uint8_t rgt_index;
	uint8_t rsvd2;
	struct cxlmi_cmd_fmapi_drt_entry drt_entry_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_drt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_drt_req *in,
	struct cxlmi_cmd_fmapi_get_drt_rsp *ret);
   ```

## Set DRT (5709h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_drt_entry {
	uint8_t entry_type;
	uint8_t routing_target;
};

struct cxlmi_cmd_fmapi_set_drt_req {
	uint8_t drt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	struct cxlmi_cmd_fmapi_drt_entry drt_entry_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_drt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_drt_req *in);
   ```

## Get RGT (570Ah)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_rgt_req {
	uint8_t rgt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_rgt_entry {
	uint8_t egress_port[8];
	uint8_t highest_entry;
	uint8_t dynamic_routing;
	uint8_t rsvd[2];
};

struct cxlmi_cmd_fmapi_get_rgt_rsp {
	uint8_t rgt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	struct cxlmi_cmd_fmapi_rgt_entry rgt_entry_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_rgt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_rgt_req *in,
	struct cxlmi_cmd_fmapi_get_rgt_rsp *ret);
   ```

## Set RGT (570Bh)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_rgt_entry {
	uint8_t egress_port[8];
	uint8_t highest_entry;
	uint8_t dynamic_routing;
	uint8_t rsvd[2];
};

struct cxlmi_cmd_fmapi_set_rgt_req {
	uint8_t rgt_index;
	uint8_t rsvd;
	uint16_t num_entries;
	uint16_t start_entry;
	struct cxlmi_cmd_fmapi_rgt_entry rgt_entry_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_rgt(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_rgt_req *in);
   ```

## Get LDST/IDT Capabilities (570Ch)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req {
	uint8_t vppb_instance;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp {
	uint8_t vppb_instance;
	uint16_t num_segments;
	uint8_t ldst_segment_size;
	uint16_t num_idt;
	uint16_t num_cid_rerouters;
	uint16_t local_pid;
	uint64_t fabric_base;
	uint64_t fabric_limit;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_ldst_idt_caps(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_idt_caps_rsp *ret);
   ```

## Set LDST/IDT Configuration (570Dh)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_ldst_idt_config_req {
	uint8_t vppb_instance;
	uint8_t ldst_segment_size;
	uint64_t fabric_base;
	uint64_t fabric_limit;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_ldst_idt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_idt_config_req *in);
   ```

## Get LDST Segment Entries (570Eh)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_ldst_segment_entry {
	uint8_t valid;
	uint8_t intlv;
	uint8_t gran;
	uint8_t rsvd;
	uint16_t dpid_ix;
	uint8_t rsvd2[2];
};

struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp {
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_ldst_segment_entry segment_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_ldst_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_segment_entries_rsp *ret);
   ```

## Set LDST Segment Entries (570Fh)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_ldst_segment_entry {
	uint8_t valid;
	uint8_t intlv;
	uint8_t gran;
	uint8_t rsvd;
	uint16_t dpid_ix;
	uint8_t rsvd2[2];
};

struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_ldst_segment_entry segment_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_ldst_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_segment_entries_req *in);
   ```

## Get LDST IDT DPID Entries (5710h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp {
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint16_t idt_dpid[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_idt_dpid_entries_rsp *ret);
   ```

## Set LDST IDT DPID Entries (5711h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint8_t rsvd2[2];
	uint16_t idt_dpid[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_ldst_idt_dpid_entries_req *in);
   ```

## Get Completer ID-Based Re-Router Entries (5712h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t entry_count;
	uint16_t start_entry_index;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_cid_rerouter_entry {
	uint16_t dpid; /* PID bits 11:0, Enable PCIe Segment bit 12 */
	uint8_t requester_segment;
	uint8_t requester_bus;
	uint8_t requester_devfn; /* Function bits 2:0, Device bits 7:3 */
};

struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp {
	uint16_t entry_count;
	uint16_t start_entry_index;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry entry_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_cid_rerouter_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_req *in,
	struct cxlmi_cmd_fmapi_get_cid_rerouter_entries_rsp *ret);
   ```

## Set Completer ID-Based Re-Router Entries (5713h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_cid_rerouter_entry {
	uint16_t dpid; /* PID bits 11:0, Enable PCIe Segment bit 12 */
	uint8_t requester_segment;
	uint8_t requester_bus;
	uint8_t requester_devfn; /* Function bits 2:0, Device bits 7:3 */
};

struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t entry_count;
	uint16_t start_entry_index;
	struct cxlmi_cmd_fmapi_cid_rerouter_entry entry_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_cid_rerouter_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_cid_rerouter_entries_req *in);
   ```

## Get LDST Access Vector (5714h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_access_vector_req {
	uint32_t start_byte;
	uint32_t num_bytes;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_ldst_access_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret);
   ```

## Get VCS LDST Access Vector (5715h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req {
	uint8_t vcs_id;
	uint8_t rsvd[3];
	uint32_t start_byte;
	uint32_t num_bytes;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_vcs_ldst_access_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vcs_ldst_access_vector_req *in,
	struct cxlmi_cmd_fmapi_get_ldst_access_vector_rsp *ret);
   ```

## Configure VCS LDST Access (5716h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req {
	uint8_t vcs_id;
	uint8_t rsvd;
	uint16_t pid_operation; /* PID bits 11:0, Operation bits 14:12 */
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_configure_vcs_ldst_access(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_vcs_ldst_access_req *in);
   ```

# Global Memory Access Endpoint (58h)

## Identify GAE (5800h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_identify_gae_req {
	uint8_t start_vppb;
	uint8_t num_vppbs;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_gae_vppb_info {
	uint16_t num_fast_segments;
	uint8_t rsvd[2];
};

struct cxlmi_cmd_fmapi_identify_gae_rsp {
	uint16_t pid_support;
	uint16_t total_threads;
	uint16_t available_threads;
	uint8_t start_vppb;
	uint8_t num_vppbs;
	struct cxlmi_cmd_fmapi_gae_vppb_info vppb_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_identify_gae(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_gae_req *in,
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret);
   ```

## Get PID Interrupt Vector (5801h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req {
	uint32_t start_byte;
	uint32_t num_bytes;
	uint8_t flags;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_pid_interrupt_vector(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_req *in,
	struct cxlmi_cmd_fmapi_get_pid_interrupt_vector_rsp *ret);
   ```

## Get PID Access Vectors (5802h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_access_vectors_req {
	uint32_t start_byte;
	uint32_t num_bytes;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_pid_access_vectors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_req *in,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret);
   ```

## Get FAST/IDT Capabilities (5803h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_fast_idt_caps_req {
	uint8_t vppb_instance;
	uint8_t rsvd[3];
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp {
	uint8_t vppb_instance;
	uint16_t num_segments;
	uint8_t fast_segment_size;
	uint16_t num_idt;
	uint8_t vppb_pid_list_len;
	uint8_t vendprefixl0;
	uint8_t rsvd[2];
	uint64_t fabric_base;
	uint64_t fabric_limit;
	uint16_t vppb_pid[0xff];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_fast_idt_caps(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_req *in,
	struct cxlmi_cmd_fmapi_get_fast_idt_caps_rsp *ret);
   ```

## Set FAST/IDT Configuration (5804h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_fast_idt_config_req {
	uint8_t vppb_instance;
	uint8_t fast_segment_size;
	uint8_t vendprefixl0;
	uint8_t rsvd;
	uint64_t fabric_base;
	uint64_t fabric_limit;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_fast_idt_config(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_fast_idt_config_req *in);
   ```

## Get FAST Segment Entries (5805h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_fast_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_fast_segment_entry {
	uint8_t valid;
	uint8_t intlv;
	uint8_t gran;
	uint8_t rsvd;
	uint16_t dpid_ix;
	uint8_t rsvd2[2];
};

struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp {
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_fast_segment_entry segment_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_fast_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_req *in,
	struct cxlmi_cmd_fmapi_get_fast_segment_entries_rsp *ret);
   ```

## Set FAST Segment Entries (5806h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_fast_segment_entry {
	uint8_t valid;
	uint8_t intlv;
	uint8_t gran;
	uint8_t rsvd;
	uint16_t dpid_ix;
	uint8_t rsvd2[2];
};

struct cxlmi_cmd_fmapi_set_fast_segment_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t seg_count;
	uint16_t start_seg_index;
	struct cxlmi_cmd_fmapi_fast_segment_entry segment_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_fast_segment_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_fast_segment_entries_req *in);
   ```

## Get IDT DPID Entries (5807h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp {
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint16_t idt_dpid[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_req *in,
	struct cxlmi_cmd_fmapi_get_idt_dpid_entries_rsp *ret);
   ```

## Set IDT DPID Entries (5808h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req {
	uint8_t vppb_instance;
	uint8_t rsvd;
	uint16_t idt_entry_count;
	uint16_t start_idt_entry_index;
	uint8_t rsvd2[2];
	uint16_t idt_dpid[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_idt_dpid_entries(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_idt_dpid_entries_req *in);
   ```

## Proxy GFD Management Command (5809h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req {
	uint16_t pbr_id;
	uint64_t request_addr;
	uint16_t request_size;
	uint64_t response_addr;
	uint16_t max_response_size;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp {
	uint8_t csn;
	uint16_t available_threads;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_req *in,
	struct cxlmi_cmd_fmapi_proxy_gfd_mgmt_cmd_rsp *ret);
   ```

## Get Proxy Thread Status (580Ah)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_proxy_thread_status_req {
	uint16_t thread;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp {
	uint8_t in_progress;
	uint8_t rsvd;
	uint16_t available_threads;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_proxy_thread_status(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_req *in,
	struct cxlmi_cmd_fmapi_get_proxy_thread_status_rsp *ret);
   ```

## Cancel Proxy Thread (580Bh)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_cancel_proxy_thread_req {
	uint16_t thread;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp {
	uint16_t available_threads;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_cancel_proxy_thread(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_req *in,
	struct cxlmi_cmd_fmapi_cancel_proxy_thread_rsp *ret);
   ```

# Global Memory Access Endpoint Management (59h)

## Identify VCS GAE (5900h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_identify_vcs_gae_req {
	uint8_t vcs_id;
	uint8_t start_vppb;
	uint8_t num_vppbs;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_gae_vppb_info {
	uint16_t num_fast_segments;
	uint8_t rsvd[2];
};

struct cxlmi_cmd_fmapi_identify_gae_rsp {
	uint16_t pid_support;
	uint16_t total_threads;
	uint16_t available_threads;
	uint8_t start_vppb;
	uint8_t num_vppbs;
	struct cxlmi_cmd_fmapi_gae_vppb_info vppb_list[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_identify_vcs_gae(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_identify_vcs_gae_req *in,
	struct cxlmi_cmd_fmapi_identify_gae_rsp *ret);
   ```

## Get VCS PID Access Vectors (5901h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req {
	uint8_t vcs_id;
	uint8_t rsvd[3];
	uint32_t start_byte;
	uint32_t num_bytes;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp {
	uint32_t num_bytes;
	uint8_t vector_data[];
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_vcs_pid_access_vectors(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vcs_pid_access_vectors_req *in,
	struct cxlmi_cmd_fmapi_get_pid_access_vectors_rsp *ret);
   ```

## Configure VCS PID Access (5902h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req {
	uint8_t vcs_id;
	uint8_t rsvd;
	uint16_t pid_operation;
	uint64_t latency_base_unit;
	uint16_t latency_entry;
	uint64_t bw_base_unit;
	uint16_t bw_entry;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_configure_vcs_pid_access(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_configure_vcs_pid_access_req *in);
   ```

## Get VendPrefixL0 State (5903h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req {
	uint8_t vcs_id;
};
   ```

Return payload:

   ```C
struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp {
	uint8_t vendprefixl0;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_get_vendprefixl0_state(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_req *in,
	struct cxlmi_cmd_fmapi_get_vendprefixl0_state_rsp *ret);
   ```

## Set VendPrefixL0 State (5904h)

Input payload:

   ```C
struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req {
	uint8_t vcs_id;
	uint8_t rsvd;
	uint8_t vendprefixl0;
};
   ```

Command name:

   ```C
int cxlmi_cmd_fmapi_set_vendprefixl0_state(struct cxlmi_endpoint *ep,
	struct cxlmi_tunnel_info *ti,
	struct cxlmi_cmd_fmapi_set_vendprefixl0_state_req *in);
   ```
