# libcxlmi Command Support Summary

This document summarizes the support status of CXL commands within the `libcxlmi` library, based on the CXL 4.0 Specification. Overall the library supports **100%** (165 of 165) of the CCI commands listed in the specification.

---

## Generic Component Commands (100% supported)

| Command Set         | Combined Opcode   | Command Name                               |
| :------------------ | :---------------- | :----------------------------------------- |
| **Information and Status** |                   |                                            |
|                     | ✅ `0001h`        | [Identify](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#identify-0001h)                |
|                     | ✅ `0002h`        | [Background Operation Status](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#background-operation-status-0002h) |
|                     | ✅ `0003h`        | [Get Response Message Limit](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-response-message-limit-0003h) |
|                     | ✅ `0004h`        | [Set Response Message Limit](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#set-response-message-limit-0004h) |
|                     | ✅ `0005h`        | [Request Abort Background Operation](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#request-abort-background-operation-0005h) |
| **Events** |                   |                                            |
|                     | ✅ `0100h`        | [Get Event Records](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-event-records-0100h) |
|                     | ✅ `0101h`        | [Clear Event Records](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#clear-event-records-0101h) |
|                     | ✅ `0102h`        | [Get Event Interrupt Policy](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-event-interrupt-policy-0102h) |
|                     | ✅ `0103h`        | [Set Event Interrupt Policy](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#set-event-interrupt-policy-0103h) |
|                     | ✅ `0104h`        | [Get MCTP Event Interrupt Policy](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-mctp-event-interrupt-policy-0104h) |
|                     | ✅ `0105h`        | [Set MCTP Event Interrupt Policy](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#set-mctp-event-interrupt-policy-0105h) |
|                     | ✅ `0106h`        | [Event Notification](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#event-notification-0106h) |
|                     | ✅ `0107h`        | [GFD Enhanced Event Notification](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#gfd-enhanced-event-notification-0107h) |
|                     | ✅ `0108h`        | [GFD to GAE Enhanced Event Notification](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#gfd-to-gae-enhanced-event-notification-0108h) |
|                     | ✅ `0109h`        | [Get GAM Buffer](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-gam-buffer-0109h) |
|                     | ✅ `010Ah`        | [Set GAM Buffer](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#set-gam-buffer-010ah) |
| **Firmware Update** |                   |                                            |
|                     | ✅ `0200h`        | [Get FW Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-fw-info-0200h)          |
|                     | ✅ `0201h`        | [Transfer FW](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#transfer-fw-0201h)          |
|                     | ✅ `0202h`        | [Activate FW](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#activate-fw-0202h)          |
| **Timestamp** |                   |                                            |
|                     | ✅ `0300h`        | [Get Timestamp](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-timestamp-opcode-0300h) |
|                     | ✅ `0301h`        | [Set Timestamp](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#set-timestamp-opcode-0301h) |
| **Logs** |                   |                                            |
|                     | ✅ `0400h`        | [Get Supported Logs](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-supported-logs-0400h) |
|                     | ✅ `0401h`        | [Get Log](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-log-0401h)                 |
|                     | ✅ `0402h`        | [Get Log Capabilities](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-log-capabilities-0402h) |
|                     | ✅ `0403h`        | [Clear Log](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#clear-log-0403h)              |
|                     | ✅ `0404h`        | [Populate Log](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#populate-log-0404h)          |
|                     | ✅ `0405h`        | [Get Supported Logs Sub-List](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-supported-logs-sub-list-0405h) |
| **Features** |                   |                                            |
|                     | ✅ `0500h`        | [Get Supported Features](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-supported-features-0500h) |
|                     | ✅ `0501h`        | [Get Feature](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#get-feature-0501h) |
|                     | ✅ `0502h`        | [Set Feature](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#set-feature-0502h) |
| **Maintenance** |                   |                                            |
|                     | ✅ `0600h`        | [Perform Maintenance](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#perform-maintenance-0600h) |
| **PBR Components** |                   |                                            |
|                     | ✅ `0700h`        | [Identify PBR Component](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#identify-pbr-component-0700h) |
|                     | ✅ `0701h`        | [Claim Ownership](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#claim-ownership-0701h) |
|                     | ✅ `0702h`        | [Read CDAT](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Generic-Component-Commands.md#read-cdat-0702h) |

---

## Memory Device Commands (100% supported)

| Command Set Group                     | Combined Opcode   | Command Name                               |
| :------------------------------------ | :---------------- | :----------------------------------------- |
| **Identify Memory Device** |                   |                                            |
|                                       | ✅ `4000h`        | [Identify Memory Device](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#identify-memory-device-4000h) |
| **Capacity Config and Label Storage** |                   |                                            |
|                                       | ✅ `4100h`        | [Get Partition Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-partition-info-4100h) |
|                                       | ✅ `4101h`        | [Set Partition Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-partition-info-4101h) |
|                                       | ✅ `4102h`        | [Get LSA](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-lsa-4102h) |
|                                       | ✅ `4103h`        | [Set LSA](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-lsa-4103h) |
| **Health Info and Alerts** |                   |                                            |
|                                       | ✅ `4200h`        | [Get Health Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-health-info-4200h) |
|                                       | ✅ `4201h`        | [Get Alert Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-alert-configuration-4201h) |
|                                       | ✅ `4202h`        | [Set Alert Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-alert-configuration-4202h) |
|                                       | ✅ `4203h`        | [Get Shutdown State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-shutdown-state-4203h) |
|                                       | ✅ `4204h`        | [Set Shutdown State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-shutdown-state-4204h) |
| **Media and Poison Management** |                   |                                            |
|                                       | ✅ `4300h`        | [Get Poison List](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-poison-list-4300h) |
|                                       | ✅ `4301h`        | [Inject Poison](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#inject-poison-4301h) |
|                                       | ✅ `4302h`        | [Clear Poison](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#clear-poison-4302h) |
|                                       | ✅ `4303h`        | [Get Scan Media Capabilities](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-scan-media-capabilities-4303h) |
|                                       | ✅ `4304h`        | [Scan Media](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#scan-media-4304h) |
|                                       | ✅ `4305h`        | [Get Scan Media Results](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-scan-media-results-4305h) |
| **Sanitize and Media Operations** |                   |                                            |
|                                       | ✅ `4400h`        | [Sanitize](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#sanitize-4400h) |
|                                       | ✅ `4401h`        | [Secure Erase](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#secure-erase-4401h) |
|                                       | ✅ `4402h`        | [Media Operation](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#media-operation-4402h) |
| **Persistent Memory Data-at-rest Security** |                   |                                            |
|                                       | ✅ `4500h`        | [Get Security State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-security-state-4500h) |
|                                       | ✅ `4501h`        | [Set Passphrase](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-passphrase-4501h) |
|                                       | ✅ `4502h`        | [Disable Passphrase](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#disable-passphrase-4502h) |
|                                       | ✅ `4503h`        | [Unlock](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#unlock-4503h) |
|                                       | ✅ `4504h`        | [Freeze Security State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#freeze-security-state-4504h) |
|                                       | ✅ `4505h`        | [Passphrase Secure Erase](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#passphrase-secure-erase-4505h) |
| **Security Passthrough** |                   |                                            |
|                                       | ✅ `4600h`        | [Security Send](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#security-send-4600h) |
|                                       | ✅ `4601h`        | [Security Receive](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#security-receive-4601h) |
| **SLD QoS Telemetry** |                   |                                            |
|                                       | ✅ `4700h`        | [Get SLD QoS Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-sld-qos-control-4700h) |
|                                       | ✅ `4701h`        | [Set SLD QoS Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-sld-qos-control-4701h) |
|                                       | ✅ `4702h`        | [Get SLD QoS Status](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-sld-qos-status-4702h) |
| **Dynamic Capacity for LD-FAM** |                   |                                            |
|                                       | ✅ `4800h`        | [Get Dynamic Capacity Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-dynamic-capacity-configuration-4800h) |
|                                       | ✅ `4801h`        | [Get Dynamic Capacity Extent List](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-dynamic-capacity-extent-list-4801h) |
|                                       | ✅ `4802h`        | [Add Dynamic Capacity Response](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#add-dynamic-capacity-response-4802h) |
|                                       | ✅ `4803h`        | [Release Dynamic Capacity](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#release-dynamic-capacity-4803h) |
| **GFD Component Management** |                   |                                            |
|                                       | ✅ `4900h`        | [Identify GFD](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#identify-gfd-4900h) |
|                                       | ✅ `4901h`        | [Get GFD Status](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-status-4901h) |
|                                       | ✅ `4902h`        | [Get GFD DC Region Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-dc-region-configuration-4902h) |
|                                       | ✅ `4903h`        | [Set GFD DC Region Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-gfd-dc-region-configuration-4903h) |
|                                       | ✅ `4904h`        | [Get GFD DC Region Extent Lists](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-dc-region-extent-lists-4904h) |
|                                       | ✅ `4905h`        | [Get GFD DMP Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-dmp-configuration-4905h) |
|                                       | ✅ `4906h`        | [Set GFD DMP Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-gfd-dmp-configuration-4906h) |
|                                       | ✅ `4907h`        | [GFD Dynamic Capacity Add](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#gfd-dynamic-capacity-add-4907h) |
|                                       | ✅ `4908h`        | [GFD Dynamic Capacity Release](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#gfd-dynamic-capacity-release-4908h) |
|                                       | ✅ `4909h`        | [GFD Dynamic Capacity Add Reference](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#gfd-dynamic-capacity-add-reference-4909h) |
|                                       | ✅ `490Ah`        | [GFD Dynamic Capacity Remove Reference](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#gfd-dynamic-capacity-remove-reference-490ah) |
|                                       | ✅ `490Bh`        | [GFD Dynamic Capacity List Tags](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#gfd-dynamic-capacity-list-tags-490bh) |
|                                       | ✅ `490Ch`        | [Get GFD SAT Entry](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-sat-entry-490ch) |
|                                       | ✅ `490Dh`        | [Set GFD SAT Entry](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-gfd-sat-entry-490dh) |
|                                       | ✅ `490Eh`        | [Get GFD QoS Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-qos-control-490eh) |
|                                       | ✅ `490Fh`        | [Set GFD QoS Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-gfd-qos-control-490fh) |
|                                       | ✅ `4910h`        | [Get GFD QoS Status](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-qos-status-4910h) |
|                                       | ✅ `4911h`        | [Get GFD QoS BW Limit](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gfd-qos-bw-limit-4911h) |
|                                       | ✅ `4912h`        | [Set GFD QoS BW Limit](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-gfd-qos-bw-limit-4912h) |
|                                       | ✅ `4913h`        | [Get GDT Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#get-gdt-configuration-4913h) |
|                                       | ✅ `4914h`        | [Set GDT Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/Memory-Device-Commands.md#set-gdt-configuration-4914h) |

---

## FM-API Commands (100% supported)

| Command Set Group                     | Combined Opcode   | Command Name                               |
| :------------------------------------ | :---------------- | :----------------------------------------- |
| **Physical Switch** |                   |                                            |
|                                       | ✅ `5100h`        | [Identify Switch Device](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#identify-switch-device-5100h) |
|                                       | ✅ `5101h`        | [Get Physical Port State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-physical-port-state-5101h) |
|                                       | ✅ `5102h`        | [Physical Port Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#physical-port-control-5102h) |
|                                       | ✅ `5103h`        | [Send PPB CXL.io Configuration Request](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#send-ppb-cxlio-configuration-request-5103h) |
|                                       | ✅ `5104h`        | [Get Domain Validation SV State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-domain-validation-sv-state-5104h) |
|                                       | ✅ `5105h`        | [Set Domain Validation SV](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-domain-validation-sv-5105h) |
|                                       | ✅ `5106h`        | [Get VCS Domain Validation SV State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-vcs-domain-validation-sv-state-5106h) |
|                                       | ✅ `5107h`        | [Get Domain Validation SV](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-domain-validation-sv-5107h) |
| **Virtual Switch** |                   |                                            |
|                                       | ✅ `5200h`        | [Get Virtual CXL Switch Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-virtual-cxl-switch-info-5200h) |
|                                       | ✅ `5201h`        | [Bind vPPB](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#bind-vppb-5201h) |
|                                       | ✅ `5202h`        | [Unbind vPPB](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#unbind-vppb-5202h) |
|                                       | ✅ `5203h`        | [Generate AER Event](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#generate-aer-event-5203h) |
| **MLD Port** |                   |                                            |
|                                       | ✅ `5300h`        | [Tunnel Management Command](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#tunnel-management-command-5300h) |
|                                       | ✅ `5301h`        | [Send LD CXL.io Configuration Request](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#send-ld-cxlio-configuration-request-5301h) |
|                                       | ✅ `5302h`        | [Send LD CXL.io Memory Request](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#send-ld-cxlio-memory-request-5302h) |
| **MLD Components** |                   |                                            |
|                                       | ✅ `5400h`        | [Get LD Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-ld-info-5400h) |
|                                       | ✅ `5401h`        | [Get LD Allocations](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-ld-allocations-5401h) |
|                                       | ✅ `5402h`        | [Set LD Allocations](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-ld-allocations-5402h) |
|                                       | ✅ `5403h`        | [Get QoS Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-qos-control-5403h) |
|                                       | ✅ `5404h`        | [Set QoS Control](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-qos-control-5404h) |
|                                       | ✅ `5405h`        | [Get QoS Status](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-qos-status-5405h) |
|                                       | ✅ `5406h`        | [Get QoS Allocated BW](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-qos-allocated-bw-5406h) |
|                                       | ✅ `5407h`        | [Set QoS Allocated BW](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-qos-allocated-bw-5407h) |
|                                       | ✅ `5408h`        | [Get QoS BW Limit](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-qos-bw-limit-5408h) |
|                                       | ✅ `5409h`        | [Set QoS BW Limit](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-qos-bw-limit-5409h) |
| **Multi-Headed Devices** |                   |                                            |
|                                       | ✅ `5500h`        | [Get Multi-Headed Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-multi-headed-info-5500h) |
|                                       | ✅ `5501h`        | [Get Head Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-head-info-5501h) |
| **DCD Management for LD-FAM** |                   |                                            |
|                                       | ✅ `5600h`        | [Get DCD Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-dcd-info-5600h) |
|                                       | ✅ `5601h`        | [Get Host DC Region Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-host-dc-region-configuration-5601h) |
|                                       | ✅ `5602h`        | [Set DC Region Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-dc-region-configuration-5602h) |
|                                       | ✅ `5603h`        | [Get DC Region Extent Lists](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-dc-region-extent-lists-5603h) |
|                                       | ✅ `5604h`        | [Initiate Dynamic Capacity Add](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#initiate-dynamic-capacity-add-5604h) |
|                                       | ✅ `5605h`        | [Initiate Dynamic Capacity Release](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#initiate-dynamic-capacity-release-5605h) |
|                                       | ✅ `5606h`        | [Dynamic Capacity Add Reference](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#dynamic-capacity-add-reference-5606h) |
|                                       | ✅ `5607h`        | [Dynamic Capacity Remove Reference](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#dynamic-capacity-remove-reference-5607h) |
|                                       | ✅ `5608h`        | [Dynamic Capacity List Tags](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#dynamic-capacity-list-tags-5608h) |
| **PBR Switch** |                   |                                            |
|                                       | ✅ `5700h`        | [Identify PBR Switch](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#identify-pbr-switch-5700h) |
|                                       | ✅ `5701h`        | [Fabric Crawl Out](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#fabric-crawl-out-5701h) |
|                                       | ✅ `5702h`        | [Get PBR Link Partner Info](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-pbr-link-partner-info-5702h) |
|                                       | ✅ `5703h`        | [Get PID Target List](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-pid-target-list-5703h) |
|                                       | ✅ `5704h`        | [Configure PID Assignment](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#configure-pid-assignment-5704h) |
|                                       | ✅ `5705h`        | [Get PID Binding](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-pid-binding-5705h) |
|                                       | ✅ `5706h`        | [Configure PID Binding](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#configure-pid-binding-5706h) |
|                                       | ✅ `5707h`        | [Get Table Descriptors](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-table-descriptors-5707h) |
|                                       | ✅ `5708h`        | [Get DRT](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-drt-5708h) |
|                                       | ✅ `5709h`        | [Set DRT](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-drt-5709h) |
|                                       | ✅ `570Ah`        | [Get RGT](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-rgt-570ah) |
|                                       | ✅ `570Bh`        | [Set RGT](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-rgt-570bh) |
|                                       | ✅ `570Ch`        | [Get LDST/IDT Capabilities](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-ldstidt-capabilities-570ch) |
|                                       | ✅ `570Dh`        | [Set LDST/IDT Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-ldstidt-configuration-570dh) |
|                                       | ✅ `570Eh`        | [Get LDST Segment Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-ldst-segment-entries-570eh) |
|                                       | ✅ `570Fh`        | [Set LDST Segment Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-ldst-segment-entries-570fh) |
|                                       | ✅ `5710h`        | [Get LDST IDT DPID Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-ldst-idt-dpid-entries-5710h) |
|                                       | ✅ `5711h`        | [Set LDST IDT DPID Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-ldst-idt-dpid-entries-5711h) |
|                                       | ✅ `5712h`        | [Get Completer ID-Based Re-Router Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-completer-id-based-re-router-entries-5712h) |
|                                       | ✅ `5713h`        | [Set Completer ID-Based Re-Router Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-completer-id-based-re-router-entries-5713h) |
|                                       | ✅ `5714h`        | [Get LDST Access Vector](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-ldst-access-vector-5714h) |
|                                       | ✅ `5715h`        | [Get VCS LDST Access Vector](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-vcs-ldst-access-vector-5715h) |
|                                       | ✅ `5716h`        | [Configure VCS LDST Access](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#configure-vcs-ldst-access-5716h) |
| **Global Memory Access Endpoint (GAE)** |                   |                                            |
|                                       | ✅ `5800h`        | [Identify GAE](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#identify-gae-5800h) |
|                                       | ✅ `5801h`        | [Get PID Interrupt Vector](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-pid-interrupt-vector-5801h) |
|                                       | ✅ `5802h`        | [Get PID Access Vectors](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-pid-access-vectors-5802h) |
|                                       | ✅ `5803h`        | [Get FAST/IDT Capabilities](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-fastidt-capabilities-5803h) |
|                                       | ✅ `5804h`        | [Set FAST/IDT Configuration](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-fastidt-configuration-5804h) |
|                                       | ✅ `5805h`        | [Get FAST Segment Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-fast-segment-entries-5805h) |
|                                       | ✅ `5806h`        | [Set FAST Segment Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-fast-segment-entries-5806h) |
|                                       | ✅ `5807h`        | [Get IDT DPID Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-idt-dpid-entries-5807h) |
|                                       | ✅ `5808h`        | [Set IDT DPID Entries](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-idt-dpid-entries-5808h) |
|                                       | ✅ `5809h`        | [Proxy GFD Management Command](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#proxy-gfd-management-command-5809h) |
|                                       | ✅ `580Ah`        | [Get Proxy Thread Status](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-proxy-thread-status-580ah) |
|                                       | ✅ `580Bh`        | [Cancel Proxy Thread](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#cancel-proxy-thread-580bh) |
| **Global Memory Access Endpoint Management** |                   |                                            |
|                                       | ✅ `5900h`        | [Identify VCS GAE](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#identify-vcs-gae-5900h) |
|                                       | ✅ `5901h`        | [Get VCS PID Access Vectors](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-vcs-pid-access-vectors-5901h) |
|                                       | ✅ `5902h`        | [Configure VCS PID Access](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#configure-vcs-pid-access-5902h) |
|                                       | ✅ `5903h`        | [Get VendPrefixL0 State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#get-vendprefixl0-state-5903h) |
|                                       | ✅ `5904h`        | [Set VendPrefixL0 State](https://github.com/computexpresslink/libcxlmi/blob/main/docs/FM-API.md#set-vendprefixl0-state-5904h) |
