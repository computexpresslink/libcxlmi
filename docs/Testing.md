# Testing Infrastructure

libcxlmi provides a comprehensive testing infrastructure that supports multiple
testing approaches:

- **Mock Transport Tests** - Unit tests using a simulated device (no hardware required)
- **Hardware Unit Tests** - Command set tests against real CXL devices or QEMU emulation
- **QEMU Unit Tests (ioctl)** - Automated testing using QEMU CXL Type3 device emulation via kernel ioctl
- **QEMU Unit Tests (MCTP)** - Automated testing using QEMU CXL switch topology with MCTP over I2C transport

This document covers all testing approaches and how to use them effectively.

---

## Table of Contents

1. [Hardware Unit Tests](#hardware-unit-tests)
   - [Overview](#overview)
   - [Test Programs](#test-programs)
   - [Transport Options](#transport-options)
   - [Running on Bare Metal](#running-on-bare-metal)
   - [Running with QEMU (ioctl)](#running-with-qemu)
   - [Running with QEMU (MCTP)](#running-with-qemu-mctp)
   - [Running with QEMU (MCTP over USB, with mctpd)](#running-with-qemu-mctp-over-usb-with-mctpd)
2. [Mock Device Testing](#mock-device-testing-infrastructure)
3. [Fuzzing](#fuzzing)
4. [Code Coverage](#code-coverage)
5. [ABI Check](#abi-check)
6. [Doc Checks](#doc-checks)
7. [Adding New Tests](#adding-new-tests)

---

## Hardware Unit Tests

### Overview

The hardware unit tests exercise CXL commands against real devices (or QEMU-emulated
devices). These tests verify that the library correctly communicates with actual
CXL hardware using the proper command encoding, transport handling, and response
parsing.

Three test programs cover the major CXL command sets:

| Test Program | Command Set | CXL Spec Reference |
|--------------|-------------|-------------------|
| `cxl-test-generic` | Generic Component Commands | CXL r4.0 Sections 8.2.10.1-8.2.10.8 |
| `cxl-test-memdev` | Memory Device Commands | CXL r4.0 Section 8.2.10.9 |
| `cxl-test-fmapi` | FM-API Commands | CXL r4.0 Sections 7.6 and 7.7.13-7.7.15 |

### Test Programs

#### Generic Command Set Tests (`cxl-test-generic`)

Tests 32 generic CXL commands including:

- **Device Info**: identify, background operation status, response message limit
- **Events**: get/clear event records, event interrupt policy, event notification,
  get GAM buffer (a GAE's)
- **Firmware**: get FW info, transfer FW, activate FW
- **Logs**: get supported logs, get log, CEL, log capabilities, clear/populate log
- **Features**: get supported features, get/set feature
- **Maintenance**: perform maintenance (No operation)
- **PBR Components**: identify PBR component, claim ownership, read CDAT
- **Timestamp**: get/set timestamp

#### Memory Device Command Set Tests (`cxl-test-memdev`)

Tests 45 memory device commands including:

- **Identity/Capacity**: identify, partition info
- **Label Storage Area**: get/set LSA
- **Health**: health info, alert config, shutdown state
- **Media**: poison list, inject/clear poison, scan media
- **Sanitize**: sanitize, secure erase, media operations
- **QoS**: SLD QoS control and status
- **Dynamic Capacity**: DCD config, extent list, add/release DC
- **Security**: get security state, passphrase operations, freeze security,
  security send/receive
- **GFD Component Management**, in place of all of the above when Identify
  (0001h) reports a G-FAM Device (component type 04h), reached with `-P`
  once an FM has claimed it: identify GFD, GFD status, DC region
  configuration and extent lists, DMP configuration (with a check that its
  lengths add up to the total dynamic capacity), DC list tags, SAT entry,
  QoS control and status, QoS BW limit, GDT configuration

#### FM-API Command Set Tests (`cxl-test-fmapi`)

Tests 61 Fabric Manager API commands including:

- **Physical Switch**: identify switch, physical port state/control, send PPB
  CXL.io config request
- **Domain Validation**: get/set domain validation SV, get domain validation
  SV state, get VCS domain validation SV state
- **Virtual Switch**: bind/unbind vPPB, generate AER event
- **MLD Port**: send LD CXL.io config and memory requests
- **MLD Components**: get LD info, get/set LD allocations, get/set QoS control,
  get QoS status, get/set QoS allocated BW, get/set QoS BW limit
- **Multi-headed Device**: get MHD info, get head info
- **Dynamic Capacity**: DCD info, region config, DC operations, DC add/remove
  reference, DC list tags
- **PBR Switch**: identify PBR switch, get PBR link partner info, get PID
  target list, get PID binding, get table descriptors, get DRT, get RGT,
  get LDST/IDT capabilities, get LDST segment entries, get LDST IDT DPID
  entries, get Completer ID-Based Re-Router entries, get LDST access vector,
  get VCS LDST access vector
- **Global Memory Access Endpoint** (to a GAE): identify GAE, get PID
  interrupt vector (without clearing it), get PID access vectors, get
  FAST/IDT capabilities, get FAST segment entries, get IDT DPID entries,
  get proxy thread status
- **GAE Management** (to the FM's PBR switch): identify VCS GAE, get VCS
  PID access vectors, get VendPrefixL0 state

#### G-FAM Scenario (`cxl-test-gfam`)

The G-FAM commands end to end, in the order a fabric uses them, against a
PBR fabric with a G-FAM Device (GFD) and a host's GAE (CXL r4.0 Sections
7.7.2, 7.7.14 and 7.7.15). **It changes the fabric: run it only on a test
fabric.** The FM must already own it: the PBR switch and the GFDs claimed,
their PIDs routed, and the GFDs, and a spare PID with no GFD, enabled in
the host's GFD Mapping Vector (5902h).

- **FM side** (`--fm`, the FM's endpoint; the GFD by Fabric Crawl Out to
  `--gfd`): identify GFD, status, DMPs (their lengths make up the total
  capacity, and a write-back), DC regions (a block size that is not the
  DMP's is Invalid Input, and a write-back), add 1 GB tagged T1 and read
  the extent list, Read CDAT, Get and Set GDT Configuration (Prohibited on
  the FM Interface), the SAT entry of the host's PID with Notify RPID, list
  tags, add and remove a reference, release T1, QoS control, status and
  bandwidth limits (set, read back and restored), and the GAE Management
  commands for VCS 0, VendPrefixL0 as the host's GAE then reports it.
- **Host side** (`--gae`, the GAE's endpoint): identify GAE, the GMV and
  VTV, FAST and IDT, the GAM Buffer and the GAM the SAT update sends to it,
  the PID Interrupt Vector; then the GFD's Host Interface through the proxy
  tunnel hop (`cxlmi_endpoint_set_proxy_buffer()`): what it must support
  (Identify, Identify GFD, status, DC regions, the host's extent list, Read
  CDAT, all compared with what the FM reads, and Get and Set GDT
  Configuration of the host's own RPID, another's refused) and, if it has
  them, the optional reads; then Proxy GFD Management by hand: two threads
  at once and the GAE's admission errors (Invalid Input, Resources
  Exhausted), the proxied Identify GFD compared with the FM's, a Set GDT
  Configuration that the FM disables the GFD under before it is pulled
  (nothing is written, the thread stays In Progress until cancelled, and
  the GDT shows it never ran), and a cancelled thread that writes nothing.

`--expect` gives what the fabric was configured with, as `name=value`
pairs (see `--help`), and each is checked against what the GFD and the
GAE report. Commands that no path here carries, and the optional ones a
GFD's Host Interface does not have, are reported as skipped, with why.

The host side needs root: the GAE reads and writes two pages of the
program's memory by DMA, at bus addresses from `/proc/self/pagemap`, which
assumes there is no IOMMU (as in a QEMU guest); the program also sets Bus
Master Enable on the GAE's PCI function (`--gae-pci`, or else QEMU's CXL
Switch Mailbox CCI if there is just one). `--proxy-delay-ms` is how long the
GAE takes to proxy a command: the endpoint's timeout is set to twice that,
so over MCTP it can be at most 3000. A side whose GFD or GAE is not there is
skipped: the endpoint cannot be opened, nothing at the PID answers Identify
as a GFD, or Identify GAE is unsupported. If everything is skipped, the
program exits 2. A GFD that answers Identify but not Identify GFD (one the
FM has not claimed) fails.

```bash
sudo ./build/tests/cxl-test-gfam --fm mctp:1,11 --gae mctp:1,8 \
    --gfd 0x200 --gfd2 0x201 --proxy-delay-ms 3000
```

### Transport Options

All test programs support two transport mechanisms:

#### Tunneling Options

All test programs support tunneling options for sending commands through CXL
switches to downstream devices, to specific Logical Devices (LDs) within
Multi-Logical Devices (MLDs), and across a PBR fabric. Each option adds one
hop to the path, in this order: `-P`, `-p`, `-m`, `-l`.

| Option | Description | Tunnel Path |
|--------|-------------|-------------|
| (none) | Direct command to target device | No tunneling |
| `-p <port>` | Tunnel through switch to FM-owned LD | `DEFINE_CXLMI_TUNNEL_SWITCH` |
| `-l <ld>` | Tunnel to specific LD in MLD | `DEFINE_CXLMI_TUNNEL_MLD` |
| `-p <port> -l <ld>` | Tunnel through switch to LD in MLD | `DEFINE_CXLMI_TUNNEL_SWITCH_MLD` |
| `-m` | Tunnel to MHD LD Pool CCI | `DEFINE_CXLMI_TUNNEL_MHD` |
| `-P <pid>` | Fabric Crawl Out to the component with PBR-ID `<pid>` | A `CXLMI_TUNNEL_HOP_PBR_PID` hop first |

**Examples:**

```bash
# Direct command to switch (no tunneling)
./build/tests/cxl-test-fmapi mctp:11,8

# Tunnel through switch port 0 to downstream device (FM-owned LD)
./build/tests/cxl-test-generic mctp:11,8 -p 0

# Tunnel to LD 1 in an MLD
./build/tests/cxl-test-memdev mctp:11,9 -l 1

# Two-hop tunnel: through switch port 0 to LD 1 in downstream MLD
./build/tests/cxl-test-memdev mctp:11,8 -p 0 -l 1

# Tunnel to MHD LD Pool CCI
./build/tests/cxl-test-fmapi mctp:11,8 -m

# Fabric Crawl Out to PBR-ID 0x12, then LD 1 of that MLD
./build/tests/cxl-test-memdev mctp:11,8 -P 0x12 -l 1
```

**Notes:**
- When no tunneling options are specified, commands are sent directly to the target
- The number of hops is determined by the combination of options
- FM-API switch commands (like `identify_sw_device`) should typically run without
  tunneling against the switch CCI directly
- MLD component commands require tunneling to reach the MLD device

#### ioctl Transport (Kernel Interface)

Uses the Linux kernel's CXL driver interface (`/dev/cxl/memX`). This is the
standard method for communicating with CXL devices on Linux.

```bash
# Run against a memory device
./build/tests/cxl-test-generic mem0
./build/tests/cxl-test-memdev mem0
```

**Requirements:**
- Linux 5.19 or later, with CXL support (`CONFIG_CXL_BUS`, `CONFIG_CXL_PCI`,
  `CONFIG_CXL_MEM`)
- Raw commands enabled (`CONFIG_CXL_MEM_RAW_COMMANDS=y`, and no kernel
  lockdown) for the commands the kernel has no named command for
- Read/write access to `/dev/cxl/memX`

The library sends the commands the kernel has named commands for (Identify
Memory Device, Get Health Info, Get Supported Logs, Get Log, Get LSA and
Set LSA, Get Timestamp and others, see
[Which commands can an ioctl endpoint send?](../README.md#which-commands-can-an-ioctl-endpoint-send))
as those, so these run with raw commands off too; the others
then fail with `-EPERM`, which the tests report as a skip. A named command
the device does not list in its Command Effects Log fails with `-ENOTTY`,
also a skip: QEMU's type 3 device (11.1) lists no Get Health Info, Set
Partition Info, Get or Set Shutdown State, Get Log Capabilities, Clear Log
or Get Supported Logs Sub-List.

#### MCTP Transport (Management Component Transport Protocol)

Uses MCTP over PCIe VDM or SMBus for out-of-band management. This enables
communication with CXL devices without kernel driver involvement.

```bash
# Run against an MCTP endpoint
./build/tests/cxl-test-generic mctp:1,0x1a
./build/tests/cxl-test-memdev mctp:1,0x50
```

**Target format:** `mctp:<network-id>,<endpoint-id>`

**Requirements:**
- MCTP infrastructure (mctp kernel module or user-space daemon)
- Network connectivity to the CXL device's management controller

### Running on Bare Metal

For testing against physical CXL hardware:

1. **Build the test programs:**

```bash
meson setup build
meson compile -C build
```

2. **Identify your CXL devices:**

```bash
ls /dev/cxl/
# Output: mem0  mem1  ...
```

3. **Run tests against a device:**

```bash
# Generic command set
sudo ./build/tests/cxl-test-generic mem0

# Memory device command set
sudo ./build/tests/cxl-test-memdev mem0

# FM-API (requires FM-capable device or switch)
sudo ./build/tests/cxl-test-fmapi mem0
```

4. **Interpret results:**

```
========================================
  libcxlmi Generic Command Set Tests
========================================
Target: mem0
  [PASS] identify
  [PASS] bg_op_status
  [SKIP] get_response_msg_limit: not supported
  [PASS] get_event_records
  ...

========================================
  Results: 15 passed, 0 failed, 16 skipped
========================================
```

- **PASS**: Command succeeded and returned valid data
- **FAIL**: Command failed unexpectedly
- **SKIP**: Command not supported by device (expected for many optional commands)

### Running with QEMU

QEMU provides CXL Type3 device emulation, enabling testing without physical
hardware. This is ideal for development, CI/CD pipelines, and testing edge cases.

The test configuration includes two CXL Type3 devices with different characteristics:
- **Volatile memory device** (`mem0`) - 256 MB RAM-backed, no LSA, serial 0xDEADBEEF
- **Persistent memory device** (`mem1`) - 512 MB file-backed, 4 KB LSA, serial 0xCAFEBABE

Tests are run against both devices automatically, allowing verification of behavior
differences between volatile and persistent memory types.

#### Prerequisites

1. **QEMU with CXL support** (version 8.0+ or built from source):

```bash
# Check QEMU version
qemu-system-x86_64 --version

# Verify CXL device support
qemu-system-x86_64 -device help | grep cxl
```

2. **Linux kernel with CXL support:**

Required kernel config options:
```
CONFIG_CXL_BUS=y
CONFIG_CXL_PCI=y
CONFIG_CXL_ACPI=y
CONFIG_CXL_MEM=y
CONFIG_CXL_MEM_RAW_COMMANDS=y
```

Without `CONFIG_CXL_MEM_RAW_COMMANDS`, only the commands that have named
commands in the kernel run, and the rest skip (`-EPERM`). With
`CONFIG_CXL_PMEM`, the kernel keeps Set LSA and Set Shutdown State to
itself while its NVDIMM bridge has the persistent device (`-EBUSY`).

#### Automated QEMU Testing

The `scripts/qemu-cxl-test.sh` script automates the entire test process:

```bash
# Basic usage
./scripts/qemu-cxl-test.sh --kernel /path/to/bzImage

# With custom QEMU binary
QEMU_BIN=~/qemu/build/qemu-system-x86_64 \
    ./scripts/qemu-cxl-test.sh --kernel /path/to/bzImage

# With custom timeout (default: 60 seconds)
./scripts/qemu-cxl-test.sh --kernel /path/to/bzImage --timeout 120

# With verbose output (shows detailed command responses)
./scripts/qemu-cxl-test.sh --kernel /path/to/bzImage --verbose

# With AddressSanitizer enabled (detects memory errors)
./scripts/qemu-cxl-test.sh --kernel /path/to/bzImage --sanitize

# Combined options
./scripts/qemu-cxl-test.sh --kernel /path/to/bzImage -v -s
```

**Script Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--kernel <path>` | `-k` | Path to kernel bzImage (required) |
| `--qemu <path>` | `-q` | Path to QEMU binary |
| `--timeout <secs>` | `-t` | Test timeout in seconds (default: 60) |
| `--verbose` | `-v` | Enable verbose output showing command response details |
| `--sanitize` | `-s` | Build with AddressSanitizer to detect memory errors |
| `--help` | `-h` | Show help message |

**What the script does:**

1. Creates a minimal initramfs with the test binaries
2. Launches QEMU with a CXL Type3 device configuration
3. Boots the kernel and runs the test suite
4. Reports results and exits with appropriate status

**Example output:**

```
[*] Building libcxlmi...
[*] Creating initramfs...
[*] Starting QEMU...

========================================
  libcxlmi Generic Command Set Tests
========================================
Target: mem0
  [PASS] identify
  [PASS] bg_op_status
  ...

========================================
  Results: 12 passed, 0 failed, 19 skipped
========================================

[*] === TESTS PASSED ===
```

**Example verbose output (`-v`):**

```
  [PASS] identify
           vendor_id: 0x1b36
           device_id: 0x0d93
           subsys_vendor_id: 0x1af4
           subsys_id: 0x1100
           serial_num: 0x00000000deadbeef
           component_type: 3
  [PASS] bg_op_status
           status: 0
           opcode: 0x0000
           returncode: 0
           vendor_ext_status: 0x0000
```

#### AddressSanitizer Testing

The `--sanitize` option builds the test binaries with AddressSanitizer (ASan),
which detects memory errors at runtime:

- Buffer overflows (stack and heap)
- Use-after-free errors
- Double-free errors
- Memory leaks

When ASan detects an error, it prints a detailed report with stack traces:

```
==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x...
READ of size 4 at 0x... thread T0
    #0 0x... in function_name file.c:123
    #1 0x... in caller_function file.c:456
    ...
```

This is invaluable for catching memory corruption bugs that might otherwise
go unnoticed or cause intermittent failures.

#### Manual QEMU Testing

For more control, you can run QEMU manually:

```bash
# Create backing files for CXL devices
truncate -s 4K /tmp/cxl-lsa.raw       # LSA for persistent device only
truncate -s 512M /tmp/cxl-pmem1.raw   # Persistent memory backing

# Launch QEMU with two CXL Type3 devices (volatile + persistent)
qemu-system-x86_64 \
    -machine q35,accel=kvm,cxl=on \
    -m 2G -smp 2 -cpu host \
    -kernel /path/to/bzImage \
    -append "console=ttyS0 panic=-1" \
    -initrd /path/to/initramfs.cpio.gz \
    -object memory-backend-ram,id=cxl-vmem1,size=256M \
    -object memory-backend-file,id=cxl-pmem1,share=on,mem-path=/tmp/cxl-pmem1.raw,size=512M \
    -object memory-backend-file,id=cxl-lsa,share=on,mem-path=/tmp/cxl-lsa.raw,size=4K \
    -device pxb-cxl,bus_nr=12,bus=pcie.0,id=cxl.1 \
    -device cxl-rp,port=0,bus=cxl.1,id=root_port0,chassis=0,slot=2 \
    -device cxl-rp,port=1,bus=cxl.1,id=root_port1,chassis=0,slot=3 \
    -device cxl-type3,bus=root_port0,volatile-memdev=cxl-vmem1,id=cxl-vmem0,sn=0xDEADBEEF \
    -device cxl-type3,bus=root_port1,persistent-memdev=cxl-pmem1,lsa=cxl-lsa,id=cxl-pmem0,sn=0xCAFEBABE \
    -M cxl-fmw.0.targets.0=cxl.1,cxl-fmw.0.size=4G \
    -nographic -no-reboot
```

**QEMU Device Configuration:**

| Device | Type | Size | Serial Number | LSA |
|--------|------|------|---------------|-----|
| cxl-vmem0 (mem0) | Volatile | 256 MB | 0xDEADBEEF | None |
| cxl-pmem0 (mem1) | Persistent | 512 MB | 0xCAFEBABE | 4 KB |

Then run tests inside the VM against both devices:

```bash
# Test volatile memory device
./cxl-test-generic mem0
./cxl-test-memdev mem0

# Test persistent memory device
./cxl-test-generic mem1
./cxl-test-memdev mem1
```

#### QEMU Device Capabilities

The QEMU CXL Type3 emulation supports many but not all CXL commands. Commands
that report as "not supported" are typically:

- Security commands (passphrase, secure erase)
- Advanced media operations (poison injection, scan media)
- Dynamic capacity commands (DCD)
- FM-API commands (unless using switch emulation)

This is expected behavior—the tests gracefully skip unsupported commands.

### Running with QEMU (MCTP)

QEMU also supports MCTP over I2C for out-of-band CXL management testing. This
enables testing FM-API commands against a CXL switch topology with tunneling
support, which is not possible with the ioctl-based approach.

The MCTP test configuration includes:
- **CXL Switch** with FM-API CCI (upstream port with switch mailbox)
- **Type3 Device 1** - 256 MB, connected to switch downstream port 0
- **Type3 Device 2** - 512 MB, connected to switch downstream port 2
- **MCTP over I2C** using the aspeed-i2c controller and i2c_mctp_cxl devices

#### Prerequisites

1. **QEMU with CXL and MCTP support** (built from source with aspeed-i2c and
   i2c_mctp_cxl device support):

```bash
# Verify CXL and MCTP device support
qemu-system-x86_64 -device help | grep -E "cxl|mctp"
```

2. **Linux kernel with CXL and MCTP support:**

Required kernel config options:
```
# CXL support
CONFIG_CXL_BUS=y
CONFIG_CXL_PCI=y
CONFIG_CXL_ACPI=y
CONFIG_CXL_MEM=y
CONFIG_CXL_MEM_RAW_COMMANDS=y

# MCTP support
CONFIG_MCTP=y
CONFIG_MCTP_TRANSPORT_I2C=y

# Aspeed I2C controller (for QEMU emulation)
CONFIG_I2C_ASPEED=y
```

3. **MCTP tools** (mctpd and mctp utilities from [CodeConstruct](https://github.com/CodeConstruct/mctp)):

```bash
# Build and install mctp tools
git clone https://github.com/CodeConstruct/mctp.git
cd mctp
meson setup build
meson compile -C build
sudo meson install -C build
```

4. **D-Bus** (required for mctpd endpoint assignment):

```bash
# Debian/Ubuntu
apt install dbus
```

#### Automated QEMU MCTP Testing

The `scripts/qemu-mctp-test.sh` script automates MCTP-based testing:

```bash
# Basic usage
./scripts/qemu-mctp-test.sh --kernel /path/to/bzImage

# With custom QEMU binary
QEMU_BIN=~/qemu/build/qemu-system-x86_64 \
    ./scripts/qemu-mctp-test.sh --kernel /path/to/bzImage

# With verbose output
./scripts/qemu-mctp-test.sh --kernel /path/to/bzImage -v

# With custom timeout (default: 120 seconds)
./scripts/qemu-mctp-test.sh --kernel /path/to/bzImage --timeout 180
```

**Script Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--kernel <path>` | `-k` | Path to kernel bzImage (required) |
| `--qemu <path>` | `-q` | Path to QEMU binary |
| `--timeout <secs>` | `-t` | Test timeout in seconds (default: 120) |
| `--verbose` | `-v` | Enable verbose output |
| `--sanitize` | `-s` | Build with AddressSanitizer |
| `--help` | `-h` | Show help message |

**What the script does:**

1. Builds libcxlmi with MCTP test support
2. Creates an initramfs with test binaries, mctp tools, mctpd, and dbus
3. Launches QEMU with a CXL switch topology and MCTP I2C devices
4. Inside the VM:
   - Waits for the aspeed-i2c MCTP device to appear
   - Starts dbus-daemon and mctpd
   - Assigns MCTP endpoints to the CXL devices via mctpd
   - Runs tests against the MCTP endpoints
5. Reports results and exits with appropriate status

This run has no list of known failures, unlike the MCTP over USB one: a
test program with any failure fails the run. QEMU answers Event
Notification (0106h), which a component's MCTP-based CCI silently discards
(CXL r4.0 Section 8.2.10.2.8), so `event_notification` of `cxl-test-generic`
fails on each endpoint it is run on directly.

**Example output:**

```
[*] Building libcxlmi...
[*] Creating initramfs...
[*] Found mctp tool
[*] Found mctpd
[*] Starting QEMU with CXL switch topology and MCTP I2C...

--- generic: mctp:11,8 ---
  [PASS] identify
  [PASS] get_response_msg_limit
  [PASS] get_supported_logs
  ...
[PASS] generic: mctp:11,8

--- fmapi: mctp:11,8 ---
  [PASS] identify_sw_device
  [PASS] get_phys_port_state
  [SKIP] get_ld_info: not supported
  ...
  Auto-detected MLD port 0 (Supported LD Count 3), LD 0
[Tunneling Tests]
  [PASS] tunnel_switch_identify
           [via port 0] vendor_id: 0x8086
           [via port 0] device_id: 0x0d93
  ...
  [SKIP] tunnel_mld_identify: the endpoint is a switch, not an MLD
  [PASS] tunnel_switch_mld_identify
           [via port 0, LD 0] vendor_id: 0x8086
[PASS] fmapi: mctp:11,8

Tunneling: switch port 0 -> command
--- generic-tunnel-p0: mctp:11,8 ---
  [PASS] identify
  ...
[PASS] generic-tunnel-p0: mctp:11,8

--- memdev: mctp:11,9 ---
  [PASS] identify_memory_device
  [PASS] get_health_info
  ...
[PASS] memdev: mctp:11,9

TEST_RESULT=PASS
[*] === TESTS PASSED ===
```

The FM-API test includes auto-detection of tunnel targets. When no tunneling
option is given and a CXL switch is detected, the test queries
`identify_sw_device` and `get_phys_port_state` for the first downstream port
with an MLD attached (Connected Device Type 05h), then runs the tunneling tests
through that port, to LD 0 of the MLD. A switch tunnels only to its MLD ports
(CXL r4.0 Section 7.6.7.3.1), so with no MLD port, as below QEMU's PBR switch,
the tests that need one skip with "no MLD port found".

#### MCTP Test Topology

The QEMU topology creates a CXL switch with downstream Type3 devices accessible
via MCTP over I2C:

```
                    ┌─────────────────────────────────────┐
                    │           Aspeed I2C Bus            │
                    └──────┬──────────┬──────────┬────────┘
                           │          │          │
                      I2C 0x4    I2C 0x5    I2C 0x6
                           │          │          │
                    ┌──────┴──────────┴──────────┴────────┐
                    │         i2c_mctp_cxl devices        │
                    └──────┬──────────┬──────────┬────────┘
                           │          │          │
                      EID 8       EID 9      EID 10
                           │          │          │
                    ┌──────┴────┐ ┌───┴───┐ ┌───┴───┐
                    │  CXL      │ │ Type3 │ │ Type3 │
                    │  Switch   │ │ Dev 1 │ │ Dev 2 │
                    │  (FM-API) │ │ 256MB │ │ 512MB │
                    └─────┬─────┘ └───────┘ └───────┘
                          │
              ┌───────────┼───────────┐
              │           │           │
           Port 0      Port 1      Port 2
              │           │           │
          ┌───┴───┐  virtio-rng  ┌───┴───┐
          │ Type3 │              │ Type3 │
          │ Dev 1 │              │ Dev 2 │
          └───────┘              └───────┘
```

**MCTP Configuration:**

| Device | I2C Address | MCTP EID | Description |
|--------|-------------|----------|-------------|
| Switch | 0x4 | 8 | CXL Switch with FM-API CCI |
| Type3 #1 | 0x5 | 9 | 256 MB memory device on port 0 |
| Type3 #2 | 0x6 | 10 | 512 MB memory device on port 2 |
| Local | - | 50 | Host MCTP endpoint |

**MCTP Network:** ID 11

#### Tests Executed

The MCTP test run exercises:

1. **Switch CCI (EID 8) - Direct**
   - Generic command set tests (no tunneling)
   - FM-API command set tests (no tunneling) - runs `identify_sw_device`, `get_phys_port_state`
   - Auto-detection of a downstream port with an MLD attached, for the tunneling tests
   - Tunneling tests through auto-detected ports

2. **Tunneling through Switch to Downstream Devices**
   - Generic commands tunneled through switch port (`-p <port>`)
   - Memory device commands tunneled through switch port
   - The FM-API test auto-detects MLD ports and runs tunneling tests

3. **Type3 Devices (EID 9, 10) - Direct MCTP**
   - Generic command set tests
   - Memory device command set tests

**Tunneling Test Coverage:**

The FM-API test program includes built-in tunneling tests that exercise:
- `tunnel_switch_identify` - One-hop tunnel through switch to an MLD port (its
  FM-owned LD)
- `tunnel_switch_get_health_info` - One-hop tunnel through switch to an MLD port
  (its FM-owned LD)
- `tunnel_mld_identify` - One-hop tunnel to LD in MLD, when the endpoint is the
  MLD (`-l` without `-p`)
- `tunnel_switch_mld_identify` - Two-hop tunnel through switch to LD in MLD

These tests use auto-detected tunnel targets when available, or can be manually
configured with `-p` and `-l` options.

#### Troubleshooting

**Test times out waiting for MCTP I2C device:**

- Ensure your kernel has `CONFIG_I2C_ASPEED=y` and `CONFIG_MCTP_TRANSPORT_I2C=y`
- The aspeed-i2c driver must support ACPI enumeration (requires recent kernel)
- Increase timeout with `--timeout 180` if boot is slow

**mctpd fails to start:**

- Ensure dbus is installed and dbus-daemon is available
- Check that mctpd is built and installed correctly

**Endpoint assignment fails:**

- mctpd uses D-Bus to manage endpoints; ensure dbus-daemon is running
- The script automatically handles D-Bus setup inside the VM

**All commands show "Failed to send on MCTP socket":**

- Check that MCTP endpoints were assigned correctly
- Verify `mctp route` shows routes to EIDs 8, 9, 10
- Ensure mctpd is running and has discovered the endpoints

### Running with QEMU (MCTP over USB, with mctpd)

`scripts/qemu-mctp-usb-test.sh` is an end-to-end test of the path an OpenBMC
system uses: endpoints set up by a real `mctpd`, found by the library over
D-Bus with `cxlmi_scan_mctp()`, and then talked to over the kernel's MCTP
sockets. It boots a guest with a CXL switch and two Type 3 devices, each also
exposed as an MCTP-over-USB endpoint (QEMU's `usb-cxl-mctp` device).

It needs no root filesystem image. It builds libcxlmi with
`-Dlibdbus=enabled`, then boots the guest with this machine's own root
filesystem shared read-only over 9p, so the guest runs that build and this
machine's `dbus-daemon`, `busctl` and `mctpd`. In the guest,
`scripts/qemu-mctp-usb-guest.sh` runs as init, writes only to a tmpfs, and:

1. Starts a system D-Bus and `mctpd`, and has `mctpd` set up the endpoint
   behind each USB interface
2. Checks that `cxlmi_scan_mctp()` finds all three endpoints, and that a second
   scan finds no more
3. Runs `cxl-test-generic` and `cxl-test-fmapi` against the switch, and
   `cxl-test-generic` against a Type 3 device

```bash
./scripts/qemu-mctp-usb-test.sh --kernel bzImage \
    --qemu ~/qemu/build/qemu-system-x86_64 \
    --mctp ~/mctp/build --mctpd-policy ~/mctp/conf/mctpd-dbus.conf
```

`mctpd` and `mctp` (v2.0 or later, from
[CodeConstruct/mctp](https://github.com/CodeConstruct/mctp)) are taken from
`PATH` unless `--mctp` names the directory of a build. `--mctpd-policy` is
needed only if mctpd's D-Bus policy is not installed on this machine.
`--pbr` links the switch to a `cxl-pbr-switch`, so that the PBR Component
commands (0700h-0702h) run against a PBR switch. A PBR switch accepts
FM-API commands only from its primary FM (CXL r4.0 Section 7.7.12.2), so
with `--pbr` the guest first checks that the switch refuses Identify Switch
Device, then claims it with Claim Ownership (0701h) as FM 001h, assigning it
PID 100h, and only then runs the FM-API tests. The test programs themselves
never claim a device, since on real hardware a claim cannot be undone.

`--gfam` (`-G`) adds G-FAM to the PBR switch: two GFDs (`cxl-gfd`) on its
ports 8 and 9, a GAE in the switch's mailbox CCI and in the upstream
port's MCTP endpoint (`x-gae=on`), and a fourth MCTP-over-USB endpoint,
the PBR switch's own, for the FM. The guest claims the switch there, as
the FM, so that the upstream port's endpoint stays the host's, with its
GAE. It then has the FM give the host's Host Edge Port PID 010h (5703h,
5704h), claim each GFD by Fabric Crawl Out out its port (0701h), giving it
PID 200h or 201h, route the GFDs and the host in DRT 0 (5709h), check each
GFD by its PID (0700h), and enable the GFDs and PID 2FFh, which has no
component, in the host's GFD Mapping Vector (5902h). It runs
`cxl-test-fmapi` against the FM's endpoint and the GAE's,
`cxl-test-generic` and `cxl-test-memdev` against a GFD by Fabric Crawl Out
(Identify GFD must pass), and `cxl-test-gfam` against both, with `--expect`
set to what QEMU was given. That run fails on any failure, and on any skip
other than those the guest script lists as expected: the commands no path
carries, a GFD's own MCTP CCI, which QEMU does not model, and the commands
a GFD's Host Interface may leave out, which QEMU does.
`GFAM_PROXY_DELAY_MS` in the environment sets how long the GAE takes to
proxy a command (default 3000, at most 3000). It needs a QEMU with the
G-FAM devices, and with KVM it takes about two minutes.

The kernel needs `CONFIG_MCTP_TRANSPORT_USB`, EHCI and 9p over virtio built
in; see `--help` for the list. QEMU needs the `usb-cxl-mctp` device, which
is not upstream yet; see
[cxl-fmapi-tests](https://gitlab.com/jic23/cxl-fmapi-tests).

A run takes under a minute with KVM, most of it the build. The test passes if
nothing fails other than the failures listed as known in the guest script:
QEMU rejects Set Response Message Limit with the value it reports itself,
and answers Event Notification (0106h), which a component's MCTP-based CCI
silently discards (CXL r4.0 Section 8.2.10.2.8).

```
[*] Building libcxlmi
[*] Booting the guest (kvm), timeout 600s
[guest] kernel 7.4.0-rc5
[guest] 3 endpoints on network 1: switch at EID 8, type 3 at EID 9
ok   cxlmi_scan_mctp() finds all 3 endpoints through mctpd
     scan found 3, a second scan 0 more, 3 open; expected 3
ok   generic commands on the switch
       Results: 5 passed, 2 failed, 24 skipped
     known failure: set_response_msg_limit
     known failure: event_notification
ok   FM-API commands on the switch
       Results: 5 passed, 0 failed, 46 skipped
ok   generic commands on a type 3 device
       Results: 8 passed, 2 failed, 21 skipped
     known failure: set_response_msg_limit
     known failure: event_notification
CXLMI-RESULT: PASS
[*] PASSED
```

### Test Infrastructure

All test programs share common infrastructure from `tests/test-common.h`:

```c
#include "test-common.h"

TEST_DECLARE_COUNTERS;

static void test_example(struct cxlmi_endpoint *ep)
{
    struct cxlmi_cmd_identify_rsp rsp = {0};
    int rc;

    rc = cxlmi_cmd_identify(ep, NULL, &rsp);
    if (is_unsupported(rc)) {
        TEST_SKIP("identify", "not supported");
        return;
    }
    if (rc) {
        TEST_FAIL("identify", rc_str(rc));
        return;
    }
    TEST_PASS("identify");
}

int main(int argc, char **argv)
{
    TEST_MAIN_START("Example Tests", usage);
    test_example(ep);
    TEST_MAIN_END();
}
```

**Common helpers:**

| Function/Macro | Purpose |
|----------------|---------|
| `TEST_PASS(name)` | Record a passing test |
| `TEST_FAIL(name, reason)` | Record a failing test |
| `TEST_SKIP(name, reason)` | Record a skipped test |
| `is_unsupported(rc)` | Check if command is unsupported |
| `rc_str(rc)` | Convert return code to string |
| `wait_for_bg_done(ep, ti, timeout)` | Wait for the background operation on the CCI `ti` leads to; false on timeout or if its status cannot be read |
| `open_endpoint(ctx, target)` | Open ioctl or MCTP endpoint |

### Background Operation Handling

Some CXL commands initiate background operations. The test infrastructure
handles these appropriately:

- `CXLMI_RET_BACKGROUND` - Operation started successfully (treated as PASS)
- `CXLMI_RET_BUSY` - Device busy with existing operation (wait and retry)

```c
static void test_populate_log(struct cxlmi_endpoint *ep)
{
    int retries = 3;
    int rc;

    do {
        rc = cxlmi_cmd_populate_log(ep, get_tunnel_info(), &req);
        if (rc == CXLMI_RET_BUSY) {
            if (!wait_for_bg_done(ep, get_tunnel_info(), 5000)) {
                usleep(500000);
            }
            retries--;
            continue;
        }
        break;
    } while (retries > 0);

    if (rc == CXLMI_RET_BACKGROUND || rc == 0) {
        TEST_PASS("populate_log");
        return;
    }
    // ... handle other cases
}
```

---

## Mock Device Testing Infrastructure

libcxlmi includes a mock transport layer that enables comprehensive testing without
requiring physical CXL hardware. This section explains the architecture, benefits,
limitations, and usage of the mock testing infrastructure.

### Mock Overview

The mock transport simulates a CXL device endpoint, allowing test code to:

- Send CXL-MI commands through the library's normal API
- Configure expected responses with specific return codes and payloads
- Verify that commands are properly formatted before transmission
- Test error handling paths that are difficult to trigger with real hardware

This enables developers to validate library behavior, catch regressions, and verify
protocol correctness without access to CXL devices.

## Architecture

### How It Works

The mock transport intercepts commands at the transport layer, where the library
would normally send data over MCTP or through a mailbox interface:

```
┌─────────────────┐
│   Test Code     │
└────────┬────────┘
         │ cxlmi_cmd_*()
         ▼
┌─────────────────┐
│  libcxlmi API   │
│  (commands.c)   │
└────────┬────────┘
         │ send_cmd_cci()
         ▼
┌─────────────────┐
│ Mock Transport  │  ← Intercepts here instead of real hardware
│   (mock.c)      │
└─────────────────┘
```

When a command is sent to a mock endpoint:

1. The library builds the CCI message (command set, opcode, payload) exactly as
   it would for real hardware
2. The mock transport records the command for later verification
3. It looks up a pre-configured response matching the command set and opcode
4. It returns that response (or "unsupported" if none was configured)
5. The library processes the response and returns to the caller

This means the entire command encoding/decoding path is exercised, just as it
would be with a real device.

### Key Components

**`src/cxlmi/mock.c`** - Mock transport implementation:
- `cxlmi_open_mock()` - Creates a mock endpoint
- `cxlmi_mock_set_response()` - Queues a response for a specific command
- `cxlmi_mock_get_last_command()` - Retrieves the last command sent (for verification)
- `cxlmi_mock_get_stats()` - Returns command/response counts
- `cxlmi_mock_set_strict()` - Checks queued responses as the MCTP transport
  checks a reply
- `cxlmi_mock_set_handler()` - Has a function answer each request, or pass it
  on to the queued responses
- `send_mock_cmd()` - Internal function that handles mock command processing

**`src/cxlmi/mock.h`** - The mock API, installed as `<cxlmi/mock.h>`: stable
public API for testing code that uses libcxlmi against a mock endpoint, kept
apart from `libcxlmi.h` as only tests need it

**`tests/mock-tests.c`** - Comprehensive test suite using the mock infrastructure

## Benefits

### Hardware Independence

The primary benefit is the ability to test without CXL hardware. This enables:

- CI/CD pipelines that run on standard servers
- Development on laptops and workstations
- Testing of commands for devices that don't exist yet

### Complete Path Coverage

Unlike unit tests that mock at the function level, the mock transport exercises
the complete command path:

- Struct serialization to wire format
- Endianness conversion (host byte order ↔ little-endian wire format)
- Payload size calculations
- Response parsing and field extraction

### Error Path Testing

Real hardware rarely returns errors, making error handling difficult to test.
The mock transport can simulate any return code:

```c
/* Test handling of background operation status */
cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_BACKGROUND, NULL, 0);
rc = cxlmi_cmd_identify(ep, NULL, &id);
assert(rc == CXLMI_RET_BACKGROUND);
```

### Protocol Verification

Tests can verify that commands are encoded correctly by inspecting the raw
payload sent to the mock transport:

```c
/* Verify 32-bit field is encoded as little-endian */
cxlmi_mock_get_last_command(ep, &cmd_set, &cmd, payload, &payload_size);
assert(payload[0] == 0x78);  /* Low byte of 0x12345678 */
assert(payload[3] == 0x12);  /* High byte */
```

### Regression Testing

With 724 tests covering various commands, return codes, and edge cases, the
test suite catches regressions when modifying the library.

## Limitations

### No Device Logic

The mock transport does not simulate device behavior. It simply returns
pre-configured responses. This means:

- It cannot validate that a request makes sense for the device state
- It cannot simulate stateful operations (e.g., firmware update progress)
- It cannot test timing-dependent behavior, beyond a handler's delay of a
  reply

### Response Configuration Required

Every command needs a response configured before it's sent. Unconfigured
commands return `CXLMI_RET_UNSUPPORTED`. This is intentional—it forces tests
to be explicit about expected behavior.

### Single Response Per Command

Responses are consumed in FIFO order per command. For commands that might be
called multiple times, you must queue multiple responses:

```c
/* Queue 3 responses for retry testing */
cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_BUSY, NULL, 0);
cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_BUSY, NULL, 0);
cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_SUCCESS, &rsp, sizeof(rsp));
```

### No MCTP/Transport Layer Testing

The mock transport bypasses the actual transport layer (MCTP, mailbox): the
transports have tests of their own, described below.

By default a queued response is copied into the caller's buffer as far as it
fits, and the rest is zero-filled, so a test need queue no more of a response
than it looks at; the command's minimum is not imposed. The exception is a
Success response queued with a payload for a command that has no output
payload: the command fails with `-EPROTO`, so that a payload nobody reads
shows.
A command whose reply counts its entries still checks that the reply holds
them all, so a test of one queues every entry it reports. `cxlmi_mock_set_strict(ep, true)` makes the mock send it as
an MCTP reply instead, with the payload length it was queued with, and check
it whole with the MCTP transport's own checks: a payload shorter than the
command's minimum then fails the command with `-EPROTO`, and one longer than
the caller has room for is taken, as fields appended by a later revision of
the command (CXL r4.0 Section 8.2.10), and cut off where the caller's buffer
ends, as over MCTP.

A test can also answer requests itself, with a handler set by
`cxlmi_mock_set_handler()`. It is asked about each request first (except one
whose caller has no room for a response header, which fails with `-EPROTO`
before it is asked), sees its
opcode, payload, tunnel and the response payload the caller accepts, and
either passes it on to the queued responses (`CXLMI_MOCK_PASS`, what a handler
that sets nothing does) or answers it:

- `CXLMI_MOCK_REPLY`: a reply with a return code and payload of the handler's
  choosing, always checked as an MCTP reply, as strict queued responses are;
- `CXLMI_MOCK_LOST`: no reply, `-ETIMEDOUT` or the negated errno the handler
  gives (1 to 4095: a larger one, or a negative one such as `-EIO`, is not an
  errno and fails with `-EINVAL`);
- `CXLMI_MOCK_BAD`: a reply spoiled as `tests/mctp-loopback-tests.c`'s
  responder spoils one, with another tag, category, opcode or payload length,
  or truncated, which fails with `-EPROTO`.

A request the handler answers leaves the queued responses as they were.

Whatever it does, the handler can also delay the command's return by
`delay_ms`, in wall-clock time, up to the endpoint's timeout
(`cxlmi_endpoint_set_timeout()`): a delay at or over it fails the command after
the timeout with `-ETIMEDOUT`, as a reply that came too late. A queued
response the request was passed on to is then used up all the same.

The D-Bus discovery of MCTP endpoints, `cxlmi_scan_mctp()`, is the exception:
it has its own test, `tests/scan-mctp-tests.c`, built when libdbus is enabled
and run by `meson test`. It starts a private `dbus-daemon` in place of the
system bus, and a fake mctpd that answers with a canned set of endpoints under
either set of mctpd D-Bus names. It needs no hardware, privileges or kernel
MCTP support, and is skipped if `dbus-daemon` is not installed. The endpoints
it finds are opened but not talked to.

The MCTP transport itself is covered by `tests/mctp-loopback-tests.c`, over the
kernel's real `AF_MCTP` sockets. The test moves into a network namespace of its
own, gives the loopback device an MCTP address, and runs a small CXL responder
in a child process, which answers a few commands on the CCI and FM-API message
types and can be told to misbehave: not reply, reply too late, or reply with
the wrong tag, command, category or length. It needs a kernel with
`CONFIG_MCTP` and root:

```bash
sudo ./build/tests/mctp-loopback-tests
```

Run by `meson test` as a regular user, or on a kernel without MCTP, it is
skipped.

Event Notifications (`cxlmi_notify_*()`) over the kernel's sockets are
covered by `tests/mctp-notify-tests.c`. They cannot be tested over the
loopback device: everything sent on one device comes from its one address,
so the endpoint's listener would also take the library's own requests. The
test makes two TUN devices in a network namespace of its own, which the
kernel takes as MCTP interfaces, one for the host on MCTP network 1 and one
for the component on network 2, and a child process carries each packet
from one to the other. A responder in another child process answers 0104h,
0105h and Get Event Records (0100h), sends Event Notifications (0106h) when
told to, before or after a reply, and reports the acknowledgments it gets.
The test checks that a notification is delivered and acknowledged with its
tag and from the host's address, that one sent while a command is under way
waits for `cxlmi_notify_process()`, that a second listener to the same
endpoint gets `EADDRINUSE` until the first is gone, that disable clears the
bits and closes the listener, and that a wildcard bind made later does not
take the notifications, and that MCTP messages that are not CXL ones are
left alone. It needs Linux 6.17 or later (`connect()` on
`AF_MCTP` sockets), `CONFIG_MCTP`, `CONFIG_TUN` and root:

```bash
sudo ./build/tests/mctp-notify-tests
```

Before Linux 6.17 it is skipped, whoever runs it, at its first `connect()`,
which needs no privilege; it is also skipped as a regular user, or without
TUN devices. A pty pair with the MCTP serial line discipline on both ends
does not do in place of the TUN devices: `mctp-serial` sends each packet a
chunk at a time, the next on the tty's write wakeup, and a pty sends its
writer that only when the reader's line discipline unthrottles, which the
MCTP one never does, so the first packet stalls after its first chunk.

`scripts/qemu-socket-tests.sh` runs both socket tests as root in a QEMU
guest with a kernel of your choosing, on a machine whose own kernel is
older or lacks MCTP. Like `scripts/qemu-mctp-usb-test.sh`, it needs no
image: it builds libcxlmi, then boots the guest with this machine's root
filesystem shared read-only over 9p, and `scripts/qemu-socket-guest.sh`
runs the tests as init. No CXL device or `mctpd` is needed. The kernel
needs, built in, `CONFIG_MCTP`, `CONFIG_TUN`, `CONFIG_NET_NS`, 9p over
virtio, `CONFIG_DEVTMPFS`, `CONFIG_TMPFS` and `CONFIG_MAGIC_SYSRQ`; see
`--help`.

```
$ ./scripts/qemu-socket-tests.sh --kernel bzImage
[*] Building libcxlmi
[*] Booting the guest (kvm), timeout 300s
[guest] kernel 7.4.0-rc7
ok   mctp-notify-tests
     mctptun0: net 1 EID 9; mctptun1: net 2 EID 8
     ok   delivery and acknowledgment
     ok   a notification while a command is under way
     ok   one listener per endpoint
     ok   network 0, the default one
     ok   disable
     ok   ahead of a wildcard listener
     ok   not CXL messages over MCTP
     47 checks, 0 failed
CXLMI-RESULT: mctp-notify-tests PASS
ok   mctp-loopback-tests
     ...
CXLMI-RESULT: mctp-loopback-tests PASS
CXLMI-RESULT: PASS
[*] PASSED
```

A test that is skipped in the guest fails the run, unless the skip is
expected: `--expect-skip <test>:<reason>` lets `<test>` skip for a reason
that contains `<reason>`, and fails the run if it passes instead, as a
kernel that lacks what the test needs is expected to. Before Linux 6.17:

```bash
./scripts/qemu-socket-tests.sh --kernel bzImage \
    --expect-skip "mctp-notify-tests:older than Linux 6.17"
```

`--sanitize` builds libcxlmi with AddressSanitizer and
UndefinedBehaviorSanitizer, with clang unless `CC` says otherwise, and
`--accel kvm` fails at once if `/dev/kvm` cannot be used; without
`--accel`, the script falls back to TCG.

`scripts/build-test-kernel.sh` builds such a kernel, Linux 7.3 or 6.16,
pinned by tag and commit: `x86_64_defconfig`, the kernel's own
`kvm_guest.config`, and `scripts/kernel-vm.config`, the options above, all
built in. It fails if one of those is not in the resulting configuration.
It takes the sources from a git tree of yours, which it only reads, or
else fetches the tag, and checks that it is the commit pinned; and it does
nothing if the output directory has the bzImage of that release, fragment
and script already:

```bash
./scripts/build-test-kernel.sh --version 7.3 --source ~/linux --out k73
./scripts/qemu-socket-tests.sh --kernel k73/bzImage --accel kvm --sanitize
```

CI runs both, in the "Socket tests in a VM" jobs of the Test workflow: on
Linux 7.3, where both tests must pass, and on Linux 6.16, where
`mctp-notify-tests` must skip because the kernel is older than 6.17 and
`mctp-loopback-tests` must pass, under KVM and with the sanitizers. The
kernels are cached, keyed on the fragment and the build script.

The send paths of both transports, direct and through paths of Tunnel
Management Command (5300h) and Fabric Crawl Out (5701h) hops of up to
`CXLMI_TUNNEL_MAX_HOPS`, are covered by `tests/tunnel-tests.c`,
which `meson test` runs and which needs no device, kernel support or
privileges. Its `tests/fake-transport.c` defines `open()`, `close()`,
`ioctl()`, `socket()` and `sendto()` in the test executable, so the library's
calls reach a fake component: `/dev/cxl/<name>` and its ioctls
behave as the kernel's mailbox ioctl does, and an `AF_MCTP` socket is one end
of a local socket pair. It also defines `opendir()` and `stat()`, so that
`/dev/cxl` can be a directory the test fills, for `cxlmi_scan()` and a
rescan, and gives `/sys/bus/cxl/devices/<name>/payload_max` the text a
test sets, or an open that fails. The component answers 5300h and 5701h by answering
the message inside it, checks the Command Size and reserved fields of each
hop, and records the command, Target Type and target it was sent, and the
MCTP message type of each request sent over MCTP. A test sets
how it replies: the return code of the tunnelled command or of any hop, a
wrong tag, Response Length or Message Payload Length at any depth, bits
set in the Message Category byte, the BO bit and Vendor Specific Extended
Status of the reply at any depth, bytes
after a hop's Response Message, a short
reply, a reply longer than the command expects (CXL r4.0 Section 8.2.10), a reply held back until the next command, replies to
other requests that keep coming, the payload of the reply, or a failing ioctl
or send. In GAE mode it also answers the proxy commands (5809h-580Bh) as a
GAE: it reads the request of a `CXLMI_TUNNEL_HOP_GAE_PROXY` command from the
proxy buffer, at its bus address less `FAKE_GAE_BUS_OFFSET`, answers it, and
writes the response there when Get Proxy Thread Status first reports the
thread done; a test sets how long the thread
stays in progress, the return code of each proxy command, and what is wrong
with the response written. A case that runs
over both transports must give the same result on each.

`tests/ioctl-tests.c`, against the same fake, covers which way an ioctl
endpoint sends each command: the `CXL_MEM_QUERY_COMMANDS` lists of Linux
6.1, 6.4 and 7.4, with and without raw commands, IDs the library does not
know, the named or raw command each opcode goes as (every opcode that has
a named command, against a table of the test's own), the sizes it is sent
with, and the kernel's errors, each from a single ioctl. It also checks
that a list reply that holds fewer entries than its count says fails with
`-EPROTO` over the ioctl, by a named command and a raw one, and that a
reply shorter than the command's minimum does too, while the shorter
replies of a CXL 2.0 device are taken.

## Usage

### Basic Test Pattern

```c
#include <assert.h>
#include <ccan/endian/endian.h>
#include <libcxlmi.h>
#include <cxlmi/mock.h>

void test_identify(void)
{
    struct cxlmi_ctx *ctx;
    struct cxlmi_endpoint *ep;
    struct cxlmi_cmd_identify_rsp wire_rsp = {0};
    struct cxlmi_cmd_identify_rsp result;
    int rc;

    /* Create context and mock endpoint */
    ctx = cxlmi_new_ctx(stderr, LOG_ERR);
    ep = cxlmi_open_mock(ctx);

    /* Configure the response the mock should return */
    wire_rsp.vendor_id = cpu_to_le16(0x1234);
    wire_rsp.device_id = cpu_to_le16(0x5678);
    cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_SUCCESS,
                            &wire_rsp, sizeof(wire_rsp));

    /* Call the library function under test */
    rc = cxlmi_cmd_identify(ep, NULL, &result);

    /* Verify results */
    assert(rc == CXLMI_RET_SUCCESS);
    assert(result.vendor_id == 0x1234);
    assert(result.device_id == 0x5678);

    /* Cleanup */
    cxlmi_close(ep);
    cxlmi_free_ctx(ctx);
}
```

### Testing Request Encoding

To verify that a request is encoded correctly on the wire:

```c
void test_request_encoding(void)
{
    struct cxlmi_cmd_set_timestamp_req req = {0};
    uint8_t cmd_set, cmd;
    uint8_t payload[64];
    size_t payload_size = sizeof(payload);

    /* ... setup mock endpoint ... */

    req.timestamp = 0x0102030405060708ULL;

    cxlmi_mock_set_response(ep, 0x03, 0x01, CXLMI_RET_SUCCESS, NULL, 0);
    cxlmi_cmd_set_timestamp(ep, NULL, &req);

    /* Retrieve and verify the raw command payload */
    cxlmi_mock_get_last_command(ep, &cmd_set, &cmd, payload, &payload_size);

    assert(cmd_set == 0x03);  /* TIMESTAMP command set */
    assert(cmd == 0x01);      /* SET_TIMESTAMP opcode */

    /* Verify little-endian encoding */
    assert(payload[0] == 0x08);  /* LSB */
    assert(payload[7] == 0x01);  /* MSB */
}
```

### Testing Error Handling

```c
void test_error_handling(void)
{
    struct cxlmi_cmd_identify_rsp id;
    int rc;

    /* ... setup mock endpoint ... */

    /* Configure mock to return an error */
    cxlmi_mock_set_response(ep, 0x00, 0x01, CXLMI_RET_INPUT, NULL, 0);

    rc = cxlmi_cmd_identify(ep, NULL, &id);

    assert(rc == CXLMI_RET_INPUT);
}
```

## Test Categories

The test suite (`tests/mock-tests.c`) covers several categories:

| Category | Description |
|----------|-------------|
| Mock Infrastructure | Tests for the mock transport itself |
| Mock Wire Format | The mock's strict mode: a response sent as a transport would |
| Mock Handler | Responses computed by a handler from the request |
| Event Notifications | The notification API on a mock endpoint |
| Return Codes | Names of the CXL return codes |
| Event Record, Log and Feature UUIDs | The UUID constants against the spec's values |
| Generic Component Commands (Info/Status) | Identify, background operation status, response message limit |
| Events Commands | Get/clear event records |
| Firmware Update Commands | Get FW info, transfer, activate |
| Timestamp Commands | Get/set timestamp |
| Logs Commands | Get log, supported logs, CEL |
| Features Commands | Get/set features |
| Maintenance Commands | Perform maintenance |
| PBR Component Commands | Identify PBR component, claim ownership, read CDAT |
| Memory Device Commands | Identify, partition info, LSA |
| Health Info/Alerts Commands | Health info, alert config |
| Media and Poison Commands | Poison list, inject/clear poison |
| Sanitize Commands | Sanitize, secure erase, media operations |
| Security Commands | Security state, passphrase, freeze, security send |
| SLD QoS Commands | SLD QoS control and status |
| DCD Config Commands | Dynamic capacity configuration |
| GFD Component Management Commands | GFD identify, QoS, dynamic capacity and tag commands |
| FM-API Physical Switch Commands | Identify switch, port state/control, domain validation |
| FM-API Virtual Switch Commands | Bind/unbind vPPB, generate AER event |
| FM-API MLD Port Commands | Send LD CXL.io config and memory requests |
| FM-API MLD Components Commands | LD info and allocations, QoS |
| FM-API Multi-Headed Commands | Multi-headed info, head info |
| FM-API DCD Management Commands | DCD info, region config, extents, tags |
| FM-API PBR Switch Commands | PBR switch identify, routing tables, LDST/IDT |
| FM-API GAE Commands | Global Access Endpoint and GAE management commands |
| Error Code Handling | All CXL return codes |
| Error Sequence Handling | Retry and busy sequences, partial responses |
| Edge Cases - Variable-Length Responses | Empty and multi-entry responses |
| Edge Cases - Boundary Values | Maximum, zero and overflow field values |
| Request Payload Verification | Wire format encoding |
| Response Payload Verification | Wire format decoding |
| Endianness Verification | Multi-byte field byte order |
| Entry Counts | Replies that count more entries than they hold or than there is room for |

## Running Tests

Build and run the test suite:

```bash
meson setup build
meson compile -C build
./build/tests/mock-tests
```

Example output:

```
Mock Infrastructure:
  test_mock_create_close                                       [PASS]
  test_mock_no_response_returns_unsupported                    [PASS]
  test_mock_stats_tracking                                     [PASS]
  ...

==========================================================
Results: 724 passed, 0 failed, 724 total
==========================================================
```

### Other Automated Checks

`meson test -C build` runs the mock tests and the tunnel tests (see
[No MCTP/Transport Layer Testing](#no-mctptransport-layer-testing)), plus
whatever else the build configuration enables. CI also runs the following, which can be run locally:

- **Installed headers and library**: `scripts/check-install.sh build` installs
  the build into a temporary directory and checks that each installed header
  compiles on its own as C and C++, that a program links through
  `pkg-config libcxlmi` and runs, and that an application's own `log.h` does
  not clash with the library's.
- **Use as a meson subproject**: `scripts/check-subproject.sh` creates a
  small parent project, in C and C++ with `warning_level=3` and `werror`, that
  gets libcxlmi through `dependency('libcxlmi')` and a wrap file, and builds
  and runs it.
- **Each commit**: `scripts/check-each-commit.sh origin/main HEAD` builds
  each commit of the range, oldest first, with `-Dlibdbus=enabled --werror`
  (or the meson options given after `--`), and runs `meson test` on it, so
  that a commit which only builds or passes with a later one is caught. It
  checks the commits out in a clone of its own, so uncommitted changes are
  not built. CI runs it on the commits of each pull request and of each
  push to main.
- **Python bindings**: with `-Dpython=enabled`, `meson test` also runs
  `tests/python/test_cxlmi.py` as the `python-bindings` test, and
  `tests/python/test_parity.py`, which checks the module against the C API
  of the headers, as `python-parity`. See
  [Python.md](Python.md#testing).
- **Socket tests in a VM**: `scripts/build-test-kernel.sh` builds Linux 7.3
  and 6.16, and `scripts/qemu-socket-tests.sh` runs `mctp-notify-tests` and
  `mctp-loopback-tests` as root in a guest on each, with the sanitizers. See
  [No MCTP/Transport Layer Testing](#no-mctptransport-layer-testing).
- **32-bit and cross builds**: the mock and tunnel tests are built and run
  for i686 (`scripts/cross/i686-multilib.txt`), and for armhf and riscv64
  under qemu-user (`scripts/cross/arm-linux-gnueabihf.txt` with
  `scripts/cross/qemu-arm.txt`, `scripts/cross/riscv64-linux-gnu.txt` with
  `scripts/cross/qemu-riscv64.txt`). See the cross-compiling section of the
  [README](../README.md).
- **musl**: the library and the tests are built with `musl-gcc`, without
  D-Bus, and the tests run.
- **Release**: a tag `v<version>` runs the
  [Release](../.github/workflows/release.yml) workflow, which checks the tag
  against the version of `meson.build`, builds and tests the tarball that
  `meson dist` makes from what is in git, and creates the release from it
  with that version's section of the [release notes](Release-Notes.md).
- **Sanitizers**: `meson test`, and `mctp-loopback-tests` as root, on a
  build with `-Db_sanitize=address`, and on one with
  `-Db_sanitize=undefined`, each with clang and with gcc. A report fails
  the test.
- **Valgrind**: the mock, tunnel and MCTP scan tests, and each fuzz target's
  seeds and regression inputs (`fuzz-<target>-replay`, see
  [Fuzzing](#fuzzing)), run under Valgrind, from a gcc build.

## Fuzzing

`tests/fuzz` has three libFuzzer targets, which feed the library replies a
component could send, valid or not, and check with AddressSanitizer and
UndefinedBehaviorSanitizer that it neither reads nor writes past what it
has, nor fills in more of a caller's buffer than the command's documentation
says the caller must make room for:

- `fuzz-cmd`: each command that reads a response, over a mock endpoint whose
  `cxlmi_mock_set_handler()` handler answers from the input, so the reply
  goes through the MCTP transport's checks first. Every reply of a command
  that sends several comes from the input in turn.
- `fuzz-tunnel`: the same commands, sent through a path of 0 to
  `CXLMI_TUNNEL_MAX_HOPS` Tunnel Management Command (5300h) and Fabric Crawl
  Out (5701h) hops over the mailbox ioctl, whose reply, made from the input,
  the library unwraps. As `tests/fake-transport.c` does, the executable
  defines `open()`, `close()` and `ioctl()` for `/dev/cxl/fuzz0`, and checks
  that each hop's request is well formed. Built with `linux/cxl_mem.h` only.
- `fuzz-notify`: Event Notifications (0106h) and other requests sent to a
  mock endpoint with `cxlmi_mock_inject_request()`, for
  `cxlmi_notify_process()` to read, enable and disable among them; the
  notification callback reads all of what it is given, and can send Get
  Event Records from it.

Each input picks a command of `tests/fuzz/fuzz-cmds.c`'s table by opcode, its
input payload, and the replies, each a control byte (reply, malformed reply
or no reply, a return code, a payload length in or out of the command's
range), a return code, a length and the payload. The table gives each
command's output buffer exactly the room `libcxlmi.h` asks for, so a parser
that writes one byte too many is caught. Every result is 0, a 16-bit CXL
return code or a negative errno from -1 to -4095, or the target aborts; and
`fuzz-tunnel`, whose ioctl never fails with EPERM, aborts on `-EPERM` (-1),
which only a failure that did not come from errno could give.

The library itself is built with `-fsanitize=fuzzer-no-link` for libFuzzer
to see its branches, so the targets need their own build, with clang and a
sanitizer:

```bash
CC=clang meson setup build-fuzz -Dfuzz=enabled \
    -Db_sanitize=address,undefined -Db_lundef=false -Ddefault_library=static
meson compile -C build-fuzz
./build-fuzz/tests/fuzz/fuzz-cmd -max_total_time=60 corpus/
```

`scripts/fuzz.sh` does that, and runs each target for `--time` seconds
from its seeds, the regression inputs in `tests/fuzz/corpus/<target>` and a
corpus kept between runs (`--corpus`); an input that crashes, leaks or runs
out of time or memory fails it, and is left in `--out`. A run that found no
failure then minimizes the corpus (`-merge=1`), to the inputs that cover
what it covered, so that it does not grow with each run; libFuzzer cannot
merge paths with spaces, which are left as they are. The
[Fuzz](../.github/workflows/fuzz.yml) workflow runs it for 30 seconds a
target on each push and pull request, and for 20 minutes once a week,
whose corpus the next runs start from. GitHub drops a cache that no run has
used for 7 days, so a weekly run with no push since the last one may find
none, and start from the seeds again.

```
$ CC=clang-19 ./scripts/fuzz.sh --time 60
[*] Configuring build-fuzz
...
329 seeds of cmd in build-fuzz/fuzz-out/seeds/cmd
[*] Fuzzing cmd for 60 s
#330    INITED cov: 1527 ft: 1583 corp: 189/6097b exec/s: 0 rss: 47Mb
#4813136        DONE   cov: 1978 ft: 3343 corp: 538/12548b lim: 42333 exec/s: 78903 rss: 492Mb
[*] Corpus of cmd: 1331 inputs, 530 once minimized
...
[*] No failures: cmd tunnel notify
```

Without `-Dfuzz`, every build with tests has `fuzz-<target>-replay`, which
runs the target on its built-in seeds and on the files and directories it
is given, with no libFuzzer, so that any compiler, sanitizer or Valgrind
can check them; `meson test` runs it on the seeds and the regression
inputs, as `fuzz-<target>-corpus`. `fuzz-seeds <target> <dir>` writes the
seeds out for libFuzzer.

An input that found a bug goes in `tests/fuzz/corpus/<target>/`, named after
the bug, and the bug gets a mock test of its own in `tests/mock-tests.c`:

```bash
./build/tests/fuzz/fuzz-cmd-replay --no-seeds crash-1234   # reproduce
cp crash-1234 tests/fuzz/corpus/cmd/get-head-info-count
```

## Code Coverage

The project supports code coverage reporting using gcov/lcov. This helps identify
untested code paths and measure test effectiveness.

### Prerequisites

Install the coverage tools:

```bash
# Debian/Ubuntu
apt install lcov

# Fedora/RHEL
dnf install lcov

# Or use gcovr instead
pip install gcovr
```

### Generating Coverage Reports

1. **Configure a coverage build:**

```bash
meson setup build-coverage -Db_coverage=true
```

2. **Build and run tests:**

```bash
meson compile -C build-coverage
meson test -C build-coverage
```

3. **Generate reports:**

```bash
# HTML report (recommended for detailed analysis)
ninja -C build-coverage coverage-html
# Opens: build-coverage/meson-logs/coveragereport/index.html

# Text summary
ninja -C build-coverage coverage-text

# XML report (for CI integration)
ninja -C build-coverage coverage-xml

# Sonarqube format
ninja -C build-coverage coverage-sonarqube
```

### Understanding Coverage Output

The coverage report shows three metrics:

- **Line coverage**: Percentage of executable lines that were run
- **Function coverage**: Percentage of functions that were called
- **Branch coverage**: Percentage of conditional branches taken

Example output:
```
Summary coverage rate:
  lines......: 77.9% (7681 of 9863 lines)
  functions..: 82.2% (416 of 506 functions)
  branches...: 47.9% (2138 of 4459 branches)
```

### HTML Report Navigation

The HTML report provides:

- **Directory view**: Coverage breakdown by directory
- **File view**: Line-by-line coverage highlighting
  - Green: Executed lines
  - Red: Unexecuted lines
  - Yellow: Partially covered branches
- **Summary statistics**: Overall and per-file metrics

### CI Integration

For continuous integration, use the text or XML output:

```bash
# Get a quick pass/fail based on coverage threshold
ninja -C build-coverage coverage-text 2>&1 | grep "lines"

# Generate Cobertura XML for CI tools (Jenkins, GitLab, etc.)
ninja -C build-coverage coverage-xml
# Output: build-coverage/meson-logs/coverage.xml
```

### Improving Coverage

When coverage reports show gaps:

1. **Identify uncovered functions**: Look for red functions in the HTML report
2. **Add targeted tests**: Create tests that exercise the uncovered paths
3. **Consider error paths**: Many gaps are in error handling code
4. **Check branch coverage**: Ensure both true/false paths are tested

Example of adding a test for an uncovered error path:

```c
static int test_error_resource_exhausted(void)
{
    struct cxlmi_cmd_identify_rsp id;
    int rc;

    ASSERT_EQ(setup(), 0, "setup failed");
    cxlmi_mock_set_response(test_ep, 0x00, 0x01,
                            CXLMI_RET_RESOURCEEXHAUSTED, NULL, 0);
    rc = cxlmi_cmd_identify(test_ep, NULL, &id);
    teardown();

    ASSERT_EQ(rc, CXLMI_RET_RESOURCEEXHAUSTED, "wrong error code");
    return 0;
}
```

## ABI Check

The ABI job in CI compares the library's ABI before and after a push or
pull request with `abidiff`, and fails if it changed: a function removed
or changed, or a structure it uses changed in size or layout. Only what
the installed headers declare counts, the mock API of `<cxlmi/mock.h>`
included, not internal functions, and functions that were only added are
not a change.
Until the first version is released, there is no ABI to keep yet: the job
reports a change but does not fail on it. Once a release is tagged
(`v1.0.0` and so on), an intended change must say why in a line starting
`ABI-Change:` in the commit message, e.g.:

```
ABI-Change: the 5302h request grows a byte, to match CXL r4.0 Table 7-43
```

To run the same check before pushing, build both trees in a `build/`
directory each and give the commits that made the change:

```bash
scripts/check-abi.sh ../libcxlmi-base . origin/main..HEAD
```

The Lint workflow also checks the installed headers:

- every function they declare is defined with `CXLMI_EXPORT`, so none is
  dropped from the library when it is built with hidden visibility, and
  every function marked `CXLMI_EXPORT` is declared by one of them, so
  nothing is exported that no user can see and `check-abi.sh` does not
  compare; and `src/libcxlmi.map`, the version script, lists each of those
  functions once and nothing else, as a function it does not list is not
  exported;
- every macro, struct, union, enum, enumerator, typedef and function they
  define or declare starts with `cxlmi_`, `CXLMI_`, `DEFINE_CXLMI_` or
  (include guards) `LIBCXLMI_`, and none is a reserved identifier, so they
  don't collide with an application's own names;
- the library's functions that return `int` return 0, a CXL return code or a
  negative errno: none in `src/cxlmi/` returns or assigns `-1` (also as a
  choice of `?:`), which is `-EPERM`, but where it is not an error (a closed
  file descriptor), sets or reads `errno` to report an error, but the
  functions that return a pointer, returns or assigns an errno name without
  its minus (`ENOENT` for `-ENOENT`), or logs `%m`; and no kernel-doc of a
  function that returns `int` says it returns `-1` or sets `errno`. `meson
  test` runs it too, as `errno-convention`.

```bash
scripts/check-exports.py
scripts/check-header-names.py
scripts/check-errno.py
```

The library is built with hidden visibility, and linked with the version
script `src/libcxlmi.map`, so it exports only what `CXLMI_EXPORT` marks and
the version script lists, each function with the version that first had it
(`cxlmi_close@@LIBCXLMI_1.0`). Until `LIBCXLMI_1.0` is released a new
function goes in it; after that, in a new version that inherits the last.
Its SONAME is `libcxlmi.so.1` (`libcxlmi_soversion` in `src/meson.build`),
which only a release that breaks that ABI changes.
The `exported-symbols` test, part of `meson test` on a shared build that is
not instrumented for coverage or a sanitizer, fails if the library exports
any symbol that does not start with `cxlmi_`, that starts with `cxlmi__`,
or that has no `LIBCXLMI_` version.

Hidden visibility does nothing for the static archive: what the library's
files share, and ccan's functions, are global in it, and a program that
links it gets them. They are named with the prefix `cxlmi__`
(`src/cxlmi/private.h`, and `config.h` for ccan's), so that they do not
collide with the program's own names. The `archive-symbols` test, part of
`meson test` on a static build (`-Ddefault_library=static` or `both`) that
is not instrumented, fails if the archive defines a global symbol that does
not start with `cxlmi_`. CI runs it in the `Options (both, x86-64)` job of
the Build workflow, which builds with `-Ddefault_library=both`.

```bash
meson test -C build exported-symbols    # a shared build
meson test -C build archive-symbols     # a static build
scripts/check-symbols.py build/src/libcxlmi.a
```

## Doc Checks

CI checks the docs against the code:

- The C examples in `README.md`, this file, `docs/Notifications.md`,
  `docs/Tunneling.md` and `docs/Vendor-Specific-Commands.md` are compiled
  against the library's headers. The examples may leave things to the
  reader, such as a buffer to fill in, but every libcxlmi function,
  structure, field, macro and constant they use must exist and be used with
  the right arguments.
- Each payload structure, prototype and `DEFINE_CXLMI_TUNNEL_*()` macro in
  the command references must match the headers, token for token, ignoring
  comments, whitespace and `__attribute__((packed))`. Each command function
  must have a section.
- The Python examples in `docs/Python.md` are checked against the generated
  bindings without being run: every name must exist, struct fields must be
  real, and library functions must get the right number of arguments, none by
  keyword.
- The links between the docs must resolve.

To run them, with clang and a configured build directory, and for the Python
check, a build with `-Dpython=enabled`:

```bash
scripts/check-doc-examples.py --build build
scripts/check-doc-references.py
scripts/check-doc-python.py --build build
scripts/check-doc-links.py
```

## Adding New Tests

When adding support for a new command, add corresponding tests:

1. **Basic functionality test** - Configure a valid response and verify the
   library returns correct values

2. **Request encoding test** - Verify multi-byte fields are encoded as
   little-endian on the wire

3. **Response decoding test** - Provide a little-endian wire response and
   verify fields are converted to host byte order

4. **Error handling test** - Verify the command handles error return codes

See existing tests in `tests/mock-tests.c` for examples.
