# ddcdrv.sys VTL1 RW poc - Shitty notes + files + some trash

## 1. Overview

This poc uses `ddcdrv.sys` primitives to read from and write to Windows VTL1 (Secure Kernel) physical memory using DMA from the NIC.
It relies only on the host's standard IPv4/ARP/ICMP behavior (leveraging the fact that we are testing on an virtualized environment).
Also, this is NOT an generic HVCI/VBS bypass. It requires specific devices attached to the VM, as seen bellow.

The poc was validated on a Windows 11 Enterprise LTSC 2024 VM (build 26100.9457) on QEMU, with:

- VBS/VTL1 enabled and running (`VirtualizationBasedSecurityStatus = 2`)
- HVCI active (`SecurityServicesRunning = {1,2}`)
- Secure Boot disabled (I'll try later with SB on)
- `ddcdrv.sys` loaded as kernel service named `ddcdrv` (just in case xD)
- a virtio-net PCI device at `00:04.0` with legacy I/O BAR at port `0x61a0`
- guest IP `172.30.0.2/24` (auto-detected from the VirtIO adapter configuration)
- host bridge/gateway IP `172.30.0.1` (auto-detected from the adapter's default gateway)

## 2. Observed result

Both VTL1 read and write succeeded (yayyyy!):

```text
[*] image_pa=0x18cf000 cave_rva=0xf0260 cave_pa=0x19bf260 marker='VTL1-WRITE-OK!'
[*] allocating 512MB and scanning low RAM...
[*] found 22439 of 131072 allocated pages in low RAM
[+] RX queue pages: PA 0x198000/0x199000/0x19a000 VA ...
[+] TX queue pages: PA 0x19b000/0x19c000/0x19d000 VA ...
[+] buffer page: PA 0x100000 VA ...
[*] virtio-net 00:04.0 BAR0=000061a1 base=000061a0
[*] auto-detected adapter ifIndex=8: guest IP 172.30.0.2, gateway 172.30.0.1
[*] adapter MAC 02:b4:96:37:79:ab
[*] disabling virtio-net driver...
[*] after reset status=0x00
[*] host features=0x79bfffe7
[*] status after features=0x0b
[*] queue sizes: rx=256 tx=256
[*] using queue size 256, used_off=0x2000
[*] final status=0x0f
[*] guest MAC 02:b4:96:37:79:ab
[+] ARP reply: host MAC 02:14:90:a4:cc:4c
[+] VTL1 read image_pa 16 bytes:
    0000: 4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00
[+] VTL1 READ PASS (MZ header)
[+] VTL1 read cave_pa 16 bytes:
    0000: cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc
[*] cave before write is all 0xCC
[*] arming RX at VTL1 cave PA 0x19bf260 and sending ICMP echo request...
[+] ICMP echo reply DMA-written to VTL1 target (frame len=66)
[+] VTL1 readback at cave+52 (14 bytes):
    0000: 56 54 4c 31 2d 57 52 49 54 45 2d 4f 4b 21
[+] VTL1 WRITE PASS (payload landed at cave+52)
[*] RESULT: VTL1 read=PASS write=PASS
[*] re-enabling virtio-net driver...
```

Host-side physical-memory inspection (using QEMU) at PA `0x19bf260` confirmed the write in VTL1 memory:

```text
00000000019bf260: 00 00 00 00 00 00 00 00 00 00 02 b4 96 37 79 ab
00000000019bf270: 02 14 90 a4 cc 4c 08 00 45 00 00 2a 76 65 00 00
00000000019bf280: 40 01 ac 2e ac 1e 00 01 ac 1e 00 02 00 00 ce e0
00000000019bf290: 42 42 00 01 56 54 4c 31 2d 57 52 49 54 45 2d 4f
00000000019bf2a0: 4b 21 cc cc cc cc cc cc cc cc cc cc cc cc cc cc
```

This is an ICMP Echo Reply frame: IPv4 protocol `0x01`, ICMP type `0x00`, code `0x00`, checksum `0xcee0`, identifier `0x4242`, sequence `0x0001`, followed by the marker payload `VTL1-WRITE-OK!` at offset 52 (`0x19bf294`).

## 3. Why the direct physical mapping does NOT work

`ddcdrv.sys` exposes `IOCTL 0x222030`, which maps a user-selected physical address through `\Device\PhysicalMemory` into the calling process. The first experiment mapped the VTL1 `securekernel.exe` page at physical address `0x18cf000`:

```text
mapped PA 0x18cf000 size 0x1000 -> base 000001FF3CA9F000 (view_size=0x1000, bytes=8)
VTL1 image read FAILED with access violation
```

The mapping operation itself succeeds, but any VTL0 CPU load from the returned user virtual address raises an access violation. The hypervisor's second-level address translation (SLAT/EPT) marks the page as VTL1-owned and denies VTL0 CPU access, regardless of the VTL0 process page tables.

The poc therefore uses the driver's other primitives to reach VTL1 memory through a DMA-capable device, which is not subject to the VTL0 CPU page-table permissions (at least in this case, as we are using an VM. DMA remapping mechanisms such as IOMMU, together with Kernel DMA Protection and device-specific DMA restrictions, may prevent or constrain this access. This poc only demonstrates the behavior observed in the QEMU environment).

## 4. Mechanism in detail

### 4.1 Physical-page discovery via `0x222030`

The poc needs physical memory access for the virtio-net descriptor tables and rings. That's why we use the vulnerable driver.
The virtio legacy queue-frame-number register only accepts a 32-bit page frame number, so the queue pages must live below 4 GB.

Discovery is done by:

1. Allocating 512 MB with `VirtualAlloc`.
2. Filling every 4 KB page with an 8-byte magic value (`DDCVNET!`) and the page index.
3. Using `0x222030` IOCTL to map low physical RAM (`0x100000`–`0x80000000`) in 16 MB chunks.
4. Scanning each mapped page for the magic value, skipping inaccessible VTL1 pages via a vectored exception handler.
5. Recording the `(physical address, virtual page index)` pairs, sorting them by physical address, and (trying) to find:
   - a 3-page physically contiguous run for the receive virtqueue;
   - a second 3-page physically contiguous run for the transmit virtqueue;
   - a separate scratch page for packet headers, payload data, and the receive buffer.

Because the physical pages are located by marker, their virtual addresses in the poc's 512 MB allocation are also known, even if the virtual page indices are not contiguous.

### 4.2 Virtio-net legacy queue setup

The poc finds the virtio-net PCI device (`VEN_1AF4&DEV_1000`) and obtains its legacy I/O BAR address from PCI configuration space. It then:

1. Disables the inbox Windows virtio-net driver with SetupAPI so the driver does not reset or reconfigure the device while the poc uses it.
2. Sets the PCI command register bits for I/O space and bus mastering.
3. Forces the device to D0 via the PCI power-management capability.
4. Clears the MSI-X enable bit so the legacy device-configuration area starts at offset `0x14`.
5. Resets the virtio device by writing status `0`.
6. Reads the host feature word, writes guest features `0`, and sets `ACKNOWLEDGE | DRIVER | FEATURES_OK`.
7. Reads the queue size for queues 0 and 1; the device reports 256.
8. Writes the physical page-frame numbers of the RX and TX queue runs into the queue-address register.
9. Sets `DRIVER_OK`.

The virtqueue layout for a queue size of 256 is:

```text
page 0 (+0x0000): descriptor table (256 * 16 = 4096 bytes)
page 1 (+0x1000): available ring (flags, idx, 256 entries)
page 2 (+0x2000): used ring (flags, idx, 256 * {id, len})
```

The poc initializes all three pages to zero before use.

### 4.3 Guest IP and gateway discovery

Before disabling the Windows virtio-net driver, the poc calls `GetAdaptersAddresses` to enumerate IPv4 adapters. It selects the adapter whose description or friendly name contains `VirtIO` and that has both an IPv4 unicast address and an IPv4 default gateway. The adapter's assigned IPv4 address is used as the guest source IP, the default gateway is used as the destination IP, and the adapter's physical address is recorded as the guest MAC address.

If no matching adapter is found, the poc prints a warning and falls back to the built-in defaults used on the test environment (`172.30.0.2` / `172.30.0.1`). 
The guest IP and gateway IP can also be overridden explicitly on the command line.

### 4.4 ARP resolution

The poc builds an ARP request using the discovered guest IP and gateway IP:

- destination Ethernet address: `ff:ff:ff:ff:ff:ff`
- source Ethernet address: the guest virtio-net MAC
- sender protocol address: the detected guest IP
- target protocol address: the detected gateway IP

It arms one receive descriptor pointing at the scratch receive buffer, submits the ARP request through the transmit queue, and polls the used ring for the reply. It loops over up to ten incoming frames, ignoring unrelated traffic, until it sees an ARP reply (`ethertype 0x0806`, operation 2) and extracts the sender MAC address.

This step also teaches the host's neighbor cache the guest's MAC address, so the host can send ICMP replies directly back to the guest.

### 4.5 VTL1 read: ICMP Protocol Unreachable reflection

The read path does not need a custom service. It uses the host's standard ICMP error generation:

1. Build a 44-byte header in the scratch page: `virtio_net_hdr` (10 bytes), Ethernet (14 bytes), IPv4 (20 bytes) with protocol number `253` and destination set to the detected gateway IP.
2. Send a virtio-net transmit descriptor chain:
   - descriptor 0 points at the 44-byte header in VTL0 memory;
   - descriptor 1 points at the VTL1 target physical address with length 8.
3. The device reads 8 bytes from VTL1 as the IPv4 payload and transmits the packet.
4. The host kernel has no handler for protocol 253 and responds with ICMP Destination Unreachable / Protocol Unreachable (ICMP type 3, code 2).
5. By RFC 792, the ICMP error contains the original IPv4 header plus the first 8 bytes of the original IP payload — the VTL1 bytes.
6. The poc's receive descriptor points at a VTL0 receive buffer, so the ICMP error is DMA-written into normal memory.
7. The poc parses the outer Ethernet/IPv4/ICMP headers, locates the nested original IPv4 header, and copies the 8 VTL1 bytes from the ICMP error payload.

The helper repeats this in 8-byte chunks to read arbitrary lengths. Because a host may rate-limit ICMP errors, we insert a short delay between chunks and retries on timeout.

### 4.6 VTL1 write: ICMP Echo Reply DMA

The write path uses the host's standard ICMP echo responder:

1. Build an ICMP Echo Request (type 8) to the detected gateway IP with a known marker payload and a correctly computed ICMP checksum.
2. Arm the virtio-net receive descriptor with its buffer address set to the VTL1 target physical address.
3. Send the complete Ethernet/IPv4/ICMP/payload frame through the transmit queue.
4. The host kernel replies with an ICMP Echo Reply (type 0) containing the same payload.
5. The virtio-net device DMA-writes the entire reply frame into VTL1 memory.
6. The payload lands at `target + 52` (10-byte virtio header + 14-byte Ethernet + 20-byte IPv4 + 8-byte ICMP).
7. The poc verifies the write by reading `target + 52` through the VTL1 read path and comparing the result with the original marker.

## 5. Requirements

### 5.1 System and driver

- x86-64 Windows 11 with VBS/VTL1 running.
- `ddcdrv.sys` installed as a kernel service and started:
  ```cmd
  sc create ddcdrv type= kernel start= demand binPath= C:\Windows\System32\drivers\ddcdrv.sys
  sc start ddcdrv
  sc query ddcdrv
  ```
- The exe must be executed as Administrator and be able to open `\\.\DDCHELPER`.

### 5.2 Network and device

- A virtio-net PCI device (`VEN_1AF4&DEV_1000`) with legacy I/O BAR and queue size 256.
- Guest virtio-net interface on the same L2 network as the host bridge/gateway. The poc auto-detects the assigned guest IP and default gateway from the virtio-net adapter's IPv4 configuration. 

### 5.3 Memory and per-boot values

- Enough free RAM for the poc's 512 MB allocation. The test VM had about 4 GB free.
- The physical base address of the loaded `securekernel.exe` image (`securekernel_image_pa`). Physical and virtual addresses vary between reboots.
- A safe VTL1 write target (`cave_rva`). The poc defaults to `0xf0260`, the 96-byte `0xCC` padding cave in `securekernel.exe` `.text`. The target must be at least `52 + payload_len` bytes long.

### 5.4 Build tools

The poc is built with MinGW-w64 on Linux:

```bash
x86_64-w64-mingw32-gcc -O2 -static \
  -o ddc_vtl1_virtio.exe ddc_vtl1_virtio.c \
  -lsetupapi -lcfgmgr32 -lole32 -luuid -liphlpapi -lws2_32
```

`iphlpapi` and `ws2_32` provide `GetAdaptersAddresses` and the IPv4 adapter structures used to discover the assigned guest IP and default gateway.

## 6. Files

| File | Description |
|---|---|
| `ddc_vtl1_virtio.c` | Self-contained poc source |
| `ddcdrv.sys` | Driver needed for the physmem RW |
| `ddcdrv.sys.i64` | .i64 IDA project |
| `README.md` | This measely detailed poc note |

## 7. Running

Make sure that the `ddcdrv.sys` driver is loaded before:

1. Copy `ddc_vtl1_virtio.exe` into the guest.
2. Run the exe as Administrator:
   ```cmd
   # Example values and path, please adapt
   C:\Windows\Temp\ddc_vtl1_virtio.exe 0x18cf000 0xf0260
   ```
   The guest IP and gateway IP are auto-detected from the virtio-net adapter. Optional command-line overrides are supported:
   ```cmd
   C:\Windows\Temp\ddc_vtl1_virtio.exe <image_pa> <cave_rva> <guest_ip> <gateway_ip>
   ```
3. Confirm that the output contains the auto-detected adapter information and ends with:
   ```text
   [*] auto-detected adapter ifIndex=8: guest IP 172.30.0.2, gateway 172.30.0.1
   [*] adapter MAC 02:b4:96:37:79:ab
   ...
   [*] RESULT: VTL1 read=PASS write=PASS
   ```

## 8. Cleanup

- The poc resets the virtio device and re-enables the Windows virtio-net driver on normal exit.
- If the process is terminated early, re-enable the device manually:
  ```powershell
  Get-PnpDevice -Class Net |
    Where-Object { $_.InstanceId -like '*VEN_1AF4&DEV_1000*' } |
    Enable-PnpDevice -Confirm:$false
  ```
## 9. Final notes

This material should only be used on research and test environments, preferably isolated.
Me, myself and I are NOT responsible for the things you do with it.