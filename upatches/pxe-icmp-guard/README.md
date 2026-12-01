# pxe-icmp-guard

A BPF TCX ingress and egress upatch providing a compensating network
shield for **CVE-2026-97631** (TianoCore EDK II `NetworkPkg/UefiPxeBcDxe`
504-byte `Mode.IcmpError` buffer overflow during UEFI PXE boot).

## Deployment scope

CVE-2026-97631 executes in the UEFI DXE phase before Secure Boot, TPM OS
measurements, or the Linux kernel load. No OS-level upatch can protect a
bare-metal host during its own PXE boot.

Deploy `pxe-icmp-guard` on Linux hosts that sit on the network path of
vulnerable UEFI/OVMF firmware:

- **KVM/QEMU hypervisors** running OVMF guests (`tcx/egress` filters
  frames before they reach guest `tap`/`veth`/bridge ports).
- **Linux provisioning routers, gateways, and SmartNICs/DPUs** in front
  of PXE-booting servers (`tcx/ingress` and `tcx/egress`).
- **Adjacent L2 Linux hosts** sharing a provisioning segment to prevent
  a compromised neighbor from emitting exploit ICMP error frames.

For permanent remediation on bare metal, update UEFI/OVMF firmware past
EDK II PR #13302 or disable PXE network boot in firmware setup.

## Filter policy

Both `SEC("tcx/ingress")` and `SEC("tcx/egress")` attach across all
device classes and chain via `TCX_NEXT` (or drop with `TCX_DROP` when
`shirudo_observe_mode == 0`):

- Walks up to two 802.1Q / 802.1ad VLAN tags; drops frames stacked with
  three or more VLAN tags (`PXE_HIT_VLAN_DEPTH`).
- **IPv4 ICMP (`protocol == 1`):**
  - Drops fragmented ICMPv4 frames (`MF` or non-zero fragment offset,
    `PXE_HIT_IPV4_FRAG`), which can reassemble past 504 bytes or trigger
    EDK II's cumulative-length copy bug.
  - Drops ICMPv4 error types `3` (Destination Unreachable), `4` (Source
    Quench), `5` (Redirect), `11` (Time Exceeded), and `12` (Parameter
    Problem) whose ICMP payload exceeds 504 bytes (`PXE_HIT_IPV4_ICMP_ERR`).
- **IPv6 ICMPv6 (`nexthdr == 58`):**
  - Walks up to six IPv6 extension headers (`Hop-by-Hop`, `Routing`,
    `Destination Options`, `AH`); drops frames exceeding six chained
    extension headers (`PXE_HIT_IPV6_EXT_DEPTH`).
  - Drops IPv6 Fragment headers (`nexthdr == 44`) carrying ICMPv6 or
    nested extension headers (`PXE_HIT_IPV6_FRAG`).
  - Drops ICMPv6 error messages (RFC 4443 types `0..127`) whose ICMPv6
    payload exceeds 504 bytes (`PXE_HIT_IPV6_ICMP_ERR`).
- Fails closed (`PXE_HIT_TRUNCATED_HDR`) if an oversized ICMP/ICMPv6
  frame cannot have its type byte pulled within the first 128 bytes.
- Leaves DHCP, TFTP, HTTP/HTTPS boot, ARP/NDP, ICMPv4 Echo (types
  `0`/`8`), ICMPv6 Echo/NDP (types `128..255`), and standard `<= 504`
  byte ICMP errors untouched.

## Preemption model and concurrency

Written for preemptible RCU (`PREEMPT_DYNAMIC`, `PREEMPT_RT`, and
`PREEMPT_LAZY`). All packet state stays on the stack; per-CPU telemetry
counters update via `__sync_fetch_and_add()`.

## Telemetry maps and observe mode

- `shirudo_observe_mode` (`.rodata`): set to `1` via `shirudo build
  --observe` to count matches without dropping packets.
- `activity` (`BPF_MAP_TYPE_PERCPU_ARRAY`, 1 entry): ICMPv4/ICMPv6 frames
  evaluated.
- `hits` (`BPF_MAP_TYPE_PERCPU_ARRAY`, 1 entry): total frames matched.
- `hits_by_kind` (`BPF_MAP_TYPE_PERCPU_ARRAY`, 8 entries): per-verdict
  counters indexed by `enum pxe_icmp_verdict`.

## Building

```sh
shirudo bpm build upatches/pxe-icmp-guard --version 1.0.0 \
	--keys-dir <keys>
```

To build an observe-only single upatch:

```sh
shirudo build upatches/pxe-icmp-guard/pxe-icmp-guard.bpf.c \
	--observe --keys-dir <keys> -o pxe-icmp-guard-observe.upatch
```
