/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Wire-level Ethernet/IPv4/IPv6 ICMP error classifier for CVE-2026-97631
 * (EDK II UefiPxeBcDxe Mode.IcmpError 504-byte buffer overflow).
 */

#ifndef SHIRUDO_PXE_ICMP_GUARD_H
#define SHIRUDO_PXE_ICMP_GUARD_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

/* Size of EFI_PXE_BASE_CODE_ICMP_ERROR in EDK II UefiPxeBcDxe. */
#define PXE_ICMP_MAX_LEN	504U
#define PXE_PULL_LEN		128U
#define PXE_MAX_VLAN_TAGS	2U
#define PXE_MAX_IPV6_EXT	6U
#define PXE_MAX_HDR_SCAN	120U

#define PXE_ETH_HLEN		14U
#define PXE_VLAN_HLEN		4U
#define PXE_IPV4_MIN_HLEN	20U
#define PXE_IPV6_HLEN		40U
#define PXE_IPV6_FRAG_HLEN	8U

#define PXE_ETH_P_IP		0x0800U
#define PXE_ETH_P_IPV6		0x86DDU
#define PXE_ETH_P_8021Q		0x8100U
#define PXE_ETH_P_8021AD	0x88A8U

#define PXE_IPPROTO_ICMP	1U
#define PXE_IPPROTO_ICMPV6	58U

#define PXE_IPV4_MF		0x2000U
#define PXE_IPV4_FRAG_MASK	0x1FFFU

#define PXE_NEXTHDR_HOP		0U
#define PXE_NEXTHDR_ROUTING	43U
#define PXE_NEXTHDR_FRAGMENT	44U
#define PXE_NEXTHDR_AUTH	51U
#define PXE_NEXTHDR_DEST	60U

#define PXE_ICMP_DEST_UNREACH	3U
#define PXE_ICMP_SOURCE_QUENCH	4U
#define PXE_ICMP_REDIRECT	5U
#define PXE_ICMP_TIME_EXCEEDED	11U
#define PXE_ICMP_PARAMPROB	12U

enum pxe_icmp_verdict {
	PXE_ALLOW = 0,
	PXE_HIT_IPV4_ICMP_ERR = 1,
	PXE_HIT_IPV4_FRAG = 2,
	PXE_HIT_IPV6_ICMP_ERR = 3,
	PXE_HIT_IPV6_FRAG = 4,
	PXE_HIT_IPV6_EXT_DEPTH = 5,
	PXE_HIT_VLAN_DEPTH = 6,
	PXE_HIT_TRUNCATED_HDR = 7,
	PXE_HIT_KIND_MAX = 8,
};

static __always_inline __u16 pxe_read_be16(const __u8 *p)
{
	return ((__u16)p[0] << 8) | (__u16)p[1];
}

static __always_inline bool pxe_is_vlan_proto(__u16 proto)
{
	return proto == PXE_ETH_P_8021Q || proto == PXE_ETH_P_8021AD;
}

static __always_inline bool pxe_is_ipv4_icmp_error(__u8 type)
{
	return type == PXE_ICMP_DEST_UNREACH ||
	       type == PXE_ICMP_SOURCE_QUENCH ||
	       type == PXE_ICMP_REDIRECT ||
	       type == PXE_ICMP_TIME_EXCEEDED ||
	       type == PXE_ICMP_PARAMPROB;
}

static __always_inline bool pxe_is_ipv6_ext_hdr(__u8 nexthdr)
{
	return nexthdr == PXE_NEXTHDR_HOP ||
	       nexthdr == PXE_NEXTHDR_ROUTING ||
	       nexthdr == PXE_NEXTHDR_FRAGMENT ||
	       nexthdr == PXE_NEXTHDR_AUTH ||
	       nexthdr == PXE_NEXTHDR_DEST;
}

static __always_inline enum pxe_icmp_verdict
pxe_classify_ipv4(const __u8 *data, const __u8 *data_end, __u32 off,
		  __u32 pkt_len, bool *is_icmp)
{
	__u32 ip_hdr_len, l3_wire_len, eff_l3_len, icmp_len, icmp_off;
	__u16 ip_tot_len, frag_off;
	__u8 ver_ihl, ihl;

	if (off > PXE_ETH_HLEN + PXE_MAX_VLAN_TAGS * PXE_VLAN_HLEN ||
	    data + off + PXE_IPV4_MIN_HLEN > data_end)
		return PXE_ALLOW;

	ver_ihl = data[off];
	ihl = ver_ihl & 0x0FU;
	if ((ver_ihl >> 4) != 4U || ihl < 5U)
		return PXE_ALLOW;
	if (data[off + 9] != PXE_IPPROTO_ICMP)
		return PXE_ALLOW;

	*is_icmp = true;
	frag_off = pxe_read_be16(data + off + 6);
	if ((frag_off & (PXE_IPV4_MF | PXE_IPV4_FRAG_MASK)) != 0U)
		return PXE_HIT_IPV4_FRAG;

	ip_hdr_len = (__u32)ihl * 4U;
	ip_tot_len = pxe_read_be16(data + off + 2);
	l3_wire_len = pkt_len > off ? pkt_len - off : 0U;
	eff_l3_len = l3_wire_len;
	if (ip_tot_len > eff_l3_len)
		eff_l3_len = ip_tot_len;
	if (eff_l3_len < ip_hdr_len + 4U)
		return PXE_ALLOW;

	icmp_len = eff_l3_len - ip_hdr_len;
	if (icmp_len <= PXE_ICMP_MAX_LEN)
		return PXE_ALLOW;

	icmp_off = off + ip_hdr_len;
	if (icmp_off > PXE_MAX_HDR_SCAN || data + icmp_off + 1 > data_end)
		return PXE_HIT_TRUNCATED_HDR;
	if (pxe_is_ipv4_icmp_error(data[icmp_off]))
		return PXE_HIT_IPV4_ICMP_ERR;
	return PXE_ALLOW;
}

static __always_inline enum pxe_icmp_verdict
pxe_classify_ipv6(const __u8 *data, const __u8 *data_end, __u32 off,
		  __u32 pkt_len, bool *is_icmp)
{
	__u32 l3_wire_len, eff_payload, ext_bytes = 0, icmp6_len, i;
	__u16 payload_len;
	__u8 nexthdr;

	if (off > PXE_ETH_HLEN + PXE_MAX_VLAN_TAGS * PXE_VLAN_HLEN ||
	    data + off + PXE_IPV6_HLEN > data_end)
		return PXE_ALLOW;
	if ((data[off] >> 4) != 6U)
		return PXE_ALLOW;

	payload_len = pxe_read_be16(data + off + 4);
	nexthdr = data[off + 6];
	off += PXE_IPV6_HLEN;
	l3_wire_len = pkt_len > off ? pkt_len - off : 0U;
	eff_payload = l3_wire_len;
	if (payload_len > eff_payload)
		eff_payload = payload_len;

#ifdef __clang__
#pragma clang loop unroll(disable)
#endif
	for (i = 0; i < PXE_MAX_IPV6_EXT; i++) {
		__u32 ext_len;
		__u8 next;

		if (nexthdr == PXE_IPPROTO_ICMPV6)
			break;
		if (nexthdr == PXE_NEXTHDR_FRAGMENT) {
			__u8 inner;

			if (off > PXE_MAX_HDR_SCAN ||
			    data + off + PXE_IPV6_FRAG_HLEN > data_end)
				return eff_payload > PXE_ICMP_MAX_LEN ?
				       PXE_HIT_TRUNCATED_HDR : PXE_ALLOW;
			inner = data[off];
			if (inner == PXE_IPPROTO_ICMPV6 ||
			    pxe_is_ipv6_ext_hdr(inner)) {
				*is_icmp = true;
				return PXE_HIT_IPV6_FRAG;
			}
			return PXE_ALLOW;
		}
		if (nexthdr == PXE_NEXTHDR_HOP ||
		    nexthdr == PXE_NEXTHDR_ROUTING ||
		    nexthdr == PXE_NEXTHDR_DEST) {
			if (off > PXE_MAX_HDR_SCAN ||
			    data + off + 2 > data_end)
				return eff_payload > PXE_ICMP_MAX_LEN ?
				       PXE_HIT_TRUNCATED_HDR : PXE_ALLOW;
			next = data[off];
			ext_len = ((__u32)data[off + 1] + 1U) * 8U;
			off += ext_len;
			ext_bytes += ext_len;
			nexthdr = next;
			continue;
		}
		if (nexthdr == PXE_NEXTHDR_AUTH) {
			if (off > PXE_MAX_HDR_SCAN ||
			    data + off + 2 > data_end)
				return eff_payload > PXE_ICMP_MAX_LEN ?
				       PXE_HIT_TRUNCATED_HDR : PXE_ALLOW;
			next = data[off];
			ext_len = ((__u32)data[off + 1] + 2U) * 4U;
			off += ext_len;
			ext_bytes += ext_len;
			nexthdr = next;
			continue;
		}
		return PXE_ALLOW;
	}

	if (nexthdr != PXE_IPPROTO_ICMPV6) {
		*is_icmp = true;
		return PXE_HIT_IPV6_EXT_DEPTH;
	}

	*is_icmp = true;
	icmp6_len = eff_payload > ext_bytes ? eff_payload - ext_bytes : 0U;
	if (icmp6_len <= PXE_ICMP_MAX_LEN)
		return PXE_ALLOW;

	if (off > PXE_MAX_HDR_SCAN || data + off + 1 > data_end)
		return PXE_HIT_TRUNCATED_HDR;
	/* RFC 4443: ICMPv6 error messages occupy types 0..127. */
	if (data[off] < 128U)
		return PXE_HIT_IPV6_ICMP_ERR;
	return PXE_ALLOW;
}

static __always_inline enum pxe_icmp_verdict
pxe_icmp_classify(const __u8 *data, const __u8 *data_end, __u32 pkt_len,
		  bool *is_icmp)
{
	__u32 off = PXE_ETH_HLEN, tag;
	__u16 ethertype;

	*is_icmp = false;
	if (data + PXE_ETH_HLEN > data_end)
		return PXE_ALLOW;

	ethertype = pxe_read_be16(data + 12);

#ifdef __clang__
#pragma clang loop unroll(disable)
#endif
	for (tag = 0; tag < PXE_MAX_VLAN_TAGS; tag++) {
		if (!pxe_is_vlan_proto(ethertype))
			break;
		if (off > PXE_ETH_HLEN + PXE_VLAN_HLEN ||
		    data + off + PXE_VLAN_HLEN > data_end)
			return PXE_ALLOW;
		ethertype = pxe_read_be16(data + off + 2);
		off += PXE_VLAN_HLEN;
	}
	if (pxe_is_vlan_proto(ethertype))
		return PXE_HIT_VLAN_DEPTH;

	if (ethertype == PXE_ETH_P_IP)
		return pxe_classify_ipv4(data, data_end, off, pkt_len, is_icmp);
	if (ethertype == PXE_ETH_P_IPV6)
		return pxe_classify_ipv6(data, data_end, off, pkt_len, is_icmp);
	return PXE_ALLOW;
}

#endif /* SHIRUDO_PXE_ICMP_GUARD_H */
