// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Unit tests for upatches/pxe-icmp-guard/pxe-icmp-guard.h wire classifier.
 */

#include <stdbool.h>
#include <string.h>

#include <shirudo/types.h>

#include "unit.h"
#include "../../upatches/pxe-icmp-guard/pxe-icmp-guard.h"

static void put_be16(__u8 *dst, __u16 val)
{
	dst[0] = (__u8)(val >> 8);
	dst[1] = (__u8)(val & 0xFFU);
}

static size_t write_eth(__u8 *buf, __u16 ethertype)
{
	memset(buf, 0, PXE_ETH_HLEN);
	put_be16(buf + 12, ethertype);
	return PXE_ETH_HLEN;
}

static size_t write_vlan(__u8 *buf, size_t off, __u16 inner_proto)
{
	put_be16(buf + off, 0x0064U);
	put_be16(buf + off + 2, inner_proto);
	return off + PXE_VLAN_HLEN;
}

static size_t build_ipv4_icmp(__u8 *buf, size_t l3_off, __u8 ihl,
			      __u16 frag_off, __u8 icmp_type,
			      __u16 icmp_len)
{
	__u32 ip_hdr_len = (__u32)ihl * 4U;
	__u16 tot_len = (__u16)(ip_hdr_len + icmp_len);

	memset(buf + l3_off, 0, tot_len);
	buf[l3_off] = (__u8)((4U << 4) | (ihl & 0x0FU));
	put_be16(buf + l3_off + 2, tot_len);
	put_be16(buf + l3_off + 6, frag_off);
	buf[l3_off + 8] = 64;
	buf[l3_off + 9] = PXE_IPPROTO_ICMP;
	buf[l3_off + ip_hdr_len] = icmp_type;
	return l3_off + tot_len;
}

static size_t build_ipv6_icmp(__u8 *buf, size_t l3_off, __u8 icmp6_type,
			      __u16 icmp6_len)
{
	memset(buf + l3_off, 0, PXE_IPV6_HLEN + icmp6_len);
	buf[l3_off] = 6U << 4;
	put_be16(buf + l3_off + 4, icmp6_len);
	buf[l3_off + 6] = PXE_IPPROTO_ICMPV6;
	buf[l3_off + 7] = 64;
	buf[l3_off + PXE_IPV6_HLEN] = icmp6_type;
	return l3_off + PXE_IPV6_HLEN + icmp6_len;
}

static void benign_non_icmp_passes(void)
{
	__u8 pkt[128] = {};
	bool is_icmp = true;
	size_t off;

	/* ARP frame. */
	off = write_eth(pkt, 0x0806U);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + sizeof(pkt),
				    (__u32)sizeof(pkt), &is_icmp),
		  PXE_ALLOW);
	EXPECT_FALSE(is_icmp);

	/* IPv4 UDP (DHCP/TFTP) frame. */
	off = write_eth(pkt, PXE_ETH_P_IP);
	pkt[off] = 0x45;
	put_be16(pkt + off + 2, 100);
	pkt[off + 9] = 17;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + off + 100, (__u32)(off + 100),
				    &is_icmp),
		  PXE_ALLOW);
	EXPECT_FALSE(is_icmp);

	/* IPv6 UDP frame. */
	off = write_eth(pkt, PXE_ETH_P_IPV6);
	pkt[off] = 0x60;
	put_be16(pkt + off + 4, 60);
	pkt[off + 6] = 17;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + off + 100, (__u32)(off + 100),
				    &is_icmp),
		  PXE_ALLOW);
	EXPECT_FALSE(is_icmp);
}

static void ipv4_icmp_error_boundary_and_types(void)
{
	static const __u8 err_types[] = {
		PXE_ICMP_DEST_UNREACH,
		PXE_ICMP_SOURCE_QUENCH,
		PXE_ICMP_REDIRECT,
		PXE_ICMP_TIME_EXCEEDED,
		PXE_ICMP_PARAMPROB,
	};
	__u8 pkt[1400] = {};
	bool is_icmp = false;
	size_t off, len, i;

	/* Exact 504-byte boundary fits Mode.IcmpError and passes. */
	off = write_eth(pkt, PXE_ETH_P_IP);
	len = build_ipv4_icmp(pkt, off, 5, 0, PXE_ICMP_DEST_UNREACH,
			      PXE_ICMP_MAX_LEN);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_ALLOW);
	EXPECT_TRUE(is_icmp);

	/* 505-byte error overflows Mode.IcmpError for every ICMPv4 error. */
	for (i = 0; i < ARRAY_SIZE(err_types); i++) {
		len = build_ipv4_icmp(pkt, off, 5, 0, err_types[i],
				      PXE_ICMP_MAX_LEN + 1U);
		EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len,
					    &is_icmp),
			  PXE_HIT_IPV4_ICMP_ERR);
		EXPECT_TRUE(is_icmp);
	}

	/* IPv4 header with options (IHL=8, 32 bytes) still catches 505B. */
	len = build_ipv4_icmp(pkt, off, 8, 0, PXE_ICMP_DEST_UNREACH,
			      PXE_ICMP_MAX_LEN + 1U);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_HIT_IPV4_ICMP_ERR);
	EXPECT_TRUE(is_icmp);

	/* Large benign Echo Request (8) and Echo Reply (0) pass. */
	len = build_ipv4_icmp(pkt, off, 5, 0, 8, 1000);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_ALLOW);
	EXPECT_TRUE(is_icmp);

	len = build_ipv4_icmp(pkt, off, 5, 0, 0, 1000);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_ALLOW);
	EXPECT_TRUE(is_icmp);
}

static void ipv4_fragmented_icmp_dropped(void)
{
	__u8 pkt[256] = {};
	bool is_icmp = false;
	size_t off, len;

	off = write_eth(pkt, PXE_ETH_P_IP);

	/* First fragment with MF set (small wire size, still dropped). */
	len = build_ipv4_icmp(pkt, off, 5, PXE_IPV4_MF,
			      PXE_ICMP_DEST_UNREACH, 64);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_HIT_IPV4_FRAG);
	EXPECT_TRUE(is_icmp);

	/* Trailing fragment with non-zero fragment offset. */
	len = build_ipv4_icmp(pkt, off, 5, 0x0020U, 0, 64);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_HIT_IPV4_FRAG);
	EXPECT_TRUE(is_icmp);
}

static void ipv4_nonlinear_and_truncated_header(void)
{
	__u8 pkt[128] = {};
	bool is_icmp = false;
	size_t off;

	/*
	 * Non-linear skb: only first 96 bytes are linear, total pkt_len is
	 * 560 bytes with IPv4 header + ICMP Dest Unreachable type intact.
	 */
	off = write_eth(pkt, PXE_ETH_P_IP);
	memset(pkt + off, 0, 82);
	pkt[off] = 0x45;
	put_be16(pkt + off + 2, 546);
	pkt[off + 9] = PXE_IPPROTO_ICMP;
	pkt[off + 20] = PXE_ICMP_DEST_UNREACH;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + 96, 560, &is_icmp),
		  PXE_HIT_IPV4_ICMP_ERR);
	EXPECT_TRUE(is_icmp);

	/* Oversized ICMP whose type byte lies past data_end fails closed. */
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + off + 20, 560, &is_icmp),
		  PXE_HIT_TRUNCATED_HDR);
	EXPECT_TRUE(is_icmp);
}

static void ipv6_icmp_error_boundary_and_types(void)
{
	static const __u8 err_types[] = { 1, 2, 3, 4 };
	__u8 pkt[1400] = {};
	bool is_icmp = false;
	size_t off, len, i;

	off = write_eth(pkt, PXE_ETH_P_IPV6);

	/* Exact 504-byte ICMPv6 error passes. */
	len = build_ipv6_icmp(pkt, off, 1, PXE_ICMP_MAX_LEN);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_ALLOW);
	EXPECT_TRUE(is_icmp);

	/* 505-byte ICMPv6 error types 1..4 are dropped. */
	for (i = 0; i < ARRAY_SIZE(err_types); i++) {
		len = build_ipv6_icmp(pkt, off, err_types[i],
				      PXE_ICMP_MAX_LEN + 1U);
		EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len,
					    &is_icmp),
			  PXE_HIT_IPV6_ICMP_ERR);
		EXPECT_TRUE(is_icmp);
	}

	/* Large ICMPv6 Echo (128/129) and NDP RA/NA (134/136) pass. */
	len = build_ipv6_icmp(pkt, off, 128, 1000);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_ALLOW);
	len = build_ipv6_icmp(pkt, off, 134, 1000);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_ALLOW);
}

static void ipv6_ext_headers_and_fragments(void)
{
	__u8 pkt[700] = {};
	bool is_icmp = false;
	size_t off, cur, tot, i;

	/* Fragment header carrying ICMPv6 -> dropped. */
	off = write_eth(pkt, PXE_ETH_P_IPV6);
	pkt[off] = 6U << 4;
	put_be16(pkt + off + 4, 40);
	pkt[off + 6] = PXE_NEXTHDR_FRAGMENT;
	pkt[off + PXE_IPV6_HLEN] = PXE_IPPROTO_ICMPV6;
	tot = off + PXE_IPV6_HLEN + 40;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + tot, (__u32)tot, &is_icmp),
		  PXE_HIT_IPV6_FRAG);
	EXPECT_TRUE(is_icmp);

	/* Fragment header carrying nested DestOpts -> dropped. */
	pkt[off + PXE_IPV6_HLEN] = PXE_NEXTHDR_DEST;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + tot, (__u32)tot, &is_icmp),
		  PXE_HIT_IPV6_FRAG);

	/* Fragment header carrying UDP -> allowed. */
	pkt[off + PXE_IPV6_HLEN] = 17;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + tot, (__u32)tot, &is_icmp),
		  PXE_ALLOW);
	EXPECT_FALSE(is_icmp);

	/* Hop-by-Hop + Routing + DestOpts + AH -> 505B ICMPv6 error. */
	memset(pkt, 0, sizeof(pkt));
	off = write_eth(pkt, PXE_ETH_P_IPV6);
	pkt[off] = 6U << 4;
	pkt[off + 6] = PXE_NEXTHDR_HOP;
	cur = off + PXE_IPV6_HLEN;
	/* Hop-by-Hop (8B). */
	pkt[cur] = PXE_NEXTHDR_ROUTING;
	pkt[cur + 1] = 0;
	cur += 8;
	/* Routing (8B). */
	pkt[cur] = PXE_NEXTHDR_DEST;
	pkt[cur + 1] = 0;
	cur += 8;
	/* DestOpts (8B). */
	pkt[cur] = PXE_NEXTHDR_AUTH;
	pkt[cur + 1] = 0;
	cur += 8;
	/* AH (12B: hdrlen=1 -> (1+2)*4 = 12). */
	pkt[cur] = PXE_IPPROTO_ICMPV6;
	pkt[cur + 1] = 1;
	cur += 12;
	pkt[cur] = 1; /* ICMPv6 Dest Unreachable */
	put_be16(pkt + off + 4, (__u16)(36U + PXE_ICMP_MAX_LEN + 1U));
	tot = cur + PXE_ICMP_MAX_LEN + 1U;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + tot, (__u32)tot, &is_icmp),
		  PXE_HIT_IPV6_ICMP_ERR);
	EXPECT_TRUE(is_icmp);

	/* 6+ chained IPv6 extension headers -> depth guard fires. */
	memset(pkt, 0, sizeof(pkt));
	off = write_eth(pkt, PXE_ETH_P_IPV6);
	pkt[off] = 6U << 4;
	pkt[off + 6] = PXE_NEXTHDR_HOP;
	cur = off + PXE_IPV6_HLEN;
	for (i = 0; i < PXE_MAX_IPV6_EXT; i++) {
		pkt[cur] = PXE_NEXTHDR_DEST;
		pkt[cur + 1] = 0;
		cur += 8;
	}
	pkt[cur] = PXE_IPPROTO_ICMPV6;
	put_be16(pkt + off + 4, (__u16)(PXE_MAX_IPV6_EXT * 8U + 16U));
	tot = cur + 16U;
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + tot, (__u32)tot, &is_icmp),
		  PXE_HIT_IPV6_EXT_DEPTH);
}

static void vlan_and_qinq_handling(void)
{
	__u8 pkt[700] = {};
	bool is_icmp = false;
	size_t off, len;

	/* Single 802.1Q VLAN carrying 505B IPv4 ICMP error -> dropped. */
	off = write_eth(pkt, PXE_ETH_P_8021Q);
	off = write_vlan(pkt, off, PXE_ETH_P_IP);
	len = build_ipv4_icmp(pkt, off, 5, 0, PXE_ICMP_TIME_EXCEEDED,
			      PXE_ICMP_MAX_LEN + 1U);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_HIT_IPV4_ICMP_ERR);
	EXPECT_TRUE(is_icmp);

	/* QinQ (802.1ad + 802.1Q) carrying 505B IPv6 ICMPv6 error -> dropped. */
	memset(pkt, 0, sizeof(pkt));
	off = write_eth(pkt, PXE_ETH_P_8021AD);
	off = write_vlan(pkt, off, PXE_ETH_P_8021Q);
	off = write_vlan(pkt, off, PXE_ETH_P_IPV6);
	len = build_ipv6_icmp(pkt, off, 3, PXE_ICMP_MAX_LEN + 1U);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + len, (__u32)len, &is_icmp),
		  PXE_HIT_IPV6_ICMP_ERR);
	EXPECT_TRUE(is_icmp);

	/* Three stacked VLAN tags -> depth guard fires. */
	memset(pkt, 0, sizeof(pkt));
	off = write_eth(pkt, PXE_ETH_P_8021AD);
	off = write_vlan(pkt, off, PXE_ETH_P_8021Q);
	off = write_vlan(pkt, off, PXE_ETH_P_8021Q);
	EXPECT_EQ(pxe_icmp_classify(pkt, pkt + 64, 64, &is_icmp),
		  PXE_HIT_VLAN_DEPTH);
}

static const struct unit_case cases[] = {
	UNIT_CASE(benign_non_icmp_passes),
	UNIT_CASE(ipv4_icmp_error_boundary_and_types),
	UNIT_CASE(ipv4_fragmented_icmp_dropped),
	UNIT_CASE(ipv4_nonlinear_and_truncated_header),
	UNIT_CASE(ipv6_icmp_error_boundary_and_types),
	UNIT_CASE(ipv6_ext_headers_and_fragments),
	UNIT_CASE(vlan_and_qinq_handling),
	{}
};

UNIT_SUITE(pxe_icmp_guard, cases);
