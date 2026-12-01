// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * pxe-icmp-guard: compensating TCX ingress/egress shield for CVE-2026-97631
 * (EDK II UefiPxeBcDxe Mode.IcmpError 504-byte buffer overflow) on Linux
 * hypervisors, provisioning routers, and adjacent L2 hosts.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "pxe-icmp-guard.h"

char _license[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 shirudo_observe_mode;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} hits SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} activity SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PXE_HIT_KIND_MAX);
	__type(key, __u32);
	__type(value, __u64);
} hits_by_kind SEC(".maps");

static __always_inline void pxe_bump_activity(void)
{
	__u32 zero = 0;
	__u64 *cnt;

	cnt = bpf_map_lookup_elem(&activity, &zero);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
}

static __always_inline void pxe_bump_hit(__u32 kind)
{
	__u32 zero = 0;
	__u64 *cnt;

	cnt = bpf_map_lookup_elem(&hits, &zero);
	if (cnt)
		__sync_fetch_and_add(cnt, 1);
	if (kind < PXE_HIT_KIND_MAX) {
		cnt = bpf_map_lookup_elem(&hits_by_kind, &kind);
		if (cnt)
			__sync_fetch_and_add(cnt, 1);
	}
}

static __always_inline int pxe_guard_skb(struct __sk_buff *skb)
{
	const __u8 *data, *data_end;
	enum pxe_icmp_verdict verdict;
	__u32 pull_len;
	bool is_icmp;

	pull_len = skb->len;
	if (pull_len > PXE_PULL_LEN)
		pull_len = PXE_PULL_LEN;

	data = (const __u8 *)(long)skb->data;
	data_end = (const __u8 *)(long)skb->data_end;
	if (pull_len > 0U && data + pull_len > data_end) {
		if (bpf_skb_pull_data(skb, pull_len) < 0) {
			if (skb->len > PXE_ICMP_MAX_LEN) {
				pxe_bump_activity();
				pxe_bump_hit(PXE_HIT_TRUNCATED_HDR);
				return shirudo_observe_mode ?
				       TCX_NEXT : TCX_DROP;
			}
			return TCX_NEXT;
		}
		data = (const __u8 *)(long)skb->data;
		data_end = (const __u8 *)(long)skb->data_end;
	}

	verdict = pxe_icmp_classify(data, data_end, skb->len, &is_icmp);
	if (is_icmp)
		pxe_bump_activity();
	if (verdict == PXE_ALLOW)
		return TCX_NEXT;

	pxe_bump_hit((__u32)verdict);
	return shirudo_observe_mode ? TCX_NEXT : TCX_DROP;
}

SEC("tcx/ingress")
int pxe_icmp_guard_ingress(struct __sk_buff *skb)
{
	return pxe_guard_skb(skb);
}

SEC("tcx/egress")
int pxe_icmp_guard_egress(struct __sk_buff *skb)
{
	return pxe_guard_skb(skb);
}
