/* SPDX-License-Identifier: GPL-2.0 */
/* tc egress: learns from the server's own replies and never blocks them. */
#ifndef AVICENNIA_OBSERVE_H
#define AVICENNIA_OBSERVE_H

#include <linux/pkt_cls.h>

#include "maps.h"
#include "parse.h"

/* Egress observer: counts server responses, per-zone NXDOMAIN, and records TCP proofs as T2. */
SEC("tc")
int avicennia_tc(struct __sk_buff *skb)
{
	__u32 len = skb->len < 600 ? skb->len : 600;
	bpf_skb_pull_data(skb, len);

	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct av_pkt p = {};
	__u32 zero = 0;
	struct av_scratch *sb = bpf_map_lookup_elem(&av_buf, &zero);
	if (!sb)
		return TC_ACT_OK;

	int r = av_parse(skb, data, end, &p, sb->b, 0, 0);
	if (r == AV_P_TCP53) {
		if (p.tcp_payload > 0) {
			struct av_config *cfg = bpf_map_lookup_elem(&av_cfg, &zero);
			__u64 ttl = cfg && cfg->t2_ttl_ns ? cfg->t2_ttl_ns : 300000000000ULL;
			/* Bit 0 is the cookie pin, so clear it from the raw timestamp. */
			__u64 exp = (bpf_ktime_get_ns() + ttl) & ~AV_T2_PIN;
			__u64 *old = bpf_map_lookup_elem(&av_t2, &p.dst);
			if (old)
				exp |= *old &
				       AV_T2_PIN; /* keep the cookie pin across TCP refreshes */
			bpf_map_update_elem(&av_t2, &p.dst, &exp, BPF_ANY);
			av_obs_count(AV_OBS_TCP_RESP);
			av_obs_count(AV_OBS_PROOFS);
		}
		return TC_ACT_OK;
	}
	if (r != AV_P_DNS)
		return TC_ACT_OK;

	av_obs_count(AV_OBS_RESP);
	int nx = p.rcode == 3;
	if (nx)
		av_obs_count(AV_OBS_NXDOMAIN);
	else if (p.rcode == 2)
		av_obs_count(AV_OBS_SERVFAIL);

	__u32 zone = p.zone;
	struct av_zone_stat *zs = bpf_map_lookup_elem(&av_zone_stats, &zone);
	if (!zs) {
		struct av_zone_stat init = {};
		bpf_map_update_elem(&av_zone_stats, &zone, &init, BPF_NOEXIST);
		zs = bpf_map_lookup_elem(&av_zone_stats, &zone);
	}
	if (zs) {
		__sync_fetch_and_add(&zs->resp, 1);
		if (nx)
			__sync_fetch_and_add(&zs->nx, 1);
	}
	return TC_ACT_OK;
}

#endif /* AVICENNIA_OBSERVE_H */
