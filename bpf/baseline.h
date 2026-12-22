/* SPDX-License-Identifier: GPL-2.0 */
/* Fixed-threshold limiter kept as a benchmark baseline; it shares the parser and maps only. */
#ifndef AVICENNIA_BASELINE_H
#define AVICENNIA_BASELINE_H

#include "gcra.h"
#include "verdict.h"

/* Fixed-threshold baseline: per-source plus global bucket for every source, no tiers. */
static __always_inline int av_fixed_path(struct xdp_md *ctx, const struct av_config *cfg,
					 struct av_pkt *p, __u64 now)
{
	struct av_src *s = bpf_map_lookup_elem(&av_fixed, &p->src);
	if (!s) {
		struct av_src init = {.first_ns = now};
		bpf_map_update_elem(&av_fixed, &p->src, &init, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&av_fixed, &p->src);
		if (!s)
			return XDP_PASS;
	}
	if (!av_gcra(&s->tat, now, cfg->src_ns[AV_T1], cfg->src_burst_ns))
		return av_reject(ctx, cfg, p, AV_DROP_SOURCE, 0);
	__u32 gk = AV_POOL_FIXED;
	__u64 *g = bpf_map_lookup_elem(&av_pools, &gk);
	if (g && !av_gcra(g, now, cfg->pool_ns[AV_T1], cfg->pool_burst_ns[AV_T1])) {
		av_refund(&s->tat, cfg->src_ns[AV_T1]);
		return av_reject(ctx, cfg, p, AV_DROP_POOL, 0);
	}
	av_count(AV_PASS_FIXED, 1);
	return XDP_PASS;
}

#endif /* AVICENNIA_BASELINE_H */
