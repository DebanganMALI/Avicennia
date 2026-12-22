/* SPDX-License-Identifier: GPL-2.0 */
/* How a rejected query leaves the datapath: shadow pass, truncated reply or drop. */
#ifndef AVICENNIA_VERDICT_H
#define AVICENNIA_VERDICT_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "maps.h"
#include "parse.h"
#include "slip.h"

/* Decides slip, drop or shadow-pass for a rejected query. */
static __always_inline int av_reject(struct xdp_md *ctx, const struct av_config *cfg,
				     struct av_pkt *p, __u32 reason, int slippable)
{
	if (cfg->shadow) {
		av_count(AV_SHADOW_DROP, 1);
		av_count(reason, 1);
		return XDP_PASS;
	}
	av_count(reason, 1);
	if (slippable && cfg->slip_k) {
		__u32 z = 0;
		__u32 *c = bpf_map_lookup_elem(&av_slip_ctr, &z);
		if (c) {
			*c += 1;
			if (*c >= cfg->slip_k) {
				*c = 0;
				if (av_slip(ctx, p) == 0) {
					av_count(AV_TX_SLIP, 1);
					return XDP_TX;
				}
			}
		}
	}
	return XDP_DROP;
}

#endif /* AVICENNIA_VERDICT_H */
