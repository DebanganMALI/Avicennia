/* SPDX-License-Identifier: GPL-2.0 */
/* XDP ingress: trust-tiered, cost-weighted admission. */
#ifndef AVICENNIA_ADMIT_H
#define AVICENNIA_ADMIT_H

#include "baseline.h"
#include "cookie.h"
#include "cost.h"
#include "gcra.h"
#include "sketch.h"
#include "verdict.h"

/* All unknown local sources together get 50 queries/s with a burst of 10. */
#define AV_LOCAL_NS 20000000ULL
#define AV_LOCAL_BURST_NS 200000000ULL

/* Promotes a well-behaved unknown source to T1 if the promotion budget allows. */
static __always_inline void av_promote(const struct av_config *cfg, const struct av_pkt *p,
				       __u64 now)
{
	__u32 pk = AV_POOL_PROMO;
	__u64 *pb = bpf_map_lookup_elem(&av_pools, &pk);
	if (!pb || !av_gcra(pb, now, cfg->promo_ns, cfg->promo_burst_ns)) {
		av_count(AV_PROMOTE_DENIED, 1);
		return;
	}
	struct av_src init = {.first_ns = now, .last_ns = now};
	if (bpf_map_update_elem(&av_t1, &p->src, &init, BPF_NOEXIST) == 0)
		av_count(AV_PROMOTE_T1, 1);
}

SEC("xdp")
int avicennia_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct av_pkt p = {};
	__u32 zero = 0;
	struct av_scratch *sb = bpf_map_lookup_elem(&av_buf, &zero);
	if (!sb)
		return XDP_PASS;

	int r = av_parse(ctx, data, end, &p, sb->b, 1, 1);
	if (r == AV_P_OTHER) {
		av_count(AV_PASS_NON_DNS, 1);
		return XDP_PASS;
	}
	if (r == AV_P_TCP53) {
		av_count(AV_PASS_TCP, 1);
		return XDP_PASS;
	}
	if (r == AV_P_FRAG) {
		av_count(AV_PASS_FRAG, 1);
		return XDP_PASS;
	}

	struct av_config *cfg = bpf_map_lookup_elem(&av_cfg, &zero);
	if (!cfg)
		return XDP_PASS;
	if (r == AV_P_MALFORMED)
		return av_reject(ctx, cfg, &p, AV_DROP_MALFORMED, 0);

	__u64 now = bpf_ktime_get_ns();
	av_count(AV_QUERIES, 1);

	struct av_lpm_key lk = {.prefixlen = 128};
	__builtin_memcpy(lk.a, p.src.a, 16);
	if (bpf_map_lookup_elem(&av_allow, &lk)) {
		av_count(AV_PASS_ALLOW, 1);
		return XDP_PASS;
	}
	if (bpf_map_lookup_elem(&av_deny, &lk))
		return av_reject(ctx, cfg, &p, AV_DROP_DENY, 0);

	if (cfg->algo == AV_ALGO_FIXED)
		return av_fixed_path(ctx, cfg, &p, now);

	__u32 cost = av_cost(cfg, &p);
	__u32 tier = AV_T0;
	struct av_src *src = 0;

	/* A fresh cookie proves a return path. */
	int ck = av_cookie_check(&p);
	if (ck == AV_CK_STALE)
		av_count(AV_COOKIE_STALE, 1);
	__u64 *exp = bpf_map_lookup_elem(&av_t2, &p.src);
	if (ck == AV_CK_OK) {
		__u64 exp_c =
			(now + (cfg->t2_ttl_ns ? cfg->t2_ttl_ns : 300000000000ULL)) | AV_T2_PIN;
		bpf_map_update_elem(&av_t2, &p.src, &exp_c, BPF_ANY);
		av_count(AV_COOKIE_OK, 1);
		tier = AV_T2;
	} else if (exp && *exp > now && !(*exp & AV_T2_PIN)) {
		tier = AV_T2;
	} else {
		/* Pinned but no valid cookie: likely spoofed. */
		if (exp && *exp > now)
			av_count(AV_T2_UNPINNED, 1);
		src = bpf_map_lookup_elem(&av_t1, &p.src);
		if (src) {
			tier = AV_T1;
			if (src->ban_until > now)
				return av_reject(ctx, cfg, &p, AV_DROP_BANNED, 0);
			src->last_ns = now;
			src->queries += 1;
		}
	}
	av_count(AV_QUERIES_T0 + tier, 1);

	__u32 cur_est = 0, prev_est = 0;
	if (tier == AV_T0)
		av_sketch_hit(now, &p.src, &cur_est, &prev_est);

	/* CALM: admit everything, learn who returns politely. */
	if (cfg->mode == AV_MODE_CALM) {
		if (tier == AV_T0 && cfg->learn_in_calm && prev_est >= cfg->promote_min &&
		    prev_est <= cfg->promote_max && cur_est <= cfg->promote_max)
			av_promote(cfg, &p, now);
		av_count(AV_PASS_CALM, 1);
		av_count(AV_COST_UNITS, cost);
		return XDP_PASS;
	}

	/* Replies to forged neighbours wait for ARP or NDP and can fill the server's send queue. */
	if (tier == AV_T0 && bpf_map_lookup_elem(&av_local, &lk)) {
		__u32 slot = AV_POOL_LOCAL;
		__u64 *local = bpf_map_lookup_elem(&av_pools, &slot);
		if (local && !av_gcra(local, now, AV_LOCAL_NS, AV_LOCAL_BURST_NS))
			return av_reject(ctx, cfg, &p, AV_DROP_LOCAL, 1);
	}

	/* GUARD / SIEGE: heavy unknowns, per-source, per-prefix, then the tier pool. */
	if (tier == AV_T0 && cfg->t0_heavy && cur_est > cfg->t0_heavy)
		return av_reject(ctx, cfg, &p, AV_DROP_HEAVY, 1);

	/* Proven sources are still rate limited one by one. */
	__u64 *t2tat = 0;
	__u64 t2_inc = 0;
	if (tier == AV_T2 && cfg->src_ns[AV_T2]) {
		t2tat = bpf_map_lookup_elem(&av_t2_tat, &p.src);
		if (!t2tat) {
			__u64 init = 0;
			bpf_map_update_elem(&av_t2_tat, &p.src, &init, BPF_NOEXIST);
			t2tat = bpf_map_lookup_elem(&av_t2_tat, &p.src);
		}
		t2_inc = (__u64)cost * cfg->src_ns[AV_T2];
		if (t2tat && !av_gcra(t2tat, now, t2_inc, cfg->src_burst_ns))
			return av_reject(ctx, cfg, &p, AV_DROP_SOURCE, 0);
	}

	__u64 src_inc = 0;
	if (src) {
		src_inc = (__u64)cost * cfg->src_ns[AV_T1];
		if (!av_gcra(&src->tat, now, src_inc, cfg->src_burst_ns)) {
			__u32 st = __sync_fetch_and_add(&src->strikes, 1) + 1;
			if (cfg->strikes_ban && st >= cfg->strikes_ban) {
				src->ban_until = now + cfg->ban_ns;
				src->strikes = 0;
				av_count(AV_BAN_ISSUED, 1);
			}
			return av_reject(ctx, cfg, &p, AV_DROP_SOURCE, 1);
		}
	}

	__u64 *ptat = 0;
	__u64 pfx_inc = 0;
	if (tier != AV_T2 && cfg->pfx_ns) {
		struct av_addr pk;
		av_prefix(&pk, &p.src, p.v6);
		ptat = bpf_map_lookup_elem(&av_pfx, &pk);
		if (!ptat) {
			__u64 init = 0;
			bpf_map_update_elem(&av_pfx, &pk, &init, BPF_NOEXIST);
			ptat = bpf_map_lookup_elem(&av_pfx, &pk);
		}
		pfx_inc = (__u64)cost * cfg->pfx_ns;
		if (ptat && !av_gcra(ptat, now, pfx_inc, cfg->pfx_burst_ns)) {
			if (src)
				av_refund(&src->tat, src_inc);
			return av_reject(ctx, cfg, &p, AV_DROP_PREFIX, 1);
		}
	}

	__u32 pool = tier;
	__u64 *pt = bpf_map_lookup_elem(&av_pools, &pool);
	if (pool < AV_TIERS && pt) {
		__u64 inc = (__u64)cost * cfg->pool_ns[pool];
		if (!av_gcra(pt, now, inc, cfg->pool_burst_ns[pool])) {
			if (src)
				av_refund(&src->tat, src_inc);
			if (ptat)
				av_refund(ptat, pfx_inc);
			if (t2tat)
				av_refund(t2tat, t2_inc);
			return av_reject(ctx, cfg, &p, AV_DROP_POOL, 1);
		}
	}

	av_count(AV_PASS_T0 + tier, 1);
	av_count(AV_COST_UNITS, cost);
	return XDP_PASS;
}

#endif /* AVICENNIA_ADMIT_H */
