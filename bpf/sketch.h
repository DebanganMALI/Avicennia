/* SPDX-License-Identifier: GPL-2.0 */
/* Two-window Count-Min sketch: fixed-memory rate estimates for unknown sources. */
#ifndef AVICENNIA_SKETCH_H
#define AVICENNIA_SKETCH_H

#include "maps.h"
#include "parse.h"
#include "window.h"

/* 32-bit finalizer used to derive sketch rows. */
static __always_inline __u32 av_mix(__u32 h)
{
	h ^= h >> 16;
	h *= 0x85ebca6b;
	h ^= h >> 13;
	h *= 0xc2b2ae35;
	h ^= h >> 16;
	return h;
}

/* FNV-1a over a 16-byte address. */
static __always_inline __u32 av_hash_addr(const struct av_addr *a)
{
	__u32 h = AV_FNV_OFF;
	for (int i = 0; i < 16; i++)
		h = (h ^ a->a[i]) * AV_FNV_PRIME;
	return h;
}

/* Counts a source in the current window; returns this and the last window's estimates. */
static __always_inline void av_sketch_hit(__u64 now, const struct av_addr *a, __u32 *cur_est,
					  __u32 *prev_est)
{
	__u32 win = av_window(now), ci = win & 1, pi = ci ^ 1;
	struct av_sketch *cur = bpf_map_lookup_elem(&av_sketch, &ci);
	struct av_sketch *prev = bpf_map_lookup_elem(&av_sketch, &pi);
	__u32 h1 = av_hash_addr(a), h2 = av_mix(h1) | 1;
	__u32 cmin = 0xffffffff, pmin = 0xffffffff;

	*cur_est = 0;
	*prev_est = 0;
	if (!cur || !prev)
		return;
	for (__u32 r = 0; r < AV_SKETCH_ROWS; r++) {
		__u32 idx = r * AV_SKETCH_COLS + ((h1 + r * h2) & (AV_SKETCH_COLS - 1));
		if (idx >= AV_SKETCH_ROWS * AV_SKETCH_COLS)
			return;
		__u32 v = av_cell_hit(&cur->c[idx], win);
		__u32 pv = av_cell_get(prev->c[idx], win - 1);
		cmin = v < cmin ? v : cmin;
		pmin = pv < pmin ? pv : pmin;
	}
	*cur_est = cmin;
	*prev_est = pmin;
}

#endif /* AVICENNIA_SKETCH_H */
