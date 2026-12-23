/* SPDX-License-Identifier: (GPL-2.0 OR MIT) */
/* Counters that expire by themselves: each cell stores its window number beside its count. */
#ifndef AVICENNIA_WINDOW_H
#define AVICENNIA_WINDOW_H

#include <linux/types.h>

#ifdef AV_USERSPACE
#define AW_INLINE static inline
#else
#define AW_INLINE static __always_inline
#endif

#define AV_WINDOW_NS 5000000000ULL
#define AV_COUNT_BITS 20
#define AV_COUNT_MASK ((1u << AV_COUNT_BITS) - 1)
/* Stop early so racing CPUs cannot carry into the window bits. */
#define AV_COUNT_MAX (AV_COUNT_MASK - 4095)

/* Window number at a given time. */
AW_INLINE __u32 av_window(__u64 now)
{
	return (__u32)(now / AV_WINDOW_NS);
}

/* Count held by a cell, or 0 if it belongs to another window. */
AW_INLINE __u32 av_cell_get(__u32 cell, __u32 win)
{
	return (cell ^ (win << AV_COUNT_BITS)) >> AV_COUNT_BITS ? 0 : cell & AV_COUNT_MASK;
}

/* Adds one to a cell, restarting it if its window has passed; returns the new count. */
AW_INLINE __u32 av_cell_hit(__u32 *cell, __u32 win)
{
	__u32 old = *(volatile __u32 *)cell;
	__u32 n = av_cell_get(old, win);

	if (!n) {
		__u32 seen = __sync_val_compare_and_swap(cell, old, (win << AV_COUNT_BITS) | 1);
		if (seen == old)
			return 1;
		n = av_cell_get(seen, win);
	}
	if (n >= AV_COUNT_MAX)
		return n;
	__sync_fetch_and_add(cell, 1);
	return n + 1;
}

#endif /* AVICENNIA_WINDOW_H */
