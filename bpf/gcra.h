/* SPDX-License-Identifier: GPL-2.0 */
/* Lock-free GCRA buckets and the fairness-prefix key they are charged against. */
#ifndef AVICENNIA_GCRA_H
#define AVICENNIA_GCRA_H

#include "shared.h"

#define AV_CAS_TRIES 3

/* GCRA admit: true if the bucket has room for inc ns of work; commits with bounded CAS retries. */
static __always_inline int av_gcra(__u64 *tat, __u64 now, __u64 inc, __u64 burst)
{
	if (inc == 0)
		return 1;
	for (int i = 0; i < AV_CAS_TRIES; i++) {
		__u64 old = *(volatile __u64 *)tat;
		__u64 base = old > now ? old : now;
		if (base - now > burst)
			return 0;
		if (__sync_val_compare_and_swap(tat, old, base + inc) == old)
			return 1;
	}
	return 0;
}

/* Gives back inc ns of work to a bucket after a later stage rejected the packet. */
static __always_inline void av_refund(__u64 *tat, __u64 inc)
{
	if (tat && inc)
		__sync_fetch_and_add(tat, -inc);
}

/* Masks a source to its fairness prefix: /24 for IPv4, /48 for IPv6. */
static __always_inline void av_prefix(struct av_addr *k, const struct av_addr *a, int v6)
{
	__builtin_memcpy(k->a, a->a, 16);
	if (!v6) {
		k->a[15] = 0;
		return;
	}
	for (int i = 6; i < 16; i++)
		k->a[i] = 0;
}

#endif /* AVICENNIA_GCRA_H */
