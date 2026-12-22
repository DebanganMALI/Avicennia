/* SPDX-License-Identifier: GPL-2.0 */
/* RFC 9018 DNS Cookie validation in XDP: a valid server cookie proves a real return path -> T2. */
#ifndef AVICENNIA_COOKIE_H
#define AVICENNIA_COOKIE_H

#include "maps.h"
#include "parse.h"
#include "siphash.h"

/* Cookie verdicts. */
#define AV_CK_NONE 0
#define AV_CK_OK 1
#define AV_CK_STALE 2

/* Checks a server cookie: SipHash match plus RFC 9018 timestamp window (1 h old, 5 min ahead). */
static __always_inline int av_cookie_check(const struct av_pkt *p)
{
	/* Need the 8-byte client cookie plus a full 16-byte server cookie. */
	if (p->cookie_len < 24)
		return AV_CK_NONE;
	__u32 zero = 0;
	struct av_secret *sec = bpf_map_lookup_elem(&av_secret, &zero);
	if (!sec || !sec->enabled)
		return AV_CK_NONE;

	/* Message = Client-Cookie(8) | Version(1) | Reserved(3) | Timestamp(4) | Client-IP. */
	__u8 msg[32];
	__builtin_memset(msg, 0, sizeof(msg));
#pragma unroll
	for (int i = 0; i < 16; i++)
		msg[i] = p->cookie[i]; /* client cookie + version+reserved+timestamp */
	__u32 iplen;
	if (p->v6) {
		iplen = 16;
#pragma unroll
		for (int i = 0; i < 16; i++)
			msg[16 + i] = p->src.a[i];
	} else {
		iplen = 4;
#pragma unroll
		for (int i = 0; i < 4; i++)
			msg[16 + i] = p->src.a[12 + i];
	}

	__u64 h = av_siphash24(sec->key, msg, 16 + iplen);
	/* Compare the 8 hash octets of the server cookie (cookie[16..24]) little-endian. */
#pragma unroll
	for (int i = 0; i < 8; i++) {
		if (p->cookie[16 + i] != (__u8)(h >> (8 * i)))
			return AV_CK_NONE;
	}
	/* Serial-number age of the cookie timestamp against the kernel TAI clock. */
	__u32 ts = ((__u32)p->cookie[12] << 24) | ((__u32)p->cookie[13] << 16) |
		   ((__u32)p->cookie[14] << 8) | p->cookie[15];
	__u32 now_s = (__u32)(bpf_ktime_get_tai_ns() / 1000000000ULL);
	__s32 age = (__s32)(now_s - ts);
	if (age > AV_COOKIE_MAX_AGE || age < -AV_COOKIE_MAX_SKEW)
		return AV_CK_STALE;
	return AV_CK_OK;
}

#endif /* AVICENNIA_COOKIE_H */
