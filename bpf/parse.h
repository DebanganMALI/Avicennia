/* SPDX-License-Identifier: (GPL-2.0 OR MIT) */
/* Bounded L2 to DNS parser, shared with the fuzz harness. */
#ifndef AVICENNIA_PARSE_H
#define AVICENNIA_PARSE_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <linux/tcp.h>

#include "shared.h"

#ifdef AV_USERSPACE
/* Network-to-host for a 16-bit value without pulling in arpa/inet.h (avoids struct clashes). */
static inline __u16 av_ntohs_u(__u16 x)
{
	return (__u16)((x >> 8) | (x << 8));
}
#define AV_NTOHS(x) av_ntohs_u(x)
#define AV_INLINE static inline
#else
#include <bpf/bpf_endian.h>
#define AV_NTOHS(x) bpf_ntohs(x)
#define AV_INLINE static __always_inline
#endif

#define AV_ETH_P_8021Q 0x8100
#define AV_ETH_P_8021AD 0x88A8
#define AV_DNS_HDR 12
#define AV_FNV_OFF 2166136261u
#define AV_FNV_PRIME 16777619u
#define AV_OPT_TYPE 41
#define AV_OPT_COOKIE 10
#define AV_COOKIE_MAX 40

/* Parse outcome. */
enum av_parse {
	AV_P_OTHER = 0,
	AV_P_DNS,
	AV_P_TCP53,
	AV_P_FRAG,
	AV_P_MALFORMED,
};

/* Everything later stages need to know about a packet. */
struct av_pkt {
	__u32 l3off;
	__u32 l4off;
	__u32 dnsoff;
	__u32 qend;
	__u32 zone;
	__u32 tcp_payload;
	__u32 l4len;
	__u16 qtype;
	__u16 flags;
	__u16 arcount;
	__u16 sport;
	__u16 dport;
	__u8 v6;
	__u8 simple_l3;
	__u8 do_bit;
	__u8 rcode;
	__u8 l4proto;
	__u8 cookie_len;
	struct av_addr src;
	struct av_addr dst;
	__u8 cookie[AV_COOKIE_MAX];
};

/* Writes an IPv4 address as IPv4-mapped IPv6. */
AV_INLINE void av_addr_v4(struct av_addr *out, __u32 be_addr)
{
	__builtin_memset(out->a, 0, 10);
	out->a[10] = 0xff;
	out->a[11] = 0xff;
	__builtin_memcpy(&out->a[12], &be_addr, 4);
}

/* Lowercases one ASCII byte. */
AV_INLINE __u8 av_lower(__u8 c)
{
	return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

#define AV_QBUF 288

/* Parses header, QNAME, QTYPE and EDNS from b[0..n). */
AV_INLINE int av_parse_dns(const __u8 *b, __u32 n, struct av_pkt *p, int response)
{
	if (n < AV_DNS_HDR || n > AV_QBUF)
		return AV_P_MALFORMED;
	__u16 flags = ((__u16)b[2] << 8) | b[3];
	__u16 qd = ((__u16)b[4] << 8) | b[5];
	__u16 an = ((__u16)b[6] << 8) | b[7];
	__u16 ns = ((__u16)b[8] << 8) | b[9];
	__u16 ar = ((__u16)b[10] << 8) | b[11];
	int qr = (flags >> 15) & 1;
	int opcode = (flags >> 11) & 0xf;

	if (qr != response || opcode != 0 || qd != 1)
		return AV_P_MALFORMED;
	if (!response && (an != 0 || ns != 0 || ar > 2))
		return AV_P_MALFORMED;
	p->flags = flags;
	p->arcount = ar;
	p->rcode = flags & 0xf;

	__u32 h_all = AV_FNV_OFF, h_zone = AV_FNV_OFF;
	__u32 rem = 0, i, pos = AV_DNS_HDR;
	__u8 started = 0, zone_on = 0;
	int done = 0;

	/* Walk the QNAME byte by byte; rem counts bytes left in the current label. */
	for (i = 0; i < AV_MAX_QNAME; i++) {
		pos = AV_DNS_HDR + i;
		if (pos >= n || pos >= AV_QBUF)
			return AV_P_MALFORMED;
		__u8 c = b[pos];
		if (rem == 0) {
			if (c == 0) {
				done = 1;
				break;
			}
			if (c > 63)
				return AV_P_MALFORMED;
			rem = c;
			zone_on = started;
			started = 1;
		} else {
			c = av_lower(c);
			rem--;
		}
		h_all = (h_all ^ c) * AV_FNV_PRIME;
		if (zone_on)
			h_zone = (h_zone ^ c) * AV_FNV_PRIME;
	}
	if (!done)
		return AV_P_MALFORMED;
	p->zone = zone_on ? h_zone : h_all;

	__u32 t = pos + 1;
	if (t + 4 > n || t + 4 > AV_QBUF)
		return AV_P_MALFORMED;
	p->qtype = ((__u16)b[t] << 8) | b[t + 1];
	t += 4;
	p->qend = p->dnsoff + t;
	p->do_bit = 0;
	p->cookie_len = 0;

	/* EDNS OPT record: DO bit and options. */
	if (!response && ar >= 1 && t + 11 <= n && t + 11 <= AV_QBUF && b[t] == 0 &&
	    b[t + 1] == 0 && b[t + 2] == AV_OPT_TYPE) {
		p->do_bit = (b[t + 7] & 0x80) ? 1 : 0;
		__u32 rdlen = ((__u32)b[t + 9] << 8) | b[t + 10];
		__u32 o = t + 11;
		__u32 rdend = o + rdlen;
		if (rdend > n)
			rdend = n;
		if (rdend > 256)
			rdend = 256;
		/* Find the COOKIE option (code 10). */
		for (int opt = 0; opt < 8; opt++) {
			o &= 255;
			if (o + 4 > rdend)
				break;
			__u32 code = ((__u32)b[o] << 8) | b[o + 1];
			__u32 olen = ((__u32)b[o + 2] << 8) | b[o + 3];
			__u32 od = (o + 4) & 255;
			if (code == AV_OPT_COOKIE && olen >= 8 && olen <= AV_COOKIE_MAX &&
			    od + olen <= rdend && od + AV_COOKIE_MAX <= 256) {
				for (__u32 i = 0; i < AV_COOKIE_MAX; i++) {
					__u32 ci = (od + i) & 255;
					if (i < olen)
						p->cookie[i] = b[ci];
				}
				p->cookie_len = (__u8)olen;
				break;
			}
			o = od + olen;
		}
	}
	return AV_P_DNS;
}

#ifndef AV_USERSPACE
struct av_scratch {
	__u8 b[AV_QBUF];
};

/* Global wrapper so the QNAME loop is verified once, not once per L2/L3 path. */
__noinline int av_parse_dns_g(struct av_scratch *sb, __u32 n, struct av_pkt *p, int response)
{
	if (!sb || !p)
		return AV_P_MALFORMED;
	return av_parse_dns(sb->b, n, p, response);
}
#endif

/* Copies up to AV_QBUF bytes of the DNS section into buf; returns bytes copied or 0. */
#ifdef AV_USERSPACE
AV_INLINE __u32 av_load(void *ctx, void *data, void *end, __u32 off, __u8 *buf, int xdp)
{
	(void)ctx;
	(void)xdp;
	__u32 len = (__u32)((__u8 *)end - (__u8 *)data);
	if (off >= len)
		return 0;
	__u32 n = len - off;
	n = n > AV_QBUF ? AV_QBUF : n;
	__builtin_memcpy(buf, (__u8 *)data + off, n);
	return n;
}
#else
AV_INLINE __u32 av_load(void *ctx, void *data, void *end, __u32 off, __u8 *buf, int xdp)
{
	__u32 len = (__u32)((__u8 *)end - (__u8 *)data);
	if (off >= len || off > 512)
		return 0;
	__u32 n = len - off;
	if (n > AV_QBUF)
		n = AV_QBUF;
	/* Barrier keeps both bounds visible to the verifier after clang folding. */
	asm volatile("" : "+r"(n));
	if (n < 1 || n > AV_QBUF)
		return 0;
	long rc = xdp ? bpf_xdp_load_bytes(ctx, off, buf, n) : bpf_skb_load_bytes(ctx, off, buf, n);
	return rc ? 0 : n;
}
#endif

/* Parses a frame; ingress=1 for queries to :53, 0 for replies from :53. */
AV_INLINE int av_parse(void *ctx, void *data, void *end, struct av_pkt *p, __u8 *buf, int ingress,
		       int xdp)
{
	__u8 *cur = data;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > end)
		return AV_P_OTHER;
	__u16 proto = AV_NTOHS(eth->h_proto);
	cur += sizeof(*eth);

	/* Up to two VLAN tags (802.1Q / 802.1ad). */
	for (int v = 0; v < AV_MAX_VLAN; v++) {
		if (proto != AV_ETH_P_8021Q && proto != AV_ETH_P_8021AD)
			break;
		if ((void *)(cur + 4) > end)
			return AV_P_OTHER;
		proto = ((__u16)cur[2] << 8) | cur[3];
		cur += 4;
	}

	p->l3off = (__u32)(cur - (__u8 *)data);
	__u8 l4proto;
	p->simple_l3 = 1;

	if (proto == ETH_P_IP) {
		struct iphdr *ip = (void *)cur;
		if ((void *)(ip + 1) > end)
			return AV_P_OTHER;
		if (ip->ihl < 5)
			return AV_P_MALFORMED;
		__u32 ihl = ip->ihl * 4;
		if ((void *)(cur + ihl) > end)
			return AV_P_OTHER;
		p->v6 = 0;
		p->simple_l3 = ip->ihl == 5;
		av_addr_v4(&p->src, ip->saddr);
		av_addr_v4(&p->dst, ip->daddr);
		l4proto = ip->protocol;
		p->l4len = AV_NTOHS(ip->tot_len) > ihl ? AV_NTOHS(ip->tot_len) - ihl : 0;
		__u16 frag = AV_NTOHS(ip->frag_off);
		cur += ihl;
		if (frag & 0x3fff) {
			if ((frag & 0x1fff) == 0 && l4proto == IPPROTO_UDP &&
			    (void *)(cur + sizeof(struct udphdr)) <= end) {
				struct udphdr *u = (void *)cur;
				if (AV_NTOHS(ingress ? u->dest : u->source) == AV_DNS_PORT)
					return AV_P_MALFORMED;
			}
			return AV_P_FRAG;
		}
	} else if (proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = (void *)cur;
		if ((void *)(ip6 + 1) > end)
			return AV_P_OTHER;
		p->v6 = 1;
		__builtin_memcpy(p->src.a, &ip6->saddr, 16);
		__builtin_memcpy(p->dst.a, &ip6->daddr, 16);
		l4proto = ip6->nexthdr;
		p->l4len = AV_NTOHS(ip6->payload_len);
		cur += sizeof(*ip6);
		/* Bounded walk over hop-by-hop, routing and destination-option headers. */
		for (int e = 0; e < AV_MAX_EXT; e++) {
			if (l4proto == 44)
				return AV_P_FRAG;
			if (l4proto != 0 && l4proto != 43 && l4proto != 60)
				break;
			if ((void *)(cur + 2) > end)
				return AV_P_OTHER;
			__u32 hlen = ((__u32)cur[1] + 1) * 8;
			l4proto = cur[0];
			p->simple_l3 = 0;
			p->l4len = p->l4len > hlen ? p->l4len - hlen : 0;
			if ((void *)(cur + hlen) > end)
				return AV_P_OTHER;
			cur += hlen;
		}
	} else {
		return AV_P_OTHER;
	}

	p->l4off = (__u32)(cur - (__u8 *)data);
	p->l4proto = l4proto;

	if (l4proto == IPPROTO_TCP) {
		struct tcphdr *t = (void *)cur;
		if ((void *)(t + 1) > end)
			return AV_P_OTHER;
		p->sport = AV_NTOHS(t->source);
		p->dport = AV_NTOHS(t->dest);
		if ((ingress ? p->dport : p->sport) != AV_DNS_PORT)
			return AV_P_OTHER;
		__u32 thl = (__u32)t->doff * 4;
		p->tcp_payload = p->l4len > thl ? p->l4len - thl : 0;
		return AV_P_TCP53;
	}
	if (l4proto != IPPROTO_UDP)
		return AV_P_OTHER;

	struct udphdr *udp = (void *)cur;
	if ((void *)(udp + 1) > end)
		return AV_P_OTHER;
	p->sport = AV_NTOHS(udp->source);
	p->dport = AV_NTOHS(udp->dest);
	if ((ingress ? p->dport : p->sport) != AV_DNS_PORT)
		return AV_P_OTHER;
	if (AV_NTOHS(udp->len) < sizeof(*udp) + AV_DNS_HDR)
		return AV_P_MALFORMED;

	cur += sizeof(*udp);
	p->dnsoff = (__u32)(cur - (__u8 *)data);
	__u32 n = av_load(ctx, data, end, p->dnsoff, buf, xdp);
	if (n == 0)
		return AV_P_MALFORMED;
#ifdef AV_USERSPACE
	return av_parse_dns(buf, n, p, !ingress);
#else
	return av_parse_dns_g((struct av_scratch *)buf, n, p, !ingress);
#endif
}

#endif /* AVICENNIA_PARSE_H */
