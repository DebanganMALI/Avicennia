/* SPDX-License-Identifier: (GPL-2.0 OR MIT) */
/* Constants, enums and map value layouts shared by the BPF programs and the Rust control plane. */
#ifndef AVICENNIA_SHARED_H
#define AVICENNIA_SHARED_H

#define AV_DNS_PORT 53
#define AV_MAX_VLAN 2
#define AV_MAX_QNAME 255
#define AV_MAX_EXT 4
#define AV_MAX_COST 64
#define AV_SKETCH_ROWS 4
#define AV_SKETCH_COLS 4096
#define AV_T1_MAX 65536
#define AV_T2_MAX 16384
#define AV_PFX_MAX 65536
#define AV_ZONE_MAX 8192
#define AV_LIST_MAX 4096
#define AV_COOKIE_MAX_AGE 3600
#define AV_COOKIE_MAX_SKEW 300
#define AV_T2_PIN 1ULL

/* Trust tiers: unknown, returning, proven. */
enum av_tier {
	AV_T0 = 0,
	AV_T1 = 1,
	AV_T2 = 2,
	AV_TIERS = 3,
};

/* Defense modes chosen by the controller. */
enum av_mode {
	AV_MODE_CALM = 0,
	AV_MODE_GUARD = 1,
	AV_MODE_SIEGE = 2,
};

/* Admission algorithm: Avicennia or the fixed-threshold baseline. */
enum av_algo {
	AV_ALGO_AVICENNIA = 0,
	AV_ALGO_FIXED = 1,
};

/* Ingress verdict reasons, one per-CPU counter each. */
enum av_reason {
	AV_PASS_NON_DNS = 0,
	AV_PASS_TCP,
	AV_PASS_FRAG,
	AV_PASS_CALM,
	AV_PASS_T0,
	AV_PASS_T1,
	AV_PASS_T2,
	AV_PASS_ALLOW,
	AV_PASS_FIXED,
	AV_DROP_DENY,
	AV_DROP_BANNED,
	AV_DROP_MALFORMED,
	AV_DROP_SOURCE,
	AV_DROP_PREFIX,
	AV_DROP_POOL,
	AV_DROP_HEAVY,
	AV_TX_SLIP,
	AV_SHADOW_DROP,
	AV_PROMOTE_T1,
	AV_PROMOTE_DENIED,
	AV_BAN_ISSUED,
	AV_COST_UNITS,
	AV_QUERIES,
	AV_QUERIES_T0,
	AV_QUERIES_T1,
	AV_QUERIES_T2,
	AV_COOKIE_OK,
	AV_COOKIE_STALE,
	AV_T2_UNPINNED,
	AV_REASON_MAX,
};

/* Egress observer counters, one per-CPU counter each. */
enum av_obs {
	AV_OBS_RESP = 0,
	AV_OBS_NXDOMAIN,
	AV_OBS_SERVFAIL,
	AV_OBS_TCP_RESP,
	AV_OBS_PROOFS,
	AV_OBS_MAX,
};

/* DNS Cookie secret (RFC 9018) shared with the resolver; validated in XDP. */
struct av_secret {
	__u8 key[16];
	__u32 enabled;
	__u32 pad;
};

/* 16-byte address; IPv4 is stored IPv4-mapped (::ffff:a.b.c.d). */
struct av_addr {
	__u8 a[16];
};

/* LPM key for allow/deny lists. */
struct av_lpm_key {
	__u32 prefixlen;
	__u8 a[16];
};

/* Per-source state for returning (T1) sources and the fixed baseline. */
struct av_src {
	__u64 tat;
	__u64 first_ns;
	__u64 last_ns;
	__u64 ban_until;
	__u32 strikes;
	__u32 queries;
};

/* Per-zone response counters written by the observer. */
struct av_zone_stat {
	__u64 resp;
	__u64 nx;
};

/* Count-Min Sketch window over T0 sources. */
struct av_sketch {
	__u32 c[AV_SKETCH_ROWS * AV_SKETCH_COLS];
};

/* Runtime policy written by the controller; field order is mirrored in crates/core. */
struct av_config {
	__u32 algo;
	__u32 mode;
	__u32 shadow;
	__u32 slip_k;
	__u32 epoch;
	__u32 t0_heavy;
	__u32 promote_min;
	__u32 promote_max;
	__u32 strikes_ban;
	__u32 cost_any;
	__u32 cost_do;
	__u32 cost_big;
	__u32 learn_in_calm;
	__u32 pad;
	__u64 pool_ns[AV_TIERS];
	__u64 pool_burst_ns[AV_TIERS];
	__u64 src_ns[AV_TIERS];
	__u64 src_burst_ns;
	__u64 pfx_ns;
	__u64 pfx_burst_ns;
	__u64 promo_ns;
	__u64 promo_burst_ns;
	__u64 ban_ns;
	__u64 t2_ttl_ns;
};

#define AV_CONFIG_SIZE 184

#endif /* AVICENNIA_SHARED_H */
