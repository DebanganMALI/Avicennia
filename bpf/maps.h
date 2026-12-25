/* SPDX-License-Identifier: GPL-2.0 */
/* BPF maps shared by the XDP admission program and the tc observer; all pinned by name. */
#ifndef AVICENNIA_MAPS_H
#define AVICENNIA_MAPS_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "shared.h"
#include "parse.h"

/* Slots after the three tier pools. */
#define AV_POOL_PROMO 3
#define AV_POOL_FIXED 4
#define AV_POOL_LOCAL 5
#define AV_POOL_SLOTS 8

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct av_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct av_secret);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_secret SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, AV_POOL_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_pools SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, AV_REASON_MAX);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, AV_OBS_MAX);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_obs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, AV_T1_MAX);
	__type(key, struct av_addr);
	__type(value, struct av_src);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_t1 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, AV_T1_MAX);
	__type(key, struct av_addr);
	__type(value, struct av_src);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_fixed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, AV_T2_MAX);
	__type(key, struct av_addr);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_t2 SEC(".maps");

/* Per-source GCRA state for proven (T2) sources. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, AV_T2_MAX);
	__type(key, struct av_addr);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_t2_tat SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, AV_PFX_MAX);
	__type(key, struct av_addr);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_pfx SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct av_sketch);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_sketch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, AV_ZONE_MAX);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_zone_cost SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, AV_ZONE_MAX);
	__type(key, __u32);
	__type(value, struct av_zone_stat);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_zone_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, AV_LIST_MAX);
	__type(key, struct av_lpm_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_allow SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, AV_LIST_MAX);
	__type(key, struct av_lpm_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_deny SEC(".maps");

/* Networks directly attached to the protected interface. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 64);
	__type(key, struct av_lpm_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} av_local SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} av_slip_ctr SEC(".maps");

/* Per-CPU copy of the DNS section. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct av_scratch);
} av_buf SEC(".maps");

/* Adds n to one per-CPU stats counter. */
static __always_inline void av_count(__u32 reason, __u64 n)
{
	__u64 *v = bpf_map_lookup_elem(&av_stats, &reason);
	if (v)
		*v += n;
}

/* Adds one to one per-CPU observer counter. */
static __always_inline void av_obs_count(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&av_obs, &idx);
	if (v)
		*v += 1;
}

#endif /* AVICENNIA_MAPS_H */
