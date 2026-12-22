// SPDX-License-Identifier: GPL-2.0
/* Avicennia datapath entry point: one XDP ingress program and one tc egress observer. */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>

#include "shared.h"
#include "admit.h"
#include "observe.h"

_Static_assert(sizeof(struct av_config) == AV_CONFIG_SIZE, "av_config layout changed");

char LICENSE[] SEC("license") = "GPL";
