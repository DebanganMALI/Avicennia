/* SPDX-License-Identifier: GPL-2.0 */
/* Prices a query by the work it asks of the server. */
#ifndef AVICENNIA_COST_H
#define AVICENNIA_COST_H

#include "maps.h"
#include "parse.h"

/* Predicted work of a query in cost units: qtype, DO bit and the zone's NXDOMAIN multiplier. */
static __always_inline __u32 av_cost(const struct av_config *cfg, const struct av_pkt *p)
{
	__u32 c = 1;
	__u16 t = p->qtype;

	if (t == 255)
		c *= cfg->cost_any ? cfg->cost_any : 1;
	else if (t == 16 || t == 46 || t == 48 || t == 43 || t == 99)
		c *= cfg->cost_big ? cfg->cost_big : 1;
	if (p->do_bit)
		c *= cfg->cost_do ? cfg->cost_do : 1;

	__u32 zone = p->zone;
	__u32 *zm = bpf_map_lookup_elem(&av_zone_cost, &zone);
	if (zm && *zm > 1)
		c *= *zm;
	return c > AV_MAX_COST ? AV_MAX_COST : c;
}

#endif /* AVICENNIA_COST_H */
