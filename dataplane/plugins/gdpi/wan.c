/*
 * gdpi multi-WAN: Internet links pinned per connection (ADR-0073, DP-18).
 *
 * The agent gives gdpi the WAN links (gdpi_wan_links_set): each link's FIB table (a default
 * route via the link's gateway), its interface, weight, tier and health. On a flow's first
 * packet:
 *   - a flow arriving on a link's interface (a port forward) is pinned to that link for the
 *     other direction: replies leave by the link the connection came in on;
 *   - a flow whose destination resolves to the main table's default route goes to the
 *     Internet: it gets the link of the first policy route it matches (the route ACL, entry ->
 *     link), else one of the healthy links of the best tier, by weighted rendezvous hashing of
 *     its 5-tuple. The choice depends on the connection and the links only, so a flow gdpi
 *     forgot after its idle timeout gets the same link again, and a link that fails or comes
 *     back moves only the flows that pick it.
 *   - a link of tier 0 is reached by policy routes only, never by the weighted choice: the TLS
 *     inspection proxy's table (ADR-0181), whose default route leads to the proxy's TAP. With
 *     tier-0 links alone, flows that match no policy route stay unpinned.
 * Every packet of the pinned direction then gets sw_if_index[VLIB_TX] = the link's FIB index,
 * which ip4-lookup uses as the table to route in. IPv6 flows are pinned the same way, to the
 * links that carry IPv6 (up6: an IPv6 table of the same id with a default route, ADR-0171),
 * against the main IPv6 table's default route. Links change on the main thread under the
 * barrier; wan_gen counts the changes so a flow re-checks its link once per change: a flow on a
 * link that went down moves to a healthy one (new flows), or is unpinned (inbound flows).
 * Recovery moves nothing that is pinned.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/dpo/load_balance.h>
#include <math.h>

#include <gdpi/gdpi.h>

/* The slot of each route ACL entry's link (after links or routes change). Main thread. */
static void
gdpi_wan_route_resolve (gdpi_main_t *gm)
{
  vec_reset_length (gm->wan_route_links);
  gdpi_wan_route_t *r;
  vec_foreach (r, gm->wan_routes)
    {
      u8 v = GDPI_WAN_NONE;
      if (r->table_id != ~0)
	{
	  /* A link that is gone: an unused slot, so the route falls back as if it were down. */
	  v = GDPI_WAN_MAX_LINKS;
	  for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
	    if (gm->wan_links[s].in_use && gm->wan_links[s].table_id == r->table_id)
	      v = s;
	  if (r->no_fallback)
	    v |= GDPI_WAN_NO_FALLBACK;
	}
      vec_add1 (gm->wan_route_links, v);
    }
}

/* The FIB source gdpi locks the links' tables with (allocated once, main thread). */
static fib_source_t
gdpi_wan_fib_source (void)
{
  static fib_source_t src = FIB_SOURCE_INVALID;
  if (src == FIB_SOURCE_INVALID)
    src = fib_source_allocate ("gdpi-wan", FIB_SOURCE_PRIORITY_LOW, FIB_SOURCE_BH_SIMPLE);
  return src;
}

/* The main table's default route as forwarding resolves it (load-balance index), or ~0.
 * Main thread: after every link change and from the expiry process. */
static u32
gdpi_wan_default_lbi (gdpi_main_t *gm, fib_protocol_t proto)
{
  fib_prefix_t pfx = { .fp_proto = proto, .fp_len = 0 };
  u32 lbi = ~0;
  if (gm->wan_n_links)
    {
      fib_node_index_t fei = fib_table_lookup_exact_match (0, &pfx);
      if (fei != FIB_NODE_INDEX_INVALID)
	{
	  dpo_id_t dpo = DPO_INVALID;
	  fib_entry_contribute_forwarding (fei,
					   proto == FIB_PROTOCOL_IP6 ? FIB_FORW_CHAIN_TYPE_UNICAST_IP6 :
								       FIB_FORW_CHAIN_TYPE_UNICAST_IP4,
					   &dpo);
	  if (dpo.dpoi_type == DPO_LOAD_BALANCE)
	    lbi = dpo.dpoi_index;
	  dpo_reset (&dpo);
	}
    }
  return lbi;
}

void
gdpi_wan_refresh_default (gdpi_main_t *gm)
{
  gm->wan_default_lbi = gdpi_wan_default_lbi (gm, FIB_PROTOCOL_IP4);
  gm->wan_default_lbi6 = gdpi_wan_default_lbi (gm, FIB_PROTOCOL_IP6);
}

/* Replaces the links. A link keeps its slot (and its pinned flows) when its table stays the
 * same; links no longer listed free theirs. Main thread, under the barrier. */
int
gdpi_wan_links_set (gdpi_main_t *gm, gdpi_wan_link_t *links, clib_error_t **err)
{
  u32 n = vec_len (links);
  if (n > GDPI_WAN_MAX_LINKS)
    {
      *err = clib_error_return (0, "at most %u links", GDPI_WAN_MAX_LINKS);
      return -1;
    }
  u8 slot_of[GDPI_WAN_MAX_LINKS];
  u8 taken[GDPI_WAN_MAX_LINKS] = { 0 };
  for (u32 i = 0; i < n; i++)
    {
      gdpi_wan_link_t *l = links + i;
      if ((l->tier && l->weight == 0) || l->weight > 1000)
	{
	  *err = clib_error_return (0, "link %u: weight 1-1000 (tier 0, policy routes only: 0-1000)", i);
	  return -1;
	}
      l->fib_index = fib_table_find (FIB_PROTOCOL_IP4, l->table_id);
      if (l->fib_index == ~0)
	{
	  *err = clib_error_return (0, "link %u: no IPv4 table %u", i, l->table_id);
	  return -1;
	}
      l->fib_index6 = l->up6 ? fib_table_find (FIB_PROTOCOL_IP6, l->table_id) : ~0;
      if (l->up6 && l->fib_index6 == ~0)
	{
	  *err = clib_error_return (0, "link %u: no IPv6 table %u", i, l->table_id);
	  return -1;
	}
      for (u32 j = 0; j < i; j++)
	if (links[j].table_id == l->table_id)
	  {
	    *err = clib_error_return (0, "links %u and %u share table %u", j, i, l->table_id);
	    return -1;
	  }
      slot_of[i] = GDPI_WAN_NONE;
      for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
	if (gm->wan_links[s].in_use && gm->wan_links[s].table_id == l->table_id)
	  {
	    slot_of[i] = s;
	    taken[s] = 1;
	  }
    }
  for (u32 i = 0; i < n; i++)
    if (slot_of[i] == GDPI_WAN_NONE)
      for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
	if (!taken[s] && !gm->wan_links[s].in_use)
	  {
	    slot_of[i] = s;
	    taken[s] = 1;
	    break;
	  }
  /* A removed link's slot can only be reused after a change (flows on it re-check first). */
  for (u32 i = 0; i < n; i++)
    if (slot_of[i] == GDPI_WAN_NONE)
      for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
	if (!taken[s])
	  {
	    slot_of[i] = s;
	    taken[s] = 1;
	    break;
	  }

  gdpi_wan_link_t old[GDPI_WAN_MAX_LINKS];
  clib_memcpy (old, gm->wan_links, sizeof (old));
  for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
    {
      gdpi_wan_link_t *o = gm->wan_links + s;
      if (o->in_use && !taken[s])
	{
	  fib_table_unlock (o->fib_index, FIB_PROTOCOL_IP4, gdpi_wan_fib_source ());
	  if (o->fib_index6 != ~0)
	    fib_table_unlock (o->fib_index6, FIB_PROTOCOL_IP6, gdpi_wan_fib_source ());
	}
      if (!taken[s])
	clib_memset (o, 0, sizeof (*o));
    }
  vec_validate_init_empty (gm->wan_by_sw_if, 0, 0);
  vec_zero (gm->wan_by_sw_if);
  for (u32 i = 0; i < n; i++)
    {
      gdpi_wan_link_t *d = gm->wan_links + slot_of[i], *l = links + i;
      if (d->in_use && d->fib_index != l->fib_index)
	fib_table_unlock (d->fib_index, FIB_PROTOCOL_IP4, gdpi_wan_fib_source ());
      if (!d->in_use || d->fib_index != l->fib_index)
	fib_table_lock (l->fib_index, FIB_PROTOCOL_IP4, gdpi_wan_fib_source ());
      u32 old6 = d->in_use ? d->fib_index6 : ~0;
      if (old6 != l->fib_index6)
	{
	  if (old6 != ~0)
	    fib_table_unlock (old6, FIB_PROTOCOL_IP6, gdpi_wan_fib_source ());
	  if (l->fib_index6 != ~0)
	    fib_table_lock (l->fib_index6, FIB_PROTOCOL_IP6, gdpi_wan_fib_source ());
	}
      d->fib_index6 = l->fib_index6;
      d->up6 = l->up6;
      d->in_use = 1;
      d->table_id = l->table_id;
      d->fib_index = l->fib_index;
      d->sw_if_index = l->sw_if_index;
      d->weight = l->weight;
      d->tier = l->tier;
      d->up = l->up;
      if (l->sw_if_index != ~0)
	{
	  vec_validate_init_empty (gm->wan_by_sw_if, l->sw_if_index, 0);
	  gm->wan_by_sw_if[l->sw_if_index] = slot_of[i] + 1;
	}
    }
  gm->wan_n_links = n;
  gdpi_wan_route_resolve (gm);
  if (memcmp (old, gm->wan_links, sizeof (old)))
    gm->wan_gen++;
  gdpi_wan_refresh_default (gm);
  return 0;
}

/* The route ACL (policy routes, ADR-0073 §3): routes[entry] names the entry's link by table.
 * acl_index ~0 removes it. Main thread, barrier. */
int
gdpi_wan_route_set (gdpi_main_t *gm, u32 acl_index, gdpi_wan_route_t *routes, clib_error_t **err)
{
  gdpi_ips_t *v = gm->wan_route;
  int rv = gdpi_point_set (&v, 0, 0, acl_index != ~0, acl_index, err);
  gm->wan_route = v;
  if (rv)
    return rv;
  vec_free (gm->wan_routes);
  if (acl_index != ~0)
    gm->wan_routes = vec_dup (routes);
  gdpi_wan_route_resolve (gm);
  gm->wan_gen++;
  return 0;
}

/* A uniform (0, 1) number from the flow and a link slot (splitmix64). */
static_always_inline f64
gdpi_wan_unit (u64 h, u32 slot)
{
  u64 z = h + (slot + 1) * 0x9e3779b97f4a7c15ULL;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  z ^= z >> 31;
  return ((f64) (z >> 11) + 0.5) / (f64) (1ULL << 53);
}

/* Whether a link can carry flow f now: in use, healthy, and carrying its family. */
static_always_inline int
gdpi_wan_usable (const gdpi_wan_link_t *l, const gdpi_flow_t *f)
{
  return l->in_use && l->up && (!f->is_ip6 || l->up6);
}

/* Weighted rendezvous choice among the usable links of the best tier; GDPI_WAN_NONE when no
 * link is. Worker context. */
static u8
gdpi_wan_pick (gdpi_main_t *gm, gdpi_flow_t *f)
{
  u8 best_tier = 0xff;
  for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
    {
      gdpi_wan_link_t *l = gm->wan_links + s;
      if (l->tier && gdpi_wan_usable (l, f) && l->tier < best_tier) /* tier 0: policy routes only */
	best_tier = l->tier;
    }
  if (best_tier == 0xff)
    return GDPI_WAN_NONE;
  u64 a0 = f->addr[0].ip4.as_u32, a1 = f->addr[1].ip4.as_u32;
  if (f->is_ip6)
    {
      a0 = f->addr[0].ip6.as_u64[0] ^ f->addr[0].ip6.as_u64[1];
      a1 = f->addr[1].ip6.as_u64[0] ^ f->addr[1].ip6.as_u64[1];
      a0 ^= a0 >> 32;
      a1 ^= a1 >> 32;
    }
  u64 h = ((a0 & 0xffffffff) << 32 | (a1 & 0xffffffff)) ^
	  ((u64) f->port[0] << 40 | (u64) f->port[1] << 24 | f->proto) * 0xff51afd7ed558ccdULL;
  f64 best = -1;
  u8 pick = GDPI_WAN_NONE;
  for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
    {
      gdpi_wan_link_t *l = gm->wan_links + s;
      if (!gdpi_wan_usable (l, f) || l->tier != best_tier)
	continue;
      f64 score = (f64) l->weight / -log (gdpi_wan_unit (h, s));
      if (score > best)
	{
	  best = score;
	  pick = s;
	}
    }
  return pick;
}

/* The link of an outbound flow: its policy route's link when up, else (unless the route
 * forbids it) the weighted choice. */
static_always_inline u8
gdpi_wan_choose (gdpi_main_t *gm, gdpi_flow_t *f)
{
  if (f->wan_route != GDPI_WAN_NONE)
    {
      u8 s = f->wan_route & ~GDPI_WAN_NO_FALLBACK;
      if (s < GDPI_WAN_MAX_LINKS && gdpi_wan_usable (gm->wan_links + s, f))
	return s;
      if (f->wan_route & GDPI_WAN_NO_FALLBACK)
	return GDPI_WAN_DROP;
    }
  return gdpi_wan_pick (gm, f);
}

/* A new flow: pinned or not (see the top). gdpi does not inspect NAT outside interfaces
 * (ADR-0032), so a flow that came in by a link is first seen at the output of an inside
 * interface; the buffer still names the interface it arrived on. Outbound flows are decided
 * at an input only: pinning acts there. Worker context. */
void
gdpi_wan_decide (gdpi_main_t *gm, gdpi_flow_t *f, vlib_buffer_t *b, int is_output)
{
  f->wan_link = GDPI_WAN_NONE;
  f->wan_route = GDPI_WAN_NONE;
  f->wan_kind = GDPI_WAN_KIND_NONE;
  f->wan_gen = gm->wan_gen;
  u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
  if (rx < vec_len (gm->wan_by_sw_if) && gm->wan_by_sw_if[rx])
    {
      u8 s = gm->wan_by_sw_if[rx] - 1;
      if (gdpi_wan_usable (gm->wan_links + s, f))
	{
	  f->wan_link = s;
	  f->wan_kind = GDPI_WAN_KIND_IN;
	}
      return;
    }
  if (is_output)
    return;
  /* Only flows routed in the main table to its default route go to the Internet. */
  if (f->is_ip6)
    {
      if (gm->wan_default_lbi6 == ~0 || ip6_fib_table_get_index_for_sw_if_index (rx) != 0)
	return;
      if (ip6_fib_table_fwding_lookup (0, &f->addr[1].ip6) != gm->wan_default_lbi6)
	return;
    }
  else
    {
      if (gm->wan_default_lbi == ~0 || ip4_fib_table_get_index_for_sw_if_index (rx) != 0)
	return;
      if (ip4_fib_forwarding_lookup (0, &f->addr[1].ip4) != gm->wan_default_lbi)
	return;
    }
  f->wan_kind = GDPI_WAN_KIND_OUT;
  if (gm->wan_route && gm->wan_route[0].lc_index != ~0)
    {
      u32 acl_match, entry;
      if (gdpi_wan_route_match (gm, f, &acl_match, &entry) && entry < vec_len (gm->wan_route_links))
	f->wan_route = gm->wan_route_links[entry];
    }
  f->wan_link = gdpi_wan_choose (gm, f);
}

/* After the links changed: an outbound flow on a link that is gone or down moves to a healthy
 * one (and one that had none gets one); an inbound flow whose link is down is unpinned. Worker
 * context. */
void
gdpi_wan_recheck (gdpi_main_t *gm, gdpi_flow_t *f)
{
  f->wan_gen = gm->wan_gen;
  u8 s = f->wan_link;
  if (s < GDPI_WAN_MAX_LINKS && gdpi_wan_usable (gm->wan_links + s, f))
    return;
  if (f->wan_kind == GDPI_WAN_KIND_OUT)
    f->wan_link = gdpi_wan_choose (gm, f);
  else
    f->wan_link = GDPI_WAN_NONE;
}

void
gdpi_show_wan (vlib_main_t *vm, gdpi_main_t *gm)
{
  u64 flows[GDPI_WAN_MAX_LINKS] = { 0 }, dropped = 0;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
	flows[s] += pt->wan_flows[s];
      dropped += pt->wan_dropped;
    }
  vlib_cli_output (vm, "multi-WAN: %u links, generation %u, default route %s, IPv6 %s",
		   gm->wan_n_links, gm->wan_gen, gm->wan_default_lbi == ~0 ? "none" : "present",
		   gm->wan_default_lbi6 == ~0 ? "none" : "present");
  for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
    {
      gdpi_wan_link_t *l = gm->wan_links + s;
      if (!l->in_use)
	continue;
      vlib_cli_output (vm, "  [%u] table %u (fib %u, ip6 %d) sw_if_index %d weight %u tier %u %s%s  flows %llu",
		       s, l->table_id, l->fib_index, l->up6 ? (int) l->fib_index6 : -1,
		       (int) l->sw_if_index, l->weight, l->tier, l->up ? "up" : "DOWN",
		       l->up6 ? " ip6" : "", flows[s]);
    }
  vlib_cli_output (vm, "  route ACL %d, %u entries; packets dropped (link down, no fallback) %llu",
		   gm->wan_route ? (int) gm->wan_route[0].acl_index : -1,
		   vec_len (gm->wan_route_links), dropped);
}

void
gdpi_wan_counters (gdpi_main_t *gm, u64 *flows)
{
  clib_memset (flows, 0, GDPI_WAN_MAX_LINKS * sizeof (u64));
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
      flows[s] += pt->wan_flows[s];
}
