/*
 * gdpi graph nodes: gdpi-ip4-input (ip4-unicast arc) and gdpi-ip4-output (ip4-output arc).
 * Enabled together on an interface, they see both directions of every flow through it. With
 * workers, packets are handed off to the flow's owner thread (gdpi_owner_thread, DPI-07).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/adj/adj.h>
#include <vppinfra/bihash_16_8.h>
#include <vlib/buffer_node.h>
#include <strings.h>

#include <gdpi/gdpi.h>
#include <gdpi/appid.h>

typedef struct
{
  u32 sw_if_index;
  u32 flow_index;
  u16 master, app;
  u16 handoff; /* owner thread when handed off, else ~0 */
  u8 done, new_flow;
} gdpi_trace_t;

static u8 *
format_gdpi_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  gdpi_trace_t *t = va_arg (*args, gdpi_trace_t *);
  if (t->handoff != (u16) ~0)
    return format (s, "gdpi: sw_if_index %u handoff to thread %u", t->sw_if_index, t->handoff);
  return format (s, "gdpi: sw_if_index %u flow %u%s master %u app %u%s", t->sw_if_index,
		 t->flow_index, t->new_flow ? " (new)" : "", t->master, t->app,
		 t->done ? " classified" : "");
}

#define foreach_gdpi_error                                                                        \
  _ (INSPECTED, inspected, INFO, "packets inspected (extractors, nDPI)")                         \
  _ (BYPASSED, bypassed, INFO, "packets of classified flows")                                     \
  _ (NEW_FLOW, new_flow, INFO, "new flows")                                                       \
  _ (TABLE_FULL, table_full, WARN, "flow table full, not tracked")                                \
  _ (MEM_CAPPED, mem_capped, WARN, "nDPI memory budget used up, flow not classified")            \
  _ (NOT_IP4_L4, not_ip4_l4, INFO, "not TCP/UDP/ICMP or a non-first fragment")                  \
  _ (HANDOFF, handoff, INFO, "packets handed off to the flow's owner thread")                   \
  _ (BLOCKED, blocked, INFO, "packets of blocked flows (application, alert or address)")       \
  _ (QOS_DROPPED, qos_dropped, INFO, "packets above a bandwidth limit (ADR-0057)")              \
  _ (WAN_DROPPED, wan_dropped, INFO, "packets of a policy route whose link is down (ADR-0073)") \
  _ (CONGESTION_DROP, congestion_drop, ERROR, "handoff queue full, packet dropped")

typedef enum
{
  GDPI_NEXT_DROP,
  GDPI_N_NEXT,
} gdpi_next_t;

typedef enum
{
#define _(sym, name, sev, str) GDPI_ERROR_##sym,
  foreach_gdpi_error
#undef _
    GDPI_N_ERROR,
} gdpi_error_t;

/* Counters, not errors: informational except a full table (show errors / stats segment). */
static vlib_error_desc_t gdpi_error_counters[] = {
#define _(sym, n, sev, str) { .name = #n, .desc = str, .severity = VL_COUNTER_SEVERITY_##sev },
  foreach_gdpi_error
#undef _
};

/* Gencore's extractors named the flow (ADR-0128): count how nDPI's names compare. Host names
 * are compared as stored (lower case, cut to GDPI_HOST_LEN - 1). */
static void
gdpi_meta_compare (gdpi_per_thread_t *pt, gdpi_flow_t *f, const char *host, const char *ja4)
{
  char h[GDPI_HOST_LEN];
  u32 n = 0;
  for (; host && host[n] && n < GDPI_HOST_LEN - 1; n++)
    h[n] = (host[n] >= 'A' && host[n] <= 'Z') ? host[n] + ('a' - 'A') : host[n];
  h[n] = 0;
  if (f->host[0] && h[0])
    pt->meta[strcasecmp (f->host, h) ? GDPI_META_HOST_DIFFER : GDPI_META_HOST_SAME]++; /* a DHCP name keeps its case */
  else if (f->host[0] || h[0])
    pt->meta[f->host[0] ? GDPI_META_HOST_GENCORE : GDPI_META_HOST_NDPI]++;
  if (f->ja4[0] && ja4)
    pt->meta[strncmp (f->ja4, ja4, GDPI_JA4_LEN) ? GDPI_META_JA4_DIFFER : GDPI_META_JA4_SAME]++;
  else if (f->ja4[0] || ja4)
    pt->meta[f->ja4[0] ? GDPI_META_JA4_GENCORE : GDPI_META_JA4_NDPI]++;
}

/* A packet of a flow still classifying: Gencore's extractors (ADR-0128). On a result, its host
 * name (and the URL categories of the whole name) and JA4 are the flow's, and for TLS, QUIC, DNS
 * and DHCP the result is the classification (DPI-11, ADR-0137: the nDPI gdpi links has no
 * dissectors for them). Returns 1 with *p filled when the flow is classified. */
static_always_inline int
gdpi_meta_feed (gdpi_per_thread_t *pt, gdpi_flow_t *f, const u8 *l3p, i32 avail, i32 l4, u16 l3_len, u8 dir,
		u8 proto, ndpi_protocol *p)
{
  if (f->meta.state >= GM_FLOW_DONE || (proto != IP_PROTOCOL_TCP && proto != IP_PROTOCOL_UDP))
    return 0;
  i32 end = clib_min (avail, (i32) l3_len), pay;
  u32 seq = 0;
  if (proto == IP_PROTOCOL_TCP)
    {
      if (l4 + 20 > end)
	return 0;
      pay = l4 + (l3p[l4 + 12] >> 4) * 4;
      seq = clib_net_to_host_u32 (*(u32u *) (l3p + l4 + 4));
    }
  else
    pay = l4 + 8;
  if (pay >= end)
    return 0;
  gm_hello_t h;
  int named;
  u16 sport = clib_net_to_host_u16 (*(u16u *) (l3p + l4)), dport = clib_net_to_host_u16 (*(u16u *) (l3p + l4 + 2));
  int classified = gdpi_appid_packet (pt->ndpi, f->nf, &f->meta, dir, proto, sport, dport, seq, l3p + pay,
				      (size_t) (end - pay), &h, &named, p);
  if (named == 2)
    {
      /* The server's certificate named the flow (DPI-12): its name when the hello had none. */
      if (!f->host[0] && h.host[0])
	{
	  f->web_mask = gdpi_url_lookup (&gdpi_main, h.host);
	  strncpy (f->host, h.host, GDPI_HOST_LEN - 1);
	  f->host[GDPI_HOST_LEN - 1] = 0;
	}
    }
  else if (named)
    {
      f->meta_done = 1;
      f->host[0] = f->ja4[0] = 0;
      if (h.host[0])
	{
	  f->web_mask = gdpi_url_lookup (&gdpi_main, h.host);
	  strncpy (f->host, h.host, GDPI_HOST_LEN - 1);
	  f->host[GDPI_HOST_LEN - 1] = 0;
	}
      if (h.ja4[0])
	clib_memcpy_fast (f->ja4, h.ja4, GDPI_JA4_LEN + 1);
    }
  pt->meta[GDPI_META_APPID] += classified;
  return classified;
}

static_always_inline void
gdpi_finish (gdpi_per_thread_t *pt, gdpi_flow_t *f, ndpi_protocol p, u8 gave_up)
{
  f->master = p.proto.master_protocol;
  f->app = p.proto.app_protocol;
  /* Per-application counters (ADR-0104): the flow's packets so far, then each one as it passes
   * (gdpi_flow_count). pt is the flow's thread; the main thread finishes a worker's flow only
   * under the barrier. */
  gdpi_main_t *gm = &gdpi_main;
  u32 ai = f->app ? f->app : f->master;
  f->app_index = ai < gm->n_apps ? ai : 0;
  u32 ti = pt - gm->per_thread;
  vlib_increment_simple_counter (&gm->app_flows, ti, f->app_index, 1);
  vlib_increment_combined_counter (&gm->app_traffic, ti, f->app_index, f->packets[0] + f->packets[1],
				   f->bytes[0] + f->bytes[1]);
  f->category = p.category;
  f->breed = p.breed;
  f->done = 1;
  f->gave_up = gave_up;
  if (f->nf)
    {
      char *host = ndpi_get_flow_name (f->nf);
      const char *ja4 = 0;
      /* protos is a union: tls_quic is only valid for protocols nDPI dissects as TLS or QUIC. */
      u16 m = f->master, a = f->app;
      if ((m == NDPI_PROTOCOL_TLS || m == NDPI_PROTOCOL_QUIC || m == NDPI_PROTOCOL_DTLS || a == NDPI_PROTOCOL_TLS ||
	   a == NDPI_PROTOCOL_QUIC || a == NDPI_PROTOCOL_DTLS) &&
	  f->nf->protos.tls_quic.client_hello_processed && f->nf->protos.tls_quic.ja4_client[0])
	ja4 = f->nf->protos.tls_quic.ja4_client;
      if (f->meta_done)
	gdpi_meta_compare (pt, f, host, ja4);
      else
	{
	  /* Gencore's extractors found nothing (or are off): nDPI's names (ADR-0128). */
	  if (host && host[0])
	    {
	      f->web_mask = gdpi_url_lookup (&gdpi_main, host); /* the whole name, before truncation */
	      strncpy (f->host, host, GDPI_HOST_LEN - 1);
	      f->host[GDPI_HOST_LEN - 1] = 0;
	    }
	  if (ja4)
	    {
	      clib_memcpy_fast (f->ja4, ja4, GDPI_JA4_LEN);
	      f->ja4[GDPI_JA4_LEN] = 0;
	    }
	  pt->meta[GDPI_META_HOST_NDPI] += f->host[0] != 0;
	  pt->meta[GDPI_META_JA4_NDPI] += f->ja4[0] != 0;
	}
      f->risk = f->nf->risk;
      ndpi_free_flow (f->nf);
      f->nf = 0;
    }
  gm_flow_free (&f->meta);
  if (gave_up)
    pt->gave_up++;
  else
    pt->classified++;
}

/* The flow ends before classification finished: take nDPI's guess (its end record carries it,
 * ADR-0101). Main thread, under the barrier. */
void
gdpi_flow_giveup (gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  ndpi_protocol p;
  if (!f->done && f->nf)
    {
      if (gdpi_appid_pending (pt->ndpi, &f->meta, &p))
	gdpi_finish (pt, f, p, 0); /* waiting for the certificate: the protocol the hello named */
      else
	gdpi_finish (pt, f, ndpi_detection_giveup (pt->ndpi, f->nf), 1);
    }
}

/* A DHCP message or DNS response (ADR-0129): exported as its own record, whether or not the flow
 * is still classifying. Ports are network order. */
/* UDP 67 or 68, network order. */
static_always_inline int
gdpi_dhcp_port (u16 port)
{
  return port == clib_host_to_net_u16 (67) || port == clib_host_to_net_u16 (68);
}

/* Returns 1 when a record was written: the frame's end then sends it (a DNS answer alone in a
 * frame waited in the buffer for the worker's next flow record). */
static_always_inline u32
gdpi_meta_export (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f, const u8 *l3p, i32 avail,
		  i32 l4, u16 l3_len, int is_ip6, u16 sport, u16 dport)
{
  u16 s = clib_net_to_host_u16 (sport), d = clib_net_to_host_u16 (dport);
  int dhcp = (s == 67 || s == 68) && (d == 67 || d == 68);
  if (s != 53 && !dhcp)
    return 0;
  i32 end = clib_min (avail, (i32) l3_len), pay = l4 + 8;
  if (pay >= end)
    return 0;
  if (!gdpi_export_meta (vm, f, l3p, is_ip6, s, d, l3p + pay, (u32) (end - pay)))
    return 0;
  pt->meta_exported[!dhcp]++;
  return 1;
}

/* Classification is final: record it and export it (one IPFIX record per flow). */
static_always_inline void
gdpi_done (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f, ndpi_protocol p, u8 gave_up,
	   u32 *exported)
{
  gdpi_finish (pt, f, p, gave_up);
  if (!f->blocked && gdpi_policy_blocks (&gdpi_main, f))
    {
      f->blocked = GDPI_BLOCK_APP;
      pt->blocked++;
    }
  gdpi_export_flow (vm, pt, f);
  pt->exported++;
  (*exported)++;
}

/* Classification cut short on the main thread, under the barrier, because the nDPI modules are
 * being replaced (custom protocols, ADR-0120): nDPI's guess, the policy verdict and the
 * classification record, as when a flow reaches the packet limit. */
void
gdpi_flow_settle (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  u32 exported = 0;
  ndpi_protocol p;
  if (!f->done && f->nf)
    {
      if (gdpi_appid_pending (pt->ndpi, &f->meta, &p))
	gdpi_done (vm, pt, f, p, 0, &exported);
      else
	gdpi_done (vm, pt, f, ndpi_detection_giveup (pt->ndpi, f->nf), 1, &exported);
    }
}

static_always_inline void
gdpi_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, int is_output,
	    u32 flow_index, gdpi_flow_t *f, u8 new_flow, u16 handoff)
{
  if (PREDICT_TRUE (!(node->flags & VLIB_NODE_FLAG_TRACE) || !(b->flags & VLIB_BUFFER_IS_TRACED)))
    return;
  gdpi_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
  t->sw_if_index = vnet_buffer (b)->sw_if_index[is_output ? VLIB_TX : VLIB_RX];
  t->flow_index = flow_index;
  t->new_flow = new_flow;
  t->handoff = handoff;
  t->master = f ? f->master : 0;
  t->app = f ? f->app : 0;
  t->done = f ? f->done : 0;
}

/* Record the initiator's MAC address when it is on-link where the flow arrived (ADR-0170 §1): its
 * address resolves, in the receiving interface's table, to that interface's connected subnet (a
 * glean) or to a neighbour adjacency for the address itself. A host behind a router on the LAN
 * arrives with the router's MAC and resolves via the router, so it keeps its address. */
static_always_inline void
gdpi_flow_mac (gdpi_flow_t *f, vlib_buffer_t *b, int is_ip6)
{
  if (!(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID) ||
      (i32) vnet_buffer (b)->l2_hdr_offset + (i32) sizeof (ethernet_header_t) > b->current_data)
    return;
  u32 sw = vnet_buffer (b)->sw_if_index[VLIB_RX];
  index_t lbi;
  if (is_ip6)
    {
      if (sw >= vec_len (ip6_main.fib_index_by_sw_if_index))
	return;
      lbi = ip6_fib_table_fwding_lookup (ip6_main.fib_index_by_sw_if_index[sw], &f->addr[0].ip6);
    }
  else
    {
      if (sw >= vec_len (ip4_main.fib_index_by_sw_if_index))
	return;
      lbi = ip4_fib_forwarding_lookup (ip4_main.fib_index_by_sw_if_index[sw], &f->addr[0].ip4);
    }
  const load_balance_t *lb = load_balance_get (lbi);
  const dpo_id_t *d = load_balance_get_bucket_i (lb, 0);
  if (d->dpoi_type != DPO_ADJACENCY_GLEAN && d->dpoi_type != DPO_ADJACENCY &&
      d->dpoi_type != DPO_ADJACENCY_INCOMPLETE)
    return;
  const ip_adjacency_t *adj = adj_get (d->dpoi_index);
  if (adj->rewrite_header.sw_if_index != sw)
    return;
  if (d->dpoi_type != DPO_ADJACENCY_GLEAN &&
      !ip46_address_is_equal (&adj->sub_type.nbr.next_hop, &f->addr[0]))
    return;
  const ethernet_header_t *e = ethernet_buffer_get_header (b);
  if (e->src_address[0] & 1)
    return; /* multicast: not a station */
  clib_memcpy_fast (f->mac, e->src_address, sizeof (f->mac));
  f->mac_ok = 1;
}

/*
 * Each packet either stays (inspected here, then the next feature) or is handed off to the
 * owner thread's instance of this node. A handed-off packet has not advanced on the feature arc
 * (vnet_feature_next is only called for packets that stay), so on the owner it continues exactly
 * as if it had arrived there.
 */
static_always_inline uword
gdpi_node_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, int is_output,
		  int is_ip6)
{
  gdpi_main_t *gm = &gdpi_main;
  gdpi_per_thread_t *pt = vec_elt_at_index (gm->per_thread, vm->thread_index);
  u32 n_vectors = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  u32 stay[VLIB_FRAME_SIZE], away[VLIB_FRAME_SIZE];
  u16 nexts[VLIB_FRAME_SIZE], owners[VLIB_FRAME_SIZE];
  u32 n_stay = 0, n_away = 0;
  f64 now = vlib_time_now (vm);
  u64 now_ms = (u64) (unix_time_now () * 1e3);
  u32 inspected = 0, bypassed = 0, new_flows = 0, full = 0, other = 0, exported = 0, blocked = 0,
      qos_dropped = 0, capped = 0;

  vlib_get_buffers (vm, from, bufs, n_vectors);

  for (u32 i = 0; i < n_vectors; i++)
    {
      vlib_buffer_t *b0 = bufs[i];
      u32 flow_index = ~0;
      u8 new_flow = 0, qos_drop = 0, wan_drop = 0;
      gdpi_flow_t *f = 0;

      if (is_output && (b0->flags & (GDPI_BUFFER_F_INSPECTED | VNET_BUFFER_F_FLOW_REPORT)))
	goto next; /* seen at ingress already, or our own (or flowprobe's) IPFIX export */

      u32 l3 = is_output ? vnet_buffer (b0)->ip.save_rewrite_length : 0;
      u8 *l3p = (u8 *) vlib_buffer_get_current (b0) + l3;
      ip4_header_t *ip = (ip4_header_t *) l3p;   /* is_ip6 == 0 */
      ip6_header_t *ip6 = (ip6_header_t *) l3p; /* is_ip6 == 1 */
      i32 avail = (i32) b0->current_length - (i32) l3;

      u16 sport, dport;
      u8 proto;
      i32 l4 = 0;
      if (is_ip6)
	{
	  if (PREDICT_FALSE (!gdpi_ip6_admit (l3p, avail, &proto, &sport, &dport, &l4)))
	    {
	      other++;
	      goto next;
	    }
	}
      else
	{
	  if (PREDICT_FALSE (!gdpi_ip4_admit (l3p, avail, &sport, &dport, &l4)))
	    {
	      other++;
	      goto next;
	    }
	  proto = ip->protocol;
	}

      clib_bihash_kv_16_8_t kv;
      clib_bihash_kv_40_8_t kv6;
      u16 owner;
      if (is_ip6)
	{
	  gdpi_make_key6 (&kv6, &ip6->src_address, &ip6->dst_address, sport, dport, proto);
	  owner = gdpi_owner_thread6 (gm, &kv6);
	}
      else
	{
	  gdpi_make_key (&kv, ip->src_address, ip->dst_address, sport, dport, proto);
	  owner = gdpi_owner_thread (gm, &kv);
	}
      if (owner != vm->thread_index)
	{
	  away[n_away] = from[i];
	  owners[n_away++] = owner;
	  gdpi_trace (vm, node, b0, is_output, ~0, 0, 0, owner);
	  continue;
	}
      if (!is_output)
	b0->flags |= GDPI_BUFFER_F_INSPECTED;

      if (is_ip6 ? clib_bihash_search_inline_40_8 (&pt->table6, &kv6) == 0 :
		   clib_bihash_search_inline_16_8 (&pt->table, &kv) == 0)
	{
	  flow_index = is_ip6 ? kv6.value : kv.value;
	  f = pool_elt_at_index (pt->flows, flow_index);
	}
      else
	{
	  if (pool_elts (pt->flows) >= gm->flows_per_thread)
	    {
	      pt->table_full++;
	      full++;
	      goto next;
	    }
	  pool_get_zero (pt->flows, f);
	  flow_index = f - pt->flows;
	  if (is_ip6)
	    {
	      f->addr[0].ip6 = ip6->src_address;
	      f->addr[1].ip6 = ip6->dst_address;
	      f->is_ip6 = 1;
	    }
	  else
	    {
	      f->addr[0].ip4 = ip->src_address; /* the pool zeroed the padding */
	      f->addr[1].ip4 = ip->dst_address;
	    }
	  f->port[0] = sport;
	  f->port[1] = dport;
	  f->proto = proto;
	  f->first_seen = now;
	  f->in_use = 1;
	  f->first_sw_if = vnet_buffer (b0)->sw_if_index[is_output ? VLIB_TX : VLIB_RX];
	  f->first_output = is_output;
	  /* The firewall's session id when gfw v2 judged the connection (FW-08): flow records, the
	   * session table and captures then share one key. Else gdpi's own, odd so it never
	   * equals an SFDP id (always even). */
	  f->session_id = gm->fw_session_id ? gm->fw_session_id (b0, is_ip6, proto, clib_net_to_host_u16 (sport),
								   clib_net_to_host_u16 (dport)) :
					      0;
	  if (!f->session_id)
	    f->session_id = ((u64) vm->thread_index << 56) | ((++pt->next_session << 1) & ((1ULL << 56) - 1)) | 1;
	  else
	    pt->fw_sessions++;
	  f->client = GDPI_CLIENT_NONE;
	  f->wan_link = f->wan_route = GDPI_WAN_NONE;
	  if (!is_output)
	    gdpi_flow_mac (f, b0, is_ip6);
	  gdpi_ips_decide (gm, f);
	  if (gm->wan_n_links) /* both families (ADR-0171) */
	    {
	      gdpi_wan_decide (gm, f, b0, is_output);
	      if (f->wan_link < GDPI_WAN_MAX_LINKS)
		pt->wan_flows[f->wan_link]++;
	    }
	  /* nDPI's memory budget (DPI-07, ADR-0175): over it, the flow is tracked (counters,
	   * records, limits by rule) but not classified, as when memory runs out. */
	  if (gm->ndpi_mem_cap && gm->ndpi_mem >= (i64) gm->ndpi_mem_cap)
	    {
	      f->nf = 0;
	      pt->mem_capped++;
	      capped++;
	    }
	  else
	    f->nf = ndpi_flow_malloc (SIZEOF_FLOW_STRUCT);
	  if (f->nf)
	    clib_memset (f->nf, 0, SIZEOF_FLOW_STRUCT);
	  else
	    f->done = f->gave_up = 1; /* out of memory: track, do not classify (nor block) */
	  if (is_ip6)
	    {
	      kv6.value = flow_index;
	      clib_bihash_add_del_40_8 (&pt->table6, &kv6, 1 /* add */);
	    }
	  else
	    {
	      kv.value = flow_index;
	      clib_bihash_add_del_16_8 (&pt->table, &kv, 1 /* add */);
	    }
	  pt->created++;
	  new_flows++;
	  new_flow = 1;
	}

      gdpi_addr_check (gm, pt, f);
      if (f->ips_mode != GDPI_IPS_UNDECIDED)
	{
	  u8 mode = f->ips_mode;
	  if (mode && (f->ips_bypass || gm->bypass_any))
	    mode = gdpi_ips_bypass (gm, pt, f);
	  b0->flags |= GDPI_BUFFER_F_IPS_DECIDED | (mode == 2 ? GDPI_BUFFER_F_IPS_INLINE :
						    mode == 1 ? GDPI_BUFFER_F_IPS_COPY :
								0);
	}
      u8 dir;
      u16 len;
      if (is_ip6)
	{
	  dir = !(ip6_address_is_equal (&ip6->src_address, &f->addr[0].ip6) && sport == f->port[0]);
	  len = sizeof (ip6_header_t) + clib_net_to_host_u16 (ip6->payload_length);
	}
      else
	{
	  dir = !(ip->src_address.as_u32 == f->addr[0].ip4.as_u32 && sport == f->port[0]);
	  len = clib_net_to_host_u16 (ip->length);
	}
      f->packets[dir]++;
      f->bytes[dir] += len;
      f->last_seen = now;
      if (PREDICT_FALSE (proto == IP_PROTOCOL_UDP && gm->export_ready &&
			 (sport == clib_host_to_net_u16 (53) || gdpi_dhcp_port (sport))))
	exported += gdpi_meta_export (vm, pt, f, l3p, avail, l4, len, is_ip6, sport, dport);
      if (f->done)
	vlib_increment_combined_counter (&gm->app_traffic, vm->thread_index, f->app_index, 1, len);
      if (proto == IP_PROTOCOL_TCP)
	{
	  u8 tf = gdpi_tcp_flags (l3p, avail, l4);
	  if (PREDICT_FALSE (tf & (TCP_FLAG_FIN | TCP_FLAG_RST)))
	    f->tcp_end |= (tf & TCP_FLAG_RST) ? GDPI_TCP_RST : dir ? GDPI_TCP_FIN1 : GDPI_TCP_FIN0;
	  else if (PREDICT_FALSE (f->tcp_end && (tf & TCP_FLAG_SYN)))
	    f->tcp_end = 0; /* the tuple is reused by a new connection before expiry */
	}

      if (!f->done)
	{
	  /* nDPI reads only this buffer: a chained jumbo frame is cut at the first segment. */
	  u16 plen = is_ip6 ? gdpi_ndpi_len6 (l3p, avail) : gdpi_ndpi_len (l3p, avail);
	  ndpi_protocol p;
	  inspected++;
	  /* Gencore's extractors before nDPI, which may change an IPv6 header in place. When they
	   * classify the flow (TLS, QUIC, DNS, DHCP), nDPI does not see the packet. */
	  if (gdpi_meta_feed (pt, f, l3p, avail, l4, len, dir, proto, &p))
	    gdpi_done (vm, pt, f, p, 0, &exported);
	  else if (gdpi_appid_waiting (&f->meta))
	    {
	      /* Waiting for the server's certificate (DPI-12): nDPI has nothing to add. */
	      if (f->packets[0] + f->packets[1] >= gm->max_packets && gdpi_appid_pending (pt->ndpi, &f->meta, &p))
		gdpi_done (vm, pt, f, p, 0, &exported);
	    }
	  else
	    {
	      u16 was = is_ip6 ? gdpi_ip6_fit (l3p, plen) : 0;
	      p = ndpi_detection_process_packet (pt->ndpi, f->nf, l3p, plen, now_ms, NULL);
	      if (is_ip6)
		gdpi_ip6_unfit (l3p, was);
	      if (p.state == NDPI_STATE_CLASSIFIED || p.state == NDPI_STATE_MONITORING)
		gdpi_done (vm, pt, f, p, 0, &exported);
	      else if (f->packets[0] + f->packets[1] >= gm->max_packets)
		gdpi_done (vm, pt, f, ndpi_detection_giveup (pt->ndpi, f->nf), 1, &exported);
	    }
	}
      else
	bypassed++;

      /* Multi-WAN (ADR-0073): the pinned direction routes in its link's table. */
      if (f->wan_kind != GDPI_WAN_KIND_NONE && !is_output && dir == f->wan_kind - 1)
	{
	  if (PREDICT_FALSE (f->wan_gen != gm->wan_gen))
	    {
	      u8 was = f->wan_link;
	      gdpi_wan_recheck (gm, f);
	      if (f->wan_link != was && f->wan_link < GDPI_WAN_MAX_LINKS)
		pt->wan_flows[f->wan_link]++;
	    }
	  if (f->wan_link < GDPI_WAN_MAX_LINKS)
	    vnet_buffer (b0)->sw_if_index[VLIB_TX] = is_ip6 ? gm->wan_links[f->wan_link].fib_index6 :
							       gm->wan_links[f->wan_link].fib_index;
	  else if (f->wan_link == GDPI_WAN_DROP)
	    wan_drop = 1;
	}

      /* Bandwidth limit and marking of the flow's rule (ADR-0057). */
      gdpi_qos_class_t *rc = 0; /* the rule's class, when the packet conforms to it */
      if (f->qos_class != GDPI_QOS_NONE && !f->blocked)
	{
	  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, f->qos_class);
	  if (PREDICT_TRUE (c->in_use))
	    {
	      if (c->rate[dir] > 0)
		{
		  if (f->qos_bucket == ~0 || f->qos_gen != gm->qos_gen)
		    gdpi_qos_resolve (gm, pt, f, now);
		  qos_drop = f->qos_bucket != ~0 &&
			     !gdpi_qos_take (gm, pt, f->qos_bucket, dir, len, now);
		}
	      if (qos_drop)
		vlib_increment_combined_counter (&gm->qos_dropped[dir], vm->thread_index,
						 f->qos_class, 1, len);
	      else
		rc = c;
	    }
	}

      /* The queue of the flow's initiator (ADR-0066 §1), spent besides the rule's budget: by its
       * address or, on-link, its MAC (ADR-0170 §2). */
      if (PREDICT_FALSE (f->queue_tgen != gm->queue_tgen))
	{
	  f->queue_class = gdpi_queue_lookup (gm, f, &f->queue_by_mac);
	  f->queue_tgen = gm->queue_tgen;
	  f->queue_bucket = ~0;
	}
      if (f->queue_class != GDPI_QOS_NONE && gm->n_queue_entries && !f->blocked && !qos_drop)
	{
	  gdpi_qos_class_t *q = vec_elt_at_index (gm->qos_classes, f->queue_class);
	  if (PREDICT_TRUE (q->in_use) && q->rate[dir] > 0)
	    {
	      if (f->queue_bucket == ~0 || f->queue_gen != gm->qos_gen)
		{
		  f->queue_gen = gm->qos_gen;
		  f->queue_bucket = gdpi_qos_resolve_class (gm, pt, f, f->queue_class, now);
		}
	      qos_drop = f->queue_bucket != ~0 &&
			 !gdpi_qos_take (gm, pt, f->queue_bucket, dir, len, now);
	      vlib_increment_combined_counter (qos_drop ? &gm->qos_dropped[dir] :
							  &gm->qos_passed[dir],
					       vm->thread_index, f->queue_class, 1, len);
	    }
	}

      if (rc && !qos_drop)
	{
	  if (rc->dscp != GDPI_QOS_NO_DSCP)
	    {
	      if (is_ip6)
		gdpi_qos_mark6 (ip6, rc->dscp);
	      else
		gdpi_qos_mark (ip, rc->dscp);
	    }
	  if (rc->priority != GDPI_QOS_NO_PRIORITY)
	    {
	      /* The rule's priority for the shaper (ADR-0059 §3). */
	      vnet_buffer2 (b0)->qos.bits = rc->priority;
	      vnet_buffer2 (b0)->qos.source = GDPI_GSHAPE_QOS_SOURCE;
	      b0->flags |= VNET_BUFFER_F_QOS_DATA_VALID;
	    }
	  vlib_increment_combined_counter (&gm->qos_passed[dir], vm->thread_index, f->qos_class,
					   1, len);
	}

      /* Live per-client counters (ADR-0064): what passes, so a limited client shows its limit.
       * IPv6 clients by their MAC when on-link (ADR-0170 §4). */
      if (!f->blocked && !qos_drop)
	gdpi_client_count (gm, pt, f, dir, len, now);

      /* Capture (ADR-0060): the rule's profile, before the verdict, so dropped packets of a
       * captured flow are in the capture too. */
      if (PREDICT_FALSE (gm->cap_enabled) && f->qos_class != GDPI_QOS_NONE)
	gdpi_capture_packet (vm, gm, pt, f, flow_index, b0, l3, len, is_output, dir);

    next:;
      u32 next0;
      if (PREDICT_FALSE (f && f->blocked))
	{
	  next0 = GDPI_NEXT_DROP;
	  b0->error = node->errors[GDPI_ERROR_BLOCKED];
	  blocked++;
	}
      else if (PREDICT_FALSE (wan_drop))
	{
	  next0 = GDPI_NEXT_DROP;
	  b0->error = node->errors[GDPI_ERROR_WAN_DROPPED];
	  pt->wan_dropped++;
	}
      else if (PREDICT_FALSE (qos_drop))
	{
	  next0 = GDPI_NEXT_DROP;
	  b0->error = node->errors[GDPI_ERROR_QOS_DROPPED];
	  qos_dropped++;
	}
      else
	vnet_feature_next (&next0, b0);
      stay[n_stay] = from[i];
      nexts[n_stay++] = next0;
      gdpi_trace (vm, node, b0, is_output, flow_index, f, new_flow, ~0);
    }

  if (n_stay)
    vlib_buffer_enqueue_to_next (vm, node, stay, nexts, n_stay);
  if (n_away)
    {
      u32 n_enq = vlib_buffer_enqueue_to_thread (vm, node, gm->hq_index[is_ip6 * 2 + is_output],
						 away, owners, n_away);
      vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_HANDOFF, n_enq);
      vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_CONGESTION_DROP,
				   n_away - n_enq);
    }
  if (exported)
    gdpi_export_flush (vm);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_INSPECTED, inspected);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_BYPASSED, bypassed);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_NEW_FLOW, new_flows);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_TABLE_FULL, full);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_MEM_CAPPED, capped);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_NOT_IP4_L4, other);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_BLOCKED, blocked);
  vlib_node_increment_counter (vm, node->node_index, GDPI_ERROR_QOS_DROPPED, qos_dropped);
  return n_vectors;
}

VLIB_NODE_FN (gdpi_ip4_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gdpi_node_inline (vm, node, frame, 0, 0);
}

VLIB_NODE_FN (gdpi_ip4_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gdpi_node_inline (vm, node, frame, 1, 0);
}

VLIB_NODE_FN (gdpi_ip6_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gdpi_node_inline (vm, node, frame, 0, 1);
}

VLIB_NODE_FN (gdpi_ip6_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gdpi_node_inline (vm, node, frame, 1, 1);
}

VLIB_REGISTER_NODE (gdpi_ip4_input_node) = {
  .name = "gdpi-ip4-input",
  .vector_size = sizeof (u32),
  .format_trace = format_gdpi_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (gdpi_error_counters),
  .error_counters = gdpi_error_counters,
  .n_next_nodes = GDPI_N_NEXT,
  .next_nodes = { [GDPI_NEXT_DROP] = "error-drop" },
};

VLIB_REGISTER_NODE (gdpi_ip4_output_node) = {
  .name = "gdpi-ip4-output",
  .vector_size = sizeof (u32),
  .format_trace = format_gdpi_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (gdpi_error_counters),
  .error_counters = gdpi_error_counters,
  .n_next_nodes = GDPI_N_NEXT,
  .next_nodes = { [GDPI_NEXT_DROP] = "error-drop" },
};

/* After the firewall on both arcs: only permitted traffic is inspected. */
VNET_FEATURE_INIT (gdpi_ip4_input_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "gdpi-ip4-input",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa"),
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (gdpi_ip4_output_feat, static) = {
  .arc_name = "ip4-output",
  .node_name = "gdpi-ip4-output",
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip4-fa"),
  .runs_before = VNET_FEATURES ("interface-output"),
};

/* IPv6 (ADR-0098): the same places on the ip6 arcs. */
VLIB_REGISTER_NODE (gdpi_ip6_input_node) = {
  .name = "gdpi-ip6-input",
  .vector_size = sizeof (u32),
  .format_trace = format_gdpi_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (gdpi_error_counters),
  .error_counters = gdpi_error_counters,
  .n_next_nodes = GDPI_N_NEXT,
  .next_nodes = { [GDPI_NEXT_DROP] = "error-drop" },
};

VLIB_REGISTER_NODE (gdpi_ip6_output_node) = {
  .name = "gdpi-ip6-output",
  .vector_size = sizeof (u32),
  .format_trace = format_gdpi_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (gdpi_error_counters),
  .error_counters = gdpi_error_counters,
  .n_next_nodes = GDPI_N_NEXT,
  .next_nodes = { [GDPI_NEXT_DROP] = "error-drop" },
};

VNET_FEATURE_INIT (gdpi_ip6_input_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "gdpi-ip6-input",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip6-fa"),
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};

VNET_FEATURE_INIT (gdpi_ip6_output_feat, static) = {
  .arc_name = "ip6-output",
  .node_name = "gdpi-ip6-output",
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip6-fa"),
  .runs_before = VNET_FEATURES ("interface-output"),
};
