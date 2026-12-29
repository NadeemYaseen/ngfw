/*
 * gfw v2: zone-pair sessions on VPP's SFDP (FW-08, ADR-0130). See v2.h.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/adj/adj.h>
#include <vnet/dpo/receive_dpo.h>
#include <vnet/sfdp/sfdp.h>
#include <vnet/sfdp/service.h>
#include <vnet/sfdp/sfdp_funcs.h>
#include <vnet/sfdp/timer/timer.h>
#include <vppinfra/unix.h>
#include <vppinfra/random.h>
#include <vppinfra/xxhash.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/sfdp/lookup/lookup_inlines.h>

#include <gfw/gfw.h>
#include <gfw/v2.h>

gfw_v2_main_t gfw_v2_main;

SFDP_SERVICE_DECLARE (drop)
SFDP_SERVICE_DECLARE (gfw_policy)
SFDP_SERVICE_DECLARE (gfw_continue_ip4)
SFDP_SERVICE_DECLARE (gfw_continue_ip6)
SFDP_SERVICE_DECLARE (gfw_alg)
SFDP_SERVICE_DECLARE (gfw_synced)

u8 *
format_gfw_v2_verdict (u8 *s, va_list *args)
{
  u32 v = va_arg (*args, u32);
  static const char *names[] = {
#define _(sym, str) str,
    foreach_gfw_v2_verdict
#undef _
  };
  return format (s, "%s", v < GFW_V2_N_VERDICT ? names[v] : "?");
}

u8 *
format_gfw_v2_zone (u8 *s, va_list *args)
{
  u32 z = va_arg (*args, u32);
  if (z == GFW_V2_ZONE_NONE)
    return format (s, "-");
  return format (s, "%u", z);
}

static_always_inline u8
gfw_v2_zone_of (gfw_v2_main_t *vm2, u32 sw_if_index)
{
  return sw_if_index < vec_len (vm2->zone_by_sw_if) ? vm2->zone_by_sw_if[sw_if_index] : GFW_V2_ZONE_NONE;
}

/* The destination zone of a session's first packet: the zone of the interface the FIB sends it
 * out of (for the appliance's own addresses, the zone of the interface owning the address). The first bucket of a load balance is
 * taken (ECMP paths of one destination are in one zone in practice); recursive routes are
 * followed a few levels. */
static_always_inline u8
gfw_v2_dst_zone (gfw_v2_main_t *vm2, vlib_buffer_t *b, u8 is_ip6, u8 *to_self)
{
  u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
  u32 fib_index = vnet_buffer (b)->sw_if_index[VLIB_TX];
  if (fib_index == ~0)
    fib_index = is_ip6 ? ip6_fib_table_get_index_for_sw_if_index (rx) : ip4_fib_table_get_index_for_sw_if_index (rx);
  index_t lbi;
  if (is_ip6)
    lbi = ip6_fib_table_fwding_lookup (fib_index, &((ip6_header_t *) vlib_buffer_get_current (b))->dst_address);
  else
    lbi = ip4_fib_forwarding_lookup (fib_index, &((ip4_header_t *) vlib_buffer_get_current (b))->dst_address);
  for (int depth = 0; depth < 4; depth++)
    {
      const load_balance_t *lb = load_balance_get (lbi);
      const dpo_id_t *dpo = load_balance_get_bucket_i (lb, 0);
      switch (dpo->dpoi_type)
	{
	case DPO_RECEIVE:
	  {
	    /* The appliance: the zone of the interface owning the address, as stage 1 places
	     * its addresses in their interfaces' zones (ADR-0027 §2); else the arrival zone. */
	    u32 sw = receive_dpo_get (dpo->dpoi_index)->rd_sw_if_index;
	    u8 z = sw != ~0 ? gfw_v2_zone_of (vm2, sw) : GFW_V2_ZONE_NONE;
	    *to_self = 1;
	    return z != GFW_V2_ZONE_NONE ? z : gfw_v2_zone_of (vm2, rx);
	  }
	case DPO_ADJACENCY:
	case DPO_ADJACENCY_INCOMPLETE:
	case DPO_ADJACENCY_MIDCHAIN:
	case DPO_ADJACENCY_GLEAN:
	  return gfw_v2_zone_of (vm2, adj_get (dpo->dpoi_index)->rewrite_header.sw_if_index);
	case DPO_LOAD_BALANCE:
	  lbi = dpo->dpoi_index;
	  continue;
	default:
	  return GFW_V2_ZONE_NONE;
	}
    }
  return GFW_V2_ZONE_NONE;
}

static_always_inline void
gfw_v2_swap (fa_5tuple_t *t, u8 is_ip6)
{
  if (is_ip6)
    {
      ip6_address_t a = t->ip6_addr[0];
      t->ip6_addr[0] = t->ip6_addr[1];
      t->ip6_addr[1] = a;
    }
  else
    {
      ip4_address_t a = t->ip4_addr[0];
      t->ip4_addr[0] = t->ip4_addr[1];
      t->ip4_addr[1] = a;
    }
  u16 p = t->l4.port[0];
  t->l4.port[0] = t->l4.port[1];
  t->l4.port[1] = p;
}

static_always_inline void
gfw_v2_tuple_store (gfw_v2_session_t *r, const fa_5tuple_t *t, u8 is_ip6)
{
  if (is_ip6)
    {
      r->src.ip6 = t->ip6_addr[0];
      r->dst.ip6 = t->ip6_addr[1];
    }
  else
    {
      ip46_address_set_ip4 (&r->src, &t->ip4_addr[0]);
      ip46_address_set_ip4 (&r->dst, &t->ip4_addr[1]);
    }
  r->sport = t->l4.port[0];
  r->dport = t->l4.port[1];
  r->proto = t->l4.proto;
}

static void
gfw_v2_note_denied (gfw_v2_per_thread_t *pt, const fa_5tuple_t *t, u8 is_ip6, const gfw_v2_session_t *r)
{
  gfw_v2_denied_t *d = &pt->denied[pt->denied_next];
  pt->denied_next = (pt->denied_next + 1) % GFW_V2_DENIED_RING;
  pt->denied_n++;
  clib_memset (d, 0, sizeof (*d));
  if (is_ip6)
    {
      d->src.ip6 = t->ip6_addr[0];
      d->dst.ip6 = t->ip6_addr[1];
    }
  else
    {
      d->src.ip4 = t->ip4_addr[0];
      d->dst.ip4 = t->ip4_addr[1];
    }
  d->sport = t->l4.port[0];
  d->dport = t->l4.port[1];
  d->proto = t->l4.proto;
  d->is_ip6 = is_ip6;
  d->src_zone = r->src_zone;
  d->dst_zone = r->dst_zone;
  d->verdict = r->verdict;
  d->acl_index = r->acl_index;
  d->rule_index = r->rule_index;
  d->at = unix_time_now ();
}

typedef struct
{
  u32 flow_id;
  u8 src_zone, dst_zone, verdict, enforce;
  u32 acl_index, rule_index;
} gfw_v2_policy_trace_t;

static u8 *
format_gfw_v2_policy_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  gfw_v2_policy_trace_t *t = va_arg (*args, gfw_v2_policy_trace_t *);
  return format (s, "gfw-policy: session %u %s, zones %U -> %U, %U (acl %d entry %d)%s", t->flow_id >> 1,
		 (t->flow_id & 1) ? "reverse" : "forward", format_gfw_v2_zone, (u32) t->src_zone,
		 format_gfw_v2_zone, (u32) t->dst_zone, format_gfw_v2_verdict, (u32) t->verdict,
		 (i32) t->acl_index, (i32) t->rule_index, t->enforce ? "" : " [shadow]");
}

/* --- Flood protection (FW-06, ADR-0134) ----------------------------------------------------- */

/* Counts one new connection and returns the rate over the last second, this one included. */
static_always_inline u32
gfw_v2_meter_hit (gfw_v2_meter_t *m, f64 now)
{
  f64 d = now - m->start;
  if (PREDICT_FALSE (d >= 1.0))
    {
      m->prev = d < 2.0 ? m->cur : 0;
      m->cur = 0;
      m->start = d < 2.0 ? m->start + 1.0 : now;
      d = now - m->start;
    }
  m->cur++;
  return (u32) (m->prev * (1.0 - d)) + m->cur;
}

static_always_inline u32
gfw_v2_meter_rate (const gfw_v2_meter_t *m, f64 now)
{
  f64 d = now - m->start;
  if (d < 1.0)
    return (u32) (m->prev * (1.0 - d)) + m->cur;
  if (d < 2.0)
    return (u32) (m->cur * (2.0 - d));
  return 0;
}

/* Whether a new connection of class cls arriving on zone is dropped as part of a flood. */
static_always_inline int
gfw_v2_flood_drop (gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, u8 zone, u8 cls, f64 now)
{
  const gfw_v2_flood_rate_t *c = &vm2->flood[zone].per_worker[cls];
  if (!c->maximum)
    return 0;
  gfw_v2_flood_thread_t *ft = &pt->flood[zone];
  u32 r = gfw_v2_meter_hit (&ft->meter[cls], now);
  if (c->alarm && r > c->alarm)
    ft->alarm_at[cls] = now;
  if (r > c->maximum)
    {
      ft->max_drops[cls]++;
      return 1;
    }
  if (r > c->activate && c->activate < c->maximum &&
      random_f64 (&pt->seed) < (f64) (r - c->activate) / (f64) (c->maximum - c->activate))
    {
      ft->red_drops[cls]++;
      return 1;
    }
  return 0;
}

static_always_inline void
gfw_v2_src_slots (const gfw_v2_session_t *r, u32 slot[2])
{
  u64 a = r->src.as_u64[0] ^ ((u64) r->src_zone << 56), b = r->src.as_u64[1];
  slot[0] = clib_xxhash (a ^ clib_xxhash (b)) & (GFW_V2_SRC_SLOTS - 1);
  slot[1] = clib_xxhash (b ^ 0x9e3779b97f4a7c15ULL ^ clib_xxhash (a)) & (GFW_V2_SRC_SLOTS - 1);
}

/* A new session's protection: the UDP and ICMP flood thresholds (TCP's SYNs are metered at
 * input, before SFDP creates a session) and the per-source session limit. */
static_always_inline void
gfw_v2_protect (gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, gfw_v2_session_t *r, f64 now)
{
  u8 z = r->src_zone;
  u8 cls = r->proto == IP_PROTOCOL_UDP ? GFW_V2_FLOOD_UDP :
	   (r->proto == IP_PROTOCOL_ICMP || r->proto == IP_PROTOCOL_ICMP6) ? GFW_V2_FLOOD_ICMP :
									      GFW_V2_FLOOD_N;
  if (cls != GFW_V2_FLOOD_N && gfw_v2_flood_drop (vm2, pt, z, cls, now))
    {
      r->protect = GFW_V2_PROTECT_FLOOD;
      return;
    }
  u32 max = vm2->flood[z].max_per_source;
  if (!max)
    return;
  u32 slot[2];
  gfw_v2_src_slots (r, slot);
  u32 n = clib_min (vm2->src_count[0][slot[0]], vm2->src_count[1][slot[1]]);
  if (n >= max)
    {
      pt->flood[z].source_drops++;
      r->protect = GFW_V2_PROTECT_SOURCE;
      return;
    }
  clib_atomic_fetch_add_relax (&vm2->src_count[0][slot[0]], 1);
  clib_atomic_fetch_add_relax (&vm2->src_count[1][slot[1]], 1);
  r->counted = 1;
}

/* SFDP removes sessions (expired, evicted or killed): their sources may open new ones. On the
 * sessions' thread, before their state goes. */
static u32
gfw_v2_sessions_deleted (const u32 *si, u32 n)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  for (u32 k = 0; k < n; k++)
    {
      if (si[k] >= vec_len (vm2->sessions))
	continue;
      gfw_v2_session_t *r = &vm2->sessions[si[k]];
      if (!r->counted || r->session_id != sfdp_session_at_index (si[k])->session_id)
	continue;
      u32 slot[2];
      gfw_v2_src_slots (r, slot);
      clib_atomic_fetch_sub_relax (&vm2->src_count[0][slot[0]], 1);
      clib_atomic_fetch_sub_relax (&vm2->src_count[1][slot[1]], 1);
      r->counted = 0;
    }
  return 0;
}

SFDP_REGISTER_DELETED_SESSIONS_CALLBACK (gfw_v2_deleted) = {
  .fun = gfw_v2_sessions_deleted,
};

/* --- ALGs (FW-09, ADR-0138) ------------------------------------------------------------------- */

static_always_inline u32
gfw_v2_expect_hash (const ip46_address_t *init, const ip46_address_t *resp, u16 port, u8 proto)
{
  u64 h = init->as_u64[0] ^ init->as_u64[1] ^ (resp->as_u64[0] * 31) ^ (resp->as_u64[1] * 131) ^
	  ((u64) port << 8 | proto);
  return clib_xxhash (h) & (GFW_V2_EXPECT_SLOTS - 1);
}

/* An ALG announced a data connection: allow it once, for GFW_V2_EXPECT_SECONDS. */
static void
gfw_v2_expect_add (vlib_main_t *vm, gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, const ip46_address_t *init,
		   const ip46_address_t *resp, u16 port, u8 proto)
{
  f64 now = vlib_time_now (vm), exp = now + GFW_V2_EXPECT_SECONDS;
  u32 h = gfw_v2_expect_hash (init, resp, port, proto);
  gfw_v2_expect_t *free = 0;
  clib_spinlock_lock (&vm2->expect_lock);
  for (u32 k = 0; k < GFW_V2_EXPECT_PROBE; k++)
    {
      gfw_v2_expect_t *e = &vm2->expect[(h + k) & (GFW_V2_EXPECT_SLOTS - 1)];
      if (e->used && e->expires > now && e->port == port && e->proto == proto && ip46_address_is_equal (&e->init, init) &&
	  ip46_address_is_equal (&e->resp, resp))
	{
	  free = e; /* announced again: refresh */
	  break;
	}
      if (!free && (!e->used || e->expires <= now))
	free = e;
    }
  if (free)
    {
      u8 hits = free->used && free->expires > now ? free->hits : 0;
      *free = (gfw_v2_expect_t){ .init = *init, .resp = *resp, .port = port, .proto = proto, .used = 1, .hits = hits, .expires = exp };
      if (exp > vm2->expect_until)
	vm2->expect_until = exp;
      pt->c.alg_expected++;
    }
  clib_spinlock_unlock (&vm2->expect_lock);
}

/* Whether a new connection is one an ALG expects: 1 on its first match, 2 on a later one. The
 * expectation lasts until it expires: its key (both addresses, the responder's port and the
 * protocol) names one data connection, and SFDP may open that connection's session again for
 * a retransmitted SYN. */
static_always_inline int
gfw_v2_expect_take (vlib_main_t *vm, gfw_v2_main_t *vm2, const gfw_v2_session_t *r)
{
  f64 now = vlib_time_now (vm);
  if (PREDICT_TRUE (now >= vm2->expect_until))
    return 0;
  u32 h = gfw_v2_expect_hash (&r->src, &r->dst, r->dport, r->proto);
  int found = 0;
  clib_spinlock_lock (&vm2->expect_lock);
  for (u32 k = 0; k < GFW_V2_EXPECT_PROBE && !found; k++)
    {
      gfw_v2_expect_t *e = &vm2->expect[(h + k) & (GFW_V2_EXPECT_SLOTS - 1)];
      if (e->used && e->expires > now && e->port == r->dport && e->proto == r->proto &&
	  ip46_address_is_equal (&e->init, &r->src) && ip46_address_is_equal (&e->resp, &r->dst))
	{
	  found = e->hits ? 2 : 1;
	  if (e->hits < 255)
	    e->hits++;
	}
    }
  clib_spinlock_unlock (&vm2->expect_lock);
  return found;
}

/* Reads a decimal number of at most max from p (up to end); returns the position after it, or
 * 0 when there is none. */
static_always_inline const u8 *
gfw_v2_num (const u8 *p, const u8 *end, u32 max, u32 *v)
{
  u32 n = 0;
  const u8 *start = p;
  while (p < end && *p >= '0' && *p <= '9' && p - start < 6)
    n = n * 10 + (*p++ - '0');
  if (p == start || n > max)
    return 0;
  *v = n;
  return p;
}

/* "h1,h2,h3,h4,p1,p2" (PORT, 227): the address and port. */
static_always_inline int
gfw_v2_ftp_hostport (const u8 *p, const u8 *end, ip4_address_t *a, u16 *port)
{
  u32 v[6];
  for (int i = 0; i < 6; i++)
    {
      if (!(p = gfw_v2_num (p, end, 255, &v[i])))
	return 0;
      if (i < 5)
	{
	  if (p >= end || *p != ',')
	    return 0;
	  p++;
	}
    }
  for (int i = 0; i < 4; i++)
    a->as_u8[i] = v[i];
  *port = v[4] << 8 | v[5];
  return *port != 0;
}

static_always_inline int
gfw_v2_prefix (const u8 *p, const u8 *end, const char *s)
{
  for (; *s; s++, p++)
    if (p >= end || (*p | 0x20) != (*s | 0x20))
      return 0;
  return 1;
}

/* One line of an FTP control connection (RFC 959, RFC 2428). From the client, PORT and EPRT
 * announce a data connection from the server to the client; from the server, 227 (PASV) and
 * 229 (EPSV) one from the client to the server. The announced address must be the control
 * connection's own (no bounce, RFC 2577); the server's address in a 227 is not used. */
static void
gfw_v2_ftp_line (vlib_main_t *vm, gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, gfw_v2_session_t *r, u8 dir,
		 const u8 *p, const u8 *end)
{
  u16 port = 0;
  if (dir == SFDP_FLOW_FORWARD)
    {
      ip46_address_t a;
      ip46_address_reset (&a);
      if (gfw_v2_prefix (p, end, "PORT "))
	{
	  if (r->is_ip6 || !gfw_v2_ftp_hostport (p + 5, end, &a.ip4, &port))
	    return;
	}
      else if (gfw_v2_prefix (p, end, "EPRT "))
	{
	  /* EPRT <d>af<d>addr<d>port<d> */
	  p += 5;
	  if (p + 3 > end)
	    return;
	  u8 d = *p++, af = *p++;
	  if (*p++ != d || (af != '1' && af != '2') || (af == '2') != r->is_ip6)
	    return;
	  const u8 *q = p;
	  while (q < end && *q != d)
	    q++;
	  if (q >= end || q - p >= 46)
	    return;
	  u8 txt[48];
	  u32 tl = q - p;
	  for (u32 i = 0; i < tl; i++)
	    txt[i] = p[i];
	  txt[tl] = 0;
	  unformat_input_t in;
	  unformat_init_string (&in, (char *) txt, tl);
	  int ok = af == '1' ? unformat (&in, "%U", unformat_ip4_address, &a.ip4) :
			       unformat (&in, "%U", unformat_ip6_address, &a.ip6);
	  unformat_free (&in);
	  u32 v;
	  if (!ok || !(q = gfw_v2_num (q + 1, end, 65535, &v)) || q >= end || *q != d || !v)
	    return;
	  port = v;
	}
      else
	return;
      if (!ip46_address_is_equal (&a, &r->src))
	{
	  pt->c.alg_refused++;
	  return;
	}
      gfw_v2_expect_add (vm, vm2, pt, &r->dst, &r->src, port, IP_PROTOCOL_TCP);
      return;
    }
  if (gfw_v2_prefix (p, end, "227 "))
    {
      ip4_address_t a;
      while (p < end && *p != '(')
	p++;
      if (r->is_ip6 || p >= end || !gfw_v2_ftp_hostport (p + 1, end, &a, &port))
	return;
    }
  else if (gfw_v2_prefix (p, end, "229 "))
    {
      /* 229 ... (<d><d><d>port<d>) */
      while (p < end && *p != '(')
	p++;
      if (p + 4 >= end)
	return;
      u8 d = p[1];
      u32 v;
      if (p[2] != d || p[3] != d || !(p = gfw_v2_num (p + 4, end, 65535, &v)) || p >= end || *p != d || !v)
	return;
      port = v;
    }
  else
    return;
  gfw_v2_expect_add (vm, vm2, pt, &r->src, &r->dst, port, IP_PROTOCOL_TCP);
}

/* The FTP control connection's segments: each line in one segment (commands and these replies
 * are short and sent whole; a line split across segments is not read). */
static_always_inline void
gfw_v2_ftp_packet (vlib_main_t *vm, gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, gfw_v2_session_t *r, u8 dir,
		   vlib_buffer_t *b)
{
  u8 *l4;
  u32 len;
  if (r->is_ip6)
    {
      ip6_header_t *ip = vlib_buffer_get_current (b);
      if (ip->protocol != IP_PROTOCOL_TCP)
	return;
      l4 = (u8 *) (ip + 1);
      len = clib_net_to_host_u16 (ip->payload_length);
    }
  else
    {
      ip4_header_t *ip = vlib_buffer_get_current (b);
      l4 = (u8 *) ip + ip4_header_bytes (ip);
      len = clib_net_to_host_u16 (ip->length) - ip4_header_bytes (ip);
    }
  u32 avail = b->current_length - (l4 - (u8 *) vlib_buffer_get_current (b));
  len = clib_min (len, avail);
  if (len < sizeof (tcp_header_t))
    return;
  u32 th = tcp_header_bytes ((tcp_header_t *) l4);
  if (th >= len)
    return;
  const u8 *p = l4 + th, *end = l4 + len;
  while (p < end)
    {
      const u8 *eol = p;
      while (eol < end && *eol != '\n')
	eol++;
      if (eol < end)
	gfw_v2_ftp_line (vm, vm2, pt, r, dir, p, eol);
      p = eol + 1;
    }
}

/* The zone pair's verdict for a 5-tuple: its first matching entry, else its default (within
 * one zone traffic is allowed unless set). */
static_always_inline u8
gfw_v2_pair_verdict (gfw_v2_main_t *vm2, u8 src, u8 dst, fa_5tuple_t *t, u8 is_ip6, u32 *acl_index, u32 *rule_index)
{
  gfw_main_t *gm = &gfw_main;
  gfw_v2_pair_t *p = &vm2->pairs[src][dst];
  if (p->lc_index != ~0)
    {
      u8 action = 0;
      u32 acl_pos = ~0, acl = ~0, rule = ~0, trace = 0;
      if (gm->acl.match_5tuple (p->lc_index, (fa_5tuple_opaque_t *) t, is_ip6, &action, &acl_pos, &acl, &rule, &trace))
	{
	  *acl_index = acl;
	  *rule_index = rule;
	  return action ? GFW_V2_VERDICT_ALLOW_RULE : GFW_V2_VERDICT_DENY_RULE;
	}
    }
  u8 allow = p->is_set ? p->default_allow : src == dst;
  return allow ? GFW_V2_VERDICT_ALLOW_DEFAULT : GFW_V2_VERDICT_DENY_DEFAULT;
}

/* A TCP first packet that is not an initial SYN (SYN without ACK) opens no connection, as
 * stage 1's reflect entries (FW-07). To the appliance it is let through as the preamble does:
 * a reply to a translated connection or the appliance's own TCP stack decides. */
static_always_inline u8
gfw_v2_out_of_state (const fa_5tuple_t *t)
{
  if (t->l4.proto != IP_PROTOCOL_TCP || !t->pkt.tcp_flags_valid)
    return 0;
  return (t->pkt.tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST | TCP_FLAG_FIN)) != TCP_FLAG_SYN;
}

/* Judge one session (its first packet, or the first after a policy change). */
static_always_inline void
gfw_v2_judge (vlib_main_t *vm, gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, vlib_buffer_t *b, sfdp_session_t *s,
	      u32 session_index, u8 dir, gfw_v2_session_t *r)
{
  sfdp_main_t *sfdp = &sfdp_main;
  gfw_main_t *gm = &gfw_main;
  u8 is_ip6 = s->type == SFDP_SESSION_TYPE_IP6, to_self = 0;
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (sfdp, s->tenant_idx);
  u32 zid = (tenant->tenant_id - GFW_V2_TENANT_BASE) >> 1;
  u8 src = zid < GFW_V2_ZONE_SELF ? (u8) zid : GFW_V2_ZONE_NONE, dst;
  if (dir == SFDP_FLOW_FORWARD)
    dst = gfw_v2_dst_zone (vm2, b, is_ip6, &to_self);
  else /* a reply judged again after a policy change: it comes from the destination zone */
    dst = gfw_v2_zone_of (vm2, vnet_buffer (b)->sw_if_index[VLIB_RX]);

  /* Judged before (a policy change): its protection outcome stands. */
  u8 again = r->session_id == s->session_id && r->verdict != GFW_V2_VERDICT_NONE;
  /* A session the HA peer exported, taken over by its first packet here after a failover: the
   * connection is running, judged as after a policy change (AGT-11). */
  if (r->imported && r->session_id == s->session_id)
    {
      pt->c.adopted++;
      again = 1;
    }
  u8 protect = again ? r->protect : 0, counted = again ? r->counted : 0, synced = again ? r->synced : 0;
  u8 was_alg = again && r->verdict == GFW_V2_VERDICT_ALLOW_ALG;
  clib_memset (r, 0, sizeof (*r));
  r->session_id = s->session_id;
  r->protect = protect;
  r->counted = counted;
  r->synced = synced;
  r->acl_index = r->rule_index = ~0;
  r->src_zone = src;
  r->dst_zone = dst;
  r->is_ip6 = is_ip6;
  r->judged_at = unix_time_now ();
  pt->c.judged++;
  pt->c.to_self += to_self;

  /* The connection as its first packet had it (a reply judged again is turned around). */
  fa_5tuple_t t;
  clib_memset (&t, 0, sizeof (t));
  gm->acl.fill_5tuple (0, b, is_ip6, 1 /* is_input */, 0 /* is_l2_path */, (fa_5tuple_opaque_t *) &t);
  if (dir == SFDP_FLOW_REVERSE)
    gfw_v2_swap (&t, is_ip6);
  gfw_v2_tuple_store (r, &t, is_ip6);
  if (!again && dir == SFDP_FLOW_FORWARD && src < GFW_V2_ZONE_SELF && vm2->flood_on[src])
    gfw_v2_protect (vm2, pt, r, vlib_time_now (vm));
  if (src == GFW_V2_ZONE_NONE || dst == GFW_V2_ZONE_NONE)
    {
      pt->c.no_dst_zone += dst == GFW_V2_ZONE_NONE;
      r->verdict = GFW_V2_VERDICT_DENY_DEFAULT;
    }
  else
    r->verdict = gfw_v2_pair_verdict (vm2, src, dst, &t, is_ip6, &r->acl_index, &r->rule_index);

  /* A data connection an ALG announced: allowed whatever the pair says (its control
   * connection was). */
  u8 denied = r->verdict == GFW_V2_VERDICT_DENY_RULE || r->verdict == GFW_V2_VERDICT_DENY_DEFAULT;
  int expected = denied && !was_alg && !again ? gfw_v2_expect_take (vm, vm2, r) : 0;
  if (denied && (was_alg || expected))
    {
      r->verdict = GFW_V2_VERDICT_ALLOW_ALG;
      r->acl_index = r->rule_index = ~0;
      pt->c.alg_allowed += expected == 1;
    }
  /* Out of state: only an initial SYN opens a TCP connection (not after a policy change: the
   * connection is running). */
  if (!again && dir == SFDP_FLOW_FORWARD && !to_self && r->verdict != GFW_V2_VERDICT_DENY_RULE &&
      r->verdict != GFW_V2_VERDICT_DENY_DEFAULT && gfw_v2_out_of_state (&t))
    {
      r->verdict = GFW_V2_VERDICT_DENY_STATE;
      r->acl_index = r->rule_index = ~0;
      pt->c.deny_state++;
      return;
    }
  switch (r->verdict)
    {
    case GFW_V2_VERDICT_ALLOW_ALG:
      break;
    case GFW_V2_VERDICT_ALLOW_RULE:
      pt->c.allow_rule++;
      break;
    case GFW_V2_VERDICT_ALLOW_DEFAULT:
      pt->c.allow_default++;
      break;
    case GFW_V2_VERDICT_DENY_RULE:
      pt->c.deny_rule++;
      break;
    default:
      pt->c.deny_default++;
      break;
    }
  if (r->verdict == GFW_V2_VERDICT_DENY_RULE || r->verdict == GFW_V2_VERDICT_DENY_DEFAULT)
    {
      gfw_v2_note_denied (pt, &t, is_ip6, r);
      /* While v2 enforces, its denies are the deny log's (in shadow mode stage 1 logs them). */
      if (vm2->mode == GFW_V2_MODE_ENFORCE && src < GFW_V2_MAX_ZONES && dst < GFW_V2_MAX_ZONES && !again)
	{
	  gfw_v2_pair_t *p = &vm2->pairs[src][dst];
	  u8 logged = r->verdict == GFW_V2_VERDICT_DENY_RULE ? clib_bitmap_get (p->logged, r->rule_index) :
							       p->log_default;
	  if (logged && gfw_deny_log_v2 (vm, b, &t, is_ip6, vnet_buffer (b)->sw_if_index[VLIB_RX],
					 p->acl_index, r->verdict == GFW_V2_VERDICT_DENY_RULE ? r->rule_index : ~0))
	    pt->log_pending = 1;
	}
    }
}

/* An allowed connection an ALG reads: FTP control connections get gfw-alg in their chain (this
 * packet included); a TFTP request announces the server's answer, which comes from another
 * port (RFC 1350). */
static_always_inline void
gfw_v2_alg_start (vlib_main_t *vm, gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, vlib_buffer_t *b, sfdp_session_t *s,
		  gfw_v2_session_t *r)
{
  if (r->proto == IP_PROTOCOL_TCP && r->dport == 21 && !(vm2->alg_off & GFW_V2_ALG_FTP))
    {
      r->alg = GFW_V2_ALG_FTP;
      s->bitmaps[SFDP_FLOW_FORWARD] |= SFDP_SERVICE_MASK (gfw_alg);
      s->bitmaps[SFDP_FLOW_REVERSE] |= SFDP_SERVICE_MASK (gfw_alg);
      sfdp_buffer (b)->service_bitmap |= SFDP_SERVICE_MASK (gfw_alg);
    }
  else if (r->proto == IP_PROTOCOL_UDP && r->dport == 69 && !(vm2->alg_off & GFW_V2_ALG_TFTP))
    gfw_v2_expect_add (vm, vm2, pt, &r->dst, &r->src, r->sport, IP_PROTOCOL_UDP);
}

static_always_inline uword
gfw_v2_policy_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  gfw_v2_per_thread_t *pt = vec_elt_at_index (vm2->per_thread, vm->thread_index);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  u8 enforce = vm2->mode == GFW_V2_MODE_ENFORCE;
  sfdp_timer_per_thread_data_t *tptd = sfdp_timer_get_per_thread_data (vm->thread_index);
  vlib_get_buffers (vm, from, bufs, n_left);

  while (n_left)
    {
      u32 si = sfdp_session_from_flow_index (b[0]->flow_id);
      u8 dir = sfdp_direction_from_flow_index (b[0]->flow_id);
      sfdp_session_t *s = sfdp_session_at_index (si);
      gfw_v2_session_t scratch, *r = si < vec_len (vm2->sessions) ? &vm2->sessions[si] : &scratch;
      gfw_v2_judge (vm, vm2, pt, b[0], s, si, dir, r);
      u8 deny = r->verdict == GFW_V2_VERDICT_DENY_RULE || r->verdict == GFW_V2_VERDICT_DENY_DEFAULT ||
		r->verdict == GFW_V2_VERDICT_DENY_STATE;
      if ((deny && enforce) || r->protect)
	{
	  /* Dropped in both directions for the session's life (or until a policy change). */
	  s->bitmaps[SFDP_FLOW_FORWARD] = s->bitmaps[SFDP_FLOW_REVERSE] = SFDP_SERVICE_MASK (drop);
	  sfdp_buffer (b[0])->service_bitmap = SFDP_SERVICE_MASK (drop);
	  /* No service refreshes its timer now: it ends after the embryonic timeout, which also
	   * frees an established session whose allow was revoked. */
	  sfdp_session_timer_update_maybe_past (&tptd->wheel, SFDP_SESSION_TIMER (s), tptd->current_time,
						sfdp_tenant_at_index (&sfdp_main, s->tenant_idx)
						  ->timeouts[SFDP_TIMEOUT_INDEX (EMBRYONIC)]);
	}
      else
	{
	  /* Judged: later packets of the session skip us. */
	  s->bitmaps[SFDP_FLOW_FORWARD] &= ~SFDP_SERVICE_MASK (gfw_policy);
	  s->bitmaps[SFDP_FLOW_REVERSE] &= ~SFDP_SERVICE_MASK (gfw_policy);
	  if (!deny && dir == SFDP_FLOW_FORWARD)
	    gfw_v2_alg_start (vm, vm2, pt, b[0], s, r);
	}
      sfdp_next (b[0], next);
      if (PREDICT_FALSE ((node->flags & VLIB_NODE_FLAG_TRACE) && (b[0]->flags & VLIB_BUFFER_IS_TRACED)))
	{
	  gfw_v2_policy_trace_t *t = vlib_add_trace (vm, node, b[0], sizeof (*t));
	  t->flow_id = b[0]->flow_id;
	  t->src_zone = r->src_zone;
	  t->dst_zone = r->dst_zone;
	  t->verdict = r->verdict;
	  t->acl_index = r->acl_index;
	  t->rule_index = r->rule_index;
	  t->enforce = enforce;
	}
      b++, next++, n_left--;
    }
  if (PREDICT_FALSE (pt->log_pending))
    {
      pt->log_pending = 0;
      gfw_export_flush (vm);
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (gfw_v2_policy_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_policy_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (gfw_v2_policy_node) = {
  .name = "gfw-policy",
  .vector_size = sizeof (u32),
  .format_trace = format_gfw_v2_policy_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
};

#define GFW_V2_INPUT_NEXT_DROP 1
typedef enum
{
  GFW_V2_INPUT_ERROR_SYN_FLOOD,
  GFW_V2_INPUT_ERROR_SP_DENY,
  GFW_V2_INPUT_N_ERROR,
} gfw_v2_input_error_t;
static char *gfw_v2_input_error_strings[] = { "dropped: SYN flood protection",
					      "dropped: denied without a session (enforce)" };

/* A TCP SYN (a new connection) arriving on a zone with SYN flood protection, over its rate. */
static_always_inline int
gfw_v2_syn_flood (vlib_main_t *vm, gfw_v2_main_t *vm2, vlib_buffer_t *b, u32 rx, u8 is_ip6)
{
  u8 z = gfw_v2_zone_of (vm2, rx);
  if (z >= GFW_V2_ZONE_SELF || !vm2->flood[z].per_worker[GFW_V2_FLOOD_SYN].maximum)
    return 0;
  tcp_header_t *tcp;
  if (is_ip6)
    {
      ip6_header_t *ip = vlib_buffer_get_current (b);
      if (ip->protocol != IP_PROTOCOL_TCP)
	return 0;
      tcp = (tcp_header_t *) (ip + 1);
    }
  else
    {
      ip4_header_t *ip = vlib_buffer_get_current (b);
      if (ip->protocol != IP_PROTOCOL_TCP || ip4_get_fragment_offset (ip))
	return 0;
      tcp = (tcp_header_t *) ((u8 *) ip + ip4_header_bytes (ip));
    }
  if ((tcp->flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) != TCP_FLAG_SYN)
    return 0;
  gfw_v2_per_thread_t *pt = vec_elt_at_index (vm2->per_thread, vm->thread_index);
  return gfw_v2_flood_drop (vm2, pt, z, GFW_V2_FLOOD_SYN, vlib_time_now (vm));
}

/* The start: a zoned interface's packets enter SFDP as its zone's tenant (as sfdp_services'
 * interface input does, whose symbols are not exported). */
static_always_inline uword
gfw_v2_input_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, u8 is_ip6)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  sfdp_main_t *sfdp = &sfdp_main;
  vlib_combined_counter_main_t *cm = &sfdp->tenant_data_ctr[SFDP_TENANT_DATA_COUNTER_INCOMING];
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  u32 *by_if = vm2->tenant_idx_by_sw_if[is_ip6];
  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left)
    {
      u32 rx = vnet_buffer (b[0])->sw_if_index[VLIB_RX];
      u32 ti = rx < vec_len (by_if) ? by_if[rx] : ~0;
      if (PREDICT_FALSE (ti == ~0))
	vnet_feature_next_u16 (next, b[0]);
      else if (PREDICT_FALSE (gfw_v2_syn_flood (vm, vm2, b[0], rx, is_ip6)))
	{
	  next[0] = GFW_V2_INPUT_NEXT_DROP;
	  b[0]->error = node->errors[GFW_V2_INPUT_ERROR_SYN_FLOOD];
	}
      else
	{
	  b[0]->flow_id = sfdp_tenant_at_index (sfdp, ti)->context_id;
	  sfdp_buffer (b[0])->tenant_index = ti;
	  next[0] = 0; /* sfdp-lookup */
	  vlib_increment_combined_counter (cm, vm->thread_index, ti, 1, vlib_buffer_length_in_chain (vm, b[0]));
	}
      b++, next++, n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (gfw_v2_input_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_input_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (gfw_v2_input_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_input_inline (vm, node, frame, 1);
}

VLIB_REGISTER_NODE (gfw_v2_input_ip4_node) = {
  .name = "gfw-input-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GFW_V2_INPUT_N_ERROR,
  .error_strings = gfw_v2_input_error_strings,
  .n_next_nodes = 2,
  .next_nodes = { [0] = "sfdp-lookup-ip4", [GFW_V2_INPUT_NEXT_DROP] = "error-drop" },
};

/* The input after NAT, for interfaces where nat44-ed translates arriving packets (its outside):
 * gfw sees a reply to a translated connection with the addresses of the connection it belongs
 * to, so it finds that connection's session, and a port forward or 1:1 mapping as the
 * connection it becomes (ADR-0139). Siblings share one set of next nodes. */
VLIB_NODE_FN (gfw_v2_input_ip4_nat_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_input_inline (vm, node, frame, 0);
}

VLIB_REGISTER_NODE (gfw_v2_input_ip4_nat_node) = {
  .name = "gfw-input-ip4-nat",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GFW_V2_INPUT_N_ERROR,
  .error_strings = gfw_v2_input_error_strings,
  .sibling_of = "gfw-input-ip4",
};

VLIB_REGISTER_NODE (gfw_v2_input_ip6_node) = {
  .name = "gfw-input-ip6",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GFW_V2_INPUT_N_ERROR,
  .error_strings = gfw_v2_input_error_strings,
  .n_next_nodes = 2,
  .next_nodes = { [0] = "sfdp-lookup-ip6", [GFW_V2_INPUT_NEXT_DROP] = "error-drop" },
};

/* Before stage 1's ACL and NAT: gfw sees the packet as it arrived.
 *
 * And before the reassembly features: SFDP keeps its metadata (sfdp_buffer: service bitmap,
 * tenant) in vnet_buffer's unused words, which share a union with ip.reass, where shallow
 * reassembly leaves the L4 ports nat44-ed and nat64 read afterwards. Run after reassembly, the
 * SFDP chain overwrote them and hairpin NAT failed in shadow mode once patch 0014's nat64
 * constraints pulled reassembly ahead of this node (CI live runs 2026-12-26). */
VNET_FEATURE_INIT (gfw_v2_input_ip4_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "gfw-input-ip4",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip4-fa", "nat44-ed-out2in", "nat44-ed-in2out",
				"ip4-sv-reassembly-feature", "ip4-full-reassembly-feature"),
};

VNET_FEATURE_INIT (gfw_v2_input_ip4_nat_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "gfw-input-ip4-nat",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa", "nat-pre-out2in", "nat44-ed-out2in", "nat44-out2in-worker-handoff",
			       "nat44-ed-classify", "nat44-handoff-classify"),
  .runs_before = VNET_FEATURES ("flowprobe-input-ip4", "gdpi-ip4-input", "gsteer-ip4-input"),
};

/* Before the IPv6 reassembly features too, for the same reason as gfw-input-ip4. */
VNET_FEATURE_INIT (gfw_v2_input_ip6_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "gfw-input-ip6",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip6-fa", "ip6-sv-reassembly-feature",
				"ip6-full-reassembly-feature"),
};

/* The end of the chain: back onto the feature arc after gfw-input, so stage 1 (in
 * shadow mode), nat44-ed, gdpi and gsteer see the packet as before. Siblings of the input
 * nodes, whose next-node tables hold the arc's features. */
static_always_inline uword
gfw_v2_continue_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left)
    {
      vnet_feature_next_u16 (next, b[0]);
      b++, next++, n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (gfw_v2_continue_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_continue_inline (vm, node, frame);
}

VLIB_NODE_FN (gfw_v2_continue_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_continue_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (gfw_v2_continue_ip4_node) = {
  .name = "gfw-continue-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .sibling_of = "gfw-input-ip4",
};

VLIB_REGISTER_NODE (gfw_v2_continue_ip6_node) = {
  .name = "gfw-continue-ip6",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .sibling_of = "gfw-input-ip6",
};

/* SFDP's slow paths, which by default drop: ICMP errors (SFDP's own node drops those about a
 * connection without a session, such as the appliance's own), protocols other than TCP, UDP
 * and ping (ICMPv6 neighbour discovery among them), fragments it would reassemble, and packets
 * for which the session table is full. gfw sends all of them back onto the arc unjudged, counted
 * by class, so stage 1 decides them as it does without v2 (ADR-0130). */
static_always_inline u8
gfw_v2_sp_class (vlib_buffer_t *b, u8 is_ip6)
{
  u8 pr, type = 0, is_frag;
  void *l4;
  if (is_ip6)
    {
      ip6_header_t *ip = vlib_buffer_get_current (b);
      pr = ip->protocol;
      is_frag = pr == IP_PROTOCOL_IPV6_FRAGMENTATION;
      l4 = ip + 1;
    }
  else
    {
      ip4_header_t *ip = vlib_buffer_get_current (b);
      pr = ip->protocol;
      is_frag = ip4_is_fragment (ip);
      l4 = (u8 *) ip + ip4_header_bytes (ip);
    }
  if (is_frag)
    return 1;
  if (pr == IP_PROTOCOL_TCP || pr == IP_PROTOCOL_UDP)
    return 3;
  if (pr != (is_ip6 ? IP_PROTOCOL_ICMP6 : IP_PROTOCOL_ICMP))
    return 2;
  type = ((icmp46_header_t *) l4)->type;
  if (is_ip6 ? (type == ICMP6_echo_request || type == ICMP6_echo_reply) :
	       (type == ICMP4_echo_request || type == ICMP4_echo_reply))
    return 3;
  if (is_ip6 ? (type == ICMP6_destination_unreachable || type == ICMP6_time_exceeded || type == ICMP6_redirect) :
	       (type == ICMP4_destination_unreachable || type == ICMP4_redirect || type == ICMP4_time_exceeded))
    return 0;
  return 2;
}

/* Enforcing, a packet SFDP keeps no session for is judged by itself, as stage 1 judges what its
 * sessions do not cover: the arrival zone's pair toward the destination zone (the arrival zone
 * itself where the FIB names none, such as link-local multicast). 1: allowed. */
static_always_inline u8
gfw_v2_sp_judge (gfw_v2_main_t *vm2, gfw_v2_per_thread_t *pt, vlib_buffer_t *b, u8 is_ip6)
{
  gfw_main_t *gm = &gfw_main;
  u8 to_self = 0;
  u8 src = gfw_v2_zone_of (vm2, vnet_buffer (b)->sw_if_index[VLIB_RX]);
  if (src == GFW_V2_ZONE_NONE)
    return 1; /* not a zone's interface: v2 does not judge it */
  u8 dst = gfw_v2_dst_zone (vm2, b, is_ip6, &to_self);
  if (dst == GFW_V2_ZONE_NONE)
    dst = src;
  fa_5tuple_t t;
  clib_memset (&t, 0, sizeof (t));
  gm->acl.fill_5tuple (0, b, is_ip6, 1 /* is_input */, 0 /* is_l2_path */, (fa_5tuple_opaque_t *) &t);
  u32 acl = ~0, rule = ~0;
  u8 v = gfw_v2_pair_verdict (vm2, src, dst, &t, is_ip6, &acl, &rule);
  pt->c.sp_judged++;
  if (v == GFW_V2_VERDICT_DENY_RULE || v == GFW_V2_VERDICT_DENY_DEFAULT)
    {
      pt->c.sp_denied++;
      return 0;
    }
  return 1;
}

static_always_inline uword
gfw_v2_sp_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, u8 is_ip6)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  gfw_v2_per_thread_t *pt = vec_elt_at_index (vm2->per_thread, vm->thread_index);
  u8 enforce = vm2->mode == GFW_V2_MODE_ENFORCE;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left)
    {
      u8 pass = 1;
      switch (gfw_v2_sp_class (b[0], is_ip6))
	{
	case 0:
	  /* ICMP errors pass in both modes, as stage 1's preamble lets them (ADR-0027). */
	  pt->c.unjudged_icmp_error++;
	  break;
	case 1:
	  pt->c.unjudged_fragment++;
	  pass = !enforce || gfw_v2_sp_judge (vm2, pt, b[0], is_ip6);
	  break;
	case 2:
	  pt->c.unjudged_other++;
	  pass = !enforce || gfw_v2_sp_judge (vm2, pt, b[0], is_ip6);
	  break;
	default:
	  /* The session table is full: enforcing, new connections are refused (fail closed). */
	  pt->c.unjudged_overflow++;
	  pass = !enforce;
	}
      if (pass)
	vnet_feature_next_u16 (next, b[0]);
      else
	{
	  next[0] = GFW_V2_INPUT_NEXT_DROP;
	  b[0]->error = node->errors[GFW_V2_INPUT_ERROR_SP_DENY];
	}
      b++, next++, n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (gfw_v2_sp_ip4_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_sp_inline (vm, node, frame, 0);
}

VLIB_NODE_FN (gfw_v2_sp_ip6_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_sp_inline (vm, node, frame, 1);
}

VLIB_REGISTER_NODE (gfw_v2_sp_ip4_node) = {
  .name = "gfw-sp-ip4",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GFW_V2_INPUT_N_ERROR,
  .error_strings = gfw_v2_input_error_strings,
  .sibling_of = "gfw-input-ip4",
};

VLIB_REGISTER_NODE (gfw_v2_sp_ip6_node) = {
  .name = "gfw-sp-ip6",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GFW_V2_INPUT_N_ERROR,
  .error_strings = gfw_v2_input_error_strings,
  .sibling_of = "gfw-input-ip6",
};

/* The ALG service: reads an FTP control connection's commands and replies (ADR-0138). */
static_always_inline uword
gfw_v2_alg_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  gfw_v2_per_thread_t *pt = vec_elt_at_index (vm2->per_thread, vm->thread_index);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left)
    {
      u32 si = sfdp_session_from_flow_index (b[0]->flow_id);
      if (si < vec_len (vm2->sessions))
	{
	  gfw_v2_session_t *r = &vm2->sessions[si];
	  if (r->alg == GFW_V2_ALG_FTP && r->session_id == sfdp_session_at_index (si)->session_id)
	    gfw_v2_ftp_packet (vm, vm2, pt, r, sfdp_direction_from_flow_index (b[0]->flow_id), b[0]);
	}
      sfdp_next (b[0], next);
      b++, next++, n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (gfw_v2_alg_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_alg_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (gfw_v2_alg_node) = {
  .name = "gfw-alg",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

SFDP_SERVICE_DEFINE (gfw_alg) = {
  .node_name = "gfw-alg",
  .runs_before = SFDP_SERVICES ("gfw-continue-ip4", "gfw-continue-ip6", "ip4-lookup", "ip6-lookup",
				"sfdp-nat-output", "sfdp-nat-early-rewrite"),
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check", "gfw-synced", "gfw-policy"),
  .is_terminal = 0,
};

/* gfw-synced (AGT-11): the timer of a TCP connection taken over mid-stream, in place of SFDP's
 * TCP check: the established timeout while it runs; after a FIN or RST, the embryonic one, so
 * the last segments pass and the session ends soon after. */
static_always_inline uword
gfw_v2_synced_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  sfdp_main_t *sfdp = &sfdp_main;
  sfdp_timer_per_thread_data_t *tptd = sfdp_timer_get_per_thread_data (vm->thread_index);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE], **b = bufs;
  u16 nexts[VLIB_FRAME_SIZE], *next = nexts;
  u32 *from = vlib_frame_vector_args (frame), n_left = frame->n_vectors;
  vlib_get_buffers (vm, from, bufs, n_left);
  while (n_left)
    {
      sfdp_session_t *s = sfdp_session_at_index (sfdp_session_from_flow_index (b[0]->flow_id));
      sfdp_tenant_t *t = sfdp_tenant_at_index (sfdp, s->tenant_idx);
      u8 *l3 = vlib_buffer_get_current (b[0]);
      tcp_header_t *tcp = 0;
      if (s->type == SFDP_SESSION_TYPE_IP4 && b[0]->current_length >= sizeof (ip4_header_t) + sizeof (tcp_header_t))
	{
	  ip4_header_t *ip = (ip4_header_t *) l3;
	  u16 hl = ip4_header_bytes (ip);
	  if (ip->protocol == IP_PROTOCOL_TCP && b[0]->current_length >= hl + sizeof (tcp_header_t))
	    tcp = (tcp_header_t *) (l3 + hl);
	}
      else if (s->type == SFDP_SESSION_TYPE_IP6 && b[0]->current_length >= sizeof (ip6_header_t) + sizeof (tcp_header_t))
	{
	  ip6_header_t *ip = (ip6_header_t *) l3;
	  if (ip->protocol == IP_PROTOCOL_TCP) /* no extension headers: sp nodes judge those */
	    tcp = (tcp_header_t *) (ip + 1);
	}
      u8 ending = tcp && (tcp->flags & (TCP_FLAG_FIN | TCP_FLAG_RST));
      sfdp_session_timer_update_maybe_past (&tptd->wheel, SFDP_SESSION_TIMER (s), tptd->current_time,
					    t->timeouts[ending ? SFDP_TIMEOUT_INDEX (EMBRYONIC) :
								 SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED)]);
      sfdp_next (b[0], next);
      b++, next++, n_left--;
    }
  vlib_buffer_enqueue_to_next (vm, node, from, nexts, frame->n_vectors);
  return frame->n_vectors;
}

VLIB_NODE_FN (gfw_v2_synced_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gfw_v2_synced_inline (vm, node, frame);
}

VLIB_REGISTER_NODE (gfw_v2_synced_node) = {
  .name = "gfw-synced",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

SFDP_SERVICE_DEFINE (gfw_synced) = {
  .node_name = "gfw-synced",
  .runs_before = SFDP_SERVICES ("gfw-policy", "gfw-alg", "gfw-continue-ip4", "gfw-continue-ip6", "ip4-lookup",
				"ip6-lookup", "sfdp-nat-output", "sfdp-nat-early-rewrite"),
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check"),
  .is_terminal = 0,
};

SFDP_SERVICE_DEFINE (gfw_policy) = {
  .node_name = "gfw-policy",
  .runs_before = SFDP_SERVICES ("gfw-continue-ip4", "gfw-continue-ip6", "ip4-lookup", "ip6-lookup",
				"sfdp-nat-output", "sfdp-nat-early-rewrite"),
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check", "gfw-synced"),
  .is_terminal = 0,
};

SFDP_SERVICE_DEFINE (gfw_continue_ip4) = {
  .node_name = "gfw-continue-ip4",
  .runs_before = SFDP_SERVICES (0),
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check", "gfw-synced", "gfw-policy", "gfw-alg"),
  .is_terminal = 1,
};

SFDP_SERVICE_DEFINE (gfw_continue_ip6) = {
  .node_name = "gfw-continue-ip6",
  .runs_before = SFDP_SERVICES (0),
  .runs_after = SFDP_SERVICES ("sfdp-drop", "sfdp-l4-lifecycle", "sfdp-tcp-check", "gfw-synced", "gfw-policy", "gfw-alg"),
  .is_terminal = 1,
};

/* --- Configuration (main thread, under the barrier: API handlers and CLI) -------------------- */

static void
gfw_v2_alloc (gfw_v2_main_t *vm2)
{
  if (vm2->per_thread)
    return;
  vec_validate_aligned (vm2->per_thread, vlib_get_n_threads () - 1, CLIB_CACHE_LINE_BYTES);
  for (u32 i = 0; i < vec_len (vm2->per_thread); i++)
    vm2->per_thread[i].seed = 0x9e3779b9 ^ (i * 2654435761u) ^ (u32) clib_cpu_time_now ();
  vec_validate (vm2->expect, GFW_V2_EXPECT_SLOTS - 1);
  clib_spinlock_init (&vm2->expect_lock);
  vec_validate (vm2->src_count[0], GFW_V2_SRC_SLOTS - 1);
  vec_validate (vm2->src_count[1], GFW_V2_SRC_SLOTS - 1);
  vec_validate (vm2->sessions, sfdp_num_sessions () - 1);
  for (int i = 0; i < GFW_V2_MAX_ZONES; i++)
    for (int j = 0; j < GFW_V2_MAX_ZONES; j++)
      vm2->pairs[i][j] = (gfw_v2_pair_t){ .acl_index = ~0, .lc_index = ~0 };
}

/* The SFDP services of the chain, found by name: they live in another plugin. */
static clib_error_t *
gfw_v2_sfdp_ready (gfw_v2_main_t *vm2)
{
  if (vm2->sfdp_ready)
    return 0;
  sfdp_service_main_t *sm = &sfdp_service_main;
  static const char *chain[] = { "sfdp-l4-lifecycle", "sfdp-tcp-check" };
  sfdp_bitmap_t base = 0;
  for (int k = 0; k < ARRAY_LEN (chain); k++)
    {
      uword *p = hash_get_mem (sm->service_index_by_name, chain[k]);
      if (!p)
	return clib_error_return (0, "SFDP service %s missing: is sfdp_services_plugin.so loaded?", chain[k]);
      base |= 1ULL << p[0];
    }
  vm2->sfdp_tcp_mask = base; /* both follow a TCP connection from its SYN */
  /* The chain starts with the lifecycle only: it adds the TCP check to TCP sessions itself.
   * The check parses every packet as TCP; on a UDP session it read payload bytes as flags and
   * set the session's timer from them (a reply with a "FIN" ended the session at once). */
  base &= ~(1ULL << hash_get_mem (sm->service_index_by_name, "sfdp-tcp-check")[0]);
  base |= SFDP_SERVICE_MASK (gfw_policy);
  vm2->chain[0] = base | SFDP_SERVICE_MASK (gfw_continue_ip4);
  vm2->chain[1] = base | SFDP_SERVICE_MASK (gfw_continue_ip6);
  vm2->sfdp_ready = 1;
  return 0;
}

/* SFDP's services are there (their plugin is loaded): v2 can build its chains. */
int
gfw_v2_sfdp_available (void)
{
  clib_error_t *e = gfw_v2_sfdp_ready (&gfw_v2_main);
  if (!e)
    return 1;
  clib_error_free (e);
  return 0;
}

static_always_inline u32
gfw_v2_tenant_id (u8 zone, u8 is_ip6)
{
  return GFW_V2_TENANT_BASE + 2 * (u32) zone + is_ip6;
}

static void
gfw_v2_tenant_timeouts (gfw_v2_main_t *vm2, u8 zone, u8 is_ip6)
{
  sfdp_main_t *sfdp = &sfdp_main;
  u32 tid = gfw_v2_tenant_id (zone, is_ip6);
  u32 idx[] = { SFDP_TIMEOUT_INDEX (ESTABLISHED), SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED), SFDP_TIMEOUT_INDEX (SECURITY) };
  for (int k = 0; k < ARRAY_LEN (idx); k++)
    {
      u32 v = vm2->timeouts[k] ? vm2->timeouts[k] : sfdp->timeouts[idx[k]].val;
      clib_error_t *e = sfdp_set_timeout (sfdp, tid, idx[k], v);
      if (e)
	clib_error_report (e);
    }
}

/* Make sure zone's tenant for one IP version exists in routing context ctx. A tenant whose
 * context must change is recreated once it has no interface and no session left; until then
 * the binding fails and the agent retries. */
static clib_error_t *
gfw_v2_tenant_ensure (gfw_v2_main_t *vm2, u8 zone, u8 is_ip6, u32 ctx)
{
  sfdp_main_t *sfdp = &sfdp_main;
  gfw_v2_tenant_t *t = &vm2->tenants[zone][is_ip6];
  u32 tid = gfw_v2_tenant_id (zone, is_ip6);
  clib_error_t *err;
  if (t->created && t->context == ctx)
    return 0;
  if (t->created)
    {
      if (t->n_if)
	return clib_error_return (0, "zone %u has interfaces in two routing tables (%u, %u)", zone, t->context, ctx);
      sfdp_session_t *s;
      u32 live = 0, tidx = ~0;
      clib_bihash_kv_8_8_t kv = { .key = tid };
      if (!clib_bihash_search_inline_8_8 (&sfdp->tenant_idx_by_id, &kv))
	tidx = kv.value;
      pool_foreach (s, sfdp->sessions)
	{
	  if (s->state != SFDP_SESSION_STATE_FREE && s->tenant_idx == tidx)
	    {
	      sfdp_kill_session (sfdp, s - sfdp->sessions, 0);
	      live++;
	    }
	}
      if (live)
	return clib_error_return (0, "zone %u: %u sessions of the old routing table are closing, retry", zone, live);
      if ((err = sfdp_tenant_add_del (sfdp, tid, 0, 1 /* is_del */)))
	return err;
      t->created = 0;
    }
  if ((err = sfdp_tenant_add_del (sfdp, tid, ctx, 0)))
    return err;
  t->created = 1;
  t->context = ctx;
  for (u8 dir = 0; dir < SFDP_FLOW_F_B_N; dir++)
    if ((err = sfdp_set_services (sfdp, tid, vm2->chain[is_ip6], dir)))
      return err;
  u32 sp = is_ip6 ? gfw_v2_sp_ip6_node.index : gfw_v2_sp_ip4_node.index;
  for (u32 k = 0; k < SFDP_N_SP_NODES; k++)
    if ((err = sfdp_set_sp_node (sfdp, tid, k, sp)))
      return err;
  gfw_v2_tenant_timeouts (vm2, zone, is_ip6);
  return 0;
}

clib_error_t *
gfw_v2_flood_set (u8 zone, const gfw_v2_flood_rate_t rate[GFW_V2_FLOOD_N], u32 max_per_source)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  if (zone >= GFW_V2_ZONE_SELF)
    return clib_error_return (0, "zone %u out of range", zone);
  gfw_v2_alloc (vm2);
  gfw_v2_flood_t *f = &vm2->flood[zone];
  /* Each worker meters the connections RSS gives it: its share of the thresholds. */
  u32 workers = clib_max (1, vlib_num_workers ());
  u8 on = max_per_source != 0;
  for (int c = 0; c < GFW_V2_FLOOD_N; c++)
    {
      gfw_v2_flood_rate_t r = rate[c];
      if (r.maximum && (r.activate == 0 || r.activate > r.maximum))
	r.activate = r.maximum;
      f->rate[c] = r;
      f->per_worker[c] = (gfw_v2_flood_rate_t){ .alarm = r.alarm ? clib_max (1, (r.alarm + workers - 1) / workers) : 0,
						.activate = clib_max (1, (r.activate + workers - 1) / workers),
						.maximum = r.maximum ? clib_max (1, (r.maximum + workers - 1) / workers) : 0 };
      on |= r.maximum != 0;
    }
  f->max_per_source = max_per_source;
  vm2->flood_on[zone] = on;
  return 0;
}

void
gfw_v2_flood_read (u8 zone, u32 rate[GFW_V2_FLOOD_N], u8 alarm[GFW_V2_FLOOD_N], gfw_v2_flood_thread_t *sum)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  f64 now = vlib_time_now (vlib_get_main ());
  clib_memset (sum, 0, sizeof (*sum));
  for (int c = 0; c < GFW_V2_FLOOD_N; c++)
    rate[c] = alarm[c] = 0;
  if (zone >= GFW_V2_ZONE_SELF)
    return;
  gfw_v2_per_thread_t *pt;
  vec_foreach (pt, vm2->per_thread)
    {
      gfw_v2_flood_thread_t *ft = &pt->flood[zone];
      for (int c = 0; c < GFW_V2_FLOOD_N; c++)
	{
	  rate[c] += gfw_v2_meter_rate (&ft->meter[c], now);
	  alarm[c] |= ft->alarm_at[c] != 0 && now - ft->alarm_at[c] < 10.0;
	  sum->red_drops[c] += ft->red_drops[c];
	  sum->max_drops[c] += ft->max_drops[c];
	}
      sum->source_drops += ft->source_drops;
    }
}

clib_error_t *
gfw_v2_set (u8 mode, u32 established, u32 tcp_established, u32 security, u8 alg_off)
{
  if (mode > GFW_V2_MODE_ENFORCE)
    return clib_error_return (0, "mode %u unknown", mode);
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  gfw_v2_alloc (vm2);
  u8 was = vm2->mode;
  vm2->mode = mode;
  vm2->timeouts[0] = established;
  vm2->timeouts[1] = tcp_established;
  vm2->timeouts[2] = security;
  vm2->alg_off = alg_off;
  for (int z = 0; z < GFW_V2_ZONE_SELF; z++)
    for (u8 v = 0; v < 2; v++)
      if (vm2->tenants[z][v].created)
	gfw_v2_tenant_timeouts (vm2, z, v);
  if (was != mode)
    gfw_v2_rematch (); /* shadow verdicts become drops, or drops go */
  return 0;
}

clib_error_t *
gfw_v2_set_mode (u8 mode)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  return gfw_v2_set (mode, vm2->timeouts[0], vm2->timeouts[1], vm2->timeouts[2], vm2->alg_off);
}

/* Bind an interface to a zone: its packets (IPv4 and IPv6) enter SFDP as the zone's tenants.
 * GFW_V2_ZONE_NONE unbinds it. */
clib_error_t *
gfw_v2_interface_zone_set (u32 sw_if_index, u8 zone, u8 post_nat)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  clib_error_t *err;
  if (zone != GFW_V2_ZONE_NONE && zone >= GFW_V2_ZONE_SELF)
    return clib_error_return (0, "zone %u out of range", zone);
  if (!vnet_sw_interface_is_valid (vnet_get_main (), sw_if_index))
    return clib_error_return (0, "interface %u does not exist", sw_if_index);
  if ((err = gfw_v2_sfdp_ready (vm2)))
    return err;
  gfw_v2_alloc (vm2);
  vec_validate_init_empty (vm2->zone_by_sw_if, sw_if_index, GFW_V2_ZONE_NONE);
  vec_validate_init_empty (vm2->post_nat_by_sw_if, sw_if_index, 0);
  u8 old = vm2->zone_by_sw_if[sw_if_index], old_post = vm2->post_nat_by_sw_if[sw_if_index];
  post_nat = zone != GFW_V2_ZONE_NONE && post_nat;
  if (old == zone && old_post == post_nat)
    return 0;
  if (zone != GFW_V2_ZONE_NONE)
    {
      u32 ctx[2] = { ip4_fib_table_get_index_for_sw_if_index (sw_if_index),
		     ip6_fib_table_get_index_for_sw_if_index (sw_if_index) };
      for (u8 v = 0; v < 2; v++)
	if ((err = gfw_v2_tenant_ensure (vm2, zone, v, ctx[v])))
	  return err;
    }
  for (u8 v = 0; v < 2; v++)
    {
      static const char *arc[] = { "ip4-unicast", "ip6-unicast" };
      const char *feat_old = v ? "gfw-input-ip6" : old_post ? "gfw-input-ip4-nat" : "gfw-input-ip4";
      const char *feat_new = v ? "gfw-input-ip6" : post_nat ? "gfw-input-ip4-nat" : "gfw-input-ip4";
      vec_validate_init_empty (vm2->tenant_idx_by_sw_if[v], sw_if_index, ~0);
      if (old != GFW_V2_ZONE_NONE)
	vm2->tenants[old][v].n_if--;
      if (zone != GFW_V2_ZONE_NONE)
	{
	  clib_bihash_kv_8_8_t kv = { .key = gfw_v2_tenant_id (zone, v) };
	  if (clib_bihash_search_inline_8_8 (&sfdp_main.tenant_idx_by_id, &kv))
	    return clib_error_return (0, "zone %u: SFDP tenant missing", zone);
	  vm2->tenant_idx_by_sw_if[v][sw_if_index] = kv.value;
	  vm2->tenants[zone][v].n_if++;
	}
      else
	vm2->tenant_idx_by_sw_if[v][sw_if_index] = ~0;
      u8 was_on = old != GFW_V2_ZONE_NONE, on = zone != GFW_V2_ZONE_NONE;
      u8 same = feat_old == feat_new || !strcmp (feat_old, feat_new);
      if (was_on && (!on || !same))
	vnet_feature_enable_disable (arc[v], feat_old, sw_if_index, 0, 0, 0);
      if (on && (!was_on || !same))
	vnet_feature_enable_disable (arc[v], feat_new, sw_if_index, 1, 0, 0);
    }
  vm2->zone_by_sw_if[sw_if_index] = zone;
  vm2->post_nat_by_sw_if[sw_if_index] = post_nat;
  gfw_v2_rematch ();
  return 0;
}

clib_error_t *
gfw_v2_pair_set (u8 src, u8 dst, u32 acl_index, u8 default_allow, u8 is_add, u8 log_default, u32 *logged)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  gfw_main_t *gm = &gfw_main;
  if (src >= GFW_V2_ZONE_SELF || dst >= GFW_V2_ZONE_SELF)
    return clib_error_return (0, "zone pair %u -> %u out of range", src, dst);
  clib_error_t *err = gfw_acl_ready (gm);
  if (err)
    return err;
  gfw_v2_alloc (vm2);
  if (vm2->acl_user_id == ~0)
    vm2->acl_user_id = gm->acl.register_user_module ("gfw-v2", "src_zone", "dst_zone");
  gfw_v2_pair_t *p = &vm2->pairs[src][dst];
  if (is_add && acl_index != ~0 && !gm->acl.acl_exists (acl_index))
    return clib_error_return (0, "ACL %u does not exist", acl_index);
  if (p->lc_index != ~0 && (!is_add || acl_index == ~0))
    {
      gm->acl.put_lookup_context_index (p->lc_index);
      p->lc_index = ~0;
    }
  if (is_add && acl_index != ~0)
    {
      if (p->lc_index == ~0)
	{
	  int lc = gm->acl.get_lookup_context_index (vm2->acl_user_id, src, dst);
	  if (lc < 0)
	    return clib_error_return (0, "no ACL lookup context: %d", lc);
	  p->lc_index = lc;
	}
      u32 *acls = 0;
      vec_add1 (acls, acl_index);
      gm->acl.set_acl_vec_for_context (p->lc_index, acls);
      vec_free (acls);
    }
  p->acl_index = is_add ? acl_index : ~0;
  p->default_allow = is_add && default_allow;
  p->is_set = is_add;
  p->log_default = is_add && log_default;
  clib_bitmap_zero (p->logged);
  if (is_add && acl_index != ~0)
    {
      u32 *e;
      vec_foreach (e, logged)
	p->logged = clib_bitmap_set (p->logged, *e, 1);
    }
  gfw_v2_rematch ();
  return 0;
}

/* A TCP connection taken over mid-stream (AGT-11): SFDP's lifecycle and TCP check, which follow
 * a connection from its SYN (the check removes one whose first packet is no SYN; the lifecycle
 * adds the check on a TCP session's first packet), give way to gfw-synced, which keeps the
 * session's timer. UDP keeps SFDP's lifecycle: it has no SYN to miss. */
static_always_inline void
gfw_v2_synced_chain (gfw_v2_main_t *vm2, sfdp_session_t *s)
{
  if (s->proto != IP_PROTOCOL_TCP)
    return;
  for (u8 d = 0; d < SFDP_FLOW_F_B_N; d++)
    s->bitmaps[d] = (s->bitmaps[d] & ~vm2->sfdp_tcp_mask) | SFDP_SERVICE_MASK (gfw_synced);
}

/* Put gfw-policy back on every live session of a tenant that uses it, with the tenant's full
 * chains (a session dropped by a deny may be allowed now): each is judged again on its next
 * packet. Under the barrier. */
static void
gfw_v2_rematch_now (void)
{
  sfdp_main_t *sfdp = &sfdp_main;
  sfdp_session_t *s;
  if (!sfdp->sessions)
    return;
  u64 n = 0;
  pool_foreach (s, sfdp->sessions)
    {
      if (s->state == SFDP_SESSION_STATE_FREE)
	continue;
      sfdp_tenant_t *t = sfdp_tenant_at_index (sfdp, s->tenant_idx);
      if (!((t->bitmaps[SFDP_FLOW_FORWARD] | t->bitmaps[SFDP_FLOW_REVERSE]) & SFDP_SERVICE_MASK (gfw_policy)))
	continue;
      s->bitmaps[SFDP_FLOW_FORWARD] = t->bitmaps[SFDP_FLOW_FORWARD];
      s->bitmaps[SFDP_FLOW_REVERSE] = t->bitmaps[SFDP_FLOW_REVERSE];
      /* What gfw added to or took from a session's chain stays: an FTP control connection
       * keeps its ALG, an imported one goes on without SFDP's TCP check (AGT-11). */
      u32 si = s - sfdp->sessions;
      gfw_v2_session_t *r = si < vec_len (gfw_v2_main.sessions) ? &gfw_v2_main.sessions[si] : 0;
      if (r && r->session_id == s->session_id)
	{
	  if (r->alg == GFW_V2_ALG_FTP)
	    for (u8 d = 0; d < SFDP_FLOW_F_B_N; d++)
	      s->bitmaps[d] |= SFDP_SERVICE_MASK (gfw_alg);
	  if (r->synced)
	    gfw_v2_synced_chain (&gfw_v2_main, s);
	}
      n++;
    }
  if (gfw_v2_main.per_thread)
    gfw_v2_main.per_thread[0].c.rejudged += n;
}

/* Import a session the HA peer exported (AGT-11): created in SFDP and owned by a worker (picked
 * by the connection's hash; traffic arriving at another worker is handed to it), with SFDP's
 * TCP check left out (the connection is running) and gfw's judgement pending: the first packet
 * after a failover is judged as after a policy change. An imported session no traffic takes
 * ends after its tenant's established timeout unless the peer exports it again.
 * The session's timer runs on the owner's wheel with the established timeout.
 * SFDP's sessions bound to no worker are not used: VPP 26.10's binding of them reads its
 * compare-and-swap's success as a failure and hands the packet to thread ~0 (crash, found by
 * TestLiveGfwV2Import). Main thread, workers stopped (API barrier). Returns 0 imported,
 * 1 refreshed, -1 refused. */
int
gfw_v2_import (vlib_main_t *vm, u8 zone, u8 is_ip6, u8 proto, const ip46_address_t *src, const ip46_address_t *dst,
	       u16 sport, u16 dport)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  sfdp_main_t *sfdp = &sfdp_main;
  if (!vec_len (vm2->per_thread))
    return -1;
  gfw_v2_per_thread_t *pt = vec_elt_at_index (vm2->per_thread, 0);
  if (zone >= GFW_V2_ZONE_SELF || !vm2->tenants[zone][is_ip6].created ||
      (proto != IP_PROTOCOL_TCP && proto != IP_PROTOCOL_UDP))
    goto refused;
  clib_bihash_kv_8_8_t tkv = { .key = gfw_v2_tenant_id (zone, is_ip6) };
  if (clib_bihash_search_inline_8_8 (&sfdp->tenant_idx_by_id, &tkv))
    goto refused;
  u32 ti = tkv.value;
  sfdp_tenant_t *tenant = sfdp_tenant_at_index (sfdp, ti);

  /* A packet of the connection, as its opener sent it, for SFDP's key. */
  u32 bi;
  if (vlib_buffer_alloc (vm, &bi, 1) != 1)
    goto refused;
  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
  u8 *p = vlib_buffer_get_current (b);
  u16 l3 = is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t);
  u16 len = l3 + sizeof (tcp_header_t);
  clib_memset (p, 0, len);
  if (is_ip6)
    {
      ip6_header_t *ip = (ip6_header_t *) p;
      ip->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (0x60000000);
      ip->payload_length = clib_host_to_net_u16 (sizeof (tcp_header_t));
      ip->protocol = proto;
      ip->hop_limit = 64;
      ip->src_address = src->ip6;
      ip->dst_address = dst->ip6;
    }
  else
    {
      ip4_header_t *ip = (ip4_header_t *) p;
      ip->ip_version_and_header_length = 0x45;
      ip->length = clib_host_to_net_u16 (len);
      ip->ttl = 64;
      ip->protocol = proto;
      ip->src_address = src->ip4;
      ip->dst_address = dst->ip4;
    }
  udp_header_t *l4 = (udp_header_t *) (p + l3); /* TCP's ports are at the same place */
  l4->src_port = clib_host_to_net_u16 (sport);
  l4->dst_port = clib_host_to_net_u16 (dport);
  b->current_length = len;
  vnet_buffer (b)->sw_if_index[VLIB_RX] = 0;

  u32 n_workers = vlib_num_workers ();
  u32 thread = n_workers ? 1 + (u32) (clib_xxhash (src->as_u64[1] ^ dst->as_u64[1] ^ ((u64) sport << 16 | dport)) % n_workers) : 0;
  u32 si = ~0;
  int err = sfdp_create_session (vm, b, tenant->context_id, thread, ti, &si, is_ip6);
  /* On a collision SFDP does not return the index: find the session by its key. */
  u64 lv = 0, h = 0;
  i16 off = 0;
  int found;
  if (is_ip6)
    {
      sfdp_session_ip6_key_t k6 = {};
      sfdp_calc_key_v6 (b, tenant->context_id, &k6, &lv, &h, &off, 0);
      clib_bihash_kv_48_8_t kv;
      clib_memcpy_fast (&kv.key, &k6, sizeof (kv.key));
      found = !clib_bihash_search_inline_48_8 (&sfdp->table6, &kv);
      lv = kv.value;
    }
  else
    {
      sfdp_session_ip4_key_t k4 = {};
      sfdp_calc_key_v4 (b, tenant->context_id, &k4, &lv, &h, &off, 0);
      clib_bihash_kv_24_8_t kv;
      clib_memcpy_fast (&kv.key, &k4, sizeof (kv.key));
      found = !clib_bihash_search_inline_24_8 (&sfdp->table4, &kv);
      lv = kv.value;
    }
  vlib_buffer_free (vm, &bi, 1);
  if (err == 1 || !found)
    goto refused;
  si = sfdp_session_index_from_lookup (lv);
  sfdp_session_t *s = sfdp_session_at_index (si);
  f64 now = vlib_time_now (vm);
  u32 timeout = tenant->timeouts[proto == IP_PROTOCOL_TCP ? SFDP_TIMEOUT_INDEX (TCP_ESTABLISHED) :
							    SFDP_TIMEOUT_INDEX (ESTABLISHED)];
  gfw_v2_session_t *r = si < vec_len (vm2->sessions) ? &vm2->sessions[si] : 0;
  u8 mine_r = r && r->session_id == s->session_id;
  if (err == 2 && !(mine_r && r->verdict == GFW_V2_VERDICT_DENY_STATE && !r->imported))
    {
      /* Already here: an earlier import not taken yet by traffic gets its end moved; a session
       * of this node's own stays as it is. */
      if (mine_r && r->imported)
	sfdp_session_timer_update_maybe_past (&sfdp_timer_get_per_thread_data (s->owning_thread_index)->wheel,
					      SFDP_SESSION_TIMER (s), now, timeout);
      pt->c.import_refreshed++;
      return 1;
    }
  if (err == 2)
    {
      /* The connection's packets came before the peer's export (a failover within the sync
       * interval): this node denied them as out of state. The import takes the session over:
       * its chain back, without the TCP check, the timer from the embryonic timeout to the
       * established one, and the judgement pending (r keeps its id; adopted on the next packet). */
      s->state = SFDP_SESSION_STATE_ESTABLISHED;
      sfdp_tenant_t *st = sfdp_tenant_at_index (sfdp, s->tenant_idx);
      for (u8 d = 0; d < SFDP_FLOW_F_B_N; d++)
	s->bitmaps[d] = st->bitmaps[d];
      gfw_v2_synced_chain (vm2, s);
      sfdp_session_timer_t *tm = SFDP_SESSION_TIMER (s);
      sfdp_session_timer_update_maybe_past (&sfdp_timer_get_per_thread_data (s->owning_thread_index)->wheel, tm,
					    now, timeout);
      r->imported = r->synced = 1;
      pt->c.imported++;
      pt->c.import_took_over++;
      return 0;
    }
  s->state = SFDP_SESSION_STATE_ESTABLISHED;
  gfw_v2_synced_chain (vm2, s);
  /* SFDP started its embryonic timer on this thread's wheel: it belongs on the owner's, with
   * the established timeout; with no traffic SFDP ends the session then. */
  sfdp_session_timer_t *timer = SFDP_SESSION_TIMER (s);
  sfdp_timer_per_thread_data_t *mine = sfdp_timer_get_per_thread_data (vm->thread_index);
  sfdp_timer_per_thread_data_t *owner = sfdp_timer_get_per_thread_data (thread);
  if (owner != mine)
    {
      sfdp_session_timer_stop (&mine->wheel, timer);
      sfdp_session_timer_start (&owner->wheel, timer, si, now, timeout);
    }
  else
    sfdp_session_timer_update_maybe_past (&mine->wheel, timer, now, timeout);
  vec_validate (vm2->sessions, si);
  r = &vm2->sessions[si];
  clib_memset (r, 0, sizeof (*r));
  r->session_id = s->session_id;
  r->imported = r->synced = 1;
  r->src_zone = zone;
  r->acl_index = r->rule_index = ~0;
  pt->c.imported++;
  return 0;

refused:
  pt->c.import_failed++;
  return -1;
}


/* Configuration changes ask for a rematch; this process runs one walk for a burst of them (an
 * agent commit sets many pairs), 50 ms after the last. */
static uword
gfw_v2_rematch_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  uword *data = 0;
  while (1)
    {
      vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, &data);
      vec_reset_length (data);
      /* Coalesce: keep waiting while requests keep coming. */
      while (vlib_process_wait_for_event_or_clock (vm, 0.05) != ~0)
	{
	  vlib_process_get_events (vm, &data);
	  vec_reset_length (data);
	}
      vlib_worker_thread_barrier_sync (vm);
      gfw_v2_rematch_now ();
      vlib_worker_thread_barrier_release (vm);
    }
  return 0;
}

VLIB_REGISTER_NODE (gfw_v2_rematch_node) = {
  .function = gfw_v2_rematch_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "gfw-v2-rematch",
};

void
gfw_v2_rematch (void)
{
  vlib_process_signal_event (vlib_get_main (), gfw_v2_rematch_node.index, 1, 0);
}

void
gfw_v2_counters (gfw_v2_counters_t *sum)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  clib_memset (sum, 0, sizeof (*sum));
  gfw_v2_per_thread_t *pt;
  vec_foreach (pt, vm2->per_thread)
    {
#define _(n, s) sum->n += pt->c.n;
      foreach_gfw_v2_counter
#undef _
    }
}

/* --- CLI ------------------------------------------------------------------------------------- */

static clib_error_t *
gfw_v2_show_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  u8 denied = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "denied"))
	denied = 1;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  static const char *modes[] = { "off", "shadow", "enforce" };
  vlib_cli_output (vm, "gfw v2 (ADR-0130): %s", modes[vm2->mode]);
  if (!vm2->per_thread)
    return 0;
  gfw_v2_counters_t c;
  gfw_v2_counters (&c);
#define _(n, s) vlib_cli_output (vm, "  %-40s %llu", s, c.n);
  foreach_gfw_v2_counter
#undef _
  for (u32 i = 0; i < vec_len (vm2->zone_by_sw_if); i++)
    if (vm2->zone_by_sw_if[i] != GFW_V2_ZONE_NONE)
      vlib_cli_output (vm, "  %U: zone %u", format_vnet_sw_if_index_name, vnet_get_main (), i,
		       (u32) vm2->zone_by_sw_if[i]);
  for (int i = 0; i < GFW_V2_MAX_ZONES; i++)
    for (int j = 0; j < GFW_V2_MAX_ZONES; j++)
      if (vm2->pairs[i][j].is_set)
	vlib_cli_output (vm, "  pair %U -> %U: acl %d, default %s", format_gfw_v2_zone, (u32) i, format_gfw_v2_zone,
			 (u32) j, (i32) vm2->pairs[i][j].acl_index, vm2->pairs[i][j].default_allow ? "allow" : "deny");
  if (!denied)
    return 0;
  gfw_v2_per_thread_t *pt;
  vec_foreach (pt, vm2->per_thread)
    {
      u32 n = pt->denied_n < GFW_V2_DENIED_RING ? (u32) pt->denied_n : GFW_V2_DENIED_RING;
      for (u32 k = 0; k < n; k++)
	{
	  gfw_v2_denied_t *d = &pt->denied[(pt->denied_next + GFW_V2_DENIED_RING - n + k) % GFW_V2_DENIED_RING];
	  ip46_type_t ty = d->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4;
	  vlib_cli_output (vm, "  [%u] %U %U:%u -> %U:%u zones %U -> %U %U (acl %d entry %d)",
			   (u32) (pt - vm2->per_thread), format_ip_protocol, d->proto, format_ip46_address, &d->src, ty,
			   (u32) d->sport, format_ip46_address, &d->dst, ty, (u32) d->dport, format_gfw_v2_zone, (u32) d->src_zone, format_gfw_v2_zone,
			   (u32) d->dst_zone, format_gfw_v2_verdict, (u32) d->verdict, (i32) d->acl_index,
			   (i32) d->rule_index);
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (gfw_v2_show_command, static) = {
  .path = "show gfw v2",
  .short_help = "show gfw v2 [denied]",
  .function = gfw_v2_show_fn,
};

static clib_error_t *
gfw_v2_set_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 sw_if_index = ~0, zone = ~0, src = ~0, dst = ~0, acl = ~0;
  u8 is_del = 0, allow = 0;
  vnet_main_t *vnm = vnet_get_main ();
  if (unformat (input, "mode off"))
    return gfw_v2_set_mode (GFW_V2_MODE_OFF);
  if (unformat (input, "mode shadow"))
    return gfw_v2_set_mode (GFW_V2_MODE_SHADOW);
  if (unformat (input, "mode enforce"))
    return gfw_v2_set_mode (GFW_V2_MODE_ENFORCE);
  if (unformat (input, "interface %U zone %u", unformat_vnet_sw_interface, vnm, &sw_if_index, &zone))
    return gfw_v2_interface_zone_set (sw_if_index, (u8) zone, unformat (input, "after-nat"));
  if (unformat (input, "interface %U none", unformat_vnet_sw_interface, vnm, &sw_if_index))
    return gfw_v2_interface_zone_set (sw_if_index, GFW_V2_ZONE_NONE, 0);
  if (unformat (input, "pair %u", &src))
    {
      if (!unformat (input, "%u", &dst))
	return clib_error_return (0, "destination zone expected");
      while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
	{
	  if (unformat (input, "acl %u", &acl))
	    ;
	  else if (unformat (input, "default allow"))
	    allow = 1;
	  else if (unformat (input, "default deny"))
	    allow = 0;
	  else if (unformat (input, "del"))
	    is_del = 1;
	  else
	    return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
	}
      return gfw_v2_pair_set ((u8) src, (u8) dst, acl, allow, !is_del, 0, 0);
    }
  return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
}

VLIB_CLI_COMMAND (gfw_v2_set_command, static) = {
  .path = "set gfw v2",
  .short_help = "set gfw v2 mode <off|shadow|enforce> | interface <if> <zone <n>|none> | pair <src> <dst> [acl "
		"<n>] [default <allow|deny>] [del]",
  .function = gfw_v2_set_fn,
};

/* What the HA sync API does, by hand (AGT-11): support and the conformance test, which removes
 * a running connection's session and imports it in one CLI script, as a failover does. */
static clib_error_t *
gfw_v2_import_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 zone = ~0, sport = 0, dport = 0;
  u8 proto = 0;
  ip46_address_t src = {}, dst = {};
  if (!unformat (input, "zone %u", &zone))
    return clib_error_return (0, "zone expected");
  if (unformat (input, "tcp"))
    proto = IP_PROTOCOL_TCP;
  else if (unformat (input, "udp"))
    proto = IP_PROTOCOL_UDP;
  else
    return clib_error_return (0, "tcp or udp expected");
  if (!unformat (input, "%U %u %U %u", unformat_ip46_address, &src, IP46_TYPE_ANY, &sport, unformat_ip46_address,
		 &dst, IP46_TYPE_ANY, &dport) ||
      sport > 65535 || dport > 65535)
    return clib_error_return (0, "<src> <sport> <dst> <dport> expected");
  u8 is_ip6 = !ip46_address_is_ip4 (&src);
  if (is_ip6 == ip46_address_is_ip4 (&dst) || zone > 255)
    return clib_error_return (0, "addresses of one family and a zone expected");
  int r = gfw_v2_import (vm, (u8) zone, is_ip6, proto, &src, &dst, (u16) sport, (u16) dport);
  if (r < 0)
    return clib_error_return (0, "refused (no such zone, or the session table is full)");
  vlib_cli_output (vm, r ? "refreshed" : "imported");
  return 0;
}

VLIB_CLI_COMMAND (gfw_v2_import_command, static) = {
  .path = "gfw v2 import",
  .short_help = "gfw v2 import zone <n> <tcp|udp> <src> <sport> <dst> <dport>",
  .function = gfw_v2_import_fn,
};

static clib_error_t *
gfw_v2_init (vlib_main_t *vm)
{
  gfw_v2_main.acl_user_id = ~0;
  return 0;
}

VLIB_INIT_FUNCTION (gfw_v2_init);

/* See v2.h. b->flow_id is what SFDP's lookup left there (it survives gdpi's handoff to its own
 * thread); it is trusted only when gfw's record of that session index belongs to the session
 * now there, was judged, and matches the packet's family, protocol and server port. A buffer
 * that never passed SFDP holds the template's flow_id 0 and fails these checks unless session 0
 * is that connection. The record and session belong to SFDP's owning thread, which may be
 * another one: the session id is read before and after the checks, and a session freed or
 * reused meanwhile gives 0. */
/* __clib_export: plugins are built with hidden visibility, and gdpi resolves this symbol with
 * vlib_get_plugin_symbol (dlsym), which sees only exported symbols. */
__clib_export u64
gfw_v2_buffer_session_id (vlib_buffer_t *b, u8 is_ip6, u8 proto, u16 sport, u16 dport)
{
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  sfdp_main_t *sfdp = &sfdp_main;
  if (vm2->mode == GFW_V2_MODE_OFF)
    return 0;
  u32 si = sfdp_session_from_flow_index (b->flow_id);
  if (si >= vec_len (vm2->sessions) || pool_is_free_index (sfdp->sessions, si))
    return 0;
  sfdp_session_t *s = sfdp_session_at_index (si);
  gfw_v2_session_t *r = &vm2->sessions[si];
  u64 id = clib_atomic_load_acq_n (&s->session_id);
  if (s->state == SFDP_SESSION_STATE_FREE || r->session_id != id || r->verdict == GFW_V2_VERDICT_NONE ||
      r->is_ip6 != is_ip6 || r->proto != proto)
    return 0;
  if ((proto == IP_PROTOCOL_TCP || proto == IP_PROTOCOL_UDP) && dport != r->dport && sport != r->dport)
    return 0;
  return clib_atomic_load_acq_n (&s->session_id) == id ? id : 0;
}
