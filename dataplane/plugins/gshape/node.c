/*
 * gshape data path (ADR-0059).
 *
 *   gshape-ip{4,6}-output, gshape-ip{4,6}-input   features: hand each packet to its shaper's
 *                                                  owner thread, or queue it if this is the owner
 *   gshape-queue-{upload,download}                 the owner's end of the handoff: queue
 *   gshape-dequeue                                 input node on owner threads: send at the rate
 *
 * Scheduling, per shaped direction:
 *   - the shaper's clock lets a packet leave when it reaches now, then advances by the packet's
 *     length (plus the link overhead) at the rate;
 *   - the tin: voice, video and bulk, in that order, while under their share of the rate (each
 *     tin has its own clock at its share); otherwise weighted round robin over the backlogged
 *     tins (weights = shares). Best effort has no guaranteed share; it gets what the others leave
 *     and its weight in the round robin;
 *   - inside a tin, FQ-CoDel: flow queues by 5-tuple hash, new flows first, deficit round robin
 *     with a quantum of one MTU, CoDel (RFC 8289) at dequeue. As in FQ-CoDel and CAKE (RFC 8290
 *     §4.1), a packet of an ECN-capable transport is marked Congestion Experienced instead of
 *     dropped;
 *   - over the queue limit, packets are dropped from the head of the longest flow queue.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vppinfra/xxhash.h>
#include <math.h>

#include <gshape/gshape.h>

#define foreach_gshape_error                                                                       \
  _ (HANDOFF_DROP, "handoff queue full, dropped")                                                  \
  _ (NO_SHAPER, "no shaper on the interface, dropped")                                             \
  _ (OVERFLOW, "queue full, dropped")                                                              \
  _ (CODEL, "CoDel, dropped")

typedef enum
{
#define _(sym, str) GSHAPE_ERROR_##sym,
  foreach_gshape_error
#undef _
    GSHAPE_N_ERROR,
} gshape_error_t;

static vlib_error_desc_t gshape_error_counters[] = {
#define _(sym, str) { .name = #sym, .desc = str, .severity = VL_COUNTER_SEVERITY_ERROR },
  foreach_gshape_error
#undef _
};

typedef struct
{
  u32 sw_if_index;
  u32 shaper;
  u32 owner;
} gshape_trace_t;

static u8 *
format_gshape_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  gshape_trace_t *t = va_arg (*args, gshape_trace_t *);
  if (t->shaper == ~0)
    return format (s, "gshape: sw_if_index %u not shaped", t->sw_if_index);
  return format (s, "gshape: sw_if_index %u shaper %u owner thread %u", t->sw_if_index, t->shaper,
		 t->owner);
}

/* --- queues ---------------------------------------------------------------------------------- */

static_always_inline void
gshape_list_push (gshape_t *s, gshape_list_t *l, u32 fi)
{
  s->flows[fi].next = ~0;
  if (l->head == ~0)
    l->head = fi;
  else
    s->flows[l->tail].next = fi;
  l->tail = fi;
}

static_always_inline u32
gshape_list_pop (gshape_t *s, gshape_list_t *l)
{
  u32 fi = l->head;
  l->head = s->flows[fi].next;
  if (l->head == ~0)
    l->tail = ~0;
  return fi;
}

/* Takes the head packet of a flow queue off all the counts; returns its entry. */
static_always_inline u32
gshape_flow_pop (gshape_t *s, u32 fi)
{
  gshape_flow_t *fl = &s->flows[fi];
  u32 pi = fl->head;
  gshape_pkt_t *p = &s->pkts[pi];
  fl->head = p->next;
  if (fl->head == ~0)
    fl->tail = ~0;
  fl->bytes -= p->len;
  fl->n_pkts--;
  gshape_tin_t *t = &s->tins[fi / GSHAPE_FLOWS_PER_TIN];
  t->backlog_bytes -= p->len;
  t->backlog_pkts--;
  s->backlog_bytes -= p->len;
  s->backlog_pkts--;
  return pi;
}

static_always_inline void
gshape_pkt_free (gshape_t *s, u32 pi)
{
  s->pkts[pi].next = s->free_head;
  s->free_head = pi;
}

static_always_inline void
gshape_drop (vlib_main_t *vm, gshape_main_t *gm, gshape_t *s, u32 pi)
{
  vec_add1 (gm->drops[vm->thread_index], s->pkts[pi].bi);
  gshape_pkt_free (s, pi);
}

/* RFC 3168: mark an ECN-capable packet Congestion Experienced. Returns 1 when the packet carries
 * CE now (it was ECT(0) or ECT(1), or already CE), 0 when its transport is not ECN-capable. */
static int
gshape_ecn_mark (vlib_main_t *vm, gshape_t *s, u32 pi)
{
  vlib_buffer_t *b = vlib_get_buffer (vm, s->pkts[pi].bi);
  u32 l2 = s->dir == GSHAPE_UPLOAD ? vnet_buffer (b)->ip.save_rewrite_length : 0;
  u8 *l3 = (u8 *) vlib_buffer_get_current (b) + l2;
  if ((l3[0] >> 4) == 4 && b->current_length >= l2 + sizeof (ip4_header_t))
    {
      ip4_header_t *ip = (ip4_header_t *) l3;
      u8 tos = ip->tos;
      if (!(tos & 3))
	return 0;
      if ((tos & 3) == 3)
	return 1;
      ip_csum_t sum = ip->checksum;
      sum = ip_csum_update (sum, tos, tos | 3, ip4_header_t, tos);
      ip->checksum = ip_csum_fold (sum);
      ip->tos = tos | 3;
      return 1;
    }
  if ((l3[0] >> 4) == 6 && b->current_length >= l2 + sizeof (ip6_header_t))
    {
      ip6_header_t *ip = (ip6_header_t *) l3;
      u32 w = clib_net_to_host_u32 (ip->ip_version_traffic_class_and_flow_label);
      u32 ecn = (w >> 20) & 3; /* the traffic class's low two bits */
      if (!ecn)
	return 0;
      ip->ip_version_traffic_class_and_flow_label = clib_host_to_net_u32 (w | (3 << 20));
      return 1;
    }
  return 0;
}

/* Over the limit: drop from the head of the longest flow queue, up to half of it (FQ-CoDel's
 * batch drop, so one overflow does not mean one scan per packet). */
static void
gshape_drop_longest (vlib_main_t *vm, gshape_main_t *gm, gshape_t *s)
{
  u32 n = GSHAPE_N_TINS * GSHAPE_FLOWS_PER_TIN, longest = 0, bytes = 0;
  for (u32 i = 0; i < n; i++)
    if (s->flows[i].bytes > bytes)
      bytes = s->flows[i].bytes, longest = i;
  if (!bytes)
    return;
  gshape_tin_t *t = &s->tins[longest / GSHAPE_FLOWS_PER_TIN];
  u32 dropped = 0, n_dropped = 0;
  while (s->flows[longest].n_pkts && dropped < bytes / 2 + 1 && n_dropped < 64)
    {
      u32 pi = gshape_flow_pop (s, longest);
      dropped += s->pkts[pi].len;
      n_dropped++;
      gshape_drop (vm, gm, s, pi);
    }
  t->overflow_drops += n_dropped;
  vlib_node_increment_counter (vm, gshape_dequeue_node.index, GSHAPE_ERROR_OVERFLOW, n_dropped);
}

static_always_inline u32
gshape_hash (gshape_main_t *gm, u8 *l3, u32 avail, u8 *dscp)
{
  u64 a = 0, b = 0;
  u32 ports = 0;
  u8 proto;
  void *l4 = 0;
  if ((l3[0] >> 4) == 4 && avail >= sizeof (ip4_header_t))
    {
      ip4_header_t *ip = (ip4_header_t *) l3;
      *dscp = ip->tos >> 2;
      proto = ip->protocol;
      a = ((u64) ip->src_address.as_u32 << 32) | ip->dst_address.as_u32;
      u32 hl = ip4_header_bytes (ip);
      if (!ip4_get_fragment_offset (ip) && avail >= hl + 4)
	l4 = l3 + hl;
    }
  else if ((l3[0] >> 4) == 6 && avail >= sizeof (ip6_header_t))
    {
      ip6_header_t *ip = (ip6_header_t *) l3;
      *dscp = (clib_net_to_host_u32 (ip->ip_version_traffic_class_and_flow_label) >> 22) & 0x3f;
      proto = ip->protocol;
      a = ip->src_address.as_u64[0] ^ ip->src_address.as_u64[1];
      b = ip->dst_address.as_u64[0] ^ ip->dst_address.as_u64[1];
      if (avail >= sizeof (ip6_header_t) + 4)
	l4 = l3 + sizeof (ip6_header_t);
    }
  else
    {
      *dscp = 0;
      return 0;
    }
  if (l4 && (proto == IP_PROTOCOL_TCP || proto == IP_PROTOCOL_UDP))
    ports = *(u32 *) l4; /* source and destination port, both at the start */
  return clib_xxhash (a ^ clib_xxhash (b ^ ((u64) proto << 32 | ports)));
}

void
gshape_enqueue (vlib_main_t *vm, gshape_main_t *gm, gshape_t *s, vlib_buffer_t *b, u32 bi, f64 now)
{
  /* The IP header: on the output arcs the buffer starts at the rewrite. */
  u32 l2 = s->dir == GSHAPE_UPLOAD ? vnet_buffer (b)->ip.save_rewrite_length : 0;
  u8 *l3 = (u8 *) vlib_buffer_get_current (b) + l2;

  /* Where the packet goes when it is sent: the next feature of its arc. The feature's next index
   * is relative to the feature node of the arc (direction and IP version). */
  u32 next0;
  vnet_feature_next (&next0, b);
  u32 k = 2 * s->dir + ((l3[0] >> 4) == 6);
  u32 node = vlib_get_node (vm, gm->feature_node[k])->next_nodes[next0];
  u32 len = vlib_buffer_length_in_chain (vm, b) - l2;
  if (PREDICT_FALSE ((b->flags & VNET_BUFFER_F_GSO) && vnet_buffer2 (b)->gso_size))
    {
      /* A GSO packet leaves as segments, each with its own headers and link overhead. */
      u32 hdrs = 40; /* IPv4 and TCP without options when the offsets are not known */
      if ((b->flags & VNET_BUFFER_F_L3_HDR_OFFSET_VALID) &&
	  (b->flags & VNET_BUFFER_F_L4_HDR_OFFSET_VALID))
	hdrs = vnet_buffer (b)->l4_hdr_offset - vnet_buffer (b)->l3_hdr_offset +
	       vnet_buffer2 (b)->gso_l4_hdr_sz;
      u32 payload = len > hdrs ? len - hdrs : 0;
      u32 n_seg = clib_max (1, (payload + vnet_buffer2 (b)->gso_size - 1) / vnet_buffer2 (b)->gso_size);
      len += (n_seg - 1) * hdrs + n_seg * s->overhead;
    }
  else
    len += s->overhead;
  u8 dscp;
  u32 h = gshape_hash (gm, l3, b->current_length - l2, &dscp);
  u32 tin = gm->dscp_tin[dscp];
  if ((b->flags & VNET_BUFFER_F_QOS_DATA_VALID) && vnet_buffer2 (b)->qos.source == GSHAPE_QOS_SOURCE)
    tin = vnet_buffer2 (b)->qos.bits & (GSHAPE_N_TINS - 1);

  while (s->free_head == ~0 || s->backlog_bytes + len > s->limit_bytes)
    {
      if (!s->backlog_pkts)
	break;
      gshape_drop_longest (vm, gm, s);
    }
  if (s->free_head == ~0 || s->backlog_bytes + len > s->limit_bytes)
    {
      s->tins[tin].overflow_drops++;
      vec_add1 (gm->drops[vm->thread_index], bi);
      vlib_node_increment_counter (vm, gshape_dequeue_node.index, GSHAPE_ERROR_OVERFLOW, 1);
      return;
    }

  u32 pi = s->free_head;
  gshape_pkt_t *p = &s->pkts[pi];
  s->free_head = p->next;
  p->bi = bi;
  p->len = len;
  p->node = node;
  p->ts = now;
  p->next = ~0;

  u32 fi = tin * GSHAPE_FLOWS_PER_TIN + (h & (GSHAPE_FLOWS_PER_TIN - 1));
  gshape_flow_t *fl = &s->flows[fi];
  if (fl->head == ~0)
    fl->head = pi;
  else
    s->pkts[fl->tail].next = pi;
  fl->tail = pi;
  fl->bytes += len;
  fl->n_pkts++;

  gshape_tin_t *t = &s->tins[tin];
  if (!t->backlog_pkts)
    t->next_time = clib_max (t->next_time, now - s->burst);
  t->backlog_bytes += len;
  t->backlog_pkts++;
  s->backlog_bytes += len;
  s->backlog_pkts++;
  if (fl->list == GSHAPE_LIST_NONE)
    {
      fl->list = GSHAPE_LIST_NEW;
      fl->deficit = GSHAPE_MTU;
      gshape_list_push (s, &t->new_flows, fi);
    }
}

/* --- CoDel (RFC 8289) -------------------------------------------------------------------------- */

static_always_inline u32
gshape_codel_pop (gshape_t *s, u32 fi, f64 now, u8 *ok_to_drop)
{
  gshape_flow_t *fl = &s->flows[fi];
  *ok_to_drop = 0;
  if (!fl->n_pkts)
    {
      fl->first_above = 0;
      return ~0;
    }
  u32 pi = gshape_flow_pop (s, fi);
  f64 sojourn = now - s->pkts[pi].ts;
  if (sojourn < s->target || fl->bytes <= GSHAPE_MTU)
    fl->first_above = 0;
  else if (fl->first_above == 0)
    fl->first_above = now + s->interval;
  else if (now >= fl->first_above)
    *ok_to_drop = 1;
  return pi;
}

static_always_inline f64
gshape_control_law (gshape_t *s, f64 t, u32 count)
{
  return t + s->interval / sqrt ((f64) count);
}

static u32
gshape_codel_dequeue (vlib_main_t *vm, gshape_main_t *gm, gshape_t *s, u32 fi, f64 now)
{
  gshape_flow_t *fl = &s->flows[fi];
  gshape_tin_t *t = &s->tins[fi / GSHAPE_FLOWS_PER_TIN];
  u8 ok;
  u32 n_dropped = 0;
  u32 pi = gshape_codel_pop (s, fi, now, &ok);
  if (fl->dropping)
    {
      if (!ok)
	fl->dropping = 0;
      while (fl->dropping && now >= fl->drop_next && pi != ~0)
	{
	  /* An ECN-capable packet is marked and sent; the next signal follows the control law
	   * (RFC 8289 §5.5, as Linux's CoDel). */
	  if (gshape_ecn_mark (vm, s, pi))
	    {
	      fl->count++;
	      t->ecn_marks++;
	      fl->drop_next = gshape_control_law (s, fl->drop_next, fl->count);
	      break;
	    }
	  gshape_drop (vm, gm, s, pi);
	  n_dropped++;
	  fl->count++;
	  pi = gshape_codel_pop (s, fi, now, &ok);
	  if (!ok)
	    fl->dropping = 0;
	  else
	    fl->drop_next = gshape_control_law (s, fl->drop_next, fl->count);
	}
    }
  else if (ok && pi != ~0)
    {
      if (gshape_ecn_mark (vm, s, pi))
	t->ecn_marks++;
      else
	{
	  gshape_drop (vm, gm, s, pi);
	  n_dropped++;
	  pi = gshape_codel_pop (s, fi, now, &ok);
	}
      fl->dropping = 1;
      u32 delta = fl->count - fl->lastcount;
      fl->count = 1;
      if (delta > 1 && now - fl->drop_next < 16 * s->interval)
	fl->count = delta;
      fl->drop_next = gshape_control_law (s, now, fl->count);
      fl->lastcount = fl->count;
    }
  if (n_dropped)
    {
      t->codel_drops += n_dropped;
      vlib_node_increment_counter (vm, gshape_dequeue_node.index, GSHAPE_ERROR_CODEL, n_dropped);
    }
  return pi;
}

/* FQ-CoDel inside a tin: the next packet, or ~0 if the tin emptied (CoDel may drop its last). */
static u32
gshape_tin_dequeue (vlib_main_t *vm, gshape_main_t *gm, gshape_t *s, gshape_tin_t *t, f64 now)
{
  while (1)
    {
      gshape_list_t *l = t->new_flows.head != ~0 ? &t->new_flows : &t->old_flows;
      if (l->head == ~0)
	return ~0;
      u32 fi = l->head;
      gshape_flow_t *fl = &s->flows[fi];
      if (fl->deficit <= 0)
	{
	  fl->deficit += GSHAPE_MTU;
	  gshape_list_pop (s, l);
	  fl->list = GSHAPE_LIST_OLD;
	  gshape_list_push (s, &t->old_flows, fi);
	  continue;
	}
      u32 pi = gshape_codel_dequeue (vm, gm, s, fi, now);
      if (pi == ~0)
	{
	  gshape_list_pop (s, l);
	  /* An emptied new flow goes to the old list once, so it cannot jump the queue again by
	   * sending one packet at a time; an emptied old flow leaves. */
	  if (l == &t->new_flows && t->old_flows.head != ~0)
	    {
	      fl->list = GSHAPE_LIST_OLD;
	      gshape_list_push (s, &t->old_flows, fi);
	    }
	  else
	    fl->list = GSHAPE_LIST_NONE;
	  continue;
	}
      fl->deficit -= s->pkts[pi].len;
      return pi;
    }
}

/* The tin to serve: voice, video, bulk while under their shares, else weighted round robin. */
static_always_inline u32
gshape_pick_tin (gshape_t *s, f64 now, u8 *by_share)
{
  static const u8 guaranteed[] = { GSHAPE_TIN_VOICE, GSHAPE_TIN_VIDEO, GSHAPE_TIN_BULK };
  for (int i = 0; i < ARRAY_LEN (guaranteed); i++)
    {
      gshape_tin_t *t = &s->tins[guaranteed[i]];
      if (t->backlog_pkts && t->next_time <= now)
	{
	  *by_share = 1;
	  return guaranteed[i];
	}
    }
  *by_share = 0;
  while (1)
    {
      gshape_tin_t *t = &s->tins[s->cur_tin];
      if (t->backlog_pkts && t->deficit > 0)
	return s->cur_tin;
      t->deficit = t->backlog_pkts ? t->deficit + (i32) t->quantum : 0;
      s->cur_tin = (s->cur_tin + 1) % GSHAPE_N_TINS;
    }
}

/* --- nodes ------------------------------------------------------------------------------------ */

static_always_inline uword
gshape_feature_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, u8 dir)
{
  gshape_main_t *gm = &gshape_main;
  u32 *from = vlib_frame_vector_args (frame), n = frame->n_vectors;
  u32 hand[VLIB_FRAME_SIZE], pass[VLIB_FRAME_SIZE];
  u16 threads[VLIB_FRAME_SIZE], nexts[VLIB_FRAME_SIZE];
  u32 n_hand = 0, n_pass = 0;
  u32 ti = vm->thread_index;
  f64 now = vlib_time_now (vm);
  u32 *by_if = gm->by_if[dir];

  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 sw = vnet_buffer (b)->sw_if_index[dir == GSHAPE_UPLOAD ? VLIB_TX : VLIB_RX];
      u32 si = sw < vec_len (by_if) ? by_if[sw] : ~0;
      gshape_t *s = si != ~0 ? pool_elt_at_index (gm->shapers, si) : 0;
      if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
	{
	  gshape_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
	  t->sw_if_index = sw;
	  t->shaper = si;
	  t->owner = s ? s->owner : ~0;
	}
      if (!s)
	{
	  /* The feature outlived its shaper for a moment: pass. */
	  u32 next0;
	  vnet_feature_next (&next0, b);
	  pass[n_pass] = from[i];
	  nexts[n_pass++] = next0;
	}
      else if (s->owner == ti)
	gshape_enqueue (vm, gm, s, b, from[i], now);
      else
	{
	  hand[n_hand] = from[i];
	  threads[n_hand++] = s->owner;
	}
    }
  if (n_pass)
    vlib_buffer_enqueue_to_next (vm, node, pass, nexts, n_pass);
  if (n_hand)
    {
      u32 n_enq = vlib_buffer_enqueue_to_thread (vm, node, gm->hq_index[dir], hand, threads, n_hand);
      if (n_enq < n_hand)
	vlib_node_increment_counter (vm, node->node_index, GSHAPE_ERROR_HANDOFF_DROP, n_hand - n_enq);
    }
  u32 *drops = gm->drops[ti];
  if (vec_len (drops))
    {
      vlib_buffer_free (vm, drops, vec_len (drops));
      vec_reset_length (gm->drops[ti]);
    }
  return n;
}

VLIB_NODE_FN (gshape_ip4_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gshape_feature_inline (vm, node, frame, GSHAPE_UPLOAD);
}

VLIB_NODE_FN (gshape_ip6_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gshape_feature_inline (vm, node, frame, GSHAPE_UPLOAD);
}

VLIB_NODE_FN (gshape_ip4_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gshape_feature_inline (vm, node, frame, GSHAPE_DOWNLOAD);
}

VLIB_NODE_FN (gshape_ip6_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gshape_feature_inline (vm, node, frame, GSHAPE_DOWNLOAD);
}

/* The owner's end of the handoff. */
static_always_inline uword
gshape_queue_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, u8 dir)
{
  gshape_main_t *gm = &gshape_main;
  u32 *from = vlib_frame_vector_args (frame), n = frame->n_vectors;
  u32 ti = vm->thread_index, n_lost = 0;
  f64 now = vlib_time_now (vm);
  for (u32 i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, from[i]);
      u32 sw = vnet_buffer (b)->sw_if_index[dir == GSHAPE_UPLOAD ? VLIB_TX : VLIB_RX];
      u32 si = sw < vec_len (gm->by_if[dir]) ? gm->by_if[dir][sw] : ~0;
      gshape_t *s = si != ~0 ? pool_elt_at_index (gm->shapers, si) : 0;
      if (PREDICT_FALSE (!s || s->owner != ti))
	{
	  /* Removed or moved while the packet was in the handoff queue. */
	  vec_add1 (gm->drops[ti], from[i]);
	  n_lost++;
	  continue;
	}
      gshape_enqueue (vm, gm, s, b, from[i], now);
    }
  if (n_lost)
    vlib_node_increment_counter (vm, node->node_index, GSHAPE_ERROR_NO_SHAPER, n_lost);
  if (vec_len (gm->drops[ti]))
    {
      vlib_buffer_free (vm, gm->drops[ti], vec_len (gm->drops[ti]));
      vec_reset_length (gm->drops[ti]);
    }
  return n;
}

VLIB_NODE_FN (gshape_queue_upload_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gshape_queue_inline (vm, node, frame, GSHAPE_UPLOAD);
}

VLIB_NODE_FN (gshape_queue_download_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gshape_queue_inline (vm, node, frame, GSHAPE_DOWNLOAD);
}

/* Sends what the rate allows, for each shaper this thread owns. */
VLIB_NODE_FN (gshape_dequeue_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  gshape_main_t *gm = &gshape_main;
  u32 ti = vm->thread_index;
  if (ti >= vec_len (gm->owned))
    return 0;
  f64 now = vlib_time_now (vm);
  vlib_frame_t *f = 0;
  u32 fnode = ~0, *to = 0, n_sent = 0;
  u32 *si;
  vec_foreach (si, gm->owned[ti])
    {
      gshape_t *s = pool_elt_at_index (gm->shapers, *si);
      u32 budget = VLIB_FRAME_SIZE;
      while (s->backlog_pkts && s->next_time <= now && budget)
	{
	  u8 by_share;
	  u32 tin = gshape_pick_tin (s, now, &by_share);
	  gshape_tin_t *t = &s->tins[tin];
	  u32 pi = gshape_tin_dequeue (vm, gm, s, t, now);
	  if (pi == ~0)
	    continue; /* CoDel dropped the tin's last packets */
	  gshape_pkt_t *p = &s->pkts[pi];
	  s->next_time = clib_max (s->next_time, now - s->burst) + p->len * s->sec_per_byte;
	  t->next_time = clib_max (t->next_time, now - s->burst) + p->len * t->sec_per_byte;
	  if (!by_share)
	    t->deficit -= p->len;
	  t->sent_pkts++;
	  t->sent_bytes += p->len;
	  t->max_delay = clib_max (t->max_delay, now - p->ts);
	  if (p->node != fnode || f->n_vectors == VLIB_FRAME_SIZE)
	    {
	      if (f)
		vlib_put_frame_to_node (vm, fnode, f);
	      fnode = p->node;
	      f = vlib_get_frame_to_node (vm, fnode);
	      to = vlib_frame_vector_args (f);
	    }
	  to[f->n_vectors++] = p->bi;
	  gshape_pkt_free (s, pi);
	  budget--;
	  n_sent++;
	}
    }
  if (f)
    vlib_put_frame_to_node (vm, fnode, f);
  if (vec_len (gm->drops[ti]))
    {
      vlib_buffer_free (vm, gm->drops[ti], vec_len (gm->drops[ti]));
      vec_reset_length (gm->drops[ti]);
    }
  return n_sent;
}

VLIB_REGISTER_NODE (gshape_ip4_output_node) = {
  .name = "gshape-ip4-output",
  .vector_size = sizeof (u32),
  .format_trace = format_gshape_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

VLIB_REGISTER_NODE (gshape_ip6_output_node) = {
  .name = "gshape-ip6-output",
  .vector_size = sizeof (u32),
  .format_trace = format_gshape_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

VLIB_REGISTER_NODE (gshape_ip4_input_node) = {
  .name = "gshape-ip4-input",
  .vector_size = sizeof (u32),
  .format_trace = format_gshape_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

VLIB_REGISTER_NODE (gshape_ip6_input_node) = {
  .name = "gshape-ip6-input",
  .vector_size = sizeof (u32),
  .format_trace = format_gshape_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

VLIB_REGISTER_NODE (gshape_queue_upload_node) = {
  .name = "gshape-queue-upload",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

VLIB_REGISTER_NODE (gshape_queue_download_node) = {
  .name = "gshape-queue-download",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

VLIB_REGISTER_NODE (gshape_dequeue_node) = {
  .name = "gshape-dequeue",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
  .n_errors = GSHAPE_N_ERROR,
  .error_counters = gshape_error_counters,
};

/* Last on the output arcs (after the ACL, NAT, gdpi and IPS steering), so what is shaped is
 * what leaves; on input after the ACL, NAT out2in and gdpi (which sets the tin), before lookup. */
VNET_FEATURE_INIT (gshape_ip4_output_feat, static) = {
  .arc_name = "ip4-output",
  .node_name = "gshape-ip4-output",
  .runs_before = VNET_FEATURES ("interface-output"),
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip4-fa", "nat-pre-in2out-output",
			       "nat44-in2out-output-worker-handoff", "nat44-ed-in2out-output",
			       "gdpi-ip4-output", "gsteer-ip4-output"),
};

VNET_FEATURE_INIT (gshape_ip6_output_feat, static) = {
  .arc_name = "ip6-output",
  .node_name = "gshape-ip6-output",
  .runs_before = VNET_FEATURES ("interface-output"),
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip6-fa"),
};

VNET_FEATURE_INIT (gshape_ip4_input_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "gshape-ip4-input",
  .runs_before = VNET_FEATURES ("ip4-lookup"),
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa", "nat-pre-out2in",
			       "nat44-out2in-worker-handoff", "nat44-ed-out2in", "gdpi-ip4-input",
			       "gsteer-ip4-input"),
};

VNET_FEATURE_INIT (gshape_ip6_input_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "gshape-ip6-input",
  .runs_before = VNET_FEATURES ("ip6-lookup"),
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip6-fa"),
};
