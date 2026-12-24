/*
 * gsteer graph nodes (ADR-0035):
 *   gsteer-ip4-input  (ip4-unicast arc) and gsteer-ip4-output (ip4-output arc), and their IPv6
 *                     twins gsteer-ip6-input/-output (ADR-0098): send copies to Suricata, park
 *                     inline originals, and pass released originals on;
 *   gsteer-return     (receive path of the TAP from Suricata): match echoes, release originals;
 *   gsteer-timer      (input node on every thread while gsteer is on; an interrupt on the main
 *                     thread when there are workers): time out originals.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vppinfra/crc32.h>
#include <vlib/buffer_node.h>

#include <gsteer/gsteer.h>

typedef struct
{
  u32 sw_if_index;
  u8 action; /* gsteer_action_t */
} gsteer_trace_t;

typedef enum
{
  GSTEER_A_PASS,
  GSTEER_A_RELEASED_PASS,
  GSTEER_A_COPY,
  GSTEER_A_PARK,
  GSTEER_A_DROP,
} gsteer_action_t;

static u8 *
format_gsteer_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  gsteer_trace_t *t = va_arg (*args, gsteer_trace_t *);
  static const char *names[] = { "pass", "pass (released)", "copy sent", "parked", "drop" };
  return format (s, "gsteer: sw_if_index %u %s", t->sw_if_index,
		 t->action < ARRAY_LEN (names) ? names[t->action] : "?");
}

#define foreach_gsteer_error                                                                      \
  _ (DROPPED, dropped, INFO, "dropped by verdict or fail-closed")                                 \
  _ (ECHO, echo, INFO, "echoes from Suricata")

typedef enum
{
#define _(sym, name, sev, str) GSTEER_ERROR_##sym,
  foreach_gsteer_error
#undef _
    GSTEER_N_ERROR,
} gsteer_error_t;

static vlib_error_desc_t gsteer_error_counters[] = {
#define _(sym, n, sev, str) { .name = #n, .desc = str, .severity = VL_COUNTER_SEVERITY_##sev },
  foreach_gsteer_error
#undef _
};

typedef enum
{
  GSTEER_NEXT_DROP,
  GSTEER_NEXT_INTERFACE_OUTPUT,
  GSTEER_N_NEXT,
} gsteer_next_t;

/* Next nodes of gsteer-return and gsteer-timer: originals go back into the node they were parked
 * in, which passes them on along the feature arc (GSTEER_BUFFER_F_DONE). */
typedef enum
{
  GSTEER_RET_NEXT_DROP,
  GSTEER_RET_NEXT_INPUT,
  GSTEER_RET_NEXT_OUTPUT,
  GSTEER_RET_NEXT_INPUT6,
  GSTEER_RET_NEXT_OUTPUT6,
  GSTEER_RET_N_NEXT,
} gsteer_ret_next_t;

/* The node a released original goes back to. */
static_always_inline u16
gsteer_ret_next (u8 is_output, u8 is_ip6)
{
  return (is_ip6 ? GSTEER_RET_NEXT_INPUT6 : GSTEER_RET_NEXT_INPUT) + (is_output ? 1 : 0);
}

static const u8 gsteer_eth_header[14] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, /* dst */
					  0x02, 0x00, 0x00, 0x00, 0x00, 0x01, /* src */
					  0x08, 0x00 };

static_always_inline void
gsteer_trace (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_buffer_t *b, int is_output,
	      gsteer_action_t a)
{
  if (PREDICT_TRUE (!(node->flags & VLIB_NODE_FLAG_TRACE) || !(b->flags & VLIB_BUFFER_IS_TRACED)))
    return;
  gsteer_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
  t->sw_if_index = vnet_buffer (b)->sw_if_index[is_output ? VLIB_TX : VLIB_RX];
  t->action = a;
}

/* The copy for Suricata: the IP packet with a fixed Ethernet header, out of the TX TAP. */
static_always_inline vlib_buffer_t *
gsteer_make_copy (vlib_main_t *vm, gsteer_main_t *gm, vlib_buffer_t *b, u32 l3, int is_ip6,
		  u32 *ci)
{
  vlib_buffer_t *c = vlib_buffer_copy (vm, b);
  if (!c)
    return 0;
  vlib_buffer_advance (c, l3);
  if (PREDICT_FALSE (c->current_data < (i16) (sizeof (gsteer_eth_header) -
					      VLIB_BUFFER_PRE_DATA_SIZE)))
    {
      u32 bi = vlib_get_buffer_index (vm, c);
      vlib_buffer_free_one (vm, bi);
      return 0;
    }
  vlib_buffer_advance (c, -(word) sizeof (gsteer_eth_header));
  u8 *eth = vlib_buffer_get_current (c);
  clib_memcpy_fast (eth, gsteer_eth_header, sizeof (gsteer_eth_header));
  if (is_ip6)
    eth[12] = 0x86, eth[13] = 0xdd;
  c->flags &= ~(VNET_BUFFER_F_GSO | VNET_BUFFER_F_OFFLOAD | GSTEER_BUFFER_F_DONE |
		VNET_BUFFER_F_L4_CHECKSUM_COMPUTED | VNET_BUFFER_F_L4_CHECKSUM_CORRECT);
  vnet_buffer (c)->sw_if_index[VLIB_TX] = gm->tx_sw_if_index;
  vnet_buffer (c)->sw_if_index[VLIB_RX] = gm->tx_sw_if_index;
  *ci = vlib_get_buffer_index (vm, c);
  return c;
}

static_always_inline uword
gsteer_node_inline (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame, int is_output,
		    int is_ip6)
{
  gsteer_main_t *gm = &gsteer_main;
  gsteer_per_thread_t *pt = vec_elt_at_index (gm->per_thread, vm->thread_index);
  u32 n_vectors = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  /* Each packet can produce two buffers out: the original (unless parked) and a copy. */
  u32 to[2 * VLIB_FRAME_SIZE];
  u16 nexts[2 * VLIB_FRAME_SIZE];
  u32 n_to = 0, dropped = 0;
  f64 now = unix_time_now ();
  int healthy = gsteer_healthy (gm, now);
  int have_tx = gm->tx_sw_if_index != ~0;

  vlib_get_buffers (vm, from, bufs, n_vectors);

  for (u32 i = 0; i < n_vectors; i++)
    {
      vlib_buffer_t *b0 = bufs[i];
      u32 next0, bi0 = from[i];
      gsteer_action_t a = GSTEER_A_PASS;

      if (b0->flags & GSTEER_BUFFER_F_DONE)
	{
	  a = GSTEER_A_RELEASED_PASS; /* released original, or handled at ingress already */
	  goto pass;
	}
      if (is_output && (b0->flags & VNET_BUFFER_F_FLOW_REPORT))
	goto pass; /* IPFIX export from the appliance itself */

      u32 sw_if = vnet_buffer (b0)->sw_if_index[is_output ? VLIB_TX : VLIB_RX];
      u8 mode = sw_if < vec_len (gm->mode_by_sw_if) ? gm->mode_by_sw_if[sw_if] : 0;
      if (mode >= GSTEER_MODE_FLOW_COPY)
	{
	  /* Per rule (ADR-0038): gdpi's mark of the flow, else the interface's fallback. */
	  if (b0->flags & GSTEER_BUFFER_F_DECIDED)
	    {
	      mode = (b0->flags & GSTEER_BUFFER_F_INLINE) ? GSTEER_MODE_INLINE :
		     (b0->flags & GSTEER_BUFFER_F_COPY)	  ? GSTEER_MODE_COPY :
							    GSTEER_MODE_OFF;
	      if (mode == GSTEER_MODE_OFF)
		pt->c.not_selected++;
	    }
	  else
	    {
	      mode = mode == GSTEER_MODE_FLOW_INLINE ? GSTEER_MODE_INLINE : GSTEER_MODE_COPY;
	      pt->c.undecided++;
	    }
	}
      if (!mode || !have_tx)
	goto pass;

      u32 l3 = is_output ? vnet_buffer (b0)->ip.save_rewrite_length : 0;
      u8 *l3p = (u8 *) vlib_buffer_get_current (b0) + l3;
      i32 avail = (i32) b0->current_length - (i32) l3;
      if (PREDICT_FALSE (avail < (i32) (is_ip6 ? sizeof (ip6_header_t) : sizeof (ip4_header_t)) ||
			 (l3p[0] & 0xf0) != (is_ip6 ? 0x60 : 0x40)))
	goto pass;
      /* Neighbour discovery (ICMPv6 133-137) is what ARP is for IPv4, which never reaches these
       * arcs: Suricata gets a copy, but it is not held for a verdict, so a slow or stopped
       * Suricata cannot cut IPv6 off (ADR-0098 §5). */
      if (is_ip6 && mode == GSTEER_MODE_INLINE && avail > 40 && l3p[6] == 58 && l3p[40] >= 133 &&
	  l3p[40] <= 137)
	mode = GSTEER_MODE_COPY;

      b0->flags |= GSTEER_BUFFER_F_DONE;
      if (PREDICT_FALSE (b0->flags & VNET_BUFFER_F_GSO))
	{
	  pt->c.gso++;
	  goto pass;
	}
      if (PREDICT_FALSE (!healthy))
	{
	  if (mode == GSTEER_MODE_INLINE && gm->fail_closed)
	    {
	      pt->c.dropped_unhealthy++;
	      goto drop;
	    }
	  if (mode == GSTEER_MODE_INLINE)
	    pt->c.bypass_unhealthy++;
	  goto pass;
	}

      int park = mode == GSTEER_MODE_INLINE;
      u32 head = pt->head, tail = pt->tail;
      if (park && (tail - head >= GSTEER_FIFO_SIZE ||
		   __atomic_load_n (&gm->n_parked, __ATOMIC_RELAXED) >= GSTEER_MAX_PARKED))
	{
	  pt->c.overflow++;
	  if (!gm->busy_fail_open)
	    goto drop;
	  goto pass;
	}

      u32 ci;
      vlib_buffer_t *c0 = gsteer_make_copy (vm, gm, b0, l3, is_ip6, &ci);
      if (PREDICT_FALSE (!c0))
	{
	  pt->c.copy_fail++;
	  if (park && !gm->busy_fail_open)
	    goto drop;
	  goto pass;
	}
      to[n_to] = ci;
      nexts[n_to++] = GSTEER_NEXT_INTERFACE_OUTPUT;
      pt->c.sent++;
      a = GSTEER_A_COPY;

      if (park && gsteer_buffer_index_ok (gm, bi0))
	{
	  u64 key = is_ip6 ? gsteer_key6 ((ip6_header_t *) l3p, (u32) avail) :
			     gsteer_key ((ip4_header_t *) l3p, (u32) avail);
	  u32 tag = ((u32) vm->thread_index << 24) | (++pt->seq & 0xffffff);
	  if (PREDICT_FALSE (!(tag & 0xffffff)))
	    tag = ((u32) vm->thread_index << 24) | (++pt->seq & 0xffffff);
	  __atomic_store_n (&gm->claims[bi0], tag, __ATOMIC_RELEASE);
	  clib_bihash_kv_8_8_t kv = { .key = key,
				      .value = (u64) bi0 | ((u64) is_output << 32) |
					       ((u64) is_ip6 << 33) };
	  if (clib_bihash_add_del_8_8 (&gm->parked, &kv, 2 /* add, do not overwrite */) != 0)
	    {
	      __atomic_store_n (&gm->claims[bi0], 0, __ATOMIC_RELEASE);
	      pt->c.duplicate++;
	      goto pass;
	    }
	  gsteer_parked_t *e = &pt->fifo[tail & (GSTEER_FIFO_SIZE - 1)];
	  e->key = key;
	  e->bi = bi0;
	  e->tag = tag;
	  e->deadline = now + gm->timeout_ms * 1e-3;
	  e->is_output = is_output;
	  e->is_ip6 = is_ip6;
	  pt->tail = tail + 1;
	  __atomic_add_fetch (&gm->n_parked, 1, __ATOMIC_RELAXED);
	  pt->c.parked++;
	  gsteer_trace (vm, node, b0, is_output, GSTEER_A_PARK);
	  continue; /* the original waits for its echo */
	}

    pass:
      vnet_feature_next (&next0, b0);
      to[n_to] = bi0;
      nexts[n_to++] = next0;
      gsteer_trace (vm, node, b0, is_output, a);
      continue;
    drop:
      b0->error = node->errors[GSTEER_ERROR_DROPPED];
      to[n_to] = bi0;
      nexts[n_to++] = GSTEER_NEXT_DROP;
      dropped++;
      gsteer_trace (vm, node, b0, is_output, GSTEER_A_DROP);
    }

  if (n_to)
    vlib_buffer_enqueue_to_next (vm, node, to, nexts, n_to);
  vlib_node_increment_counter (vm, node->node_index, GSTEER_ERROR_DROPPED, dropped);
  return n_vectors;
}

VLIB_NODE_FN (gsteer_ip4_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gsteer_node_inline (vm, node, frame, 0, 0);
}

VLIB_NODE_FN (gsteer_ip4_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gsteer_node_inline (vm, node, frame, 1, 0);
}

VLIB_NODE_FN (gsteer_ip6_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gsteer_node_inline (vm, node, frame, 0, 1);
}

VLIB_NODE_FN (gsteer_ip6_output_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return gsteer_node_inline (vm, node, frame, 1, 1);
}

#define gsteer_steer_node(sym, nm)                                                                \
  VLIB_REGISTER_NODE (sym) = {                                                                    \
    .name = nm,                                                                                   \
    .vector_size = sizeof (u32),                                                                  \
    .format_trace = format_gsteer_trace,                                                          \
    .type = VLIB_NODE_TYPE_INTERNAL,                                                              \
    .n_errors = ARRAY_LEN (gsteer_error_counters),                                                \
    .error_counters = gsteer_error_counters,                                                      \
    .n_next_nodes = GSTEER_N_NEXT,                                                                \
    .next_nodes = { [GSTEER_NEXT_DROP] = "error-drop",                                            \
		    [GSTEER_NEXT_INTERFACE_OUTPUT] = "interface-output" },                        \
  }

gsteer_steer_node (gsteer_ip4_input_node, "gsteer-ip4-input");
gsteer_steer_node (gsteer_ip4_output_node, "gsteer-ip4-output");
gsteer_steer_node (gsteer_ip6_input_node, "gsteer-ip6-input");
gsteer_steer_node (gsteer_ip6_output_node, "gsteer-ip6-output");

/* After the firewall and gdpi on both arcs: only permitted traffic is inspected, and flows
 * blocked by application control never reach Suricata. */
VNET_FEATURE_INIT (gsteer_ip4_input_feat, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "gsteer-ip4-input",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip4-fa", "gdpi-ip4-input"),
  .runs_before = VNET_FEATURES ("ip4-lookup"),
};

VNET_FEATURE_INIT (gsteer_ip4_output_feat, static) = {
  .arc_name = "ip4-output",
  .node_name = "gsteer-ip4-output",
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip4-fa", "gdpi-ip4-output"),
  .runs_before = VNET_FEATURES ("interface-output"),
};

VNET_FEATURE_INIT (gsteer_ip6_input_feat, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "gsteer-ip6-input",
  .runs_after = VNET_FEATURES ("acl-plugin-in-ip6-fa", "gdpi-ip6-input"),
  .runs_before = VNET_FEATURES ("ip6-lookup"),
};

VNET_FEATURE_INIT (gsteer_ip6_output_feat, static) = {
  .arc_name = "ip6-output",
  .node_name = "gsteer-ip6-output",
  .runs_after = VNET_FEATURES ("acl-plugin-out-ip6-fa", "gdpi-ip6-output"),
  .runs_before = VNET_FEATURES ("interface-output"),
};

/* Claim a parked original: 1 if this thread now owns it. */
static_always_inline int
gsteer_claim (gsteer_main_t *gm, u32 bi, u32 tag)
{
  if (!tag ||
      !__atomic_compare_exchange_n (&gm->claims[bi], &tag, 0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    return 0;
  __atomic_sub_fetch (&gm->n_parked, 1, __ATOMIC_RELAXED);
  return 1;
}

static_always_inline void
gsteer_unpark (gsteer_main_t *gm, u64 key, u32 bi)
{
  clib_bihash_kv_8_8_t kv = { .key = key };
  if (clib_bihash_search_8_8 (&gm->parked, &kv, &kv) == 0 && (u32) kv.value == bi)
    clib_bihash_add_del_8_8 (&gm->parked, &kv, 0 /* delete */);
}

/* Echoes from Suricata (the TAP's receive path is redirected here). */
VLIB_NODE_FN (gsteer_return_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  gsteer_main_t *gm = &gsteer_main;
  gsteer_per_thread_t *pt = vec_elt_at_index (gm->per_thread, vm->thread_index);
  u32 n_vectors = frame->n_vectors, *from = vlib_frame_vector_args (frame);
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  u32 to[2 * VLIB_FRAME_SIZE];
  u16 nexts[2 * VLIB_FRAME_SIZE];
  u32 n_to = 0;

  vlib_get_buffers (vm, from, bufs, n_vectors);
  if (n_vectors)
    gm->last_echo = unix_time_now ();

  for (u32 i = 0; i < n_vectors; i++)
    {
      vlib_buffer_t *c0 = bufs[i];
      to[n_to] = from[i];
      nexts[n_to++] = GSTEER_RET_NEXT_DROP; /* the echo itself is always freed */

      u8 *p = vlib_buffer_get_current (c0);
      if (c0->current_length < 14 + sizeof (ip4_header_t))
	continue;
      u32 avail = c0->current_length - 14;
      clib_bihash_kv_8_8_t kv;
      if (p[12] == 0x08 && p[13] == 0x00)
	{
	  ip4_header_t *ip = (ip4_header_t *) (p + 14);
	  if (ip->src_address.as_u32 == clib_host_to_net_u32 (GSTEER_HB_SRC) &&
	      ip->dst_address.as_u32 == clib_host_to_net_u32 (GSTEER_HB_DST))
	    {
	      pt->c.heartbeats++;
	      continue;
	    }
	  kv.key = gsteer_key (ip, avail);
	}
      else if (p[12] == 0x86 && p[13] == 0xdd && avail >= sizeof (ip6_header_t))
	kv.key = gsteer_key6 ((ip6_header_t *) (p + 14), avail);
      else
	continue;
      if (clib_bihash_search_8_8 (&gm->parked, &kv, &kv) != 0)
	{
	  pt->c.echo_unmatched++;
	  continue;
	}
      u32 bi = (u32) kv.value;
      u8 is_output = (kv.value >> 32) & 1, is_ip6 = (kv.value >> 33) & 1;
      if (!gsteer_buffer_index_ok (gm, bi))
	continue;
      u32 tag = __atomic_load_n (&gm->claims[bi], __ATOMIC_ACQUIRE);
      if (!gsteer_claim (gm, bi, tag))
	continue; /* timed out meanwhile */
      clib_bihash_add_del_8_8 (&gm->parked, &kv, 0 /* delete */);
      to[n_to] = bi;
      nexts[n_to++] = gsteer_ret_next (is_output, is_ip6);
      pt->c.released++;
    }

  vlib_buffer_enqueue_to_next (vm, node, to, nexts, n_to);
  vlib_node_increment_counter (vm, node->node_index, GSTEER_ERROR_ECHO, n_vectors);
  return n_vectors;
}

VLIB_REGISTER_NODE (gsteer_return_node) = {
  .name = "gsteer-return",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_errors = ARRAY_LEN (gsteer_error_counters),
  .error_counters = gsteer_error_counters,
  .n_next_nodes = GSTEER_RET_N_NEXT,
  .next_nodes = { [GSTEER_RET_NEXT_DROP] = "error-drop",
		  [GSTEER_RET_NEXT_INPUT] = "gsteer-ip4-input",
		  [GSTEER_RET_NEXT_OUTPUT] = "gsteer-ip4-output",
		  [GSTEER_RET_NEXT_INPUT6] = "gsteer-ip6-input",
		  [GSTEER_RET_NEXT_OUTPUT6] = "gsteer-ip6-output" },
};

/* Timeouts: polls this thread's parking ring while gsteer is on. An original whose echo did not
 * come back was dropped by Suricata, unless Suricata is down and gsteer fails open. */
VLIB_NODE_FN (gsteer_timer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  gsteer_main_t *gm = &gsteer_main;
  if (PREDICT_FALSE (vm->thread_index >= vec_len (gm->per_thread)))
    return 0;
  gsteer_per_thread_t *pt = vec_elt_at_index (gm->per_thread, vm->thread_index);
  if (pt->head == pt->tail)
    return 0;
  f64 now = unix_time_now ();
  int release = !gsteer_healthy (gm, now) && !gm->fail_closed;
  u32 popped = 0;
  u32 to[VLIB_FRAME_SIZE];
  u16 nexts[VLIB_FRAME_SIZE];
  u32 n_to = 0;
  while (pt->head != pt->tail && n_to < VLIB_FRAME_SIZE && popped++ < 4 * VLIB_FRAME_SIZE)
    {
      gsteer_parked_t *e = &pt->fifo[pt->head & (GSTEER_FIFO_SIZE - 1)];
      /* Echoes come back in order, so released entries leave the ring as soon as they reach
       * its head, not at their deadline: the ring holds what is in flight. */
      if (__atomic_load_n (&gm->claims[e->bi], __ATOMIC_ACQUIRE) != e->tag)
	{
	  pt->head++;
	  continue;
	}
      if (e->deadline > now)
	break;
      pt->head++;
      if (!gsteer_claim (gm, e->bi, e->tag))
	continue; /* released by its echo just now */
      gsteer_unpark (gm, e->key, e->bi);
      to[n_to] = e->bi;
      if (release)
	{
	  nexts[n_to++] = gsteer_ret_next (e->is_output, e->is_ip6);
	  pt->c.released_unhealthy++;
	}
      else
	{
	  vlib_get_buffer (vm, e->bi)->error = node->errors[GSTEER_ERROR_DROPPED];
	  nexts[n_to++] = GSTEER_RET_NEXT_DROP;
	  pt->c.dropped++;
	}
    }
  if (n_to)
    vlib_buffer_enqueue_to_next (vm, node, to, nexts, n_to);
  /* Stopped at a batch limit: not polled here (the main thread with workers), so run again now
   * rather than at the next heartbeat. */
  if (node->state == VLIB_NODE_STATE_INTERRUPT && pt->head != pt->tail &&
      (n_to >= VLIB_FRAME_SIZE || popped > 4 * VLIB_FRAME_SIZE))
    vlib_node_set_interrupt_pending (vm, node->node_index);
  return n_to;
}

VLIB_REGISTER_NODE (gsteer_timer_node) = {
  .name = "gsteer-timer",
  .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
  .n_errors = ARRAY_LEN (gsteer_error_counters),
  .error_counters = gsteer_error_counters,
  .n_next_nodes = GSTEER_RET_N_NEXT,
  .next_nodes = { [GSTEER_RET_NEXT_DROP] = "error-drop",
		  [GSTEER_RET_NEXT_INPUT] = "gsteer-ip4-input",
		  [GSTEER_RET_NEXT_OUTPUT] = "gsteer-ip4-output",
		  [GSTEER_RET_NEXT_INPUT6] = "gsteer-ip6-input",
		  [GSTEER_RET_NEXT_OUTPUT6] = "gsteer-ip6-output" },
};
