/*
 * gfw-drop: a feature on the error-drop arc that logs connections the ACL plugin denied
 * (ADR-0056). It only reads packets that are already being dropped, so it cannot let anything
 * through.
 *
 * For a packet the ACL plugin dropped, the interface and direction come from the error (which ACL
 * node), the ACL entry from re-matching the packet against the interface's ACL through gfw's own
 * lookup context. Entries marked for logging are exported, once per attempt (deduplication) and
 * within the record budget; the re-match itself is limited by the inspection budget, so a flood
 * of denied packets cannot double the cost of dropping them.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/feature/feature.h>
#include <vppinfra/hash.h>

#include <gfw/gfw.h>

typedef struct
{
  u32 sw_if_index;
  u32 acl_index;
  u32 entry;
  u8 acl_node;
  u8 result; /* gfw_result_t */
} gfw_trace_t;

typedef enum
{
  GFW_R_LOGGED,
  GFW_R_DEDUPLICATED,
  GFW_R_RATE_LIMITED,
  GFW_R_NOT_LOGGED,
  GFW_R_INSPECT_SKIPPED,
  GFW_R_NO_POLICY,
  GFW_R_UNEXPORTED,
} gfw_result_t;

static char *gfw_result_names[] = {
  "logged", "deduplicated", "rate-limited", "not logged", "over inspection budget", "no policy",
  "unexported",
};

static u8 *
format_gfw_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  gfw_trace_t *t = va_arg (*args, gfw_trace_t *);
  return format (s, "gfw-drop: acl node %u sw_if_index %u acl %u entry %u: %s", t->acl_node, t->sw_if_index,
		 t->acl_index, t->entry, gfw_result_names[t->result]);
}

static_always_inline void
gfw_refill (gfw_main_t *gm, gfw_per_thread_t *pt, f64 now)
{
  f64 dt = now - pt->last_refill;
  if (dt <= 0)
    return;
  pt->last_refill = now;
  pt->tokens = clib_min (gm->burst_tokens, pt->tokens + dt * gm->rate);
  pt->inspect_tokens = clib_min (gm->inspect_rate, pt->inspect_tokens + dt * gm->inspect_rate);
}

/* A connection gfw v2 denied, judged once (FW-09): one record, from the deny log's rate budget
 * and counted with it. No dedupe: SFDP keeps the denied session, so its later packets are not
 * judged again. Returns whether a record was written. */
int
gfw_deny_log_v2 (vlib_main_t *vm, vlib_buffer_t *b, fa_5tuple_t *t, u8 is_ip6, u32 sw_if_index,
		 u32 acl_index, u32 entry)
{
  gfw_main_t *gm = &gfw_main;
  if (!gm->enabled || vm->thread_index >= vec_len (gm->per_thread))
    return 0;
  gfw_per_thread_t *pt = vec_elt_at_index (gm->per_thread, vm->thread_index);
  gfw_refill (gm, pt, vlib_time_now (vm));
  if (pt->tokens < 1)
    {
      pt->c.rate_limited++;
      return 0;
    }
  pt->tokens -= 1;
  if (!gfw_export_record (vm, b, t, is_ip6, 0 /* input */, sw_if_index, acl_index, entry))
    {
      pt->c.unexported++;
      return 0;
    }
  pt->c.logged++;
  return 1;
}

static_always_inline gfw_result_t
gfw_inspect (vlib_main_t *vm, gfw_main_t *gm, gfw_per_thread_t *pt, vlib_buffer_t *b, int k, f64 now,
	     u32 *sw_out, u32 *acl_out, u32 *entry_out)
{
  u8 is_output = k >= GFW_ACL_OUT_IP4;
  u8 is_ip6 = k == GFW_ACL_IN_IP6 || k == GFW_ACL_OUT_IP6;
  u32 sw = vnet_buffer (b)->sw_if_index[is_output ? VLIB_TX : VLIB_RX];
  *sw_out = sw;
  gfw_point_t *v = gm->points[is_output];
  if (sw >= vec_len (v) || v[sw].lc_index == ~0)
    return GFW_R_NO_POLICY;
  gfw_point_t *p = vec_elt_at_index (v, sw);
  fa_5tuple_t t;
  gm->acl.fill_5tuple (p->lc_index, b, is_ip6, !is_output, 0 /* is_l2_path */, (fa_5tuple_opaque_t *) &t);

  /* One record per attempt: the addresses, ports, protocol, interface and direction. */
  u64 key = hash_memory (t.kv_40_8.key, sizeof (t.kv_40_8.key), ((u64) sw << 1) | is_output);
  key = key ? key : 1;
  gfw_seen_t *s = &pt->seen[key & (GFW_SEEN_SIZE - 1)];
  if (s->key == key && now - s->at < gm->dedupe)
    return GFW_R_DEDUPLICATED;

  if (pt->inspect_tokens < 1)
    return GFW_R_INSPECT_SKIPPED;
  pt->inspect_tokens -= 1;
  u8 action = 0;
  u32 acl_pos = ~0, acl = ~0, entry = ~0, trace = 0;
  int match = gm->acl.match_5tuple (p->lc_index, (fa_5tuple_opaque_t *) &t, is_ip6, &action, &acl_pos, &acl,
				    &entry, &trace);
  *acl_out = acl;
  *entry_out = entry;
  /* Remembered either way: a flood of one attempt is matched once per dedupe period. */
  s->key = key;
  s->at = now;
  if (!match || action != 0 || !clib_bitmap_get (p->logged, entry))
    return GFW_R_NOT_LOGGED;
  if (pt->tokens < 1)
    {
      s->key = 0; /* a later packet of this attempt may still be logged */
      return GFW_R_RATE_LIMITED;
    }
  pt->tokens -= 1;
  if (!gfw_export_record (vm, b, &t, is_ip6, is_output, sw, acl, entry))
    return GFW_R_UNEXPORTED;
  return GFW_R_LOGGED;
}

VLIB_NODE_FN (gfw_drop_node) (vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  gfw_main_t *gm = &gfw_main;
  u32 *from = vlib_frame_vector_args (frame);
  u32 n = frame->n_vectors;
  vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
  vlib_get_buffers (vm, from, bufs, n);
  /* The drop node starts the arc for the whole frame from its first buffer. */
  u16 next = 0;
  vnet_feature_next_u16 (&next, bufs[0]);

  if (PREDICT_TRUE (gm->enabled))
    {
      gfw_per_thread_t *pt = vec_elt_at_index (gm->per_thread, vm->thread_index);
      f64 now = vlib_time_now (vm);
      gfw_refill (gm, pt, now);
      u8 sent = 0;
      for (u32 i = 0; i < n; i++)
	{
	  vlib_buffer_t *b = bufs[i];
	  int k;
	  for (k = 0; k < GFW_N_ACL_NODES; k++)
	    if (b->error == gm->deny_error[k])
	      break;
	  if (k == GFW_N_ACL_NODES)
	    continue;
	  u32 sw = ~0, acl = ~0, entry = ~0;
	  gfw_result_t r = gfw_inspect (vm, gm, pt, b, k, now, &sw, &acl, &entry);
	  pt->c.acl_drops++;
	  switch (r)
	    {
	    case GFW_R_LOGGED:
	      pt->c.logged++;
	      sent = 1;
	      break;
	    case GFW_R_DEDUPLICATED:
	      pt->c.deduplicated++;
	      break;
	    case GFW_R_RATE_LIMITED:
	      pt->c.rate_limited++;
	      break;
	    case GFW_R_NOT_LOGGED:
	      pt->c.not_logged++;
	      break;
	    case GFW_R_INSPECT_SKIPPED:
	      pt->c.inspect_skipped++;
	      break;
	    case GFW_R_NO_POLICY:
	      pt->c.no_policy++;
	      break;
	    case GFW_R_UNEXPORTED:
	      pt->c.unexported++;
	      break;
	    }
	  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      gfw_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));
	      t->sw_if_index = sw;
	      t->acl_index = acl;
	      t->entry = entry;
	      t->acl_node = k;
	      t->result = r;
	    }
	}
      if (sent)
	gfw_export_flush (vm);
    }

  vlib_buffer_enqueue_to_single_next (vm, node, from, next, n);
  return n;
}

VLIB_REGISTER_NODE (gfw_drop_node) = {
  .name = "gfw-drop",
  .vector_size = sizeof (u32),
  .format_trace = format_gfw_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  /* Next nodes come from the feature arc. */
};

VNET_FEATURE_INIT (gfw_drop_feat, static) = {
  .arc_name = "error-drop",
  .node_name = "gfw-drop",
  .runs_before = VNET_FEATURES ("drop"),
};
