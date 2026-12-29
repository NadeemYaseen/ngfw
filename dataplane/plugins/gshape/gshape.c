/*
 * gshape plugin: registration, shaper configuration, owner threads, CLI (ADR-0059).
 *
 *   gshape shaper <interface> upload|download <kbps> [overhead <bytes>] [del]
 *   show gshape
 *
 * Configuration runs on the main thread under the barrier (binary API handlers and the CLI are
 * not mp-safe), so no owner is queueing or sending while its shapers change.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vlib/handoff.h>
#include <vpp/app/version.h>

#include <gshape/gshape.h>

gshape_main_t gshape_main;

const char *gshape_tin_names[GSHAPE_N_TINS] = { "voice", "video", "best-effort", "bulk" };
const char *gshape_dir_names[GSHAPE_N_DIRS] = { "upload", "download" };

/* Priority shares (CAKE diffserv4 thresholds): voice 1/4, video 1/2, best effort 1, bulk 1/16. */
static const f64 gshape_share[GSHAPE_N_TINS] = { 0.25, 0.5, 1.0, 0.0625 };

static const char *gshape_arcs[4][2] = {
  { "ip4-output", "gshape-ip4-output" },
  { "ip6-output", "gshape-ip6-output" },
  { "ip4-unicast", "gshape-ip4-input" },
  { "ip6-unicast", "gshape-ip6-input" },
};

/* DSCP to tin, as CAKE's diffserv4 (tc-cake(8)). */
static void
gshape_dscp_init (gshape_main_t *gm)
{
  static const u8 voice[] = { 56, 48, 46, 44, 40, 32 };		     /* CS7 CS6 EF VA CS5 CS4 */
  static const u8 video[] = { 34, 36, 38, 26, 28, 30, 24, 18, 20, 22, 16 }; /* AF4x AF3x CS3 AF2x CS2 */
  static const u8 bulk[] = { 8, 1 };					     /* CS1 LE */
  for (int i = 0; i < 64; i++)
    gm->dscp_tin[i] = GSHAPE_TIN_BEST_EFFORT;
  for (int i = 0; i < ARRAY_LEN (voice); i++)
    gm->dscp_tin[voice[i]] = GSHAPE_TIN_VOICE;
  for (int i = 0; i < ARRAY_LEN (video); i++)
    gm->dscp_tin[video[i]] = GSHAPE_TIN_VIDEO;
  for (int i = 0; i < ARRAY_LEN (bulk); i++)
    gm->dscp_tin[bulk[i]] = GSHAPE_TIN_BULK;
}

/* On first use, when every plugin's arcs and nodes exist and the threads are known. */
static clib_error_t *
gshape_ready (gshape_main_t *gm)
{
  if (gm->dequeue_node)
    return 0;
  vlib_main_t *vm = gm->vlib_main;
  for (int k = 0; k < 4; k++)
    {
      vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) gshape_arcs[k][1]);
      if (vnet_get_feature_arc_index (gshape_arcs[k][0]) == (u8) ~0 || !n)
	return clib_error_return (0, "arc %s or node %s missing", gshape_arcs[k][0],
				  gshape_arcs[k][1]);
      gm->feature_node[k] = n->index;
    }
  u32 n_threads = vlib_get_n_threads ();
  vec_validate (gm->owned, n_threads - 1);
  vec_validate (gm->drops, n_threads - 1);
  for (int d = 0; d < GSHAPE_N_DIRS; d++)
    {
      gm->hq_index[d] = ~0;
      if (n_threads > 1)
	gm->hq_index[d] = vlib_handoff_alloc_queues (&(vlib_handoff_alloc_queues_args_t){
	  .node_index = gm->queue_node[d],
	  .queue_size = VLIB_HANDOFF_QUEUE_DEFAULT_SIZE,
	  .dequeue_vector_limit = VLIB_HANDOFF_QUEUE_DEFAULT_DEQUEUE_VECTOR_LIMIT,
	});
    }
  gm->dequeue_node = gshape_dequeue_node.index;
  return 0;
}

static void
gshape_rate (gshape_t *s, u32 kbps, u16 overhead)
{
  s->kbps = kbps;
  s->overhead = overhead;
  s->sec_per_byte = 8.0 / (kbps * 1e3);
  s->burst = GSHAPE_BURST;
  /* CoDel at low rates: the target is at least 1.5 MTU at the rate (as CAKE). */
  s->target = clib_max (GSHAPE_CODEL_TARGET, 1.5 * GSHAPE_MTU * s->sec_per_byte);
  s->interval = clib_max (GSHAPE_CODEL_INTERVAL + s->target - GSHAPE_CODEL_TARGET, 2 * s->target);
  f64 limit = GSHAPE_MAX_QUEUE_DELAY / s->sec_per_byte;
  s->limit_bytes = (u32) clib_min (clib_max (limit, 64.0 * GSHAPE_MTU), (f64) (1u << 30));
  for (int i = 0; i < GSHAPE_N_TINS; i++)
    {
      s->tins[i].sec_per_byte = s->sec_per_byte / gshape_share[i];
      s->tins[i].quantum = (u32) (gshape_share[i] * 16 * GSHAPE_MTU);
    }
}

static u32
gshape_buffers (vlib_main_t *vm)
{
  u32 n = 0;
  vlib_buffer_pool_t *bp;
  vec_foreach (bp, vm->buffer_main->buffer_pools)
    n += bp->n_buffers;
  return n;
}

/* The owner: the worker with the fewest shapers, preferring one that does not run the other
 * direction of the same interface; the main thread without workers. */
static u32
gshape_pick_owner (gshape_main_t *gm, u32 sw_if_index, u8 dir)
{
  u32 n_threads = vlib_get_n_threads ();
  if (n_threads == 1)
    return 0;
  u32 other = ~0;
  u32 *by = gm->by_if[!dir];
  if (sw_if_index < vec_len (by) && by[sw_if_index] != ~0)
    other = pool_elt_at_index (gm->shapers, by[sw_if_index])->owner;
  u32 best = 1, best_load = ~0;
  for (u32 t = 1; t < n_threads; t++)
    {
      u32 load = 2 * vec_len (gm->owned[t]) + (t == other);
      if (load < best_load)
	best = t, best_load = load;
    }
  return best;
}

static void
gshape_features (gshape_main_t *gm, u32 sw_if_index, u8 dir, int enable)
{
  for (int k = 2 * dir; k < 2 * dir + 2; k++)
    vnet_feature_enable_disable (gshape_arcs[k][0], gshape_arcs[k][1], sw_if_index, enable, 0, 0);
}

static void
gshape_free (gshape_main_t *gm, u32 si)
{
  vlib_main_t *vm = gm->vlib_main;
  gshape_t *s = pool_elt_at_index (gm->shapers, si);
  u32 *bufs = 0;
  for (u32 fi = 0; fi < GSHAPE_N_TINS * GSHAPE_FLOWS_PER_TIN; fi++)
    for (u32 pi = s->flows[fi].head; pi != ~0; pi = s->pkts[pi].next)
      vec_add1 (bufs, s->pkts[pi].bi);
  if (vec_len (bufs))
    vlib_buffer_free (vm, bufs, vec_len (bufs));
  vec_free (bufs);
  vec_free (s->pkts);
  vec_free (s->flows);
  u32 *owned = gm->owned[s->owner];
  for (u32 i = 0; i < vec_len (owned); i++)
    if (owned[i] == si)
      {
	vec_del1 (gm->owned[s->owner], i);
	break;
      }
  if (!vec_len (gm->owned[s->owner]))
    vlib_node_set_state (vlib_get_main_by_index (s->owner), gm->dequeue_node,
			 VLIB_NODE_STATE_DISABLED);
  gm->by_if[s->dir][s->sw_if_index] = ~0;
  pool_put (gm->shapers, s);
}

int
gshape_set (gshape_main_t *gm, u32 sw_if_index, u8 dir, int is_add, u32 kbps, u16 overhead,
	    clib_error_t **err)
{
  vlib_main_t *vm = gm->vlib_main;
  if (dir >= GSHAPE_N_DIRS || (is_add && (kbps < 64 || kbps > 400000000 || overhead > 256)))
    {
      *err = clib_error_return (0, "bad direction %u, rate %u kbit/s or overhead %u", dir, kbps,
				overhead);
      return VNET_API_ERROR_INVALID_VALUE;
    }
  if (!vnet_sw_interface_is_valid (gm->vnet_main, sw_if_index))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;
  if ((*err = gshape_ready (gm)))
    return VNET_API_ERROR_FEATURE_DISABLED;
  vec_validate_init_empty (gm->by_if[dir], sw_if_index, ~0);
  u32 si = gm->by_if[dir][sw_if_index];
  if (!is_add)
    {
      if (si == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;
      gshape_features (gm, sw_if_index, dir, 0);
      gshape_free (gm, si);
      return 0;
    }
  if (si != ~0)
    {
      gshape_rate (pool_elt_at_index (gm->shapers, si), kbps, overhead);
      return 0;
    }

  gshape_t *s;
  pool_get_zero (gm->shapers, s);
  si = s - gm->shapers;
  s->dir = dir;
  s->sw_if_index = sw_if_index;
  s->owner = gshape_pick_owner (gm, sw_if_index, dir);
  gshape_rate (s, kbps, overhead);
  s->next_time = vlib_time_now (vlib_get_main_by_index (s->owner));
  s->limit_pkts = clib_min (clib_max (gshape_buffers (vm) / 8, 256), 1 << 20);
  vec_validate (s->pkts, s->limit_pkts - 1);
  for (u32 i = 0; i < s->limit_pkts; i++)
    s->pkts[i].next = i + 1 < s->limit_pkts ? i + 1 : ~0;
  s->free_head = 0;
  vec_validate (s->flows, GSHAPE_N_TINS * GSHAPE_FLOWS_PER_TIN - 1);
  gshape_flow_t *fl;
  vec_foreach (fl, s->flows)
    fl->head = fl->tail = fl->next = ~0;
  for (int i = 0; i < GSHAPE_N_TINS; i++)
    {
      gshape_tin_t *t = &s->tins[i];
      t->new_flows.head = t->new_flows.tail = ~0;
      t->old_flows.head = t->old_flows.tail = ~0;
      t->next_time = s->next_time;
    }
  vec_add1 (gm->owned[s->owner], si);
  vlib_node_set_state (vlib_get_main_by_index (s->owner), gm->dequeue_node,
		       VLIB_NODE_STATE_POLLING);
  gm->by_if[dir][sw_if_index] = si;
  gshape_features (gm, sw_if_index, dir, 1);
  return 0;
}

static clib_error_t *
gshape_set_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gshape_main_t *gm = &gshape_main;
  u32 sw_if_index = ~0, kbps = 0, overhead = GSHAPE_DEFAULT_OVERHEAD;
  int dir = -1, is_add = 1;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, gm->vnet_main, &sw_if_index))
	;
      else if (unformat (input, "upload"))
	dir = GSHAPE_UPLOAD;
      else if (unformat (input, "download"))
	dir = GSHAPE_DOWNLOAD;
      else if (unformat (input, "overhead %u", &overhead))
	;
      else if (unformat (input, "del"))
	is_add = 0;
      else if (unformat (input, "%u", &kbps))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  if (sw_if_index == ~0 || dir < 0)
    return clib_error_return (0, "interface and upload|download required");
  clib_error_t *err = 0;
  int rv = gshape_set (gm, sw_if_index, dir, is_add, kbps, overhead, &err);
  if (err)
    return err;
  if (rv)
    return clib_error_return (0, "gshape_set: %d", rv);
  return 0;
}

VLIB_CLI_COMMAND (gshape_set_command, static) = {
  .path = "gshape shaper",
  .short_help = "gshape shaper <interface> upload|download <kbps> [overhead <bytes>] [del]",
  .function = gshape_set_command_fn,
};

static clib_error_t *
gshape_show_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gshape_main_t *gm = &gshape_main;
  gshape_t *s;
  pool_foreach (s, gm->shapers)
    {
      vlib_cli_output (vm, "%U %s: %u kbit/s, overhead %u, thread %u, backlog %u pkts %u bytes "
			   "(limit %u pkts %u bytes), codel target %.1f ms interval %.1f ms",
		       format_vnet_sw_if_index_name, gm->vnet_main, s->sw_if_index,
		       gshape_dir_names[s->dir], s->kbps, s->overhead, s->owner, s->backlog_pkts,
		       s->backlog_bytes, s->limit_pkts, s->limit_bytes, s->target * 1e3,
		       s->interval * 1e3);
      for (int i = 0; i < GSHAPE_N_TINS; i++)
	{
	  gshape_tin_t *t = &s->tins[i];
	  vlib_cli_output (vm, "  %-11s sent %lu pkts %lu bytes, drops codel %lu overflow %lu, "
			       "ecn marks %lu, backlog %u pkts, max delay %.2f ms",
			   gshape_tin_names[i], t->sent_pkts, t->sent_bytes, t->codel_drops,
			   t->overflow_drops, t->ecn_marks, t->backlog_pkts, t->max_delay * 1e3);
	}
    }
  return 0;
}

VLIB_CLI_COMMAND (gshape_show_command, static) = {
  .path = "show gshape",
  .short_help = "show gshape",
  .function = gshape_show_command_fn,
};

static clib_error_t *
gshape_init (vlib_main_t *vm)
{
  gshape_main_t *gm = &gshape_main;
  gm->vlib_main = vm;
  gm->vnet_main = vnet_get_main ();
  gm->queue_node[GSHAPE_UPLOAD] = gshape_queue_upload_node.index;
  gm->queue_node[GSHAPE_DOWNLOAD] = gshape_queue_download_node.index;
  gshape_dscp_init (gm);
  return gshape_api_hookup (vm);
}

VLIB_INIT_FUNCTION (gshape_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Gencore shaper (priority tins, FQ-CoDel)",
};
