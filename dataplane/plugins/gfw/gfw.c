/*
 * gfw plugin: registration, deny-log configuration, CLI (ADR-0056).
 *
 *   show gfw                 deny-log settings, counters and the interfaces' logged entries
 *
 * startup.conf:  gfw { pen 65535 }
 *
 * Configuration changes run on the main thread under the barrier (binary API handlers are not
 * mp-safe), so the workers' node never sees a half-made change.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vpp/app/version.h>

#include <gfw/gfw.h>

gfw_main_t gfw_main;

static const char *gfw_acl_node_names[GFW_N_ACL_NODES] = {
  [GFW_ACL_IN_IP4] = "acl-plugin-in-ip4-fa",
  [GFW_ACL_IN_IP6] = "acl-plugin-in-ip6-fa",
  [GFW_ACL_OUT_IP4] = "acl-plugin-out-ip4-fa",
  [GFW_ACL_OUT_IP6] = "acl-plugin-out-ip6-fa",
};

/* The ACL plugin's matcher and the error its nodes give denied packets ("ACL deny packets" is
 * error 0 of each node). Resolved once, on first use, when the ACL plugin is surely loaded. */
static clib_error_t *
gfw_init_acl (gfw_main_t *gm)
{
  if (gm->initialized)
    return 0;
  clib_error_t *err = acl_plugin_exports_init (&gm->acl);
  if (err)
    return err; /* acl_plugin.so not loaded */
  for (int k = 0; k < GFW_N_ACL_NODES; k++)
    {
      vlib_node_t *n = vlib_get_node_by_name (gm->vlib_main, (u8 *) gfw_acl_node_names[k]);
      if (!n)
	return clib_error_return (0, "ACL node %s not found", gfw_acl_node_names[k]);
      gm->deny_error[k] = n->error_heap_index + 0 /* ACL_FA_ERROR_ACL_DROP */;
    }
  gm->acl_user_id = gm->acl.register_user_module ("gfw", "sw_if_index", "is_output");
  vec_validate (gm->per_thread, vlib_get_n_threads () - 1);
  gfw_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      vec_validate_aligned (pt->seen, GFW_SEEN_SIZE - 1, CLIB_CACHE_LINE_BYTES);
    }
  gm->initialized = 1;
  return 0;
}

/* For gfw v2 (v2.c): the ACL plugin's methods, loaded once. */
clib_error_t *
gfw_acl_ready (gfw_main_t *gm)
{
  return gfw_init_acl (gm);
}

static void
gfw_feature_all (gfw_main_t *gm, u8 enable)
{
  vnet_sw_interface_t *si;
  pool_foreach (si, gm->vnet_main->interface_main.sw_interfaces)
    vnet_feature_enable_disable ("error-drop", "gfw-drop", si->sw_if_index, enable, 0, 0);
}

clib_error_t *
gfw_deny_log_set (gfw_main_t *gm, u8 enable, u32 rps, u32 burst, u32 dedupe_ms, u32 inspect_ps)
{
  clib_error_t *err = gfw_init_acl (gm);
  if (err)
    return err;
  gm->records_per_second = rps ? rps : GFW_DEFAULT_RECORDS_PER_SECOND;
  gm->burst = burst ? burst : gm->records_per_second * GFW_DEFAULT_BURST_SECONDS;
  gm->dedupe_ms = dedupe_ms ? dedupe_ms : GFW_DEFAULT_DEDUPE_MS;
  gm->inspect_per_second = inspect_ps ? inspect_ps : GFW_DEFAULT_INSPECT_PER_SECOND;
  /* Workers forward; without workers the main thread does. */
  u32 n = clib_max (1, vlib_get_n_threads () - 1);
  gm->rate = (f64) gm->records_per_second / n;
  gm->burst_tokens = clib_max (1.0, (f64) gm->burst / n);
  gm->inspect_rate = gm->inspect_per_second;
  gm->dedupe = gm->dedupe_ms / 1000.0;
  if (enable != gm->enabled)
    {
      gfw_per_thread_t *pt;
      vec_foreach (pt, gm->per_thread)
	{
	  pt->tokens = gm->burst_tokens;
	  pt->inspect_tokens = gm->inspect_rate;
	  pt->last_refill = 0;
	  clib_memset (pt->seen, 0, GFW_SEEN_SIZE * sizeof (pt->seen[0]));
	}
      gfw_feature_all (gm, enable);
      gm->enabled = enable;
    }
  gfw_export_update (gm);
  return 0;
}

static void
gfw_point_free (gfw_main_t *gm, gfw_point_t *p)
{
  if (p->lc_index != ~0)
    gm->acl.put_lookup_context_index (p->lc_index);
  clib_bitmap_free (p->logged);
  p->acl_index = p->lc_index = ~0;
}

clib_error_t *
gfw_interface_set (gfw_main_t *gm, u32 sw_if_index, u8 is_output, u8 is_add, u32 acl_index,
		   u32 *entries)
{
  clib_error_t *err = gfw_init_acl (gm);
  if (err)
    return err;
  gfw_point_t none = { .acl_index = ~0, .lc_index = ~0 };
  gfw_point_t **v = &gm->points[is_output != 0];
  vec_validate_init_empty (*v, sw_if_index, none);
  gfw_point_t *p = vec_elt_at_index (*v, sw_if_index);
  if (!is_add)
    {
      gfw_point_free (gm, p);
      return 0;
    }
  if (!gm->acl.acl_exists (acl_index))
    return clib_error_return (0, "ACL %u does not exist", acl_index);
  if (p->lc_index == ~0)
    {
      int lc = gm->acl.get_lookup_context_index (gm->acl_user_id, sw_if_index, is_output != 0);
      if (lc < 0)
	return clib_error_return (0, "no ACL lookup context: %d", lc);
      p->lc_index = lc;
    }
  u32 *acls = 0;
  vec_add1 (acls, acl_index);
  gm->acl.set_acl_vec_for_context (p->lc_index, acls);
  vec_free (acls);
  p->acl_index = acl_index;
  clib_bitmap_zero (p->logged);
  u32 *e;
  vec_foreach (e, entries)
    p->logged = clib_bitmap_set (p->logged, *e, 1);
  return 0;
}

void
gfw_counters (gfw_main_t *gm, gfw_counters_t *sum)
{
  clib_memset (sum, 0, sizeof (*sum));
  gfw_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      sum->acl_drops += pt->c.acl_drops;
      sum->logged += pt->c.logged;
      sum->deduplicated += pt->c.deduplicated;
      sum->rate_limited += pt->c.rate_limited;
      sum->not_logged += pt->c.not_logged;
      sum->inspect_skipped += pt->c.inspect_skipped;
      sum->no_policy += pt->c.no_policy;
      sum->unexported += pt->c.unexported;
    }
}

/* New interfaces get the drop feature while deny logging is on; deleted ones lose their ACL
 * binding here too. */
static clib_error_t *
gfw_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  gfw_main_t *gm = &gfw_main;
  if (is_add)
    {
      if (gm->enabled)
	vnet_feature_enable_disable ("error-drop", "gfw-drop", sw_if_index, 1, 0, 0);
      return 0;
    }
  for (int d = 0; d < 2; d++)
    if (sw_if_index < vec_len (gm->points[d]))
      gfw_point_free (gm, vec_elt_at_index (gm->points[d], sw_if_index));
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (gfw_sw_interface_add_del);

/* Every 2 s: register the IPFIX reports once an exporter appears, and notice when it is
 * disabled (export.c). */
static uword
gfw_export_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  gfw_main_t *gm = &gfw_main;
  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 2.0);
      vlib_process_get_events (vm, 0);
      if (!gm->enabled || (gm->export_ready && gfw_exporter ()))
	continue;
      vlib_worker_thread_barrier_sync (vm);
      gfw_export_update (gm);
      vlib_worker_thread_barrier_release (vm);
    }
  return 0;
}

VLIB_REGISTER_NODE (gfw_export_node) = {
  .function = gfw_export_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "gfw-export",
};

static clib_error_t *
gfw_show_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gfw_main_t *gm = &gfw_main;
  gfw_counters_t c;
  gfw_counters (gm, &c);
  vlib_cli_output (vm, "gfw deny log: %s, IPFIX export %s (PEN %u, observation domain 3)",
		   gm->enabled ? "on" : "off", gm->export_ready ? "on" : "waiting for an IPv4 exporter",
		   gm->pen);
  if (gm->initialized)
    vlib_cli_output (vm, "  limits: %u records/s (burst %u), dedupe %u ms, %u inspections/s per worker",
		     gm->records_per_second, gm->burst, gm->dedupe_ms, gm->inspect_per_second);
  vlib_cli_output (vm, "  acl drops %lu: logged %lu, deduplicated %lu, rate-limited %lu, not logged %lu,",
		   c.acl_drops, c.logged, c.deduplicated, c.rate_limited, c.not_logged);
  vlib_cli_output (vm, "  over inspection budget %lu, no policy %lu, unexported %lu", c.inspect_skipped,
		   c.no_policy, c.unexported);
  for (int d = 0; d < 2; d++)
    {
      gfw_point_t *p;
      vec_foreach (p, gm->points[d])
	{
	  if (p->acl_index == ~0)
	    continue;
	  vlib_cli_output (vm, "  %U %s: acl %u, logged entries %U", format_vnet_sw_if_index_name,
			   gm->vnet_main, p - gm->points[d], d ? "output" : "input", p->acl_index,
			   format_bitmap_list, p->logged);
	}
    }
  return 0;
}

/* Not mp-safe: runs under the worker barrier, so reading the per-thread counters is safe. */
VLIB_CLI_COMMAND (gfw_show_command, static) = {
  .path = "show gfw",
  .short_help = "show gfw",
  .function = gfw_show_command_fn,
};

static clib_error_t *
gfw_config (vlib_main_t *vm, unformat_input_t *input)
{
  gfw_main_t *gm = &gfw_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "pen %u", &gm->pen))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (gfw_config, "gfw");

static clib_error_t *
gfw_init (vlib_main_t *vm)
{
  gfw_main_t *gm = &gfw_main;
  gm->vlib_main = vm;
  gm->vnet_main = vnet_get_main ();
  if (!gm->pen)
    gm->pen = GFW_LAB_PEN;
  for (int k = 0; k < GFW_N_ACL_NODES; k++)
    gm->deny_error[k] = (vlib_error_t) ~0;
  return gfw_api_hookup (vm);
}

VLIB_INIT_FUNCTION (gfw_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Gencore firewall (denied-connection logging)",
};
