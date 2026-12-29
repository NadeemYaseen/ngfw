/*
 * gdpi plugin: registration, per-thread state, flow expiry, CLI.
 *
 *   gdpi enable|disable <interface>     inspect both directions of traffic through it
 *   show gdpi [summary]                 per-application flows, packets, bytes; table stats
 *   show gdpi flows [verbose] [max N]   the flow table
 *   show gdpi app-policy                application control rules and segments (ADR-0034)
 *   show gdpi ips-policy                per-rule inspection modes (ADR-0038)
 *   show gdpi qos                       bandwidth limits and marking, with counters (ADR-0057)
 *   show gdpi queues                    queue table: prefix or MAC -> class (ADR-0066, ADR-0170)
 *   show gdpi capture                   capture rings, window and profiles (ADR-0060)
 *   show gdpi wan                       multi-WAN links, pinned flows (ADR-0073)
 *
 *   show gdpi clients [max N]           live per-client rates (ADR-0064)
 *
 * startup.conf:  gdpi { max-packets 32 idle-timeout 120 flows-per-thread 65536
 *                       clients-per-thread 16384 pen 65535 no-export }
 *
 * Classified flows are exported over IPFIX to exporter 0's collector (export.c) once one is set.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vpp/app/version.h>
#include <vppinfra/bihash_16_8.h>
#include <vppinfra/bihash_template.c>
#include <vlib/handoff.h>
#include <malloc.h>
#include <unistd.h>

#include <gdpi/gdpi.h>

gdpi_main_t gdpi_main;

/* nDPI's allocator (DPI-07, ADR-0175): libc's, as before, with what it holds counted. The size is
 * glibc's usable size of the block on both sides, so the count needs no header and stays right
 * even if nDPI frees a block it did not get from here. Installed in gdpi_init, before nDPI
 * allocates anything (detection modules are made later, by the API). */
static void *
gdpi_ndpi_malloc (size_t n)
{
  void *p = malloc (n);
  if (p)
    clib_atomic_fetch_add_relax (&gdpi_main.ndpi_mem, (i64) malloc_usable_size (p));
  return p;
}

static void
gdpi_ndpi_free (void *p)
{
  if (!p)
    return;
  clib_atomic_fetch_sub_relax (&gdpi_main.ndpi_mem, (i64) malloc_usable_size (p));
  free (p);
}

static void *
gdpi_ndpi_calloc (size_t n, size_t size)
{
  void *p = calloc (n, size);
  if (p)
    clib_atomic_fetch_add_relax (&gdpi_main.ndpi_mem, (i64) malloc_usable_size (p));
  return p;
}

static void *
gdpi_ndpi_realloc (void *old, size_t n)
{
  i64 before = old ? (i64) malloc_usable_size (old) : 0;
  void *p = realloc (old, n);
  if (p)
    clib_atomic_fetch_add_relax (&gdpi_main.ndpi_mem, (i64) malloc_usable_size (p) - before);
  else if (!n && old) /* realloc (p, 0) freed it */
    clib_atomic_fetch_sub_relax (&gdpi_main.ndpi_mem, before);
  return p;
}

static void *
gdpi_ndpi_aligned_malloc (size_t align, size_t n)
{
  void *p = aligned_alloc (align, (n + align - 1) / align * align);
  if (p)
    clib_atomic_fetch_add_relax (&gdpi_main.ndpi_mem, (i64) malloc_usable_size (p));
  return p;
}

/* Per-flow buffers of the metadata extractors (ADR-0128), from the main heap. */
static void *
gdpi_meta_alloc (size_t n)
{
  return clib_mem_alloc_or_null (n);
}

void
gdpi_flow_free (gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  if (f->nf)
    {
      ndpi_free_flow (f->nf);
      f->nf = 0;
    }
  gm_flow_free (&f->meta);
  gdpi_client_flow_free (pt, f);
  pool_put (pt->flows, f);
}

clib_error_t *
gdpi_init_tables (gdpi_main_t *gm)
{
  if (gm->initialized)
    return 0;
  /* Called on the main thread under the barrier (CLI, binary API): handoff queues may be added. */
  vlib_thread_main_t *tm = vlib_get_thread_main ();
  uword *w = hash_get_mem (tm->thread_registrations_by_name, "workers");
  vlib_thread_registration_t *tr = w ? (vlib_thread_registration_t *) w[0] : 0;
  if (tr && tr->count > 0)
    {
      gm->n_workers = tr->count;
      gm->first_worker = tr->first_index;
      u32 nodes[4] = { gdpi_ip4_input_node.index, gdpi_ip4_output_node.index,
		       gdpi_ip6_input_node.index, gdpi_ip6_output_node.index };
      for (int q = 0; q < 4; q++)
	gm->hq_index[q] = vlib_handoff_alloc_queues (
	  &(vlib_handoff_alloc_queues_args_t){ .node_index = nodes[q] });
    }
  u32 n = vlib_get_n_threads ();
  vec_validate (gm->per_thread, n - 1);
  u32 buckets = clib_max (1024, gm->flows_per_thread / 4);
  uword mem = (uword) gm->flows_per_thread * 128;
  for (u32 i = 0; i < n; i++)
    {
      gdpi_per_thread_t *pt = vec_elt_at_index (gm->per_thread, i);
      clib_error_t *err = gdpi_custom_module (gm, &pt->ndpi); /* with custom protocols (ADR-0120) */
      if (err)
	return err;
      clib_bihash_init_16_8 (&pt->table, "gdpi flows", buckets, mem);
      /* IPv6 flows share the pool and its limit; their table starts small and grows. */
      gdpi_tables6_init (gm, pt, clib_max (1024, buckets / 4), mem);
    }
  /* Per-application counters (ADR-0104): one slot per nDPI protocol id, named in the segment. */
  struct ndpi_detection_module_struct *nd = gm->per_thread[0].ndpi;
  gm->n_apps = clib_max (1, ndpi_get_num_protocols (nd));
  if (!gm->n_builtin) /* no custom protocols yet: the modules have nDPI's own only */
    gm->n_builtin = gm->custom_n ? gm->n_apps - gm->custom_n : gm->n_apps;
  gm->app_traffic.name = "gdpi-app-traffic";
  gm->app_traffic.stat_segment_name = "/gdpi/app/traffic";
  gm->app_flows.name = "gdpi-app-flows";
  gm->app_flows.stat_segment_name = "/gdpi/app/flows";
  vlib_validate_combined_counter (&gm->app_traffic, gm->n_apps - 1);
  vlib_zero_combined_counter (&gm->app_traffic, gm->n_apps - 1);
  vlib_validate_simple_counter (&gm->app_flows, gm->n_apps - 1);
  vlib_zero_simple_counter (&gm->app_flows, gm->n_apps - 1);
  gm->app_names = vlib_stats_add_string_vector ("/gdpi/app/names");
  for (u32 a = 0; a < gm->n_apps; a++)
    {
      char *name = ndpi_get_proto_name (nd, a);
      vlib_stats_set_string_vector (&gm->app_names, a, "%s", name ? name : "");
    }
  gdpi_clients_init (gm);
  gm->initialized = 1;
  return 0;
}

/* Whether a TCP flow was closed: FINs both ways, or a RST (ADR-0101). */
static_always_inline int
gdpi_tcp_closed (gdpi_flow_t *f)
{
  return (f->tcp_end & GDPI_TCP_RST) ||
	 (f->tcp_end & (GDPI_TCP_FIN0 | GDPI_TCP_FIN1)) == (GDPI_TCP_FIN0 | GDPI_TCP_FIN1);
}

/* Expiry: every 2 s, under the worker barrier, drop flows idle longer than idle-timeout (a closed
 * TCP flow: GDPI_TCP_END_TIMEOUT), each with an end record (ADR-0101). */
static uword
gdpi_expire_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  gdpi_main_t *gm = &gdpi_main;
  u32 *stale = 0;
  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 2.0);
      vlib_process_get_events (vm, 0);
      if (!gm->initialized)
	continue;
      vlib_worker_thread_barrier_sync (vm);
      gdpi_export_update (gm);
      f64 now = vlib_time_now (vm);
      if (gm->qos_ready)
	gdpi_qos_expire (gm, now);
      gdpi_wan_refresh_default (gm);
      gdpi_per_thread_t *pt;
      vec_foreach (pt, gm->per_thread)
	{
	  gdpi_flow_t *fl;
	  vec_reset_length (stale);
	  pool_foreach (fl, pt->flows)
	    {
	      f64 idle = now - fl->last_seen;
	      if (idle > gm->idle_timeout || (idle > GDPI_TCP_END_TIMEOUT && gdpi_tcp_closed (fl)))
		vec_add1 (stale, fl - pt->flows);
	    }
	  u32 *i;
	  vec_foreach (i, stale)
	    {
	      fl = pool_elt_at_index (pt->flows, *i);
	      gdpi_flow_giveup (pt, fl);
	      gdpi_export_end (vm, pt, fl, gdpi_tcp_closed (fl) ? GDPI_END_DETECTED : GDPI_END_IDLE);
	      gdpi_flow_unlink (pt, fl);
	      gdpi_flow_free (pt, fl);
	      pt->expired++;
	    }
	}
      gdpi_export_flush (vm);
      gdpi_clients_expire (gm, now);
      vlib_worker_thread_barrier_release (vm);
    }
  return 0;
}

VLIB_REGISTER_NODE (gdpi_expire_node) = {
  .function = gdpi_expire_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "gdpi-expire",
};

int
gdpi_enable_disable (gdpi_main_t *gm, u32 sw_if_index, int enable, clib_error_t **err)
{
  if (enable && (*err = gdpi_init_tables (gm)))
    return -1;
  /* VPP adds a feature to the interface's chain once per enable: enabled twice, gdpi would
   * see every packet twice (QA-02). Enabling an enabled interface, or disabling a disabled one,
   * changes nothing. */
  u32 pos = vec_search (gm->enabled_sw_if, sw_if_index);
  if ((pos != ~0) == (enable != 0))
    return 0;
  /* Both families (ADR-0098): on an interface without IPv6 the ip6 features see nothing. */
  static const char *features[][2] = { { "ip4-unicast", "gdpi-ip4-input" },
				       { "ip4-output", "gdpi-ip4-output" },
				       { "ip6-unicast", "gdpi-ip6-input" },
				       { "ip6-output", "gdpi-ip6-output" } };
  for (int i = 0; i < ARRAY_LEN (features); i++)
    {
      int rv = vnet_feature_enable_disable (features[i][0], features[i][1], sw_if_index, enable,
					    0, 0);
      if (rv)
	{
	  for (int j = 0; j < i; j++) /* undo, so the interface is not half enabled */
	    vnet_feature_enable_disable (features[j][0], features[j][1], sw_if_index, !enable, 0,
					 0);
	  *err = clib_error_return (0, "%s %s: feature enable/disable failed: %d", features[i][0],
				    features[i][1], rv);
	  return rv;
	}
    }
  if (enable)
    vec_add1 (gm->enabled_sw_if, sw_if_index);
  else
    vec_del1 (gm->enabled_sw_if, pos);
  return 0;
}

/* A deleted interface is no longer enabled: VPP may give its index to a new interface, which
 * must not be taken as enabled already. */
static clib_error_t *
gdpi_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  gdpi_main_t *gm = &gdpi_main;
  u32 pos = vec_search (gm->enabled_sw_if, sw_if_index);
  if (!is_add && pos != ~0)
    vec_del1 (gm->enabled_sw_if, pos);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (gdpi_sw_interface_add_del);

static clib_error_t *
gdpi_enable_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gdpi_main_t *gm = &gdpi_main;
  u32 sw_if_index = ~0;
  int enable = -1;
  clib_error_t *err = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "enable"))
	enable = 1;
      else if (unformat (input, "disable"))
	enable = 0;
      else if (unformat (input, "%U", unformat_vnet_sw_interface, gm->vnet_main, &sw_if_index))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  if (enable < 0 || sw_if_index == ~0)
    return clib_error_return (0, "usage: gdpi enable|disable <interface>");
  gdpi_enable_disable (gm, sw_if_index, enable, &err);
  return err;
}

VLIB_CLI_COMMAND (gdpi_enable_command, static) = {
  .path = "gdpi",
  .short_help = "gdpi enable|disable <interface>",
  .function = gdpi_enable_command_fn,
};

static clib_error_t *
gdpi_ips_bypass_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  u32 profile = ~0;
  u64 bytes = 0;
  u8 *apps = 0;
  clib_error_t *err = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "profile %u", &profile))
	;
      else if (unformat (input, "bytes %llu", &bytes))
	;
      else if (unformat (input, "apps %s", &apps))
	;
      else
	{
	  vec_free (apps);
	  return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
	}
    }
  if (profile == ~0)
    return clib_error_return (0, "usage: gdpi ips-bypass profile <n> [bytes <n>] [apps <a,b>]");
  vec_add1 (apps, 0);
  gdpi_ips_bypass_set (&gdpi_main, profile, bytes, (char *) apps, &err);
  vec_free (apps);
  return err;
}

VLIB_CLI_COMMAND (gdpi_ips_bypass_command, static) = {
  .path = "gdpi ips-bypass",
  .short_help = "gdpi ips-bypass profile <n> [bytes <n>] [apps <name,name>] (ADR-0090)",
  .function = gdpi_ips_bypass_command_fn,
};

static u8 *
format_gdpi_app (u8 *s, va_list *args)
{
  struct ndpi_detection_module_struct *ndpi = va_arg (*args, struct ndpi_detection_module_struct *);
  u32 master = va_arg (*args, u32);
  u32 app = va_arg (*args, u32);
  char buf[64];
  ndpi_master_app_protocol p = { .master_protocol = master, .app_protocol = app };
  return format (s, "%s", ndpi_protocol2name (ndpi, p, buf, sizeof (buf)));
}

typedef struct
{
  u16 master, app, category;
  u64 flows, packets, bytes;
} gdpi_app_sum_t;

static int
gdpi_sum_cmp (void *a, void *b)
{
  gdpi_app_sum_t *x = a, *y = b;
  return x->bytes < y->bytes ? 1 : x->bytes > y->bytes ? -1 : 0;
}

static clib_error_t *
gdpi_show_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gdpi_main_t *gm = &gdpi_main;
  int flows = 0, verbose = 0, clients = 0;
  u32 max = 100;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "flows"))
	flows = 1;
      else if (unformat (input, "summary"))
	;
      else if (unformat (input, "app-policy"))
	{
	  gdpi_show_app_policy (vm, gm);
	  return 0;
	}
      else if (unformat (input, "ips-policy"))
	{
	  gdpi_show_ips_policy (vm, gm);
	  return 0;
	}
      else if (unformat (input, "queues"))
	{
	  gdpi_show_queues (vm, gm);
	  return 0;
	}
      else if (unformat (input, "qos"))
	{
	  gdpi_show_qos (vm, gm);
	  return 0;
	}
      else if (unformat (input, "capture"))
	{
	  gdpi_show_capture (vm, gm);
	  return 0;
	}
      else if (unformat (input, "wan"))
	{
	  gdpi_show_wan (vm, gm);
	  return 0;
	}
      else if (unformat (input, "clients"))
	clients = 1;
      else if (unformat (input, "verbose"))
	verbose = 1;
      else if (unformat (input, "max %u", &max))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  vlib_cli_output (vm, "gdpi: nDPI %s, classify first %u packets, idle timeout %.0f s", ndpi_revision (),
		   gm->max_packets, gm->idle_timeout);
  if (!gm->initialized)
    {
      vlib_cli_output (vm, "  not enabled on any interface");
      return 0;
    }
  if (clients)
    {
      gdpi_show_clients (vm, gm, max);
      return 0;
    }
  if (gm->n_workers)
    vlib_cli_output (vm, "  flow owners: %u workers from thread %u (handoff)", gm->n_workers,
		     gm->first_worker);
  vlib_cli_output (vm, "  IPFIX export: %s (PEN %u, observation domain 2)",
		   !gm->export_enabled ? "off" : gm->export_ready ? "on" : "waiting for an IPv4 exporter",
		   gm->pen);
  u32 *sw;
  vec_foreach (sw, gm->enabled_sw_if)
    vlib_cli_output (vm, "  enabled on %U", format_vnet_sw_if_index_name, gm->vnet_main, *sw);

  struct ndpi_detection_module_struct *ndpi = gm->per_thread[0].ndpi;
  gdpi_per_thread_t *pt;
  if (flows)
    {
      u32 shown = 0;
      vec_foreach (pt, gm->per_thread)
	{
	  gdpi_flow_t *f;
	  pool_foreach (f, pt->flows)
	    {
	      if (shown++ >= max)
		break;
	      ip46_type_t t = f->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4;
	      const char *o = f->is_ip6 ? "[" : "", *c = f->is_ip6 ? "]" : ""; /* [addr]:port */
	      vlib_cli_output (vm,
			       "  [%u] %U %s%U%s:%u -> %s%U%s:%u %U%s%s%s pkts %u/%u bytes %llu/%llu",
			       pt - gm->per_thread, format_ip_protocol, f->proto, o,
			       format_ip46_address, &f->addr[0], t, c,
			       clib_net_to_host_u16 (f->port[0]), o, format_ip46_address,
			       &f->addr[1], t, c, clib_net_to_host_u16 (f->port[1]), format_gdpi_app, ndpi,
			       (u32) f->master, (u32) f->app, f->done ? "" : " (inspecting)",
			       f->host[0] ? " host " : "", f->host, f->packets[0], f->packets[1],
			       f->bytes[0], f->bytes[1]);
	      if (verbose && f->done)
		vlib_cli_output (vm, "      category %s, risk 0x%llx%s, web categories 0x%llx%s%s%s%s",
				 ndpi_category_get_name (ndpi, f->category), f->risk,
				 f->gave_up ? ", gave up" : "", f->web_mask,
				 f->blocked == GDPI_BLOCK_APP	? ", blocked by an app rule" :
				 f->blocked == GDPI_BLOCK_ALERT ? ", blocked by an alert" :
				 f->blocked == GDPI_BLOCK_ADDR	? ", blocked address" :
								  "",
				 f->ips_bypass == GDPI_BYPASS_SIZE ? ", IPS bypassed (size)" :
				 f->ips_bypass == GDPI_BYPASS_APP  ? ", IPS bypassed (application)" :
								     "",
				 f->ja4[0] ? ", ja4 " : "", f->ja4);
	    }
	}
      return 0;
    }

  gdpi_app_sum_t *sums = 0, *s;
  uword *by_key = hash_create (0, sizeof (uword));
  u64 created = 0, classified = 0, gave_up = 0, expired = 0, full = 0, active = 0, inspecting = 0,
      exported = 0, blocked = 0, alert_blocked = 0, addr_blocked = 0, cut_blocked = 0;
  vec_foreach (pt, gm->per_thread)
    {
      blocked += pt->blocked;
      alert_blocked += pt->alert_blocked;
      addr_blocked += pt->addr_blocked;
      cut_blocked += pt->cut_blocked;
      created += pt->created;
      classified += pt->classified;
      gave_up += pt->gave_up;
      expired += pt->expired;
      full += pt->table_full;
      exported += pt->exported;
      active += pool_elts (pt->flows);
      gdpi_flow_t *f;
      pool_foreach (f, pt->flows)
	{
	  if (!f->done)
	    {
	      inspecting++;
	      continue;
	    }
	  uword key = ((uword) f->master << 16) | f->app;
	  uword *p = hash_get (by_key, key);
	  if (!p)
	    {
	      vec_add2 (sums, s, 1);
	      s->master = f->master;
	      s->app = f->app;
	      s->category = f->category;
	      hash_set (by_key, key, s - sums);
	    }
	  else
	    s = vec_elt_at_index (sums, p[0]);
	  s->flows++;
	  s->packets += f->packets[0] + f->packets[1];
	  s->bytes += f->bytes[0] + f->bytes[1];
	}
    }
  hash_free (by_key);
  vlib_cli_output (vm,
		   "  flows: %llu active (%llu inspecting), %llu created, %llu classified, "
		   "%llu gave up, %llu expired, %llu not tracked (table full), %llu exported, %llu blocked",
		   active, inspecting, created, classified, gave_up, expired, full, exported, blocked);
  {
    u64 capped = 0;
    vec_foreach (pt, gm->per_thread)
      capped += pt->mem_capped;
    i64 used = clib_max (gm->ndpi_mem, 0);
    if (gm->ndpi_mem_cap)
      vlib_cli_output (vm, "  nDPI memory (ADR-0175): %.1f of %.0f MB; %llu flows not classified for want of it",
		       (f64) used / (1 << 20), (f64) gm->ndpi_mem_cap / (1 << 20), capped);
    else
      vlib_cli_output (vm, "  nDPI memory (ADR-0175): %.1f MB, no budget", (f64) used / (1 << 20));
  }
  u64 fw_sessions = 0;
  vec_foreach (pt, gm->per_thread)
    fw_sessions += pt->fw_sessions;
  vlib_cli_output (vm, "  session ids (FW-08): %llu flows keyed by the firewall's session%s", fw_sessions,
		   gm->fw_session_id ? "" : " (gfw plugin not loaded)");
  vlib_cli_output (vm,
		   "  blocked by alerts (ADR-0054): %llu flows by alert, %llu by address; "
		   "%u blocked addresses",
		   alert_blocked, addr_blocked, hash_elts (gm->blocked_addrs) + gm->n_blocked6);
  vlib_cli_output (vm, "  cut (ADR-0169): %llu flows, %u devices cut, %u addresses kept", cut_blocked,
		   vec_len (gm->cuts), vec_len (gm->cut_keep));
  u64 meta[GDPI_META_N] = { 0 };
  vec_foreach (pt, gm->per_thread)
    for (int i = 0; i < GDPI_META_N; i++)
      meta[i] += pt->meta[i];
  u64 meta_exported[2] = { 0 };
  vec_foreach (pt, gm->per_thread)
    meta_exported[0] += pt->meta_exported[0], meta_exported[1] += pt->meta_exported[1];
  vlib_cli_output (vm, "  DHCP and DNS records (ADR-0129): %llu DHCP, %llu DNS exported", meta_exported[0],
		   meta_exported[1]);
  {
    static const char *names[] = {
#define _(sym, str) str,
      foreach_gdpi_meta_counter
#undef _
    };
    u8 *line = format (0, "  metadata (ADR-0128, ADR-0137): Gencore's extractors, compared with nDPI:");
    for (int i = 0; i < GDPI_META_N; i++)
      line = format (line, "%s %llu %s", i ? "," : "", meta[i], names[i]);
    vlib_cli_output (vm, "%v", line);
    vec_free (line);
  }
  if (gm->bypass_any)
    {
      vlib_cli_output (vm, "  IPS bypass (ADR-0090):");
      for (u32 i = 0; i < GDPI_IPS_MAX_PROFILES; i++)
	{
	  gdpi_ips_bypass_t *b = &gm->bypass[i];
	  u64 n[2] = { 0, 0 };
	  vec_foreach (pt, gm->per_thread)
	    n[0] += pt->bypassed[0][i], n[1] += pt->bypassed[1][i];
	  if (!b->bytes && !b->apps.in_use && !n[0] && !n[1])
	    continue;
	  vlib_cli_output (vm, "    profile %u: after %llu bytes, apps '%v'; %llu flows by size, %llu by application",
			   i, b->bytes, b->apps.apps, n[0], n[1]);
	}
    }
  if (hash_elts (gm->blocked_addrs))
    {
      hash_pair_t *hp;
      hash_foreach_pair (hp, gm->blocked_addrs, ({
			   ip4_address_t a = { .as_u32 = (u32) hp->key };
			   vlib_cli_output (vm, "    %U", format_ip4_address, &a);
			 }));
    }
  vec_sort_with_function (sums, gdpi_sum_cmp);
  vlib_cli_output (vm, "  %-28s %-20s %8s %10s %12s", "application", "category", "flows", "packets",
		   "bytes");
  vec_foreach (s, sums)
    vlib_cli_output (vm, "  %-28U %-20s %8llu %10llu %12llu", format_gdpi_app, ndpi, (u32) s->master,
		     (u32) s->app, ndpi_category_get_name (ndpi, s->category), s->flows, s->packets,
		     s->bytes);
  vec_free (sums);
  return 0;
}

/* Not mp-safe: runs under the worker barrier, so reading the per-thread tables is safe. */
VLIB_CLI_COMMAND (gdpi_show_command, static) = {
  .path = "show gdpi",
  .short_help = "show gdpi [summary | flows [verbose] [max <n>] | clients [max <n>] | app-policy | ips-policy | qos | queues | capture | wan]",
  .function = gdpi_show_command_fn,
};

static clib_error_t *
gdpi_config (vlib_main_t *vm, unformat_input_t *input)
{
  gdpi_main_t *gm = &gdpi_main;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "max-packets %u", &gm->max_packets))
	;
      else if (unformat (input, "idle-timeout %f", &gm->idle_timeout))
	;
      else if (unformat (input, "flows-per-thread %u", &gm->flows_per_thread))
	;
      else if (unformat (input, "clients-per-thread %u", &gm->clients_per_thread))
	;
      else if (unformat (input, "memory-mb %llu", &gm->ndpi_mem_cap))
	gm->ndpi_mem_cap = gm->ndpi_mem_cap ? gm->ndpi_mem_cap << 20 : ~0ULL; /* 0: no budget */
      else if (unformat (input, "pen %u", &gm->pen))
	;
      else if (unformat (input, "no-export"))
	gm->export_disabled_by_config = 1;
      else if (unformat (input, "metadata ndpi"))
	/* ADR-0128's fallback to nDPI's names: the LGPL-core nDPI has none for TLS, QUIC, DNS and
	 * DHCP (ADR-0137), so Gencore's extractors always run. Accepted, so an old startup.conf
	 * still starts. */
	clib_warning ("gdpi: 'metadata ndpi' is ignored: nDPI 6's LGPL core has no TLS, QUIC, DNS or "
		      "DHCP dissector (ADR-0137)");
      else if (unformat (input, "metadata gencore"))
	;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  return 0;
}

VLIB_CONFIG_FUNCTION (gdpi_config, "gdpi");

static clib_error_t *
gdpi_init (vlib_main_t *vm)
{
  gdpi_main_t *gm = &gdpi_main;
  gm->vlib_main = vm;
  gm->wan_default_lbi = gm->wan_default_lbi6 = ~0;
  gm->vnet_main = vnet_get_main ();
  if (!gm->max_packets)
    gm->max_packets = GDPI_DEFAULT_MAX_PACKETS;
  if (gm->idle_timeout <= 0)
    gm->idle_timeout = GDPI_DEFAULT_IDLE_TIMEOUT;
  if (!gm->flows_per_thread)
    gm->flows_per_thread = GDPI_DEFAULT_FLOWS_PER_THREAD;
  if (!gm->clients_per_thread)
    gm->clients_per_thread = GDPI_DEFAULT_CLIENTS_PER_THREAD;
  if (!gm->pen)
    gm->pen = GDPI_LAB_PEN;
  gm->export_enabled = !gm->export_disabled_by_config;
  if (!gm->ndpi_mem_cap)
    {
      u64 phys = (u64) sysconf (_SC_PHYS_PAGES) * (u64) sysconf (_SC_PAGESIZE);
      gm->ndpi_mem_cap = clib_min (GDPI_MEM_CAP_MAX, clib_max (GDPI_MEM_CAP_MIN, phys / 8));
    }
  else if (gm->ndpi_mem_cap == ~0ULL)
    gm->ndpi_mem_cap = 0;
  ndpi_set_memory_alloction_functions (gdpi_ndpi_malloc, gdpi_ndpi_free, gdpi_ndpi_calloc, gdpi_ndpi_realloc,
				       gdpi_ndpi_aligned_malloc, gdpi_ndpi_free, gdpi_ndpi_malloc, gdpi_ndpi_free);
  gm_alloc_fn = gdpi_meta_alloc;
  gm_free_fn = clib_mem_free;
  gm->blocked_addrs = hash_create (0, sizeof (uword));
  gdpi_addr_block6_init (gm);
  gm->addr_gen = 1; /* new flows start at 0: their endpoints are checked at the first packet */
  /* gfw v2's session ids for the flow records (FW-08). Every plugin is loaded before the init
   * functions run; without gfw, gdpi keys flows by its own ids. */
  gm->fw_session_id = vlib_get_plugin_symbol ("gfw_plugin.so", "gfw_v2_buffer_session_id");
  return gdpi_api_hookup (vm);
}

VLIB_INIT_FUNCTION (gdpi_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Gencore deep packet inspection (nDPI)",
};
