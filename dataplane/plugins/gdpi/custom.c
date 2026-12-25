/*
 * Copyright (c) 2026 Gencore. All rights reserved.
 *
 * Custom application signatures (DPI-06, ADR-0120): nDPI custom protocols from a file the agent
 * writes (nDPI's protocols-file format: host:, ip:, ipv6:, tcp:, udp: rules, one application a
 * line). nDPI reads such a file only while a detection module is being initialised, so a change
 * builds new modules for every thread and swaps them in on the main thread, under the barrier.
 */

#include <gdpi/gdpi.h>

/* A finalised nDPI module with the custom protocols of path loaded ("" none). */
static clib_error_t *
gdpi_ndpi_new (const char *path, struct ndpi_detection_module_struct **out)
{
  /* nDPI's LGPL dissectors only (ADR-0137): the build has no others, and the switch keeps it so if
   * one were ever added back. */
  struct ndpi_detection_module_struct *nd = ndpi_init_detection_module (NULL, NDPI_LICENSE_FOR_PROFIT_LGPL);
  *out = 0;
  if (!nd)
    return clib_error_return (0, "nDPI: cannot create the detection module");
  if (path && path[0])
    {
      int rv = ndpi_load_protocols_file (nd, path);
      if (rv != 0)
	{
	  ndpi_exit_detection_module (nd);
	  return clib_error_return (0, "nDPI: custom protocols file %s: error %d", path, rv);
	}
    }
  if (ndpi_finalize_initialization (nd) != 0)
    {
      ndpi_exit_detection_module (nd);
      return clib_error_return (0, "nDPI: initialisation failed");
    }
  *out = nd;
  return 0;
}

/* gdpi_init_tables: a thread's module, with the custom protocols set so far. */
clib_error_t *
gdpi_custom_module (gdpi_main_t *gm, struct ndpi_detection_module_struct **out)
{
  return gdpi_ndpi_new ((char *) gm->custom_path, out);
}

/* The number of nDPI's own protocols, from a module without custom ones (once). */
static clib_error_t *
gdpi_builtin_count (gdpi_main_t *gm)
{
  if (gm->n_builtin)
    return 0;
  struct ndpi_detection_module_struct *nd;
  clib_error_t *err = gdpi_ndpi_new ("", &nd);
  if (err)
    return err;
  gm->n_builtin = ndpi_get_num_protocols (nd);
  ndpi_exit_detection_module (nd);
  return 0;
}

/* Per-application counters and their names (ADR-0104) for the protocols of module nd: the
 * vectors only grow; the custom range is zeroed because its ids may now name other protocols. */
void
gdpi_app_counters_update (gdpi_main_t *gm, struct ndpi_detection_module_struct *nd)
{
  u32 n = clib_max (1, ndpi_get_num_protocols (nd));
  if (n > gm->n_apps)
    {
      vlib_validate_combined_counter (&gm->app_traffic, n - 1);
      vlib_validate_simple_counter (&gm->app_flows, n - 1);
    }
  for (u32 a = gm->n_builtin; a < clib_max (n, gm->n_apps); a++)
    {
      vlib_zero_combined_counter (&gm->app_traffic, a);
      vlib_zero_simple_counter (&gm->app_flows, a);
    }
  for (u32 a = 0; a < clib_max (n, gm->n_apps); a++)
    {
      char *name = a < n ? ndpi_get_proto_name (nd, a) : 0;
      vlib_stats_set_string_vector (&gm->app_names, a, "%s", name ? name : "");
    }
  gm->n_apps = clib_max (n, gm->n_apps);
}

/* A classified flow's custom protocol id under the new module, by name (0 = gone). */
static u16
gdpi_custom_remap (gdpi_main_t *gm, struct ndpi_detection_module_struct *old,
		   struct ndpi_detection_module_struct *nd, u16 id)
{
  if (id < gm->n_builtin)
    return id;
  char *name = ndpi_get_proto_name (old, id);
  return name ? ndpi_get_proto_by_name (nd, name) : NDPI_PROTOCOL_UNKNOWN;
}

/*
 * Load the custom protocols of path ("" removes them); id is the agent's name for this set, read
 * back by gdpi_custom_protocols_get, and n the number of applications the file defines. Main
 * thread, under the barrier. On an error nothing changes. Flows being classified finish now
 * with nDPI's guess (their record and verdict as at the end of classification); classified
 * flows keep their application, renumbered by name; app rules and bypass applications are
 * resolved again.
 */
int
gdpi_custom_protocols_load (gdpi_main_t *gm, const char *path, u64 id, u32 n, clib_error_t **err)
{
  if ((*err = gdpi_builtin_count (gm)))
    return -1;
  if (!gm->initialized)
    {
      /* Interfaces come later: gdpi_init_tables builds the modules with the file. Check it
       * now, so that a bad file fails this call rather than the first enable. */
      struct ndpi_detection_module_struct *nd;
      if ((*err = gdpi_ndpi_new (path, &nd)))
	return -1;
      u32 got = ndpi_get_num_protocols (nd) - gm->n_builtin;
      ndpi_exit_detection_module (nd);
      if (got != n)
	{
	  *err = clib_error_return (0, "custom protocols file %s defines %u applications, not %u: a name is "
				       "already an nDPI application or appears twice", path, got, n);
	  return -1;
	}
      vec_free (gm->custom_path);
      gm->custom_path = format (0, "%s%c", path, 0);
      gm->custom_id = path[0] ? id : 0;
      gm->custom_n = path[0] ? n : 0;
      return 0;
    }

  u32 nt = vec_len (gm->per_thread);
  struct ndpi_detection_module_struct **mods = 0;
  vec_validate (mods, nt - 1);
  for (u32 i = 0; i < nt; i++)
    if ((*err = gdpi_ndpi_new (path, &mods[i])))
      goto fail;
  u32 got = ndpi_get_num_protocols (mods[0]) - gm->n_builtin;
  if (got != n)
    {
      *err = clib_error_return (0, "custom protocols file %s defines %u applications, not %u: a name is "
				   "already an nDPI application or appears twice", path, got, n);
      goto fail;
    }

  vlib_main_t *vm = vlib_get_main ();
  for (u32 i = 0; i < nt; i++)
    {
      gdpi_per_thread_t *pt = vec_elt_at_index (gm->per_thread, i);
      gdpi_flow_t *f;
      pool_foreach (f, pt->flows)
	{
	  if (!f->done)
	    gdpi_flow_settle (vm, pt, f); /* classified by the old module */
	  else
	    {
	      f->master = gdpi_custom_remap (gm, pt->ndpi, mods[i], f->master);
	      f->app = gdpi_custom_remap (gm, pt->ndpi, mods[i], f->app);
	    }
	  u32 ai = f->app ? f->app : f->master;
	  f->app_index = ai < (u32) ndpi_get_num_protocols (mods[i]) ? ai : 0;
	}
      ndpi_exit_detection_module (pt->ndpi);
      pt->ndpi = mods[i];
    }
  gdpi_export_flush (vm);
  vec_free (mods);
  gdpi_app_counters_update (gm, gm->per_thread[0].ndpi);
  gdpi_app_names_resolve (gm);
  vec_free (gm->custom_path);
  gm->custom_path = format (0, "%s%c", path, 0);
  gm->custom_id = path[0] ? id : 0;
  gm->custom_n = path[0] ? n : 0;
  return 0;

fail:
  for (u32 i = 0; i < nt; i++)
    if (mods[i])
      ndpi_exit_detection_module (mods[i]);
  vec_free (mods);
  return -1;
}
