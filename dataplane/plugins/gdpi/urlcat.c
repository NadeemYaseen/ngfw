/*
 * gdpi URL categories (ADR-0089, DPI-09). The agent builds a database of category lists (FNV-1a
 * 64 hashes of domains, sorted, each with a category mask; pkg/urlcat has the layout) and gdpi
 * maps it read-only. When a flow's classification ends, its host name (TLS/QUIC SNI, HTTP Host)
 * and each parent domain of two or more labels are looked up, and the flow carries the union of
 * their masks. App rules naming "web:<category>" match flows whose mask has the category's bit.
 *
 * Loading maps and checks the file without the barrier (the load message is thread-safe; the
 * pages are populated up front); only the swap and the rules' masks are done under it, so a load
 * does not stall the workers for the time it takes to read tens of MB.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <gdpi/gdpi.h>

/* Worker context: the category mask of a host name (urldb.h). */
u64
gdpi_url_lookup (gdpi_main_t *gm, const char *host)
{
  gdpi_url_db_t *db = gm->url_db;
  if (!db || !host)
    return 0;
  return gdpi_url_lookup_entries (db->entries, db->n_entries, host);
}

static void
gdpi_url_db_free (gdpi_url_db_t *db)
{
  if (!db)
    return;
  if (db->map)
    munmap (db->map, db->map_size);
  vec_free (db->path);
  clib_mem_free (db);
}

/* The bit of a category in db, or -1. */
static int
gdpi_url_cat_bit (gdpi_url_db_t *db, const u8 *name)
{
  if (!db)
    return -1;
  for (u32 i = 0; i < db->n_cats; i++)
    if (strlen (db->names[i]) == vec_len (name) &&
	!memcmp (db->names[i], name, vec_len (name)))
      return i;
  return -1;
}

/* Resolve a rule's web categories against the loaded database (main thread, under the barrier
 * or before the rule is published). Unknown names match nothing until a database has them. */
void
gdpi_url_rule_resolve (gdpi_main_t *gm, gdpi_app_rule_t *r)
{
  r->web_mask = 0;
  u8 **w;
  vec_foreach (w, r->webs)
    {
      int b = gdpi_url_cat_bit (gm->url_db, *w);
      if (b >= 0)
	r->web_mask |= 1ULL << b;
    }
}

/* Main thread, without the barrier: map and check the file, then swap it in under the barrier.
 * path "" unloads. */
int
gdpi_url_db_load (gdpi_main_t *gm, const char *path, u64 id, clib_error_t **err)
{
  gdpi_url_db_t *db = 0;
  if (path[0])
    {
      int fd = open (path, O_RDONLY | O_CLOEXEC);
      if (fd < 0)
	{
	  *err = clib_error_return_unix (0, "open %s", path);
	  return -1;
	}
      struct stat st;
      if (fstat (fd, &st) < 0 || st.st_size < GDPI_URL_HEADER)
	{
	  close (fd);
	  *err = clib_error_return (0, "%s: not a URL category database", path);
	  return -1;
	}
      void *map = mmap (0, st.st_size, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);
      close (fd);
      if (map == MAP_FAILED)
	{
	  *err = clib_error_return_unix (0, "mmap %s", path);
	  return -1;
	}
      db = clib_mem_alloc (sizeof (*db));
      clib_memset (db, 0, sizeof (*db));
      db->map = map;
      db->map_size = st.st_size;
      u8 *b = map;
      u32 n_cats;
      u64 n;
      const char *bad = gdpi_url_db_check (b, st.st_size, &n_cats, &n);
      if (bad)
	{
	  *err = clib_error_return (0, "%s: %s", path, bad);
	  gdpi_url_db_free (db);
	  return -1;
	}
      db->n_cats = n_cats;
      db->n_entries = n;
      db->entries = (gdpi_url_entry_t *) (b + GDPI_URL_HEADER);
      for (u32 i = 0; i < n_cats; i++)
	gdpi_url_db_name (b, i, db->names[i]);
      db->path = format (0, "%s", path);
      db->id = id;
      db->loaded_at = unix_time_now ();
    }
  vlib_main_t *vm = vlib_get_main ();
  vlib_worker_thread_barrier_sync (vm);
  gdpi_url_db_t *old = gm->url_db;
  gm->url_db = db;
  gdpi_app_rule_t *r;
  vec_foreach (r, gm->app_rules)
    if (r->in_use)
      gdpi_url_rule_resolve (gm, r);
  vlib_worker_thread_barrier_release (vm);
  gdpi_url_db_free (old);
  return 0;
}

void
gdpi_show_url_db (vlib_main_t *vm, gdpi_main_t *gm)
{
  gdpi_url_db_t *db = gm->url_db;
  if (!db)
    {
      vlib_cli_output (vm, "URL categories: no database loaded");
      return;
    }
  vlib_cli_output (vm, "URL categories: %v (id %llx), %llu domains, %u categories", db->path,
		   db->id, db->n_entries, db->n_cats);
  for (u32 i = 0; i < db->n_cats; i++)
    vlib_cli_output (vm, "  [%u] %s", i, db->names[i]);
}

static clib_error_t *
gdpi_url_db_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gdpi_main_t *gm = &gdpi_main;
  u8 *path = 0, *host = 0;
  clib_error_t *err = 0;
  if (unformat (input, "load %s", &path))
    {
      vec_add1 (path, 0);
      gdpi_url_db_load (gm, (char *) path, 0, &err);
    }
  else if (unformat (input, "unload"))
    gdpi_url_db_load (gm, "", 0, &err);
  else if (unformat (input, "lookup %s", &host))
    {
      vec_add1 (host, 0);
      u64 m = gdpi_url_lookup (gm, (char *) host);
      vlib_cli_output (vm, "%s: mask %llx", host, m);
      for (u32 i = 0; gm->url_db && i < gm->url_db->n_cats; i++)
	if (m & (1ULL << i))
	  vlib_cli_output (vm, "  %s", gm->url_db->names[i]);
    }
  else
    gdpi_show_url_db (vm, gm);
  vec_free (path);
  vec_free (host);
  return err;
}

VLIB_CLI_COMMAND (gdpi_url_db_command, static) = {
  .path = "gdpi url-db",
  .short_help = "gdpi url-db [load <path> | unload | lookup <host>]",
  .function = gdpi_url_db_command_fn,
  .is_mp_safe = 1, /* the load takes the barrier only to swap */
};
