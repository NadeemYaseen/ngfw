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

#define GDPI_URL_MAGIC	    "GURLCAT1"
#define GDPI_URL_HEADER	    (24 + GDPI_URL_MAX_CATS * GDPI_URL_NAME_LEN)
#define GDPI_URL_MAX_ENTRIES (20 << 20)

static_always_inline u64
gdpi_fnv1a (const char *s, u32 n)
{
  u64 h = 14695981039346656037ULL;
  for (u32 i = 0; i < n; i++)
    {
      h ^= (u8) s[i];
      h *= 1099511628211ULL;
    }
  return h;
}

static_always_inline u64
gdpi_url_find (gdpi_url_db_t *db, u64 h)
{
  u64 lo = 0, hi = db->n_entries;
  while (lo < hi)
    {
      u64 mid = (lo + hi) >> 1;
      u64 k = db->entries[mid].hash;
      if (k == h)
	return db->entries[mid].mask;
      if (k < h)
	lo = mid + 1;
      else
	hi = mid;
    }
  return 0;
}

/* Worker context: the category mask of a host name ("www.example.com:443" checks
 * www.example.com and example.com). */
u64
gdpi_url_lookup (gdpi_main_t *gm, const char *host)
{
  gdpi_url_db_t *db = gm->url_db;
  if (!db || !host)
    return 0;
  char name[256];
  u32 n = 0;
  for (; host[n] && host[n] != ':' && n < sizeof (name) - 1; n++)
    {
      char c = host[n];
      name[n] = (c >= 'A' && c <= 'Z') ? c + 32 : c;
    }
  if (host[n] && host[n] != ':')
    return 0; /* longer than a host name */
  while (n && name[n - 1] == '.')
    n--;
  u64 m = 0;
  char *s = name, *end = name + n;
  for (;;)
    {
      char *dot = memchr (s, '.', end - s);
      if (!dot)
	break;
      m |= gdpi_url_find (db, gdpi_fnv1a (s, end - s));
      s = dot + 1;
    }
  return m;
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
      clib_memcpy (&n_cats, b + 8, 4);
      clib_memcpy (&n, b + 16, 8);
      if (memcmp (b, GDPI_URL_MAGIC, 8) || n_cats > GDPI_URL_MAX_CATS || n > GDPI_URL_MAX_ENTRIES ||
	  (u64) st.st_size != GDPI_URL_HEADER + n * sizeof (gdpi_url_entry_t))
	{
	  *err = clib_error_return (0, "%s: bad URL category database header or size", path);
	  gdpi_url_db_free (db);
	  return -1;
	}
      db->n_cats = n_cats;
      db->n_entries = n;
      db->entries = (gdpi_url_entry_t *) (b + GDPI_URL_HEADER);
      for (u32 i = 0; i < n_cats; i++)
	{
	  clib_memcpy (db->names[i], b + 24 + i * GDPI_URL_NAME_LEN, GDPI_URL_NAME_LEN);
	  db->names[i][GDPI_URL_NAME_LEN - 1] = 0;
	}
      for (u64 i = 1; i < n; i++)
	if (db->entries[i].hash <= db->entries[i - 1].hash)
	  {
	    *err = clib_error_return (0, "%s: entries not sorted", path);
	    gdpi_url_db_free (db);
	    return -1;
	  }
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
