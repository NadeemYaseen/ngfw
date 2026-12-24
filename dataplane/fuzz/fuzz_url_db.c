/*
 * libFuzzer target (SEC-03): gdpi's check of a URL category database image, then lookups in
 * a database that passed. The file is written by the agent, but a corrupt or truncated one must
 * be refused, never read past.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <stdlib.h>

#include <gdpi/urldb.h>

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Mapped files are page aligned: give the image an aligned copy of exactly its size. */
  uint8_t *b = aligned_alloc (64, (size + 63) & ~(size_t) 63);
  if (!b)
    return 0;
  memcpy (b, data, size);
  uint32_t n_cats;
  uint64_t n;
  if (!gdpi_url_db_check (b, size, &n_cats, &n))
    {
      char name[GDPI_URL_NAME_LEN];
      for (uint32_t i = 0; i < n_cats; i++)
	gdpi_url_db_name (b, i, name);
      const gdpi_url_entry_t *e = (const gdpi_url_entry_t *) (b + GDPI_URL_HEADER);
      volatile uint64_t m = gdpi_url_lookup_entries (e, n, "www.example.com");
      m |= gdpi_url_lookup_entries (e, n, "a.b.c.d.e.f.example.org.:443");
      (void) m;
    }
  free (b);
  return 0;
}
