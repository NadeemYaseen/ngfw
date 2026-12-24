/*
 * gdpi URL category database: layout, checks and lookup, free of VPP types so the fuzz targets
 * (dataplane/fuzz, SEC-03) build the same code without VPP. Layout (pkg/urlcat):
 *
 *   0   "GURLCAT1"
 *   8   u32 number of categories (<= 64), u32 reserved
 *   16  u64 number of entries
 *   24  64 names of 32 bytes (NUL padded)
 *   2072 entries: { u64 FNV-1a 64 hash of the domain, u64 category mask }, sorted by hash
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gdpi_urldb_h
#define included_gdpi_urldb_h

#include <stdint.h>
#include <string.h>

#define GDPI_URL_MAGIC	     "GURLCAT1"
#define GDPI_URL_MAX_CATS    64
#define GDPI_URL_NAME_LEN    32
#define GDPI_URL_HEADER	     (24 + GDPI_URL_MAX_CATS * GDPI_URL_NAME_LEN)
#define GDPI_URL_MAX_ENTRIES (20 << 20)
#define GDPI_URL_HOST_MAX    255 /* longer names are not host names: no category */

typedef struct
{
  uint64_t hash; /* FNV-1a 64 of the domain */
  uint64_t mask; /* its categories */
} gdpi_url_entry_t;

static inline uint64_t
gdpi_fnv1a (const char *s, uint32_t n)
{
  uint64_t h = 14695981039346656037ULL;
  for (uint32_t i = 0; i < n; i++)
    {
      h ^= (uint8_t) s[i];
      h *= 1099511628211ULL;
    }
  return h;
}

/* Checks a database image of size bytes; on success sets the counts and returns 0, else a
 * reason. The entries start at b + GDPI_URL_HEADER and must be 8-byte aligned there (mapped
 * files are page aligned). */
static inline const char *
gdpi_url_db_check (const uint8_t *b, uint64_t size, uint32_t *n_cats, uint64_t *n_entries)
{
  if (size < GDPI_URL_HEADER || memcmp (b, GDPI_URL_MAGIC, 8))
    return "not a URL category database";
  uint32_t nc;
  uint64_t n;
  memcpy (&nc, b + 8, 4);
  memcpy (&n, b + 16, 8);
  if (nc > GDPI_URL_MAX_CATS || n > GDPI_URL_MAX_ENTRIES ||
      size != GDPI_URL_HEADER + n * sizeof (gdpi_url_entry_t))
    return "bad URL category database header or size";
  const gdpi_url_entry_t *e = (const gdpi_url_entry_t *) (b + GDPI_URL_HEADER);
  for (uint64_t i = 1; i < n; i++)
    if (e[i].hash <= e[i - 1].hash)
      return "entries not sorted";
  *n_cats = nc;
  *n_entries = n;
  return 0;
}

/* Category i's name, NUL terminated into out. */
static inline void
gdpi_url_db_name (const uint8_t *b, uint32_t i, char out[GDPI_URL_NAME_LEN])
{
  memcpy (out, b + 24 + i * GDPI_URL_NAME_LEN, GDPI_URL_NAME_LEN);
  out[GDPI_URL_NAME_LEN - 1] = 0;
}

static inline uint64_t
gdpi_url_find (const gdpi_url_entry_t *e, uint64_t n, uint64_t h)
{
  uint64_t lo = 0, hi = n;
  while (lo < hi)
    {
      uint64_t mid = (lo + hi) >> 1;
      uint64_t k = e[mid].hash;
      if (k == h)
	return e[mid].mask;
      if (k < h)
	lo = mid + 1;
      else
	hi = mid;
    }
  return 0;
}

/* The category mask of a host name: the name (lowercased, without a port and trailing dots)
 * and each parent domain of two or more labels ("www.example.com:443" checks www.example.com
 * and example.com). host is NUL terminated; untrusted (TLS/QUIC SNI, HTTP Host). */
static inline uint64_t
gdpi_url_lookup_entries (const gdpi_url_entry_t *e, uint64_t n_entries, const char *host)
{
  char name[GDPI_URL_HOST_MAX + 1];
  uint32_t n = 0;
  for (; host[n] && host[n] != ':' && n < GDPI_URL_HOST_MAX; n++)
    {
      char c = host[n];
      name[n] = (c >= 'A' && c <= 'Z') ? c + 32 : c;
    }
  if (host[n] && host[n] != ':')
    return 0; /* longer than a host name */
  while (n && name[n - 1] == '.')
    n--;
  uint64_t m = 0;
  char *s = name, *end = name + n;
  for (;;)
    {
      char *dot = memchr (s, '.', end - s);
      if (!dot)
	break;
      m |= gdpi_url_find (e, n_entries, gdpi_fnv1a (s, end - s));
      s = dot + 1;
    }
  return m;
}

#endif /* included_gdpi_urldb_h */
