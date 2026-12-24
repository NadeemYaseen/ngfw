/*
 * libFuzzer target (SEC-03): gdpi's URL category lookup of an untrusted host name (TLS/QUIC
 * SNI, HTTP Host) against a small database. Checks the result against a slow reference.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <stdlib.h>
#include <stdio.h>

#include <gdpi/urldb.h>

static const char *domains[] = { "example.com", "bet.example", "a.b.c.example.org", "x", "com" };
static gdpi_url_entry_t entries[5];
static uint64_t n_entries;

static int
cmp (const void *a, const void *b)
{
  const gdpi_url_entry_t *x = a, *y = b;
  return x->hash < y->hash ? -1 : x->hash > y->hash;
}

static void
init (void)
{
  for (int i = 0; i < 5; i++)
    entries[i] = (gdpi_url_entry_t){ gdpi_fnv1a (domains[i], strlen (domains[i])), 1ULL << i };
  qsort (entries, 5, sizeof (entries[0]), cmp);
  n_entries = 5;
}

/* The reference: lowercase up to ':' or the end, strip trailing dots, and OR the masks of the
 * name and of every suffix after a dot that still contains a dot. */
static uint64_t
reference (const char *host)
{
  size_t n = strcspn (host, ":");
  if (n > GDPI_URL_HOST_MAX)
    return 0;
  char name[GDPI_URL_HOST_MAX + 1];
  for (size_t i = 0; i < n; i++)
    name[i] = (host[i] >= 'A' && host[i] <= 'Z') ? host[i] + 32 : host[i];
  while (n && name[n - 1] == '.')
    n--;
  name[n] = 0;
  uint64_t m = 0;
  for (char *s = name; s && strchr (s, '.'); s = strchr (s, '.') + 1)
    for (int i = 0; i < 5; i++)
      if (!strcmp (s, domains[i]))
	m |= 1ULL << i;
  return m;
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (!n_entries)
    init ();
  char *host = malloc (size + 1);
  memcpy (host, data, size);
  host[size] = 0; /* a NUL inside ends the name early, as in C strings from nDPI */
  uint64_t got = gdpi_url_lookup_entries (entries, n_entries, host);
  uint64_t want = reference (host);
  if (got != want)
    {
      fprintf (stderr, "lookup of %s: %llx, want %llx\n", host, (unsigned long long) got,
	       (unsigned long long) want);
      abort ();
    }
  free (host);
  return 0;
}
