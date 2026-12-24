/*
 * libFuzzer target (SEC-03): packets of one flow through gdpi's admission and the nDPI build
 * gdpi links (the pinned version, initialised as gdpi does), then the flow's host name into the
 * URL category lookup, as gdpi_finish does. nDPI parses untrusted traffic inside VPP: a crash
 * there is a data-plane crash.
 *
 * Input: packets, each a 2-byte big-endian length and an IPv4 packet. As in gdpi, a flow is
 * its 5-tuple in either direction: packets of another flow are not given to this one.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <stdlib.h>

#include <ndpi/ndpi_api.h>

#include <gdpi/pkt.h>
#include <gdpi/urldb.h>

#define MAX_PACKETS 32 /* gdpi's default classification window */

static struct ndpi_detection_module_struct *ndpi;
static gdpi_url_entry_t entries[1];

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (!ndpi)
    {
      ndpi = ndpi_init_detection_module (NULL);
      if (!ndpi || ndpi_finalize_initialization (ndpi) != 0)
	abort ();
      entries[0] = (gdpi_url_entry_t){ gdpi_fnv1a ("example.com", 11), 1 };
    }
  struct ndpi_flow_struct *f = ndpi_flow_malloc (SIZEOF_FLOW_STRUCT);
  if (!f)
    return 0;
  memset (f, 0, SIZEOF_FLOW_STRUCT);
  uint64_t now_ms = 1;
  int done = 0, have_key = 0;
  uint8_t key[13]; /* the first packet's addresses, ports and protocol */
  for (int k = 0; k < MAX_PACKETS && size >= 2 && !done; k++)
    {
      size_t n = (data[0] << 8) | data[1];
      data += 2;
      size -= 2;
      if (n > size)
	n = size;
      /* Its own allocation, so the sanitizer sees a read past the packet. */
      uint8_t *pkt = malloc (n ? n : 1);
      memcpy (pkt, data, n);
      data += n;
      size -= n;
      uint16_t sport, dport;
      if (gdpi_ip4_admit (pkt, (int32_t) n, &sport, &dport))
	{
	  uint8_t k[13], r[13];
	  memcpy (k, pkt + 12, 8); /* source, destination */
	  memcpy (k + 8, &sport, 2);
	  memcpy (k + 10, &dport, 2);
	  k[12] = pkt[9];
	  memcpy (r, pkt + 16, 4); /* the reverse direction */
	  memcpy (r + 4, pkt + 12, 4);
	  memcpy (r + 8, &dport, 2);
	  memcpy (r + 10, &sport, 2);
	  r[12] = pkt[9];
	  if (!have_key)
	    {
	      memcpy (key, k, 13);
	      have_key = 1;
	    }
	  else if (memcmp (key, k, 13) && memcmp (key, r, 13))
	    goto skip; /* another flow */
	  ndpi_protocol p =
	    ndpi_detection_process_packet (ndpi, f, pkt, gdpi_ndpi_len (pkt, (int32_t) n), now_ms, NULL);
	  done = p.state == NDPI_STATE_CLASSIFIED || p.state == NDPI_STATE_MONITORING;
	}
    skip:
      free (pkt);
      now_ms += 10;
    }
  if (!done)
    (void) ndpi_detection_giveup (ndpi, f);
  char *host = ndpi_get_flow_name (f);
  if (host && host[0])
    (void) gdpi_url_lookup_entries (entries, 1, host);
  ndpi_free_flow (f);
  return 0;
}
