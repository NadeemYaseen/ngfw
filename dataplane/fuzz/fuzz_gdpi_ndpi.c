/*
 * libFuzzer target (SEC-03): packets of one flow through gdpi's admission and the nDPI build
 * gdpi links (the pinned version, initialised as gdpi does), then the flow's host name into the
 * URL category lookup, as gdpi_finish does. nDPI parses untrusted traffic inside VPP: a crash
 * there is a data-plane crash.
 *
 * Input: packets, each a 2-byte big-endian length and an IPv4 or IPv6 packet (ADR-0098). As in
 * gdpi, a flow is its 5-tuple in either direction: packets of another flow (or family) are not
 * given to this one.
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
  uint8_t key[38]; /* the first packet's addresses, ports and protocol */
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
      uint8_t proto;
      int is6 = n > 0 && (pkt[0] >> 4) == 6;
      int32_t l4 = 0;
      int ok = is6 ? gdpi_ip6_admit (pkt, (int32_t) n, &proto, &sport, &dport, &l4) :
		     gdpi_ip4_admit (pkt, (int32_t) n, &sport, &dport, &l4);
      if (ok)
	(void) gdpi_tcp_flags (pkt, (int32_t) n, l4); /* reads inside the packet only */
      if (ok)
	{
	  /* Key: family, source, destination (4 or 16 bytes each), ports, protocol. */
	  int al = is6 ? 16 : 4;
	  const uint8_t *sa = pkt + (is6 ? 8 : 12), *da = sa + al;
	  if (!is6)
	    proto = pkt[9];
	  uint8_t k[38] = { 0 }, r[38] = { 0 }; /* family, 2 x 16, 2 x 2, 1 */
	  k[0] = r[0] = (uint8_t) is6;
	  memcpy (k + 1, sa, al);
	  memcpy (k + 1 + al, da, al);
	  memcpy (k + 1 + 2 * al, &sport, 2);
	  memcpy (k + 3 + 2 * al, &dport, 2);
	  k[5 + 2 * al] = proto;
	  memcpy (r + 1, da, al); /* the reverse direction */
	  memcpy (r + 1 + al, sa, al);
	  memcpy (r + 1 + 2 * al, &dport, 2);
	  memcpy (r + 3 + 2 * al, &sport, 2);
	  r[5 + 2 * al] = proto;
	  if (!have_key)
	    {
	      memcpy (key, k, sizeof (key));
	      have_key = 1;
	    }
	  else if (memcmp (key, k, sizeof (key)) && memcmp (key, r, sizeof (key)))
	    goto skip; /* another flow */
	  uint16_t len = is6 ? gdpi_ndpi_len6 (pkt, (int32_t) n) : gdpi_ndpi_len (pkt, (int32_t) n);
	  uint16_t was = is6 ? gdpi_ip6_fit (pkt, len) : 0;
	  ndpi_protocol p = ndpi_detection_process_packet (ndpi, f, pkt, len, now_ms, NULL);
	  if (is6)
	    gdpi_ip6_unfit (pkt, was);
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
