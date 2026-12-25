/*
 * Application classification of every flow of the captures given, as gdpi drives nDPI
 * (DPI-11, ADR-0137). Test tooling (dataplane/test/meta.sh), built twice:
 *   - against nDPI 5.0 (the reference, NDPI_REF_TAG): nDPI alone, as gdpi did before DPI-11;
 *   - with -DGDPI_APPID against the LGPL-core nDPI 6 that gdpi links: Gencore's extractors
 *     before nDPI on each packet, and gdpi_appid_from_meta when they name the flow.
 * One line per flow: file, flow number, protocol ("master.app" names), category. Flows are
 * numbered in the same order by both builds.
 *
 *   appid_dump file.pcap...
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ndpi/ndpi_api.h>

#ifdef GDPI_APPID
#include "../plugins/gdpi/appid.h"
#endif

#define MAX_FLOWS 4096
#define MAX_PACKETS 32 /* gdpi's default classification window */

typedef struct
{
  uint8_t key[37];
  struct ndpi_flow_struct *nf;
  int done, packets;
  ndpi_protocol p;
#ifdef GDPI_APPID
  gm_flow_t gm;
#endif
} flow_t;

static flow_t flows[MAX_FLOWS];
static int n_flows;
static struct ndpi_detection_module_struct *nd;

static void
packet (const uint8_t *ip, size_t len, uint64_t ts_ms)
{
  if (len < 20)
    return;
  int is6 = (ip[0] >> 4) == 6;
  size_t l4;
  uint8_t proto;
  const uint8_t *sa, *da;
  int al = is6 ? 16 : 4;
  if (is6)
    {
      if (len < 40)
	return;
      proto = ip[6];
      l4 = 40;
      sa = ip + 8;
      da = ip + 24;
      size_t pl = (size_t) (ip[4] << 8 | ip[5]) + 40;
      if (pl < len)
	len = pl;
    }
  else
    {
      if ((ip[0] >> 4) != 4)
	return;
      l4 = (size_t) (ip[0] & 0xf) * 4;
      proto = ip[9];
      sa = ip + 12;
      da = ip + 16;
      size_t tl = (size_t) (ip[2] << 8 | ip[3]);
      if (tl < len)
	len = tl;
      if ((ip[6] & 0x1f) || ip[7])
	return;
    }
  if ((proto != 6 && proto != 17) || l4 + 8 > len)
    return;
  uint16_t sport = (uint16_t) (ip[l4] << 8 | ip[l4 + 1]), dport = (uint16_t) (ip[l4 + 2] << 8 | ip[l4 + 3]);
  size_t pay = l4 + 8;
  uint32_t seq = 0;
  if (proto == 6)
    {
      if (l4 + 20 > len)
	return;
      seq = (uint32_t) ip[l4 + 4] << 24 | (uint32_t) ip[l4 + 5] << 16 | (uint32_t) ip[l4 + 6] << 8 | ip[l4 + 7];
      pay = l4 + (size_t) (ip[l4 + 12] >> 4) * 4;
      if (pay > len)
	return;
    }
  (void) seq;
  (void) pay;

  uint8_t k[37] = { 0 }, r[37] = { 0 };
  k[0] = r[0] = (uint8_t) is6;
  memcpy (k + 1, sa, al), memcpy (k + 17, da, al);
  memcpy (r + 1, da, al), memcpy (r + 17, sa, al);
  k[33] = r[35] = (uint8_t) (sport >> 8), k[34] = r[36] = (uint8_t) sport;
  k[35] = r[33] = (uint8_t) (dport >> 8), k[36] = r[34] = (uint8_t) dport;
  k[0] |= (uint8_t) (proto << 1), r[0] |= (uint8_t) (proto << 1);
  flow_t *f = 0;
  int client = 1;
  for (int i = n_flows - 1; i >= 0 && !f; i--)
    if (!memcmp (flows[i].key, k, 37))
      f = &flows[i];
    else if (!memcmp (flows[i].key, r, 37))
      f = &flows[i], client = 0;
  (void) client;
  if (!f)
    {
      if (n_flows == MAX_FLOWS)
	return;
      f = &flows[n_flows++];
      memset (f, 0, sizeof (*f));
      memcpy (f->key, k, 37);
      f->nf = ndpi_flow_malloc (SIZEOF_FLOW_STRUCT);
      memset (f->nf, 0, SIZEOF_FLOW_STRUCT);
    }
  f->packets++;
  if (f->done)
    return;
#ifdef GDPI_APPID
  /* As gdpi's node: the extractors first, then nDPI; an extractor result ends classification. */
  gm_hello_t h;
  if (f->gm.state < GM_FLOW_DONE &&
      gm_feed (&f->gm, !client, proto, sport, dport, seq, ip + pay, len - pay, &h) == GM_FLOW_DONE &&
      gdpi_appid_from_meta (nd, f->nf, &h, &f->p))
    {
      f->done = 1;
      return;
    }
#endif
  ndpi_protocol p = ndpi_detection_process_packet (nd, f->nf, ip, (unsigned short) len, ts_ms, NULL);
  if (p.state == NDPI_STATE_CLASSIFIED || p.state == NDPI_STATE_MONITORING)
    f->p = p, f->done = 1;
  else if (f->packets >= MAX_PACKETS)
    f->p = ndpi_detection_giveup (nd, f->nf), f->done = 1;
}

static void
dump (const char *file, flow_t *f)
{
  if (!f->done)
    f->p = ndpi_detection_giveup (nd, f->nf);
  char name[64];
  ndpi_protocol2name (nd, f->p.proto, name, sizeof (name));
  printf ("%s\t%d\t%s\t%s\n", file, (int) (f - flows), name, ndpi_category_get_name (nd, f->p.category));
  ndpi_free_flow (f->nf);
#ifdef GDPI_APPID
  gm_flow_free (&f->gm);
#endif
}

int
main (int argc, char **argv)
{
#ifdef GDPI_APPID
  nd = ndpi_init_detection_module (NULL, NDPI_LICENSE_FOR_PROFIT_LGPL);
#else
  nd = ndpi_init_detection_module (NULL);
#endif
  if (!nd || ndpi_finalize_initialization (nd) != 0)
    return 2;
  for (int i = 1; i < argc; i++)
    {
      char err[PCAP_ERRBUF_SIZE];
      pcap_t *pc = pcap_open_offline (argv[i], err);
      if (!pc)
	{
	  fprintf (stderr, "%s: %s\n", argv[i], err);
	  continue;
	}
      int dlt = pcap_datalink (pc);
      struct pcap_pkthdr *h;
      const u_char *d;
      n_flows = 0;
      while (pcap_next_ex (pc, &h, &d) == 1)
	{
	  size_t off, n = h->caplen;
	  uint16_t et = 0;
	  switch (dlt)
	    {
	    case DLT_EN10MB:
	      if (n < 14)
		continue;
	      off = 14;
	      et = (uint16_t) (d[12] << 8 | d[13]);
	      while ((et == 0x8100 || et == 0x88a8) && off + 4 <= n)
		et = (uint16_t) (d[off + 2] << 8 | d[off + 3]), off += 4;
	      if (et != 0x0800 && et != 0x86dd)
		continue;
	      break;
	    case DLT_LINUX_SLL:
	      off = 16;
	      break;
	    case DLT_RAW:
#ifdef DLT_IPV4
	    case DLT_IPV4:
	    case DLT_IPV6:
#endif
	      off = 0;
	      break;
	    case DLT_NULL:
	      off = 4;
	      break;
	    default:
	      goto next_file;
	    }
	  if (off < n)
	    packet (d + off, n - off, (uint64_t) h->ts.tv_sec * 1000 + (uint64_t) h->ts.tv_usec / 1000);
	}
      for (int j = 0; j < n_flows; j++)
	dump (argv[i], &flows[j]);
    next_file:
      pcap_close (pc);
    }
  return 0;
}
