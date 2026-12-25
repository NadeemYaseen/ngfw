/*
 * Compares gdpi's metadata extractors (DPI-08, ADR-0128) with nDPI on captures: every flow of
 * every pcap given goes through nDPI as gdpi drives it and through gm_feed; for the flows
 * either one names, the host and JA4 are compared. Test tooling (dataplane/test/meta.sh): the
 * captures are nDPI's test pcaps, never shipped.
 *
 *   [GM_TRACE=1] meta_compare [-v] file.pcap...
 *
 * Prints one line per difference (with -v, every flow) and totals per field. Exit status 1 when
 * a JA4 or a host name differs where both have one, other than the known differences
 * (known_diff).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <ndpi/ndpi_api.h>

#include "../plugins/gdpi/meta.h"

#define MAX_FLOWS 4096
#define MAX_PACKETS 32 /* gdpi's default classification window */

typedef struct
{
  uint8_t key[37]; /* family, src, dst (16 each), sport, dport (2 each) and proto */
  struct ndpi_flow_struct *nf;
  int ndpi_done;
  int packets;
  char ndpi_host[256], ndpi_ja4[40];
  uint16_t master, app;
  gm_flow_t gm;
  gm_hello_t hello;
  int gm_done;
} flow_t;

static flow_t flows[MAX_FLOWS];
static int n_flows, verbose, trace;
static struct ndpi_detection_module_struct *nd;

/* Totals per field: same, differ, only nDPI, only Gencore. */
static unsigned same[2], differ[2], known[2], only_ndpi[2], only_gm[2];

static void
ndpi_take (flow_t *f, ndpi_protocol p)
{
  f->master = p.proto.master_protocol;
  f->app = p.proto.app_protocol;
  char *h = ndpi_get_flow_name (f->nf);
  snprintf (f->ndpi_host, sizeof (f->ndpi_host), "%s", h ? h : "");
  uint16_t m = f->master, a = f->app;
  if ((m == NDPI_PROTOCOL_TLS || m == NDPI_PROTOCOL_QUIC || a == NDPI_PROTOCOL_TLS || a == NDPI_PROTOCOL_QUIC) &&
      f->nf->protos.tls_quic.client_hello_processed)
    snprintf (f->ndpi_ja4, sizeof (f->ndpi_ja4), "%s", f->nf->protos.tls_quic.ja4_client);
  f->ndpi_done = 1;
}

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
      if ((ip[6] & 0x1f) || ip[7]) /* a non-first fragment */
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

  uint8_t k[37] = { 0 }, r[37] = { 0 };
  k[0] = r[0] = (uint8_t) is6;
  memcpy (k + 1, sa, al), memcpy (k + 17, da, al);
  memcpy (r + 1, da, al), memcpy (r + 17, sa, al);
  k[33] = r[35] = (uint8_t) (sport >> 8), k[34] = r[36] = (uint8_t) sport;
  k[35] = r[33] = (uint8_t) (dport >> 8), k[36] = r[34] = (uint8_t) dport;
  /* proto goes in with the family byte's high bits: flows of one tuple and two protocols */
  k[0] |= (uint8_t) (proto << 1), r[0] |= (uint8_t) (proto << 1);
  flow_t *f = 0;
  int client = 1;
  for (int i = n_flows - 1; i >= 0 && !f; i--)
    if (!memcmp (flows[i].key, k, 37))
      f = &flows[i];
    else if (!memcmp (flows[i].key, r, 37))
      f = &flows[i], client = 0;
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
  if (!f->ndpi_done)
    {
      ndpi_protocol p = ndpi_detection_process_packet (nd, f->nf, ip, (unsigned short) len, ts_ms, NULL);
      if (p.state == NDPI_STATE_CLASSIFIED || p.state == NDPI_STATE_MONITORING)
	ndpi_take (f, p);
      else if (f->packets >= MAX_PACKETS)
	ndpi_take (f, ndpi_detection_giveup (nd, f->nf));
    }
  if (!f->gm_done)
    {
      f->gm_done = gm_feed (&f->gm, !client, proto, sport, dport, seq, ip + pay, len - pay, &f->hello) == GM_FLOW_DONE;
      if (trace)
	printf ("  flow %d %s len %zu seq %u: state %d\n", (int) (f - flows), client ? "client" : "server", len - pay, seq,
		f->gm.state);
    }
}

/* A known difference (ADR-0128): for an SNI that is an IP address (which RFC 6066 does not
 * allow, but some devices send), nDPI writes 'i' in JA4; FoxIO's specification writes 'd'
 * whenever the SNI extension is present, as Gencore does. */
static int
ip_sni (int field, const char *ndpi, const char *gm, const char *host)
{
  if (field != 1 || strlen (ndpi) != GM_JA4_LEN || strlen (gm) != GM_JA4_LEN || ndpi[3] != 'i' || gm[3] != 'd')
    return 0;
  if (strncmp (ndpi, gm, 3) || strcmp (ndpi + 4, gm + 4))
    return 0;
  for (const char *c = host; *c; c++)
    if (!((*c >= '0' && *c <= '9') || *c == '.' || *c == ':' || (*c >= 'a' && *c <= 'f')))
      return 0;
  return host[0] != 0;
}

/* Known differences on both named flows (DPI-11 review of all of nDPI's captures):
 * - JA4 of a hello without extensions or ciphers to hash: FoxIO's specification writes
 *   "000000000000", nDPI the start of SHA-256 of nothing, "e3b0c44298fc";
 * - a DNS flow (one 5-tuple, several messages): nDPI names it from its last message and
 *   replaces the characters it does not accept, Gencore from its first message, as received.
 *   gdpi exports every DNS answer as its own record (ADR-0129); DNS classification does not
 *   use the name (nDPI's default, ADR-0137). */
static int
known_diff (int field, const char *ndpi, const char *gm, int dns)
{
  if (field == 0)
    return dns;
  if (strlen (ndpi) != GM_JA4_LEN || strlen (gm) != GM_JA4_LEN || strncmp (ndpi, gm, 11))
    return 0;
  for (int at = 11; at <= 24; at += 13) /* the cipher hash, then the extension hash */
    if (strncmp (ndpi + at, gm + at, 12) &&
	(strncmp (ndpi + at, "e3b0c44298fc", 12) || strncmp (gm + at, "000000000000", 12)))
      return 0;
  return 1;
}

static void
compare (const char *file, flow_t *f)
{
  if (!f->ndpi_done)
    ndpi_take (f, ndpi_detection_giveup (nd, f->nf));
  char proto[64];
  ndpi_master_app_protocol mp = { .master_protocol = f->master, .app_protocol = f->app };
  ndpi_protocol2name (nd, mp, proto, sizeof (proto));
  /* nDPI names some flows from other packets (an HTTP Host, a NetBIOS name, ...): compare hosts
   * only on the kinds both extract. */
  int kinds = f->gm_done || f->ndpi_ja4[0] || f->master == NDPI_PROTOCOL_DNS || f->app == NDPI_PROTOCOL_DNS ||
	      f->master == NDPI_PROTOCOL_TLS || f->app == NDPI_PROTOCOL_TLS || f->master == NDPI_PROTOCOL_QUIC ||
	      f->app == NDPI_PROTOCOL_QUIC || f->app == NDPI_PROTOCOL_DHCP;
  if (!kinds)
    goto out;
  const char *gh = f->gm_done ? f->hello.host : "", *gj = f->gm_done ? f->hello.ja4 : "";
  char nh[256];
  snprintf (nh, sizeof (nh), "%s", f->ndpi_host);
  for (char *c = nh; *c; c++)
    if (*c >= 'A' && *c <= 'Z')
      *c += 'a' - 'A';
  const char *a[2] = { nh, f->ndpi_ja4 }, *b[2] = { gh, gj };
  static const char *field[2] = { "host", "ja4" };
  for (int i = 0; i < 2; i++)
    {
      int diff = 0;
      if (a[i][0] && b[i][0])
	{
	  /* Host names compare case-insensitively: a DHCP name keeps its case in Gencore's. */
	  if (!(i == 0 ? strcasecmp (a[i], b[i]) : strcmp (a[i], b[i])) || ip_sni (i, a[i], b[i], gh))
	    same[i]++;
	  else if (known_diff (i, a[i], b[i], f->gm_done && f->hello.kind == 'd'))
	    known[i]++, diff = 4;
	  else
	    differ[i]++, diff = 1;
	}
      else if (a[i][0])
	only_ndpi[i]++, diff = 2;
      else if (b[i][0])
	only_gm[i]++, diff = 3;
      if (diff || verbose)
	printf ("%s %s %s flow %d (%s, %d packets, gencore %c state %d after %d): ndpi \"%s\" gencore \"%s\"\n",
		diff == 1 ? "DIFFER" : diff == 2 ? "ONLY-NDPI" : diff == 3 ? "ONLY-GENCORE" : diff == 4 ? "KNOWN" : "same", field[i],
		file, (int) (f - flows), proto, f->packets, f->gm_done ? f->hello.kind : '-', f->gm.state, f->gm.packets, a[i], b[i]);
    }
out:
  ndpi_free_flow (f->nf);
  gm_flow_free (&f->gm);
}

int
main (int argc, char **argv)
{
  nd = ndpi_init_detection_module (NULL);
  if (!nd || ndpi_finalize_initialization (nd) != 0)
    return 2;
  int first = 1;
  if (argc > 1 && !strcmp (argv[1], "-v"))
    verbose = 1, first = 2;
  trace = getenv ("GM_TRACE") != 0;
  for (int i = first; i < argc; i++)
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
	compare (argv[i], &flows[j]);
    next_file:
      pcap_close (pc);
    }
  static const char *field[2] = { "host", "ja4" };
  int rc = 0;
  for (int i = 0; i < 2; i++)
    {
      printf ("TOTAL %s: same %u, differ %u, known differences %u, only nDPI %u, only Gencore %u\n", field[i], same[i],
	      differ[i], known[i], only_ndpi[i], only_gm[i]);
      if (differ[i])
	rc = 1;
    }
  return rc;
}
