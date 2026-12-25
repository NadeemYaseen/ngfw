/*
 * libFuzzer target (SEC-03, DPI-08): gdpi's metadata extractors (meta.c, ADR-0128) on
 * untrusted payloads. The input's first byte picks the protocol and ports, the rest is cut into
 * payloads (a 2-byte big-endian length each) fed to one flow, alternating directions as the
 * byte says. Each parser is also called once on the whole input. Checks that every string comes
 * back terminated and a JA4 has its length.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <stdlib.h>
#include <string.h>

#include <gdpi/meta.h>

static void
check (const gm_hello_t *h)
{
  if (strnlen (h->host, sizeof (h->host)) == sizeof (h->host) || strnlen (h->alpn, sizeof (h->alpn)) == sizeof (h->alpn))
    abort ();
  size_t j = strnlen (h->ja4, sizeof (h->ja4));
  /* TLS, DTLS and QUIC hellos have a JA4; a gQUIC CHLO ('q' too) and a certificate none. */
  if ((h->kind == 't' || h->kind == 'u') ? j != GM_JA4_LEN : h->kind == 'q' ? (j != GM_JA4_LEN && j != 0) : j != 0)
    abort ();
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 1)
    return 0;
  uint8_t sel = data[0];
  data++, size--;

  gm_hello_t h;
  if (gm_tls_hello (data, size, 't', &h) == GM_OK)
    check (&h);
  if (gm_tls_hello (data, size, 'q', &h) == GM_OK)
    check (&h);
  gm_dns_t d;
  if (gm_dns (data, size, &d) == 0 && (d.n_addrs > GM_DNS_ADDRS || strnlen (d.qname, sizeof (d.qname)) == sizeof (d.qname)))
    abort ();
  gm_dhcp_t c;
  if (gm_dhcp (data, size, &c) == 0 && (c.n_prl > sizeof (c.prl) || strnlen (c.hostname, sizeof (c.hostname)) == sizeof (c.hostname)))
    abort ();
  if (gm_gquic_chlo (data, size, &h) == GM_OK)
    check (&h);
  gm_quic_t *q = calloc (1, sizeof (*q));
  (void) gm_quic_initial (data, size, q);
  if (q->have > GM_BUF_MAX)
    abort ();
  free (q);

  static const uint16_t ports[8] = { 443, 443, 53, 67, 853, 8443, 5353, 4433 };
  uint8_t proto = (sel & 1) ? 17 : 6;
  uint16_t dport = ports[(sel >> 1) & 7], sport = dport == 67 ? 68 : 40000;
  gm_flow_t fl = { 0 };
  uint32_t seq[2] = { 1000, 9000 };
  for (int k = 0; size >= 2 && k < 64; k++)
    {
      size_t n = (size_t) (data[0] << 8 | data[1]);
      data += 2, size -= 2;
      if (n > size)
	n = size;
      int dir = (sel >> (4 + (k & 3))) & 1;
      /* Its own allocation, so the sanitizer sees a read past the payload. */
      uint8_t *p = malloc (n ? n : 1);
      memcpy (p, data, n);
      gm_flow_state_t st = gm_feed (&fl, dir, proto, dir ? dport : sport, dir ? sport : dport, seq[dir], p, n, &h);
      if (st == GM_FLOW_DONE)
	{
	  check (&h);
	  if (h.kind == 't' || h.kind == 'u')
	    gm_flow_cert (&fl, h.kind, 91); /* then the server's certificate (DPI-12) */
	  else
	    {
	      free (p);
	      break;
	    }
	}
      seq[dir] += (uint32_t) n - (uint32_t) (k % 5 == 4 ? n / 2 : 0); /* sometimes overlap */
      free (p);
      data += n, size -= n;
    }
  gm_flow_free (&fl);
  return 0;
}
