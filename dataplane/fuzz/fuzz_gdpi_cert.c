/*
 * libFuzzer target (SEC-03, DPI-12): gdpi's reader of the server's first flight and its X.509
 * certificate (meta.c gm_tls_server), the DTLS client hello, and the per-flow collection of a
 * certificate over TCP and DTLS (gm_flow_cert, DTLS reassembly), on untrusted payloads. The
 * input's first byte picks TCP or UDP; the rest is the server's payloads, each after a 2-byte
 * big-endian length. Checks that every string and the name list come back terminated.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <stdlib.h>
#include <string.h>

#include <gdpi/meta.h>

static void
check (const gm_hello_t *h)
{
  if (strnlen (h->host, sizeof (h->host)) == sizeof (h->host) ||
      strnlen (h->subject, sizeof (h->subject)) == sizeof (h->subject))
    abort ();
  size_t pos = 0;
  while (pos < sizeof (h->names) && h->names[pos])
    pos += strnlen (h->names + pos, sizeof (h->names) - pos) + 1;
  if (pos >= sizeof (h->names))
    abort (); /* the list has no empty name to end it */
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 1)
    return 0;
  uint8_t sel = data[0];
  data++, size--;

  gm_hello_t h;
  if (gm_tls_server (data, size, 't', &h) == GM_OK)
    check (&h);
  if (gm_tls_server (data, size, 'h', &h) == GM_OK)
    check (&h);
  if (gm_tls_hello (data, size, 'u', &h) == GM_OK && (h.kind != 'u' || strnlen (h.ja4, sizeof (h.ja4)) != GM_JA4_LEN))
    abort ();

  /* A flow waiting for the certificate after a hello (even selector), or first seen at the
   * server's flight (odd). */
  uint8_t proto = (sel & 2) ? 17 : 6;
  gm_flow_t fl = { 0 };
  if (!(sel & 1))
    {
      fl.dir = 0;
      gm_flow_cert (&fl, proto == 17 ? 'u' : 't', 91);
    }
  uint32_t seq = 5000;
  for (int k = 0; size >= 2 && k < 64; k++)
    {
      size_t n = (size_t) (data[0] << 8 | data[1]);
      data += 2, size -= 2;
      if (n > size)
	n = size;
      uint8_t *p = malloc (n ? n : 1); /* its own allocation: the sanitizer sees a read past it */
      memcpy (p, data, n);
      gm_flow_state_t st = gm_feed (&fl, 1, proto, 443, 50000, seq, p, n, &h);
      free (p);
      if (st == GM_FLOW_DONE)
	{
	  if (h.kind == 'c')
	    check (&h);
	  break;
	}
      if (st == GM_FLOW_NONE)
	break;
      seq += (uint32_t) n - (uint32_t) (k % 7 == 6 ? n / 3 : 0); /* sometimes overlap */
      data += n, size -= n;
    }
  gm_flow_free (&fl);
  return 0;
}
