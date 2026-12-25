/*
 * Unit tests of gdpi's metadata extractors (DPI-08, ADR-0128). Includes meta.c to reach its
 * static functions. Built and run by dataplane/test/meta.sh.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include "../plugins/gdpi/meta.c"

#include <assert.h>

static int failures;
#define CHECK(c)                                                                                  \
  do                                                                                              \
    {                                                                                             \
      if (!(c))                                                                                   \
	{                                                                                         \
	  fprintf (stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c);                \
	  failures++;                                                                             \
	}                                                                                         \
    }                                                                                             \
  while (0)
#define CHECK_STR(a, b)                                                                           \
  do                                                                                              \
    {                                                                                             \
      if (strcmp ((a), (b)))                                                                      \
	{                                                                                         \
	  fprintf (stderr, "%s:%d: \"%s\" != \"%s\"\n", __FILE__, __LINE__, (a), (b));            \
	  failures++;                                                                             \
	}                                                                                         \
    }                                                                                             \
  while (0)

static void
hex (const char *h, uint8_t *out, size_t n)
{
  for (size_t i = 0; i < n; i++)
    sscanf (h + 2 * i, "%2hhx", &out[i]);
}

/* --- builder -------------------------------------------------------------------------------- */

typedef struct
{
  uint8_t b[8192];
  size_t n;
} buf_t;

static void
put8 (buf_t *b, uint32_t v)
{
  b->b[b->n++] = (uint8_t) v;
}
static void
put16 (buf_t *b, uint32_t v)
{
  put8 (b, v >> 8), put8 (b, v);
}
static void
put (buf_t *b, const void *p, size_t n)
{
  memcpy (b->b + b->n, p, n), b->n += n;
}
static void
patch16 (buf_t *b, size_t at, size_t v)
{
  b->b[at] = (uint8_t) (v >> 8), b->b[at + 1] = (uint8_t) v;
}
static void
patch24 (buf_t *b, size_t at, size_t v)
{
  b->b[at] = (uint8_t) (v >> 16), b->b[at + 1] = (uint8_t) (v >> 8), b->b[at + 2] = (uint8_t) v;
}

/* A ClientHello handshake message (type 1 and its length first). pad adds a padding extension
 * of that many bytes, to make hellos that span segments. */
static void
hello (buf_t *b, const char *sni, const char *alpn, int grease, int tls13, size_t pad)
{
  b->n = 0;
  put8 (b, 1);
  size_t hl = b->n;
  put8 (b, 0), put16 (b, 0);
  put16 (b, 0x0303);
  for (int i = 0; i < 32; i++)
    put8 (b, i);
  put8 (b, 32);
  for (int i = 0; i < 32; i++)
    put8 (b, 0xa0 + i);
  /* ciphers: GREASE, 1301, 1302, 1303, c02b, c02f */
  uint16_t cs[] = { 0x0a0a, 0x1302, 0x1301, 0xc02f, 0x1303, 0xc02b };
  put16 (b, (grease ? 6 : 5) * 2);
  for (int i = grease ? 0 : 1; i < 6; i++)
    put16 (b, cs[i]);
  put8 (b, 1), put8 (b, 0);
  size_t el = b->n;
  put16 (b, 0);
  if (grease)
    put16 (b, 0x1a1a), put16 (b, 0);
  if (sni)
    {
      size_t n = strlen (sni);
      put16 (b, 0x0000), put16 (b, n + 5), put16 (b, n + 3), put8 (b, 0), put16 (b, n), put (b, sni, n);
    }
  put16 (b, 0x000b), put16 (b, 2), put8 (b, 1), put8 (b, 0); /* ec_point_formats */
  put16 (b, 0x000a), put16 (b, 4), put16 (b, 2), put16 (b, 0x001d); /* supported_groups */
  if (alpn)
    {
      size_t n = strlen (alpn);
      put16 (b, 0x0010), put16 (b, n + 3 + 9), put16 (b, n + 1 + 9), put8 (b, n), put (b, alpn, n);
      put8 (b, 8), put (b, "http/1.1", 8);
    }
  put16 (b, 0x000d), put16 (b, 8), put16 (b, 6), put16 (b, 0x0403), put16 (b, 0x0804), put16 (b, 0x0401);
  if (tls13)
    put16 (b, 0x002b), put16 (b, 5), put8 (b, 4), put16 (b, 0x3a3a), put16 (b, 0x0304);
  if (pad)
    {
      put16 (b, 0x0015), put16 (b, pad);
      for (size_t i = 0; i < pad; i++)
	put8 (b, 0);
    }
  patch16 (b, el, b->n - el - 2);
  patch24 (b, hl, b->n - 4);
}

/* The same hello in one TLS record. */
static void
record (buf_t *out, const buf_t *hs)
{
  out->n = 0;
  put8 (out, 0x16), put16 (out, 0x0301), put16 (out, hs->n), put (out, hs->b, hs->n);
}

/* The expected JA4, computed here the long way from the values hello() writes. */
static void
expect_ja4 (char *out, int sni, int alpn, int tls13, int pad)
{
  uint8_t d[32];
  char b[13], c[13], t[256];
  const char *ciphers = "1301,1302,1303,c02b,c02f";
  SHA256 ((const uint8_t *) ciphers, strlen (ciphers), d);
  for (int i = 0; i < 6; i++)
    sprintf (b + 2 * i, "%02x", d[i]);
  snprintf (t, sizeof (t), "000a,000b,000d%s%s_0403,0804,0401", pad ? ",0015" : "", tls13 ? ",002b" : "");
  SHA256 ((const uint8_t *) t, strlen (t), d);
  for (int i = 0; i < 6; i++)
    sprintf (c + 2 * i, "%02x", d[i]);
  int n_ext = 3 + !!sni + !!alpn + !!tls13 + !!pad;
  sprintf (out, "t%s%c05%02d%s_%s_%s", tls13 ? "13" : "12", sni ? 'd' : 'i', n_ext, alpn ? "h2" : "00", b, c);
}

static void
test_tls (void)
{
  buf_t hs, rec;
  gm_hello_t h;
  char want[64];

  hello (&hs, "WWW.Example.COM.", "h2", 1, 1, 0);
  record (&rec, &hs);
  CHECK (gm_tls_hello (rec.b, rec.n, 't', &h) == GM_OK);
  CHECK_STR (h.host, "www.example.com");
  CHECK_STR (h.alpn, "h2");
  CHECK (h.version == 0x0304);
  expect_ja4 (want, 1, 1, 1, 0);
  CHECK_STR (h.ja4, want); /* GREASE left out of ciphers, extensions and versions */

  /* Without GREASE the JA4 is the same. */
  gm_hello_t h2;
  hello (&hs, "www.example.com", "h2", 0, 1, 0);
  record (&rec, &hs);
  CHECK (gm_tls_hello (rec.b, rec.n, 't', &h2) == GM_OK);
  CHECK_STR (h2.ja4, h.ja4);

  /* No SNI, no ALPN, TLS 1.2. */
  hello (&hs, 0, 0, 0, 0, 0);
  record (&rec, &hs);
  CHECK (gm_tls_hello (rec.b, rec.n, 't', &h) == GM_OK);
  CHECK_STR (h.host, "");
  expect_ja4 (want, 0, 0, 0, 0);
  CHECK_STR (h.ja4, want);

  /* Cut anywhere: MORE, never a read past the end. */
  hello (&hs, "a.example", "h2", 1, 1, 0);
  record (&rec, &hs);
  for (size_t n = 1; n < rec.n; n++)
    CHECK (gm_tls_hello (rec.b, n, 't', &h) == GM_MORE);

  /* The hello split over two records. */
  buf_t two = { .n = 0 };
  size_t half = hs.n / 2;
  put8 (&two, 0x16), put16 (&two, 0x0303), put16 (&two, half), put (&two, hs.b, half);
  put8 (&two, 0x16), put16 (&two, 0x0303), put16 (&two, hs.n - half), put (&two, hs.b + half, hs.n - half);
  CHECK (gm_tls_hello (two.b, two.n, 't', &h) == GM_OK);
  CHECK_STR (h.host, "a.example");

  /* Not TLS. */
  CHECK (gm_tls_hello ((const uint8_t *) "GET / HTTP/1.1\r\n", 16, 't', &h) == GM_NOT);
  /* A server hello. */
  rec.b[5] = 2;
  CHECK (gm_tls_hello (rec.b, rec.n, 't', &h) == GM_NOT);

  /* ALPN that is not alphanumeric: hex of its first and last byte. */
  hello (&hs, "x.example", "\xab\x01", 0, 1, 0);
  record (&rec, &hs);
  CHECK (gm_tls_hello (rec.b, rec.n, 't', &h) == GM_OK);
  CHECK (memcmp (h.ja4 + 8, "a1", 2) == 0);
}

static void
test_tcp_flow (void)
{
  buf_t hs, rec;
  gm_hello_t h;
  hello (&hs, "split.example", "h2", 1, 1, 1500); /* two segments, like a post-quantum hello */
  record (&rec, &hs);
  size_t mss = 1448;

  gm_flow_t fl = { 0 };
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 1000, 0, 0, &h) == GM_FLOW_NEW); /* SYN */
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 1001, rec.b, mss, &h) == GM_FLOW_TLS);
  CHECK (fl.buf);
  CHECK (gm_feed (&fl, 1, 6, 443, 50000, 7, (const uint8_t *) "x", 1, &h) == GM_FLOW_TLS); /* server */
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 1001, rec.b, mss, &h) == GM_FLOW_TLS);	  /* retransmit */
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 1001 + 100, rec.b + 100, rec.n - 100, &h) == GM_FLOW_DONE); /* overlap */
  CHECK_STR (h.host, "split.example");
  CHECK (!fl.buf);
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 9999, rec.b, 10, &h) == GM_FLOW_DONE);

  /* A gap: given up. */
  gm_flow_t g = { 0 };
  CHECK (gm_feed (&g, 0, 6, 50000, 443, 1, rec.b, mss, &h) == GM_FLOW_TLS);
  CHECK (gm_feed (&g, 0, 6, 50000, 443, 1 + mss + 10, rec.b + mss, 10, &h) == GM_FLOW_NONE);
  CHECK (!g.buf);

  /* Plain HTTP: tried for GM_FLOW_PACKETS packets, then given up. */
  gm_flow_t p = { 0 };
  for (int i = 0; i < GM_FLOW_PACKETS; i++)
    CHECK (gm_feed (&p, i & 1, 6, 50000, 80, 1, (const uint8_t *) "GET /", 5, &h) == GM_FLOW_NEW);
  CHECK (gm_feed (&p, 0, 6, 50000, 80, 1, (const uint8_t *) "GET /", 5, &h) == GM_FLOW_NONE);

  /* A flow first seen after its SYN: the hello comes from the side taken as the responder. */
  gm_flow_t r = { 0 };
  CHECK (gm_feed (&r, 1, 6, 50000, 443, 5, rec.b, mss, &h) == GM_FLOW_TLS);
  CHECK (gm_feed (&r, 0, 6, 443, 50000, 9, (const uint8_t *) "\x16\x03\x03\x00\x10\x02", 6, &h) == GM_FLOW_TLS);
  CHECK (gm_feed (&r, 1, 6, 50000, 443, 5 + (uint32_t) mss, rec.b + mss, rec.n - mss, &h) == GM_FLOW_DONE);
  CHECK_STR (h.host, "split.example");

  /* Sequence numbers that wrap. */
  gm_flow_t w = { 0 };
  uint32_t s = 0xffffff00u;
  CHECK (gm_feed (&w, 0, 6, 50000, 443, s, rec.b, mss, &h) == GM_FLOW_TLS);
  CHECK (gm_feed (&w, 0, 6, 50000, 443, s + (uint32_t) mss, rec.b + mss, rec.n - mss, &h) == GM_FLOW_DONE);
}

/* --- QUIC ----------------------------------------------------------------------------------- */

static void
test_quic_keys (void)
{
  /* RFC 9001 Appendix A.1 and RFC 9369 Appendix A.1. */
  uint8_t dcid[8], key[16], iv[12], hp[16], want[16];
  hex ("8394c8f03e515708", dcid, 8);
  CHECK (initial_keys (QUIC_V1, dcid, 8, key, iv, hp) == 0);
  hex ("1f369613dd76d5467730efcbe3b1a22d", want, 16);
  CHECK (memcmp (key, want, 16) == 0);
  hex ("fa044b2f42a3fd3b46fb255c", want, 12);
  CHECK (memcmp (iv, want, 12) == 0);
  hex ("9f50449e04a0e810283a1e9933adedd2", want, 16);
  CHECK (memcmp (hp, want, 16) == 0);
  CHECK (initial_keys (QUIC_V2, dcid, 8, key, iv, hp) == 0);
  hex ("8b1a0bc121284290a29e0971b5cd045d", want, 16);
  CHECK (memcmp (key, want, 16) == 0);
  hex ("91f73e2351d8fa91660e909f", want, 12);
  CHECK (memcmp (iv, want, 12) == 0);
  hex ("45b95e15235d6f45a6b19cbcb0294ba9", want, 16);
  CHECK (memcmp (hp, want, 16) == 0);
}

/* Build a protected client Initial carrying the CRYPTO frames given (offset, bytes), padded to
 * 1200 bytes, the way a client does (RFC 9001 §5). */
static size_t
initial (uint8_t *out, uint32_t version, uint32_t pn, const uint8_t *crypto, const uint64_t *offs,
	 const size_t *lens, int n_frames)
{
  uint8_t dcid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 }, key[16], iv[12], hp[16];
  assert (initial_keys (version, dcid, 8, key, iv, hp) == 0);
  buf_t f = { .n = 0 };
  for (int i = 0; i < n_frames; i++)
    {
      put8 (&f, 0x06);
      put8 (&f, 0x80 | (uint8_t) (offs[i] >> 24)), put8 (&f, offs[i] >> 16), put16 (&f, offs[i]); /* 4-byte varint */
      put8 (&f, 0x40 | (uint8_t) (lens[i] >> 8)), put8 (&f, lens[i]);			     /* 2-byte varint */
      put (&f, crypto + offs[i], lens[i]);
    }
  size_t hdr_len = 1 + 4 + 1 + 8 + 1 + 1 + 2 + 4; /* pn of 4 bytes */
  while (hdr_len + f.n + 16 < 1200)
    put8 (&f, 0);
  size_t plen = 4 + f.n + 16;
  size_t k = 0;
  out[k++] = (uint8_t) (0xc0 | (version == QUIC_V2 ? 0x10 : 0x00) | 0x03);
  out[k++] = (uint8_t) (version >> 24), out[k++] = (uint8_t) (version >> 16), out[k++] = (uint8_t) (version >> 8),
  out[k++] = (uint8_t) version;
  out[k++] = 8, memcpy (out + k, dcid, 8), k += 8;
  out[k++] = 0; /* scid */
  out[k++] = 0; /* token */
  out[k++] = (uint8_t) (0x40 | plen >> 8), out[k++] = (uint8_t) plen;
  size_t pn_off = k;
  out[k++] = (uint8_t) (pn >> 24), out[k++] = (uint8_t) (pn >> 16), out[k++] = (uint8_t) (pn >> 8), out[k++] = (uint8_t) pn;
  uint8_t nonce[12];
  memcpy (nonce, iv, 12);
  for (int i = 0; i < 4; i++)
    nonce[8 + i] ^= out[pn_off + i];
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new ();
  int n = 0;
  EVP_EncryptInit_ex (c, EVP_aes_128_gcm (), NULL, key, nonce);
  EVP_EncryptUpdate (c, NULL, &n, out, (int) k);
  EVP_EncryptUpdate (c, out + k, &n, f.b, (int) f.n);
  EVP_EncryptFinal_ex (c, out + k + n, &n);
  EVP_CIPHER_CTX_ctrl (c, EVP_CTRL_GCM_GET_TAG, 16, out + k + f.n);
  EVP_CIPHER_CTX_free (c);
  size_t total = k + f.n + 16;
  uint8_t mask[16];
  aes_ecb (hp, out + pn_off + 4, mask);
  out[0] ^= mask[0] & 0x0f;
  for (int i = 0; i < 4; i++)
    out[pn_off + i] ^= mask[1 + i];
  return total;
}

static void
test_quic (void)
{
  buf_t hs;
  gm_hello_t h;
  uint8_t pkt[2048];
  hello (&hs, "quic.example", "h3", 1, 1, 0);

  /* One Initial, its CRYPTO data in two frames out of order (as Chrome sends them). */
  for (int v = 0; v < 2; v++)
    {
      uint32_t ver = v ? QUIC_V2 : QUIC_V1;
      uint64_t offs[2] = { 40, 0 };
      size_t lens[2] = { hs.n - 40, 40 };
      size_t n = initial (pkt, ver, 0, hs.b, offs, lens, 2);
      CHECK (n >= 1200);
      gm_flow_t fl = { 0 };
      CHECK (gm_feed (&fl, 0, 17, 50000, 443, 0, pkt, n, &h) == GM_FLOW_DONE);
      CHECK (h.kind == 'q');
      CHECK_STR (h.host, "quic.example");
      CHECK_STR (h.alpn, "h3");
      CHECK (h.ja4[0] == 'q');
      /* The same hello over TCP has the same JA4 but for the transport. */
      buf_t rec;
      gm_hello_t t;
      record (&rec, &hs);
      gm_tls_hello (rec.b, rec.n, 't', &t);
      CHECK_STR (h.ja4 + 1, t.ja4 + 1);

      /* A corrupted packet fails authentication. */
      gm_quic_t q;
      memset (&q, 0, sizeof (q));
      pkt[n - 1] ^= 1;
      CHECK (gm_quic_initial (pkt, n, &q) == GM_BAD);
    }

  /* A hello over two Initials. */
  hello (&hs, "two.example", "h3", 1, 1, 1300);
  uint64_t o1[1] = { 0 }, o2[1] = { 1000 };
  size_t l1[1] = { 1000 }, l2[1] = { hs.n - 1000 };
  uint8_t p2[2048];
  size_t n1 = initial (pkt, QUIC_V1, 0, hs.b, o1, l1, 1), n2 = initial (p2, QUIC_V1, 1, hs.b, o2, l2, 1);
  gm_flow_t fl = { 0 };
  CHECK (gm_feed (&fl, 0, 17, 50000, 443, 0, pkt, n1, &h) == GM_FLOW_QUIC);
  CHECK (gm_feed (&fl, 0, 17, 50000, 443, 0, pkt, n1, &h) == GM_FLOW_QUIC); /* retransmitted */
  CHECK (gm_feed (&fl, 0, 17, 50000, 443, 0, p2, n2, &h) == GM_FLOW_DONE);
  CHECK_STR (h.host, "two.example");
  CHECK (!fl.buf);

  /* Not QUIC yet: short UDP, or a long header of an unknown version (a client forcing version
   * negotiation); then the real Initial. */
  gm_flow_t u = { 0 };
  CHECK (gm_feed (&u, 0, 17, 50000, 4000, 0, pkt, 100, &h) == GM_FLOW_NEW);
  gm_flow_t x = { 0 };
  uint8_t vn[1200];
  memcpy (vn, pkt, sizeof (vn));
  vn[1] = 0xba, vn[2] = 0xba, vn[3] = 0xba, vn[4] = 0xba;
  CHECK (gm_feed (&x, 0, 17, 50000, 443, 0, vn, sizeof (vn), &h) == GM_FLOW_NEW);
  CHECK (!x.buf);
  CHECK (gm_feed (&x, 0, 17, 50000, 443, 0, pkt, n1, &h) == GM_FLOW_QUIC);
  CHECK (gm_feed (&x, 0, 17, 50000, 443, 0, p2, n2, &h) == GM_FLOW_DONE);
}

/* --- DNS and DHCP --------------------------------------------------------------------------- */

static void
test_dns (void)
{
  /* Response for www.Example.com: CNAME to edge.example.net (compressed), then two A records. */
  buf_t m = { .n = 0 };
  put16 (&m, 0x1234), put16 (&m, 0x8180), put16 (&m, 1), put16 (&m, 3), put16 (&m, 0), put16 (&m, 0);
  put (&m, "\x03www\x07" "Example\x03" "com\x00", 17);
  put16 (&m, 1), put16 (&m, 1);
  put16 (&m, 0xc00c), put16 (&m, 5), put16 (&m, 1), put16 (&m, 0), put16 (&m, 300), put16 (&m, 18);
  size_t edge = m.n;
  put (&m, "\x04" "edge\x07" "example\x03" "net\x00", 18);
  put16 (&m, 0xc000 | edge), put16 (&m, 1), put16 (&m, 1), put16 (&m, 0), put16 (&m, 60), put16 (&m, 4);
  put (&m, "\x5d\xb8\xd8\x22", 4);
  put16 (&m, 0xc000 | edge), put16 (&m, 1), put16 (&m, 1), put16 (&m, 0), put16 (&m, 30), put16 (&m, 4);
  put (&m, "\x5d\xb8\xd8\x23", 4);
  gm_dns_t d;
  CHECK (gm_dns (m.b, m.n, &d) == 0);
  CHECK_STR (d.qname, "www.example.com");
  CHECK (d.response && d.qtype == 1 && d.n_addrs == 2 && d.ttl_min == 30);
  CHECK_STR (d.cname, "edge.example.net");
  CHECK (d.addr[1][3] == 0x23);
  for (size_t n = 0; n < m.n; n++) /* cut anywhere: no read past the end */
    gm_dns (m.b, n, &d);

  /* A pointer loop. */
  buf_t l = { .n = 0 };
  put16 (&l, 1), put16 (&l, 0x0100), put16 (&l, 1), put16 (&l, 0), put16 (&l, 0), put16 (&l, 0);
  put16 (&l, 0xc00c);
  put16 (&l, 1), put16 (&l, 1);
  CHECK (gm_dns (l.b, l.n, &d) != 0);

  /* The query, through the flow driver. */
  buf_t q = { .n = 0 };
  put16 (&q, 7), put16 (&q, 0x0100), put16 (&q, 1), put16 (&q, 0), put16 (&q, 0), put16 (&q, 0);
  put (&q, "\x04mail\x07" "example\x03" "org\x00", 18);
  put16 (&q, 28), put16 (&q, 1);
  gm_flow_t fl = { 0 };
  gm_hello_t h;
  CHECK (gm_feed (&fl, 0, 17, 40000, 53, 0, q.b, q.n, &h) == GM_FLOW_DONE);
  CHECK (h.kind == 'd');
  CHECK_STR (h.host, "mail.example.org");

  /* Over TCP, after its length. */
  buf_t t = { .n = 0 };
  put16 (&t, q.n), put (&t, q.b, q.n);
  gm_flow_t tf = { 0 };
  CHECK (gm_feed (&tf, 0, 6, 40000, 53, 1, t.b, t.n, &h) == GM_FLOW_DONE);
  CHECK_STR (h.host, "mail.example.org");
}

static void
test_dhcp (void)
{
  uint8_t m[300] = { 1, 1, 6, 0 };
  memcpy (m + 12, "\xc0\xa8\x01\x0b", 4); /* ciaddr */
  memcpy (m + 28, "\x02\x11\x22\x33\x44\x55", 6);
  memcpy (m + 236, "\x63\x82\x53\x63", 4);
  size_t k = 240;
  memcpy (m + k, "\x35\x01\x03", 3), k += 3;		     /* request */
  memcpy (m + k, "\x0c\x07laptop1", 9), k += 9;		     /* host name */
  memcpy (m + k, "\x3c\x08MSFT 5.0", 10), k += 10;	     /* vendor class */
  memcpy (m + k, "\x37\x04\x01\x03\x06\x0f", 6), k += 6;     /* parameter request list */
  memcpy (m + k, "\x32\x04\xc0\xa8\x01\x0a", 6), k += 6;     /* requested address */
  m[k++] = 0xff;
  gm_dhcp_t d;
  CHECK (gm_dhcp (m, k, &d) == 0);
  CHECK (d.msg_type == 3 && d.n_prl == 4 && d.prl[3] == 15);
  CHECK_STR (d.hostname, "laptop1");
  CHECK_STR (d.vendor, "MSFT 5.0");
  CHECK (memcmp (&d.requested_ip, "\xc0\xa8\x01\x0a", 4) == 0);
  CHECK (d.chaddr[5] == 0x55);
  CHECK (d.op == 1 && d.yiaddr == 0 && memcmp (&d.ciaddr, "\xc0\xa8\x01\x0b", 4) == 0);

  /* An ack from the server: the address it gives the client. */
  uint8_t a[300] = { 2, 1, 6, 0 };
  memcpy (a + 16, "\x0a\x00\x01\x63", 4); /* yiaddr */
  memcpy (a + 28, "\x02\x11\x22\x33\x44\x55", 6);
  memcpy (a + 236, "\x63\x82\x53\x63\x35\x01\x05\xff", 8);
  CHECK (gm_dhcp (a, 244, &d) == 0);
  CHECK (d.op == 2 && d.msg_type == 5 && d.ciaddr == 0 && memcmp (&d.yiaddr, "\x0a\x00\x01\x63", 4) == 0);
  CHECK (d.n_prl == 0 && !d.hostname[0]);

  /* FQDN option only, in wire format. */
  k = 240;
  memcpy (m + k, "\x35\x01\x01", 3), k += 3;
  memcpy (m + k, "\x51\x0c\x05\x00\x00\x02pc\x03lan\x00", 14), k += 14;
  m[k++] = 0xff;
  CHECK (gm_dhcp (m, k, &d) == 0);
  CHECK_STR (d.hostname, "pc.lan");

  gm_flow_t fl = { 0 };
  gm_hello_t h;
  CHECK (gm_feed (&fl, 0, 17, 68, 67, 0, m, k, &h) == GM_FLOW_DONE);
  CHECK (h.kind == 'h');
  CHECK_STR (h.host, "pc.lan");
  CHECK (gm_dhcp (m, 239, &d) != 0);
}

/* Google QUIC Q043: public header, then a CHLO with SNI and ALPN tags (DPI-11). */
static void
test_gquic (void)
{
  uint8_t b[200];
  size_t n = 0;
  b[n++] = 0x0d; /* public flags: version, 8-byte connection id, 1-byte packet number */
  memcpy (b + n, "\x11\x22\x33\x44\x55\x66\x77\x88", 8), n += 8;
  memcpy (b + n, "Q043", 4), n += 4;
  b[n++] = 1;		  /* packet number */
  memset (b + n, 0xaa, 12), n += 12; /* message authentication hash */
  b[n++] = 0xa0, b[n++] = 0x01, b[n++] = 0x00, b[n++] = 0x40; /* stream frame, stream 1 */
  memcpy (b + n, "CHLO", 4), n += 4;
  b[n++] = 3, b[n++] = 0, b[n++] = 0, b[n++] = 0; /* 3 tags, padding */
  static const struct
  {
    const char tag[5];
    uint32_t end;
  } tags[] = { { "PAD", 4 }, { "SNI", 4 + 15 }, { "ALPN", 4 + 15 + 4 } };
  for (int i = 0; i < 3; i++)
    {
      memcpy (b + n, tags[i].tag, 4), n += 4;
      uint32_t e = tags[i].end;
      b[n++] = (uint8_t) e, b[n++] = (uint8_t) (e >> 8), b[n++] = (uint8_t) (e >> 16), b[n++] = (uint8_t) (e >> 24);
    }
  memcpy (b + n, "----www.EXAMPLE.comh3-Q", 23), n += 23;
  gm_hello_t h;
  CHECK (gm_gquic_chlo (b, n, &h) == GM_OK);
  CHECK (h.kind == 'q');
  CHECK_STR (h.host, "www.example.com");
  CHECK_STR (h.alpn, "h3-Q");
  CHECK_STR (h.ja4, "");
  /* Cut inside the values: the table no longer fits. */
  CHECK (gm_gquic_chlo (b, n - 5, &h) == GM_NOT);
  /* An end offset that goes backwards. */
  uint8_t c[200];
  memcpy (c, b, n);
  c[n - 23 - 8 + 4] = 1;
  CHECK (gm_gquic_chlo (c, n, &h) == GM_NOT);
  /* Q050 encrypts its hello: not read. */
  memcpy (c, b, n);
  memcpy (c + 9, "Q050", 4);
  CHECK (gm_gquic_chlo (c, n, &h) == GM_NOT);
  /* Through the flow driver, UDP 443. */
  gm_flow_t fl = { 0 };
  CHECK (gm_feed (&fl, 0, 17, 50000, 443, 0, b, n, &h) == GM_FLOW_DONE);
  CHECK_STR (h.host, "www.example.com");
  gm_flow_free (&fl);
  CHECK (gm_quic_version_decrypted (1) && gm_quic_version_decrypted (0x6b3343cfu));
  CHECK (gm_quic_version_decrypted (0xfaceb001u) && !gm_quic_version_decrypted (0x51303530u));
}

/* --- server certificate (DPI-12) ------------------------------------------------------------ */

/* A self-signed P-256 certificate, test data made with openssl for this test: subject C=US,
 * O=Example Inc, CN=example.com; subjectAltName DNS:www.example.com, DNS:*.Example.org,
 * IP:192.0.2.1. */
static const char cert_hex[] =
  "308201f9308201a0a00302010202144e20cd7846a55317cd0a4b3d6db0743dd991b4b6300a06082a8648ce3d04030230"
  "39310b300906035504061302555331143012060355040a0c0b4578616d706c6520496e633114301206035504030c0b65"
  "78616d706c652e636f6d301e170d3236313232353131343834325a170d3336313232323131343834325a3039310b3009"
  "06035504061302555331143012060355040a0c0b4578616d706c6520496e633114301206035504030c0b6578616d706c"
  "652e636f6d3059301306072a8648ce3d020106082a8648ce3d0301070342000421cdffeaba6911e7093bd4f3944e67df"
  "69187b09576c478b5c2b35d8bf1d2a6579499330479bbe16138de3e38c74f7e467f8cbba3a87b9e1ef4cfbfa1638de51"
  "a38185308182301d0603551d0e04160414dd5a8a80f62779d461822f8a03930f595d3d258d301f0603551d2304183016"
  "8014dd5a8a80f62779d461822f8a03930f595d3d258d300f0603551d130101ff040530030101ff302f0603551d110428"
  "3026820f7777772e6578616d706c652e636f6d820d2a2e4578616d706c652e6f72678704c0000201300a06082a8648ce"
  "3d040302034700304402200136cecfa500716d30fc3bc08ff8483a59a914ef83a0ac5eb80adc6bf5d16570022013d1f7"
  "e5d462f559160aa818b40699fabfe73bf981e6a642687640ca0bc20b71";

static size_t
cert_der (uint8_t *out)
{
  size_t n = strlen (cert_hex) / 2;
  hex (cert_hex, out, n);
  return n;
}

/* ServerHello (version, with supported_versions when sv) and a Certificate message holding the
 * test certificate and a second one, as handshake messages. */
static void
server_flight_msgs (buf_t *b, uint16_t version, uint16_t sv)
{
  b->n = 0;
  put8 (b, 2);
  size_t hl = b->n;
  put8 (b, 0), put16 (b, 0);
  put16 (b, version);
  for (int i = 0; i < 32; i++)
    put8 (b, i);
  put8 (b, 0);	       /* session id */
  put16 (b, 0xc02b);   /* cipher */
  put8 (b, 0);	       /* compression */
  if (sv)
    put16 (b, 6), put16 (b, 0x002b), put16 (b, 2), put16 (b, sv);
  else
    put16 (b, 0);
  patch24 (b, hl, b->n - hl - 3);
  uint8_t der[1024];
  size_t n = cert_der (der);
  put8 (b, 11);
  size_t cl = b->n;
  put8 (b, 0), put16 (b, 0);
  put8 (b, 0), put16 (b, 2 * (n + 3)); /* certificate_list */
  for (int k = 0; k < 2; k++)
    put8 (b, 0), put16 (b, n), put (b, der, n);
  patch24 (b, cl, b->n - cl - 3);
}

/* Handshake messages in TLS records of at most max bytes each. */
static void
records (buf_t *out, const buf_t *hs, size_t max)
{
  out->n = 0;
  for (size_t at = 0; at < hs->n; at += max)
    {
      size_t k = hs->n - at < max ? hs->n - at : max;
      put8 (out, 0x16), put16 (out, 0x0303), put16 (out, k), put (out, hs->b + at, k);
    }
}

static int
names_are (const char *list, const char *const *want, int n)
{
  const char *p = list;
  for (int i = 0; i < n; i++, p += strlen (p) + 1)
    if (strcmp (p, want[i]))
      return 0;
  return *p == 0;
}

static void
test_cert (void)
{
  static const char *const sans[] = { "www.example.com", "*.example.org" };
  uint8_t der[1024];
  size_t n = cert_der (der);
  gm_hello_t h;
  memset (&h, 0, sizeof (h));
  CHECK (x509_names (rd (der, n), &h) == 0);
  CHECK_STR (h.host, "example.com");
  CHECK (names_are (h.names, sans, 2)); /* lower case; the IP address is not a DNS name */
  CHECK_STR (h.subject, "C=US, O=Example Inc, CN=example.com");
  for (size_t k = 0; k < n; k++)
    {
      memset (&h, 0, sizeof (h));
      (void) x509_names (rd (der, k), &h); /* cut anywhere: no read past the end (ASan) */
    }

  buf_t hs, rec;
  server_flight_msgs (&hs, 0x0303, 0);
  records (&rec, &hs, 300); /* the Certificate spans records */
  CHECK (gm_tls_server (rec.b, rec.n, 't', &h) == GM_OK);
  CHECK (h.kind == 'c' && h.version == 0x0303);
  CHECK_STR (h.host, "example.com");
  CHECK (names_are (h.names, sans, 2));
  CHECK (gm_tls_server (hs.b, hs.n, 'h', &h) == GM_OK);
  /* Cut before the first certificate ends: more; the second one is not needed. */
  CHECK (gm_tls_server (rec.b, 400, 't', &h) == GM_MORE);
  size_t first_end = 0;
  for (size_t k = 1; k <= rec.n; k++)
    if (gm_tls_server (rec.b, k, 't', &h) == GM_OK)
      {
	first_end = k;
	break;
      }
  CHECK (first_end > 0 && first_end < rec.n);
  /* TLS 1.3 (supported_versions) encrypts the certificate. */
  server_flight_msgs (&hs, 0x0303, 0x0304);
  records (&rec, &hs, 16384);
  CHECK (gm_tls_server (rec.b, rec.n, 't', &h) == GM_NOT);
  /* A resumed session: ServerHello, then ChangeCipherSpec. */
  server_flight_msgs (&hs, 0x0303, 0);
  size_t sh = 4 + ((size_t) hs.b[1] << 16 | (size_t) hs.b[2] << 8 | hs.b[3]);
  hs.n = sh;
  records (&rec, &hs, 16384);
  put8 (&rec, 0x14), put16 (&rec, 0x0303), put16 (&rec, 1), put8 (&rec, 1);
  CHECK (gm_tls_server (rec.b, rec.n, 't', &h) == GM_NOT);
  /* A client hello is not a server flight. */
  buf_t ch;
  hello (&ch, "www.example.com", 0, 0, 0, 0);
  record (&rec, &ch);
  CHECK (gm_tls_server (rec.b, rec.n, 't', &h) == GM_NOT);
}

static void
test_cert_flow (void)
{
  static const char *const sans[] = { "www.example.com", "*.example.org" };
  buf_t ch, crec, hs, srec;
  gm_hello_t h;
  hello (&ch, 0, 0, 0, 0, 0); /* no SNI */
  record (&crec, &ch);
  server_flight_msgs (&hs, 0x0303, 0);
  records (&srec, &hs, 16384);

  gm_flow_t fl = { 0 };
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 1000, crec.b, crec.n, &h) == GM_FLOW_DONE && h.kind == 't');
  gm_flow_cert (&fl, h.kind, 91);
  CHECK (fl.state == GM_FLOW_CERT && fl.dir == 1 && fl.tag == 91);
  CHECK (gm_feed (&fl, 0, 6, 50000, 443, 1000 + (uint32_t) crec.n, (const uint8_t *) "x", 1, &h) == GM_FLOW_CERT);
  size_t half = 300; /* before the first certificate ends */
  CHECK (gm_feed (&fl, 1, 6, 443, 50000, 7000, srec.b, half, &h) == GM_FLOW_CERT);
  CHECK (gm_feed (&fl, 1, 6, 443, 50000, 7000, srec.b, half, &h) == GM_FLOW_CERT); /* retransmitted */
  CHECK (gm_feed (&fl, 1, 6, 443, 50000, 7000 + (uint32_t) half, srec.b + half, srec.n - half, &h) == GM_FLOW_DONE);
  CHECK (h.kind == 'c' && names_are (h.names, sans, 2) && fl.buf == 0);
  CHECK_STR (h.host, "example.com");

  /* A gap in the server's segments: given up. */
  gm_flow_t g = { 0 };
  CHECK (gm_feed (&g, 0, 6, 50000, 443, 1, crec.b, crec.n, &h) == GM_FLOW_DONE);
  gm_flow_cert (&g, 't', 91);
  CHECK (gm_feed (&g, 1, 6, 443, 50000, 1, srec.b, 100, &h) == GM_FLOW_CERT);
  CHECK (gm_feed (&g, 1, 6, 443, 50000, 1 + 200, srec.b + 200, 100, &h) == GM_FLOW_NONE);
  /* The server's first bytes are not a TLS record: none. */
  gm_flow_t x = { 0 };
  CHECK (gm_feed (&x, 0, 6, 50000, 443, 1, crec.b, crec.n, &h) == GM_FLOW_DONE);
  gm_flow_cert (&x, 't', 91);
  CHECK (gm_feed (&x, 1, 6, 443, 50000, 1, (const uint8_t *) "HTTP/1.1 400", 12, &h) == GM_FLOW_NONE);

  /* A flow first seen at the server's flight (its hello not seen): the certificate, tag 0. */
  gm_flow_t s = { 0 };
  CHECK (gm_feed (&s, 1, 6, 443, 50000, 7000, srec.b, half, &h) == GM_FLOW_CERT && s.tag == 0);
  CHECK (gm_feed (&s, 1, 6, 443, 50000, 7000 + (uint32_t) half, srec.b + half, srec.n - half, &h) == GM_FLOW_DONE);
  CHECK (h.kind == 'c' && names_are (h.names, sans, 2));
  /* ... or at its Certificate message alone. */
  buf_t cm, cr;
  cm.n = 0;
  size_t sh = 4 + ((size_t) hs.b[1] << 16 | (size_t) hs.b[2] << 8 | hs.b[3]);
  put (&cm, hs.b + sh, hs.n - sh);
  records (&cr, &cm, 16384);
  gm_flow_t c = { 0 };
  CHECK (gm_feed (&c, 1, 6, 443, 50000, 1, cr.b, cr.n, &h) == GM_FLOW_DONE && h.kind == 'c');
}

/* One DTLS record holding a handshake fragment: type, total length, message_seq, offset, the
 * fragment's bytes. */
static void
dtls_frag (buf_t *out, uint8_t type, size_t total, uint16_t seq, size_t off, const uint8_t *frag, size_t n)
{
  put8 (out, 0x16), put16 (out, 0xfefd), put16 (out, 0);
  for (int i = 0; i < 6; i++)
    put8 (out, 0);
  put16 (out, 12 + n);
  put8 (out, type);
  put8 (out, (uint8_t) (total >> 16)), put16 (out, total & 0xffff);
  put16 (out, seq);
  put8 (out, (uint8_t) (off >> 16)), put16 (out, off & 0xffff);
  put8 (out, (uint8_t) (n >> 16)), put16 (out, n & 0xffff);
  put (out, frag, n);
}

static void
test_dtls (void)
{
  static const char *const sans[] = { "www.example.com", "*.example.org" };
  gm_hello_t h;
  /* A DTLS 1.2 client hello: a cookie after the session id. Built from the TLS one. */
  buf_t ch, body, dg;
  hello (&ch, "dtls.example.com", 0, 0, 0, 0);
  body.n = 0;
  put (&body, ch.b + 4, 2 + 32 + 1 + 32); /* version, random, session id */
  body.b[0] = 0xfe, body.b[1] = 0xfd;
  put8 (&body, 4), put (&body, "\x01\x02\x03\x04", 4); /* cookie */
  put (&body, ch.b + 4 + 67, ch.n - 4 - 67);
  dg.n = 0;
  dtls_frag (&dg, 1, body.n, 0, 0, body.b, body.n);
  CHECK (gm_tls_hello (dg.b, dg.n, 'u', &h) == GM_OK);
  CHECK (h.kind == 'u' && h.version == 0xfefd);
  CHECK_STR (h.host, "dtls.example.com");
  CHECK (!strncmp (h.ja4, "dd2d", 4)); /* JA4: DTLS, 1.2, SNI */
  for (size_t k = 0; k < dg.n; k++)
    (void) gm_tls_hello (dg.b, k, 'u', &h);
  /* Fragmented hellos are not parsed. */
  buf_t fr;
  fr.n = 0;
  dtls_frag (&fr, 1, body.n, 0, 0, body.b, 40);
  CHECK (gm_tls_hello (fr.b, fr.n, 'u', &h) == GM_NOT);

  gm_flow_t fl = { 0 };
  CHECK (gm_feed (&fl, 0, 17, 50000, 4433, 0, dg.b, dg.n, &h) == GM_FLOW_DONE && h.kind == 'u');
  gm_flow_cert (&fl, 'u', 30);
  /* The server: HelloVerifyRequest (seq 0), then ServerHello (seq 1) and the Certificate (seq
   * 2) in fragments over two datagrams, the second fragment first. */
  buf_t hs, d1, d2;
  server_flight_msgs (&hs, 0xfefd, 0);
  size_t sh = 4 + ((size_t) hs.b[1] << 16 | (size_t) hs.b[2] << 8 | hs.b[3]);
  size_t cn = hs.n - sh - 4, split = 300;
  d1.n = 0;
  dtls_frag (&d1, 3, 3, 0, 0, (const uint8_t *) "\xfe\xfd\x00", 3);
  CHECK (gm_feed (&fl, 1, 17, 4433, 50000, 0, d1.b, d1.n, &h) == GM_FLOW_CERT);
  d1.n = d2.n = 0;
  dtls_frag (&d1, 11, cn, 2, split, hs.b + sh + 4 + split, cn - split);
  dtls_frag (&d2, 2, sh - 4, 1, 0, hs.b + 4, sh - 4);
  dtls_frag (&d2, 11, cn, 2, 0, hs.b + sh + 4, split);
  CHECK (gm_feed (&fl, 1, 17, 4433, 50000, 0, d1.b, d1.n, &h) == GM_FLOW_CERT); /* where it goes is not known yet */
  CHECK (gm_feed (&fl, 1, 17, 4433, 50000, 0, d2.b, d2.n, &h) == GM_FLOW_CERT);
  CHECK (gm_feed (&fl, 1, 17, 4433, 50000, 0, d1.b, d1.n, &h) == GM_FLOW_DONE); /* the retransmission */
  CHECK (h.kind == 'c' && h.version == 0xfefd && names_are (h.names, sans, 2));
  /* An encrypted record (epoch 1) before the certificate: none. */
  gm_flow_t e = { 0 };
  CHECK (gm_feed (&e, 0, 17, 50000, 4433, 0, dg.b, dg.n, &h) == GM_FLOW_DONE);
  gm_flow_cert (&e, 'u', 30);
  uint8_t enc[20] = { 0x17, 0xfe, 0xfd, 0x00, 0x01 };
  enc[12] = 7;
  CHECK (gm_feed (&e, 1, 17, 4433, 50000, 0, enc, sizeof (enc), &h) == GM_FLOW_NONE);
}

int
main (void)
{
  test_tls ();
  test_tcp_flow ();
  test_quic_keys ();
  test_quic ();
  test_dns ();
  test_dhcp ();
  test_gquic ();
  test_cert ();
  test_cert_flow ();
  test_dtls ();
  if (failures)
    {
      fprintf (stderr, "meta_test: %d failures\n", failures);
      return 1;
    }
  printf ("meta_test: all passed\n");
  return 0;
}
