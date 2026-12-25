/*
 * Gencore metadata extractors (DPI-08, ADR-0128). See meta.h.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include "meta.h"

void *(*gm_alloc_fn) (size_t) = malloc;
void (*gm_free_fn) (void *) = free;

/* --- Bounded reader ------------------------------------------------------------------------- */

typedef struct
{
  const uint8_t *p;
  size_t n; /* bytes left */
  int bad;  /* set by any read past the end; reads then return 0 */
} rd_t;

static inline rd_t
rd (const uint8_t *p, size_t n)
{
  return (rd_t){ p, n, 0 };
}

static inline int
rd_need (rd_t *r, size_t k)
{
  if (r->bad || r->n < k)
    {
      r->bad = 1;
      return 0;
    }
  return 1;
}

static inline uint32_t
rd_u8 (rd_t *r)
{
  if (!rd_need (r, 1))
    return 0;
  r->n--;
  return *r->p++;
}

static inline uint32_t
rd_u16 (rd_t *r)
{
  if (!rd_need (r, 2))
    return 0;
  uint32_t v = (uint32_t) r->p[0] << 8 | r->p[1];
  r->p += 2, r->n -= 2;
  return v;
}

static inline uint32_t
rd_u24 (rd_t *r)
{
  if (!rd_need (r, 3))
    return 0;
  uint32_t v = (uint32_t) r->p[0] << 16 | (uint32_t) r->p[1] << 8 | r->p[2];
  r->p += 3, r->n -= 3;
  return v;
}

static inline uint32_t
rd_u32 (rd_t *r)
{
  uint32_t hi = rd_u16 (r);
  return hi << 16 | rd_u16 (r);
}

/* A sub-reader over the next k bytes, which are skipped in r. */
static inline rd_t
rd_sub (rd_t *r, size_t k)
{
  if (!rd_need (r, k))
    return (rd_t){ 0, 0, 1 };
  rd_t s = rd (r->p, k);
  r->p += k, r->n -= k;
  return s;
}

/* QUIC variable-length integer (RFC 9000 §16). */
static inline uint64_t
rd_varint (rd_t *r)
{
  if (!rd_need (r, 1))
    return 0;
  size_t k = (size_t) 1 << (r->p[0] >> 6);
  if (!rd_need (r, k))
    return 0;
  uint64_t v = r->p[0] & 0x3f;
  for (size_t i = 1; i < k; i++)
    v = v << 8 | r->p[i];
  r->p += k, r->n -= k;
  return v;
}

/* Copy a name, lower case, keeping only the characters a host name may carry (and '_' and
 * '*', seen in real names); anything else ends it. Returns its length. */
static size_t
copy_host (char *dst, const uint8_t *src, size_t n)
{
  size_t k = 0;
  for (size_t i = 0; i < n && k < GM_HOST_MAX; i++)
    {
      uint8_t c = src[i];
      if (c >= 'A' && c <= 'Z')
	c += 'a' - 'A';
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '*'))
	break;
      dst[k++] = (char) c;
    }
  while (k && dst[k - 1] == '.')
    k--;
  dst[k] = 0;
  return k;
}

/* Copy printable ASCII (DHCP host name, vendor class); anything else ends it. */
static void
copy_text (char *dst, const uint8_t *src, size_t n)
{
  size_t k = 0;
  for (size_t i = 0; i < n && k < GM_HOST_MAX && src[i] >= 0x20 && src[i] < 0x7f; i++)
    dst[k++] = (char) src[i];
  dst[k] = 0;
}

/* --- TLS client hello and JA4 --------------------------------------------------------------- */

static inline int
is_grease (uint32_t v)
{
  return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

static int
cmp_u16 (const void *a, const void *b)
{
  return (int) *(const uint16_t *) a - (int) *(const uint16_t *) b;
}

/* The first 12 hex characters of the SHA-256 of a comma-joined list of 4-hex values (JA4 parts
 * b and c), or twelve zeros when the text is empty. */
static void
ja4_hash (char out[13], const char *text, size_t n)
{
  if (!n)
    {
      memcpy (out, "000000000000", 13);
      return;
    }
  uint8_t d[SHA256_DIGEST_LENGTH];
  SHA256 ((const unsigned char *) text, n, d);
  for (int i = 0; i < 6; i++)
    snprintf (out + 2 * i, 3, "%02x", d[i]);
}

static size_t
hex_list (char *buf, size_t cap, const uint16_t *v, size_t n)
{
  size_t k = 0;
  for (size_t i = 0; i < n && k + 6 < cap; i++)
    k += (size_t) snprintf (buf + k, cap - k, i ? ",%04x" : "%04x", v[i]);
  return k;
}

static const char *
ja4_version (uint32_t v)
{
  switch (v)
    {
    case 0x0304:
      return "13";
    case 0x0303:
      return "12";
    case 0x0302:
      return "11";
    case 0x0301:
      return "10";
    case 0x0300:
      return "s3";
    case 0x0002:
      return "s2";
    case 0xfeff:
      return "d1";
    case 0xfefd:
      return "d2";
    case 0xfefc:
      return "d3";
    default:
      return "00";
    }
}

static inline int
is_alnum (uint8_t c)
{
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/* Parse a ClientHello handshake body (after its 4-byte header). */
static gm_rv_t
hello_body (rd_t r, char transport, gm_hello_t *out)
{
  uint16_t ciphers[256], exts[128], sigs[64];
  size_t n_ciphers = 0, n_exts = 0, n_sigs = 0;
  uint8_t alpn_raw[GM_ALPN_MAX];
  size_t alpn_len = 0;
  int have_sni = 0;

  memset (out, 0, sizeof (*out));
  out->kind = transport;
  uint32_t legacy = rd_u16 (&r), best = 0;
  rd_sub (&r, 32); /* random */
  rd_sub (&r, rd_u8 (&r)); /* session id */
  rd_t cs = rd_sub (&r, rd_u16 (&r));
  if (r.bad || cs.n % 2)
    return GM_BAD;
  while (cs.n)
    {
      uint32_t c = rd_u16 (&cs);
      if (!is_grease (c) && n_ciphers < 256)
	ciphers[n_ciphers++] = (uint16_t) c;
    }
  rd_sub (&r, rd_u8 (&r)); /* compression methods */
  if (r.bad)
    return GM_BAD;
  if (r.n) /* a hello may end without extensions */
    {
      rd_t ex = rd_sub (&r, rd_u16 (&r));
      if (r.bad)
	return GM_BAD;
      while (ex.n)
	{
	  uint32_t type = rd_u16 (&ex);
	  rd_t e = rd_sub (&ex, rd_u16 (&ex));
	  if (ex.bad)
	    return GM_BAD;
	  if (is_grease (type))
	    continue;
	  if (n_exts < 128)
	    exts[n_exts++] = (uint16_t) type;
	  switch (type)
	    {
	    case 0x0000: /* server_name */
	      {
		rd_t l = rd_sub (&e, rd_u16 (&e));
		while (l.n && !l.bad)
		  {
		    uint32_t nt = rd_u8 (&l);
		    rd_t name = rd_sub (&l, rd_u16 (&l));
		    if (!l.bad && nt == 0 && !have_sni)
		      {
			copy_host (out->host, name.p, name.n);
			have_sni = 1;
		      }
		  }
		break;
	      }
	    case 0x0010: /* application_layer_protocol_negotiation */
	      {
		rd_t l = rd_sub (&e, rd_u16 (&e));
		rd_t first = rd_sub (&l, rd_u8 (&l));
		if (!l.bad && first.n)
		  {
		    alpn_len = first.n < GM_ALPN_MAX ? first.n : GM_ALPN_MAX;
		    memcpy (alpn_raw, first.p, alpn_len);
		    /* the last byte of the whole value, for JA4, even when the copy is cut */
		    alpn_raw[alpn_len - 1] = first.p[first.n - 1];
		    copy_text (out->alpn, first.p, alpn_len);
		  }
		break;
	      }
	    case 0x000d: /* signature_algorithms */
	      {
		rd_t l = rd_sub (&e, rd_u16 (&e));
		while (l.n >= 2 && n_sigs < 64)
		  {
		    uint32_t s = rd_u16 (&l);
		    if (!is_grease (s))
		      sigs[n_sigs++] = (uint16_t) s;
		  }
		break;
	      }
	    case 0x002b: /* supported_versions */
	      {
		rd_t l = rd_sub (&e, rd_u8 (&e));
		while (l.n >= 2)
		  {
		    uint32_t v = rd_u16 (&l);
		    /* DTLS numbers count down; this parser does TLS and QUIC only */
		    if (!is_grease (v) && v > best && v < 0xfe00)
		      best = v;
		  }
		break;
	      }
	    }
	}
    }
  if (!best)
    best = legacy;
  out->version = (uint16_t) best;

  /* JA4 part a: transport, version, SNI or not, counts, ALPN's first and last character. */
  char a[11], alpn2[3] = "00";
  if (alpn_len)
    {
      uint8_t f = alpn_raw[0], l = alpn_raw[alpn_len - 1];
      if (is_alnum (f) && is_alnum (l))
	alpn2[0] = (char) f, alpn2[1] = (char) l;
      else
	{
	  static const char hx[] = "0123456789abcdef";
	  alpn2[0] = hx[f >> 4], alpn2[1] = hx[l & 0xf];
	}
    }
  snprintf (a, sizeof (a), "%c%s%c%02u%02u%s", transport, ja4_version (best), have_sni ? 'd' : 'i',
	    (unsigned) (n_ciphers > 99 ? 99 : n_ciphers), (unsigned) (n_exts > 99 ? 99 : n_exts), alpn2);

  /* Part b: sorted cipher suites. Part c: sorted extensions without SNI and ALPN, then the
   * signature algorithms in their order. */
  char text[2048], b[13], c[13];
  qsort (ciphers, n_ciphers, sizeof (ciphers[0]), cmp_u16);
  ja4_hash (b, text, hex_list (text, sizeof (text), ciphers, n_ciphers));
  uint16_t ext_sorted[128];
  size_t n_es = 0;
  for (size_t i = 0; i < n_exts; i++)
    if (exts[i] != 0x0000 && exts[i] != 0x0010)
      ext_sorted[n_es++] = exts[i];
  qsort (ext_sorted, n_es, sizeof (ext_sorted[0]), cmp_u16);
  size_t k = hex_list (text, sizeof (text), ext_sorted, n_es);
  if (n_sigs && k + 2 < sizeof (text))
    {
      text[k++] = '_';
      k += hex_list (text + k, sizeof (text) - k, sigs, n_sigs);
    }
  ja4_hash (c, text, n_es ? k : 0);
  snprintf (out->ja4, sizeof (out->ja4), "%s_%s_%s", a, b, c);
  return GM_OK;
}

gm_rv_t
gm_tls_hello (const uint8_t *data, size_t len, char transport, gm_hello_t *out)
{
  if (transport == 'q')
    {
      rd_t r = rd (data, len);
      if (len && data[0] != 1)
	return GM_NOT;
      if (len < 4)
	return GM_MORE;
      rd_u8 (&r);
      uint32_t n = rd_u24 (&r);
      if (r.n < n)
	return n > GM_BUF_MAX ? GM_BAD : GM_MORE;
      return hello_body (rd (r.p, n), transport, out);
    }

  /* TCP: the handshake message may span records; gather it. */
  static __thread uint8_t hs[GM_BUF_MAX];
  size_t have = 0;
  rd_t r = rd (data, len);
  while (r.n)
    {
      if (r.p[0] != 0x16)
	return have ? GM_BAD : GM_NOT;
      if (r.n >= 2 && r.p[1] != 0x03)
	return GM_NOT;
      if (r.n < 5)
	return GM_MORE;
      rd_u8 (&r);
      uint32_t ver = rd_u16 (&r), rlen = rd_u16 (&r);
      if (ver > 0x0304 || rlen == 0 || rlen > 16384 + 256)
	return GM_NOT;
      size_t take = rlen < r.n ? rlen : r.n;
      if (have + take > sizeof (hs))
	return GM_BAD;
      memcpy (hs + have, r.p, take);
      have += take;
      r.p += take, r.n -= take;
      if (have >= 4)
	{
	  if (hs[0] != 1)
	    return GM_NOT;
	  uint32_t n = (uint32_t) hs[1] << 16 | (uint32_t) hs[2] << 8 | hs[3];
	  if (n + 4 > sizeof (hs))
	    return GM_BAD;
	  if (have >= n + 4)
	    return hello_body (rd (hs + 4, n), 't', out);
	}
    }
  return GM_MORE;
}

/* --- QUIC Initial --------------------------------------------------------------------------- */

#define QUIC_V1 0x00000001u
#define QUIC_V2 0x6b3343cfu

static const uint8_t salt_v1[20] = { 0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
				     0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a };
static const uint8_t salt_v2[20] = { 0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
				     0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9 };
/* draft-ietf-quic-tls-29 (drafts 29 to 32) and -23 (drafts 23 to 28, and mvfst's draft-27 and
 * experimental versions). */
static const uint8_t salt_d29[20] = { 0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97,
				      0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99 };
static const uint8_t salt_d23[20] = { 0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7,
				      0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65, 0xbe, 0xf9, 0xf5, 0x02 };
/* draft-ietf-quic-tls-22 (draft 22, and mvfst's draft-22 version 0xfaceb001). */
static const uint8_t salt_d22[20] = { 0x7f, 0xbc, 0xdb, 0x0e, 0x7c, 0x66, 0xbb, 0xe9, 0x19, 0x3a,
				      0x96, 0xcd, 0x21, 0x51, 0x9e, 0xbd, 0x7a, 0x02, 0x64, 0x4a };

/* The Initial salt of a version, or 0 for one we do not decrypt. */
static const uint8_t *
quic_salt (uint32_t v)
{
  if (v == QUIC_V1)
    return salt_v1;
  if (v == QUIC_V2)
    return salt_v2;
  if (v >= 0xff00001du && v <= 0xff000020u)
    return salt_d29;
  if ((v >= 0xff000017u && v <= 0xff00001cu) || v == 0xfaceb002u || v == 0xfaceb00eu)
    return salt_d23;
  if (v == 0xff000016u || v == 0xfaceb001u)
    return salt_d22;
  return 0;
}

int
gm_quic_version_decrypted (uint32_t version)
{
  return quic_salt (version) != 0;
}

/* HKDF-Expand-Label (RFC 8446 §7.1) with an empty context, output of at most 32 bytes. */
static int
expand_label (const uint8_t prk[32], const char *label, uint8_t *out, size_t n)
{
  uint8_t info[2 + 1 + 6 + 32 + 1 + 1], d[32];
  size_t ll = strlen (label), k = 0;
  info[k++] = 0;
  info[k++] = (uint8_t) n;
  info[k++] = (uint8_t) (6 + ll);
  memcpy (info + k, "tls13 ", 6), k += 6;
  memcpy (info + k, label, ll), k += ll;
  info[k++] = 0;    /* context */
  info[k++] = 0x01; /* T(1) */
  unsigned int dl = 0;
  if (!HMAC (EVP_sha256 (), prk, 32, info, k, d, &dl) || dl != 32)
    return -1;
  memcpy (out, d, n);
  return 0;
}

/* Client Initial key, IV and header-protection key for a destination connection id. */
static int
initial_keys (uint32_t version, const uint8_t *dcid, size_t dcid_len, uint8_t key[16], uint8_t iv[12],
	      uint8_t hp[16])
{
  uint8_t prk[32], secret[32];
  unsigned int dl = 0;
  int v2 = version == QUIC_V2;
  const uint8_t *salt = quic_salt (version);
  if (!salt || !HMAC (EVP_sha256 (), salt, 20, dcid, dcid_len, prk, &dl) || dl != 32) /* Extract */
    return -1;
  if (expand_label (prk, "client in", secret, 32) || expand_label (secret, v2 ? "quicv2 key" : "quic key", key, 16) ||
      expand_label (secret, v2 ? "quicv2 iv" : "quic iv", iv, 12) ||
      expand_label (secret, v2 ? "quicv2 hp" : "quic hp", hp, 16))
    return -1;
  return 0;
}

static int
aes_ecb (const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
  static __thread EVP_CIPHER_CTX *ctx;
  int n = 0;
  if (!ctx && !(ctx = EVP_CIPHER_CTX_new ()))
    return -1;
  if (EVP_EncryptInit_ex (ctx, EVP_aes_128_ecb (), NULL, key, NULL) != 1)
    return -1;
  EVP_CIPHER_CTX_set_padding (ctx, 0);
  return EVP_EncryptUpdate (ctx, out, &n, in, 16) == 1 && n == 16 ? 0 : -1;
}

/* AES-128-GCM open; the tag is the last 16 bytes of ct. Returns the plaintext length or -1. */
static int
aes_gcm_open (const uint8_t key[16], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
	      const uint8_t *ct, size_t ct_len, uint8_t *pt)
{
  static __thread EVP_CIPHER_CTX *ctx;
  int n = 0, m = 0;
  if (ct_len < 16)
    return -1;
  if (!ctx && !(ctx = EVP_CIPHER_CTX_new ()))
    return -1;
  if (EVP_DecryptInit_ex (ctx, EVP_aes_128_gcm (), NULL, key, nonce) != 1)
    return -1;
  if (EVP_DecryptUpdate (ctx, NULL, &n, aad, (int) aad_len) != 1 ||
      EVP_DecryptUpdate (ctx, pt, &n, ct, (int) (ct_len - 16)) != 1 ||
      EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *) (ct + ct_len - 16)) != 1 ||
      EVP_DecryptFinal_ex (ctx, pt + n, &m) != 1)
    return -1;
  return n + m;
}

static void
quic_mark (gm_quic_t *q, uint64_t off, size_t n)
{
  for (uint64_t i = off; i < off + n; i++)
    q->have_mask[i >> 3] |= (uint8_t) (1u << (i & 7));
  while (q->have < GM_BUF_MAX && (q->have_mask[q->have >> 3] >> (q->have & 7) & 1))
    q->have++;
}

#define QUIC_HDR_MAX 512  /* header bytes of an Initial we accept (its token is in it) */
#define QUIC_PKT_MAX 2048 /* Initial packet bytes we decrypt */

static gm_rv_t quic_open (const uint8_t *data, uint32_t version, size_t pn_off, size_t plen, const uint8_t *cid,
			  size_t cid_len, gm_quic_t *q);

gm_rv_t
gm_quic_initial (const uint8_t *data, size_t len, gm_quic_t *q)
{
  rd_t r = rd (data, len);
  uint32_t b0 = rd_u8 (&r);
  if ((b0 & 0xc0) != 0xc0) /* long header with the fixed bit */
    return GM_NOT;
  uint32_t version = rd_u32 (&r);
  if (!quic_salt (version))
    return GM_NOT;
  /* Initial is type 0 in v1 and 1 in v2 (RFC 9369 §3.2). */
  if (((b0 >> 4) & 3) != (version == QUIC_V2 ? 1u : 0u))
    return GM_NOT;
  rd_t dcid = rd_sub (&r, rd_u8 (&r));
  rd_sub (&r, rd_u8 (&r)); /* source connection id */
  rd_sub (&r, rd_varint (&r)); /* token */
  uint64_t plen = rd_varint (&r);
  if (r.bad || dcid.n > 20 || (!q->dcid_len && dcid.n < 8) || plen > r.n || plen < 20)
    return r.bad ? GM_NOT : GM_BAD;
  size_t pn_off = (size_t) (r.p - data);
  if (pn_off + 4 > QUIC_HDR_MAX || pn_off + plen > QUIC_PKT_MAX)
    return GM_BAD;

  if (!q->dcid_len)
    {
      memcpy (q->dcid, dcid.p, dcid.n);
      q->dcid_len = (uint8_t) dcid.n;
    }
  gm_rv_t rv = quic_open (data, version, pn_off, (size_t) plen, q->dcid, q->dcid_len, q);
  if (rv == GM_BAD && (dcid.n != q->dcid_len || memcmp (dcid.p, q->dcid, dcid.n)))
    rv = quic_open (data, version, pn_off, (size_t) plen, dcid.p, dcid.n, q); /* after a Retry */
  return rv;
}

/* Decrypt the Initial at data with the keys of cid and take its CRYPTO frames. */
static gm_rv_t
quic_open (const uint8_t *data, uint32_t version, size_t pn_off, size_t plen, const uint8_t *cid, size_t cid_len,
	   gm_quic_t *q)
{
  uint8_t key[16], iv[12], hp[16], mask[16];
  if (initial_keys (version, cid, cid_len, key, iv, hp) || aes_ecb (hp, data + pn_off + 4, mask))
    return GM_BAD;
  uint8_t hdr[QUIC_HDR_MAX];
  memcpy (hdr, data, pn_off + 4);
  hdr[0] ^= mask[0] & 0x0f;
  size_t pn_len = (hdr[0] & 3) + 1;
  uint8_t nonce[12];
  memcpy (nonce, iv, 12);
  for (size_t i = 0; i < pn_len; i++)
    {
      hdr[pn_off + i] ^= mask[1 + i];
      nonce[12 - pn_len + i] ^= hdr[pn_off + i];
    }
  uint8_t pt[QUIC_PKT_MAX];
  int n = aes_gcm_open (key, nonce, hdr, pn_off + pn_len, data + pn_off + pn_len, plen - pn_len, pt);
  if (n < 0)
    return GM_BAD;

  /* Frames: an Initial carries only PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE. */
  rd_t f = rd (pt, (size_t) n);
  while (f.n && !f.bad)
    {
      uint64_t type = rd_varint (&f);
      switch (type)
	{
	case 0x00: /* PADDING */
	case 0x01: /* PING */
	  break;
	case 0x02: /* ACK */
	case 0x03:
	  {
	    rd_varint (&f), rd_varint (&f);
	    uint64_t ranges = rd_varint (&f);
	    rd_varint (&f);
	    for (uint64_t i = 0; i < ranges && !f.bad; i++)
	      rd_varint (&f), rd_varint (&f);
	    if (type == 0x03)
	      rd_varint (&f), rd_varint (&f), rd_varint (&f);
	    break;
	  }
	case 0x06: /* CRYPTO */
	  {
	    uint64_t off = rd_varint (&f), cl = rd_varint (&f);
	    rd_t c = rd_sub (&f, cl);
	    if (f.bad)
	      return GM_BAD;
	    if (off + cl > GM_BUF_MAX)
	      return GM_BAD; /* a hello this long is not ours to parse */
	    memcpy (q->crypto + off, c.p, c.n);
	    quic_mark (q, off, c.n);
	    break;
	  }
	case 0x1c: /* CONNECTION_CLOSE */
	  return GM_NOT;
	default:
	  return GM_BAD;
	}
    }
  return f.bad ? GM_BAD : GM_OK;
}

/* --- DNS ------------------------------------------------------------------------------------ */

/* Read a possibly compressed name at *pos of msg into out (lower case, dotted). Returns 0, or -1
 * when it is malformed; *pos moves past the name where it is written in the message. */
static int
dns_name (const uint8_t *msg, size_t len, size_t *pos, char *out)
{
  size_t p = *pos, k = 0;
  int jumps = 0, jumped = 0;
  for (;;)
    {
      if (p >= len)
	return -1;
      uint8_t l = msg[p];
      if ((l & 0xc0) == 0xc0)
	{
	  if (p + 1 >= len || ++jumps > 16)
	    return -1;
	  size_t to = (size_t) (l & 0x3f) << 8 | msg[p + 1];
	  if (!jumped)
	    *pos = p + 2;
	  jumped = 1;
	  p = to;
	  continue;
	}
      if (l & 0xc0)
	return -1;
      p++;
      if (!l)
	break;
      if (p + l > len || k + l + 1 > GM_HOST_MAX)
	return -1;
      if (k)
	out[k++] = '.';
      for (size_t i = 0; i < l; i++)
	{
	  uint8_t c = msg[p + i];
	  out[k++] = (char) (c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : (c > 0x20 && c < 0x7f ? c : '?'));
	}
      p += l;
    }
  out[k] = 0;
  if (!jumped)
    *pos = p;
  return 0;
}

int
gm_dns (const uint8_t *data, size_t len, gm_dns_t *out)
{
  memset (out, 0, sizeof (*out));
  if (len < 12)
    return -1;
  uint16_t flags = (uint16_t) (data[2] << 8 | data[3]);
  uint16_t qd = (uint16_t) (data[4] << 8 | data[5]), an = (uint16_t) (data[6] << 8 | data[7]);
  if (qd != 1 || ((flags >> 11) & 0xf) != 0) /* one question, standard query */
    return -1;
  out->response = flags >> 15;
  out->rcode = flags & 0xf;
  size_t p = 12;
  if (dns_name (data, len, &p, out->qname) || p + 4 > len)
    return -1;
  out->qtype = (uint16_t) (data[p] << 8 | data[p + 1]);
  p += 4;
  out->ttl_min = UINT32_MAX;
  for (uint16_t i = 0; i < an && out->response; i++)
    {
      char scratch[GM_HOST_MAX + 1];
      if (dns_name (data, len, &p, scratch) || p + 10 > len)
	break;
      uint16_t type = (uint16_t) (data[p] << 8 | data[p + 1]);
      uint32_t ttl = (uint32_t) data[p + 4] << 24 | (uint32_t) data[p + 5] << 16 | (uint32_t) data[p + 6] << 8 | data[p + 7];
      uint16_t rdlen = (uint16_t) (data[p + 8] << 8 | data[p + 9]);
      p += 10;
      if (p + rdlen > len)
	break;
      if ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16))
	{
	  if (out->n_addrs < GM_DNS_ADDRS)
	    {
	      out->addr_len[out->n_addrs] = (uint8_t) rdlen;
	      memcpy (out->addr[out->n_addrs++], data + p, rdlen);
	      if (ttl < out->ttl_min)
		out->ttl_min = ttl;
	    }
	}
      else if (type == 5)
	{
	  size_t q = p;
	  if (dns_name (data, p + rdlen, &q, scratch) == 0)
	    memcpy (out->cname, scratch, sizeof (scratch));
	}
      p += rdlen;
    }
  if (!out->n_addrs)
    out->ttl_min = 0;
  return 0;
}

/* --- DHCP ----------------------------------------------------------------------------------- */

int
gm_dhcp (const uint8_t *data, size_t len, gm_dhcp_t *out)
{
  memset (out, 0, sizeof (*out));
  if (len < 240 || data[0] < 1 || data[0] > 2 || data[1] != 1 || data[2] != 6)
    return -1;
  if (data[236] != 0x63 || data[237] != 0x82 || data[238] != 0x53 || data[239] != 0x63)
    return -1;
  out->op = data[0];
  memcpy (&out->ciaddr, data + 12, 4);
  memcpy (&out->yiaddr, data + 16, 4);
  memcpy (out->chaddr, data + 28, 6);
  char fqdn[GM_HOST_MAX + 1] = "";
  size_t p = 240;
  while (p < len)
    {
      uint8_t code = data[p++];
      if (code == 0)
	continue;
      if (code == 255 || p >= len)
	break;
      uint8_t l = data[p++];
      if (p + l > len)
	break;
      const uint8_t *v = data + p;
      switch (code)
	{
	case 53:
	  if (l == 1)
	    out->msg_type = v[0];
	  break;
	case 12:
	  copy_text (out->hostname, v, l);
	  break;
	case 60:
	  copy_text (out->vendor, v, l);
	  break;
	case 55:
	  out->n_prl = l < sizeof (out->prl) ? l : sizeof (out->prl);
	  memcpy (out->prl, v, out->n_prl);
	  break;
	case 50:
	  if (l == 4)
	    memcpy (&out->requested_ip, v, 4);
	  break;
	case 81: /* client FQDN (RFC 4702): flags, two rcodes, then the name */
	  if (l > 3)
	    {
	      if (v[0] & 0x04) /* E: wire format */
		{
		  size_t q = 3;
		  char name[GM_HOST_MAX + 1];
		  if (dns_name (v, l, &q, name) == 0)
		    memcpy (fqdn, name, sizeof (name));
		}
	      else
		copy_text (fqdn, v + 3, l - 3u);
	    }
	  break;
	}
      p += l;
    }
  if (!out->hostname[0] && fqdn[0])
    memcpy (out->hostname, fqdn, sizeof (fqdn));
  return 0;
}

/* --- Google QUIC (gQUIC) client hello ------------------------------------------------------ */

/* Whether a UDP payload is a gQUIC client packet of a version that sends its client hello in
 * the clear (Q020 to Q046; Q050 and the T05x versions encrypt it): the version is the "Q0dd" tag
 * after the flags and the 8-byte connection id (public header, up to Q043), or after the first
 * byte of the long header (Q046). */
static int
gquic_clear_version (const uint8_t *p, size_t len)
{
  for (size_t at = 1; at <= 9; at += 8)
    if (len >= at + 4 && p[at] == 'Q' && p[at + 1] == '0' && p[at + 2] >= '0' && p[at + 2] <= '4' &&
	p[at + 3] >= '0' && p[at + 3] <= '9')
      {
	if (at == 9 && (p[0] & 0x09) != 0x09) /* public flags: version and 8-byte connection id */
	  continue;
	if (at == 1 && (p[0] & 0xc0) != 0xc0) /* long header */
	  continue;
	int v = (p[at + 2] - '0') * 10 + (p[at + 3] - '0');
	return v >= 20 && v <= 46;
      }
  return 0;
}

gm_rv_t
gm_gquic_chlo (const uint8_t *data, size_t len, gm_hello_t *out)
{
  if (!gquic_clear_version (data, len))
    return GM_NOT;
  /* The CHLO message is the data of the first stream frame. Rather than decode the frames of
   * every version, find the message tag and check its tag table, which is self-describing: a
   * count, then (tag, end offset) pairs with non-decreasing ends within the message. */
  for (size_t at = 13; at + 8 <= len; at++)
    {
      if (memcmp (data + at, "CHLO", 4))
	continue;
      size_t n = (size_t) data[at + 4] | (size_t) data[at + 5] << 8; /* little endian */
      size_t table = at + 8, values = table + 8 * n;
      if (!n || n > 64 || values > len)
	continue;
      memset (out, 0, sizeof (*out));
      out->kind = 'q';
      uint32_t prev = 0;
      int ok = 1;
      for (size_t i = 0; i < n && ok; i++)
	{
	  const uint8_t *e = data + table + 8 * i;
	  uint32_t end = (uint32_t) e[4] | (uint32_t) e[5] << 8 | (uint32_t) e[6] << 16 | (uint32_t) e[7] << 24;
	  if (end < prev || end > len - values)
	    {
	      ok = 0;
	      break;
	    }
	  if (!memcmp (e, "SNI", 4)) /* the tag "SNI\0" */
	    copy_host (out->host, data + values + prev, end - prev);
	  else if (!memcmp (e, "ALPN", 4) && !out->alpn[0])
	    {
	      /* ALPN is a list of 4-byte tags (e.g. "h3-Q"); the first is kept. */
	      size_t k = end - prev < 4 ? end - prev : 4;
	      copy_text (out->alpn, data + values + prev, k);
	    }
	  prev = end;
	}
      if (ok)
	return GM_OK;
    }
  return GM_NOT;
}

/* --- Per-flow driver ------------------------------------------------------------------------ */

void
gm_flow_free (gm_flow_t *fl)
{
  if (fl->buf)
    gm_free_fn (fl->buf);
  fl->buf = 0;
  fl->len = 0;
}

static gm_flow_state_t
flow_end (gm_flow_t *fl, gm_flow_state_t s)
{
  gm_flow_free (fl);
  fl->state = (uint8_t) s;
  return s;
}

/* Whether a UDP payload starts a client Initial of a version we decrypt. */
static int
quic_initial_start (const uint8_t *p, size_t len)
{
  if (len < 1200 || (p[0] & 0xc0) != 0xc0) /* a client Initial is padded to 1200 bytes */
    return 0;
  uint32_t v = (uint32_t) p[1] << 24 | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 8 | p[4];
  return quic_salt (v) != 0;
}

static gm_flow_state_t
flow_done_dns (gm_flow_t *fl, const uint8_t *p, size_t len, gm_hello_t *out)
{
  gm_dns_t d;
  if (gm_dns (p, len, &d))
    return flow_end (fl, GM_FLOW_NONE);
  memset (out, 0, sizeof (*out));
  out->kind = 'd';
  memcpy (out->host, d.qname, sizeof (out->host));
  return flow_end (fl, GM_FLOW_DONE);
}

gm_flow_state_t
gm_feed (gm_flow_t *fl, int dir, uint8_t proto, uint16_t sport, uint16_t dport, uint32_t seq, const uint8_t *payload,
	 size_t len, gm_hello_t *out)
{
  if (fl->state >= GM_FLOW_DONE || !len)
    return (gm_flow_state_t) fl->state;
  if (fl->state != GM_FLOW_NEW && dir != fl->dir)
    return (gm_flow_state_t) fl->state; /* the other side, while a hello is collected */
  /* Looking for a start: a few packets. Collecting a hello: bounded by GM_BUF_MAX, and by a
   * packet count that a 16 KB hello in small segments stays within. */
  if (++fl->packets > (fl->state == GM_FLOW_NEW ? GM_FLOW_PACKETS : GM_FLOW_PACKETS + 32))
    return flow_end (fl, GM_FLOW_NONE);

  if (proto == 6)
    {
      if (fl->state == GM_FLOW_NEW)
	{
	  if (dport == 53 || sport == 53) /* DNS over TCP: a 2-byte length first */
	    {
	      size_t n = len >= 2 ? (size_t) (payload[0] << 8 | payload[1]) : 0;
	      return n && n <= len - 2 ? flow_done_dns (fl, payload + 2, n, out) : flow_end (fl, GM_FLOW_NONE);
	    }
	  gm_rv_t rv = gm_tls_hello (payload, len, 't', out);
	  if (rv == GM_OK)
	    return flow_end (fl, GM_FLOW_DONE);
	  if (rv == GM_NOT)
	    return GM_FLOW_NEW; /* not a hello (a server's first bytes, a banner): try the next */
	  if (rv != GM_MORE || len > GM_BUF_MAX || !(fl->buf = gm_alloc_fn (GM_BUF_MAX)))
	    return flow_end (fl, GM_FLOW_NONE);
	  memcpy (fl->buf, payload, len);
	  fl->len = (uint16_t) len;
	  fl->next_seq = seq + (uint32_t) len;
	  fl->dir = (uint8_t) dir;
	  fl->state = GM_FLOW_TLS;
	  return GM_FLOW_TLS;
	}
      /* GM_FLOW_TLS: append in order; a retransmission may overlap what we have. */
      int32_t ahead = (int32_t) (seq - fl->next_seq);
      if (ahead > 0)
	return flow_end (fl, GM_FLOW_NONE); /* a gap: segments out of order */
      size_t skip = (size_t) -ahead;
      if (skip >= len)
	return GM_FLOW_TLS; /* all of it seen */
      size_t add = len - skip;
      if (fl->len + add > GM_BUF_MAX)
	return flow_end (fl, GM_FLOW_NONE);
      memcpy ((uint8_t *) fl->buf + fl->len, payload + skip, add);
      fl->len = (uint16_t) (fl->len + add);
      fl->next_seq += (uint32_t) add;
      gm_rv_t rv = gm_tls_hello (fl->buf, fl->len, 't', out);
      return rv == GM_OK ? flow_end (fl, GM_FLOW_DONE) : rv == GM_MORE ? GM_FLOW_TLS : flow_end (fl, GM_FLOW_NONE);
    }

  if (proto != 17)
    return flow_end (fl, GM_FLOW_NONE);

  if (fl->state == GM_FLOW_NEW)
    {
      if (dport == 53 || sport == 53)
	return flow_done_dns (fl, payload, len, out); /* the query, or the response, which repeats it */
      if ((dport == 67 || dport == 68) && (sport == 67 || sport == 68))
	{
	  gm_dhcp_t d;
	  if (gm_dhcp (payload, len, &d) || !d.hostname[0])
	    return GM_FLOW_NEW; /* a DHCP message without a name: the next may have one */
	  memset (out, 0, sizeof (*out));
	  out->kind = 'h';
	  memcpy (out->host, d.hostname, sizeof (out->host));
	  return flow_end (fl, GM_FLOW_DONE);
	}
      if (gm_gquic_chlo (payload, len, out) == GM_OK)
	return flow_end (fl, GM_FLOW_DONE); /* gQUIC with its client hello in the clear */
      if (!quic_initial_start (payload, len))
	return GM_FLOW_NEW; /* not yet: a version negotiation probe, or not QUIC */
      if (!(fl->buf = gm_alloc_fn (sizeof (gm_quic_t))))
	return flow_end (fl, GM_FLOW_NONE);
      memset (fl->buf, 0, sizeof (gm_quic_t));
      fl->dir = (uint8_t) dir;
      fl->state = GM_FLOW_QUIC;
    }
  gm_quic_t *q = fl->buf;
  if (gm_quic_initial (payload, len, q) != GM_OK)
    return GM_FLOW_QUIC; /* 0-RTT, a corrupted or foreign packet: the next Initial may do */
  gm_rv_t rv = gm_tls_hello (q->crypto, q->have, 'q', out);
  return rv == GM_OK ? flow_end (fl, GM_FLOW_DONE) : rv == GM_MORE ? GM_FLOW_QUIC : flow_end (fl, GM_FLOW_NONE);
}
