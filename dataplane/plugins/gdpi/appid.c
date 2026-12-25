/*
 * Application of a TLS, QUIC, DNS or DHCP flow from Gencore's metadata (DPI-11, ADR-0137).
 *
 * Gencore's own code: the port rules are the IANA assignments, the rest uses nDPI's public API.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <string.h>

#include "appid.h"

/* The protocol TLS over TCP carries, by its well-known port (IANA): SMTP submission over TLS
 * (465, and 587 when it starts with TLS), IMAP over TLS (993), POP3 over TLS (995). */
static u_int16_t
appid_tls_master (uint16_t sport, uint16_t dport)
{
  if (sport == 465 || dport == 465 || sport == 587 || dport == 587)
    return NDPI_PROTOCOL_MAIL_SMTPS;
  if (sport == 993 || dport == 993)
    return NDPI_PROTOCOL_MAIL_IMAPS;
  if (sport == 995 || dport == 995)
    return NDPI_PROTOCOL_MAIL_POPS;
  return NDPI_PROTOCOL_TLS;
}

/* Fills *p as nDPI reports a flow: app over master, or the protocol alone when there is no
 * application (master unknown, app the protocol). */
static void
appid_set (struct ndpi_detection_module_struct *nd, ndpi_protocol *p, u_int16_t master, u_int16_t app,
	   ndpi_protocol_category_t category, ndpi_protocol_breed_t breed)
{
  memset (p, 0, sizeof (*p));
  if (app != NDPI_PROTOCOL_UNKNOWN && app != master)
    {
      p->proto.master_protocol = master;
      p->proto.app_protocol = app;
    }
  else
    {
      p->proto.master_protocol = NDPI_PROTOCOL_UNKNOWN;
      p->proto.app_protocol = master;
    }
  p->category = category;
  p->category = ndpi_get_proto_category (nd, *p);
  p->breed = breed != NDPI_PROTOCOL_UNRATED ? breed : ndpi_get_proto_breed (nd, p->proto.app_protocol);
  p->state = NDPI_STATE_CLASSIFIED;
}

/* Tor's TLS client hellos carry a made-up server name, "www." and random characters and ".com"
 * or ".net" (Tor's "fake hostname" for its link handshake). nDPI's public DGA check judges the
 * randomness. */
static int
appid_tor_name (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf, const char *host)
{
  size_t n = strlen (host);
  if (n < 9 || strncmp (host, "www.", 4) || (strcmp (host + n - 4, ".com") && strcmp (host + n - 4, ".net")))
    return 0;
  return ndpi_check_dga_name (nd, nf, (char *) host, 1, 0, 0) != 0;
}

/* The protocol a TLS hello continues when nDPI's own dissector already named the flow in clear
 * text: mail and FTP after STARTTLS/AUTH TLS (RFC 3207, 2595, 4217), Remote Desktop after its
 * negotiation. NDPI_PROTOCOL_UNKNOWN when it named nothing of the kind. */
static u_int16_t
appid_tls_upgrade (struct ndpi_flow_struct *nf)
{
  switch (nf ? ndpi_get_flow_appprotocol (nf) : NDPI_PROTOCOL_UNKNOWN)
    {
    case NDPI_PROTOCOL_MAIL_SMTP:
    case NDPI_PROTOCOL_MAIL_SMTPS:
      return NDPI_PROTOCOL_MAIL_SMTPS;
    case NDPI_PROTOCOL_MAIL_POP:
    case NDPI_PROTOCOL_MAIL_POPS:
      return NDPI_PROTOCOL_MAIL_POPS;
    case NDPI_PROTOCOL_MAIL_IMAP:
    case NDPI_PROTOCOL_MAIL_IMAPS:
      return NDPI_PROTOCOL_MAIL_IMAPS;
    case NDPI_PROTOCOL_FTP_CONTROL:
    case NDPI_PROTOCOL_FTPS:
      return NDPI_PROTOCOL_FTPS;
    case NDPI_PROTOCOL_RDP:
      return NDPI_PROTOCOL_RDP;
    default:
      return NDPI_PROTOCOL_UNKNOWN;
    }
}

/* Gencore's addition to its LGPL-core libndpi (dataplane/ndpi/gencore_lgpl_core.c): nDPI's
 * list of certificate subjects. */
u_int16_t gencore_match_cert_subject (struct ndpi_detection_module_struct *ndpi_struct, const char *dn,
				      u_int dn_len);

/* Fills *p for a TLS or DTLS flow that its certificate named (or not): the first subjectAltName
 * DNS name nDPI's host lists know, in the certificate's order, else the subject on nDPI's list
 * of certificate subjects, the order nDPI 5.0's TLS dissector tried them in (only when the
 * client hello's name matched nothing). */
static void
appid_from_cert (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf, u_int16_t master,
		 const gm_hello_t *h, ndpi_protocol *p)
{
  ndpi_protocol_match_result m;
  memset (&m, 0, sizeof (m));
  for (const char *n = h->names; *n && m.protocol_id == NDPI_PROTOCOL_UNKNOWN; n += strlen (n) + 1)
    {
      memset (&m, 0, sizeof (m));
      ndpi_match_host_subprotocol (nd, nf, (char *) n, (u_int) strlen (n), &m, master, 0);
    }
  if (m.protocol_id == NDPI_PROTOCOL_UNKNOWN && h->subject[0])
    {
      u_int16_t app = gencore_match_cert_subject (nd, h->subject, (u_int) strlen (h->subject));
      if (app != NDPI_PROTOCOL_UNKNOWN)
	{
	  appid_set (nd, p, master, app, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED, NDPI_PROTOCOL_UNRATED);
	  return;
	}
    }
  int mail = master == NDPI_PROTOCOL_MAIL_SMTPS || master == NDPI_PROTOCOL_MAIL_POPS ||
	     master == NDPI_PROTOCOL_MAIL_IMAPS;
  appid_set (nd, p, master, (u_int16_t) m.protocol_id, mail ? NDPI_PROTOCOL_CATEGORY_UNSPECIFIED : m.protocol_category,
	     m.protocol_breed);
}

/* gdpi_appid_from_meta; with fl, a TLS or DTLS hello whose name matches nothing leaves the
 * flow waiting for the server's certificate (gm_flow_cert) and returns 0. */
static int
appid_meta (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf, gm_flow_t *fl,
	    const gm_hello_t *h, uint16_t sport, uint16_t dport, ndpi_protocol *p)
{
  u_int16_t master;
  switch (h->kind)
    {
    case 'u':
      /* A DTLS flow nDPI has named (STUN, RTP carrying DTLS) stays nDPI's. */
      if (nf && (ndpi_get_flow_appprotocol (nf) != NDPI_PROTOCOL_UNKNOWN ||
		 ndpi_get_flow_masterprotocol (nf) != NDPI_PROTOCOL_UNKNOWN))
	return 0;
      master = NDPI_PROTOCOL_DTLS;
      break;
    case 't':
      master = appid_tls_upgrade (nf);
      if (master == NDPI_PROTOCOL_RDP)
	{
	  /* Remote Desktop inside TLS, as nDPI names it. */
	  appid_set (nd, p, NDPI_PROTOCOL_TLS, NDPI_PROTOCOL_RDP, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED,
		     NDPI_PROTOCOL_UNRATED);
	  return 1;
	}
      if (master == NDPI_PROTOCOL_UNKNOWN)
	master = appid_tls_master (sport, dport);
      break;
    case 'q':
      master = NDPI_PROTOCOL_QUIC;
      break;
    case 'd':
      /* nDPI's default (dns.subclassification off): DNS whatever the name, category Network.
       * The name still goes through the host match for its risks. */
      if (h->host[0])
	{
	  ndpi_protocol_match_result m;
	  ndpi_match_host_subprotocol (nd, nf, (char *) h->host, (u_int) strlen (h->host), &m, NDPI_PROTOCOL_DNS,
				       0);
	}
      appid_set (nd, p, NDPI_PROTOCOL_DNS, NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED,
		 NDPI_PROTOCOL_UNRATED);
      return 1;
    case 'h':
      /* A DHCP host name is the client's own, not a service: no application from it. */
      appid_set (nd, p, NDPI_PROTOCOL_DHCP, NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED,
		 NDPI_PROTOCOL_UNRATED);
      return 1;
    default:
      return 0;
    }
  ndpi_protocol_match_result m;
  memset (&m, 0, sizeof (m));
  if (h->host[0])
    ndpi_match_host_subprotocol (nd, nf, (char *) h->host, (u_int) strlen (h->host), &m, master,
				 0 /* gdpi records the result */);
  if (m.protocol_id == NDPI_PROTOCOL_UNKNOWN)
    {
      /* No name match: DNS over TLS on its port (RFC 7858, 853) and DNS over QUIC by its ALPN
       * (RFC 9250, "doq", and "doq-i" drafts); AnyDesk announces itself in ALPN ("anydesk/<version>"); Tor by its
       * made-up names. */
      if ((h->kind == 't' && (sport == 853 || dport == 853)) || (h->kind == 'q' && !strncmp (h->alpn, "doq", 3)))
	m.protocol_id = NDPI_PROTOCOL_DOH_DOT;
      else if (!strncmp (h->alpn, "anydesk/", 8))
	m.protocol_id = NDPI_PROTOCOL_ANYDESK;
      else if (h->kind == 't' && h->host[0] && appid_tor_name (nd, nf, h->host))
	m.protocol_id = NDPI_PROTOCOL_TOR;
    }
  /* Nothing named a TLS (TCP) or DTLS flow, not even a category (nDPI 5.0 classified the flow
   * at its hello then): its certificate may (TLS 1.2 and older, DPI-12). */
  if (m.protocol_id == NDPI_PROTOCOL_UNKNOWN && m.protocol_category == NDPI_PROTOCOL_CATEGORY_UNSPECIFIED && fl &&
      (h->kind == 't' || h->kind == 'u'))
    {
      gm_flow_cert (fl, h->kind, master);
      return 0;
    }
  /* A named service over the protocol ("TLS.YouTube"), else the protocol alone. The match's
   * category and breed include nDPI's custom categories; mail keeps the mail category, as in
   * nDPI. */
  int mail = master == NDPI_PROTOCOL_MAIL_SMTPS || master == NDPI_PROTOCOL_MAIL_POPS ||
	     master == NDPI_PROTOCOL_MAIL_IMAPS;
  appid_set (nd, p, master, (u_int16_t) m.protocol_id,
	     mail ? NDPI_PROTOCOL_CATEGORY_UNSPECIFIED : m.protocol_category, m.protocol_breed);
  return 1;
}

int
gdpi_appid_from_meta (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf,
		      const gm_hello_t *h, uint16_t sport, uint16_t dport, ndpi_protocol *p)
{
  if (h->kind == 'c')
    return 0;
  return appid_meta (nd, nf, 0, h, sport, dport, p);
}

int
gdpi_appid_pending (struct ndpi_detection_module_struct *nd, gm_flow_t *fl, ndpi_protocol *p)
{
  if (!gdpi_appid_waiting (fl))
    return 0;
  appid_set (nd, p, fl->tag, NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED, NDPI_PROTOCOL_UNRATED);
  gm_flow_free (fl);
  fl->state = GM_FLOW_NONE;
  return 1;
}

/* A QUIC long-header packet (RFC 8999 §5.1, the invariants every version keeps): the form bit,
 * a version, and connection ids of at most 20 bytes that fit. The version must be one in use:
 * 1 and 2 (RFC 9000, RFC 9369), the IETF drafts (0xff0000xx), mvfst's (0xfaceb0xx), Google's
 * (Q0dd, T0dd), 0 for a version negotiation, or a reserved 0x?a?a?a?a (RFC 9000 §15) that
 * forces one. Also Google QUIC's public header with a version (up to Q043). waiting: the
 * extractors have not given up on the flow. */
static int
appid_quic_packet (const uint8_t *b, size_t len, int waiting)
{
  if (len >= 13 && (b[0] & 0x89) == 0x09 && b[9] == 'Q' && b[10] == '0') /* gQUIC public header */
    return 1;
  if (len < 7 || !(b[0] & 0x80))
    return 0;
  uint32_t v = (uint32_t) b[1] << 24 | (uint32_t) b[2] << 16 | (uint32_t) b[3] << 8 | b[4];
  int known = v == 0 || v == 1 || v == 0x6b3343cfu || (v >> 8) == 0xff0000u || (v >> 8) == 0xfaceb0u ||
	      (v & 0x0f0f0f0fu) == 0x0a0a0a0au ||
	      ((b[1] == 'Q' || b[1] == 'T') && b[2] == '0' && b[3] >= '0' && b[3] <= '9');
  if (!known)
    return 0;
  /* A version the extractors decrypt: while they may still see an Initial (0-RTT and other
   * packets can come first), wait for its name. */
  if (waiting && gm_quic_version_decrypted (v))
    return 0;
  if (b[1] == 'Q' && b[2] == '0' && b[3] == '4' && b[4] <= '6')
    return 1; /* Q046: its own lengths byte, not parsed */
  if (v && !(b[0] & 0x40))
    return 0; /* the fixed bit, in every version but a version negotiation */
  size_t dcid = b[5];
  if (dcid > 20 || 6 + dcid >= len)
    return 0;
  size_t scid = b[6 + dcid];
  return scid <= 20 && 7 + dcid + scid <= len;
}

/* A TLS record (RFC 8446 §5.1): content type 20 to 23, version 3.0 to 3.4 (0x0300 to 0x0304,
 * the record layer of every TLS version), a length of at most 2^14 + 2048 bytes. A flow seen
 * after its hello (a session older than the flow table, a failover) still shows its records. */
static int
appid_tls_record (const uint8_t *b, size_t len)
{
  if (len < 5 || b[0] < 20 || b[0] > 23 || b[1] != 3 || b[2] > 4)
    return 0;
  size_t n = (size_t) b[3] << 8 | b[4];
  return n && n <= 18432;
}

/* A DTLS record (RFC 6347 §4.1, RFC 9147): content type 20 to 25, version DTLS 1.0 (0xfeff),
 * 1.2 (0xfefd, also in DTLS 1.3's records) or OpenSSL's pre-standard 0x0100 (still used by
 * Cisco AnyConnect), and a length within the datagram. */
static int
appid_dtls_record (const uint8_t *b, size_t len)
{
  if (len < 13 || b[0] < 20 || b[0] > 25 ||
      !((b[1] == 0xfe && (b[2] == 0xff || b[2] == 0xfd)) || (b[1] == 0x01 && b[2] == 0x00)))
    return 0;
  size_t n = (size_t) b[11] << 8 | b[12];
  return n && 13 + n <= len;
}

/* UDP that the removed dissectors classified without a name: a DHCP message without a host
 * name; multicast DNS (5353) and LLMNR (5355), DNS messages on their own ports (RFC 6762,
 * RFC 4795); QUIC whose client hello the extractors do not read (a version negotiation, a
 * version they do not decrypt, a flow seen after its Initials); DTLS, when nDPI has not named the
 * flow (a STUN or RTP flow carrying DTLS stays nDPI's). waiting: the extractors may still find
 * a client hello. */
static int
appid_udp (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf, uint16_t sport, uint16_t dport,
	   const uint8_t *payload, size_t len, int waiting, ndpi_protocol *p)
{
  u_int16_t proto = NDPI_PROTOCOL_UNKNOWN;
  if ((sport == 67 || sport == 68) && (dport == 67 || dport == 68))
    {
      gm_dhcp_t d;
      if (!gm_dhcp (payload, len, &d))
	proto = NDPI_PROTOCOL_DHCP;
    }
  else if (sport == 5353 || dport == 5353 || sport == 5355 || dport == 5355)
    {
      gm_dns_t m;
      if (!gm_dns (payload, len, &m))
	proto = sport == 5353 || dport == 5353 ? NDPI_PROTOCOL_MDNS : NDPI_PROTOCOL_LLMNR;
    }
  else if (appid_quic_packet (payload, len, waiting))
    proto = NDPI_PROTOCOL_QUIC;
  else if (appid_dtls_record (payload, len) && nf && ndpi_get_flow_appprotocol (nf) == NDPI_PROTOCOL_UNKNOWN &&
	   ndpi_get_flow_masterprotocol (nf) == NDPI_PROTOCOL_UNKNOWN)
    proto = NDPI_PROTOCOL_DTLS;
  if (proto == NDPI_PROTOCOL_UNKNOWN)
    return 0;
  appid_set (nd, p, proto, NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED, NDPI_PROTOCOL_UNRATED);
  return 1;
}

int
gdpi_appid_packet (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf, gm_flow_t *fl, int dir,
		   uint8_t proto, uint16_t sport, uint16_t dport, uint32_t seq, const uint8_t *payload, size_t len,
		   gm_hello_t *h, int *named, ndpi_protocol *p)
{
  *named = 0;
  if (!len)
    return 0;
  if (fl->state < GM_FLOW_DONE)
    {
      int cert = fl->state == GM_FLOW_CERT;
      gm_flow_state_t s = gm_feed (fl, dir, proto, sport, dport, seq, payload, len, h);
      u_int16_t master = fl->tag;
      if (s == GM_FLOW_DONE && h->kind == 'c')
	{
	  /* The certificate: its name is the flow's when the hello had none. Without a hello
	   * (tag 0): TLS, or the mail protocol on its TLS port; DTLS. */
	  *named = 2;
	  if (!master)
	    {
	      /* A flow nDPI has named (STUN or RTP carrying DTLS) stays nDPI's. */
	      if (nf && (ndpi_get_flow_appprotocol (nf) != NDPI_PROTOCOL_UNKNOWN ||
			 ndpi_get_flow_masterprotocol (nf) != NDPI_PROTOCOL_UNKNOWN))
		return 0;
	      master = proto == 17 ? NDPI_PROTOCOL_DTLS : appid_tls_master (sport, dport);
	    }
	  appid_from_cert (nd, nf, master, h, p);
	  return 1;
	}
      if (cert && master)
	{
	  if (s == GM_FLOW_CERT)
	    return 0;
	  /* No certificate to read (TLS 1.3, a resumed session): the protocol alone. */
	  appid_set (nd, p, master, NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED, NDPI_PROTOCOL_UNRATED);
	  return 1;
	}
      if (s == GM_FLOW_DONE)
	{
	  *named = 1;
	  return appid_meta (nd, nf, fl, h, sport, dport, p);
	}
    }
  /* Nothing named: the record layers, unless the extractors are collecting a hello. */
  int waiting = fl->state < GM_FLOW_DONE;
  if (proto == 17)
    return fl->state != GM_FLOW_QUIC && fl->state != GM_FLOW_CERT &&
	   appid_udp (nd, nf, sport, dport, payload, len, waiting, p);
  if (proto != 6 || fl->state == GM_FLOW_TLS || fl->state == GM_FLOW_CERT || !appid_tls_record (payload, len) ||
      ndpi_get_flow_appprotocol (nf) != NDPI_PROTOCOL_UNKNOWN || ndpi_get_flow_masterprotocol (nf) != NDPI_PROTOCOL_UNKNOWN)
    return 0;
  /* TLS records without a hello: TLS, or the mail protocol on its TLS port. */
  appid_set (nd, p, appid_tls_master (sport, dport), NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_CATEGORY_UNSPECIFIED,
	     NDPI_PROTOCOL_UNRATED);
  return 1;
}
