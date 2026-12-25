/*
 * Gencore metadata extractors (DPI-08, ADR-0128): TLS and QUIC client hellos (SNI, ALPN, JA4),
 * DNS queries and answers, DHCP client options. Gencore's own code, so gdpi does not depend on
 * nDPI's dual-licensed dissectors for them.
 *
 * Plain C with no VPP dependency, so the unit tests, the comparison with nDPI and the fuzz
 * targets build it alone. Every parser reads only within the length it is given; none
 * allocates except gm_feed's per-flow buffer, through the hooks in gm_alloc_fn/gm_free_fn.
 * Crypto (QUIC Initial keys and AES-GCM, JA4's SHA-256) is OpenSSL's libcrypto (Apache-2.0).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gdpi_meta_h
#define included_gdpi_meta_h

#include <stddef.h>
#include <stdint.h>

#define GM_HOST_MAX 255	 /* longest DNS name, also the SNI and DHCP host name cap */
#define GM_ALPN_MAX 32	 /* first ALPN protocol kept, longer ones cut */
#define GM_JA4_LEN  36	 /* "t13d1516h2_8daaf6152771_02713d6af862" */
#define GM_BUF_MAX  16384 /* client hello bytes kept per flow while it is reassembled */
#define GM_DNS_ADDRS 8	 /* answer addresses kept per response */
#define GM_NAMES_MAX 1024 /* server certificate names kept (gm_hello_t.names) */
#define GM_SUBJECT_MAX 512 /* server certificate subject kept (gm_hello_t.subject) */

/* What a flow's first client message says: a TLS or QUIC client hello, a DNS query or a DHCP
 * request. */
typedef struct
{
  char kind;		       /* 't' TLS over TCP, 'q' QUIC, 'u' DTLS, 'd' DNS, 'h' DHCP, 'c' a
				  server certificate (gm_flow_cert), 0 none */
  char host[GM_HOST_MAX + 1];  /* SNI (lower case), DNS query name, DHCP host name; 'c': the
				  subject's common name, else the first DNS name; or "" */
  char alpn[GM_ALPN_MAX + 1];  /* TLS/QUIC/DTLS: first ALPN protocol, or "" */
  char ja4[GM_JA4_LEN + 1];    /* TLS/QUIC/DTLS: JA4 (FoxIO, BSD-3-Clause specification) */
  uint16_t version; /* TLS/QUIC/DTLS: highest offered (supported_versions, else the hello's);
		       'c': the version the server chose */
  /* 'c': the certificate's subjectAltName DNS names in order, lower case, each ended by a NUL,
   * the list by an empty name; names that do not fit are left out. */
  char names[GM_NAMES_MAX];
  /* 'c': the certificate's subject as "C=US, O=Example, CN=example.com": its CN, C, L, ST, O and
   * OU attributes in order, each value cut to 63 characters; attributes that are not printable
   * ASCII, or do not fit, are left out. */
  char subject[GM_SUBJECT_MAX];
} gm_hello_t;

/* Results of gm_tls_hello and gm_quic_initial. */
typedef enum
{
  GM_OK = 0,	/* parsed */
  GM_MORE = 1,	/* valid so far, more bytes are needed */
  GM_NOT = 2,	/* not this protocol */
  GM_BAD = 3,	/* this protocol, malformed */
} gm_rv_t;

/*
 * A TLS client hello: data starts at a TLS record header (TCP, transport 't'), at a DTLS record
 * header (one datagram, 'u'; the hello in one fragment) or at the handshake header (QUIC CRYPTO
 * data, 'q'). GM_MORE when the hello is cut.
 */
gm_rv_t gm_tls_hello (const uint8_t *data, size_t len, char transport, gm_hello_t *out);

/*
 * The server's first flight of TLS 1.2 and older (and DTLS 1.2 and older), whose certificate
 * travels in the clear: data starts at a TLS record header (transport 't') or holds handshake
 * messages with 4-byte headers ('h', DTLS after reassembly). It must begin with the ServerHello;
 * GM_OK when the first certificate of the Certificate message is complete: out->kind 'c', the
 * subject's common name in out->host, its subjectAltName DNS names in out->names and the subject
 * in out->subject. GM_NOT when
 * the server chose TLS 1.3 or DTLS 1.3 (the certificate is encrypted), resumes a session or sends
 * no certificate; GM_MORE when cut.
 */
gm_rv_t gm_tls_server (const uint8_t *data, size_t len, char transport, gm_hello_t *out);

/*
 * QUIC: one UDP payload, a client Initial (QUIC v1, RFC 9001; v2, RFC 9369; drafts 22 to 32
 * and mvfst's, still seen from old clients) possibly coalesced with other packets. Removes
 * header protection, decrypts it with the keys derived from the first Initial's destination
 * connection id (RFC 9001 §5.2: they stay when the client changes its destination id; after a
 * Retry the new id's are tried), and copies its CRYPTO frames into crypto[] at their offsets;
 * have is the number of contiguous bytes from offset 0 so far. Start from a zeroed gm_quic_t
 * and pass the same one for every Initial of the flow.
 */
typedef struct
{
  uint8_t crypto[GM_BUF_MAX];
  uint8_t have_mask[GM_BUF_MAX / 8]; /* bytes of crypto[] received */
  uint32_t have;
  uint8_t dcid[20]; /* the first Initial's destination connection id */
  uint8_t dcid_len;
} gm_quic_t;
gm_rv_t gm_quic_initial (const uint8_t *data, size_t len, gm_quic_t *q);
/* Whether gm_quic_initial decrypts this QUIC version. */
int gm_quic_version_decrypted (uint32_t version);

/*
 * Google QUIC (gQUIC) versions Q020 to Q046, whose client hello (CHLO) travels in the clear: one
 * UDP payload. GM_OK with kind 'q', the SNI and the first ALPN tag (no JA4, the message is not
 * TLS); GM_NOT when the payload is not such a packet or carries no complete CHLO tag table.
 */
gm_rv_t gm_gquic_chlo (const uint8_t *data, size_t len, gm_hello_t *out);

/* DNS: one message (UDP payload, or a TCP payload after its 2-byte length). */
typedef struct
{
  char qname[GM_HOST_MAX + 1]; /* lower case, no trailing dot; "" for the root */
  uint16_t qtype;
  uint8_t response;
  uint8_t rcode;
  uint8_t n_addrs;		       /* A and AAAA answers kept, in order */
  uint8_t addr_len[GM_DNS_ADDRS];      /* 4 or 16 */
  uint8_t addr[GM_DNS_ADDRS][16];
  uint32_t ttl_min;		       /* lowest TTL of the kept answers */
  char cname[GM_HOST_MAX + 1];	       /* last CNAME target in the chain, or "" */
} gm_dns_t;
int gm_dns (const uint8_t *data, size_t len, gm_dns_t *out); /* 0 when parsed */

/* DHCPv4: one BOOTP message with the DHCP magic cookie. */
typedef struct
{
  uint8_t op;	    /* 1 BOOTREQUEST (from a client), 2 BOOTREPLY */
  uint8_t msg_type; /* option 53, 0 when absent */
  uint8_t chaddr[6];
  uint32_t ciaddr; /* the client's address (renewals, inform), network order */
  uint32_t yiaddr; /* the address a server gives (offer, ack), network order */
  char hostname[GM_HOST_MAX + 1]; /* option 12, else the FQDN of option 81 */
  char vendor[GM_HOST_MAX + 1];	  /* option 60 vendor class */
  uint8_t prl[64];		  /* option 55 parameter request list, in order */
  uint8_t n_prl;
  uint32_t requested_ip; /* option 50, network order, 0 when absent */
} gm_dhcp_t;
int gm_dhcp (const uint8_t *data, size_t len, gm_dhcp_t *out); /* 0 when parsed */

/*
 * Per-flow driver used by gdpi: feed the payload of each packet before classification ends;
 * it finds a client hello over TCP (reassembled in order from the first client bytes) or QUIC
 * and reports when it has one. Small when idle; a buffer is allocated only while a TCP hello
 * spans segments or a QUIC hello spans Initials, and freed by gm_flow_free.
 */
typedef enum
{
  GM_FLOW_NEW = 0,
  GM_FLOW_TLS,	/* TCP, collecting a client hello */
  GM_FLOW_QUIC, /* UDP, collecting a client hello */
  GM_FLOW_CERT, /* after a TLS or DTLS client hello: collecting the server's certificate */
  GM_FLOW_DONE, /* result ready (hello filled) */
  GM_FLOW_NONE, /* nothing to extract on this flow */
} gm_flow_state_t;

typedef struct
{
  uint8_t state;     /* gm_flow_state_t */
  uint8_t packets;   /* packets with payload fed */
  uint8_t dir;	     /* the direction the hello (GM_FLOW_CERT: the certificate) comes from */
  uint8_t proto;     /* GM_FLOW_CERT: 6 or 17 */
  uint16_t len;	     /* TCP: bytes in buf */
  uint16_t tag;	     /* the caller's while GM_FLOW_CERT (gdpi: the protocol the hello named) */
  uint32_t next_seq; /* TCP: the sequence number expected next */
  void *buf;	     /* TCP: uint8_t[GM_BUF_MAX]; QUIC: gm_quic_t; DTLS certificate: gm_dtls_t */
} gm_flow_t;

/* DTLS handshake reassembly (RFC 6347 §4.2.3): the server's messages from its ServerHello on,
 * with TLS's 4-byte headers, at the offsets their lengths give. */
#define GM_DTLS_MSGS 8
typedef struct
{
  uint8_t hs[GM_BUF_MAX];
  uint8_t have_mask[GM_BUF_MAX / 8];
  uint32_t have;		    /* contiguous bytes from 0 */
  uint32_t off[GM_DTLS_MSGS + 1];   /* message k starts at off[k]; ~0 not known yet */
  uint16_t first_seq;		    /* message_seq of the ServerHello */
  uint8_t started;
} gm_dtls_t;

/*
 * After gm_feed returned GM_FLOW_DONE for a TLS ('t') or DTLS ('u') client hello: collect the
 * certificate the other side sends (TLS 1.2 and older), then gm_feed returns GM_FLOW_DONE again
 * with kind 'c', or GM_FLOW_NONE when there is none. tag is kept for the caller. gm_feed also
 * collects a certificate by itself, with tag 0, when a flow's first TLS or DTLS bytes are the
 * server's ServerHello or Certificate (the client hello was not seen).
 */
void gm_flow_cert (gm_flow_t *fl, char kind, uint16_t tag);

/* Allocation hooks (default malloc/free); gdpi sets clib_mem ones. */
extern void *(*gm_alloc_fn) (size_t);
extern void (*gm_free_fn) (void *);

/*
 * One packet of the flow. dir: 0 from the flow's initiator, 1 from the responder. Either side
 * may send the hello (a flow first seen after its SYN has them swapped); once one starts, the
 * other side is not parsed. proto 6 or 17; sport and dport of the packet, host order (53 is
 * DNS over UDP or TCP, UDP 67/68 DHCP). seq: the TCP sequence number (ignored for UDP).
 * Returns the new state; on GM_FLOW_DONE (once per flow) *out holds the result.
 */
gm_flow_state_t gm_feed (gm_flow_t *fl, int dir, uint8_t proto, uint16_t sport, uint16_t dport,
			 uint32_t seq, const uint8_t *payload, size_t len, gm_hello_t *out);
void gm_flow_free (gm_flow_t *fl);

/* Packets with payload after which a flow without a result is given up. */
#define GM_FLOW_PACKETS 8

#endif /* included_gdpi_meta_h */
