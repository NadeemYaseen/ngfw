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

/* What a flow's first client message says: a TLS or QUIC client hello, a DNS query or a DHCP
 * request. */
typedef struct
{
  char kind;		       /* 't' TLS over TCP, 'q' QUIC, 'd' DNS, 'h' DHCP, 0 none */
  char host[GM_HOST_MAX + 1];  /* SNI (lower case), DNS query name, DHCP host name; or "" */
  char alpn[GM_ALPN_MAX + 1];  /* TLS/QUIC: first ALPN protocol, or "" */
  char ja4[GM_JA4_LEN + 1];    /* TLS/QUIC: JA4 (FoxIO, BSD-3-Clause specification) */
  uint16_t version; /* TLS/QUIC: highest offered (supported_versions, else the hello's) */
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
 * A TLS client hello: data starts at a TLS record header (TCP, transport 't') or at the
 * handshake header (QUIC CRYPTO data, 'q'; DTLS is not parsed). GM_MORE when the hello is cut.
 */
gm_rv_t gm_tls_hello (const uint8_t *data, size_t len, char transport, gm_hello_t *out);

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
  GM_FLOW_DONE, /* result ready (hello filled) */
  GM_FLOW_NONE, /* nothing to extract on this flow */
} gm_flow_state_t;

typedef struct
{
  uint8_t state;     /* gm_flow_state_t */
  uint8_t packets;   /* packets with payload fed */
  uint8_t dir;	     /* the direction the hello comes from */
  uint16_t len;	     /* TCP: bytes in buf */
  uint32_t next_seq; /* TCP: the sequence number expected next */
  void *buf;	     /* TCP: uint8_t[GM_BUF_MAX]; QUIC: gm_quic_t */
} gm_flow_t;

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
