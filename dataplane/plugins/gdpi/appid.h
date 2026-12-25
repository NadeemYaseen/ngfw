/*
 * Application of a TLS, QUIC, DNS or DHCP flow from Gencore's metadata (DPI-11, ADR-0137).
 *
 * gdpi links nDPI 6's LGPL core, built without the TLS, QUIC, DNS and DHCP dissectors (ntop's
 * dual licence). For these protocols the flow's name comes from Gencore's extractors (meta.h,
 * ADR-0128), and nDPI's public host matching turns it into the application, category and
 * breed, as nDPI 5.0's dissectors did with their own names, with nDPI's default configuration
 * (TLS and QUIC sub-classified by name, DNS not).
 *
 * Plain C with no VPP dependency, so the classification comparison (dataplane/test/appid_dump.c)
 * runs the same code as gdpi's node.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gdpi_appid_h
#define included_gdpi_appid_h

#include <ndpi/ndpi_api.h>

#include "meta.h"

/*
 * One packet of a flow that is still classifying, before nDPI sees it: feeds Gencore's
 * extractors (gm_feed, same arguments: dir 0 from the initiator, ports and seq in host order,
 * payload the L4 payload) and decides whether they classify the flow.
 *
 * Returns 1 when the flow is classified: *p is filled (state NDPI_STATE_CLASSIFIED) and nDPI
 * need not see the packet. *named is set to 1 when the extractors produced their result on this
 * packet (*h then holds the host name and JA4, which the caller keeps, ADR-0128), whether or not
 * the flow is classified; 2 when the server's certificate named it (DPI-12, below). nf is the flow's nDPI state: the host match may mark risks on it (a
 * risky domain, a punycode name), as nDPI's dissectors did.
 */
int gdpi_appid_packet (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf, gm_flow_t *fl,
		       int dir, uint8_t proto, uint16_t sport, uint16_t dport, uint32_t seq,
		       const uint8_t *payload, size_t len, gm_hello_t *h, int *named, ndpi_protocol *p);

/*
 * The classification of an extractor result h (gm_feed returned GM_FLOW_DONE) on a flow between
 * sport and dport (host order). Returns 1 and fills *p for kinds 't', 'q', 'd' and 'h'; 0 for
 * anything else.
 */
int gdpi_appid_from_meta (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf,
			  const gm_hello_t *h, uint16_t sport, uint16_t dport, ndpi_protocol *p);

/*
 * TLS 1.2 and older and DTLS send the server's certificate in the clear (DPI-12). When a TLS or
 * DTLS client hello's name matches nothing, gdpi_appid_packet returns 0 and the flow waits for
 * the certificate (gdpi_appid_waiting): nDPI need not see its packets. On the certificate it
 * classifies the flow by the first of its subjectAltName DNS names nDPI's host lists know, and
 * sets *named to 2 (*h's host is the certificate's name, the flow's when the hello had none);
 * without one (TLS 1.3, a resumed session), as the protocol alone.
 */
static inline int
gdpi_appid_waiting (const gm_flow_t *fl)
{
  return fl->state == GM_FLOW_CERT && fl->tag; /* tag 0: a certificate without a hello, nDPI's too */
}

/*
 * The flow ends, or reaches the packet limit, while it waits for the certificate: returns 1 with
 * *p the protocol the hello named (TLS, a mail protocol over TLS, DTLS) and stops waiting; 0
 * when the flow is not waiting.
 */
int gdpi_appid_pending (struct ndpi_detection_module_struct *nd, gm_flow_t *fl, ndpi_protocol *p);

#endif /* included_gdpi_appid_h */
