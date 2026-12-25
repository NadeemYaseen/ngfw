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
 * the flow is classified. nf is the flow's nDPI state: the host match may mark risks on it (a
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

#endif /* included_gdpi_appid_h */
