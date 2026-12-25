/*
 * Application of a TLS, QUIC, DNS or DHCP flow from Gencore's metadata (DPI-11, ADR-0137).
 *
 * gdpi links nDPI 6's LGPL core, built without the TLS, QUIC, DNS and DHCP dissectors (ntop's
 * dual licence). For these four protocols the flow's name comes from Gencore's extractors
 * (meta.h, ADR-0128), and nDPI's public host matching turns it into the application, category
 * and breed, as nDPI 5.0's dissectors did with their own names.
 *
 * Plain C with no VPP dependency, so the classification comparison (dataplane/test) builds it.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gdpi_appid_h
#define included_gdpi_appid_h

#include <ndpi/ndpi_api.h>

#include "meta.h"

/*
 * The classification of a flow whose extractor result is h (gm_feed returned GM_FLOW_DONE).
 * Returns 1 and fills *p (state NDPI_STATE_CLASSIFIED) for kinds 't', 'q', 'd' and 'h'; 0 for
 * anything else, and the flow stays with nDPI. nf is the flow's nDPI state: the match may mark
 * risks on it (a risky domain, a punycode name), as nDPI's dissectors did.
 */
int gdpi_appid_from_meta (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf,
			  const gm_hello_t *h, ndpi_protocol *p);

#endif /* included_gdpi_appid_h */
