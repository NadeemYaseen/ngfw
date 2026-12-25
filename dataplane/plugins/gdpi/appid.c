/*
 * Application of a TLS, QUIC, DNS or DHCP flow from Gencore's metadata (DPI-11, ADR-0137).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <string.h>

#include "appid.h"

int
gdpi_appid_from_meta (struct ndpi_detection_module_struct *nd, struct ndpi_flow_struct *nf,
		      const gm_hello_t *h, ndpi_protocol *p)
{
  u_int16_t master;
  switch (h->kind)
    {
    case 't':
      master = NDPI_PROTOCOL_TLS;
      break;
    case 'q':
      master = NDPI_PROTOCOL_QUIC;
      break;
    case 'd':
      master = NDPI_PROTOCOL_DNS;
      break;
    case 'h':
      master = NDPI_PROTOCOL_DHCP;
      break;
    default:
      return 0;
    }
  ndpi_protocol_match_result m;
  memset (&m, 0, sizeof (m));
  memset (p, 0, sizeof (*p));
  /* A DHCP host name is the client's own, not a service: no application from it. */
  if (h->host[0] && master != NDPI_PROTOCOL_DHCP)
    ndpi_match_host_subprotocol (nd, nf, (char *) h->host, (u_int) strlen (h->host), &m, master,
				 0 /* gdpi records the result */);
  if (m.protocol_id != NDPI_PROTOCOL_UNKNOWN)
    {
      /* A named service over the protocol: "TLS.YouTube", "DNS.Google". */
      p->proto.master_protocol = master;
      p->proto.app_protocol = (u_int16_t) m.protocol_id;
    }
  else
    {
      /* As nDPI reports an unmatched name: the protocol alone, as the application. */
      p->proto.master_protocol = NDPI_PROTOCOL_UNKNOWN;
      p->proto.app_protocol = master;
    }
  /* The match's category and breed include custom categories (category files). DNS takes its
   * own whatever the name, as in nDPI. */
  if (master != NDPI_PROTOCOL_DNS && m.protocol_category != NDPI_PROTOCOL_CATEGORY_UNSPECIFIED)
    p->category = m.protocol_category;
  p->category = ndpi_get_proto_category (nd, *p);
  u_int16_t b = p->proto.master_protocol == NDPI_PROTOCOL_DNS ? NDPI_PROTOCOL_DNS : p->proto.app_protocol;
  p->breed = master != NDPI_PROTOCOL_DNS && m.protocol_breed != NDPI_PROTOCOL_UNRATED ?
	       m.protocol_breed :
	       ndpi_get_proto_breed (nd, b);
  p->state = NDPI_STATE_CLASSIFIED;
  return 1;
}
