/*
 * gdpi's packet admission, free of VPP types so the fuzz targets (dataplane/fuzz, SEC-03) run
 * the same checks: which IPv4 packets gdpi tracks, their ports, and how much nDPI reads.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gdpi_pkt_h
#define included_gdpi_pkt_h

#include <stdint.h>
#include <string.h>

/* Whether gdpi tracks an IPv4 packet of avail bytes at ip: a first fragment (or none) of TCP,
 * UDP or ICMP, with the ports inside avail. Sets the ports (network order; 0 for ICMP). */
static inline int
gdpi_ip4_admit (const uint8_t *ip, int32_t avail, uint16_t *sport, uint16_t *dport)
{
  if (avail < 20 || (ip[0] & 0xf0) != 0x40)
    return 0;
  if (((ip[6] << 8) | ip[7]) & 0x1fff)
    return 0; /* a later fragment: no ports */
  uint8_t proto = ip[9];
  if (proto != 6 && proto != 17 && proto != 1)
    return 0;
  *sport = *dport = 0;
  if (proto == 1)
    return 1;
  int32_t ihl = (ip[0] & 0x0f) * 4;
  if (avail < ihl + 4)
    return 0;
  memcpy (sport, ip + ihl, 2); /* TCP and UDP: the ports at the same offset */
  memcpy (dport, ip + ihl + 2, 2);
  return 1;
}

/* The bytes of the packet nDPI reads: its IP length, cut at the buffer (a chained jumbo frame
 * is cut at its first segment). */
static inline uint16_t
gdpi_ndpi_len (const uint8_t *ip, int32_t avail)
{
  uint16_t len = (ip[2] << 8) | ip[3];
  return avail < len ? (uint16_t) avail : len;
}

#endif /* included_gdpi_pkt_h */
