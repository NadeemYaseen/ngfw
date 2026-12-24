/*
 * gdpi's packet admission, free of VPP types so the fuzz targets (dataplane/fuzz, SEC-03) run
 * the same checks: which IPv4 and IPv6 packets gdpi tracks, their ports, and how much nDPI
 * reads (ADR-0098 for IPv6).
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
gdpi_ip4_admit (const uint8_t *ip, int32_t avail, uint16_t *sport, uint16_t *dport, int32_t *l4)
{
  if (avail < 20 || (ip[0] & 0xf0) != 0x40)
    return 0;
  if (((ip[6] << 8) | ip[7]) & 0x1fff)
    return 0; /* a later fragment: no ports */
  uint8_t proto = ip[9];
  if (proto != 6 && proto != 17 && proto != 1)
    return 0;
  *sport = *dport = 0;
  int32_t ihl = (ip[0] & 0x0f) * 4;
  *l4 = ihl;
  if (proto == 1)
    return 1;
  if (avail < ihl + 4)
    return 0;
  memcpy (sport, ip + ihl, 2); /* TCP and UDP: the ports at the same offset */
  memcpy (dport, ip + ihl + 2, 2);
  return 1;
}

#define GDPI_IP6_MAX_EXT_HEADERS 8

/* Whether gdpi tracks an IPv6 packet of avail bytes at ip: TCP, UDP or ICMPv6 after at most
 * GDPI_IP6_MAX_EXT_HEADERS extension headers (hop-by-hop, routing, destination options, a
 * first fragment), all inside avail. Sets the transport protocol and the ports (network order;
 * 0 for ICMPv6) and the offset of the transport header. A later fragment, ESP, a longer chain
 * or one cut short is not tracked. */
static inline int
gdpi_ip6_admit (const uint8_t *ip, int32_t avail, uint8_t *proto, uint16_t *sport,
		uint16_t *dport, int32_t *l4)
{
  if (avail < 40 || (ip[0] & 0xf0) != 0x60)
    return 0;
  uint8_t next = ip[6];
  int32_t off = 40;
  for (int n = 0;; n++)
    {
      if (next == 6 || next == 17 || next == 58)
	break;
      if (n == GDPI_IP6_MAX_EXT_HEADERS || avail < off + 8)
	return 0;
      const uint8_t *h = ip + off;
      if (next == 44) /* fragment: 8 bytes; a later one has no transport header */
	{
	  if ((((h[2] << 8) | h[3]) & 0xfff8) != 0)
	    return 0;
	  off += 8;
	}
      else if (next == 0 || next == 43 || next == 60) /* hop-by-hop, routing, dest. options */
	off += 8 + h[1] * 8;
      else
	return 0;
      next = h[0];
    }
  *proto = next;
  *sport = *dport = 0;
  *l4 = off;
  if (next == 58)
    return avail >= off + 4; /* type, code, checksum */
  if (avail < off + 4)
    return 0;
  memcpy (sport, ip + off, 2); /* TCP and UDP: the ports at the same offset */
  memcpy (dport, ip + off + 2, 2);
  return 1;
}

/* The TCP flags of a packet whose transport header starts l4 bytes into ip (as the admit
 * functions set it); 0 when the flags are not inside avail. */
static inline uint8_t
gdpi_tcp_flags (const uint8_t *ip, int32_t avail, int32_t l4)
{
  return avail >= l4 + 14 ? ip[l4 + 13] : 0;
}

/* The bytes of the packet nDPI reads: its IP length, cut at the buffer (a chained jumbo frame
 * is cut at its first segment). */
static inline uint16_t
gdpi_ndpi_len (const uint8_t *ip, int32_t avail)
{
  uint16_t len = (ip[2] << 8) | ip[3];
  return avail < len ? (uint16_t) avail : len;
}

/* The same for IPv6: the fixed header and its payload length (a jumbogram, payload length 0,
 * is read as far as the buffer goes). */
static inline uint16_t
gdpi_ndpi_len6 (const uint8_t *ip, int32_t avail)
{
  uint32_t len = 40 + ((ip[4] << 8) | ip[5]);
  if (len == 40 || (int32_t) len > avail)
    len = avail > 0xffff ? 0xffff : (uint32_t) avail;
  return (uint16_t) len;
}

/* nDPI takes the smaller of an IPv4 packet's length and the bytes it is given, but skips an
 * IPv6 packet whose payload length runs past them: a cut packet (the first segment of a chained
 * GSO frame, as af_packet delivers a server's TLS certificate flight) was never inspected. While
 * nDPI reads it, the payload length is set to the bytes that are there (len from
 * gdpi_ndpi_len6, at least 40 after gdpi_ip6_admit); gdpi_ip6_unfit puts it back (IPv6 has no
 * header checksum). Returns the field as it was, in network order. */
static inline uint16_t
gdpi_ip6_fit (uint8_t *ip, uint16_t len)
{
  uint16_t was;
  memcpy (&was, ip + 4, 2);
  uint16_t pl = (uint16_t) (len - 40);
  if (40 + ((ip[4] << 8) | ip[5]) > len)
    {
      ip[4] = (uint8_t) (pl >> 8);
      ip[5] = (uint8_t) pl;
    }
  return was;
}

static inline void
gdpi_ip6_unfit (uint8_t *ip, uint16_t was)
{
  memcpy (ip + 4, &was, 2);
}

#endif /* included_gdpi_pkt_h */
