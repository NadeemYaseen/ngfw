/*
 * gdpi IPFIX export (DPI-05): one record per classified flow, sent through VPP's IPFIX exporter
 * (the same collector as flowprobe, ADR-0029) on its own stream (observation domain 2, UDP source
 * port 4740), so templates never collide with flowprobe's.
 *
 * The record is a session context with application metadata (06-ipfix-design.md §4): the
 * initiator's 5-tuple, a gdpi session id and the Gencore enterprise IEs. The agent's collector
 * joins it to flowprobe's flow records by the direction-independent 5-tuple.
 *
 * A second record per flow is sent when gdpi frees it (ADR-0101): the same fields (so a flow that
 * ended before classification finished still names nDPI's guess), then its start and end, the
 * reason it ended and the bytes and packets of each direction, as standard IEs. Its own template
 * per family, on the same stream.
 *
 * DHCP and DNS messages (ADR-0129) are records of their own, written as the packet passes: a
 * DHCP record (IPv4) per discover, request, inform and ack, and a DNS record per family for each
 * response to an A or AAAA question. Their names are variable-length fields (RFC 7011 §7).
 *
 * The template callback follows vnet_flow_rewrite_generic_callback (VPP, Apache-2.0) but writes
 * enterprise field specifiers, which the generic callback cannot.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4.h>
#include <vnet/ipfix-export/flow_report.h>
#include <vnet/ipfix-export/ipfix_packet.h>
#include <vnet/tcp/tcp_packet.h>

#include <gdpi/gdpi.h>

#define GDPI_DOMAIN_ID 2
#define GDPI_SRC_PORT  4740

/* Gencore enterprise IEs (agent/internal/ipfix/ies.go, 06-ipfix-design.md §4). */
#define GE_SESSION_ID	  1
#define GE_APP_ID	  2
#define GE_APP_NAME	  3
#define GE_APP_CATEGORY	  4
#define GE_APP_CONFIDENCE 5
#define GE_SNI		  6
#define GE_JA4		  7
#define GE_DPI_RISK	  8
#define GE_DPI_STATE	  16
/* DHCP and DNS records (ADR-0129). */
#define GE_DHCP_MSG_TYPE  20
#define GE_DHCP_HWADDR	  21
#define GE_DHCP_HOSTNAME  22
#define GE_DHCP_VENDOR	  23
#define GE_DHCP_PARAMS	  24
#define GE_DHCP_REQUESTED 25
#define GE_DHCP_CIADDR	  26
#define GE_DHCP_YIADDR	  27
#define GE_DNS_QNAME	  28
#define GE_DNS_QTYPE	  29
#define GE_DNS_RCODE	  30
#define GE_DNS_TTL	  31
#define GE_DNS_ANSWERS	  32
#define GE_DNS_CNAME	  33

#define GDPI_VARLEN 65535 /* a variable-length field (RFC 7011 §7) */

typedef struct
{
  u16 id;
  u16 size;
  u8 enterprise;
} gdpi_ie_t;

/* The IPv4 template; the IPv6 one differs only in its first two elements (ADR-0098). */
static const gdpi_ie_t gdpi_ies[] = {
  { 8, 4, 0 },	/* sourceIPv4Address (initiator) */
  { 12, 4, 0 }, /* destinationIPv4Address */
  { 7, 2, 0 },	/* sourceTransportPort */
  { 11, 2, 0 }, /* destinationTransportPort */
  { 4, 1, 0 },	/* protocolIdentifier */
  { GE_SESSION_ID, 8, 1 },
  { GE_APP_ID, 4, 1 },
  { GE_APP_NAME, GDPI_EXPORT_APP_LEN, 1 },
  { GE_APP_CATEGORY, GDPI_EXPORT_CAT_LEN, 1 },
  { GE_APP_CONFIDENCE, 1, 1 },
  { GE_SNI, GDPI_HOST_LEN, 1 },
  { GE_JA4, GDPI_JA4_LEN, 1 },
  { GE_DPI_RISK, 8, 1 },
  { GE_DPI_STATE, 1, 1 },
};

/* The end record: the fields above, then these (IANA IEs). */
static const gdpi_ie_t gdpi_ies_end[] = {
  { 152, 8, 0 }, /* flowStartMilliseconds */
  { 153, 8, 0 }, /* flowEndMilliseconds */
  { 136, 1, 0 }, /* flowEndReason */
  { 6, 1, 0 },	 /* tcpControlBits: FIN and RST as seen (tells a RST from FINs) */
  { 231, 8, 0 }, /* initiatorOctets */
  { 232, 8, 0 }, /* responderOctets */
  { 298, 8, 0 }, /* initiatorPackets */
  { 299, 8, 0 }, /* responderPackets */
};
#define GDPI_END_TAIL 50

static const gdpi_ie_t gdpi_ies6_addrs[] = {
  { 27, 16, 0 }, /* sourceIPv6Address (initiator) */
  { 28, 16, 0 }, /* destinationIPv6Address */
};

/* The DHCP record (ADR-0129): the packet's tuple and the flow's session, then the message. */
static const gdpi_ie_t gdpi_ies_dhcp[] = {
  { 8, 4, 0 },
  { 12, 4, 0 },
  { 7, 2, 0 },
  { 11, 2, 0 },
  { 4, 1, 0 },
  { GE_SESSION_ID, 8, 1 },
  { GE_DHCP_MSG_TYPE, 1, 1 },
  { GE_DHCP_HWADDR, 6, 1 },
  { GE_DHCP_HOSTNAME, GDPI_VARLEN, 1 },
  { GE_DHCP_VENDOR, GDPI_VARLEN, 1 },
  { GE_DHCP_PARAMS, GDPI_VARLEN, 1 },
  { GE_DHCP_REQUESTED, 4, 1 },
  { GE_DHCP_CIADDR, 4, 1 },
  { GE_DHCP_YIADDR, 4, 1 },
};

/* The DNS record (ADR-0129): the client (the response's destination), the server, their ports,
 * the flow's session, then the answer. The IPv6 template differs in its first two elements. */
static const gdpi_ie_t gdpi_ies_dns[] = {
  { 8, 4, 0 },
  { 12, 4, 0 },
  { 7, 2, 0 },
  { 11, 2, 0 },
  { 4, 1, 0 },
  { GE_SESSION_ID, 8, 1 },
  { GE_DNS_QNAME, GDPI_VARLEN, 1 },
  { GE_DNS_QTYPE, 2, 1 },
  { GE_DNS_RCODE, 1, 1 },
  { GE_DNS_TTL, 4, 1 },
  { GE_DNS_ANSWERS, GDPI_VARLEN, 1 },
  { GE_DNS_CNAME, GDPI_VARLEN, 1 },
};

/* A record: the two addresses (4 or 16 bytes each), then the same fields for both families. */
#define GDPI_RECORD_TAIL                                                                          \
  (2 + 2 + 1 + 8 + 4 + GDPI_EXPORT_APP_LEN + GDPI_EXPORT_CAT_LEN + 1 + GDPI_HOST_LEN + GDPI_JA4_LEN + 8 + 1)
#define GDPI_RECORD_SIZE(is_ip6, is_end)                                                          \
  (((is_ip6) ? 32 : 8) + GDPI_RECORD_TAIL + ((is_end) ? GDPI_END_TAIL : 0))

/* The reports (templates), all on one stream: classification and end records per family
 * (index is_end * 2 + is_ip6), then the DHCP and DNS records. */
enum
{
  GDPI_R_CLS4,
  GDPI_R_CLS6,
  GDPI_R_END4,
  GDPI_R_END6,
  GDPI_R_DNS4,
  GDPI_R_DNS6,
  GDPI_R_DHCP,
  GDPI_R_N,
};

/* The elements of a report's template, in order. */
static u32
gdpi_report_ies (int kind, gdpi_ie_t *out)
{
  u32 n = 0;
  int is_ip6 = kind == GDPI_R_CLS6 || kind == GDPI_R_END6 || kind == GDPI_R_DNS6;
  if (kind == GDPI_R_DHCP)
    {
      clib_memcpy (out, gdpi_ies_dhcp, sizeof (gdpi_ies_dhcp));
      return ARRAY_LEN (gdpi_ies_dhcp);
    }
  if (kind == GDPI_R_DNS4 || kind == GDPI_R_DNS6)
    {
      clib_memcpy (out, gdpi_ies_dns, sizeof (gdpi_ies_dns));
      n = ARRAY_LEN (gdpi_ies_dns);
    }
  else
    {
      clib_memcpy (out, gdpi_ies, sizeof (gdpi_ies));
      n = ARRAY_LEN (gdpi_ies);
      if (kind == GDPI_R_END4 || kind == GDPI_R_END6)
	{
	  clib_memcpy (out + n, gdpi_ies_end, sizeof (gdpi_ies_end));
	  n += ARRAY_LEN (gdpi_ies_end);
	}
    }
  if (is_ip6)
    clib_memcpy (out, gdpi_ies6_addrs, sizeof (gdpi_ies6_addrs));
  return n;
}

#define GDPI_MAX_IES 32

static u8 *
gdpi_rewrite (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port, u32 *stream_indexp,
	      int kind)
{
  gdpi_main_t *gm = &gdpi_main;
  flow_report_stream_t *stream = &exp->streams[fr->stream_index];
  if (stream_indexp) /* NULL when the report was added without one (ours) */
    *stream_indexp = fr->stream_index;
  gdpi_ie_t ies[GDPI_MAX_IES];
  u32 n_ies = gdpi_report_ies (kind, ies);
  u32 n_ent = 0;
  for (u32 i = 0; i < n_ies; i++)
    n_ent += ies[i].enterprise;
  u32 size = sizeof (ip4_ipfix_template_packet_t) + n_ies * sizeof (ipfix_field_specifier_t) +
	     n_ent * sizeof (u32);
  u8 *rewrite = 0;
  vec_validate_aligned (rewrite, size - 1, CLIB_CACHE_LINE_BYTES);

  ip4_ipfix_template_packet_t *tp = (ip4_ipfix_template_packet_t *) rewrite;
  ip4_header_t *ip = &tp->ip4;
  udp_header_t *udp = &tp->udp;
  ip->ip_version_and_header_length = 0x45;
  ip->ttl = 254;
  ip->protocol = IP_PROTOCOL_UDP;
  ip->src_address.as_u32 = exp->src_address.ip.ip4.as_u32;
  ip->dst_address.as_u32 = exp->ipfix_collector.ip.ip4.as_u32;
  udp->src_port = clib_host_to_net_u16 (stream->src_port);
  udp->dst_port = clib_host_to_net_u16 (collector_port);

  ipfix_message_header_t *h = (ipfix_message_header_t *) (udp + 1);
  ipfix_set_header_t *s = (ipfix_set_header_t *) (h + 1);
  ipfix_template_header_t *t = (ipfix_template_header_t *) (s + 1);
  u8 *p = (u8 *) (t + 1);
  h->domain_id = clib_host_to_net_u32 (stream->domain_id);
  for (u32 i = 0; i < n_ies; i++)
    {
      const gdpi_ie_t *ie = &ies[i];
      ipfix_field_specifier_t *f = (ipfix_field_specifier_t *) p;
      f->e_id_length = ipfix_e_id_length (ie->enterprise, ie->id, ie->size);
      p += sizeof (*f);
      if (ie->enterprise)
	{
	  *(u32 *) p = clib_host_to_net_u32 (gm->pen);
	  p += sizeof (u32);
	}
    }
  t->id_count = ipfix_id_count (fr->template_id, n_ies);
  s->set_id_length = ipfix_set_id_length (2 /* template set */, p - (u8 *) s);
  h->version_length = version_length (p - (u8 *) h);
  ip->length = clib_host_to_net_u16 (p - (u8 *) ip);
  udp->length = clib_host_to_net_u16 (p - (u8 *) udp);
  ip->checksum = ip4_header_checksum (ip);
  return rewrite;
}

#define _(name, kind)                                                                             \
  static u8 *name (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port,                 \
		   ipfix_report_element_t *elts, u32 n_elts, u32 *stream_indexp)                  \
  {                                                                                               \
    return gdpi_rewrite (exp, fr, collector_port, stream_indexp, kind);                           \
  }
_ (gdpi_rewrite_callback, GDPI_R_CLS4)
_ (gdpi_rewrite_callback6, GDPI_R_CLS6)
_ (gdpi_rewrite_callback_end, GDPI_R_END4)
_ (gdpi_rewrite_callback_end6, GDPI_R_END6)
_ (gdpi_rewrite_callback_dns, GDPI_R_DNS4)
_ (gdpi_rewrite_callback_dns6, GDPI_R_DNS6)
_ (gdpi_rewrite_callback_dhcp, GDPI_R_DHCP)
#undef _

/* The reports, by kind. */
static vnet_flow_rewrite_callback_t *const gdpi_callbacks[GDPI_R_N] = {
  gdpi_rewrite_callback,     gdpi_rewrite_callback6,	 gdpi_rewrite_callback_end,
  gdpi_rewrite_callback_end6, gdpi_rewrite_callback_dns, gdpi_rewrite_callback_dns6,
  gdpi_rewrite_callback_dhcp,
};

/* Data is sent as flows are classified; nothing is held for the periodic callback. */
static vlib_frame_t *
gdpi_data_callback (flow_report_main_t *frm, ipfix_exporter_t *exp, flow_report_t *fr,
		    vlib_frame_t *f, u32 *to_next, u32 node_index)
{
  return f;
}

/* The report (template) of one kind of record. */
static flow_report_t *
gdpi_report (ipfix_exporter_t *exp, int kind)
{
  vnet_flow_rewrite_callback_t *cb = gdpi_callbacks[kind];
  flow_report_t *fr;
  vec_foreach (fr, exp->reports)
    if (fr->rewrite_callback == cb)
      return fr;
  return 0;
}

/* Main thread, under the barrier: register the report once an IPv4 exporter is configured. */
void
gdpi_export_update (gdpi_main_t *gm)
{
  flow_report_main_t *frm = &flow_report_main;
  if (!gm->export_enabled || pool_elts (frm->exporters) == 0)
    {
      gm->export_ready = 0;
      return;
    }
  ipfix_exporter_t *exp = pool_elt_at_index (frm->exporters, 0);
  if (ip_addr_version (&exp->ipfix_collector) != AF_IP4 || exp->ipfix_collector.ip.ip4.as_u32 == 0)
    {
      gm->export_ready = 0;
      return;
    }
  /* Per family a classification, an end and a DNS report, and the DHCP report, all on the same
   * stream (domain, source port). */
  int ready = 1;
  for (int k = 0; k < GDPI_R_N; k++)
    {
      if (gdpi_report (exp, k))
	continue;
      vnet_flow_report_add_del_args_t a = {
	.rewrite_callback = gdpi_callbacks[k],
	.flow_data_callback = gdpi_data_callback,
	.is_add = 1,
	.domain_id = GDPI_DOMAIN_ID,
	.src_port = GDPI_SRC_PORT,
      };
      u16 template_id;
      int rv = vnet_flow_report_add_del (exp, &a, &template_id);
      if (rv)
	{
	  clib_warning ("gdpi: IPFIX report %d not added: %d", k, rv);
	  ready = 0;
	}
    }
  gm->export_ready = ready;
}

static_always_inline void
gdpi_put_str (u8 **p, const char *s, u32 len)
{
  clib_memset (*p, 0, len);
  if (s)
    clib_memcpy_fast (*p, s, strnlen (s, len - 1)); /* NUL-padded, always terminated */
  *p += len;
}

static_always_inline u8 *
gdpi_put_u64 (u8 *p, u64 v)
{
  v = clib_host_to_net_u64 (v);
  clib_memcpy_fast (p, &v, 8);
  return p + 8;
}

/* Append one record to the calling thread's buffer: the classification record, or with
 * reason != 0 the end record (worker context, or the main thread under the barrier). */
static void
gdpi_export_record (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f, u8 reason)
{
  gdpi_main_t *gm = &gdpi_main;
  if (!gm->export_ready)
    return;
  int is_end = reason != 0;
  ipfix_exporter_t *exp = pool_elt_at_index (flow_report_main.exporters, 0);
  flow_report_t *fr = gdpi_report (exp, is_end * 2 + f->is_ip6);
  if (!fr)
    return;
  u32 ti = vm->thread_index;
  u32 size = GDPI_RECORD_SIZE (f->is_ip6, is_end);
  flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
  vlib_buffer_t *b = vnet_ipfix_exp_get_buffer (vm, exp, fr, ti);
  if (!b)
    return;
  if (ptd->next_data_offset + size > exp->path_mtu)
    {
      gdpi_export_flush (vm);
      b = vnet_ipfix_exp_get_buffer (vm, exp, fr, ti);
      if (!b)
	return;
    }

  u8 *p = b->data + ptd->next_data_offset;
  if (f->is_ip6)
    {
      clib_memcpy_fast (p, &f->addr[0].ip6, 16);
      clib_memcpy_fast (p + 16, &f->addr[1].ip6, 16);
      p += 32;
    }
  else
    {
      clib_memcpy_fast (p, &f->addr[0].ip4, 4);
      clib_memcpy_fast (p + 4, &f->addr[1].ip4, 4);
      p += 8;
    }
  clib_memcpy_fast (p, &f->port[0], 2);
  clib_memcpy_fast (p + 2, &f->port[1], 2);
  p[4] = f->proto;
  p += 5;
  p = gdpi_put_u64 (p, f->session_id);
  u32 app_id = clib_host_to_net_u32 (((u32) f->master << 16) | f->app);
  clib_memcpy_fast (p, &app_id, 4);
  p += 4;
  char name[GDPI_EXPORT_APP_LEN];
  ndpi_master_app_protocol mp = { .master_protocol = f->master, .app_protocol = f->app };
  gdpi_put_str (&p, ndpi_protocol2name (pt->ndpi, mp, name, sizeof (name)), GDPI_EXPORT_APP_LEN);
  gdpi_put_str (&p, ndpi_category_get_name (pt->ndpi, f->category), GDPI_EXPORT_CAT_LEN);
  *p++ = f->gave_up ? (f->master || f->app ? 50 : 0) : 100; /* confidence: DPI, guess, none */
  gdpi_put_str (&p, f->host, GDPI_HOST_LEN);
  clib_memcpy_fast (p, f->ja4, GDPI_JA4_LEN); /* 36 characters, or NULs */
  p += GDPI_JA4_LEN;
  p = gdpi_put_u64 (p, f->risk);
  *p++ = f->blocked ? 3 : f->gave_up ? 2 : 1; /* 1 classified, 2 gave up, 3 blocked (ADR-0034) */
  if (is_end)
    {
      /* Flow times are VPP clock seconds; the record carries Unix milliseconds. */
      f64 to_unix = unix_time_now () - vlib_time_now (vm);
      p = gdpi_put_u64 (p, (u64) ((f->first_seen + to_unix) * 1e3));
      p = gdpi_put_u64 (p, (u64) ((f->last_seen + to_unix) * 1e3));
      *p++ = reason;
      *p++ = ((f->tcp_end & (GDPI_TCP_FIN0 | GDPI_TCP_FIN1)) ? TCP_FLAG_FIN : 0) |
	     ((f->tcp_end & GDPI_TCP_RST) ? TCP_FLAG_RST : 0);
      p = gdpi_put_u64 (p, f->bytes[0]);
      p = gdpi_put_u64 (p, f->bytes[1]);
      p = gdpi_put_u64 (p, f->packets[0]);
      p = gdpi_put_u64 (p, f->packets[1]);
    }

  ptd->next_data_offset += size;
  b->current_length = ptd->next_data_offset;
  ptd->n_data_records++;
}

/* Worker context: the flow's classification record. */
void
gdpi_export_flow (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  gdpi_export_record (vm, pt, f, 0);
}

/* Main thread, under the barrier: the end record of a flow being freed (ADR-0101). */
void
gdpi_export_end (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f, u8 reason)
{
  gdpi_export_record (vm, pt, f, reason);
}

/* Send the calling thread's pending records (workers: end of each frame; the main thread: after
 * an expiry pass). */
void
gdpi_export_flush (vlib_main_t *vm)
{
  gdpi_main_t *gm = &gdpi_main;
  if (!gm->export_ready)
    return;
  ipfix_exporter_t *exp = pool_elt_at_index (flow_report_main.exporters, 0);
  u32 ti = vm->thread_index;
  for (int k = 0; k < GDPI_R_N; k++)
    {
      flow_report_t *fr = gdpi_report (exp, k);
      if (!fr)
	continue;
      flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
      if (!ptd->buffer || ptd->next_data_offset <= exp->all_headers_size)
	continue;
      vnet_ipfix_exp_send_buffer (vm, exp, fr, &exp->streams[fr->stream_index], ti, ptd->buffer);
      ptd->n_data_records = 0; /* the stream sequence already counted them */
    }
}

/* --- DHCP and DNS records (ADR-0129) -------------------------------------------------------- */

/* A variable-length field (RFC 7011 §7): one length byte, or 255 and two bytes from 255 on. */
static_always_inline u8 *
gdpi_put_var (u8 *p, const void *v, u32 len)
{
  if (len < 255)
    *p++ = (u8) len;
  else
    {
      *p++ = 255;
      *p++ = (u8) (len >> 8);
      *p++ = (u8) len;
    }
  memcpy (p, v, len); /* not clib_memcpy_fast: its 16-byte loads trip -Warray-bounds on short fields */
  return p + len;
}

/* Append one record of rec_len bytes to the calling thread's buffer of report fr. */
static void
gdpi_export_append (vlib_main_t *vm, ipfix_exporter_t *exp, flow_report_t *fr, const u8 *rec,
		    u32 rec_len)
{
  u32 ti = vm->thread_index;
  flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
  vlib_buffer_t *b = vnet_ipfix_exp_get_buffer (vm, exp, fr, ti);
  if (!b)
    return;
  if (ptd->next_data_offset + rec_len > exp->path_mtu)
    {
      gdpi_export_flush (vm);
      b = vnet_ipfix_exp_get_buffer (vm, exp, fr, ti);
      if (!b)
	return;
    }
  clib_memcpy_fast (b->data + ptd->next_data_offset, rec, rec_len);
  ptd->next_data_offset += rec_len;
  b->current_length = ptd->next_data_offset;
  ptd->n_data_records++;
}

/* The longest record: IPv6 tuple, session, a 255-byte name and CNAME, 8 answers. */
#define GDPI_META_REC_MAX 1024

/*
 * Worker context: a UDP packet of flow f with port 53 as its source, or 67/68 on both sides
 * (the caller checked the ports, host order here). l3p is the IP header, payload the UDP
 * payload of len bytes. Exports a DHCP client message or ack, or a response to an A/AAAA
 * question, as its own record. Returns 1 when a record was written.
 */
int
gdpi_export_meta (vlib_main_t *vm, gdpi_flow_t *f, const u8 *l3p, int is_ip6, u16 sport, u16 dport,
		  const u8 *payload, u32 len)
{
  gdpi_main_t *gm = &gdpi_main;
  if (!gm->export_ready)
    return 0;
  ipfix_exporter_t *exp = pool_elt_at_index (flow_report_main.exporters, 0);
  u8 rec[GDPI_META_REC_MAX], *p = rec;
  flow_report_t *fr;
  if (sport == 53)
    {
      gm_dns_t d;
      if (gm_dns (payload, len, &d) || !d.response || (d.qtype != 1 && d.qtype != 28))
	return 0;
      if (!(fr = gdpi_report (exp, is_ip6 ? GDPI_R_DNS6 : GDPI_R_DNS4)))
	return 0;
      /* The client is the response's destination. */
      if (is_ip6)
	{
	  const ip6_header_t *ip6 = (const ip6_header_t *) l3p;
	  clib_memcpy_fast (p, &ip6->dst_address, 16);
	  clib_memcpy_fast (p + 16, &ip6->src_address, 16);
	  p += 32;
	}
      else
	{
	  const ip4_header_t *ip = (const ip4_header_t *) l3p;
	  clib_memcpy_fast (p, &ip->dst_address, 4);
	  clib_memcpy_fast (p + 4, &ip->src_address, 4);
	  p += 8;
	}
      u16 cp = clib_host_to_net_u16 (dport), sp = clib_host_to_net_u16 (sport);
      clib_memcpy_fast (p, &cp, 2);
      clib_memcpy_fast (p + 2, &sp, 2);
      p[4] = IP_PROTOCOL_UDP;
      p += 5;
      p = gdpi_put_u64 (p, f->session_id);
      p = gdpi_put_var (p, d.qname, strnlen (d.qname, GM_HOST_MAX));
      u16 qt = clib_host_to_net_u16 (d.qtype);
      clib_memcpy_fast (p, &qt, 2);
      p += 2;
      *p++ = d.rcode;
      u32 ttl = clib_host_to_net_u32 (d.ttl_min);
      clib_memcpy_fast (p, &ttl, 4);
      p += 4;
      u8 answers[GM_DNS_ADDRS * 16];
      for (u32 i = 0; i < d.n_addrs; i++)
	{
	  u8 *a = answers + i * 16;
	  if (d.addr_len[i] == 16)
	    clib_memcpy_fast (a, d.addr[i], 16);
	  else
	    {
	      /* IPv4-mapped (::ffff:a.b.c.d), as the agent's tables store addresses. */
	      clib_memset (a, 0, 10);
	      a[10] = a[11] = 0xff;
	      clib_memcpy_fast (a + 12, d.addr[i], 4);
	    }
	}
      p = gdpi_put_var (p, answers, d.n_addrs * 16);
      p = gdpi_put_var (p, d.cname, strnlen (d.cname, GM_HOST_MAX));
    }
  else
    {
      gm_dhcp_t d;
      if (is_ip6 || gm_dhcp (payload, len, &d))
	return 0;
      /* Client messages that carry its fingerprint (discover, request, inform), and acks. */
      if (!(d.op == 1 && (d.msg_type == 1 || d.msg_type == 3 || d.msg_type == 8)) &&
	  !(d.op == 2 && d.msg_type == 5))
	return 0;
      if (!(fr = gdpi_report (exp, GDPI_R_DHCP)))
	return 0;
      const ip4_header_t *ip = (const ip4_header_t *) l3p;
      clib_memcpy_fast (p, &ip->src_address, 4);
      clib_memcpy_fast (p + 4, &ip->dst_address, 4);
      p += 8;
      u16 a = clib_host_to_net_u16 (sport), b = clib_host_to_net_u16 (dport);
      clib_memcpy_fast (p, &a, 2);
      clib_memcpy_fast (p + 2, &b, 2);
      p[4] = IP_PROTOCOL_UDP;
      p += 5;
      p = gdpi_put_u64 (p, f->session_id);
      *p++ = d.msg_type;
      clib_memcpy_fast (p, d.chaddr, 6);
      p += 6;
      p = gdpi_put_var (p, d.hostname, strnlen (d.hostname, GM_HOST_MAX));
      p = gdpi_put_var (p, d.vendor, strnlen (d.vendor, GM_HOST_MAX));
      p = gdpi_put_var (p, d.prl, d.n_prl);
      clib_memcpy_fast (p, &d.requested_ip, 4);
      clib_memcpy_fast (p + 4, &d.ciaddr, 4);
      clib_memcpy_fast (p + 8, &d.yiaddr, 4);
      p += 12;
    }
  gdpi_export_append (vm, exp, fr, rec, p - rec);
  return 1;
}
