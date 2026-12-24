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

/* A record: the two addresses (4 or 16 bytes each), then the same fields for both families. */
#define GDPI_RECORD_TAIL                                                                          \
  (2 + 2 + 1 + 8 + 4 + GDPI_EXPORT_APP_LEN + GDPI_EXPORT_CAT_LEN + 1 + GDPI_HOST_LEN + GDPI_JA4_LEN + 8 + 1)
#define GDPI_RECORD_SIZE(is_ip6, is_end)                                                          \
  (((is_ip6) ? 32 : 8) + GDPI_RECORD_TAIL + ((is_end) ? GDPI_END_TAIL : 0))

static_always_inline const gdpi_ie_t *
gdpi_ie (u32 i, int is_ip6)
{
  if (i >= ARRAY_LEN (gdpi_ies))
    return &gdpi_ies_end[i - ARRAY_LEN (gdpi_ies)];
  return is_ip6 && i < ARRAY_LEN (gdpi_ies6_addrs) ? &gdpi_ies6_addrs[i] : &gdpi_ies[i];
}

static u8 *
gdpi_rewrite (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port, u32 *stream_indexp,
	      int is_ip6, int is_end)
{
  gdpi_main_t *gm = &gdpi_main;
  flow_report_stream_t *stream = &exp->streams[fr->stream_index];
  if (stream_indexp) /* NULL when the report was added without one (ours) */
    *stream_indexp = fr->stream_index;
  u32 n_ies = ARRAY_LEN (gdpi_ies) + (is_end ? ARRAY_LEN (gdpi_ies_end) : 0);
  u32 n_ent = 0;
  for (u32 i = 0; i < n_ies; i++)
    n_ent += gdpi_ie (i, is_ip6)->enterprise;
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
      const gdpi_ie_t *ie = gdpi_ie (i, is_ip6);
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

#define _(name, is_ip6, is_end)                                                                   \
  static u8 *name (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port,                 \
		   ipfix_report_element_t *elts, u32 n_elts, u32 *stream_indexp)                  \
  {                                                                                               \
    return gdpi_rewrite (exp, fr, collector_port, stream_indexp, is_ip6, is_end);                 \
  }
_ (gdpi_rewrite_callback, 0, 0)
_ (gdpi_rewrite_callback6, 1, 0)
_ (gdpi_rewrite_callback_end, 0, 1)
_ (gdpi_rewrite_callback_end6, 1, 1)
#undef _

/* The reports: index is_end * 2 + is_ip6. */
static vnet_flow_rewrite_callback_t *const gdpi_callbacks[4] = {
  gdpi_rewrite_callback,
  gdpi_rewrite_callback6,
  gdpi_rewrite_callback_end,
  gdpi_rewrite_callback_end6,
};

/* Data is sent as flows are classified; nothing is held for the periodic callback. */
static vlib_frame_t *
gdpi_data_callback (flow_report_main_t *frm, ipfix_exporter_t *exp, flow_report_t *fr,
		    vlib_frame_t *f, u32 *to_next, u32 node_index)
{
  return f;
}

/* The report (template) of one family's classification or end records. */
static flow_report_t *
gdpi_report (ipfix_exporter_t *exp, int is_ip6, int is_end)
{
  vnet_flow_rewrite_callback_t *cb = gdpi_callbacks[is_end * 2 + is_ip6];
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
  /* Per family a classification and an end report, on the same stream (domain, source port). */
  int ready = 1;
  for (int k = 0; k < 4; k++)
    {
      int is_ip6 = k & 1;
      if (gdpi_report (exp, is_ip6, k >> 1))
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
	  clib_warning ("gdpi: IPFIX report (ip%u%s) not added: %d", is_ip6 ? 6 : 4,
			k >> 1 ? ", end" : "", rv);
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
  flow_report_t *fr = gdpi_report (exp, f->is_ip6, is_end);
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
  for (int k = 0; k < 4; k++)
    {
      flow_report_t *fr = gdpi_report (exp, k & 1, k >> 1);
      if (!fr)
	continue;
      flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
      if (!ptd->buffer || ptd->next_data_offset <= exp->all_headers_size)
	continue;
      vnet_ipfix_exp_send_buffer (vm, exp, fr, &exp->streams[fr->stream_index], ti, ptd->buffer);
      ptd->n_data_records = 0; /* the stream sequence already counted them */
    }
}
