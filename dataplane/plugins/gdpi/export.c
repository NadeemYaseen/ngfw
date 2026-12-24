/*
 * gdpi IPFIX export (DPI-05): one record per classified flow, sent through VPP's IPFIX exporter
 * (the same collector as flowprobe, ADR-0029) on its own stream (observation domain 2, UDP source
 * port 4740), so templates never collide with flowprobe's.
 *
 * The record is a session context with application metadata (06-ipfix-design.md §4): the
 * initiator's 5-tuple, a gdpi session id and the Gencore enterprise IEs. The agent's collector
 * joins it to flowprobe's flow records by the direction-independent 5-tuple.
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
  { GE_DPI_RISK, 8, 1 },
  { GE_DPI_STATE, 1, 1 },
};

static const gdpi_ie_t gdpi_ies6_addrs[] = {
  { 27, 16, 0 }, /* sourceIPv6Address (initiator) */
  { 28, 16, 0 }, /* destinationIPv6Address */
};

/* A record: the two addresses (4 or 16 bytes each), then the same fields for both families. */
#define GDPI_RECORD_TAIL                                                                          \
  (2 + 2 + 1 + 8 + 4 + GDPI_EXPORT_APP_LEN + GDPI_EXPORT_CAT_LEN + 1 + GDPI_HOST_LEN + 8 + 1)
#define GDPI_RECORD_SIZE(is_ip6) ((is_ip6) ? 32 + GDPI_RECORD_TAIL : 8 + GDPI_RECORD_TAIL)

static_always_inline const gdpi_ie_t *
gdpi_ie (u32 i, int is_ip6)
{
  return is_ip6 && i < ARRAY_LEN (gdpi_ies6_addrs) ? &gdpi_ies6_addrs[i] : &gdpi_ies[i];
}

static u8 *
gdpi_rewrite (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port, u32 *stream_indexp,
	      int is_ip6)
{
  gdpi_main_t *gm = &gdpi_main;
  flow_report_stream_t *stream = &exp->streams[fr->stream_index];
  if (stream_indexp) /* NULL when the report was added without one (ours) */
    *stream_indexp = fr->stream_index;
  u32 n_ent = 0;
  for (u32 i = 0; i < ARRAY_LEN (gdpi_ies); i++)
    n_ent += gdpi_ie (i, is_ip6)->enterprise;
  u32 size = sizeof (ip4_ipfix_template_packet_t) + ARRAY_LEN (gdpi_ies) * sizeof (ipfix_field_specifier_t) +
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
  for (u32 i = 0; i < ARRAY_LEN (gdpi_ies); i++)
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
  t->id_count = ipfix_id_count (fr->template_id, ARRAY_LEN (gdpi_ies));
  s->set_id_length = ipfix_set_id_length (2 /* template set */, p - (u8 *) s);
  h->version_length = version_length (p - (u8 *) h);
  ip->length = clib_host_to_net_u16 (p - (u8 *) ip);
  udp->length = clib_host_to_net_u16 (p - (u8 *) udp);
  ip->checksum = ip4_header_checksum (ip);
  return rewrite;
}

static u8 *
gdpi_rewrite_callback (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port,
		       ipfix_report_element_t *elts, u32 n_elts, u32 *stream_indexp)
{
  return gdpi_rewrite (exp, fr, collector_port, stream_indexp, 0);
}

static u8 *
gdpi_rewrite_callback6 (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port,
			ipfix_report_element_t *elts, u32 n_elts, u32 *stream_indexp)
{
  return gdpi_rewrite (exp, fr, collector_port, stream_indexp, 1);
}

/* Data is sent as flows are classified; nothing is held for the periodic callback. */
static vlib_frame_t *
gdpi_data_callback (flow_report_main_t *frm, ipfix_exporter_t *exp, flow_report_t *fr,
		    vlib_frame_t *f, u32 *to_next, u32 node_index)
{
  return f;
}

/* The report (template) of one family's records. */
static flow_report_t *
gdpi_report (ipfix_exporter_t *exp, int is_ip6)
{
  vnet_flow_rewrite_callback_t *cb = is_ip6 ? gdpi_rewrite_callback6 : gdpi_rewrite_callback;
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
  /* One report per family, on the same stream (domain and source port). */
  int ready = 1;
  for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      if (gdpi_report (exp, is_ip6))
	continue;
      vnet_flow_report_add_del_args_t a = {
	.rewrite_callback = is_ip6 ? gdpi_rewrite_callback6 : gdpi_rewrite_callback,
	.flow_data_callback = gdpi_data_callback,
	.is_add = 1,
	.domain_id = GDPI_DOMAIN_ID,
	.src_port = GDPI_SRC_PORT,
      };
      u16 template_id;
      int rv = vnet_flow_report_add_del (exp, &a, &template_id);
      if (rv)
	{
	  clib_warning ("gdpi: IPFIX report (ip%u) not added: %d", is_ip6 ? 6 : 4, rv);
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

/* Worker context: append one record to this thread's buffer. */
void
gdpi_export_flow (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  gdpi_main_t *gm = &gdpi_main;
  if (!gm->export_ready)
    return;
  ipfix_exporter_t *exp = pool_elt_at_index (flow_report_main.exporters, 0);
  flow_report_t *fr = gdpi_report (exp, f->is_ip6);
  if (!fr)
    return;
  u32 ti = vm->thread_index;
  u32 size = GDPI_RECORD_SIZE (f->is_ip6);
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
  u64 sid = clib_host_to_net_u64 (f->session_id);
  clib_memcpy_fast (p, &sid, 8);
  p += 8;
  u32 app_id = clib_host_to_net_u32 (((u32) f->master << 16) | f->app);
  clib_memcpy_fast (p, &app_id, 4);
  p += 4;
  char name[GDPI_EXPORT_APP_LEN];
  ndpi_master_app_protocol mp = { .master_protocol = f->master, .app_protocol = f->app };
  gdpi_put_str (&p, ndpi_protocol2name (pt->ndpi, mp, name, sizeof (name)), GDPI_EXPORT_APP_LEN);
  gdpi_put_str (&p, ndpi_category_get_name (pt->ndpi, f->category), GDPI_EXPORT_CAT_LEN);
  *p++ = f->gave_up ? (f->master || f->app ? 50 : 0) : 100; /* confidence: DPI, guess, none */
  gdpi_put_str (&p, f->host, GDPI_HOST_LEN);
  u64 risk = clib_host_to_net_u64 (f->risk);
  clib_memcpy_fast (p, &risk, 8);
  p += 8;
  *p++ = f->blocked ? 3 : f->gave_up ? 2 : 1; /* 1 classified, 2 gave up, 3 blocked (ADR-0034) */

  ptd->next_data_offset += size;
  b->current_length = ptd->next_data_offset;
  ptd->n_data_records++;
}

/* Worker context: send this thread's pending records (end of each frame). */
void
gdpi_export_flush (vlib_main_t *vm)
{
  gdpi_main_t *gm = &gdpi_main;
  if (!gm->export_ready)
    return;
  ipfix_exporter_t *exp = pool_elt_at_index (flow_report_main.exporters, 0);
  u32 ti = vm->thread_index;
  for (int is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      flow_report_t *fr = gdpi_report (exp, is_ip6);
      if (!fr)
	continue;
      flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
      if (!ptd->buffer || ptd->next_data_offset <= exp->all_headers_size)
	continue;
      vnet_ipfix_exp_send_buffer (vm, exp, fr, &exp->streams[fr->stream_index], ti, ptd->buffer);
      ptd->n_data_records = 0; /* the stream sequence already counted them */
    }
}
