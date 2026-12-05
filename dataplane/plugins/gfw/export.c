/*
 * gfw IPFIX export (ADR-0056): one record per denied attempt, sent through VPP's IPFIX exporter
 * (the collector of flowprobe and gdpi, ADR-0029) on its own stream (observation domain 3, UDP
 * source port 4741), with an IPv4 and an IPv6 template.
 *
 * The record is a one-packet flow with gencoreVerdict 2 (deny) and the ACL entry that denied it
 * (gencoreAclIndex, gencoreAclEntry); the agent maps the entry to the policy rule.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/ipfix-export/flow_report.h>
#include <vnet/ipfix-export/ipfix_packet.h>
#include <vppinfra/time.h>

#include <gfw/gfw.h>

#define GFW_DOMAIN_ID 3
#define GFW_SRC_PORT  4741

/* Gencore enterprise IEs (agent/internal/ipfix/ies.go, 06-ipfix-design.md §4). */
#define GE_VERDICT   10
#define GE_ACL_INDEX 18
#define GE_ACL_ENTRY 19

typedef struct
{
  u16 id;
  u16 size;
  u8 enterprise;
} gfw_ie_t;

#define GFW_IES(addr4or6, asize)                                                                  \
  {                                                                                               \
    { addr4or6 ? 27 : 8, asize, 0 },	      /* sourceIPv4/6Address */                          \
      { addr4or6 ? 28 : 12, asize, 0 },	      /* destinationIPv4/6Address */                     \
      { 7, 2, 0 },			      /* sourceTransportPort (ICMP: type) */             \
      { 11, 2, 0 },			      /* destinationTransportPort (ICMP: code) */        \
      { 4, 1, 0 },			      /* protocolIdentifier */                           \
      { 6, 1, 0 },			      /* tcpControlBits */                               \
      { 10, 4, 0 },			      /* ingressInterface */                             \
      { 14, 4, 0 },			      /* egressInterface (output denies) */              \
      { 61, 1, 0 },			      /* flowDirection: 0 input ACL, 1 output ACL */     \
      { 152, 8, 0 },			      /* flowStartMilliseconds */                        \
      { 1, 4, 0 },			      /* octetDeltaCount */                              \
      { 2, 4, 0 },			      /* packetDeltaCount (1) */                         \
      { GE_VERDICT, 1, 1 }, { GE_ACL_INDEX, 4, 1 }, { GE_ACL_ENTRY, 4, 1 },                       \
  }

static const gfw_ie_t gfw_ies4[] = GFW_IES (0, 4);
static const gfw_ie_t gfw_ies6[] = GFW_IES (1, 16);

#define GFW_RECORD_SIZE(asize) (2 * (asize) + 2 + 2 + 1 + 1 + 4 + 4 + 1 + 8 + 4 + 4 + 1 + 4 + 4)

static u8 *
gfw_rewrite (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port, u32 *stream_indexp,
	     const gfw_ie_t *ies, u32 n_ies)
{
  gfw_main_t *gm = &gfw_main;
  flow_report_stream_t *stream = &exp->streams[fr->stream_index];
  if (stream_indexp)
    *stream_indexp = fr->stream_index;
  u32 n_ent = 0;
  for (u32 i = 0; i < n_ies; i++)
    n_ent += ies[i].enterprise;
  u32 size =
    sizeof (ip4_ipfix_template_packet_t) + n_ies * sizeof (ipfix_field_specifier_t) + n_ent * sizeof (u32);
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
      ipfix_field_specifier_t *f = (ipfix_field_specifier_t *) p;
      f->e_id_length = ipfix_e_id_length (ies[i].enterprise, ies[i].id, ies[i].size);
      p += sizeof (*f);
      if (ies[i].enterprise)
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

static u8 *
gfw_rewrite4 (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port, ipfix_report_element_t *elts,
	      u32 n_elts, u32 *stream_indexp)
{
  return gfw_rewrite (exp, fr, collector_port, stream_indexp, gfw_ies4, ARRAY_LEN (gfw_ies4));
}

static u8 *
gfw_rewrite6 (ipfix_exporter_t *exp, flow_report_t *fr, u16 collector_port, ipfix_report_element_t *elts,
	      u32 n_elts, u32 *stream_indexp)
{
  return gfw_rewrite (exp, fr, collector_port, stream_indexp, gfw_ies6, ARRAY_LEN (gfw_ies6));
}

/* Data is sent as denies are logged; nothing is held for the periodic callback. */
static vlib_frame_t *
gfw_data_callback (flow_report_main_t *frm, ipfix_exporter_t *exp, flow_report_t *fr, vlib_frame_t *f,
		   u32 *to_next, u32 node_index)
{
  return f;
}

static flow_report_t *
gfw_report (ipfix_exporter_t *exp, u8 is_ip6)
{
  void *cb = is_ip6 ? (void *) gfw_rewrite6 : (void *) gfw_rewrite4;
  flow_report_t *fr;
  vec_foreach (fr, exp->reports)
    if ((void *) fr->rewrite_callback == cb)
      return fr;
  return 0;
}

/* Main thread, under the barrier: register the reports once an IPv4 exporter is configured. */
void
gfw_export_update (gfw_main_t *gm)
{
  flow_report_main_t *frm = &flow_report_main;
  if (pool_elts (frm->exporters) == 0)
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
  int ok = 1;
  for (u8 is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      if (gfw_report (exp, is_ip6))
	continue;
      vnet_flow_report_add_del_args_t a = {
	.rewrite_callback = is_ip6 ? gfw_rewrite6 : gfw_rewrite4,
	.flow_data_callback = gfw_data_callback,
	.is_add = 1,
	.domain_id = GFW_DOMAIN_ID,
	.src_port = GFW_SRC_PORT,
      };
      u16 template_id;
      int rv = vnet_flow_report_add_del (exp, &a, &template_id);
      if (rv)
	{
	  clib_warning ("gfw: IPFIX report (ip%s) not added: %d", is_ip6 ? "6" : "4", rv);
	  ok = 0;
	}
    }
  gm->export_ready = ok;
}

/* The exporter can be disabled (collector 0) at any time; records are not sent then. */
ipfix_exporter_t *
gfw_exporter (void)
{
  flow_report_main_t *frm = &flow_report_main;
  if (pool_elts (frm->exporters) == 0)
    return 0;
  ipfix_exporter_t *exp = pool_elt_at_index (frm->exporters, 0);
  if (ip_addr_version (&exp->ipfix_collector) != AF_IP4 || exp->ipfix_collector.ip.ip4.as_u32 == 0)
    return 0;
  return exp;
}

/* Worker context: append one record to this thread's buffer of the family's report. Returns
 * whether it was written. */
int
gfw_export_record (vlib_main_t *vm, vlib_buffer_t *b, fa_5tuple_t *t, u8 is_ip6, u8 is_output, u32 sw_if_index,
		   u32 acl_index, u32 entry)
{
  gfw_main_t *gm = &gfw_main;
  ipfix_exporter_t *exp;
  if (!gm->export_ready || !(exp = gfw_exporter ()))
    return 0;
  flow_report_t *fr = gfw_report (exp, is_ip6);
  if (!fr)
    return 0;
  u32 asize = is_ip6 ? 16 : 4;
  u32 rsize = GFW_RECORD_SIZE (asize);
  u32 ti = vm->thread_index;
  flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
  vlib_buffer_t *eb = vnet_ipfix_exp_get_buffer (vm, exp, fr, ti);
  if (!eb)
    return 0;
  if (ptd->next_data_offset + rsize > exp->path_mtu)
    {
      vnet_ipfix_exp_send_buffer (vm, exp, fr, &exp->streams[fr->stream_index], ti, ptd->buffer);
      ptd->n_data_records = 0;
      eb = vnet_ipfix_exp_get_buffer (vm, exp, fr, ti);
      if (!eb)
	return 0;
    }

  u8 *p = eb->data + ptd->next_data_offset;
  if (is_ip6)
    {
      clib_memcpy_fast (p, &t->ip6_addr[0], 16);
      clib_memcpy_fast (p + 16, &t->ip6_addr[1], 16);
    }
  else
    {
      clib_memcpy_fast (p, &t->ip4_addr[0], 4);
      clib_memcpy_fast (p + 4, &t->ip4_addr[1], 4);
    }
  p += 2 * asize;
  u16 port = clib_host_to_net_u16 (t->l4.port[0]);
  clib_memcpy_fast (p, &port, 2);
  port = clib_host_to_net_u16 (t->l4.port[1]);
  clib_memcpy_fast (p + 2, &port, 2);
  p[4] = t->l4.proto;
  p[5] = t->pkt.tcp_flags_valid ? t->pkt.tcp_flags : 0;
  p += 6;
  u32 rx = clib_host_to_net_u32 (vnet_buffer (b)->sw_if_index[VLIB_RX]);
  u32 tx = clib_host_to_net_u32 (is_output ? sw_if_index : ~0);
  clib_memcpy_fast (p, &rx, 4);
  clib_memcpy_fast (p + 4, &tx, 4);
  p[8] = is_output;
  p += 9;
  u64 ms = clib_host_to_net_u64 ((u64) (unix_time_now () * 1e3));
  clib_memcpy_fast (p, &ms, 8);
  p += 8;
  u32 len = vlib_buffer_length_in_chain (vm, b);
  if (is_output && len > vnet_buffer (b)->ip.save_rewrite_length)
    len -= vnet_buffer (b)->ip.save_rewrite_length; /* the L2 header the rewrite added */
  u32 octets = clib_host_to_net_u32 (len);
  u32 packets = clib_host_to_net_u32 (1);
  clib_memcpy_fast (p, &octets, 4);
  clib_memcpy_fast (p + 4, &packets, 4);
  p[8] = 2; /* gencoreVerdict: deny */
  p += 9;
  u32 a = clib_host_to_net_u32 (acl_index);
  u32 e = clib_host_to_net_u32 (entry);
  clib_memcpy_fast (p, &a, 4);
  clib_memcpy_fast (p + 4, &e, 4);

  ptd->next_data_offset += rsize;
  eb->current_length = ptd->next_data_offset;
  ptd->n_data_records++;
  return 1;
}

/* Worker context: send this thread's pending records of both families (end of each frame). */
void
gfw_export_flush (vlib_main_t *vm)
{
  gfw_main_t *gm = &gfw_main;
  ipfix_exporter_t *exp;
  if (!gm->export_ready || !(exp = gfw_exporter ()))
    return;
  u32 ti = vm->thread_index;
  for (u8 is_ip6 = 0; is_ip6 < 2; is_ip6++)
    {
      flow_report_t *fr = gfw_report (exp, is_ip6);
      if (!fr)
	continue;
      flow_report_per_thread_t *ptd = &fr->per_thread_data[ti];
      if (!ptd->buffer || ptd->next_data_offset <= exp->all_headers_size)
	continue;
      vnet_ipfix_exp_send_buffer (vm, exp, fr, &exp->streams[fr->stream_index], ti, ptd->buffer);
      ptd->n_data_records = 0;
    }
}
