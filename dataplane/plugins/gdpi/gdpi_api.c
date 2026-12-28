/*
 * gdpi binary API handlers (gdpi.api).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/interface.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ip/ip_format_fns.h>
#include <vnet/ethernet/ethernet_format_fns.h>

#include <gdpi/gdpi.h>
#include <gdpi/gdpi.api_enum.h>
#include <gdpi/gdpi.api_types.h>

#define REPLY_MSG_ID_BASE gdpi_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_gdpi_enable_disable_t_handler (vl_api_gdpi_enable_disable_t *mp)
{
  vl_api_gdpi_enable_disable_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  if (gdpi_enable_disable (&gdpi_main, ntohl (mp->sw_if_index), mp->enable, &err))
    {
      rv = VNET_API_ERROR_UNSPECIFIED;
      clib_error_report (err);
    }
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GDPI_ENABLE_DISABLE_REPLY);
}

static void
vl_api_gdpi_interface_dump_t_handler (vl_api_gdpi_interface_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  u32 *sw;
  vec_foreach (sw, gdpi_main.enabled_sw_if)
    {
      vl_api_gdpi_interface_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GDPI_INTERFACE_DETAILS + gdpi_main.msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl (*sw);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gdpi_app_rule_set_t_handler (vl_api_gdpi_app_rule_set_t *mp)
{
  vl_api_gdpi_app_rule_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  char *apps = vl_api_from_api_to_new_c_string (&mp->apps);
  char rule_id[sizeof (mp->rule_id) + 1];
  clib_memcpy (rule_id, mp->rule_id, sizeof (mp->rule_id));
  rule_id[sizeof (mp->rule_id)] = 0;
  if (gdpi_app_rule_set (&gdpi_main, ntohl (mp->rule_index), mp->is_add, mp->deny, rule_id,
			 apps ? apps : "", &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err); /* the name that failed is in the VPP log */
    }
  vec_free (apps);
  REPLY_MACRO (VL_API_GDPI_APP_RULE_SET_REPLY);
}

static void
vl_api_gdpi_app_rule_dump_t_handler (vl_api_gdpi_app_rule_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_app_rule_t *r;
  vec_foreach (r, gdpi_main.app_rules)
    {
      if (!r->in_use)
	continue;
      u32 n = vec_len (r->apps);
      vl_api_gdpi_app_rule_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp) + n);
      clib_memset (rmp, 0, sizeof (*rmp) + n);
      rmp->_vl_msg_id = htons (VL_API_GDPI_APP_RULE_DETAILS + gdpi_main.msg_id_base);
      rmp->context = mp->context;
      rmp->rule_index = htonl (r - gdpi_main.app_rules);
      rmp->deny = r->deny;
      rmp->blocked = clib_host_to_net_u64 (__atomic_load_n (&r->blocked, __ATOMIC_RELAXED));
      clib_memcpy (rmp->rule_id, r->rule_id, clib_min (vec_len (r->rule_id), sizeof (rmp->rule_id) - 1));
      vl_api_vec_to_api_string (r->apps, &rmp->apps);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gdpi_app_policy_set_t_handler (vl_api_gdpi_app_policy_set_t *mp)
{
  vl_api_gdpi_app_policy_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  u32 n = ntohl (mp->n_segments);
  gdpi_seg_t *segs = 0;
  for (u32 i = 0; i < n; i++)
    {
      gdpi_seg_t s = { .acl_index = ntohl (mp->segments[i].acl_index),
		       .rule_index = ntohl (mp->segments[i].rule_index) };
      vec_add1 (segs, s);
    }
  if (gdpi_app_policy_set (&gdpi_main, ntohl (mp->sw_if_index), mp->is_output, segs, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (segs);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GDPI_APP_POLICY_SET_REPLY);
}

static void
vl_api_gdpi_app_policy_dump_t_handler (vl_api_gdpi_app_policy_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gdpi_main.policy[dir]); i++)
      {
	gdpi_seg_t *segs = gdpi_main.policy[dir][i];
	if (!segs)
	  continue;
	u32 n = vec_len (segs), size = sizeof (vl_api_gdpi_app_policy_details_t) +
					 n * sizeof (vl_api_gdpi_segment_t);
	vl_api_gdpi_app_policy_details_t *rmp = vl_msg_api_alloc (size);
	clib_memset (rmp, 0, size);
	rmp->_vl_msg_id = htons (VL_API_GDPI_APP_POLICY_DETAILS + gdpi_main.msg_id_base);
	rmp->context = mp->context;
	rmp->sw_if_index = htonl (i);
	rmp->is_output = dir;
	rmp->n_segments = htonl (n);
	for (u32 k = 0; k < n; k++)
	  {
	    rmp->segments[k].acl_index = htonl (segs[k].acl_index);
	    rmp->segments[k].rule_index = htonl (segs[k].rule_index);
	  }
	vl_api_send_msg (reg, (u8 *) rmp);
      }
}

static void
vl_api_gdpi_ips_policy_set_t_handler (vl_api_gdpi_ips_policy_set_t *mp)
{
  vl_api_gdpi_ips_policy_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  u32 n = ntohl (mp->n_modes);
  u8 *modes = 0;
  vec_add (modes, mp->modes, n);
  if (gdpi_ips_policy_set (&gdpi_main, ntohl (mp->sw_if_index), mp->is_output, mp->is_add,
			   ntohl (mp->acl_index), modes, 0 /* no profiles */, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (modes);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GDPI_IPS_POLICY_SET_REPLY);
}

static void
vl_api_gdpi_ips_policy_dump_t_handler (vl_api_gdpi_ips_policy_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gdpi_main.ips[dir]); i++)
      {
	gdpi_ips_t *p = &gdpi_main.ips[dir][i];
	if (p->acl_index == ~0)
	  continue;
	u32 n = vec_len (p->modes), size = sizeof (vl_api_gdpi_ips_policy_details_t) + n;
	vl_api_gdpi_ips_policy_details_t *rmp = vl_msg_api_alloc (size);
	clib_memset (rmp, 0, size);
	rmp->_vl_msg_id = htons (VL_API_GDPI_IPS_POLICY_DETAILS + gdpi_main.msg_id_base);
	rmp->context = mp->context;
	rmp->sw_if_index = htonl (i);
	rmp->is_output = dir;
	rmp->acl_index = htonl (p->acl_index);
	rmp->n_modes = htonl (n);
	if (n)
	  clib_memcpy (rmp->modes, p->modes, n);
	vl_api_send_msg (reg, (u8 *) rmp);
      }
}

static void
vl_api_gdpi_ips_policy_set_v2_t_handler (vl_api_gdpi_ips_policy_set_v2_t *mp)
{
  vl_api_gdpi_ips_policy_set_v2_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  u32 n = ntohl (mp->n_entries);
  u8 *modes = 0, *profiles = 0;
  for (u32 i = 0; i < n; i++)
    {
      vec_add1 (modes, mp->entries[i].mode);
      vec_add1 (profiles, mp->entries[i].profile);
    }
  if (gdpi_ips_policy_set (&gdpi_main, ntohl (mp->sw_if_index), mp->is_output, mp->is_add,
			   ntohl (mp->acl_index), modes, profiles, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (modes);
  vec_free (profiles);
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GDPI_IPS_POLICY_SET_V2_REPLY);
}

static void
vl_api_gdpi_ips_policy_v2_dump_t_handler (vl_api_gdpi_ips_policy_v2_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gdpi_main.ips[dir]); i++)
      {
	gdpi_ips_t *p = &gdpi_main.ips[dir][i];
	if (p->acl_index == ~0)
	  continue;
	u32 n = vec_len (p->modes);
	u32 size = sizeof (vl_api_gdpi_ips_policy_v2_details_t) + n * sizeof (vl_api_gdpi_ips_entry_t);
	vl_api_gdpi_ips_policy_v2_details_t *rmp = vl_msg_api_alloc (size);
	clib_memset (rmp, 0, size);
	rmp->_vl_msg_id = htons (VL_API_GDPI_IPS_POLICY_V2_DETAILS + gdpi_main.msg_id_base);
	rmp->context = mp->context;
	rmp->sw_if_index = htonl (i);
	rmp->is_output = dir;
	rmp->acl_index = htonl (p->acl_index);
	rmp->n_entries = htonl (n);
	for (u32 k = 0; k < n; k++)
	  {
	    rmp->entries[k].mode = p->modes[k];
	    rmp->entries[k].profile = k < vec_len (p->profiles) ? p->profiles[k] : GDPI_PROFILE_NONE;
	  }
	vl_api_send_msg (reg, (u8 *) rmp);
      }
}

/* An API address as gdpi's: either family (ADR-0098). */
static_always_inline void
gdpi_addr_decode (const vl_api_address_t *in, gdpi_addr_t *out)
{
  out->is_ip6 = ip_address_decode (in, &out->addr) == IP46_TYPE_IP6;
}

/* Not mp-safe on purpose: the barrier lets the handler change the workers' flow tables. */
static void
vl_api_gdpi_flow_block_t_handler (vl_api_gdpi_flow_block_t *mp)
{
  vl_api_gdpi_flow_block_reply_t *rmp;
  int rv = 0;
  gdpi_addr_t src, dst;
  u8 found = 0, profile = GDPI_PROFILE_NONE, blocked = 0;
  gdpi_addr_decode (&mp->src, &src);
  gdpi_addr_decode (&mp->dst, &dst);
  if (src.is_ip6 != dst.is_ip6)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    blocked = gdpi_flow_block (&gdpi_main, &src, &dst, mp->src_port /* network order */,
			       mp->dst_port, mp->proto, clib_net_to_host_u64 (mp->profile_mask),
			       &found, &profile);
  REPLY_MACRO2_ZERO (VL_API_GDPI_FLOW_BLOCK_REPLY, ({
		  rmp->found = found;
		  rmp->blocked = blocked;
		  rmp->profile = profile;
		}));
}

/* Capture (ADR-0060). */
static void
vl_api_gdpi_capture_enable_t_handler (vl_api_gdpi_capture_enable_t *mp)
{
  vl_api_gdpi_capture_enable_reply_t *rmp;
  int rv = 0;
  clib_error_t *err =
    gdpi_capture_enable (&gdpi_main, mp->enable, ntohl (mp->ring_mb), ntohl (mp->window_mb));
  if (err)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  REPLY_MACRO (VL_API_GDPI_CAPTURE_ENABLE_REPLY);
}

static void
vl_api_gdpi_capture_profile_set_t_handler (vl_api_gdpi_capture_profile_set_t *mp)
{
  vl_api_gdpi_capture_profile_set_reply_t *rmp;
  int rv = 0;
  clib_error_t *err = gdpi_capture_profile_set (&gdpi_main, mp->index, mp->is_add,
						ntohs (mp->snaplen), mp->on_alert);
  if (err)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  REPLY_MACRO (VL_API_GDPI_CAPTURE_PROFILE_SET_REPLY);
}

static void
vl_api_gdpi_capture_profile_dump_t_handler (vl_api_gdpi_capture_profile_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_main_t *gm = &gdpi_main;
  for (u32 i = 0; i < vec_len (gm->cap_profiles); i++)
    {
      gdpi_cap_profile_t *p = &gm->cap_profiles[i];
      if (!p->in_use)
	continue;
      vl_api_gdpi_capture_profile_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GDPI_CAPTURE_PROFILE_DETAILS + gm->msg_id_base);
      rmp->context = mp->context;
      rmp->index = i;
      rmp->snaplen = htons (p->snaplen);
      rmp->on_alert = p->on_alert;
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gdpi_capture_flow_t_handler (vl_api_gdpi_capture_flow_t *mp)
{
  vl_api_gdpi_capture_flow_reply_t *rmp;
  int rv = 0;
  gdpi_addr_t src, dst;
  u8 found = 0, captured = 0;
  u32 window = 0;
  u64 session_id = 0;
  gdpi_addr_decode (&mp->src, &src);
  gdpi_addr_decode (&mp->dst, &dst);
  if (src.is_ip6 != dst.is_ip6)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    gdpi_capture_flow (&gdpi_main, &src, &dst, mp->src_port /* network order */, mp->dst_port,
		       mp->proto, &found, &captured, &window, &session_id);
  REPLY_MACRO2_ZERO (VL_API_GDPI_CAPTURE_FLOW_REPLY, ({
		  rmp->found = found;
		  rmp->captured = captured;
		  rmp->window_packets = htonl (window);
		  rmp->session_id = clib_host_to_net_u64 (session_id);
		}));
}

static void
vl_api_gdpi_capture_get_t_handler (vl_api_gdpi_capture_get_t *mp)
{
  vl_api_gdpi_capture_get_reply_t *rmp;
  gdpi_main_t *gm = &gdpi_main;
  int rv = 0;
  u64 records, dropped, window, alerts;
  gdpi_capture_counters (gm, &records, &dropped, &window, &alerts);
  REPLY_MACRO2_ZERO (VL_API_GDPI_CAPTURE_GET_REPLY, ({
		  rmp->enabled = gm->cap_enabled;
		  rmp->ring_mb = htonl (gm->cap_ring_mb);
		  rmp->window_mb = htonl (gm->cap_window_mb);
		  rmp->generation = clib_host_to_net_u64 (gm->cap_enabled ? gm->cap_hdr->generation : 0);
		  rmp->records = clib_host_to_net_u64 (records);
		  rmp->dropped = clib_host_to_net_u64 (dropped);
		  rmp->alerts = clib_host_to_net_u64 (alerts);
		  rmp->window_packets = clib_host_to_net_u64 (window);
		}));
}

static void
vl_api_gdpi_addr_block_t_handler (vl_api_gdpi_addr_block_t *mp)
{
  vl_api_gdpi_addr_block_reply_t *rmp;
  int rv = 0;
  gdpi_addr_t a;
  gdpi_addr_decode (&mp->addr, &a);
  if (ip46_address_is_zero (&a.addr))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    gdpi_addr_block (&gdpi_main, &a, mp->is_add);
  REPLY_MACRO (VL_API_GDPI_ADDR_BLOCK_REPLY);
}

/* Not mp-safe: the barrier lets the handler change what the workers read. */
static void
vl_api_gdpi_addr_cut_t_handler (vl_api_gdpi_addr_cut_t *mp)
{
  vl_api_gdpi_addr_cut_reply_t *rmp;
  int rv = 0;
  gdpi_addr_t a, *keep = 0;
  gdpi_addr_decode (&mp->addr, &a);
  if (mp->is_add && ip46_address_is_zero (&a.addr))
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    {
      for (u32 i = 0; mp->is_add && i < mp->n_keep; i++)
	{
	  gdpi_addr_t k;
	  gdpi_addr_decode (&mp->keep[i], &k);
	  vec_add1 (keep, k);
	}
      gdpi_addr_cut (&gdpi_main, &a, mp->is_add, keep, vlib_time_now (vlib_get_main ()));
      vec_free (keep);
    }
  REPLY_MACRO (VL_API_GDPI_ADDR_CUT_REPLY);
}

static void
vl_api_gdpi_addr_block_dump_t_handler (vl_api_gdpi_addr_block_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  hash_pair_t *hp;
  hash_foreach_pair (hp, gdpi_main.blocked_addrs, ({
		       vl_api_gdpi_addr_block_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
		       clib_memset (rmp, 0, sizeof (*rmp));
		       rmp->_vl_msg_id =
			 htons (VL_API_GDPI_ADDR_BLOCK_DETAILS + gdpi_main.msg_id_base);
		       rmp->context = mp->context;
		       ip46_address_t a = { .ip4.as_u32 = (u32) hp->key };
		       ip_address_encode (&a, IP46_TYPE_IP4, &rmp->addr);
		       vl_api_send_msg (reg, (u8 *) rmp);
		     }));
  ip6_address_t *all = gdpi_addr_block6_list (&gdpi_main), *a6;
  vec_foreach (a6, all)
    {
      vl_api_gdpi_addr_block_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GDPI_ADDR_BLOCK_DETAILS + gdpi_main.msg_id_base);
      rmp->context = mp->context;
      ip46_address_t a = { .ip6 = *a6 };
      ip_address_encode (&a, IP46_TYPE_IP6, &rmp->addr);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
  vec_free (all);
}

/* Bandwidth limits and marking (ADR-0057). */

static void
vl_api_gdpi_qos_class_set_t_handler (vl_api_gdpi_qos_class_set_t *mp)
{
  vl_api_gdpi_qos_class_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  char name[65];
  clib_memcpy (name, mp->name, 64);
  name[64] = 0;
  if (gdpi_qos_class_set (&gdpi_main, ntohl (mp->index), mp->is_add, mp->per, mp->dscp, mp->priority, mp->capture,
			  ntohl (mp->upload_kbps), ntohl (mp->download_kbps), name, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  REPLY_MACRO (VL_API_GDPI_QOS_CLASS_SET_REPLY);
}

static void
vl_api_gdpi_qos_class_dump_t_handler (vl_api_gdpi_qos_class_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_main_t *gm = &gdpi_main;
  gdpi_qos_class_t *c;
  vec_foreach (c, gm->qos_classes)
    {
      if (!c->in_use)
	continue;
      u32 i = c - gm->qos_classes;
      vl_api_gdpi_qos_class_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GDPI_QOS_CLASS_DETAILS + gm->msg_id_base);
      rmp->context = mp->context;
      rmp->index = htonl (i);
      rmp->per = c->per;
      rmp->dscp = c->dscp;
      rmp->priority = c->priority;
      rmp->capture = c->capture;
      rmp->upload_kbps = htonl (c->kbps[0]);
      rmp->download_kbps = htonl (c->kbps[1]);
      clib_memcpy (rmp->name, c->name, clib_min (vec_len (c->name), 63));
      rmp->budgets = htonl (gdpi_qos_budgets (gm, i));
      for (int d = 0; d < 2; d++)
	{
	  vlib_counter_t p, x;
	  vlib_get_combined_counter (&gm->qos_passed[d], i, &p);
	  vlib_get_combined_counter (&gm->qos_dropped[d], i, &x);
	  rmp->passed_packets[d] = clib_host_to_net_u64 (p.packets);
	  rmp->passed_bytes[d] = clib_host_to_net_u64 (p.bytes);
	  rmp->dropped_packets[d] = clib_host_to_net_u64 (x.packets);
	  rmp->dropped_bytes[d] = clib_host_to_net_u64 (x.bytes);
	}
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gdpi_qos_acl_set_t_handler (vl_api_gdpi_qos_acl_set_t *mp)
{
  vl_api_gdpi_qos_acl_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  u32 n = ntohl (mp->n_entries);
  u16 *classes = 0;
  for (u32 i = 0; i < n; i++)
    vec_add1 (classes, ntohs (mp->classes[i]));
  if (gdpi_qos_acl_set (&gdpi_main, ntohl (mp->acl_index), classes, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (classes);
  REPLY_MACRO (VL_API_GDPI_QOS_ACL_SET_REPLY);
}

static void
vl_api_gdpi_qos_acl_dump_t_handler (vl_api_gdpi_qos_acl_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_main_t *gm = &gdpi_main;
  for (u32 a = 0; a < vec_len (gm->qos_by_acl); a++)
    {
      u16 *v = gm->qos_by_acl[a];
      if (!vec_len (v))
	continue;
      u32 n = vec_len (v);
      vl_api_gdpi_qos_acl_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp) + n * sizeof (u16));
      clib_memset (rmp, 0, sizeof (*rmp) + n * sizeof (u16));
      rmp->_vl_msg_id = htons (VL_API_GDPI_QOS_ACL_DETAILS + gm->msg_id_base);
      rmp->context = mp->context;
      rmp->acl_index = htonl (a);
      rmp->n_entries = htonl (n);
      for (u32 i = 0; i < n; i++)
	rmp->classes[i] = htons (v[i]);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gdpi_qos_point_set_t_handler (vl_api_gdpi_qos_point_set_t *mp)
{
  vl_api_gdpi_qos_point_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  if (gdpi_qos_point_set (&gdpi_main, ntohl (mp->sw_if_index), mp->is_output, mp->is_add,
			  ntohl (mp->acl_index), &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GDPI_QOS_POINT_SET_REPLY);
}

static void
vl_api_gdpi_qos_point_dump_t_handler (vl_api_gdpi_qos_point_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_main_t *gm = &gdpi_main;
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gm->qos_point[dir]); i++)
      {
	if (gm->qos_point[dir][i].acl_index == ~0)
	  continue;
	vl_api_gdpi_qos_point_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
	clib_memset (rmp, 0, sizeof (*rmp));
	rmp->_vl_msg_id = htons (VL_API_GDPI_QOS_POINT_DETAILS + gm->msg_id_base);
	rmp->context = mp->context;
	rmp->sw_if_index = htonl (i);
	rmp->is_output = dir;
	rmp->acl_index = htonl (gm->qos_point[dir][i].acl_index);
	vl_api_send_msg (reg, (u8 *) rmp);
      }
}

static void
vl_api_gdpi_qos_users_set_t_handler (vl_api_gdpi_qos_users_set_t *mp)
{
  vl_api_gdpi_qos_users_set_reply_t *rmp;
  int rv = 0;
  u32 n = ntohl (mp->n_users);
  ip4_address_t *addrs = 0;
  u32 *users = 0;
  for (u32 i = 0; i < n; i++)
    {
      ip4_address_t a;
      ip4_address_decode (mp->users[i].addr, &a);
      vec_add1 (addrs, a);
      vec_add1 (users, ntohl (mp->users[i].user));
    }
  gdpi_qos_users_set (&gdpi_main, addrs, users);
  vec_free (addrs);
  vec_free (users);
  REPLY_MACRO (VL_API_GDPI_QOS_USERS_SET_REPLY);
}

static void
vl_api_gdpi_qos_users_dump_t_handler (vl_api_gdpi_qos_users_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg || !gdpi_main.qos_users)
    return;
  hash_pair_t *hp;
  hash_foreach_pair (hp, gdpi_main.qos_users, ({
		       vl_api_gdpi_qos_users_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
		       clib_memset (rmp, 0, sizeof (*rmp));
		       rmp->_vl_msg_id =
			 htons (VL_API_GDPI_QOS_USERS_DETAILS + gdpi_main.msg_id_base);
		       rmp->context = mp->context;
		       ip4_address_t a = { .as_u32 = (u32) hp->key };
		       ip4_address_encode (&a, rmp->addr);
		       rmp->user = htonl ((u32) hp->value[0] - 1);
		       vl_api_send_msg (reg, (u8 *) rmp);
		     }));
}

static void
vl_api_gdpi_queue_table_set_t_handler (vl_api_gdpi_queue_table_set_t *mp)
{
  vl_api_gdpi_queue_table_set_reply_t *rmp;
  int rv = 0;
  clib_error_t *err = 0;
  u32 n = ntohl (mp->n_entries);
  gdpi_queue_entry_t *entries = 0;
  if (n > GDPI_QUEUE_MAX_ENTRIES)
    {
      rv = VNET_API_ERROR_TABLE_TOO_BIG;
      goto done;
    }
  for (u32 i = 0; i < n; i++)
    {
      vl_api_gdpi_queue_entry_t *in = mp->entries + i;
      gdpi_queue_entry_t e = { .len = in->len, .rank = in->rank,
			       .class_index = ntohs (in->class_index) };
      if (in->is_mac)
	{
	  e.kind = GDPI_QUEUE_KIND_MAC;
	  clib_memcpy_fast (e.mac, in->mac, sizeof (e.mac));
	}
      else
	e.is_ip6 = ip_address_decode (&in->prefix, &e.addr) == IP46_TYPE_IP6;
      vec_add1 (entries, e);
    }
  if (gdpi_queue_table_set (&gdpi_main, entries, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
done:
  vec_free (entries);
  REPLY_MACRO (VL_API_GDPI_QUEUE_TABLE_SET_REPLY);
}

typedef struct
{
  vl_api_registration_t *reg;
  u32 context;
} gdpi_queue_dump_ctx_t;

static int
gdpi_queue_dump_fn (gdpi_queue_entry_t *e, void *arg)
{
  gdpi_queue_dump_ctx_t *ctx = arg;
  vl_api_gdpi_queue_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
  clib_memset (rmp, 0, sizeof (*rmp));
  rmp->_vl_msg_id = htons (VL_API_GDPI_QUEUE_DETAILS + gdpi_main.msg_id_base);
  rmp->context = ctx->context;
  if (e->kind == GDPI_QUEUE_KIND_MAC)
    {
      rmp->entry.is_mac = 1;
      clib_memcpy_fast (rmp->entry.mac, e->mac, sizeof (e->mac));
    }
  else
    {
      ip_address_encode (&e->addr, e->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, &rmp->entry.prefix);
      rmp->entry.len = e->len;
    }
  rmp->entry.rank = e->rank;
  rmp->entry.class_index = htons (e->class_index);
  vl_api_send_msg (ctx->reg, (u8 *) rmp);
  return 0;
}

static void
vl_api_gdpi_queue_dump_t_handler (vl_api_gdpi_queue_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_queue_dump_ctx_t ctx = { .reg = reg, .context = mp->context };
  gdpi_queue_foreach (&gdpi_main, gdpi_queue_dump_fn, &ctx);
}

static void
vl_api_gdpi_client_dump_t_handler (vl_api_gdpi_client_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  u32 max = ntohl (mp->max);
  if (max == 0 || max > GDPI_CLIENT_RATES_MAX)
    max = GDPI_CLIENT_RATES_MAX;
  gdpi_client_rate_t *r;
  u32 sent = 0;
  vec_foreach (r, gdpi_main.client_rates)
    {
      if (sent++ >= max)
	break;
      vl_api_gdpi_client_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GDPI_CLIENT_DETAILS + gdpi_main.msg_id_base);
      rmp->context = mp->context;
      ip_address_encode (&r->addr, r->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, &rmp->addr);
      if (r->mac_ok)
	{
	  rmp->has_mac = 1;
	  clib_memcpy_fast (rmp->mac, r->mac, sizeof (r->mac));
	}
      rmp->up_bps = clib_host_to_net_u64 ((u64) r->bps[0]);
      rmp->down_bps = clib_host_to_net_u64 ((u64) r->bps[1]);
      rmp->up_pps = clib_host_to_net_u64 ((u64) r->pps[0]);
      rmp->down_pps = clib_host_to_net_u64 ((u64) r->pps[1]);
      rmp->flows = htonl (r->flows);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

/* Multi-WAN (ADR-0073). */

static void
vl_api_gdpi_wan_links_set_t_handler (vl_api_gdpi_wan_links_set_t *mp)
{
  vl_api_gdpi_wan_links_set_reply_t *rmp;
  gdpi_main_t *gm = &gdpi_main;
  clib_error_t *err = 0;
  int rv = 0;
  gdpi_wan_link_t *links = 0;
  for (u32 i = 0; i < mp->n_links; i++)
    {
      vl_api_gdpi_wan_link_t *l = mp->links + i;
      gdpi_wan_link_t w = { .table_id = ntohl (l->table_id), .sw_if_index = ntohl (l->sw_if_index),
			    .weight = ntohs (l->weight), .tier = l->tier, .up = l->up, .up6 = l->up6 };
      vec_add1 (links, w);
    }
  if (gdpi_wan_links_set (gm, links, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (links);
  REPLY_MACRO (VL_API_GDPI_WAN_LINKS_SET_REPLY);
}

static void
vl_api_gdpi_wan_route_set_t_handler (vl_api_gdpi_wan_route_set_t *mp)
{
  vl_api_gdpi_wan_route_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  u32 n = ntohl (mp->n_entries);
  gdpi_wan_route_t *routes = 0;
  for (u32 i = 0; i < n; i++)
    {
      gdpi_wan_route_t r = { .table_id = ntohl (mp->routes[i].table_id),
			     .no_fallback = mp->routes[i].no_fallback };
      vec_add1 (routes, r);
    }
  if (gdpi_wan_route_set (&gdpi_main, ntohl (mp->acl_index), routes, &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (routes);
  REPLY_MACRO (VL_API_GDPI_WAN_ROUTE_SET_REPLY);
}

static void
vl_api_gdpi_wan_route_get_t_handler (vl_api_gdpi_wan_route_get_t *mp)
{
  vl_api_gdpi_wan_route_get_reply_t *rmp;
  gdpi_main_t *gm = &gdpi_main;
  int rv = 0;
  u32 acl = gm->wan_route && gm->wan_route[0].lc_index != ~0 ? gm->wan_route[0].acl_index : ~0;
  u32 n = acl == ~0 ? 0 : vec_len (gm->wan_routes);
  REPLY_MACRO3 (VL_API_GDPI_WAN_ROUTE_GET_REPLY, n * sizeof (vl_api_gdpi_wan_route_t), ({
		  rmp->acl_index = htonl (acl);
		  rmp->n_entries = htonl (n);
		  for (u32 i = 0; i < n; i++)
		    {
		      rmp->routes[i].table_id = htonl (gm->wan_routes[i].table_id);
		      rmp->routes[i].no_fallback = gm->wan_routes[i].no_fallback;
		    }
		}));
}

static void
vl_api_gdpi_wan_link_dump_t_handler (vl_api_gdpi_wan_link_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_main_t *gm = &gdpi_main;
  u64 flows[GDPI_WAN_MAX_LINKS];
  gdpi_wan_counters (gm, flows);
  for (u32 s = 0; s < GDPI_WAN_MAX_LINKS; s++)
    {
      gdpi_wan_link_t *l = gm->wan_links + s;
      if (!l->in_use)
	continue;
      vl_api_gdpi_wan_link_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GDPI_WAN_LINK_DETAILS + gm->msg_id_base);
      rmp->context = mp->context;
      rmp->slot = s;
      rmp->link.table_id = htonl (l->table_id);
      rmp->link.sw_if_index = htonl (l->sw_if_index);
      rmp->link.weight = htons (l->weight);
      rmp->link.tier = l->tier;
      rmp->link.up = l->up;
      rmp->link.up6 = l->up6;
      rmp->flows = clib_host_to_net_u64 (flows[s]);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

/* URL categories (ADR-0089). Thread-safe: the load maps and checks the file without the
 * barrier and takes it only for the swap. */
static void
vl_api_gdpi_url_db_load_t_handler (vl_api_gdpi_url_db_load_t *mp)
{
  vl_api_gdpi_url_db_load_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  char *path = vl_api_from_api_to_new_c_string (&mp->path);
  if (gdpi_url_db_load (&gdpi_main, path ? path : "", clib_net_to_host_u64 (mp->id), &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (path);
  REPLY_MACRO (VL_API_GDPI_URL_DB_LOAD_REPLY);
}

static void
vl_api_gdpi_url_db_get_t_handler (vl_api_gdpi_url_db_get_t *mp)
{
  vl_api_gdpi_url_db_get_reply_t *rmp;
  int rv = 0;
  gdpi_url_db_t *db = gdpi_main.url_db;
  REPLY_MACRO2_ZERO (VL_API_GDPI_URL_DB_GET_REPLY, ({
		  rmp->loaded = db != 0;
		  if (db)
		    {
		      rmp->id = clib_host_to_net_u64 (db->id);
		      rmp->n_entries = clib_host_to_net_u64 (db->n_entries);
		      rmp->n_categories = htonl (db->n_cats);
		    }
		}));
}

static void
vl_api_gdpi_custom_protocols_load_t_handler (vl_api_gdpi_custom_protocols_load_t *mp)
{
  vl_api_gdpi_custom_protocols_load_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  char *path = vl_api_from_api_to_new_c_string (&mp->path);
  if (gdpi_custom_protocols_load (&gdpi_main, path ? path : "", clib_net_to_host_u64 (mp->id),
				  ntohl (mp->n_apps), &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (path);
  REPLY_MACRO (VL_API_GDPI_CUSTOM_PROTOCOLS_LOAD_REPLY);
}

static void
vl_api_gdpi_custom_protocols_get_t_handler (vl_api_gdpi_custom_protocols_get_t *mp)
{
  vl_api_gdpi_custom_protocols_get_reply_t *rmp;
  int rv = 0;
  gdpi_main_t *gm = &gdpi_main;
  REPLY_MACRO2_ZERO (VL_API_GDPI_CUSTOM_PROTOCOLS_GET_REPLY, ({
		  rmp->id = clib_host_to_net_u64 (gm->custom_id);
		  rmp->n_apps = htonl (gm->custom_n);
		}));
}

static void
vl_api_gdpi_ips_bypass_set_t_handler (vl_api_gdpi_ips_bypass_set_t *mp)
{
  vl_api_gdpi_ips_bypass_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;
  char *apps = vl_api_from_api_to_new_c_string (&mp->apps);
  if (gdpi_ips_bypass_set (&gdpi_main, mp->profile, clib_net_to_host_u64 (mp->bytes),
			   apps ? apps : "", &err))
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  vec_free (apps);
  REPLY_MACRO (VL_API_GDPI_IPS_BYPASS_SET_REPLY);
}

static void
vl_api_gdpi_ips_bypass_dump_t_handler (vl_api_gdpi_ips_bypass_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gdpi_main_t *gm = &gdpi_main;
  for (u32 i = 0; i < GDPI_IPS_MAX_PROFILES; i++)
    {
      gdpi_ips_bypass_t *b = &gm->bypass[i];
      u64 n[2] = { 0, 0 };
      gdpi_per_thread_t *pt;
      vec_foreach (pt, gm->per_thread)
	{
	  n[0] += __atomic_load_n (&pt->bypassed[0][i], __ATOMIC_RELAXED);
	  n[1] += __atomic_load_n (&pt->bypassed[1][i], __ATOMIC_RELAXED);
	}
      if (!b->bytes && !b->apps.in_use && !n[0] && !n[1])
	continue;
      u32 len = vec_len (b->apps.apps);
      vl_api_gdpi_ips_bypass_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp) + len);
      clib_memset (rmp, 0, sizeof (*rmp) + len);
      rmp->_vl_msg_id = htons (VL_API_GDPI_IPS_BYPASS_DETAILS + gm->msg_id_base);
      rmp->context = mp->context;
      rmp->profile = i;
      rmp->bytes = clib_host_to_net_u64 (b->bytes);
      rmp->bypassed_size = clib_host_to_net_u64 (n[0]);
      rmp->bypassed_app = clib_host_to_net_u64 (n[1]);
      vl_api_vec_to_api_string (b->apps.apps, &rmp->apps);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

#include <gdpi/gdpi.api.c>

clib_error_t *
gdpi_api_hookup (vlib_main_t *vm)
{
  gdpi_main.msg_id_base = setup_message_id_table ();
  vl_api_set_msg_thread_safe (vlibapi_get_main (), gdpi_main.msg_id_base + VL_API_GDPI_URL_DB_LOAD, 1);
  return 0;
}
