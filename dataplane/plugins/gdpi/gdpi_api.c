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

/* Not mp-safe on purpose: the barrier lets the handler change the workers' flow tables. */
static void
vl_api_gdpi_flow_block_t_handler (vl_api_gdpi_flow_block_t *mp)
{
  vl_api_gdpi_flow_block_reply_t *rmp;
  int rv = 0;
  ip4_address_t src, dst;
  u8 found = 0, profile = GDPI_PROFILE_NONE, blocked;
  ip4_address_decode (mp->src, &src);
  ip4_address_decode (mp->dst, &dst);
  blocked = gdpi_flow_block (&gdpi_main, src, dst, mp->src_port /* network order */,
			     mp->dst_port, mp->proto, clib_net_to_host_u64 (mp->profile_mask),
			     &found, &profile);
  REPLY_MACRO2 (VL_API_GDPI_FLOW_BLOCK_REPLY, ({
		  rmp->found = found;
		  rmp->blocked = blocked;
		  rmp->profile = profile;
		}));
}

static void
vl_api_gdpi_addr_block_t_handler (vl_api_gdpi_addr_block_t *mp)
{
  vl_api_gdpi_addr_block_reply_t *rmp;
  int rv = 0;
  ip4_address_t a;
  ip4_address_decode (mp->addr, &a);
  if (a.as_u32 == 0)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else
    gdpi_addr_block (&gdpi_main, a, mp->is_add);
  REPLY_MACRO (VL_API_GDPI_ADDR_BLOCK_REPLY);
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
		       ip4_address_t a = { .as_u32 = (u32) hp->key };
		       ip4_address_encode (&a, rmp->addr);
		       vl_api_send_msg (reg, (u8 *) rmp);
		     }));
}

#include <gdpi/gdpi.api.c>

clib_error_t *
gdpi_api_hookup (vlib_main_t *vm)
{
  gdpi_main.msg_id_base = setup_message_id_table ();
  return 0;
}
