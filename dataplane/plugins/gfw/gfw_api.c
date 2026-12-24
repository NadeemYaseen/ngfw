/*
 * gfw binary API handlers (gfw.api). Not mp-safe on purpose: they run under the worker barrier.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/interface.h>

#include <gfw/gfw.h>
#include <gfw/gfw.api_enum.h>
#include <gfw/gfw.api_types.h>

#define REPLY_MSG_ID_BASE gfw_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_gfw_deny_log_set_t_handler (vl_api_gfw_deny_log_set_t *mp)
{
  vl_api_gfw_deny_log_set_reply_t *rmp;
  int rv = 0;
  clib_error_t *err = gfw_deny_log_set (&gfw_main, mp->enable, ntohl (mp->records_per_second), ntohl (mp->burst),
					ntohl (mp->dedupe_ms), ntohl (mp->inspect_per_second));
  if (err)
    {
      rv = VNET_API_ERROR_UNSPECIFIED;
      clib_error_report (err);
    }
  REPLY_MACRO (VL_API_GFW_DENY_LOG_SET_REPLY);
}

static void
vl_api_gfw_deny_log_get_t_handler (vl_api_gfw_deny_log_get_t *mp)
{
  vl_api_gfw_deny_log_get_reply_t *rmp;
  gfw_main_t *gm = &gfw_main;
  int rv = 0;
  gfw_counters_t c;
  gfw_counters (gm, &c);
  REPLY_MACRO2_ZERO (VL_API_GFW_DENY_LOG_GET_REPLY, ({
		  rmp->enable = gm->enabled;
		  rmp->export_ready = gm->export_ready;
		  rmp->records_per_second = htonl (gm->records_per_second);
		  rmp->burst = htonl (gm->burst);
		  rmp->dedupe_ms = htonl (gm->dedupe_ms);
		  rmp->inspect_per_second = htonl (gm->inspect_per_second);
		  rmp->acl_drops = clib_host_to_net_u64 (c.acl_drops);
		  rmp->logged = clib_host_to_net_u64 (c.logged);
		  rmp->deduplicated = clib_host_to_net_u64 (c.deduplicated);
		  rmp->rate_limited = clib_host_to_net_u64 (c.rate_limited);
		  rmp->not_logged = clib_host_to_net_u64 (c.not_logged);
		  rmp->inspect_skipped = clib_host_to_net_u64 (c.inspect_skipped);
		  rmp->no_policy = clib_host_to_net_u64 (c.no_policy);
		  rmp->unexported = clib_host_to_net_u64 (c.unexported);
		}));
}

static void
vl_api_gfw_deny_log_interface_set_t_handler (vl_api_gfw_deny_log_interface_set_t *mp)
{
  vl_api_gfw_deny_log_interface_set_reply_t *rmp;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  u32 n = ntohl (mp->n_entries);
  u32 *entries = 0;
  for (u32 i = 0; i < n; i++)
    vec_add1 (entries, ntohl (mp->entries[i]));
  clib_error_t *err = gfw_interface_set (&gfw_main, ntohl (mp->sw_if_index), mp->is_output, mp->is_add,
					 ntohl (mp->acl_index), entries);
  vec_free (entries);
  if (err)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GFW_DENY_LOG_INTERFACE_SET_REPLY);
}

static void
vl_api_gfw_deny_log_interface_dump_t_handler (vl_api_gfw_deny_log_interface_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gfw_main_t *gm = &gfw_main;
  u32 *entries = 0;
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gm->points[dir]); i++)
      {
	gfw_point_t *p = &gm->points[dir][i];
	if (p->acl_index == ~0)
	  continue;
	vec_reset_length (entries);
	uword e;
	clib_bitmap_foreach (e, p->logged)
	  vec_add1 (entries, e);
	u32 n = vec_len (entries);
	u32 size = sizeof (vl_api_gfw_deny_log_interface_details_t) + n * sizeof (u32);
	vl_api_gfw_deny_log_interface_details_t *rmp = vl_msg_api_alloc (size);
	clib_memset (rmp, 0, size);
	rmp->_vl_msg_id = htons (VL_API_GFW_DENY_LOG_INTERFACE_DETAILS + gm->msg_id_base);
	rmp->context = mp->context;
	rmp->sw_if_index = htonl (i);
	rmp->is_output = dir;
	rmp->acl_index = htonl (p->acl_index);
	rmp->n_entries = htonl (n);
	for (u32 k = 0; k < n; k++)
	  rmp->entries[k] = htonl (entries[k]);
	vl_api_send_msg (reg, (u8 *) rmp);
      }
  vec_free (entries);
}

#include <gfw/gfw.api.c>

clib_error_t *
gfw_api_hookup (vlib_main_t *vm)
{
  gfw_main.msg_id_base = setup_message_id_table ();
  return 0;
}
