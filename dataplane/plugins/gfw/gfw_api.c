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
#include <gfw/v2.h>
#include <vnet/sfdp/sfdp.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ip/ip_format_fns.h>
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

/* --- gfw v2 (ADR-0130) --- */

static void
vl_api_gfw_v2_set_t_handler (vl_api_gfw_v2_set_t *mp)
{
  vl_api_gfw_v2_set_reply_t *rmp;
  int rv = 0;
  clib_error_t *err = gfw_v2_set (mp->mode, ntohl (mp->established), ntohl (mp->tcp_established), ntohl (mp->security), mp->alg_off);
  if (err)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  REPLY_MACRO (VL_API_GFW_V2_SET_REPLY);
}

static void
gfw_v2_get_fill (vl_api_gfw_v2_get_reply_t *rmp, gfw_v2_main_t *vm2, gfw_v2_counters_t *c)
{
  rmp->sfdp_ready = gfw_v2_sfdp_available ();
  rmp->max_sessions = htonl (sfdp_num_sessions ());
  rmp->mode = vm2->mode;
  rmp->established = htonl (vm2->timeouts[0]);
  rmp->tcp_established = htonl (vm2->timeouts[1]);
  rmp->security = htonl (vm2->timeouts[2]);
  rmp->alg_off = vm2->alg_off;
#define _(n, s) rmp->n = clib_host_to_net_u64 (c->n);
  foreach_gfw_v2_counter
#undef _
}

static void
vl_api_gfw_v2_get_t_handler (vl_api_gfw_v2_get_t *mp)
{
  vl_api_gfw_v2_get_reply_t *rmp;
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  int rv = 0;
  gfw_v2_counters_t c;
  gfw_v2_counters (&c);
  REPLY_MACRO2_ZERO (VL_API_GFW_V2_GET_REPLY, ({ gfw_v2_get_fill (rmp, vm2, &c); }));
}

static void
vl_api_gfw_v2_import_t_handler (vl_api_gfw_v2_import_t *mp)
{
  vl_api_gfw_v2_import_reply_t *rmp;
  vlib_main_t *vm = vlib_get_main ();
  int rv = 0;
  u32 n = ntohl (mp->count), done[3] = { 0 };
  if (!gfw_v2_sfdp_available ())
    rv = VNET_API_ERROR_FEATURE_DISABLED;
  else
    for (u32 i = 0; i < n; i++)
      {
	vl_api_gfw_v2_import_entry_t *e = &mp->entries[i];
	ip46_address_t src, dst;
	ip46_type_t t1 = ip_address_decode (&e->src, &src), t2 = ip_address_decode (&e->dst, &dst);
	if (t1 != t2)
	  {
	    done[2]++;
	    continue;
	  }
	int r = gfw_v2_import (vm, e->zone, t1 == IP46_TYPE_IP6, e->proto, &src, &dst, ntohs (e->sport), ntohs (e->dport));
	done[r < 0 ? 2 : r]++;
      }
  REPLY_MACRO2 (VL_API_GFW_V2_IMPORT_REPLY, ({
		  rmp->imported = htonl (done[0]);
		  rmp->refreshed = htonl (done[1]);
		  rmp->refused = htonl (done[2]);
		}));
}

static void
vl_api_gfw_v2_interface_set_t_handler (vl_api_gfw_v2_interface_set_t *mp)
{
  vl_api_gfw_v2_interface_set_reply_t *rmp;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  clib_error_t *err = gfw_v2_interface_zone_set (ntohl (mp->sw_if_index), mp->zone, mp->after_nat);
  if (err)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GFW_V2_INTERFACE_SET_REPLY);
}

static void
vl_api_gfw_v2_interface_dump_t_handler (vl_api_gfw_v2_interface_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  for (u32 i = 0; i < vec_len (vm2->zone_by_sw_if); i++)
    {
      if (vm2->zone_by_sw_if[i] == GFW_V2_ZONE_NONE)
	continue;
      vl_api_gfw_v2_interface_details_t *rmp = vl_msg_api_alloc_zero (sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GFW_V2_INTERFACE_DETAILS + gfw_main.msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl (i);
      rmp->zone = vm2->zone_by_sw_if[i];
      rmp->after_nat = i < vec_len (vm2->post_nat_by_sw_if) && vm2->post_nat_by_sw_if[i];
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gfw_v2_pair_set_t_handler (vl_api_gfw_v2_pair_set_t *mp)
{
  vl_api_gfw_v2_pair_set_reply_t *rmp;
  int rv = 0;
  u32 *logged = 0, n = ntohl (mp->n_logged);
  clib_error_t *err = 0;
  if (vl_msg_api_get_msg_length (mp) < sizeof (*mp) + (u64) n * sizeof (u32))
    {
      rv = VNET_API_ERROR_INVALID_VALUE_2;
      goto done;
    }
  for (u32 i = 0; i < n; i++)
    vec_add1 (logged, ntohl (mp->logged[i]));
  err = gfw_v2_pair_set (mp->src_zone, mp->dst_zone, ntohl (mp->acl_index), mp->default_allow, mp->is_add,
			 mp->log_default, logged);
  vec_free (logged);
  if (err)
    {
      rv = VNET_API_ERROR_INVALID_VALUE;
      clib_error_report (err);
    }
done:
  REPLY_MACRO (VL_API_GFW_V2_PAIR_SET_REPLY);
}

static void
vl_api_gfw_v2_pair_dump_t_handler (vl_api_gfw_v2_pair_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  if (!vm2->per_thread)
    return;
  for (int i = 0; i < GFW_V2_MAX_ZONES; i++)
    for (int j = 0; j < GFW_V2_MAX_ZONES; j++)
      {
	gfw_v2_pair_t *p = &vm2->pairs[i][j];
	if (!p->is_set)
	  continue;
	u32 n = clib_bitmap_count_set_bits (p->logged);
	vl_api_gfw_v2_pair_details_t *rmp = vl_msg_api_alloc_zero (sizeof (*rmp) + n * sizeof (u32));
	rmp->_vl_msg_id = htons (VL_API_GFW_V2_PAIR_DETAILS + gfw_main.msg_id_base);
	rmp->context = mp->context;
	rmp->src_zone = i;
	rmp->dst_zone = j;
	rmp->acl_index = htonl (p->acl_index);
	rmp->default_allow = p->default_allow;
	rmp->log_default = p->log_default;
	rmp->n_logged = htonl (n);
	u32 k = 0, e;
	clib_bitmap_foreach (e, p->logged)
	  rmp->logged[k++] = htonl (e);
	vl_api_send_msg (reg, (u8 *) rmp);
      }
}

static void
vl_api_gfw_v2_denied_dump_t_handler (vl_api_gfw_v2_denied_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  gfw_v2_per_thread_t *pt;
  vec_foreach (pt, vm2->per_thread)
    {
      u32 n = pt->denied_n < GFW_V2_DENIED_RING ? (u32) pt->denied_n : GFW_V2_DENIED_RING;
      for (u32 k = 0; k < n; k++)
	{
	  gfw_v2_denied_t *d = &pt->denied[(pt->denied_next + GFW_V2_DENIED_RING - n + k) % GFW_V2_DENIED_RING];
	  vl_api_gfw_v2_denied_details_t *rmp = vl_msg_api_alloc_zero (sizeof (*rmp));
	  rmp->_vl_msg_id = htons (VL_API_GFW_V2_DENIED_DETAILS + gfw_main.msg_id_base);
	  rmp->context = mp->context;
	  rmp->thread_index = htonl (pt - vm2->per_thread);
	  ip46_type_t ty = d->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4;
	  ip_address_encode (&d->src, ty, &rmp->src);
	  ip_address_encode (&d->dst, ty, &rmp->dst);
	  rmp->sport = htons (d->sport);
	  rmp->dport = htons (d->dport);
	  rmp->proto = d->proto;
	  rmp->src_zone = d->src_zone;
	  rmp->dst_zone = d->dst_zone;
	  rmp->verdict = d->verdict;
	  rmp->acl_index = htonl (d->acl_index);
	  rmp->rule_index = htonl (d->rule_index);
	  rmp->at = clib_host_to_net_f64 (d->at);
	  vl_api_send_msg (reg, (u8 *) rmp);
	}
    }
}

static void
vl_api_gfw_v2_flood_set_t_handler (vl_api_gfw_v2_flood_set_t *mp)
{
  vl_api_gfw_v2_flood_set_reply_t *rmp;
  gfw_v2_flood_rate_t r[GFW_V2_FLOOD_N];
  for (int c = 0; c < GFW_V2_FLOOD_N; c++)
    r[c] = (gfw_v2_flood_rate_t){ .alarm = ntohl (mp->alarm[c]), .activate = ntohl (mp->activate[c]),
				  .maximum = ntohl (mp->maximum[c]) };
  int rv = 0;
  clib_error_t *e = gfw_v2_flood_set (mp->zone, r, ntohl (mp->max_sessions_per_source));
  if (e)
    {
      clib_error_report (e);
      rv = VNET_API_ERROR_INVALID_VALUE;
    }
  REPLY_MACRO (VL_API_GFW_V2_FLOOD_SET_REPLY);
}

static void
vl_api_gfw_v2_flood_dump_t_handler (vl_api_gfw_v2_flood_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  for (u8 z = 0; z < GFW_V2_ZONE_SELF; z++)
    {
      if (!vm2->flood_on[z])
	continue;
      gfw_v2_flood_t *f = &vm2->flood[z];
      u32 rate[GFW_V2_FLOOD_N];
      u8 alarm[GFW_V2_FLOOD_N];
      gfw_v2_flood_thread_t sum;
      gfw_v2_flood_read (z, rate, alarm, &sum);
      vl_api_gfw_v2_flood_details_t *rmp = vl_msg_api_alloc_zero (sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GFW_V2_FLOOD_DETAILS + gfw_main.msg_id_base);
      rmp->context = mp->context;
      rmp->zone = z;
      for (int c = 0; c < GFW_V2_FLOOD_N; c++)
	{
	  rmp->alarm_rate[c] = htonl (f->rate[c].alarm);
	  rmp->activate[c] = htonl (f->rate[c].activate);
	  rmp->maximum[c] = htonl (f->rate[c].maximum);
	  rmp->rate[c] = htonl (rate[c]);
	  rmp->alarm[c] = alarm[c];
	  rmp->red_drops[c] = clib_host_to_net_u64 (sum.red_drops[c]);
	  rmp->max_drops[c] = clib_host_to_net_u64 (sum.max_drops[c]);
	}
      rmp->max_sessions_per_source = htonl (f->max_per_source);
      rmp->source_drops = clib_host_to_net_u64 (sum.source_drops);
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

/* Ends one connection gfw v2 tracks (FW-05): the session at index, if it is still the one with
 * session_id (an index is reused once its session is gone). SFDP expires it at once; its worker
 * removes it. */
static void
vl_api_gfw_v2_session_close_t_handler (vl_api_gfw_v2_session_close_t *mp)
{
  vl_api_gfw_v2_session_close_reply_t *rmp;
  int rv = 0;
  u32 index = ntohl (mp->index);
  sfdp_session_t *s = gfw_v2_main.sfdp_ready ? sfdp_session_at_index_if_valid (index) : 0;
  if (!s || s->session_id != clib_net_to_host_u64 (mp->session_id))
    rv = VNET_API_ERROR_NO_SUCH_ENTRY;
  else
    {
      clib_error_t *err = sfdp_kill_session (&sfdp_main, index, 0);
      if (err)
	{
	  rv = VNET_API_ERROR_UNSPECIFIED;
	  clib_error_free (err);
	}
    }
  REPLY_MACRO (VL_API_GFW_V2_SESSION_CLOSE_REPLY);
}

static void
vl_api_gfw_v2_session_dump_t_handler (vl_api_gfw_v2_session_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gfw_v2_main_t *vm2 = &gfw_v2_main;
  sfdp_main_t *sfdp = &sfdp_main;
  u32 start = ntohl (mp->start), max = ntohl (mp->max), sent = 0;
  f64 since = clib_net_to_host_f64 (mp->since);
  if (!max)
    max = 1000;
  if (!sfdp->sessions)
    return;
  for (u32 i = start; i < vec_len (sfdp->sessions) && i < vec_len (vm2->sessions) && sent < max; i++)
    {
      if (pool_is_free_index (sfdp->sessions, i))
	continue;
      sfdp_session_t *ss = sfdp->sessions + i;
      gfw_v2_session_t *r = &vm2->sessions[i];
      if (ss->state == SFDP_SESSION_STATE_FREE || r->session_id != ss->session_id || r->verdict == GFW_V2_VERDICT_NONE ||
	  r->judged_at < since)
	continue;
      vl_api_gfw_v2_session_details_t *rmp = vl_msg_api_alloc_zero (sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GFW_V2_SESSION_DETAILS + gfw_main.msg_id_base);
      rmp->context = mp->context;
      rmp->index = htonl (i);
      rmp->session_id = clib_host_to_net_u64 (ss->session_id);
      rmp->thread_index = htons (ss->owning_thread_index);
      rmp->state = ss->state;
      ip46_type_t ty = r->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4;
      ip_address_encode (&r->src, ty, &rmp->src);
      ip_address_encode (&r->dst, ty, &rmp->dst);
      rmp->sport = htons (r->sport);
      rmp->dport = htons (r->dport);
      rmp->proto = r->proto;
      rmp->src_zone = r->src_zone;
      rmp->dst_zone = r->dst_zone;
      rmp->verdict = r->verdict;
      rmp->acl_index = htonl (r->acl_index);
      rmp->rule_index = htonl (r->rule_index);
      rmp->judged_at = clib_host_to_net_f64 (r->judged_at);
      rmp->protect = r->protect;
      vl_api_send_msg (reg, (u8 *) rmp);
      sent++;
    }
}

#include <gfw/gfw.api.c>

clib_error_t *
gfw_api_hookup (vlib_main_t *vm)
{
  gfw_main.msg_id_base = setup_message_id_table ();
  return 0;
}
