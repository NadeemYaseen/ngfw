/*
 * gshape binary API handlers (gshape.api). Not mp-safe on purpose: they run under the worker
 * barrier, so the owners' queues and counters are still.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/interface.h>

#include <gshape/gshape.h>
#include <gshape/gshape.api_enum.h>
#include <gshape/gshape.api_types.h>

#define REPLY_MSG_ID_BASE gshape_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_gshape_shaper_set_t_handler (vl_api_gshape_shaper_set_t *mp)
{
  vl_api_gshape_shaper_set_reply_t *rmp;
  int rv = 0;
  VALIDATE_SW_IF_INDEX (mp);
  clib_error_t *err = 0;
  rv = gshape_set (&gshape_main, ntohl (mp->sw_if_index), mp->direction, mp->is_add,
		   ntohl (mp->rate_kbps), ntohs (mp->overhead_bytes), &err);
  if (err)
    {
      clib_error_report (err);
    }
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GSHAPE_SHAPER_SET_REPLY);
}

static void
vl_api_gshape_shaper_dump_t_handler (vl_api_gshape_shaper_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  gshape_main_t *gm = &gshape_main;
  gshape_t *s;
  pool_foreach (s, gm->shapers)
    {
      vl_api_gshape_shaper_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GSHAPE_SHAPER_DETAILS + gm->msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl (s->sw_if_index);
      rmp->direction = s->dir;
      rmp->rate_kbps = htonl (s->kbps);
      rmp->overhead_bytes = htons (s->overhead);
      rmp->thread_index = htonl (s->owner);
      rmp->limit_bytes = htonl (s->limit_bytes);
      rmp->limit_packets = htonl (s->limit_pkts);
      for (int i = 0; i < GSHAPE_N_TINS; i++)
	{
	  gshape_tin_t *t = &s->tins[i];
	  vl_api_gshape_tin_t *o = &rmp->tins[i];
	  o->sent_packets = clib_host_to_net_u64 (t->sent_pkts);
	  o->sent_bytes = clib_host_to_net_u64 (t->sent_bytes);
	  o->codel_drops = clib_host_to_net_u64 (t->codel_drops);
	  o->overflow_drops = clib_host_to_net_u64 (t->overflow_drops);
	  o->ecn_marks = clib_host_to_net_u64 (t->ecn_marks);
	  o->backlog_packets = htonl (t->backlog_pkts);
	  o->backlog_bytes = htonl ((u32) t->backlog_bytes);
	  o->max_delay_us = htonl ((u32) (t->max_delay * 1e6));
	  t->max_delay = 0;
	}
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

#include <gshape/gshape.api.c>

clib_error_t *
gshape_api_hookup (vlib_main_t *vm)
{
  gshape_main.msg_id_base = setup_message_id_table ();
  return 0;
}
