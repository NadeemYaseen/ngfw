/*
 * gsteer binary API handlers (gsteer.api).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/interface.h>

#include <gsteer/gsteer.h>
#include <gsteer/gsteer.api_enum.h>
#include <gsteer/gsteer.api_types.h>

#define REPLY_MSG_ID_BASE gsteer_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static void
vl_api_gsteer_interface_set_t_handler (vl_api_gsteer_interface_set_t *mp)
{
  vl_api_gsteer_interface_set_reply_t *rmp;
  clib_error_t *err = 0;
  int rv = 0;

  VALIDATE_SW_IF_INDEX (mp);
  if (mp->mode > GSTEER_API_MODE_FLOW_INLINE)
    rv = VNET_API_ERROR_INVALID_VALUE;
  else if (gsteer_enable_disable (&gsteer_main, ntohl (mp->sw_if_index), mp->mode, &err))
    {
      rv = VNET_API_ERROR_UNSPECIFIED;
      clib_error_report (err);
    }
  BAD_SW_IF_INDEX_LABEL;
  REPLY_MACRO (VL_API_GSTEER_INTERFACE_SET_REPLY);
}

static void
vl_api_gsteer_interface_dump_t_handler (vl_api_gsteer_interface_dump_t *mp)
{
  vl_api_registration_t *reg = vl_api_client_index_to_registration (mp->client_index);
  if (!reg)
    return;
  u32 *sw;
  vec_foreach (sw, gsteer_main.enabled_sw_if)
    {
      vl_api_gsteer_interface_details_t *rmp = vl_msg_api_alloc (sizeof (*rmp));
      clib_memset (rmp, 0, sizeof (*rmp));
      rmp->_vl_msg_id = htons (VL_API_GSTEER_INTERFACE_DETAILS + gsteer_main.msg_id_base);
      rmp->context = mp->context;
      rmp->sw_if_index = htonl (*sw);
      rmp->mode = gsteer_main.mode_by_sw_if[*sw];
      vl_api_send_msg (reg, (u8 *) rmp);
    }
}

static void
vl_api_gsteer_transport_set_t_handler (vl_api_gsteer_transport_set_t *mp)
{
  vl_api_gsteer_transport_set_reply_t *rmp;
  gsteer_main_t *gm = &gsteer_main;
  clib_error_t *err = 0;
  int rv = 0;
  u32 tx = ntohl (mp->tx_sw_if_index), rx = ntohl (mp->rx_sw_if_index), ms = ntohl (mp->timeout_ms);

  if (ms)
    gm->timeout_ms = ms;
  gm->fail_closed = mp->fail_closed;
  gm->busy_fail_open = mp->busy_fail_open;
  if ((tx != gm->tx_sw_if_index || rx != gm->rx_sw_if_index) &&
      gsteer_set_transport (gm, tx, rx, &err))
    {
      rv = VNET_API_ERROR_INVALID_SW_IF_INDEX;
      clib_error_report (err);
    }
  REPLY_MACRO (VL_API_GSTEER_TRANSPORT_SET_REPLY);
}

static void
gsteer_fill_state (vl_api_gsteer_state_get_reply_t *rmp, gsteer_main_t *gm)
{
  gsteer_counters_t c;
  gsteer_sum_counters (gm, &c);
  rmp->tx_sw_if_index = htonl (gm->tx_sw_if_index);
  rmp->rx_sw_if_index = htonl (gm->rx_sw_if_index);
  rmp->timeout_ms = htonl (gm->timeout_ms);
  rmp->fail_closed = gm->fail_closed;
  rmp->busy_fail_open = gm->busy_fail_open;
  rmp->healthy = gsteer_healthy (gm, unix_time_now ());
#define _(n, s) rmp->n = clib_host_to_net_u64 (c.n);
  foreach_gsteer_counter
#undef _
}

static void
vl_api_gsteer_state_get_t_handler (vl_api_gsteer_state_get_t *mp)
{
  vl_api_gsteer_state_get_reply_t *rmp;
  gsteer_main_t *gm = &gsteer_main;
  int rv = 0;
  REPLY_MACRO2_ZERO (VL_API_GSTEER_STATE_GET_REPLY, ({ gsteer_fill_state (rmp, gm); }));
}

#include <gsteer/gsteer.api.c>

clib_error_t *
gsteer_api_hookup (vlib_main_t *vm)
{
  gsteer_main.msg_id_base = setup_message_id_table ();
  return 0;
}
