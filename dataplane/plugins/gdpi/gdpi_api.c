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

#include <gdpi/gdpi.api.c>

clib_error_t *
gdpi_api_hookup (vlib_main_t *vm)
{
  gdpi_main.msg_id_base = setup_message_id_table ();
  return 0;
}
