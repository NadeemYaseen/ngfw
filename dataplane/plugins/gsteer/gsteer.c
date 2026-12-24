/*
 * gsteer plugin: configuration, heartbeat, CLI (ADR-0035).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/plugin/plugin.h>
#include <vnet/feature/feature.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vpp/app/version.h>

#include <gsteer/gsteer.h>

gsteer_main_t gsteer_main;

clib_error_t *
gsteer_init_tables (gsteer_main_t *gm)
{
  if (gm->initialized)
    return 0;
  vlib_main_t *vm = gm->vlib_main;
  vlib_buffer_main_t *bm = vm->buffer_main;
  /* Buffer indices are offsets from buffer_mem_start in cache lines. */
  gm->n_claims = (u32) (bm->buffer_mem_size >> CLIB_LOG2_CACHE_LINE_BYTES);
  gm->claims = clib_mem_alloc_aligned (gm->n_claims * sizeof (u32), CLIB_CACHE_LINE_BYTES);
  if (!gm->claims)
    return clib_error_return (0, "gsteer: no memory for %u claim tags", gm->n_claims);
  clib_memset (gm->claims, 0, gm->n_claims * sizeof (u32));
  u32 n = vlib_get_n_threads ();
  vec_validate (gm->per_thread, n - 1);
  gsteer_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    vec_validate_aligned (pt->fifo, GSTEER_FIFO_SIZE - 1, CLIB_CACHE_LINE_BYTES);
  clib_bihash_init_8_8 (&gm->parked, "gsteer parked", GSTEER_MAX_PARKED / 2,
			(uword) GSTEER_MAX_PARKED * 64 + (8 << 20));
  gm->initialized = 1;
  return 0;
}

/* gsteer-timer runs on every thread while any interface is steered. It polls where packets are
 * received: the workers, or the main thread when there are none. With workers, the main thread
 * parks only what it forwards itself (the appliance's own traffic), and a polling node there would
 * keep it from ever sleeping: a whole core of the housekeeping CPU, shared with the agent and
 * Suricata. There it runs on an interrupt the heartbeat raises every 25 ms, well within the
 * 200 ms timeout. */
void
gsteer_update_nodes (gsteer_main_t *gm)
{
  int on = vec_len (gm->enabled_sw_if) && gm->tx_sw_if_index != ~0;
  int workers = vlib_get_n_threads () > 1;
  foreach_vlib_main ()
    {
      vlib_node_state_t st = !on ? VLIB_NODE_STATE_DISABLED :
			     workers && this_vlib_main->thread_index == 0 ?
					   VLIB_NODE_STATE_INTERRUPT :
					   VLIB_NODE_STATE_POLLING;
      vlib_node_set_state (this_vlib_main, gsteer_timer_node.index, st);
    }
  vlib_process_signal_event (gm->vlib_main, gsteer_heartbeat_node.index, 1, 0);
}

int
gsteer_enable_disable (gsteer_main_t *gm, u32 sw_if_index, gsteer_mode_t mode, clib_error_t **err)
{
  if (mode && (*err = gsteer_init_tables (gm)))
    return -1;
  vec_validate (gm->mode_by_sw_if, sw_if_index);
  int was = gm->mode_by_sw_if[sw_if_index] != GSTEER_MODE_OFF, on = mode != GSTEER_MODE_OFF;
  if (mode > GSTEER_MODE_FLOW_INLINE)
    {
      *err = clib_error_return (0, "unknown mode %u", mode);
      return -1;
    }
  if (was != on)
    {
      /* Both families on both arcs (ADR-0098); a failure undoes the ones done. */
      static const char *const arcs[][2] = { { "ip4-unicast", "gsteer-ip4-input" },
					     { "ip4-output", "gsteer-ip4-output" },
					     { "ip6-unicast", "gsteer-ip6-input" },
					     { "ip6-output", "gsteer-ip6-output" } };
      int rv = 0;
      u32 done = 0;
      for (; done < ARRAY_LEN (arcs); done++)
	if ((rv = vnet_feature_enable_disable (arcs[done][0], arcs[done][1], sw_if_index, on, 0,
					       0)))
	  break;
      if (rv)
	{
	  while (done--)
	    vnet_feature_enable_disable (arcs[done][0], arcs[done][1], sw_if_index, !on, 0, 0);
	  *err = clib_error_return (0, "feature enable/disable failed: %d", rv);
	  return rv;
	}
    }
  gm->mode_by_sw_if[sw_if_index] = mode;
  u32 pos = vec_search (gm->enabled_sw_if, sw_if_index);
  if (on && pos == ~0)
    vec_add1 (gm->enabled_sw_if, sw_if_index);
  else if (!on && pos != ~0)
    vec_del1 (gm->enabled_sw_if, pos);
  gsteer_update_nodes (gm);
  return 0;
}

/* A deleted interface is no longer steered: VPP may give its index to a new interface. */
static clib_error_t *
gsteer_sw_interface_add_del (vnet_main_t *vnm, u32 sw_if_index, u32 is_add)
{
  gsteer_main_t *gm = &gsteer_main;
  if (is_add)
    return 0;
  if (sw_if_index < vec_len (gm->mode_by_sw_if))
    gm->mode_by_sw_if[sw_if_index] = GSTEER_MODE_OFF;
  u32 pos = vec_search (gm->enabled_sw_if, sw_if_index);
  if (pos != ~0)
    {
      vec_del1 (gm->enabled_sw_if, pos);
      gsteer_update_nodes (gm);
    }
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (gsteer_sw_interface_add_del);

/* tx: copies to Suricata leave here; rx: its receive path is redirected to gsteer-return. ~0
 * for both clears the transport. */
int
gsteer_set_transport (gsteer_main_t *gm, u32 tx_sw_if_index, u32 rx_sw_if_index,
		      clib_error_t **err)
{
  vnet_main_t *vnm = gm->vnet_main;
  if ((tx_sw_if_index == ~0) != (rx_sw_if_index == ~0))
    {
      *err = clib_error_return (0, "set both interfaces, or neither");
      return -1;
    }
  if (tx_sw_if_index != ~0)
    {
      /* tx == rx: one memif that Suricata echoes on (ADR-0099); copies are sent on it, and its
       * receive path only carries echoes. */
      if (!vnet_sw_interface_is_valid (vnm, tx_sw_if_index) ||
	  !vnet_sw_interface_is_valid (vnm, rx_sw_if_index))
	{
	  *err = clib_error_return (0, "invalid interfaces");
	  return -1;
	}
      if ((*err = gsteer_init_tables (gm)))
	return -1;
    }
  if (gm->rx_sw_if_index != ~0 && gm->rx_sw_if_index != rx_sw_if_index &&
      vnet_sw_interface_is_valid (vnm, gm->rx_sw_if_index))
    {
      vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, gm->rx_sw_if_index);
      vnet_hw_interface_rx_redirect_to_node (vnm, hw->hw_if_index, ~0);
    }
  if (rx_sw_if_index != ~0)
    {
      vnet_hw_interface_t *hw = vnet_get_sup_hw_interface (vnm, rx_sw_if_index);
      int rv = vnet_hw_interface_rx_redirect_to_node (vnm, hw->hw_if_index,
						      gsteer_return_node.index);
      if (rv)
	{
	  *err = clib_error_return (0, "interface cannot redirect its receive path: %d", rv);
	  return -1;
	}
    }
  gm->tx_sw_if_index = tx_sw_if_index;
  gm->rx_sw_if_index = rx_sw_if_index;
  gm->last_echo = 0; /* unhealthy until the first heartbeat comes back */
  gsteer_update_nodes (gm);
  return 0;
}

void
gsteer_sum_counters (gsteer_main_t *gm, gsteer_counters_t *sum)
{
  clib_memset (sum, 0, sizeof (*sum));
  gsteer_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
#define _(n, s) sum->n += pt->c.n;
      foreach_gsteer_counter
#undef _
    }
}

/* Heartbeat: a small UDP packet through Suricata every 25 ms while gsteer has a transport. Its
 * echo keeps gsteer "healthy" when there is no traffic, so a timeout means a verdict. */
static uword
gsteer_heartbeat_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  gsteer_main_t *gm = &gsteer_main;
  while (1)
    {
      int on = gm->tx_sw_if_index != ~0 && vec_len (gm->enabled_sw_if);
      if (on)
	vlib_process_wait_for_event_or_clock (vm, GSTEER_HEARTBEAT_INTERVAL);
      else
	vlib_process_wait_for_event (vm);
      vlib_process_get_events (vm, 0);
      if (gm->tx_sw_if_index == ~0 || !vec_len (gm->enabled_sw_if))
	continue;
      /* The main thread's timeouts, when gsteer-timer is not polling there. */
      if (vlib_node_get_state (vm, gsteer_timer_node.index) == VLIB_NODE_STATE_INTERRUPT)
	vlib_node_set_interrupt_pending (vm, gsteer_timer_node.index);
      u32 bi;
      if (vlib_buffer_alloc (vm, &bi, 1) != 1)
	continue;
      vlib_buffer_t *b = vlib_get_buffer (vm, bi);
      u8 *p = vlib_buffer_get_current (b);
      static const u8 eth[14] = { 0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00 };
      clib_memcpy_fast (p, eth, sizeof (eth));
      ip4_header_t *ip = (ip4_header_t *) (p + 14);
      udp_header_t *udp = (udp_header_t *) (ip + 1);
      u64 *seq = (u64 *) (udp + 1);
      clib_memset (ip, 0, sizeof (*ip) + sizeof (*udp));
      ip->ip_version_and_header_length = 0x45;
      ip->ttl = 64;
      ip->protocol = IP_PROTOCOL_UDP;
      ip->length = clib_host_to_net_u16 (sizeof (*ip) + sizeof (*udp) + sizeof (*seq));
      ip->src_address.as_u32 = clib_host_to_net_u32 (GSTEER_HB_SRC);
      ip->dst_address.as_u32 = clib_host_to_net_u32 (GSTEER_HB_DST);
      ip->checksum = ip4_header_checksum (ip);
      udp->src_port = udp->dst_port = clib_host_to_net_u16 (9);
      udp->length = clib_host_to_net_u16 (sizeof (*udp) + sizeof (*seq));
      *seq = clib_host_to_net_u64 (++gm->hb_seq);
      b->current_length = 14 + sizeof (*ip) + sizeof (*udp) + sizeof (*seq);
      vnet_buffer (b)->sw_if_index[VLIB_RX] = gm->tx_sw_if_index;
      vnet_buffer (b)->sw_if_index[VLIB_TX] = gm->tx_sw_if_index;
      vlib_frame_t *fr = vlib_get_frame_to_node (vm, gm->interface_output_node_index);
      u32 *to = vlib_frame_vector_args (fr);
      to[0] = bi;
      fr->n_vectors = 1;
      vlib_put_frame_to_node (vm, gm->interface_output_node_index, fr);
    }
  return 0;
}

VLIB_REGISTER_NODE (gsteer_heartbeat_node) = {
  .function = gsteer_heartbeat_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "gsteer-heartbeat",
};

static clib_error_t *
gsteer_enable_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gsteer_main_t *gm = &gsteer_main;
  vnet_main_t *vnm = gm->vnet_main;
  u32 sw_if_index = ~0;
  gsteer_mode_t mode = GSTEER_MODE_INLINE;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "%U", unformat_vnet_sw_interface, vnm, &sw_if_index))
	;
      else if (unformat (input, "disable"))
	mode = GSTEER_MODE_OFF;
      else if (unformat (input, "copy"))
	mode = GSTEER_MODE_COPY;
      else if (unformat (input, "inline"))
	mode = GSTEER_MODE_INLINE;
      else if (unformat (input, "per-flow-copy"))
	mode = GSTEER_MODE_FLOW_COPY;
      else if (unformat (input, "per-flow-inline"))
	mode = GSTEER_MODE_FLOW_INLINE;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  if (sw_if_index == ~0)
    return clib_error_return (0, "interface required");
  clib_error_t *err = 0;
  gsteer_enable_disable (gm, sw_if_index, mode, &err);
  return err;
}

VLIB_CLI_COMMAND (gsteer_enable_command, static) = {
  .path = "gsteer interface",
  .short_help = "gsteer interface <interface> [inline | copy | per-flow-inline | per-flow-copy | disable]",
  .function = gsteer_enable_command_fn,
};

static clib_error_t *
gsteer_transport_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gsteer_main_t *gm = &gsteer_main;
  vnet_main_t *vnm = gm->vnet_main;
  u32 tx = ~0, rx = ~0, ms;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "tx %U", unformat_vnet_sw_interface, vnm, &tx))
	;
      else if (unformat (input, "rx %U", unformat_vnet_sw_interface, vnm, &rx))
	;
      else if (unformat (input, "timeout-ms %u", &ms))
	gm->timeout_ms = clib_max (ms, 1);
      else if (unformat (input, "fail-closed"))
	gm->fail_closed = 1;
      else if (unformat (input, "fail-open"))
	gm->fail_closed = 0;
      else if (unformat (input, "busy-fail-open"))
	gm->busy_fail_open = 1;
      else if (unformat (input, "busy-fail-closed"))
	gm->busy_fail_open = 0;
      else if (unformat (input, "clear"))
	tx = rx = ~0;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }
  clib_error_t *err = 0;
  if (tx != gm->tx_sw_if_index || rx != gm->rx_sw_if_index)
    gsteer_set_transport (gm, tx, rx, &err);
  return err;
}

VLIB_CLI_COMMAND (gsteer_transport_command, static) = {
  .path = "gsteer transport",
  .short_help = "gsteer transport tx <interface> rx <interface> | clear [timeout-ms <n>] "
		"[fail-open | fail-closed]",
  .function = gsteer_transport_command_fn,
};

static clib_error_t *
gsteer_show_command_fn (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
  gsteer_main_t *gm = &gsteer_main;
  vnet_main_t *vnm = gm->vnet_main;
  f64 now = unix_time_now ();
  if (gm->tx_sw_if_index == ~0)
    vlib_cli_output (vm, "transport: none");
  else
    vlib_cli_output (vm, "transport: tx %U rx %U, Suricata %s (last echo %.3f s ago)",
		     format_vnet_sw_if_index_name, vnm, gm->tx_sw_if_index,
		     format_vnet_sw_if_index_name, vnm, gm->rx_sw_if_index,
		     gsteer_healthy (gm, now) ? "healthy" : "DOWN",
		     gm->last_echo ? now - gm->last_echo : -1.0);
  vlib_cli_output (vm, "timeout %u ms, %s, busy: %s", gm->timeout_ms,
		   gm->fail_closed ? "fail-closed" : "fail-open",
		   gm->busy_fail_open ? "fail-open" : "fail-closed");
  u32 *sw;
  vec_foreach (sw, gm->enabled_sw_if)
    {
      static const char *names[] = { "off", "copy", "inline", "per-flow (fallback copy)",
				     "per-flow (fallback inline)" };
      u8 m = gm->mode_by_sw_if[*sw];
      vlib_cli_output (vm, "  %U: %s", format_vnet_sw_if_index_name, vnm, *sw,
		       m < ARRAY_LEN (names) ? names[m] : "?");
    }
  gsteer_counters_t c;
  gsteer_sum_counters (gm, &c);
  u32 parked_now = 0;
  gsteer_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    parked_now += pt->tail - pt->head;
  vlib_cli_output (vm, "parked now: %u (timeout ring entries %u)", gm->n_parked, parked_now);
#define _(n, s) vlib_cli_output (vm, "  %-20s %llu  (%s)", #n, c.n, s);
  foreach_gsteer_counter
#undef _
    return 0;
}

VLIB_CLI_COMMAND (gsteer_show_command, static) = {
  .path = "show gsteer",
  .short_help = "show gsteer",
  .function = gsteer_show_command_fn,
};

static clib_error_t *
gsteer_init (vlib_main_t *vm)
{
  gsteer_main_t *gm = &gsteer_main;
  gm->vlib_main = vm;
  gm->vnet_main = vnet_get_main ();
  gm->tx_sw_if_index = gm->rx_sw_if_index = ~0;
  gm->timeout_ms = GSTEER_DEFAULT_TIMEOUT_MS;
  vlib_node_t *n = vlib_get_node_by_name (vm, (u8 *) "interface-output");
  if (!n)
    return clib_error_return (0, "gsteer: no interface-output node");
  gm->interface_output_node_index = n->index;
  return gsteer_api_hookup (vm);
}

VLIB_INIT_FUNCTION (gsteer_init);

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Gencore inline IPS steering (Suricata)",
};
