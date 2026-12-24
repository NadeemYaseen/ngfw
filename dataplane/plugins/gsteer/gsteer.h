/*
 * gsteer: inline IPS steering in the VPP graph (ADR-0004, ADR-0035, IDS-02 stage 1).
 *
 * On an interface in inline mode, gsteer sends a copy of each IP packet (IPv4 and, since
 * ADR-0098, IPv6) to Suricata and parks
 * the original buffer, which keeps its whole graph context (feature arc position, opaque data).
 * Suricata (af-packet, copy-mode ips) echoes the packets it passes; gsteer-return matches the
 * echo to the parked original by a 64-bit packet key and releases the original into the feature
 * arc where it stopped. An original whose echo does not come back within the timeout was dropped
 * by Suricata and is dropped. In copy mode gsteer only sends the copy (IDS).
 *
 * Parked originals are in one table shared by all threads. Whoever releases an original or times
 * it out first claims it with a compare-and-swap on a per-buffer tag (thread, sequence), so each
 * buffer is acted on once.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gsteer_h
#define included_gsteer_h

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/crc32.h>

/* Set on a packet gsteer has handled (sent, parked or passed): the egress point skips it, and a
 * released original that re-enters the node goes straight on. gdpi uses AVAIL9. */
#define GSTEER_BUFFER_F_DONE VNET_BUFFER_F_AVAIL8

/* Per-rule inspection (ADR-0038): gdpi, which runs before gsteer and tracks flows, marks every
 * packet of a flow with the IPS mode of the policy rule the flow matched. DECIDED says the mark
 * is there; neither COPY nor INLINE means "not inspected". The same bits are defined in gdpi.h:
 * they are the contract between the two plugins. */
#define GSTEER_BUFFER_F_DECIDED VNET_BUFFER_F_AVAIL7
#define GSTEER_BUFFER_F_COPY	VNET_BUFFER_F_AVAIL6
#define GSTEER_BUFFER_F_INLINE	VNET_BUFFER_F_AVAIL5

#define GSTEER_DEFAULT_TIMEOUT_MS 200
#define GSTEER_HEARTBEAT_INTERVAL 0.025
#define GSTEER_HEALTH_WINDOW	  0.1
/* The timeout ring per thread is ordered by deadline, and an original waiting out a drop verdict
 * holds its head for the timeout, so the ring covers packets per second x timeout (256k: 1.3 M
 * packets/s per thread at 200 ms). What is really parked is bounded by GSTEER_MAX_PARKED. */
#define GSTEER_FIFO_SIZE  (256 << 10) /* power of two */
#define GSTEER_MAX_PARKED (32 << 10)

/* Heartbeat packets: UDP 192.0.0.8:9 -> 192.0.0.9:9 (IETF protocol assignments block). */
#define GSTEER_HB_SRC 0xc0000008
#define GSTEER_HB_DST 0xc0000009

typedef enum
{
  GSTEER_MODE_OFF = 0,
  GSTEER_MODE_COPY,
  GSTEER_MODE_INLINE,
  /* Per flow (ADR-0038): gdpi's mark decides; a packet without a mark (flow not tracked) is
   * inspected in copy or inline mode as the fallback. */
  GSTEER_MODE_FLOW_COPY,
  GSTEER_MODE_FLOW_INLINE,
} gsteer_mode_t;

#define foreach_gsteer_counter                                                                    \
  _ (sent, "copies sent to Suricata")                                                             \
  _ (parked, "originals parked")                                                                  \
  _ (released, "originals released by their echo")                                               \
  _ (dropped, "originals dropped: no echo within the timeout (Suricata verdict)")               \
  _ (released_unhealthy, "originals released on timeout while Suricata was down (fail-open)")  \
  _ (dropped_unhealthy, "packets dropped while Suricata was down (fail-closed)")                \
  _ (bypass_unhealthy, "packets passed uninspected while Suricata was down (fail-open)")        \
  _ (overflow, "parking full: dropped, or passed when busy-fail-open")                            \
  _ (duplicate, "identical packet already parked: passed")                                        \
  _ (gso, "GSO super-frames passed uninspected")                                                  \
  _ (not_selected, "packets of flows no inspecting rule selected (per-rule)")                     \
  _ (undecided, "packets without gdpi's decision, inspected by the interface fallback")          \
  _ (copy_fail, "no buffer for the copy")                                                         \
  _ (echo_unmatched, "echoes without a parked original (copy mode, or after a timeout)")       \
  _ (heartbeats, "heartbeats returned")

typedef struct
{
#define _(n, s) u64 n;
  foreach_gsteer_counter
#undef _
} gsteer_counters_t;

typedef struct
{
  u64 key;
  u32 bi;
  u32 tag;
  f64 deadline;
  u8 is_output;
  u8 is_ip6;
} gsteer_parked_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  gsteer_parked_t *fifo; /* ring of GSTEER_FIFO_SIZE, ordered by deadline */
  u32 head, tail;	 /* head == tail: empty */
  u32 seq;
  gsteer_counters_t c;
} gsteer_per_thread_t;

typedef struct
{
  gsteer_per_thread_t *per_thread;
  u8 *mode_by_sw_if; /* gsteer_mode_t by sw_if_index */
  u32 *enabled_sw_if;
  u32 tx_sw_if_index, rx_sw_if_index; /* TAP to Suricata, TAP from Suricata; ~0 unset */
  u32 timeout_ms;
  u8 fail_closed;      /* Suricata down: drop inline traffic (else forward uninspected) */
  u8 busy_fail_open; /* parking full or no buffer: forward uninspected (else drop) */
  clib_bihash_8_8_t parked; /* key -> buffer index | is_output << 32 | is_ip6 << 33 */
  u32 *claims;		    /* by buffer index: tag of the parking, 0 = not parked */
  u32 n_parked;		    /* live parked originals (atomic) */
  u32 n_claims;
  volatile f64 last_echo; /* unix time of the last packet back from Suricata */
  u32 hb_seq;
  u8 initialized;

  u32 interface_output_node_index;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
  u16 msg_id_base;
} gsteer_main_t;

extern gsteer_main_t gsteer_main;
extern vlib_node_registration_t gsteer_ip4_input_node;
extern vlib_node_registration_t gsteer_ip4_output_node;
extern vlib_node_registration_t gsteer_ip6_input_node;
extern vlib_node_registration_t gsteer_ip6_output_node;
extern vlib_node_registration_t gsteer_return_node;
extern vlib_node_registration_t gsteer_timer_node;
extern vlib_node_registration_t gsteer_heartbeat_node;

static_always_inline int
gsteer_healthy (gsteer_main_t *gm, f64 now)
{
  return now - gm->last_echo < GSTEER_HEALTH_WINDOW;
}

/* The packet key: CRC32C of the first 64 bytes of the IP packet (IP header, the L4 header with
 * ports, sequence numbers and the L4 checksum that covers the payload), with the total length
 * and the IP checksum. Suricata passes packets unchanged, so the echo has the same key. */
static_always_inline u64
gsteer_key (ip4_header_t *ip, u32 avail)
{
  u32 n = clib_min (clib_min (avail, (u32) clib_net_to_host_u16 (ip->length)), 64);
  u32 crc = clib_crc32c ((u8 *) ip, n);
  return ((u64) crc << 32) | ((u64) clib_net_to_host_u16 (ip->length) << 16) |
	 clib_net_to_host_u16 (ip->checksum);
}

/* The same for IPv6 (ADR-0098), which has no header checksum: the CRC of the first 64 bytes (the
 * L4 header with its checksum), the payload length, and the low 16 bits of the CRC of the first
 * 128 bytes for more of the payload. */
static_always_inline u64
gsteer_key6 (ip6_header_t *ip, u32 avail)
{
  u32 len = sizeof (ip6_header_t) + clib_net_to_host_u16 (ip->payload_length);
  u32 n = clib_min (avail, len);
  u32 crc = clib_crc32c ((u8 *) ip, clib_min (n, 64));
  u32 more = clib_crc32c ((u8 *) ip, clib_min (n, 128));
  return ((u64) crc << 32) | ((u64) clib_net_to_host_u16 (ip->payload_length) << 16) |
	 (more & 0xffff);
}

static_always_inline u32
gsteer_buffer_index_ok (gsteer_main_t *gm, u32 bi)
{
  return bi < gm->n_claims;
}

clib_error_t *gsteer_init_tables (gsteer_main_t *gm);
int gsteer_enable_disable (gsteer_main_t *gm, u32 sw_if_index, gsteer_mode_t mode,
			   clib_error_t **err);
int gsteer_set_transport (gsteer_main_t *gm, u32 tx_sw_if_index, u32 rx_sw_if_index,
			  clib_error_t **err);
void gsteer_sum_counters (gsteer_main_t *gm, gsteer_counters_t *sum);
void gsteer_update_nodes (gsteer_main_t *gm);
clib_error_t *gsteer_api_hookup (vlib_main_t *vm);

#endif /* included_gsteer_h */
