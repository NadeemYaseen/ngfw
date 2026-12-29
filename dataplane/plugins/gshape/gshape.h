/*
 * gshape: Gencore shaper (ADR-0059). Shapes an interface's upload (egress) or download
 * (ingress) to a rate below the line rate, so the queue forms here, where it is ordered:
 * four tins (voice, video, best effort, bulk; CAKE's diffserv4), flow-fair queueing inside each
 * tin and CoDel on each flow queue.
 *
 * Every shaped direction has one owner thread. The feature nodes on any thread hand packets to
 * it (VPP handoff queues); the owner queues them and its input node sends them on at the rate,
 * to the next feature of the arc they came from.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#pragma once

#include <vlib/vlib.h>
#include <vnet/vnet.h>

#define GSHAPE_N_TINS	       4
#define GSHAPE_FLOWS_PER_TIN   1024
#define GSHAPE_MTU	       1514
#define GSHAPE_CODEL_TARGET    0.005 /* RFC 8289 defaults */
#define GSHAPE_CODEL_INTERVAL  0.100
#define GSHAPE_MAX_QUEUE_DELAY 0.250 /* a direction holds at most this much of its rate */
#define GSHAPE_BURST	       0.001 /* credit an idle shaper or tin keeps, seconds */
#define GSHAPE_DEFAULT_OVERHEAD 38   /* Ethernet: preamble and gap, header, FCS */

/* gdpi puts a rule's priority in the buffer (ADR-0059 §3): VNET_BUFFER_F_QOS_DATA_VALID, with
 * vnet_buffer2(b)->qos.source == GSHAPE_QOS_SOURCE and qos.bits the tin. The same value is
 * defined in gdpi.h. */
#define GSHAPE_QOS_SOURCE 0xa5

typedef enum
{
  GSHAPE_TIN_VOICE,
  GSHAPE_TIN_VIDEO,
  GSHAPE_TIN_BEST_EFFORT,
  GSHAPE_TIN_BULK,
} gshape_tin_id_t;

typedef enum
{
  GSHAPE_UPLOAD,   /* the interface's egress: ip4-output, ip6-output */
  GSHAPE_DOWNLOAD, /* its ingress: ip4-unicast, ip6-unicast */
  GSHAPE_N_DIRS,
} gshape_dir_t;

/* A queued packet. */
typedef struct
{
  u32 bi;
  u32 next; /* the next packet of the flow queue, or the free list; ~0 ends */
  u32 len;  /* bytes counted: the IP packet plus the overhead */
  u32 node; /* where it goes when sent: the arc's next feature */
  f64 ts;	/* when it was queued */
} gshape_pkt_t;

/* A flow queue: FQ-CoDel's per-flow state. */
typedef struct
{
  u32 head, tail;
  u32 next; /* in the tin's new or old list */
  u32 bytes;
  u32 n_pkts;
  i32 deficit;
  u8 list; /* GSHAPE_LIST_* */
  u8 dropping;
  u32 count, lastcount;
  f64 first_above;
  f64 drop_next;
} gshape_flow_t;

#define GSHAPE_LIST_NONE 0
#define GSHAPE_LIST_NEW	 1
#define GSHAPE_LIST_OLD	 2

typedef struct
{
  u32 head, tail;
} gshape_list_t;

typedef struct
{
  gshape_list_t new_flows, old_flows;
  f64 next_time;    /* the tin's clock at its share of the rate: under its share while <= now */
  f64 sec_per_byte; /* at its share */
  i32 deficit;	    /* weighted round robin between tins over their shares */
  u32 quantum;
  u32 backlog_pkts;
  u64 backlog_bytes;
  /* counters, read by the main thread */
  u64 sent_pkts, sent_bytes, codel_drops, overflow_drops;
  u64 ecn_marks; /* CoDel marked an ECN-capable packet Congestion Experienced instead of dropping it */
  f64 max_delay; /* the longest queueing delay of a sent packet since the last read */
} gshape_tin_t;

/* One shaped direction of one interface; touched by its owner thread only, and by the main
 * thread under the barrier. */
typedef struct
{
  u8 dir;
  u32 sw_if_index;
  u32 kbps;
  u16 overhead;
  u32 owner; /* thread index */
  f64 sec_per_byte;
  f64 next_time; /* the shaper's clock: the next packet may leave at this time */
  f64 burst;
  f64 target, interval; /* CoDel, scaled for low rates */
  u32 limit_bytes, limit_pkts;
  u32 backlog_bytes, backlog_pkts;
  u32 cur_tin;
  gshape_pkt_t *pkts; /* limit_pkts entries */
  u32 free_head;
  gshape_flow_t *flows; /* GSHAPE_N_TINS * GSHAPE_FLOWS_PER_TIN */
  gshape_tin_t tins[GSHAPE_N_TINS];
} gshape_t;

typedef struct
{
  gshape_t *shapers;		 /* pool */
  u32 *by_if[GSHAPE_N_DIRS];	 /* by sw_if_index: shaper index, ~0 none */
  u32 **owned;			 /* by thread: the shapers it runs */
  u32 hq_index[GSHAPE_N_DIRS]; /* handoff queues to the owners, ~0 until needed */
  u8 dscp_tin[64];
  /* The feature nodes by 2 * direction + is_ip6: a feature's next index is relative to them. */
  u32 feature_node[4];
  u32 dequeue_node;
  u32 queue_node[GSHAPE_N_DIRS];
  u32 **drops; /* by thread: buffers to free at the end of a node call */
  u16 msg_id_base;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} gshape_main_t;

extern gshape_main_t gshape_main;
extern vlib_node_registration_t gshape_dequeue_node;
extern vlib_node_registration_t gshape_queue_upload_node;
extern vlib_node_registration_t gshape_queue_download_node;

int gshape_set (gshape_main_t *gm, u32 sw_if_index, u8 dir, int is_add, u32 kbps, u16 overhead,
		clib_error_t **err);
void gshape_enqueue (vlib_main_t *vm, gshape_main_t *gm, gshape_t *s, vlib_buffer_t *b, u32 bi,
		     f64 now);
clib_error_t *gshape_api_hookup (vlib_main_t *vm);
extern const char *gshape_tin_names[GSHAPE_N_TINS];
extern const char *gshape_dir_names[GSHAPE_N_DIRS];
