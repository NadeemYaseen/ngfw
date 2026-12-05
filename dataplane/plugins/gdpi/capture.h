/*
 * gdpi capture (ADR-0060): the layout of /dev/shm/gencore-capture, shared with gencore-agent
 * capd (agent/internal/capture/ring.go mirrors it; keep the two in step).
 *
 *   file:   gdpi_cap_file_hdr_t (4096 bytes), then n_rings rings
 *   ring:   gdpi_cap_ring_hdr_t (4096 bytes), then ring_size bytes of records
 *   record: gdpi_cap_rec_t, then caplen bytes (the IPv4 packet from its header), padded to 8
 *
 * One ring per VPP thread, single producer (that thread; the main thread under the barrier) and
 * single consumer (capd). head and tail count bytes since the ring was made; the producer
 * publishes a record by storing head with release semantics after writing it, the consumer frees
 * space by storing tail likewise. A record never wraps: when it does not fit before the end of
 * the data, the producer writes a pad record (GDPI_CAP_REC_PAD) over the rest and starts at 0.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#pragma once

#include <vppinfra/types.h>

#define GDPI_CAP_SHM_PATH "/dev/shm/gencore-capture"
#define GDPI_CAP_MAGIC	  0x474e4952504143ULL /* "CAPRING" */
#define GDPI_CAP_VERSION  1
#define GDPI_CAP_HDR_SIZE 4096

#define GDPI_CAP_REC_PAD 0x80000000u /* rec_len flag: skip to the start of the data */

/* Triggers. */
#define GDPI_CAP_TRIGGER_POLICY 1 /* the rule's profile captures its flows */
#define GDPI_CAP_TRIGGER_WINDOW 2 /* held before an alert, written when it came */
#define GDPI_CAP_TRIGGER_ALERT	3 /* after an alert */

typedef struct
{
  u64 magic;
  u32 version;
  u32 n_rings;
  u64 generation; /* unix time in ns when gdpi made the file: a new one means re-attach */
  u64 ring_size;  /* data bytes per ring */
  u64 ring_stride; /* bytes from one ring header to the next */
} gdpi_cap_file_hdr_t;

typedef struct
{
  volatile u64 head; /* written by the producer */
  u64 records;
  u64 dropped; /* records that did not fit */
  u8 pad0[64 - 24];
  volatile u64 tail; /* written by the consumer */
} gdpi_cap_ring_hdr_t;

typedef struct
{
  u32 rec_len;	   /* header + data, multiple of 8; GDPI_CAP_REC_PAD: pad to the end */
  u32 caplen;	   /* bytes of packet that follow */
  u32 origlen;	   /* the IP packet's length */
  u32 sw_if_index; /* where gdpi saw it */
  u64 ts_ns;	   /* unix time */
  u64 session_id;
  u8 output; /* seen on the interface's output (1) or input (0) */
  u8 trigger;
  u8 profile;
  u8 dir; /* 0 from the initiator, 1 to it */
  u32 reserved;
} gdpi_cap_rec_t;

STATIC_ASSERT_SIZEOF (gdpi_cap_rec_t, 40);
