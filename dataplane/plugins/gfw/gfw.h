/*
 * gfw: Gencore firewall plugin. Stage 1: logging of denied connections (ADR-0056).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gfw_h
#define included_gfw_h

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vppinfra/bitmap.h>
#include <acl/exports.h>

#define GFW_DEFAULT_RECORDS_PER_SECOND 1000
#define GFW_DEFAULT_BURST_SECONDS      2
#define GFW_DEFAULT_DEDUPE_MS	       10000
#define GFW_DEFAULT_INSPECT_PER_SECOND 100000
#define GFW_LAB_PEN		       0xFFFF /* placeholder until IANA assigns Gencore's PEN */
#define GFW_SEEN_SIZE		       4096   /* deduplication slots per worker, power of 2 */

/* The four ACL nodes whose "ACL deny packets" error gfw logs. */
typedef enum
{
  GFW_ACL_IN_IP4,
  GFW_ACL_IN_IP6,
  GFW_ACL_OUT_IP4,
  GFW_ACL_OUT_IP6,
  GFW_N_ACL_NODES,
} gfw_acl_node_t;

/* One interface and direction: its ACL, our lookup context on it, the logged entries. */
typedef struct
{
  u32 acl_index; /* ~0: none */
  u32 lc_index;	 /* ~0: none */
  uword *logged; /* bitmap of entry indexes */
} gfw_point_t;

typedef struct
{
  u64 key; /* hash of the attempt; 0 is an empty slot */
  f64 at;
} gfw_seen_t;

typedef struct
{
  u64 acl_drops, logged, deduplicated, rate_limited, not_logged, inspect_skipped, no_policy,
    unexported;
} gfw_counters_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  f64 tokens, inspect_tokens, last_refill;
  gfw_counters_t c;
  gfw_seen_t *seen; /* GFW_SEEN_SIZE slots */
} gfw_per_thread_t;

typedef struct
{
  u16 msg_id_base;
  u8 enabled;
  u8 initialized;
  u32 records_per_second, burst, dedupe_ms, inspect_per_second;
  /* Per-worker shares of the budgets. */
  f64 rate, burst_tokens, inspect_rate, dedupe;
  gfw_point_t *points[2]; /* [is_output] by sw_if_index */
  vlib_error_t deny_error[GFW_N_ACL_NODES];
  acl_plugin_methods_t acl;
  u32 acl_user_id;
  gfw_per_thread_t *per_thread;
  /* IPFIX export (export.c) */
  u32 pen;
  u8 export_ready;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
} gfw_main_t;

extern gfw_main_t gfw_main;
extern vlib_node_registration_t gfw_drop_node;

clib_error_t *gfw_deny_log_set (gfw_main_t *gm, u8 enable, u32 rps, u32 burst, u32 dedupe_ms,
				u32 inspect_ps);
clib_error_t *gfw_interface_set (gfw_main_t *gm, u32 sw_if_index, u8 is_output, u8 is_add,
				 u32 acl_index, u32 *entries);
void gfw_counters (gfw_main_t *gm, gfw_counters_t *sum);
int gfw_deny_log_v2 (vlib_main_t *vm, vlib_buffer_t *b, fa_5tuple_t *t, u8 is_ip6, u32 sw_if_index,
		     u32 acl_index, u32 entry);
clib_error_t *gfw_api_hookup (vlib_main_t *vm);
clib_error_t *gfw_acl_ready (gfw_main_t *gm);

/* export.c */
void gfw_export_update (gfw_main_t *gm);
struct ipfix_exporter;
struct ipfix_exporter *gfw_exporter (void);
int gfw_export_record (vlib_main_t *vm, vlib_buffer_t *b, fa_5tuple_t *t, u8 is_ip6, u8 is_output,
		       u32 sw_if_index, u32 acl_index, u32 entry);
void gfw_export_flush (vlib_main_t *vm);

#endif /* included_gfw_h */
