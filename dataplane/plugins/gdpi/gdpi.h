/*
 * gdpi: Gencore deep packet inspection in the VPP graph (ADR-0005, ADR-0031, DPI-02).
 *
 * One nDPI detection module and one flow table per thread. A flow is classified from its first
 * packets (both directions); once nDPI is done or gives up, the per-packet cost is a hash lookup
 * and two counters. Flow state is per thread, so with workers each flow has an owner: the worker
 * picked by a hash of its direction-independent 5-tuple. A packet that arrives on another thread
 * is handed off to the owner's instance of the same node before the feature arc advances
 * (DPI-07), so both directions meet in one flow table whatever RSS does.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gdpi_h
#define included_gdpi_h

#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vppinfra/bihash_16_8.h>

#include <ndpi/ndpi_api.h>

#define GDPI_DEFAULT_MAX_PACKETS     32
#define GDPI_DEFAULT_IDLE_TIMEOUT    120.0
#define GDPI_DEFAULT_FLOWS_PER_THREAD (64 << 10)
#define GDPI_HOST_LEN		     64
#define GDPI_EXPORT_APP_LEN	     32
#define GDPI_EXPORT_CAT_LEN	     24
/* Set by gdpi-ip4-input on the packets it inspected, so gdpi-ip4-output on the egress interface
 * does not inspect the same packet again (LAN -> DMZ with gdpi on both). The rx drivers reset
 * buffer flags, so the mark never outlives the packet's pass through the graph. */
#define GDPI_BUFFER_F_INSPECTED VNET_BUFFER_F_AVAIL9
#define GDPI_LAB_PEN		     0xFFFF /* agent ipfix.LabPEN until IANA assigns one (Q7) */
/* Per-rule inspection (ADR-0038): the IPS mode of the policy rule a flow matched, put on every
 * packet of the flow for gsteer, which runs next. Same bits as gsteer.h. */
#define GDPI_BUFFER_F_IPS_DECIDED VNET_BUFFER_F_AVAIL7
#define GDPI_BUFFER_F_IPS_COPY	  VNET_BUFFER_F_AVAIL6
#define GDPI_BUFFER_F_IPS_INLINE  VNET_BUFFER_F_AVAIL5
#define GDPI_IPS_UNDECIDED	  0xff /* no IPS policy where the flow was first seen */
/* The IPS profile of a flow (ADR-0054): its position in the agent's profile list, at most 64. */
#define GDPI_PROFILE_NONE 0xff
#define GDPI_MAX_PROFILES 64
/* Why a flow's packets are dropped (gdpi_flow_t.blocked). */
#define GDPI_BLOCK_APP	 1 /* application control (ADR-0034) */
#define GDPI_BLOCK_ALERT 2 /* an IDS alert on the flow (ADR-0054) */
#define GDPI_BLOCK_ADDR	 3 /* an endpoint is a blocked address (ADR-0054) */

typedef struct
{
  /* Endpoints as first seen: [0] is the initiator. */
  ip4_address_t addr[2];
  u16 port[2]; /* network order; ICMP: 0 */
  u8 proto;
  u8 done;    /* classification finished (nDPI done, or gave up) */
  u8 gave_up; /* finished by the packet limit rather than by nDPI */
  u8 in_use;
  u16 master; /* nDPI master protocol, e.g. TLS */
  u16 app;    /* nDPI application protocol, e.g. YouTube */
  u16 category;
  u16 breed;
  u32 packets[2]; /* by direction: [0] initiator to responder */
  u64 bytes[2];
  f64 first_seen, last_seen;
  u64 risk; /* nDPI risk bitmap */
  u64 session_id; /* exported with the record: thread index << 56 | per-thread counter */
  u32 first_sw_if; /* where gdpi first saw the flow: the policy that judges it (ADR-0034) */
  u8 first_output; /* ... on that interface's output (1) or input (0) */
  u8 blocked;	   /* GDPI_BLOCK_*: the flow's packets are dropped; 0 not blocked */
  u8 ips_mode;	   /* 0 not inspected, 1 copy, 2 inline, GDPI_IPS_UNDECIDED (ADR-0038) */
  u8 ips_profile;  /* the IPS profile of the rule, GDPI_PROFILE_NONE (ADR-0054) */
  u32 addr_gen;	   /* blocked-address generation the endpoints were last checked against */
  struct ndpi_flow_struct *nf; /* nDPI state while classifying; NULL when done */
  char host[GDPI_HOST_LEN]; /* SNI / HTTP host / DNS query, NUL-terminated */
} gdpi_flow_t;

typedef struct
{
  gdpi_flow_t *flows; /* pool */
  clib_bihash_16_8_t table;
  struct ndpi_detection_module_struct *ndpi;
  u64 created, classified, gave_up, expired, table_full, exported, blocked;
  u64 alert_blocked, addr_blocked; /* flows blocked by an alert, by a blocked address */
  u64 next_session;
} gdpi_per_thread_t;

/* Application control (ADR-0034). */
#define GDPI_MAX_APP_RULES 4096
#define GDPI_PLAIN_SEGMENT (~0u)

typedef struct
{
  u8 in_use, deny;
  u8 *rule_id; /* policy rule UUID, for show and dump */
  u8 *apps;    /* as configured */
  u16 *protos; /* match the flow's master or application protocol */
  u16 *pairs;  /* master, application pairs ("TLS.YouTube") */
  u16 *cats;   /* nDPI categories */
  u64 blocked; /* flows blocked by this rule (updated atomically by workers) */
} gdpi_app_rule_t;

typedef struct
{
  u32 acl_index;
  u32 rule_index; /* app rule, or GDPI_PLAIN_SEGMENT */
  u32 lc_index;	  /* ACL plugin lookup context holding acl_index */
} gdpi_seg_t;

/* The IPS policy of one interface and direction (ADR-0038): the interface's firewall ACL in its
 * own lookup context, and the IPS mode of each ACL entry (from the entry's policy rule). */
typedef struct
{
  u32 acl_index;
  u32 lc_index;
  u8 *modes;	 /* by ACL entry: 0 none, 1 copy, 2 inline */
  u8 *profiles; /* by ACL entry: the IPS profile, GDPI_PROFILE_NONE (ADR-0054) */
} gdpi_ips_t;

typedef struct
{
  gdpi_per_thread_t *per_thread;
  u32 max_packets;
  u32 flows_per_thread;
  f64 idle_timeout;
  u8 initialized;
  u8 export_enabled; /* startup.conf: gdpi { no-export } turns it off */
  u8 export_disabled_by_config;
  volatile u8 export_ready; /* report registered with exporter 0 (set on the main thread) */
  u32 pen;
  u32 *enabled_sw_if; /* sw_if_index list, for show */
  /* Flow ownership (DPI-07): workers first_worker .. first_worker + n_workers - 1; none = the
   * main thread handles everything. One handoff queue per node: [0] input, [1] output. */
  u16 n_workers, first_worker;
  u32 hq_index[2];
  gdpi_app_rule_t *app_rules; /* by rule index */
  gdpi_seg_t **policy[2];     /* [input, output] by sw_if_index: segment vector */
  gdpi_ips_t *ips[2];	      /* [input, output] by sw_if_index; acl_index ~0 = none */
  /* Blocked addresses (ADR-0054): IPv4 address (network order) -> 1. Changed only on the main
   * thread under the barrier; addr_gen counts the changes, so a flow re-checks its endpoints
   * once per change. */
  uword *blocked_addrs;
  u32 addr_gen;

  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
  u16 msg_id_base;
} gdpi_main_t;

extern gdpi_main_t gdpi_main;
extern vlib_node_registration_t gdpi_ip4_input_node;
extern vlib_node_registration_t gdpi_ip4_output_node;
extern vlib_node_registration_t gdpi_expire_node;

/* Normalised 5-tuple key: both directions of a flow give the same key. */
static_always_inline void
gdpi_make_key (clib_bihash_kv_16_8_t *kv, ip4_address_t src, ip4_address_t dst, u16 sport,
	       u16 dport, u8 proto)
{
  u32 a = clib_net_to_host_u32 (src.as_u32), b = clib_net_to_host_u32 (dst.as_u32);
  u16 pa = clib_net_to_host_u16 (sport), pb = clib_net_to_host_u16 (dport);
  if (a > b || (a == b && pa > pb))
    {
      u32 t = a;
      a = b;
      b = t;
      u16 tp = pa;
      pa = pb;
      pb = tp;
    }
  kv->key[0] = ((u64) a << 32) | b;
  kv->key[1] = ((u64) pa << 48) | ((u64) pb << 32) | proto;
  kv->value = ~0ULL;
}

/* The thread that owns the flow with this (normalised) key. */
static_always_inline u16
gdpi_owner_thread (gdpi_main_t *gm, clib_bihash_kv_16_8_t *kv)
{
  if (gm->n_workers == 0)
    return 0;
  u64 h = clib_bihash_hash_16_8 (kv);
  return gm->first_worker + (u16) ((h ^ (h >> 32)) % gm->n_workers);
}

clib_error_t *gdpi_init_tables (gdpi_main_t *gm);
void gdpi_flow_free (gdpi_per_thread_t *pt, gdpi_flow_t *f);
int gdpi_enable_disable (gdpi_main_t *gm, u32 sw_if_index, int enable, clib_error_t **err);
clib_error_t *gdpi_api_hookup (vlib_main_t *vm);
void gdpi_export_update (gdpi_main_t *gm);
void gdpi_export_flow (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f);
void gdpi_export_flush (vlib_main_t *vm);
int gdpi_app_rule_set (gdpi_main_t *gm, u32 index, int is_add, int deny, const char *rule_id,
		       const char *apps, clib_error_t **err);
int gdpi_app_policy_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, gdpi_seg_t *segs,
			 clib_error_t **err);
int gdpi_policy_blocks (gdpi_main_t *gm, gdpi_flow_t *f);
int gdpi_ips_policy_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
			 u8 *modes, u8 *profiles, clib_error_t **err);
void gdpi_ips_decide (gdpi_main_t *gm, gdpi_flow_t *f);
int gdpi_flow_block (gdpi_main_t *gm, ip4_address_t src, ip4_address_t dst, u16 sport, u16 dport,
		     u8 proto, u64 profile_mask, u8 *found, u8 *profile);
void gdpi_addr_block (gdpi_main_t *gm, ip4_address_t addr, int is_add);
void gdpi_show_ips_policy (vlib_main_t *vm, gdpi_main_t *gm);
void gdpi_show_app_policy (vlib_main_t *vm, gdpi_main_t *gm);

/* Re-checks a flow's endpoints when the blocked addresses changed since it last looked
 * (ADR-0054): one comparison per packet while the list does not change. A flow with a blocked
 * endpoint is blocked; a flow blocked only for an address that was removed passes again, so an
 * unblock restores traffic that never goes idle (pings). Worker context. */
static_always_inline void
gdpi_addr_check (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  if (PREDICT_TRUE (f->addr_gen == gm->addr_gen))
    return;
  f->addr_gen = gm->addr_gen;
  if (f->blocked && f->blocked != GDPI_BLOCK_ADDR)
    return;
  int hit = hash_elts (gm->blocked_addrs) &&
	    (hash_get (gm->blocked_addrs, f->addr[0].as_u32) ||
	     hash_get (gm->blocked_addrs, f->addr[1].as_u32));
  if (hit && !f->blocked)
    {
      f->blocked = GDPI_BLOCK_ADDR;
      pt->addr_blocked++;
    }
  else if (!hit && f->blocked == GDPI_BLOCK_ADDR)
    f->blocked = 0;
}

#endif /* included_gdpi_h */
