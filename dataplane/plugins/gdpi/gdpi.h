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
#include <vppinfra/bihash_40_8.h>
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bihash_24_8.h>
#include <vlib/counter.h>
#include <vlib/stats/stats.h>

#include <ndpi/ndpi_api.h>

#include <gdpi/capture.h>
#include <gdpi/urldb.h>
#include <gdpi/meta.h>
#include <gdpi/pkt.h>

#define GDPI_DEFAULT_MAX_PACKETS     32
#define GDPI_DEFAULT_IDLE_TIMEOUT    120.0
/* A TCP flow closed by FINs both ways or a RST expires after this (late ACKs, retransmitted
 * FINs still find it), and its end record names the reason (ADR-0101). */
#define GDPI_TCP_END_TIMEOUT 10.0
#define GDPI_TCP_FIN0	     1 /* FIN from the initiator */
#define GDPI_TCP_FIN1	     2 /* FIN from the responder */
#define GDPI_TCP_RST	     4
/* IPFIX flowEndReason (IANA IE 136) of gdpi's end records. */
#define GDPI_END_IDLE	   1 /* idle timeout */
#define GDPI_END_DETECTED  3 /* end of flow detected: TCP FIN both ways or RST */
#define GDPI_DEFAULT_FLOWS_PER_THREAD (64 << 10)
/* nDPI's memory budget (DPI-07, ADR-0175) when startup.conf sets none: an eighth of the
 * machine's memory, between these bounds. */
#define GDPI_MEM_CAP_MIN (256ULL << 20)
#define GDPI_MEM_CAP_MAX (4ULL << 30)
/* Live per-client counters (ADR-0064 §2). */
#define GDPI_DEFAULT_CLIENTS_PER_THREAD (16 << 10)
#define GDPI_CLIENT_IDLE		 60.0 /* a client slot without flows, idle this long, is freed */
#define GDPI_CLIENT_NONE		 (~0U)
#define GDPI_CLIENT_FULL		 (~1U) /* no slot was free: retried when one is freed */
#define GDPI_CLIENT_RATES_MAX		 1000 /* the most clients one dump returns */
#define GDPI_HOST_LEN		     64
#define GDPI_JA4_LEN		     36 /* a JA4 TLS client fingerprint (ADR-0102) */

/* Agreement of Gencore's extractors with nDPI when classification ends (DPI-08, ADR-0128):
 * per field (host, JA4) both equal, both set and different, only Gencore, only nDPI; and the
 * flows the extractors classified (TLS, QUIC, DNS, DHCP; DPI-11, ADR-0137). */
#define foreach_gdpi_meta_counter                                                                 \
  _ (HOST_SAME, "host same") _ (HOST_DIFFER, "host differs") _ (HOST_GENCORE, "host Gencore only")  \
    _ (HOST_NDPI, "host nDPI only") _ (JA4_SAME, "JA4 same") _ (JA4_DIFFER, "JA4 differs")           \
      _ (JA4_GENCORE, "JA4 Gencore only") _ (JA4_NDPI, "JA4 nDPI only")                             \
	_ (APPID, "classified by Gencore")
typedef enum
{
#define _(sym, str) GDPI_META_##sym,
  foreach_gdpi_meta_counter
#undef _
    GDPI_META_N,
} gdpi_meta_counter_t;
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
/* IPS flow bypass (ADR-0090): by IPS profile, the same 0..63 index as alert blocking. */
#define GDPI_IPS_MAX_PROFILES 64
#define GDPI_BYPASS_SIZE      1 /* the flow carried the profile's byte threshold */
#define GDPI_BYPASS_APP	      2 /* the flow was classified as one of the profile's applications */
#define GDPI_MAX_PROFILES 64
/* Why a flow's packets are dropped (gdpi_flow_t.blocked). */
#define GDPI_BLOCK_APP	 1 /* application control (ADR-0034) */
#define GDPI_BLOCK_ALERT 2 /* an IDS alert on the flow (ADR-0054) */
#define GDPI_BLOCK_ADDR	 3 /* an endpoint is a blocked address (ADR-0054) */
#define GDPI_BLOCK_CUT	 4 /* an endpoint lost its network access after the flow began (ADR-0169) */
/* Bandwidth limits and marking (ADR-0057). */
#define GDPI_QOS_NONE	     0xffff /* a flow without a QoS class */
#define GDPI_QOS_MAX_CLASSES 1024
#define GDPI_QUEUE_MAX_ENTRIES 65536 /* queue table (ADR-0066): prefixes after the agent expands targets */
#define GDPI_QUEUE_KIND_PREFIX 0
#define GDPI_QUEUE_KIND_MAC    1
#define GDPI_QUEUE_MAC_KEY     (1ULL << 63) /* queue_table: a MAC entry (ADR-0170 §2) */
#define GDPI_CLIENT_KEY_IP6    (1ULL << 62) /* client_table: an off-link IPv6 address, hashed */
#define GDPI_CLIENT_KEY_MAC    (2ULL << 62) /* client_table: an on-link IPv6 client's MAC */
#define GDPI_QOS_MAX_BUCKETS (64 << 10)
#define GDPI_QOS_NO_DSCP     0xff
#define GDPI_QOS_NO_PRIORITY 0xff
/* Capture (ADR-0060). */
#define GDPI_CAP_NONE		    0xff
#define GDPI_CAP_MAX_PROFILES	    64
#define GDPI_CAP_POST_PACKETS	    10000 /* captured after an alert, per flow */
#define GDPI_CAP_DEFAULT_RING_MB   16
#define GDPI_CAP_DEFAULT_WINDOW_MB 16
/* gshape reads a class's priority from the buffer (ADR-0059): the same value as gshape.h. */
#define GDPI_GSHAPE_QOS_SOURCE 0xa5
#define GDPI_QOS_IDLE	     300.0 /* a per-user or per-client budget unused this long is freed */
/* Multi-WAN (ADR-0073). */
#define GDPI_WAN_MAX_LINKS	8
#define GDPI_WAN_NONE		0xff /* not pinned */
#define GDPI_WAN_DROP		0xfe /* its policy route's link is down and it may not use another */
#define GDPI_WAN_NO_FALLBACK	0x80 /* route ACL map: the link only */
#define GDPI_WAN_KIND_NONE	0
#define GDPI_WAN_KIND_OUT	1 /* to the Internet: the initiator's packets are pinned */
#define GDPI_WAN_KIND_IN	2 /* arrived on a link: the responder's packets are pinned */
#define GDPI_QOS_PER_RULE    0
#define GDPI_QOS_PER_USER    1
#define GDPI_QOS_PER_CLIENT  2

typedef struct
{
  /* Endpoints as first seen: [0] is the initiator. IPv4 in .ip4, IPv6 in .ip6 (ADR-0098). */
  ip46_address_t addr[2];
  u16 port[2]; /* network order; ICMP and ICMPv6: 0 */
  u8 proto;
  u8 is_ip6;
  u8 done;    /* classification finished (nDPI done, or gave up) */
  u8 gave_up; /* finished by the packet limit rather than by nDPI */
  u8 tcp_end; /* GDPI_TCP_*: the FINs and RST seen; a closed TCP flow expires early (ADR-0101) */
  u8 in_use;
  u16 master; /* nDPI master protocol, e.g. TLS */
  u16 app;    /* nDPI application protocol, e.g. YouTube */
  u16 app_index; /* the per-application counters' index: app, else master; 0 before classification */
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
  u16 qos_class;   /* the rule's QoS class (ADR-0057), GDPI_QOS_NONE */
  u32 qos_bucket;  /* its budget, ~0 = not resolved yet (or none available) */
  u32 qos_gen;	   /* gdpi_main_t.qos_gen when qos_bucket was resolved */
  u16 queue_class; /* the queue of its initiator (ADR-0066), GDPI_QOS_NONE */
  u32 queue_bucket; /* the queue's budget, ~0 = not resolved yet (or none available) */
  u32 queue_gen;    /* gdpi_main_t.qos_gen when queue_bucket was resolved */
  u32 queue_tgen;   /* gdpi_main_t.queue_tgen when queue_class was looked up; 0 never */
  u32 cap_post;	   /* packets still captured after an alert (ADR-0060) */
  u32 client;	   /* its initiator's slot in the thread's client table, GDPI_CLIENT_* */
  u32 client_gen;  /* the slot's generation when cached; with GDPI_CLIENT_FULL: clients_freed */
  u8 mac[6];	   /* the initiator's MAC address when mac_ok (ADR-0170 §1) */
  u8 mac_ok;	   /* the initiator was on-link where the flow arrived */
  u8 queue_by_mac; /* queue_class came from the MAC entry */
  u8 wan_kind;	   /* GDPI_WAN_KIND_* (ADR-0073) */
  u8 wan_link;	   /* the link slot its pinned direction uses, GDPI_WAN_NONE or GDPI_WAN_DROP */
  u8 wan_route;	   /* its policy route: slot | GDPI_WAN_NO_FALLBACK, or GDPI_WAN_NONE */
  u32 wan_gen;	   /* gdpi_main_t.wan_gen when wan_link was checked */
  struct ndpi_flow_struct *nf; /* nDPI state while classifying; NULL when done */
  char host[GDPI_HOST_LEN]; /* SNI / HTTP host / DNS query, NUL-terminated */
  char ja4[GDPI_JA4_LEN + 1]; /* JA4 of a TLS or QUIC client hello (ADR-0102), or empty */
  u64 web_mask; /* URL categories of its host (ADR-0089), set when classification ends */
  u8 ips_bypass;     /* GDPI_BYPASS_*: no longer sent to Suricata (ADR-0090); 0 not bypassed */
  u8 bypass_checked; /* the profile's bypass applications were checked after classification */
  u8 meta_done;	     /* host (and JA4) came from Gencore's extractors (ADR-0128) */
  gm_flow_t meta;    /* their state while classifying (ADR-0128) */
} gdpi_flow_t;

/* A client's live counters on one thread (ADR-0064 §2). The table never grows, so the main
 * thread reads it without the barrier: a worker makes gen odd while it (re)assigns the slot, and
 * a reader that sees gen change skips the slot for that second. Freed (gen += 2) only under the
 * barrier. Directions as flows': [0] from the client (upload), [1] towards it. */
typedef struct
{
  volatile u32 gen;
  u8 in_use;
  u8 is_ip6;
  u8 mac_ok;
  u8 mac[6];	     /* the device's MAC, when its first flow was on-link (ADR-0170 §4) */
  u64 key;	     /* in client_table: the IPv4 address, or GDPI_CLIENT_KEY_* */
  ip46_address_t addr; /* the address of its first flow on this thread */
  u32 flows; /* flows of this thread with it as initiator */
  f64 last_active;
  u64 bytes[2];
  u64 packets[2];
} gdpi_client_t;

/* One client's rates, as the main thread computed them in the last second. */
typedef struct
{
  u64 key;
  ip46_address_t addr;
  u8 is_ip6;
  u8 mac_ok;
  u8 mac[6];
  u32 flows;
  f64 bps[2];
  f64 pps[2];
} gdpi_client_rate_t;

/* What the main thread last read of a slot: the rate is the change since then. */
typedef struct
{
  u32 gen;
  u64 bytes[2];
  u64 packets[2];
} gdpi_client_seen_t;

typedef struct
{
  gdpi_flow_t *flows; /* pool, both families */
  clib_bihash_16_8_t table;  /* IPv4 flows */
  clib_bihash_40_8_t table6; /* IPv6 flows (ADR-0098) */
  struct ndpi_detection_module_struct *ndpi;
  u64 created, classified, gave_up, expired, table_full, exported, blocked;
  u64 mem_capped; /* flows tracked but not classified: nDPI's memory budget was used up */
  u64 meta[GDPI_META_N]; /* gdpi_meta_counter_t (ADR-0128) */
  u64 meta_exported[2];	 /* DHCP and DNS records exported (ADR-0129) */
  u64 alert_blocked, addr_blocked; /* flows blocked by an alert, by a blocked address */
  u64 cut_blocked;		   /* flows blocked by a cut (ADR-0169) */
  u64 bypassed[2][GDPI_IPS_MAX_PROFILES]; /* flows bypassed by size, by application (ADR-0090) */
  u64 next_session;
  u64 fw_sessions; /* flows that took gfw v2's session id (FW-08) */
  /* Tokens this thread leased from each budget, by bucket * 2 + direction (ADR-0057 §4). */
  f64 *qos_lease;
  u64 qos_no_budget; /* flows not limited: the budget pool was full */
  /* Capture window (ADR-0060): bytes written and freed since it was made. */
  u8 *cap_window;
  u64 cap_wh, cap_wt;
  u64 cap_window_written, cap_alerts;
  /* Live client counters (ADR-0064 §2): fixed table, free slots, address -> slot. */
  gdpi_client_t *clients;
  u32 *client_free;
  clib_bihash_8_8_t client_table;
  u64 clients_full; /* flows whose initiator found no free slot */
  gdpi_client_seen_t *client_seen; /* main thread only: by slot */
  u64 wan_flows[GDPI_WAN_MAX_LINKS]; /* flows pinned to each link slot (ADR-0073) */
  u64 wan_dropped; /* packets dropped: policy route's link down, no fallback */
} gdpi_per_thread_t;

/* A multi-WAN link (ADR-0073). */
typedef struct
{
  u8 in_use;
  u8 up;
  u8 tier; /* lowest healthy tier carries the traffic */
  u16 weight;
  u32 table_id;	 /* its FIB table: a default route via the link's gateway */
  u32 fib_index; /* locked while in use */
  u32 sw_if_index; /* its interface: flows arriving here reply by it; ~0 none */
  u8 up6;	    /* it carries IPv6 (ADR-0171): IPv6 flows pick among such links */
  u32 fib_index6;   /* its IPv6 table of the same id (locked while up6), ~0 without */
} gdpi_wan_link_t;

/* The link of a policy route (an entry of the route ACL), by its table. */
typedef struct
{
  u32 table_id; /* ~0: the entry pins nothing */
  u8 no_fallback;
} gdpi_wan_route_t;

/* A capture profile (ADR-0060). */
typedef struct
{
  u8 in_use;
  u8 on_alert;
  u16 snaplen;
} gdpi_cap_profile_t;

/* A QoS class (ADR-0057): the limits and marking of one bandwidth profile and DSCP pair.
 * Direction 0 is upload (from the flow's initiator), 1 download. */
typedef struct
{
  u8 in_use;
  u8 per;  /* GDPI_QOS_PER_* */
  u8 dscp; /* GDPI_QOS_NO_DSCP: not marked */
  u8 priority; /* gshape tin, GDPI_QOS_NO_PRIORITY: none */
  u8 capture;  /* capture profile, GDPI_CAP_NONE: none (ADR-0060) */
  u32 kbps[2];
  f64 rate[2];	/* bytes per second; 0 unlimited */
  f64 burst[2]; /* bucket depth, bytes */
  f64 lease[2]; /* the most a worker takes from the bucket at once, bytes */
  u32 shared;	/* the budget of a per-rule class */
  u32 n_budgets; /* budgets in use (shared, per-user or per-client) */
  u8 *name;
} gdpi_qos_class_t;

/* One budget: a token bucket per direction, shared by the workers under its lock. */
typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  volatile u32 lock;
  u8 in_use;
  u16 class_index;
  f64 tokens[2];
  f64 last[2];
  f64 last_used;
  u64 key; /* the budget table key of a per-user or per-client budget; ~0 for a shared one */
} gdpi_qos_bucket_t;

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
  u8 **webs;    /* URL categories ("web:<name>", ADR-0089), names */
  u64 web_mask; /* ... their bits in the loaded database */
} gdpi_app_rule_t;

/* The bypass policy of one IPS profile (ADR-0090). */
typedef struct
{
  u64 bytes;	       /* bypass a flow once it carried this many bytes; 0 never */
  gdpi_app_rule_t apps; /* bypass flows classified as these; in_use 0 = none */
} gdpi_ips_bypass_t;

/* URL categories (ADR-0089): a mapped database file, layout and checks in urldb.h. */

typedef struct
{
  void *map;
  uword map_size;
  gdpi_url_entry_t *entries; /* in map, sorted by hash */
  u64 n_entries;
  u32 n_cats;
  char names[GDPI_URL_MAX_CATS][GDPI_URL_NAME_LEN];
  u8 *path;
  u64 id; /* the agent's identifier of this build */
  f64 loaded_at;
} gdpi_url_db_t;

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

/* A cut (ADR-0169): a device whose network access ended at the time at. Also an address of
 * the cut_keep list (at unused). IPv4 in .ip4 with a zero pad, as flows keep it. */
typedef struct
{
  ip46_address_t addr;
  u8 is_ip6;
  f64 at;
} gdpi_cut_t;

typedef struct
{
  gdpi_per_thread_t *per_thread;
  u32 max_packets;
  u32 flows_per_thread;
  /* nDPI's memory (DPI-07, ADR-0175): what its allocator holds now (bytes, all threads; updated
   * atomically by the workers) and the budget. Over the budget, new flows are tracked but not
   * given to nDPI. 0 cap: none. */
  volatile i64 ndpi_mem;
  u64 ndpi_mem_cap;
  u32 clients_per_thread;
  volatile u32 clients_freed; /* bumped when slots are freed: full flows retry */
  gdpi_client_rate_t *client_rates; /* main thread: last second, highest total rate first */
  f64 client_rates_at;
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
  u32 hq_index[4]; /* [is_ip6 * 2 + is_output] */
  gdpi_app_rule_t *app_rules; /* by rule index */
  gdpi_ips_bypass_t bypass[GDPI_IPS_MAX_PROFILES]; /* IPS flow bypass by profile (ADR-0090) */
  u8 bypass_any;				   /* some profile has a bypass policy */
  gdpi_seg_t **policy[2];     /* [input, output] by sw_if_index: segment vector */
  gdpi_ips_t *ips[2];	      /* [input, output] by sw_if_index; acl_index ~0 = none */
  /* Blocked addresses (ADR-0054): IPv4 address (network order) -> 1, and IPv6 addresses
   * (ADR-0098). Changed only on the main thread under the barrier; addr_gen counts the changes,
   * so a flow re-checks its endpoints once per change. */
  uword *blocked_addrs;
  clib_bihash_24_8_t blocked_addrs6; /* key: the address, 0 */
  u32 n_blocked6;
  u32 addr_gen;
  /* Cuts (ADR-0169): a flow that began by a cut's time with the cut address at one end is
   * blocked, unless its other end is an address of cut_keep (the appliance's own), until the
   * cut is removed. Changed only on the main thread under the barrier; a change bumps addr_gen,
   * and the flows they blocked are checked again, as for blocked addresses. */
  gdpi_cut_t *cuts;
  gdpi_cut_t *cut_keep;
  /* Bandwidth limits and marking (ADR-0057). Classes, maps, points and the user map change on
   * the main thread under the barrier; budgets are allocated by workers under qos_lock. */
  gdpi_qos_class_t *qos_classes; /* by class index */
  u16 **qos_by_acl;		 /* by VPP acl_index: the class of each entry (GDPI_QOS_NONE) */
  gdpi_ips_t *qos_point[2];	 /* [input, output] by sw_if_index: the ACL new flows match */
  gdpi_qos_bucket_t *qos_buckets; /* GDPI_QOS_MAX_BUCKETS, allocated with the first class */
  u32 *qos_free;		  /* free budget indexes */
  clib_bihash_8_8_t qos_table;	  /* class << 40 | kind << 32 | key -> budget */
  uword *qos_users;		  /* IPv4 address (network order) -> user + 1 */
  volatile u32 qos_lock;
  u32 qos_gen; /* bumped when budgets are freed or the user map changes: flows re-resolve */
  u32 qos_dynamic; /* per-user and per-client budgets in use */
  f64 qos_next_expiry;
  u8 qos_ready;
  vlib_combined_counter_main_t qos_passed[2], qos_dropped[2]; /* by class, per direction */
  /* Per-application counters in the stats segment (ADR-0104), by nDPI protocol id: packets and
   * bytes seen of classified flows (both directions), flows classified, and the names. */
  vlib_combined_counter_main_t app_traffic;
  vlib_simple_counter_main_t app_flows;
  vlib_stats_string_vector_t app_names;
  u32 n_apps;
  /* Queues (ADR-0066 §1, ADR-0170 §2): initiator prefix or MAC -> class | rank << 16, longest
   * prefix first. Replaced whole on the main thread under the barrier; queue_tgen counts the
   * replacements (flows look their queue up again). queue_table keys: len << 32 | masked IPv4
   * address (host order), or GDPI_QUEUE_MAC_KEY | MAC. queue_table6 keys: masked address, len. */
  clib_bihash_8_8_t queue_table; /* at most GDPI_QUEUE_MAX_ENTRIES, with queue_table6 */
  clib_bihash_24_8_t queue_table6;
  u8 *queue_lens;  /* IPv4 prefix lengths in use, longest first */
  u8 *queue_lens6; /* IPv6 ones */
  u32 n_queue_entries;
  u32 queue_tgen;
  u8 queue_ready;

  /* Capture (ADR-0060). */
  gdpi_cap_profile_t *cap_profiles;
  u8 cap_enabled;
  u8 *cap_shm;
  uword cap_shm_size;
  gdpi_cap_file_hdr_t *cap_hdr;
  u64 cap_window_size;
  u32 cap_ring_mb, cap_window_mb;

  /* Multi-WAN (ADR-0073): links by slot, changed on the main thread under the barrier; wan_gen
   * counts the changes (flows re-check their link once per change). */
  gdpi_wan_link_t wan_links[GDPI_WAN_MAX_LINKS];
  u32 wan_n_links;
  u32 wan_gen;
  u8 *wan_by_sw_if;	  /* sw_if_index -> slot + 1, 0 = not a link's interface */
  volatile u32 wan_default_lbi; /* the main table's default route (load-balance), ~0 none */
  volatile u32 wan_default_lbi6; /* the main IPv6 table's default route, ~0 none */
  gdpi_ips_t *wan_route;	  /* [0]: the route ACL in its own lookup context */
  gdpi_wan_route_t *wan_routes;	  /* by route ACL entry */
  u8 *wan_route_links; /* by route ACL entry: slot | GDPI_WAN_NO_FALLBACK, or NONE (derived) */

  /* URL categories (ADR-0089): swapped on the main thread under the barrier. */
  gdpi_url_db_t *url_db;
  /* Custom application signatures (ADR-0120): the nDPI protocols file every thread's module was
   * built with (C string, empty or 0 none), the agent's id for it and its application count;
   * n_builtin is nDPI's own protocol count, so custom ids are n_builtin and up. */
  u8 *custom_path;
  u64 custom_id;
  u32 custom_n;
  u32 n_builtin;
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;
  u16 msg_id_base;
  /* gfw v2's session id for a buffer (FW-08), or 0; NULL when the gfw plugin is not loaded.
   * Same signature as gfw_v2_buffer_session_id_fn in gfw/v2.h. */
  u64 (*fw_session_id) (vlib_buffer_t *b, u8 is_ip6, u8 proto, u16 sport, u16 dport);
} gdpi_main_t;

extern gdpi_main_t gdpi_main;
extern vlib_node_registration_t gdpi_ip4_input_node;
extern vlib_node_registration_t gdpi_ip4_output_node;
extern vlib_node_registration_t gdpi_ip6_input_node;
extern vlib_node_registration_t gdpi_ip6_output_node;
extern vlib_node_registration_t gdpi_expire_node;

void gdpi_clients_init (gdpi_main_t *gm);
u32 gdpi_client_assign (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, f64 now);
void gdpi_client_flow_free (gdpi_per_thread_t *pt, gdpi_flow_t *f);
void gdpi_clients_expire (gdpi_main_t *gm, f64 now);
void gdpi_show_clients (vlib_main_t *vm, gdpi_main_t *gm, u32 max);

/* A MAC address as the low 48 bits of a u64. */
static_always_inline u64
gdpi_mac_u64 (const u8 *m)
{
  return ((u64) m[0] << 40) | ((u64) m[1] << 32) | ((u64) m[2] << 24) | ((u64) m[3] << 16) |
	 ((u64) m[4] << 8) | m[5];
}

/* Count a packet for its flow's initiator (ADR-0064 §2). Worker context. */
static_always_inline void
gdpi_client_count (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, u8 dir, u32 len,
		   f64 now)
{
  u32 ci = f->client;
  if (PREDICT_FALSE (ci == GDPI_CLIENT_FULL))
    {
      if (f->client_gen == gm->clients_freed)
	return;
      ci = GDPI_CLIENT_NONE;
    }
  if (PREDICT_FALSE (ci == GDPI_CLIENT_NONE || pt->clients[ci].gen != f->client_gen))
    {
      ci = gdpi_client_assign (gm, pt, f, now);
      if (ci >= GDPI_CLIENT_FULL)
	return;
    }
  gdpi_client_t *c = pt->clients + ci;
  c->bytes[dir] += len;
  c->packets[dir]++;
  c->last_active = now;
}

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

/* The same for IPv6 (ADR-0098): addresses as two u64 each, in network order, so the
 * comparison is the addresses' byte order. key[4]: ports and protocol as for IPv4. */
static_always_inline void
gdpi_make_key6 (clib_bihash_kv_40_8_t *kv, const ip6_address_t *src, const ip6_address_t *dst,
		u16 sport, u16 dport, u8 proto)
{
  u16 pa = clib_net_to_host_u16 (sport), pb = clib_net_to_host_u16 (dport);
  int c = memcmp (src, dst, sizeof (ip6_address_t));
  if (c > 0 || (c == 0 && pa > pb))
    {
      const ip6_address_t *t = src;
      src = dst;
      dst = t;
      u16 tp = pa;
      pa = pb;
      pb = tp;
    }
  kv->key[0] = src->as_u64[0];
  kv->key[1] = src->as_u64[1];
  kv->key[2] = dst->as_u64[0];
  kv->key[3] = dst->as_u64[1];
  kv->key[4] = ((u64) pa << 48) | ((u64) pb << 32) | proto;
  kv->value = ~0ULL;
}

static_always_inline u16
gdpi_owner_of_hash (gdpi_main_t *gm, u64 h)
{
  if (gm->n_workers == 0)
    return 0;
  return gm->first_worker + (u16) ((h ^ (h >> 32)) % gm->n_workers);
}

/* The thread that owns the flow with this (normalised) key. */
static_always_inline u16
gdpi_owner_thread (gdpi_main_t *gm, clib_bihash_kv_16_8_t *kv)
{
  return gm->n_workers ? gdpi_owner_of_hash (gm, clib_bihash_hash_16_8 (kv)) : 0;
}

static_always_inline u16
gdpi_owner_thread6 (gdpi_main_t *gm, clib_bihash_kv_40_8_t *kv)
{
  return gm->n_workers ? gdpi_owner_of_hash (gm, clib_bihash_hash_40_8 (kv)) : 0;
}

/* A flow's endpoint as the API and the CLI give it: one family or the other. */
typedef struct
{
  ip46_address_t addr;
  u8 is_ip6;
} gdpi_addr_t;

/* flow6.c (ADR-0098). */
void gdpi_flow_unlink (gdpi_per_thread_t *pt, gdpi_flow_t *f);
void gdpi_tables6_init (gdpi_main_t *gm, gdpi_per_thread_t *pt, u32 buckets, uword mem);
void gdpi_addr_block6_init (gdpi_main_t *gm);
void gdpi_addr_block6 (gdpi_main_t *gm, const ip6_address_t *a, int is_add);
ip6_address_t *gdpi_addr_block6_list (gdpi_main_t *gm);

/* The flow with this 5-tuple (either direction) on its owner thread, or 0. Main thread under
 * the barrier (API handlers). */
gdpi_flow_t *gdpi_flow_find (gdpi_main_t *gm, const gdpi_addr_t *src, const gdpi_addr_t *dst,
			     u16 sport, u16 dport, u8 proto, gdpi_per_thread_t **ptp);

clib_error_t *gdpi_init_tables (gdpi_main_t *gm);
void gdpi_flow_free (gdpi_per_thread_t *pt, gdpi_flow_t *f);
int gdpi_enable_disable (gdpi_main_t *gm, u32 sw_if_index, int enable, clib_error_t **err);
clib_error_t *gdpi_api_hookup (vlib_main_t *vm);
void gdpi_export_update (gdpi_main_t *gm);
void gdpi_export_flow (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f);
void gdpi_export_end (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f, u8 reason);
void gdpi_export_flush (vlib_main_t *vm);
int gdpi_export_meta (vlib_main_t *vm, gdpi_flow_t *f, const u8 *l3p, int is_ip6, u16 sport, u16 dport,
		      const u8 *payload, u32 len);
void gdpi_flow_giveup (gdpi_per_thread_t *pt, gdpi_flow_t *f);
int gdpi_ips_bypass_set (gdpi_main_t *gm, u32 profile, u64 bytes, const char *apps,
			 clib_error_t **err);
int gdpi_app_rule_matches (gdpi_app_rule_t *r, gdpi_flow_t *f);
int gdpi_app_rule_set (gdpi_main_t *gm, u32 index, int is_add, int deny, const char *rule_id,
		       const char *apps, clib_error_t **err);
int gdpi_app_policy_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, gdpi_seg_t *segs,
			 clib_error_t **err);
int gdpi_policy_blocks (gdpi_main_t *gm, gdpi_flow_t *f);
int gdpi_ips_policy_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
			 u8 *modes, u8 *profiles, clib_error_t **err);
void gdpi_ips_decide (gdpi_main_t *gm, gdpi_flow_t *f);
int gdpi_flow_block (gdpi_main_t *gm, const gdpi_addr_t *src, const gdpi_addr_t *dst, u16 sport,
		     u16 dport, u8 proto, u64 profile_mask, u8 *found, u8 *profile);
void gdpi_addr_block (gdpi_main_t *gm, const gdpi_addr_t *addr, int is_add);
void gdpi_addr_cut (gdpi_main_t *gm, const gdpi_addr_t *addr, int is_add, const gdpi_addr_t *keep,
		    f64 now);

int gdpi_point_set (gdpi_ips_t **v, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
		    clib_error_t **err);

/* custom.c (ADR-0120). */
clib_error_t *gdpi_custom_module (gdpi_main_t *gm, struct ndpi_detection_module_struct **out);
void gdpi_app_counters_update (gdpi_main_t *gm, struct ndpi_detection_module_struct *nd);
int gdpi_custom_protocols_load (gdpi_main_t *gm, const char *path, u64 id, u32 n, clib_error_t **err);
void gdpi_flow_settle (vlib_main_t *vm, gdpi_per_thread_t *pt, gdpi_flow_t *f);
void gdpi_app_names_resolve (gdpi_main_t *gm);

/* urlcat.c (ADR-0089). */
u64 gdpi_url_lookup (gdpi_main_t *gm, const char *host);
int gdpi_url_db_load (gdpi_main_t *gm, const char *path, u64 id, clib_error_t **err);
void gdpi_url_rule_resolve (gdpi_main_t *gm, gdpi_app_rule_t *r);
void gdpi_show_url_db (vlib_main_t *vm, gdpi_main_t *gm);

/* qos.c (ADR-0057). */
int gdpi_qos_class_set (gdpi_main_t *gm, u32 index, int is_add, u8 per, u8 dscp, u8 priority,
			u8 capture, u32 up_kbps, u32 down_kbps, const char *name, clib_error_t **err);

/* capture.c (ADR-0060). */
clib_error_t *gdpi_capture_enable (gdpi_main_t *gm, int enable, u32 ring_mb, u32 window_mb);
clib_error_t *gdpi_capture_profile_set (gdpi_main_t *gm, u32 index, int is_add, u16 snaplen,
					u8 on_alert);
void gdpi_capture_packet (vlib_main_t *vm, gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f,
			  u32 flow_index, vlib_buffer_t *b, u32 l3, u16 len, u8 is_output, u8 dir);
void gdpi_capture_flow (gdpi_main_t *gm, const gdpi_addr_t *src, const gdpi_addr_t *dst, u16 sport,
			u16 dport, u8 proto, u8 *found, u8 *captured, u32 *window_packets,
			u64 *session_id);
void gdpi_capture_counters (gdpi_main_t *gm, u64 *records, u64 *dropped, u64 *window_written,
			    u64 *alerts);
void gdpi_show_capture (vlib_main_t *vm, gdpi_main_t *gm);
int gdpi_qos_acl_set (gdpi_main_t *gm, u32 acl_index, u16 *classes, clib_error_t **err);
int gdpi_qos_point_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
			clib_error_t **err);
void gdpi_qos_users_set (gdpi_main_t *gm, ip4_address_t *addrs, u32 *users);
u32 gdpi_qos_budgets (gdpi_main_t *gm, u32 class_index);
void gdpi_qos_expire (gdpi_main_t *gm, f64 now);
u32 gdpi_qos_resolve (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, f64 now);
u32 gdpi_qos_resolve_class (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, u16 class_index,
			    f64 now);
/* A queue table entry (ADR-0170 §2): a prefix (addr, is_ip6, len) or a MAC address. */
typedef struct
{
  u8 kind; /* GDPI_QUEUE_KIND_* */
  u8 is_ip6;
  u8 len;
  u8 rank; /* the higher wins between the MAC's entry and the address's; 0-255 */
  ip46_address_t addr;
  u8 mac[6];
  u16 class_index;
} gdpi_queue_entry_t;

int gdpi_queue_table_set (gdpi_main_t *gm, gdpi_queue_entry_t *entries, clib_error_t **err);
typedef int (gdpi_queue_entry_fn) (gdpi_queue_entry_t *e, void *arg);
void gdpi_queue_foreach (gdpi_main_t *gm, gdpi_queue_entry_fn *fn, void *arg);
u16 gdpi_queue_lookup (gdpi_main_t *gm, gdpi_flow_t *f, u8 *by_mac);
void gdpi_show_queues (vlib_main_t *vm, gdpi_main_t *gm);
int gdpi_qos_refill (gdpi_main_t *gm, gdpi_per_thread_t *pt, u32 bi, u8 dir, u32 len, f64 now);
void gdpi_show_qos (vlib_main_t *vm, gdpi_main_t *gm);

/* The QoS class of an ACL entry (worker context). */
static_always_inline u16
gdpi_qos_class_of (gdpi_main_t *gm, u32 acl_index, u32 entry)
{
  if (acl_index >= vec_len (gm->qos_by_acl))
    return GDPI_QOS_NONE;
  u16 *v = gm->qos_by_acl[acl_index];
  return entry < vec_len (v) ? v[entry] : GDPI_QOS_NONE;
}

/* Spend len bytes of budget bi in direction dir: from this thread's lease when it covers them,
 * else from the shared bucket (gdpi_qos_refill). 1 if the packet conforms. */
static_always_inline int
gdpi_qos_take (gdpi_main_t *gm, gdpi_per_thread_t *pt, u32 bi, u8 dir, u32 len, f64 now)
{
  f64 *lease = &pt->qos_lease[2 * bi + dir];
  if (PREDICT_TRUE (*lease >= len))
    {
      *lease -= len;
      return 1;
    }
  return gdpi_qos_refill (gm, pt, bi, dir, len, now);
}

/* Rewrite the DSCP of an IPv6 header (its traffic class), keeping ECN; no checksum. */
static_always_inline void
gdpi_qos_mark6 (ip6_header_t *ip, u8 dscp)
{
  u32 v = clib_net_to_host_u32 (ip->ip_version_traffic_class_and_flow_label);
  u32 tc = (v >> 20) & 0xff;
  u32 ntc = ((u32) dscp << 2) | (tc & 3);
  if (ntc != tc)
    ip->ip_version_traffic_class_and_flow_label =
      clib_host_to_net_u32 ((v & 0xf00fffff) | (ntc << 20));
}

/* Rewrite the DSCP of an IPv4 header, keeping ECN; incremental checksum update (RFC 1624). */
static_always_inline void
gdpi_qos_mark (ip4_header_t *ip, u8 dscp)
{
  u8 tos = (dscp << 2) | (ip->tos & 3);
  if (tos == ip->tos)
    return;
  ip_csum_t sum = ip->checksum;
  sum = ip_csum_update (sum, ip->tos, tos, ip4_header_t, tos);
  ip->checksum = ip_csum_fold (sum);
  ip->tos = tos;
}
/* wan.c (ADR-0073). */
int gdpi_wan_links_set (gdpi_main_t *gm, gdpi_wan_link_t *links, clib_error_t **err);
int gdpi_wan_route_set (gdpi_main_t *gm, u32 acl_index, gdpi_wan_route_t *routes,
			clib_error_t **err);
int gdpi_wan_route_match (gdpi_main_t *gm, gdpi_flow_t *f, u32 *acl_match, u32 *entry);
void gdpi_wan_refresh_default (gdpi_main_t *gm);
void gdpi_wan_decide (gdpi_main_t *gm, gdpi_flow_t *f, vlib_buffer_t *b, int is_output);
void gdpi_wan_recheck (gdpi_main_t *gm, gdpi_flow_t *f);
void gdpi_wan_counters (gdpi_main_t *gm, u64 *flows);
void gdpi_show_wan (vlib_main_t *vm, gdpi_main_t *gm);
void gdpi_show_ips_policy (vlib_main_t *vm, gdpi_main_t *gm);
void gdpi_show_app_policy (vlib_main_t *vm, gdpi_main_t *gm);

static_always_inline int
gdpi_addr6_blocked (gdpi_main_t *gm, const ip6_address_t *a)
{
  clib_bihash_kv_24_8_t kv = { .key = { a->as_u64[0], a->as_u64[1], 0 } };
  return clib_bihash_search_inline_24_8 (&gm->blocked_addrs6, &kv) == 0;
}

int gdpi_cut_matches (gdpi_main_t *gm, gdpi_flow_t *f);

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
  u8 was = f->blocked;
  if (was && was != GDPI_BLOCK_ADDR && was != GDPI_BLOCK_CUT)
    return;
  int hit;
  if (f->is_ip6)
    hit = gm->n_blocked6 && (gdpi_addr6_blocked (gm, &f->addr[0].ip6) ||
			     gdpi_addr6_blocked (gm, &f->addr[1].ip6));
  else
    hit = hash_elts (gm->blocked_addrs) && (hash_get (gm->blocked_addrs, f->addr[0].ip4.as_u32) ||
					    hash_get (gm->blocked_addrs, f->addr[1].ip4.as_u32));
  if (hit)
    {
      if (was != GDPI_BLOCK_ADDR)
	pt->addr_blocked++;
      f->blocked = GDPI_BLOCK_ADDR;
    }
  else if (PREDICT_FALSE (vec_len (gm->cuts) > 0) && gdpi_cut_matches (gm, f))
    {
      if (was != GDPI_BLOCK_CUT)
	pt->cut_blocked++;
      f->blocked = GDPI_BLOCK_CUT;
    }
  else
    f->blocked = 0;
}

/* IPS flow bypass (ADR-0090): the inspection mode of this packet of a flow its rule inspects
 * (copy or inline). Once the flow carried its profile's byte threshold, or finished
 * classification as one of the profile's applications, it is bypassed for good: 0 (decided,
 * not inspected). Worker context. */
static_always_inline u8
gdpi_ips_bypass (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  if (f->ips_bypass)
    return 0;
  if (f->ips_profile >= GDPI_IPS_MAX_PROFILES)
    return f->ips_mode;
  gdpi_ips_bypass_t *b = &gm->bypass[f->ips_profile];
  if (b->bytes && f->bytes[0] + f->bytes[1] >= b->bytes)
    f->ips_bypass = GDPI_BYPASS_SIZE;
  else if (f->done && !f->bypass_checked)
    {
      f->bypass_checked = 1;
      if (b->apps.in_use && gdpi_app_rule_matches (&b->apps, f))
	f->ips_bypass = GDPI_BYPASS_APP;
    }
  if (!f->ips_bypass)
    return f->ips_mode;
  pt->bypassed[f->ips_bypass - 1][f->ips_profile]++;
  return 0;
}

#endif /* included_gdpi_h */
