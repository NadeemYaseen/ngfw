/*
 * gfw v2: zone-pair sessions on VPP's SFDP (FW-08, ADR-0130).
 *
 * Zones are SFDP tenants, one per IP version (tenant id = GFW_V2_TENANT_BASE + 2 * zone +
 * is_ip6), routing tables are their contexts. gfw builds the tenants, their chains and
 * timeouts, and binds the interfaces itself, so the agent talks to gfw only. The gfw-policy service judges a session on its first packet: the source zone is
 * the session's tenant, the destination zone that of the FIB's egress interface (for the
 * appliance's addresses, of the interface owning the address),
 * and the zone pair's ACL (the ACL plugin's matcher) gives the rule. The verdict is kept in
 * gfw's record of the session and the service leaves the session's chains. gfw-continue ends
 * the chain by resuming the feature arc (shadow mode, and NAT/DPI after the verdict). A policy
 * change puts gfw-policy back on every session's chains (in one walk per burst of changes),
 * so each is judged again on its next packet (rematch, as PAN-OS does after a commit): a revoked allow ends established sessions.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#ifndef included_gfw_v2_h
#define included_gfw_v2_h

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip46_address.h>
#include <vppinfra/lock.h>

#define GFW_V2_MAX_ZONES    64	 /* zone indexes 0 .. GFW_V2_MAX_ZONES - 2 */
#define GFW_V2_ZONE_SELF    (GFW_V2_MAX_ZONES - 1) /* first index out of range */
#define GFW_V2_ZONE_NONE    0xff /* unzoned interface, no route, or not resolved */
#define GFW_V2_TENANT_BASE  1	 /* SFDP tenant id of zone 0 */
#define GFW_V2_DENIED_RING  64	 /* would-be-denied sessions kept per thread */

typedef enum
{
  GFW_V2_MODE_OFF = 0,
  GFW_V2_MODE_SHADOW = 1,  /* judge and count; stage 1 enforces */
  GFW_V2_MODE_ENFORCE = 2, /* denied sessions are dropped */
} gfw_v2_mode_t;

/* How a session was judged. */
#define foreach_gfw_v2_verdict                                                                      \
  _ (NONE, "none")                                                                                  \
  _ (ALLOW_RULE, "allow (rule)")                                                                    \
  _ (ALLOW_DEFAULT, "allow (zone default)")                                                         \
  _ (DENY_RULE, "deny (rule)")                                                                      \
  _ (DENY_DEFAULT, "deny (zone default)")                                                          \
  _ (ALLOW_ALG, "allow (data connection an ALG expected)")                                         \
  _ (DENY_STATE, "deny (TCP connection not opened by a SYN)")
typedef enum
{
#define _(sym, str) GFW_V2_VERDICT_##sym,
  foreach_gfw_v2_verdict
#undef _
    GFW_V2_N_VERDICT,
} gfw_v2_verdict_t;

/* gfw's record of an SFDP session, indexed by the session's index. Written by the session's
 * owning thread only. */
typedef struct
{
  u64 session_id; /* the SFDP session it belongs to; a reused index has another id */
  ip46_address_t src, dst; /* the connection, as its first packet had it */
  u16 sport, dport;	   /* host order, as the ACL plugin's tuple holds them */
  u8 proto;
  u8 src_zone, dst_zone;
  u8 verdict; /* gfw_v2_verdict_t */
  u8 is_ip6;
  u32 acl_index; /* the matched ACL and entry, ~0 when the zone default decided */
  u32 rule_index;
  f64 judged_at; /* unix time */
  u8 protect;	 /* gfw_v2_protect_t: dropped by flood protection, in either mode */
  u8 counted;	 /* counted against its source's session limit */
  u8 alg;	 /* GFW_V2_ALG_FTP: an FTP control connection gfw reads */
  u8 imported;	 /* created from the HA peer's export, not judged yet here (AGT-11) */
  u8 synced;	 /* came from the HA peer: gfw-synced in place of SFDP's TCP services, also after a rematch */
} gfw_v2_session_t;

/* ALGs (FW-09, ADR-0138): a control connection announces a data connection, which is then
 * allowed once, within GFW_V2_EXPECT_SECONDS. */
#define GFW_V2_ALG_FTP	       (1 << 0)
#define GFW_V2_ALG_TFTP	       (1 << 1)
#define GFW_V2_EXPECT_SECONDS 30.0
#define GFW_V2_EXPECT_SLOTS   4096 /* a power of two */
#define GFW_V2_EXPECT_PROBE   16

/* A data connection an ALG expects: from initiator to responder's port. */
typedef struct
{
  ip46_address_t init, resp;
  u16 port;
  u8 proto, used;
  u8 hits;     /* data connections matched: a retransmitted SYN can make SFDP open the
		* session again, which is judged again within the same expectation */
  f64 expires; /* vlib time */
} gfw_v2_expect_t;

typedef enum
{
  GFW_V2_PROTECT_NONE = 0,
  GFW_V2_PROTECT_FLOOD = 1,
  GFW_V2_PROTECT_SOURCE = 2,
} gfw_v2_protect_t;

/* Flood protection (FW-06, ADR-0134): new connections arriving on a zone, by class. */
#define GFW_V2_FLOOD_SYN  0
#define GFW_V2_FLOOD_UDP  1
#define GFW_V2_FLOOD_ICMP 2
#define GFW_V2_FLOOD_N	  3
#define GFW_V2_SRC_SLOTS  (1 << 16) /* per row of the per-source count sketch */

/* Thresholds in new connections per second; maximum 0: off. Above activate, new connections
 * are dropped at random, more the nearer the rate is to maximum; above maximum, all are. */
typedef struct
{
  u32 alarm, activate, maximum;
} gfw_v2_flood_rate_t;

typedef struct
{
  gfw_v2_flood_rate_t rate[GFW_V2_FLOOD_N]; /* appliance-wide, as configured */
  gfw_v2_flood_rate_t per_worker[GFW_V2_FLOOD_N];
  u32 max_per_source; /* concurrent sessions from one address; 0: no limit */
} gfw_v2_flood_t;

/* A one-second sliding-window rate. */
typedef struct
{
  f64 start;
  u32 cur, prev;
} gfw_v2_meter_t;

typedef struct
{
  gfw_v2_meter_t meter[GFW_V2_FLOOD_N];
  f64 alarm_at[GFW_V2_FLOOD_N];
  u64 red_drops[GFW_V2_FLOOD_N]; /* dropped at random between activate and maximum */
  u64 max_drops[GFW_V2_FLOOD_N]; /* dropped above maximum */
  u64 source_drops;		 /* over max_per_source */
} gfw_v2_flood_thread_t;

/* A zone pair's policy. */
typedef struct
{
  u32 acl_index; /* ~0: none, the default decides */
  u32 lc_index;	 /* the ACL plugin lookup context for acl_index, ~0 */
  u8 is_set;
  u8 default_allow;
  /* Deny logging while v2 enforces (FW-09): denies by these ACL entries, and by the default. */
  u8 log_default;
  uword *logged; /* bitmap of entry indexes in acl_index */
} gfw_v2_pair_t;

/* A session that was (or in shadow mode would have been) denied. */
typedef struct
{
  ip46_address_t src, dst;
  u16 sport, dport; /* host order, as the ACL plugin's tuple holds them */
  u8 proto, is_ip6;
  u8 src_zone, dst_zone, verdict;
  u32 acl_index, rule_index;
  f64 at; /* unix time */
} gfw_v2_denied_t;

#define foreach_gfw_v2_counter                                                                      \
  _ (judged, "sessions judged")                                                                     \
  _ (allow_rule, "allowed by a rule")                                                               \
  _ (allow_default, "allowed by the zone default")                                                  \
  _ (deny_rule, "denied by a rule")                                                                 \
  _ (deny_default, "denied by the zone default")                                                    \
  _ (to_self, "to the appliance")                                                                   \
  _ (no_dst_zone, "destination zone not resolved")                                                  \
  _ (rejudged, "sessions judged again after a policy change")                                       \
  _ (unjudged_icmp_error, "ICMP errors passed to stage 1 unjudged")                                 \
  _ (unjudged_fragment, "fragments passed to stage 1 unjudged")                                     \
  _ (unjudged_other, "other protocols and ICMP messages passed to stage 1 unjudged")                \
  _ (unjudged_overflow, "session table full: passed to stage 1 unjudged (enforce: dropped)")                           \
  _ (alg_expected, "data connections an ALG announced")                                             \
  _ (alg_allowed, "data connections allowed as expected by an ALG")                                 \
  _ (alg_refused, "ALG announcements refused (another address: bounce)")                            \
  _ (deny_state, "denied: a TCP connection's first packet was not a SYN")                           \
  _ (sp_judged, "enforce: packets without a session judged one by one (other protocols, fragments)") \
  _ (sp_denied, "enforce: of those, denied")                                                       \
  _ (imported, "sessions imported from the HA peer")                                                \
  _ (import_refreshed, "imports of sessions already here (their end moved)")                        \
  _ (import_failed, "imports refused (no zone, table full)")                                        \
  _ (import_took_over, "imports of connections this node had denied as out of state")             \
  _ (adopted, "imported sessions taken over by traffic (judged here)")

typedef struct
{
#define _(n, s) u64 n;
  foreach_gfw_v2_counter
#undef _
} gfw_v2_counters_t;

typedef struct
{
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  gfw_v2_counters_t c;
  gfw_v2_denied_t denied[GFW_V2_DENIED_RING];
  u8 log_pending;   /* deny records written this frame: flush them at its end */
  u32 denied_next; /* ring position; entries written = denied_n */
  u64 denied_n;
  u32 seed; /* random early drop */
  gfw_v2_flood_thread_t flood[GFW_V2_MAX_ZONES];
} gfw_v2_per_thread_t;

/* A zone's SFDP tenant for one IP version. */
typedef struct
{
  u32 context; /* the routing table (FIB index) of the zone's interfaces */
  u32 n_if;    /* interfaces bound */
  u8 created;
} gfw_v2_tenant_t;

typedef struct
{
  u8 mode;			/* gfw_v2_mode_t */
  u32 timeouts[3];		/* SFDP established, tcp-established, security; 0: SFDP's default */
  u64 chain[2];			/* the tenants' service bitmap, [is_ip6] */
  u64 sfdp_tcp_mask;		/* SFDP's lifecycle and TCP check: TCP sessions taken over skip them */
  gfw_v2_tenant_t tenants[GFW_V2_MAX_ZONES][2];
  u8 sfdp_ready;		/* chain[] resolved */
  u32 *tenant_idx_by_sw_if[2];	/* [is_ip6] vec by sw_if_index: SFDP tenant index, ~0 */
  u32 acl_user_id;		/* our ACL plugin user module, ~0 before the first pair */
  u8 *zone_by_sw_if;		/* vec by sw_if_index, GFW_V2_ZONE_NONE when unzoned */
  u8 *post_nat_by_sw_if;	/* vec by sw_if_index: 1 when IPv4 is judged after NAT (ADR-0139) */
  gfw_v2_pair_t pairs[GFW_V2_MAX_ZONES][GFW_V2_MAX_ZONES];
  gfw_v2_session_t *sessions;	/* vec, sfdp_num_sessions () long once enabled */
  gfw_v2_per_thread_t *per_thread;
  gfw_v2_flood_t flood[GFW_V2_MAX_ZONES];
  u8 flood_on[GFW_V2_MAX_ZONES]; /* some threshold or limit set */
  /* Sessions per (source, zone): a count-min sketch of two rows, shared by the workers. It
   * can only overcount, when both of a source's slots are shared with busy sources. */
  u32 *src_count[2];
  u8 alg_off; /* GFW_V2_ALG_* turned off */
  /* Expected data connections, shared by the workers under expect_lock. Announcements come at
   * control-connection rate; a new session looks here only while one may be live (now before
   * expect_until). */
  gfw_v2_expect_t *expect; /* vec of GFW_V2_EXPECT_SLOTS */
  clib_spinlock_t expect_lock;
  f64 expect_until;
} gfw_v2_main_t;

extern gfw_v2_main_t gfw_v2_main;

/*
 * The SFDP session id of the connection a buffer belongs to, for the plugins after gfw on the
 * feature arc (gdpi's flow records, FW-08): set when gfw v2 judged the connection on this
 * packet's way here, else 0. ports are host order, as the packet has them now (after NAT the
 * server port still matches). SFDP ids are always even (the low bit is SFDP's direction), so
 * a caller's own ids can be made odd and never collide. gdpi resolves it by name:
 * vlib_get_plugin_symbol ("gfw_plugin.so", "gfw_v2_buffer_session_id").
 */
typedef u64 (gfw_v2_buffer_session_id_fn) (vlib_buffer_t *b, u8 is_ip6, u8 proto, u16 sport, u16 dport);
gfw_v2_buffer_session_id_fn gfw_v2_buffer_session_id;

clib_error_t *gfw_v2_set (u8 mode, u32 established, u32 tcp_established, u32 security, u8 alg_off);
clib_error_t *gfw_v2_set_mode (u8 mode);
int gfw_v2_import (vlib_main_t *vm, u8 zone, u8 is_ip6, u8 proto, const ip46_address_t *src, const ip46_address_t *dst,
		   u16 sport, u16 dport);
clib_error_t *gfw_v2_interface_zone_set (u32 sw_if_index, u8 zone, u8 post_nat);
clib_error_t *gfw_v2_pair_set (u8 src_zone, u8 dst_zone, u32 acl_index, u8 default_allow, u8 is_add,
			       u8 log_default, u32 *logged);
void gfw_v2_rematch (void);
int gfw_v2_sfdp_available (void);
void gfw_v2_counters (gfw_v2_counters_t *sum);
clib_error_t *gfw_v2_flood_set (u8 zone, const gfw_v2_flood_rate_t rate[GFW_V2_FLOOD_N], u32 max_per_source);
/* A zone's flood state summed over the workers: current rates, alarms in the last 10 s. */
void gfw_v2_flood_read (u8 zone, u32 rate[GFW_V2_FLOOD_N], u8 alarm[GFW_V2_FLOOD_N], gfw_v2_flood_thread_t *sum);
format_function_t format_gfw_v2_verdict;
format_function_t format_gfw_v2_zone;

#endif /* included_gfw_v2_h */
