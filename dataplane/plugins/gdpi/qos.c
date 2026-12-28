/*
 * gdpi bandwidth limits and DSCP marking (ADR-0057, DP-08).
 *
 * A flow gets the QoS class of the policy rule it matched: on its first packet from the entry
 * of the interface ACL (a "point", like the IPS decision), and again when an app walk decides
 * it (ADR-0034), from the entry of the deciding segment. The agent gives each VPP ACL a class
 * per entry (gdpi_qos_acl_set), so both lookups end in the same table.
 *
 * A class has a rate per direction (0 unlimited) and a scope: one budget for the rule, one per
 * logged-in user, or one per initiating address. A budget is a token bucket per direction in a
 * shared pool. Workers lease tokens from it, at most about 1 ms of the rate at a time, under
 * the bucket's lock, and spend the lease locally: one flow on one worker gets the whole rate,
 * and the lock is taken once per lease, not per packet.
 *
 * Configuration (classes, ACL maps, points, the user map) changes on the main thread under the
 * worker barrier. Per-user and per-client budgets are made by workers on a flow's first policed
 * packet, under qos_lock, and freed by the expiry process (under the barrier) after
 * GDPI_QOS_IDLE seconds without traffic; flows notice through qos_gen.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>

#include <gdpi/gdpi.h>

/* The 8_8 instance (budget, queue and client tables): named, since gdpi.h includes several. */
#include <vppinfra/bihash_8_8.h>
#include <vppinfra/bihash_template.c>

static_always_inline void
gdpi_qos_lock (volatile u32 *l)
{
  while (clib_atomic_test_and_set (l))
    CLIB_PAUSE ();
}

static_always_inline void
gdpi_qos_unlock (volatile u32 *l)
{
  clib_atomic_release (l);
}

/* Main thread: the bucket pool, the budget table and the per-thread leases, once. */
static void
gdpi_qos_init (gdpi_main_t *gm)
{
  if (gm->qos_ready)
    return;
  vec_validate_aligned (gm->qos_buckets, GDPI_QOS_MAX_BUCKETS - 1, CLIB_CACHE_LINE_BYTES);
  for (i32 i = GDPI_QOS_MAX_BUCKETS - 1; i >= 0; i--)
    vec_add1 (gm->qos_free, i);
  clib_bihash_init_8_8 (&gm->qos_table, "gdpi qos budgets", 4096, 32 << 20);
  vec_validate (gm->per_thread, vlib_get_n_threads () - 1);
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    vec_validate_aligned (pt->qos_lease, 2 * GDPI_QOS_MAX_BUCKETS - 1, CLIB_CACHE_LINE_BYTES);
  for (int d = 0; d < 2; d++)
    {
      gm->qos_passed[d].name = d ? "gdpi-qos-passed-down" : "gdpi-qos-passed-up";
      gm->qos_dropped[d].name = d ? "gdpi-qos-dropped-down" : "gdpi-qos-dropped-up";
    }
  gm->qos_gen = 1;
  gm->qos_ready = 1;
}

/* Caller holds qos_lock, or the barrier. ~0 when the pool is empty. */
static u32
gdpi_qos_bucket_get (gdpi_main_t *gm, u16 class_index, u64 key, f64 now)
{
  if (vec_len (gm->qos_free) == 0)
    return ~0;
  u32 bi = vec_pop (gm->qos_free);
  gdpi_qos_bucket_t *b = vec_elt_at_index (gm->qos_buckets, bi);
  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, class_index);
  b->in_use = 1;
  b->class_index = class_index;
  b->key = key;
  c->n_budgets++;
  gm->qos_dynamic += key != ~0ULL;
  b->last_used = now;
  for (int d = 0; d < 2; d++)
    {
      b->tokens[d] = c->burst[d];
      b->last[d] = now;
    }
  return bi;
}

/* Under the barrier: return a budget to the pool, and the tokens workers leased from it. */
static void
gdpi_qos_bucket_put (gdpi_main_t *gm, u32 bi)
{
  gdpi_qos_bucket_t *b = vec_elt_at_index (gm->qos_buckets, bi);
  if (!b->in_use)
    return;
  if (b->key != ~0ULL)
    {
      clib_bihash_kv_8_8_t kv = { .key = b->key };
      clib_bihash_add_del_8_8 (&gm->qos_table, &kv, 0 /* delete */);
    }
  b->in_use = 0;
  gm->qos_classes[b->class_index].n_budgets--;
  gm->qos_dynamic -= b->key != ~0ULL;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    pt->qos_lease[2 * bi] = pt->qos_lease[2 * bi + 1] = 0;
  vec_add1 (gm->qos_free, bi);
  gm->qos_gen++;
}

static void
gdpi_qos_rates (gdpi_qos_class_t *c, u32 up_kbps, u32 down_kbps)
{
  c->kbps[0] = up_kbps;
  c->kbps[1] = down_kbps;
  for (int d = 0; d < 2; d++)
    {
      c->rate[d] = c->kbps[d] * 125.0; /* kbit/s -> bytes/s */
      /* 100 ms of the rate lets TCP reach it without a queue; at least a few full packets. */
      c->burst[d] = clib_max (c->rate[d] * 0.1, 16 * 1514.0);
      c->lease[d] = clib_min (clib_max (c->rate[d] * 0.001, 1514.0), c->burst[d] / 4);
    }
}

typedef struct
{
  gdpi_queue_entry_fn *fn;
  void *arg;
  int stop;
} gdpi_queue_walk_t;

static int
gdpi_queue_walk4 (clib_bihash_kv_8_8_t *kv, void *arg)
{
  gdpi_queue_walk_t *w = arg;
  gdpi_queue_entry_t e = { .class_index = (u16) kv->value, .rank = (u8) (kv->value >> 16) };
  if (kv->key & GDPI_QUEUE_MAC_KEY)
    {
      e.kind = GDPI_QUEUE_KIND_MAC;
      for (int i = 0; i < 6; i++)
	e.mac[i] = (u8) (kv->key >> (40 - 8 * i));
    }
  else
    {
      e.addr.ip4.as_u32 = clib_host_to_net_u32 ((u32) kv->key);
      e.len = (u8) (kv->key >> 32);
    }
  w->stop = w->fn (&e, w->arg);
  return w->stop ? BIHASH_WALK_STOP : BIHASH_WALK_CONTINUE;
}

static int
gdpi_queue_walk6 (clib_bihash_kv_24_8_t *kv, void *arg)
{
  gdpi_queue_walk_t *w = arg;
  gdpi_queue_entry_t e = { .is_ip6 = 1, .len = (u8) kv->key[2], .class_index = (u16) kv->value,
			   .rank = (u8) (kv->value >> 16) };
  e.addr.ip6.as_u64[0] = kv->key[0];
  e.addr.ip6.as_u64[1] = kv->key[1];
  w->stop = w->fn (&e, w->arg);
  return w->stop ? BIHASH_WALK_STOP : BIHASH_WALK_CONTINUE;
}

static void
gdpi_queue_walk_all (gdpi_main_t *gm, gdpi_queue_entry_fn *fn, void *arg)
{
  gdpi_queue_walk_t w = { .fn = fn, .arg = arg };
  clib_bihash_foreach_key_value_pair_8_8 (&gm->queue_table, gdpi_queue_walk4, &w);
  if (!w.stop)
    clib_bihash_foreach_key_value_pair_24_8 (&gm->queue_table6, gdpi_queue_walk6, &w);
}

/* Main thread: call fn for each entry of the queue table until it returns non-zero. */
void
gdpi_queue_foreach (gdpi_main_t *gm, gdpi_queue_entry_fn *fn, void *arg)
{
  if (gm->queue_ready && gm->n_queue_entries)
    gdpi_queue_walk_all (gm, fn, arg);
}

static int
gdpi_queue_use_fn (gdpi_queue_entry_t *e, void *arg)
{
  u32 *a = arg; /* [0] the class, [1] found */
  if (e->class_index != a[0])
    return 0;
  a[1] = 1;
  return 1;
}

/* Main thread: whether an entry of the queue table points at the class. */
static int
gdpi_queue_uses_class (gdpi_main_t *gm, u32 index)
{
  u32 a[2] = { index, 0 };
  gdpi_queue_foreach (gm, gdpi_queue_use_fn, a);
  return a[1];
}

/* Main thread, under the barrier. A class that changes keeps its index: flows that use it
 * follow the new limits at once; its budgets start full again. */
int
gdpi_qos_class_set (gdpi_main_t *gm, u32 index, int is_add, u8 per, u8 dscp, u8 priority, u8 capture, u32 up_kbps,
		    u32 down_kbps, const char *name, clib_error_t **err)
{
  if (index >= GDPI_QOS_MAX_CLASSES)
    {
      *err = clib_error_return (0, "class %u: at most %u classes", index, GDPI_QOS_MAX_CLASSES);
      return -1;
    }
  if (per > GDPI_QOS_PER_CLIENT || (dscp > 63 && dscp != GDPI_QOS_NO_DSCP) ||
      (priority > 3 && priority != GDPI_QOS_NO_PRIORITY))
    {
      *err = clib_error_return (0, "class %u: bad scope %u, DSCP %u or priority %u", index, per,
				dscp, priority);
      return -1;
    }
  if (!is_add && gdpi_queue_uses_class (gm, index))
    {
      *err = clib_error_return (0, "class %u: a queue uses it; replace the queue table first",
				index);
      return -1;
    }
  gdpi_qos_init (gm);
  gdpi_qos_class_t none = { 0 };
  vec_validate_init_empty (gm->qos_classes, index, none);
  for (int d = 0; d < 2; d++)
    {
      vlib_validate_combined_counter (&gm->qos_passed[d], index);
      vlib_validate_combined_counter (&gm->qos_dropped[d], index);
    }
  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, index);
  /* Drop the class's budgets: its shared one, and the per-user or per-client ones. */
  gdpi_qos_bucket_t *b;
  if (c->n_budgets)
    vec_foreach (b, gm->qos_buckets)
      if (b->in_use && b->class_index == index)
	gdpi_qos_bucket_put (gm, b - gm->qos_buckets);
  c->shared = ~0;
  vec_free (c->name);
  if (!is_add)
    {
      c->in_use = 0;
      for (int d = 0; d < 2; d++)
	{
	  vlib_zero_combined_counter (&gm->qos_passed[d], index);
	  vlib_zero_combined_counter (&gm->qos_dropped[d], index);
	}
      return 0;
    }
  c->in_use = 1;
  c->per = per;
  c->dscp = dscp;
  c->priority = priority;
  c->capture = capture;
  c->name = format (0, "%s", name);
  gdpi_qos_rates (c, up_kbps, down_kbps);
  if (per == GDPI_QOS_PER_RULE && (up_kbps || down_kbps))
    {
      c->shared = gdpi_qos_bucket_get (gm, index, ~0ULL, vlib_time_now (gm->vlib_main));
      if (c->shared == ~0)
	{
	  c->in_use = 0;
	  *err = clib_error_return (0, "class %u: no budget left", index);
	  return -1;
	}
    }
  return 0;
}

/* Main thread, under the barrier: the class of each entry of a VPP ACL; none removes it. */
int
gdpi_qos_acl_set (gdpi_main_t *gm, u32 acl_index, u16 *classes, clib_error_t **err)
{
  u16 *c;
  vec_foreach (c, classes)
    if (*c != GDPI_QOS_NONE &&
	(*c >= vec_len (gm->qos_classes) || !gm->qos_classes[*c].in_use))
      {
	*err = clib_error_return (0, "ACL %u: entry %u has no class %u", acl_index,
				  c - classes, *c);
	return -1;
      }
  vec_validate (gm->qos_by_acl, acl_index);
  vec_free (gm->qos_by_acl[acl_index]);
  gm->qos_by_acl[acl_index] = vec_dup (classes);
  return 0;
}

/* Main thread, under the barrier: the ACL new flows on this interface and direction are looked
 * up in (its firewall ACL), in gdpi's own lookup context. */
int
gdpi_qos_point_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
		    clib_error_t **err)
{
  return gdpi_point_set (&gm->qos_point[is_output != 0], sw_if_index, is_output, is_add,
			 acl_index, err);
}

/* Main thread, under the barrier: replaces the address -> user map (ADR-0050 logins). */
void
gdpi_qos_users_set (gdpi_main_t *gm, ip4_address_t *addrs, u32 *users)
{
  if (!gm->qos_users)
    gm->qos_users = hash_create (0, sizeof (uword));
  hash_free (gm->qos_users);
  gm->qos_users = hash_create (0, sizeof (uword));
  for (u32 i = 0; i < vec_len (addrs); i++)
    hash_set (gm->qos_users, addrs[i].as_u32, (uword) users[i] + 1);
  gm->qos_gen++;
}

/* The number of budgets a class has now. */
u32
gdpi_qos_budgets (gdpi_main_t *gm, u32 class_index)
{
  return class_index < vec_len (gm->qos_classes) ? gm->qos_classes[class_index].n_budgets : 0;
}

/* Under the barrier, from the flow expiry: every 30 s, free the per-user and per-client budgets
 * idle too long. */
void
gdpi_qos_expire (gdpi_main_t *gm, f64 now)
{
  if (!gm->qos_dynamic || now < gm->qos_next_expiry)
    return;
  gm->qos_next_expiry = now + 30.0;
  gdpi_qos_bucket_t *b;
  vec_foreach (b, gm->qos_buckets)
    if (b->in_use && b->key != ~0ULL && now - b->last_used > GDPI_QOS_IDLE)
      gdpi_qos_bucket_put (gm, b - gm->qos_buckets);
}

/* Worker context: the budget of a flow's class, made on demand for per-user and per-client
 * classes. ~0 when the pool is full (the flow is not limited, and counted). */
u32
gdpi_qos_resolve (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, f64 now)
{
  f->qos_gen = gm->qos_gen;
  return f->qos_bucket = gdpi_qos_resolve_class (gm, pt, f, f->qos_class, now);
}

/* Worker context: the budget of class_index for flow f (its rule's class or its queue). */
u32
gdpi_qos_resolve_class (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, u16 class_index,
			f64 now)
{
  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, class_index);
  if (c->per == GDPI_QOS_PER_RULE)
    return c->shared;
  u64 kind = 0, key = 0, high = 0, h = 0;
  uword *u = 0;
  if (!f->is_ip6 && c->per == GDPI_QOS_PER_USER && gm->qos_users)
    u = hash_get (gm->qos_users, f->addr[0].ip4.as_u32);
  if (u)
    kind = 1, key = u[0] - 1;
  else if (f->mac_ok && (f->is_ip6 || (f->queue_by_mac && class_index == f->queue_class)))
    {
      /* A device by its MAC (ADR-0170 §3): its IPv6 addresses, and its IPv4 one when its queue
       * named the device, share one budget. Hashed like an IPv6 address. */
      h = clib_xxhash (gdpi_mac_u64 (f->mac));
      kind = 3;
    }
  else if (f->is_ip6)
    {
      /* An IPv6 initiator off-link by its full address (ADR-0098 §2), hashed. The user map
       * holds IPv4 addresses. */
      h = clib_xxhash (f->addr[0].ip6.as_u64[0] ^ clib_xxhash (f->addr[0].ip6.as_u64[1]));
      kind = 2;
    }
  else
    key = f->addr[0].ip4.as_u32;
  if (kind >= 2)
    {
      /* 32 bits in the key field and 14 above the class index (< 1024, bits 40..49). */
      key = (u32) h;
      high = ((h >> 32) & 0x3fff) << 50;
    }
  clib_bihash_kv_8_8_t kv = { .key = high | ((u64) class_index << 40) | (kind << 32) | key };
  if (clib_bihash_search_8_8 (&gm->qos_table, &kv, &kv) == 0)
    return kv.value;
  gdpi_qos_lock (&gm->qos_lock);
  u32 bi;
  if (clib_bihash_search_8_8 (&gm->qos_table, &kv, &kv) == 0)
    bi = kv.value;
  else if ((bi = gdpi_qos_bucket_get (gm, class_index, kv.key, now)) != ~0)
    {
      kv.value = bi;
      clib_bihash_add_del_8_8 (&gm->qos_table, &kv, 1 /* add */);
    }
  gdpi_qos_unlock (&gm->qos_lock);
  if (bi == ~0)
    pt->qos_no_budget++;
  return bi;
}

static void
gdpi_queue_tables_reset (gdpi_main_t *gm)
{
  if (gm->queue_ready)
    {
      clib_bihash_free_8_8 (&gm->queue_table);
      clib_bihash_free_24_8 (&gm->queue_table6);
    }
  clib_bihash_init_8_8 (&gm->queue_table, "gdpi queues", 16384, 32 << 20);
  clib_bihash_init_24_8 (&gm->queue_table6, "gdpi queues ip6", 4096, 16 << 20);
  gm->queue_ready = 1;
}

static int
gdpi_queue_count_fn (gdpi_queue_entry_t *e, void *arg)
{
  (*(u32 *) arg)++;
  return 0;
}

static_always_inline void
gdpi_queue_mask6 (ip6_address_t *a, u8 len)
{
  for (int w = 0; w < 2; w++)
    {
      int bits = clib_max (0, clib_min (64, (int) len - 64 * w));
      u64 m = bits ? ~0ULL << (64 - bits) : 0;
      a->as_u64[w] &= clib_host_to_net_u64 (m);
    }
}

/* Main thread, under the barrier: replace the queue table. Every class must exist. */
int
gdpi_queue_table_set (gdpi_main_t *gm, gdpi_queue_entry_t *entries, clib_error_t **err)
{
  if (vec_len (entries) > GDPI_QUEUE_MAX_ENTRIES)
    {
      *err = clib_error_return (0, "%u queue entries: at most %u", vec_len (entries),
				GDPI_QUEUE_MAX_ENTRIES);
      return -1;
    }
  gdpi_queue_entry_t *e;
  vec_foreach (e, entries)
    if (e->kind > GDPI_QUEUE_KIND_MAC ||
	(e->kind == GDPI_QUEUE_KIND_PREFIX && e->len > (e->is_ip6 ? 128 : 32)) ||
	e->class_index >= vec_len (gm->qos_classes) || !gm->qos_classes[e->class_index].in_use)
      {
	*err = clib_error_return (0, "queue entry %u: bad kind %u, length %u or no class %u",
				  e - entries, e->kind, e->len, e->class_index);
	return -1;
      }
  gdpi_queue_tables_reset (gm);
  u8 used[33] = { 0 }, used6[129] = { 0 };
  vec_foreach (e, entries)
    {
      u64 value = e->class_index | ((u64) e->rank << 16);
      if (e->kind == GDPI_QUEUE_KIND_MAC)
	{
	  clib_bihash_kv_8_8_t kv = { .key = GDPI_QUEUE_MAC_KEY | gdpi_mac_u64 (e->mac),
				      .value = value };
	  clib_bihash_add_del_8_8 (&gm->queue_table, &kv, 1 /* add */);
	}
      else if (e->is_ip6)
	{
	  ip6_address_t a = e->addr.ip6;
	  gdpi_queue_mask6 (&a, e->len);
	  clib_bihash_kv_24_8_t kv = { .key = { a.as_u64[0], a.as_u64[1], e->len }, .value = value };
	  clib_bihash_add_del_24_8 (&gm->queue_table6, &kv, 1 /* add */);
	  used6[e->len] = 1;
	}
      else
	{
	  u32 a = clib_net_to_host_u32 (e->addr.ip4.as_u32);
	  u32 mask = e->len ? ~0U << (32 - e->len) : 0;
	  clib_bihash_kv_8_8_t kv = { .key = ((u64) e->len << 32) | (a & mask), .value = value };
	  clib_bihash_add_del_8_8 (&gm->queue_table, &kv, 1 /* add */);
	  used[e->len] = 1;
	}
    }
  vec_reset_length (gm->queue_lens);
  for (int l = 32; l >= 0; l--)
    if (used[l])
      vec_add1 (gm->queue_lens, l);
  vec_reset_length (gm->queue_lens6);
  for (int l = 128; l >= 0; l--)
    if (used6[l])
      vec_add1 (gm->queue_lens6, l);
  /* Entries, not requests: a key given twice keeps its last class. */
  u32 n = 0;
  gdpi_queue_walk_all (gm, gdpi_queue_count_fn, &n);
  gm->n_queue_entries = n;
  gm->queue_tgen++;
  if (gm->queue_tgen == 0)
    gm->queue_tgen = 1; /* 0 means a flow never looked */
  return 0;
}

/* Worker context: the queue of flow f's initiator (ADR-0170 §2), GDPI_QOS_NONE without one: the
 * higher rank of its MAC's entry and its address's longest prefix, the MAC's at equal rank. */
u16
gdpi_queue_lookup (gdpi_main_t *gm, gdpi_flow_t *f, u8 *by_mac)
{
  *by_mac = 0;
  if (!gm->n_queue_entries)
    return GDPI_QOS_NONE;
  u64 found = ~0ULL;
  u8 *l;
  if (f->is_ip6)
    vec_foreach (l, gm->queue_lens6)
      {
	ip6_address_t a = f->addr[0].ip6;
	gdpi_queue_mask6 (&a, *l);
	clib_bihash_kv_24_8_t kv = { .key = { a.as_u64[0], a.as_u64[1], *l } };
	if (clib_bihash_search_24_8 (&gm->queue_table6, &kv, &kv) == 0)
	  {
	    found = kv.value;
	    break;
	  }
      }
  else
    {
      u32 a = clib_net_to_host_u32 (f->addr[0].ip4.as_u32);
      vec_foreach (l, gm->queue_lens)
	{
	  u32 mask = *l ? ~0U << (32 - *l) : 0;
	  clib_bihash_kv_8_8_t kv = { .key = ((u64) *l << 32) | (a & mask) };
	  if (clib_bihash_search_8_8 (&gm->queue_table, &kv, &kv) == 0)
	    {
	      found = kv.value;
	      break;
	    }
	}
    }
  if (f->mac_ok)
    {
      clib_bihash_kv_8_8_t kv = { .key = GDPI_QUEUE_MAC_KEY | gdpi_mac_u64 (f->mac) };
      if (clib_bihash_search_8_8 (&gm->queue_table, &kv, &kv) == 0 &&
	  (found == ~0ULL || (u8) (kv.value >> 16) >= (u8) (found >> 16)))
	{
	  *by_mac = 1;
	  found = kv.value;
	}
    }
  return found == ~0ULL ? GDPI_QOS_NONE : (u16) found;
}

static int
gdpi_queue_show_fn (gdpi_queue_entry_t *e, void *arg)
{
  vlib_main_t *vm = arg;
  gdpi_qos_class_t *c = vec_elt_at_index (gdpi_main.qos_classes, e->class_index);
  if (e->kind == GDPI_QUEUE_KIND_MAC)
    vlib_cli_output (vm, "  %U -> [%u] %v (rank %u)", format_ethernet_address, e->mac,
		     e->class_index, c->name, e->rank);
  else
    vlib_cli_output (vm, "  %U/%u -> [%u] %v (rank %u)", format_ip46_address, &e->addr,
		     e->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, e->len, e->class_index, c->name,
		     e->rank);
  return 0;
}

void
gdpi_show_queues (vlib_main_t *vm, gdpi_main_t *gm)
{
  vlib_cli_output (vm, "queues (ADR-0066, ADR-0170): %u entries", gm->n_queue_entries);
  gdpi_queue_foreach (gm, gdpi_queue_show_fn, vm);
}

/* Worker context: the lease does not cover the packet. Refill the shared bucket by the time
 * passed, then lease what the packet lacks plus up to the class's lease size. Without enough
 * tokens the packet does not conform and nothing is taken. */
int
gdpi_qos_refill (gdpi_main_t *gm, gdpi_per_thread_t *pt, u32 bi, u8 dir, u32 len, f64 now)
{
  gdpi_qos_bucket_t *b = vec_elt_at_index (gm->qos_buckets, bi);
  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, b->class_index);
  f64 *lease = &pt->qos_lease[2 * bi + dir];
  f64 need = len - *lease;
  int ok = 0;
  gdpi_qos_lock (&b->lock);
  f64 dt = now - b->last[dir];
  if (dt > 0)
    {
      b->tokens[dir] = clib_min (c->burst[dir], b->tokens[dir] + dt * c->rate[dir]);
      b->last[dir] = now;
    }
  b->last_used = now;
  if (b->tokens[dir] >= need)
    {
      f64 got = clib_min (b->tokens[dir], clib_max (need, c->lease[dir]));
      b->tokens[dir] -= got;
      *lease += got - len;
      ok = 1;
    }
  gdpi_qos_unlock (&b->lock);
  return ok;
}

static u8 *
format_gdpi_kbps (u8 *s, va_list *args)
{
  u32 kbps = va_arg (*args, u32);
  return kbps ? format (s, "%u kbit/s", kbps) : format (s, "unlimited");
}

void
gdpi_show_qos (vlib_main_t *vm, gdpi_main_t *gm)
{
  static const char *per[] = { "rule", "user", "client" };
  gdpi_qos_class_t *c;
  vlib_cli_output (vm, "QoS classes:");
  vec_foreach (c, gm->qos_classes)
    {
      if (!c->in_use)
	continue;
      u32 i = c - gm->qos_classes;
      vlib_counter_t p[2], d[2];
      for (int k = 0; k < 2; k++)
	{
	  vlib_get_combined_counter (&gm->qos_passed[k], i, &p[k]);
	  vlib_get_combined_counter (&gm->qos_dropped[k], i, &d[k]);
	}
      vlib_cli_output (vm, "  [%u] %v: up %U, down %U, per %s, dscp %d, priority %d, %u budgets", i, c->name,
		       format_gdpi_kbps, c->kbps[0], format_gdpi_kbps, c->kbps[1], per[c->per],
		       c->dscp == GDPI_QOS_NO_DSCP ? -1 : c->dscp,
		       c->priority == GDPI_QOS_NO_PRIORITY ? -1 : c->priority, gdpi_qos_budgets (gm, i));
      vlib_cli_output (vm, "      up: passed %llu packets %llu bytes, dropped %llu packets",
		       p[0].packets, p[0].bytes, d[0].packets);
      vlib_cli_output (vm, "      down: passed %llu packets %llu bytes, dropped %llu packets",
		       p[1].packets, p[1].bytes, d[1].packets);
    }
  for (u32 a = 0; a < vec_len (gm->qos_by_acl); a++)
    if (vec_len (gm->qos_by_acl[a]))
      vlib_cli_output (vm, "  acl %u: %u entries", a, vec_len (gm->qos_by_acl[a]));
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gm->qos_point[dir]); i++)
      if (gm->qos_point[dir][i].acl_index != ~0)
	vlib_cli_output (vm, "  %U %s: acl %u", format_vnet_sw_if_index_name, gm->vnet_main, i,
			 dir ? "output" : "input", gm->qos_point[dir][i].acl_index);
  u64 nb = 0;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    nb += pt->qos_no_budget;
  vlib_cli_output (vm, "  users %u, flows without a budget (pool full) %llu",
		   gm->qos_users ? hash_elts (gm->qos_users) : 0, nb);
}
