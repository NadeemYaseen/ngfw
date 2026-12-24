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
  u64 class_index;
  int found;
} gdpi_queue_use_t;

static int
gdpi_queue_use_walk (clib_bihash_kv_8_8_t *kv, void *arg)
{
  gdpi_queue_use_t *u = arg;
  if (kv->value == u->class_index)
    {
      u->found = 1;
      return BIHASH_WALK_STOP;
    }
  return BIHASH_WALK_CONTINUE;
}

/* Main thread: whether an entry of the queue table points at the class. */
static int
gdpi_queue_uses_class (gdpi_main_t *gm, u32 index)
{
  if (!gm->queue_ready || !gm->n_queue_entries)
    return 0;
  gdpi_queue_use_t u = { .class_index = index };
  clib_bihash_foreach_key_value_pair_8_8 (&gm->queue_table, gdpi_queue_use_walk, &u);
  return u.found;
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
  u64 kind = 0, key, high = 0;
  if (f->is_ip6)
    {
      /* An IPv6 initiator by its full address (ADR-0098 §2), hashed: 32 bits in the key field and
       * 14 above the class index (< 1024, bits 40..49). The user map holds IPv4 addresses. */
      u64 h = clib_xxhash (f->addr[0].ip6.as_u64[0] ^ clib_xxhash (f->addr[0].ip6.as_u64[1]));
      kind = 2;
      key = (u32) h;
      high = ((h >> 32) & 0x3fff) << 50;
    }
  else
    {
      key = f->addr[0].ip4.as_u32;
      if (c->per == GDPI_QOS_PER_USER && gm->qos_users)
	{
	  uword *u = hash_get (gm->qos_users, f->addr[0].ip4.as_u32);
	  if (u)
	    kind = 1, key = u[0] - 1;
	}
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

static int
gdpi_queue_count_walk (clib_bihash_kv_8_8_t *kv, void *arg)
{
  ((gdpi_queue_use_t *) arg)->found++;
  return BIHASH_WALK_CONTINUE;
}

/* Main thread, under the barrier: replace the queue table. Every class must exist. */
int
gdpi_queue_table_set (gdpi_main_t *gm, ip4_address_t *prefixes, u8 *lens, u16 *classes,
		      clib_error_t **err)
{
  if (vec_len (prefixes) > GDPI_QUEUE_MAX_ENTRIES)
    {
      *err = clib_error_return (0, "%u queue entries: at most %u", vec_len (prefixes),
				GDPI_QUEUE_MAX_ENTRIES);
      return -1;
    }
  for (u32 i = 0; i < vec_len (prefixes); i++)
    if (lens[i] > 32 || classes[i] >= vec_len (gm->qos_classes) ||
	!gm->qos_classes[classes[i]].in_use)
      {
	*err = clib_error_return (0, "queue entry %u: bad length %u or no class %u", i, lens[i],
				  classes[i]);
	return -1;
      }
  if (!gm->queue_ready)
    {
      clib_bihash_init_8_8 (&gm->queue_table, "gdpi queues", 16384, 32 << 20);
      gm->queue_ready = 1;
    }
  else
    {
      clib_bihash_free_8_8 (&gm->queue_table);
      clib_bihash_init_8_8 (&gm->queue_table, "gdpi queues", 16384, 32 << 20);
    }
  u8 used[33] = { 0 };
  for (u32 i = 0; i < vec_len (prefixes); i++)
    {
      u32 a = clib_net_to_host_u32 (prefixes[i].as_u32);
      u32 mask = lens[i] ? ~0U << (32 - lens[i]) : 0;
      clib_bihash_kv_8_8_t kv = { .key = ((u64) lens[i] << 32) | (a & mask),
				  .value = classes[i] };
      clib_bihash_add_del_8_8 (&gm->queue_table, &kv, 1 /* add */);
      used[lens[i]] = 1;
    }
  vec_reset_length (gm->queue_lens);
  for (int l = 32; l >= 0; l--)
    if (used[l])
      vec_add1 (gm->queue_lens, l);
  /* Entries, not requests: a prefix given twice keeps its last class. */
  gm->n_queue_entries = 0;
  if (vec_len (prefixes))
    {
      gdpi_queue_use_t count = { .class_index = ~0ULL };
      clib_bihash_foreach_key_value_pair_8_8 (&gm->queue_table, gdpi_queue_count_walk, &count);
      gm->n_queue_entries = count.found;
    }
  gm->queue_tgen++;
  if (gm->queue_tgen == 0)
    gm->queue_tgen = 1; /* 0 means a flow never looked */
  return 0;
}

/* Worker context: the queue class of an initiator address, GDPI_QOS_NONE without one. */
u16
gdpi_queue_lookup (gdpi_main_t *gm, ip4_address_t addr)
{
  if (!gm->n_queue_entries)
    return GDPI_QOS_NONE;
  u32 a = clib_net_to_host_u32 (addr.as_u32);
  u8 *l;
  vec_foreach (l, gm->queue_lens)
    {
      u32 mask = *l ? ~0U << (32 - *l) : 0;
      clib_bihash_kv_8_8_t kv = { .key = ((u64) *l << 32) | (a & mask) };
      if (clib_bihash_search_8_8 (&gm->queue_table, &kv, &kv) == 0)
	return (u16) kv.value;
    }
  return GDPI_QOS_NONE;
}

static int
gdpi_queue_walk (clib_bihash_kv_8_8_t *kv, void *arg)
{
  vlib_main_t *vm = arg;
  ip4_address_t a = { .as_u32 = clib_host_to_net_u32 ((u32) kv->key) };
  gdpi_qos_class_t *c = vec_elt_at_index (gdpi_main.qos_classes, kv->value);
  vlib_cli_output (vm, "  %U/%u -> [%u] %v", format_ip4_address, &a, (u32) (kv->key >> 32),
		   (u32) kv->value, c->name);
  return BIHASH_WALK_CONTINUE;
}

void
gdpi_show_queues (vlib_main_t *vm, gdpi_main_t *gm)
{
  vlib_cli_output (vm, "queues (ADR-0066): %u entries", gm->n_queue_entries);
  if (gm->n_queue_entries)
    clib_bihash_foreach_key_value_pair_8_8 (&gm->queue_table, gdpi_queue_walk, vm);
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
