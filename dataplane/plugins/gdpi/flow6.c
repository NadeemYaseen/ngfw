/*
 * gdpi IPv6 (ADR-0098): the bihash instances IPv6 needs (the flow table's 40-byte key, the
 * blocked-address set's 24-byte key) and the flow lookup shared by both families' API handlers.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>

#include <gdpi/gdpi.h>

#include <vppinfra/bihash_40_8.h>
#include <vppinfra/bihash_template.c>
#include <vppinfra/bihash_24_8.h>
#include <vppinfra/bihash_template.c>

gdpi_flow_t *
gdpi_flow_find (gdpi_main_t *gm, const gdpi_addr_t *src, const gdpi_addr_t *dst, u16 sport,
		u16 dport, u8 proto, gdpi_per_thread_t **ptp)
{
  if (!gm->initialized || src->is_ip6 != dst->is_ip6)
    return 0;
  u16 owner;
  u64 index;
  if (src->is_ip6)
    {
      clib_bihash_kv_40_8_t kv;
      gdpi_make_key6 (&kv, &src->addr.ip6, &dst->addr.ip6, sport, dport, proto);
      owner = gdpi_owner_thread6 (gm, &kv);
      if (owner >= vec_len (gm->per_thread) ||
	  clib_bihash_search_40_8 (&gm->per_thread[owner].table6, &kv, &kv))
	return 0;
      index = kv.value;
    }
  else
    {
      clib_bihash_kv_16_8_t kv;
      gdpi_make_key (&kv, src->addr.ip4, dst->addr.ip4, sport, dport, proto);
      owner = gdpi_owner_thread (gm, &kv);
      if (owner >= vec_len (gm->per_thread) ||
	  clib_bihash_search_16_8 (&gm->per_thread[owner].table, &kv, &kv))
	return 0;
      index = kv.value;
    }
  gdpi_per_thread_t *pt = vec_elt_at_index (gm->per_thread, owner);
  *ptp = pt;
  return pool_elt_at_index (pt->flows, index);
}

/* Removes a flow from its family's table (the caller frees it). */
void
gdpi_flow_unlink (gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  if (f->is_ip6)
    {
      clib_bihash_kv_40_8_t kv;
      gdpi_make_key6 (&kv, &f->addr[0].ip6, &f->addr[1].ip6, f->port[0], f->port[1], f->proto);
      clib_bihash_add_del_40_8 (&pt->table6, &kv, 0 /* delete */);
    }
  else
    {
      clib_bihash_kv_16_8_t kv;
      gdpi_make_key (&kv, f->addr[0].ip4, f->addr[1].ip4, f->port[0], f->port[1], f->proto);
      clib_bihash_add_del_16_8 (&pt->table, &kv, 0 /* delete */);
    }
}

void
gdpi_tables6_init (gdpi_main_t *gm, gdpi_per_thread_t *pt, u32 buckets, uword mem)
{
  clib_bihash_init_40_8 (&pt->table6, "gdpi ip6 flows", buckets, mem);
}

void
gdpi_addr_block6_init (gdpi_main_t *gm)
{
  clib_bihash_init_24_8 (&gm->blocked_addrs6, "gdpi blocked ip6", 64, 1 << 20);
}

void
gdpi_addr_block6 (gdpi_main_t *gm, const ip6_address_t *a, int is_add)
{
  clib_bihash_kv_24_8_t kv = { .key = { a->as_u64[0], a->as_u64[1], 0 }, .value = 1 };
  int had = clib_bihash_search_24_8 (&gm->blocked_addrs6, &kv, &kv) == 0;
  if (is_add == had)
    return;
  clib_bihash_add_del_24_8 (&gm->blocked_addrs6, &kv, is_add);
  gm->n_blocked6 += is_add ? 1 : -1;
}

static int
gdpi_addr6_collect (clib_bihash_kv_24_8_t *kv, void *arg)
{
  ip6_address_t a = { .as_u64 = { kv->key[0], kv->key[1] } };
  vec_add1 (*(ip6_address_t **) arg, a);
  return BIHASH_WALK_CONTINUE;
}

/* The blocked IPv6 addresses, as a vector the caller frees (the dump). */
ip6_address_t *
gdpi_addr_block6_list (gdpi_main_t *gm)
{
  ip6_address_t *all = 0;
  if (gm->n_blocked6)
    clib_bihash_foreach_key_value_pair_24_8 (&gm->blocked_addrs6, gdpi_addr6_collect, &all);
  return all;
}
