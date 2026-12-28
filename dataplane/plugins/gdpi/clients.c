/*
 * gdpi live per-client counters (ADR-0064 §2).
 *
 * Each thread counts bytes and packets per flow initiator in a fixed table (gdpi_client_t); once a
 * second the gdpi-clients process on the main thread reads every thread's table without the
 * barrier and computes each client's rates, which the binary API (gdpi_client_dump) and
 * "show gdpi clients" return. Slots without flows, idle for GDPI_CLIENT_IDLE, are freed by the
 * expiry process under the barrier.
 *
 * startup.conf:  gdpi { clients-per-thread 16384 }
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ethernet/ethernet.h>

#include <gdpi/gdpi.h>

void
gdpi_clients_init (gdpi_main_t *gm)
{
  u32 n = gm->clients_per_thread;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      /* Allocated once: the main thread reads the table while workers count. */
      vec_validate_aligned (pt->clients, n - 1, CLIB_CACHE_LINE_BYTES);
      vec_validate (pt->client_seen, n - 1);
      vec_validate (pt->client_free, n - 1);
      for (u32 i = 0; i < n; i++)
	pt->client_free[i] = n - 1 - i; /* slot 0 handed out first */
      clib_bihash_init_8_8 (&pt->client_table, "gdpi clients", clib_max (256, n / 2),
			    (uword) n * 64);
    }
}

/* The client a flow counts for (ADR-0170 §4): an IPv4 initiator by its address; an IPv6 one by
 * its MAC when it is on-link (all its addresses, temporary ones too, are one client), else by its
 * address, hashed. */
static_always_inline u64
gdpi_client_key (gdpi_flow_t *f)
{
  if (!f->is_ip6)
    return f->addr[0].ip4.as_u32;
  if (f->mac_ok)
    return GDPI_CLIENT_KEY_MAC | gdpi_mac_u64 (f->mac);
  u64 h = clib_xxhash (f->addr[0].ip6.as_u64[0] ^ clib_xxhash (f->addr[0].ip6.as_u64[1]));
  return GDPI_CLIENT_KEY_IP6 | (h & (GDPI_CLIENT_KEY_IP6 - 1));
}

/* Attach flow f to its initiator's slot on this thread, making one if needed. Returns the slot,
 * or GDPI_CLIENT_FULL when none is free (retried once a slot is freed). Worker context. */
u32
gdpi_client_assign (gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f, f64 now)
{
  u64 key = gdpi_client_key (f);
  clib_bihash_kv_8_8_t kv = { .key = key };
  u32 ci;
  if (clib_bihash_search_8_8 (&pt->client_table, &kv, &kv) == 0)
    ci = kv.value;
  else
    {
      if (vec_len (pt->client_free) == 0)
	{
	  pt->clients_full++;
	  f->client = GDPI_CLIENT_FULL;
	  f->client_gen = gm->clients_freed;
	  return GDPI_CLIENT_FULL;
	}
      ci = vec_pop (pt->client_free);
      gdpi_client_t *c = pt->clients + ci;
      c->gen++; /* odd: being assigned */
      CLIB_MEMORY_STORE_BARRIER ();
      c->key = key;
      c->addr = f->addr[0];
      c->is_ip6 = f->is_ip6;
      c->mac_ok = f->mac_ok;
      clib_memcpy_fast (c->mac, f->mac, sizeof (c->mac));
      c->flows = 0;
      c->bytes[0] = c->bytes[1] = c->packets[0] = c->packets[1] = 0;
      c->in_use = 1;
      CLIB_MEMORY_STORE_BARRIER ();
      c->gen++;
      kv.key = key;
      kv.value = ci;
      clib_bihash_add_del_8_8 (&pt->client_table, &kv, 1 /* add */);
    }
  gdpi_client_t *c = pt->clients + ci;
  c->flows++;
  c->last_active = now;
  f->client = ci;
  f->client_gen = c->gen;
  return ci;
}

/* The flow ends: its slot may become idle. Under the barrier (expiry). */
void
gdpi_client_flow_free (gdpi_per_thread_t *pt, gdpi_flow_t *f)
{
  if (f->client >= GDPI_CLIENT_FULL || f->client >= vec_len (pt->clients))
    return;
  gdpi_client_t *c = pt->clients + f->client;
  if (c->gen == f->client_gen && c->in_use && c->flows > 0)
    c->flows--;
}

/* Free the slots without flows idle for GDPI_CLIENT_IDLE. Under the barrier (expiry). */
void
gdpi_clients_expire (gdpi_main_t *gm, f64 now)
{
  u32 freed = 0;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      u32 n = vec_len (pt->clients);
      for (u32 i = 0; i < n; i++)
	{
	  gdpi_client_t *c = pt->clients + i;
	  if (!c->in_use || c->flows || now - c->last_active < GDPI_CLIENT_IDLE)
	    continue;
	  clib_bihash_kv_8_8_t kv = { .key = c->key };
	  clib_bihash_add_del_8_8 (&pt->client_table, &kv, 0 /* delete */);
	  c->in_use = 0;
	  c->gen += 2; /* stays even; cached generations no longer match */
	  vec_add1 (pt->client_free, i);
	  freed++;
	}
    }
  if (freed)
    gm->clients_freed++;
}

static int
gdpi_client_rate_cmp (void *a, void *b)
{
  gdpi_client_rate_t *x = a, *y = b;
  f64 tx = x->bps[0] + x->bps[1], ty = y->bps[0] + y->bps[1];
  if (tx != ty)
    return tx < ty ? 1 : -1;
  if (x->is_ip6 != y->is_ip6)
    return x->is_ip6 ? 1 : -1;
  return x->key < y->key ? -1 : x->key > y->key ? 1 : 0;
}

/* Sum every thread's slots per address over the interval since the last pass. */
static void
gdpi_clients_tick (gdpi_main_t *gm, f64 now)
{
  f64 dt = now - gm->client_rates_at;
  gm->client_rates_at = now;
  gdpi_client_rate_t *rates = 0, *r;
  uword *by_key = hash_create (0, sizeof (uword));
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      u32 n = vec_len (pt->clients);
      for (u32 i = 0; i < n; i++)
	{
	  gdpi_client_t *c = pt->clients + i;
	  gdpi_client_seen_t *seen = pt->client_seen + i;
	  u32 g1 = c->gen;
	  if (!c->in_use || (g1 & 1))
	    continue;
	  CLIB_MEMORY_BARRIER ();
	  u64 key = c->key;
	  ip46_address_t addr = c->addr;
	  u8 is_ip6 = c->is_ip6, mac_ok = c->mac_ok, mac[6];
	  clib_memcpy_fast (mac, c->mac, sizeof (mac));
	  u32 flows = c->flows;
	  u64 b0 = c->bytes[0], b1 = c->bytes[1], p0 = c->packets[0], p1 = c->packets[1];
	  CLIB_MEMORY_BARRIER ();
	  if (c->gen != g1 || !c->in_use)
	    continue;
	  /* A slot (re)assigned since the last pass counted from zero. */
	  u64 d[4] = { b0, b1, p0, p1 };
	  if (seen->gen == g1)
	    {
	      d[0] = b0 - seen->bytes[0];
	      d[1] = b1 - seen->bytes[1];
	      d[2] = p0 - seen->packets[0];
	      d[3] = p1 - seen->packets[1];
	    }
	  seen->gen = g1;
	  seen->bytes[0] = b0;
	  seen->bytes[1] = b1;
	  seen->packets[0] = p0;
	  seen->packets[1] = p1;

	  /* One client over every thread: an IPv6 one's slots on two threads may hold different
	   * addresses of the device; the first thread's is shown. */
	  uword *p = hash_get (by_key, key);
	  if (p)
	    r = vec_elt_at_index (rates, p[0]);
	  else
	    {
	      vec_add2 (rates, r, 1);
	      r->key = key;
	      r->addr = addr;
	      r->is_ip6 = is_ip6;
	      r->mac_ok = mac_ok;
	      clib_memcpy_fast (r->mac, mac, sizeof (mac));
	      hash_set (by_key, key, r - rates);
	    }
	  if (!r->mac_ok && mac_ok)
	    {
	      r->mac_ok = 1;
	      clib_memcpy_fast (r->mac, mac, sizeof (mac));
	    }
	  r->flows += flows;
	  if (dt > 0)
	    {
	      r->bps[0] += d[0] * 8 / dt;
	      r->bps[1] += d[1] * 8 / dt;
	      r->pps[0] += d[2] / dt;
	      r->pps[1] += d[3] / dt;
	    }
	}
    }
  hash_free (by_key);
  vec_sort_with_function (rates, gdpi_client_rate_cmp);
  vec_free (gm->client_rates);
  gm->client_rates = rates;
}

static uword
gdpi_clients_process (vlib_main_t *vm, vlib_node_runtime_t *rt, vlib_frame_t *f)
{
  gdpi_main_t *gm = &gdpi_main;
  while (1)
    {
      vlib_process_wait_for_event_or_clock (vm, 1.0);
      vlib_process_get_events (vm, 0);
      if (gm->initialized)
	gdpi_clients_tick (gm, vlib_time_now (vm));
    }
  return 0;
}

VLIB_REGISTER_NODE (gdpi_clients_node) = {
  .function = gdpi_clients_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "gdpi-clients",
};

void
gdpi_show_clients (vlib_main_t *vm, gdpi_main_t *gm, u32 max)
{
  u64 full = 0, in_use = 0;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      full += pt->clients_full;
      in_use += vec_len (pt->clients) - vec_len (pt->client_free);
    }
  vlib_cli_output (vm,
		   "  clients (ADR-0064): %u live, %llu slots in use of %u per thread, "
		   "%llu flows not counted (table full)",
		   vec_len (gm->client_rates), in_use, gm->clients_per_thread, full);
  vlib_cli_output (vm, "  %-39s %-17s %6s %14s %14s %10s %10s", "client", "mac", "flows",
		   "up bit/s", "down bit/s", "up pkt/s", "down pkt/s");
  gdpi_client_rate_t *r;
  u32 shown = 0;
  vec_foreach (r, gm->client_rates)
    {
      if (shown++ >= max)
	break;
      u8 *mac = r->mac_ok ? format (0, "%U", format_ethernet_address, r->mac) : format (0, "-");
      vlib_cli_output (vm, "  %-39U %-17v %6u %14.0f %14.0f %10.0f %10.0f", format_ip46_address,
		       &r->addr, r->is_ip6 ? IP46_TYPE_IP6 : IP46_TYPE_IP4, mac, r->flows, r->bps[0],
		       r->bps[1], r->pps[0], r->pps[1]);
      vec_free (mac);
    }
}
