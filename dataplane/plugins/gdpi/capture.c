/*
 * gdpi capture (ADR-0060): packets of the flows whose rule has a capture profile go to a
 * shared-memory ring per thread that gencore-agent capd drains into pcapng files. Profiles with
 * on_alert hold their flows' packets in a per-thread window instead; an alert for a flow
 * (gdpi_capture_flow) writes out what the window still holds of it and captures the next
 * GDPI_CAP_POST_PACKETS packets.
 *
 * The rings and the window are made and freed on the main thread under the barrier; a worker
 * writes only to its own ring and window.
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <grp.h>
#include <sys/stat.h>

#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip4_packet.h>
#include <vppinfra/time.h>

#include <gdpi/gdpi.h>

static_always_inline gdpi_cap_ring_hdr_t *
gdpi_cap_ring (gdpi_main_t *gm, u32 thread)
{
  return (gdpi_cap_ring_hdr_t *) (gm->cap_shm + GDPI_CAP_HDR_SIZE +
				  (uword) thread * gm->cap_hdr->ring_stride);
}

/* Copies n bytes from offset of a buffer chain. */
static void
gdpi_cap_copy (vlib_main_t *vm, vlib_buffer_t *b, u32 offset, u8 *dst, u32 n)
{
  while (n && b)
    {
      if (offset >= b->current_length)
	{
	  offset -= b->current_length;
	}
      else
	{
	  u32 k = clib_min (n, b->current_length - offset);
	  clib_memcpy_fast (dst, vlib_buffer_get_current (b) + offset, k);
	  dst += k;
	  n -= k;
	  offset = 0;
	}
      b = (b->flags & VLIB_BUFFER_NEXT_PRESENT) ? vlib_get_buffer (vm, b->next_buffer) : 0;
    }
}

/* Writes a record to a thread's ring: the packet from data, or from the buffer b at offset l3.
 * Returns 0 when the ring was full (the record is counted as dropped). */
static int
gdpi_cap_ring_write (vlib_main_t *vm, gdpi_main_t *gm, u32 thread, gdpi_cap_rec_t *h,
		     const u8 *data, vlib_buffer_t *b, u32 l3)
{
  gdpi_cap_ring_hdr_t *rh = gdpi_cap_ring (gm, thread);
  u8 *ring = (u8 *) rh + GDPI_CAP_HDR_SIZE;
  u64 size = gm->cap_hdr->ring_size;
  u32 need = round_pow2 (sizeof (*h) + h->caplen, 8);
  u64 head = rh->head;
  u64 tail = __atomic_load_n (&rh->tail, __ATOMIC_ACQUIRE);
  u64 free = size - (head - tail);
  u64 pos = head % size;
  u64 room = size - pos;
  if (need > room)
    {
      if (need + room > free)
	goto full;
      *(u32 *) (ring + pos) = GDPI_CAP_REC_PAD | (u32) room;
      head += room;
      free -= room;
      pos = 0;
    }
  else if (need > free)
    goto full;
  h->rec_len = need;
  clib_memcpy_fast (ring + pos, h, sizeof (*h));
  if (data)
    clib_memcpy_fast (ring + pos + sizeof (*h), data, h->caplen);
  else
    gdpi_cap_copy (vm, b, l3, ring + pos + sizeof (*h), h->caplen);
  __atomic_store_n (&rh->head, head + need, __ATOMIC_RELEASE);
  rh->records++;
  return 1;
full:
  rh->dropped++;
  return 0;
}

/* The window: a private ring that overwrites its oldest records. A record's reserved field
 * holds the flow index there. */
static void
gdpi_cap_window_write (vlib_main_t *vm, gdpi_per_thread_t *pt, u64 size, gdpi_cap_rec_t *h,
		       vlib_buffer_t *b, u32 l3)
{
  u32 need = round_pow2 (sizeof (*h) + h->caplen, 8);
  if (need > size / 4)
    return;
  u64 pos = pt->cap_wh % size;
  u64 room = size - pos;
  u64 want = need + (need > room ? room : 0);
  while (size - (pt->cap_wh - pt->cap_wt) < want)
    {
      u32 len = *(u32 *) (pt->cap_window + pt->cap_wt % size);
      pt->cap_wt += (len & GDPI_CAP_REC_PAD) ? size - pt->cap_wt % size : len;
    }
  if (need > room)
    {
      *(u32 *) (pt->cap_window + pos) = GDPI_CAP_REC_PAD | (u32) room;
      pt->cap_wh += room;
      pos = 0;
    }
  h->rec_len = need;
  clib_memcpy_fast (pt->cap_window + pos, h, sizeof (*h));
  gdpi_cap_copy (vm, b, l3, pt->cap_window + pos + sizeof (*h), h->caplen);
  pt->cap_wh += need;
}

void
gdpi_capture_packet (vlib_main_t *vm, gdpi_main_t *gm, gdpi_per_thread_t *pt, gdpi_flow_t *f,
		     u32 flow_index, vlib_buffer_t *b, u32 l3, u16 len, u8 is_output, u8 dir)
{
  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, f->qos_class);
  if (!c->in_use || c->capture >= vec_len (gm->cap_profiles))
    return;
  gdpi_cap_profile_t *p = vec_elt_at_index (gm->cap_profiles, c->capture);
  if (!p->in_use)
    return;
  gdpi_cap_rec_t h = {
    .caplen = clib_min ((u32) p->snaplen, (u32) len),
    .origlen = len,
    .sw_if_index = vnet_buffer (b)->sw_if_index[is_output ? VLIB_TX : VLIB_RX],
    .ts_ns = unix_time_now_nsec (),
    .session_id = f->session_id,
    .output = is_output,
    .profile = c->capture,
    .dir = dir,
  };
  u32 avail = vlib_buffer_length_in_chain (vm, b) - l3;
  h.caplen = clib_min (h.caplen, avail);
  if (!p->on_alert)
    {
      h.trigger = GDPI_CAP_TRIGGER_POLICY;
      gdpi_cap_ring_write (vm, gm, vm->thread_index, &h, 0, b, l3);
    }
  else if (f->cap_post)
    {
      h.trigger = GDPI_CAP_TRIGGER_ALERT;
      gdpi_cap_ring_write (vm, gm, vm->thread_index, &h, 0, b, l3);
      f->cap_post--;
    }
  else
    {
      h.trigger = GDPI_CAP_TRIGGER_WINDOW;
      h.reserved = flow_index;
      gdpi_cap_window_write (vm, pt, gm->cap_window_size, &h, b, l3);
    }
}

static void
gdpi_cap_free (gdpi_main_t *gm)
{
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      clib_mem_free (pt->cap_window);
      pt->cap_window = 0;
      pt->cap_wh = pt->cap_wt = 0;
    }
  if (gm->cap_shm)
    {
      munmap (gm->cap_shm, gm->cap_shm_size);
      unlink (GDPI_CAP_SHM_PATH);
    }
  gm->cap_shm = 0;
  gm->cap_hdr = 0;
  gm->cap_enabled = 0;
}

/* Makes (or with enable 0 frees) the rings and windows. Changing a size remakes them: capd
 * sees a new generation and re-attaches. */
clib_error_t *
gdpi_capture_enable (gdpi_main_t *gm, int enable, u32 ring_mb, u32 window_mb)
{
  ring_mb = ring_mb ? ring_mb : GDPI_CAP_DEFAULT_RING_MB;
  window_mb = window_mb ? window_mb : GDPI_CAP_DEFAULT_WINDOW_MB;
  if (ring_mb > 1024 || window_mb > 1024)
    return clib_error_return (0, "capture ring %u MB, window %u MB: at most 1024 each", ring_mb,
			      window_mb);
  if (enable && gm->cap_enabled && gm->cap_ring_mb == ring_mb && gm->cap_window_mb == window_mb)
    return 0;
  gdpi_cap_free (gm);
  if (!enable)
    return 0;
  if (!gm->initialized)
    return clib_error_return (0, "gdpi is not enabled on any interface yet");

  u32 n = vec_len (gm->per_thread);
  u64 size = (u64) ring_mb << 20;
  u64 stride = GDPI_CAP_HDR_SIZE + size;
  uword total = GDPI_CAP_HDR_SIZE + n * stride;
  int fd = open (GDPI_CAP_SHM_PATH, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0)
    return clib_error_return_unix (0, "open %s", GDPI_CAP_SHM_PATH);
  /* The capture writer runs as the agent's user, in group vpp (OS-06 B4, ADR-0165): the rings
     get VPP's own group and mode, as its API segment has (root:vpp 0660). Without the group
     they stay root's alone. */
  struct group *grp = getgrnam ("vpp");
  if (grp && fchown (fd, (uid_t) -1, grp->gr_gid) == 0)
    (void) fchmod (fd, 0660);
  if (ftruncate (fd, total) < 0)
    {
      close (fd);
      unlink (GDPI_CAP_SHM_PATH);
      return clib_error_return_unix (0, "ftruncate %s", GDPI_CAP_SHM_PATH);
    }
  void *m = mmap (0, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close (fd);
  if (m == MAP_FAILED)
    {
      unlink (GDPI_CAP_SHM_PATH);
      return clib_error_return_unix (0, "mmap %s", GDPI_CAP_SHM_PATH);
    }
  gm->cap_shm = m;
  gm->cap_shm_size = total;
  gm->cap_hdr = m;
  gm->cap_hdr->version = GDPI_CAP_VERSION;
  gm->cap_hdr->n_rings = n;
  gm->cap_hdr->ring_size = size;
  gm->cap_hdr->ring_stride = stride;
  gm->cap_hdr->generation = unix_time_now_nsec ();
  /* The magic last: a reader that sees it sees the rest. */
  __atomic_store_n (&gm->cap_hdr->magic, GDPI_CAP_MAGIC, __ATOMIC_RELEASE);

  gm->cap_window_size = (u64) window_mb << 20;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      pt->cap_window = clib_mem_alloc_aligned (gm->cap_window_size, CLIB_CACHE_LINE_BYTES);
      /* Counters start with the rings, as theirs do. */
      pt->cap_window_written = pt->cap_alerts = 0;
    }
  gm->cap_ring_mb = ring_mb;
  gm->cap_window_mb = window_mb;
  gm->cap_enabled = 1;
  return 0;
}

clib_error_t *
gdpi_capture_profile_set (gdpi_main_t *gm, u32 index, int is_add, u16 snaplen, u8 on_alert)
{
  if (index >= GDPI_CAP_MAX_PROFILES)
    return clib_error_return (0, "capture profile %u: at most %u", index, GDPI_CAP_MAX_PROFILES);
  if (is_add && (snaplen < 64 || snaplen > 65535))
    return clib_error_return (0, "capture profile %u: snaplen %u", index, snaplen);
  gdpi_cap_profile_t none = { 0 };
  vec_validate_init_empty (gm->cap_profiles, index, none);
  gdpi_cap_profile_t *p = vec_elt_at_index (gm->cap_profiles, index);
  p->in_use = is_add;
  p->snaplen = snaplen;
  p->on_alert = on_alert;
  return 0;
}

/* An alert named this flow: write out what the window holds of it and capture what follows,
 * when its profile captures on alerts. Main thread, under the barrier. */
void
gdpi_capture_flow (gdpi_main_t *gm, const gdpi_addr_t *src, const gdpi_addr_t *dst, u16 sport,
		   u16 dport, u8 proto, u8 *found, u8 *captured, u32 *window_packets,
		   u64 *session_id)
{
  vlib_main_t *vm = gm->vlib_main;
  *found = *captured = 0;
  *window_packets = 0;
  *session_id = 0;
  gdpi_per_thread_t *pt;
  gdpi_flow_t *f = gdpi_flow_find (gm, src, dst, sport, dport, proto, &pt);
  if (!f)
    return;
  u32 flow_index = f - pt->flows;
  u16 owner = pt - gm->per_thread;
  *found = 1;
  *session_id = f->session_id;
  if (!gm->cap_enabled || f->qos_class == GDPI_QOS_NONE)
    return;
  gdpi_qos_class_t *c = vec_elt_at_index (gm->qos_classes, f->qos_class);
  if (!c->in_use || c->capture >= vec_len (gm->cap_profiles) ||
      !gm->cap_profiles[c->capture].in_use)
    return;
  *captured = 1;
  if (!gm->cap_profiles[c->capture].on_alert || f->cap_post)
    return; /* captured all along, or since an earlier alert */

  u64 size = gm->cap_window_size;
  for (u64 p = pt->cap_wt; p < pt->cap_wh;)
    {
      gdpi_cap_rec_t *h = (gdpi_cap_rec_t *) (pt->cap_window + p % size);
      if (h->rec_len & GDPI_CAP_REC_PAD)
	{
	  p += size - p % size;
	  continue;
	}
      if (h->reserved == flow_index && h->session_id == f->session_id)
	{
	  gdpi_cap_rec_t out = *h;
	  out.reserved = 0;
	  if (gdpi_cap_ring_write (vm, gm, owner, &out, (u8 *) (h + 1), 0, 0))
	    (*window_packets)++;
	}
      p += h->rec_len;
    }
  pt->cap_window_written += *window_packets;
  f->cap_post = GDPI_CAP_POST_PACKETS;
  pt->cap_alerts++;
}

void
gdpi_capture_counters (gdpi_main_t *gm, u64 *records, u64 *dropped, u64 *window_written,
		       u64 *alerts)
{
  *records = *dropped = *window_written = *alerts = 0;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      *window_written += pt->cap_window_written;
      *alerts += pt->cap_alerts;
    }
  if (!gm->cap_enabled)
    return;
  for (u32 t = 0; t < gm->cap_hdr->n_rings; t++)
    {
      gdpi_cap_ring_hdr_t *rh = gdpi_cap_ring (gm, t);
      *records += rh->records;
      *dropped += rh->dropped;
    }
}

void
gdpi_show_capture (vlib_main_t *vm, gdpi_main_t *gm)
{
  u64 records, dropped, window, alerts;
  gdpi_capture_counters (gm, &records, &dropped, &window, &alerts);
  vlib_cli_output (vm, "capture (ADR-0060): %s, ring %u MB and window %u MB per thread",
		   gm->cap_enabled ? GDPI_CAP_SHM_PATH : "off", gm->cap_ring_mb, gm->cap_window_mb);
  vlib_cli_output (vm, "  records %lu, dropped (ring full) %lu, alerts %lu, from the window %lu",
		   records, dropped, alerts, window);
  for (u32 i = 0; i < vec_len (gm->cap_profiles); i++)
    if (gm->cap_profiles[i].in_use)
      vlib_cli_output (vm, "  profile %u: snaplen %u%s", i, gm->cap_profiles[i].snaplen,
		       gm->cap_profiles[i].on_alert ? ", on alerts" : "");
}
