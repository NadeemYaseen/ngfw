/*
 * gdpi application control (ADR-0034, DPI-04 stage 1).
 *
 * The VPP ACL plugin decides each flow on its first packet, with rules that name applications
 * made "pending" (allow) or left out (deny). Once a flow is classified, gdpi re-runs the policy
 * of the interface and direction where it first saw the flow, now that the application is
 * known: the renderer split that policy into segments (one ACL each), plain entries and app
 * rules. The first matching plain segment decides; an app segment decides only when the flow's
 * application or category is in the rule's set. That is first-match over the policy without the
 * app rules that do not match. Matching uses the ACL plugin's exported lookup contexts, one per
 * segment, so an app rule that does not apply can be skipped.
 *
 * Configuration changes run on the main thread under the barrier (binary API, CLI).
 *
 * Copyright (c) 2026 Gencore. All rights reserved.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <acl/exports.h>

#include <gdpi/gdpi.h>

static acl_plugin_methods_t gdpi_acl;
static u32 gdpi_acl_user_id = ~0;

static clib_error_t *
gdpi_acl_init (void)
{
  if (gdpi_acl_user_id != ~0)
    return 0;
  clib_error_t *err = acl_plugin_exports_init (&gdpi_acl);
  if (err)
    return err; /* acl_plugin.so not loaded */
  gdpi_acl_user_id = gdpi_acl.register_user_module ("gdpi", "sw_if_index", "segment");
  return 0;
}

static void
gdpi_app_rule_free (gdpi_app_rule_t *r)
{
  vec_free (r->rule_id);
  vec_free (r->apps);
  vec_free (r->protos);
  vec_free (r->pairs);
  vec_free (r->cats);
  u8 **w;
  vec_foreach (w, r->webs)
    vec_free (*w);
  vec_free (r->webs);
  clib_memset (r, 0, sizeof (*r));
}

/* nDPI names are resolved once, here: "YouTube" (master or app), "TLS.YouTube" (both),
 * "cat:Streaming" (category). "web:gambling" names a URL category (ADR-0089), resolved against
 * the loaded database now and whenever another is loaded. */
static clib_error_t *
gdpi_resolve (struct ndpi_detection_module_struct *nd, gdpi_app_rule_t *r, const char *apps)
{
  u8 *list = format (0, "%s%c", apps, 0);
  char *save = 0;
  clib_error_t *err = 0;
  for (char *tok = strtok_r ((char *) list, ",", &save); tok; tok = strtok_r (0, ",", &save))
    {
      while (*tok == ' ')
	tok++;
      char *end = tok + strlen (tok);
      while (end > tok && end[-1] == ' ')
	*--end = 0;
      if (!*tok)
	continue;
      if (strncmp (tok, "web:", 4) == 0)
	{
	  u32 n = strlen (tok + 4);
	  if (n == 0 || n >= GDPI_URL_NAME_LEN)
	    {
	      err = clib_error_return (0, "invalid URL category '%s'", tok + 4);
	      break;
	    }
	  u8 *w = 0;
	  vec_add (w, tok + 4, n);
	  vec_add1 (r->webs, w);
	  continue;
	}
      if (strncmp (tok, "cat:", 4) == 0)
	{
	  int id = ndpi_get_category_id (nd, tok + 4);
	  if (id < 0)
	    {
	      err = clib_error_return (0, "unknown nDPI category '%s'", tok + 4);
	      break;
	    }
	  vec_add1 (r->cats, (u16) id);
	  continue;
	}
      char *dot = strchr (tok, '.');
      if (dot)
	{
	  *dot = 0;
	  u16 m = ndpi_get_proto_by_name (nd, tok), a = ndpi_get_proto_by_name (nd, dot + 1);
	  if (m == NDPI_PROTOCOL_UNKNOWN || a == NDPI_PROTOCOL_UNKNOWN)
	    {
	      err = clib_error_return (0, "unknown nDPI application '%s.%s'", tok, dot + 1);
	      break;
	    }
	  vec_add1 (r->pairs, m);
	  vec_add1 (r->pairs, a);
	  continue;
	}
      u16 id = ndpi_get_proto_by_name (nd, tok);
      if (id == NDPI_PROTOCOL_UNKNOWN && strcasecmp (tok, "Unknown") != 0)
	{
	  err = clib_error_return (0, "unknown nDPI application '%s'", tok);
	  break;
	}
      vec_add1 (r->protos, id);
    }
  vec_free (list);
  return err;
}

int
gdpi_app_rule_set (gdpi_main_t *gm, u32 index, int is_add, int deny, const char *rule_id,
		   const char *apps, clib_error_t **err)
{
  if (index >= GDPI_MAX_APP_RULES)
    {
      *err = clib_error_return (0, "rule index %u out of range", index);
      return -1;
    }
  if (!is_add)
    {
      if (index < vec_len (gm->app_rules))
	gdpi_app_rule_free (vec_elt_at_index (gm->app_rules, index));
      return 0;
    }
  if ((*err = gdpi_init_tables (gm)))
    return -1;
  gdpi_app_rule_t r = { .in_use = 1, .deny = deny != 0 };
  if ((*err = gdpi_resolve (gm->per_thread[0].ndpi, &r, apps)))
    {
      gdpi_app_rule_free (&r);
      return -1;
    }
  if (!vec_len (r.protos) && !vec_len (r.pairs) && !vec_len (r.cats) && !vec_len (r.webs))
    {
      gdpi_app_rule_free (&r);
      *err = clib_error_return (0, "rule %u names no application or category", index);
      return -1;
    }
  r.rule_id = format (0, "%s", rule_id);
  r.apps = format (0, "%s", apps);
  gdpi_url_rule_resolve (gm, &r);
  vec_validate (gm->app_rules, index);
  gdpi_app_rule_t *old = vec_elt_at_index (gm->app_rules, index);
  u64 blocked = old->in_use ? old->blocked : 0; /* a replaced rule keeps its counter */
  gdpi_app_rule_free (old);
  *old = r;
  old->blocked = blocked;
  return 0;
}

static void
gdpi_segs_free (gdpi_seg_t **segs)
{
  gdpi_seg_t *s;
  vec_foreach (s, *segs)
    gdpi_acl.put_lookup_context_index (s->lc_index);
  vec_free (*segs);
}

int
gdpi_app_policy_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, gdpi_seg_t *segs,
		     clib_error_t **err)
{
  if ((*err = gdpi_acl_init ()))
    return -1;
  gdpi_seg_t ***v = &gm->policy[is_output != 0];
  vec_validate (*v, sw_if_index);
  gdpi_seg_t *s, *built = 0;
  vec_foreach (s, segs)
    {
      if (!gdpi_acl.acl_exists (s->acl_index))
	{
	  *err = clib_error_return (0, "ACL %u does not exist", s->acl_index);
	  goto fail;
	}
      int lc = gdpi_acl.get_lookup_context_index (gdpi_acl_user_id, sw_if_index,
						  ((u32) (is_output != 0) << 16) | (s - segs));
      if (lc < 0)
	{
	  *err = clib_error_return (0, "no ACL lookup context: %d", lc);
	  goto fail;
	}
      u32 *acls = 0;
      vec_add1 (acls, s->acl_index);
      gdpi_acl.set_acl_vec_for_context (lc, acls);
      vec_free (acls);
      gdpi_seg_t n = { .acl_index = s->acl_index, .rule_index = s->rule_index, .lc_index = lc };
      vec_add1 (built, n);
    }
  gdpi_segs_free (vec_elt_at_index (*v, sw_if_index));
  (*v)[sw_if_index] = built;
  return 0;
fail:
  gdpi_segs_free (&built);
  return -1;
}

static_always_inline void
gdpi_flow_tuple (gdpi_flow_t *f, fa_5tuple_t *t)
{
  clib_memset (t, 0, sizeof (*t));
  if (f->is_ip6)
    {
      t->ip6_addr[0] = f->addr[0].ip6;
      t->ip6_addr[1] = f->addr[1].ip6;
      t->pkt.is_ip6 = 1;
    }
  else
    {
      t->ip4_addr[0] = f->addr[0].ip4;
      t->ip4_addr[1] = f->addr[1].ip4;
    }
  t->l4.port[0] = clib_net_to_host_u16 (f->port[0]);
  t->l4.port[1] = clib_net_to_host_u16 (f->port[1]);
  t->l4.proto = f->proto;
  t->pkt.l4_valid = 1;
  /* The flow is judged as the connection it is: for TCP, its opening SYN. Policy ACLs permit
   * TCP state only from a SYN and deny other TCP packets (FW-07); without the flags every TCP
   * flow would match that deny. */
  if (f->proto == IP_PROTOCOL_TCP)
    {
      t->pkt.tcp_flags = TCP_FLAG_SYN;
      t->pkt.tcp_flags_valid = 1;
    }
}

/* Per-rule inspection (ADR-0038). Called on the main thread under the barrier. */
int
gdpi_ips_policy_set (gdpi_main_t *gm, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
		     u8 *modes, u8 *profiles, clib_error_t **err)
{
  if ((*err = gdpi_acl_init ()))
    return -1;
  gdpi_ips_t **v = &gm->ips[is_output != 0];
  gdpi_ips_t none = { .acl_index = ~0, .lc_index = ~0 };
  vec_validate_init_empty (*v, sw_if_index, none);
  gdpi_ips_t *p = vec_elt_at_index (*v, sw_if_index);
  if (!is_add)
    {
      if (p->lc_index != ~0)
	gdpi_acl.put_lookup_context_index (p->lc_index);
      vec_free (p->modes);
      vec_free (p->profiles);
      *p = none;
      return 0;
    }
  if (!gdpi_acl.acl_exists (acl_index))
    {
      *err = clib_error_return (0, "ACL %u does not exist", acl_index);
      return -1;
    }
  if (p->lc_index == ~0)
    {
      int lc = gdpi_acl.get_lookup_context_index (gdpi_acl_user_id, sw_if_index,
						  (1u << 20) | ((u32) (is_output != 0) << 16));
      if (lc < 0)
	{
	  *err = clib_error_return (0, "no ACL lookup context: %d", lc);
	  return -1;
	}
      p->lc_index = lc;
    }
  u32 *acls = 0;
  vec_add1 (acls, acl_index);
  gdpi_acl.set_acl_vec_for_context (p->lc_index, acls);
  vec_free (acls);
  p->acl_index = acl_index;
  vec_free (p->modes);
  p->modes = vec_dup (modes);
  /* Without profiles (the v1 message), no flow can be blocked by an alert. */
  vec_free (p->profiles);
  if (profiles)
    p->profiles = vec_dup (profiles);
  else
    vec_validate_init_empty (p->profiles, vec_len (modes) ? vec_len (modes) - 1 : 0,
			     GDPI_PROFILE_NONE);
  return 0;
}

/* A point that new flows on this interface and direction are matched against: the firewall
 * ACL in gdpi's own lookup context (QoS, ADR-0057; IPS points have theirs above). Main thread,
 * under the barrier. */
int
gdpi_point_set (gdpi_ips_t **v, u32 sw_if_index, int is_output, int is_add, u32 acl_index,
		clib_error_t **err)
{
  if ((*err = gdpi_acl_init ()))
    return -1;
  gdpi_ips_t none = { .acl_index = ~0, .lc_index = ~0 };
  vec_validate_init_empty (*v, sw_if_index, none);
  gdpi_ips_t *p = vec_elt_at_index (*v, sw_if_index);
  if (!is_add)
    {
      if (p->lc_index != ~0)
	gdpi_acl.put_lookup_context_index (p->lc_index);
      *p = none;
      return 0;
    }
  if (!gdpi_acl.acl_exists (acl_index))
    {
      *err = clib_error_return (0, "ACL %u does not exist", acl_index);
      return -1;
    }
  if (p->lc_index == ~0)
    {
      int lc = gdpi_acl.get_lookup_context_index (gdpi_acl_user_id, sw_if_index,
						  (2u << 20) | ((u32) (is_output != 0) << 16));
      if (lc < 0)
	{
	  *err = clib_error_return (0, "no ACL lookup context: %d", lc);
	  return -1;
	}
      p->lc_index = lc;
    }
  u32 *acls = 0;
  vec_add1 (acls, acl_index);
  gdpi_acl.set_acl_vec_for_context (p->lc_index, acls);
  vec_free (acls);
  p->acl_index = acl_index;
  return 0;
}

static_always_inline int
gdpi_point_match (gdpi_ips_t *p, fa_5tuple_t *t0, u32 *acl_match, u32 *rule_match)
{
  fa_5tuple_t t = *t0;
  u8 action = 0;
  u32 acl_pos = ~0, trace = 0;
  *acl_match = *rule_match = ~0;
  return gdpi_acl.match_5tuple (p->lc_index, (fa_5tuple_opaque_t *) &t, t.pkt.is_ip6, &action,
				&acl_pos, acl_match, rule_match, &trace);
}

/* The route ACL entry a new flow's initiator 5-tuple matches (multi-WAN, ADR-0073). */
int
gdpi_wan_route_match (gdpi_main_t *gm, gdpi_flow_t *f, u32 *acl_match, u32 *entry)
{
  if (gdpi_acl_user_id == ~0 || !gm->wan_route || gm->wan_route[0].lc_index == ~0 || f->is_ip6)
    return 0;
  fa_5tuple_t t;
  gdpi_flow_tuple (f, &t);
  return gdpi_point_match (&gm->wan_route[0], &t, acl_match, entry);
}

/* A new flow's IPS mode and profile (ADR-0038, ADR-0054) and QoS class (ADR-0057): those of the
 * entry of the firewall ACL it matches where gdpi first saw it, with the initiator's 5-tuple.
 * When IPS and QoS points hold the same ACL, one lookup serves both. Worker context. */
void
gdpi_ips_decide (gdpi_main_t *gm, gdpi_flow_t *f)
{
  gdpi_ips_t *v = gm->ips[f->first_output], *q = gm->qos_point[f->first_output];
  gdpi_ips_t *ip = 0, *qp = 0;
  f->ips_profile = GDPI_PROFILE_NONE;
  f->ips_mode = GDPI_IPS_UNDECIDED;
  f->qos_class = GDPI_QOS_NONE;
  f->qos_bucket = ~0;
  if (gdpi_acl_user_id == ~0)
    return;
  if (f->first_sw_if < vec_len (v) && v[f->first_sw_if].lc_index != ~0)
    ip = &v[f->first_sw_if];
  if (f->first_sw_if < vec_len (q) && q[f->first_sw_if].lc_index != ~0)
    qp = &q[f->first_sw_if];
  if (!ip && !qp)
    return;
  fa_5tuple_t t;
  gdpi_flow_tuple (f, &t);
  u32 acl_match, rule_match;
  int hit = gdpi_point_match (ip ? ip : qp, &t, &acl_match, &rule_match);
  if (ip)
    {
      f->ips_mode = 0;
      if (hit && rule_match < vec_len (ip->modes))
	f->ips_mode = ip->modes[rule_match];
      if (hit && rule_match < vec_len (ip->profiles))
	f->ips_profile = ip->profiles[rule_match];
      if (qp && qp->acl_index != ip->acl_index)
	hit = gdpi_point_match (qp, &t, &acl_match, &rule_match);
    }
  if (qp && hit)
    f->qos_class = gdpi_qos_class_of (gm, acl_match, rule_match);
}

/* Alert-driven blocking (ADR-0054). Both run on the main thread under the worker barrier (the
 * API handlers are not mp-safe), so they may change the workers' flow tables and the address
 * table the workers read. */

/* Blocks the flow with this 5-tuple (either direction; ports in network order) when its IPS
 * profile is in profile_mask. Returns whether the flow is blocked (now or before). */
int
gdpi_flow_block (gdpi_main_t *gm, const gdpi_addr_t *src, const gdpi_addr_t *dst, u16 sport,
		 u16 dport, u8 proto, u64 profile_mask, u8 *found, u8 *profile)
{
  *found = 0;
  *profile = GDPI_PROFILE_NONE;
  gdpi_per_thread_t *pt;
  gdpi_flow_t *f = gdpi_flow_find (gm, src, dst, sport, dport, proto, &pt);
  if (!f)
    return 0;
  *found = 1;
  *profile = f->ips_profile;
  if (f->blocked)
    return 1;
  if (f->ips_profile >= GDPI_MAX_PROFILES || !(profile_mask & (1ULL << f->ips_profile)))
    return 0;
  f->blocked = GDPI_BLOCK_ALERT;
  pt->alert_blocked++;
  return 1;
}

/* Adds or removes a blocked address: flows with it as an endpoint, new or existing, are blocked
 * at their next packet (gdpi_addr_check); after a removal, the flows it blocked pass again. */
void
gdpi_addr_block (gdpi_main_t *gm, const gdpi_addr_t *addr, int is_add)
{
  if (addr->is_ip6)
    gdpi_addr_block6 (gm, &addr->addr.ip6, is_add);
  else if (is_add)
    hash_set (gm->blocked_addrs, addr->addr.ip4.as_u32, 1);
  else
    hash_unset (gm->blocked_addrs, addr->addr.ip4.as_u32);
  gm->addr_gen++;
}

/* Cuts (ADR-0169). */

static_always_inline int
gdpi_cut_same (const gdpi_cut_t *c, const ip46_address_t *a, u8 is_ip6)
{
  return c->is_ip6 == is_ip6 &&
	 (is_ip6 ? ip6_address_is_equal (&c->addr.ip6, &a->ip6) : c->addr.ip4.as_u32 == a->ip4.as_u32);
}

/* Whether a cut applies to a flow: it began by the cut's time with the cut address at one end,
 * and its other end is not kept. Worker context, once per flow and change of addr_gen while
 * cuts exist. */
int
gdpi_cut_matches (gdpi_main_t *gm, gdpi_flow_t *f)
{
  gdpi_cut_t *c, *k;
  vec_foreach (c, gm->cuts)
    {
      if (f->first_seen > c->at)
	continue;
      for (int e = 0; e < 2; e++)
	{
	  if (!gdpi_cut_same (c, &f->addr[e], f->is_ip6))
	    continue;
	  int kept = 0;
	  vec_foreach (k, gm->cut_keep)
	    kept |= gdpi_cut_same (k, &f->addr[!e], f->is_ip6);
	  if (!kept)
	    return 1;
	}
    }
  return 0;
}

#define GDPI_MAX_CUTS 4096

/* Adds or removes a cut (ADR-0169). Adding ends the device's flows of before now; keep (a
 * vector) replaces the kept addresses. Removing lets the flows it blocked pass again; removing
 * the zero address removes every cut. The agent removes a cut once the device is allowed
 * again; past GDPI_MAX_CUTS the oldest goes. Main thread, under the barrier. */
void
gdpi_addr_cut (gdpi_main_t *gm, const gdpi_addr_t *addr, int is_add, const gdpi_addr_t *keep,
	       f64 now)
{
  if (!is_add && ip46_address_is_zero (&addr->addr))
    vec_reset_length (gm->cuts);
  for (int i = vec_len (gm->cuts) - 1; i >= 0; i--)
    if (gdpi_cut_same (&gm->cuts[i], &addr->addr, addr->is_ip6))
      vec_delete (gm->cuts, 1, i);
  if (is_add)
    {
      if (vec_len (gm->cuts) >= GDPI_MAX_CUTS)
	vec_delete (gm->cuts, 1, 0);
      gdpi_cut_t c = { .addr = addr->addr, .is_ip6 = addr->is_ip6, .at = now };
      vec_add1 (gm->cuts, c);
      vec_reset_length (gm->cut_keep);
      const gdpi_addr_t *a;
      vec_foreach (a, keep)
	{
	  gdpi_cut_t k = { .addr = a->addr, .is_ip6 = a->is_ip6 };
	  vec_add1 (gm->cut_keep, k);
	}
    }
  gm->addr_gen++;
}

void
gdpi_show_ips_policy (vlib_main_t *vm, gdpi_main_t *gm)
{
  vlib_cli_output (vm, "ips policy (per rule, ADR-0038):");
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gm->ips[dir]); i++)
      {
	gdpi_ips_t *p = &gm->ips[dir][i];
	if (p->acl_index == ~0)
	  continue;
	u32 copy = 0, inl = 0;
	u8 *m;
	vec_foreach (m, p->modes)
	  {
	    copy += *m == 1;
	    inl += *m == 2;
	  }
	vlib_cli_output (vm, "  %U %s: acl %u, %u entries: %u copy, %u inline",
			 format_vnet_sw_if_index_name, gm->vnet_main, i, dir ? "output" : "input",
			 p->acl_index, vec_len (p->modes), copy, inl);
      }
}

static_always_inline int
gdpi_app_matches (gdpi_app_rule_t *r, gdpi_flow_t *f)
{
  u16 *p;
  vec_foreach (p, r->protos)
    if (*p == f->app || *p == f->master)
      return 1;
  for (u32 i = 0; i + 1 < vec_len (r->pairs); i += 2)
    if (r->pairs[i] == f->master && r->pairs[i + 1] == f->app)
      return 1;
  vec_foreach (p, r->cats)
    if (*p == f->category)
      return 1;
  return (r->web_mask & f->web_mask) != 0;
}

int
gdpi_app_rule_matches (gdpi_app_rule_t *r, gdpi_flow_t *f)
{
  return gdpi_app_matches (r, f);
}

/* The bypass policy of one IPS profile (ADR-0090): bytes 0 and no apps clears it. Main thread,
 * under the barrier. Flows already bypassed stay bypassed; the others check the new
 * applications again. */
int
gdpi_ips_bypass_set (gdpi_main_t *gm, u32 profile, u64 bytes, const char *apps,
		     clib_error_t **err)
{
  if (profile >= GDPI_IPS_MAX_PROFILES)
    {
      *err = clib_error_return (0, "IPS profile %u out of range", profile);
      return -1;
    }
  if ((*err = gdpi_init_tables (gm)))
    return -1;
  gdpi_app_rule_t r = { 0 };
  if (apps && *apps)
    {
      if ((*err = gdpi_resolve (gm->per_thread[0].ndpi, &r, apps)))
	{
	  gdpi_app_rule_free (&r);
	  return -1;
	}
      if (vec_len (r.webs))
	{
	  gdpi_app_rule_free (&r);
	  *err = clib_error_return (0, "bypass applications cannot name URL categories");
	  return -1;
	}
      r.in_use = vec_len (r.protos) || vec_len (r.pairs) || vec_len (r.cats);
      r.apps = format (0, "%s", apps);
    }
  gdpi_ips_bypass_t *b = &gm->bypass[profile];
  gdpi_app_rule_free (&b->apps);
  b->apps = r;
  b->bytes = bytes;
  gm->bypass_any = 0;
  for (u32 i = 0; i < GDPI_IPS_MAX_PROFILES; i++)
    if (gm->bypass[i].bytes || gm->bypass[i].apps.in_use)
      gm->bypass_any = 1;
  gdpi_per_thread_t *pt;
  vec_foreach (pt, gm->per_thread)
    {
      gdpi_flow_t *f;
      pool_foreach (f, pt->flows)
	f->bypass_checked = 0;
    }
  return 0;
}

/* One rule's names resolved again against module nd (its URL categories are unchanged). A name
 * that no longer exists is reported and leaves the rule without it until the agent sets the rule
 * again (that call then fails with the name). */
static void
gdpi_app_rule_reresolve (struct ndpi_detection_module_struct *nd, gdpi_app_rule_t *r)
{
  gdpi_app_rule_t n = { 0 };
  u8 *apps = format (0, "%v%c", r->apps, 0);
  clib_error_t *err = gdpi_resolve (nd, &n, (char *) apps);
  vec_free (apps);
  if (err)
    clib_error_report (err);
  vec_free (r->protos);
  vec_free (r->pairs);
  vec_free (r->cats);
  r->protos = n.protos;
  r->pairs = n.pairs;
  r->cats = n.cats;
  u8 **w;
  vec_foreach (w, n.webs)
    vec_free (*w);
  vec_free (n.webs);
}

/* After the nDPI modules were replaced (custom protocols, ADR-0120): every app rule and IPS
 * bypass policy resolves its names again, since custom protocol ids may have moved. Main
 * thread, under the barrier. */
void
gdpi_app_names_resolve (gdpi_main_t *gm)
{
  struct ndpi_detection_module_struct *nd = gm->per_thread[0].ndpi;
  gdpi_app_rule_t *r;
  vec_foreach (r, gm->app_rules)
    if (r->in_use)
      gdpi_app_rule_reresolve (nd, r);
  for (u32 i = 0; i < GDPI_IPS_MAX_PROFILES; i++)
    if (gm->bypass[i].apps.in_use)
      gdpi_app_rule_reresolve (nd, &gm->bypass[i].apps);
}

/* The deciding rule of an app walk gives the flow its QoS class (ADR-0057 §3), when QoS is
 * on where the flow was first seen. */
static_always_inline void
gdpi_policy_qos (gdpi_main_t *gm, gdpi_flow_t *f, u32 acl_match, u32 rule_match)
{
  gdpi_ips_t *q = gm->qos_point[f->first_output];
  if (f->first_sw_if >= vec_len (q) || q[f->first_sw_if].lc_index == ~0)
    return;
  u16 c = gdpi_qos_class_of (gm, acl_match, rule_match);
  if (c != f->qos_class)
    {
      f->qos_class = c;
      f->qos_bucket = ~0;
    }
}

/* Worker context, once per flow when classification ends: 1 if the policy blocks the flow. */
int
gdpi_policy_blocks (gdpi_main_t *gm, gdpi_flow_t *f)
{
  if (gdpi_acl_user_id == ~0)
    return 0;
  gdpi_seg_t **v = gm->policy[f->first_output];
  if (f->first_sw_if >= vec_len (v) || !v[f->first_sw_if])
    return 0;
  fa_5tuple_t t;
  gdpi_flow_tuple (f, &t);
  gdpi_seg_t *s;
  vec_foreach (s, v[f->first_sw_if])
    {
      fa_5tuple_t k = t;
      u8 action = 0;
      u32 acl_pos = ~0, acl_match = ~0, rule_match = ~0, trace = 0;
      if (!gdpi_acl.match_5tuple (s->lc_index, (fa_5tuple_opaque_t *) &k, f->is_ip6, &action,
				  &acl_pos, &acl_match, &rule_match, &trace))
	continue;
      if (s->rule_index == GDPI_PLAIN_SEGMENT)
	{
	  gdpi_policy_qos (gm, f, acl_match, rule_match);
	  return action == 0; /* 0 deny, 1 permit, 2 permit+reflect */
	}
      if (s->rule_index >= vec_len (gm->app_rules))
	continue;
      gdpi_app_rule_t *r = vec_elt_at_index (gm->app_rules, s->rule_index);
      if (!r->in_use || !gdpi_app_matches (r, f))
	continue;
      if (r->deny)
	__atomic_fetch_add (&r->blocked, 1, __ATOMIC_RELAXED);
      else
	gdpi_policy_qos (gm, f, acl_match, rule_match);
      return r->deny;
    }
  return 0;
}

void
gdpi_show_app_policy (vlib_main_t *vm, gdpi_main_t *gm)
{
  gdpi_app_rule_t *r;
  vlib_cli_output (vm, "app rules:");
  vec_foreach (r, gm->app_rules)
    if (r->in_use)
      vlib_cli_output (vm, "  [%u] %s %v (%v): %llu flows blocked", r - gm->app_rules,
		       r->deny ? "deny" : "allow", r->apps, r->rule_id, r->blocked);
  for (int dir = 0; dir < 2; dir++)
    for (u32 i = 0; i < vec_len (gm->policy[dir]); i++)
      {
	gdpi_seg_t *segs = gm->policy[dir][i], *s;
	if (!segs)
	  continue;
	u8 *line = 0;
	vec_foreach (s, segs)
	  line = s->rule_index == GDPI_PLAIN_SEGMENT ? format (line, " acl%u", s->acl_index) :
						       format (line, " acl%u[rule %u]", s->acl_index,
							       s->rule_index);
	vlib_cli_output (vm, "  %U %s:%v", format_vnet_sw_if_index_name, gm->vnet_main, i,
			 dir ? "output" : "input", line);
	vec_free (line);
      }
}
