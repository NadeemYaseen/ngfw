# ADR-0145: gfw v2 logs its denials, attributes flows and lists every connection

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (product owner), Claude
- Extends: ADR-0056 (deny log), ADR-0030 (session visibility), ADR-0139 (engine v2)

## Context

With engine v2 (ADR-0139), gfw v2 alone decides on zoned interfaces, which no longer have
stage-1 ACLs. Three things built on those ACLs stopped working (FW-09, FW-05):

- **Deny log.** ADR-0056's log re-matches packets the ACL plugin dropped. v2's denials are
  not ACL drops, so a rule's `log` and `defaults.log` produced no record. v2 only kept them in
  its per-worker "denied" ring.
- **Rule attribution of flows.** The collector named a flow's rule by matching it against its
  ingress interface's stage-1 input ACL. Under v2 that ACL is gone, so `rule_id` was empty.
- **Connections page.** The ACL plugin exposes no sessions, so the page listed only nat44-ed
  sessions (ADR-0030 §3). SFDP, under v2, tracks every connection.

## Decision

1. **v2 exports its own deny records, once per connection.**
   - Each zone pair carries the ACL entries whose denies are logged, and whether a deny by the
     default is logged (`gfw_v2_pair_set` gains `log_default` and `logged[]`; gfw.api 0.6.0).
   - The agent compiles them from ADR-0056's rules: deny entries whose origin is a rule with a
     log mode. The default is logged when `defaults.log` is set (`intra:<zone>` inside a zone).
   - gfw-policy exports the record when it judges a new connection and denies it, in enforce
     mode only. In shadow mode, stage 1 still decides and logs.
   - It uses ADR-0056's record format (domain 3), rate budget and counters. A default deny
     carries no entry (~0), and the agent names it `default` or `intra:<zone>` by the pair.
   - **There is no dedupe**: SFDP keeps the denied session, so retries are not judged again.
     That gives one record per connection, ADR-0056's aim. The records are flushed at the
     end of the frame.
2. **Flows are attributed by their zone pair while v2 enforces.**
   - The collector's rule function also gets the egress interface.
   - A flow whose ingress interface is zoned is matched against the ACL of the pair (ingress
     zone, egress zone): first match, origin to rule. This is the matcher v2 uses.
   - If the egress interface is not known or not zoned, the flow is not attributed rather than
     guessed.
3. **The Connections page lists v2's connections too.**
   - With v2 on (shadow or enforce), `GET /firewall/connections` adds gfw v2's allowed sessions
     that nat44-ed does not already list. NAT's key is matched in both directions, because
     connections judged after NAT on the outside (ADR-0139) start with the remote side.
   - These rows have `source: "firewall"`, zones, rule and SFDP state, and no counters: SFDP
     counts no bytes. Each carries a session handle (SFDP index and session id).
   - Closing one sends the handle. `gfw_v2_session_close` closes the session only if that
     index still holds that session id, so a reused index cannot close another connection.
     It then calls SFDP's `sfdp_kill_session`, whose worker removes the session.
   - Close-client also closes these connections. Under v2 enforcing, a TCP connection's next
     packet is then refused (no SYN, ADR-0139); a UDP one opens a new session, judged again.

## Consequences

- A rule's log flag and `defaults.log` work under engine v2 as under v1. The flood bound of
  ADR-0056 holds: the budget and counters are shared.
- Flow records under v2 carry the rule that allowed them. Hit history built from them
  (FW-05) is meaningful under either engine.
- The page shows every connection under v2, but only NAT's rows have counters. Bytes per
  connection would need a counter service on the SFDP chain, which costs every packet; flow
  records already carry them.
- `n_logged` is checked against the message length, so a short message is refused.

## Verification

- Unit tests cover the compiled pair log state, attribution by zone pair, `DeniedRule` for a
  default deny, closing by handle and close-client with a firewall row.
- Live test (`TestLiveDenyLogV2`, on the dev VPP with the rebuilt plugins):
  - one record for a denied telnet attempt, its SYN retries not logged;
  - records for the denied default, named `default`;
  - the allowed flow attributed to its rule;
  - a stale session handle refused, the session closed by its handle, a second close refused.
- The existing v1 deny-log, v2 and ALG/import live tests still pass.
