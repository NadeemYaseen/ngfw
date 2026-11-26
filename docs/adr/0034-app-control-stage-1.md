# ADR-0034: Application control stage 1: gdpi re-verdicts flows with the ACL plugin's matcher

- Status: accepted (stage 1 of DPI-04; IPv6 and rate limit/DSCP per app remain open)
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

Policy rules can name app objects (`rules[].apps`: nDPI application names and categories). The
renderer refused them (ADR-0027 §6). The stage-1 firewall is the VPP ACL plugin on each
interface's input and output (ADR-0027). It decides a connection on its first packet, but an
application is known only after a few packets (gdpi, ADR-0032).

Policy is first-match: a rule with apps matches a flow only if the 5-tuple matches and the
application is in the rule's set. If the application does not match, evaluation goes on to the
next rule.

Facts:

- The ACL plugin exports lookup contexts and `match_5tuple` to other plugins
  (`acl/exports.h`, used by VPP's abf). A lookup context matches a 5-tuple against a vector of
  ACLs and returns the first matching entry and its action.
- nDPI 5.0 resolves names at configuration time: `ndpi_get_proto_by_name` and
  `ndpi_get_category_id`.

## Decision

1. **First packet: the ACL, with app rules made "pending".**
   - In the interface ACLs, an allow rule with apps keeps its entries, as permit. Every
     application is let through until it is classified.
   - A deny or reject rule with apps is left out of the interface ACLs. The flow falls through
     to the later rules, which decide its first packets.
2. **After classification: gdpi re-runs the policy with the application known.**
   - For each gdpi interface and direction, the renderer splits that ACL's rule sequence into
     segments: runs of plain entries (preamble, rules without apps, intra-zone, default), and
     one segment per app rule.
   - Each segment is a separate ACL tagged `gc:app:<if>:<in|out>:<n>`. The interface and
     direction get a segment list (`gdpi_app_policy_set`). The rules' applications and actions
     are set separately (`gdpi_app_rule_set`, names resolved by gdpi).
   - When a flow is classified, or nDPI gives up, gdpi walks the segments of the interface and
     direction where it first saw the flow, using the initiator's 5-tuple. Each segment has its
     own ACL plugin lookup context.
     - A plain segment that matches decides the flow: permit or reflect allows it, deny blocks
       it.
     - An app segment decides the flow only if its application set contains the flow's
       application or category. Otherwise the walk continues.
   - This is exactly first-match over the policy with the non-matching app rules removed.
3. **Enforcement.**
   - A blocked flow is marked in the gdpi flow table. Its later packets in both directions are
     dropped in the gdpi nodes, counted as `blocked`. The packet that completed classification
     is dropped too.
   - Reject is enforced as deny, as everywhere in stage 1.
   - Flows gdpi does not track (table full) are not re-verdicted: fail open, counted.
4. **Names.**
   - An app object's `apps` are nDPI names. "YouTube" matches the flow's master or application
     protocol. "TLS.YouTube" must match both. `categories` match the flow's nDPI category.
   - The names travel as one comma-separated string per rule, with a `cat:` prefix for a
     category. gdpi refuses unknown names, so the commit fails with the name.
5. **Prerequisites the compiler checks.**
   - DPI must be on (`security.dpi.disabled` makes an app rule an error).
   - An app rule is enforced on the gdpi interfaces of its zones, which excludes NAT outside
     interfaces.
   - The compiler warns that the first packets of each flow pass before the verdict
     (`dataplane.app_pending`).

## Alternatives considered

- **Classify in the ACL path, with the app in buffer metadata.** The ACL plugin cannot match on
  it, so this would mean our own firewall node (gfw, FW-02). That remains the end state, and
  the segment walk is what gfw will do natively.
- **One lookup context per interface with all segments.** The plugin returns only the first
  match, so an app rule whose application does not match could not be skipped.
- **App deny rules only, evaluated without the rest of the policy.** That is not first-match: an
  app deny below a broader allow would still block.

## Consequences

- An app rule costs one ACL lookup per segment, once per flow at classification. There are
  2 × (app rules) + 1 segments per interface and direction, each an ACL with up to the interface
  ACL's entries.
- Rule hit counters (ADR-0030) count pending permits as hits of the allow-with-apps rule. Blocks
  are counted per app rule in gdpi (`show gdpi app-policy`, API dump).
- The IPFIX DPI state carries `3` (blocked by policy). The agent can mark the flow.
- **Limits:**
  - IPv4 only (as gdpi).
  - A flow first seen by gdpi on an output interface is judged by that interface's output
    segments. For example, DNAT inbound traffic is judged on the inside interface's output.
  - The pending window lets the TCP handshake and the first data packet's predecessors through.
