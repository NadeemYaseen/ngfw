# ADR-0003: Zone firewall engine — upstream primitives first, SFDP-based Gencore engine later

- Status: accepted
- Date: 2026-11-13

## Context

VPP has stateful ACLs (permit+reflect), NAT44-ED, NAT64 and IPsec in tree, but no unified
zone/session firewall; sessions are split across plugins (acl, nat44-ed, ct6). VPP's new
SFDP framework offers a shared session table with timers, handoff and service chains, but
is new (2026). Third-party `sfw` unifies FW+NAT but is LGPL/GPL and unproven.

## Decision

Two-stage approach:

1. **Phase 1–3 ("gfw-compiler")**: Gencore policy model (zones, address/service/app
   objects, rules, NAT rules, schedules) is compiled by gencore-agent into upstream VPP
   `acl` (stateful permit+reflect for allow rules, deny rules), `nat44-ed` (SNAT pools,
   static mappings, port forwards), `nat64`, `policer`, and `abf` (policy-based routing).
   Logging via ACL tags + flowprobe/gdpi records. Delivers a shippable firewall quickly.
2. **Phase 4 ("gfw" plugin)**: Gencore-authored VPP plugin on top of SFDP: one session
   table for FW+NAT+DPI+IDS verdicts, zone pairs, per-session logging, ALGs (FTP, SIP,
   TFTP), session limits/DoS protection, HA session sync (SFDP session export/import).
   Replaces stage 1 behind the same policy model and API.

## Alternatives considered

- Adopt `sfw`: LGPL-3/GPL-3 → modifications must be published; immature.
- Start directly with SFDP: too early (API evolving); delays MVP.
- Port NPF (BSD) to VPP like Netgate's VPF: large effort, essentially what SFDP now provides.

## Consequences

- Policy model (task FW-01) must be engine-agnostic from day one.
- Conformance test suite (task QA-03) runs against both engines.
