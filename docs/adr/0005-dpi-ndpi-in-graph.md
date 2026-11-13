# ADR-0005: DPI via Gencore `gdpi` VPP plugin dynamically linking nDPI

- Status: accepted
- Date: 2026-11-13

## Context

nDPI (LGPL-3) is the only serious open DPI library. vpp-ndpi (Apache-2) shows the
feature-arc design works: per-worker flow tables, classify first 3–8 packets, cache
result in buffer metadata, export via IPFIX.

## Decision

Author `gdpi` (Gencore) following the vpp-ndpi pattern, dynamically linking libndpi.
Outputs per flow: app id, category, SNI/hostname, JA4/JA3, nDPI risk flags, bytes/pkts.
Consumers: gfw policy (app-based allow/deny/rate-limit/DSCP), gsteer (bypass), flow
export (IPFIX enterprise IEs, Gencore PEN) and the capture engine. nDPI is loaded as a
shared library so the LGPL obligation is satisfied; we publish any libndpi patches.

## Alternatives considered

- Run nDPI out-of-process on mirrored traffic (nDPId): doubles packet handling; no inline policy.
- Commercial DPI (ipoque/Enea): forbidden.

## Consequences

- Need a Gencore IANA Private Enterprise Number for IPFIX IEs (task TEL-02).
- Protocol dissector updates tracked with nDPI releases (quarterly).
