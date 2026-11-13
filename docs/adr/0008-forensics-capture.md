# ADR-0008: Forensics via Gencore `gcap` capture pipeline indexed in ClickHouse

- Status: accepted
- Date: 2026-11-13

## Context

Arkime (Apache-2) is excellent but depends on OpenSearch and full-take capture. We need
policy-driven, selective, high-rate capture correlated with sessions and alerts.

## Decision

- `gcap` VPP node copies selected packets (per policy: zone pair, app, alert-triggered,
  manual filter; optional snaplen and pre/post-alert windows via per-session ring) to a
  memif ring consumed by `gencore-capd` (Go + C fast path) writing pcapng segment files
  on NVMe with a ClickHouse index (session id ↔ file, offset, time).
- UI: search sessions/alerts → one-click pcap slice download; retention policies by size/time; export to SIEM/S3.
- Phase 3 optional: Zeek on a mirrored memif for protocol logs stored in ClickHouse.

## Alternatives considered

- Arkime as-is: OpenSearch dependency, different data model, full-take only.
- VPP `pcap trace`: debugging tool, not a product feature.

## Consequences

- Disk sizing in hardware profiles (OS-07); encryption at rest for pcaps (SEC-05).
