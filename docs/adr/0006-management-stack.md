# ADR-0006: Agent + Central architecture on Go, React, PostgreSQL, ClickHouse

- Status: accepted
- Date: 2026-11-13

## Context

Requirement: centralized management on React/Go/PostgreSQL/ClickHouse; appliances must
also work standalone. Config must be transactional with rollback. Analytics volume is
high (flows, sessions, alerts).

## Decision

- **gencore-agent** (Go, one binary per appliance): owns the appliance. Transactional
  config store (candidate → validate → commit → rollback-on-failure, versioned, diffable),
  renderers to VPP (govpp), FRR, Suricata, strongSwan, Kea, Unbound, systemd; telemetry
  (VPP stats segment, IPFIX via GoFlow2 lib, EVE, DHCP/ARP identity); correlation engine;
  local ClickHouse writer; local REST/gRPC API; serves the same React UI in standalone mode.
- **Gencore Central** (Go services): device enrollment (mTLS), fleet config/policy with
  templates and device groups, IAM (RBAC, OIDC/SAML, MFA), audit, firmware/ruleset
  distribution, analytics API over ClickHouse, alerting, reporting, SIEM export.
  PostgreSQL for relational state; ClickHouse for time-series/events; gRPC streams
  (NATS JetStream optional) for agent↔Central.
- Config schema: Gencore-defined, versioned JSON Schema with Go types generated from
  protobuf; migration framework for schema upgrades. YANG export optional later.
- UI: single React/TypeScript app with "standalone" and "central" modes; ECharts for charts.
- APIs are first-class: OpenAPI 3.1 for REST, protobuf for gRPC; Terraform provider later.

## Alternatives considered

- Clixon/YANG/RESTCONF like TNSR: heavy, C-centric; our team is Go. Keep YANG export optional.
- Grafana for dashboards: AGPL. Rejected.
- Kafka: operational weight; NATS JetStream suffices at our scale.

## Consequences

- Appliance hardware profiles decide whether ClickHouse runs locally (≥16 GB RAM) or data streams to Central with a small local buffer (task TEL-06).
