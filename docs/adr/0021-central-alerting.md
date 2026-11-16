# ADR-0021: Central alerting: rule kinds, deduplicated state, signed webhooks, email, syslog

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

CEN-07 asks for alerting and reporting. Central already holds the signals operators care about:

- devices that stop sending heartbeats;
- failed or drifted configuration;
- device certificates close to expiry;
- IDS alert volumes in ClickHouse;
- denied requests in the audit log.

Central runs as several replicas (ADR-0014), and notifications must not be sent once per
replica or once per evaluation.

## Decision

1. **Rule kinds are built in** (no query language in v1), each with typed parameters and an
   optional device-group scope:
   - `device_offline` (no heartbeat for N minutes);
   - `config_failed` (the last deploy failed);
   - `config_drift`;
   - `cert_expiring` (fewer than N days left);
   - `ids_alerts`: at least N alerts with Suricata severity at or below S within W minutes, per
     device. It needs the ClickHouse telemetry store.
   - `audit_denied`: at least N denied requests within W minutes, fleet-wide.

   Each rule has a severity (critical, warning or info) and a list of channels.
2. **Evaluation and state.** One replica evaluates every minute, elected with a PostgreSQL
   advisory lock as the correlator is (ADR-0020).
   - Each (rule, subject) pair has a row in `alert_state`: firing since, last value, resolved at.
   - Notifications go out only on the transitions, firing and resolved, never on every
     evaluation.
   - A subject is a device id, or `fleet` for fleet-wide kinds.
   - Disabling or deleting a rule resolves its alerts silently.
3. **Channels.**
   - *webhook*: POST JSON to an HTTPS URL. With a secret, the body is signed in
     `X-Gencore-Signature: sha256=<hex HMAC>`, with `X-Gencore-Timestamp` to stop replays.
   - *email*: SMTP over STARTTLS or implicit TLS with optional auth. TLS is required except
     towards localhost.
   - *syslog*: the shared forwarder (`pkg/syslogfwd`) in RFC 5424, CEF or JSON.

   Secrets (webhook secret, SMTP password) are sealed with the Central secrets key (ADR-0016)
   and are write-only through the API. Every channel can be test-fired.
4. **Delivery** is best-effort with three attempts and backoff. Each result is recorded in
   `alert_events`, so the UI and API show what was sent, when, and why it failed. Events older
   than 90 days are purged.
5. **Reporting v1** is the alert-events history and the compliance summary (CEN-08), both
   exportable through the API. Scheduled PDF reports need a PDF library and templates, and
   remain a follow-up (UI-09).

## Alternatives considered

- **Prometheus Alertmanager.** It is excellent for metrics, but Central's signals live in
  PostgreSQL and ClickHouse rows, not time series. Operators would also run a second system for
  routing. Exporting the alert state as metrics stays possible.
- **A user-defined query language over ClickHouse.** It is powerful but needs sandboxing, cost
  limits and a UI. The built-in kinds cover the first customers. A `clickhouse_query` kind can be
  added behind an admin-only permission.
- **Notify on every evaluation while firing.** That floods channels. Transitions plus the
  visible current state are the norm (Alertmanager, PagerDuty).

## Consequences

- Leader failover may re-evaluate a rule, but state transitions are idempotent, so no duplicate
  notification is sent for an unchanged state.
- Webhook receivers should verify the signature and timestamp. The payload format is
  documented in the OpenAPI document (`AlertNotification`).
