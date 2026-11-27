# ADR-0044: E-mail notifications on the standalone appliance

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

The customer runs a standalone appliance without Gencore Central, and Central's alerting
(CEN-07) does not help it. An administrator still has to learn, without watching the web
interface, that:

- the data plane or inspection failed;
- a branch tunnel went down;
- a critical attack was detected.

Every firewall sends e-mail notifications for such events. The industry patterns are:

- notify on state changes, not on every poll;
- debounce flapping;
- batch the events;
- cap the mail rate;
- offer a test mail.

## Decision

1. **Configuration.** `system.notifications`:
   - an SMTP server: host, port, STARTTLS (default), implicit TLS, or none for a local relay
     only;
   - an optional user, with the password as a `secret://` reference;
   - sender and recipients;
   - the events to send (default all): `health`, `vpn`, `ids`;
   - `ids_severity`: the Suricata severity threshold (default 1, critical).
2. **Agent notifier** (`agent/internal/notify`):
   - It polls the readiness checks and the IPsec connection state every 30 s. A change is
     reported once it is seen twice in a row, so a one-poll blip is not mailed. The first poll
     after a start is the baseline.
   - Critical IDS alerts come from the EVE consumer and are counted, with the latest one quoted.
   - Pending events go out as one mail a minute, at most 12 mails an hour. The rest wait for
     the next allowed mail; a failed delivery is retried.
   - Subject: `[host] N problem(s) need attention`. The body lists problems, then alerts, then
     recoveries.
3. **Test mail.** `POST /api/v1/system/notifications/test` sends a test mail with settings not yet
   committed, so an administrator can check them first. It is audited.
4. **Shared sender.** The SMTP code moves from Central to `pkg/mailer` (shared, unchanged
   behaviour). Validation checks the addresses and refuses unencrypted delivery except to
   localhost.
5. **UI.** System › Notifications: the server, a password stored as a secret, recipients,
   events and severity. It has a "Send test mail" button and saves to the candidate.

## Alternatives considered

- **Mail from Central only.** It does not cover standalone appliances.
- **Webhook/syslog only.** Syslog forwarding exists (TEL-11). Many small sites have no SIEM; mail
  is what an administrator reads.
- **A mail per event.** It floods during incidents. Batching and the hourly cap are industry
  practice.

## Consequences

- Verified on the KVM lab with a local SMTP sink:
  - the test mail arrives;
  - stopping the IPsec peer gave a "problem" mail about 90 s later;
  - its return gave a recovery mail about 70 s after that.
- WireGuard peers are not notified: road-warrior clients connect and disconnect normally.
- Follow-up:
  - webhook channel;
  - daily summary;
  - notifications for failed commits and certificate expiry.
