# ADR-0149: E-mail metadata from Suricata's SMTP parser

- Status: accepted
- Date: 2026-12-26
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0036 (EVE spool), ADR-0129 (DHCP and DNS records), TEL-14 (customer list
  2026-12-09: "e-mail metadata where visible")

## Context

The customer asked for e-mail metadata where it is visible: sender, recipients and subject of
unencrypted SMTP. Suricata, which already runs on zones with an IDS or IPS profile, parses
SMTP and its MIME content. Its EVE `smtp` record carries the envelope (`smtp.helo`,
`mail_from`, `rcpt_to`) and the message headers (`email.from`, `to`, `cc`, `status`,
`attachment`).

On Suricata 8.0.8, the pinned version, with a captured session (2026-12-26), the subject and
the Message-ID appear only when the smtp output names them in `custom`. `extended: yes`
alone does not add them, and the defaults parse SMTP without any `app-layer` settings.

How others handle it: Palo Alto and FortiGate log the sender, recipients and subject of
e-mail they can read. Zeek's `smtp.log` has the same fields. All of them see nothing of
encrypted mail beyond the server.

## Decision

1. **Suricata's EVE output includes `smtp` with `custom: [subject, message-id]`.** Message
   bodies are never logged.
2. **One row per SMTP transaction** in `gencore.email_events` (ClickHouse migration 017). The
   row has the envelope without angle brackets, From, To, Cc, Subject, Message-ID,
   attachment names and the parse status. Strings are clipped, and at most 100 recipients
   and attachments are kept. The table is in the `web` retention data set (30 days by
   default), beside the HTTP and DNS records, and Central ingests it.
3. **The API and UI read it per sender:** `GET /analytics/clients/{ip}/email` (permission
   `analytics:read`, like the web activity). It returns the newest first, with a filter on
   the sender, recipients and subject. The client page shows it in an E-mail card.

## Consequences

- E-mail metadata is personal data. It is shown only to roles with `analytics:read` and kept
  only as long as the web records, and the guide's data table lists it. Sites that must not
  keep it shorten the `web` retention or run no IDS profile on those zones. A separate
  switch is left until someone asks for it.
- Only clear-text SMTP is covered, which today is mostly internal relays, devices and
  scanners. STARTTLS, SMTPS, submission over TLS and webmail are not covered.
- Mail received by the client (POP3, IMAP) is not covered: Suricata logs no metadata for
  those protocols.
- Unverified: the record rate and size on a busy mail relay.

## Alternatives considered

- **Zeek's smtp.log.** The Zeek sensor (ADR-0126) is optional and runs only where it is
  configured. Suricata already runs wherever there is an IDS profile.
- **gdpi.** nDPI recognises SMTP but does not parse MIME headers. Writing that parser into
  the data plane would duplicate Suricata's.
