# ADR-0039: NAT event logging (who used a public address and port, when)

- Status: accepted
- Date: 2026-11-26
- Deciders: Claude (owner direction: "follow industry standard", OPEN-QUESTIONS Q15)

## Context

Operators of NAT gateways are asked by law enforcement, CERTs and abuse desks: "who used public
address X, port Y at time T?". With many clients behind one public address, the answer needs the
translation (inside address and port to public address and port) and its time. Many
jurisdictions require it to be kept for a fixed period: ISP data-retention rules, and the
expectation that an enterprise can identify the user behind an abuse report.

Industry practice:

- Carrier-grade NAT (RFC 6888 REQ-12) and enterprise firewalls log every NAT session create and
  delete. The record holds:
  - the time;
  - the inside address and port;
  - the outside address and port;
  - the protocol;
  - optionally the destination.
- The standard export is IPFIX with the RFC 8158 information model (natEvent,
  postNATSourceIPv4Address, postNAPTSourceTransportPort, observationTimeMilliseconds). Syslog is
  the common alternative. Port-block allocation (RFC 7422) reduces volume at carrier scale. It is
  not needed at enterprise scale.
- The log is evidence:
  - it is kept separately from traffic statistics;
  - it is searched by public address, port and time;
  - it is exported for a written answer;
  - who searched it is audited.

Before this change, our history had no translation. Flowprobe observes the inside interfaces
(ADR-0029 §2), so flow records carry inside addresses only. Only the live Connections page showed
translations.

VPP's nat44-ed implements RFC 8158 export ("nat ipfix logging"). On the lab, it was measured to
send one record per session create and delete, template 257: observationTimeMilliseconds,
natEvent, sourceIPv4Address, postNATSourceIPv4Address, protocolIdentifier, sourceTransportPort,
postNAPTSourceTransportPort, ingressVRFID. Destination fields are not included for NAT44.

## Decision

1. **Export.** Enable VPP's NAT event export whenever NAT and flow export are both configured.
   - It uses the flow exporter, in its own observation domain (2) and source port (4741). VPP
     matches IPFIX template ids by domain, so ours never collide with flowprobe's.
   - VPP 26.10 reports `ipfix_logging_enabled` inverted: `nat_ipfix_logging_enabled()` returns
     `!enabled`. The renderer therefore does not read that field back. It sets the state once per
     VPP connection; enable and disable are idempotent in VPP.
2. **Store** NAT events in a dedicated ClickHouse table `gencore.nat_events`.
   - It holds create, delete, address/port exhaustion and quota events.
   - It is ordered by `(device_id, nat_src_addr, nat_src_port, ts)`, so a lookup by public address
     and port reads few granules. A bloom filter on the inside address serves the reverse question.
   - Retention is its own setting, `NAT_RETENTION_DAYS`, default 180 days. The customer sets it to
     what local law requires.
   - Under back-pressure its rows are kept oldest-first like the other tables: never dropped first.
3. **Fill the session history.** The correlation engine takes a session's public address and port
   from the create event of the same inside endpoint, so Sessions shows the translation.
4. **Search.** `GET /api/v1/analytics/nat-log` returns translations active at a moment (`at`, ±2
   minutes) or in a range (at most 31 days).
   - It filters by public address and port, inside address and port.
   - It pairs each create with its delete (ASOF join).
   - It adds the destination, server name and client identity from the matching session, since
     VPP's NAT44 record has no destination.
   - Every search is written to the audit log.
   - The UI has it under Clients › NAT log, with a CSV export in UTC.

## Alternatives considered

- **Syslog NAT logging (VPP `nat44 log`).** Text, needs a parser, and is not structured for
  search. IPFIX is the standard machine format and reuses our collector.
- **Flowprobe on the outside interface** (post-NAT tuples in flow records). It doubles the flow
  volume and still needs a join to inside addresses (ADR-0029 rejected this).
- **Reading translations from the live session table periodically.** It misses short sessions
  between polls, and the polling cost grows with the number of sessions.
- **Port-block allocation** (deterministic or PBA logging). It cuts log volume by orders of
  magnitude at carrier scale. Not needed for one enterprise site; revisit if a customer runs NAT
  for thousands of subscribers.

## Consequences

- "Who used public X:Y at time T" can be answered for the retention period, with client name and
  MAC, destination and server name where the session is known.
- Volume: two rows per NAT session (create, delete). At about 100 sessions/s that is about 17
  million rows a day. It compresses well: about 12 bytes a row after ZSTD (unverified; measure on
  the customer's traffic).
- Sessions created before the first template arrives (up to 20 s after a VPP restart) are held
  and replayed by the collector. Packets older than one minute are dropped and counted.
- DNAT (port forwards) is logged by VPP the same way; the inside side is then the server. The UI
  search covers it by public address.
- Follow-up:
  - upstream the inverted `nat_ipfix_logging_enabled()` to VPP (needs a Gerrit account);
  - syslog/SIEM forwarding of NAT events (TEL-11).

## Addendum 2026-11-27: observation domain 3

NAT events first used observation domain 2 with source port 4741. gdpi already exports its
application records on domain 2, port 4740 (ADR-0032). VPP's IPFIX exporter allows one source
port per observation domain, so whichever stream registered second was refused. On the lab, gdpi's
application export failed ("IPFIX report not added: -7") from the NAT-logging change until this
fix, and flows were recorded without applications.

NAT events now use observation domain 3 (port 4741). The domains in use are:

| Domain | Stream | Source port |
| --- | --- | --- |
| 1 | flowprobe | VPP default |
| 2 | gdpi | 4740 |
| 3 | NAT events | 4741 |

A test pins these values.
