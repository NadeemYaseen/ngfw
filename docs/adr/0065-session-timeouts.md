# ADR-0065: Connection timeouts and their defaults

- Status: accepted
- Date: 2026-12-08
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer saw finished pings and downloads stay in Policy › Connections, and their NAT log
end appear, more than five minutes later (2026-12-08). The appliance kept nat44-ed's built-in
timeouts, not configurable: UDP 300 s, TCP established 7440 s, TCP transitory 240 s, ICMP 60 s.
Measured on the dev VPP: a ping's session is timed out (and hidden) after 60 s; a TCP
connection closed with FIN stayed listed for about 2.5 to 3 minutes.

Defaults elsewhere (vendor documentation, unverified): FortiGate TCP 3600 s, UDP 180 s;
Palo Alto TCP 3600 s, UDP 30 s, ICMP 6 s, TCP time-wait 15 s; Linux conntrack TCP established
5 days, time-wait 120 s, UDP 30/120 s, ICMP 30 s.

## Decision

- `policy.defaults.session_timeouts` with `tcp_established`, `tcp_closing`, `udp`, `icmp`
  (seconds; 0 or absent = default). Ranges: TCP established 60 to 86400, closing 10 to 3600,
  UDP 10 to 3600, ICMP 5 to 600.
- Defaults: TCP established 3600 s (the common firewall value), closing 120 s (Linux and
  FortiGate time-wait), UDP 120 s (between FortiGate and Linux; DNS, QUIC and VoIP keep their
  flows busier than that), ICMP 30 s (Linux).
- The renderer sets them on nat44-ed with `nat_set_timeouts` whenever NAT is on (deprecated in
  26.10, but nat44-ed's only setter). VPP has no getter, so the agent remembers what its
  connection set (as for NAT logging); a new connection or a restarted VPP gets them again.
  They apply to existing sessions at once (nat44-ed computes expiry from the current values).
- UI: Policy › Defaults › Connection timeouts.

## Consequences

- Finished connections leave the list and get their NAT log end sooner (ICMP 30 s, closed TCP
  2 min, UDP 2 min).
- An idle TCP connection is cut after 1 hour instead of about 2 hours; long-idle applications
  need keepalives or a longer timeout.
- Not covered: the ACL plugin's reflective sessions (stateful filtering without NAT) keep their
  own timeouts, which VPP sets only from the CLI; to align in a follow-up.

## Addendum 2026-12-08: defaults are the RFC minimums

The NAT conformance suite (FW-07, `TestLiveConformanceNAT`) failed with the defaults above:
RFC 5382 REQ-5 requires established TCP mappings to last at least 2 h 4 min and transitory
ones 4 min; RFC 4787 REQ-5 requires UDP at least 2 min; RFC 5508 REQ-1 ICMP queries at least
60 s. The vendor values cited trade compliance for memory. The appliance is a NAT for whole
networks, where cutting idle connections breaks applications, and the conformance suite is a
product commitment. So the defaults are the RFC minimums: TCP established 7440 s, closing
240 s, UDP 120 s (shorter than VPP's 300 s, still compliant), ICMP 60 s. Lower values remain
allowed in the same ranges; the UI says when a value is under the RFC minimum. A configured
value below the minimum is the operator's choice; the conformance suite runs on the defaults.

## Addendum 2026-12-28: the ACL plugin's sessions (ADR-0177)

The follow-up named under Consequences is done. VPP patch 0020 gives the ACL plugin a timeout
API, and the renderer sets the v1 firewall's session timeouts from the same
`session_timeouts`: TCP idle, TCP transient, and the longer of UDP and ICMP for every other
session (ADR-0177).
