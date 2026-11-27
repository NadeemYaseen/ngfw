# ADR-0045: Diagnostics: ping, traceroute and packet capture in the data plane

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

A network manager troubleshooting "the branch cannot reach the server" first pings and traces
from the firewall, then captures packets on the interface. Every firewall offers these tools in
its interface.

On this appliance the data ports belong to VPP, so the Linux host cannot capture them. The
management port's tools test the wrong network. The full forensics pipeline (CAP-01..04,
policy-driven capture with an index) is a larger, later piece.

## Decision

1. **Ping and traceroute** run in the data-plane network namespace (linux-cp). They reach what
   the data plane's interfaces reach, not the management network.
   - `POST /api/v1/diagnostics/ping` (1–20 probes) and `/traceroute` (20 hops, 2 s per probe).
   - Readable by every role.
   - The host is validated as an IP address or a host name (no options can be injected; the
     tools get `--`).
   - The output is returned even when the host does not answer.
2. **Packet capture** uses VPP's pcap trace (rx and tx) on one interface.
   - It runs for 1–60 s or up to N packets (default 10 000), and can be filtered to one host
     with VPP's classifier (source or destination).
   - It is written under /tmp, returned as `application/vnd.tcpdump.pcap`, then deleted.
   - One capture at a time (VPP has one pcap trace; 409 otherwise).
   - Operator or admin only (`config:write`), audited: a capture holds traffic contents.
3. **UI.** The "Forensics" placeholder becomes **Diagnostics**: ping and traceroute with their
   output, and a capture form that downloads the file.
4. **The installer** adds `iputils-ping` and `traceroute`.

## Consequences

- Lab:
  - ping and traceroute from the data plane;
  - a capture on the WAN filtered to a peer downloads a valid pcap (WireGuard keepalives);
  - the temporary file is removed.
- **Limit:** tools in the namespace do not reach networks behind VPN tunnels, because tunnels
  have no linux-cp pair, so the namespace has no routes through them. Capture on the tunnel
  interface works. Follow-up: run the probes from VPP itself (VPP's `ping` plugin) to cover
  tunnels.
- The forensics pipeline (CAP-01..04) stays planned; this does not replace it.
