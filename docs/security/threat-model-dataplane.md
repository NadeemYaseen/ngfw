# Threat Model: Data Plane (gencore-dp) — SEC-01

Status: v1, 2026-11-13. Scope: VPP process, Gencore plugins (gfw, gdpi, gsteer, gcap), upstream
plugins in `dataplane/plugins.allowlist`, NIC drivers, memif peers (Suricata, capd), stats segment,
binary API socket. Method: STRIDE per trust boundary.

## Data-flow diagram

```text
 untrusted networks                     appliance (trust boundary TB1 = NIC)
 ───────────────────┐   ┌──────────────────────────────────────────────────────────────┐
  Internet / WAN ───┼──►│ NIC (vfio/rdma) ─► VPP graph: eth ► ip ► gfw ► gdpi(nDPI) ►   │
  LAN / DMZ clients ┼──►│   gsteer ──memif──► [TB2] Suricata (GPL, separate user) ──┐    │
                    │   │   NAT ► ipsec/wg ► gcap ──memif──► [TB3] capd ─► /data/pcap│    │
                    │   │   flowprobe ─UDP(VRF1)─► loop0/tap ─► [TB4] agent (netns)  │    │
                    │   │ binary API /run/vpp/api.sock ◄── [TB5] agent (govpp)       │    │
                    │   │ stats shm /run/vpp/stats.sock ◄── agent, exporter          │    │
                    │   │ linux-cp taps ◄──► [TB6] kernel netns dataplane: FRR, Kea, │    │
                    │   │                      Unbound, strongSwan                    │    │
                    └───┴──────────────────────────────────────────────────────────────┘
```

## Assets

- Forwarding correctness and availability (the product's core promise).
- Policy enforcement integrity (a bypass is the worst outcome).
- Session table, NAT mappings, IPsec/WireGuard keys in VPP memory.
- Captured packets and flow metadata (customer PII).
- VPP control interfaces (API socket, CLI socket, stats segment).

## Attacker profiles

- A1 remote unauthenticated: sends arbitrary packets through or at the appliance.
- A2 inside-zone client: can spoof L2/L3 on a LAN segment.
- A3 compromised co-process (Suricata, capd, FRR) on the appliance.
- A4 local admin with shell (not expected in production; no SSH by default).

## STRIDE by boundary

| Boundary | Threat | Category | Impact | Mitigations (task) | Residual |
|---|---|---|---|---|---|
| TB1 packets → gfw | Malformed IP/TCP options, overlapping fragments, tiny fragments to evade policy or crash the node | Tampering, DoS | bypass / crash | Reassembly before policy (upstream `ip4-sv-reass`/full reass), strict header validation, fuzzing (SEC-03), VPP `make test` negative cases (QA-02); crash → systemd restart < 2 s with fail-closed interfaces (DP-04) | medium until fuzz corpus matures |
| TB1 packets → gdpi/nDPI | Crafted TLS/QUIC/HTTP/DNS payloads exploiting dissector bugs; classification confusion (app spoofing) to match permissive app rules | Tampering, EoP | RCE in VPP worker, policy bypass | nDPI pinned and updated quarterly with CVE watch (INF-04); gdpi caps bytes/packets inspected per flow and runs dissectors under a hard per-packet cycle budget; app-based *allow* rules require confidence ≥ DPI (not guessed) and still pass L3/L4 policy; libFuzzer harness around `ndpi_detection_process_packet` (SEC-03); consider seccomp on VPP (limited: VPP needs raw PCI) | medium: in-process C parser; long-term option is to move nDPI out of the worker (ADR-0005 alt.) |
| TB1 → session table | SYN/UDP floods to exhaust sessions or NAT ports; asymmetric RSS handoff queues saturated | DoS | established traffic starved | per-source and per-zone session limits, SYN cookies/proxy option, early eviction when pool low (SFDP), reserved headroom for established sessions, NAT port pools per zone (FW-06); counters + alerting | low after FW-06 |
| TB1 → IPsec/WG | Replay, downgrade, IKE floods | Spoofing, DoS | tunnel compromise | anti-replay windows on, modern suites only (AES-GCM, ChaCha20), IKE rate limits in strongSwan, cookies; keys never leave VPP heap except via API to agent for HA (encrypted) (ENG-03, AGT-11) | low |
| TB2 gsteer ↔ Suricata memif | Compromised Suricata injects/alters packets on the return path (IPS mode) or stalls to cause fail-open | Tampering, DoS, EoP | bypass or outage | gsteer validates returned packet matches the outstanding descriptor (sequence + hash of immutable header fields) and only forwards or drops; stall watchdog with per-policy fail-open/closed (IDS-02); Suricata runs as its own user, systemd sandbox, memif socket 0660 group `gencore-dp` (OS-06) | medium: a compromised Suricata can still drop or delay |
| TB3 gcap → capd | capd compromise reads all captures; disk exhaustion | Info disclosure, DoS | PII leak, /data full | capd own user, pcap dir 0700, encryption at rest option (SEC-05), quota + oldest-first eviction, separate volume (OS-01) | low |
| TB4 flowprobe → agent | Spoofed IPFIX from a customer zone to pollute analytics | Spoofing | false telemetry | exporter/collector in dedicated VRF + link-local; agent accepts IPFIX only on the tap in netns `dataplane` (06-ipfix-design.md) | low |
| TB5 binary API socket | Any local process with socket access controls the firewall | EoP | total compromise | socket owned `vpp:gencore-dp` mode 0660; only agent in the group; no CLI socket for other users; agent API requests are audited (AGT-06) | low |
| TB5 stats segment | Readable by other processes → topology/traffic disclosure | Info disclosure | reconnaissance | stats socket mode 0660 same group | low |
| TB6 linux-cp taps | Kernel netns processes (FRR/Kea/Unbound) send traffic into VPP bypassing zone policy; routing daemon compromise injects routes | Tampering, EoP | policy bypass, blackholing | punt/LCP traffic subject to a "self" zone policy (DP-04); route import filters and max-prefix (ENG-01); daemons sandboxed with CAP_NET_ADMIN only inside netns (OS-06) | medium |
| Plugin loading | Malicious/untested plugin .so loaded | Tampering | RCE | allowlist in startup.conf (`plugins.allowlist`), read-only verity root (OS-01) | low |
| Core dumps | VPP coredump contains keys/sessions | Info disclosure | key leak | coredumps written to `/data/cores` 0700, auto-purge, scrubbing script before support bundle (OS-08) | low |
| Hugepage memory | Residual data on hugepages after crash/restart | Info disclosure | key leak | VPP zeroes allocations for key material; hugepages cleared on restart (OS-02) | low |

## Open risks

1. In-process DPI (nDPI) is the largest attack surface; track upstream CVEs weekly and keep the out-of-process fallback design alive.
2. Fail-open for IPS is a business decision per policy; defaults must be fail-closed for zones marked `security-critical`.
3. VPP cannot be meaningfully seccomp-confined because of PCI/hugepage needs; compensate with user separation and the verity root.

## Verification

- Fuzz campaigns (SEC-03) on every parser; crash triage within S1 SLA.
- Negative conformance tests (FW-07) for fragments, options, state-machine abuse.
- Pen test (SEC-06) includes direct attacks on memif and socket permissions from a compromised Suricata container.
