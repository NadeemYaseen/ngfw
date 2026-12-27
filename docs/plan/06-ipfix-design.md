# IPFIX and Flow Export Design (TEL-02)

Status: proposed, 2026-11-13; collector side implemented 2026-11-16 (`agent/internal/ipfix`, TEL-03). Implements ADR-0005 (gdpi) and feeds TEL-03/TEL-04/TEL-06.
Verified against VPP `src/plugins/flowprobe/flowprobe.c` and `src/vnet/ipfix-export/flow_report.c`
(master, Nov 2026) and GoFlow2 v2 sources; items marked VERIFY need a lab check.

## 1. Goals

- One flow pipeline on the appliance: VPP `flowprobe` (L2/L3/L4 counters) + Gencore `gdpi`
  metadata (app, SNI, JA4, risks) + `gfw` context (session id, zones, rule, verdict, NAT) →
  `gencore-agent` → ClickHouse `gencore.flows` (schema in `central/migrations/clickhouse/001_schema.sql`).
- Standards-compliant IPFIX on the wire (RFC 7011) so third-party collectors can also consume
  our export, and so Gencore Central can ingest third-party NetFlow/IPFIX/sFlow with the same decoder.
- Per-tier cost control: record rate must fit the ClickHouse budget in `04-performance-targets.md`
  (50k rec/s at MVP, 200k rec/s at GA per appliance).

## 2. What VPP flowprobe exports today (verified)

Template fields are added by `flowprobe_template_common_fields()` and the per-layer helpers:

| Group | IE (IANA id) | Type |
|---|---|---|
| common (always) | ingressInterface (10), egressInterface (14), flowDirection (61), packetDeltaCount (2), flowStartNanoseconds (156), flowEndNanoseconds (157) | u32,u32,u8,u64,u64,u64 |
| l2 | sourceMacAddress (56), destinationMacAddress (80), ethernetType (256) | 6o,6o,u16 |
| l3 ip4 | sourceIPv4Address (8), destinationIPv4Address (12), protocolIdentifier (4), octetDeltaCount (1) | u32,u32,u8,u64 |
| l3 ip6 | sourceIPv6Address (27), destinationIPv6Address (28), protocolIdentifier (4), octetDeltaCount (1) | 16o,16o,u8,u64 |
| l4 | sourceTransportPort (7), destinationTransportPort (11), tcpControlBits (6) | u16,u16,u16 |

Facts that shape the design:

- CLI: `flowprobe params record [l2] [l3] [l4] [active <s>] [passive <s>]` then
  `flowprobe feature add-del <if> [l2|ip4|ip6] [rx|tx|both]` (defaults ip4, tx). Params cannot be
  changed once any interface has the feature (re-apply requires remove-all → set → add-all; the agent
  renderer must sequence this).
- Timers: active timer 0 = stateless per-packet export (never use in production); passive must be
  greater than active. Per-worker flow pools/hash tables/timer wheels; a timer process wakes the
  per-worker walker every 0.1 s.
- Exporter: `set ipfix exporter collector <ip4> [port <p>] src <ip4> [fib-id <n>] [path-mtu <68..1450>] [template-interval <s, default 20>] [udp-checksum]`.
  **IPv4 only**, **one exporter** (index 0), packets go through `ip4-lookup` in the chosen FIB, so the
  collector must be reachable in the VPP FIB. path-mtu default 512.
- Missing for an NGFW: no NAT fields, no session/rule context, no application metadata, no
  reverse-direction pairing (biflow). These come from Gencore IEs (section 4).

## 3. Collector path: VPP → agent on the same box

> 2026-11-25: superseded in detail by ADR-0029. The loopback/linux-cp variant below was measured
> not to work (VPP drops its own export as a spoofed local address). A dedicated VPP TAP into the
> `dataplane` netns is used instead. Observation points and template handling changed too.

| Option | Mechanism | Pros | Cons |
|---|---|---|---|
| **A. loopback + linux-cp tap (chosen)** | VPP `loop0` with 169.254.255.1/30 in a dedicated management VRF (`fib-id 1`); linux-cp pairs it to a `tap` in netns `dataplane`; agent binds UDP 4739 on 169.254.255.2 inside that netns. Exporter: `set ipfix exporter collector 169.254.255.2 src 169.254.255.1 fib-id 1 path-mtu 1450 template-interval 20`. | Stock exporter unchanged; standard UDP so any collector can be pointed at it; isolated VRF means export can never leak to a customer interface; same path serves SNMP/syslog later. | One UDP copy per packet (200k rec/s × ~120 B ≈ 200 Mbps, far below the tap's capacity). Kernel UDP socket buffers raised (`net.core.rmem_max` 64 MB, OS-02). |
| B. memif ring from a Gencore export node | gdpi/gfw write records to a memif the agent reads | Zero-copy, no IP stack | Non-standard until the agent re-emits IPFIX; second code path for flowprobe; not debuggable with tcpdump |
| C. punt to host via `ip4-punt` | redirect exporter packets to host interface | No extra VRF | Punt policy is global and already used for management traffic |

Decision: **A**. Flowprobe remains the counter source; Gencore IEs ride on separate templates in the same
UDP stream (section 5). Loss on the loopback path is counted via `show ipfix exporter` statistics and
socket drops are exported as agent metrics (`agent_ipfix_rx_drops_total`).

## 4. Gencore enterprise information elements

Gencore needs an IANA Private Enterprise Number (PEN). Application: <https://www.iana.org/assignments/enterprise-numbers/assignment/apply/>
(first-come-first-served, free; OPEN-QUESTIONS Q7 names the owner). Until assigned we use
`GENCORE_PEN = 0xFFFF` **in lab only** and never ship it. IE ids are stable once published here.

| IE id | Name | Type | Semantics |
|---|---|---|---|
| 1 | gencoreSessionId | unsigned64 | gfw v2's SFDP session id (even) when gfw v2 judged the connection, else gdpi's own (odd; ADR-0130 addendum 2026-12-27); 0 when unknown (pre-session packets) |
| 2 | gencoreAppId | unsigned32 | nDPI protocol id (master<<16 \| app) for compact joins |
| 3 | gencoreAppName | string (≤64) | nDPI `master.app` name, e.g. `TLS.Cloudflare` |
| 4 | gencoreAppCategory | string (≤32) | nDPI category name |
| 5 | gencoreAppConfidence | unsigned8 | nDPI confidence enum (0 unknown … 6 DPI) |
| 6 | gencoreSni | string (≤255) | TLS SNI / QUIC SNI / HTTP Host |
| 7 | gencoreJa4 | string (36) | JA4 client fingerprint; empty if not TLS |
| 8 | gencoreDpiRiskBitmap | unsigned64 | nDPI `ndpi_risk` bitmap (names resolved by agent from the nDPI version table) |
| 9 | gencoreRuleId | string (≤36) | policy rule UUID that matched |
| 10 | gencoreVerdict | unsigned8 | 1 allow, 2 deny, 3 reject, 4 bypass |
| 11 | gencoreInZone | string (≤32) | ingress zone name |
| 12 | gencoreOutZone | string (≤32) | egress zone name |
| 13 | gencoreClientUser | string (≤64) | identity bound to source at session start (may be empty; agent also enriches) |
| 14 | gencoreCaptureRef | string (≤64) | capture_index key when gcap captured this session |
| 15 | gencoreVrf | unsigned32 | VPP FIB index |
| 16 | gencoreDpiState | unsigned8 | 0 in-progress, 1 final, 2 gave-up (for de-dup of app updates) |
| 17 | gencoreTenantId | unsigned32 | SFDP tenant (Phase 4) |
| 18 | gencoreAclIndex | unsigned32 | VPP ACL that denied the packet (gfw deny records, ADR-0056) |
| 19 | gencoreAclEntry | unsigned32 | entry of that ACL; the agent maps it to the policy rule |

gfw deny records (ADR-0056) use observation domain 3, UDP source port 4741: an IPv4 and an IPv6
template with the 5-tuple, tcpControlBits, ingress and egress interface, flowDirection (0 input
ACL, 1 output ACL), flowStartMilliseconds, octetDeltaCount, packetDeltaCount (1),
gencoreVerdict (2) and IEs 18 and 19. gdpi uses domain 2, port 4740.

gdpi's end-of-flow records (ADR-0101) share its stream, with their own template per family:

- every classification record field;
- flowStartMilliseconds (152), flowEndMilliseconds (153);
- flowEndReason (136): 1 idle, 3 end detected;
- tcpControlBits (6): FIN/RST seen;
- initiatorOctets (231), responderOctets (232), initiatorPackets (298), responderPackets (299).

NAT fields use **standard IANA IEs**: postNATSourceIPv4Address (225), postNATDestinationIPv4Address (226),
postNAPTSourceTransportPort (227), postNAPTDestinationTransportPort (228), postNATSourceIPv6Address (281),
postNATDestinationIPv6Address (282), natEvent (230). Biflow pairing uses biflowDirection (239) and reverse
counters via the IANA reverse PEN 29305 (reverseOctetDeltaCount etc.) when gfw v2 exports whole sessions.

## 5. How gdpi/gfw records reach the collector

| Option | Description | Assessment |
|---|---|---|
| **A. Gencore IPFIX templates from the plugin (chosen)** | `gdpi` (and later `gfw` v2) register their own templates through `vnet_flow_report_add_del()` in the same exporter as flowprobe: template 300 "session-context" (5-tuple + vrf + IEs 1,9,10,11,12,15 + NAT IEs) emitted at session create and close; template 301 "app-metadata" (session id + IEs 2–8,16) emitted when classification finalises (and again if it changes). | Standard wire format; third-party collectors see our data; reuses exporter buffering, template refresh and FIB handling; one code path. Export cost sits in the VPP worker at session create/finalise only, not per packet. |
| B. shm/memif ring to the agent, agent merges and re-emits | plugin pushes binary records; agent joins with flowprobe records | Lower VPP cost per record but a second transport and every consumer depends on the agent. Phase-4 optimisation if template-300 export costs > 3% of cycles at 2M sessions/s. |

Join logic in the agent (TEL-03/TEL-06): flowprobe records carry the 5-tuple + interfaces + counters;
template 300/301 records carry the session id and context for the same 5-tuple. The agent keys an
in-memory table on (vrf, normalised 5-tuple) → session context with a TTL of (passive timer + 60 s),
and writes `gencore.flows` rows with the merged fields. Flowprobe rows seen before context arrives are
written with `session_id = 0` and back-filled by the correlation engine when the `sessions` row is built.

## 6. Timers and record layers per tier

| Tier | record | active (s) | passive (s) | template-interval | Expected records/s at target load |
|---|---|---|---|---|---|
| Edge | l3 l4 | 60 | 300 | 20 | ≤ 5k |
| Enterprise | l3 l4 | 30 | 180 | 20 | ≤ 50k (MVP), ≤ 100k (GA) |
| Datacenter | l3 l4 | 30 | 120 | 20 | ≤ 200k |
| Virtual | l3 l4 | 60 | 300 | 20 | ≤ 20k |

`l2` is enabled only when an operator turns on MAC-level visibility for a bridge domain (extra hash
dimensions). Feature direction `both` on every zone interface so each flow is seen on ingress and
egress; the agent dedups by (ingressInterface, egressInterface) pairs.

Sizing: a `flows` row is ≈180 B raw, ≈40–60 B compressed. 100k rec/s ≈ 8.6 G rows/day ≈ 100–150 GB/day
on disk. Enterprise local retention of 30 days would need 3–4.5 TB, so the Enterprise profile keeps
7 days locally and streams to Central; Datacenter sizes NVMe per deployment.

## 7. Decoding in the agent and Central (GoFlow2)

GoFlow2 is embedded as a library (BSD-3). The low-level decoder `decoders/netflow` returns data sets
with `DataField{Type, Pen, PenProvided, Value}`, so enterprise IEs are available regardless of the
built-in producer (which skips PEN fields after offering them to a custom mapper). Two layers:

1. Standard producer `producer/proto` for IANA fields → GoFlow2 protobuf (unchanged for
   third-party exporters in Central, TEL-09).
2. Gencore mapper (our code) that walks each record's DataFields, switches on (Pen == GENCORE_PEN, Type)
   plus the NAT/biflow IANA ids, and fills a Go struct mirroring `gencore.flows`.
GoFlow2's YAML `mapping` (`ipfix: mapping: - field: <id> destination: <name>` with `formatter.protobuf`
custom fields of type `varint`/`string`) is used only for the standalone `goflow2` binary in the lab.
VERIFY: whether mapping items accept a `pen:` key in v2.2.7; not required for our path.

Mapping to `gencore.flows` columns:

| Column | Source |
|---|---|
| ts, flow_start, flow_end | export time; flowStartNanoseconds (156), flowEndNanoseconds (157) |
| device_id | agent identity |
| session_id, rule_id, verdict, in_zone, out_zone, vrf | template 300 (IEs 1, 9, 10, 11, 12, 15) |
| in_if, out_if | ingressInterface (10), egressInterface (14) → names via VPP interface table |
| direction | flowDirection (61) |
| ip_version, proto, src/dst_addr, src/dst_port, tcp_flags | 8/12 or 27/28, 4, 7, 11, 6 |
| nat_* | 225–228, 281–282 |
| packets, bytes | packetDeltaCount (2), octetDeltaCount (1) |
| app, app_category, app_confidence, sni, ja4, dpi_risks | template 301 (IEs 2–8); risk bitmap → names table |
| src/dst_country, src/dst_asn | agent enrichment (TEL-08) |
| exporter | `vpp` for local, exporter IP for third-party |

### As implemented (TEL-03, 2026-11-16)

- Decoding uses `goflow2/v2/decoders/netflow` only (template cache per observation domain,
  NFv9 and IPFIX). A data set that arrives before its template is counted
  (`gencore_ipfix_errors_total{reason="undecodable_set"}`) and the rest of the packet is used.
- Records are classified by content: counters present → flow; Gencore session id plus 5-tuple →
  session context; session id plus application IEs → app metadata. Template ids are not relied on.
- Join: direction-independent (vrf, proto, sorted endpoints) key, so both directions of a flow
  pick up the context exported for the initiator. App metadata that arrives before its context is
  parked briefly and attached when the context arrives. Contexts expire after `ContextTTL`
  (default 6 min) and the table is capped (`MaxContexts`, default 1 M); overflow is counted.
- Gencore fields carried inline on a flow record (gfw v2 whole-session export) take precedence
  over joined context.
- Exporter address 127.0.0.1 / 169.254.255.1 is reported as `vpp`; other exporters keep their IP.
- `ipfix_listen` and `ipfix_pen` live in the agent process config (`telemetry` section); the
  default PEN is the lab placeholder 0xFFFF until OPEN-Q7 is answered.
- Not yet: sFlow, interface index → name resolution from VPP (renders `if<n>` until AGT-03
  provides the interface table), risk-name table versioning against the pinned nDPI release.

## 8. Security

- Export stays inside the appliance (dedicated VRF + netns, link-local addressing, no route to
  customer zones). No IPFIX authentication is needed for the local path; DTLS (RFC 7011 §11) is out of scope.
- Operator-configured external IPFIX export to a customer collector is a separate feature: it
  re-emits from the agent, not from VPP, so zone ACLs apply and PII fields (client_user, sni) can be
  redacted per policy. Third-party ingest in Central binds only to management addresses and rate-limits per source.
- Parser robustness: all template/record decoding runs in Go with bounds checks; fuzz targets for the
  Gencore mapper (SEC-03).

## 9. Test plan

1. Unit: Gencore mapper against golden IPFIX PCAPs (synthetic templates 300/301, truncated/garbled sets).
2. VPP `make test` for gdpi template registration and record emission (QA-02).
3. Virtual lab: flowprobe + exporter via loop0/tap; verify with `tcpdump -i tap-loop0 udp port 4739` and
   `goflow2 -format json`; records land in ClickHouse within 2 × active timer.
4. Performance: 200k rec/s synthetic replay into the agent on ENT-24 with < 0.1% drop (INF-06).
5. Timer semantics: active/passive expiry observed; params-locked behaviour handled by the renderer (remove→set→add).

## Sources

- flowprobe.c (master): <https://github.com/FDio/vpp/blob/master/src/plugins/flowprobe/flowprobe.c>
- flow_report.c (master): <https://github.com/FDio/vpp/blob/master/src/vnet/ipfix-export/flow_report.c>
- IANA IPFIX entities: <https://www.iana.org/assignments/ipfix/ipfix.xhtml> ; PEN application: <https://www.iana.org/assignments/enterprise-numbers/assignment/apply/>
- GoFlow2 mapping docs: <https://github.com/netsampler/goflow2/blob/main/docs/mapping.md> ; example: <https://github.com/netsampler/goflow2/blob/main/cmd/goflow2/mapping.yaml>
