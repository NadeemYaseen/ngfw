# ADR-0032: gdpi stage 1: nDPI in the VPP graph, results exported over IPFIX

- Status: accepted
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0005 decided that DPI runs as a Gencore VPP plugin, `gdpi`, which links nDPI dynamically.
ADR-0031 pinned nDPI 5.0. This ADR records how stage 1 of the plugin works, and how its results
reach the flow records (ADR-0029) and the dashboards.

Constraints found while building it on VPP 26.10:

- **Out-of-tree builds work.** `vpp-dev` ships VPP's CMake package (`add_vpp_plugin`, API
  generation), so plugins build without a VPP source tree: `dataplane/Dockerfile.plugins`.
- **The generic template callback cannot write enterprise IEs.** VPP's IPFIX exporter takes
  reports from plugins, but `vnet_flow_rewrite_generic_callback` writes only IANA field
  specifiers. The Gencore IEs (06-ipfix-design.md §4) are enterprise-specific.
- **Placement needs care.** With nat44-ed as an output feature (ADR-0028), inside addresses are
  visible on the inside interfaces in both directions. On the outside interface, inbound traffic
  is still addressed to the WAN address.

## Decision

1. **Placement.**
   - Two feature nodes: `gdpi-ip4-input` on `ip4-unicast`, after the ACL, and
     `gdpi-ip4-output` on `ip4-output`, after the ACL.
   - Both are enabled per interface on the same set as flowprobe: every data-plane interface
     except NAT outside interfaces. Each flow is therefore seen in both directions with inside
     addresses.
   - The input node marks the packets it inspected (buffer flag `VNET_BUFFER_F_AVAIL9`). The
     output node skips marked packets, and the exporter's own packets
     (`VNET_BUFFER_F_FLOW_REPORT`). So LAN → DMZ traffic with gdpi on both interfaces is
     inspected once.
   - The renderer programs it (`OpAddDPI`/`OpDelDPI`, state `DPI`) unless
     `security.dpi.disabled`. If VPP has no gdpi plugin, the readback says so (`NoDPI`) and DPI
     is skipped with one warning, instead of failing the commit.
2. **Flow state.**
   - Each thread has one nDPI detection module, a pool of flows, and a 16-byte bihash keyed by
     the direction-independent 5-tuple.
   - A flow is classified from its first packets. Classification ends when nDPI reports
     `CLASSIFIED` or `MONITORING`, or after `max-packets` (default 32) via `ndpi_detection_giveup`.
   - Then the nDPI flow state is freed. The flow keeps app, category, host (SNI, HTTP host),
     risk bitmap and counters, and its later packets cost one lookup.
   - Expiry runs every 2 s from a process node under the worker barrier, with an idle timeout
     (default 120 s).
   - Sizing: `flows-per-thread` (default 65536). New flows beyond it are counted as not tracked.
3. **Results leave over IPFIX, joined by the agent.**
   - gdpi adds its own report to IPFIX exporter 0, so it reaches the same collector as flowprobe.
     It uses observation domain 2 and source port 4740, so its templates never collide with
     flowprobe's (domain 1).
   - The template callback writes enterprise field specifiers under the configured PEN
     (`gdpi { pen }`). The default is the lab PEN 0xFFFF, as in the agent, until IANA assigns one
     (Q7).
   - One record per classified flow, sent when classification ends:
     - the initiator's 5-tuple;
     - a session id (thread index << 56, then a counter);
     - app id, app name ("TLS.YouTube"), category, confidence (100 DPI, 50 guess, 0 none);
     - SNI or host, risk bitmap, DPI state.
   - The agent decodes it as a session context that carries app metadata, and joins it to the
     flowprobe records by the 5-tuple (`putContext`). The `flows` table then carries `app`,
     `app_category`, `sni` and `dpi_risks` for both directions, and the existing dashboards
     group by app.
4. **API.** `gdpi.api` has `gdpi_enable_disable` and `gdpi_interface_dump`, for the renderer and
   its readback. The CLI `show gdpi [flows]` is for engineers. Per-application counters through
   the API and stats segment are DPI-03 follow-ups.
5. **nDPI is initialised in its plain LGPL form** (5.0 has no licence modes, ADR-0031). It is
   built unmodified and shipped as `gencore-libndpi` with the LGPL text and the exact source
   reference.

## Alternatives considered

- **The agent polls a flow dump over the binary API and joins it itself.** No IPFIX code in the
  plugin, but it needs a polling loop and races flow expiry, and it would duplicate the context
  join the collector already has. IPFIX is also the designed path (06 §4).
- **gdpi on input only, on every interface including NAT outside.** On the outside interface,
  inbound packets still carry the WAN address before out2in, so the two directions of a flow
  would get different keys.
- **A separate record template for context and for app metadata (as 06 §4 sketches for
  gfw v2).** That means two templates and two records per flow for no gain. One record with
  both is simpler. The collector accepts both shapes.

## Consequences

- Demo B part 1 works end to end:
  - `tools/demo/demo-a.sh apps` sends real TLS (SNI) and HTTP sessions, classified as
    TLS.YouTube, TLS.NetFlix, TLS.Github, TLS.Zoom and HTTP.Wikipedia;
  - they reach ClickHouse with category and SNI.
- **Limits that remain (follow-ups):**
  - **Threads.** Both directions of a flow must reach the same thread, which is true with one
    thread, or with symmetric RSS or handoff. Multi-worker correctness and performance are
    DPI-07.
  - **IPv6** is not inspected yet (flowprobe is ip4-only too, ADR-0029 §4).
  - **Chained buffers.** nDPI sees only the first buffer of a chained packet.
  - **App-based policy** (DPI-04): the classification is not yet in buffer metadata, and gfw does
    not consult it.
  - **DNS** classification needs the response. A query without an answer stays "inspecting"
    until it expires, and it is not exported.
- CI builds the plugin packages after VPP (`dataplane.yml`, job `build-plugins`). It also checks
  that the committed Go binding's CRC matches `gdpi.api.json`.

## Addendum 2026-11-26: flow-owner handoff for multiple workers (DPI-07)

- **Measured.** The KVM lab appliance runs VPP with two workers on DPDK. With gdpi as decided
  above, the two directions of each HTTP flow landed on different workers (`show gdpi flows`:
  the request half on thread 1, the response half on thread 2). Each half stayed "inspecting",
  and nothing was classified.
- **Decision.**
  - Each flow has an owner worker. The owner is picked by a hash of the direction-independent
    5-tuple key (`gdpi_owner_thread`), so both directions have the same owner.
  - A packet that arrives on another thread is handed to the owner's instance of the same node,
    through a VPP 26.10 handoff queue (`vlib_handoff_alloc_queues`, one per node). This happens
    before the node calls `vnet_feature_next`, so on the owner the packet continues on the
    feature arc exactly as if it had arrived there.
  - Packets the output node skips (already inspected, or IPFIX exports) and non-IPv4 or
    non-L4 packets are not handed off.
  - Without workers nothing changes. Counters: `handoff` and `congestion_drop` (queue full).
- **Rejected: a separate handoff feature node in front of gdpi.** With feature arcs, the next
  index that the target node reads would be relative to the handoff node. Handing off to the
  same node avoids that.
- **Result.** The lab smoke test classifies HTTP.Wikipedia with two workers, and no flows stay
  "inspecting".
- **Cost.** Inspected packets on a non-owner worker cross threads once per node. On the lab,
  iperf3 with the mirror and gdpi on measured 5.7–5.9 Gbit/s, against 9.2 without them.
  That is a nested-KVM number and splits no costs, so it is not a performance claim. The real
  measurement is PERF work on hardware.
