# ADR-0064: Live traffic rates per interface and per client (once a second)

- Status: accepted
- Date: 2026-12-08
- Deciders: Claude (contractor team), per the product owner's direction to settle open
  decisions by industry practice

## Context

The customer asked to see the actual speed on the dashboard, every second, and the bandwidth of
every client using the Internet (2026-12-08, first installation on VMware).

What exists measures traffic from **flow records**: flowprobe exports a record per flow when it
ends and every `active_timeout` (60 s) while it lasts; the agent writes them to ClickHouse, and
the dashboard (`GET /analytics/dashboard`, refreshed every 30 s) charts them in buckets of a
minute or more. "Throughput" is the last bucket. That is right for history and wrong for "now":
a long download shows up to a minute late, in 60-s steps, and the last bucket is always
incomplete, so the figure under-reads. Lowering the active timeout to a second would multiply
the records (and the ClickHouse writes) by 60 and still not give a rate per second.

Other firewalls show live rates from counters, not from flow logs: interface graphs from NIC
counters every second (OPNsense's traffic graph, FortiGate's interface bandwidth widget,
MikroTik's interface monitor), and a live per-host table from the data path's own per-host
counters (FortiView real-time, MikroTik Torch, Sophos live connections). The history stays in
the flow store.

## Decision

### 1. Interfaces: the agent samples the VPP stats segment once a second

- A sampler in the agent (`agent/internal/livestats`) reads the interface combined counters
  (bytes and packets, received and transmitted) from the stats segment every second, as long as
  the agent runs. That is a read of shared memory, independent of the 2-s snapshot cache the
  Prometheus exporter and `GET /system/dataplane` share.
- It keeps the last 300 samples (5 minutes) per interface in memory: bits and packets per second
  in each direction, computed from the counter deltas over the measured interval. A counter that
  goes backwards (VPP restarted) restarts the series. VPP's internal interfaces (`local0`, the
  `tapN` host interfaces, memif) are left out; the others carry the configuration's names
  (`wan`, `lan`, VLANs, bonds, tunnels).
- `GET /api/v1/system/dataplane/rates?after=<unix ms>` (system:read) returns the series, only
  the points newer than `after`, so a page polling every second receives one point per
  interface. Nothing is stored: after an agent restart the graph starts empty.

### 2. Clients: gdpi keeps per-client counters, aggregated once a second

The data plane, not the agent, has to count per client: there is no per-address counter in VPP,
and walking the flow tables from the main thread every second would either stall the workers
(barrier) or race their pool growth.

- **Who the client is:** the flow's initiator as gdpi first saw it (on the LAN side, before
  source NAT). Upload is from the initiator, download towards it: the same convention as
  per-client bandwidth limits (ADR-0057).
- **Per worker,** gdpi keeps a fixed-size client table (allocated once at enable, so the main
  thread can read it without a barrier): address, bytes and packets in each direction, active
  flows, last activity and a generation number. A flow caches its client slot and generation;
  each packet adds its length to the slot's counter (one more counter update on a path that
  already updates the flow's). A slot idle for 60 s with no active flow is freed by its worker;
  the generation tells a flow its cached slot has been reused.
- **Once a second,** a process on the main thread sums the workers' tables per address (reading
  each slot under its generation, so a slot reused mid-read is skipped), and computes each
  client's rates over the measured interval.
- **API:** `gdpi_client_dump` returns the clients sorted by current total rate, up to a limit
  (1000 at most), with rates, totals and active flows.
- The agent serves `GET /api/v1/analytics/live/clients` (analytics:read): the top clients with
  their rates, enriched with the host name and user the agent knows for the address, plus the
  last two minutes of each one's rate for a sparkline. With `local=1` (the UI's default) only
  addresses in the subnets of interfaces that do not source-NAT are listed, so connections opened
  from the Internet to a port forward do not appear as clients.

### 3. Pages

- Dashboard: a live card with the current throughput and a five-minute graph per interface
  (download = received on the WAN), updated every second; and "Top clients now".
- Clients: a "Live" view, the table of clients by current rate with a sparkline, updated every
  second, each row leading to the client page and its history.

## Limits (documented in the guide)

- Per-client rates need DPI on (gdpi) and cover IPv4, like bandwidth limits.
- The table has a fixed size per worker (default 16384 clients); beyond that, new clients are
  not counted live (a counter shows how many were refused). Their history is still in the flow
  store.
- Rates are averages over one second; bursts shorter than that are smoothed.

## Consequences

- The dashboard's throughput is the real rate within a second; the minute charts keep the
  history.
- One more counter update per packet in gdpi, and about 1 MB of client table per worker.
- A browser polling once a second costs one small API request per second per open page.

## Alternatives considered

- **Shorter flow export timeouts:** 60 times more records for a still-coarse rate.
- **A server push (SSE/WebSocket) instead of polling:** the agent's API has no streaming
  endpoint for data yet; a 1-s poll of a few hundred bytes is simpler and survives proxies. Can
  be revisited with Central's live views.
- **Per-client counters in the stats segment** (VPP's per-interface style): the segment is
  meant for fixed indices; client addresses come and go.

## Addendum 2026-12-28: IPv6 clients

ADR-0170 §4: gdpi counts IPv6 clients too.

- An IPv6 client on the appliance's networks is counted by its MAC address, so its temporary
  addresses add up to one client. One behind a router is counted by its address.
- `gdpi_client_details` carries the address of either family and the MAC address.
- The API's live clients list one row per device: the IPv4 address with the device's IPv6
  addresses in `ipv6`.
