# ADR-0126: Optional Zeek sensor on the VPP mirror, logs in ClickHouse

- Status: accepted
- Date: 2026-12-24
- Deciders: Claude (contractor workspace), per the product owner's standing instruction to settle
  design questions by industry practice
- Implements: IDS-10; builds on ADR-0033 (SPAN mirror), ADR-0036 (EVE spool), ADR-0110
  (retention)

## Context

Suricata (ADR-0004, ADR-0033, ADR-0035) raises alerts and writes a few protocol events. Network
security monitoring adds Zeek's protocol logs: every connection with its state and volumes, DNS,
HTTP, TLS, files with hashes, and Zeek's notices and weirds. Security Onion, Malcolm and
Corelight sensors run Zeek next to Suricata on the same mirrored traffic. Analysts search these
logs during an investigation. IDS-10 asks for an optional Zeek sensor whose logs go to
ClickHouse.

Facts, checked on 2026-12-24:

- **Debian 13 (trixie) has no Zeek package.** `apt-cache policy zeek` shows no candidate; only
  `zkg`, the package manager, is packaged.
- **Upstream publishes binary packages** in the openSUSE Build Service project
  `security:zeek`, including for `Debian_13`. Zeek 9.0 is the current LTS line there
  (`zeek-lts-core` is 9.0.2). `zeek-9.0-core_9.0.2-0_amd64.deb` has SHA-256 `7836dd06…4d19`
  and installs into `/opt/zeek`. It depends on Debian's libpcap, libmaxminddb, libzmq5, libkrb5,
  OpenSSL and zlib, and not on zeekctl.
- **Zeek captures with af-packet or libpcap.** The package was installed in a trixie container.
  - `zeek -N` lists `Zeek::AF_Packet` as built-in.
  - It has no DPDK or memif packet source, so it cannot read gsteer's memif (ADR-0099).
  - As user nobody with only CAP_NET_RAW, `zeek -i af_packet::eth0` captured, and it wrote
    the conn, dns, http and files logs.
- **Licence.** Zeek is BSD-3-Clause (`COPYING` at tag v9.0.2). `COPYING-3rdparty` and the
  submodules list the bundled code:
  - BSD: broker, CAF, spicy, paraglob, libkqueue, IXWebSocket, binpac;
  - MIT: c-ares, prometheus-cpp, cppzmq, RapidJSON (core), doctest;
  - Apache-2.0: highwayhash;
  - BSL-1.0: expected-lite, out_ptr;
  - public domain: SQLite.

  RapidJSON's JSON License ("Good, not Evil") covers its `bin/jsonchecker` test files only,
  which are not in the binary package. The `.deb` carries no licence files.

## Decision

1. **Packets: the SPAN mirror of ADR-0033, into a TAP of Zeek's own.**
   - The VPP renderer creates a TAP tagged `gc:zeek`. Its host end is `gc-zeek` in the
     `dataplane` netns, with no address and no table.
   - It enables SPAN, receive and transmit, from each monitored interface into the TAP. This
     uses the same VPP API and readback as the IDS mirror. The ops are `add-zeek`,
     `add-zeek-mirror`, `del-zeek-mirror` and `del-zeek`.
   - Monitored interfaces are those of `security.zeek.zones`, or of every zone when the list is
     empty. NAT outside interfaces and bridge members are left out, as for the IDS: Zeek then
     sees each connection once, with inside addresses.
   - This works with or without gsteer and with either IPS transport. It needs no new VPP code
     and does not depend on Suricata being configured.
   - A VPP restart recreates the TAP. af-packet stays bound to the deleted interface (ADR-0033
     addendum), so the agent then restarts Zeek, as it does Suricata.
2. **Engine: Zeek 9.0.2 LTS as a separate process**, never linked. The agent writes its
   script and reads its JSON log files, nothing else. It is registered in
   `02-license-policy.md`.
3. **Packaging: upstream's OBS package, pinned.**
   - `engines/zeek/fetch.sh` downloads `zeek-9.0-core_9.0.2-0_amd64.deb`. It checks the
     SHA-256 pinned in `dataplane/VERSIONS` and writes the package to `engines/out`. It also
     downloads `COPYING` and `COPYING-3rdparty` from the v9.0.2 tag (SHA-256 pinned) as
     `engines/out/zeek-licenses/`.
   - The bundle ships both when they are present.
   - We do not build Zeek ourselves: the OBS packages are the project's official binaries, and
     a build takes long and adds nothing.
   - The package is verified in a Debian 13 container only. On GencoreOS and the installer it
     is **unverified** until it is installed there.
4. **Configuration rendered by the agent** (`render.Zeek`, `/etc/gencore/zeek/gencore.zeek`).
   - JSON logs. They are rotated every minute into `rotated/` under the log directory
     (`Log::default_rotation_interval`, `Log::default_rotation_dir`).
   - `ignore_checksums`: the mirror carries VPP's view, where offloaded checksums are not
     filled in, as for Suricata's `checksum-checks: no`.
   - `Site::local_nets` = the monitored zones' subnets, so `local_orig` and `local_resp`
     mean something.
   - Notices come from `validate-certs`, SSH brute-forcing and HTTP SQL injection. File
     hashes come from `hash-all-files` (MD5, SHA-1, SHA-256). Files are not extracted.
   - The agent validates the script with `zeek -a` (parse only) before a commit applies it.
5. **Logs collected:** conn, dns, http, ssl, files, notice and weird. A
   `Log::log_stream_policy` hook vetoes every other stream (x509, packet_filter, dhcp, ssh,
   reporter, …), so they are not written at all.
6. **Collector** (`agent/internal/zeek`): it reads the rotated files in modification-time
   order.
   - It keeps a cursor (file and offset) in `<log dir>/rotated/.cursor` and deletes each file
     once it is read. Rotated files are complete, so no growth check is needed. Delivery is at
     least once, as for the EVE spool (ADR-0036).
   - The unit moves files Zeek leaves unrotated at stop into `rotated/`, before each start
     and after each stop.
   - Unread files beyond 512 MiB are dropped, oldest first, and counted.
   - Each log maps to a ClickHouse table: `zeek_conn`, `zeek_dns`, `zeek_http`, `zeek_ssl`,
     `zeek_files`, `zeek_notice`, `zeek_weird` (migration 012).
   - Every table has the device, Zeek's `uid`, the 4-tuple and `ingested_at`. Strings and
     arrays have bounded lengths. The tables use the drop-newest policy of the other protocol
     tables.
   - Through Central's ingest gateway they are allowed tables as well.
7. **Retention:** 30 days (schema TTL), as the other protocol events. It is the retention data
   set `zeek` (`retention.zeek_days`, ADR-0110).
8. **Resources and sandbox** (`gencore-zeek.service`):
   - `NetworkNamespacePath=/run/netns/dataplane`, `DynamicUser`, and only
     `CAP_NET_RAW` (ambient and bounding).
   - `ProtectSystem=strict`, with the log directory as the only writable path.
   - `MemoryMax=1G`, `TasksMax=64`, `CPUWeight=50`, `Nice=5`.
   - The usual Protect*/Restrict* set and a `@system-service` system-call filter.
   - The interface wait and the leftover sweep run privileged (`+`) with `ip -n dataplane`.
   - Zeek packet processing is one thread, so one CPU at most.
9. **Off by default.** `security.zeek.enabled` turns it on, and `security.zeek.zones` limits
   it. The UI has Threats › Network logs, which shows:
   - the switch and the zones;
   - a status line from `GET /api/v1/security/zeek` (enabled, unit state, interfaces
     mirrored, records and errors);
   - a log view over the tables (`GET /api/v1/analytics/zeek`), filtered by log, window,
     address, port and text.

   The health check `zeek` fails while Zeek is enabled and its unit is not active.

## Alternatives considered

- **Zeek on gsteer's memif.** Zeek has no memif or DPDK packet source (checked above). Writing
  one would be a C++ plugin in a BSD project of someone else, which we would have to maintain.
  Rejected.
- **Zeek on Suricata's capture interface (`gc-ids` or `gc-ips0`).** That interface exists only
  while Suricata inspects something, and only the zones Suricata inspects. With the memif
  transport there is no kernel interface at all. Rejected: Zeek's coverage would depend on IPS
  profiles.
- **Building Zeek from source** (as for Suricata, ADR-0033 §3). Suricata needed a DPDK build
  that Debian does not offer; Zeek needs nothing that the upstream build lacks. Rejected for
  now. If OBS stops publishing for Debian 13, `fetch.sh` can be replaced by a build.
- **zeekctl.** It manages clusters, cron rotation and mail; standalone `zeek -i` with built-in
  rotation is what one sensor needs. It also pulls in Python. Rejected.
- **Tailing the live files** (Filebeat style) instead of the rotated ones. Lower latency, but
  needs inode tracking and truncation handling. Rotation every minute keeps latency at about a
  minute, and conn records are only written when a connection ends anyway. Rejected.
- **The full log set.** It means more disk and more tables than the investigation needs; x509
  is folded into ssl's chain fingerprints. Rejected.

## Consequences

- **Cost.** The mirror makes one more copy of every monitored packet, into a kernel TAP read by
  one af-packet socket. Throughput is bounded like the IDS mirror (ADR-0033): fine for small
  and medium sites, not line rate. No measurement exists yet (**unverified**). Zeek drops when
  it falls behind; its capture loss shows as `missed_bytes` in conn.
- **Duplicates.** A connection between two monitored inside zones is mirrored at both
  interfaces (ADR-0033). Zeek then sees its packets twice. This is documented in the guide.
- **GSO super-frames** on virtual appliances do not fit the 1500-byte TAP (ADR-0033), as for
  Suricata.
- **Tests.**
  - The collector is tested with real Zeek 9.0.2 JSON from a capture made in the container.
  - The migration and the mapping are tested against a real ClickHouse.
  - The renderer is tested, and its output passes `zeek -a` in the container.
  - The VPP ops are tested on the fake data plane.
- **Unverified until a lab run:**
  - the unit's sandbox under systemd: whether Zeek needs more than CAP_NET_RAW in the
    namespace, and whether `MemoryDenyWriteExecute` holds;
  - SPAN into two TAPs on real VPP;
  - throughput.
- **Out of scope:**
  - user Zeek scripts and zkg packages;
  - clustering (several Zeek workers, zeekctl);
  - file extraction;
  - the Intel framework;
  - Central-side Zeek views. The tables reach Central through ingest, but Central has no page
    for them yet.
