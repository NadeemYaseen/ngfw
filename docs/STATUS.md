# Project Status Log

Update at the end of every working session. Newest entry first.

## Current snapshot (2027-01-02)

- **Releases:** 0.0.1 delivered 2026-12-02 (tag `v0.0.1`). 0.0.2 (tag `v0.0.2`, bundle sha256
  `14eaff38…`) runs at the customer's site on a VMware VM (VMXNET3), installed on
  2026-12-08/09 with two hand patches to the installer. 0.0.3 released 2026-12-31 (tag `v0.0.3`
  on `release-0.0.3`, bundle sha256 `e5c4da8c…`, unsigned with SHA-256 by the owner's decision
  of 2026-12-29). **0.0.4** (TLS inspection, DPI-10) released 2026-12-31 (tag `v0.0.4` on 34d44e1, bundle
  sha256 `ce6c20ce…`), every lab run passed. **0.0.5** (IPDR) built 2027-01-02 (tag `v0.0.5` on
  7fdd5bd, bundle sha256 `def97aaa…`), lab runs passed; not pushed yet, CI has not seen it.
- **Where the roadmap is:** M1 to M3 are built, and most of M4's session engine too. What is
  left is mostly lab, device, cloud-account, hardware and third-party runs. ADRs 0001–0183.
- **Task table** (`docs/plan/03-tasks.md`, 178 tasks): 136 done, 30 doing, 11 todo, 1 blocked
  (LAB-01: no reference hardware will be bought, OPEN-Q2). Per milestone, generated:
  `docs/plan/12-remaining-work.md` (`make remaining-work`; CI checks it is current).
- **Documents:** every feature with its release and guide section: `docs/guide/features.md`.
  The guide is for 0.0.4. Log entries before 2026-12-25: `docs/archive/`.
- **Quality:** PERF-05 soak passed in the virtual lab (59.3 h re-soak on the 0.0.2 bundle,
  2026-12-15). CI green on 643af41 (ci and live). Hardware performance numbers do not exist;
  KVM-lab numbers are marked unverified.
- **Next:** push 0.0.5 and watch CI; deliver it; then the runs listed in `12-remaining-work.md` §4.

## 2027-01-02: 0.0.5 built and lab runs passed

- **Bundle** `/root/work/release/gencore-ngfw-v0.0.5.tar.gz`, sha256
  `def97aaade927b307a65a9cfc6a3240a59d84d215b950ead10906859ed657aa2`, built from 7fdd5bd (local
  tag `v0.0.5`) with the same VPP packages, plugins and Suricata as 0.0.4. Two earlier builds of
  this day must not be used (`312151ce…`, `25dd1675…`).
- **Lab runs on this bundle** (`/root/run-005.sh` and `/root/run-005c.sh` on the lab host, logs
  `/root/r005-*.log`): fresh install (twice), feature checks, TLS inspection, upgrades from
  0.0.4, 0.0.3 and 0.0.2 on VMware hardware with rollback, HA failover, and the new
  `ipdr-check.sh`: all passed. The IPDR check failed twice before its last, complete pass,
  through mistakes of the check itself: it asked 4 s after a restart, within the lookup's
  tolerance of 2 minutes, and 8 ms before the connection existed.
- **Defects the lab found, all fixed:**
  - An upgrade set the retention of records back to the installation's periods (also in
    released versions).
  - Suricata kept running without rules when it started while a ruleset was being checked (also
    in released versions; the lab's 0.0.3 installation showed it).
  - IPDR lookups failed on ClickHouse 25.8. CI now tests 25.8.33.6 besides 26.8.75.5.
  - A translation without a recorded end outlived a restart of the data plane or an earlier
    installation, so an answer could list the wrong subscriber (ADR-0183 addendum).
- **Known:** the NAT log page (not IPDR) still shows a translation as open after a restart of
  the data plane.
- **Not done:** the appliance at the site, real MikroTik and Juniper routers, a ClickHouse cluster.
- **Next:** push master and the tag, watch CI, deliver 0.0.5.

## 2027-01-01 (later): the IPDR portal built (ADR-0183, IPDR-01 to IPDR-12)

- **Built:** lookups, cases, signed reports and a portal with its own sign-in on the appliance
  (A), the same in Central over a tenant's fleet (B), and records of MikroTik, Juniper and other
  routers in Central (C), with generated router configuration and a storage calculator. This
  also closes the gaps of our product that the comparison below found.
- **Measured** on the development machine, ClickHouse beside Central: 137,000 syslog messages a
  second over TCP and 20,000 over UDP without loss, 0.02% lost at 60,000 over UDP
  (`tools/ipdr-load`); no loss while the
  database was paused for 20 s at 30,000 a second; a lookup in 4 million records 0.1 s; about 19
  bytes of disk per stored start or end of a connection.
- **Changed behaviour:** operators and auditors lost the NAT log (release notes).
- **Not done:** no real MikroTik
  or Juniper router; not run on a ClickHouse cluster; network owners (ASN names) are not shown.
- **Next:** push and watch CI, then a 0.0.5 bundle and its lab runs.

## 2027-01-01: an IPDR portal studied and compared

- Read the owner's IPDR (CGNAT compliance) portal in full, in two passes, and compared every
  capability with our product: `docs/research/03-ipdr-portal-comparison.md`. Nothing was built.
  The owner allows its code to be reused; it is Python, so logic is ported to Go and React.
- **Found in our product:** the NAT log page and CSV omit the user the API returns, are cut at 100
  rows without saying so, and the CSV does not neutralise formulas; the user and destination are
  lost after 90 days while NAT events are kept 180; CGNAT answers give no user; past CGNAT
  mappings depend on the rotating audit log; logins are not stored; lost IPFIX messages are not
  noticed; every role can search the NAT log.
- **Next:** the owner decides on steps A (appliance), B (cases in Central) and C (other
  vendors' routers) of that document; then tasks and an ADR.

## 2026-12-31 (release): 0.0.4 lab runs passed

- **Bundle** `/root/work/release/gencore-ngfw-v0.0.4.tar.gz`, sha256
  `ce6c20ce947eed423580f4617aeb6fc7a507bec13ef5a03a004238656958fdad`, built from 34d44e1
  (local tag `v0.0.4`) with the VPP packages of 9a72662 and the CI plugins of f0e378e (no
  data-plane change since), Suricata 8.0.8-4. No Zeek package, as in 0.0.3.
- **Lab runs, all passed** (`/root/run-004.sh` on the lab host, logs `/root/r004-*.log`):
  - fresh install with the smoke test (CPU isolation included);
  - the feature checks;
  - the TLS inspection check, the IDS/IPS section included;
  - upgrade from 0.0.3, forced rollback included;
  - upgrade from the site's hand-patched 0.0.2 on a VMware-like VM, forced rollback included;
  - HA failover on two 2 GB nodes.
- **CI:** green on da36c37 (ci and live) and 34d44e1 (ci; docs-only, no live run).
- **Released:** the owner pushed master and the tag `v0.0.4` on 2026-12-31.

## 2026-12-31 (late night): documents brought up to 0.0.4; roadmap regenerated

- **Feature list** (`docs/guide/features.md`): rewritten to cover every feature from 0.0.1 to
  0.0.4 (about 130 rows, by area), with the release that brought each and its guide section.
  The rows marked "next" are now 0.0.3; TLS inspection is 0.0.4; stale notes (IPv4 only,
  captures not encrypted) corrected.
- **Guide:** new 7.7 (firewall engine v1/v2, ALGs) and 10.15 (Central reports, alert rules,
  flow sources, sign-in); zone flood protection (7.1), NAT64 with DNS64 (7.4: the guide still
  said NAT64 was refused), OSPF BFD (6.2), dashboard countries and sessions (9.1), the metrics
  endpoint (10.1); section 1 overview extended; limits (12) corrected (updates, capture
  encryption, HA testing, NAT64, DPI memory budget). Guide version 2026-12-31, for 0.0.4.
- **Release notes:** a 0.0.4 section (TLS inspection, decrypted traffic to the IDS/IPS, limits,
  not yet verified). No "Fixed" entries: the fixes since 0.0.3 are in code 0.0.3 did not have.
- **Roadmap:** `tools/plan/remaining-work.py` generates `12-remaining-work.md` §1–3 from
  `03-tasks.md` and the delivery plan (`make remaining-work`, CI `docs` job checks it); §4, what
  the open work waits for, rewritten. FW-11's row had lost its phase cell. The delivery plan
  (§1, §4, §6, §8, §9), the roadmap's "Where we are" and milestone states, and the end of
  `03-tasks.md` (superseded delivery sequences replaced by a pointer) brought up to date.
- **STATUS:** the snapshot rewritten; the old-format log (to 2026-12-25) moved unchanged to
  `docs/archive/STATUS-to-2026-12-25.md`.
- **CI:** da36c37 pushed (TestLiveFloodProtection fix); its CI run was in progress.

## 2026-12-31 (night): CI failures after the TLS pushes, fixed

- **ci/go, `TestProxyCopiesExchanges` (-race):** over HTTP/2 the copy of a POST had an empty
  body when the server answered without reading it. Fixed in c300ab4: after the exchange the
  proxy reads what the client sent, up to 256 KiB and 2 s.
- **ci/go, `TestInstallerEnablesAgentPlugins`:** the new `ip6_nd` binding was not in the
  installer's binding-to-plugin map; it is VPP core (""). Missed locally because `./tools/...`
  was not in the test run; the whole `./...` is run from now on.
- **live, `TestLiveConformanceIPv6` with gfw v2 in shadow mode:** reproduced on the dev VPP
  only after `TestLiveTLSSteer`. That test's cleanup left h2's route to the LAN
  (`2001:db8:1::/64 via 2001:db8:64::1`), which took the conformance test's replies. Its
  cleanup now removes its routes. A test defect, not a product one.
- **`TestLiveFloodProtection`, found in the local run of the live sequence:** it failed after
  other tests, and on every back-to-back repeat. The sessions h1 still held counted, correctly,
  against the 4-per-source limit. The test now closes h1's sessions before its first probe and
  before the per-source burst, and wants exactly 4 of 8 (was 3 or 4). 10 of 10 repeats pass;
  the whole `TestLive` sequence (65 tests) and the v2-shadow conformance pass on the dev VPP.
- **CI watchers:** two of mine had a quoting error, retried until the public GitHub API's
  hourly limit was spent, and reported nothing. Polling now goes through a script file.

## 2026-12-31 (evening): decrypted HTTPS to the IDS/IPS (DPI-10's last follow-up, ADR-0182)

- **What it does:** the proxy sends Suricata a copy of each decrypted exchange, just after it.
  - The copy is plain HTTP/1.1 on a synthesized TCP connection, with the client's real address
    and port and the server's address, on port 80.
  - It travels as VXLAN over loopback to `gc-tlscopy`, a kernel device in the data-plane
    namespace that Suricata captures. The frames are addressed to another MAC, so the kernel
    drops them after the capture point and they never reach the network.
  - The proxy needs no new privilege. The agent keeps the device, and a dummy `gc-tlssink`,
    with the proxy's TAP.
  - Suricata captures it in the mirror transport (IDS) and the gsteer TAP pair (an IPS pair
    echoing into `gc-tlssink`). Not with memif, where the proxy sends nothing. Suricata now
    restarts when its capture interfaces change, as a reload does not reopen them.
  - The agent restores port 443 on the copy's events. Alerts are recorded as allowed and
    tagged `gencore_source: tls-inspection`. Suricata's HTTP records of the copy are not
    stored (the proxy logs them), and without `log_urls` URLs, file names and payloads go.
  - A drop rule on the copy ends the real connection through alert-driven blocking (gdpi),
    whatever the profile's block policy.
- **Checked:**
  - unit tests (frames, TCP, rendering, the proxy over HTTP/1.1 and HTTP/2, records, blocking,
    devices as root), lint, gofmt, schema, markdownlint;
  - `TestLiveTLSCopySuricata`: the packaged Suricata 8.0.8, mirror and gsteer, IPv4 and IPv6.
    It found two defects, fixed before the commit: the copy needs ACKs within the 64 KiB
    window, and a drop rule ends Suricata's inspection of the flow, so the test's drop went
    last;
  - the lab appliance on dev bundle v0.0.2-400-g42e3347 (Suricata inline, ET Open, 53,333
    rules): the TLS check with its new IDS section passed twice. A decrypted request matching
    a lab alert rule reached the analytics with port 443 and action allowed, and a drop rule
    ended the real connection. The first attempt failed on the script, not the product
    (`ip -n` without sudo, then a reload wait that matched an earlier run's log line), and
    the script was fixed;
  - throughput with the copy on (lab VM, 2 vCPU): 3,159 Mbit/s decrypted (3,331 without the
    copy), 470 new decrypted connections/s (654), no errors. Whether the proxy dropped any
    copies under that load was not measured.
- **Also:** the `dataplane/out` switch to the CI plugins of f0e378e (0a582b5), and HANDOVER's
  next-free ADR number (0183).
- **Commits:** cef4eee, b385875, bc56847, 0a582b5, 42e3347 and this entry's docs commit, all
  unpushed.
- **Next:**
  - TLS inspection is complete apart from two smaller follow-ups: the IPv6 upstream on the
    policed host path (no NAT66) and the copy with the memif transport;
  - the lab appliance runs dev bundle v0.0.2-400-g42e3347 with its original configuration;
  - the dev VPP container `gc-vpp` (CI plugins) is still up.

## 2026-12-31 (later): pushed; TLS inspection over IPv6, throughput measured and fixed

- **Pushed by the owner:** master (to f0e378e), `release-0.0.3` and the tag `v0.0.3`. CI for
  f0e378e (dataplane, engines, ci, live) was queued at the time of this entry; no result yet.
  No workflow run was listed for the tag's commit.
- **DPI-10 follow-up: IPv6** (ADR-0181 addendum 2026-12-31):
  - the TAP gets a fixed unique-local /126 (`fd67:6374:6c73::1` VPP, `::2` the proxy);
  - the proxy's table gets an IPv6 default route, and gdpi's tier-0 link carries IPv6;
  - the policy routes pair each source with its own family;
  - the namespace translates IPv6 with `dnat ip6 to [fd67:6374:6c73::2]:8443` (a redirect could
    pick the link-local address), and the replies get their IPv6 source rule. The agent's
    kernel rules now include IPv6 source rules;
  - router advertisements are suppressed on the TAP. VPP sent none in four minutes on the dev
    VPP, so this is a guard; it uses the new `ip6_nd` binding;
  - the proxy listens on both addresses and reads the IPv6 original destination;
  - validation accepts IPv6 sources (the warning `sec.tls_ipv6` is gone) and refuses
    IPv4-mapped ones.
- **Checked:**
  - unit tests, lint, gofmt, schema and markdownlint pass;
  - live on the dev VPP (CI VPP 9a72662 with the local plugins): `TestLiveTLSSteer` v1 and v2
    decrypt over IPv4 and over IPv6 with no default route through the TAP. `TestLiveWAN*`
    (IPv4 and IPv6) and `TestLiveOpenVPN` pass with the IPv6-capable rule code;
  - not run on the lab appliance yet (its check script covers IPv4 only).
- **Mistake in this session, repaired:** a nested heredoc ran fragments of a test script on the
  dev box's host. It added an IPv6 rule `from fd67:6374:6c73::2 lookup 102` and an nft table
  `inet gctls`, both inert here. Both were removed, and the host routes were unchanged. Edit
  scripts now go into files first.
- **CI for f0e378e:** dataplane, engines, ci and live all succeeded (the gdpi tier-0 change is
  now CI-built). `dataplane/out` now holds that CI build (run 52937974371, downloaded by the
  owner); the local build moved to `/root/work/.dataplane-out-local-20261229`. TestLiveTLSSteer
  (v1, v2; IPv4 and IPv6) passes on the dev VPP with the CI plugins.
- **Throughput measured, and a defect fixed** (ADR-0181 second addendum, b385875):
  - first run on the lab VM (2 vCPU): decrypted and bypassed HTTPS under 30 Mbit/s against
    5.3 Gbit/s without inspection. The proxy's connections to servers were the host's, and
    control-plane policing dropped their replies (`ip4-punt-policer drop` rising);
  - fix: when source NAT translates every IPv4 default-route egress, the proxy dials IPv4
    servers from its TAP address, so the connections are VPP transit traffic. The agent
    answers the proxy over its socket (op `upstream`) from the applied state. With gfw v2 the
    TAP is a zone `gencore/tls-inspection`. IPv6 keeps the host path;
  - after the fix, on a dev bundle (b385875) upgraded onto the lab appliance:
    3,331 Mbit/s decrypted, 3,527 bypassed, 4,902 without inspection; 654, 948 and
    919 new connections/s; no errors. The proxy used 0.62 cores (bulk) and 1.01 (handshakes).
    These are lab VM figures, not hardware ones;
  - the lab check passed again on that bundle, and 169.254.45.2 does not show as a client in
    the analytics;
  - new: `tools/lab/tlsload` (lab tool), `TLS_PERF=1` of `tools/lab/tls-inspection-check.sh`.
    Also fixed in that script: its cleanup's `pkill -f` matched its own remote shell, so the
    rest of the server's cleanup never ran.
- **Seen, not investigated:** the analytics' client list holds 198.51.100.11, the lab's
  "Internet" server, also from the run without inspection.
- **Next:**
  - DPI-10 follow-up: the decrypted requests to the IDS/IPS (needs an ADR: the proxy has no
    capabilities, and Suricata captures a mirror TAP or VPP's memif).

## 2026-12-31: 0.0.3 lab runs passed; TLS inspection (DPI-10) finished and passed on the lab appliance

- **0.0.3: every lab run passed** (bundle `e5c4da8c…`):
  - fresh install with the smoke test;
  - upgrade from the site's hand-patched 0.0.2 on a VMware-like VM, forced rollback included;
  - HA failover on two 2 GB nodes;
  - the feature checks on a fresh install. Run 3's feature run had failed only because the lab
    runner did not pass the install.conf; the lab host rebooted during the rerun, and the
    rerun passed.

  It is ready for the owner to push `release-0.0.3` and the tag.
- **DPI-10 TLS inspection is built** (ADR-0181 accepted):
  - **Namespace side:**
    - dpfilter redirects HTTPS arriving on the proxy's TAP to the proxy and accepts it there
      only (checked with `nft -c`);
    - the proxy's replies are routed back through the TAP by its source address. The spike
      used a socket mark, which needs CAP_NET_ADMIN; the source address does not.
  - **`gencore-tlsproxy.service`** (`gencore-agent tlsproxy`): a dynamic user with no
    capabilities and the system call filter; configuration and CA come as credentials. The
    proxy asks the agent for names' web categories (cached) and sends its records, over
    `/run/gencore/tlsproxy/agent.sock` (group `gencore-tlsproxy`, image ID 982).
  - **Inspection CA:** one secret-store entry, made on first use. It can be imported with its
    chain or renewed (API and UI, audited) and is protected from the generic secrets API. A
    change re-renders, which restarts the proxy with it.
  - **Log:** ClickHouse migration 021 `web_requests` (retention set web, Central ingest),
    `GET /api/v1/analytics/web/inspected` (its queries checked against ClickHouse 26.8), and its
    view. The path and query are kept only with `log_urls`.
  - **UI and guide:** Policy › TLS inspection (the notice must be accepted before it turns on),
    and guide section 7.6. An IPv6 source is a validation warning, since it is not steered yet.
- **Lab:** `tools/lab/tls-inspection-check.sh` passed on the lab appliance, after an upgrade from
  0.0.3 to a master bundle (`/root/work/release-dev/gencore-ngfw-v0.0.2-394-g6f173e4.tar.gz`,
  with gdpi built locally):
  - an unverified server gets the block page;
  - a decrypted request arrives, with its full URL logged;
  - a bypass domain is passed through with the server's own certificate;
  - QUIC is dropped;
  - the proxy runs unprivileged.

  Found on the way and fixed: the CA's name said "TLS inspection CA" twice.

  The check's first run failed only because the lab client's default route is its management
  link. The check now routes the test address through the appliance.

  A first dev bundle had failed to upgrade (add-flowprobe IP6 "already exists") and rolled
  back by itself. Cause: it was built from an older VPP package set than 0.0.3's, which is not
  a product defect. The rebuilt bundle with 0.0.3's VPP upgraded cleanly.
- **Next:**
  - the owner pushes master, `release-0.0.3` and the tag `v0.0.3`. CI then builds the gdpi
    tier-0 change, and `dataplane/out` goes back to CI-built plugins before the next bundle;
  - DPI-10 follow-ups: IPv6, the decrypted requests to the IDS, throughput;
  - the rest of the roadmap per `docs/plan/11-delivery-plan.md`.

## 2026-12-29 (later): 0.0.3 lab defects fixed, release branch; TLS inspection (DPI-10) started

- **0.0.3 lab run 1** (bundle `1272d7af…`):
  - **Upgrade from the hand-patched 0.0.2 on a VMware-like VM:** passed, rollback included.
  - **Fresh install:** failed. Suricata's unit listed its MPM cache in `ReadWritePaths=`, and
    systemd sets the namespace up for the `ExecStartPre=` step that creates it (status
    226/NAMESPACE). Upgrades had the directory. Fixed with `-` (package 8.0.8-4). The GeoIP
    unit had the same flaw and now uses `StateDirectory=`.
    `TestWritablePathsExistOrAreOptional` guards both.
  - **HA:** failed. On the 2 GB node the kernel's OOM killer took the agent, whose sessions
    went with it (401). Cause: `pkg/authn` hashed an Argon2 dummy password at package init,
    64 MB and 70 ms in every process of the binary (agent, privd, capd, setup). Now made on
    first use: 94 MB to 29 MB per process.
- **Lab run 2** (bundle `b73e2a3a…`): fresh install failed. `setup initial-config` logged in
  before the agent's API listened (the health check answers first; the old curl had the same
  race). It now retries for up to 90 s while the API cannot be reached.
- **Release branch `release-0.0.3`** (worktree `/root/work/ngfw-rel`): df09290 plus the
  setup fix (22ffcb5). master carries DPI-10 work, which must not ship half-built (its
  `tls_inspection` setting would steer HTTPS to a proxy that does not run yet).
  - The local tag `v0.0.3` is on 22ffcb5.
  - Bundle `/root/work/release/gencore-ngfw-v0.0.3.tar.gz`, sha256 `e5c4da8c…dac`, built
    with the CI plugins of 9a72662 and Suricata 8.0.8-4.
  - Lab run 3 is running.
- **DPI-10 TLS inspection (ADR-0181, proposed).** The owner asked for it to be planned and
  started.
  - **Proxy core:** `agent/internal/tlsproxy`, tested and fuzzed.
  - **gdpi tier-0 links:** policy routes only, gdpi API 0.18.0. Built locally; not CI-built
    yet.
  - **`security.tls_inspection`:** configuration, validation and schema.
  - **Renderer:** the proxy's TAP, table and route, gdpi's link, and the route entries.
    Inspected clients' QUIC is dropped.
  - **Not yet:**
    - the namespace side (TPROXY, mark rules, dpfilter);
    - the proxy's unit and sandbox, and CA management with the secret store and API;
    - the live spike on the dev VPP, the UI, the URL log table and the guide.
  - Open question for the spike: whether gfw v2 passes the client leg's replies coming back
    through the TAP, or whether they should go through linux-cp.
- **Next:**
  - lab run 3: on a pass, ask the owner to push master, `release-0.0.3` and the tag;
  - the DPI-10 namespace side and the live spike;
  - the CI build of the gdpi change.

## 2026-12-29: VPP upgrade check (DP-10), gfw v2 UDP timeout fix, HA sync at scale (AGT-11, DP-22), Tor exit feed (ENG-05), image scan triage (SEC-07), HCL on the docs site (DOC-01)

Scope as set by the owner: everything except TLS inspection (DPI-10) and what needs hardware.

- **DP-10: VPP upgrade procedure** (`docs/plan/14-vpp-upgrades.md`) and
  `tools/vpp-upgrade-check.sh`. The check applies our patches to a candidate tag, reads its
  DPDK version and lists the bound APIs that changed.
  - Against v26.10 (pinned): all 21 patches clean, no binding changes.
  - Against VPP master: 11 of 20 patches conflict and 24 bound APIs changed. That is the work
    of the next upgrade.
- **gfw v2 defect fixed (FW-08, ADR-0130 addendum).** The tenant chain ran SFDP's TCP check on
  UDP packets too. It read payload byte 5 as TCP flags, and a "FIN" there gave the session a
  0 s timer. TCP sessions alone get the check now (`TestLiveGfwV2UDPTimeout`). v2 was not in
  0.0.2, so there is no Fixed release note.
- **AGT-11: HA session sync at scale (ADR-0180).**
  - New connections come from a `since` filter (gfw.api 0.7.0), and a refresh pass is paced
    over 30 s.
  - Messages are packed: 62 B a connection instead of 224 B, after the peer's ack says it reads
    them.
  - Measured on the dev VPP (`TestLiveSessionSyncScale`): the new-connection query takes about
    2.5 ms on 160,000 sessions.
- **DP-22: NAT sessions synced the same way (VPP patch 0021, ADR-0180 addendum).**
  - `nat44_ed_ha_session_v2_dump` pages by worker and index and filters on the creation time
    nat44-ed already keeps.
  - On 154,022 sessions: 1.8 ms for the new-session query and 0.9 ms a page, against 84 ms for
    the whole dump.
  - Verified with the nat plugin built out of tree. The CI VPP build carries 0021 from the next
    dataplane run.
  - The agent falls back to the whole export, paced, on a data plane without 0021.
- **ENG-05: Tor exit addresses as a signed feed.**
  - Source: Tor Metrics CollecTor's TorDNSEL exit lists, CC0. The bulk list on
    check.torproject.org states no licence, so it is not used.
  - The parser reads TorDNSEL format; `gencore-release feeds --tor-exits tor-exits` signs the
    newest list.
  - Checked on the real list: 1,344 addresses, as many as the bulk list.
  - ADR-0088 addendum, licence register, guide 7.2.
- **SEC-07: the first image scan triaged** (`docs/security/triage-2026-12-29-image-scan.md`).
  - 63 critical and 447 high findings, none critical reachable on an appliance: unused kernel
    filesystems, curl features nothing uses, no Perl or Python service, no kernel xfrm policies.
  - GencoreOS now blocks the cifs, ksmbd, NFS, ntfs3, f2fs, ocfs2, ceph and Bluetooth modules
    and turns MPTCP off.
  - The four fixable highs are Go stdlib ones, fixed by the go1.27.5 toolchain.
  - The critical exceptions in `.grype.yaml` expire on 2027-03-31; the rescan shows 0 critical.
  - The owner confirms at the quarterly review.
  - Follow-up, not done: move the installer's Python helpers into agent subcommands, so the
    image needs no python3. It needs a lab install run to verify.
- **DOC-01 done:** the hardware compatibility list is on the docs site, and `.md` links between
  site pages become HTML links.
- **CI:** for bb10032, ci, dataplane and both live runs passed. The commits since are not pushed
  yet.
- **Not run here:** `tools/lab/ha-failover.sh` with the new sync (no KVM on this host) is for
  the lab host.
- **Next:**
  - push, then check the dataplane build with patch 0021 and the live run;
  - the lab's HA failover test with the new sync;
  - what remains needs hardware, the lab or the owner (release tag, key ceremony, SEC-02,
    OPEN-Q24 licence key).

## 2026-12-28: interop tests (QA-03), filtering bridge (DP-05), ACL session timeouts (FW-07), DPI memory budget (DPI-07), product documents (DOC-03)

Scope set by the owner: build everything except TLS inspection (DPI-10) and what needs hardware.

- **QA-03 is done (ADR-0178).** Interop against independent open-source implementations, each in
  its own test image, run in CI's live workflow from the next push.
  - `TestLiveIPsecInteropLibreswan` (Libreswan 5.2, kernel ESP, image
    `tools/vpp-dev/ipsec-peer`): GCM/ECP-384 with PFS and CBC/SHA-256/MODP-2048, the appliance
    initiating and both sides at once, traffic both ways, child and IKE rekeys by the peer.
    Passes. The appliance side moved into `startAppliance`, shared with `TestLiveIPsec`, which
    still passes and now runs in CI too.
  - `TestLiveRoutingInteropBIRD` (BIRD 2.17, image `tools/vpp-dev/routing-interop`) runs the
    frr.conf the agent renders inside the dev VPP's data-plane namespace. eBGP with TCP-MD5
    and BFD: route in VPP after 0.3 s, withdrawn 0.9 to 1.2 s after a link failure. OSPF with
    BFD and a passive LAN: converges in about 48 s. Passes.
  - **Defect found and fixed** (in 0.0.2 too): routes learned over an interface stayed in VPP as
    drop entries when the interface left the configuration. Deleting a linux-cp pair now
    deletes linux-cp's routes that leave only through it (ADR-0048 addendum, release note).
  - `docs/qa/interop-matrix.md`: tested peers, expected settings for Cisco, Fortinet, Palo Alto
    and Juniper (unverified), to collect results reported from sites.
  - Libreswan and BIRD are registered as test-only (GPL-2.0, separate processes, not shipped).
- **FW-07: v1 firewall sessions follow the policy's timeouts (ADR-0177, VPP patch 0020).** New
  ACL plugin API `acl_plugin_session_timeouts_set/_get` (2.1.0); the renderer sets UDP/ICMP, TCP
  idle and TCP transient. `TestLiveConformanceTCPIdle` first waited 75 s for a 60 s timeout and
  failed about one run in three: the ACL plugin checks each list every half timeout, so a silent
  session goes between 1 and 1.5 timeouts after its last packet. The test waits 100 s now and
  passed three of three on fresh VPPs; ADR, guide and test say so. The CI build carries 0020 from
  the next dataplane run.
- **DP-05: filtering bridges (ADR-0176).** `network.bridges[].filtering` judges traffic between a
  bridge's members by the zone's rules. Also a 0.0.2 defect fixed: the ACL plugin's L2 features
  ran on the BVI, so the appliance's own packets into a bridge were judged again; they are off
  on BVIs now, and leaked features count as drift. Live bridge and conformance suites pass.
- **DPI-07: nDPI memory budget (ADR-0175).** `gdpi { memory-mb N }` (default memory / 8, 256 MB to
  4 GB); over it, new flows are forwarded but not classified (counter MEM_CAPPED). Verified live
  with a 5 MB budget.
- **IDS-10:** a Zeek record's "Find packet capture" lists the captures of its connection (filters
  `peer`, `port`, `proto`).
- **OS-10:** the ISO boots under Secure Boot (GRUB early config); the installer banner shows the
  Secure Boot state. CPU isolation at run time (ADR-0174). DP-12: gshape ECN marking.
- **Committed earlier today:** FW-11 (CGNAT lookups from the mapping history), SEC-07 (image package
  scan at release: first run on v0.0.2-359 found nothing fixable), DOC-04 (evaluation period and
  licence reminders, ADR-0173).
- **DOC-03 is done:** `docs/product/` datasheet (VM-measured figures with their source, hardware
  targets marked as targets), architecture whitepaper (each point with its ADR) and positioning
  (landscape, differentiators, the limits sales must not claim past). Every feature claim was
  checked against the task list; several first-draft claims were wrong and were removed.
- **Next:** push, then watch the dataplane build (patch 0020) and the live workflow (new interop
  step). Left outside TLS and hardware: SEC-07 triage of the high findings without a fix as
  Debian fixes them; OS-09 Azure (netvsc); IDS-10 throughput; commercial VPN peers at a site.

## 2026-12-28: cloud images and first boot from cloud metadata, AF_XDP data ports (OS-09, ADR-0172)

- **OS-09 is doing** (OPEN-Q11 answered by industry practice: cloud images from the main release).
  - `gencore-agent cloud-answers` (new `agent/internal/cloudboot`, standard library only)
    writes first boot's `install.conf` answers. Sources: a NoCloud seed (`cidata`), AWS
    IMDSv2 or GCP metadata. It is not cloud-init.
  - NICs are matched by MAC: device 0 is management (DHCP); 1 is the WAN (static, the
    subnet's router as gateway); 2 is the LAN; 3 is the DMZ.
  - Host name, NTP and user data come from the metadata. The instance ID is the first admin
    password. Azure is refused with a message.
  - `gencore-firstboot` runs it when the ESP has no answers.
  - `export-image.sh --cloud` writes an AWS stream-optimised VMDK and a GCP tar.gz.
- **AF_XDP data ports.** Debian's kernel has no vfio no-IOMMU mode, so a machine without an
  IOMMU cannot use vfio-pci.
  - `install.sh` has a new answer, `PORT_DRIVER=auto|dpdk|af_xdp`. With `auto`, a VM without
    an IOMMU runs its ports on the kernel driver through VPP's af_xdp plugin. The ports come
    from the kernel's names, a `vpp.service` drop-in readies the links (XDP off, link up,
    kernel IPv6 off), and DPDK is off.
  - Agent: port `"driver": "af_xdp"`, renderer kind `af_xdp`, read-back by device class, MTU
    at most 1500 (`dataplane.xdp_mtu`). The af_xdp bindings are generated. SNMP now counts
    AF_XDP and af_packet ports as physical; its af_packet device class name was wrong before.
  - **VPP patch 0019 (af_xdp):** the queues are created before the interface is registered.
    The stock plugin crashed VPP (SIGSEGV in `vnet_delete_hw_interface`) when a create failed,
    for example on a busy socket or a second create on the same netdev, and its rollback
    removed another device's XDP program.
  - Verified out of tree: the plugin was built from v26.10 with 0019, against libxdp and
    libbpf 1.5.5 built with `-fPIC` (Debian's `libbpf.a` is not PIC). A second create fails
    cleanly and the first device keeps its program. `TestLiveAFXDP` passes four times in a
    row: ping and TCP both ways, no drift, removal.
  - That test turns off veth's TX checksum offload: XDP passes the kernel's partial
    checksums on unchanged.
  - Whole live suite with the patched af_xdp plugin loaded: 61 passed, 3 skipped (897 s).
    TestLiveIPSBypass failed once: a cut-off run before had left 100 CGNAT test flows in gdpi,
    and `show gdpi flows verbose` lists 100. It passed on a fresh VPP. The suite needs
    `-timeout 35m`; Go's default 10 minutes cuts it off.
- Docs: ADR-0172 (with §6 AF_XDP and alternatives), guide 2.2 and 3.8, the license register
  (libxdp's embedded BPF programs declare GPL and run in the kernel), the patches README, the
  release notes (New: cloud images; VMs without an IOMMU), the install.conf example,
  OPEN-QUESTIONS, 03-tasks, 12-remaining-work.
- **`os/test-image.sh --cloud` passes 37 of 37** (bundle `v0.0.2-359-g50959b9-dirty`, CI's VPP
  packages without 0019).
  - The product image boots as an EC2 instance under QEMU: DMI "Amazon EC2", no IOMMU, three
    virtio NICs, and the fake IMDSv2.
  - First boot takes its answers from the metadata (`answers=cloud`, now recorded in
    `/var/lib/gencore-os/machine`): WAN 10.0.1.10/24 via 10.0.1.1, LAN 10.0.2.10/24, host
    name, Amazon Time Sync, and the user data's IPS_MODE=off.
  - Both data ports run AF_XDP on virtio_net with their addresses in VPP. Login with the
    instance ID returns 200, and state, slot and agent survive a reboot.
- **Two product-image defects found by the cloud image test** (both older than OS-09):
  - The image build failed at ADR-0087's ID check. OS-10's `tpm2-tools` adds `tss` (100/101),
    which moved unbound, Debian-snmp and _kea up by one, and OS-06's gencore-agent and
    gencore-portal were not listed. `/usr/lib/gencore-os/ids` is updated: no GencoreOS image
    has shipped (the site runs the 0.0.2 bundle on Debian), so no installed system changes IDs.
  - With the agent unprivileged (OS-06 B4), `install.sh` ran `set-password` as root after
    handing the state to gencore-agent. That created the key-encryption key directory as
    root, and the agent could not start (`chmod .../keys: operation not permitted`). The
    password is now set before the ownership step, and the state is re-owned after the
    temporary password is cleared. Any fresh install with `AGENT_PRIVSEP=on` was affected
    since 5b0e9da.
- First boot waits up to 30 s for the management port's default route before writing the login
  prompt's web UI address (falling back to the interface with a global IPv4 address). One
  `--product` run found no route at that moment and left the prompt without it.
- `os/test-image.sh --product` on the same image: 25 of 25 (DPDK ports through the vIOMMU).
- The fake IMDS runs per connection through QEMU's `guestfwd=...-cmd:` (`fake-imds.py
  --stdio`): a forwarded TCP target is connected once, at QEMU's start.
- Open (OS-09): real AWS and GCP runs (need accounts), AF_XDP on ENA and gVNIC and its packet
  rate, Azure (netvsc, ready report, VHD), marketplace listings (the owner's accounts).
- CI for c68ca14: ci (docs job) and dataplane (Build VPP packages) failed. `tools/check-patches.sh`
  refused 0017 and 0018's `[PATCH 1/2]` and `[PATCH 2/2]` subjects, and the dataplane image build
  runs the same check (assumed the cause there; its log needs auth). Fixed in 50959b9; the
  checker passes locally with VPP's MAINTAINERS. live, engines and security passed.
- Next numbers: ADR 0173, VPP patch 0020, PostgreSQL migration 031, ClickHouse migration 021.

## 2026-12-28: IPv6 in queues and live rates (ADR-0170), IPv6 multi-WAN with NPTv6 (ADR-0171)

- **DPI-02: IPv6 clients in queues and live rates** (ADR-0170, gdpi API 0.16.0, commit 1508ba4).
  - Devices are known by their MAC for on-link IPv6 clients.
  - Queues hold IPv6 prefixes and device MACs, ranked user > device > address.
  - Live rates merge one device's rows.
  - `TestPluginGdpiDevices` and `TestLiveQueuesDualStackDevice` pass on the dev VPP.
- **DPI-02: IPv6 multi-WAN** (ADR-0171, gdpi API 0.17.0).
  - Configuration: `network.multi_wan.ipv6_prefix` (the LANs' prefix) and, per link,
    `ipv6_prefix` and `ipv6_gateway`.
  - gdpi pins IPv6 flows like IPv4.
  - Each link gets an IPv6 default route in its table and its path of the main one, and
    NPTv6 (VPP's npt66) translates the LANs' prefix into the other links' prefixes.
  - The UI (Multi-WAN card) and the status API show each link's IPv6.
- **VPP patch 0017 (npt66):** feature order against the firewall, the inner ICMPv6 rewrite of
  outbound errors fixed, a binding dump. Found by a spike: npt66 ran wherever load order put it.
  Declaring the order from gdpi crashes VPP when npt66 is absent, so the order is on npt66's
  own features.
- **VPP patch 0018 (rd_cp):** a default route path per advertised router, and a dump of the
  routers. Only one router survived before, so two IPv6 WANs fought over the default route.
- **Checks.**
  - Passed on the dev VPP with npt66 built from v26.10 and 0017: `TestLiveWANIPv6` (weights
    145:55 over 200 connections, link kept, policy route, inbound by the translated prefix, a
    translated port unreachable, failover), `TestWANIPv6`, the validation tests and a UI test.
  - Not run: 0018 was only compiled against v26.10's sources with all 18 patches applied
    (rd_cp is in libvnet, built in CI). Its lab check is DPI-02's open item.
  - The full live suite passes on a fresh dev VPP with npt66 and 0017 (61 pass, 3 skip). A
    first run on a VPP already used by other tests failed 8 tests: `TestLiveDenyLog` had left
    flowprobe on eth1. It did not recur in 8 runs of that test (with and without patched
    npt66). Its cleanup's error is ignored, so the cause is unknown: an intermittent fault to
    watch.
  - The test hosts' link-local addresses were missing: an earlier test's flush removed them,
    and without them a host's stale neighbour entry for VPP fails. The test now sets them.
- **`12-remaining-work.md`:** the stale "Lab checks still open" list was replaced.
- **Numbers:** the next ADR is 0172, PostgreSQL migration 031, ClickHouse 021, VPP patch 0019.
- **Next:**
  - CI runs for the dataplane (VPP with patches 0017 and 0018, plugin ABI) and engines.yml.
  - Then the lab check of 0018 with two RA-learned IPv6 WANs.
  - Then the next roadmap item per `11-delivery-plan.md`.

## 2026-12-27: IPv6 flow records (patch 0015), file transfer records, domain feeds via updates

- **FW-02 done: aggregation on real country data** (2026-12-28, ADR-0043 addendum,
  `TestAggregateCountryObjects` with DB-IP Lite 2026-12).
  - A single country does not shrink: DB-IP's rows are maximal runs of one country.
  - Rules with several countries do where their runs touch: EU-27 34.0%, US and CA 31.1%.
  - The size is the concern: the US alone is 270,869 entries per destination and service. The
    guide now gives the sizes, and the lookup cost is FW-04's hardware measurement.
- **IDS-01: Suricata package CI job and binary size** (2026-12-28).
  - Size: the shipped binary has no debug sections, 15.8 MB against 127 MB before. The debug
    information is a side file, not shipped. libndpi went from 13.1 to 3.7 MB the same way.
  - `engines/suricata/check-package.sh` checks a package in a clean container, and the new
    workflow `engines.yml` builds and checks it (its first run is pending).
  - Node A runs the stripped package (8.0.8-3); the reload and alert-cut checks pass on it.
  - Left: core pinning from the hardware profile.
- **DPI-01 done: libndpi ABI check** (2026-12-28, ADR-0137 addendum).
  - The plugin build compares the built libndpi's ABI with `dataplane/ndpi/abi/libndpi.abi`
    (libabigail, registered as a build-container tool), and any change fails the build.
  - A new pin records its baseline with `NDPI_ABI_UPDATE=1`, and CI uploads the build's ABI as
    `libndpi-abi`.
  - Checked locally: equal for the current pin; a doctored baseline failed with the change
    named. The CI run of the step is pending.
- **IDS-03: rule reloads lose no inline packets** (2026-12-28, `tools/lab/ids-reload-check.sh`,
  ADR-0035 addendum).
  - The setup: three back-to-back reloads of 53,291 rules during a UDP stream through the
    Prevent profile, at 20 and 200 Mbit/s, over tap and over memif.
  - The results: gsteer released every packet and dropped none, and Suricata counted no
    capture drops. The appliance's loss stayed within 0.04 points of the baseline.
  - The receiver's extra loss at 200 Mbit/s was the server VM's own socket, starved of CPU on
    the shared lab host, and the check subtracts it.
  - IDS-03 is left with throughput per thread count (hardware) and mempool sizing.
- **TEL-07: a real DHCP client and Internet names on the lab** (`tools/lab/tel07-check.sh`,
  ADR-0129 addendum, two runs pass).
  - The client was systemd-networkd on a macvlan of the client VM, served by the appliance's
    Kea. Its names went through the appliance's resolver.
  - Results: host name, fingerprint, OS family and address in `dhcp_devices`; both names in
    `dns_answers`; OS and maker on the client page.
  - **Fixed** (0.0.2 has them):
    - devices served by the appliance's own DHCP had no address, because gdpi does not see
      Kea's acks. ClickHouse migration 020 also takes the address from option 50;
    - gdpi kept a DHCP or DNS record in the worker's buffer until the next flow record (found
      by the live suite);
    - there was no rule for networkd's list.
  - **Fixed** (unreleased, ADR-0165): Kea's configuration check failed under the
    privilege-separated agent. It now falls back to a namespace of its own with dummy
    interfaces.
  - TEL-07 is left with real Windows, Apple and Android devices.
  - **Next numbers:** ADR 0170, PostgreSQL migration 031, ClickHouse migration 021, VPP patch
    0017.
- **Live suite** (dev VPP, redesigned cut plugin, three full runs):
  - fixed in the tests: a restarted renderer's uncut, the PPPoE session count with two
    workers, and a NAT session that expires before the WAN test closes it;
  - left as the known flake: the flowprobe "Unspecified Error" pair (FlowRecordsBothFamilies,
    GfwV2), which passes alone and in two of the three full runs.
- **AGT-04 done: engine drift repair** (ADR-0011 addendum).
  - Every 5 minutes, under the commit lock, the agent applies the running configuration to
    the engines again: files changed by hand are written back, and stopped engines are
    started.
  - Checked on node A with timesyncd: its drop-in was changed and the unit stopped by hand;
    the next pass repaired both.
- **FW-15: a revoked device's connections now end** (ADR-0169).
  - gdpi has `gdpi_addr_cut` (API 0.15.0). The renderer cuts each device whose authorization
    ended, once the restricting reconcile converges, and keeps its flows with the appliance.
    It removes the cut when the device is allowed again.
  - VPP's `reclassify sessions` was tried first and rejected: it stopped an allowed stream at
    an unrelated commit.
  - Lab check `tools/lab/access-cut-check.sh` (two runs) and the extended
    `TestLiveConformanceAccessControl` pass.
  - The plugin was built locally; the CI build of plugins with API 0.15.0 has not run yet.
    Node A runs the local build (with the TEL-07 flush fix), with the previous plugin kept as
    `.prev`.
  - FW-15 is left with a real phone through the portal.
- **DPI-09 done: web categories by the resolver on real sites** (`tools/lab/dns-category-check.sh`).
  - The gambling category's sites got NXDOMAIN and other sites resolved. The DNS filter log
    listed the blocks with the client's address.
  - **Fixed** (0.0.2 has it too): a commit that dropped Unbound's respip module (the last RPZ
    feed or blocked category removed) failed, because Unbound cannot reload without it.
    - The render pipeline now has `RestartChecker`: Unbound restarts when `module-config`
      changes.
    - A test was added, and the fix was checked on the lab (ADR-0094 addendum, release notes).
- **IDS-12 done: the cut time measured** (`tools/lab/ids-cut-check.sh`). In copy mode an alert cut
  its connection 0.06-0.16 s after the attack response arrived (five trials, acceptance 1 s); a
  clean connection on the same rule was unaffected.
- **DPI-04 done: rate limits per application on the lab** (`tools/lab/app-limit-check.sh`).
  - A custom application by port reached 96-98% of 8 Mbit/s; YouTube (HTTP Host) 97% of
    4 Mbit/s.
  - The same zones without the application ran unlimited. Two runs.
- **FW-03 done: NAT64 with real hosts** (`tools/lab/nat64-check.sh`; ADR-0028 addendum), with VPP
  from the CI build with patch 0014.
  - TCP and UDP from an IPv6 client to an IPv4 server via 64:ff9b::/96, from the pool.
  - The policy's deny holds for NAT64; masquerade and plain IPv6 are unaffected.
  - DNS64 was not lab-checked.
- **IDS-02 done:** its last open item, IPv6 inline with Suricata on the lab, had passed on
  2026-12-24 (§6b) and was not closed then.
- **CAP-01 done: alert-triggered capture over IPv6** (`tools/lab/capture-v6-check.sh`; ADR-0060
  addendum).
  - Defect found (in 0.0.2): capd's index read IPv4 only, so IPv6 sessions were listed as
    0.0.0.0 and could not be found by address.
  - Fixed: index format GCIDX02 with 16-byte addresses (old segments still read); IPv6 headers
    with extension headers; address matching by parsed address. Unit tests and fuzzing added.
  - The lab check then passed: one alert session, its endpoints, the pcap from the SYN with the
    payload.
- **DP-08 done: lab probe of one TCP connection through a rule limit** (`tools/lab/policer-rtt-probe.sh`;
  ADR-0057 addendum).
  - At 5 Mbit/s: about 50% of the limit at 0 ms, 52-71% at 1 ms, 96% at 5 and 20 ms.
  - The same with NAT off and with the client's offloads off, so neither is the cause.
  - At 0 ms TCP recovers by retransmission timeouts, at 20 ms by fast retransmit. This is
    policing's known weakness (guide 12; the shaper is the alternative).
  - The limit was never exceeded.
- **DP-16 done: queues checked on the lab** (`tools/lab/queues-check.sh`).
  - An every-client queue (8 Mbit/s) and a single-client exception (16 Mbit/s), with no rule
    change.
  - At 94-97% of their limits in both directions, alone and both at once; two runs, never over
    the limit.
- **DP-18 done: multi-WAN lab acceptance** (`tools/lab/multiwan-check.sh`; ADR-0073 addendum;
  lab doc 2026-12-27). The second WAN is VLAN 100 on the wan link.
  - Four complete runs passed. The weight-3 link took 73.3-76.3% of 1000 connections.
  - A running UDP flow moved within 2.2-2.5 s of its link being cut; new connections took only
    the healthy link.
  - TCP on the other link was unbroken, with no address change, through the failure and the
    recovery; the moved flow did not move back.
  - Not exercised: the weight-1 link's failure, DHCP or PPPoE links.
  - The two early stops were faults of the check, now fixed: the UDP echo's binding and a
    status-file race.
  - Run 4 had one unexplained failed connection of 1000. Its details were not recorded; they
    are now, and there was none in 2600 since.
- CI: govulncheck failed on standard library advisories fixed in Go 1.27.5; go.mod now pins
  `toolchain go1.27.5` (625c7db).
- **ENG-01 done: OSPF with BFD checked in the lab** (`tools/lab/ospf-bfd-check.sh`; lab doc
  2026-12-27).
  - Against the lab server's FRR 10.3: adjacency Full, BFD up, the route in VPP.
  - With the neighbor cut off, it was gone in 1.39 s and 1.46 s (two runs; BFD 0.9 s plus
    about 0.5 s of measurement) and the route left VPP. Both came back after.
  - Two defects found and fixed, both in unreleased code:
    - the data-plane filter had no BFD for OSPF (ADR-0068 addendum);
    - `nft -c` was refused to the agent without root (B4), so every commit that changed the
      data-plane or management filter was refused. The agent now repeats a refused check under
      `unshare -rn` (ADR-0165 addendum).
  - Node A runs agent `v0.0.2-338-g438505d-dirty` with the two fixes; the previous binary is
    `/usr/local/bin/gencore-agent.prev`.
- 12-remaining-work: removed eight rows of tasks already done (CAP-04, CEN-09, DPI-11, DPI-12,
  FW-05, FW-09, FW-10, SEC-04); the section counts now match the rows (60 not done).
- **DPI-06 done:** `TestLiveCustomApps` passes on the dev VPP. Custom applications by host
  name (denied by an app rule, while another name to the same server passes) and by server port
  are matched. The dataplane CI build with gdpi 0.14.0 had already passed (run 52037211141).
  Categories for custom applications stay a follow-up (ADR-0120 addendum).
- **CEN-05 done: TUF release keys on PKCS#11 tokens** (ADR-0168).
  - `tufrepo.KeyStore` replaces the hard-wired key files. A repository with `keys/store.json`
    signs only through its store.
  - `pkg/tufrepo/pkcs11keys` uses miekg/pkcs11 (BSD-3-Clause, cgo), and only `gencore-release`
    links it; the agent and Central stay cgo-free.
  - Keys are found by label, on a default token or on each root officer's own token. Init makes
    them on the token, non-extractable: Ed25519, or ECDSA P-256 for tokens without EdDSA.
  - Every signature is verified before it is used. PINs come from the environment or the
    terminal. A new root is refused below the threshold, for file keys too.
  - `gencore-release init --pkcs11-*` creates such a repository; the ceremony document has a
    new part 6.
  - Tested here on SoftHSM2 2.6.1 in a Debian trixie container, with `-race`: both key types;
    add, resign, a new root with one officer away; the refusal under the threshold;
    non-extractable keys; each step accepted by Central's verification.
  - CI now installs SoftHSM2 and makes these tests required. That has not run in CI yet (not
    pushed).
  - Left for SEC-02: the ceremony and the tokens (Q12).
- **DP-11 done: the upstream contributions process** (ADR-0167).
  - The carried VPP patches are Apache-2.0, like the code they change, and kept ready for
    upstream.
  - The process is in `dataplane/patches/README.md`: account and DCO sign-off, rebase on
    master, checkstyle and the plugin's tests, `git review`, tracking, and dropping the patch at
    the DP-10 upgrade.
  - `tools/check-patches.sh` checks the numbering, the README rows and VPP's commit-message
    rules. It runs in CI and in the VPP build, against the pinned MAINTAINERS.
  - It found three subjects (0010, 0012, 0014) with feature ids VPP does not know, and two
    patches without a sign-off (0003, 0006). All are fixed.
  - Nothing is submitted until the product owner says so (2026-12-02).
- **ENG-02: the DHCP relay runs beside the local DHCP server** (ADR-0166, VPP patch 0016).
  - VPP's relay worked per table and, once configured, held UDP 67/547 for the whole data plane,
    so Kea got nothing (ADR-0133 §3–4).
  - Patch 0016 lets the agent name the relay interfaces per family. Requests on the other
    interfaces are punted to the host stack, where Kea answers them, and no restart is needed
    after the relay is removed. A deleted interface is unnamed. There is a CLI for setting and
    showing the relay interfaces.
  - Agent: `DHCPRelayItfs` are named before the servers are added and unnamed after they go,
    and read back. The input-ACL guard is gone, and with it stage 1 under engine v2.
  - An interface listed both for the relay and for the server is served, with a warning; the
    whole-appliance warnings are gone, in the UI too.
  - Checked on the dev VPP, with the dhcp plugin built out of tree (v26.10 plus 0016) against the
    CI run's vpp-dev, by four live tests:
    - `TestLiveDHCPRelayBesideServer`: DHCPv4, the relayed client and the locally served
      client each get a lease, and the served one still does after the relay is removed;
    - `TestLiveDHCPv6RelayBesideServer`: the same for DHCPv6;
    - `TestLiveDHCPRelay` and `TestLiveDHCPv6Relay`, which still pass.
  - Left: the lab check, once CI has built VPP with 0016.
- **OS-06 done: the agent runs without root** (B4, ADR-0165).
  - The agent and capd run as the system user `gencore-agent`. ADR-0158's `gencore` is often
    the administrators' login account, so it was not used.
  - The installer's drop-in (`AGENT_PRIVSEP=on`, the default) leaves only
    CAP_NET_BIND_SERVICE, with NoNewPrivileges.
  - The engines' control sockets go through privd's new `control.connect`, which passes the
    connected descriptor, so no engine's socket permissions changed. The agent dials through
    `agent/internal/ctlsock`.
  - Groups are used only where the owner intends them: vpp, gencore-portal,
    systemd-journal, adm and tss. gdpi's capture rings are now root:vpp 0660.
  - The user owns the agent's data. It is declared in tmpfiles.d and migrated on every
    install and upgrade; a rollback gives it back to root.
  - Engine try-restarts and the GencoreOS boot marker go through privd commands.
  - Lab, node A (docs/lab/2026-12-27-lab-checks.md): the upgrade test a7e8322 → B4 passed,
    rollback included. `privsep-check.sh --installed` passed: smoke test, feature checks,
    the agent's CapEff and CapBnd only CAP_NET_BIND_SERVICE, no permission errors. The first
    run found three gaps (snapshot, try-restart, Suricata's classification file mode), all
    fixed.
- **SEC-08 done: Suricata in a systemd sandbox** (ADR-0069 addendum, package 8.0.8-2).
  - The bounding set is NET_ADMIN, NET_RAW, DAC_OVERRIDE and DAC_READ_SEARCH, the ones the
    lab's capability trace showed Suricata itself using.
  - It joins the data-plane namespace through `NetworkNamespacePath=`. The setup steps run
    outside the sandbox (`+`).
  - ProtectSystem=strict, with write access only to its cache, the agent's alert spool
    (`eve-alerts`, a drop-in for another data_dir) and `/run/dpdk`.
  - Exposure 9.4 → 2.7. On the lab, the upgrade test and `privsep-check.sh --installed`
    passed, inline IPS included.
  - TestLiveIPSSuricata now runs the container with only those four capabilities.
- **IDS-11 done: one IDS copy between two inspected zones.**
  - gsteer marks a packet it has copied, so traffic between two IDS zones reaches Suricata
    once, not twice (`TestLiveIPSCopyOnce`: 20 pings give exactly 40 copies).
  - The SPAN fallback cannot tell; the renderer warns once when more than one mirror is
    configured (ADR-0033 addendum).
- **CI watcher:** two of its test fixes were taken. They make the export captures in five
  live tests lossless (`-s 2048 -B 8192`, the cause of the "one run in eight, no record" item
  below: tcpdump dropped the template burst), and make TestLiveDHCPv6Relay wait for its
  capture. Its gfw export fix duplicates bc63cca. Still open: TestLiveConformanceNAT fails
  about 1 run in 4 in a full local suite ("TCP reset, then a new connection from the same
  port"); it passes alone.
- **IDS-05 done: file transfer metadata** (ADR-0150): Suricata's `fileinfo` records (name,
  libmagic type, size, state, SHA-256; HTTP host/URL, SMTP sender) into `file_events`
  (ClickHouse 018), API `/analytics/clients/{ip}/files`, the client page's Files card. Checked
  with Suricata 8.0.8 on captured HTTP downloads, an upload and an SMTP attachment, and on
  ClickHouse 26.8 (`TestFileAndEmailQueries`). Found with it: the product's `suricata.yaml` had
  no `app-layer` section, so HTTP bodies ran on the compiled-in limit (4 KiB inspected; a
  20 KB file reported closed at 4 KiB with a wrong hash); now 100 KiB, Suricata's packaged
  default. libmagic registered.
- **DP-13 ISP DNS for the resolver** (ADR-0151): `network.dns.resolver.isp_dns` forwards to
  the DNS servers of PPPoE sessions and DHCP leases (VPP's lease read-back), set through
  Unbound's control socket every 15 s (no restart, repairs an Unbound restart), recursion while
  none are known. Checked against Unbound 1.26 (`TestRealUnbound`) and the dev VPP with a Kea
  server on the WAN side (`TestLiveDHCPLeaseDNS`).
- **Open, CI live run 52040397322 (first run with the gfw fix and patch 0015):** two failures.
  `TestLiveL2Guard` was a test race (fixed in 7805216; the broadcast counter runs ~250 packets in
  450k ahead, also on the old packages). `TestLiveFlowRecordsBothFamilies`: the template race
  and the 30 s record wait are fixed, but about one run in eight flowprobe exports **no record**
  for the test's connections although their packets pass its nodes (traced). Ruled out: decode
  errors, template IDs, clock drift, the walker being disabled. Next: find whether stock
  flowprobe does it too (IPv4 only, no patch 0015), then the flow table and timer handling
  (`flowprobe_clear_state_if_index` stops timers that may have expired).
- **OS-06 step B designed and B1 built** (ADR-0158): `gencore-agent privd` in
  `gencore-privd.service` (3 capabilities, `AF_UNIX` only; run under that sandbox with
  `systemd-run` on the dev box: writes, groups and systemctl work) serves only
  `renderers.privd_user` and only the files and units the engines declare (`Engine.Owns`). The
  render pipeline writes through it with `renderers.privsep` (off). B2 sockets built: privd
  passes sockets opened in the data-plane namespace; every agent socket there goes through
  `netns.Socket`; host routes, tunnels, XFRM and PPPoE are typed privd operations, so nothing
  in the agent enters the namespace with privsep on. B3: privd runs the agent's commands from
  compiled-in templates as transient units (OS updates, diagnostics, host name). Next: B4
  `User=gencore` measured on the lab.
- CEN-05 step-up re-authentication (ADR-0159, PostgreSQL 028): downgrade rollouts, API token
  creation and identity-provider changes need a sign-in within five minutes; SSO sessions count
  from the provider's auth_time/AuthnInstant; the UI prompts and retries. Lab privsep run
  (`tools/lab/privsep-check.sh`) done later the same day on a fresh install of a7e8322 with the
  VPP of CI run 52037211141: smoke test, feature checks and privileged paths pass, privd refused
  nothing (`docs/lab/2026-12-27-lab-checks.md`). The smoke test's inline IPS check now adds its
  drop rule as a custom rule on bundle installs and waits for Suricata's rule reload. - CEN-04 staged configuration rollouts (ADR-0160, PostgreSQL 029): a group's configuration
  deploys stage by stage, gated on apply reports; failures pause it; group page card.
- CEN-04 shared object libraries (ADR-0161, PostgreSQL 030): address, service and app objects
  and schedules shared by policy packages; package objects take precedence; edits that would
  break a package are refused. CEN-04 is done.
- UI-08 form-based policy editing in Central (ADR-0162): the appliance policy pages edit a
  policy package through a PolicySource context; saves are revision-checked. UI-08 is done.
- CEN-05 S3-compatible artefact store (ADR-0163): release artefacts in a bucket instead of a
  shared volume; minio-go registered.
- FW-08 session id in flow records (ADR-0130 addendum): gdpi keys flows gfw v2 judged by the
  SFDP session id; gdpi's own ids are odd. The first CI live run failed `TestLiveSessionIDs`:
  the function was not exported (hidden visibility), so gdpi's lookup found nothing. It is now
  `__clib_export`, the plugin build checks the export, and the test passes on a local dev VPP.
- CEN-06 done (ADR-0164): optional NATS JetStream buffer between the ingest gateway and
  ClickHouse (bounded work-queue stream, content-derived ids and insert deduplication tokens,
  writers on every replica, per-message rejection; Helm `ingest.nats.*`). The benchmark is
  CEN-10's.
- IDS-11 GSO mirror TAP (ADR-0033 addendum): VPP dropped TCP super-frames on the non-GSO
  mirror TAP, so Suricata missed them on virtual appliances. The IDS and Zeek TAPs are now
  GSO, Suricata's mirror block is 128 KiB, and old TAPs are replaced on commit. Verified with
  real Suricata (`TestLiveIDSMirrorGSO`; the negative control fails). Left: dedupe between two
  inspected zones.
  **The next ADR is 0165; the next PostgreSQL migration is 031.**
- **AGT-07 done: device wake** (ADR-0157, migration 027): instead of the gRPC stream, the
  agent holds a `GET /device/v1/wait` long-poll; PostgreSQL triggers notify
  `gencore_device_wake` and every Central replica wakes the devices it holds; the heartbeat
  reply's `state` fingerprint closes the race. A deploy with a 10-minute heartbeat interval was
  applied and confirmed in 10.2 s on real binaries. Route descriptions now reach Central's
  OpenAPI (`Route.Description`). **The next PostgreSQL migration is 028.**
- **DOC-01: the documentation site** (ADR-0156): `tools/docsite/build.mjs` (`make docsite`,
  pinned Playwright container with marked) renders the guide, release notes, features and both
  OpenAPI documents (operations by tag with permission/session/audit marks, parameters, types,
  every schema cross-linked; no dangling anchors checked in Chromium) into
  `<out>/<version>/` plus a version index; offline, no JavaScript. The bundle carries it in
  `docs/site/`. DOC-01 now waits only for the HCL (OS-07).
- **TEL-14 done: categories for reports** (ADR-0089 addendum): `security.url_categories.report`
  adds categories to the downloaded database for web activity and reports only (never
  enforced: gdpi matches only rules' categories, the resolver only deny rules'), validated with
  the rules' categories to at most 64. The Web categories tab adds them one by one or as a
  common set of 23. Counts: 92 done, 54 doing, 73 left.
- **CAP-01 finding fixed:** captured sessions keep the profile name they were captured under
  (segment summary field `profile`, used by the capture list and the index rows); older
  segments fall back to the current name at the index. CAP-01 still waits for its IPv6 lab
  check.
- **TEL-06 closed on review:** Central-side correlation, capture refs and GeoIP were already
  built (`central/internal/correlator`, CAP-03, the agent's collector). Keying sessions by gfw
  v2's session id needs gfw v2 to export it, so it moves to FW-08. Counts: 91 done, 55 doing,
  74 left.
- **UI-06 done: saved views on the appliance** (ADR-0155): per administrator in
  `<data_dir>/views.json` (`agent/internal/prefs`), `GET`/`PUT /api/v1/auth/views/{view}`
  (session only, any role, not configuration, not audited), limits 50 views / 24 filters; a
  removed administrator's views are pruned when the config applies; the UI moves browser-kept
  views to the appliance once. Counts in 12-remaining: 90 done, 56 doing, 75 left.
- **TEL-07: MAC address makers** (ADR-0154; OPEN-QUESTIONS 22 answered by industry practice:
  IEEE asserts no copyright in the OUI listing and does not restrict distribution, as quoted
  in Debian's `ieee-data`; not read on an IEEE page). `pkg/oui` embeds the MA-L listing
  (40,233 blocks, 338 KB, names shortened by `tools/oui-gen`); `make oui` refreshes it (release
  step 2). The client page shows the MAC address maker. It votes for the device's maker with
  weight 1 only for makers of whole devices (a list in devclass), so chip makers such as Intel
  or Espressif don't become the maker. The Clients list shows the maker. Registered in the
  licence policy.
- **TEL-14: web report across all clients.** `GET /api/v1/analytics/web` reads sites_1h (24 h to
  365 days): sites by traffic with categories, client and user counts, blocked connections;
  category totals; filters by site text, category, zone and user; with `site=`, the clients that
  visited it. Clients › Web shows it, with links to each client. Integration test on ClickHouse
  26.8 through the summary's materialized view; web test added (259 pass). Open in TEL-14:
  categories of sites the URL database does not list.
- **ENG-04 done: the DNS filter log** (ADR-0153): the agent follows Unbound's `rpz-log` lines in
  the journal (log names now `feed:<name>` / `category:<name>`) into ClickHouse `dns_blocks`
  (migration 019); `GET /api/v1/analytics/dns/blocks`; Blocked lookups on the DNS page and each
  client's page. dnstap rejected (no list attribution, misses `drop`). **The next ADR is 0154;
  the next ClickHouse migration is 020.**
- **TEL-05 done: LDAP and Active Directory** (ADR-0152): `identity.ldap` (ldaps or StartTLS
  only, CA, read-only service account in the secret store). Every login gets its user's
  directory groups (background lookups, 4 at a time, kept fresh every 15 min, kept while the
  directory is down, `Table.Regroup`). The portal and OpenVPN accept directory passwords (bind
  as the user; admitted by a named group, `*` stays local users only). Lookup test API
  `POST /api/v1/identity/ldap/test` and the Directory card on Policy › Users. Checked against
  OpenLDAP 2.6 (`tools/ldap-dev/slapd.sh`, `GENCORE_LDAP_CA=… go test ./agent/internal/ldapdir/`);
  **not run against Active Directory** (nested groups unverified). go-ldap registered.
- **DP-13 done:** its lab run passed on 2026-12-24 (§8a); dial-on-demand is not built
  (ADR-0051 addendum: pppd's trigger never sees the traffic VPP carries, and a firewall's WAN
  is always on).
- **CI live gate:** the push-triggered run of 80fd381 tested the old packages because its gate
  ran 10 s after the dataplane build was created and did not see it (the known shadow-mode
  failure, main live tests passed). The gate now also skips when the push changes `dataplane/`.

- **TEL-03 IPv6 flows** (ADR-0029 addendum, patch 0015): flowprobe's ip4 and ip6 variants on
  every observed interface. The patch lifts flowprobe's one-variant-per-interface rule and gives
  ip6 a template slot of its own (stock flowprobe sent one family's records under the other's
  template when both were in use). Verified out of tree on the dev VPP
  (`TestLiveFlowRecordsBothFamilies`). **The next VPP patch is 0016.** TEL-03 is done: sFlow
  from other devices goes to Central (TEL-09), ClickHouse ran on 2026-11-25, the PEN is
  deferred by the owner (Q7).
- **ENG-05 domain feeds through updates** (edbe365): a domain feed without a URL takes
  `feeds/domains/<name>.txt` from the signed update repository (`gencore-release feeds
  --domain-feed`).
- **gfw fix pushed** (80fd381): `ci` passed; dataplane run 52032535821 and the live run after
  it are on the way.
- Next:
  - the dataplane build of 0015 and the gfw fix, then the live run on it;
  - lab checks: NAT64, OSPF BFD, DHCPv6 relay, per-app rate limits.

## 2026-12-26 (evening): HA lab failover passed, per-zone DNS feeds

- **AGT-10 done, AGT-11 lab run 2 passed** (bundle v0.0.2-290-g027809e: patches 0013 and
  0014 from dataplane run 52008307876, the fixed installer and the ADR-0147 hold; fresh install
  of both nodes; log `/root/ha-run2.log` on the lab host): 16 of 16 checks. Failover: B active
  5 s after the power cut, TCP kept (450/450 replies, same source NAT), UDP 430/450 with the
  same NAT, iperf3 kept (5 of 80 s under 1 Mbit/s); longest gap TCP 7.0 s, UDP 4.2 s.
  Failback: A took its groups back 11 s after its API answered (run 1: 2 s, with no
  connections), TCP 1194/1194, UDP 1164/1194, iperf3 never under 1 Mbit/s.
- **TEL-14 e-mail metadata** (ADR-0149): Suricata's `smtp` EVE records (checked on 8.0.8 with
  a captured session) into `email_events` (ClickHouse 017), API and the client page's E-mail
  card. **The next ClickHouse migration is 018.**
- **ENG-05 domain threat feeds** (ADR-0148): `domain` feeds are the web category
  `feed-<name>` (URL category manager, gdpi database, RPZ zones); validation, UI, guide.
  Without a URL they come from the update repository (`gencore-release feeds --domain-feed`,
  addendum 2026-12-27).
- **ENG-04 dnstap** is parked: whether gdpi already sees the resolver's own answers
  (ADR-0129, unverified) decides whether dnstap rows would duplicate them; needs a lab check.
- **ENG-04 per-zone filtering feeds** (16ef14f, ADR-0094 addendum): `rpz[].zones`, an Unbound
  tag per feed merged with the category tags; validation and UI (`zones=guest` on the feed line).
- **CI `live` failed** for a8d1e35 (run 52013642538), 027809e (run 52018139909) and b0c17d3
  (run 52026470217), the first live runs on the 0014 packages (the earlier "passed" live runs
  had skipped the tests while the dataplane build ran). Two causes:
  - runs 52013642538 and 52026470217: hairpin NAT failed in the gfw v2 shadow conformance.
    Patch 0014's nat64 constraints moved IPv4 reassembly ahead of `gfw-input-ip4`, whose SFDP
    chain then overwrote `vnet_buffer(b)->ip.reass` (it shares a union with SFDP's buffer
    metadata), the L4 ports nat44-ed reads. Fixed in gfw (its v2 input nodes run before the
    reassembly features); `TestPluginFeatureOrder` checks the order; shadow conformance passes
    on the CI packages with the rebuilt plugin;
  - run 52018139909: `TestLiveCGNAT`'s second subscriber missed nc's 2 s once (it passed in the
    other runs and locally); the check now tries three times and logs retries.
  - with the fix, the full live suite passed locally except `TestLiveGfwV2ALG` once (no ALG
    data session listed; ALG counters expected 2, allowed 1). Not reproduced in 11 runs
    since (alone, with the conformance and gfw v2 tests, after the flood test); watch it in CI.
- Next:
  - the dataplane build of the gfw fix, then the live run on it;
  - lab checks: NAT64, OSPF BFD, DHCPv6 relay, per-app rate limits;
  - FW-11 at scale; sync-link load at scale (AGT-11); ENG-04 dnstap.

## 2026-12-26 (later): NAT64 with DNS64, HA lab pair, installer plugins, preempt hold

- **FW-03 NAT64** (ADR-0028 addendum 2026-12-26, VPP patch 0014): a `nat64` rule (prefix from
  match.dst or 64:ff9b::/96, own IPv4 pool), with the prefix in the outside zone's IPv6 set so
  the rules decide the connections; address-only nat44-ed identity mappings for the pool when
  the interface also does source NAT; opt-in DNS64 in Unbound (`resolver.dns64`); UI. Patch
  0014 makes nat64 translate only its prefix and pool. `TestLiveNAT64` passes with the patched
  plugin (0 and 2 workers) and fails with the stock one. Its CI build is next.
- **Installer bug (6908602):** vrrp, det44 and lldp (and now nat64) were never loaded on
  installed appliances, so HA, CGNAT and LLDP did nothing there. `tools/install/plugins_test.go`
  checks the installer against the agent's VPP bindings.
- **AGT-11 lab:** `tools/lab/ha-failover.sh` (efaab48) installs and pairs two appliances
  (LAB_HA=1) and cuts power under traffic. Run 1 (debs without 0013, nodes hot-fixed for the
  plugins): pairing and failover work, B imported A's connections, UDP kept its translation; TCP
  stalled (no NAT sync without 0013, as expected). On failback A took its groups back 2 s after
  start with none of B's connections, so **ADR-0147** holds preempt until a full session sync
  is imported (at most 60 s). It also makes the step after a failed one full and never restarts
  a master for a preempt change.
- **ENG-02 DHCPv6 relay** (ADR-0133 addendum): IPv6 relay servers on VPP's DHCPv6 proxy,
  guard and RA O flag; `TestLiveDHCPv6Relay` passes on the dev VPP. VPP's details leave the
  address family unset (decoded by `is_ipv6`), and its to-client node mishandles offloaded
  checksums on af_packet (dev-only).
- **ENG-01 BFD for OSPF:** per area, on its non-passive interfaces; BFD NAT identity for OSPF
  alone; BFD state per OSPF neighbor. Unit-tested; lab check open.
- **FW-02 ACL size:** sources and destinations are aggregated (siblings merged) before each
  rule's product is written; same addresses, fewer entries for adjacent networks. Conformance
  and live firewall tests pass.
- **DPI-04 per-app QoS fix** (ADR-0057 addendum): undecided flows took the app rule's class;
  the app segment's class only applied through it. `TestLiveQoSApp` (new) passes.
- **CI:** the dataplane build of f88e833 (patch 0013) passed; `ci` and `live` of a0bc188 and
  a8d1e35 passed.
- Next:
  - push;
  - download the 0013 packages (`gh run download 52001925405`), build a bundle with the fixed
    installer and the hold, and run `ha-failover.sh` with a fresh install;
  - watch the CI build of patch 0014;
  - FW-11 at scale.

## 2026-12-26: OS-06 step A (agent capability bound), capture and ruleset-status fixes

- **OS-06 step A** (ADR-0069 addendum): `tools/lab/cap-trace.sh` (bpftrace on `cap_capable`, lab
  only) measured the agent's capabilities over the smoke test, the feature checks and the other
  privileged operations: CHOWN, DAC_READ_SEARCH, NET_ADMIN, NET_BIND_SERVICE, NET_RAW, SETUID,
  SYS_ADMIN. The unit keeps those plus DAC_OVERRIDE, FOWNER, KILL and SETGID, with
  ProtectSystem=yes (/efi writable), ProtectHome, ProtectKernelModules/Logs, ProtectClock,
  RestrictSUIDSGID, LockPersonality and native syscalls. Every check passed again under it on
  the lab; exposure 9.6 → 7.0. Step B (privilege separation) stays open.
- **Found by the trace runs and fixed:** an idle diagnostics capture answered 400 (533df8e,
  `TestLiveDiagCaptureIdle`); the rulesets showed 0 rules for a minute after every agent restart
  (4d6b613, status saved beside the ruleset).
- **Lab:** the appliance runs bundle v0.0.2-279-g60e41a0 with the hardened agent unit
  (`/root/gencore-agent.service.orig` on it is the previous unit).
- Next: push and watch CI (patch 0013's dataplane build); AGT-11 lab failover; FW-11 at scale.

## 2026-12-25: TEL-01 done, dashboard countries, QA-04 on a VMware-like VM, IDS reload fix

- **TEL-01 done** (cd15723): gfw v2's counters on `/metrics` (`gencore_gfw_v2_*`), checked
  against the dev VPP (`TestLiveGfwV2`); `TestLiveExporter` reads a running VPP's stats segment.
- **UI-05** (9fffde8): ClickHouse 016 `country_stats_1m` (by the far end's country, view plus
  one-time backfill, retention "stats"), `top_countries` in the dashboard query, "Top countries"
  card, and a Sessions tile (correlated sessions started in the period). **UI-05 done.** Checked on
  ClickHouse 26.8 (`tools/ch-validate.sh`, `TestTelemetryRowsAndDashboardQueries`).
- **QA-04** (7ecd1e2): `LAB_VMWARE=1` (VMXNET3 on root-bus slots, 39-bit vIOMMU) and
  `LAB_INSTALLER_SED` (the site's hand patches) in the lab tooling. The site's hand-patched
  0.0.2 → master a799df8 passed install, forced rollback, upgrade, upgrade from kept settings and
  reboot; the last smoke test failed the ruleset install: Suricata was restarted (capture TAPs
  recreated) during the reload, the reload read EOF and restored the previous ruleset.
- **Fix** (028c6f3): a closed command socket during a reload now waits for Suricata (3 min)
  and reloads again; a refusal or a Suricata that does not return still restores. Re-run of
  QA-04 with bundle v0.0.2-271-g7ecd1e2 started on the lab host (log `/root/qa04-vmware.log`;
  the first run's log is `/root/qa04-vmware-run1.log`).
- **QA-04 passed** on the VMware-like VM after two more fixes: the 0.0.2 installer's VPP start
  could be refused by systemd's start limit, because the package's own start failed before the
  hugepages (fixed 50a820e; the lab retries it as a site would, d8e009a). Run 4 with bundle
  v0.0.2-271-g7ecd1e2: install, forced rollback, upgrade, upgrade from kept settings, reboot and
  smoke all passed (ET Open 53,291 rules installed, iperf3 1.98 Gbit/s). Logs on the lab host:
  `/root/qa04-vmware.log`, earlier runs `-run1` to `-run3`.
- Noticed, not fixed: Suricata takes more than the unit's stop timeout to stop on the 4 GB VM
  (killed by SIGKILL after 15 s); harmless for the ruleset now, worth a look with OS-06.
- Next: restore the lab appliance (fresh install of d686057's bundle
  without `LAB_VMWARE`); push a799df8..7ecd1e2 and watch CI (patch 0013's dataplane build);
  AGT-11 lab failover; FW-11 at scale; OS-06 steps A and B.

## 2026-12-25: NAT session sync between HA nodes (AGT-11, ADR-0146, VPP patch 0013)

- **Why:** nat44-ed keeps no HA state, so after a failover every masqueraded or port-forwarded
  connection broke on the new active node, even with gfw v2's connections synced (ADR-0141).
- **VPP patch 0013** (`0013-nat44-ed-ha-session-export-import`, nat44_ed API 5.6.0):
  - `nat44_ed_ha_session_dump` lists the live TCP and UDP sessions of every worker in one dump;
  - `nat44_ed_ha_session_add` imports up to 1000 sessions per message (one barrier per batch).
    Each session is rebuilt as the in2out slow path would make it, on the worker that owns
    its outside port. Static mappings, port forwards (found by their outside endpoint) and
    hairpinning come from the node's own configuration. Re-imports refresh, and clashes are
    refused.
  - Built out of tree against the CI's vpp-dev (`natbuild` in the scratchpad, sources v26.10
    plus 0001, 0004 and 0013) and loaded with `GC_VPP_PLUGIN_OVERRIDES`. Bindings regenerated:
    additions only.
- **Agent:**
  - `vpprender.NATSyncSessions` and `NATSyncImport` (`ErrNoNATSync` without the patch);
  - hasync carries a `nat` list beside the connections, with the same deltas, full syncs and
    batches (20,000 entries of both kinds), and its own status;
  - a peer or data plane without the patch shows the reason;
  - HA page: "NAT session sync".
- **Tests:**
  - `TestNATSessionSync` and `TestSessionMessages` (unit);
  - `TestLiveNATSync`: a held masqueraded connection and a held port-forwarded one survive
    their NAT session's removal plus import, and the control breaks. 4 of 4 runs passed with
    2 workers; also passed in the main-thread suite.
  - `TestLiveNATSeveral` now checks the session limit per thread. It assumed a single thread
    and failed with workers.
- **Dev tool:** `vpp-dev.sh` with `GC_VPP_WORKERS` sets the stats segment to 256M, as the
  product does. With the default, SFDP's tenant counters ran VPP out of memory (abort in
  `sfdp_tenant_add_del`) as soon as gfw v2 zones were set.
- **Docs:**
  - ADR-0146, plus an addendum to ADR-0141;
  - admin guide 6.5: connections and their NAT sessions are carried over with engine v2 (the
    old text said no connections were);
  - release notes; patches README; tasks and remaining work.
- **Next:**
  - the dataplane CI build with patch 0013, then the live suite on its packages;
  - the AGT-11 lab failover with two appliances;
  - PERF-06 and the other hardware items.

## 2026-12-25: FW-09 and FW-05 done (ADR-0145)

- **FW-09, per-session logging from gfw v2's verdicts:**
  - gfw.api 0.6.0: a zone pair carries its logged deny entries and whether its default deny
    is logged;
  - gfw-policy exports one ADR-0056 record per denied connection while v2 enforces (shared
    budget and counters, no dedupe needed);
  - the agent compiles the log state from the rules' log modes and `defaults.log`, and names
    a default deny `default` / `intra:<zone>`.
- **Rule attribution of flows under v2:** the collector passes the egress interface;
  `MatchRule` uses the zone pair's ACL while v2 enforces.
- **FW-05:**
  - `GET /firewall/connections` adds gfw v2's allowed connections that NAT does not list
    (`source: firewall`, zones, rule, state, session handle);
  - `gfw_v2_session_close` checks the session id and calls `sfdp_kill_session`;
  - the UI shows and closes these rows;
  - hit history: ClickHouse 015 `rule_hits_1h` (uniq connections per hour from flow records,
    denials, bytes, last hit; two years, in the summaries retention), `GET
    /analytics/rule-hits`, a "30 days" column on the rules page.
- **Fixed with it:** `TestLiveGfwV2` read denials from an earlier test (the denied ring
  outlives a test, and ACL indexes are reused); it now judges only its own.
- **Verified:**
  - full live suite on the dev VPP with the rebuilt plugins: 48 pass, 2 skipped as usual;
  - after the session-close build, the v2, ALG, import and both deny-log tests pass again;
  - `dataplane/test/meta.sh` passes; `tools/ch-validate.sh` passes (015 included) and the
    agent's query was run on ClickHouse 26.8;
  - agent, pkg and web tests pass; lint is clean.
- **CI on 5f13a24:** ci passed; live failed as expected (old packages without patch 0011);
  the dataplane build is still running.
- **Next:**
  - push, then check the dataplane build of 0011, 0012 and gfw 0.6.0 and a live run on its
    packages;
  - lab: engine v2 deny log and connections on the appliance;
  - the rest of the roadmap: AGT-10/11 failover, PERF, CAP-05, FW-11 at scale, the product
    image rebuild for ClickHouse 26.8.

## 2026-12-25: CI fixes, ClickHouse 26.8, sites_1h migration, DPI-12 done

- **CI on c9214d4:** dataplane passed (patch 0010, plugins). The other runs failed and are fixed
  (pushed as 477fdc0):
  - ci: data race in the installer schema test, and 122 markdownlint errors;
  - security: ClickHouse 25.8 is end of life and bundles a Brotli decoder affected by
    CVE-2026-111497. Moved to 26.8.75.5 LTS (ADR-0087 addendum, SEC-07); a dated
    false-positive exception covers NVD's too-wide range. The product image rebuild with
    `os/test-image.sh --product` is still to do;
  - live: the suite outgrew go test's 10-minute default; now 60 minutes, job 80.
- **CI on 477fdc0:** security and the `go` job pass. Three ci jobs failed on c9214d4 as well,
  so the ClickHouse move did not cause them; all three are fixed:
  - e2e: the Makefile's `GO` defaulted to this dev box's `~/.local/go`; it now uses `go` on
    PATH first;
  - central-postgres: the ClickHouse test packages recreated the shared `gencore` database
    at the same time (`go test ./central/...` runs packages in parallel). The new `pkg/chtest`
    lock makes them take turns;
  - clickhouse-cluster: the macros were written into running nodes and reloaded, which raced
    with the server's start (CANNOT_LOAD_CONFIG). They are now mounted from the start. The
    test helper also waits 60 s for Central to become ready, where 10 s was too short for a
    fresh cluster schema (16 s measured).
  - live on 477fdc0 failed in the test step. The log needs authentication, so the failing
    test is not known yet.
- **TEL-07:** ClickHouse migration 014: `sites_1h` keeps an IP address or a single label as
  its own site, and rebuilds the misnamed hours still in `flows` (ADR-0110 addendum). Tested on
  one server and the 2×2 cluster.
- **DPI-12 done (ADR-0142):**
  - gdpi reads the server's certificate under TLS 1.2 and older and DTLS, and DTLS hellos;
  - nDPI's certificate-subject list is reached through a Gencore LGPL accessor in libndpi;
  - parity with nDPI 5.0 rose from 96.9% to 97.6%, with 77 of the 86 lost flows recovered;
  - unit tests, `fuzz_gdpi_cert` and `TestLiveDPICertificate` pass;
  - full live suite on the new gdpi (local VPP packages, without patches 0009 and 0010): 44
    pass. TestLiveCGNAT and TestLivePPPoEServer fail because those patches are missing.
    TestLiveDPIEndRecord failed once in the full run; it then passed four times, alone and
    after the certificate test.
- **Live run on 477fdc0, from its log:** four tests failed. On the dataplane CI packages:
  - TestLiveDPIEndRecord took another test's flow to port 5002 for its own; TestLiveCapture
    expected all 5 probes to arrive (fixed in the tests);
  - TestLiveCGNAT: the PPPoE server test left 100.64.0.0/24 as a drop in VPP. linux-cp keeps
    a special drop path of every attached kernel route it copied in once the route is
    withdrawn; the agent now removes that leftover (ADR-0143). It also happens in production
    when a pool or a WAN link is removed;
  - TestLivePPPoEServer: a subscriber in notice mode reached the internet in 3 local runs and
    on CI, then passed 10 times. The notice ACLs were bound correctly. Cause not found; the
    test now dumps the ACLs and a packet trace when it fails;
  - found on the way: the CGNAT per-subscriber session limit erodes when the test reruns on the
    same VPP (FW-11, open).
- **ci on f7aaeab and d51ed64:** central-postgres and clickhouse-cluster failed in
  TestTelemetryGatewayEndToEnd: device enrolment timed out. Reproduced locally on 2 CPUs.
  pgxpool's default on a 2-CPU host is 4 connections. Central's four background leaders
  (correlator, alerting, reporting, rollouts) each held one for their advisory lock, and
  enrolment's licence check took a second connection while its transaction held one. Fixed
  both: leader locks use a connection of their own outside the pool, and the store's reads in
  a Signer run on the caller's transaction. The same stall would have hit a fleet enrolling
  many appliances at once. Regression test TestEnrollOneConnection (one-connection pool).
- **PPPoE notice-mode leak: a VPP ACL plugin bug, fixed by patch 0011.** When an interface's
  ACL list changes, the plugin clears its sessions at most 100 per timeout list per pass. A
  bug ended every clear after its first pass (the check stopped at list 0, which is always
  empty), so past 100 sessions the rest survived and kept passing traffic the new ACLs deny.
  In the live suite, earlier tests left enough sessions for alice's old connections to survive
  notice mode. Upstream master has the same code.
  - **Verified out of tree:** the ACL plugin built from v26.10 plus the patch against the CI's
    vpp-dev, loaded with `GC_VPP_PLUGIN_OVERRIDES`. One ACL change on 251 sessions left 151
    unpatched and none patched.
  - **Test:** TestLivePPPoEServer opens 300 UDP flows before notice mode and counts the
    sessions left: 101 unpatched, 0 patched. The conformance tests (established connections
    survive in-place policy edits) pass on the patched plugin.
  - **Needs:** a dataplane CI build to ship it in the packages.
- **CGNAT session limit: moved into det44 (ADR-0144, VPP patch 0012).** The rerun failure
  (153 to 199 sessions under a limit of 100) was not a counting bug. gfw v2 counts its own
  sessions, and SFDP ends one-way flows after the embryonic timeout, while det44 keeps their
  sessions and ports for 120 s. det44 now holds the limit per mapping by bounding its slot
  search; the agent sets it as a `det44-limit` object and no longer runs gfw v2 for it.
  - **Verified out of tree:** the det44 plugin built from v26.10 with 0010 and 0012, loaded with
    `GC_VPP_PLUGIN_OVERRIDES`. Exactly 100 in three TestLiveCGNAT runs in a row. The test skips
    its limit part on a VPP without 0012 (checked on the CI packages).
  - **Bindings:** agent/internal/vppapi/det44 regenerated from the patched det44.api.json
    (only additions; the existing messages keep their CRCs).
  - **How to test a patched core VPP plugin without the CI build:** build it out of tree
    against the CI's vpp-dev in a throwaway container (add_vpp_plugin with the plugin's
    sources from the pinned tag plus the patches), then load it with `GC_VPP_PLUGIN_OVERRIDES`.
- **Next:**
  - the dataplane CI build with patches 0011 and 0012, then the live run on its packages;
  - the user fetches the dataplane run's packages so that FW-11 (TestLiveCGNAT) runs on them;
  - the product image rebuild for ClickHouse 26.8;
  - AGT-11 lab failover, PERF-06, DP-13.

## 2026-12-25: gfw v2 session sync between HA nodes (AGT-11, in progress)

- ADR-0141. Running connections survive a failover: the active node exports allowed TCP/UDP
  connections to the standby over the sealed sync link; VPP imports them (`gfw_v2_import`, CLI
  `gfw v2 import`), takes them over on traffic and judges them again.
- Found and avoided a VPP 26.10 crash with unbound SFDP sessions; new `gfw-synced` service in
  place of SFDP's TCP check for mid-stream connections; a late import takes over an
  out-of-state denial.
- Tests: hasync unit test, `TestLiveGfwV2Import` (3 runs), the v2/firewall/NAT live tests,
  conformance (shadow and enforce), lint and web all pass.
- Next: lab failover with a real pair; merge the FW-11 and CEN-09 agents' branches (both
  finished, not merged yet); NAT session sync needs a VPP patch.

## 2026-12-25: Multi-tenancy stage 2: scoped store, API, jobs and UI (CEN-09 done, ADR-0136)

- **ADR-0136** records the model:
  - the scope comes from the request context, and RLS is the second check;
  - `X-Gencore-Tenant` chooses the tenant;
  - provider-only routes; users and tokens split into tenant and provider ones;
  - per-tenant audit chains; licences per tenant; jobs per tenant.
- **Store:**
  - every tenant-scoped function takes the scope from context, and refuses calls without one;
  - migration 026 drops the `tenant_id` defaults;
  - every upsert and unique lookup is keyed per tenant;
  - enrolment puts the appliance into the token's tenant;
  - the default tenant's audit chain keeps its old hashes.
- **API:**
  - `X-Gencore-Tenant` chooses the tenant;
  - provider-only routes: `/api/v1/tenants` and `/api/v1/provider/{users,tokens,audit}`, plus
    IdPs, security settings, forwarding and release keys;
  - audit entries go to the acting tenant's chain;
  - Central secrets use a per-tenant AAD;
  - the CLI gains `-tenant`, and serve warns about an RLS-bypassing database role;
  - `api/openapi/central.v1.json` is regenerated.
- **Jobs:**
  - alerting, reporting and rollouts run once per tenant (`store.ForEachTenant`);
  - ids_alerts is filtered by the tenant's devices;
  - the flow collector and SNMP poller write each source in its own tenant.
- **UI:** a tenant switcher, a Tenants page, and provider/tenant selectors on Users and Audit.
  Audit exports are fetched with the tenant header.
- **Docs:** admin guide 10.10 (tenants, accounts, non-superuser database role) and a release
  note.
- **Tests:**
  - `go test -p 1 ./central/... ./agent/internal/integration/` passes on PostgreSQL 18, including
    the new `TestStoreScopes` and `TestTenantIsolationAPI`;
  - vitest: 246 tests pass;
  - golangci-lint: 0 issues.
- **Next:**
  - check on the lab with a non-superuser Central role;
  - per-tenant IdPs and sign-in settings;
  - a provider fleet view across tenants.

## 2026-12-25: gdpi on nDPI 6.0's LGPL core (DPI-11 done, ADR-0137 accepted)

- **Build:** `NDPI_TAG=6.0`, with its commit checked.
  - `dataplane/ndpi/configure.sh` runs `prepare.sh`, which audits the tree and removes
    tls/quic/dns/dhcp.c. It then configures libndpi without plugins, global context or
    libnuma.
  - `gencore-libndpi` 6.0-1 needs libc and libm only and ships the LGPL text and Gencore's
    changes.
  - CI checks the shipped `.deb`: none of the 104 functions of the removed files, the stubs
    present.
  - nDPI 5.0 (`NDPI_REF_TAG`) is built only in the test image, as the reference.
- **Classification:** gdpi classifies TLS, QUIC, DNS and DHCP from Gencore's extractors
  through nDPI's host match (`gdpi/appid.c`). Recovered with Gencore code:
  - STARTTLS mail and FTPS, RDP over TLS;
  - DoT and DoQ, AnyDesk ALPN, Tor names;
  - mDNS and LLMNR, DHCP without a host name;
  - QUIC, DTLS and TLS records;
  - Google QUIC Q020–Q046 names, QUIC draft-22.
- **Parity against 5.0** over 9,999 flows of nDPI's captures: 96.9% get the same protocol.
  - All 343 differences are reviewed in `dataplane/test/appid_expected.tsv`: 137 upstream, 88
    better, 3 changed, 115 losses.
  - The biggest loss is 82 TLS flows that 5.0 named from the server certificate (follow-up
    DPI-12, todo).
  - CI fails on any new difference.
- **Test fix:** `meta.sh` checked only the 180 `.pcapng` captures. It now checks all of them;
  38 DNS and JA4 differences that existed before are named as known.
- **Verified:** meta_test, meta_compare, the classification comparison, the fuzz targets
  (60 s each), and the gdpi live tests in a dev VPP container (new check: `TLS.YouTube` from
  the SNI).
- **Next:**
  - merge; the lab and appliance run with the next data-plane build;
  - DPI-12 (certificate names);
  - regenerate `12-remaining-work.md`.

## 2026-12-25: CGNAT on det44, deterministic port blocks (FW-11, ADR-0140, in progress)

- **Decision (ADR-0140):** deterministic NAT per RFC 7422 on VPP's det44, not port-block
  allocation on nat44-ed.
  - nat44-ed 26.10 has no port blocks and no per-subscriber limit (API read, measured).
  - det44 maps a subscriber prefix onto a pool with fixed blocks and caps 1000 sessions per
    subscriber (*measured*: 1100 flows left 1000).
  - It needs no log per connection or per block: the mapping is the record, and every change is
    audited.
- **VPP patch 0010:** det44 shipped usable only on dedicated interfaces. It dropped other
  sources, the appliance's own traffic and BGP/IKE on the WAN address, and skipped the rest of
  the feature arc. It now passes untranslated traffic and runs inside gfw v2, gdpi, flowprobe
  and gsteer. Verified out of tree.
- **Built:**
  - NAT rule type `cgnat`, validator and compiler refusals, renderer/read-back/diff/fake;
  - a session limit below 1000 via gfw v2's per-source limit;
  - `GET /api/v1/nat/cgnat` (lookup both ways, block table);
  - UI option and lookup card;
  - guide 7.4 with a sizing table.
- **Tests:** `TestLiveCGNAT` passes on a dev VPP of its own, with patched det44 and current
  plugins. With det44 loaded, the conformance suite on engine v2 also passes (Stateful, NAT,
  IPv6, UsersSchedules, AccessControl), as do TestLiveNAT, NATStatic and NATSeveral.
- **Next:** CI build with patch 0010, a lab run with 10,000 simulated subscribers, and NAT log
  search over the mapping history.

## 2026-12-25: FW-10 lab sign-off, gfw v2 enforcing (ADR-0139 addendum)

- **Lab run** (bundle d686057, plugins built locally against vpp-1215; report in
  `docs/lab/2026-12-25-lab-checks.md`, FW-10 section). Fresh install: smoke test passed.
  - **Check 1:** the 26 FW-08 traffic cases (28 with J6f and I6) give v1's results with v2
    enforcing. Zoned interfaces have no stage-1 ACL, `show gfw v2` reports enforce, and the
    feature checks pass 18/18 with engine v2.
  - **Check 2 (NAT replies):** `judged` rose by 35–37 for 30 iperf3 connections, in both v2 and
    v2-shadow; FW-08 had +6,048. `gfw-input-ip4-nat` runs after nat44 out2in on wan.
  - **Check 3 (perf, virtual lab only, unverified for hardware):** throughput and total
    clocks/packet are at parity within noise. gfw and SFDP's nodes cost about 30 % more than
    v1's ACL nodes (SFDP lookup, TCP check, handoff). This is a PERF-06 follow-up.
  - **FW-10 done.**
- **Defects fixed** (each with a test that fails without it):
  - v1 → v2 failed for every configuration with an IPS profile: gdpi's lookup contexts hold the
    stage-1 ACLs. They now stay unbound, and the relay guard is tagged `gc:guard:`.
  - Two forwards of one public port are now refused at commit; before, the apply failed.
  - Cursor-paged VPP dumps are resumed on EAGAIN. A commit had failed on `lcp_itf_pair_get`.
  - The lab scripts stop on a refused commit.
  - An address host is no longer shown as site "0.10" in the client web view. Central's
    `sites_1h` still does it and needs a migration.
- **Open checks from the first lab session:**
  - SEC-04 commit-confirmed lockout recovery passed (**SEC-04 done**);
  - CAP-04 alert → pcap passed with v2 enforcing (**CAP-04 done**);
  - IDS-10: Zeek runs on the installed appliance and its records reach ClickHouse and the API;
  - DPI-08: TLS SNI and JA4 agree with nDPI;
  - TEL-07: `dhcp_devices` and `dns_answers` come from Kea and Unbound. A real client's device
    type and Internet names could not be checked in the lab.
- **Not done:**
  - the dev-VPP conformance suites were not re-run after the cut-over fix: gc-vpp belongs to
    another session;
  - DP-13 PPPoE;
  - the branch is not merged with master's AGT-11/DPI-11/FW-11.
- **Lab state:** installer base configuration, engine v1, with the agent of this branch
  (c33fe04).
- **Next:**
  - merge this branch;
  - a CI dataplane build;
  - PERF-06: SFDP handoff and session-table sizing;
  - a migration for `sites_1h` site names.

## 2026-12-25: Multi-tenancy stage 1, data model (CEN-09, in progress)

- Migration 025: `tenants` and the default tenant; every existing row belongs to it, existing
  users and API tokens become the provider's (no change for single-tenant installs).
- Tenant column on all tenant-owned tables, per-tenant name uniqueness, composite foreign keys
  against cross-tenant references, forced row-level security driven by session settings that
  `central/internal/tenancy` sets from the request context (pool hook in `db.Open`).
- Store: tenant list/get/create/update/delete (provider scope only; default tenant protected;
  delete only when empty). Tests on PostgreSQL 16 and 18.
- Next: scope every store function, API tenant selection and provider roles, per-tenant audit,
  jobs per tenant, ClickHouse device-set filter, UI, ADR-0136 (see the CEN-09 row).

## 2026-12-25: FW-08 visibility and shadow fixes; FW-06 flood protection (ADR-0130, ADR-0134)

- **gfw v2 visibility:**
  - `GET /api/v1/firewall/v2` (mode, counters, would-be denials named by zone and rule) and
    `/firewall/v2/sessions`;
  - a Policy › Defaults card with the engine switch.
- **Shadow-mode fix:**
  - the FW-07 conformance suite now also runs with v2 in shadow mode (`make conformance-v2`,
    in CI);
  - it found SFDP's slow paths dropping ICMP errors, ICMPv6 neighbour discovery, fragments and
    traffic arriving with the session table full;
  - these now pass to stage 1 unjudged and counted (ADR-0130 addendum), and the suite passes,
    IPv6 included.
- **FW-06 done (ADR-0134):**
  - per-zone SYN, UDP and ICMP flood thresholds with random early drop;
  - concurrent sessions per source;
  - live-tested (a 300-SYN burst at a 40/s maximum let 29 through).
- **FW-10 (ADR-0139):**
  - engine `v2`: gfw v2 enforces alone; stage 1 is cut down to the DHCP relay guard;
  - NAT outside interfaces are judged after nat44-ed;
  - enforce-mode slow-path verdicts, and TCP that does not open with a SYN is denied;
  - `make conformance-v2-enforce` passes every suite;
  - open: perf parity and NAT-reply counters on the lab.
- **Merged:** lab FW-08 shadow checks (installer schema split, port-forward judging), FW-03/ENG-02
  (1:1 NAT, extra addresses, several SNAT rules, session limit, DHCP relay), CEN-09 stage 1
  (tenant data model, RLS).
- **FW-09 (ADR-0138):**
  - FTP and TFTP ALGs on expectations in gfw v2, with bounce refusal;
  - `policy.defaults.disabled_algs`;
  - live-tested;
  - also fixed: the Defaults form no longer drops the session timeouts when saved.
- **Flaky test fixed:** OpenVPN's `TestService`. The fake server wrote notifications line by
  line.
- **Next:**
  - merge the agents' branches (DOC-04/05 is in);
  - lab run of v2 shadow mode;
  - FW-09.

## 2026-12-25: Licensing (DOC-04, ADR-0132) and support processes (DOC-05)

- **ADR-0132** (by industry practice): licences are Ed25519-signed files verified offline.
  - The kinds are appliance, and fleet (Central seats). Licences name a tier and subscription
    features, and have a term with warnings from 60 days and a 30-day grace period.
  - Expiry never stops traffic. Past grace, only ruleset, threat feed (and URL category) and
    GeoIP updates from Gencore stop; GencoreOS updates never do.
  - There is no hardware or VM binding, only an optional device-id binding.
  - Central distributes licences and caps enrolment at its fleet capacity.
  - Unlicensed appliances are not degraded until licences exist.
- **Built:**
  - `pkg/license`;
  - the `tools/license` issuing CLI (keys generated at run time);
  - `agent/internal/licensing` with the clock guard, the updater gate and
    `GET/PUT/DELETE /api/v1/system/license`, plus `license.json` in bundles;
  - Central migration **024** (`licenses`, `license_assignments`), the licence and assignment
    API, `/api/v1/licensing`, `/device/v1/license` with `license_hash` in the heartbeat
    reply, and the capacity check at certificate issue;
  - System › Licence and Central › Licences in the UI;
  - guide 10.9 and a release note.
- **DOC-05:** `docs/plan/13-support-processes.md`:
  - tiers, severities and response targets;
  - case intake and bundle handling;
  - escalation, and the security path to SEC-07;
  - the knowledge base;
  - release support and end of life.

  The console `gencore-agent support-bundle` closes the OS-08 open item.
- **Tested:**
  - unit tests: signature, tamper, wrong key, dev-key rule, expiry and grace, clock
    rollback, and a fuzz target;
  - the agent API;
  - Central integration on PostgreSQL;
  - end to end with the real Central binary: assign, deliver, verify, unassign;
  - the console bundle;
  - vitest;
  - the full `go test ./...` with PostgreSQL.
- **Open (owner, OPEN-Q24):** create the production licence key at the release key ceremony and
  commit its public line, then issue the customer's licence. Fill in the support contacts and
  hours.
- **Next:** expiry e-mail and a Central alert rule; decide when unlicensed installs stop
  receiving subscription updates.

## 2026-12-25: lab run of gfw v2 shadow mode (FW-08), two defects fixed

- **Bundles:** built from this branch (master 7a0e46b → 38718dc plus fixes) with locally built
  Gencore plugins on VPP 26.10 of 2026-12-16; fresh installs on the lab appliance.
- **Defect 1 (04771e0):** every fresh install failed at the ClickHouse schema step, because the
  installer split `013_dhcp_dns.sql` at a `;` inside a comment. It now splits statements as
  `pkg/chschema` does (`TestInstallerSplitsMigrationsAsCentral`).
- **Defect 2 (b08fea5, ADR-0130 addendum):** gfw v2 allowed every port forward. It judges
  before nat44-ed, on the appliance's own public address, which the preamble admits. Forward
  entries now come ahead of the preamble in the pairs that own the public address
  (`TestGfwV2PortForwards`).
- **Shadow results:**
  - 26 traffic cases had the same results as v1, with no unexplained would-be deny and
    `table_full` 0;
  - feature checks 18/18 with v2-shadow and 18/18 with v1 (one earlier shadow run had an
    inline-IPS failure that did not come back);
  - cost on the virtual lab: about 340–480 clocks per packet (6–12 %; unverified for hardware).
- **Open, found by the run:** masqueraded replies on the WAN do not match their session (gfw
  runs before `out2in`) and keep recreating "to the appliance" sessions: 6,000 sessions for 24
  iperf3 connections. This is FW-09/FW-10 design work. A fragmented ping does not cross the
  appliance in v1 either (not investigated).
- **Not run (session stopped at the coordinator's request):**
  - TEL-07 on the lab, DPI-08 SNI/JA4, IDS-10 Zeek on the appliance;
  - SEC-04 scan and lockout, CAP-01/04 alert → pcap, DP-13 PPPoE.
- **Lab:** base configuration committed again (version 15, engine v1). The test listeners and
  IPv6 addresses were removed.

## 2026-12-25: NAT remainders and the DHCP relay (FW-03, ENG-02, ADR-0028 addendum, ADR-0133)

- **NAT (FW-03, ADR-0028 addendum 2026-12-25):**
  - static 1:1 rules become nat44-ed address-only mappings (inside host by `match.src` or the
    public address by `match.dst`);
  - port forwards, 1:1 and pools may use extra public addresses (no interface holds them;
    nat44-ed answers ARP), and the NAT addresses join the preamble's own addresses;
  - several source NAT rules, one per egress interface: their addresses become pool addresses
    the interface holds, which nat44-ed chooses by egress interface;
  - `policy.defaults.nat_session_limit` (per thread) through `nat44_set_session_limit`;
  - UI: 1:1 labels and hint, a NAT session limit card on Policy › Defaults.
- **NAT64 measured, still refused.**
  - `nat64-out2in` drops every packet of the outside interface that NAT64 does not translate,
    so a ping to the WAN address stopped.
  - `nat64-in2out` translates all IPv6 and runs before the IPv6 input ACL.
  - It needs a VPP patch; the design is in the addendum.
- **DHCP relay (ENG-02, ADR-0133):** rendered on VPP's DHCPv4 relay (`dhcp_proxy_config` per
  table, from the first relay interface's address; the link selection tells the server the
  subnet).
  - The other interfaces of a relaying table drop DHCP requests in their input ACL.
  - It is not applied while the DHCPv4 server runs, because VPP then takes UDP 67 in every
    table (warning).
  - UI warning and note.
- **Dev VPP:** the image carries `kea-dhcp4-server`, and `nat64_plugin.so` is loaded as on the
  appliance.
- **Tested:**
  - Go unit tests (`go test ./...`, PostgreSQL in a private container), golangci-lint 0
    issues; web tsc, vitest, prettier, lint (the 3 old warnings).
  - Live on a private dev VPP (`gc-vpp-nat`): TestLiveNATStatic, TestLiveNATSeveral (the old
    address placement fails it), TestLiveDHCPRelay (leases for clients on two relay
    interfaces from Kea behind eth2). The whole live suite passes otherwise (FW-07
    conformance, TestLiveNAT, TestLiveFirewall and the rest). The exceptions are TestLivePPPoE
    (redial) and TestLivePPPoEServer, because the dev VPP's packages lack patches 0007 and 0009,
    as noted before.
- **Note:** the shared deb directory's newer `gencore-vpp-plugin-gfw` (gfw v2 work in progress)
  made `gfw_v2_get` hang on a fresh VPP. The live runs above used the CI gfw plugin.
- **Next:**
  - NAT64: VPP patch, `nat64` binding, compiler.
  - The relay: a VPP patch so it can relay per interface beside the DHCPv4 server; a DHCPv6
    relay.
  - Lab checks of both.

## 2026-12-25: Secure Boot and the TPM-sealed data partition (OS-10, ADR-0131)

- **Boot chain:** Debian's Microsoft-signed shim → our signed GRUB (Debian build; SBAT copied
  from Debian's signed GRUB, version-checked) → one signed UKI per slot in each boot partition,
  with the slot's command line (root hash, slot) built in and a signed PCR 11 policy. Our
  certificate is enrolled as a MOK with MokManager (`gencore/secureboot.der` on the ESP). The
  initrd was trimmed (modules, zstd 19, no hwdb/perl): UKI 50 MB; shim refused 64 MB and more
  (measured; cause in shim not found).
- **Data partition:** first boot with a TPM 2.0 makes `/var` LUKS2 via systemd-repart
  `Encrypt=tpm2`, PCR 7 + signed PCR 11 (`enter-initrd`); recovery key enrolled in the initrd and
  kept until an admin records it; recovery prompt on console and serial when the TPM refuses,
  then resealed; `ERASE` resets the data. `DATA_ENCRYPTION=off` in the answers opts out. Old ESPs
  keep booting (kernel+initrd fallback); updates never encrypt existing data.
- **Agent:** `GET /api/v1/system/boot-security`, recovery key `GET`/`DELETE`,
  `POST .../esp` (replaces an old ESP's loaders).
- **Tested:** unit tests (bootsec, API); `os/test-secureboot.sh` on the dev image in QEMU (OVMF
  with Microsoft keys, swtpm) passed: SB on without MOK → MokManager; SB on with MOK → boots,
  lockdown integrity, LUKS2 + TPM unlock + recovery key; reboot unattended; tampered UKI refused;
  SB off → recovery key typed on the serial line → resealed; next boot unattended.
- **Unverified / open:** product image under SB (CPU isolation arguments are not applied under
  SB: runtime isolation follow-up), `os/test-image.sh` A/B and ISO tests not re-run on the new
  image, ESP replacement script, VMware vTPM and hardware TPMs, ISO installer under SB, offline
  UKI signing and release keys (SEC-02), agent refusal of bundles without `meta.gencore` on
  encrypted appliances, web UI page.

## 2026-12-25: DHCP fingerprints and DNS answers (TEL-07, DPI-08 follow-up, ADR-0129)

- **gdpi** exports each DHCP discover/request/inform/ack and each DNS answer to an A/AAAA
  question as its own IPFIX record (new templates: DHCP, DNS per family; Gencore IEs 20-33).
  No per-flow memory added. `show gdpi` counts the records. The meta comparison with nDPI now
  ignores case (DHCP names were all counted as "differs").
- **Agent:** decoder kinds `dhcp` and `dns`; tables `dhcp_events`, `dhcp_devices` (materialized
  view per MAC) and `dns_answers` (migration 013; retention "web" and "stats"; Central ingest);
  DHCP option 55/60 rules in `devclass`; `GET /api/v1/analytics/dhcp-devices` and
  `/dns-answers`; the client detail's `dhcp`; device type, OS and DHCP host name in the clients
  list.
- **UI:** a Device column and the DHCP host name in Clients, a DHCP block on the client page.
- **Tested:** unit tests (decoder, collector, classifier, API, vitest), `meta.sh`, ClickHouse
  integration (`TestDHCPAndDNSQueries`), live in a dev VPP container with the built plugins
  (`TestLiveDHCPAndDNSRecords`; `TestLiveDPIEndRecord`, URL category and custom application live
  tests still pass).
- **Unverified:** the DHCP rules on real devices, the export cost at high DNS rates (PERF-04),
  which of the appliance's own DHCP/DNS replies gdpi sees through linux-cp on the lab.
- **Next:** data-plane CI build and a lab run; FQDN address objects from `dns_answers`.

Older entries (2026-11-13 to 2026-12-25, and the snapshot of 2026-12-08) are in
[archive/STATUS-to-2026-12-25.md](archive/STATUS-to-2026-12-25.md).
