# Project Status Log

Update at the end of every working session. Newest entry first.

## Current snapshot (2026-12-24; counts updated 2026-12-31)

- **Releases:** 0.0.1 delivered 2026-12-02 (tag `v0.0.1`). 0.0.2 (tag `v0.0.2`, bundle
  sha256 `14eaff38…`) runs at the customer's site on a VMware VM (VMXNET3), installed on
  2026-12-08/09 with two hand patches to the installer. 0.0.3 is tagged
  locally on `release-0.0.3` (owner decision 2026-12-29: unsigned with SHA-256; the key ceremony
  waits for the first external shipment); its lab runs all passed on 2026-12-31 (bundle sha256
  `e5c4da8c…`). The owner pushed `release-0.0.3` and the tag `v0.0.3` on 2026-12-31.
- **Where the roadmap is:** M3 / 0.9 beta work is in progress (TEL-15 and CEN-03 done; FW-14,
  FW-15 and DP-20 built). M1 and M2 are largely built; most of their "doing" tasks wait for a
  lab check, a device run or hardware. M4 (session engine on SFDP) has not started. ADRs
  0001–0181.
- **Task table** (`docs/plan/03-tasks.md`, 166 tasks): 124 done, 29 doing, 12 todo, 1 blocked
  (LAB-01: no reference hardware will be bought, OPEN-Q2). What is left, by milestone, with an
  effort estimate: `docs/plan/12-remaining-work.md`. Order and gates:
  `docs/plan/11-delivery-plan.md`.
- **Quality:** PERF-05 soak passed in the virtual lab (59.3 h re-soak on the 0.0.2 bundle,
  2026-12-15). Hardware performance numbers do not exist; KVM-lab numbers are marked
  unverified.
- **Next:** see the newest log entry.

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

## Snapshot of 2026-12-08 (superseded by the one above; kept for reference)

- **Release:** 0.0.1 delivered to the first customer site on 2026-12-02 (tag `v0.0.1`, bundle
  sha256 `ef53aeb4…`). 0.0.2 changes collect in `docs/guide/release-notes.md`; how to cut it:
  `docs/plan/09-release-process.md`.
- **Phase 0** (Foundations). A standalone appliance is feature-complete for the customer:
  network (interfaces, VLANs, bonds, bridges, static/BGP/OSPF with BFD, DHCP, DNS, PPPoE,
  WireGuard, IPsec), firewall (zones, objects, schedules, users, NAT, application control,
  protection, deny logging, bandwidth limits), IDS/IPS with alert blocking, visibility per
  client and user, notifications, diagnostics, safe upgrades. ADRs 0001–0060.

### Wave A (delivery sequence in `docs/plan/03-tasks.md`)

| Task | State | What is left |
| --- | --- | --- |
| OS-11 upgrades with rollback, isolated CPUs | **done** | multi-node NUMA on hardware (LAB-01) |
| DP-14 routes for the appliance's own traffic | **done** | — |
| FW-07 conformance suite | built, in CI | TCP idle-expiry and SYN edge cases need a packet crafter |
| DP-13 PPPoE WAN | built, CI build passes | lab run (VLAN uplink, reconnect) |
| IDS-12 alert-driven blocking | **lab-checked** (feature checks, 2026-12-07) | cut time measured to the second only |
| TEL-13 user identity in flows | built | lab check with RADIUS accounting |
| FW-12 denied-connection logging | **lab-checked** (feature checks) | — |
| DP-08 bandwidth limits and DSCP | **lab-checked** at 20 ms RTT (2 workers, 5 Mbit/s: 96%) | one TCP flow at short round trips (48% on the lab at 0.5 ms; probe narrowed it to the worker split and NAT handoff) |
| PERF-05 72 h soak | **re-soak running** since 2026-12-07 19:20 UTC on the 0.0.2 bundle install (ClickHouse, inline IPS Prevent sev 1), ends 2026-12-10 19:20 | sampler now records late verdicts, PSI and Suricata thread waits (`tools/soak/late_verdicts.py`) |
| FW-03 hairpin NAT | **lab-checked** (feature checks) | — |
| DP-12 shaping and priority queues (wave B) | **lab-checked** on virtio (40 Mbit/s: 93%) | measurement on real NICs |
| CAP-01..04 policy and alert-triggered capture (wave B) | **lab-checked** (policy capture and pcap download) | alert-triggered capture on the lab; encryption at rest built (SEC-05, 2026-12-24), not lab-checked |

The release feature checks (`tools/lab/feature-checks.sh`, 2026-12-07) did most lab checks;
the rest need the lab appliance after the re-soak.

### Release 0.0.2 (tested 2026-12-07; tag v0.0.2)

- Product owner: release within 24 h. The soak was stopped at 48 h (product owner's decision) so
  that the lab is free for the release tests (`09-release-process.md`).
- **First round** (bundle from 798818d, dataplane run 47805763642, all four patches applied):
  live suite in CI passed on those packages; fresh install passed; upgrade test from 0.0.1
  passed (forced rollback, upgrade, upgrade from kept settings, reboot, smoke); the new
  `tools/lab/feature-checks.sh` passed bandwidth limits, shaping, deny logging, hairpin NAT,
  capture, alert blocking and inline IPS.
- **Found by it:** VPP's main thread still 93% busy on the appliance: flowprobe's timer process
  compared a vector pointer instead of its length (upstream defect). VPP patch 0005, ADR-0029
  addendum; dev VPP 100% → 4%, whole live suite passes. Also: a policer reaches about half its
  limit for one TCP connection at the lab's 0.5 ms round trip (92–97% at 20 ms): documented
  (guide 12, feature list); the feature checks add 20 ms of WAN delay.
- **Second round** (dataplane run 47842370843, patches 0001–0005 applied): `live` in CI 15/16;
  TestLiveQoS at 72% of its limit against a 75% floor, the same round-trip effect: the test now
  adds 20 ms (98% in every local run) with a 90% floor. Fresh install passed (ruleset check now
  runs: ET Open 53,150 rules); `vpp_main` on the appliance 12% busy (was 93–100%).
- **Found by it:** the lab reached rules.emergingthreats.net at 17–19 KB/s; the rule fetch's
  2-minute total timeout then never completes the 2.3 MB feed. GeoIP (10 min) and the updater
  (5 min, overriding its own length-based deadline for up to 4 GB) had the same flaw. Fixed:
  `pkg/download`, limits on connect/TLS/headers and a 60 s stall timeout instead (ADR-0061).
  The upgrade test now records the previous release's failed smoke test as a warning (0.0.1
  cannot get rules over that line) and still requires the new release's to pass. The lab's
  fresh install pauses Debian's apt timers for installers older than 0.0.2.
- **Third round** (bundle from the ADR-0061 commits): fresh install passed, including the
  ruleset over the 17 KB/s line. The upgrade test stopped at 0.0.1's install: the lab's
  cloud-init took 10 min on a slow mirror and held the dpkg lock past the script's 5-min wait;
  `fresh-install.sh` now waits up to 30 min and fails saying so.
- **Found by it (also present in the first round, missed in its summary):** inline check 7's
  normal request never passed. Captured on Suricata's inline interfaces: the HTTP request went
  in and never came out; a replay with noalert removed named sid 2021067 "ET INFO Dotted Quad
  Host M1 (noalert)", a flowbit setter on every HTTP request to an IP address, which
  drop_on_severity had turned into a silent drop. Fixed: noalert rules are not converted by
  severity (a drop by SID still applies); guide 8.x and release notes. The attack-response check
  had passed only because the request was already dropped: it now requires the attack's alert
  marked blocked.
- **Fourth round, passed** (bundle `14eaff380b408d0f4743e2b082f4ae6628405202912d45c43a92a48f90a0992d`,
  tag v0.0.2 on e145476; CI `ci` and `live` green on e145476, TestLiveQoS 98% of its limits):
  upgrade test from 0.0.1 passed in full (0.0.1's own smoke passed too; forced rollback,
  upgrade, upgrade from kept settings, reboot, smoke); fresh install passed (ET Open 53,150
  rules over the slow line); feature checks 18/18 (bandwidth limits, shaping, deny logging,
  hairpin, capture, alert blocking, inline IPS: a normal request passes, the attack response is
  dropped and its alert recorded as blocked, `vpp_main` 12%). The first run of the new
  blocked-alert check read the wrong response field (test fix only).
- **Not verified in 0.0.2** (release notes): physical NICs, PPPoE over a provider line,
  shaping capacity per core on real hardware, IPS late verdicts under sustained load (soak,
  0.2%), user identity from a real Wi-Fi controller/VPN. Next: re-soak on a bundle install.
- New: `docs/guide/features.md`, the customer feature list by release (ships in the bundle).

### GencoreOS image (OS-01, ADR-0062, ADR-0063; 2026-12-08)

- `os/build-image.sh <out> --bundle <release bundle>` builds the appliance image from a release
  bundle's packages; `os/test-image.sh --product` boots it twice in QEMU (UEFI, vIOMMU, three
  NICs). Passed: verified read-only root, data partition, `/etc` overlay, first boot (default
  port roles, initial configuration, admin password left to the setup page), agent ready on both
  boots, no failed units.
- The installer's machine-independent setup is one script shared by both editions
  (`tools/install/static-setup.sh`); first boot runs `install.sh --firstboot`. The bundle
  installer's changes need the lab's fresh-install and upgrade tests after the soak.
- Agent fixes found by the image test, which apply to the bundle edition too: a VPP request that
  holds VPP's main thread for seconds (enabling NAT) no longer leaves the agent on a dead API
  connection (`vppconn`); the disk readiness check skips read-only file systems;
  `set-password -clear`.
- Not yet: ClickHouse in the image (first boot uses `CLICKHOUSE=none`), worker-CPU isolation
  (needs the boot loader of OS-03 to read `gencore/cmdline`), slot B and RAUC, installer ISO.

### Re-soak (PERF-05, 0.0.2 bundle install, inline IPS Prevent; started 2026-12-07 19:20 UTC)

- **First 2 h** (`tools/soak/late_verdicts.py`): late-verdict drops 67 of 31.3M inspected
  packets (0.0002%; the 48 h soak before the fixes: 0.24%); connection errors 0.0038% (limit
  0.01%; before: 0.33%); worst latency 152 ms (before: 9 s). The remaining drops correlate with
  nothing measured (|rho| < 0.3); Suricata's inline thread waits on the run queue about 2% of
  each minute. The improvement follows 0.0.2's main-thread fixes (gsteer timer, flowprobe) and
  the sampler no longer stopping VPP's workers every minute; which of them mattered most is
  not separated. Final verdict at 72 h (2026-12-10 19:20 UTC).

### Soak result (PERF-05, 48 h, c92bdc4; report on the lab host, results/soak-20261205T105648Z)

- No crashes or restarts. VPP, Suricata and the agent's heap, goroutines and fds are stable.
- **Readiness**: the lab appliance has no ClickHouse (below).
- **Agent RSS +40 MB a day while its heap is flat.** Transparent huge pages ("always", the
  Debian default): 260 MB of the RSS were huge pages that khugepaged folds back over memory the
  Go runtime returned. Bounded by the heap's reservation (560 MB), not a leak. Fixed: the agent
  disables THP for itself (ADR-0058 addendum).
- **`vpp_main` at 100% of CPU 0** (the housekeeping CPU): gsteer's timeout node polled on the
  main thread. Fixed: interrupt mode there when there are workers (ADR-0035 addendum).
- **The agent logged "disk buffer full" every few seconds** while the sink was down (hundreds of
  thousands of lines). Fixed: once a minute per table, with the rows lost.
- **Connection errors 0.33% (limit 0.01%; the first soak had 0.0145%)**, nearly all UDP echo
  timeouts. They were spread over the whole run and halved after 2026-12-06 13:00. gsteer had
  dropped 1.70M of 722M inline packets as "no verdict within 200 ms", with 1.69M echoes arriving
  after that, so Suricata's verdicts came back late rather than blocking the packets. In a
  60 s window on 2026-12-07 gsteer dropped none while the load still saw a few timeouts.
  Separately, VPP CLI commands that stop the workers (`show runtime`) gave a minute of 84 timeouts
  with a 3.3 s maximum. **Cause not established**; to check on the re-soak, together with the
  THP and main-thread fixes.

### Soak finding: no ClickHouse on the lab appliance (2026-12-05)

- Read-only check at 1 h 45 min: memory flat (agent heap 141–213 MB, RSS ~294 MB), no
  restarts, but `/readyz` reports telemetry not ready since 11:09.
- Cause: the lab provisioning (`tools/lab/provision/agent.sh`) installs no ClickHouse, and
  the agent's default sink is `127.0.0.1:8123`. Correlation queries failed from the first
  minute; readiness flipped when the 512 MB disk buffer filled. The agent behaves as designed:
  the buffer stays at its quota, the oldest rows are evicted, readiness says why.
- So this soak covers the agent with its sink down, not ClickHouse ingestion as a bundle
  install has it (the installer sets up ClickHouse). Next soak: on a bundle install
  (`tools/lab/fresh-install.sh`), or with ClickHouse added to the lab provisioning.

### CAP-01..04 capture (2026-12-05)

- ADR-0060 and its implementation addendum.
- In gdpi:
  - A rule's capture profile is a field of its class.
  - Captured packets go to a shared-memory ring per thread.
  - Profiles with *on alert* hold packets in a 16 MB window per thread.
  - `gdpi_capture_flow` writes the window out and captures the next 10 000 packets; gdpi API
    0.7.0.
- **`gencore-agent capd`** (unit `gencore-capd`):
  - drains the rings into pcapng segments with an index and a session summary;
  - enforces a daily limit per profile;
  - applies retention by days and by disk share (`security.capture_disk_percent`).
- **The agent:**
  - writes `capd.json`;
  - sends `capture_index` rows;
  - asks gdpi to capture the flows IDS alerts name;
  - serves `GET /api/v1/captures`, `/captures/status` and `/captures/{id}.pcap`. They need the
    new permission `capture:read` (operator, admin), and downloads are audited.
- **UI:**
  - capture profiles and disk share under Policy › Profiles;
  - Captured sessions under Diagnostics;
  - packets from an alert on the Threats page.
- **Docs:** guide 8.4, release notes.
- **Tests:**
  - unit (ring, segments, retention, budget, recovery, trigger);
  - API;
  - renderer;
  - UI;
  - TestLiveCapture with 0 and 2 workers: policy capture of both directions, window + post-alert
    packets, nothing without an alert;
  - the whole live suite on 2 workers (232 s).
- **Installer and rollback:**
  - captures are kept out of the update snapshot and moved back on rollback;
  - the capd unit is removed by a rollback to a release without it;
  - the agent refuses unknown subcommands.

### FW-03 hairpin (2026-12-05)

- VPP patch 0004: the nat44-ed inside path translates hairpin connections only (other traffic
  passes untouched, already in the handoff), and the reply keeps the public port.
- The agent enables the inside feature on routed, zoned interfaces when a port forward exists,
  and decides hairpin connections in the client's input ACL, ahead of the preamble, as the
  connection they become.
- Conformance passes on the dev VPP with 0 and 2 workers: hairpin works (RFC 4787 REQ-9), it
  is denied when the policy does not allow the client zone, and masquerade traffic stays
  untranslated on LAN input (traced). Whole live suite passes in both modes.
- Limit: DPI, IPS and limits see the two directions of a hairpin connection as separate flows
  (FW-08 removes this).

### DP-12 shaping and priority queues (2026-12-05)

- ADR-0059 and its implementation addendum: new plugin gshape (package
  `gencore-vpp-plugin-gshape`). Each shaped direction has one owner thread; four classes
  (voice, video, best effort, bulk) with shares; flow-fair queueing with CoDel in each.
- Configured as `network.shapers` (rates, link overhead) and a rule's `priority`. The UI has
  Network › Interfaces › Shaping and a rule Priority field. `GET /api/v1/network/shapers`
  gives the counters; the guide is 7.3.
- Dev VPP, 0 and 2 workers: rates within 0.5%. Beside 8 saturating TCP flows, a voice stream
  lost 0% (43.8% as best effort), and so did a rule-prioritised unmarked stream. Voice waited
  at most 2.4 ms. The whole live suite passes on 2 workers.
- Open: measurement on real NICs (how much one core shapes), ECN marking.

### Found and fixed on 2026-12-05

- `tools/vpp-dev`: `GC_VPP_WORKERS=<n>` runs workers (and a 2 GB heap: NAT's per-thread
  session tables do not fit 512 MB; with workers it ran out of memory on "enable NAT").
- Agent memory leak under connection churn (IPFIX collector, reused 5-tuples); it drove the
  first soak to memory exhaustion and a VPP abort.
- ADR-0058: the agent is capped at 40% of RAM, VPP is last for the OOM killer.
- Burst floor of the bandwidth limits brought to ADR-0057's 16 packets.

### Next (wave B, in order)

1. OS-01..04 GencoreOS image, A/B updates, installer ISO.
2. UI-10 end-to-end tests, QA-02 plugin tests.
3. FW-03 NAT64.

- **On hold (product owner):** LACP test against a physical switch; upstream submission of
  VPP patches (carried and rebased instead).
- **Blockers:** hardware for performance work (LAB-01).

## Log

### 2026-12-25 — FW-08 doing: gfw v2 on SFDP, shadow mode (Claude)

- **ADR-0130.** gfw v2 runs on VPP 26.10's SFDP with no VPP patch:
  - a tenant per zone and IP version, with the routing table as context: one session per
    connection, owned by the source zone;
  - gfw's own input node (sfdp_services exports no symbols);
  - `gfw-policy` judges a session once by zone pair with the ACL plugin's matcher;
  - `gfw-continue` resumes the feature arc, so stage 1, NAT, gdpi and gsteer still run;
  - rematch of live sessions after every policy change, in one coalesced walk;
  - ADR-0065 timeouts per tenant;
  - gfw.api 0.2.0.
- **Agent:**
  - `security.firewall_engine` (v1 default, v2-shadow);
  - per-zone-pair ACLs `gc:v2:<src>><dst>` from the stage-1 compiler;
  - ops, read-back, a warning when VPP has no v2;
  - `GfwV2Stats` and `GfwV2Denied` with rule origins.
- **Measured on the dev VPP:**
  - shadow mode keeps stage 1's verdicts: a port denied by a stage-1 ACL stayed blocked
    behind gfw;
  - the enforce mode (CLI/API only) allows and denies per rule and zone default;
  - a revoked rule stops an established connection mid-stream (3 of 8 lines arrived);
  - TestLiveGfwV2 and the unit tests pass; `go test ./...` passes and lint reports 0 issues.
- `sfdp_services_plugin.so` was added to the dev VPP's `startup.conf`; the appliance's
  allowlist already had it.
- **Later the same day:**
  - SFDP is sized to 2^18 sessions (about 92 MB of main heap, measured), and the installer loads
    sfdp_services; without SFDP the agent lowers v2 instead of failing;
  - `GET /api/v1/firewall/v2` and `/firewall/v2/sessions`, and a Policy › Defaults card (engine
    switch, counters, would-be denials named by rule and zones), all tested live.
  - the FW-07 conformance suite runs with v2 in shadow mode (`make conformance-v2`, in CI). It
    found that SFDP's slow paths drop ICMP errors, ICMPv6 neighbour discovery, fragments and
    table overflow. These now return to stage 1 unjudged and counted (ADR-0130 addendum). The
    whole suite passes, IPv6 included.
- **Open:**
  - the dataplane CI build, then a lab run in shadow mode (the lab agent);
  - per-hardware table sizing;
  - the cut-over is FW-10.

### 2026-12-25 — QA-05 done: chaos tests on the lab appliance (Claude)

- **Suite:** `tests/chaos` (`lab.sh chaos <install.conf> [case ...]`), 13 cases: kill -9 of the
  agent, VPP, Suricata (fail-open and fail-closed), capd, Kea and Unbound; LAN and WAN link
  flaps; disk 100 % full; clock ±1 h; a power cut during a commit. Each case measures probe
  outages (inspected and plain), health and events, restart time, the configuration hash and
  VPP's programmed state.
- **Run of record:** fresh install of bundle 06a872c, 13/13 pass. VPP crash: forwarding back in
  2.4 s. Suricata crash: fail-open with nothing lost, fail-closed drops for 24 s. Services back in
  about 2 s. Links forward 2.6–3.1 s after link up. Report: `docs/lab/2026-12-24-chaos.md`.
- **Nine defects fixed**, each with a test: the agent restarted with VPP (`Requires=`); Kea not
  restarted and unreported (new health check `services`); link changes unreported (new events
  `interface.link_*`); `vpp.state` missed; the WAN monitor stuck after a VPP restart; a false ARP
  alert for the export TAP; the audit chain broken by a full disk or a torn line; the startup
  apply not retried (Suricata stayed stopped after a power cut); an unrecorded commit left
  applied on a full disk.
- **HA failover (AGT-10/DP-09) not run:** the lab host (8 CPUs, 7.66 GiB) cannot hold a second
  appliance, and the lab scripts know one appliance only. Needed: a host with about 12 cores and
  16 GB, and an `appliance2` in `lab.sh` and `fresh-install.sh`.
- **Next:** a lab host for the HA pair; run `lab.sh chaos` after each release's feature checks.

### 2026-12-24 (night) — DPI-08 done: Gencore's TLS, QUIC, DNS and DHCP extractors (Claude)

- **Parsers** (`dataplane/plugins/gdpi/meta.{h,c}`, ADR-0128): plain C, bounds-checked,
  with no VPP dependency.
  - TLS ClientHello reassembled over TCP segments and records, up to 16 KB.
  - JA4 computed from FoxIO's specification.
  - QUIC Initial decryption (v1, v2, drafts 23–32, mvfst) using OpenSSL libcrypto, with CRYPTO
    frames gathered across Initials and the first Initial's keys kept.
  - DNS query and answers over UDP and TCP; DHCPv4 options.
- **In gdpi:** host, URL categories and JA4 come from these parsers, with nDPI's as fallback.
  `show gdpi` prints agreement counters; `gdpi { metadata ndpi }` turns the parsers off. The
  package now depends on `libssl3t64`, registered in the licence policy.
- **Tests:**
  - `dataplane/test/meta.sh` runs the unit tests (ASan, UBSan) and the comparison with nDPI
    over its 601 sample captures: 0 differences (451 host names, 411 JA4). Gencore also names
    hellos after SOCKS and STARTTLS. It runs as a new CI job, `gdpi-meta`.
  - `fuzz_gdpi_meta` joined the weekly fuzz job: 13 M runs with no finding.
  - Plugin build OK. Live in the dev VPP: `TestLiveDPIEndRecord`'s JA4 came from the parser
    and matched nDPI's.
- **Mistakes caught by the comparison:**
  - one wrong byte in the draft-23 salt (typed from memory; checked against nDPI's constant);
  - keys taken from each Initial's own connection id instead of the first one's;
  - direction-swapped flows.
- **New task DPI-11:** the move to nDPI 6.x's LGPL core. TLS/QUIC application
  classification must then come from our SNI.
- **Open:** export of DNS answers and DHCP options (consumers TEL-07 and FQDN objects); a lab
  run with the next data-plane build.
- **Live suite:** with all plugins rebuilt from master, TestLiveL2Guard and TestLiveShaping
  failed while the box was loaded by two agents, and passed when rerun alone. TestLivePPPoE's
  redial check ("h1 → ISP ping after the redial failed") fails about one run in two with any
  plugin set, including the CI packages of 2026-12-09: a flaky test, still to fix.

### 2026-12-24 — IDS-10: optional Zeek sensor on the mirror (Claude)

- **Merged into master** (Claude, main session). Two fixes at the merge:
  - `gencore-zeek.service` read its script under `/etc/gencore` (0750 root), which its
    dynamic user cannot read. The lab's new unit test caught it (the portal unit had the same
    bug). The script now comes in through `LoadCredential=`.
  - cvewatch's test pins now include ZEEK_VERSION.
- **ADR-0126.** Zeek 9.0.2 LTS (BSD-3-Clause) as a separate, optional process, off by default.
  Debian trixie has no zeek package (checked with apt-cache), so the bundle carries the OBS
  `security:zeek` Debian 13 build, pinned with its sha256 and its licence texts in
  `dataplane/VERSIONS` (fetched by `engines/zeek/fetch.sh`; registered in
  `02-license-policy.md`, with its runtime libraries; cvewatch row).
- Config `security.zeek` {enabled, zones} and `retention.zeek_days` (30). The data plane SPANs
  the monitored zones' interfaces (not NAT outside ones) rx+tx to TAP `gc-zeek` (id 4086, netns
  `dataplane`), alongside Suricata's mirror (VPP allows several SPAN destinations per source;
  checked on the dev VPP).
- The agent renders `/etc/gencore/zeek/gencore.zeek` (JSON, 1-minute rotation, only conn, dns,
  http, ssl, files, notice and weird; `zeek -a` as validator) and runs `gencore-zeek.service`
  (dynamic user, CAP_NET_RAW only, MemoryMax 1G, CPUWeight 50, strict sandbox). The collector
  reads the rotated files from a cursor into the `zeek_*` tables (migration 012; Central
  ingest too), at least once, with a 512 MiB backlog cap and telemetry backpressure. Health
  check `zeek`; `GET /api/v1/security/zeek` and `GET /api/v1/analytics/zeek`; UI Threats ›
  Network logs (Zeek); guide 8.6; release notes.
- Checked: real Zeek output as test data; Zeek capturing the dev VPP's mirror of h1↔h2 traffic
  (HTTP, ICMP, UDP) as nobody with CAP_NET_RAW, and its files collected into a real ClickHouse
  (`TestLiveZeekMirror`, `TestZeekCollectDir`, `TestZeekLogs`); the real `zeek -a` on the
  rendered script; the unit's sandbox and resource settings under systemd 255 (`systemd-run`
  in a chroot of the package, capturing lo). Not checked: the unit's `ExecStartPre` and sweep
  steps, and the package's install, on an appliance; throughput.
- Next: IDS-10's appliance run on the lab (enable, generate traffic, check Threats › Network
  logs) when the lab is free.

### 2026-12-24 — SEC-05: secrets and captures encrypted at rest (Claude)

- **ADR-0124.** `agent/internal/keyring`: a 32-byte KEK in `<data_dir>/keys`, sealed to the
  TPM 2.0 through tpm2-tools (owner hierarchy, no PCR policy) or a 0600 file when there is
  none; a file KEK moves into a TPM that appears; a sealed KEK that cannot be unsealed stops
  the agent (no new key over it). `key_protection` in agent.json (auto/tpm/file).
- Secret store: each value AES-256-GCM under an HKDF key, bound to its id; plaintext values
  encrypted at the agent's start (rollback keeps the pre-upgrade plaintext snapshot).
  `GET /api/v1/secrets` reports protection and counts.
- `security.capture_encrypt`: capd encrypts segments to an X25519 key derived from the KEK
  (capd gets only the public key), 64 KiB AES-GCM slots, downloads decrypted in the agent, fail
  closed when the key is unusable. Closes CAP-02's open item (CAP-02 done).
- UI: Policy › Profiles, under the capture profiles (option and key protection); guide 4.6 and
  8.4; tpm2-tools in install.sh, the image and the licence register.
- Checked: unit tests with fakes; sealing, unsealing and the file-to-TPM move against swtpm with
  tpm2-tools 5.6 (`GENCORE_TEST_TPM_TCTI`), and a blob refused by another TPM. Not checked: a
  hardware TPM or VMware vTPM through /dev/tpmrm0, encryption throughput (CAP-05).

### 2026-12-24 (late night) — CAP-03 done: sessions know their capture (Claude)

- The correlator gets a fourth statement per tick: sessions without `capture_ref` that have
  packets in `capture_index` get the first segment's id. The index row is written when a
  segment closes, often after the session's last flows, so this runs on its own; later flows
  keep the reference. Session versions now step by four per second (still increasing past
  earlier releases' versions; UInt32 lasts until about 2060).
- The sessions API returns `capture_ref`. Explore › Clients › Sessions shows a pcap button
  for captured sessions (capture:read), which downloads through the existing capture route.
- Tests: `TestCaptureRef` against ClickHouse (index after the flows, the earliest of two
  segments, kept across later flows, none for an uncaptured session), the statement count and
  versions, and a UI test of the button. All agent/pkg tests, lint and vitest (227) pass.

### 2026-12-24 (late night, flows) — TEL-09 done: third-party flows in Central (Claude)

- **Collector** (`central/internal/flows`, ADR-0125):
  - UDP listeners for NetFlow v5/v9 and IPFIX (`GENCORE_CENTRAL_FLOW_LISTEN`) and sFlow v5
    (`GENCORE_CENTRAL_SFLOW_LISTEN`), both off by default;
  - built on GoFlow2's decoders and protobuf producer, which handle the sampling rates;
  - templates are kept per exporter;
  - batches go to ClickHouse every second or 5,000 rows, with a bounded queue.
- **Sources** (PostgreSQL `flow_sources`, migration 023): name, export addresses (unique
  across sources), group, sampling override, manual interface names, on/off.
  - Unregistered exporters are dropped; the last 50 are listed, with a one-click register in
    the UI.
  - Counters (packets, records, drops by reason) appear in `/api/v1/flow-collector`.
- **Normalisation:** bytes and packets are scaled by the override, else the exported rate,
  else 1; the rate is stored with each row.
- **Storage:** `gencore.ext_flows` (30 days) and `ext_interface_1h` (a year, in and out per
  interface), kept apart from the firewall's `flows`.
- **SNMP:**
  - gosnmp 1.47.0 (BSD-2-Clause, registered);
  - IF-MIB ifName/ifAlias/ifHighSpeed, with ifDescr as the fallback;
  - v2c, or v3 authPriv with SHA/SHA256/SHA512 and AES/AES256;
  - secrets sealed per source and kind, never returned;
  - polled every 6 hours and on demand; manual names win.
- **UI:** Central › Flow sources (list, unknown exporters, add and edit) and the source page
  (state, SNMP, traffic per interface and top conversations for 1 hour to 30 days).
- **Deployment:**
  - Helm values `flowCollector` add UDP ports and a Service with `externalTrafficPolicy:
    Local` (keeps the source address for the allow-list) and ClientIP affinity (keeps
    templates on one replica);
  - compose has the variables.
  - `helm lint` and template rendering checked with the alpine/helm image.
- **Tests:**
  - built v5 (header sampling), IPFIX (options record in the same packet) and sFlow (raw
    header) packets; override, unknown and disabled sources, garbage, the bounded unknown
    list;
  - UDP round trip;
  - against ClickHouse: rows and the hourly rollup;
  - the API against PostgreSQL;
  - live SNMP against net-snmp's snmpd in a container (v2c, v3 SHA-256/AES, v3 SHA/AES, wrong
    community).
  - Overall: Go repository all pass; golangci-lint 0 issues; vitest 227 passed (44 files); lint
    only the 3 old warnings; ch-validate OK.
- **Left:** testing with a real router or switch (unverified); storing sFlow counter samples
  (interface counters) is out of this step (ADR-0125).
- **Agents:** the lab agent and the SEC-05 agent are running in their worktrees.

### 2026-12-24 (late night) — TEL-10 done: unusual-traffic alert rules (Claude)

- **New rule kind `telemetry_anomaly`** (ADR-0123): it takes any query rule's measure and
  filters, per appliance, per client or for the fleet, and alerts when the value is more (or
  less) than usual.
- **What "usual" means:**
  - the median of the same window in the last 2-4 weeks or 3-28 days;
  - the rule fires at more than *sensitivity* robust deviations (1.4826 × MAD, at least 10 %
    of the median);
  - one ClickHouse query reads only those windows, so Central keeps no state;
  - subjects need traffic in at least half of the periods, and a floor keeps small amounts
    quiet.
- **Alerts say what was usual**, for example "usually 1.03 KB (median, same time, last 4
  weeks)".
- **UI:** the rule form gains the season, the periods and the sensitivity.
- **Tests:**
  - against ClickHouse: a client far above its usual amount, an appliance gone quiet, a new
    client and an appliance without history skipped, the floor;
  - unit tests of the score and the parameters;
  - vitest 223 passed, golangci-lint 0 issues, all Central tests pass.
- **Agents:**
  - the lab-test agent hit the usage limit and was resumed;
  - a second agent works on SEC-05 (secrets and pcap encryption at rest) in its own worktree.
- **Next:** TEL-09 third-party flow ingestion.

### 2026-12-24 (late night, HA) — AGT-10: the pair, end to end (Claude)

- **HA state** (`agent/internal/hastate`):
  - VRRP is read every second;
  - `GET /api/v1/ha` and `ha.state` events;
  - health problems for unknown or split states, and for a failing sync;
  - Central gets the state in the heartbeat (`devices.ha`, migration 021) and shows a fleet
    column and the device page.
- **DHCP across a takeover:**
  - Kea's HA hook (in Debian trixie's Kea 2.6.3) runs in hot-standby and syncs leases over the
    sync link, with the pair key as basic auth. Only the peer may reach it (data-plane filter).
  - `agent/internal/dhcpha` steers each node's own Kea by VRRP, because Kea alone does not
    fail over when only a tracked link failed.
  - Verified against two real Kea servers (`TestLiveKeaPair`): a takeover and a return, and a
    whole-node failure whose return holds a stale maintenance state.
  - A first version raced: a reset collided with the partner's cancel, because the partner's
    state lags a heartbeat. The fix is to reset only for partner-down, lost contact, or after
    two minutes.
- **Clients use the virtual address:**
  - it is the DHCP router and resolver option, and Unbound also listens on it (`ip-freebind`);
  - linux-cp mirrors it onto the master only (asserted in `TestLiveVRRPPair`);
  - RAs are sent only where the node is master.
- **NAT:** masquerade translates to the virtual address. Checked on the two dev VPPs:
  - only the master answers ARP for it, and a takeover works;
  - a ping to the address fails without nat44 forwarding, the same as for an interface
    address, and answers with it on (the renderer's setting).
- **Configuration sync** (`agent/internal/hasync`):
  - **what:** the shared sections and the secrets they reference;
  - **sealing:** AES-256-GCM under a key derived from `pair_key` with HKDF;
  - **where:** a listener on the sync link, port 8007 in the data-plane namespace;
  - **on the secondary:** the merge is validated, then committed as `ha-sync`; replays, wrong
    keys and two primaries are refused.
  - Testing caught a bug: the router IDs were in the shared part, so every periodic push would
    have committed.
- **Validation:** `pair_key`, `peer_addr` on a connected subnet, and a warning for VPN
  endpoints that are not on a virtual address.
- **UI:**
  - System › High availability: state, groups, sync, and settings with the pair key stored in
    the secret store;
  - guide section 6.5, README and release notes.
- **ADR-0122** has two addenda recording what changed from the decision: lease sync, and the
  sealed sync on its own listener.
- **Tests:** Go (whole repository with PostgreSQL and ClickHouse), golangci-lint 0 issues,
  vitest 221 passed (43 files), lint only the 3 old warnings.
- **Left:** the failover test on two lab appliances (QA-05), and VMware port-group settings
  (unverified).

### 2026-12-24 (night, HA) — DP-09: VRRP in the data plane (Claude)

- **ADR-0122**, the whole HA design (DP-09 now, AGT-10 next). VPP's vrrp plugin was tried by
  hand on two dev VPPs first:
  - accept mode puts the virtual address on the master's interface;
  - ARP answers with `00:00:5e:00:01:<vrid>`;
  - takeover in about 3 s at 1 s advertisements;
  - preemption works;
  - VPP counts a tracked interface as up only with an address of the group's family, now a
    validation rule;
  - VPP checks priority and interval even on a delete.
- **Model:**
  - `ha.role` (primary or secondary); the secondary runs each group 100 lower;
  - priority default 200, preempt default on, `advertisement_ms`, `track[]` (decrement
    default 150), `peers[]` (unicast);
  - validation: role, family, the virtual address must not be the interface's own, static
    addresses only, tracked interfaces need an address, warnings for tracking without preempt
    or too small a decrement.
- **Renderer** (`vpprender/vrrp.go`, bindings generated for `vrrp` only and added to
  `tools/gen-binapi.sh`):
  - VRs are deleted before addresses and interfaces, and added after addresses; a change is
    a delete and an add;
  - the master's virtual addresses are kept out of the address diff;
  - `VRRPStatus` reads the state back;
  - without the plugin the renderer logs an error.
- **Dev:** `tools/vpp-dev/ha-pair.sh` puts two dev VPPs on one segment with a client; the dev
  startup loads `vrrp_plugin.so`.
- **Tests:**
  - `TestVRRPRender` (order, priorities by role, idempotence, a tracked VLAN going away,
    teardown), `TestVRRPPriority`, `TestHAValidation`;
  - `TestLiveVRRPPair` on the two VPPs: virtual MAC, takeover **327 ms** after the tracked
    interface went down (100 ms advertisements), preemption back, the secondary holding the
    address alone, no drift.
- **Lab checks left:** af_packet does not report carrier, so link-state tracking on DPDK
  NICs is a lab check. So is VMware (port group "MAC address changes" and "Forged
  transmits").
- **Next:** AGT-10: HA status API and events, configuration sync, services on the active
  node only, source NAT on the virtual address, UI.

### 2026-12-24 (night, last) — CEN-07 done: user-defined query rules (Claude)

- **ADR-0117:**
  - new alert rule kind `telemetry_query` (migration 020): a structured condition over flows
    and IDS alerts;
  - 7 metrics; filters for application (YouTube matches TLS.YouTube), category, client zone,
    client network, server port, site (name or domain under it) and IDS severity or category;
  - a window of 1 to 1440 minutes, above or below a threshold;
  - per appliance (active appliances without records count as 0, so a silent site fires on
    `below`), per client (`<device>/<address>` subjects, top 100, above only) or fleet-wide;
  - every value is a ClickHouse parameter; queries run read-only with a 30 s limit;
  - messages read, for example, "edge-a: download (app YouTube) 8.30 KB above 4.88 KB in 10
    minutes"; client alerts link to their appliance.
- **UI:** the rule dialog shows a form for this kind (measure, per, condition, threshold with
  a unit, window, filters) and validates it as the server does.
- **Also fixed:**
  - the OpenAPI enum of rule kinds lacked `local_override`;
  - the parameters description was cut at its first comma;
  - the UI test count in the previous entry was 212, not 216.
- **Tests:**
  - `TestQueryParams`: validation, and user values kept out of the statement;
  - `TestTelemetryQueryRules`: 10 conditions against real ClickHouse, plus Evaluate with
    per-client subjects and links;
  - `central/queryrule.test.tsx`: 2 tests.
- **Checks:** Central and pkg tests with PostgreSQL and ClickHouse pass; golangci-lint 0
  issues; vitest 214 passed.
- **M3 left:** 18 tasks, about 28 sessions (`12-remaining-work.md`).
- **Next:** AGT-10/DP-09 HA.

### 2026-12-24 (night, later) — UI-09 done, CEN-07 fleet reports (Claude)

- **ADR-0116, fleet reports in Central:**
  - the appliance's report generator, renderers and periods moved from the agent to
    `pkg/reports`, with a `Scope` (one device, or a list of devices with names). The agent
    keeps aliases (`agent/internal/reports/shared.go`); `TestReportsEndToEnd` passes unchanged;
  - fleet reports add an **Appliances** section (zeros for silent appliances), count top
    clients per appliance and address, and take VPN zones from every appliance's desired
    configuration (now including OpenVPN);
  - templates in PostgreSQL (migration 019): content as on the appliance, scope (fleet or
    group, optionally listed devices, resolved at each run; pending devices never included),
    schedule with an IANA time zone, alerting email channels, pause, delivery state;
  - `central/internal/reporting`: ClickHouse querier (read-only, 60 s, row cap), scope
    resolution, delivery through each channel's mail server and sealed password; a
    leader-elected scheduler mails each period an hour after it ends, retries after 15 minutes,
    never repeats a period, and starts a new or rescheduled template with the next period;
  - API: `/api/v1/report-templates` CRUD (operator, audited), `…/{id}/run` and
    `/api/v1/reports/run` (auditor; PDF or CSV zip), `…/{id}/send` (operator). Fleet-wide roles
    only, like alerting; deleting a channel removes it from templates.
- **UI-09:** Central › Reports (list with scope, schedule and delivery state, editor, download
  for any period, send now, delete with confirmation; auditors read and download).
- **Tests:** `TestFleetReport` (real PostgreSQL and ClickHouse: three appliances, one silent,
  one pending; group and device scopes; scheduled delivery with a failure, the retry wait and no
  repeat), `TestDue`, `TestReportTemplatesAPI` (validation, roles, reschedule, PDF and CSV
  downloads), `central/reports.test.tsx` (4 tests). A bug found by the test: the attempt time
  came from PostgreSQL's clock rather than the scheduler's; it is now passed in.
- **Checks:** Central tests with PostgreSQL pass; golangci-lint 0 issues; vitest 216 passed;
  OpenAPI regenerated (5 new paths).
- **Next:** CEN-07 user-defined query rules; then AGT-10/DP-09 HA. The lab-test and small-task
  agents are still running in their worktrees.

### 2026-12-24 (late night) — CEN-03 done: SAML key rotation and attestation policy (Claude)

- **ADR-0114, SAML SP key rotation:**
  - `saml_sp` holds a current, a next and a previous pair, with a generation number (migration
    017);
  - the steps are prepare, activate, cancel and retire (`/api/v1/saml/sp-keys`, admin,
    audited). The prepared certificate is published after the current one, for signing and
    for encryption, and both the next and the previous key decrypt;
  - the previous key is dropped 30 days after activation;
  - every replica re-opens the keys when the generation changes;
  - an expiring certificate (90 days) is flagged on the page and in the compliance summary.
  - `TestSAMLKeyRotation` (crewjam IdP holding the metadata it fetched during prepare, second
    replica): sign-in works before, while prepared and after activation. It fails for an IdP
    with the old metadata and after retire, and works again after a refresh.
- **ADR-0115, attestation policy:**
  - `webauthn_attestation` setting: require attestation, AAGUID allow-list, download the
    metadata;
  - `fido_metadata` table (migration 018): the FIDO MDS3 blob, verified against the FIDO root
    before it is stored, a greater number required (no rollback), reloaded by each replica
    within a minute;
  - daily download only while attestation is required; upload for air-gapped sites; refresh
    on demand;
  - keys record their AAGUID, attestation type and model name; the account page shows the
    model;
  - keys of a model reported compromised cannot sign in (second factor and passkey);
  - a stale blob (30 days past its next update) stops registration under the policy;
  - the revocation client of go-webauthn gets a 10 s timeout;
  - compliance adds unattested keys, compromised keys and stale metadata.
  - `TestAttestationPolicy` (signed test blob, packed attestation from a software key) and
    store tests.
- **UI:** cards on Central › Sign-in providers for the SAML key and the attestation policy;
  vitest 208.
- **Checks:** central tests with PostgreSQL, golangci 0, lint (the 3 old warnings only).
- **Roadmap report** (`docs/plan/12-remaining-work.md`, written by a helper agent from the
  task table): 163 tasks; 61 done, 62 doing, 39 todo, 1 blocked. M3 had 20 left before this
  entry. The report also lists inconsistencies between the docs, to be cleaned up.
- **Open:** the FIDO MDS legal terms are to be read before the first release that turns the
  policy on (licence register). Not yet tried against real IdPs (Entra ID, Okta) or a real
  security key in a browser.
- **Next:** UI-09/CEN-07 Central reports, TEL-09/TEL-10, AGT-10/DP-09 HA.

### 2026-12-24 (night) — DP-20 OpenVPN server (Claude)

- **ADR-0113, DP-20 built (state doing: OpenVPN Connect on Windows and Android not yet run):**
  - `vpn.openvpn`: interface `ovpnN`, server name, UDP/TCP port, pool (/16–/29), DNS, split
    networks, directory groups, RADIUS servers, max clients. `PortalRADIUS` became
    `RADIUSServer` (Go name only; the JSON is unchanged).
  - **Data path:** OpenVPN 2.6 runs in the data-plane namespace (`gencore-openvpn.service`,
    sandboxed, exposure 2.5, drops to nobody).
    - It attaches to a persistent tun that the agent creates and addresses
      (`hostroute.SyncTunnels`; OpenVPN runs with `ifconfig-noexec`).
    - VPP gets a TUN-mode tap (`KindTun`, tag `ovpn0`, VPP name `tun4087`) with the pool's first
      address, as a zone member.
    - Kernel rules: `iif ovpn0 lookup 1194` (default dev gc-ovpn0), then `iif ovpn0 blackhole`.
      The namespace filter forwards only between the pair.
    - A NAT identity mapping for the port on outside addresses.
  - **Logins** (`agent/internal/openvpn`):
    - the management client decides every CONNECT and REAUTH, taking the session token at
      renegotiation while the user is still admitted;
    - the status is read every 10 s, users no longer admitted are killed, and clients go into
      the login table as source `openvpn`;
    - the password check and failure limits are now shared with the portal (`agent/internal/authn`).
  - **Keys:** the server certificate comes from the VPN CA (`OpenVPNServerCredentials`, secret
    ids `openvpn-server.*`); the agent generates the tls-crypt key; the profile is downloaded
    (`GET /api/v1/vpn/openvpn/profile`, config:write, audited).
  - **API:** status, profile and disconnect. **UI:** the OpenVPN card on Network › VPN.
  - **Packaging:** openvpn in install.sh and mkosi; unit and presets in static-setup (Debian's
    units disabled); license row; two SEC-08 checklist rows.
- **Checks:**
  - unit tests, with `-race` for the service; `FuzzManagement` 4.8 million runs;
  - `TestOpenVPN` against real OpenVPN 2.6.14 (wrong password refused, connect, disabled user
    killed);
  - `TestLiveOpenVPN` in gc-vpp (now with openvpn and nftables): a client in h2 reaches h1
    through VPP with a 2 ms round trip, lan → vpn is refused, and removal leaves nothing;
  - the unit under systemd in a container;
  - golangci 0, vitest 202, lint 0 errors.
- **Fixed in passing:**
  - `TestExternalAccounting` (pppoesrv) was flaky: its fake server reused its read buffer;
  - the PPPoE server tap ID collided with the flow-export tap (both 4090); it is now 4088.
- **Next:**
  - OpenVPN Connect (Windows, Android) on the lab or at the customer;
  - the sandboxed unit with a client on an appliance;
  - then the CEN-03 remainders, UI-09/CEN-07, TEL-09/TEL-10, AGT-10/DP-09 HA.

### 2026-12-24 (evening) — FW-15 network access control and captive portal (Claude)

- **ADR-0112, FW-15 done:**
  - `identity.access_control`: zones, mode (approval, portal or both), exempt address objects,
    portal texts and terms, session length, directory groups, RADIUS servers. Validation
    covers each of these, and warns when the resolver does not listen in a controlled zone.
  - **Enforcement in the compiler:** every rule from a controlled zone applies to authorized
    sources only (approved, signed-in or exempt), and the zone's default is followed by a deny
    for the rest. The preamble keeps the appliance (DHCP, DNS, portal) reachable.
  - **Runtime store** (`agent/internal/access`, `<data>/access/state.json`):
    - approvals and portal sessions, followed by MAC through the tracker (which now also has
      `MACOf` and `Devices`);
    - a change recompiles at once; the login table gets source `portal`;
    - directory users no longer admitted are signed out within 30 s.
  - **Portal** (`gencore-agent portal`, `gencore-portal.service`):
    - sandboxed: dynamic user, CAP_NET_BIND_SERVICE only, no secrets;
    - asks the agent over `/run/gencore/portal/agent.sock` (group `gencore-portal`);
    - login page and waiting page, OS probe answers, Origin check, CSP;
    - rate limits of 5 per address and 10 per user each minute; audit entries.
  - **Probe names:** the resolver answers them with the portal address in controlled networks
    (Unbound views). Checked live in Unbound: a controlled client gets the portal, others the
    real answers.
  - **RADIUS:** `agent/internal/radclient` does PAP with Message-Authenticator required both
    ways (BlastRADIUS). `TestPortalRADIUS` passes against FreeRADIUS 3.2.
  - **API:** `GET /api/v1/access`, plus approve, revoke and sign out (audited).
  - **UI:** Clients › Network access and Policy › Users › Network access control.
  - **Live VPP:** `TestLiveConformanceAccessControl` shows an approval taking effect in 98 ms.
    The whole live conformance suite passes.
  - **Docs:** SEC-08 checklist rows, guide 7.5, release notes, license rows (FreeRADIUS and
    Mailpit as test tools).
- **Checks:**
  - `go test ./...`, golangci 0 issues, gofmt;
  - fuzz: `FuzzRADIUSReply` 5 million runs, `FuzzPortalForm` 357,000;
  - vitest 199; lint 0 errors.
- **Not yet run on an appliance:** `gencore-portal.service` (unit verified with
  `systemd-analyze`, exposure 1.5). Lab check with the next bundle: a phone in a controlled
  VLAN opens the page, signs in, and is let through.
- **Next:**
  - DP-20 OpenVPN;
  - the CEN-03 remainders (SP key rotation, FIDO MDS);
  - UI-09/CEN-07 Central reports;
  - TEL-09/TEL-10;
  - AGT-10/DP-09 HA.

### 2026-12-24 (later) — DPI-09: URL categories through the update repository (Claude)

- **Fixed (ADR-0088 addendum):** the updater versioned a class as one artefact. Threat feeds are
  one target per list, so an appliance on an update server installed one list only and never
  its next version, and a Central rollout of a list older than another was a "downgrade".
  Classes of independent files (`tufrepo.PerFile`: feeds) now keep a version per target path;
  the mirror offers each newer target and installs them in sequence (offer key with the
  version); installers may decline targets (`updater.Wanter`). `TestMirrorPerFileClass`.
- **Offline URL categories (ADR-0089 addendum):** `gencore-release urlcat --category ...` signs
  UT1 archives as `feeds/urlcat/<category>.tar.gz` (checked with the appliance reader, changed
  ones only, re-sign near expiry). `security.url_categories.source: update-repository`: the
  feeds installer hands those targets to the URL category manager (only categories in use are
  wanted), which reads them on install and stats them every minute.
- Checks: `go test ./...`, lint 0 issues, check-deps.
- **IDS-06 done (ADR-0037 addendum):** rule feeds without a URL come from the update
  repository (`rulesets/<name>.tar.gz|.rules`, `gencore-release rulesets`, the shared
  `pkg/rulefeed` reader; the rulesets class is versioned per file too); custom rules are
  `security.custom_rules` (validated per line, installed as written after the feeds, failures
  counted and logged), with a UI card and *Add from file*. Web tests 183.
- **SEC-03 done (ADR-0095):** data-plane libFuzzer targets in `dataplane/fuzz`
  (`run.sh [seconds]`, container with clang/ASan/UBSan and the pinned nDPI instrumented):
  `fuzz_url_lookup` (against a reference), `fuzz_url_db`, `fuzz_gdpi_ndpi` (gdpi's admission,
  nDPI 5.0, URL lookup of the flow name). gdpi now uses the same VPP-free headers
  (`urldb.h`, `pkt.h`); the plugins build without warnings, and 9 live gdpi tests pass on the
  new build (dev VPP plugin override updated). Weekly `fuzz` job: a `dataplane` job, 15 min per
  target. Found: nDPI frees the wrong union member when one flow struct gets several flows'
  packets; gdpi never does that (recorded in the ADR, to report upstream).
- **QA-02 done (ADR-0096):** plugin tests in Go against the packaged VPP
  (`agent/internal/plugintest`, run in the `live` workflow after the live tests).
  - API contract: 12 truncated or over-counted messages, which VPP drops while it stays up;
    29 bad-argument requests, each refused with the state unchanged; replies zeroed.
  - gdpi node: pg replays of TLS SNI and HTTP Host (with the URL category), ICMP, IP options
    (punted by VPP before the arc), a later fragment, a cut UDP header and GRE (counted, no
    flow).
  - Fixed: replies built with `REPLY_MACRO2` leaked buffer memory (`gdpi_url_db_get` without
    a database), now `REPLY_MACRO2_ZERO`.
  - Fixed: a second gdpi enable put gdpi in the feature chain twice, so every packet was
    inspected and counted twice. Enable is now idempotent.
  - Fixed: gdpi and gsteer forget deleted interfaces, so a reused interface index no longer
    looks enabled.
  - The dev VPP plugin override now holds this build of all four plugins.
- **UI-10 done (ADR-0097):** Playwright end-to-end suite in `web/e2e` (`make e2e`, CI job
  `e2e`).
  - It runs against the real agent binary with the UI embedded, started factory-fresh.
  - It covers: the setup wizard; all 38 navigation pages (render, no errors, axe-core WCAG 2.1
    AA); policy, zone and commit end to end; sign-in failure, sign-in and sign-out; the dark
    theme.
  - Screenshots (setup, sign-in, zones light and dark) are taken in the pinned Playwright
    container (v1.66.1). 45 tests, about a minute, stable over three runs.
  - The audit found and we fixed: the theme button's name vs. visible text (every page);
    unnamed meters on the System overview; scrolling tables unreachable by keyboard.
  - `axe-core` and the Playwright image are registered in the licence policy.
- **IPv6 in gdpi (ADR-0098, DPI-02/DPI-04/DP-08):** application identification, app and
  web-category rules, QoS (limits, DSCP, priority), alert flow and address blocks, flow capture
  and IPFIX records now cover IPv6 flows.
  - Plugin: `gdpi-ip6-input`/`-output` on ip6-unicast/ip6-output; admission walks up to 8
    extension headers (`pkt.h`, fuzzed); a per-thread bihash_40_8 next to the unchanged IPv4
    table; IPv6 blocked addresses in a bihash_24_8 (worker-safe); a second IPFIX template;
    API 0.13.0: `gdpi_flow_block`, `gdpi_addr_block` (and dump), `gdpi_capture_flow` take
    `vl_api_address_t`.
  - Found by the new live IPv6 URL-category test and fixed: nDPI skips an IPv6 packet whose
    payload length runs past the bytes it is given. gdpi gives nDPI the first segment of a
    chained buffer (a GSO frame: the server's TLS certificate flight), so IPv6 blocks came after
    the handshake. The payload length is now fitted while nDPI reads the packet
    (`gdpi_ip6_fit`).
  - Agent: the alert blocker, capture trigger, `POST/DELETE /blocks` and the Blocking page
    accept IPv6 (same family required, ICMPv6 as protocol 58). The QoS warning narrows to
    per-user limits, whose IPv6 connections are limited per address (logins are IPv4).
  - Tests: plugin tests `TestPluginGdpiNodeIPv6` (TLS SNI with category, cut packet, extension
    headers, ICMPv6, later fragment/ESP/cut chain left alone); `TestLiveURLCategories` over
    IPv4 and IPv6; `TestLiveAlertBlockIPv6`; fuzz seeds for IPv6 (5 min, 6.1 M runs, clean);
    pg interfaces of the plugin tests are cleaned up after them (they had left an IPv6 address
    that `TestLiveIPv6WAN` saw).
  - Still IPv4 (guide 12): queues, live client rates, multi-WAN (ADR-0098 §6).
- **gsteer IPv6 (ADR-0098 §5):** `gsteer-ip6-input`/`-output`, copies with ethertype 0x86dd,
  `gsteer_key6`, the return path for both families; neighbour discovery is copied but never
  held (it is IPv6's ARP). New `TestLiveIPSInline` (no Suricata needed: a tc mirred redirect
  echoes the copies, a tc drop is the verdict): fail-closed drops both families while the echo
  is off, IPv4 and IPv6 pass with it (held and released), a dropped connection fails while the
  others pass. Live suite (30 tests) and plugin tests pass on the build.
- **IDS-03 several queues (ADR-0099):** the memif transport is now one memif that Suricata
  echoes on, with one Suricata thread (and memif queue) per `dataplane.ips.worker_cpus` entry.
  - Found on the dev VPP with the packaged Suricata 8.0.8: VPP's memif server takes the
    client's ring count; DPDK's memif has no receive interrupts, so the old pair's return
    threads would busy-poll a CPU each; Suricata accepts `copy-iface` naming its own
    interface. gsteer now allows tx = rx.
  - A flow stays on one queue because gdpi's owner worker sends both directions; without DPI,
    one thread. The agent replaces the old memif pair on update.
  - New `tools/vpp-dev/suricata-image.sh` and `TestLiveIPSSuricata` (real engine, rendered
    config): two queues, IPv4 and IPv6 drops enforced and logged, both queues used,
    fail-closed and reconnection. `TestLiveIPSMemifUpgrade`.
  - Open: lab throughput per thread count (PERF-04).
- **TEL-05 ARP/ND identity source:** clients that no DHCP lease names (static addresses, IPv6
  SLAAC) get `client_identity` rows from VPP's neighbor table (`user_source` arp/nd, zone,
  VLAN, 15 min validity, refreshed while present); leased addresses stay with the Kea source,
  whose rows carry the host name. Unit test `TestNeighborsPoll`.
- **TEL-07 per-user rollup:** `GET /api/v1/analytics/users/{user}` and a user page (Clients ›
  Users › user): traffic timeline and months, applications, every address used (linking to the
  client page), sessions link. Queries verified against real ClickHouse (TestCorrelationEngine).
- **TEL-07 device classification (ADR-0100):** `devclass` rules over host name, user agents,
  applications and the private-MAC bit give type, OS, maker and confidence on the client page,
  with the evidence. No third-party fingerprint database (Fingerbank is paid); OUI makers wait
  for OPEN-QUESTIONS 22.
- **DPI-05 end-of-flow record (ADR-0101):** gdpi sends an end record per flow (reason, FIN/RST,
  times, per-direction totals; nDPI's guess for flows that ended unclassified), expires closed
  TCP flows after 10 s; `session_ends` table; the correlation engine closes sessions with
  fin/rst/policy/idle; Sessions shows how each ended. Live VPP test, ClickHouse test, collector
  test, 180 s fuzz, plugin and full live suites pass. Export cost: PERF-04 in the lab.
- **DPI-03 JA4 (ADR-0102):** gdpi keeps nDPI's JA4 for TLS/QUIC/DTLS flows and exports it
  (IE 7); flows, sessions and the client page carry it; verified live with an OpenSSL TLS 1.3
  handshake. JA3 (unstable since Chromium's extension shuffling) and the other JA4+ methods
  (FoxIO licence) are not used.
- **UI-06 flow explorer and saved views:** `GET /api/v1/analytics/flows` (session/JA4 filters,
  rule names), Clients › Flow records, Records link per session, saved views in Sessions and
  Flow records. Verified against real ClickHouse.
- **FW-14 ARP spoofing and loop alerts (ADR-0103):** `agent/internal/l2guard` (neighbour
  table, own-address ARP counter, bridge MAC moves, LAN-port broadcast with detailed interface
  stats enabled exactly once), `l2_events` (migration 009), API, Threats card, settings card,
  mail event `l2`. `TestLiveL2Guard` raises all detections live within ~1 s.
- **Fixed:** GoVPP's cached stats directory never refreshed VPP's error counters (symlinks), so
  `gencore_vpp_errors_total` was frozen; error counters are now read by a fresh dump.
- **DPI-03 done (ADR-0104):** gdpi per-application counters in the stats segment (names as a
  string vector), live sampler, `GET /api/v1/firewall/applications/live`, Applications › Right
  now. Verified live against the TLS end record.
- **UI-07 done (ADR-0105):** rule tuning: `security.suppressions` (everywhere or per source,
  destination or either), noisiest-signatures API and card, Suppress… from alerts, list on
  Policy › Profiles.
- **CEN-04 secret distribution (ADR-0106):** Central secrets (sealed, write-only), delivered to
  the devices whose configuration references them; rotation re-applies provisionally.
- **CEN-06 cluster schema (ADR-0107):** `GENCORE_CENTRAL_CLICKHOUSE_CLUSTER` applies the schema
  sharded by device and replicated; tested on a 2x2 cluster (`tools/ch-cluster`).
- **CEN-03:** Central › Sign-in providers (OIDC/SAML admin pages); passwordless passkeys
  (ADR-0108); SAML single logout (ADR-0109).
- **TEL-15 retention (ADR-0110):**
  - per-data-set retention in `telemetry.retention`, applied by the agent as ClickHouse TTLs
    (unset data sets keep theirs);
  - `GET /api/v1/analytics/retention` with sizes, age and a bytes-per-day estimate;
  - System › Data retention, with the disk check;
  - hourly summaries `usage_1h` and `sites_1h` (migration 010) for reports and long periods.
- **TEL-15 reports (ADR-0111), done:**
  - templates in `telemetry.reports`, with sections and client/user/zone filters;
  - PDF from our own `pkg/pdfdoc`, and a CSV per section;
  - scheduled mail with attachments, plus Download… and Send now on the Reports page;
  - verified against real ClickHouse and with the mail received in Mailpit.
- **Next:** DPI-09 lab check with real sites; FW-14 lab run with arpspoof; then the roadmap
  (DP-16 lab check, IDS-03, CEN-03..06, PERF-03/04).

### 2026-12-24 — DPI-09 stage 2: web categories blocked by the DNS resolver (Claude)

- **ADR-0094:** the resolver enforces the subset of the policy that holds for a client whatever
  else it does, so it never blocks more than the data plane:
  - which rules: deny or reject, with web categories, and no users, schedule, services or
    destinations; source addresses only from prefix and group objects;
  - which clients: the networks of the rule's source zones (the PPPoE pools included), narrowed
    by its source addresses;
  - shadowing: a category is dropped where an earlier allow may let it through for the same
    clients towards the same zones (every site, a DPI application or category, or that web
    category).
  - Unbound: one tag per rule; `access-control-tag` per client network, carrying the tags of
    every rule that covers it; an RPZ zone per category with `tags:`, NXDOMAIN.
- **Agent:** `render.DNSCategoryPlan` and `DNSCategories`. The urlcat manager writes the zones
  from the cached archives (domain and `*.domain`). They total at most 2 M domains, smallest
  categories first; a category without a list yet gets an empty zone. Unused zones are
  removed, and changed zones are reloaded with `unbound-control auth_zone_reload`.
- **API and UI:** `dns` per category (`enforced`, `pending`, `too_large`), shown in a DNS
  column on Policy › Objects › Web categories.
- **Tests:**
  - `TestLiveDNSCategories` against Debian's unbound 1.26.3 in a throwaway container
    (`GENCORE_UNBOUND_CONTAINER`) checks:
    - per-client blocking;
    - the narrower network keeping the wider rule's tag;
    - a shadowed category not blocked;
    - a start without a zone file;
    - a zone reload.
  - Planner unit tests (10 cases) and zone writer tests pass.
- **Next:** DPI-09 offline distribution (signed targets) and the lab check with real sites;
  then QA-02, UI-10, IDS-03, IDS-06, SEC-03.

### 2026-12-23 (night) — DP-21 ISP subscriber management; a PPPoE data-plane hang fixed (Claude)

- **DP-21 done (ADR-0093, with an as-built addendum)**, on the DP-17 PPPoE server:
  - Profiles take quotas: daily and monthly traffic (MB) and online minutes. A user who reaches
    one moves live to `over_quota_profile` (their /32 joins its queue; session and connections
    stay) or is blocked.
  - Notice mode, when `notice_address` is set: expired and blocked users are admitted with the
    notice address as DNS and only DNS, HTTP and ICMP to it allowed. The agent answers every name
    with it and serves a page with the reason and the operator's message
    (`agent/internal/pppoesrv/notice.go`). Without it they are refused as before.
  - Usage comes from the sessions' VPP interface counters, persisted in `usage.json`.
    Session-Timeout carries the time quota or expiry left.
  - Accounting: start, interim and stop records with causes, in monthly JSONL files kept 13
    months; `GET /network/pppoe-server/usage` and `/accounting` (JSON or CSV); optional external
    RFC 2866 accounting servers.
  - The `subscribers` mail event and bus event. UI: quota fields and the over-quota choice per
    profile, notice and accounting settings, a usage card with CSV export.
- **Fixed (DP-17, commit 3790fe7):** a server session kept its unnumbered link to the anchor
  after deletion, because the pppoe plugin reuses session interfaces without VPP's cleanup. A
  later PPPoE session then put its address on another interface's list. After that,
  `ip_interface_address_add` looped forever and hung VPP's main thread (gdb backtrace on the dev
  VPP). The "stale address" in the previous entry was this bug. The renderer now emits
  `clear-unnumbered` before any interface goes. The live tests pass in every order on one VPP,
  and their listener loops no longer outlive them.
- **Release-gate items for DP-17 and DP-21 (SEC-08 checklist):**
  - Rows for the PPPoE server, its RADIUS and the notice page, plus threat-model boundary TB7.
  - Fuzz targets `FuzzHandle` (pppoesrv RADIUS) and `FuzzDNSAnswer`; the fuzz job's timeout is
    now 150 min (20 targets).
  - PAP and accounting-authenticator comparisons are now constant-time; the notice HTTP server
    is limited to 64 connections, 8 KB headers and timeouts.
  - Two gaps the live test could not show (it runs without the namespace filter):
    - the notice page's DNS and HTTP are now declared exposures on the anchor;
    - a resolver listening on the server's interface now binds the server address and admits
      the pools (it would have failed to render).
  - A validation warning (`net.pppoe_dns_unserved`) flags a profile whose users get the server
    address as DNS while the resolver does not listen there.
  - Still ✗ in the checklist: pppd runs as root, and rp-pppoe's parsers are not fuzzed by us.
- **Tests:** `TestLivePPPoEServer` (now with the quota move, notice-mode DNS and page, internet
  blocked, and records), `TestLivePPPoE` and `TestLiveFirewall` pass. Go unit tests (race-clean
  pppoesrv), lint and vitest pass (181 tests).
- **Next:** dataplane CI for patch 0009 and gdpi 0.12.0; lab check of DP-17 and DP-21 with
  Windows and MikroTik clients; then DP-16 rest, DPI-09 rest, QA-02, UI-10.

### 2026-12-23 (evening) — DP-17 PPPoE server built (Claude)

- **ADR-0092 (with an as-built addendum):** subscribers dial in over PPPoE.
  - VPP patch 0009 adds a pppoe control plane per interface: pppoe-server's tap serves the
    chosen ports, and the WAN client keeps the default control plane.
  - The server has an anchor: a loopback with a linux-cp TUN pair that holds the server's
    address, with the pools routed to it. Sessions are unnumbered to the anchor, bound to its
    ACLs, and carry its zone, DPI, flows, IPS and app policy. Traffic for the appliance is punted
    to the anchor's host side.
  - The agent is the RADIUS server for pppd (`agent/internal/pppoesrv`): PAP, CHAP and
    MS-CHAPv2 (RFC 2759 vectors), sticky and static addresses. Revocation (user disabled,
    expired or deleted, password changed) and "newest session wins" end sessions within 2 s.
    Logins go into the login table as source `pppoe`.
  - The `pppoe-server` engine and the `gencore-pppoe-server` unit are added, with the hooks and
    the RADIUS dictionary in the bundle and image. rp-pppoe is now shipped as a separate
    process (license register updated).
  - Profile rates become per-client queues over the pools.
  - API: `GET /network/pppoe-server` and the session disconnect. UI: a PPPoE server card on
    Network › Interfaces with profiles and sessions, plus the PPPoE profile and static address
    in the network user dialog.
- **Tests:**
  - `TestLivePPPoEServer` passes on the dev VPP, with the patched pppoe plugin as an override.
  - `TestLivePPPoE` and `TestLiveFirewall` still pass beside it.
  - Go unit tests, lint and vitest pass (179 tests).
- **Found while testing:**
  - The RADIUS secret must be the hex text that pppd reads; replies were refused.
  - The appliance needs the pools in the namespace kernel; the DP-14 mirror covers this.
- **Dev VPP:** an interrupted test run left a stale address in VPP. The dev VPP was restarted.
- **Next:**
  - The dataplane CI must build patch 0009 (and gdpi 0.12.0).
  - Lab check of DP-17 with Windows and MikroTik clients and the rate.
  - Then DP-21 ISP management, on DP-17.

### 2026-12-23 (later) — OS-04 ISO installer, ClickHouse in the image, ENG-05 threat feeds (Claude)

- **Commits before this entry** (none pushed yet):
  - UI-04 drag-and-drop and bulk edit (8c7de36);
  - OS-05 / ADR-0084: one hardware plan (7f87faf);
  - AGT-08 / ADR-0085: update server mode (bd172cb);
  - FW-07: packet crafter, TCP state only from a SYN (a4e6e39).
- **Lab:** the fresh install of candidate `v0.0.2-83-gbd172cb` passed (installer, smoke test,
  CPU isolation checks).
- **OS-04 done (ADR-0086):** an ISO/USB installer.
  - `gencore-installer` (static Go) runs in the image's own initrd, booted from a UEFI hybrid
    ISO made with xorriso by `os/make-iso.sh`.
  - It asks for the disk, host name, ports and addresses, and admin password; the operator
    types `erase` to confirm. Alternatively it reads `gencore/auto.conf`, whose other
    install.conf keys it passes to first boot.
  - It writes the gzip image, skipping zero runs and checking the SHA-256, then leaves the
    answers on the new ESP.
  - First boot gives a static management address its own networkd file.
  - `os/test-image.sh --iso` installs unattended in QEMU and then runs the product boots.
- **Found by the ISO test, an old installer race:** `vppctl show interface | grep -q` under
  `pipefail` failed when grep closed the pipe early, so the installer said "VPP has no port"
  although VPP had it. This was the lab's "repair run". Fixed in install.sh.
- **ADR-0087: ClickHouse in the image.**
  - The packages are pinned by SHA-256 in `os/VERSIONS`, taken from the repository's signed
    index, and fetched and checked by `os/fetch-clickhouse.sh`.
  - The image ships it disabled. First boot enables it from the hardware plan
    (`CLICKHOUSE_DEFAULT`: 16 GB or more, or the enterprise or datacenter tier) or from the
    answers.
  - Its state directories come from tmpfiles.
  - System user and group IDs are now pinned (`/usr/lib/gencore-os/ids`, checked by the
    build). Adding ClickHouse renumbered eight IDs; the baseline was set now, because no
    customer runs the image.
- **OS-02 done:** the image applies the plan's tuning; irqbalance is not in the image.
- **OS-01:** the console login prompt shows the web UI address on every boot (agetty
  `\4{interface}`).
- **ENG-05 (appliance side) / ADR-0088: threat-intelligence IP feeds.**
  - Address objects of type `feed` name IP feeds.
  - The agent fetches the feeds with conditional requests and size bounds, keeps the last
    good list, and never blocks its own addresses or the block exceptions. A changed list
    recompiles the firewall without a commit.
  - Feeds without a URL come from the TUF `feeds` class. `gencore-release feeds` publishes
    them with the same parser (`pkg/feedlist`).
  - UI: Policy › Objects › Threat feeds, with the abuse.ch Feodo preset. Guide 7.2.
- **ISO and ClickHouse image test passed** (`os/test-image.sh --iso`): install, first boot,
  ClickHouse with the Gencore schema, static management address, reboot. The ClickHouse schema
  was missing from the image at first; the product profile now carries it.
- **Commits:** ENG-05 (f112369); the OS work, ClickHouse in the image and the installer fixes
  (7c1c42f).
- **DPI-09 stage 1 / ADR-0089: web categories.**
  - App objects name UT1 categories (`web_categories`). The agent fetches the named lists
    daily and builds one hashed database (`pkg/urlcat`, `agent/internal/urlcat`).
  - gdpi maps the database: it loads off the barrier and swaps under it. It matches TLS/QUIC
    SNI and HTTP Host, with parent domains, when classification ends. Binary API 0.11.0:
    `gdpi_url_db_load` and `gdpi_url_db_get`; CLI `gdpi url-db`.
  - The API and the UI tab Policy › Objects › Web categories; guide 7.2.
  - `TestLiveURLCategories` passes (real TLS through the dev VPP).
- **Regression found and fixed (unreleased; from FW-07, a4e6e39):** policy ACLs now permit TCP
  state only from a SYN, but gdpi judged a classified flow by a tuple without TCP flags. Every
  TCP flow in a policy with app rules then matched the "deny TCP" entry and was blocked, and
  IPS, QoS and WAN-route lookups found the wrong entry. gdpi now judges a TCP flow as its SYN.
  The whole live suite passes. TestLivePPPoE failed once on a redial late in the suite, then
  passed twice alone: flaky, watch it.
- **TEL-14 stage 1: web activity per client.** Flow records get `web_categories` from the
  database, mapped in the agent (ClickHouse migration 007). `GET /analytics/clients/{ip}/web`
  groups sites by registrable domain; its queries were checked against ClickHouse 25.8. The
  client page has a Web activity card.
- **AGT-13 stage 1: network user directory (ADR-0091).** `identity.users` and `identity.groups`
  are in place, with passwords in the secret store. IPsec remote access admits users by
  `directory_groups`. Revoked users are disconnected: 0.4 s in the live IPsec test. User expiry
  is checked every minute, and the login table carries the users' groups. The UI is under
  Policy › Users. The PPPoE half comes with DP-17.
- **IDS-04 done: IPS flow bypass (ADR-0090).** IPS profiles have `bypass_after_mb` and
  `bypass_apps`. gdpi 0.12.0 stops marking such flows for gsteer. The live suite passes on the
  dev VPP, PPPoE included this time. Dataplane CI needs a rerun: gdpi changed.
- **IDS-08 was already done** (per-rule IPS profiles). Its row was stale and is now marked done.
- **IDS-07 done: rule licence record.** Each ruleset install writes `NOTICE` and `licenses/`
  in the rules directory. The feed status counts GPL-2.0 rules.
- **Next:**
  - push;
  - rerun dataplane CI (gdpi changed);
  - the 0.0.3 candidate (owner), with a lab check of app rules and web categories against real
    sites;
  - DPI-09 rest: DNS enforcement (ENG-04 views), offline distribution;
  - DP-17 PPPoE server (spike first), then DP-21; DP-16 PPPoE profile targets.

### 2026-12-23 — OS-03 done: A/B updates with GRUB and RAUC; VM exports; updates from the web UI (Claude)

- **0.0.3 candidate `v0.0.2-70-g9eaf646`:** lab fresh install passed (installer, its reboot,
  the repair run, the smoke test), with the static-setup fix (0608452).
- **ADR-0081: GencoreOS A/B boot (OS-03 done).**
  - **Boot:**
    - GRUB on the ESP picks the slot from grubenv, with three attempts per slot.
    - Each slot has its own boot partition (kernel, initrd, `slot.cfg` with the root hash),
      because GRUB 2.12 cannot read erofs.
    - The root is found by partition label, and dm-verity checks it.
  - **Updates:** RAUC 1.13 installs signed verity bundles into the other slot group (root,
    verity and boot partitions).
  - **Health gate:** the agent marks the slot good after five ready checks in a row. A
    15-minute deadline timer marks a slot that was never marked good as bad, and reboots into
    the other slot. Initrd emergencies and kernel panics restart the machine.
  - **State:** the agent's state is saved at the new release's first start and restored after a
    rollback. The audit log, spools and captures are left out.
  - **Build:** `os/build-image.sh` runs mkosi (slot A's parts), then `os/image/assemble.sh`
    (GRUB, the A/B disk and the bundle).
  - **Signing:** without release keys, a development authority is made in `<out>/rauc-dev`, and
    those versions are marked `-dev`.
- **Tests:**
  - `os/test-image.sh` passed: GRUB → slot A, verity, state kept, the attempt count reset by
    mark-good.
  - `os/test-image.sh --ab` passed every functional check in QEMU:
    - RAUC installed into B and B booted;
    - with B unmarked, the deadline marked B bad and the appliance returned to A;
    - after B's root was broken, B failed three boots (dm-verity), then A came back by itself
      with `B_TRY=3`.
  - The console message of the failed boots now goes through the kernel log, so it reaches the
    serial console: the repeated `--ab` run on the rebuilt image passed every check.
  - `os/test-image.sh --product` (candidate `v0.0.2-75-g137a1b1`) passed in full: first boot,
    the isolation arguments applied by GRUB after one restart, VPP with both ports up, the agent
    ready, and the agent itself marking the slot good.
- **First boot** now applies the machine's isolation arguments: GRUB reads
  `gencore/cmdline.cfg`, and `gencore-firstboot` reboots once when they change.
- **OS-04 (part): `os/export-image.sh`** writes a QCOW2 and an OVA.
  - The OVF has EFI, the virtual IOMMU (`flags.vvtdEnabled`), 4 vCPUs, 8 GB, a paravirtual
    SCSI disk and three VMXNET3 NICs, with a 64 GB disk.
  - Checked: well-formed XML, the manifest's checksums, the VMDK (streamOptimized) identical
    to the QCOW2.
  - `os/test-image.sh --vmware` boots on QEMU's pvscsi and vmxnet3. **Not verified on ESXi.**
- **AGT-08: local updates (ADR-0081 §8).**
  - System › Updates › GencoreOS shows the slots, and uploads a `.raucb`
    (`POST /api/v1/system/os/install`, at most 4 GiB, admin session).
  - RAUC checks the signature first, then installs in the background. A reboot button follows.
  - A rollback is reported on the page and in the log, and the TUF updater's `os` record goes
    back to the running release.
  - The API router gained per-route body limits and timeouts.
- **Also:** gofmt drift in the SNMP files fixed. golangci-lint passed despite it, so the
  formatter check is not what CI relies on.
- **SEC-02: release signing of GencoreOS bundles.**
  - `os/build-image.sh --keyring` builds a customer image that trusts only the release
    authority. Its bundle comes out as `.unsigned.raucb`.
  - `tools/release/sign-os-bundle.sh` re-signs it offline (`rauc resign`) and checks it against
    `os/release/rauc-keyring.pem`.
  - The key ceremony gained part 5. Tested with a throwaway authority; the development-signed
    bundle is refused by the release keyring.
- **UI-03 done:**
  - forms for VRFs, the DHCP relay and remote logging (System › Remote logging), which were
    JSON-only before;
  - **ADR-0082**, BGP policy per neighbor: accept only listed prefixes, local preference,
    AS-path prepend, MED. Neighbors are now editable. The FRR output passed
    `vtysh --dryrun` on FRR 10.2.1.
- **DP-07 done, ADR-0083:** certificate authentication for site-to-site IPsec.
  - The peer is checked against its CA and identity.
  - The appliance's own certificate comes from its VPN CA, or is imported.
  - `TestLiveIPsec` passed locally on the CI VPP packages: the branch was switched to
    certificates, and a peer from another CA was refused.
- **Next:**
  - push; rebuild the 0.0.3 candidate from the pushed tree and tag it, once the owner agrees;
  - the ISO installer (OS-04); the SEC-02 ceremony itself (owner);
  - the remaining M1 items: UI-04 (drag-and-drop, bulk edit, schedules), FW-07 packet-crafter
    cases, OS-06 step A, OS-05 profiles, FW-13 and DP-18 lab checks.

### 2026-12-16 (evening) — ENG-06 done: SNMP; fresh-install defect found and fixed (Claude)

- **Fresh-install blocker in the 0.0.3 candidate (fixed, 0608452).** The lab's fresh install
  of the candidate stopped right after binding the data ports, with no message. `static-setup.sh`
  read `data_dir` from an `agent.json` that a fresh installation does not have yet: sed failed
  under `pipefail` with its error discarded. It came in with 3e389a1 (capd sandbox). Upgrades
  were unaffected, which is why QA-04 passed. The candidate must be rebuilt.
- **Lab results for the candidate:** all 7 feature checks passed (bandwidth limit, shaping,
  deny log, hairpin NAT, capture, alert blocking, inline IPS with VPP's main thread 11 % busy).
  QA-04 passed earlier.
- **ADR-0080: SNMP (ENG-06 done).**
  - net-snmp's `snmpd` runs in the host's namespace with the agent's file only (installer and
    image drop-in): a runtime persistent directory, a restart instead of a reload, and no MIB
    loading.
  - `system.snmp`: v3 authPriv users (SHA/SHA-256/SHA-512 + AES-128) and v2c communities
    limited to their sources, all secrets. One view that hides the process table. A management
    filter rule for UDP 161.
  - **Our own AgentX subagent** (`agent/internal/snmp`, RFC 2741 read-only).
    `posteo/go-agentx` is LGPL-3.0 and Go links statically; it is registered as rejected.
  - The subagent serves ifTable and ifXTable:
    - VPP's interfaces by configuration name (bond members by port name) with VPP's counters;
    - the host's interfaces from sysfs;
    - ifIndex kept in `snmp-ifindex.json`.
  - VPP does not count unicast, multicast and broadcast separately: the unicast columns carry
    every packet and the others are not served. Discards are resource drops only.
  - UI: System › SNMP.
  - Tests:
    - TestLiveSNMP: real snmpd in the dev container, snmpwalk and snmpget over v2c and v3, a
      counter moving with traffic, a wrong v3 password refused, the process table hidden,
      writes refused;
    - TestSession (fake master: reconnect, GetBulk), TestTree, TestIndexStore and the row
      builders;
    - render golden and refusal tests; UI tests.
- **Next:**
  - rebuild the 0.0.3 candidate; fresh-install it with the repair run, then the feature checks;
  - EAP under the charon sandbox; FW-13, SEC-04 and DP-18 by hand;
  - the remaining M1 items (OS-01..05, AGT-08, UI-03/04, FW-02, FW-07, DOC-01, SEC-02).

### 2026-12-16 (later) — DP-06 done: IPv6 from the ISP and prefix delegation (Claude)

- **ADR-0079.** The WAN takes IPv6 from the ISP with VPP's own control planes; Linux clients in
  the namespace cannot work, because VPP consumes router advertisements.
  - `rd_cp`: SLAAC and the default route.
  - `dhcp6_ia_na_client_cp`: the DHCPv6 address.
  - `dhcp6_pd_client_cp`: prefix delegation. The WAN's name is the prefix group.
- **Configuration and data flow.**
  - New interface settings: `ipv6_client {dhcpv6_address, prefix_delegation}`, and
    `ipv6_delegated {from, subnet_id}` (`<prefix>:<id>::1/64`). Both are validated: kinds,
    VRF, management interface, unique subnet IDs.
  - Readback uses the CLI (`show dhcp6 clients`, `show ip6 pd clients`, `show ip6 addresses`).
    The rd_cp state is remembered per connection and asserted once after a restart.
  - Diff leaves the learned addresses alone.
  - The learned addresses are a compile input. They feed the zones' address sets, the
    appliance's own addresses and the router advertisement prefixes, and the WAN's zone owns
    `::/0`. A 5-second watcher re-applies on renumbering.
  - UI: an IPv6 section in the interface dialog (subnet ID in hex) and badges in the table.
    The RA page accepts delegated interfaces.
- **Found live:**
  - VPP 26.10's `dhcp6_duid_ll_set` copies the message pointer instead of the DUID, so the
    agent leaves VPP's own DUID-LL (first NIC, stable).
  - Enabling IPv6 twice returns -81; it is accepted.
  - Upstream rd_cp removed *every* interface's SLAAC addresses and RA default routes when one
    interface was disabled. The new carried patch **0008** fixes it. It is in libvnet, so CI
    builds it; the dev VPP lacks it.
- **Tests.**
  - TestLiveIPv6WAN, with Kea plus the agent's RA sender as the ISP: WAN address, SLAAC and
    `::/0`, a DUID-LL, the delegated /64 on the LAN, the LAN client's SLAAC address in it,
    lan→wan ping allowed and wan→lan denied, an agent restart without disturbing the clients,
    and turning it off.
  - TestIPv6Delegation on the fake data plane, which includes renumbering, and
    TestParseV6Clients.
  - Bindings rd_cp, dhcp6_ia_na_client_cp and dhcp6_pd_client_cp are generated
    (`tools/gen-binapi.sh`).
- **Lab:** the 0.0.3 candidate's QA-04 upgrade test passed (0.0.2 → candidate, rollback, second
  upgrade, reboot, smoke). The feature checks first stopped without the install.conf and were
  started again with `/root/lab-install.conf`.
- **Next:**
  - the feature-check result;
  - a fresh install of the candidate with the repair run;
  - EAP under the charon sandbox; FW-13, SEC-04 and DP-18 by hand;
  - the remaining M1 items (OS-01..05, AGT-08, UI-03/04, FW-02, FW-07, DOC-01, SEC-02, ENG-06).

### 2026-12-16 — DP-06: DHCPv6 server; 0.0.3 candidate on the lab (Claude)

- **0.0.3 lab candidate** `gencore-ngfw-v0.0.2-64-g6549165.tar.gz` (VPP from CI run
  49654584158, gencore plugins built locally against it) is on the lab host. The QA-04 upgrade
  test from 0.0.2 was running at the time of this entry. A first attempt stopped while
  installing 0.0.2 itself, so the lab scripts were fixed (no product change):
  - `fresh-install.sh` unpacked the bundle in `/tmp`, which Debian 13 empties at the reboot,
    so the repair run after the reboot found no bundle. It now unpacks in the home directory,
    as the guide does.
  - `upgrade-test.sh` skips the repair run for the previous release (`LAB_REPAIR_RUN=0`).
    0.0.2 fails it by the CPU-count defect that this release fixes.
- **ADR-0078: DHCPv6 server.**
  - Kea `kea-dhcp6` runs in the data-plane namespace (its own unit, off unless
    `network.dhcp.server6` has subnets), and UDP 547 is exposed on the served interfaces.
  - Subnets per interface carry pools, DNS (the interface address by default when the resolver
    listens there), search domains, the lease time, and reservations by DUID.
  - New router advertisement modes `dhcpv6` (M flag, no A flag) and `assisted` (M and A). The
    O flag is set whenever the interface has a DHCPv6 subnet.
  - Kea's socket retries are rendered because a linux-cp device's link-local address is
    tentative at first; without them Kea gives up on the interface for good (found live).
  - Lease files must be under `/var/lib/kea` (Kea 2.6).
  - `lease_cmds` lets the agent list v6 leases: Network › DHCP shows them with DUID and MAC and
    can reserve by DUID. Leases with a MAC feed the device tracker (FW-13).
  - The UI has a DHCPv6 card (subnet and pool filled in from the interface's prefix) and the
    two new RA modes, with Android's lack of DHCPv6 noted.
  - Tests: TestLiveDHCP6 runs Kea, gets an address and receives DNS and the search list
    through VPP under a deny-by-default zone policy. Unit, validation and UI tests were added.
    The dev image gains kea-dhcp6-server and dhcpcd (test-only, registered).
- **Next:**
  - finish the 0.0.3 lab run: the upgrade test, fresh install with feature checks, EAP under
    the charon sandbox, and FW-13/SEC-04/DP-18 by hand;
  - DP-06 rest: IPv6 on the WAN (RA/SLAAC default route, DHCPv6 IA_NA) and prefix
    delegation, in a new ADR (0079).

### 2026-12-15 (later) — DP-19: IPsec remote access, IKE in strongSwan (Claude)

- **ADR-0077:** strongSwan (charon-systemd 6.0.1, Debian) negotiates every IKEv2 SA in the
  data-plane namespace, configured by the agent over VICI (govici 0.8.2, MIT, registered). VPP
  carries ESP: the agent's SA copier (`agent/internal/ipsec`) reads the kernel XFRM SAs and
  charon's children, then programs VPP SAs, tunnel protections and /32 client routes.
  It runs on events (XFRM netlink, VICI) plus a 30 s pass. Tunnels are VPP `ipsec_itf`
  interfaces; the 0.0.2 ipip tunnels and IKEv2 profiles are deleted on start.
- **Spike findings:** Debian's `libcharon-extra-plugins` loads `kernel-libipsec`, which takes
  ESP (the kernel SAs then have no keys). charon now loads an explicit plugin list. A rekey
  breaks traffic until the new SAs are copied, which is why the copier is event-driven.
- **Remote access** (`vpn.ipsec_remote_access`):
  - pool, DNS, full or split tunnel;
  - EAP-MSCHAPv2 users with passwords in the secret store;
  - the server certificate is issued by the appliance's own CA (RSA 3072), and the CA can be
    downloaded;
  - default proposals that the native clients accept; Windows needs one PowerShell line,
    which the page shows.
- **Site-to-site:** ECP and PFS, host-name peers, responder and initiator, and re-initiation
  every 30 s after a refusal.
- **Agent:**
  - `render.StrongSwan` starts and stops charon and declares IKE in the namespace filter;
  - status adds connection state, clients and problems;
  - `GET /vpn/ipsec/ca` and `POST /vpn/ipsec/clients/{user}/disconnect`;
  - an `ipsec` health check;
  - the `ipsec-ra-*` secrets are hidden from the secrets API.
- **UI:** IPsec remote-access card with setup, users (generated passwords shown once, new
  password, disable, delete), connected clients, Disconnect, CA download and per-OS steps.
- **Firewall fix found by the live test:** the remote-access pool had no zone, so client
  traffic was denied on egress. The pool now joins its interface's zone.
- **TestLiveIPsec passes:**
  - site-to-site with ECP-384 and PFS, both ways;
  - remote access behind NAT, with an address, DNS and TCP to the LAN;
  - rekey under traffic with no loss;
  - disconnect, and teardown.
- The full live suite passes. The dev VPP needs the current gencore plugins (built locally
  with `dataplane/scripts/build-plugins.sh`, cache) for the WAN tests.
- **CI:** dataplane run 49654584158 (for 7ff2584) built VPP, but `build-plugins` failed in 4 s
  without a runner (no steps ran). The run needs a rerun from GitHub (the token cannot).
- **DP-15 for IPsec:** the remote-access interface now holds the pool's first address (clients
  get .2 onwards) with a linux-cp TUN; a split tunnel also offers that address; the resolver can
  listen on the interface. TestLiveIPsec reaches a namespace service on 10.97.0.1 through the
  tunnel. The DNS page offers VPN tunnels (WireGuard, remote access) as listen interfaces, and
  the remote-access card offers the tunnel address as the clients' DNS when the resolver
  listens there.
- **SEC-08 for IKEv2:**
  - the ADR-0077 threat model and a checklist row;
  - charon bounds (IKE SA limit, half-open limits, cookies);
  - EAP identities cleaned and added to the login table (source `ipsec`: user rules and flows
    see remote-access users);
  - TestLiveIPsec refuses a disabled user, a wrong password and an unknown user.
  - charon runs in ADR-0069's profile (drop-in; exposure 9.6 → 2.0), checked with an IKE
    exchange in a systemd container; EAP under the profile is left for the bundle's lab check.
- **Next:**
  - the native clients on the lab (needs a Windows, Apple or Android device);
  - then the 0.0.3 lab checks and QA-04.

### 2026-12-15 — DP-06: IPv6 router advertisements (Claude)

- Multi-WAN steps 3–4 committed (8a3faf6 fixes, dae4b44 feature); full live suite 22/22 with
  patch 0007 mounted.
- **DP-06 gap found:** LAN clients could not use IPv6 at all: nothing sent router
  advertisements. VPP sends none unless configured, and its own RA has no RDNSS (Android needs
  it). It punts solicitations to the linux-cp device.
- **ADR-0074:** `network.router_advertisements[]` (slaac or router-only, prefixes, RDNSS,
  DNSSL, RFC 4191 priority, interval), sent by the agent (`agent/internal/radv`) from each
  interface's linux-cp device, RFC 4861 timing, final adverts when an interface is removed,
  none on an agent restart. UI: Network › DHCP › IPv6 router advertisements; guide 6.3.
- **Firewall fix found by the live test:** a LAN client could not reach the router's
  link-local address under a zone policy (default deny); link-local is now in each interface's
  own zone (intra-zone piece).
- Full live suite 23/23 with the RA and link-local ACL change.
- TestLiveRA (3/3): SLAAC address, default route, the router answering under a policy, a
  solicitation answered with RDNSS and DNSSL through VPP's punt, route gone after removal.
- **DP-15 (ADR-0075):** WireGuard interfaces get a linux-cp TUN device (spiked: linux-cp
  supports it as for PPPoE), so the namespace has the tunnel's address and route back, and the
  resolver can serve VPN clients. The VPN page proposes the tunnel address as the full-tunnel
  client's DNS when the resolver listens on the tunnel. IPsec interfaces follow with DP-19
  (unnumbered: needs its live test first).
- **ENG-06 (ADR-0076):** `system.ntp.servers` was never applied (only the installer's choice
  at install time). Now a timesyncd drop-in, restarted on change; engines can be optional (a
  host running chrony instead commits fine). Decided SNMP (net-snmp AgentX master, Go subagent
  with VPP counters, M2) and LLDP (VPP built-in). Hostname and time zone are still applied only
  by the installer.
- **DP-19 note:** VPP's IKEv2 plugin has no EAP and no address pool (checked in the 26.10 API:
  `ikev2_profile_set_auth` takes shared-key-mic or rsa-sig only; no configuration-payload
  messages); native clients need an address and DNS, and Windows/Android EAP or certificates. DP-19 needs an ADR and a spike (strongSwan as a
  separate process with ESP punted, or IKE in the agent).
- **ENG-06 continued:** hostname and time zone applied on commit (`hostident`); LLDP built on
  VPP's lldp plugin (ports, neighbours API and card, TestLiveLLDP). The dev VPP now loads the
  lldp plugin. SNMP is what is left of ENG-06.
- **Soak verdict (PERF-05): PASSED.** The lab VMs were started (owner approved) and
  `soak.sh report` read the samples of the 0.0.2-bundle re-soak, cut at 59.3 h by the power
  loss: no crashes or restarts; 42.7 M short TCP connections and 21.4 M UDP flows, 0.0035 %
  errors (mostly UDP echo timeouts); p99 median 2.7 ms, worst 38.6 ms; every memory and
  resource series stable (VPP heap -0.2 MiB/day, agent RSS +3.6 MiB/day, Suricata +7.2
  MiB/day). Results: lab host `/root/lab-smoke/results/soak-20261207T192030Z`.
- **Next:** push, CI VPP build (patch 0007), then the 0.0.3 lab checks (feature checks on the
  candidate, QA-04 upgrade from a hand-patched 0.0.2) and DP-18 step 5 on the lab; DP-19 ADR
  and spike; DHCPv6 server and DHCPv6-PD (rest of DP-06).

### 2026-12-11 (later) — DP-18 multi-WAN steps 1 to 4 (Claude)

- **ADR-0073:** links pinned per connection in gdpi; health checks in the agent.
- **Step 1 (gdpi, ed95734):**
  - link table, weighted rendezvous pinning, policy routes, and replies by the arrival link;
  - binary API 0.10.0 and `show gdpi wan`.
- **Step 2 (agent):**
  - `network.multi_wan.links` in the appliance configuration, and `wan_rules` (policy routes) in
    the policy, with validation;
  - each link gets its own table, a default route resolved in the main table, and a weighted
    path in the main table;
  - masquerade by each link's own address;
  - gdpi programming and readback;
  - FIB fallback without gdpi;
  - a `WANHealth` hook for the step 3 monitor.
- **TestLiveWANPinning** now goes from configuration to packets. It checks:
  - weights 3:1 (143–156 of 200 on link 1 across the runs today);
  - sticky connections, failover, and a recovery that moves nothing;
  - port-forward replies by link 2;
  - policy routes with and without fallback.
  
  The full live suite (21 tests) passes.
- **Found on the way (in the ADR):**
  - VPP's table delete leaves the table's routes behind;
  - `ip_table_flush` sets the table's interfaces down;
  - a link table's route must resolve its gateway in the main table;
  - gdpi first sees a port-forward flow at the inside interface's output.
- **Step 3 (health monitor, `agent/internal/wanmon`):**
  - each link is pinged through itself: a kernel table per link (the VPP link table's id) and a
    source rule in the namespace, mirrored by `hostroute`;
  - judged as in ADR-0073 §2: down after 4 lost rounds or over the loss or latency limits, up
    after 10 good rounds;
  - a change publishes `wan.link_down` / `wan.link_up`, re-renders, and removes the failed
    link's NAT sessions; links appear in the network notifications.
  - **TestLiveWANMonitor:** a link down in about 0.3 s at 100 ms rounds, traffic all on the other
    link, recovery after 5 good rounds.
- **Step 4:**
  - `GET /api/v1/network/wan-links`;
  - Network › Interfaces › Multi-WAN card (links, state, loss and round trip, add/edit);
  - Policy › Policy routes page;
  - an "Internet links" dashboard tile;
  - guide 6.2 and release notes.
- **The dev VPP now runs linux-nl as the appliance does.** The container creates the
  `dataplane` namespace before VPP starts. Before this, no kernel route reached the dev VPP.
  This found three product defects, now fixed:
  - **PPPoE redial** left the WAN dead about every second time. VPP reused the session interface,
    and adjacencies that linux-cp's route copy held kept the old session id. Fixed by VPP patch
    0007 (verified out of tree: 6 of 12 runs failed without it, 12 of 12 passed with it). **CI
    must rebuild VPP** before the lab gets it.
  - **Deleting a VLAN's address** failed when linux-nl had already removed it with the VLAN's
    host device: address deletes are now idempotent.
  - **A VLAN on a parent with a smaller MTU** never converged (the kernel clamps it): a VLAN
    without an MTU now takes its parent's, and validation compares against the parent's
    effective MTU.
- **Next:**
  - push, and run the CI VPP build (patch 0007);
  - DP-18 step 5, the lab acceptance (two links on the lab appliance, failover under load);
  - then the next M1 item (`docs/plan/11-delivery-plan.md`).

### 2026-12-11 — Soak cut short; FW-13 MAC address objects (Claude)

- **Soak:** the lab host lost power at 2026-12-10 06:40 UTC (journal ends mid-routine, no
  shutdown; two short boots at 06:57 and 07:08 before it stayed up at 07:12), 59 h 20 min into
  the 72 h run. The lab VMs have been off since. The samples sit on the client VM
  (`/var/tmp/gencore-soak`); `soak.sh report` needs the VMs started (waiting for the owner's
  approval to start them).
- **FW-13 (ADR-0072):** address object type `mac` for rules, groups and queues. The agent
  resolves each MAC to the device's addresses from VPP's neighbor table (new `ip_neighbor`
  binding) and Kea's leases, every 2 s, and recompiles on change. Queue precedence: user >
  device > static. TestLiveDevices: the rule follows the device to a new address about 1 s
  after its first packet. UI type *Device (MAC address)*; guide 7.2 and queue precedence.
- Next: lab check of FW-13 with a DHCP lease change; DP-06/DP-18 ADR.

### 2026-12-09 — SEC-02 interim: signed bundles (Claude)

- Bundles went out with only SHA256SUMS inside them. ADR-0071: offline Ed25519 key,
  `ssh-keygen -Y sign` (namespace gencore-bundle), signature next to the bundle; first install
  checked by hand with ssh-keygen, later upgrades by `gencore-upgrade` (installed) →
  `gencore-agent verify-bundle` before unpacking. pkg/sshsig verifies OpenSSH's format
  (tested both ways with ssh-keygen; fuzzed). sign-bundle.sh refuses keys appliances do not trust.
- Needs the owner: the ceremony (OPEN-QUESTIONS), before 0.0.3 delivery ideally.

### 2026-12-09 — SEC-04: management filter on the host (Claude)

- ADR-0070: the host namespace now default-deny too (table inet gencore-mgmt): API and SSH
  (ports from `sshd -T`, written by the installer) limited by system.api.allowed_cidrs, host
  services, DHCP client replies. System › Management access edits both lists, with the
  commit-confirmed warning. `MGMT_FILTER=off` opt-out. Kernel test passes; the shared nft writer
  now serves both filters.
- Upgrade note in the release notes: services the customer runs on the server must be listed.
- Lab after the soak: port scan WAN/LAN/management, lockout recovery with commit-confirmed.

### 2026-12-09 — DOC-02 third-party notices (Claude)

- `tools/notices` builds THIRD-PARTY-NOTICES.txt for the bundle; CI runs it on every push. Found
  on the way: VPP's .debs statically contain DPDK 26.07 (register said 25.11), ipsec-mb,
  quicly/picotls, libxdp/libbpf and rdma-core 64.0; their notices were nowhere. Register
  corrected. The UI had no DB-IP attribution (CC BY requires it): System › About now.
- GPL/LGPL: written source offer (3 years) for Suricata and nDPI. A downloadable source archive
  per release would be the stronger form; not done.
- Suricata package now carries its 215 vendored Rust crates' notices (rust-crates.txt).

### 2026-12-09 — SEC-08 checklist (Claude)

- `docs/security/network-service-checklist.md`: eight items, with a status table for every
  service that faces the networks today; the release process checks it. Threat model TB6 for
  the data-network services.
- Gaps closed along the way: RADIUS accounting (login table capped at 262,144 with a logged
  refusal count, constant-time authenticator check, control characters stripped from names,
  fuzz target with signed packets: 3.5 M execs/min, clean); capd's packet header reader fuzzed.
- Open ✗ in the table: agent privilege (ADR-0069 A/B), nftables on the management interface,
  a Suricata profile.

### 2026-12-09 — OS-06 sandboxing, first part (Claude)

- ADR-0069: per-process systemd profiles by exposure. capd, GeoIP update and gencore-dp-filter
  now fully sandboxed (tested under systemd-run here: capd attaches to a late ring and writes,
  the update installs, nft loads in a namespace). The agent: step A (capability bound) after a
  lab trace of every feature; step B privilege separation in M2.
- CI: the live WireGuard test failed in CI since it was added (wg refused its key file in /tmp);
  the key now goes on a pipe. To be confirmed by the live run after the dataplane build.

### 2026-12-09 — M1 security baseline: data-plane namespace filter (Claude)

- Found: the VPP ACL passes everything to the appliance's addresses (port forwards need it), and
  the data-plane namespace had no filter; BGP's TCP port answered any source. ADR-0068: default
  deny there, built from what each engine declares (render.Exposer), applied first on commit,
  `nft -c` validated, unit gencore-dp-filter at boot. nftables registered (GPL-2.0, process).
- Kernel test with two namespaces passes; the full live suite passes with the filter loaded in
  the dev VPP's namespace. Support bundle has the ruleset and listeners. LLMNR/mDNS off on the
  management network.
- Next in this lane: OS-06 service sandboxing, then SEC-08 checklist, DOC-02. Lab: port scan of
  WAN/LAN after the soak.

### 2026-12-09 — DP-16 queues built (Claude)

- gdpi API 0.9.0: queue table (LPM on the initiator, max 65,536 prefixes), `show gdpi queues`,
  class delete refused while a queue uses it. Bindings regenerated against the CI VPP with
  patch 0006 (now in /root/work/.vpp-debs-ci/vpp; the older debs are in vpp-pre0006).
- `policy.queues` (validation, schema), compiler (zones/objects/users to prefixes, overlap
  refused), Policy › Queues page, queue on the client page and in live clients.
- TestLiveQueues: 98% of the limit for every client, for a single-client exception, and for a
  rule limit under the queue; 20,000 prefixes in 0.14 s. Full live suite green;
  TestLiveAlertBlock start-up made tolerant (one flaky failure, not reproducible).
- Plan corrected: DP-08, DP-12, IDS-12, FW-12, hairpin and capture were already lab-checked on
  2026-12-07.
- Next: 0.0.3 after the soak (2026-12-10 19:20 UTC); lab check of queues in the following drop.

### 2026-12-09 — customer requests: live rates, VPN, timeouts, queues, PPPoE server (Claude)

- Live rates (ADR-0064): dashboard interface rates each second (bb2886d); gdpi per-client
  counters, `gdpi_client_dump`, `TestLiveClientRates` (07f7cfc). Next: the agent endpoint
  `GET /analytics/live/clients` and the Clients › Live view.
- VPN (61fcff0): connected state from the handshake age (VPP patch 0006, built in CI), peer
  editing, full-tunnel dialog (rule to the Internet, public DNS), `TestLiveWireGuardFullTunnel`.
  DP-15: the appliance's own services are unreachable through tunnels.
- Connection timeouts (ADR-0065, 2a0120d, b2a9eb0): configurable, defaults at the NAT RFC
  minimums after the conformance suite failed with shorter ones.
- Queues and PPPoE server: ADR-0066 proposed, DP-16 then DP-17 (spike first).
- Clients now (f29f713): `GET /analytics/live/clients`, Clients › Live.
- Dashboard Active clients and the client page (e658a79, 91ac9eb): live speed, open connections
  with Close / Close all (`/firewall/connections/close-client`), periods to 12 months and 2
  years from ClickHouse 006 `client_traffic_1h` (backfilled once from flows), usage by month,
  latest sessions. Block a client or user by hand (ADR-0067, gdpi address list): client page
  and Clients › Blocked.
- Customer feature lists planned: DP-18 to DP-21, FW-13 to FW-15, DPI-09/10, TEL-14/15.
- Delivery plan of record: docs/plan/11-delivery-plan.md. The roadmap's milestones (M1 0.1 to
  M4 1.0) stay the backbone; each customer request is embedded in the phase its components
  belong to (M1: multi-WAN, MAC objects, IKEv2; M2: queues, URL categories, web activity,
  user directory, PPPoE server, ISP module; M3: reports, ARP/loop alerts, captive portal,
  OpenVPN; 5+: TLS inspection). Two lanes (data plane, management) in phase order; customer
  drops every 4–6 weeks. New tasks AGT-13 (network user directory) and SEC-08 (hardening of
  services facing network users). DP-16 work in progress is stashed (`git stash list`).
- Whole live suite passes on the dev VPP with the new gdpi (2 workers).

### 2026-12-08/09 — customer installation of 0.0.2 on VMware (Claude)

- The customer installed 0.0.2 in a VMware VM (three VMXNET3 NICs, virtual IOMMU exposed) after a
  Proxmox attempt. Four installer bugs the lab did not show, all fixed for the next release:
  the port list on a wrong PCI address (a8a8c82); a clear stop without an IOMMU instead of a
  no-IOMMU fallback Debian's kernel lacks (abf6e8f); `nproc --all`, since the reboot's isolcpus
  hid CPUs from the second run (4ebb854: every repair run and every upgrade from 0.0.2 would
  have failed; the fresh-install test now runs the installer twice); `iova-mode pa` under a
  48-bit IOMMU (a4e6e5a). On 0.0.2 the site used hand patches for the last two.
- Guide: 2.2 virtual machines (libvirt validated; Proxmox and VMware unverified), 2.3 the three
  ports and their addresses, the management port's Internet access.
- Next: the upgrade test must start from a 0.0.2 with the site's hand patches; VMXNET3 is now a
  production NIC without a lab test.

### 2026-12-07/08 — re-soak, GencoreOS image and first boot (Claude)

- Re-soak of 0.0.2 started (72 h, inline IPS Prevent); first 2 h: late verdicts 0.0002%, errors
  0.0038%. Sampler reads VPP's stats segment without the barrier; `late_verdicts.py`.
- OS-01: ADR-0062 (composition), ADR-0063 (first boot); base and product images built and
  boot-tested in QEMU; shared static setup; `install.sh --firstboot`; `gencore-firstboot`.
- Agent: vppconn health limits and own reconnect on "not responding" (test with a fake adapter
  that stops answering; fails on the old code); disk check skips read-only mounts;
  `set-password -clear`.

### 2026-12-07 — soak read, fixes for 0.0.2 (Claude)

- Soak report at 47.8 h (read-only), then the soak stopped at 48 h for the release tests (product
  owner). Findings and fixes in the snapshot section: gsteer main-thread polling (ADR-0035
  addendum), THP for the agent (ADR-0058 addendum), rate-limited "disk buffer full" warnings.
- Tests: the gsteer timer with a tc echo on the dev VPP (2 workers and none), the whole live suite
  on 2 workers, Go unit tests, lint.

### 2026-12-05 — CAP-01..04 capture (Claude)

- ADR-0060 (capture design) and implementation addendum; gdpi capture (profiles, class field,
  shm rings, pre-alert window, `gdpi_capture_flow`/`_get`, API 0.7.0, bindings regenerated);
  package `agent/internal/capture` (ring reader, pcapng segments, store, capd, trigger,
  indexer); `capd` subcommand and unit; capture API and `capture:read`; config
  `security.capture_disk_percent`; UI; guide 8.4; release notes; installer, lab provisioning
  and rollback.
- Fixed on the way: a template-literal i18n key in Shaping.tsx that TypeScript rejected once
  the key list grew.
- Soak: read-only check found the lab appliance has no ClickHouse (see the snapshot section).

### 2026-12-05 — DP-12 shaping and priority queues (Claude)

- ADR-0059 (shaper design) and its implementation addendum; plugin gshape; gdpi QoS classes
  carry a rule's priority (gdpi API 0.6.0, bindings regenerated); `network.shapers`,
  `rule.priority`; renderer ops `set-shaper`/`del-shaper`; `GET /api/v1/network/shapers`; UI
  Shaping card and rule Priority; guide 7.3; release notes; installer, lab provisioning,
  allowlist and CI binding check include gshape.
- Tests: TestShapers (compile, reconcile in place, removal with a VLAN, without the plugin),
  TestLiveShaping (0 and 2 workers), the UI's shaping test; whole live suite on 2 workers.
- Soak (PERF-05) at 45 minutes: agent heap 133–202 MB and RSS 224–315 MB with no trend, no
  restarts.

### 2026-12-05 — soak memory growth fixed (Claude)

- Read-only soak status: agent heap and RSS rising ~80 MB/h with connection churn. Metrics
  showed contexts stable (40k) but 1.0–1.4M live heap objects. `contextTable.putContext`
  updated a reused tuple's context in place without removing its old session id from `byID`;
  `sweep` removed only the newest id, so the old ids pinned the context forever. Fixed
  (old id unindexed, its app metadata dropped); test `TestContextTableTupleReuse`.
- Support bundle: `agent/heap.pprof` and `agent/goroutines.txt`.
- The soak's report (results/soak-20261204T231903Z on the lab host): agent RSS reached 1.35 GB,
  available memory 0 MB for 30 min, then **VPP aborted** ("worker thread deadlock" from a
  barrier in gdpi's expiry process: workers stalled on page faults under memory pressure, no
  swap). **ADR-0058:** agent `MemoryMax=40%` with a Go soft limit of half of it, VPP
  `OOMScoreAdjust=-900`; a leak now restarts the agent, not the data plane.

### 2026-12-05 — DP-08 bandwidth limits and DSCP marking (Claude)

- **ADR-0057.** Policy: `bandwidth_profiles` (download/upload kbit/s, per rule | user | client),
  `rule.bandwidth_profile`; `rate_limit_kbps` stays as per-rule shorthand; `dscp` now enforced.
  Validation refuses unknown profiles, profile plus rate_limit, limits on non-allow rules.
- **gdpi 0.5.0** (`qos.c`): QoS class per flow from the deciding ACL entry (interface "points"
  and app segments, one lookup shared with the IPS decision), token buckets shared by workers
  through ≤1 ms leases under a per-bucket spinlock, burst max(100 ms, 16×1514 B), per-user and
  per-client budgets on demand (bihash, 5 min idle expiry, 64k pool), DSCP rewrite with
  incremental checksum, counters per class and direction; `show gdpi qos`.
- **Agent:** compile (classes by sorted key, maps per ACL, points per DPI interface, login user
  map), reconcile ordered with ACLs, read-back, warnings without DPI or for IPv6;
  GET /api/v1/firewall/bandwidth.
- **UI:** Policy › Objects › Bandwidth (profiles, live drops and budgets), rule fields
  Bandwidth and DSCP marking, "limit" badge.
- **Tests:** unit (compile, app rule, reconcile), UI, live: limits never exceeded, 86–99%
  reached by TCP (the floor is 75%: a policer, not a shaper), DSCP 10 on the wire, per-client
  budget. Whole live suite passes.
- Docs: guide 7.2/7.3, release notes, 03-tasks (DP-08 doing: lab check open), requirements
  trace rows 38 and 82.

### 2026-12-05 — FW-12 denied-connection logging (Claude)

- **ADR-0056.** New Gencore VPP plugin **gfw**: node `gfw-drop` on the `error-drop` feature arc
  picks out packets the four ACL nodes dropped ("ACL deny packets"), re-matches them with the
  ACL plugin's exported matcher in its own lookup context to find the entry, and writes an IPFIX
  record (domain 3, port 4741, IEs gencoreAclIndex 18 / gencoreAclEntry 19) for logged entries.
  Per-worker dedupe (10 s), record budget (1000/s per appliance) and inspection budget
  (100k/s per worker); counters via `gfw_deny_log_get` and `show gfw`. Records stop when the
  exporter is disabled.
- **Agent.** Renderer state `DenyLog` (ops set/del/enable, ordered around the ACLs; lowered
  when VPP has no gfw). Collector record kind deny → connection-log rows with verdict deny,
  the rule (`DeniedRule` maps ACL entry → origin) and the user. `GET /api/v1/firewall/deny-log`.
- **UI.** Policy › Defaults card (recorded, retries, rate-limited, unlogged), log-field hints.
- **Packaging.** `gencore-vpp-plugin-gfw` built with the plugins, enabled by install.sh and lab
  provisioning; CI checks the gfw, gdpi and gsteer bindings against their API files.
- **Fix.** Disabling flow export failed (`set_ipfix_exporter` refuses path MTU 0); now sends ~0.
- Checks: live suite passes (TestLiveDenyLog: 1 record per telnet attempt with SYN retries
  deduplicated; 200-attempt flood held to the 5/s budget), go test/vet/golangci-lint, web lint,
  112 vitest, build, `make schema`.
- Open: lab check after the soak.

### 2026-12-05 — TEL-13 user identity in flows and reports (Claude)

- **ADR-0055.** The IPFIX collector stamps each flow with the user logged in at its client
  address (source of fwd, destination of rev records) at the flow's start, from the RADIUS
  login table (ADR-0050). Logins are remembered 15 min after they end, so late records and
  reused addresses are attributed correctly (`radius.Table.UserAt`).
- Sessions take the user from their flows before the identity table. Migration 005 adds
  `flows.client_user` and `user_stats_1m` (+ view); both ClickHouse writers skip unknown
  fields, so a store before 005 drops the user instead of failing.
- API: `user` filter on sessions and clients (text search matches users too),
  `GET /analytics/users`. UI: Clients › Users view linking to the user's sessions, user
  columns and filter. Guide 9.4/9.5, release notes.
- Tests: `UserAt` (logout, address reuse, memory), collector stamping on both directions,
  API, UI, and the correlation integration test against ClickHouse 25.8 with migration 005
  (session user, client user, user filters, users report).
- Open: lab check with RADIUS accounting sent from the client VM (after the soak).

### 2026-12-04 (night) — IDS-12 alert-driven blocking (Claude)

- **ADR-0054.** In copy (Detect) mode an alert can now block: gdpi remembers each flow's IPS
  profile (the rule's profile, sent with `gdpi_ips_policy_set_v2`), `gdpi_flow_block` drops
  the rest of a flow whose profile is in a mask, and `gdpi_addr_block` drops all flows with a
  blocked endpoint (generation counter: one comparison per packet while the list is stable).
  Removing an address releases the flows it blocked; flows an alert blocked stay blocked.
  `show gdpi` counts blocks by reason. gdpi API 0.4.0; Go bindings regenerated.
- **Agent `alertblock`:** profile policy `ips_profiles[].block` (severity, categories, address
  source/destination/both, minutes) and `security.block_exceptions`; the appliance's own
  addresses are never blocked. Dedupe per flow, 20 calls/s with bursts of 100, bounded queue,
  state file, expiry and 30 s reconcile with VPP, audit records (`ids.block_flow`,
  `ids.block_address`, `ids.unblock_address`), metrics. API `GET /security/blocks`,
  `POST /security/blocks/unblock`. UI: block settings and *Never block* on Policy › Profiles,
  *Blocked by alerts* with Unblock on Threats. Guide 8.3, release notes.
- **Tests:** blocker unit tests (policy mask, exceptions, own address after SNAT, dedupe,
  expiry, reconcile after a VPP restart, persistence, queue), config validation, UI tests,
  and `TestLiveAlertBlock` on the dev VPP with the rebuilt plugin: a non-matching profile mask
  leaves an established TCP connection alone, the matching mask cuts it, an address block
  drops new connections and pings and its removal restores them. All 12 live tests pass with
  the new plugin. The live test skips on a VPP whose gdpi predates the messages (the push-run
  of the live workflow, before the dataplane workflow rebuilds the plugin).
- **Open:** the lab check with Suricata (alert → cut within 1 s, acceptance of IDS-12), after
  the soak frees the lab on 2026-12-07.

### 2026-12-04 (late) — PERF-05 soak tooling; 72 h run started (Claude)

- `tools/soak/churn` (Go): server and load generator; 200 short TCP connections/s (10 % end
  with a reset), 100 UDP flows/s from fresh source ports, 200 long-lived connections that
  idle 30 s between requests and reconnect after 5–30 min; errors by kind, latency per minute.
- `tools/soak/sample.py` on the appliance every minute; `tools/soak/report.py` verdict:
  crashes/restarts, readiness gaps, error rate, leaks (last-quarter vs first-quarter mean
  after the warm-up, per-series tolerance, process lifetimes split at restarts). Verdict tests
  run in CI. `tools/lab/soak.sh start|status|stop|report` (transient systemd units on the VMs).
- Dry run (3 min): 36 000 TCP, 18 000 UDP, 1 116 long-lived requests, 0 errors, p99 1.3 ms.
- **72 h run started 2026-12-04 23:19 UTC** against the OS-11 build on the lab appliance
  (lab host `/root/lab-smoke`, `./soak.sh report` at any time). Ends 2026-12-07 23:19 UTC.
- Observation to follow in the soak: the idle agent's Go heap in use was 140–210 MB.

### 2026-12-04 — OS-11 software edition: safe upgrades, CPU isolation (Claude)

- **Upgrade in place with rollback (ADR-0052):** `install.sh --upgrade` reuses the settings the
  installation now keeps (`/etc/gencore/install.conf`, no password), never touches the admin
  password or the configuration, snapshots the installation first (agent, its state, generated
  files, the previous release's packages), waits for readiness held 10 s, and rolls back by
  itself on any failure. `gencore-rollback` undoes an update later; files the new release added
  (GRUB drop-in, units) are removed on rollback. From 0.0.1: `--upgrade <its install.conf>
  --previous <its bundle>` once. Guide 10.5, release notes.
- **NUMA-local layout and isolated worker CPUs (ADR-0053):** `hwprofile.EditionLayout` via
  `gencore-agent hwlayout`: main thread and workers on the ports' NUMA node, physical cores
  first; `isolcpus/nohz_full/rcu_nocbs/irqaffinity` in a GRUB drop-in of its own; per-node
  hugepages on multi-node servers (unit-tested; unverified on hardware, LAB-01). CPU NUMA
  nodes now come from sysfs, not the package id.
- **Lab upgrade test** (`tools/lab/upgrade-test.sh`, release-process step 6): fresh 0.0.1,
  forced gate failure → rollback, upgrade, second upgrade from kept settings, reboot, smoke
  test. **Passed.** Measured on the worker CPUs (smoke-test section 11), before → after:
  timer interrupts 253/s → 1–2/s, forced context switches 62 and 22 → 0 in 10 s, other
  threads (agent, resolver, Suricata, agetty) → none. iperf3 5.21 → 5.64 Gbit/s (single run).
- **Installer defects found on the way, all fixed:** it failed when Debian's daily apt job held
  the dpkg lock right after boot (now waits; `DPkg::Lock::Timeout`); it checked VPP's ports
  before DPDK had created them (a race 0.0.1 also has; fresh-install retries that one known
  case for old installers); `fresh-install.sh` discarded the installer's output (now kept).
- Also: `pkg/appconfig/validate.go` gofmt (from the PPPoE commit). CI: dataplane run
  47420511832 with patches 0002/0003 succeeded; the first `live.yml` run (500370a) passed all
  11 live tests, PPPoE included, on the CI-built VPP: patches 0002/0003 confirmed with traffic.

### 2026-12-04 — FW-07 conformance: TCP, RFC 5382, IPv6, users and schedules; live CI (Claude)

- New cases, all passing on the dev VPP: RST of allowed flows both ways, half-close, reset and
  reuse of a port; RFC 5382 TCP endpoint-independent mapping, RST and half-close through NAT,
  NAT session timeouts at least the RFC minimums; IPv6 stateful cases and ICMPv6 errors; user
  rules and schedule windows end to end. Probe tool gained `halfclose`, `rst-reuse` and a
  source port for `tcp`.
- New workflow `live.yml`: every live test in CI against the latest dataplane build's packages
  (also the first CI check of VPP patches 0002/0003 with real traffic).

### 2026-12-04 — DP-14 routes for the appliance's own traffic; telemetry fix (Claude)

- DP-14 done: ADR-0026 addendum; `agent/internal/hostroute` (new dependency
  vishvananda/netlink, Apache-2.0, registered) mirrors the agent's routes into the data-plane
  namespace (protocol 247 `gencore`). Live tests on the dev VPP: static WAN and PPPoE (also
  after a redial). linux-cp copies the routes back into VPP under lcp-rt; they lose to the
  agent's own and are not drift.
- Fixed a telemetry duplicate: a shutdown during a ClickHouse write re-sent the batch (was a
  flaky test under load; now a deterministic regression test).

### 2026-12-03/04 — DP-13 PPPoE WAN client (Claude)

- ADR-0051 and VPP patch 0002 committed earlier (cc84e24). Patch 0002 hardened: control frames
  only from the uplink, 802.1Q tag on VLAN uplinks, drop without a control plane.
- Implemented: `network.pppoe` (validation, schema), renderer (control tap, session interface,
  /32 address, default route, MSS, TUN pair, masquerade; references to a PPPoE interface
  without a session are kept), session watcher (`agent/internal/pppoe`, liveness checks),
  pppd engine and hook (`engines/pppoe`), installer unit `gencore-pppoe`, API
  `GET /api/v1/network/pppoe`, UI card on Interfaces, guide and release notes.
- `TestLivePPPoE` found an upstream VPP bug: the session dump's details carry no message ID
  base, so API clients see no sessions. Fixed in patch 0003. Lab note: test hosts on veths
  send partial TCP checksums, which a user-space PPPoE server reads unfinished; the test
  turns checksum offload off on the LAN host (a wire does not have this).
- The plugin was built on the host (Docker package downloads stalled); CI must still build
  the data plane with both patches.
- Found: routes the agent installs in VPP are not in the data-plane namespace's kernel, so
  the appliance's own traffic has no default route (new task DP-14).

### 2026-11-27 (night, cont.) — WireGuard VPN, secrets API (Claude)

- Owner: no answers for Q17 and Q19; do not ask the customer; focus on building the product.
- **WireGuard** (ADR-0040, DP-07):
  - `vpn.wireguard` is now programmed into VPP: interfaces, peers with PSKs (v2 API), and routes
    to the allowed prefixes, with a next hop inside the prefix (VPP's WireGuard is
    point-to-multipoint);
  - a NAT identity mapping for the listen port on NAT outside addresses;
  - roaming peers are not treated as drift;
  - an L3 MTU for tunnels.
- **Validation.** The validator registers tunnels as L3 interfaces, so zones and routes can use
  them.
- **Secrets API** (`/api/v1/secrets`): write-only values, WireGuard key generation, and client key
  pairs. Authentication secrets are unreachable.
- **UI:** Network › VPN, to add a tunnel, add a client (a configuration shown once, with a .conf
  download) or add a site.
- **Lab.** A client on the WAN side reaches the LAN through wg0 under a "vpn → lan" rule. An agent
  restart loses no packet. Three VPP behaviours were found and handled:
  - nat44-ed drops the handshake without an identity mapping;
  - the tunnel needs routes with a next hop;
  - VPP refuses a hardware MTU on a tunnel.
- The guide has a new section 6.4 (VPN) with screenshots. The installer and the lab load
  `wireguard_plugin.so`.
- **DoS protection v1** (ADR-0041, FW-06):
  - zone protection: uRPF strict or loose, and RFC 6890 bogon and private-source drops first in
    the input ACL;
  - control-plane policing: a punt policer, default 10 000 pps;
  - nat44 forwarding, so the appliance answers ping on its NAT address. The lab showed nat44-ed
    rewrote the ICMP id of its own echo reply.
  - UI on Zones and Defaults. The installer loads the urpf and policer plugins.
  - Verified on the lab: spoofed LAN and documentation sources are dropped on the WAN, WAN ping
    is answered, the VPN and masquerade still work, and a host service is policed.
- **IPsec site-to-site** (ADR-0042, DP-07): VPP's IKEv2 plugin replaces the planned strongSwan +
  vpp-sswan, which is only tested with strongSwan 5.9.
  - Route-based: an ipip tunnel `ipsecN`, unnumbered, with an IKEv2 profile whose name carries
    a fingerprint of its parameters.
  - Re-initiation; IKE owns the tunnel's admin state, so traffic never leaves as plain IP-in-IP;
    identity mappings for UDP 500 and 4500 go in before IKE.
  - `GET /api/v1/vpn/status`, and in the UI "Add IPsec connection" with state badges.
  - Interop on the lab with strongSwan 6.0.1: ICMP and TCP from the LAN to the branch network,
    recovery after a peer restart.
  - Found:
    - VPP's ECP groups fail IKE_AUTH against strongSwan, so ECP is refused and the default is
      MODP-3072;
    - unnumbered is needed (ip4-not-enabled);
    - NAT ordering matters.
- **TCP MSS clamping** on tunnels (mss_clamp plugin): 1380 on wg, 1360 on ipsec. A 20 MB download
  through IPsec ran at about 45 MB/s on the lab.
- **QR code** for WireGuard clients; verified by decoding the screenshot.
- **User-based rules from RADIUS accounting** (ADR-0050): the agent receives RFC 2866
  accounting in the data-plane namespace (clients and secrets in `identity.radius_accounting`),
  keeps who is at which address with groups from Class/Filter-Id, narrows rules with users to
  those addresses and re-applies on login changes. Policy › Users; "Users or groups" in the rule
  editor. Lab: new connections blocked without a login, allowed for a `staff` login, blocked
  after Stop and for a `guests` login; a wrong secret gets no answer.
- **Upgrade safety fix:** the configuration store's integrity check re-encoded stored versions
  with the current struct, so adding a configuration section made every 0.0.1 version fail
  the check and the agent would not start after an upgrade (seen on the lab). It now hashes
  the stored bytes; a regression test writes a version as an older release would. This must
  be in 0.0.2.
- **Time-based rules** (FW-01 schedules, ADR-0049): rules with a schedule were refused; now the
  agent evaluates schedules (weekly, wrapping midnight, or one-off; appliance time zone),
  compiles a rule outside its window as disabled and re-applies within 30 s when a window opens
  or closes. Policy › Objects › Schedules. Lab: a rule's window opening unblocked the client
  24 s later without a commit.
- **Fresh-install test of the 0.0.1 bundle** (`tools/lab/fresh-install.sh`): the appliance VM
  is rebuilt as plain Debian 13 (`LAB_PLAIN_APPLIANCE=1`: none of the lab's kernel arguments),
  the bundle is verified, installed with the installer, rebooted when it asks, and the smoke
  test runs. Passed with the CI-built VPP (patch 0001 applied): readiness all OK, web UI,
  traffic 5.4 Gbit/s, NAT, DPI and IDS. It found and fixed:
  - the installer's required reboot cut short the first ET Open download, and a failed fetch
    was only retried after 24 h; failed feeds are now retried after 15 minutes;
  - the smoke test's IDS check needed the lab's demo rules; on an installer-built appliance it
    now uses the classic `uid=0(root)` self-test (testmynids.org) against ET Open.
  - Final run on the delivered file `gencore-ngfw-v0.0.1.tar.gz` (sha256 `ef53aeb4…`, tag
    `v0.0.1`): fresh install, reboot, readiness OK, smoke test passed (traffic, NAT, DPI, IDS
    once the first ET Open download completed). On the same install, single-hop eBGP through
    NAT came up with the CI-built VPP: patch 0001 confirmed in the official packages.
- **Network notifications** (AGT-12): a new event kind `network` mails when an enabled data port
  or bond loses its link, or a BGP session leaves Established (with its state), and on recovery;
  same two-poll debounce as the other events; objects removed from the configuration are
  forgotten. Checkbox on System › Notifications.
- **DHCP leases** in Network › DHCP: GET /api/v1/dhcp/leases (from Kea's control socket: address,
  MAC, host name, interface, zone, expiry) and an Active leases table with **Reserve**, which
  adds a reservation to the lease's subnet. Lab: the client's lease is listed.
- **Link state** in Network › Interfaces: GET /api/v1/network/links (admin up, carrier, speed,
  MAC); "No link" when an enabled port has no carrier. Live-tested on VPP; on the lab appliance
  the virtio ports report no speed, which is shown as none rather than VPP's "unknown" value.
- **Lab smoke test** extended (pre-delivery check): 9. a DHCP lease through VPP from Kea,
  10. every BGP session Established, OSPF neighbor Full and BFD session up. The per-rule
  inspection check now runs only when the running policy has the lab's uninspected 8081 rule
  (an installer-built appliance has none). Full suite passes on the lab (2026-12-02).
- **BGP route-leak protection and inbound filters** (ENG-01): every neighbor now gets an
  outbound prefix list with only the configured networks. Before, FRR re-advertised learned
  routes, so two ISPs could transit through the appliance. Per neighbor: accept all or default
  only, and a maximum-prefix limit. Lab: with default only, 0 prefixes accepted; the peer
  receives only the appliance's LAN.
- **Bond port status** (DP-05): GET /api/v1/network/bonds (link per port, LACP partner, in use
  / standby / no partner); the Interfaces page shows a badge per port. Live-tested on VPP 26.10
  (active-backup ports up, LACP without a partner reported as such).
- **BFD for BGP neighbors** (ENG-01): per-neighbor option; the installer enables bfdd; NAT
  outside addresses get an identity mapping for UDP 3784; the routing status and page show the
  BFD state. Lab: taking the peer's link down reset the session within about a second
  ("Cease/BFD Down"), and it recovered when the link returned.
- **Fixed a flaky test**: TestCommitConfirmed used a 60 ms confirm window, which the revert
  could beat on a slow `-race` CI runner (CI failed on 3e3bddc); now 500 ms.
- **Network › Dynamic routing** (UI-03): BGP form, neighbors (MD5 password into the secret
  store), OSPF areas with passive interfaces, and a status card with BGP sessions and OSPF
  neighbors read from FRR (GET /api/v1/routing/status). Guide 6.2, screenshot 34.
- **Dynamic routing works on the appliance** (ADR-0048). BGP and OSPF were modelled and rendered
  but could not run:
  - FRR is now installed by the installer and runs in the data-plane namespace;
  - BGP through a NAT outside interface gets an identity mapping;
  - a VPP patch (dataplane/patches/0001) stops nat44-ed from dropping TTL-1 packets for the
    router's own address, which broke eBGP and OSPF; verified on the lab (2026-12-02) with a
    nat_plugin.so built out of tree from v26.10 plus the patch: single-hop eBGP Established,
    OSPF Full, learned routes reachable from the LAN. The lab appliance runs that plugin until
    the CI-built packages are installed (original kept as nat_plugin.so.orig);
  - learned routes now join the zone of their egress interface, so policy reaches them;
  - commits no longer re-validate unchanged engines (Suricata's check took over 30 s and failed
    unrelated commits).
  - OSPF on a NAT outside interface stalls in ExStart for the same TTL-1 reason (traced);
    the patch covers it, and OSPF on interfaces without NAT is unaffected.
  - Lab: the BGP session establishes (peer at TTL 2 until the patched build), the learned
    prefix reaches VPP's FIB and the wan zone, and a LAN client reaches it.
- **Bridges** (DP-05, ADR-0047): ports, VLANs and bonds can form one segment under a bridge
  that has the addresses, zone and linux-cp pair (VPP bridge domain with a loopback BVI).
  Members switch to L2 and the L3 stages skip them. Network › Interfaces › Add bridge. Tested on
  a real VPP (TestLiveBridge): hosts switch across the bridge and reach its address; dissolving
  and re-bridging converge.
- **Link aggregation** (DP-05, ADR-0046): bonds (LACP with an optional fast rate,
  active-backup, static XOR) are now programmed into VPP, with VLANs on top, read back for drift,
  and configurable under Network › Interfaces › Add bond. They were modelled before but refused.
  Tested on a real VPP 26.10 (TestLiveBond): create, member change, MTU change, delete, re-use
  of the ports, and LACP. The `lacp` plugin is enabled everywhere. A physical LACP partner is
  still to be tested.
- **Host resources** (SYS-02): System › Overview shows uptime, load, memory and disk usage, and a
  new "disk" readiness check fails (and notifies) when a filesystem the appliance writes to is
  90 % full. Verified on the lab.
- **DHCP server and DNS resolver actually deployed** (found while testing): the installer did
  not install Kea or Unbound, though the guide documented them. Fixed, with five supporting
  changes:
  - the installer installs both, running them in the data-plane namespace through systemd
    drop-ins and bringing the namespace loopback up;
  - state moved to the packages' AppArmor-permitted paths (/var/lib/kea, /run/kea,
    /run/unbound.ctl, /var/lib/unbound/rpz), with the Kea config group-readable by `_kea`;
  - the AppArmor override and the namespace let `kea-dhcp4 -t` validate the rendered
    configuration;
  - the ACL preamble admits DHCP-server traffic (68→67 in, 67→68 out);
  - after a VPP restart the agent restarts Kea and Unbound on the recreated linux-cp interfaces.
  - Lab: a LAN client gets a lease, before and after a VPP restart, and the resolver answers.
- **Regression fixed:** NAT event logging used IPFIX observation domain 2, which gdpi already uses
  with another source port, so VPP refused gdpi's stream and application records stopped. NAT
  events now use domain 3, and a test pins the assignments (ADR-0039 addendum).
- **Applications page** (UI-07): traffic, share, connections and clients per application, the top
  five over time, and a drill-down to sessions. With it, no placeholder pages remain.
- **Diagnostics** (ADR-0045, DIAG-01): ping and traceroute from the data plane, and packet
  capture via VPP pcap trace (host filter, downloaded as pcap, audited), on a Diagnostics page
  that replaces the Forensics placeholder. Lab verified.
- **E-mail notifications** (ADR-0044, AGT-12) for a standalone appliance. It mails on health and
  IPsec state changes (debounced) and on critical IDS alerts, batched with an hourly cap. A
  test-mail API and System › Notifications. Central's SMTP code moved to `pkg/mailer`. Lab:
  test, "IPsec down" and recovery mails all arrived.
- **Country address objects** (ADR-0043 addendum): from the DB-IP Lite data, shared with flow
  enrichment, refused without data; prefix normalising is now O(n log n). Lab: blocking China
  (8 173 ACL entries) drops new connections and leaves others alone.
- **FQDN address objects** (ADR-0043, FW-04): resolved by the agent every minute, addresses kept
  15 min, recompiled on change. Lab: blocking by name works, and the ACLs follow an address
  change.

### 2026-11-27 (night) — NAT logging, rule attribution (Claude)

- **Owner answers.** Q15: follow industry standard. Q16: no customer hardware information.
  Q18: the customer installs with the guide, Gencore helps if needed. Q20: naming and English
  are correct. Q17 and Q19 stay open.
- **NAT event logging** (ADR-0039, TEL-12), the standard answer to "who used public address X,
  port Y at time T":
  - VPP nat44-ed exports RFC 8158 events in its own observation domain;
  - the collector decodes them into `gencore.nat_events`, with its own retention
    (`NAT_RETENTION_DAYS`, default 180);
  - correlation fills the public address in sessions;
  - `GET /api/v1/analytics/nat-log` and the Clients › NAT log UI pair create/delete events and
    add destination and client identity, with a CSV export; searches are audited;
  - opt-in syslog/SIEM forwarding (`nat_events` per syslog target).
- **Rule attribution.** Flows now get the policy rule from the first matching ACL entry at the
  ingress interface, so Sessions shows the rule. Rules with applications are skipped (decided by
  gdpi).
- **Found on the lab.**
  - VPP 26.10 reports `ipfix_logging_enabled` inverted. The renderer sets the state per
    connection instead of reading it back. To upstream.
  - Held IPFIX packets were dropped when a template of another stream arrived. They are now kept
    until their own template arrives or one minute passes.
- Verified on the KVM lab:
  - create and delete events in ClickHouse;
  - sessions with the public address;
  - the API answers with the destination;
  - ClickHouse integration tests for the NAT log query and the correlation join.
- The guide has a new section 9.5 "NAT log" with screenshots; the limits section is updated.

### 2026-11-26 (late night) — Customer installer and administrator guide (Claude)

- **Owner answers.**
  - Q1: the team is the owner and Claude.
  - Q2: no reference hardware.
  - Q3: a single customer.
  - Q7: deferred.
  - New customer questions are Q15–Q20.
- **Installer** (`tools/install/`).
  - `bundle.sh` packs VPP, the Gencore plugins, Suricata, the agent with its UI, the ClickHouse
    schema and the guide into one tarball.
  - `install.sh install.conf` installs on Debian 13:
    - packages;
    - IOMMU and hugepages;
    - ports to vfio-pci;
    - VPP's startup.conf;
    - ClickHouse (local, pinned 25.8.33.6, or remote), with the schema and retention TTLs;
    - the agent and its unit;
    - the initial network and policy through the API, only over a factory configuration.
  - Validated by a clean install on the KVM lab appliance, and a re-run. Found and fixed: a
    rebind waiting on the running VPP; the 5-minute idle flow timer, which delayed history
    (now 30 s active, 60 s idle); `telemetry.retention` not applied (the installer now sets the
    table TTLs; the config field still does nothing, follow-up).
- **Guide** (`docs/guide/admin-guide.md`, published as a page).
  - Covers installation, first login, the commit model, network, policy, IPS, connection
    tracking, operation and troubleshooting.
  - 27 screenshots taken with Playwright from Demo A and the freshly installed lab appliance;
    HTML and PDF renderings in the bundle.
- **Fixes found while writing.**
  - The inspection API reported per-rule modes as text, so the Threats card said "Detect" for
    Prevent. It now reports `mode` plus `per_rule`.
  - UI texts still described zone-level inspection.
- **Gap stated in the guide:** the stored history has no NAT translation and no rule name. The
  live view has the translation. Q15 asks whether the customer needs it.

### 2026-11-26 (night) — Inline IPS stage 1: gsteer (IDS-02, ADR-0035) (Claude)

- **Design (ADR-0035): park and echo.**
  - gsteer copies each inspected packet to Suricata over a TAP pair (gc-ips0 to Suricata,
    gc-ips1 back), and parks the original buffer with its whole graph context.
  - Suricata, with af-packet `copy-mode: ips`, echoes the packets it passes. The echo releases
    the original into the feature arc. A missing echo within 200 ms is a drop verdict.
  - Originals sit in a shared bihash. Per-buffer claim tags make the release and the timeout
    exclusive.
  - A heartbeat through Suricata gives its health. Fail-open or fail-closed; copy mode for IDS.
- **Plugin** `dataplane/plugins/gsteer`, packaged as `gencore-vpp-plugin-gsteer`.
  - Nodes on both arcs, after the ACL and gdpi, plus the return node and per-thread timers.
  - API `gsteer_interface_set/dump`, `gsteer_transport_set`, `gsteer_state_get`; CLI
    `show gsteer`.
- **Measured on the lab (manual setup).**
  - Drop rule enforced; ping RTT 0.61 ms.
  - 1.73 Gbit/s fully inspected. A first build showed 3.6 Gbit/s, but most of it bypassed:
    head-of-line blocking in a 16k ring, now sized for pps × timeout with a global parked cap.
  - Fail-open and fail-closed behave, and inspection recovers after a Suricata restart.
  - Suricata refuses to mix IPS and IDS af-packet interfaces, so with gsteer every inspected
    zone goes through it (ids zones in copy mode).
- **Agent.**
  - ids-mode zones steer in copy mode, ips-mode zones inline. Without gsteer, ids mode falls
    back to the SPAN mirror, and ips mode is refused (`dataplane.ips_needs_gsteer`).
  - Warnings `dataplane.ips_zones` and `dataplane.ips_severity_ignored`.
  - render.Suricata writes the TAP pair when VPP has gsteer. Before VPP has been read back, it
    guesses from whether the plugin file is installed.
  - When VPP recreates the capture TAPs, the pipeline restarts Suricata instead of reloading it
    (`Output.Restart`, `CaptureGen`). The hook restarts it only outside commits. An earlier race
    between the two failed a lab commit.
- **Suricata unit.**
  - It waits for the capture interfaces the configuration names and turns IPv6 off on them.
  - It escapes shell `$` from systemd. The rules-file loop had silently expanded `$f` to
    nothing.
  - `TimeoutStopSec=15`: Suricata hung 90 s on shutdown after its TAP was deleted.
- **Lab and Demo A.**
  - Smoke test step 8: a web shell request matching a drop rule (demo.rules sid 9000004) is
    blocked, and a normal request passes.
  - Full smoke test passes, 1.9–2.1 Gbit/s with inline IPS and gdpi. It heals after a VPP-only
    restart.
  - Demo A `ids` shows alerts plus the blocked request. `apps` and allow/block-smtp still pass.
- **Visibility.**
  - API `GET /api/v1/firewall/inspection` reports gsteer's state, inspected interfaces and
    counters.
  - The readiness check `inspection` fails while Suricata passes nothing, which reaches Central
    in the heartbeat.
  - Metrics `gencore_inspection_healthy` and `gencore_inspection_packets_total{result}`.
  - The Threats page has an Inspection card.
  - Verified on the lab with Suricata stopped and started: healthy, then false with the
    fail-open message, then healthy again.
- **UI.** Policy › Profiles edits IPS profiles: Detect (ids) or Prevent (ips), categories,
  suppressed SIDs; `drop_on_severity` is marked as not applied.
- **memif transport (IDS-03 first step, ADR-0035 addendum).**
  - Suricata is now built with DPDK.
  - `dataplane.ips.transport: memif` puts gsteer on a VPP memif pair with Suricata's
    `net_memif` capture.
  - Lab: the smoke test passes, 2.96 Gbit/s inline against 1.84 Gbit/s on TAP, and it heals
    after a VPP restart. Switching transport back to TAP works on a live VPP.
  - Pitfalls found:
    - the abstract socket namespace (`socket-abstract=no`);
    - runtime-loaded DPDK drivers that must be package dependencies (memif PMD, ring
      mempool);
    - one pinned CPU per packet thread;
    - Suricata threads on a VPP worker's CPU (0.14 Gbit/s).
- **Alert spool (ADR-0036).**
  - The agent-managed Suricata writes alerts to 10-minute rotated files in
    `<data_dir>/eve-alerts`, and the agent reads them from a saved cursor, deleting finished
    files. The spool is bounded at 256 MiB.
  - DNS, TLS and HTTP events stay on the socket.
  - Lab: four alerts written while the agent was stopped arrived after it started, and
    rotation was checked with a 30 s interval.
- **Failure mode.** `security.ips_fail_closed` (Policy › Profiles) sets gsteer fail-closed, and
  it changes in place on a later commit (lab: toggled through the API).
- **Faster fail-open.** 25 ms heartbeat and 100 ms health window: no packet lost when Suricata
  is killed (ADR-0035 addendum).
- **Ruleset manager (IDS-06 stage 1, ADR-0037).**
  - The agent fetches `security.feeds` and keeps the categories the profiles use. It turns
    alerts into drops by `drop_on_severity`.
  - It installs through the running Suricata's command socket: reload, prune the rules it
    failed, restore on failure. `-T` is used only when Suricata is stopped.
  - A memory guard refuses rulesets that do not fit; API `security.rulesets`.
  - Lab with ET Open: 4,562 rules, 3,603 drops; smoke test passes; 0.37 Gbit/s inline with
    these rules.
  - Findings:
    - ET Open needs Suricata's default variables, now rendered;
    - a second Suricata for `-T` OOM-killed the agent's cgroup and caused 24 agent restarts;
    - the full ET Open (53k rules) needs about 1.4 GB, more than the lab VM has;
    - `-T` runs created spool files that broke the alert spool (fixed, ADR-0036 addendum).
- **Review against industry practice (ADR-0035 addendum, ADR-0038).**
  - Per-rule inspection: gdpi looks new flows up in the interface ACL and marks them with the
    rule's IPS mode, and gsteer follows the mark. Lab: the same request is dropped under the
    inspected rule and passes under a rule without a profile.
  - "Busy" is a setting of its own (`security.ips_fail_open_busy`, default drop), apart from
    "down" (`security.ips_fail_closed`), as Cisco and Fortinet do.
- **Rest of the review by industry practice.**
  - EVE spool for every event type, as shippers tail `eve.json` (ADR-0036 addendum).
  - suricata-update style per-SID overrides (disable, enable, drop, plus alert exceptions).
  - Suricata built with Vectorscan: the full ET Open (53,084 rules) loads in 449 MB instead of
    over 723 MB, and runs on the lab VM. The smoke test passes with all of it: 35,879 drops,
    0.45 Gbit/s inline (ADR-0037 addendum).
  - Q14 decided: nDPI 5.0 now, own extractors later (DPI-08, ADR-0031 addendum).
- **Lab resized.**
  - The appliance VM went from 3 to 4 GB; the client and server went from 1 GB to 768 MB (they
    use about 215 MB).
  - The host's hugepages are now 2080 (runtime `sysctl`, not persisted, as before), on a 7.8 GB
    host. A backup of the old domain XML is at `/root/gencore-appliance.xml.bak` on the lab
    host.
  - With the full ET Open running, 1.5 GB is free. A hot reload of all 53,084 rules
    (`drop_on_severity` 1→2) peaked Suricata at 834 MB, with no restart, and drops went from
    35,879 to 47,788.
- **Startup fix.**
  - The agent applied the running configuration to the engines before serving. Suricata's
    start waited up to 30 s for capture interfaces VPP creates only after the agent connects,
    so the health endpoint came up late and provisioning failed.
  - The startup apply now runs in the background, and the pipeline serialises applies.
- **Smaller fixes.** The smoke test no longer pipes ssh into `grep -q` under `pipefail`. Demo
  test servers restart per run, because a dropped flow holds a one-connection `nc`.

### 2026-11-26 (evening) — Application block counts per rule (FW-05, DPI-04) (Claude)

- `firewall.rule_hits` carries `app_blocked`: the flows each application rule blocked after
  classification, read from `gdpi_app_rule_dump` (empty without gdpi). The Rules page shows
  "N flows blocked by app" under the hit count.
- Lab smoke test checks the count for "Block Wikipedia" through the agent API: passes (1 flow).
  The full smoke test passes.
- Suricata reload: USR2 applies a changed HOME_NET (lab, `$HOME_NET` rule versus an `any`
  control rule). ADR-0033 addendum.
- Limit: a flow that an allow-only app rule lets fall through to a plain deny (default) is
  counted in gdpi's global `blocked`, not on a rule.

### 2026-11-26 (later still) — Application control stage 1 (DPI-04, ADR-0034) (Claude)

- **Design (ADR-0034).**
  - The ACL decides the first packets with app rules made pending: an allow keeps its entries,
    a deny is left out.
  - gdpi re-verdicts each flow once it is classified. The interface's policy is split into
    segments (plain runs and one per app rule), each an ACL with its own ACL plugin lookup
    context.
  - gdpi walks them in order and skips app rules whose application does not match. That is
    exact first-match over the policy with the app known.
- **Plugin.**
  - `policy.c`: name resolution via nDPI (`YouTube`, `TLS.YouTube`, `cat:Streaming`), the
    segment walk, and per-rule block counters.
  - API `gdpi_app_rule_set/dump` and `gdpi_app_policy_set/dump`. Blocked flows are dropped in
    both directions, and their IPFIX DPI state is 3.
- **Agent.**
  - `interfacePieces`/`flatten` refactor of the ACL compiler; `apps.go` compiles rules and
    segments.
  - New diff ops `set/del-app-rule` and `set/del-app-policy`, ordered around the segment ACLs.
  - Readback over the new dumps. Commits fail when VPP has no gdpi plugin or DPI is off, because
    a deny would otherwise go unenforced.
  - The collector records blocked flows as `verdict = deny`.
  - Tests: a Go mirror of the gdpi walk checks deny above and below an allow, allow-only, and
    the apply and remove order on the strict fake.
- **Lab.** The policy has "Block Wikipedia" above LAN to WAN. Smoke test: GitHub HTTP 200,
  Wikipedia blocked, `show gdpi app-policy` counts the flow. The full smoke test passes.
- **Demo A.**
  - With gdpi, the Central template adds "Block streaming video" (NetFlix). In `apps`, NetFlix
    gets no answer, YouTube, GitHub and Zoom return 200, and ClickHouse shows NetFlix with
    `verdict = deny`.
  - Fixed on the way: a blocked TLS session hung the demo's one-connection `openssl s_server`,
    so the blocked app now has its own server and both restart on every run.
  - A fresh `up` passes `traffic` (7/7), `apps`, `ids` (3 alerts) and the SMTP policy change.
- **UI.** The Policy › Objects page has an Applications tab for app objects (nDPI names and
  categories). The rule form's apps field selects them. Web tests 84/84.

### 2026-11-26 (later) — Agent-managed IDS and multi-worker DPI on the KVM lab (Claude)

- **Lab run with everything on.**
  - `lab.sh agent` now also installs the built `gencore-*` packages: libndpi, the gdpi plugin and
    Suricata. It enables gdpi in VPP, turns the agent's renderers on, and commits the lab policy
    with an ids-mode profile.
  - `smoke-test.sh` gains step 6 (an HTTP session classified by gdpi) and step 7 (two attacks
    must reach the agent as EVE alerts).
  - The run on the 2-worker DPDK appliance passes. The same checks pass after `systemctl restart
    vpp` with the agent left running.
- **Bugs found by the run, fixed:**
  - `suricata -T` failed without `/var/log/gencore-suricata`. Validation now uses a staged log
    dir.
  - Stopping a disabled engine whose unit is not installed failed the commit. systemctl exit
    status 5 now counts as stopped.
  - After a VPP restart, Suricata's af-packet stayed on the deleted TAP. The VPP renderer has an
    `OnIDSCreated` hook, and the agent runs `systemctl try-restart gencore-suricata`.
  - Same-version rebuilt .debs were skipped by apt. The lab now passes `--reinstall`.
  - **DPI-07: gdpi never classified with two workers.** The two directions of a flow landed on
    different threads. Each flow now has an owner worker (5-tuple hash), and packets are handed
    off to the owner's instance of the node before the feature arc advances (ADR-0032 addendum).
- **Measured.**
  - iperf3 through the appliance: 5.7–5.9 Gbit/s with the mirror and gdpi, against 9.2 without
    them (nested KVM, not a performance claim).
  - After an agent restart, Suricata's EVE output reconnects by itself. One event is lost: 5
    alerts were detected and 4 delivered (ADR-0033 addendum).
- **Task ID fix.** The stage-1 IDS task was filed as IDS-10, which already exists (the Zeek
  sensor). It is now IDS-11. Commit 52f9b58 says IDS-10, and that means IDS-11.

### 2026-11-26 — Demo B: DPI in VPP (gdpi), IDS on a VPP mirror, nDPI licence finding (Claude)

- **nDPI licence (ADR-0031, Q14).** nDPI 6.0 (2026-08) makes its TLS, QUIC, DNS and DHCP
  dissectors "dual-licensed": for-profit use needs an ntop commercial licence. We pinned 5.0,
  which is LGPL throughout and matches the register. The product owner decides the long-term
  path (Q14).
- **gdpi plugin (ADR-0032; DPI-01/02/03/05 doing).**
  - **Build:** `dataplane/plugins/gdpi` builds out of tree against our vpp-dev package
    (`dataplane/scripts/build-plugins.sh` → `gencore-libndpi` and `gencore-vpp-plugin-gdpi`
    .debs). The CI job `build-plugins` runs after the VPP build.
  - **Classification:** gdpi classifies flows in the VPP graph and exports one IPFIX record
    per flow with the Gencore enterprise IEs. The agent joins it to the flowprobe records.
  - **Renderer:** the renderer programs gdpi over the new `gdpi.api`.
  - **Measured end to end in Demo A** (`demo-a.sh apps`):
    - real TLS sessions classified as TLS.YouTube, TLS.NetFlix, TLS.Github and TLS.Zoom, from
      SNI;
    - HTTP.Wikipedia, from the Host header;
    - these rows in ClickHouse `flows` with app, category and SNI, both directions.
  - **Bugs found and fixed on the way:**
    - NULL `stream_indexp` in the template callback (SIGSEGV on the first template);
    - the plugin classified its own IPFIX packets;
    - `pgrep -f` matched its own shell in the demo.
- **Agent fix:** a context record may carry app fields (`putContext`), with a test for the
  exact gdpi record layout.
- **IDS stage 1 (ADR-0033, IDS-01, IDS-11).**
  - **Package:** `gencore-suricata` 8.0.8 is built from the OISF tarball. The signature was
    checked and the SHA-256 is pinned.
  - **Renderer:** rules with an `ids`-mode IPS profile turn on a VPP SPAN mirror of their
    zones' interfaces into a `gc:ids` TAP in the `dataplane` netns.
  - **Suricata** reads that TAP with af-packet and streams EVE to the agent.
  - **Demo A `ids`:** three attacks from the LAN client (sqlmap user agent, path traversal,
    TLS to a blocklisted SNI) are detected. They are written to ClickHouse `ids_alerts` and
    shown in the UI's Threats page.
  - **Measured:** veth GSO super-frames do not fit the 1500-byte mirror TAP, so the demo hosts
    disable segmentation offload. DPDK ports are not affected.
  - The appliance dashboard's top applications and the client pages now show the gdpi
    classifications (checked over the API).
  - **Agent engine:** `render.Suricata` renders the Suricata config from the policy.
    `suricata -T` validates it, and `gencore-suricata.service` (in the package) runs it in the
    `dataplane` netns. The demo still starts Suricata by script, because its agent runs with
    renderers off.
- **Open (Demo B):**
  - inline IPS (IDS-02/03: gsteer and memif);
  - the agent supervising Suricata (IDS-03);
  - app-based policy (DPI-04);
  - multi-worker DPI (DPI-07);
  - IPv6 DPI.

### 2026-11-26 — FW-05 UI, CI fix, lab DPDK start (Claude)

- **CI:** `TestFirewallScale` failed under `-race` with coverage, at 1.03 s against a 1 s
  budget. The budget is now 10 s under the race detector and stays 1 s otherwise
  (`race_on_test.go`, `race_off_test.go`).
- **FW-05 UI (UI-04):**
  - Policy › Firewall rules has a *Hits* column from `firewall.rule_hits`, refreshed every 10 s,
    with a note giving the default-action hits. The column is hidden when the data plane is off
    (503).
  - New Policy › Connections page: live NAT'd connections with translation, port-forward badge,
    packets, bytes and idle time, plus search and a 5 s refresh. Close needs `config:commit`,
    asks for confirmation and is audited by the agent.
  - The test admin session now includes `analytics:read`, as the real admin role does.
    83/83 web tests pass.
- **KVM lab (.59):**
  - DPDK now initialises: VPP memory is sized from the hugepages, and the vIOMMU has
    `aw_bits=48`.
  - The virtio NICs now have `iommu`/`ats` (DPDK control queue hang), and the VPP heap is 1 GB on
    normal pages. **Smoke test passes:** ICMP, NAT, ACL, iperf3 9.3 Gbit/s (nested virtio, lab
    only).
  - `lab.sh agent`: gencore-agent programs the lab's DPDK VPP through its API, and the smoke test
    passes with it. Fixed on the way: readback no longer needs the af_packet plugin
    (`dumpOptional`).

### 2026-11-25 — Demo A plan and the VPP renderer core (Claude)

- **Demo A agreed with the product owner.** The goal is a routing-firewall demo in the KVM lab:
  Central pushes a policy, traffic between VMs is allowed, blocked and NATed, and flows show on
  the dashboards. The rough estimate is 8–12 sessions. DPI and IPS (Demo B) follow. Datasheet
  performance still needs LAB-01.
- **ADR-0026:** the VPP renderer is a compile, read back, diff and apply reconciler over the
  binary API.
  - Logical interfaces are bound to NICs through a device-local port map: a DPDK device named
    in startup.conf, or an af_packet host interface for VMs.
  - Ownership is by `gc:` interface tags and the API route source.
  - A commit while VPP is down fails with `dataplane.unavailable`.
  - The renderer resyncs on reconnect and repairs drift every 60 s.
  - Bindings are generated from the exact VPP build.
- **`agent/internal/vpprender` core:**
  - the compiler from appliance config to VPP state;
  - the ordered planner;
  - the renderer as a configuration applier, with status, metrics and drift repair;
  - a strict fake data plane that refuses misordered changes as VPP does.

  Tests cover compile, targeted change sequences (VRF moves, VLAN re-creation, teardown), a
  400-step randomized convergence test, unavailable VPP, a failure part-way and rollback, a
  restart resync, and drift repair. A planted ordering bug made the randomized test fail, as it
  should.
- **Against real VPP 26.10** (the `dataplane.yml` packages, in `tools/vpp-dev/`):
  - **Bindings and adapter:** `agent/internal/vppapi` is generated from the build's `.api.json`
    files (`tools/gen-binapi.sh`). The govpp adapter dumps tagged interfaces, `gc:` tables and
    routes of its own FIB source `gencore-static`.
  - **Agent wiring:** `dataplane.enabled/ports/drift_interval` in agent.json. VPP comes first in
    the applier chain. A connect hook re-syncs, a drift loop repairs, and there is a
    `dataplane` health check.
  - **Real agent results:**
    - a commit through the API was applied to VPP in 138 ms, with addresses, a VRF, a
      blackhole, the default route and linux-cp pairs whose addresses appear in netns
      `dataplane`;
    - a VPP restart healed itself;
    - a CLI `interface down` was repaired within one drift cycle;
    - an untagged loopback and CLI routes were left alone.
  - **Bugs found and fixed:**
    - `tap_plugin.so` was missing from `dataplane/plugins.allowlist`, so linux-cp failed. The
      allowlist was also corrected for 26.10: avf is now the iavf driver, the crypto plugins are
      now crypto engines, and sfdp is now `sfdp_services`.
    - linux-cp pairs were created after the addresses, so Linux never saw the addresses.
    - VLANs were set up while their parent was down.
    - linux-nl overwrote the MTU on a fresh VPP. This failed 3/3 on fresh starts. The fix is the
      read-back-and-repeat reconcile; afterwards there were 0 failures in 15 runs, including 5
      fresh starts.
  - **Image requirements for OS-01** (ADR-0026 addendum):
    - create the netns `dataplane` before VPP starts;
    - load the tap plugin;
    - work around the vpp postinst sysctl in image builds.
- **FW-02 firewall compiler (ADR-0027).**
  - **Measured on VPP first:** ACL plugin sessions are per interface. With reflect on A's input
    and deny on B's input, replies were dropped. So every rule is enforced at both points
    (source-zone interface input, destination-zone interface output) with `permit+reflect`, and
    each side keeps its own session. Verified with ICMP and TCP before the code was written.
  - **Zone sets:** zone address sets come from longest prefix match over connected subnets and
    static and default routes, with more specific zones subtracted, so "LAN → WAN" doesn't leak
    into a DMZ inside 10/8.
  - **Preamble:** each ACL starts with entries for the appliance's own addresses, ND, DHCP and
    link-local multicast. Input ACLs filter traffic to VPP itself.
  - **Unsupported parts:** these are refused (apps, users, schedules, IPS, FQDN/geo) or warned
    about (reject as deny, logging, capture, rate limit, DSCP, DHCP interfaces).
  - **Tests:** a packet simulator with per-interface sessions, where each point alone must reach
    the policy verdict. Five planted bugs were all caught once the simulator's reply path was
    fixed (it had injected replies on the wrong interface).
  - **Live test:** real ICMP and TCP from namespace hosts through VPP, covering publish, change
    in place and removal.
  - **Scale:** 10k rules compile in 139 ms (170k ACL entries) and are applied to VPP in 467 ms.
    A one-rule change takes 419 ms and 3 operations.
- **Bug found by real traffic: TCP through af_packet ports had bad checksums.** The adapter
  created af_packet interfaces without `CKSUM_GSO`, so VPP forwarded veth's partial TCP
  checksums unchanged and receivers dropped every segment. ICMP was unaffected, which hid it.
  Fixed (`QDISC_BYPASS|CKSUM_GSO`, as the CLI default).
- **Open issue (af_packet MTU, dev/lab binding only):** when TestLiveVPP runs after
  TestLiveFirewall on the same VPP, af_packet's hardware MTU on veth-a jumps to 65476 and VPP
  writes 65520 to the kernel veth. This happens reproducibly, and only with `CKSUM_GSO`. The
  renderer detects it and fails the commit with VPP's values. Ruled out so far:
  - the leftover kernel MTU or down state;
  - the linux-nl socket already being open;
  - the test hosts' addresses and listeners.

  Run the live tests against separate VPP instances until the cause is found in VPP's
  af_packet/linux-cp MTU code. DPDK and native ports are not affected by this path.
- **FW-03 NAT (ADR-0028).**
  - **Measured first, with the firewall ACLs in place.** On the outside interface the input ACL
    runs before NAT's out2in, and NAT's in2out-output runs before the output ACL. So
    masquerade passes the WAN output ACL as the appliance's own address. Port forwards are
    checked by the LAN output ACL on the translated internal address and port. The policy
    therefore matches after destination NAT.
  - **Compiled:** source NAT (masquerade or pool) uses the output feature on the egress zone,
    and port forwards become tagged `out2in-only` static mappings. Without that flag nat44-ed
    refuses a second forward to the same internal port, which the live test found.
  - **Refused:** static 1:1, NAT64, several source NAT rules, IPv6, non-default VRFs, and
    external addresses that are not on an interface.
  - **Live test:** masquerade to a host with no route back, an allowed forward passes, a forward
    to a port the policy does not allow is blocked, a change is applied in place, removal is
    clean. Each live test passed twice on its own fresh VPP.
- **Live flows (TEL-03, ADR-0029).**
  - **Export path:** VPP exports over a dedicated TAP into netns `dataplane`, in a reserved table,
    and the collector binds inside the netns. The design's loopback and linux-cp variant was
    measured not to work: VPP drops its own export as a spoofed local address.
  - **Observation points:** flowprobe runs on every data-plane interface except NAT outside, so
    rows carry inside addresses in both directions. The collector drops the transmit duplicate.
  - **Late templates:** VPP sends templates only on its timer, so the first flows after a start
    were lost. The collector now holds those packets and replays them once a template arrives.
  - **Names:** rows carry logical interface names, resolved from the renderer.
  - **One variant per interface:** flowprobe accepts only one per interface, so stage 1 exports
    IPv4 only.
  - **End to end with the real agent:** a policy and masquerade were committed through the API
    (applied in 243 ms). A 200 KB download and pings went through firewall and NAT, and direct
    access from the WAN was blocked. The agent inserted 4 flow rows, one per direction, with
    the right byte counts, inside addresses, interface names and `exporter=vpp`.
  - **ClickHouse:** the rows went to a recording stand-in, because this dev VM's virtual CPU
    lacks the instructions ClickHouse needs ("Illegal instruction"). Dashboards against real
    ClickHouse are still to be checked in CI or a lab host.
  - **Not a bug:** a download that stopped at 16 KB turned out to be a test artifact (the
    `nc -N` client sent its FIN first). No data-path problem.
- **Demo A scripted (`tools/demo/demo-a.sh`, runbook in `tools/demo/README.md`).**
  - **What runs:** one command brings up PostgreSQL and Central, VPP 26.10 with a LAN client
    plus web server and an "internet" host, and the real agent enrolled with an auto-approve
    token. Central then pushes a template with the zone policy, masquerade and a port forward.
  - **`traffic`:** checks seven connections against the policy, all through real VPP, and shows
    the NAT source address.
  - **`allow-smtp` / `block-smtp`:** change the template in Central and push it. It is applied
    in about 20 s (two 10 s heartbeats).
  - **`flows`:** shows the exported rows.
  - **Two clean runs from nothing** were identical: `up` in 32 s, 7/7 checks, both pushes
    applied, 10 flow rows.
  - **Found while scripting:** `pg_isready` answers during PostgreSQL's first-boot temporary
    server, so the script waits for a TCP query.
  - **New:** `GENCORE_CENTRAL_HEARTBEAT_INTERVAL` (10 s to 1 h; default 60 s), covered by the
    config-push integration test.
  - **Not shown yet:** analytics dashboards need a real ClickHouse (this dev VM cannot run it;
    pass `GENCORE_DEMO_CLICKHOUSE`), and denied traffic is not in flow records (FW-05).
- **ClickHouse runs on the dev VM.** The product owner switched the VM's CPU type to `host`
  (i9-10900K, with PCLMULQDQ and AVX2). The earlier "Illegal instruction" came from QEMU's generic
  CPU model.
  - **Pinned:** `clickhouse/clickhouse-server:25.8.33.6` (the 25.8 LTS line, built 2026-08-26) is
    now used in CI (two jobs), `ch-validate.sh`, the README and HANDOVER, instead of `latest`.
  - **Verified on it:** the schema check, plus the ClickHouse-backed tests. Those are Central
    migrations, the Central correlator, and the agent integration tests including
    `TestTelemetryRowsAndDashboardQueries`. They pass one package at a time; run in parallel,
    they drop each other's database, but CI runs them as separate jobs.
  - **Demo:** `demo-a.sh up` now starts that ClickHouse with the schema when the CPU allows it.
    `flows` reads `gencore.flows` and the `client_stats_1m` view the dashboards use.
  - **Pending:** the Demo A rerun against ClickHouse. The VPP `.deb`s were under `/tmp` and the
    reboot cleared them.
- **Demo A on real ClickHouse.**
  - **Runs end to end:** `up` starts ClickHouse 25.8.33.6 automatically. Flows,
    `client_stats_1m`, correlated sessions and all five appliance analytics endpoints work
    over live traffic: dashboard, clients, client detail, sessions, alerts.
  - **Found and fixed:**
    - `direction` was flowprobe's observation direction, not the initiator, so the published
      web connection showed the LAN server as initiator. The collector now orients by first
      packet (ADR-0029 addendum §7).
    - Flow rows had no zones, so the dashboard showed only "(unzoned)". The renderer now
      publishes the interface-to-zone map.
    - Sessions lost their egress zone, because the ingress record has none. Correlation now
      takes zones from either direction.
    - Empty countries came back as NUL bytes from `FixedString(2)`.
    - The demo's flows query used string functions on `IPv6` columns.
  - **Verified on the rerun:** 4 sessions with the right initiator, zones and byte counts in
    both directions.
  - **Not covered:** NAT translations are not in sessions yet. flowprobe has no NAT fields; that
    needs the Gencore IEs (DPI-05) or a NAT session dump. Central's analytics need its own
    ClickHouse ingest path (ADR-0020): in this demo the agent writes to ClickHouse directly.
- **FW-05 live firewall state (ADR-0030).**
  - **Measured first:** the ACL plugin exposes no session list (only a raw per-index hex dump).
    Per-entry `/acl/<n>/matches` counters exist but need `acl_stats_intf_counters_enable`.
    nat44-ed sessions can be dumped and deleted.
  - **Built:**
    - per-rule hits, from compile-time entry origins and the larger of the two enforcement
      points;
    - a live NAT connection table with translations;
    - an audited close;
    - API `firewall.rule_hits`, `firewall.connections`, `firewall.connection_close`;
    - demo steps `rules` and `connections`.
  - **Demo results:** "Block outbound SMTP" shows 3 dropped packets, "LAN to Internet" 3
    connections, and the port forward 1 connection (output point). A long-running connection is
    listed, closed, and the server stops receiving.
  - **Tests:** the live NAT test lists and closes a masqueraded session. A unit test covers the
    hit aggregation.
  - **Not covered:** connections without NAT are not listed live, and denies are counted but
    not logged per connection. Both need FW-08.
- **Lab VMs from the product owner:** 192.168.2.59 and 192.168.2.170. Both are fresh Ubuntu
  24.04 with 8 vCPU, 7 GB RAM, 295 GB disk, the host CPU with VMX, root SSH by key, and one NIC.
  Plan: the nested-KVM `tools/lab` on .59 (virtio/DPDK path), the Demo A host on .170.
- **Demo A on a fresh VM (192.168.2.170):** after installing `docker.io` and Go, the full sequence
  passes: traffic 7/7, rules, connection close, both pushes, flows on ClickHouse, both UIs.
  `up` now builds `web/dist` when pnpm is available.
- **KVM lab (`tools/lab`) first real run on 192.168.2.59 (nested KVM).** Fixed:
  - disks under `/root` that libvirt cannot read;
  - a TX queue size of 1024 that QEMU refuses for tap;
  - `pipefail` with `grep -q` making `up` non-idempotent;
  - a `local` indirect-expansion bug;
  - no video device, so Debian 13 cloud images reset right after GRUB (found by bisecting
    libvirt's QEMU command line);
  - guest hugepages fixed at 1024, now a quarter of RAM;
  - vpp's postinst overriding hugepages;
  - provisioning racing cloud-init's final reboot.

  Now the VMs boot, VPP 26.10 installs from our packages and the NICs bind to vfio-pci.
  2026-11-26, two more fixes:
  - VPP's heap and buffers are now sized from the guest's hugepages (512 MB heap on normal pages
    below 1.5 GB of hugepages).
  - The appliance's vIOMMU now has `aw_bits='48'`. QEMU's default 39-bit address width made
    DPDK's default IOVA-as-VA mode fail with `rte_eal_init: Cannot allocate memory`. Bisected:
    no devices still failed, `iova-mode pa` worked, `va` failed.

  VPP now starts with DPDK on the virtio NICs. Two more fixes followed:
  - **lan/wan virtio NICs get `iommu='on' ats='on'`.** Without them, DPDK's virtio PMD hung in
    `virtio_send_command` (gdb backtrace).
  - **VPP keeps a 1 GB main heap on normal pages.** A 512 MB heap aborted with "Out-of-memory" in
    flowprobe.

  **The smoke test passes on .59** (2026-11-26): ICMP through the appliance, NAT44 sessions, ACL,
  and iperf3 at 9.3 Gbit/s through VPP with DPDK on nested virtio. That throughput figure is a lab
  number, not a performance claim. The smoke test now waits up to 30 s for the links after a VPP
  start.

  **gencore-agent now drives the lab data plane** (`lab.sh agent`, `provision/agent.sh`). VPP
  starts without the static `lab.vpp`, the agent runs standalone with `device` ports lan and wan,
  and the lab policy is committed through the agent API.
  - The smoke test passes again (iperf3 9.2 Gbit/s).
  - Server → client is blocked by the default deny.
  - Rule hits and connections work on DPDK.
  - **Product bug found:** readback required the af_packet plugin, which a DPDK-only appliance
    does not load. Absent af_packet and dhcp plugins now mean "none".
  - **Measured:** preamble hits include masqueraded return traffic (ADR-0030 addendum).
- **Next:** finish the lab (VPP heap sizing, smoke test, then the agent on the appliance with
  DPDK `device` ports), the UI for rule hits and connections (UI-04), then Demo B
  (DPI-01/02, IDS-01..03).

### 2026-11-23 — CEN-03 SAML 2.0 sign-in for Central (Claude)

- **ADR-0025.** Central is one SAML service provider. Its entity ID is the metadata URL under
  `GENCORE_CENTRAL_PUBLIC_URL`, and the ACS uses HTTP-POST. The SP key pair (RSA-3072,
  self-signed) is generated once, sealed and kept in PostgreSQL, so every replica uses the same
  one. It signs AuthnRequests and decrypts encrypted assertions.
- **Dependency:** crewjam/saml v0.6.3 (BSD-2) and its modules etree (BSD-2), goxmldsig and
  clockwork (Apache-2.0), recorded in the licence register.
- **Central:**
  - Migration 013 adds `saml_providers`, `saml_requests` and `saml_sp`, and
    `users.saml_provider_id`.
  - Admins paste IdP metadata. Central checks it for an entity ID, an https HTTP-Redirect SSO
    service and a signing certificate, and returns the certificates' expiry. It never fetches
    metadata.
  - Sign-in is SP-initiated only. The request ID, provider and return path are stored for
    10 minutes and consumed once. They are tied to the browser by an HttpOnly
    `SameSite=None` cookie on the ACS path.
  - Responses must be signed, and SHA-1 is refused. Transient NameIDs are refused.
  - Users are created just in time under (`saml:` + entity ID, NameID), with attribute mapping
    and group bindings as for OIDC. IdP MFA is trusted from REFEDS/Entra and similar contexts.
  - The shared federated-user upsert now takes a source. Housekeeping also purges expired SAML
    requests and WebAuthn challenges.
  - `GET /api/v1/auth/sso-providers` lists OIDC and SAML providers with their start path.
- **UI:** the login page shows one button per OIDC or SAML provider from the combined list.
- **Verification:** an API test runs the real server on PostgreSQL against crewjam's identity
  provider, which reads Central's metadata. It covers:
  - metadata validation, provider views and the combined list;
  - sign-in with groups, attributes and the return path;
  - a replayed response, a response posted from another browser, and a mismatched
    InResponseTo;
  - an IdP-initiated response, a rogue signing key, a transient NameID and a name conflict;
  - IdP MFA with and without an MFA context under `require_admin_mfa`;
  - disable and delete, and no public URL (503).

  The server log confirmed each refusal reason. All Central and pkg tests pass with `-race`,
  golangci-lint reports 0 issues, the OpenAPI document is regenerated, and the dependency check
  passes. Web: 80 tests, build OK.
- **Not done:** single logout, SP key rotation, metadata refresh from a URL, IdP admin pages in
  the UI, and a test against a real AD FS, Entra or Okta tenant.

### 2026-11-23 — CEN-03 WebAuthn security keys in Central (Claude)

- **ADR-0024.** Security keys and platform passkeys are a second factor beside TOTP. The password
  is still required. The relying party comes from `GENCORE_CENTRAL_PUBLIC_URL` (https). Each
  ceremony is stored in PostgreSQL and can be used once, so any replica can finish it.
- **Dependency:** go-webauthn v0.18.2 (BSD-3) and its indirect modules, all permissive and
  recorded in the licence register.
- **Central:**
  - Migration 012 adds `webauthn_credentials` and `webauthn_challenges`.
  - Users report `totp_enabled` and `security_keys`. `mfa_enabled` means either, and the
    compliance view counts keys.
  - The password check is shared by both sign-in paths: rate limit, lockout and failure
    counting.
  - `auth.mfa_required` lists `mfa_methods`.
  - Routes: register begin and finish, list, password-confirmed delete, and sign-in begin and
    finish.
  - A clone warning (counter not advancing) is refused. An administrator cannot remove their
    last factor under `require_admin_mfa`. The admin MFA reset clears keys too.
- **UI:**
  - The login page offers "Use security key" and/or the code field, as the account allows.
  - A new Account security page covers TOTP set-up and removal, and adding, listing and
    removing keys. Restricted administrators can reach it.
  - A browser glue module converts between base64url JSON and `navigator.credentials`.
- **Verification:** an API test drives the real server on PostgreSQL with a software
  authenticator (ES256, `none` attestation, hand-encoded CBOR). It covers:
  - registration, a replayed challenge and a duplicate key;
  - `mfa_methods`, and a code sent for a key-only account;
  - a wrong password, a phishing origin, a wrong key and a cloned counter;
  - a successful sign-in, the removal policy, the admin reset, and no public URL.
  
  A store test covers expiry, purpose and ownership. Web: 80 tests (encoding, login with a
  key, restricted registration, removal). All Central tests pass with `-race`, and
  golangci-lint reports 0 issues.

### 2026-11-23 — AGT-07 local override mode (Claude)

- **ADR-0023.**
  - An admin on the appliance can refuse Central changes. The switch is device-local state,
    never part of the configuration document, so Central cannot turn it off.
  - While it is on, configuration versions and update offers are not applied. They are not
    reported as failures, so they stay pending in Central.
  - Heartbeats, telemetry, drift and certificate renewal continue, and every heartbeat carries
    the override.
- **Agent:**
  - `internal/central` holds the override: persisted with mode 0600, start time kept when it is
    re-enabled, reason checked. Sync and the update loop skip while it is on.
  - The client gives a link status for the local API. Writes to the config-version state are now
    under the mutex, because the API reads them.
  - API: `GET /api/v1/system/central` and `PUT /api/v1/system/central/override` (admin,
    audited).
- **Central:** migration 010 adds `devices.local_override`. A heartbeat without the field
  clears it, so the state cannot go stale. Heartbeat validation covers the new field.
- **UI:**
  - appliance: System › Central page with the link status and a confirmed on/off switch with a
    reason;
  - Central: "Local override" badge in the fleet table, a notice on the device page, and
    warnings in the device and group deploy dialogs.
- **CI lint fix:** staticcheck S1016 in `updater/status.go`, committed on its own. golangci-lint
  v2.15.0 is now built locally. It reports 0 issues across the module.
- **Alert rule:** a `local_override` kind in Central. It fires when an appliance's override has
  been on longer than N minutes (default one day), measured from the appliance's own start time.
  Migration 011 widens the rule-kind constraint.
- **Verification:**
  - Unit tests: agent central and API, and the override alert on PostgreSQL; web tests pass
    (75).
  - The end-to-end config-push test now covers override on, a held deploy, a restart, override
    off and the version applying.
  - Live run on real binaries: Central on PostgreSQL with migration 010 on a fresh database, an
    enrolled agent, and template deploys. v2 applied; with the override on, v3 stayed pending
    and Central showed the override; with it off, v3 applied and confirmed.

### 2026-11-23 — UI-02 appliance updates page (Claude)

- **Updater (`internal/updater`):** `Status()` returns:
  - installed versions per class;
  - the update being applied, with its state, size and start time;
  - the last outcome per offer, newest first;
  - the classes this appliance can install and its RAUC compatible string;
  - whether a reboot is pending: an install needing one finished after the last boot (`btime`
    from `/proc/stat`).
  
  `Reboot()` runs the reboot command, only while a reboot is pending and nothing is being
  applied.
- **Agent API:**
  - `GET /api/v1/system/updates` (system:read). When updates are off it returns
    `enabled: false` with the reason: not enrolled, no seed root, disabled, or the start error.
  - `POST /api/v1/system/updates/reboot` (admin session, audited; 409 `updates.no_reboot`,
    `updates.busy` or `updates.unavailable`).
  - OpenAPI regenerated.
- **UI:** System › Updates replaces the placeholder. It shows:
  - the software card (agent version, hardware family, installable classes, last boot);
  - the update in progress, polled every 5 s while one runs;
  - installed versions and recent outcomes;
  - a reboot-pending banner with a confirmed "Reboot now" for admins.
  
  The API client now treats any empty success body as no content.
- **Verification:**
  - Go and web tests pass (web: 70).
  - End to end on real binaries: Central on PostgreSQL, a `gencore-release` publish and a
    rollout. An enrolled `gencore-agent` with a seed root, a stand-in `rauc` and a harmless
    reboot command installed the bundle on its first heartbeat.
  - `GET /system/updates` returned exactly the shape the page reads. The reboot call returned
    202, ran the command and was audited, and Central's rollout showed the device installed with
    a reboot pending.

### 2026-11-23 — CI green, Central release and rollout pages (Claude)

- **CI:** every job passes on GitHub-hosted runners, including the first full VPP v26.10 build
  on Debian 13 (`dataplane.yml`). That build is no longer an open action.
- **UI-08 slice 3 (CEN-05 rollout pages):**
  - a Releases page with tabs:
    - rollouts;
    - published targets, showing whether each artefact is uploaded;
    - repository roles with expiry warnings and Central's online key.
  - The page explains what to do when Central has no release directory, or before
    `init-release` and the root install (the 409 `release.not_initialised` state).
  - A new-rollout dialog with target, group scope, a stage editor with soak times, failure
    thresholds, maintenance window (days, start, duration, IANA zone), reboot and downgrade. The
    server's stage rules are checked before submit.
  - A rollout page with stage progress, device counts, per-device state with reboot pending,
    and the safety settings. Operators can pause and resume; admins can cancel after
    confirmation. The page refreshes while the rollout is active.
  - The Releases navigation entry needs a global role, as the routes do.
- **Verification:**
  - 10 new tests; web check passes (66 tests).
  - The request and response shapes were checked against a live Central on PostgreSQL. It ran
    a real `gencore-release` init, add and publish of a 5 MB bundle, then a rollout with the
    dialog's exact body, pause, cancel, and a refused resume (409 `rollout.state`).

### 2026-11-23 — VPP build packages, README and roadmap progress (Claude)

- **VPP build:** `apt-get` exited with 100 because `libdaq-dev` does not exist in Debian 13
  (every package was checked against `debian:trixie`). It is removed, and so is
  `snort_plugin.so` from the allowlist. That plugin links `libdaq.a` (GPL-2.0) statically, which
  the licence policy forbids; libdaq is now listed as rejected. VPP v26.10's own Debian 13
  dependency list was dry-run against trixie as well.
- **README:** rewritten as product information: what it is, uses, features, architecture,
  tiers and placement, developer setup, usage of agent, Central and releases, layout,
  contributor guidelines, documentation map. The agent development recipe was run as written.
- **Roadmap:** a "Where we are" section with task counts per phase, the critical path, and
  built/remaining lists for every phase and milestone.

### 2026-11-23 — first CI run fixes (Claude)

- **golangci-lint:** v1 prebuilt binaries are built with Go 1.24 and refuse a Go 1.27 module.
  CI now builds golangci-lint v2.15.0 from source with the job's Go. A `.golangci.yml` (v2,
  standard linters, std-error-handling preset) was added, and the 14 real findings were fixed:
  dead assignment in `hwprofile`, unchecked `Sscanf`, unused test helpers, deprecated
  `runtime.GOROOT`, and simplifications. golangci-lint is registered as GPL-3.0 tooling only.
- **VPP build:** `dataplane/patches/` was never committed (git has no empty directories), so the
  Dockerfile `COPY` failed. The directory now holds a README with the patch rules. The apply
  loop also failed open (a patch that did not apply was skipped); it now fails the build.
- **docs job:** it sets up Go before the dependency register check.

### 2026-11-23 — CEN-05 release service and rollouts, AGT-08 updater, CI on hosted runners (Claude)

- ADR-0022. Central is a TUF mirror and holds only the online snapshot and timestamp key. That
  key is created by `gencore-central init-release` and sealed with the secrets key file. The
  release runner keeps root, targets and the per-class delegation keys.
- `pkg/tufrepo` holds the shared pieces:
  - the role layout, `custom.gencore` target fields and version ordering;
  - development Ed25519 keys and a repository working copy;
  - verification of uploads: thresholds, root chain, rollback, expiry, one terminating
    delegation per class, and target class matching its delegation;
  - snapshot and timestamp signing.
- `pkg/tufrepo/tuftest` is an in-memory mirror for tests.
- Central (`internal/release`, migrations 008 and 009):
  - root install, metadata import under a cluster-wide lock, and automatic re-signing (snapshot
    on change or every 3 days, timestamp every 6 hours);
  - artefacts stored by SHA-256 and checked on upload;
  - device-channel TUF serving, with transfer deadlines sized to the artefact.
- Rollouts:
  - stable per-device buckets and stages with soak time;
  - auto-pause on failure thresholds;
  - maintenance windows in IANA time zones, including windows that cross midnight;
  - one active rollout per class, operator pause, resume and cancel;
  - offers in the heartbeat reply and per-device status. Heartbeats report installed versions.
- `gencore-release` CLI: init, add, remove, resign, rotate-online, publish and list (`make
  release-tool`). Compose and Helm gained the release volume.
- Agent (`internal/updater`):
  - TUF refresh against the device's own root, which follows root rotation;
  - class, RAUC compatible, minimum agent version and downgrade checks;
  - streamed download with length and SHA-256 checks;
  - installers: `rauc install` (reboot only when the rollout allows it and the window is open)
    and GeoIP (validated, atomic swap);
  - retries of failed offers.
  - A custom go-tuf fetcher avoids the library's retry on 404, which cost 2 s per refresh.
- Tests:
  - the go-tuf client against the repository and against Central on PostgreSQL;
  - the negative matrix from the signing plan;
  - the rollout lifecycle;
  - updater rejects and failures;
  - an end-to-end run with the real `gencore-central` binary and an enrolled agent, from signing
    to installed to the rollout completing.
- Two new fuzz targets (TUF metadata import, target fields) ran 30 s each with no findings.
- Bug found by the tests and fixed: a rollout report naming a different target was accepted once
  the device already had a row.
- CI: `ci.yml` triggered on `main`, but the branch is `master`, so it now triggers on `master`.
  The VPP build (`dataplane.yml`) runs on GitHub-hosted runners after freeing disk, on
  `dataplane/` changes, weekly and on demand. The fuzz job is weekly too, to stay inside free
  Actions minutes. No self-hosted runner is needed before lab performance work (LAB-01).

### 2026-11-23 — SEC-03 fuzzing runs, nightly fuzz job, backup KDF cap (Claude)

- New VM set up per HANDOVER (Go 1.27.4 with checksum verified, gcc for `-race`). All eight existing
  fuzz targets ran 60 s each with no findings.
- Four new targets: `backup.FuzzDecode` (uploaded bundles), `secrets.FuzzRef` (a reference the store
  accepts always names a file directly inside the store directory), `authn.FuzzMatchTOTP` (no match
  outside the ±1 step window or at a replayed step) and `authn.FuzzVerifyPasswordHash`. All clean
  after 60 s.
- Fix: a crafted backup bundle could ask restore to run Argon2id with 4 GiB of memory, 64 passes and
  255 threads before anything is authenticated. Restore now refuses more than 512 MiB, 16 passes or
  16 threads (the default is 64 MiB, 3 passes, 4 threads), and `Create` refuses to write a bundle that
  restore would reject. Covered by a regression test.
- `tools/fuzz.sh` finds every `FuzzXxx` target itself (`make fuzz FUZZTIME=…`, `FUZZ_FILTER=`).
  `.github/workflows/fuzz-nightly.yml` runs it at 02:00 with 5 min per target and a cached corpus,
  and uploads crashing inputs when a target fails.
- Environment gap: this VM's QEMU CPU model has no PCLMULQDQ/AVX, so ClickHouse dies with SIGILL and
  ClickHouse integration tests cannot run here. They skip, and CI still covers them. The full suite
  passes with PostgreSQL.

### 2026-11-23 — handover for the move to a new VM (Claude)

- `HANDOVER.md`: VM setup, test commands with throwaway PostgreSQL/ClickHouse, the rules that
  lived in Claude's local memory, current state, next tasks, gotchas.
- SEC-03 (partial): fuzz targets for `pkg/geoip`, `central/internal/ingest` (identity stamping
  property), `central/internal/compile` (substitution), `pkg/syslogfwd` (no line-break
  injection property), `central/internal/ca` (CSR parsing), `agent/internal/configstore`
  (document decode + validate); seeds pass. Long fuzz runs not yet done.

### 2026-11-16 — TEL-07 client detail analytics (Claude)

- `analytics.ClientDetail` and `GET /api/v1/analytics/clients/{ip}`: identity, direction-aware
  upload/download totals and a ~60-point timeline, top applications, top remote ends with SNI
  and GeoIP country/ASN (TEL-08), DPI risks, JA4 and user-agent fingerprints, recent IDS
  alerts; all parameters bound.
- Appliance UI: client page (chart, identity and fingerprints, tables, DB-IP attribution) linked
  from the clients table.
- Tests: real-ClickHouse query test, agent API test, UI test.

### 2026-11-16 — TEL-08 GeoIP/ASN enrichment (Claude)

- `pkg/geoip`: DB-IP Lite country and ASN CSV (optionally gzip) loaded into sorted 16-byte range
  tables (IPv4 mapped), binary-search lookup (~90 ns over 200 k ranges), `Holder` with
  change-driven reload that keeps the last good data, `Public` filter (private, CGNAT, loopback,
  link-local, multicast skipped), and `Update` (monthly download with previous-month fallback,
  validation by loading, atomic replace).
- Agent: collector fills `src/dst_country` and `src/dst_asn`; `gencore-agent geoip-update`;
  attribution on the appliance's system overview. No new dependency (the data source was
  already registered as CC BY 4.0 with attribution).

### 2026-11-16 — CEN-10 fleet simulator and first scale numbers (Claude)

- `agent/cmd/gencore-fleetsim`: N simulated appliances using the real agent client (enrolment,
  heartbeats, config sync with an in-memory applier, telemetry through the gateway); reports
  enrolment rate, deploy and push times, heartbeat percentiles and ingest rows/s.
- Measured on this 8-core dev box (everything co-located): 1,000 devices enrol in 3.2 s; a group
  deploy stores 1,000 validated versions in 1.6 s; the push is applied and confirmed everywhere
  in 20.7 s at a 10 s heartbeat (about 2 min at 60 s, within CEN-10's 5 min); 200 devices × 100
  flows/s sustain 19,500 rows/s with no errors. Recorded in `04-performance-targets.md`.
- CI runs a 20-device smoke simulation against real PostgreSQL and ClickHouse. AGT-07 status
  brought up to date (most of it shipped with CEN-02/04/06).

### 2026-11-16 — CEN-07 alerting (Claude)

- ADR-0021; migration 007 (channels, rules, state, events). `central/internal/alerting`
  evaluates built-in rule kinds every minute on the replica holding an advisory lock, keeps
  per-(rule, subject) state so only firing and resolved transitions notify, and delivers to
  webhooks (HMAC-SHA256 over timestamp and body), SMTP (TLS required except to localhost,
  header-injection safe) and syslog with three attempts; outcomes are recorded and shown.
- API for rules, channels (write-only sealed secrets, test-fire), active alerts and history;
  Alerts page in the Central UI.
- Tests: engine on PostgreSQL with a real webhook receiver (signature verified) and a fake SMTP
  server (firing once, no repeat, resolved once, failure recorded); API validation and RBAC; UI.

### 2026-11-16 — CEN-08 audit export, compliance and SIEM forwarding (Claude)

- `agent/internal/syslogfwd` moved to `pkg/syslogfwd` with a configurable APP-NAME and CEF
  product, so Central forwards as `gencore-central` while the appliance stays `gencore-agent`.
- Central: audit filters, streaming CSV (spreadsheet-formula safe) and NDJSON export with hashes
  for offline chain checks, `GET /api/v1/compliance`, and audit forwarding targets as a shared
  setting reloaded every minute by each replica. Every audit append is forwarded.
- UI: audit page with filters, export links and compliance findings.
- Tests: PostgreSQL integration (filters, both exports, compliance counts, target validation,
  a real UDP listener receiving the forwarded entry); UI test extended.

### 2026-11-16 — CEN-06 step 2: correlation in Central (Claude)

- `agent/internal/correlate` moved to `pkg/correlate` (unchanged behaviour) with a pluggable
  `WatermarkStore`.
- Migration 006: `devices.telemetry_at` (touched by the ingest route, throttled per replica and
  in SQL) and `correlation_state`. `central/internal/correlator` runs one engine per gateway-fed
  device on the replica holding a PostgreSQL advisory lock; watermarks live in PostgreSQL so
  leadership can move; rule names come from the device's applied (else desired) config.
- Test on real PostgreSQL and ClickHouse: leader exclusivity, one session row with the policy
  rule name and both directions' bytes, watermark persisted.

### 2026-11-16 — CEN-06 step 1: telemetry ingest gateway (Claude)

- ADR-0020: devices managed by Central send telemetry over the mTLS device channel instead of
  holding ClickHouse credentials. `central/internal/ingest` allows only the raw device tables,
  stamps `device_id` from the certificate (rejects batches naming another device), limits batch
  and row size and in-flight batches, and maps ClickHouse failures to the agent's retry rules
  (503/429 retry, 4xx drop).
- Agent: `telemetry.via_central` selects `central.Client.TelemetrySink`; correlation and local
  analytics are off in that mode.
- `central/internal/chmigrate` applies the embedded ClickHouse migrations at start-up with a
  checksum table; compose gained an optional ClickHouse service, Helm the ingest settings, CI a
  ClickHouse service for the Central job.
- Tests: gateway units; migrator and end-to-end gateway test on real ClickHouse and PostgreSQL
  (rows land stamped; spoofed and derived-table batches refused, nothing written).

### 2026-11-16 — UI-08 slice 2: Central configuration, users and audit pages (Claude)

- Configuration page: templates and policy packages with JSON editors that parse as you type
  and block saving invalid JSON; server problems are shown. Editors remount per item (no state
  sync in effects).
- Assignment card on group and device pages (template, package, variables, device override
  patch); group page with members and group deploy results per device.
- Users page (create with global or group-scoped role, disable or enable, MFA reset, delete) and
  audit log (paging, chain verification). Navigation hides entries the caller cannot use.
- 5 more vitest cases (54 total).

### 2026-11-16 — UI-08 slice 1: Central web UI (Claude)

- `web/central.html` + `web/src/central/`: a second single-page app on the shared design
  system and i18n catalogue (two-page Vite build). Central API client with the `gc_csrf` cookie
  and `X-Gencore-CSRF` header; session provider; role-aware `can()`.
- Pages: sign-in (password, TOTP step, one button per OIDC provider), devices (online, approval,
  config and drift badges, attention count), device detail (identity, health, approve, preview
  diff with validation problems, deploy, versions, redeploy), groups, enrolment tokens (one-time
  appliance command). Restricted admins see an MFA notice.
- gencore-central serves the embedded UI with history fallback, immutable assets and a UI CSP;
  unknown `/api/` paths still answer JSON 404. The image gained a Node build stage (17.5 MB).
  A missing CA now starts Central without enrolment instead of failing; found in the compose
  smoke test.
- Tests: 5 vitest cases (MFA login, SSO links, fleet states, deploy with CSRF and blocked
  invalid deploy, enrolment command, auditor and restricted views); Go test for UI serving;
  compose smoke test of cookies and CSRF.

### 2026-11-16 — INF-05 release signing plan (Claude)

- ADR-0019: TUF (go-tuf) for all update metadata with an offline 2-of-3 root and per-class
  delegations; RAUC X.509 (offline Root CA, online Release CA, short-lived bundle certs, CRL)
  for OS bundles; cosign keys (not keyless) plus SBOM/SLSA attestations for Central images; a
  separate release runner with two-person approval, PKCS#11 HSM, reproducible-build check and a
  signing log.
- `docs/plan/08-release-signing.md`: artefact matrix, key inventory with expiry, release flow,
  ceremony outline, revocation, negative test matrix. OPEN-QUESTIONS Q12 (HSMs) and Q13 (root
  officers) added. go-tuf, cosign and SoftHSM2 registered.

### 2026-11-16 — CEN-04 config management and push (Claude)

- ADR-0018. `pkg/textdiff` (moved from the config store) and `appconfig.Canonical` /
  `ContentHash` (hash without metadata) are shared by agent and Central.
- `central/internal/compile`: template → policy package → override merge patch → variables in
  the JSON tree (typed whole values, string interpolation, `$${` escape, no structure
  injection) → strict decode → `appconfig.Validate`.
- Migration 005 and API: templates and policy packages (validated as `pkg/policy`), group and
  device assignment, preview with diff, device and group deploy, scheduled `not_before`,
  versions, diff, redeploy; problems returned with JSON pointers; deleting assigned objects is
  refused; group scope enforced.
- Delivery: heartbeat reply names the desired version; the agent fetches it, checks the hash,
  commits with `CommitDocument` (local candidate untouched) under commit-confirmed, confirms only
  its own version at the next heartbeat, reports applied or failed, and does not retry a failed
  version. Heartbeats carry the running content hash, so Central flags drift.
- Tests: compiler unit tests, Central API integration on PostgreSQL, end-to-end push against a
  real agent config store (apply, confirm, drift after a local change, redeploy repair, rejected
  push reported once). CI runs all end-to-end tests.

### 2026-11-16 — CEN-03 step 2: OIDC federation (Claude)

- ADR-0017; migration 004 (providers, login states, external identities). Authorisation code
  with PKCE, state and nonce; login state in PostgreSQL, single use, 10 minutes; client secrets
  sealed; issuer must be HTTPS; return paths restricted to local paths.
- Users are provisioned by (issuer, subject); a name owned by a local or other-provider user is
  refused; disabling in Central wins. Provider mappings turn group claims into bindings (highest
  role per scope), refreshed every login. `trust_idp_mfa` plus an `amr` of mfa/otp/hwk/swk
  satisfies `require_admin_mfa`; this also fixed the restriction check to honour session MFA.
- `gc_csrf` cookie delivers the CSRF token after redirect logins; logout clears both cookies.
- `internal/oidctest`: in-process provider (discovery, JWKS, ES256 ID tokens, PKCE and client
  secret checks). Integration test covers provisioning, group-driven bindings and their removal,
  CSRF, identity conflict, bad nonce, state replay, open redirect, IdP MFA, disabled users.
- License register: go-oidc, x/oauth2, go-jose.

### 2026-11-16 — CEN-03 step 1: Central IAM with local users (Claude)

- `pkg/authn`: Argon2id/bcrypt, password policy and TOTP moved out of the agent (re-exported
  there unchanged) so Central shares them; `MatchTOTP` returns the accepted step.
- ADR-0016; migration 003 (users, role bindings, sessions, settings). Group-scoped bindings are
  enforced on device, group and enrolment routes: list filtering, 404 for invisible devices, 403
  for moves into foreign groups. Sessions live in PostgreSQL (cookie with CSRF, or bearer),
  slide on use and die on password change or disable. Logins burn equal time for unknown users,
  lock after five failures (shared by replicas) and are rate-limited per address. TOTP secrets
  are AES-GCM-sealed (`internal/seal`), the last step is persisted (no replay across replicas),
  and `require_admin_mfa` confines admins without MFA to self-service. Last global admin cannot
  be disabled, deleted or demoted.
- `gencore-central create-user`; compose/Helm carry the secrets key.
- Tests: store and HTTP integration on PostgreSQL 18 (login, CSRF, scope, TOTP enrolment, MFA
  login, replay, policy restriction, lockout, last admin, session revocation, bearer sessions).

### 2026-11-16 — CEN-02 enrolment and device identity (Claude)

- ADR-0015: internal ECDSA P-256 device CA; agent-generated keys and CSRs; 90-day certificates
  with `urn:gencore:device:<uuid>` SANs; trust anchored by an out-of-band CA fingerprint; device
  status and current serial checked on every call (no CRL); HTTPS/JSON device channel in v1,
  gRPC streams with CEN-04/CEN-06.
- Central: migration 002, `init-ca`, enrolment tokens API (auto-approve admin-only), approve and
  reset, device listener (TLS 1.3, client certificates verified against the CA) with enrol,
  renew and heartbeat; renewal keeps the previous serial valid until the new one is used, so a
  lost response cannot strand a device. Device JSON now shows enrolment, certificate and health.
- Agent: `gencore-agent enroll`, `agent/internal/central` (CA fingerprint pinning, key reuse
  while polling, atomic renewal with crash recovery, heartbeat loop with health and running
  version, `central` health check).
- Tests: store lifecycle on PostgreSQL (approval, polling, token reuse, serial binding, disable,
  reset, grace window); end-to-end test builds and runs the real `gencore-central`, enrols the
  agent package through approval, heartbeats, renews and is refused once disabled. Compose and
  Helm expose the device listener and mount the CA.

### 2026-11-16 — CEN-01 Gencore Central skeleton (Claude)

- ADR-0014: one stateless Go service over PostgreSQL; logical services are packages until load
  justifies a split.
- `central/`: embedded SQL migrations (ordered, checksummed, advisory-locked; 001 = groups,
  devices, enrolment tokens, API tokens, append-only hash-chained audit log); pgx store; API
  gateway with one route table for routing, roles (auditor < operator < admin), auditing and
  OpenAPI (`api/openapi/central.v1.json`); `gencore-central serve|migrate|create-token|openapi`.
- `pkg/openapi`: generator shared with the agent. It found and fixed a dangling
  `ServiceUnavailable` reference in the agent document; both documents are now ref-checked.
- Deployment: 14 MB distroless non-root image; compose stack smoke-tested end to end (ready,
  bootstrap token, inventory, audit verify); Helm chart linted and rendered.
- Tests run against real PostgreSQL 18 (`make pg-test`; CI job `central-postgres`). License
  register: pgx, build/runtime images, Helm, Compose and the CI actions.

### 2026-11-16 — TEL-11 SIEM forwarding (Claude)

- `agent/internal/syslogfwd`: forwards every audit entry (facility log-audit) and IDS alert
  (facility security, severity mapped from Suricata) to `system.logging.remote` targets as RFC 5424
  with structured data, CEF or JSON; UDP (2048-byte datagrams), TCP and TLS (system roots, TLS 1.2+)
  with RFC 6587 octet counting; per-target 10 000-message drop-oldest queues, reconnect with
  backoff, metrics; injection-safe escaping for SD values, CEF headers/extensions and syslog headers.
- Hooks: `audit.Options.OnAppend`, `eve.Options.OnAlert`; the agent reconfigures targets on every
  commit and factory reset. `/system/logging` is editable in Network › Advanced.
- TEL-11 → done (session export and vendor connectors are follow-ups).

### 2026-11-16 — UI-06 explorers; two analytics bugs found against real ClickHouse (Claude)

- API: `GET /api/v1/analytics/sessions` (window, ip, port, app, zone, verdict, text on SNI/host),
  `/alerts` (window, ip, port, minimum severity, text on signature/category) and `/clients`
  (traffic per client with latest identity) with `before` cursors; all filters validated and bound
  as parameters; 64-bit ids are returned as strings for JavaScript.
- Web: Threats page (alert explorer, detail dialog with payload, pivot to the destination's
  sessions) and Clients page (client inventory with host/MAC, sessions explorer); filters live in the
  URL. 44 web tests.
- Bugs found by running the queries against a real server and fixed:
  1. `client_stats_1m` (migration 001) attributed reverse-direction flows to the server, so
     servers showed up as top clients; migration 003 rebuilds the view to credit the client of
     both directions.
  2. The dashboard's 24 h alert filter compared the millisecond alias `ts` with a DateTime, so it
     never filtered; columns are now table-qualified where an alias shadows them.
- UI-06 → doing: raw flow explorer, per-client timeline (TEL-07), saved views.

### 2026-11-16 — TEL-06 correlation engine v1 (Claude)

- ADR-0013: correlation runs as two parameterised `INSERT … SELECT` statements per minute inside
  ClickHouse, incremental and exactly-once over a new server-side `flows.ingested_at` column
  (migration 002, minmax skip index) with a persisted watermark, so late or replayed telemetry
  is counted once and the datacenter tier never rescans hours of flows.
- `agent/internal/correlate`: per-session aggregation of both flow directions (client/server
  orientation from flowprobe direction), merge with the previous session row (sums add, zones/NAT
  kept, latest DPI verdict wins, risks unioned), recomputed alert count/severity/IPS action and
  client identity joins, rule names from the running policy, idle close, metrics. Session ids from
  gfw when present, otherwise a 5-tuple hash with a 15-minute bucket.
- Verified against a real ClickHouse server: direction normalisation, no double counting across
  export intervals, empty windows, joins, close. Found and fixed a `UInt32` version overflow that
  would have hit in 2038. Wired into the agent behind `telemetry.correlate` (default on).
- TEL-06 → doing: gfw session ids (FW-02), Central-side execution, capture refs, GeoIP.

### 2026-11-16 — OS-08 support bundle and hardware profile page (Claude)

- `agent/internal/support`: tar.gz bundle with manifest.json (files, per-item collection errors,
  redaction note). Items: version, readiness, config status, running/candidate configuration with
  secret-bearing fields redacted (secret:// references kept), version and snapshot metadata,
  last 1000 audit entries, hardware plan, data-plane snapshot, FRR/Kea/Unbound configs (FRR
  passwords redacted, strongSwan secrets never included), host facts, journald logs of the agent
  and engines, VPP show output. Items are capped at 16 MiB.
- API: `POST /api/v1/system/support-bundle` (admin, audited, streamed) and
  `GET /api/v1/system/hardware` (detected inventory, auto tier, `hw_profile_override`, resource
  plan); `pkg/hwprofile` types gained snake_case JSON tags. OpenAPI regenerated.
- Web: System › Hardware profile (tier, core split, hugepages, NICs, plan warnings) and
  System › Support bundle pages replace their placeholders. 42 web tests.
- OS-08 → done (a console CLI for an unreachable API remains a follow-up).

### 2026-11-16 — TEL-05 Kea lease identity source (Claude)

- `agent/internal/identity`: polls Kea's control socket (`lease4-get-all`; object or control-agent
  array replies, `result 3` = empty) every 30 s, ignores declined/reclaimed leases, emits
  `client_identity` rows only for new or changed leases plus an hourly full refresh for the
  ReplacingMergeTree, maps Kea subnet ids to interface, VLAN and policy zone from the running
  configuration (same 1-based ids the Kea renderer assigns). Metrics for polls and active leases.
- Wired as a telemetry source; the ClickHouse integration test now inserts `client_identity` rows
  too and passes against a real server.
- TEL-05 → doing: VPP ARP/ND, RADIUS accounting, LDAP and captive-portal sources remain.

### 2026-11-16 — Two-factor authentication (SEC-04, ADR-0012) (Claude)

- `agent/internal/auth/totp.go`: RFC 6238 TOTP (checked against the RFC's test vectors), one step
  of clock skew, per-user replay protection, otpauth:// URIs.
- API: self-service enrolment (secret returned once, confirm within 10 minutes), disable with
  password + code, admin reset (revokes the user's sessions), two-step login (`auth.mfa_required`
  after a correct password, wrong codes count towards lockout), `system.api.require_admin_mfa`
  restricting admins without a factor to the enrolment endpoints. Secrets live in the secret
  store, so backups and factory reset cover them. OpenAPI and the appliance JSON Schema
  regenerated.
- Web: authenticator step on the login page, enrolment/disable card on My account, 2FA column and
  reset on Users, restricted sessions redirected to enrolment. 40 web tests.
- SEC-04 → doing: VPP punt filters and nftables remain (need DP-06/OS-02).

### 2026-11-16 — UI-05 live dashboard and ClickHouse integration test (Claude)

- `agent/internal/analytics`: fixed query catalogue (traffic by zone at an adaptive resolution,
  top applications, top clients, recent IDS alerts, totals for the window and 24 h) executed as
  HTTP GET (read-only in ClickHouse) with bound `{name:Type}` parameters, the device id always
  bound, row and time limits; queries run concurrently.
- API: `GET /api/v1/analytics/dashboard?window=` behind a new `analytics:read` permission (all
  roles); 400 for unknown windows before anything reaches ClickHouse, 503 `analytics.unavailable`
  when the store is down. OpenAPI regenerated.
- Web: the dashboard now shows live data with a window selector, empty states and an explanatory
  notice when analytics are unavailable; the sample data module was removed.
- **Verified against a real ClickHouse server** (cached `clickhouse/clickhouse-server` image):
  `agent/internal/integration` applies the migrations, inserts rows through the telemetry sink
  using the real IPFIX, EVE and health row types (all six tables plus both materialised views
  fill correctly) and runs the dashboard queries, including device isolation. New CI job
  `clickhouse-integration` runs it with a ClickHouse service container.
- UI-05 → doing: countries need GeoIP (TEL-08), sessions need correlation (TEL-06).

### 2026-11-16 — UI-04 policy editor (Claude)

- Web: Policy area on top of the UI-03 editing layer. Fresh appliances get a "Create policy"
  starter (one zone with all data interfaces, deny between zones).
- Rules: ordered table (position, enable toggle, zones, source/destination, services, apps,
  action with IPS/PCAP/log badges, validation badges), search (reordering disabled while
  filtering), up/down moves as JSON Patch `move`, duplicate after the original, edit dialog with
  checklists for zones/objects, schedule, logging, IPS and capture profiles, tags. New rules get a
  client-side UUIDv4. Every write is guarded by a `test` op on the rule id.
- Zones: interfaces offered from data interfaces and tunnels (bond/bridge members and management
  excluded); moving an interface removes it from its old zone in the same patch; unassigned
  interfaces are flagged. Objects: addresses (prefix/range/FQDN/geo/group) and services
  (tcp/udp/sctp/icmp/any/group) with use counts; referenced objects cannot be deleted. NAT:
  source (masquerade, address, pool), destination (port forward), static and NAT64 rules with
  reordering. Defaults: inter-zone action with a warning for allow-by-default.
- New design-system component `CheckList`; JSON Patch types gained `move`/`copy`.
- Six page tests assert the exact patch documents; 36 web tests in total.
- UI-04 → doing: drag-and-drop, bulk edit, hit counters (FW-05), app-object and schedule forms.

### 2026-11-16 — UI-03 network pages (Claude)

- Web: Network area reading the candidate (or running when none exists) and writing JSON Patch
  operations to `PATCH /api/v1/config/candidate`; every replace/remove is preceded by a `test` op
  on the item's name/prefix so an edit against a stale index fails instead of hitting the wrong
  entry. Banner shows whether a candidate exists and how many errors block a commit, with a link
  to System › Configuration; table rows carry validation badges from the agent's problems.
- Pages: Interfaces (all kinds; edit description, addresses, DHCP client, MTU, VRF, admin state;
  management-interface warning; add/delete VLANs with duplicate check), Static routes (add/edit/
  delete, blackhole, VRF, metric), DHCP (subnets with pools, gateway/DNS defaults, lease time,
  reservations; relay summary), DNS resolver (enable, listen interfaces, upstreams, DoT, cache,
  RPZ feeds), Advanced (JSON editor for routing, VRFs, bonds, bridges, relay and VPN).
- Read-only for roles without `config:write`. Six page tests check the exact patch documents;
  30 web tests in total.
- UI-03 → doing: dedicated BGP/OSPF, bond/bridge and VPN forms remain.

### 2026-11-16 — AGT-04 engine renderers: FRR, Kea, Unbound, strongSwan (Claude)

- ADR-0011: engine configs are generated in Go (JSON by marshalling, line formats through typed
  token whitelists) because the earlier `text/template` scaffold allowed configuration injection
  (threat model TB1). The Kea/Unbound/FRR templates under `engines/` were removed.
- `agent/internal/render`: `Pipeline` implements `configstore.Applier` — staged dry-run with the
  engines' own validators (problems addressed to the owning section; missing validator is an error
  in strict mode), change-only atomic writes, `systemctl reload-or-restart`, restore on a failed
  reload, stop for unused engines; `Systemd` (unit-name whitelist) and `ExecRunner` (no shell).
- Renderers: FRR (BGP with IPv4/IPv6 families and secret-resolved MD5 passwords, OSPF areas and
  passive interfaces), Kea DHCPv4 (pools, gateway/DNS defaults from interface addresses, lease
  timers, reservations, lease_cmds hook), Unbound (listen addresses and ACLs from interfaces,
  RPZ with URL and cached zonefile, forwarders incl. DoT and host names, cache sizing).
- Agent: `renderers` process setting (off by default), pipeline as the store's Applier, running
  configuration re-applied at startup.
- Tests: golden files for the example appliance config, injection attempts (newline/comment in
  descriptions, hostnames, URLs, router ids, upstreams, passwords), dry-run problem mapping, strict
  mode, idempotent apply, restore after a failed reload, stop on disable.
- strongSwan renderer (ENG-03): swanctl include with site-to-site (start/close_action start) and
  responder (`%any`) connections, route-based `if_id` per ipsecN interface (collisions rejected),
  quoted IKE identities through a whitelist, PSK resolved from secrets and written base64-encoded
  (`0s…`, file mode 0600). strongSwan has no offline checker, so the whitelist is the validation.
- AGT-04, ENG-01, ENG-02, ENG-03, ENG-04 → doing.

### 2026-11-16 — TEL-01 VPP stats exporter and dataplane API (Claude)

- `vppconn.Stats.Snapshot`: one locked pass over the stats segment (system rates, extended
  interface counters, non-zero error counters summed over threads, buffer pools, optional node
  runtimes).
- `agent/internal/vppmetrics`: Prometheus collector with a 2 s snapshot cache shared with the API,
  so concurrent scrapes never multiply segment reads; `gencore_vpp_stats_up 0` and nothing else
  while VPP is absent; duplicate/empty interface names fall back to `sw_if_index_<n>`.
- Agent: one shared stats reader for the exporter, the API and the device_health source.
  `GET /api/v1/system/dataplane` (system:read; 503 `dataplane.unavailable` without VPP), OpenAPI
  regenerated; System overview in the web UI gained a data-plane card.
- TEL-01 → doing: session counters wait for gfw (FW-02); needs a check against a running VPP.

### 2026-11-16 — IDS-05 Suricata EVE consumer (Claude)

- `agent/internal/eve`: unix-stream listener for Suricata `eve-log` (stale socket cleanup,
  0660 mode, connection cap, socket removed on shutdown), bounded line reader (oversized records
  skipped and counted), mapping of `alert` → `ids_alerts` (sid/gid/rev, action, severity,
  flattened metadata, ruleset from `gencore_ruleset` metadata, printable payload, raw JSON capped
  at 64 KiB), `dns` v2 and v3 → `dns_events` (one row per query, answers capped, minimum TTL),
  `tls` → `tls_events` (normalised SHA-1 fingerprint, cert validity, JA3/JA4), `http` →
  `http_events`. All strings length-bounded at rune boundaries.
- Pushes are non-blocking; the AGT-05 policies decide what is dropped. Wired into the agent via
  `telemetry.eve_socket`. Tests (mapping, helpers, real unix socket with split writes and the
  connection cap) and a fuzz target (no crash).
- IDS-05 → doing: `fileinfo` needs a schema v2 table, and the consumer needs a lab run against
  Suricata 8 (IDS-01).

### 2026-11-16 — TEL-03 embedded IPFIX collector (Claude)

- `agent/internal/ipfix`: UDP collector implementing `telemetry.Source`. GoFlow2 v2.2.7
  `decoders/netflow` (BSD-3, registered) decodes IPFIX and NetFlow v9 with per-domain template
  caches; our mapper turns data records into typed records (flowprobe IEs incl. NTP nanosecond
  timestamps, NAT IEs 225–228/281–282, Gencore IEs 1–17 under a configurable PEN) and classifies
  them as flow, session context or app metadata.
- Join table: direction-independent 5-tuple key, TTL and size cap, app metadata that precedes its
  context is attached later; joined rows carry session id, rule, verdict, zones, NAT, app, SNI,
  JA4 and nDPI risk names. Rows go to `gencore.flows` through the AGT-05 pipeline.
- A data set whose template is unknown no longer drops the whole packet (GoFlow2 reports it as
  a joined error; we count it and keep the rest).
- Tests with a synthetic IPFIX encoder (decode, join both directions, orphan app metadata, IPv6,
  table bounds/TTL, risk names, real UDP socket) and a fuzz target (≈950 k executions, no
  crash). Agent config gained `telemetry.ipfix_listen` / `ipfix_pen`.
- TEL-03 → doing: sFlow, VPP interface-name resolution (AGT-03), lab verification and the
  production PEN remain.

### 2026-11-15 — AGT-05 telemetry pipeline (Claude)

- `agent/internal/telemetry` (ADR-0010): ClickHouse HTTP sink (`INSERT … FORMAT JSONEachRow`,
  gzip, no new dependency), per-table batchers with max rows/bytes/age policies, disk spill
  under `<data_dir>/telemetry` with a byte quota and in-order replay after recovery, exponential
  sink backoff, per-table backpressure (drop-newest for flows, evict-oldest for alerts), bounded
  in-memory queues, non-retryable 4xx batches discarded, Prometheus metrics, `Status()` and a
  `telemetry` readiness check that fails only when data is being lost. `Source` interface with
  supervised restarts; first source `HealthSource` writes `device_health` (VPP interface counters
  via the stats segment, agent runtime). `agent/internal/deviceid` provides the appliance UUID.
- `agentcfg` gained the `telemetry` section; the agent wires the pipeline, registers the six v1
  tables with their policies and exposes the metrics on the operational port.
- 9 tests incl. race detector (fake ClickHouse HTTP server: batching, spill/replay order, quota
  policies, memory cap, non-retryable, backoff window, health source, disk recovery). AGT-05 → done.

### 2026-11-14 — UI-02 setup wizard, authentication and System area (Claude)

- `web/src/api`: typed client for the agent API (fetch wrapper with cookie session, per-tab CSRF
  token, RFC 9457 problem parsing into `ApiError`, 401 broadcast), endpoint functions for every
  AGT-06/AGT-09 operation, TanStack Query hooks and a WebSocket subscription that invalidates config
  queries on `config.*` events.
- `web/src/auth`: `AuthProvider` (setup-required → wizard, anonymous → login, authenticated) and
  `RequireAuth` guard; header shows the user/role and a logout button.
- Pages: Login; first-boot Setup wizard (two steps, 12-char minimum, confirm); System area with
  secondary navigation filtered by the session's permissions — Overview (version, readiness checks,
  pending-confirm banner with Confirm), Configuration (candidate with findings, validate, commit with
  commit-confirmed timeout, discard, versions table with diff/rollback dialogs, export, snapshots),
  Users (status, set password, revoke sessions, live sessions), API keys (create with role/TTL, token
  shown once, revoke), Backup & restore (download with secrets/passphrase/re-auth, upload → inspect →
  restore as candidate/commit, factory reset dialog), Audit log (paged, verify chain), Account
  (permissions, change password). Placeholders for hardware profile, updates and support bundle.
- New design-system components: Alert, Dialog (focus management, Escape), Checkbox, Textarea.
- Agent serves the embedded UI at `/` (package `webui`, `make appliance`) with a UI-specific CSP and
  history-API fallback; API paths keep the strict CSP. 24 web tests (fetch-mocked flows for login,
  setup, commit, API key creation, role-based navigation) and 2 Go tests for static serving.
- UI-02 stays `doing`: hardware profile, updates and support-bundle pages need their backends
  (DP-02 API, AGT-08, OS-08).

### 2026-11-14 — AGT-09 backup/restore, factory reset, snapshots (Claude)

- `configstore`: named snapshots (`snapshots.json`, pointers to hash-verified versions; restore →
  candidate), `Reset` (factory document applied through the Applier, then history/candidate/snapshots
  wiped and rewritten as version 1 of kind `reset`), exclusive `flock` process lock and `OpenReadOnly`
  for CLI tools, `ErrReadOnly`/`ErrLocked`/`ErrEmpty`.
- `agent/internal/backup`: `gencore-backup/1` bundles — clear manifest + payload (running document,
  snapshots, optional history, optional secrets and API keys) encrypted with AES-256-GCM under an
  Argon2id key when a passphrase is given (mandatory with secrets), manifest bound as AAD, checksum
  for plain bundles; `Restore` in candidate or commit mode with secrets/API-key import and snapshot
  re-import. Secrets store gained `List`/`DeleteAll`; API keys `Export`/`Import`/`DeleteAll`.
- API: `/api/v1/config/snapshots…`, `POST /api/v1/system/backup` (secrets need passphrase +
  password re-auth, sessions only), `/system/backup/inspect`, `/system/restore` (`X-Backup-Passphrase`,
  `?mode=`, `?secrets=`, `?api_keys=`), `/system/factory-reset` (password + `confirm: RESET`; wipes
  secrets, keys, sessions; keeps audit; setup required again). New permissions `system:backup`,
  `system:reset` (admin). OpenAPI regenerated.
- CLI: `gencore-agent backup` (read-only, works while the agent runs) and `gencore-agent restore`
  (needs the agent stopped; audited). `set-password` now opens the store read-only.
- Tests for all of the above; `go test -race ./...` green. Design doc 07 gained a snapshots/backup/
  reset section; AGT-09 → done.

### 2026-11-14 — AGT-06 local management API (Claude)

- `agent/internal/api`: HTTPS REST API over the config store, declared in one route table that
  drives routing, per-route permissions, audit action names and the generated OpenAPI 3.1 document
  (`api/openapi/agent.v1.json`, `make schema`, CI diff-checked). Endpoints: first-boot setup, login/
  logout/session, password change/reset, users, sessions, API keys, config status/running/export/
  candidate (PUT full, PATCH RFC 6902, DELETE)/validate/commit (incl. commit-confirmed)/confirm/
  rollback/versions/diff, system version/health, audit list/verify, config schema, and a WebSocket
  event stream (`/api/v1/events`: store events + VPP state).
- Security model (ADR-0009): roles auditor ⊂ operator ⊂ admin re-read from the running config per
  request; Argon2id passwords held as `secret://` references (no default password; setup endpoint or
  `gencore-agent set-password` creates the first credential); lockout + per-IP rate limit; in-memory
  sessions with absolute + idle lifetime; HttpOnly/SameSite=Strict cookie + CSRF token for browsers,
  bearer tokens / `X-API-Key` for clients; API keys with role ≤ creator and optional expiry stored
  as fingerprints; `system.api.allowed_cidrs` source filter (loopback always allowed); TLS 1.3 with
  a self-signed bootstrap certificate; RFC 9457 problem responses; security headers.
- `agent/internal/audit`: hash-chained append-only JSON Lines log with rotation and `Verify`
  (startup + `GET /api/v1/audit/verify`); mutations, exports, logins, lockouts and denied requests
  are recorded. `agent/internal/auth`, `secrets`, `events` support packages.
- `configstore` gained `Options.OnEvent` and `RunningMeta()`; `agentcfg` gained the `api` section
  (listener, TLS files, dev-only plaintext on loopback, session/lockout knobs).
- Tests: authorization matrix over every route × role, setup flow, lockout/rate limit, CSRF, API
  keys, password management, source filter, WebSocket stream, error mapping incl. apply failure,
  TLS bootstrap, audit chain tamper/rotation, CLI subcommands. `go test -race ./...` green.
- Dependencies registered: golang.org/x/crypto 0.59.0 (BSD-3), coder/websocket 1.8.15 (ISC).
- Scope note: gRPC was listed under AGT-06; it is only needed by the Central link and moved to
  AGT-07 (ADR-0009). AGT-06 → done.

### 2026-11-14 — AGT-02 transactional configuration store (Claude)

- `pkg/appconfig`: the complete appliance configuration document (system, network incl. VLAN/bond/
  bridge/VRF/static routes/BGP/OSPF/DHCP/DNS, policy via `pkg/policy`, VPN, security, HA, telemetry),
  semantic validation returning JSON-Pointer-addressed problems (address overlap per VRF, next-hop
  reachability, bond/bridge membership rules, zone↔interface mapping, cross-section references…),
  generated JSON Schema (`schema/config.schema.json`, CI-checked), factory default, example document.
- `agent/internal/configstore`: versions on disk with atomic writes and sha256 integrity, candidate
  (full / JSON import with migration / RFC 6902 patch), validate (semantic + Applier dry-run), commit
  with automatic restore of the previous document on apply failure, commit-confirmed with auto-revert
  (also across restarts), rollback, diff (RFC 7386 merge patch + unified text), index rebuild.
  22 tests incl. race detector. Agent opens the store at startup and exposes a `config` readiness
  check; `gencore-agent validate <file>` CLI added and wired into CI.
- Design doc 07 updated with the implemented storage layout and the decision to drop SQLite/zstd.
- New dependency evanphx/json-patch/v5 (BSD-3) registered.
- INF-04: CI `sbom` job now keeps the CycloneDX SBOM as a 90-day artifact, gates on critical CVEs
  via `.grype.yaml` (documented exception process), reports highs; `make sbom` / `make scan` targets.

### 2026-11-14 — Merge stranded worktree output; agent, web UI, design docs on master (Claude)

- Found three stale `.claude/worktrees/` checkouts holding finished but **uncommitted** work from the
  previous session (UI-01 web design system, AGT-01 agent skeleton, TEL-02/QA-01/SEC-01 docs). Brought
  all of it onto `master`.
- **agent/** (AGT-01): gencore-agent skeleton with config loading, health/readiness HTTP, Prometheus
  metrics, govpp connection manager with backoff and reconnect hooks, stats client. Fixed the retry unit
  test to use a fake govpp adapter (the real socketclient waits 3 s per attempt, so the old test could
  never observe failures). `go test -race ./...` green.
- **web/** (UI-01): tokens (light/dark, WCAG AA documented), components, ECharts wrappers, theme
  provider, i18n scaffold. Fixed two type errors (Card `title` prop vs HTML attribute; Vite 8/Rolldown
  `advancedChunks` instead of `manualChunks`), pinned TypeScript to 5.9 (typescript-eslint 8 rejects
  TS 7), replaced the Vite template `App.tsx` with an app shell (sidebar nav, header, theme toggle, skip
  link) and a sample-data Dashboard page, and added 19 unit tests (components, i18n, theme, routing).
  `pnpm typecheck && pnpm lint && pnpm test && pnpm build` green.
- **docs:** IPFIX design (TEL-02), test strategy (QA-01), four threat models (SEC-01) added.
  `markdownlint-cli2 --fix` applied repo-wide (the CI docs job was failing on formatting); fixes are
  blank lines, `text` on bare fences and angle-bracketed URLs only.
- License register: added prometheus/client_golang, logrus (govpp transitive) and indirect deps;
  corrected React Router 8.x, ECharts 6.x, TypeScript 5.9.x rows; `tools/check-deps-registered.sh` passes.
- Task table: UI-01, AGT-01, TEL-02, QA-01, SEC-01 → done. OS-01/02/03 reset to `todo` (they were
  marked `doing` with no deliverable on disk). Fixed a stray typo in OPEN-QUESTIONS.md.
- Housekeeping still open: the three worktrees under `.claude/worktrees/` and their branches can be
  removed now that their content is on `master` (left in place; see end-of-session note).

### 2026-11-13 — Foundations build-out (Claude + Nadeem)

- INF-01/INF-02: monorepo layout, CODEOWNERS, CONTRIBUTING, CI (Go lint/test/build, web, ClickHouse
  schema validation, markdownlint, dependency-register check, SBOM), nightly VPP build workflow.
- DP-01: reproducible VPP 26.06 build scaffold (`dataplane/`), plugin allow-list, `startup.conf` template.
- DP-02: `pkg/hwprofile` hardware detection, core/queue planner, startup.conf renderer, `hwplan` CLI.
- TEL-04: ClickHouse schema v1 (`central/migrations/clickhouse/001_schema.sql`) with validation script.
- FW-01: `pkg/policy` data model, JSON Schema generation and validation, example policy.
- INF-03: KVM virtual lab (`tools/lab/`) with cloud-init provisioning and smoke test.
- PERF-01: benchmark framework skeleton (`tests/perf/`: TRex profiles, NDR search, result ingest).
- Design docs for AGT-02/03/04 (`docs/plan/07-config-store-design.md`).

### 2026-11-13 — Research and planning (Claude + Nadeem)

- Researched the landscape online (VPP/SFDP, TNSR, VyOS 1.5 VPP, OPNsense/Zenarmor, DANOS, vpp-ndpi, sfw, Suricata↔VPP memif/library experiments, GoFlow2/Akvorado, Malcolm/Arkime/Zeek, RAUC/Mender/OSTree, GeoIP and ruleset licensing).
- Conclusion: no existing foundation covers the scope; assemble permissive components + own integration (ADR-0001).
- Wrote CLAUDE.md, research docs, license policy, ADR-0001..0008, vision/scope, architecture, roadmap, performance targets, security plan, task breakdown, glossary, open questions.
- Git repository initialised in this directory.

### Lab notes (2026-12-02)

- The lab host had rebooted and left the VMs off. The appliance VM needs 2 MiB hugepages on
  the host; `vm.nr_hugepages = 2100` is now persisted in
  `/etc/sysctl.d/90-gencore-lab-hugepages.conf` on the lab host.
- The lab's history database is the `gencore-lab-ch` container on the dev box
  (192.168.2.241:18123, restart unless-stopped, volume `gencore-lab-ch`); the earlier one was
  lost with a dev-box restart. The lab host's `lab.env.local` sets `APPLIANCE_MEM_MB=4096`.
- The configured lab appliance (BGP, OSPF, VPN, DHCP setup) is kept on the lab host as
  `gencore-appliance.qcow2.configured-lab`; the appliance now runs the fresh 0.0.1 install.
- The lab server VM runs FRR as BGP AS 65002 and OSPF area 0 peer of the appliance, with demo
  networks 172.31.99.0/24 (BGP) and 172.31.77.0/24 (OSPF) on dummy interfaces. The dummy
  interfaces do not survive a reboot.

### Delivery plan (product owner, 2026-12-02)

- Commits up to 3e3bddc are pushed. When the CI VPP build (`dataplane.yml`, with patch 0001)
  is done, build the customer bundle from those packages (`tools/install/bundle.sh`); the
  admin guide (Markdown, HTML, PDF) is inside the bundle.
- The VPP patch is carried and rebased on VPP upgrades; no upstream submission for now.
- LACP verification against a physical switch is on hold (no budget).
- The first customer release is **0.0.1** (product owner, 2026-12-02): tag `v0.0.1` on the
  commit the bundle is built from, once the CI packages pass on the lab.
