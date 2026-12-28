# Lab checks 2026-12-27: fresh install of a7e8322 and privilege separation

Master `a7e8322` was tested on the KVM lab: first a fresh install, then the privilege
separation check (OS-06 step B, B1 to B3, ADR-0158).

Raw logs are on the lab host:

- `/root/lab-smoke/results/fresh-a7e8322.log` (the install);
- `smoke-a7e8322-rerun*.log` in the same folder (the smoke test reruns);
- `/root/privsep-run-a7e8322/run.log` (the privsep check).

## Bundle

`tools/install/bundle.sh` built `gencore-ngfw-v0.0.2-327-ga7e8322` (79 MB) from:

- VPP 26.10 from dataplane CI run 52037211141, which includes patch 0015 (flowprobe);
- the Gencore plugins built locally from the tree with `dataplane/scripts/build-plugins.sh`
  against that run's packages. These include the FW-08 change that keys gdpi flows by the
  gfw v2 session id: the first real compile of that change;
- `gencore-suricata` 8.0.8.

The lab host had rebooted at 15:17, and the lab VMs do not start on their own; they were
started first.

## Fresh install

`tools/lab/fresh-install.sh` with `/root/install.conf`, which sets inline IPS (`IPS_MODE=ips`).

- The install, the reboot and the repair run succeeded. The smoke test passed everything except
  check 8, inline IPS: the request for the drop rule (`/uploads/cmd.php`, signature 9000004)
  returned HTTP 404 instead of being blocked.
- **Cause: the test, not the product.** Signature 9000004 is in `tools/demo/demo.rules`, which
  only the lab provisioning (`lab.sh`) installs. A bundle install has an empty `local.rules`.
  Earlier fresh installs skipped check 8 ("gsteer not loaded or no inline interface"), so this
  was the first fresh install where it ran.
- **Fix in `tools/lab/smoke-test.sh`.** When the signature is not loaded, check 8 adds the demo
  drop rule as a custom rule (`security.custom_rules`, IDS-06) through the API, as a customer
  would, then commits the original configuration back.
  - A first rerun still failed. Suricata reloads the whole ruleset (53,292 rules) in about 30 s
    on the lab VM, and the test sent its request 10 s after the commit.
  - The check now waits for Suricata's next `rule reload complete` (up to 3 minutes).
- Rerun: **SMOKE TEST PASSED**. Inline IPS passed: normal HTTP 200 and the drop-rule request
  blocked; gsteer sent 1,895,016 copies and released 1,891,933 originals.

## Privilege separation (OS-06 B1 to B3)

`tools/lab/privsep-check.sh` with the bundle's agent: renderers.privsep on, `gencore-privd`
started, and the agent still root (B4 is not built). **Exit 0.**

- **Smoke test:** passed, iperf3 0.62 Gbit/s.
- **Feature checks:** all passed. Each check and its result:

  | Check | Result |
  | --- | --- |
  | bandwidth limit | the `fc-5m` counters move |
  | shaping | passed |
  | denied-connection logging | port 9 blocked |
  | hairpin NAT | works |
  | capture | session 144115188075855929 captured, pcap of 47,014 bytes |
  | alert blocking | ET "curl User-Agent to Dotted Quad" blocked 10.1.0.10, its traffic dropped, unblocked from the API, recorded as blocked |
  | inline IPS (Prevent profile) | passed |

  The captured session id is odd: this appliance runs engine v1, so gdpi uses its own ids
  (ADR-0130 addendum 2026-12-27).
- **Privileged paths:** these went through privd:
  - a ping and a traceroute from the data plane;
  - the routing, boot security, OS, VPN and PPPoE status.
- **Refusals and errors:** privd refused nothing, and the agent logged no privd error. privd ran
  35 commands.
- The original agent and configuration were put back.

This closes the lab run left open on 2026-12-27 morning. That run had stopped because node A's
VPP predated patch 0015. Next for OS-06: B4 (`User=gencore`, groups for the control sockets,
the TPM and the journal, polkit, data ownership), measured on the lab.

## OS-06 B4: the agent without root (ADR-0165)

The tree after `e52b1a0` with B4 was bundled as `v0.0.2-331-ge52b1a0-dirty`, with plugins
built from the same tree. It ran on node A from `/root/b4-run2/tools/lab`.

**First upgrade test: four failures**, which found three gaps.

- **The rollback did not become ready.** The upgrade snapshot did not list the new unit
  drop-in. The rolled-back release's agent therefore still ran as `gencore-agent`, without
  privsep, and after the rollback the data was root's again.
  Fix: the snapshot now includes `etc/systemd/system/gencore-agent.service.d` and
  `usr/lib/tmpfiles.d/gencore.conf`.
- **Restarts outside a commit failed.** After VPP recreated a mirror TAP, the agent restarts
  Suricata, Zeek or the PPPoE server with `systemctl try-restart`. It still ran that directly,
  and polkit answered "Interactive authentication required".
  Fix: the restart goes through privd's `systemctl try-restart {unit}` command.
- **Inline IPS check: the drop-rule request was not dropped.** The custom rule was refused:
  `suricata -T`, run as the agent's user, could not read `/etc/suricata/classification.config`
  (the package installs it as root 0600).
  Fix: static-setup makes the classification and reference lists 0644. They are public data.

**Second run: everything passed.**

- **The upgrade test (`upgrade-test.sh`):**
  - a fresh install of a7e8322, the root agent, passes its smoke test;
  - an upgrade with the health gate failed on purpose rolls back, and the old release is ready
    with the same configuration;
  - the upgrade to B4, and a second upgrade from the kept settings, are both ready with the
    configuration and the admin password unchanged;
  - the smoke test passes.
- **`privsep-check.sh --installed`** exited 0:
  - the agent runs as `gencore-agent` (uid 995);
  - CapEff, CapPrm and CapBnd are only CAP_NET_BIND_SERVICE;
  - capd runs as `gencore-agent`;
  - the smoke test passes;
  - the feature checks pass: bandwidth limit, shaping, denied-connection log, hairpin NAT,
    capture, alert blocking, and inline IPS (drop, the blocked alert, gsteer verdicts);
  - ping, traceroute and the status APIs work through privd;
  - privd refused nothing and ran 35 commands;
  - the agent logged no privd error, and there were no "permission denied" lines in the
    agent's or capd's log.
- **Not exercised on the lab:** the Kea control sockets (the lab has no DHCP server
  configured), the OpenVPN management socket and AgentX. Their connection goes through the
  same `control.connect` path as Suricata's command socket, which the IPS checks used. It is
  covered by `TestControlConnect`.

## SEC-08: Suricata in a systemd sandbox (ADR-0069 addendum)

- **Bundle:** `gencore-ngfw-v0.0.2-332-g5b0e9da-dirty`, B4 plus the Suricata package
  `8.0.8-2` with the sandboxed unit.
- **Capability trace** (`tools/lab/cap-trace.sh` with `CAPTRACE_UNIT=gencore-suricata.service`,
  before the change): Suricata itself used CAP_NET_ADMIN, CAP_NET_RAW, CAP_DAC_OVERRIDE and
  CAP_DAC_READ_SEARCH. Every other request came from the `ip`, `sh`, `install` and `sysctl`
  run by ExecStartPre, which now run outside the sandbox (`+`).
- **Upgrade test** a7e8322 → this bundle, rollback included: passed.
- **`privsep-check.sh --installed`** exited 0, the inline IPS checks included (drop, the
  blocked alert, gsteer verdicts).
- **On node A afterwards:**
  - `gencore-suricata` is active from the packaged unit, with no override;
  - `systemd-analyze security` gives an exposure of 2.7, against 9.4 before.
  - The data_dir drop-in is absent, as expected with the default data_dir.

## ENG-01: OSPF with BFD

`tools/lab/ospf-bfd-check.sh` ran against the lab server's FRR 10.3 on the WAN link:

- **The appliance:** OSPF area 0 on `wan` with BFD; `lan` passive.
- **The server:** `ip ospf bfd` on its `wan`, set at run time, and a dummy 172.31.77.0/24 to
  advertise.

The first run found two defects in unreleased code:

- **The commit was refused**: `nft: netlink: Error: cache initialization failed: Operation not
  permitted`.
  - Cause: the agent without root (B4) cannot open nft's netlink socket even to check a
    ruleset.
  - Effect: every commit that changes the data-plane or management filter is refused.
  - Reproduced as the agent's user with B4's sandbox (systemd-run). Under `unshare -rn` the
    same check passes a valid ruleset and still reports a syntax error.
  - Fix: the agent repeats a refused check in a namespace of its own (ADR-0165 addendum).
- **BFD stayed down** (local address "unknown") while the adjacency was Full.
  - Cause: the data-plane filter let BFD in only from BGP neighbors. BFD for OSPF (2026-12-26)
    had no exposure, so the server's packets were dropped.
  - Fix: UDP 3784 and 3785 on the interfaces of areas with BFD (ADR-0068 addendum).

With both fixes (agent `v0.0.2-338-g438505d-dirty` on node A), two runs both passed:

| Check | Run 1 | Run 2 |
| --- | --- | --- |
| Adjacency with 10.2.0.10 | Full/DR | Full/DR |
| BFD session (300 ms x 3) | up | up |
| 172.31.77.0/24 via 10.2.0.10 in VPP's FIB | yes | yes |
| Routing status BFD field | `up` | `up` |
| Neighbor gone after the server drops the appliance | 1.39 s | 1.46 s |
| Route withdrawn from VPP | yes | yes |
| Adjacency and BFD back after the drop is removed | yes | yes |

How the time was measured:

- The appliance polled its neighbor table every 0.1 s, and each poll is itself a vtysh call of
  some 0.2 s.
- The block time was moved to the appliance's clock with an offset measured over SSH. The
  offset is bounded by an RTT of about 0.35 s.
- So the figure is BFD's 0.9 s plus about half a second of measurement. Without BFD it would be
  the 40 s dead interval.

## DP-18: multi-WAN acceptance with two WANs

`tools/lab/multiwan-check.sh` (ADR-0073 §6 step 5) builds the second WAN as VLAN 100 on the
wan link:

- the appliance's `wan2`, 10.3.0.1/24, against the server's `wan.100`, 10.3.0.10/24;
- the server's 198.51.100.10 on `lo` stands for the Internet, reachable over either link;
- links: isp1 on `wan` (weight 1) and isp2 on `wan2` (weight 3), each monitored by pinging its
  gateway with the defaults (500 ms rounds, down after 4 lost, up after 10 good).

The echo server is `ha-probe.py`, now bound to the Internet address (a UDP socket on 0.0.0.0
answers from the outgoing interface's address, which neither the client nor NAT take as the
reply). The client side is the new `multiwan-probe.py`.

Results of the four complete runs (agent `v0.0.2-338-g438505d-dirty`):

| Check (acceptance) | Run 2 | Run 3 | Run 5 | Run 6 |
| --- | --- | --- | --- | --- |
| isp2's share of 1000 connections (75% +- 5) | 76.3% | 76.0% | 73.3% | 76.1% |
| UDP flow's move to the other link (within 3 s) | 2.51 s | 2.51 s | 2.31 s | 2.21 s |
| New connections during the failure on the other link | 100/100 | 100/100 | 100/100 | 100/100 |
| New connections after recovery use both links | yes | yes | yes | yes |
| TCP on the surviving link: no break, same address | 2 of 2 | 4 of 4 | 3 of 3 | 5 of 5 |
| UDP flow stays on its new link through the recovery | yes | yes | yes | yes |

Notes:

- The failover time is about 2 s of detection (4 lost rounds of 500 ms), plus up to a round,
  plus the NAT session reset.
- TCP connections on the failed link stall, as designed (ADR-0073 §1): the server would see a
  new address.
- In every run the UDP flow happened to be on isp2, so the server failed isp2 (the VLAN link).
  isp1's failure was not exercised.
- Runs 1 and 4 stopped at the failover step, on faults of the check itself:
  - run 1: the probe wrote its status only once every flow had a reply, and the UDP flow had
    none (the echo binding above);
  - run 4: the wait found the previous run's status file, and the probe's removal of it raced
    the read. The file is now removed before the probe starts.
- Run 4 also had one failed connection of 1000 in the weight step, which is unexplained. Its
  cause was not recorded; the probe now records the stage, time and source port of a failure.
  Runs 5 and 6 had no failure in 2600 connections.
- At the start of the flows, one of 17 simultaneous TCP connections in run 3 got its first
  reply after 1 s, a SYN retransmission. The echo's listen backlog (Python's default, 5) is
  the likely cause; it is now 64, and runs 5 and 6 had no such delay.

## DP-16: queues per client

`tools/lab/queues-check.sh` commits two queues and no rule change:

- `qc-every`: every client of zone lan, 8 Mbit/s each way, per client;
- `qc-vip`: an exception for 10.1.0.11 (a second address on the client VM), 16 Mbit/s.

It measures with iperf3, 4 streams for 10 s, through 20 ms of delay on the server's side.

| Measurement | Run 1 | Run 2 |
| --- | --- | --- |
| 10.1.0.10 download (8 Mbit/s) | 7.65 (96%) | 7.76 (97%) |
| 10.1.0.10 upload (8) | 7.74 (97%) | 7.74 (97%) |
| 10.1.0.11 download (16, the exception) | 15.41 (96%) | 15.31 (96%) |
| 10.1.0.11 upload (16) | 15.38 (96%) | 15.49 (97%) |
| Both at once: 10.1.0.10 download (8) | 7.55 (94%) | 7.65 (96%) |
| Both at once: 10.1.0.11 download (16) | 15.41 (96%) | 15.41 (96%) |

Both runs passed. The rules were unchanged.

- No measurement exceeded its limit (the acceptance: within 5%).
- The exception took the more specific queue.
- Each client kept its own budget while the other loaded the link.

## DP-08: one TCP connection through a rule limit, against the round trip

`tools/lab/policer-rtt-probe.sh` limits the LAN-to-Internet rule to 5 Mbit/s. It runs one
iperf3 stream for 10 s each way:

- with NAT on (the lab's masquerade) and off;
- at 0, 1, 5 and 20 ms of delay added on the server's side. The lab's own round trip is about
  0.5 ms.

Rate reached, with TCP's retransmitted segments in brackets:

| NAT | Delay | Download | Upload |
| --- | --- | --- | --- |
| on | 0 ms | 2.41 (463), 48% | 2.52 (501), 50% |
| on | 1 ms | 3.57 (433), 71% | 2.62 (407), 52% |
| on | 5 ms | 4.82 (279), 96% | 4.82 (311), 96% |
| on | 20 ms | 4.82 (137), 96% | 4.81 (121), 96% |
| off | 0 ms | 2.41 (504), 48% | 2.52 (500), 50% |
| off | 1 ms | 2.73 (466), 55% | 2.73 (463), 55% |
| off | 5 ms | 4.82 (263), 96% | 4.82 (302), 96% |
| off | 20 ms | 4.82 (132), 96% | 4.81 (113), 96% |

The limit was never exceeded.

Earlier candidates for the shortfall (DP-08, 2026-12-07) that this probe rules out:

- **NAT's handoff**: the results with NAT off are the same.
- **The client's segmentation offload**: with TSO and GSO off on the client, 0 ms and 1 ms gave
  the same 48% to 52%.

The client's TCP counters during an upload show what differs instead. At 0 ms TCP recovers
from losses with retransmission timeouts, at 20 ms with fast retransmit only:

| Upload | Retransmitted segments | Fast retransmits | Timeouts | Tail-loss probes |
| --- | --- | --- | --- | --- |
| 0 ms | 669 | 217 | 56 | 47 |
| 20 ms | 297 | 297 | 0 | 0 |

Our reading:

- At sub-millisecond round trips, TCP's window holds few packets.
- When the policer drops a burst, too few acknowledgements follow for fast retransmit, so the
  sender waits for its retransmission timer (at least 200 ms on Linux), which is long against
  the round trip.

This is the general weakness of policing for TCP. The guide's limitation (section 12) stands,
with the shaper (7.3) as the exact alternative. Not measured: the split over VPP's workers,
which would need a VPP restart with another worker count.

## CAP-01: alert-triggered capture over IPv6

`tools/lab/capture-v6-check.sh` sets up IPv6 (fd00:1::/64 on lan, fd00:2::/64 on wan), a capture
profile `cv6-on-alert` (`on_alert_only`), a Detect profile and a rule lan -> wan tcp 8083 with
both. It requests a clean file, then an attack response (`uid=0(root)`).

**Defect found (in 0.0.2):** gdpi kept the IPv6 alerting connection (`show gdpi capture`: 10
records from the window, 1 alert). capd listed it with source and destination `0.0.0.0` and
protocol 0, because its packet index read IPv4 headers only. A search by the client's IPv6
address found nothing.

**Fix:**

- The index (`.idx`) is now `GCIDX02`, with 72-byte entries and 16-byte addresses. Segments in
  the old `GCIDX01` format are still read.
- capd reads IPv6 headers, stepping over the extension headers to the ports; later fragments
  get no ports.
- The address filter compares parsed addresses, so any spelling of an IPv6 address finds its
  sessions.
- Tests:
  - `TestFlowOfIPv6`, `TestCapdIPv6Session` and `TestReadIndexV1`;
  - IPv6 seeds for `FuzzFlowOf`, fuzzed for 30 s (2.1 million inputs, no failure).

With the fix (agent `v0.0.2-343-gcb39c14-dirty`), the check passed:

- the clean request was not kept;
- one session was kept, trigger `alert`, profile `cv6-on-alert`, listed as
  `[fd00:1::10]:39138` -> `[fd00:2::10]:8083` and found by the client's address;
- its pcap (1,232 bytes) starts with the client's SYN, so the pre-alert window covered it, and
  holds the payload;
- the alert from fd00:2::10 is in the alerts API.

The first run failed before the capture step, because the requests ran before IPv6 neighbor
discovery had finished after the commit. The check now waits until a ping passes.

## FW-03: NAT64 with real hosts

`tools/lab/nat64-check.sh` runs on node A, whose nat64 plugin is byte-identical to CI run
52037211141's, the build with patch 0014. The appliance gets:

- fd00:1::1/64 on lan and fd00:2::1/64 on wan;
- a NAT64 rule lan -> wan from the pool 10.2.0.64;
- a deny rule for tcp 5001 out of the lan.

The IPv6 client fd00:1::10 reaches the IPv4 server at 64:ff9b::10.2.0.10. Both runs passed:

- **TCP:** 20 of 20 connections, seen by the server from 10.2.0.64.
- **UDP:** 15 of 15 replies, from 10.2.0.64.
- **Deny:** tcp 5001 through NAT64 is refused by the policy. The control showed that the echo
  on 5001 answers on the server itself.
- **VPP:** its NAT64 session table has the sessions from 10.2.0.64.
- **The wan keeps its other traffic:**
  - IPv4 masquerade, seen from 10.2.0.1;
  - plain IPv6 TCP to fd00:2::10;
  - the server pings the appliance's 10.2.0.1, and the client its fd00:1::1.

DNS64 (Unbound synthesizing AAAA records) was not part of this check.

## DPI-04: rate limits per application

`tools/lab/app-limit-check.sh` puts two allow rules with applications and a limit before the
LAN-to-Internet rule:

- `al bulk`: the custom application GencoreBulk (tcp 5202), 8 Mbit/s;
- `al yt`: nDPI's YouTube, recognised from the HTTP Host, 4 Mbit/s.

Measured with 20 ms of delay on the server's side (Mbit/s; iperf3 with 4 streams for 10 s, or a
12 MB curl download):

| Traffic | Limit | Run 1 | Run 2 |
| --- | --- | --- | --- |
| GencoreBulk download | 8 | 7.86 (98%) | 7.66 (96%) |
| GencoreBulk upload | 8 | 7.74 (97%) | 7.64 (96%) |
| Same zones, tcp 5201 (no application) | none | 659 | 596 |
| `Host: www.youtube.com` download | 4 | 3.87 (97%) | 3.87 (97%) |
| Same server, `Host: files.example.org` | none | 150 | 137 |

Both runs passed. The limit is the application's: traffic of the same zones that is not the
application was not held to it. YouTube was recognised from a plain HTTP request; TLS (SNI) and
QUIC traffic of real sites was not part of this check.

## IDS-12: alert-driven blocking, the cut time

`tools/lab/ids-cut-check.sh` gives a rule lan -> wan (tcp 8084 and 8087) a Detect profile that
blocks the alert's flow (severity <= 3, no address block). `cut-probe.py` streams a line every
10 ms from the server; on 8084 the line after 2 s is an attack response (`uid=0(root)`). The
client times, on its own clock, the arrival of that line and of the last data. A clean stream
on 8087 runs beside each trial.

| Trial | Cut after the attack line | Clean stream beside it |
| --- | --- | --- |
| 1 | 0.163 s | 12.0 s, to its end |
| 2 | 0.142 s | 11.99 s, to its end |
| 3 | 0.101 s | 12.0 s, to its end |
| 4 | 0.071 s | 12.0 s, to its end |
| 5 | 0.061 s | 11.99 s, to its end |

Median 0.10 s, maximum 0.16 s, against the acceptance of 1 s. The time is an upper bound of
alert-to-block plus at most one 10 ms tick.

- For each trial the agent logged "flow blocked by alert" (profile `cut-detect`, sid 2100498).
- Suricata recorded about 11 alerts per attack connection, 10 ms apart: one per packet after
  the match, until the block took effect. Their action is `allowed`, as is right in copy mode,
  where the data plane cuts the flow and Suricata does not.

## DPI-09: web categories by the resolver on real sites

`tools/lab/dns-category-check.sh`. The lab's WAN has no Internet. For this check only, the
server VM forwarded and masqueraded 10.2.0.0/24 out of its management link, as on 2026-12-24
(§8d), and the appliance got:

- a default route to the server;
- its resolver for the lan (forwarding to 1.1.1.1);
- a deny rule lan -> wan with the web category gambling (UT1, 95,180 domains; the resolver
  reports it `enforced`).

The client asked the appliance's resolver:

| Name | Answer |
| --- | --- |
| `888casino.com`, `www.888casino.com`, `bet365.com` | NXDOMAIN |
| example.com, wikipedia.org | answered |
| 888casino.com, the rule removed | answered |

`GET /api/v1/analytics/dns/blocks` listed the three blocked names with the client's address,
the list gambling and the action `nxdomain`.

**Found and fixed: removing the rule could not be committed.**

- **Cause:** the rule's removal dropped the respip module from Unbound's `module-config`, and
  the agent reloaded Unbound. Unbound 1.26.3 keeps its RPZ zones across a reload and stopped
  with "RPZ requires the respip module". The agent then restored the previous configuration.
- **0.0.2 too:** it has the same defect when the last RPZ feed is removed.
- **Fix:** the agent now restarts Unbound when its module list changes, and reloads it for any
  other change.
- **Result:** after the fix the whole check passed, and the agent logged a restart for each of
  the three module changes.

## FW-15: a revoked device's connections end (ADR-0169)

**The 2026-12-24 finding:** established connections survived a revocation.

**First try, VPP's `reclassify sessions`** (set at runtime on node A, then set back). Under it
the ACL plugin deletes a session from an older policy at its next packet and checks that
packet again. An approved device's iperf3 stream of 50 Mbit/s ran as follows:

| Reclassify | Unrelated commit at 8 s | Revocation at 18 s |
| --- | --- | --- |
| off | went on | went on (the defect) |
| on | stopped for good | (already stopped) |

With it on, the counters showed one stale-session deletion on the lan interface. After that no
packet of the flow reached the ACL nodes. The option is unusable, so it was not adopted.

**The fix:** gdpi ends the flows of a device whose access ended (`gdpi_addr_cut`, gdpi API
0.15.0), and keeps its flows with the appliance's own addresses. The renderer issues the cut
once the reconcile that restricts the device converges. It removes the cut when the device is
allowed again.

`tools/lab/access-cut-check.sh` turns on access control on the lan in approval mode and
approves the client. It then runs, for 20 to 25 s:

- a 20 s stream from the server;
- a ping to the appliance;
- a ping to the server.

Times are seconds from the start; the revocation and approval times are when the API call
returned.

| Check | Run 1 | Run 2 |
| --- | --- | --- |
| Stream through an unrelated commit at 4 s | went on | went on |
| Revocation | 11.28 s | 11.02 s |
| Stream's last data | 11.08 s | 10.82 s |
| New connection while revoked | refused | refused |
| Approved again | 16.8 s | 16.54 s |
| Ping to the server: replies before, while revoked, after | 51, 0, 31 | 50, 0, 33 |
| Ping to the appliance, whole run | 0% loss | 0% loss |
| New connection after the approval | passed | passed |

The ping to the server is one ICMP flow from before the revocation. Its replies after the
approval show that the cut was removed. `show gdpi` counted 2 cut flows per run (the stream
and the ping) and no cut left after the approval.

A first version forgot cuts after twice the idle timeout, and never removed them. It passed an
earlier form of this check (without the ping to the server). The live suite then found pings
from a device approved again still blocked. The renderer now removes the cut.

The agent and the gdpi plugin on node A were built from this change, against the VPP of CI run
52037211141. The previous plugin is kept as `/usr/local/lib/gdpi_plugin.so.prev`.

## TEL-07: a real DHCP client and Internet names (ADR-0129)

`tools/lab/tel07-check.sh` sets up the following for the check only, and restores it after:

- the server forwards and masquerades 10.2.0.0/24 out of its management link;
- the appliance gets a default route to the server, its resolver on the lan (forwarding to
  1.1.1.1) and a Kea DHCP server on the lan;
- on the client VM, systemd-networkd takes a lease on a macvlan (`00:16:3e:5a:01:02`, host name
  `gc-lab-client`), with its default parameter request list;
- dig asks the appliance's resolver for example.com and wikipedia.org from the lease.

The first runs found five problems:

| Finding | Cause | Fix |
| --- | --- | --- |
| A commit with a DHCP server failed: "setting the network namespace "dataplane" failed: Operation not permitted" | Kea's check runs in the data-plane namespace; the privilege-separated agent (ADR-0165) may not enter it | The check runs in a namespace of its own, as mapped root, with dummy interfaces of the configuration's names (`netnsCheck`, as the nft check does) |
| `dhcp_devices` had no address for the client | gdpi does not see the acks of the appliance's own Kea (they leave through linux-cp) | ClickHouse migration 020: a request's requested address (option 50) also gives the address |
| No OS family for `1,3,6,12,15,33,42,114,120,121,162` | No rule for systemd-networkd's sorted list | Rule `^1,3,6,12,15(,\|$)`: Linux (also BusyBox udhcpc's default) |
| The client page showed the VM's NIC MAC `52:54:00:9c:01:02`, marked private | The lab: the lease's packets left through the VM's lan NIC, which also answered ARP for it | The check routes the lease's packets through the macvlan and sets `arp_ignore=1` on lan |
| The live suite's DHCP and DNS records test lost the DNS record | gdpi sent a worker's buffer at a frame's end only after a flow record | A DHCP or DNS record sends it as well |

The last one is not a lab finding: the live suite found it in the same session (in the dev VPP
container, twice). It passed three times after the fix.

Results after the fixes (two runs, the second with the final gdpi and agent builds):

| Check | Run 1 | Run 2 |
| --- | --- | --- |
| Lease from the appliance's Kea | 10.1.0.150 | 10.1.0.150 |
| example.com, wikipedia.org answered by the appliance | yes | yes |
| `dhcp_devices`: host name, fingerprint | gc-lab-client, networkd's | gc-lab-client, networkd's |
| `dhcp_devices`: OS family, address | Linux, 10.1.0.150 | Linux, 10.1.0.150 |
| `dns_answers` for both names, client 10.1.0.150 | NOERROR, addresses | NOERROR, addresses |
| Client page: identity (source), OS, maker | the lease's MAC (dhcp), Linux, Xensource | the same |

The MAC's `dhcp_devices` row already held messages from the first runs. Migration 020 was
also checked on its own, in a throwaway ClickHouse: a discover, then a request with option 50,
gives the address; a discover alone with option 50 does not.

The resolver's answers pass gdpi on this linux-cp setup, so ADR-0129's open point is settled
for DNS. Not checked here: Windows, Apple and Android clients, which need real devices.

## IDS-03: rule reloads during inline traffic (2026-12-28)

`tools/lab/ids-reload-check.sh` adds a rule lan to wan, udp 5301, with the appliance's Prevent
profile. Suricata has 53,291 rules. Each run is an iperf3 UDP stream (1,200-byte datagrams):
a baseline, then the same stream with three back-to-back `ruleset-reload-rules` on Suricata's
control socket, from 5 s in.

The appliance's loss is iperf3's loss less the server's UDP `RcvbufErrors`. A first 200 Mbit/s
run "failed": 0.275% lost with reloads against 0.063% without. The server's socket counted
nearly all of it: the server VM shares the host's 8 CPUs with node A, whose reloads take CPU,
and iperf3 then falls behind.

| Transport, rate, stream | Reloads (s each) | Lost, baseline / reloads | Of which the server's socket | Appliance's loss, baseline / reloads | gsteer dropped | Capture drops |
| --- | --- | --- | --- | --- | --- | --- |
| tap, 20 Mbit/s, 90 s | 24.9, 24.9, 24.5 | 0 / 0 | 0 / 0 | 0 / 0% | 0 | 0 |
| tap, 200 Mbit/s, 90 s | 26.0, 26.2, 25.9 | 2,125 / 4,440 | 1,658 / 4,361 | 0.0249 / 0.0042% | 0 | 0 |
| memif (one worker), 20 Mbit/s, 90 s | 31.9, 33.3, 32.8 | 0 / 0 | 0 / 0 | 0 / 0% | 0 | 0 |
| memif (one worker), 200 Mbit/s, 90 s | 35.1, 35.4, 34.8 | 1,766 / 3,211 | 1,683 / 2,493 | 0.0044 / 0.0383% | 0 | 0 |
| memif (one worker), 200 Mbit/s, 130 s | 34.3, 34.3, 36.0 | 1,099 / 3,495 | 1,099 / 3,485 | 0 / 0.0004% | 0 | 0 |

In every run gsteer released at least as many packets as were sent, and the rule count was
the same after the reloads. In the 90 s memif runs the third reload ended after the stream:
the check then measured the stream's end wrongly. It now takes the time iperf3 ends, and the
130 s run covers all three reloads. In one 200 Mbit/s tap baseline, 289 packets never reached
gsteer (the lab's virtual NIC). The check therefore asks for 99% of the stream through gsteer.

For the memif runs node A's `/etc/gencore/agent.json` had `dataplane.ips` set to
`{"transport": "memif", "worker_cpus": [3]}`; it is restored (tap). `worker_cpus: [0, 3]` is
refused, as it should be: CPU 0 is the management CPU.

## Left on the lab

- The appliance runs `v0.0.2-332-g5b0e9da-dirty` (B4 plus the SEC-08 Suricata package),
  upgraded from a fresh install of `a7e8322`. Its agent binary was then replaced by
  `v0.0.2-338-g438505d-dirty` (the two ENG-01 fixes); the previous one is
  `/usr/local/bin/gencore-agent.prev`.
- The OSPF configuration is removed again, and the server's BFD and dummy prefix with it.
- Node A's agent is now `v0.0.2-343-gcb39c14-dirty` (the IPv6 capture fix as well); the binary
  before it is `/usr/local/bin/gencore-agent.prev2`.
- Node A's gdpi plugin and agent are builds of the FW-15 and TEL-07 changes (the agent
  `v0.0.2-349-g7ada949-dirty`); the original plugin is `/usr/local/lib/gdpi_plugin.so.prev`.
- The configuration of every check above was restored after it.
- The lab VMs `gencore-appliance`, `gencore-client` and `gencore-server` are running;
  `gencore-appliance2` is off.
