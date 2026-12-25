# Lab checks, 2026-12-25

These checks ran on the virtual lab on the lab host (`/root/lab-smoke`), with the same three VMs
as in [the lab checks of 2026-12-24](2026-12-24-lab-checks.md):

- client: LAN 10.1.0.10;
- appliance: LAN 10.1.0.1, WAN 10.2.0.1, mgmt 10.99.0.10; 4 vCPUs, 4 GB, 2 VPP workers;
- server: WAN 10.2.0.10.

Raw results are on the lab host:

- under `/root/lab-smoke/results/`: `fresh-*.log` and `features-b08fea5-*.log`;
- in `results/lab1225/`: the case scripts, their outputs, and the `show runtime` dumps of every
  iperf3 run.

**Scope.** This session ran check 1 of the list: FW-08, gfw v2 in shadow mode. It stopped there,
because the coordinator asked it to finish the current task and stop. Checks 2–7 were **not run**
(see "Not run" at the end).

## Bundles and installs

Every bundle was built with `tools/install/bundle.sh /root/work/.vpp-debs-ci/vpp-1215`:

- VPP 26.10 from the dataplane CI run of 2026-12-16, patches up to 0007;
- the Gencore plugins built locally from each tree with `dataplane/scripts/build-plugins.sh`;
- `gencore-suricata` 8.0.8 and Zeek 9.0.2.

The `vpp` directory holds an older CI build (2026-12-09). The newer `vpp-1215`, the one the
previous lab agents used, was taken instead.

| Bundle | Tree | Fresh install |
| --- | --- | --- |
| `v0.0.2-189-g7a0e46b` | master 7a0e46b (SFDP loaded and sized) | **failed**: ClickHouse schema step (defect 1) |
| `v0.0.2-190-g04771e0` | + fix of defect 1 | SMOKE TEST PASSED |
| `v0.0.2-192-g13d0c02` | + master 1f90bed (v2 API) | SMOKE TEST PASSED, iperf3 4.3 Gbit/s |
| `v0.0.2-196-gb08fea5` | + master 38718dc (slow paths) + fix of defect 2 | SMOKE TEST PASSED, iperf3 4.39 Gbit/s, ET Open 53,291 rules |

All FW-08 results below come from the last install (b08fea5). The one shadow comparison run on
13d0c02, before the slow-path fix and before the fix of defect 2, is kept only as the evidence for
defect 2.

## Defects found and fixed

Each fix has a test that fails without it.

| # | Defect | Fix | Test |
| --- | --- | --- | --- |
| 1 | Every fresh install failed at the ClickHouse schema step: `013_dhcp_dns.sql: Syntax error … Unmatched parentheses`. The installer cut statements at every `;`, and two trailing comments in `dhcp_events` hold one. Central's migrator (`pkg/chschema`) ends a statement only at a line ending in `;`. | 04771e0: the installer splits statements the way Central does | `TestInstallerSplitsMigrationsAsCentral` runs the installer's own Python step against a fake ClickHouse for every migration |
| 2 | gfw v2 allowed **every port forward**, also forwards that no rule allows and that v1 refuses (see case E below). gfw-input runs before nat44-ed, so it judges the public destination. That address is the appliance's own (a receive DPO in the WAN zone), and the pair's preamble admits anything addressed to the appliance. | b08fea5: each zone pair whose destination zone owns a forward's public address gets the forward's entries ahead of the preamble. They are built like v1's hairpin entries (`forwardPieces`). ADR-0130 has an addendum. | `TestGfwV2PortForwards` |

## FW-08: gfw v2 in shadow mode

### Method

The test policy was the base configuration plus:

- `security.firewall_engine: v2-shadow`, and IPv6 addresses fd00:1::1/64 (lan) and
  fd00:2::1/64 (wan);
- the rules `t deny tcp9` and `t deny udp5353` (lan → wan, deny), `t forward allowed` (wan → lan,
  tcp 8090 to the client) and `t hairpin` (lan → lan, tcp 8086);
- three port forwards on 10.2.0.1:
  - 8090 → client:8090, which a rule allows;
  - 8091 → client:8091, which no rule allows;
  - 8085 → client:8086, the hairpin.

`results/lab1225/shadow-cases.sh` runs each case. It reads `GET /api/v1/firewall/v2` before and
after the case, and prints the counter changes. The same script then ran with
`firewall_engine: v1` and the policy otherwise the same.

### Forwarding is unchanged

| Case | Result with v2-shadow = result with v1 | What v2 judged |
| --- | --- | --- |
| A lan → wan tcp 8080 | 200 | allow (rule) |
| B lan → wan tcp 9 | refused | deny (rule `t deny tcp9`) |
| H lan → wan udp 5353 | dropped | deny (rule `t deny udp5353`) |
| A2 lan → wan ping | ok | allow |
| C wan → lan tcp 22, direct | refused | deny (default) |
| C2 wan → lan ping | lost | deny (default) |
| D wan → forward 8090, rule | 200 | allow (rule) |
| E wan → forward 8091, no rule | refused | deny (default); **allow before fix 2** |
| E2 wan → forward 8085 (hairpin forward, no wan rule) | refused | deny (default); **allow before fix 2** |
| F lan → 10.2.0.1:8085, hairpin | 200 | allow (rule) |
| F2 lan → 10.2.0.1:8091, hairpin, no rule | 200 | allow (intra-zone default, as in v1) |
| G–G6 to the appliance (ping, DNS, TCP 22, from LAN and WAN) | same | allow, "to the appliance" |
| I, I2 traceroute UDP and ICMP | 2 hops | allow; ICMP errors counted `unjudged.icmp_errors` |
| J6 lan → wan ping6 | ok | allow |
| J6c lan → wan tcp6 9 | refused | deny (rule) |
| J6d wan → lan ping6, J6f wan → lan tcp6 22 | lost / refused | deny (default) |
| J6e ping6 to the appliance | ok | allow; neighbour discovery counted `unjudged.other` |
| I6 traceroute6 | 2 hops | ICMPv6 errors unjudged |
| K ping of 3000 bytes (fragments) | lost **in both engines** | `unjudged.fragments` +3 |

- **Same results in both engines in every case.** One case differed on the first run: the first
  ping6 (J6) was lost right after the IPv6 addresses were committed, while neighbour discovery
  was still incomplete. It passed on every run after that.
- **J6b** (tcp6 8080) is refused in both engines. The server's test HTTP server listens on
  IPv4 only.
- **K is a v1 finding, not v2:** a fragmented ping does not cross the appliance with either
  engine. It is not investigated here.
- **`unjudged.table_full` stayed 0** for the whole session (more than 6,400 sessions judged).

### Every would-be deny that v1 allowed

There were none on the fixed build. Each entry in `denied` had the same verdict in v1:

- rule denials of tcp 9 and udp 5353, IPv4 and IPv6;
- default denials of wan → lan;
- default denials of the two unruled forwards.

The comparison also found differences of the other kind, which the denied list cannot show:
connections v2 allows and v1 refuses. This is defect 2. To find these, the comparison needs the
traffic results as well as the denied list.

### NAT: is judging on the public address a real difference from v1?

**Port forwards (DNAT):**

- gfw sees a forward before nat44-ed. It judges the connection as `<source zone> → wan`, where
  wan is the zone of the appliance's own address, on the public address and port.
- v1 decides the same connection after the translation: in the inside interface's output ACL,
  on the internal address, or for hairpin connections with entries ahead of the preamble.
- Before fix 2 this was a real difference: v2 allowed every forward.
- With fix 2 the verdicts agree (D, E, E2, F, F2). The rule match still differs in form: v2
  matches the public tuple that the forward maps to the internal one.
- What stays different:
  1. The session's record (`/firewall/v2/sessions`, the denied list) names the public address
     10.2.0.1:8091, not the internal host.
  2. A forward's default entry is an ACL entry, so v2 counts its denies as `deny_rule`, while the
     origin says `default` (E and E2).

**Masquerade (SNAT) replies:**

- gfw sits before `nat44-ed-out2in` on the WAN, so a reply to a masqueraded connection arrives
  as `server → 10.2.0.1:<NAT port>`. That does not match the session the LAN side created,
  which is keyed on the pre-NAT tuple.
- SFDP therefore opens a second session in the WAN tenant, "to the appliance", whose first
  packet is a SYN-ACK or an ACK. SFDP's `tcp-check` marks such a session for removal at once
  (`fsol_non_syn_security` is 0). As a result, the replies of a long transfer keep creating new
  sessions.
- Measured:
  - during six 15-second iperf3 runs (24 connections), `judged` rose from 79 to 6,127 and
    `to_appliance` by 6,012;
  - in one run, gfw-policy ran on 1,689 packets.
- In shadow and in enforce mode these sessions are allowed by the preamble, so nothing is
  dropped. But:
  - the counters overstate the connections;
  - the reply direction of a NAT connection is never checked against its session;
  - each recreated session costs a lookup, a create and a judge.
- A related case (not seen; it follows from fix 2): a masqueraded connection whose NAT source
  port equals a forward's public port would have its replies judged by the forward's entries.
- **Not fixed:** the real fix is to key the WAN side after `out2in`, or to move NAT into the
  session. That is FW-09/FW-10 design work. It is recorded in FW-08's open list.

**Repeated SYN:** SFDP's tcp-check removes a session on a retransmitted SYN, so the next SYN is
judged again. This is why each refused TCP connection (B, C, E) appears twice in `denied`. It is
SFDP behaviour, and it only affects the counts.

### Release feature checks with v2-shadow

`feature-checks.sh` takes the running configuration as its base, so these runs had v2-shadow on
throughout.

- **First run** (`features-b08fea5-v2shadow.log`): 14 of 18 passed.
  - **Hairpin failed.** This was a test artefact: the comparison had left the lab's own
    `http.server` on client:8086 running. The check found the port busy, did not start its
    server, and got a directory listing.
  - **Inline IPS failed:** the attack response passed, its alert said "allowed", and gsteer
    dropped 0. The agent log shows the Prevent ruleset (`drop_on_severity=3`) installed at
    04:07:43, about a minute after the commit. This may have been too late for the check, but
    that is **unexplained**.
- **v1 run** (`features-b08fea5-v1.log`): **18 of 18 passed.**
- **Second v2-shadow run** (`features-b08fea5-v2shadow-r2.log`), with the leftover listeners
  stopped: **18 of 18 passed.**
  - bandwidth 4.8/4.8 Mbit/s; shaper 37.1 Mbit/s; deny logging and hairpin pass;
  - pcap of 46,878 bytes;
  - alert blocking and unblocking pass;
  - inline IPS: the attack was dropped, its alert recorded as blocked, and gsteer dropped by
    verdict;
  - `vpp_main` 12 % busy.
- The IPS failure did not come back, so one run in two failed. Watch for it in the next shadow
  run.

### Throughput and CPU, v1 against v2-shadow (virtual lab only)

**These numbers are from the virtual lab only and are unverified for hardware.**

- **Method:** iperf3 over 15 s with 4 streams, client ↔ server through NAT, three runs in each
  direction (`results/lab1225/perf.sh`).
- **Columns:**
  - "clk/pkt" is the sum, over the two workers, of active-node clocks × vectors, divided by the
    packets DPDK received (`rtsum.py`);
  - the virtio TX node dominates it (about 7×10⁴ clocks per call), so compare the values only
    with each other.

| Direction | Engine | Gbit/s (3 runs) | Mean | clk/pkt (mean) | gfw + SFDP clk/pkt |
| --- | --- | --- | --- | --- | --- |
| client → server | v1 | 4.49, 4.64, 4.63 | 4.59 | 7,251 | — |
| client → server | v2-shadow | 4.77, 4.76, 4.65 | 4.73 | 7,692 (+6 %) | 439–467 |
| server → client | v1 | 5.09, 5.43, 5.31 | 5.28 | 6,921 | — |
| server → client | v2-shadow | 5.28, 5.15, 4.32 | 4.92 | 7,733 (+12 %; +7 % without the 4.32 run) | 340–484 |

- Throughput is within the lab's run-to-run noise. The lab's limit is virtio, not the workers.
- Shadow mode adds about 340–480 clocks per packet in gfw-input, sfdp-lookup, tcp-check,
  gfw-continue and gfw-policy, about 6 % of the per-packet work here. Part of it is the NAT
  reply-session churn described above, and `sfdp-handoff` appears on the second worker.

### Lab state for FW-08

- The appliance is back on the installer's base configuration (version 15,
  `firewall_engine` v1, so `show gfw v2` reports `off`).
- Shadow mode ran cleanly in the end: 18/18 feature checks and identical case results. It is
  still left off because:
  - the first shadow feature run had the unexplained IPS failure;
  - the NAT reply churn is open.

## FW-10: gfw v2 enforcing (second session, bundle d686057)

This session ran checks 1–3 of FW-10 and the open checks listed below under "Not run". Raw
results are under `results/lab1225/fw10/` on the lab host: the case outputs, the configurations
committed, the perf runs with their `show runtime` dumps, and the feature-check logs
`results/features-*-v2.log`.

### Bundle, install and agent builds

- Bundle `gencore-ngfw-v0.0.2-223-gd686057` (master d686057), built with
  `tools/install/bundle.sh /root/work/.vpp-debs-ci/vpp-1215`. The Gencore plugins were built
  locally against the same `vpp-1215` packages the bundle installs (not the older `vpp`
  directory, whose headers do not match the VPP that runs); Zeek 9.0.2 from
  `engines/zeek/fetch.sh`.
- `fresh-install.sh`: **SMOKE TEST PASSED** (`results/fresh-d686057.log`).
- The fixes below were tested by replacing `/usr/local/bin/gencore-agent` with a build of the
  branch (the installed one is kept as `gencore-agent.d686057`): d3ed105, then 2eb950e, and at
  the end c33fe04. No plugin changed.
- The lab's client and server had lost their IPv6 addresses (fd00:1::10, fd00:2::10); they were
  added again for the run and removed at the end.

### Defects found and fixed

Each fix has a test that fails without it.

| # | Defect | Fix | Test |
| --- | --- | --- | --- |
| 3 | **Switching a running configuration from v1 to v2 failed** whenever it had an IPS profile (the installer's base configuration has one): `del-acl gc:in:lan: ACL in use by a lookup context (-149)`, and the commit rolled back. gdpi matches flows against the interfaces' stage-1 ACLs in lookup contexts of its own (IPS profiles, QoS classes, deny logging); `cutStageOne` deleted those ACLs while the points stayed. Without the fix no customer configuration could move to v2. | d3ed105: such ACLs stay in VPP, unbound; the DHCP relay guard gets its own tag (`gc:guard:<if>`). The fake refuses to delete an ACL an IPS policy uses, as VPP does. ADR-0139 addendum. | `TestGfwV2CutOverKeepsInspection` (v1 → v2 → v1 with an IPS profile) |
| 4 | Two port forwards of the same public port (10.2.0.1:8085) passed validation; the apply then failed with `VPPApiError: Value already exists (-81)` and rolled back. | 6d35b7b: the compiler refuses the later rule, also against the appliance's own identity mappings (VPN, BGP). | `TestCompileNATRefusals` case |
| 5 | A commit failed while reading VPP's state back: `lcp_itf_pair_get: Retry stream call with cursor (-165)`. VPP's cursor-paged dumps stop past their time slice or when the client's queue fills, and return the cursor to resume from. | b5f63c5: `paged()` resumes at the cursor; used for linux-cp pairs, NAT output interfaces and MSS clamps. | `TestPagedResumes` |
| 6 | `feature-checks.sh` (and `soak.sh`) carried on after their test configuration was refused: the agent answers with problem+json (`status`, `code`), not an `error` field. Every feature was then reported failed. | 2eb950e | none (a lab script); the matched pattern was checked against the refusal bodies above |
| 7 | The client's web view named the site of 10.2.0.10 (an HTTP Host that is an address) "0.10". | c33fe04: addresses and single labels are their own site in the agent's query. Central's `sites_1h` view (migration 010): fixed by migration 014 (2026-12-25). | `TestClientWeb`; expression checked in `clickhouse local` 25.8 |

### Check 1: the 26 traffic cases with v2 enforcing

The test policy of FW-08 (rules `t deny tcp9`, `t deny udp5353`, `t forward allowed`, `t hairpin`,
the three port forwards, IPv6 on lan and wan) was committed with `firewall_engine` v1 and then
v2 (`fw10/test-v1.json`, `fw10/test-v2.json`), and `results/lab1225/fw10-cases.sh` ran the 26
cases of FW-08 plus J6f and I6 (28). A UDP check (`fw10-udpobs.sh`) captured on the server what
arrives of udp 5353 (denied) and udp 5354 (allowed), since the client cannot see a UDP drop.

**Every result is the same in v1 and v2** (`fw10/cases-v1.txt`, `fw10/cases-v2.txt`):

| Case | v1 = v2 | What v2 judged (enforce) |
| --- | --- | --- |
| A lan → wan tcp 8080 | 200 | allow (rule), judged once |
| B lan → wan tcp 9 | refused | deny (rule), **judged once** (shadow mode judged a retransmitted SYN twice) |
| H, H2 lan → wan udp 5353 | 0 packets reach the server in both; udp 5354 does | deny (rule) |
| A2 ping | ok | allow |
| C, C2 wan → lan tcp 22, ping | refused / lost | deny (default) |
| D wan → forward 8090, rule | 200 | allow (rule) |
| E, E2 wan → forward 8091 / 8085, no rule | refused | deny (default), recorded as **10.1.0.10:8091 / :8086**: judged after NAT, on the internal host (ADR-0139 §2) |
| F, F2 hairpin 8085 / 8091 | 200 | allow, "to the appliance" (the forward entries) |
| G–G6 to the appliance | same | allow, to the appliance |
| I, I2, I6 traceroutes | 2 hops | ICMP errors pass (`unjudged.icmp_errors`) |
| J6, J6b–J6f IPv6 | same | rules and defaults as v1; neighbour discovery judged per packet (`stateless.judged`) |
| K 3000-byte ping (fragments) | lost in both (the v1 finding of FW-08) | `stateless.judged` +3 |

- `deny_state` stayed 0: no TCP connection of the cases or the iperf3 runs was refused as out of
  state.
- The denied list names rule and zones for every deny; port forwards appear with the internal
  address.

**Stage 1 is gone from the zoned interfaces** (`fw10/acl-v2-base.txt`): `show acl-plugin
interface` lists no ACL on any interface. `show acl-plugin lookup context` has gfw-v2's four zone
pairs and gdpi's IPS contexts on lan (on the unbound `gc:in:lan` and `gc:out:lan`, defect 3).
`show gfw v2` reports **enforce**.

**Feature checks with engine v2** (base configuration with `firewall_engine: v2`,
`results/features-2eb950e-v2.log`): **18 of 18 passed**:

- bandwidth 4.8/4.8 Mbit/s; shaper 37.3 Mbit/s;
- deny logging; hairpin;
- policy capture (pcap of 46,742 bytes);
- alert blocking and unblocking;
- inline IPS: the attack dropped, its alert recorded as blocked, gsteer released and dropped by
  verdict; `vpp_main` 12 % busy.

The two earlier runs (`features-d3ed105-v2.log`) failed 10 checks because their test configuration
was never applied (defects 4 and 6: the running configuration already had the 8085 forward), not
because of v2.

### Check 2: NAT replies

The FW-08 measurement again: six 15-second iperf3 runs with 4 streams (24 data connections plus
6 control connections), `GET /api/v1/firewall/v2` before and after (`fw10/perf-*.txt`):

| Engine | `judged` before → after | Increase | FW-08 (before ADR-0139) |
| --- | --- | --- | --- |
| v2 (run 1) | 48 → 84 | +36 | — |
| v2 (run 2) | 121 → 156 | +35 | — |
| v2-shadow | 84 → 121 | +37 | 79 → 6,127 (+6,048) |

About one judgement per connection (30), plus a few to the appliance. The NAT outside interface
`wan` has `gfw-input-ip4-nat` after `nat44-out2in-worker-handoff` (`show interface features wan`,
`fw10/features-v2.txt`); lan has `gfw-input-ip4` ahead of `nat44-in2out-worker-handoff`.
gfw-policy ran 5–6 times per 15-second run (it ran 1,689 times in FW-08).

### Check 3: performance, v1 against v2-shadow and v2 (virtual lab only)

**These numbers are from the virtual lab only and are unverified for hardware.**

Same method as FW-08 (`fw10-perf.sh`; clocks per packet as in FW-08, `rtsum2.py` splits out the
ACL plugin's nodes). v1 and v2 ran twice, three runs per direction each time; the second round
(v1 first, then v2) was slower for both engines, so compare within a round.

| Direction | Engine | Gbit/s | Mean | clk/pkt, all active nodes (mean) | firewall nodes clk/pkt |
| --- | --- | --- | --- | --- | --- |
| client → server | v1 | 4.37, 4.25, 4.09 · 3.05, 3.08, 3.19 | 3.67 | 8,859 | ACL 345–491 |
| client → server | v2-shadow | 4.41, 4.24, 4.36 | 4.34 | 8,152 | ACL 353–375 + gfw/SFDP 452–573 |
| client → server | v2 | 3.74, 3.82, 4.28 · 3.24, 3.19, 3.32 | 3.60 | 8,854 | gfw/SFDP 474–785 |
| server → client | v1 | 4.73, 4.85, 5.29 · 3.60, 3.24, 3.47 | 4.20 | 8,213 | ACL 341–473 |
| server → client | v2-shadow | 5.17, 5.50, 4.83 | 5.17 | 7,448 | ACL 321–359 + gfw/SFDP 417–437 |
| server → client | v2 | 4.70, 5.28, 5.46 · 3.56, 4.41, 4.77 | 4.70 | 7,651 | gfw/SFDP 365–749 |

- **Throughput and the total per-packet work are at parity** within the lab's noise (the
  differences between rounds are larger than between engines).
- **The firewall's own nodes cost more under v2** than the ACL plugin's under v1: about 550
  against 410 clocks per packet on average (+30 %). Per node (`rt-v2-2.txt`):
  `sfdp-lookup-ip4` 140–280 clk/vector, `sfdp-tcp-check` about 110, `sfdp-handoff` about 170 on
  a third to a half of the packets, `gfw-input` and `gfw-continue` 35–65; `gfw-policy` almost
  nothing (once per connection).
- `sfdp-handoff` moves packets to the worker that owns the session, and NAT hands off again
  (`nat44-*-worker-handoff`). Aligning SFDP's session owner with NAT's worker would remove one
  handoff. Left for PERF-06 on hardware, with the session-table sizing.

### Open checks from the first session

All on bundle d686057 with the fixed agent; the policy for CAP-04 and DPI-08 ran with engine v2.

| Check | Result |
| --- | --- |
| SEC-04 commit-confirmed lockout recovery | **Passed.** `system.api.allowed_cidrs: [192.0.2.0/24]` committed with `confirm_timeout: 60s` from 10.99.0.1: API and SSH stopped answering at once; version 19 `auto-revert: version 18 not confirmed` came 60.3 s after the commit, and API and SSH answered again. |
| IDS-10 Zeek on the appliance | **Passed.** `security.zeek` on zone lan: `gencore-zeek.service` active as a dynamic user (`MemoryDenyWriteExecute=yes`, no restarts), Zeek on `af_packet::gc-zeek`; three HTTP requests and a DNS query gave conn 4, http 3, files 3, dns 1 in `GET /security/zeek`, and the records (method, URI, user agent, status) in `GET /analytics/zeek`. Not measured: throughput. |
| CAP-01 / CAP-04 alert → pcap | **Passed, with v2 enforcing.** A rule lan → wan tcp 8084 with a Detect profile and an `on_alert_only` capture profile: the alert "GPL ATTACK_RESPONSE id check returned root" (src 10.2.0.10:8084, dst 10.1.0.10:50466) matches the captured session 10.1.0.10:50466 ↔ 10.2.0.10:8084 (`trigger: alert`) the way the Threats page matches it; its pcap (1,029 bytes) holds the connection from SYN to the last ACK, payload included. The minor finding of 2026-12-24 is still there: older captures are listed under the current profile at their index. |
| DPI-08 TLS SNI and JA4 | **Passed.** Four TLS connections to `openssl s_server` on the server (SNI tls.lab.example and other.lab.example, TLS 1.3 and 1.2): `show gdpi` agreement +4 host same, +4 JA4 same, 0 differs; the client's web view lists the names and the client detail two JA4s (`t13d3013h2_…`, `t12d2708h1_…`). QUIC not checked (no QUIC server in the lab). "35 host nDPI only" are HTTP Host headers, which Gencore's extractors do not cover. |
| TEL-07 DHCP and DNS records | **Passed in part.** With Kea and Unbound on lan: nmap's DHCP discover gave an offer (10.1.0.100, router and DNS 10.1.0.1) and a `dhcp_devices` row (its MAC and option 55); Unbound's answers to the client came through linux-cp into `dns_answers` (localhost A 127.0.0.1, and a SERVFAIL). The data-plane namespace has no route to the Internet in the lab (its default route is the server), so names outside could not be resolved. Not checked: a real DHCP client's device type in Clients (the client VM has no DHCP client installed). |

### Lab state at the end of the session

- The appliance runs bundle d686057 with the agent of c33fe04 (`/usr/local/bin/gencore-agent`;
  the bundle's agent is kept as `gencore-agent.d686057`).
- Configuration: the installer's base configuration (version 24, identical to version 2),
  engine v1; `show gfw v2` reports `off`. Zeek, Kea and Unbound are off again.
- The listeners and servers started for the checks were stopped by PID; the IPv6 addresses
  added on client and server were removed.

## Not run in the first session

These checks were not started in the first session. The second session (FW-10 above) ran
TEL-07, DPI-08, IDS-10, SEC-04 and CAP-01/CAP-04; DP-13 is still open. They are left for the next lab session on bundle b08fea5 or
later:

- TEL-07 / ADR-0129: gdpi and the appliance's own Kea and Unbound replies through linux-cp;
   `dhcp_events`, `dhcp_devices`, `dns_answers`; device type in Clients.
- DPI-08 / ADR-0128: TLS and QUIC SNI and JA4 from the client; agreement counters in
   `show gdpi`.
- IDS-10 / ADR-0126: the Zeek sensor on the appliance (the Zeek 9.0.2 package is installed by
   this bundle), logs in Threats › Network logs, the sandbox.
- SEC-04: port scan from the lab host, client and server; commit-confirmed lockout recovery.
- CAP-01 / CAP-04: alert → pcap download. The policy capture passed in the feature checks
   above.
- DP-13: PPPoE on a VLAN uplink, reconnect. This needs the full kernel, and fresh-install puts
   the cloud kernel back (see 2026-12-24 §8a).
