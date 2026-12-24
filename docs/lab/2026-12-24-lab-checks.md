# Lab checks, 2026-12-24

Virtual lab on the lab host (`/root/lab-smoke`): VMs gencore-client (LAN 10.1.0.10),
gencore-appliance (LAN 10.1.0.1, WAN 10.2.0.1, mgmt 10.99.0.10) and gencore-server
(WAN 10.2.0.10). Scripts and raw results are on the lab host under
`/root/lab-smoke/results/` (`fresh-2d94f6b.log`, `features-2d94f6b.log`,
`features-401442d.log`, and one directory per check).

## Starting state and bundle

- **Before:** the appliance ran `v0.0.2-83-gbd172cb` (fresh install of 2026-12-23), up
  1 day 3 h 13 min (booted 2026-12-23 14:23 UTC); Suricata 8.0.8 and the gdpi, gfw, gshape and
  gsteer plugins from the CI packages of 2026-12-16.
- **Bundle under test:** `gencore-ngfw-v0.0.2-127-g2d94f6b.tar.gz`, built from commit
  `2d94f6b` (master at the start), with `tools/install/bundle.sh /root/work/.vpp-debs-ci/vpp-1215`:
  - VPP 26.10 from the dataplane CI run of 2026-12-16 (patches up to 0007);
  - the Gencore plugins built locally on 2026-12-24 13:00 from the current sources;
  - `gencore-suricata` 8.0.8.
- **Agent during the checks:** from check 3 on, the appliance ran agents built from this
  branch with each fix as it was made (last: the tree of `401442d`). The VPP packages, plugins and
  installer stayed those of the bundle.
- **Lab changes left in place:**
  - The server boots Debian's full kernel `6.12.122+deb13-amd64` (`GRUB_DEFAULT=saved`)
    instead of the cloud kernel, which has no PPP (see DP-13). The appliance was switched to it
    for DP-13 and back to the cloud kernel for check 9; it keeps `linux-image-amd64` installed.
    The next `fresh-install.sh` rebuilds the appliance.
  - The client and server have the packages openvpn, dsniff, freeradius-utils, nmap, pppoe and
    nftables.
  - The base configuration was committed again after every check.

## Results

| # | Check | Result | Fix |
| --- | --- | --- | --- |
| 1 | Fresh install, smoke and feature checks (bundle 2d94f6b) | pass | — |
| 2 | FW-15 captive portal on an appliance | pass after fix | 8473dc4 |
| 3 | DP-20 OpenVPN with the sandboxed unit | pass after fix | 88f319b |
| 4 | FW-14 ARP spoofing alerts (arpspoof) | pass | — |
| 5 | TEL-13 RADIUS accounting, user in flows | pass | — |
| 6a | IDS-05 EVE end to end with Suricata 8 | pass after fix | 710e23e |
| 6b | IDS-02 inline IPS over IPv6 | pass after fix | 7575260 |
| 7 | CAP-01 alert-triggered capture | pass | — |
| 8a | DP-13 PPPoE WAN on a VLAN uplink, reconnect | pass after fix (full kernel) | 401442d |
| 8b | FW-13 MAC rule across a lease change | pass | — |
| 8c | SEC-04 port scan from each zone | pass | — |
| 8d | DPI-09 web category on real sites | pass for SNI; DNS not checked | — |
| 9 | Feature checks again with all fixes | pass after fix (cloud kernel) | 3fedd0e |

Not run: DP-17 PPPoE server and multi-WAN DP-16/DP-18. They need VPP patch 0009 and the
newest gdpi, so they are **blocked on the dataplane CI**. DP-08's short-RTT probe and DP-19 were
not in this list.

## 1. Fresh install, smoke and feature checks

```sh
tar -C tools/lab -cf - . | ssh root@<lab host> 'tar -C /root/lab-smoke -xf -'
./fresh-install.sh /root/gencore-ngfw-v0.0.2-127-g2d94f6b.tar.gz /root/lab-install.conf
./feature-checks.sh /root/lab-install.conf
```

- **Fresh install: SMOKE TEST PASSED.** It ran the installer, the reboot it asked for and the
  repair run, then waited for readiness. The ET Open ruleset had 53,291 rules.
- **Smoke test:** iperf3 4.99 Gbit/s; NAT44 sessions present; nDPI classified HTTP; IDS alerts
  reached the agent (0 → 2); CPUs 1–2 isolated, with 0 timer interrupts and 0 forced context
  switches.
- **Feature checks: all passed.**

  | Check | Result |
  | --- | --- |
  | Bandwidth limit | 4.8/4.8 Mbit/s |
  | Shaper | 37.1 Mbit/s |
  | Deny logging | pass |
  | Hairpin NAT | pass |
  | Capture | pcap of 46,878 bytes |
  | Alert blocking | blocked, then unblocked |
  | Inline IPS | attack dropped, alert "blocked" |
  | VPP main thread | 12 % busy |

## 2. FW-15 captive portal

**Configuration:** `identity.access_control` with zones `[lan]`, mode
`approval_or_portal`, a 30-minute session and directory group `guests`. User alice has
`secret://portal-alice` and the portal service.

**Defect found:** `gencore-portal.service` never started. It restarted every 2 s with
`status=217/USER`:

```text
gencore-portal.service: Failed to update dynamic user credentials: User or group with specified name already exists.
```

The cause was the unit:

- `DynamicUser=yes` without `User=` names the user after the unit, `gencore-portal`;
- `static-setup.sh` creates a static group of that name for the agent socket.

With that fixed, the process could not read `/etc/gencore/portal.json`:

```text
portal: open /etc/gencore/portal.json: permission denied
```

`/etc/gencore` is 0750 root.

**Fix (8473dc4):**

- `User=gencore-portald`;
- `LoadCredential=portal.json:/etc/gencore/portal.json`, with `-config
  ${CREDENTIALS_DIRECTORY}/portal.json`;
- `tools/install/units_test.go` checks every DynamicUser unit for both problems, and failed on
  the old unit.

Verified on the appliance with the corrected unit:

- active, 0 restarts;
- the process runs as a dynamic uid with supplementary group gencore-portal;
- it listens on `10.1.0.1:80`;
- `systemd-analyze security`: exposure 1.5.

Commands, from the client VM:

```sh
curl -m5 http://10.2.0.10:8080/          # restricted: timeout (000)
curl -i http://10.1.0.1/                 # sign-in page "Lab network", device MAC shown
curl -d user=alice -d password=wrong http://10.1.0.1/login     # "Wrong user name or password."
curl -d user=alice -d password=… http://10.1.0.1/login         # signed in
curl -H 'Host: connectivitycheck.gstatic.com' http://10.1.0.1/generate_204
```

- **Restricted:** new TCP to the server timed out. The sign-in page was served.
- **Sign-in:** the next connection to the server passed (HTTP 200); there was no measurable
  delay, since the first try after the sign-in passed. `GET /api/v1/access` showed the session
  (user alice, method directory, expires in 30 min).
- **Probe:** authorized → 204; after sign-out → 302 to `http://10.1.0.1/`.
- **Sign-out** (`DELETE /api/v1/access/sessions/{id}`): new connections were blocked again.
- **Approval** (`POST /api/v1/access/devices/{mac}/approve`): the server was reachable 1 s
  later, and the page said "This device is approved". Revoking blocked it again.
- **Rate limit:** after 5 failures from one address, "Too many failed attempts".

**Finding (not fixed, design): established connections survive a revocation.**

- An iperf3 stream started while the device was approved kept 50 Mbit/s for 11 s after the
  revocation. New connections were refused at once.
- An ICMP session opened before access control was enabled also kept working.
- Sign-out and session expiry are the same.
- Cause: VPP's ACL plugin keeps reflexive sessions across ACL changes.
- See the open questions in the report.

## 3. DP-20 OpenVPN

**Configuration:**

- `vpn.openvpn`: `ovpn0`, server name 10.2.0.1, pool 10.8.0.0/24, split network
  10.1.0.0/24, directory group `staff`;
- zone `vpn` = `[ovpn0]`, and a rule vpn → lan allow;
- user alice with the vpn service.

The client ran on the server VM, which sits on the Internet side, as a remote user does. It
used the profile from `GET /api/v1/vpn/openvpn/profile`, with OpenVPN 2.6.14. The LAN client
got a route to 10.8.0.0/24 for the replies (lab only).

- **The unit:** `gencore-openvpn.service` active. OpenVPN drops to `nobody` and keeps
  `CAP_NET_ADMIN` only. `systemd-analyze security`: exposure 2.5.
- **Wrong password:** `AUTH_FAILED`.
- **Correct password:**
  - the client got 10.8.0.2, with a route to 10.1.0.0/24 via the tunnel;
  - ping to 10.1.0.10 at 0.8 ms, and TCP 22 to it through the tunnel;
  - ACL sessions from 10.8.0.2;
  - `GET /api/v1/vpn/openvpn` listed alice, AES-256-GCM;
  - the login table had alice (source `openvpn`, group staff).
- **Policy:** LAN → VPN ping was refused (no rule).
- **Disabled user:** after the commit with `disabled: true`, the client was killed 9 s later
  (the status poll is 10 s). Its reconnects got `AUTH_FAILED` ("no longer admitted").

**Defect found:** committing the configuration without `vpn.openvpn` failed with
`config.apply_failed_degraded`. The rollback failed too, and the appliance was left degraded:

```text
apply failed and rollback failed; appliance degraded … err="render: openvpn: stop gencore-openvpn.service: systemctl stop gencore-openvpn.service: signal: killed"
openvpn[5132]: read from TUN/TAP : File descriptor in bad state (fd=-1,code=77)   (millions, muted)
```

The data plane is reconciled before the renderers stop engines. So the agent deleted the
persistent tun `ovpn0` under the running OpenVPN, which then spun on the dead descriptor
(1 min 16 s of CPU) and did not exit on SIGTERM. With the tun intact, `systemctl stop` takes 2 s.

**Fix (88f319b):** a tunnel no longer wanted is deleted only once it has no carrier (no process
attached). The next resync (60 s) removes it. Unit test `TestStaleTunnel`.

**Verified:** the same removal commit applied in 3 s, OpenVPN stopped, and `ovpn0` was gone
62 s later.

## 4. FW-14 ARP spoofing alerts

The test used a second LAN host in a namespace on the client VM: 10.1.0.50, MAC
02:00:00:00:00:50, learned by VPP.

```sh
arpspoof -i lan -t 10.1.0.1 10.1.0.50     # tell the appliance 10.1.0.50 is at the client's MAC
ip netns exec ns50 ping 10.1.0.1           # the real host answers again
arpspoof -i lan 10.1.0.1                   # claim the appliance's own address (broadcast)
```

| Alert | Raised | Severity | Text / detail |
| --- | --- | --- | --- |
| mac_changed | 18:01:15, 2 s after arpspoof started (18:01:13) | warning | "10.1.0.50 moved from 02:00:00:00:00:50 to 52:54:00:9c:01:02" |
| flip_flop | 18:01:59, 2 s after the flip back | critical | — |
| own_address | 18:01:25, 1 s after arpspoof started (18:01:24) | critical | "1 ARP packet(s) claimed one of the appliance's own addresses" |

All alerts were in `GET /api/v1/analytics/l2-events` and in the agent log. The own_address
alert names neither the interface nor the MAC of the sender, because it comes from a VPP
counter. An operator cannot tell from it which host did it. The bridged loop was not run: the
lab appliance has no bridge, and `TestLiveL2Guard` covers it.

## 5. TEL-13 RADIUS accounting

**Configuration:** `identity.radius_accounting` with client 10.1.0.10 and
`secret://radius-acct-lab`. The client VM sent the packets with `radclient` (freeradius-utils):

```sh
printf 'User-Name = "bob@lab"\nAcct-Status-Type = Start\nAcct-Session-Id = "lab-1"\nFramed-IP-Address = 10.1.0.10\nClass = "staff"\n' |
  radclient -x 10.1.0.1:1813 acct <secret>
```

- **Start:** Accounting-Response received. The login table had bob@lab at 10.1.0.10, group
  staff (from Class).
- **Wrong secret:** no answer (dropped).
- **Traffic** (HTTP to server:8080, iperf3), after 75 s:
  - `GET /api/v1/analytics/flows?user=bob%40lab` returned the flows with
    `client_user: "bob@lab"`;
  - the sessions had `client_user` bob@lab;
  - `/api/v1/analytics/users` listed bob@lab: 3.9 MB, 8 flows, top app;
  - `/api/v1/analytics/users/bob%40lab` returned the timeline, apps and addresses.
- **Stop:** the login table was empty.

## 6a. IDS-05 EVE end to end (Suricata 8.0.8)

The client sent HTTP to the server, TLS 1.3 to an `openssl s_server` on server:8443 with
SNI lab-tls.example, and a DNS query to the server. The ClickHouse rows checked were
`gencore.{dns,tls,http}_events` on the history database.

- **dns_events:** query `www.lab-dns-check.example`, A, NOERROR (there was no answer, since
  the server runs no DNS).
- **Defect found:**
  - every `tls_events` row was empty: no SNI, version or JA3/JA4. The raw EVE was
    `"tls":{}`;
  - `http_events` had no method or status.

  Suricata's basic TLS record holds only the certificate subject and issuer, which TLS 1.3
  encrypts. Its basic HTTP record has no method, protocol, status or length.
- **Fix (710e23e):** the EVE output asks for the extended tls and http records. The agent
  already maps their fields. Golden files and a test were updated.
- **Verified** with the fixed configuration:
  - tls_events: `sni lab-tls.example, version TLS 1.3, ja3 32e4b881…, ja4
    t13d3013h2_1d37bd780c83_8537cf56674e`;
  - http_events: `host lab-http.example, url /eve-check2, method GET, status 404, bytes_resp
    335`.
- **Alerts:** alerts reached ClickHouse `ids_alerts` through the spool. See checks 1 and 7.
- **Still open in IDS-05:** `fileinfo`.

## 6b. IDS-02 inline IPS over IPv6

**Configuration:**

- addresses fd00:1::1/64 on lan and fd00:2::1/64 on wan;
- client fd00:1::10 and server fd00:2::10, with routes;
- a rule lan → wan, tcp 8083, with Prevent profile `v6-prevent` (`drop_on_severity` 3);
- on the server, `python3 -m http.server 8083 --bind ::` with `plain.txt` and `id.txt`
  (`uid=0(root)…`).

**Defect found:**

- The attack response passed, over IPv6 and IPv4 alike. The alert "GPL ATTACK_RESPONSE id
  check returned root" was recorded as `allowed`, and gencore.rules had 0 drop rules.
- Agent log:

  ```text
  18:11:15 engine configuration applied engine=suricata
  18:11:17 ruleset not installed err="ruleset reload failed, previous ruleset restored: suricata: \"Reload already in progress\""
  ```

- The commit changed suricata.yaml (Suricata reloads on SIGUSR2) and the Prevent profile
  (the rule manager reloads rules). The second reload was refused and taken as a failure. On the
  lab, the yaml differed because the EVE test had edited it by hand. A commit that changes both
  in normal use hits the same race.

**Fix (7575260):** the reload is asked again every 2 s while Suricata says a reload is in
progress (test `TestLiveReloadWaitsWhileSuricataReloads`; it failed without the fix).

**Verified:**

- The same situation (yaml changed by hand, then the Prevent commit): Suricata reloaded at
  18:17:11, and the ruleset was installed at 18:18:02 with 52,863 drop rules.
- Then:
  - IPv6: a normal request passed (`hello6`, 200); the attack response was dropped (curl
    timeout 28); the alert `fd00:2::10 → fd00:1::10 … blocked`;
  - IPv4: the same, alert blocked;
  - gsteer: released 82, dropped 52.

## 7. CAP-01 alert-triggered capture

**Configuration:**

- a capture profile `cap-on-alert` (`on_alert_only`, snaplen 1600);
- a rule lan → wan, tcp 8083, with a Detect profile and that capture profile.

**Traffic:** a clean request (`plain.txt`, local port 47302), then an alerting one (`id.txt`,
port 47314).

**Results:**

- `GET /api/v1/captures?addr=10.1.0.10` had the alerting flow only: `trigger: alert`, 10
  packets, 865 bytes. The clean flow was not kept.
- The pcap (`GET /api/v1/captures/{id}`, 1,049 bytes) holds the whole connection, SYN to final
  ACK, so the packets before the alert came from the window. The payload `uid=0(root)` is in it.
- The alert was in `/api/v1/analytics/alerts` (action `allowed`, Detect mode).

**Finding (minor, not fixed):** the capture list names a session's profile by its index in
the current configuration. Older captures from the feature checks (profile `fc-all`) were
listed as `cap-on-alert`. The segment index should keep the profile name.

## 8a. DP-13 PPPoE WAN on a VLAN uplink

**Server VM:** VLAN 100 on its WAN port, and rp-pppoe `pppoe-server -I wan.100 -L 10.3.0.1
-R 10.3.0.10 -S isp`, CHAP. **Appliance:** VLAN `wan100` (parent wan, id 100), `pppoe0` on
it, `pppoe0` in zone wan, masquerade by `pppoe0`, and no static default route.

**Lab blocker found:** pppd failed with `Couldn't open the /dev/ppp device`. The Debian
cloud kernel (`linux-image-cloud-amd64`, which the lab's base image and `fresh-install.sh`
use) has no PPP modules. Both VMs were switched to `linux-image-amd64`. GencoreOS images use the
full kernel. A Debian install on the cloud kernel cannot use PPPoE, and the installer does not
say so (see the report).

**Defect found:**

- The access concentrator answered every PADI with a PADO, and VPP's trace showed it passed to
  the control tap. pppd still logged `Timeout waiting for PADO packets`.
- The control tap `gc-pppoe` had a random MAC (02:fe:4c:92:b0:82) instead of the uplink's
  (52:54:00:9c:02:03). VPP reports no address for a sub-interface, and pppd drops discovery
  frames not addressed to its own MAC.

**Fix (401442d):** for a sub-interface uplink without an address, the tap takes the parent's
MAC. Unit test `TestUplinkParent`.

**Verified:**

- **Tap and session:** the tap had host MAC 52:54:00:9c:02:03. The session came up as
  `pppoe0`: local 10.3.0.10, peer 10.3.0.1, DNS 10.3.0.1. VPP's encapsulation was
  `…8100 0064 8864…` (VLAN 100).
- **Traffic:** the default route went via `pppoe_session0`. Client to 10.3.0.1 (iperf3): 414
  Mbit/s up and 282 Mbit/s down through the session. The server's ppp0 counters moved both
  ways. The limit is the server VM's kernel pppd, not the data plane.
- **Reconnect:** the access concentrator was killed and restarted 4 times. The session came
  back in 2 s (first time), then 8, 6 and 7 s, with traffic after each (407–418 Mbit/s).
- **Config note:** the lab's masquerade rule names `translate.interface: wan`. With it,
  traffic leaving by PPPoE was translated to the WAN address 10.2.0.1, and replies came back
  around the session. This is correct for that rule; masquerade must name `pppoe0`.

## 8b. FW-13 MAC rule across a lease change

**Configuration:**

- a DHCP server on lan (pool 10.1.0.100–120);
- a MAC object `dev77` = 02:00:00:00:00:77;
- a rule lan → wan tcp 8080 from `dev77` deny, ahead of the allow rule.

The device was a namespace on the client VM with that MAC, using `dhclient`.

- **First lease 10.1.0.100:** the device was blocked on 8080; the client 10.1.0.10 got 200.
- **Lease change:** a reservation of 10.1.0.140 for the MAC (commit), the old lease released
  and the addresses flushed, then a new lease of 10.1.0.140. Probes every 0.5 s from 0.3 s
  after the lease was bound were all refused on 8080. In the same namespace, ping and TCP 22 to
  the server worked, so only the rule's port was blocked.
- **ACL:** the ACL had deny entries for `src 10.1.0.140/32` (and still for 10.1.0.100, while
  VPP's neighbour entry for it lives).
- **Result:** the rule followed the device within 0.3 s; the acceptance limit is 5 s.

## 8c. SEC-04 port scan

`nmap -sS -p- --min-rate 5000` (TCP, all ports) and `nmap -sU --top-ports 100`:

| From | Target | Open |
| --- | --- | --- |
| LAN client | 10.1.0.1, 10.2.0.1 (base configuration) | none (65,535 filtered; UDP open\|filtered) |
| WAN server | 10.2.0.1, 10.1.0.1 | none |
| LAN client, captive portal on | 10.1.0.1 | 80 only; 10.2.0.1:80 answers closed (RST) |
| WAN server, captive portal on | 10.2.0.1, 10.1.0.1 (1–1024, 1194, 8443) | none |
| client's management address | 10.99.0.10 | 22 and 443 only |

The scan from the LAN with the portal on shows 10.2.0.1:80 as "closed", not filtered. The
namespace filter admits TCP 80 on the lan interface for any of the appliance's addresses, and
the kernel answers RST for the one the portal does not listen on. This is a minor information
leak.

## 8d. DPI-09 web categories on real sites

The lab's WAN has no Internet. For this check only, the server VM forwarded and masqueraded
10.2.0.0/24 out of its management link; this was removed afterwards. The client was a
namespace on the client VM (10.1.0.60, default route via the appliance, DNS 1.1.1.1).

- **Configuration:** app object `no-gambling` (`web_categories: [gambling]`), and a rule lan →
  wan with that app, deny. The UT1 list loaded with 95,180 domains
  (`GET /api/v1/security/url-categories`).
- **Results:**

  | Site | Direct from the lab host | Through the appliance, rule on | Rule removed |
  | --- | --- | --- | --- |
  | 888casino.com | 200 | blocked (timeout) | 200 |
  | bet365.com | 403 | blocked (timeout) | 403 |
  | example.com | — | 200 | — |
  | wikipedia.org | — | 200 | — |

- **Record:** `GET /api/v1/analytics/clients/10.1.0.60/web` listed bet365.com and
  888casino.com, category gambling, blocked 1 each, with the client address.
- **pokerstars.com** reset the connection directly as well, so it proves nothing.
- **Not checked:** blocking by the resolver (RPZ). The client did not use the appliance's
  resolver.

## 9. Feature checks with all fixes

```sh
./feature-checks.sh /root/lab-install.conf
```

Three runs, logs in `/root/lab-smoke/results/` on the lab host:

1. **`features-401442d.log`** (agent at 401442d, full kernel, after checks 2–8): 14 passed,
   4 failed.
   - The deny-logging check found no deny session within 2 min. It did not happen again in
     the next two runs and was not explained.
   - The inline IPS check failed: the attack response passed, its alert was "allowed", and
     gsteer dropped 0. The agent log said why:

     ```text
     ruleset not installed … not enough memory to load 53291 rules: about 464 MiB needed, 451 MiB available
     ```

     MemAvailable was 126 MB. The agent's RSS was 633 MB, of which 138 MB was in the IPFIX
     orientation table (heap profile from the support bundle). The table holds few live flows,
     but the port scans of check 8c had filled it, and Go maps never shrink.
   - **Fix (3fedd0e):** the sweep rebuilds the table once it holds under a quarter of its
     peak (test `TestOrientTableCompacts`).
   - **Verified:** after full-port scans, once the flows expired (6 min), the agent's heap was
     85 MB in use with no orientation-table entry, against 310 MB before the fix.
     MemAvailable was 385 MB.
2. **`features-3fedd0e.log`** (with the fix, still on the full kernel): everything passed
   except inline IPS, again "not enough memory", with 303–346 MiB available. The full kernel
   loads 117 modules (73 on the cloud kernel). On this 4 GB VM, VPP, Suricata and the agent leave
   less than the live reload needs: it keeps the running ruleset while loading the new one.
3. **`features-3fedd0e-cloudkernel.log`**: the appliance back on the cloud kernel (as installed
   by `fresh-install.sh`), MemAvailable 1.1 GB after the boot. **All 18 checks passed**:

   | Check | Result |
   | --- | --- |
   | Bandwidth limit | 4.8/4.8 Mbit/s |
   | Shaper | 37.3 Mbit/s |
   | Deny logging | pass |
   | Hairpin NAT | pass |
   | Capture | pcap of 46,878 bytes |
   | Alert blocking and unblock | pass |
   | Inline IPS | attack dropped, alert blocked, gsteer dropped by verdict |
   | VPP main thread | 11 % busy |
