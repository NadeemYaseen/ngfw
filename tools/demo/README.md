# Demo A: Central manages a VPP firewall, end to end

`demo-a.sh` builds and runs the whole product path on one Linux machine:

- **Gencore Central** on PostgreSQL;
- the real **gencore-agent**, enrolled in Central;
- **VPP 26.10** from our `dataplane.yml` build, in the `tools/vpp-dev` container;
- two test hosts in network namespaces.

```text
 h1  LAN client + web server        VPP firewall (agent-programmed)       h2  "Internet" server
 192.168.10.10 ── eth1 192.168.10.1 [zone lan] | [zone wan] eth2 198.51.100.1 ── 198.51.100.10
                                                                     (no route back to the LAN)
```

## Run it

Requirements: root, Docker, Go, Python 3, curl, and the VPP `.deb` files from a `dataplane.yml`
run. The web UIs are built into the binaries from `web/dist`. `up` builds `web/dist` when Node 22
and pnpm are installed; without them, the API and every demo step still work, but no UI is
served. Tested on a fresh Ubuntu 24.04 VM after installing `docker.io` and Go.

To show the UIs from another machine: `ssh -L 18080:127.0.0.1:18080 -L 18082:127.0.0.1:18082
root@<demo host>`.

```sh
tools/demo/demo-a.sh up ~/vpp-debs   # about 30 s: build, VPP, Central, enrolment, policy push
tools/demo/demo-a.sh traffic         # scripted connections, each marked pass/block against the policy
tools/demo/demo-a.sh rules           # per-rule hit counters from the data plane
tools/demo/demo-a.sh connections     # live NAT'd connections; opens one, closes it, shows it ended
tools/demo/demo-a.sh apps            # TLS (SNI) and HTTP sessions classified by gdpi in VPP; NetFlix blocked by app
tools/demo/demo-a.sh ids             # attacks from the LAN: detected by Suricata, and blocked inline with gsteer
tools/demo/demo-a.sh allow-smtp      # change the policy in Central, push it, show the effect
tools/demo/demo-a.sh block-smtp      # and back
tools/demo/demo-a.sh flows           # flow records exported by the appliance
tools/demo/demo-a.sh status          # Central's view, and the state the agent programmed into VPP
tools/demo/demo-a.sh down            # remove everything
```

Central's UI is at <http://127.0.0.1:18080/> and the appliance UI at <http://127.0.0.1:18082/>.
Both use `admin` / `demo-admin-password-42`. The demo binds everything to 127.0.0.1. Use an SSH
tunnel to show the UIs from another machine.

## What each step shows

1. **`up`: zero-touch onboarding.**
   - An enrolment token comes from Central's API, the agent enrols with it, and the device
     certificate is issued automatically.
   - The appliance then appears as `active` in Central.
   - Central pushes the policy (`demo-policy.py`) as a template. The agent commits it with
     commit-confirmed and programs VPP.
   - `status` then shows applied v1, no drift, the four zone ACLs, and the port forward.
2. **`traffic`: the firewall enforces Central's policy.** All results come from real packets
   through VPP:

   | Connection | Policy | Expected |
   | --- | --- | --- |
   | LAN → internet HTTPS, SSH, ping | LAN to Internet, masqueraded | pass |
   | LAN → internet SMTP | Block outbound SMTP | block |
   | Internet → WAN:80 | Web port forward to 192.168.10.10:80 | pass |
   | Internet → WAN:22 | nothing published | block |
   | Internet → LAN host directly | default deny | block |

   The internet server reports the LAN client's address as 198.51.100.1, the WAN address. That
   proves NAT.
3. **`allow-smtp` / `block-smtp`: central change control.** The template changes in Central and is
   deployed. The appliance applies the new version within two heartbeats (about 20 s, with the
   demo's 10 s heartbeat), and the SMTP check flips. The rule change replaces only the affected
   ACLs, in place.
4. **`flows`: visibility.**
   - VPP flowprobe records go through the agent's collector to the `flows` table.
   - Each connection gives one row per direction, with inside addresses, logical interface
     names and byte counts.
   - The first rows appear about one template interval (20 s) after start-up.

5. **`rules` and `connections`: the firewall's live state (FW-05).**
   - `rules` shows hits per policy rule: connections opened for allow rules, packets dropped
     for deny rules.
   - `connections` lists the live connections through NAT with their translations, port
     forwards included. It opens a long-running connection, closes it from the appliance API,
     and shows that the server stopped receiving.

6. **`apps`: application visibility (Demo B part 1, ADR-0032).**
   - The LAN client opens real TLS sessions with SNI (YouTube, GitHub, Netflix, Zoom) and an
     HTTP request with a Host header.
   - gdpi (nDPI 6.0's LGPL core inside the VPP graph) classifies each flow, for example `TLS.YouTube`,
     category Media.
   - gdpi exports the result over IPFIX. The agent joins it to the flow records, and
     ClickHouse shows app, category and SNI per flow.
   - **Application control (ADR-0034).** With the plugin, the policy Central pushes has
     "Block streaming video" (app object `streaming`: NetFlix) above "LAN to Internet".
     - The NetFlix session gets no answer: gdpi classifies its ClientHello and drops the flow.
     - The other sites answer 200.
     - `show gdpi app-policy` counts the blocked flows, and ClickHouse shows the NetFlix flow
       with verdict `deny`.
     - Without the plugin, the rule is left out of the policy. Otherwise the commit is refused,
       because a deny-by-application rule cannot be enforced without gdpi.
   - Needs the plugin packages next to the VPP .debs at `up`:
     `dataplane/scripts/build-plugins.sh <vpp debs>` writes `gencore-*.deb` to `dataplane/out/`.

7. **`ids`: intrusion detection and prevention (Demo B part 2, ADR-0033, ADR-0035).**
   - The demo policy puts an IPS profile on "LAN to Internet". Its mode depends on the plugin:
     - **With the gsteer plugin** the profile is `ips`. VPP sends each LAN packet's copy to
       Suricata 8.0.8 over a TAP pair, and forwards the original when Suricata passes the copy.
     - **Without it** the profile is `ids`. The agent mirrors the LAN interface into a TAP, and
       Suricata only detects.
   - The LAN client runs three attacks that alert rules match: the sqlmap user agent, a path
     traversal, and TLS to a blocklisted host by SNI. They are detected and pass.
   - **With gsteer**, a web shell request (`/cmd.php`) matches a `drop` rule. It gets no
     answer, and a normal request right after it gets 200. `show gsteer` shows the copies
     sent, the originals released, and the ones dropped.
   - The alerts go over EVE to the agent, then to ClickHouse `ids_alerts` and the UI's Threats
     page.
   - Needs `engines/suricata/build.sh`; put `engines/out/gencore-suricata_*.deb`, and for
     inline mode `gencore-vpp-plugin-gsteer`, next to the VPP .debs at `up`.

## What it does not show yet

- **ClickHouse on CPUs that cannot run it.** `up` starts ClickHouse 25.8.33.6 with the
  `central/migrations/clickhouse` schema, and `flows` then reads `gencore.flows` and the
  `client_stats_1m` view the dashboards use. `GENCORE_DEMO_CLICKHOUSE=http://host:8123` uses an
  existing server instead. ClickHouse needs SSE4.2 and PCLMULQDQ: in a VM with a generic virtual
  CPU (QEMU's default model), set the CPU type to `host`. Without them, rows go to `flowsink.py`,
  which only records the INSERTs.
- **Denied traffic per connection.** Blocked packets are counted per rule (`rules`) but not
  logged per connection. Live connections without NAT are not listed. Both need gfw v2
  (FW-08, ADR-0030).
- **Performance.** af_packet ports in a container, not DPDK on the reference hardware (LAB-01).
- **IPS at speed.** Inline inspection goes through a kernel TAP pair and one af-packet
  capture. The memif and DPDK path is IDS-03 (PERF-04).
