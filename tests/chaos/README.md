# Chaos tests of the lab appliance (QA-05)

The suite breaks one thing at a time on the installed lab appliance and checks that it
recovers by itself. It runs on the lab host against the KVM lab (`tools/lab`), after
`fresh-install.sh` or `upgrade-test.sh`:

```sh
tar -C tools/lab -cf - . | ssh root@<lab host> 'tar -C /root/lab-smoke -xf -'
ssh root@<lab host> mkdir -p /root/lab-smoke/chaos
tar -C tests/chaos -cf - . | ssh root@<lab host> 'tar -C /root/lab-smoke/chaos -xf -'
ssh root@<lab host> 'cd /root/lab-smoke && ./lab.sh chaos /root/lab-install.conf [case ...]'
./lab.sh chaos /root/lab-install.conf --list     # the cases
```

The admin password comes from `ADMIN_PASSWORD` in the install.conf. Results go to
`results/chaos-<UTC time>/` on the lab host: `summary.tsv`, one `<case>.checks` file per case
(PASS/FAIL/INFO lines), the raw probe logs, and `observe.jsonl` (what the appliance reported).
The exit status is non-zero when a case fails.

## Set-up and measurement

- **Chaos configuration.** The suite takes the running configuration and adds what makes every
  service run: a DHCP server and the resolver on lan, a WAN link monitor (multi-WAN link
  `isp1`) instead of the static default route, and a rule that sends ICMP to the server's
  first address through an inline IPS profile (`chaos-prevent`). It commits that, and commits
  the original configuration again at the end, also after a failure (`chaoslib.py config`).
- **Probes.** Two pings from the client every 200 ms: to the server's first address (crosses
  Suricata inline) and to a second address the suite adds on the server (not inspected). The
  longest outage is the longest gap between two replies, less one interval
  (`chaoslib.py ping`).
- **Reports.** `observe.py` polls `GET /api/v1/system/health` every second and listens to the
  event stream (`GET /api/v1/events`), with the lab host's clock (`chaoslib.py window`).
- **No lost configuration.** The SHA-256 of the running configuration before and after.
- **Data plane reprogrammed.** A fingerprint of VPP's programmed state before and after:
  interface addresses, NAT44 interfaces and the ACLs (`vppctl`), up to 60 s after the case.
- **Restart time.** The appliance polls the unit's main PID every 100 ms after the kill.

## Cases

| Case | What it breaks | What must happen | How it is measured |
| --- | --- | --- | --- |
| `kill-agent` | `kill -9` of gencore-agent | systemd restarts it within 15 s; forwarding never stops (outage ≤ 0.6 s); health unreachable, then ready; configuration and VPP state unchanged | new PID; probes; observer |
| `kill-vpp` | `kill -9` of VPP | systemd restarts VPP; the agent stays up, reports `vpp.state` and reprograms VPP; forwarding back within 30 s; health reports the fault and recovers | new PID; probes; observer; VPP fingerprint |
| `kill-suricata` | `kill -9` of Suricata, fail-open (default, ADR-0035) | restarted within 30 s; inline-inspected traffic passes uninspected meanwhile (outage ≤ 1 s); health `inspection` reports fail-open, then ready | probes (inspected probe); observer |
| `kill-suricata-closed` | the same with `security.ips_fail_closed` | inspected traffic is dropped until Suricata is back; uninspected traffic goes on; health says fail-closed | the inspected probe must lose packets, the other must not |
| `kill-capd` | `kill -9` of the capture writer | restarted within 10 s; no effect on forwarding | new PID; probes |
| `kill-kea` | `kill -9` of kea-dhcp4-server | restarted within 15 s; a new DHCP lease afterwards; health `services` reports it while down | new PID; dhclient in a namespace on the client |
| `kill-unbound` | `kill -9` of Unbound | restarted within 15 s; the resolver answers afterwards | new PID; `dig @10.1.0.1 localhost` |
| `link-lan` | the LAN port's link down for 10 s (`virsh domif-setlink`, a pulled cable) | VPP sees the link down and up; forwarding within 5 s of link up; events `interface.link_down` and `interface.link_up`; configuration unchanged | probe outage minus the time the link was down; observer |
| `link-wan` | the same on the WAN port | as `link-lan`, and the WAN monitor reports `wan.link_down` and `wan.link_up` | as above |
| `disk-full` | the root file system (data directory) filled to 100 % by root | forwarding goes on; the `disk` check fails; a commit is refused and the running configuration stays intact; the agent survives `kill -9` on the full disk; after freeing, health is ready and a commit applies | probes; commit result; configuration hash; observer |
| `clock-forward`, `clock-back` | the wall clock set 1 h ahead / behind (NTP off meanwhile) | forwarding goes on; the API keeps answering with the same token; login and commits work; health ready at the end (the `services` check reports timesyncd stopped while NTP is off) | probes; API calls; observer |
| `reboot-commit` | a power cut (`virsh reset`) 0.3 s and 1.5 s after a commit is sent | the appliance boots and is ready; the running configuration is the old or the new one, never a mix; forwarding; the audit chain verifies | readiness time; configuration hash against both; ping; `GET /api/v1/system/audit/verify` |

Not covered: kills of FRR, strongSwan, OpenVPN, the captive portal and the PPPoE units (the
chaos configuration does not run them; their units have `Restart=always` and the `services`
health check covers them when the configuration enables them), and HA failover (two
appliances, see `docs/lab/2026-12-24-chaos.md`).
