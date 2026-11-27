# engines/ — third-party engines run as separate processes

| Dir | Engine | License boundary | Rendered by | Task |
|---|---|---|---|---|
| suricata/ | Suricata 8 (IDS/IPS) over DPDK memif from gsteer | GPLv2 process | agent (IDS-03) | IDS-01..08 |
| frr/ | FRR (BGP/OSPF/BFD) in the `dataplane` netns via linux-cp | GPLv2 process | agent (ENG-01) | ENG-01 |
| kea/ | Kea DHCPv4/v6 | MPL-2.0 | agent (ENG-02) | ENG-02 |
| unbound/ | Unbound resolver + RPZ filtering + dnstap | BSD-3 | agent (ENG-04) | ENG-04 |
| strongswan/ | strongSwan IKEv2 with vpp-sswan: superseded by VPP's IKEv2 plugin (ADR-0042); not installed | GPLv2 process | — | ENG-03 |

Kea, Unbound and FRR configs are generated in Go by `agent/internal/render` with token whitelists
(ADR-0011); their old text templates were removed. The remaining templates (Suricata, strongSwan)
are reference material until their renderers replace them the same way. Each engine gets: package pin, systemd unit (in `os/`), config template here,
renderer + validator (`suricata -T`, `vtysh -C`, `kea-dhcp4 -t`, `unbound-checkconf`, `swanctl --load-all` dry-run) in the agent.
