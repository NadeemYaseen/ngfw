# ADR-0166: Per-interface DHCP relay beside the local DHCP server (VPP patch 0016)

- Status: accepted
- Date: 2026-12-27
- Deciders: Nadeem Yaseen (contractor), pending product-owner review
- Supersedes: ADR-0133 decisions 3 (the input-ACL guard) and 4 (relay or server)

## Context

ADR-0133 relays DHCP with VPP's dhcp plugin, which works per table, not per interface. Once a
table has a relay, every interface of the table relays. While any relay of a family exists,
the plugin holds that family's server port (UDP 67, or 547) for the whole data plane. It drops
requests in tables without a relay, so they never reach Kea through linux-cp. The DHCPv4 port
stays held after the last relay is deleted, until VPP restarts. So ADR-0133 had to:

- guard the other interfaces of a relaying table with an input-ACL drop of DHCP requests;
- refuse the relay while the appliance's own server of the same family was configured;
- tell the administrator to restart the appliance after turning the relay off, before turning
  the DHCPv4 server on.

Firewalls that relay in their forwarding plane relay per interface, with the local DHCP server
on the other interfaces at the same time: FortiGate, Palo Alto, SRX, Cisco. A site with a
central DHCP server for its offices and the appliance's own server for a guest or lab network
is common, so ENG-02 kept this open.

ADR-0133 named the way forward among its alternatives: a carried VPP patch, so that requests on
other interfaces are handed to the host stack instead of being dropped.

## Decision

1. **VPP patch 0016** (`dataplane/patches/0016-dhcp-relay-on-named-interfaces-only.patch`, dhcp
   API 3.1.0):
   - Relay interfaces can be named per family: API `dhcp_proxy_itf_enable_disable` and
     `dhcp_proxy_itf_dump`; CLI `set dhcp proxy relay-interface <if> [ip6] [del]` and
     `show dhcp proxy relay-interfaces`.
   - While no interface of a family is named, nothing changes (upstream behaviour).
   - Once one is, only named interfaces relay. A request received on another interface goes to
     `ip4-punt` or `ip6-punt` from its IP header, as udp-local does for a port nobody claims.
     So linux-cp delivers it to the interface's host device, where Kea listens. It is counted
     as "not a relay interface: punted".
   - With UDP punting on (linux-cp turns it on), a request is also punted rather than dropped
     when no relay of its family is left. That removes the restart after turning the relay off.
   - A deleted interface is no longer named, so a reused interface index does not relay.
2. **The agent names the relay interfaces.** For each family it relays, it names the
   interfaces that relay it (`State.DHCPRelayItfs`, read back with `dhcp_proxy_itf_dump`):
   - named before the table's relay servers are added;
   - unnamed after they are deleted, and before the interface itself goes;
   - named again when the interface is recreated.

   So no other interface relays at any point.
3. **The input-ACL guard is removed** (ADR-0133 §3). VPP no longer relays on the other
   interfaces, and their requests reach the host like any DHCP request to the appliance. Under
   firewall engine v2, stage 1 kept only that guard, so the zoned interfaces now have no
   stage-1 ACL (ADR-0139 §3).
4. **Relay and server run together** (replaces ADR-0133 §4): an interface either relays a family
   or is served for it by the appliance's server. A relay interface that is also a server
   subnet's interface does not relay that family: a warning (`dataplane.dhcp_relay_with_server`)
   on the relay interface, not an error. That way a configuration committed under ADR-0133,
   which could list both, still applies after the upgrade. The network UI keeps its note for
   such an interface; the whole-appliance warnings are gone.
5. **A VPP without the patch** fails a relay change with "VPP patch 0016 missing". A product
   bundle always carries its own VPP build, so this happens only on a development VPP.

## Alternatives considered

- **Keep ADR-0133's limits.** This is not industry practice (Context), and it needs a restart
  after the relay is turned off.
- **A relay in the agent, on the Linux side** (ADR-0133's fallback). It shares port 67 with Kea
  in one namespace, sends every relayed packet through punt and the TAPs, and is a second DHCP
  code path to maintain. The data-plane relay is a small patch to code we already run.
- **Re-register the ports with udp-local as the next node of the other interfaces.** UDP port
  dispatch is global, not per interface, so the decision has to be made in the relay node.
- **Punt by an input ACL instead.** ACLs can permit or drop but cannot steer a packet past the
  UDP port lookup to the host.

## Consequences

- **On the dev VPP**, with the dhcp plugin built out of tree from v26.10 plus 0016:
  - `TestLiveDHCPRelayBesideServer`: eth1 relays to the central Kea DHCPv4 on h2 while the
    appliance's Kea, in the data-plane namespace, serves eth3. Each client gets a lease from
    its own server's pool, and VPP counts eth3's requests as punted. With the relay removed, a
    new eth3 client still gets a lease, without a VPP restart.
  - `TestLiveDHCPv6RelayBesideServer`: the same for DHCPv6.
  - `TestLiveDHCPRelay` and `TestLiveDHCPv6Relay` still pass.
- The bundle's VPP needs the CI rebuild with 0016 before the lab can check it. Until then,
  the live relay tests skip on a VPP without the patch.
- One patch more to carry on VPP upgrades (DP-10). It is small and touches only the dhcp
  plugin. It is to be offered upstream (DP-11).
- An old configuration that names a served interface for relaying now gets a per-interface
  warning, where it used to get a whole-appliance one.
