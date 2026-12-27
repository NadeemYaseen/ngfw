# ADR-0133: DHCP relay in the data plane (VPP's DHCPv4 relay)

- Status: accepted
- Date: 2026-12-25
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

`network.dhcp.relay` (interfaces and servers) has had a model, validation and a UI (UI-03)
since November, but nothing rendered it (ENG-02). The appliance's DHCP server is Kea, which has
no relay agent. Two places can relay:

- **The data plane.** VPP's dhcp plugin has a DHCPv4 relay ("proxy", `dhcp_proxy_config`) and
  a DHCPv6 relay.
- **A relay process** in the data-plane namespace, which gets the requests by punt through
  linux-cp, as Kea does: ISC `dhcrelay` (end of life with ISC DHCP in 2022), dnsmasq in relay
  mode, or a relay written in Go in the agent.

Industry practice:

- Firewalls whose forwarding plane is their own relay in that plane, per interface: FortiGate,
  Palo Alto, SRX, Cisco.
- Products built on a general-purpose OS run `dhcrelay` or their own daemon: OPNsense, pfSense,
  VyOS.

We forward in VPP, so the first group is our model.

What VPP 26.10's relay does (`src/plugins/dhcp/dhcp4_proxy_node.c`, `dhcp_proxy.c`, read for
this ADR; the points marked *measured* were checked on the dev VPP):

1. **One relay per table, not per interface.** The relay is keyed by the receiving
   interface's FIB. Every interface of that table relays the DHCP requests it receives for the
   appliance (broadcast, or addressed to it).
2. **One relay address per table.** The relayed request leaves with the relay's source address
   as its IP source and as giaddr. The receiving interface's own address goes into the relay
   agent information (option 82), with:
   - sub-option 1, the circuit ID: the interface index;
   - sub-option 5, the link selection (RFC 3527).

   The server's reply goes to that address on UDP 67. VPP finds the client interface by the
   circuit ID and answers the client there.

   *Measured:* Kea 2.6 gave a client on a second relay interface (10.0.4.0/24) an address
   from that subnet, while giaddr was the first interface's 10.0.1.1. So Kea selects the subnet
   by the link selection. Other servers' support for it is unverified. VPP keeps the client's
   source port 68 on the relayed request, and Kea accepts it.
3. **UDP 67 belongs to the relay in every table once any relay exists.** Configuring a relay
   registers UDP ports 67 and 68 with VPP's UDP stack for the whole data plane.
   - Requests in a table without a relay are dropped ("no server"), not punted to Linux.
   - The DHCPv4 port registration is never removed, even when the last relay is deleted. Only
     the DHCPv6 relay unregisters its ports.

   So while VPP relays DHCPv4, Kea's DHCPv4 server gets no requests. After the relay is
   removed, it gets none until VPP restarts.

## Decision

1. **Relay in the data plane**, with VPP's DHCPv4 relay. The relay then follows the data
   plane's tables, ACLs and addresses like any other feature, and needs no second listener
   beside Kea on port 67.
2. **One relay per table of the relay interfaces.**
   - Every IPv4 server in `servers` becomes a relay server in that table, reached in the same
     table.
   - The relay address is the first relay interface's IPv4 address in the table, as a classic
     relay uses its receiving interface. Several relay interfaces share it, and the link
     selection tells the server each client's subnet.
   - The agent owns all of VPP's DHCPv4 relays and reads them back with `dhcp_proxy_dump`.
   - Relay servers are removed before addresses change and added after them. A new relay
     address replaces all of the table's servers, because VPP keeps a table's source from its
     first server.
3. **The relay is limited to the relay interfaces by the firewall.** VPP relays per table, so
   on every other routed interface of a relaying table, the input ACL drops DHCP requests to the
   appliance: UDP 68 → 67, to 255.255.255.255 or to an appliance address. The drop sits ahead of
   the preamble, which otherwise admits DHCP (ADR-0027 §4). The appliance's own DHCP clients
   are unaffected, because their replies go to port 68.

   This is what keeps a neighbour's DHCP broadcast on a cable WAN from being relayed. Without a
   policy there are no ACLs, and every interface of the table relays.
4. **The relay and the DHCPv4 server are not combined.** While `network.dhcp.server` is set,
   the relay is not applied, and the commit warns (`dataplane.dhcp_relay_with_server`). The
   network UI says so next to the relay settings.
   - Turning the relay off and then turning the DHCPv4 server on needs a data-plane restart
     (a reboot) before Kea gets requests again (Context, point 3).
   - DHCPv6 (Kea DHCPv6, ports 546/547) is unaffected.
5. **Refused or reported:**
   - a relay interface that is not a routed data-plane interface, has no IPv4 address, or is
     itself a DHCP client: commit error;
   - IPv6 servers: a warning, because there is no DHCPv6 relay yet.
6. **Renewals.** Clients renew their leases directly with the server, by unicast to it. The
   firewall policy must allow UDP 67 from the relayed zones to the servers. The guide (6.3) and
   the UI note say so.

## Alternatives considered

- **A Go relay in the agent, on the Linux side of linux-cp.** It would be per interface and
  could live beside Kea:
  - device-bound sockets on the relay interfaces;
  - a socket on the relay address for the servers' replies.

  Against it:
  - It shares port 67 with Kea in one namespace, and its bind and conflict rules depend on Kea's
    own socket options.
  - Every relayed packet goes through punt and the TAPs.
  - It is a second DHCP code path to maintain.

  It stays the fallback if the VPP patch below is not accepted.
- **dnsmasq in relay mode.** This would add a dependency (GPL as a separate process, allowed)
  for one function, with the same coexistence questions as the Go relay.
- **ISC dhcrelay.** It is end of life.
- **Patching VPP now.** A carried patch would make the relay per interface: an enable flag per
  interface, and requests on other interfaces passed to punt instead of dropped. It would also
  remove the port registration with the last relay. That would allow relay and server on
  different interfaces. It needs a new API message and a CI rebuild of VPP. It is deferred: the
  limits above are explicit and the customer has no relay today.

## Consequences

- The relay works on the dev VPP: `TestLiveDHCPRelay` runs a dhcpcd client on h1 behind eth1
  and Kea DHCPv4 on h2 behind eth2, under a zone policy that denies by default.
  - Clients on two relay interfaces (h1 on eth1, h4 on eth3) each get an address from their
    own subnet, and h1 gets the router option.
  - Kea sees the relayed requests from 10.0.1.1 with giaddr 10.0.1.1 and option 82.
  - The relay is removed again with the configuration.
- Relay and DHCPv4 server cannot run at the same time. A site that needs both waits for the
  VPP patch (follow-up under ENG-02).
- No DHCPv6 relay yet. VPP has one (`dhcp_proxy_config` with IPv6 addresses); it needs the same
  per-table guard and its own live test.
- The dev VPP image now carries `kea-dhcp4-server` for the live test.

## Addendum 2026-12-26: DHCPv6 relay (ENG-02)

VPP's dhcp plugin relays DHCPv6 in the same way as DHCPv4. It keeps one relay per table and
family, accepts Solicits to ff02::1:2 on every interface of the table, and sends each one to
the server in a Relay-forward (RFC 8415):

- from the configured source address, keeping the client's port 546;
- with the receiving interface's first global address as link-address, by which the server
  picks the subnet;
- with an interface-id option, by which it sends the Relay-reply's message back to the client
  from that interface's global address.

The agent now uses it:

1. **The servers' family decides.** IPv4 servers get the DHCPv4 relay, IPv6 servers the
   DHCPv6 relay (the same `dhcp_proxy_config` call). The source is the first relay interface's
   global IPv6 address in that table. A relay interface without one is warned about and
   relays only DHCPv4. A missing IPv6 address is a warning, not an error, because
   configurations listing an IPv6 server committed while it was only warned about.
2. **The two families are refused separately**, because VPP takes UDP 547 apart from UDP 67.
   The DHCPv6 server on the appliance turns the DHCPv6 relay off (with a warning) and leaves
   the DHCPv4 relay running, and the DHCPv4 server does the same the other way round.
3. **The guard of §2 covers DHCPv6.** On the other interfaces of a table that relays DHCPv6,
   the input ACL drops UDP 546 → 547 to ff02::1:2 and to the appliance's addresses.
4. **Router advertisements:**
   - relay interfaces get the O flag, as DHCPv6 server interfaces do;
   - validation warns (`dhcp.relay6_without_managed_ra`) when a relay interface's
     advertisements do not set the managed flag (mode `dhcpv6` or `assisted`), since clients
     then never ask DHCPv6 for an address.
5. **The read-back decodes by family.** VPP's `dhcp_proxy_details` leaves the addresses'
   family unset, so the agent decodes them by the message's `is_ipv6` (found by the live
   test: the first read-back showed 2001:db8:: as 32.1.13.184).

### Consequences

- **Tested:**
  - `TestLiveDHCPv6Relay` on the dev VPP: dhcpcd on h1 follows the M flag; VPP relays to Kea
    DHCPv6 on h2 behind eth2, under a default-deny zone policy, beside the DHCPv4 relay; h1
    gets a /128 from its own subnet;
  - `TestLiveDHCPRelay` and `TestLiveDHCP6` still pass;
  - unit tests of the compile, the guard, the O flag and the refusal beside the DHCPv6 server.
- **A VPP flaw that shows only in the dev setup:** `dhcpv6-proxy-to-client` keeps a received
  buffer's checksum-offload flag and its old header offsets.
  - When the server's reply arrives with a partial checksum (a veth with TX checksum offload,
    as in the dev containers), af_packet hands the kernel a wrong checksum position and the
    rewritten reply is corrupted.
  - DPDK NICs do not mark received packets for offload, so appliances are not affected. The
    live test turns off TX checksum offload on h2.
  - A carried patch (clear the offload flags in that node) is deferred until a lab run shows
    it on a real path.
- **Still open:** a relay beside the local server of the same family and per-interface
  relaying (both need a VPP patch), and the lab check.

## Addendum 2026-12-27: per-interface relay (ADR-0166)

ADR-0166 supersedes decisions 3 and 4. VPP patch 0016 relays only on the interfaces the agent
names, and hands the requests of the other interfaces to the host stack. So:

- the input-ACL guard is gone;
- the relay runs beside the appliance's own DHCP server of the same family (an interface either
  relays or is served);
- turning the relay off needs no restart before the server gets requests again.
