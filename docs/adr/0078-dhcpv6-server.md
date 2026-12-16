# ADR-0078: DHCPv6 server with Kea, driven by the router advertisement mode

- Status: accepted
- Date: 2026-12-16
- Deciders: Claude (contractor team); delivery plan M1 (DP-06 L3 features)

## Context

ADR-0074 gave LAN clients IPv6 through router advertisements: SLAAC addresses, the default
router and DNS servers (RDNSS, RFC 8106). That covers every current client OS, but not these
needs, which enterprise networks have and every firewall in the class meets:

- **Managed addressing:** addresses handed out and recorded by the network (audit, the
  device-to-address bindings of FW-13), not chosen by the host. SLAAC addresses with privacy
  extensions (RFC 8981) change daily and are known only from neighbor tables.
- **Fixed addresses** for servers and printers that do not use static configuration.
- **DNS settings for clients that do not read RDNSS:** Windows before 10 1703, and some embedded
  stacks, only ask DHCPv6 (stateless DHCPv6, RFC 8415 §6.1, the O flag).

Industry practice (OPNsense, pfSense, Fortinet, Palo Alto, MikroTik, Cisco IOS) puts the choice
in the router advertisement's flags: M (managed) sends clients to DHCPv6 for addresses, O for
other settings, and each prefix's A (autonomous) flag allows SLAAC. OPNsense and pfSense name the
combinations "Unmanaged", "Managed", "Assisted" and "Stateless". The DHCPv4 server is already Kea
(ENG-02) in the data-plane namespace.

Android does not implement stateful DHCPv6 (its own documented choice, unverified for future
releases): on a managed-only network it gets no address. Networks with Android devices use SLAAC
or "assisted".

## Decision

1. **Kea's DHCPv6 server** (`kea-dhcp6`, Debian's `kea-dhcp6-server`, MPL-2.0, already registered
   with Kea) runs in the data-plane namespace beside the DHCPv4 server, as its own systemd unit,
   started only when `network.dhcp.server6` has subnets. It binds the interfaces' linux-cp devices;
   VPP punts the clients' Solicits to ff02::1:2 through linux-cp (checked live under a
   deny-by-default zone policy, `TestLiveDHCP6`). The namespace filter exposes UDP 547 on the
   served interfaces (ADR-0068).
2. **Configuration:** `network.dhcp.server6.subnets[]`, one per interface: subnet (the
   interface's prefix, usually its /64), pools (ranges), DNS servers (default: the interface's
   address when the resolver listens there, as for DHCPv4), search domains, lease time (valid
   lifetime; preferred = 5/8 of it, T1 = 1/2 and T2 = 4/5 of preferred), and reservations by
   **DUID** (DHCPv6 identifies clients by DUID, RFC 8415 §11; a MAC is not reliably known).
3. **The router advertisement mode decides who asks for what:**

   | `router_advertisements[].mode` | M | A on /64 prefixes | Clients' addresses |
   | --- | --- | --- | --- |
   | `slaac` (default) | 0 | 1 | SLAAC |
   | `router-only` | 0 | 0 | static |
   | `dhcpv6` | 1 | 0 | DHCPv6 only |
   | `assisted` | 1 | 1 | SLAAC and DHCPv6 |

   The O flag is set whenever the interface has a DHCPv6 subnet (and with M, as RFC 4861
   implies): clients may then ask for DNS settings in every mode. Modes `dhcpv6` and `assisted`
   need a DHCPv6 subnet on the interface (validation `ra.no_dhcp6`); a DHCPv6 subnet without a
   managed mode is allowed (stateless service and reservations for clients that ask) and the UI
   says that clients will not ask it for addresses.
4. **Kea's settings the renderer fixes:** the lease file `/var/lib/kea/kea-leases6.csv` (Kea 2.6
   refuses lease files outside `/var/lib/kea`), the control socket `/run/kea/kea6-ctrl-socket`
   with the `lease_cmds` hook (the agent lists leases with `lease6-get-all`), syslog logging, and
   **socket retries** (`service-sockets-max-retries` 720 every 5 s): a linux-cp device's
   link-local address is tentative for a second or two after it appears, Kea's bind fails then,
   and by default it never tries again (seen in the live test).
5. **Leases** appear in Network › DHCP › Active leases with the v4 leases (DUID and, when Kea
   learned it, the MAC); a lease can be made a reservation by its DUID. Leases with a MAC feed
   the device tracker (FW-13) like DHCPv4 leases.

## Alternatives considered

- **Stateless DHCPv6 in the agent (O flag only, no server):** answers Information-requests with
  DNS settings, small and dependency-free. Rejected: it does not cover managed addresses or fixed
  addresses, and Kea is already shipped and run for DHCPv4.
- **dnsmasq** (RA and DHCPv6 in one process): GPL as a separate process would be allowed, but a
  second DHCP implementation beside Kea, and our RA sender (ADR-0074) already exists.
- **VPP's DHCPv6 proxy or server:** VPP has a DHCPv6 relay (proxy) and client, no server.
- **Reservations by MAC:** Kea can match `hw-address` for DHCPv6 only when it can learn it (from
  the client's DUID-LL/LLT or a relay's option 79); unreliable for DUID-EN and DUID-UUID clients.
  The UI shows the MAC where known, the reservation uses the DUID.

## Consequences

- LAN clients can be given managed, recorded IPv6 addresses and fixed addresses; DNS settings
  reach clients that only use DHCPv6.
- One more unit in the data-plane namespace (`kea-dhcp6-server`), off unless configured; its
  AppArmor local override lets the agent validate a staged configuration (`kea-dhcp6 -t`).
- Android clients on a `dhcpv6`-mode interface get no IPv6 address: the UI says so beside the
  mode; `assisted` is the setting for mixed networks.
- Follow-up (DP-06): **prefix delegation from the ISP** (DHCPv6-PD client on the WAN, LAN
  prefixes that follow it) is a separate decision with IPv6 WAN autoconfiguration; DHCPv6 subnets
  on delegated prefixes come with it.
