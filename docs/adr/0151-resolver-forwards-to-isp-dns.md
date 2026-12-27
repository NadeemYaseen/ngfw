# ADR-0151: The resolver can forward to the DNS servers the WAN links learned

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0051 (PPPoE WAN client), ADR-0094 (DNS filtering), DP-13 ("the ISP's DNS
  servers for the resolver")

## Context

The appliance's resolver (Unbound) does full recursion from the root servers, unless the
administrator names upstream forwarders. Some sites need the ISP's DNS servers instead:

- ISPs that block or intercept outgoing DNS from customers except to their own resolvers;
- sites whose ISP serves local content (CDN caches, captive services) only through its own
  resolvers;
- PPPoE and DHCP WAN links, where the ISP's servers come with the session or lease and can
  change.

The WAN links already learn these servers:

- **PPPoE:** pppd hands them to the session hook (`DNS1`, `DNS2`), and the agent's PPPoE watcher
  keeps them with the session.
- **DHCP:** VPP's DHCP client keeps option 6 of the lease, and `dhcp_client_dump` reports it
  (`lease.domain_server`, IPv4 only; checked in the v26.10 source).

How others handle it: pfSense and OPNsense have a setting to use the DNS servers learned on
the WAN (DHCP or PPP) for their resolver, off by default in resolver mode. Home routers forward
to the ISP by default.

Unbound can change its root forwarders at run time through its control socket (`forward addr
...`, `forward off`, and `forward` alone to read them back). This was checked on Unbound 1.26
with the plain protocol over the unix socket (`UBCT1 <command>`). A change through the socket
keeps the cache and needs no restart, and a restart forgets it.

## Decision

1. **`network.dns.resolver.isp_dns`** (default off): with no `upstreams`, the resolver forwards
   to the DNS servers that the WAN links learned. With `upstreams` set, the setting is
   ignored, and validation warns about it.
2. **The servers are the union of:**
   - the DNS servers of every established PPPoE session;
   - the DNS servers of every bound DHCP client lease.

   Addresses that are unspecified, loopback or link-local are left out, and the list is sorted.
3. **The agent applies them at run time:**
   - Every 15 s, it compares the forwarders Unbound reports with the learned list, and sets
     them through the control socket when they differ.
   - PPPoE sessions come from the session watcher as pppd reports them. DHCP leases come from
     the renderer's last read-back of VPP, which the drift check repeats every minute by
     default, so a changed lease reaches the resolver within about a minute.
   - With nothing learned, it sets `forward off`, so the resolver recurses as without the
     setting.
   - The same check repairs a restart of Unbound, which drops run-time forwarders.
   - The configuration file is not rewritten: a lease renewal or a redial does not restart the
     resolver or empty its cache.
4. **DNSSEC validation stays on.** An ISP resolver that strips DNSSEC records makes signed
   names fail to validate, as with any configured forwarder. The guide says so.

## Consequences

- Sites behind ISPs that filter DNS work without typing the ISP's addresses, and keep working
  when a redial or a lease brings new ones.
- Forwarding has no fallback to recursion: when the ISP's servers do not answer, names do not
  resolve. That is the same as configured upstreams.
- With several WAN links, the resolver can send a query to another link's ISP. Many ISP
  resolvers refuse queries from outside their network, and Unbound then moves to the next
  server. Pinning forwarders to their link is not done.
- DHCPv6 and router-advertised DNS servers (RDNSS) are not included: VPP's DHCPv6 client does
  not report them.

## Alternatives considered

- **Write the servers into `unbound.conf` and restart:** this is simple, but every redial or
  lease change restarts the resolver and empties its cache.
- **Always forward to the ISP when a link learns servers:** this would change the behaviour of
  every existing installation. Recursion stays the default.
