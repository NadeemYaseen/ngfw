# ADR-0043: FQDN address objects

- Status: accepted
- Date: 2026-11-27
- Deciders: Claude (owner direction: "focus on building the product")

## Context

Rules often name destinations by host name: a backup service, a vendor's update server, a
partner portal. The policy model has had `fqdn` address objects since FW-01. The compiler
refused them (FW-04).

Industry practice (FortiGate FQDN addresses, pfSense aliases, Palo Alto FQDN objects):

- the firewall resolves names itself, periodically;
- it puts the answers into the rule's address set;
- it keeps recently seen answers for a while, because CDNs rotate DNS answers and an open
  connection must keep matching its rule.

Clients and the firewall can still get different answers from the same CDN. Vendors accept
this limitation and document it.

## Decision

1. **Resolution.** The agent resolves the host names of the running configuration's FQDN
   objects with the system resolver, through the management network.
   - It resolves every minute.
   - It keeps each address 15 minutes after the name last returned it.
   - A name not resolved before is resolved synchronously when a commit compiles it (3 s
     timeout).
   - A failed name is retried after a minute.
2. **Compile.** An FQDN object compiles to the host prefixes of its addresses (IPv4 and IPv6).
   A rule whose FQDN object has no address yet matches nothing for that object. A warning
   (`dataplane.fqdn_unresolved`) says so.
3. **Updates.** When an address set changes, the agent recompiles and reconciles the running
   configuration. Only the ACL entries that changed are replaced (atomic ACL replace,
   ADR-0027).
4. **Country objects** (`geo`) stay unsupported. A country can be tens of thousands of prefixes
   (unverified for DB-IP Lite), too many for ACLs. They need a prefix-set mechanism (a FIB-based
   classifier or an ACL plugin extension), a later decision.

## Alternatives considered

- **DNS snooping** (learn answers from clients' DNS traffic through the appliance's resolver).
  The rule then follows exactly what clients were told. More precise, but it needs the resolver
  in the path and per-answer ACL updates. Revisit with the Unbound integration (ENG-04).
- **Resolving through the appliance's own Unbound.** Same answers as LAN clients that use it.
  Considered for when Unbound runs on every appliance.

## Consequences

- Rules can allow or deny by host name.
- Verified on the KVM lab:
  - a deny rule for a host name blocks it, and other traffic passes;
  - changing the name's address updates the ACLs within a minute and keeps the old address.
- A name with many rotating answers (large CDNs) is only approximately enforced. Documented in
  the guide.

## Addendum 2026-11-27: country objects

Country (`geo`) address objects are now supported, superseding decision 4. Measured first, on
DB-IP Lite 2026-11:

| Country | Prefixes | of which IPv4 |
| --- | --- | --- |
| China | 15,189 | 8,161 |
| Russia | 23,054 | 12,902 |
| North Korea | 457 | 14 |
| Iran | 3,076 | 2,036 |
| USA | 271,881 | 151,405 |

The usual blocking sets come to tens of thousands of entries. The ACL plugin's tuple-merge
matching groups them by mask, so they are workable. Large countries are not.

- **Data.** A country object compiles to the country's CIDR prefixes from the DB-IP Lite data
  (TEL-08, `gencore-agent geoip-update`). The data is shared with flow enrichment and reloaded
  hourly when the files change; a reload recompiles the firewall.
- **Compile.** Normalising prefix sets is now O(n log n): 40 001 prefixes compile in about
  80 ms in the unit test.
- **No data.** Without GeoIP data, a rule naming a country is refused. A deny rule must never
  silently do nothing.
- **Lab** (VPP 26.10, nested VM):
  - a "lan → wan, destination China, deny" rule installs 8 173 entries in the WAN output ACL,
    and the commit took 20 s, the same as other commits;
  - new TCP connections to a Chinese address are dropped, while others pass;
  - connections established before the rule continue until idle (ACL sessions), as on most
    firewalls.
- **Not measured:** forwarding throughput with large ACLs; to do on hardware.
- **Limits:**
  - rules govern forwarded traffic, not traffic to the appliance itself (VPN listeners), which
    the ACL preamble admits;
  - blocking very large countries (US, DE) is impractical at this size.
