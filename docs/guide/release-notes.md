# Gencore NGFW release notes

## 0.0.5 (January 2027)

IPDR: find out which subscriber used a public address at a time, and answer such requests with
cases and signed reports, in the appliance and in Gencore Central.

### Updating

Run the new bundle's installer with `--upgrade` (guide 10.5); from 0.0.3 or 0.0.4,
`sudo gencore-upgrade <bundle>` also works. Traffic stops for about a minute. If 0.0.5 does not
become ready, the previous release is put back by itself; `sudo gencore-rollback` does it later.

This release is not signed with Gencore's release key yet: check the bundle against the SHA-256
checksum that comes with it before installing.

### Changed behaviour

- **Operators and auditors can no longer see the NAT log.** It is personal data, and looking up
  subscribers is now the work of administrators and of the new role *ipdr*. Give that role to the
  people who answer such requests. API keys with the role operator or auditor are affected too.

### What is new

- **New: IPDR** (guide 9.6): lookups by public address, port and time, by inside or IPv6 address,
  subscriber, device or server. Requests can be pasted as they arrived. Answers list everyone who
  fits, say how sure they are, and say when records may be missing.
- **New: cases and signed reports**: each search belongs to a case or has a written reason.
- **New: an IPDR portal** with its own sign-in (`/ipdr/login`) for people who should see nothing
  else of the appliance.
- **New: login history**: logins and DHCP leases are kept for a year (can be changed).
- **New in Gencore Central** (guide 10.16): the same over all appliances of a tenant, and over
  MikroTik, Juniper and other routers.

### Fixed

- **An update no longer shortens how long records are kept.** Until now an update set flow
  records, sessions and the NAT log back to the periods of the installation. Where a longer
  period had been set in the web interface, older records could be deleted during the update.
  Updates to 0.0.5 and later keep the longer period.
- **The IDS/IPS no longer runs without rules after a restart.** When Suricata started while the
  appliance was still checking a newly downloaded ruleset, it kept running with the previous
  one, which is empty on a new appliance, until the rules next changed. It now loads the new
  rules as soon as it answers.

### Known limits

- The history begins with this update: for earlier times, answers often give the inside address
  without the subscriber.
- Cases are not in the configuration backup: download the archive (IPDR › Settings).
- Each node of a high-availability pair holds only its own records.

### Not yet verified

- On the appliance at your site (VMware).
- With real MikroTik and Juniper routers; tested with simulated ones.

## 0.0.4 (December 2026)

TLS inspection: the appliance can decrypt the HTTPS of the clients you choose, so the full
address of each page is known and logged, and the IDS/IPS inspects what was decrypted. The
update keeps your configuration, accounts and history; TLS inspection stays off until you turn
it on.

### Updating

From 0.0.3 or 0.0.2, run the new bundle's installer with `--upgrade` (guide 10.5); from 0.0.3,
`sudo gencore-upgrade <bundle>` also works. Traffic stops for about a minute. If 0.0.4 does not become
ready, the previous release is put back by itself; `sudo gencore-rollback` does it later. An
appliance still on 0.0.2 gets everything 0.0.3 brought as well: read the 0.0.3 notes below,
in particular the upgrade notes on management access and on encrypted secrets.

This release is not signed with Gencore's release key yet: check the bundle against the
SHA-256 checksum that comes with it before installing.

### What is new

- **New: TLS inspection** (Policy › TLS inspection; guide 7.6). For the clients you list, the
  appliance decrypts HTTPS with certificates signed by its own inspection CA, which the clients
  install, or by your enterprise sub-CA. It checks each real site's certificate as a browser
  would and shows a block page for an invalid one.
  - Logged: each inspected connection and each decrypted request (method, address, status,
    size). By default only the site's address is logged; full URLs only when you turn them on.
  - Never decrypted: banking and financial sites (or the categories you choose), the domains
    you list, clients you exclude, connections without a site name. Apps that refuse the
    appliance's certificate are let through undecrypted for an hour.
  - QUIC (HTTP/3) of inspected clients is blocked by default, so browsers use HTTPS over TCP.
  - While the proxy is down, the inspected clients' HTTPS passes uninspected (the default) or is
    dropped.
  - IPv4 and IPv6. You must confirm that users are informed before it can be turned on.
- **New: the IDS/IPS inspects decrypted HTTPS** (guide 7.6). When an allow rule with an IPS
  profile has the inspected clients' zone as its source, each decrypted request and response
  also goes to Suricata, so its HTTP rules and file hashes work on HTTPS. Such alerts carry
  the source `tls-inspection`; a drop rule that matches ends the connection.

### Known limits

- The IDS/IPS inspects the decrypted copy just after each exchange, not inline: a drop rule
  ends the connection after the request that matched. Not with the memif IPS transport.
- Decrypted connections are not carried over to the other node of an HA pair; after a failover
  the browser reconnects.
- On a 2-vCPU lab virtual machine, with the IDS/IPS inspecting: about 3.2 Gbit/s decrypted and
  470 new decrypted connections a second. Not measured on hardware.
- Full speed needs source NAT on the Internet link (most have it). IPv6 HTTPS is slower; see
  guide 7.6.

### Not yet verified

- On the appliance at your site (VMware), and on physical network cards.
- Copy drops under heavy load (the copy to the IDS/IPS is skipped rather than slowing traffic
  down; how often that happens under load was not measured).

## 0.0.3 (December 2026)

The third release for your site. The update keeps your configuration, accounts and history.

### Updating from 0.0.2

Run the new bundle's installer with `--upgrade`, as section 10.5 of the guide shows. It reads
the settings 0.0.2 saved, so the answers are not asked again. Traffic stops for about a minute.
If the installer asks for a reboot, reboot when convenient. If 0.0.3 does not become ready, the
installer puts 0.0.2 back by itself; `sudo gencore-rollback` does it later.

The two changes made by hand to 0.0.2's installer at your site are part of this release; nothing
needs patching. The update from such a hand-patched 0.0.2 was tested on a VMware-like virtual
machine (VMXNET3 cards, a virtual IOMMU).

This release is not signed yet: check the bundle against the SHA-256 checksum that comes with
it before installing.

### What is new and fixed

- **Fixed: NVIDIA/Mellanox ConnectX data ports did not come up.** The installer bound every data
  port to vfio-pci, which ConnectX cards cannot use with the data plane's driver. Their ports now
  stay on the kernel's `mlx5_core` driver, which the data plane's driver shares; they need no
  IOMMU. Not yet tested by Gencore on a ConnectX card.
- **New: a threat feed of Tor exit addresses.** Name a threat feed `tor-exits` and leave its URL
  empty: its list comes with Gencore's signed updates, from the Tor Project's exit lists (CC0),
  refreshed hourly. Use it in a rule like any threat feed, for example to keep anonymised
  connections away from a published server. Threat feeds also read Tor exit lists in TorDNSEL
  format from a URL.
- **New: the HA connection sync scales to large tables (ADR-0180).** The active node now asks
  the data plane only for the connections that are new since the last second. It sends the
  refresh of all connections in slices over 30 s instead of all at once, and in a compact form
  about a quarter of the size. A pair with millions of connections no longer overloads the data
  plane. NAT sessions are synced the same way (VPP patch 0021). Measured on Gencore's
  development data plane, not yet on a pair with a large table (unverified).
- **New: `gencore-agent nics` shows whether a machine's network cards can be data ports.** Run
  it from the bundle's `bin/` before installing: it lists each card, how the data plane will use
  it, and whether Gencore has tested it. A card without a DPDK driver now falls back to AF_XDP
  with a warning instead of failing during installation. The list of cards is in the new
  hardware compatibility page.
- **Fixed: routes learned over an interface stayed in the data plane after the interface was
  removed.** When an interface that BGP or OSPF routes used left the configuration (a VLAN or
  port taken out, for example), the data plane kept those routes as unreachable entries, so
  traffic to the networks behind them was dropped instead of following another route, until
  the data plane restarted. The routes now leave with the interface.
- **Fixed: on a bridge whose zone denies intra-zone traffic, hosts could not reach the bridge.**
  Pings and connections from hosts on a bridge to the bridge's own address got no answer, and
  new connections routed into the bridge (a port forward to a host on it, for example) were
  dropped, when the bridge's zone had the intra-zone action deny. The appliance's packets into
  the bridge were judged a second time as if they came from the bridge (ADR-0176).
- **Fixed: clients that took their address from the appliance had no device on their page.**
  Clients › Devices listed them without an address, so their client page showed no DHCP host
  name, fingerprint or OS. The data plane does not see the replies of the appliance's own DHCP
  server. A device's address now also comes from the address its request asks for. Also fixed:
  a DNS answer or DHCP message could reach the analytics minutes late on a quiet network, and
  only when other traffic followed on the same data-plane core. Linux devices that use
  systemd-networkd or BusyBox udhcpc are now recognised from their DHCP request.
- **Fixed: removing the last DNS filter could not be committed.** With the appliance's resolver
  on, a commit that removed the last RPZ feed (or, now, the last web category the resolver
  blocks) failed with "reload unbound.service", and the previous configuration stayed. The
  resolver is now restarted for such a change, for about a second.
- **Fixed: captured IPv6 connections had no addresses.** Diagnostics › Captured sessions listed
  them with the address 0.0.0.0, and a search by an IPv6 address found nothing. They now show
  their addresses and ports and are found by either address. The packets were always kept;
  connections captured before the update keep the old listing.
- **New: the DHCP relay runs beside the appliance's own DHCP server.** The data plane now relays
  only on the interfaces you choose for the relay, and the appliance's DHCPv4 and DHCPv6
  servers answer on the others. Before, the relay was not applied while a server of the same
  family was configured, and turning the relay off needed a restart before the server got
  requests again. An interface that is both relayed and served is served, with a warning.
- Fixed: on virtual appliances, intrusion detection without inline inspection could miss
  parts of TCP connections (large segments from the virtual NIC never reached Suricata or
  Zeek). The mirror interface is recreated on the first commit after the update.
- Gencore Central can buffer telemetry in NATS JetStream before ClickHouse. Appliances are
  answered at once, and a ClickHouse outage no longer makes them retry (Helm `ingest.nats`,
  ADR-0164).
- Flow records, DHCP and DNS records and captures of a connection the gfw v2 engine judged now
  carry the firewall's session id, so they match the session table.
- Gencore Central can deploy a group's configuration in stages: a canary share of the devices
  first, the rest only after they applied it. A failure or rollback pauses the rollout (admin
  guide 10.11).
- Policy packages can share address, service and application objects and schedules through
  object libraries: an object is changed once for every package (admin guide 10.12).
- Policy packages can be edited in Gencore Central with the same rule, zone, object, NAT and
  WAN route forms as on the appliance (admin guide 10.13).
- Gencore Central can keep release files in an S3-compatible bucket instead of a shared
  volume.

- Gencore Central asks administrators to confirm their identity before a downgrade rollout,
  creating an API token or changing an identity provider, if they signed in more than five
  minutes ago (admin guide 10.14). API tokens are not affected.

- The appliance agent no longer runs as root. It runs as its own system user, `gencore-agent`,
  with one capability (the web UI's port 443). A small helper service, `gencore-privd`, does the
  few privileged steps for it: writing the engines' configuration files, starting and stopping
  their services, opening sockets in the data plane and running a fixed list of commands. The
  packet capture writer runs as the same user. The upgrade hands the agent's data over to its
  user once. For diagnosis, `AGENT_PRIVSEP=off` in `install.conf` runs the agent as root as
  before.
- Suricata runs in a restricted sandbox. It keeps only the four privileges it needs to capture
  packets and hand alerts to the agent, cannot change the system's files or load kernel
  modules, and no longer enters the data plane's network through a root helper. Its package
  is updated to 8.0.8-2.

- Appliances managed by Gencore Central receive a deployed configuration, licence, secret or
  update offer within seconds instead of at their next heartbeat (up to a minute by default).
  Each appliance keeps one more HTTPS connection open to Central's device port.

- The bundle carries a documentation site (`docs/site/index.html`): the guide, release notes,
  features, and a readable reference of the appliance and Central APIs.

- Web categories for reports only (Policy › Objects › Web categories): web activity and
  reports name sites' categories without a rule blocking them; a common set adds 23 at once.

- Captured sessions keep the name of the capture profile they were captured under, even after
  profiles are added, removed or renamed. Captures made before this release are still listed by
  the current profile at their position.

- Saved views of Sessions and Flow records are kept on the appliance for each administrator,
  so they are there in any browser.

- Clients show their maker from the MAC address (IEEE's register), on the client page and in
  the Clients list's device column.

- **Clients › Web** shows the sites all clients visited, with their categories, clients, users
  and traffic over up to 12 months, and which clients visited a given site.

- Traffic records cover IPv6 connections as well as IPv4 ones.

- The DNS resolver logs what its filtering feeds and web categories blocked, per client
  (Network › DNS resolver, and each client's page).

- Groups from Active Directory or LDAP: rules can name directory groups, and the captive portal
  and the OpenVPN server accept directory passwords (Policy › Users › Directory).

- The DNS resolver can use the ISP's DNS servers learned on PPPoE and DHCP WAN links, and
  follows them when they change (Network › DNS resolver).

- The client page lists the files a client downloaded or sent in clear text (name, type, size
  and SHA-256). The intrusion detection now inspects up to 100 KiB of each HTTP body, not 4 KiB.

- The client page lists the e-mail a client sent over unencrypted SMTP (sender, recipients,
  subject, attachment names), read by the intrusion detection.

- Domain threat feeds: a feed of type *Domains* (a domain list, hosts file or Adblock list)
  becomes the web category `feed-<name>`, which a deny rule blocks by TLS name, HTTP host and
  DNS.

- DNS filtering feeds (RPZ) can apply to some policy zones only, such as a blocklist for the
  guest network: add `zones=guest` to the feed's line on the DNS page.

- **Fixed: a bandwidth limit or DSCP mark on an application rule also hit other traffic.**
  Until the appliance had recognised a connection's application, the connection was limited
  and marked as if it were that application, so with "YouTube at 2 Mbit/s" every new connection
  of the same zones started inside YouTube's budget. A connection now gets its limit and mark
  once its application is known.
- **New: BFD for OSPF.** An OSPF area can use fast failure detection: a broken path to a
  neighbor is noticed in about a second and a half instead of the dead interval (40 seconds by
  default), and its routes are withdrawn. The routing status shows each OSPF neighbor's BFD
  state. The neighbors must enable BFD too.
- **New: the DHCP relay relays DHCPv6.** Add IPv6 addresses to the relay's servers and the
  appliance relays the clients' DHCPv6 requests to them, from each client interface's global
  IPv6 address. Set the interface's router advertisements to mode DHCPv6 or assisted so that
  clients ask. The DHCPv4 relay now also keeps running beside a DHCPv6 server on the
  appliance, and the other way round.
- **Improved: an HA node that comes back waits for the connections before it takes over
  again.** A primary node that restarted took its virtual addresses back at once, before the
  other node had sent it the connections opened meanwhile, so those broke. It now waits until
  it has them (about a second, at most a minute), and the HA page shows "Waiting for the
  peer's connections" meanwhile.
- **Fixed: HA, CGNAT and LLDP did nothing on an installed appliance.** The installer did not
  load VPP's VRRP, det44 and LLDP plugins: an HA pair never elected an active node ("the data
  plane has no virtual routers"), CGNAT rules could not be applied, and no LLDP neighbours were
  shown. The development data plane loads them, so the automated tests passed; the first
  two-appliance lab run found it. The installer now loads every plugin the agent uses, and a
  test checks the two lists against each other.
- **New: NAT64 with DNS64.** A NAT64 rule lets the IPv6-only clients of a zone reach IPv4
  servers, at addresses in the NAT64 prefix (64:ff9b::/96 by default, or a prefix of your own),
  translated to an IPv4 pool of their own. The firewall rules decide which connections are
  allowed, as for any IPv6 connection, and the outside interface keeps its source NAT, VPN and
  management traffic. DNS › Resolver has a DNS64 switch that answers the clients with addresses
  in the prefix. NAT64 needs firewall engine v1 for now.
- **Hardened: the agent runs with only the privileges it needs.** Its service keeps 11 of
  Linux's 41 capabilities (those measured in use, plus a margin for the GencoreOS update paths)
  and cannot write `/usr` or `/boot`, load kernel modules, read the kernel log or set the clock.
- **Fixed: a packet capture on a quiet interface failed.** Diagnostics › Capture answered an
  error when no packet matched; it now downloads an empty capture.
- **Fixed: the IPS rulesets showed 0 rules after an agent restart** (and after every upgrade)
  until the ruleset was rebuilt, about a minute later, though Suricata kept its rules. The
  installed ruleset's counts are now shown at once.
- **Fixed: the installer could stop at "start of the service was attempted too often".** The
  VPP package starts the data plane as soon as it is installed, before the installer has
  reserved its memory; the failed starts used up systemd's limit and the installer's own start
  was then refused. It happened on fast machines only, and a second run of the installer got
  past it. The installer now clears the count before it starts VPP.
- **Fixed: a ruleset update could be undone by an IDS restart.** When Suricata restarted
  during a ruleset reload (as it does after an upgrade, when the capture interfaces are
  recreated), the reload failed with "EOF" and the previous ruleset was put back. The update now
  waits for Suricata to come back and checks the new ruleset then.
- **New: "Top countries" and "Sessions" on the dashboard.** Traffic by the country of the far
  end, and the number of sessions started, for the dashboard's period. It counts flows with a public address that the GeoIP data places in a
  country; earlier flows still kept are counted after the upgrade.
- **New: the session firewall's counters on the metrics endpoint.** `/metrics` has
  `gencore_gfw_v2_*`: the engine's mode, its verdicts by kind (allowed by rule or default,
  denied by rule, default or state), packets passed unjudged, ALG events and HA connection-sync
  events.
- **New: NAT'd connections survive an HA takeover (ADR-0146, VPP patch 0013).**
  - The connection sync between the two nodes of a pair now carries the NAT sessions too, so a
    masqueraded or port-forwarded connection keeps its outside address and port on the new
    active node.
  - System › High availability shows them under "NAT session sync", and says why when a node
    cannot sync them.
- **New: the session firewall (engine v2) logs the connections it denies (ADR-0145).**
  - A rule's log setting and the default action's log setting now work with engine v2 as with
    v1. Each denied connection gives one record in the session log, with the rule or "default",
    under the same rate limit.
  - Connection records under engine v2 carry the rule that allowed them.
- **New: every live connection on Policy › Connections with engine v2.**
  - Connections without NAT are listed too, with their zones, the rule that allowed them and
    their state. They can be closed like the others; closing a client's connections includes
    them. They have no packet or byte counters; the session log has those.
- **New: rule hit history.** Policy › Firewall rules has a "30 days" column: the connections
  each rule allowed or denied in the last 30 days and its last hit. A rule nothing matched
  shows "not hit", which helps find rules to remove. `GET /api/v1/analytics/rule-hits` gives
  24 h to 365 days. History starts from the session records still kept (30 days).

- **Fixed: the CGNAT session limit per subscriber holds (ADR-0144).**
  - **What was wrong:** a `session_limit` below 1000 was counted by the firewall. The firewall
    forgets connections that get no reply after a few seconds, but the NAT keeps them, and
    their ports, for its UDP timeout. A subscriber sending such traffic, a scan for example,
    could hold up to 1000 sessions whatever the limit.
  - **What changed:** the NAT holds the limit itself, per subscriber (VPP patch 0012), and
    counts exactly the sessions that hold ports. The firewall's session engine no longer runs
    for it.
  - **Lowering the limit** does not end connections a subscriber already holds above it; they
    expire as usual.

- **Security: connections no longer survive a firewall change that ends them.**
  - **What was wrong:** when an interface's firewall rules were swapped for a different set,
    the data plane ended only the first 100 open connections of each kind (UDP, TCP). The rest
    kept passing traffic the new rules deny. For example, a PPPoE subscriber sent to the notice
    page for an exhausted quota could still reach the internet through connections opened
    before.
  - **What changed:** every connection of the interface is ended (VPP patch 0011).
  - **Unchanged:** editing a policy's rules still keeps established connections, as documented.

- **Fixed: removing a PPPoE server, pool or WAN link no longer leaves a black hole
  (ADR-0143).** Traffic to the removed pool's or link's addresses was dropped afterwards,
  including when the addresses were used again elsewhere. The agent now removes what the data
  plane kept of those routes.

- **Fixed (Central): device enrolment no longer stalls on small servers.** On a server with
  two CPUs, Central's background services held most database connections, and enrolment
  waited until the appliance gave up. Many appliances enrolling at once could stall it on any
  server.

- **Applications recognised from the server certificate (DPI-12, ADR-0142).**
  - **What changed:** with this release's move to nDPI 6, the server's certificate is still
    used to recognise connections that send no server name, or a name the application list
    does not know. This works under TLS 1.2 and older and DTLS, as nDPI 5.0 did. Examples are
    Webex, Waze, AnyDesk, FortiClient, Windscribe and Rockstar Games.
  - **TLS 1.3:** certificates are encrypted, so these connections stay plain TLS.
  - **Timing:** such connections are classified one round trip later.

- **Security: ClickHouse 26.8 LTS (CVE-2026-111497).**
  - **What was wrong:** ClickHouse 25.8, used for traffic analytics on the appliance and in
    Central, is out of support. Its last release contains a Brotli decoder with a critical
    buffer overflow.
  - **What changed:** the appliance image, the installer and Central's deployment files now
    use 26.8.75.5, which contains the fixed decoder.
  - **Upgrading:** existing data is kept; ClickHouse upgrades it in place.
  - **Exposure before the fix:** on the appliance, ClickHouse accepts local connections only.

- **Gencore Central serves several customers: tenants (CEN-09, ADR-0136).**
  - **What each tenant gets:** its own appliances, groups, policy, secrets, alerts, reports,
    rollouts, flow sources, licences, users, API tokens and audit chain. One tenant cannot
    see or change another's.
  - **Provider accounts:** they choose the tenant they work in from the page header (in the
    API, the `X-Gencore-Tenant` header), and manage tenants on a new Tenants page.
  - **Upgrading:** everything already in Central moves into the default tenant, and existing
    accounts become provider accounts, so an installation serving one customer works as
    before.
  - **Database role:** connect Central with an ordinary database role, not a superuser, so
    that PostgreSQL row-level security applies too. Central warns at start-up otherwise. See
    the admin guide, 10.10.
  - **Changes for API clients:**
    - provider users, API tokens and the provider's audit chain moved to
      `/api/v1/provider/users`, `/api/v1/provider/tokens` and `/api/v1/provider/audit`;
    - `/api/v1/users`, `/api/v1/tokens` and `/api/v1/audit` now list the current tenant's.
- **Application recognition on nDPI 6.0 (DPI-11, ADR-0137).** The data plane's DPI library
  moves from nDPI 5.0 to 6.0, built from its LGPL part only: nDPI 6 licenses its TLS, QUIC, DNS
  and DHCP code commercially, so those parts are left out. Gencore's own code now recognises
  these protocols and names the application from the server name, as before (for example
  `TLS.YouTube`). Against 5.0 on nDPI's 9,999 sample flows, 96.9% get the same protocol.
  Differences:
  - 6.0 adds protocols and updates its name lists;
  - about 1% of flows lose their application, mostly TLS connections without a known server
    name, which 5.0 named from the server certificate, and DTLS inside STUN calls, which is now
    shown as STUN.

  Application rules keep working. A rule for an application that was recognised only from
  certificates matches fewer connections. Verified on a test data plane; not yet on an
  appliance.
- **Carrier-grade NAT (FW-11, ADR-0140; guide 7.4).** A new NAT rule type, CGNAT, maps a
  subscriber prefix onto a pool deterministically: each subscriber gets one public address and
  a fixed block of ports. The dialog shows the block size.
  - At most 1000 sessions per subscriber, or a lower limit of your own.
  - No connection log is needed: Policy › NAT › CGNAT lookup answers which subscriber used a
    public address and port. Every lookup and every mapping change is in the audit log.
    Clients › NAT log answers for a past time from the mappings in force then.
  - Up to 16,384 subscribers. The appliance's own services on the CGNAT interfaces keep
    working.

- **The session firewall v2 can enforce (FW-10, ADR-0139).** Engine "v2" on Policy ›
  Defaults lets v2 decide alone; it passes the whole firewall conformance suite. Switch after
  running shadow mode. On NAT outside interfaces v2 now judges after NAT, so NAT replies, port
  forwards and 1:1 mappings are seen as the connections they belong to (shadow mode too).

- **FTP and TFTP gateways in the session firewall v2 (FW-09, ADR-0138).** v2 reads FTP control
  connections and TFTP requests, and lets through the data connection they announce (active
  and passive FTP, a TFTP server's answer), even where the zone default would deny it. A PORT
  naming another host is refused. Both are on by default; Policy › Defaults can turn them
  off. In shadow mode they show as "alg" verdicts.

- **Zone flood protection (FW-06, ADR-0134).** A zone's protection can now limit new
  connections arriving on it. TCP SYN, UDP and ICMP each have alarm, activate and maximum
  rates per second. Between activate and maximum, new connections are dropped at random;
  above maximum, all are. A zone can also cap the concurrent sessions per source address.
  These limits use the session firewall v2, which runs in shadow mode for them if the
  firewall engine is still v1. Policy › Defaults shows rates, alarms and drops.

- **Licences (DOC-04, ADR-0132; guide 10.9).** System › Licence shows the appliance's
  licence: its state, term, days left and the subscription services it entitles. An admin
  installs a licence file there, and the appliance checks Gencore's signature itself, offline.
  - Expiry never stops traffic. After a grace period (normally 30 days), only ruleset, threat
    feed, URL category and GeoIP updates from Gencore stop. GencoreOS updates continue.
  - Without a licence nothing changes; the page says "No licence". Once Gencore's production
    signing key is in a release, an appliance without a licence gets a 30-day evaluation, after
    which subscription updates stop (ADR-0173).
  - E-mail reminders before expiry, in the grace period and at its end, through the new
    **Licence** notification event. Central has a new alert rule, **Licence expiring**.
  - In Central, **Licences** holds the licence files and assigns them to appliances, which
    receive them with the next heartbeat. A fleet licence sets how many appliances Central
    may manage.
  - Licences are not tied to the VM, so clones and snapshots are not affected.
  - Licence files are issued once Gencore's signing key is created; until then no appliance
    has a licence.
- **Support bundle from the console** (guide 10.6): `sudo gencore-agent support-bundle`
  writes the support bundle when the web page cannot be opened. Bundles now include the
  licence state. Severities, response times and how to send a bundle are in the new support
  process.

- **More NAT** (Policy › NAT; guide 7.4):
  - **static 1:1 NAT** gives an inside host a public address of its own, for every port, both
    ways;
  - port forwards and source NAT pools can use **extra public addresses**, ones no interface
    has, such as further addresses from the ISP;
  - **several source NAT rules**, one per Internet link, each translating by its own link's
    address;
  - a **NAT session limit** under Policy › Defaults.

  Verified on a test data plane. NAT64 rules are still refused: the data plane's NAT64 needs a
  change first.
- **DHCP relay** (Network › DHCP; guide 6.3): DHCP requests on the chosen interfaces are
  forwarded by the data plane to your central DHCP servers, several subnets through one relay.
  Until now the relay could be configured but did nothing. It cannot run together with the
  appliance's own DHCPv4 server; while that is configured, the relay is not applied and the
  commit warns. Verified on a test data plane with a Kea server; not yet tested on an
  appliance or with a Windows DHCP server.

- **Connection timeouts now also apply to the firewall's own connections (FW-07, ADR-0177).**
  Policy › Defaults › Connection timeouts used to govern NAT only. Without NAT, an idle
  connection stayed open in the firewall for 24 hours, and a UDP flow for 10 minutes. The
  firewall now uses the same timeouts: by default 2 h 4 min for idle TCP, 4 minutes for closing
  TCP, and 2 minutes for UDP and ICMP. This needs the data plane of this release (VPP patch
  0020).
- **Filtering bridges (DP-05, ADR-0176; guide 6.1, Network › Interfaces).** Traffic between the
  ports of a bridge can now pass the firewall: **Filter traffic between members** on the bridge
  applies the bridge zone's own rules and intra-zone action to it, as between two interfaces of
  one zone. Replies pass; routed traffic is judged as before.
- **A memory budget for application recognition (DPI-07, ADR-0175).** The data plane's
  application recognition (nDPI) now has a memory budget: an eighth of the machine's memory,
  at least 256 MB and at most 4 GB. When it is used up, new connections still pass and are
  counted, but are not recognised (application rules do not apply to them) until memory is
  freed. Before, a flood of new connections could grow the data plane until the system ran out
  of memory. The data plane's error counter "nDPI memory budget used up" shows it
  (`GET /api/v1/system/dataplane`, Prometheus `gencore_vpp_errors_total`).
- **Shaping marks instead of dropping (DP-12, ADR-0059; guide 7.3).** On a shaped link, packets
  of connections that support ECN are marked Congestion Experienced instead of dropped when
  they have waited too long. The sender slows down as before, without losing the packet.
  Network › Interfaces › Shaping shows the marks per class. Verified on a test data plane with
  ECN-capable TCP: no CoDel drops beside about 580 marks, rate held.
- **Secure Boot and an encrypted data partition for the GencoreOS image (OS-10, ADR-0131).**
  The image boots through Microsoft-signed shim, our signed GRUB and a signed kernel image per
  slot; with Secure Boot on, a changed kernel, initrd or command line is refused. On first boot
  with a TPM 2.0, the data partition becomes a LUKS2 volume sealed to the TPM, with a recovery
  key you record on the new **System › Boot security** page (guide 4.7). Existing appliances
  keep booting as before; nothing is encrypted by the update. The software edition (bundle on
  your Debian) is unchanged and only reports the state. Not yet tested on VMware's vTPM or a
  physical TPM.
  - The installer ISO starts with Secure Boot on (enrol Gencore's key once in MokManager).
  - Under Secure Boot the data plane's CPUs are isolated at run time, because the signed
    kernel's command line cannot carry the machine's isolation arguments. The timer tick and
    RCU settings are not applied; the throughput cost is not measured (ADR-0174).
  - An encrypted appliance refuses a GencoreOS update from a release that could not open its
    data partition, before anything is written.
- **Session firewall v2, shadow mode (FW-08, ADR-0130).** A new setting, Security ›
  `firewall_engine: v2-shadow`, runs Gencore's session firewall (gfw v2, on VPP's session
  data path) beside the current one. It judges every connection once, by its source and
  destination zone and the zone pair's rules, and records the connections it would deny. The
  current firewall still decides everything, so traffic is unchanged. The default stays `v1`.
  Policy › Defaults has the switch and shows what v2 judged, and the latest connections it
  would deny with the rule or zone default behind each. Enforcing with v2 comes with a later
  release, after shadow mode has run without unexplained differences.
- **Devices recognised from their DHCP requests** (Clients; guide 9.4): the Clients list now
  shows each client's device type and operating system, and the host name its DHCP request
  gave. The client page shows its DHCP identity (host name, vendor class, fingerprint, first and
  last seen), and the device classification uses it, so phones with private MAC addresses and
  generic names are recognised too. DNS answers are recorded for later address objects by name.
  Needs the next data-plane build; the device rules are not yet checked on many real devices.
- **Gencore's own traffic parsers** for site names and client fingerprints: the appliance now
  reads TLS and QUIC client hellos, DNS queries and DHCP host names with its own code instead of
  the DPI library's. Names and JA4 fingerprints are the same as before on the DPI library's
  sample traffic; in addition, sites reached through a SOCKS proxy or after STARTTLS are
  named, so URL category rules apply to them. Needs the next data-plane build.
- **Zeek network logs** (Threats › Network logs (Zeek); guide 8.6): an optional Zeek sensor,
  off by default, that keeps a record of every connection, DNS query, HTTP request, TLS
  handshake and file in the zones you choose, with Zeek's notices and weirds. Filter the logs by
  time, address, port and text, and follow one connection across them. The data plane sends
  Zeek a copy of the traffic; Zeek only watches and never blocks. Records are kept 30 days by
  default (System › Data retention). A record's details find its connection's packets when the
  appliance captured them (a capture profile or an IDS alert) and download them as a pcap.
  Throughput with Zeek on is not yet measured.

- **High availability** (System › High availability; guide 6.5): two appliances as an
  active/passive pair sharing virtual addresses (VRRP), with:
  - interface tracking, so a lost uplink hands the pair over;
  - DHCP lease sync, outbound NAT on the virtual address, and router advertisements only from
    the active node;
  - configuration sync from the primary to the secondary.

  A takeover takes about three advertisement intervals; on two test data planes it took 0.3 s
  with 100 ms advertisements. Not yet tested on two lab appliances or on VMware.

- **Fleet reports in Central** (Central › Reports): the appliance reports for the whole fleet, a
  group or chosen appliances, with a new Appliances section comparing sites. Download them as
  PDF or CSV for any day, week or month, or have them mailed on a schedule in the report's time
  zone through Central's email channels.

- **Custom alert conditions in Central** (Central › Alerts › Rules): alert when, for example, a
  client downloads more than 5 GB in an hour, a site has no traffic for 30 minutes, guests use
  BitTorrent, or the server network draws critical IDS alerts. The rule is built from a form:
  measure, filters, time window and threshold, per appliance, per client or fleet-wide.

- **Router and switch flows in Central** (Central › Flow sources): Central collects NetFlow
  v5/v9, IPFIX and sFlow from your routers and switches, scales sampled counters back up, and
  names interfaces from a table or over SNMP (v2c or v3). Each source shows its traffic per
  interface and its top conversations. Only registered sources are accepted; unknown senders
  are listed so they can be added with one click. Off until the collector ports are set on
  Central (central/README.md). Not yet tested with a real router.

- **Unusual-traffic alerts in Central** (Central › Alerts › Rules, *Unusual traffic*): alert
  when a measure is far from what is usual at the same time of the week or day. Examples: a
  client downloads several times its usual amount, or a branch goes quiet during working
  hours. The rule compares each window with the same window in the last weeks or days, and
  says in the alert what was usual. A subject needs history first: traffic in at least half
  of the weeks or days compared (two of the default four weeks).

- **Custom applications** (Policy › Objects › Custom applications; guide 7.2): define
  applications the appliance does not recognise by host name, server network or port, and use
  them in rules like any application. Not yet verified on a running data plane: it needs the
  next data-plane build (gdpi 0.14.0).

- **Central sign-in hardening** (Central › Sign-in providers): Central's SAML key can be
  replaced in three steps without breaking sign-in, and administrators can admit only security
  keys that prove their model against the FIDO Alliance's metadata (optionally only listed
  models). Keys of a model later reported compromised stop working.

- **OpenVPN server** (Network › VPN; guide 6.4): users connect with OpenVPN Connect on
  Windows, Android, macOS or iOS, by importing one downloadable profile and signing in with
  their network user's password, or through your RADIUS server. Their traffic passes the
  firewall policy like any other zone; disabled users are disconnected within seconds.

- **Network access control and captive portal** (Policy › Users, Clients › Network access;
  guide 7.5): devices in chosen zones stay restricted to the appliance until an administrator
  approves them or their user signs in on the sign-in page, which phones and laptops open by
  themselves. Users sign in with a network user's password or through your RADIUS server and
  then count as the device's user in rules, flows and reports. Approvals take effect within
  seconds and are kept across configuration changes. Revoking a device, or ending its sign-in,
  also ends its open connections.

- **Flow records and saved views** (Explore › Clients): the raw records behind each session,
  with interfaces and TCP flags, searchable by server name or JA4; save filter sets as named
  views.
- **TLS client fingerprints**: connections and sessions carry the client's JA4 fingerprint, and
  a client's page lists them, for matching against threat intelligence.
- **How each connection ended** (Explore › Clients › Sessions): closed, reset, blocked by
  application control, or idle, reported by the data plane within seconds of the end instead of
  after 5 idle minutes. Short connections that ended before they were identified now show
  the application nDPI guessed.
- **What a device is**: a client's page shows whether it is a phone, computer, TV, printer and
  so on, its operating system and maker where known, how sure that is, and whether it uses a
  private MAC address.
- **A page per user** (Explore › Clients › Users): a user's traffic over time and by month,
  their applications and every address they used, up to 12 months back.
- **Clients without a DHCP lease are recognised** (Explore › Clients): devices with a static
  address and IPv6 devices that configure their own address now show their MAC address and
  zone, learned from the data plane's neighbour tables.
- **Faster inline IPS on the memif transport**: Suricata now inspects with one packet thread
  per CPU given to it (`dataplane.ips.worker_cpus`), where it used one. Appliances that use
  the memif transport switch over when updated; Suricata restarts once.
- **IPv6 inspection** (guide 7.2, 7.3, 8.3, 8.4): application identification, application and
  web-category rules, bandwidth limits, DSCP marking and priority, alert blocks, manual address
  blocks (Explore › Blocking), packet capture and attack inspection by the IDS/IPS now cover
  IPv6 connections too, and so do queues, live client rates and multi-WAN.
- **PPPoE server** (Network › Interfaces, guide 6.1): subscribers on LAN ports or VLANs dial in
  over PPPoE with a network user's name and password (CHAP, MS-CHAPv2 or PAP) and get an address
  from their profile's pool, with the profile's DNS servers and rate limits. Users keep their
  address between sessions or have a static one. Active sessions can be disconnected; disabling
  or expiring a user ends their session within seconds.
- **Subscriber quotas, notice page and accounting** for the PPPoE server (guide 6.1): a profile
  can limit traffic and online time per day and per month. A user who reaches a limit moves to
  a slower profile in their running session, or is blocked. Blocked and expired users can get a
  notice page that says why (every web address they type leads to it) instead of being refused.
  Each session's start, updates and end are recorded with its traffic and kept 13 months,
  exportable as CSV, and can also be sent to your own RADIUS accounting server. The
  **Subscribers** mail notification reports users who reach a quota.
- **Fixed:** removing the PPPoE server and then setting up a PPPoE connection or server again
  could hang the data plane.
- **Custom IPS rules** (Policy › Profiles, guide 8.1): write your own Suricata rules or add
  them from a file. They are part of the configuration and installed with the rule feeds.
- **Rule feeds from Gencore updates** (guide 8.1): a rule feed without a URL comes signed from
  Gencore Central or your update server.
- **Web categories without Internet access** (guide 7.2): the category lists can come signed
  from Gencore Central or your update server, like the threat feeds (`source:
  update-repository`).
- **Fixed:** an appliance updated from an update server installed only one of the threat feed
  lists published there, and did not take that list's later versions.
- **Web categories are also blocked by the DNS resolver** (guide 7.2) for clients that use it:
  a blocked site is "not found" at once instead of a connection that fails. Only rules that
  hold for every user and at all times are applied there, so DNS never blocks more than the
  firewall.
- **Web categories** (Policy › Objects, guide 7.2): block or allow sites by category, such as
  gambling, adult, social networks or VPN services: 59 categories from the Université Toulouse
  Capitole lists, kept current daily. Sites are recognised by the name the browser connects to
  (TLS, QUIC and HTTP).
- **Network users** (guide 7.3): one list of people who connect by VPN (and, with the PPPoE
  server, by PPPoE), with groups, services, expiry and one password each. Disabling or expiring
  a user disconnects them within seconds. The IPsec remote access admits them by group.
- **IPS bypass for large and trusted connections** (guide 8.1): an IPS profile can stop
  inspecting a connection after a number of MiB, or once DPI identifies a trusted application.
  Both are off by default.
- **Rule licences recorded** (guide 8.1): each rule feed shows how many of its rules are under
  GPL-2.0; the appliance keeps a NOTICE and the feed's licence texts beside the installed rules.
- **Web activity per client** (Clients › a client, guide 9.4): the sites a client visited over
  the last 30 days, with their web categories, volume and blocked connections.
- **Threat feeds** (Policy › Objects › Threat feeds, guide 7.2): block known-malicious
  addresses, such as abuse.ch's botnet C2 list, through address objects of type *Threat feed*.
  Lists are kept current without a commit, and a failed download keeps the last good list.
- **Connection history on GencoreOS appliances:** the image now includes ClickHouse. It runs
  on appliances with 16 GB of memory or more, or when the answers ask for it.
- **Fixed:** the installer could stop with "VPP has no port 'lan'" although VPP had the port
  (a race in its check). Rerunning the installer was the workaround.
- **Fixed:** the web UI's address on the console login prompt now survives a restart.
- **Installer ISO for physical servers** (guide section 3.7): boot from a CD, virtual media or a
  USB stick; the installer asks for the disk, ports, addresses and admin password, or takes them
  from an answers file for unattended installs. Tested in QEMU, not yet on physical servers.
- **IPsec remote access with the built-in VPN clients** (Network › VPN › IPsec remote access):
  Windows, macOS, iOS and Android connect by IKEv2 with a user name and password, no app
  needed. It provides an address pool, DNS servers, a full or split tunnel, users with
  generated passwords, a CA certificate to download, and connected users with Disconnect. IKE
  now runs in strongSwan, and the data plane still carries the encrypted traffic.
- **DHCPv6 server** (Network › DHCP › DHCPv6 server): IPv6 addresses handed out and recorded by
  the firewall, fixed IPv6 addresses by client DUID, and DNS settings for clients that ask
  DHCPv6. The router advertisement mode chooses how clients get addresses: SLAAC (as before),
  DHCPv6 only, or both. IPv6 leases appear under Active leases beside the IPv4 ones.
- **Appliance image for VMware and KVM (preview)** (guide 3.6): GencoreOS as an OVA and a
  QCOW2 image, with a read-only, verified system and two system slots.
  - Updates are installed from System › Updates › GencoreOS: a signed update file is written
    into the standby slot, and a reboot starts it.
  - A release that does not become healthy returns to the previous one by itself, with the
    configuration as it was.
  - Tested on KVM and on VMware's virtual devices as QEMU emulates them; not yet on ESXi
    itself.
- **IPsec site-to-site with certificates** (Network › VPN):
  - the other firewall is accepted by its certificate and identity, with no shared key;
  - the appliance's own certificate is issued by its VPN CA, or imported from your PKI;
  - two Gencore appliances trust each other's VPN CA.
- **BGP with two ISPs and provider networks** (Network › Dynamic routing):
  - accept only listed prefixes from a neighbor;
  - set a local preference for the primary link;
  - prepend the AS path or set a MED towards the backup link.

  Neighbors can now be edited.
- **Updates from an update server** (System › Updates › Update server): an image-installed
  appliance that Central does not manage checks a Gencore or local mirror every 6 hours.
  - GeoIP data installs by itself.
  - A new GencoreOS release waits for **Install** and a reboot.
  - Everything is verified against the appliance's own signed update root.
  - `gencore-central export-mirror` writes a mirror for sites without Internet access.
- **Firewall rules: drag to reorder, and edit several at once** (Policy › Firewall rules): tick
  rules, then enable, disable, tag or delete them together.
- **The CPU layout follows the server's size** (System › Hardware): on a first install, servers
  with 16 or more CPUs get more data-plane workers (about 40% of the physical cores on the
  ports' NUMA node, at most 16). Small servers and VMs keep 2 to 4, and upgrades keep the
  existing layout. System › Hardware now shows the layout in effect.
- **Stricter TCP state:** a TCP segment that belongs to no known connection no longer opens one.
  This covers a stray ACK, SYN-ACK, RST or FIN, including one to a published server. Only a new
  connection's SYN does, as on other stateful firewalls. Connections cut by a data-plane restart
  reconnect from the client.
- **Forms instead of JSON** for VRFs (Network › Static routes), the DHCP relay
  (Network › DHCP) and remote syslog/SIEM destinations (System › Remote logging).
- **SNMP monitoring** (System › SNMP): read-only SNMPv3 users (SHA-256/AES) and SNMPv2c
  communities limited to the monitoring systems' addresses. The interface tables show the data
  ports with the data plane's real counters and an index that does not change. The appliance
  installs `snmpd`; it runs only when SNMP is turned on.
- **Fixed: a fresh installation stopped after binding the data ports, without a message.**
  Upgrades were not affected.
- **IPv6 from the ISP and prefix delegation** (Network › Interfaces › Edit › IPv6): the WAN
  takes its IPv6 address and default route from the ISP (router advertisements, DHCPv6), and
  requests a delegated prefix. LANs, VLANs and bridges are numbered from it by a subnet ID and
  follow it when the ISP renumbers, together with the firewall's zones and the router
  advertisements.
- **IPsec site-to-site:** elliptic-curve groups and PFS are accepted, the peer may be given as
  a DNS name, and the appliance answers a peer that connects first as well as connecting
  itself. Connections from 0.0.2 keep their configuration: when the upgraded appliance
  starts, the old tunnel is replaced by the new one and the connection is negotiated again.
- **Security note (SEC-08), IPv6 from the ISP:** the ISP's router advertisements and DHCPv6
  replies are parsed by the data plane (VPP), which runs as root, and those parsers are not
  fuzzed upstream as far as we know. Only the WAN link carries them.
- **Security note (SEC-08):** strongSwan's IKE daemon runs sandboxed: three network
  capabilities, a read-only system, and a system-call filter. EAP has no lockout after wrong
  passwords, so use the generated passwords. Connected remote-access users appear in the identity list, so user rules apply
  to them.
- **Passwords and keys are encrypted on the disk** (guide 4.6): account passwords, two-factor
  seeds, VPN keys and the other stored secrets, with a key sealed to the server's TPM 2.0 where
  it has one (or a virtual TPM in the VM), else a root-only key file. The first start after the
  upgrade encrypts the existing secrets. **Upgrade note:** the copy the upgrade keeps for a
  rollback still holds them unencrypted; delete `/var/lib/gencore/upgrade/<date>-0.0.2` once
  you will not roll back. Keep a backup with secrets: if the TPM is cleared or the board
  replaced, it is how the secrets come back. The installer adds the `tpm2-tools` package.
- **Encrypt captures at rest** (Policy › Profiles, guide 8.4): capture files are encrypted on
  the disk; downloads are decrypted as before.
- **Fixed: the installer refused to run again after its reboot ("at least 4 CPU cores are
  needed (found 2)").** The reboot isolates the data plane's CPUs, and the installer then counted
  only the remaining ones. Running it again (to repair, or after it stopped for the reboot) and
  upgrading from 0.0.2 failed on every appliance with isolated CPUs. It now counts all CPUs; the
  System overview showed the same smaller number and is fixed too.
- **Live traffic on the dashboard:** the throughput and a graph per interface, updated every
  second (they came from flow records, a minute late).
- **Active clients on the dashboard:** every client using the network now with its download,
  upload and connections, filterable by zone and name; a click opens the client.
- **Client page:** live speed, open connections with Close and Close all, totals for periods up
  to 12 months or 2 years, usage by month, latest sessions.
- **Block a client or user** (client page, Clients › Blocked): all its traffic stops at once,
  whatever the rules allow, for a time or until unblocked.
- **Live bandwidth per client:** Clients › Live lists every client's download and upload over
  the last second, updated every second, with host name, MAC and user, and a 2-minute graph of
  the client you pick; the dashboard shows the top clients now. A device that uses IPv4 and
  IPv6 is one row, with its rates over both and its IPv6 addresses.
- **Connection timeouts** (Policy › Defaults). Defaults are the minimums of the NAT standards:
  open TCP 2 h 4 min, TCP after closing 4 min, UDP 2 min (was 5 min), ping 60 s. Lower values
  remove finished connections from Policy › Connections and the NAT log sooner.
- **VPN: clients showed as connected for good** once they had connected. A client now shows
  as connected while its last handshake is under 3 minutes old, with the time of the last
  handshake.
- **VPN: peers can be edited** (name, networks, endpoint, keepalive).
- **VPN: full tunnel.** When a client sends all its traffic through the tunnel, the page
  offers the missing firewall rule from the VPN zone to the Internet and proposes public DNS
  servers. Without the rule the client had no Internet.
- **Fixed: the data plane did not start in virtual machines with a narrow virtual IOMMU**
  (VMware, QEMU's default): "rte_eal_init failed: Cannot allocate memory". The installer now
  reads the IOMMU's address width and, under 48 bits, has the data plane use physical DMA
  addresses.
- **Fixed: a long data-plane change no longer leaves the appliance degraded.** Some changes
  keep the data plane busy for a few seconds (turning on address translation, for example, on
  a small or virtual machine). The management service took that for a hung data plane, dropped
  its connection and waited two minutes on it; the change then failed and could not be undone
  ("appliance degraded"). The service now waits up to about 15 seconds and, if the data plane
  stays silent, reconnects at once.
- **Fixed: "disk full" on a read-only file system.** The readiness check counted read-only file
  systems, which always look full; it now checks only those the appliance writes to.
- **Clearer installer message for a wrong port address.** When `LAN_PCI`, `WAN_PCI` or
  `DMZ_PCI` names a port the server does not have (often the example values left in
  `install.conf`), the installer lists the server's Ethernet ports with their PCI address,
  name, MAC, link state and IP address.
- **Clear installer message when the IOMMU is missing.** The data ports need an IOMMU. Without
  one the installer failed at "cannot bind ... to vfio-pci". It now says whether a reboot is
  needed (the IOMMU is enabled on the kernel command line but not active yet) or the machine has
  none: VT-d/AMD-Vi in the BIOS, or for a virtual machine PCI passthrough or a virtual IOMMU
  (new section 2.2 of the guide).
- **New: `gencore-agent set-password -clear admin`** removes the admin password from the
  console, so the next visit to the web UI asks for a new one.

### Also new in this release

- **Tuning IDS alerts** (Threats): see the noisiest signatures and suppress a false positive
  everywhere or only for one host, straight from the alert (guide 8.2). Suppressions are listed
  under Policy › Profiles.
- **Applications right now** (Applications page): the traffic of each application over the
  last 2 seconds, straight from the data plane, also without the history database.
- **ARP spoofing and loop alerts** (Threats › ARP spoofing and loops; guide 8.5). The appliance
  raises an alert when a host poisons its ARP cache, claims the gateway's address, uses an
  address leased to another device, or when a loop floods a port or makes a bridge's MACs flap.
  Critical ones can be mailed (notification event *ARP spoofing…*). Settings: Policy › Profiles.
- **Reports** (Reports in the main menu; guide 9.8): daily, weekly and monthly reports as PDF
  and CSV, covering bandwidth, top clients, users, applications, sites, web categories, blocked
  traffic, threats and VPN users. Narrow them to clients, users or zones. Download any period,
  or have them mailed on a schedule to the people you choose.
- **Data retention per data set** (System › Data retention; guide 9.7): keep flows, sessions,
  web activity, alerts, the NAT log, statistics and summaries each for their own number of
  days, up to two years. The page shows what each holds and estimates the disk a change needs
  before you save it. Hourly usage and site summaries are kept two years by default for
  reports and long periods.
- **Fixed:** the data plane's error counters in the metrics (`gencore_vpp_errors_total`) stayed
  at their first value until the agent restarted.
- **Fixed, found by the chaos tests on the lab (QA-05):**
  - a data-plane crash restarted the agent with it, which logged every user out; the agent now
    stays up, reports `vpp.state` every time and reprograms the data plane by itself;
  - a crashed DHCP server stayed down until the next commit, unreported; it is restarted, and
    the new health check *services* names any configured service that is down;
  - pulling a LAN or WAN cable was not reported: the events `interface.link_down` and
    `interface.link_up` say so;
  - after a data-plane restart, a monitored WAN link stayed "down" for good;
  - every data-plane restart raised a false ARP spoofing alert for 169.254.255.2;
  - after a power cut, the IDS/IPS engine could stay stopped until the next commit, if the DNS
    resolver did not start at once; the agent now tries again;
  - with the disk full, a commit reported as failed could still be in effect until the next
    restart; and the audit log's chain broke for good. Both are fixed.

- **Queues** (Policy › Queues): a download and upload limit for every client of a zone, for a
  group of addresses, or for users, set up in one place, as with simple queues on other
  routers. The most specific queue applies: a single PC's queue overrides its LAN's. The page
  shows each queue's clients now with their speed; a client's page shows its queue. A rule's
  bandwidth profile still applies on top (guide 7.3). Queues limit IPv4 and IPv6 clients. A
  device on the appliance's networks is one client by its MAC address, so its IPv6 addresses
  (temporary ones included) and its IPv4 address share its limit.
- **The appliance answers on its data networks only for the services you configured** (guide
  4.4): DNS and DHCP on their interfaces, BGP and BFD from the configured neighbours, RADIUS
  accounting from its clients. Until now an Internet host could, for example, open a TCP
  connection to the BGP port. The installer adds the `nftables` package for this.
- **The server answers only the web interface, the API, SSH and the services you list**
  (guide 4.5, System › Management access). **Upgrade note:** if you run other services on the
  firewall server (a monitoring agent, SNMP), add them under System › Management access before
  upgrading, or set `MGMT_FILTER=off` in `install.conf`. The management networks you set there
  now limit SSH as well as the web interface.
- **The management network no longer answers LLMNR or mDNS name queries.**
- **Signed bundles and `gencore-upgrade`** (guide 3.2, 10.5): each bundle comes with a
  signature by Gencore's release key. From this release on, `sudo gencore-upgrade <bundle>`
  checks the next bundle's signature before anything from it runs.
- **System › About** shows the version and the third-party notices (also in the bundle as
  `THIRD-PARTY-NOTICES.txt`), with the source code offer for the GPL and LGPL components.
- **The capture writer, the GeoIP update and the filter loader run sandboxed**: no privileges,
  a read-only system apart from their own directory, and for the capture writer no network.
- **Rules and queues by device** (guide 7.2): an address object of type *Device (MAC
  address)* follows the device's current addresses, from the neighbor table and the DHCP
  leases, within seconds of a change. A device identifies itself by its MAC address, which it
  can change: use device objects to limit or block, not to grant access.
- **Multi-WAN** (Network › Interfaces › Multi-WAN, Policy › Policy routes): up to 8 Internet
  links share new connections by weight. A link of a higher tier is a backup that carries
  traffic only while every link of the tier before is down. Each connection stays on its link,
  with that link's address, and replies to port forwards leave by the link they came in on.
  The appliance pings through each link; a link that stops answering goes down within about
  2 seconds, and its connections continue on the others. It takes no traffic back until it has
  answered well for 5 seconds. Links going down or up are mailed with the network
  notifications. Policy routes send chosen networks, services or users by a chosen link.
  IPv6 uses the links too once the LANs' IPv6 prefix is set (guide 6.2). Connections leaving
  by a link whose ISP gave another prefix are translated into its prefix (NPTv6), and each link's
  IPv6 router can come from its router advertisements.
  **Upgrade note:** a static default route cannot stay beside the links: the links replace it
  (with IPv6 multi-WAN, the IPv6 default route too).
- **Fixed: after a PPPoE reconnect, the WAN could stay dead** (about every second reconnect):
  the data plane kept sending with the old session's number. Fixed in the data plane's PPPoE
  plugin.
- **Fixed: a VLAN on a parent with a smaller MTU** (for example a bond at 1400) failed to
  apply. A VLAN without its own MTU now takes its parent's, and a VLAN MTU above the parent's
  is refused when you commit.
- **IPv6 for LAN clients** (Network › DHCP › IPv6 router advertisements): the firewall
  announces itself as the IPv6 router on the interfaces you choose. Clients form their own
  addresses in the interface's /64 prefix (SLAAC) and learn the DNS servers, including Android
  phones, which have no DHCPv6. A client can now also ping the firewall's link-local IPv6
  address on its own network.
- **VPN clients can use the firewall's DNS resolver** (guide 6.4): add the WireGuard tunnel to
  the resolver's interfaces; a client that sends all its traffic through the tunnel then
  resolves names through the firewall, with the same blocking lists as the office.
- **NTP servers, hostname and time zone apply on commit** (System settings): until now only the
  values given to the installer took effect.
- **LLDP** (Network › Interfaces › LLDP): the firewall announces itself to the switches on the
  ports you choose and lists the devices they announce (switch and port).
- **Fixed: data-plane API replies could carry leftover memory.** Some replies of the Gencore
  data-plane plugins left the fields they do not set as they were in VPP's message buffer, so a
  local API client could read data from earlier messages. They are now cleared.
- **Fixed: DPI could inspect a packet twice** after an interface was recreated (for example a
  VLAN or bond re-created on a configuration change): its counters and the client's byte
  counts doubled for that interface. Enabling inspection where it is already on now changes
  nothing.
- **Accessibility fixes in the web interface:**
  - the theme button now says which theme it switches to ("Light theme", "Dark theme");
  - the memory and disk meters on the System overview have names for screen readers;
  - tables wider than the window can be scrolled with the keyboard.
- **Cloud images for AWS and Google Cloud** (guide 3.8). One disk image is exported for both:
  a VMDK to import as an AMI, and a tar.gz to create a Compute Engine image. On its first start
  the firewall reads its settings from the cloud's metadata: the WAN and LAN addresses from the
  instance's network interfaces, the host name, the time server, and your answers from the
  user data. The first admin password is the instance ID unless the user data sets one.
  Not yet tested on real AWS or Google Cloud instances; Azure is not supported yet.
- **Virtual machines without an IOMMU** (guide 2.2): the installer no longer stops. The data
  ports run on Linux's own NIC driver through AF_XDP, at a lower packet rate and with an MTU of
  at most 1500. `PORT_DRIVER=dpdk` in the answers keeps the old behaviour. Machines with an
  IOMMU, such as your VMware VM, keep running as before.

### Not yet verified

- Everything in this release was tested on virtual machines (the fresh installation, the update
  from 0.0.2 with its automatic rollback, the HA pair's failover, and each new feature with
  traffic), not yet on physical network cards. The datasheet's speeds are not measured on
  hardware.
- High availability: failover and failback were tested with two virtual appliances; the sync
  of large connection tables was measured on Gencore's development data plane only.
- Cloud images (AWS, Google Cloud) were tested on local virtual machines, not on cloud
  instances.

See section 12 of the guide for the current limits.

## 0.0.2 (December 2026)

The second release for your site. The update keeps your configuration, accounts and history.

### Updating from 0.0.1

Run the new bundle's installer with `--upgrade`, naming 0.0.1's `install.conf` and bundle
once, as section 10.5 of the guide shows. Traffic stops for about a minute. The installer asks
for a reboot to isolate the data plane's CPUs: reboot when convenient. If the new release does
not become ready, the installer puts 0.0.1 back by itself; `sudo gencore-rollback` does it later.

### What is new and fixed

- **Fixed: a Prevent profile no longer blocks web requests to IP addresses.** With "drop at
  severity" set, the IDS also turned rules that only mark a connection for other rules (ET's
  "noalert" rules) into drops. One of them matches every HTTP request to an IP address
  (`http://192.0.2.10/`), so such requests were dropped without an alert. These rules now stay
  markers; a rule you set to drop by its number still drops.
- **Fixed: downloads on a slow Internet line.** IDS rules, GeoIP data and updates were given
  a fixed time to download (2 to 10 minutes) and failed on a slow but working line: an
  appliance whose line gave the rule server less than about 20 KB/s never got IDS rules. A
  download now continues while data arrives and is abandoned only after a minute without any.
- **New: capture profiles.** A rule can keep the packets of the connections it allows, all of
  them or only those an IDS alert names (with the packets held from before the alert); download
  them as pcap from **Diagnostics › Captured sessions** or from an alert on the Threats page
  (guide 8.4). Captures are kept 7 days within a share of the disk, and only operators and
  administrators can download them (audited). The update adds the service `gencore-capd`.

- **Fixed: upgrades.** A configuration saved by 0.0.1 could not be opened by a later version
  that adds settings; the appliance would not start after the upgrade. Found before any
  release that would have triggered it.
- **Fixed: ICMP errors were dropped by the firewall.** Path-MTU discovery, traceroute from
  inside networks and "port unreachable" answers now work through the firewall. Without it,
  TCP connections could stall over links with a smaller MTU, such as PPPoE.
- **New:** time-based rules (schedules) and user-based rules from RADIUS accounting.
- **Fixed: the appliance's own connections only reached directly connected networks.** The DNS
  resolver's upstream servers, NTP and other connections the appliance makes itself did not
  follow the static routes or the default route, so they failed unless the server was on a
  directly connected network. They now use the same routes as forwarded traffic.
- **Fixed: telemetry rows could be stored twice** when the agent stopped while sending them.
- **New: PPPoE WAN.** The appliance dials the ISP over PPPoE (PAP or CHAP), on a port or a VLAN;
  the data plane carries the session's traffic. Its installation adds Debian's `ppp` package,
  and the bundle's VPP carries a second fix of our own, to VPP's PPPoE plugin.
- **New: safe updates.** `sudo ./install.sh --upgrade` updates in place without the admin
  password: it saves the installed release first, waits for the new one to become ready, and
  puts the previous release back by itself if it does not; `sudo gencore-rollback` undoes an
  update later (guide 10.5). **Updating from 0.0.1:** name 0.0.1's `install.conf` and bundle
  once, as the guide shows; traffic stops for about a minute.
- **New: CPU isolation and NUMA placement.** The data plane's worker threads run on the CPUs
  next to the ports and, after a reboot, the kernel keeps other work off them. The update to
  0.0.2 asks for that reboot.
- **New: blocking on alerts.** In Detect mode an IPS profile can now block: an alert of the
  chosen severity drops the rest of its connection in the data plane and can block the
  attacker's address for a while, with an exception list, an unblock button on the Threats page
  and an audit record for every block (guide 8.3). Applies to IPv4 traffic through inspected
  interfaces.
- **New: denied connections in the connection log.** Set **Logging** on a deny rule, or on the
  defaults, and the connections it blocks appear in **Clients › Sessions** with verdict *deny*
  and the rule, at most one record per attempt and 1000 per second (guide 7.3). The update
  adds the package `gencore-vpp-plugin-gfw`, which the installer enables.
- **Fixed:** turning flow export off on a running appliance failed (the data plane refused the
  request).
- **New: users in reports.** Connections now carry the user logged in at the client address
  (from RADIUS accounting), and **Clients › Users** reports traffic per user; sessions can be
  filtered by user (guide 9.4, 9.5). The update adds the column to the analytics store.

- **New: bandwidth limits and DSCP marking.** Bandwidth profiles (download and upload limit, for
  the rule as a whole, per user or per client address) under **Policy › Objects › Bandwidth**;
  an allow rule picks one, and can mark its packets with a DSCP value (guide 7.3). Rules that
  already had `rate_limit_kbps` or `dscp` now enforce them. Applies to IPv4. The update replaces
  the `gencore-vpp-plugin-gdpi` package.

- **Fixed: the management agent's memory grew with connection churn.** When a client reused
  the same addresses and ports for a new connection, the agent kept the old connection's
  details for good, about 80 MB an hour under the lab's load test. An appliance with many
  short connections could run short of memory after days. The support bundle now includes the
  agent's memory profile.

- **New: shaping and priority queues.** The Internet link can be shaped slightly below its
  rate so that voice and video go first and every connection gets its fair share when the line
  is full (guide 7.3, Network › Interfaces › Shaping). Rules can set a priority. The bundle has
  a new data-plane package, `gencore-vpp-plugin-gshape`.
- **New: hairpin NAT.** LAN clients can reach a port-forwarded server by the public address;
  the firewall decides those connections with the rules from the client's zone to the
  server's (guide 7.4). The bundle's VPP carries a fourth fix of our own, to its NAT.
- **Fixed: the data plane kept one CPU fully busy with nothing to do.** The data plane's main
  thread never slept, on the CPU it shares with the management agent, Suricata and the
  operating system: flow export (always on) woke it about 10 000 times a second, and with inline
  IPS it also polled without pause. Both are fixed; that CPU is free again. The bundle's VPP
  carries a fifth fix of our own, to its flow export, and the update replaces the
  `gencore-vpp-plugin-gsteer` package.
- **Fixed: the system log filled up while the analytics store was unreachable.** The agent
  logged a warning every few seconds for each batch it could not store. It now logs once a
  minute, with the number of rows lost.
- **Fixed: the management agent's memory use crept up** by about 40 MB a day under steady load,
  because the kernel's transparent huge pages kept memory the agent had already freed.

### Not yet verified

- Everything in this release was tested on virtual machines (the fresh installation, the update
  from 0.0.1 with its automatic rollback, and each new feature with traffic), not yet on
  physical network cards.
- PPPoE was tested against a PPPoE server on our development system, not yet over a provider's
  line.
- Shaping: how much traffic one CPU core can shape on your hardware.
- Inline IPS under sustained load: in a 48-hour load test, about 0.2% of inspected packets
  were dropped because Suricata's verdict took longer than 200 ms. The cause is being
  investigated; detect mode is not affected.
- User-based rules and reports were tested with RADIUS accounting messages from a test client,
  not yet with your Wi-Fi controller or VPN.

See section 12 of the guide for the current limits.

## 0.0.1 — first release (December 2026)

The first, early release for a customer site: version 0.0.1. Versions before 1.0 may change
how features are configured between releases; the release notes of each version say what to
do. The administrator guide (`admin-guide.pdf`) describes installation and every feature; this
page summarises what the release contains and what is not yet verified.

### What the release contains

- **Data plane**: VPP 26.10 with DPDK, with Gencore's application identification and inspection
  steering plugins. It carries one fix of our own to VPP's NAT, so routing protocols reach the
  appliance through a NAT interface.
- **Network**:
  - interfaces, VLANs, link aggregation (LACP, active-backup, static) and bridges;
  - static routes; dynamic routing with BGP (with BFD, route-leak protection and inbound
    filters) and OSPF;
  - DHCP server and DNS resolver;
  - VPN: WireGuard remote access and IPsec site-to-site.
- **Firewall**:
  - zones, address objects (including host names and countries), service objects and rules;
  - source and destination NAT, with a NAT log;
  - protection against spoofed and bogon sources;
  - application control.
- **Intrusion detection and prevention**: Suricata, in monitoring or inline mode per rule, with
  managed rule feeds.
- **Visibility**:
  - dashboard, applications, live connections, clients, session history and NAT log;
  - host resources;
  - e-mail notifications;
  - diagnostics (ping, traceroute, packet capture).
- **Operation**: web interface and API, configuration versions with commit-confirmed and
  rollback, users with two-factor login, API keys, backups, audit log and support bundle.

### Not yet verified

- Physical network cards: validated on virtio NICs in virtual machines; the Intel cards listed
  in section 2.1 of the guide are supported by the data plane but not yet tested by Gencore.
- Link aggregation against a physical switch.
- Throughput on your hardware: the figures in the guide (section 2.1) come from virtual
  machines.

See section 12 of the guide for the current limits.
