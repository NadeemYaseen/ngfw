# Gencore NGFW: features

What the product does, release by release. One row per feature a customer can use, with the
release it first shipped in and the guide section that explains it.

**How this list is kept:** a feature is added when the release that contains it is built,
tested and delivered (`docs/plan/09-release-process.md`), in the same change as the release
notes. A feature that is built but not yet in a delivered release is not listed. Limits that
a customer should know before relying on a feature are in the *Notes* column and in section 12
of the administrator guide.

| Release | State |
| --- | --- |
| 0.0.1 | delivered 2026-12-02 |
| 0.0.2 | released 2026-12-08 |

## Network

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| High-speed data plane | Forwards traffic on the LAN and WAN ports in software at high speed (FD.io VPP with DPDK). The firewall, NAT, application identification and IPS steering run inside it. | 0.0.1 | 1 | Throughput figures so far from virtual machines |
| Interfaces and VLANs | Addresses and MTU per port; 802.1Q VLAN sub-interfaces to serve several networks on one port. | 0.0.1 | 6.1 | |
| Link aggregation (bonds) | Combines ports into one link to a switch: LACP (802.3ad), active-backup or static. More bandwidth and a link that survives a cable or port failure. | 0.0.1 | 6.1 | Not yet tested against a physical switch |
| Bridges | Joins ports, VLANs or bonds into one network segment, like a switch, so devices on any member share a subnet. | 0.0.1 | 6.1 | No spanning tree; traffic between two ports of one bridge is not filtered |
| Link state and speed | Shows whether each data port has a link, and at what speed. | 0.0.1 | 6.1 | |
| PPPoE Internet connection | Dials the ISP over PPPoE (PAP or CHAP), on a port or a VLAN, for DSL and fibre lines that need a login. | 0.0.2 | 6.1 | One PPPoE connection per appliance |
| Static routes | Routes to networks behind other routers, and the default route. | 0.0.1 | 6.2 | |
| Dynamic routing: BGP | Exchanges routes with the ISP or other sites, with BFD for fast failure detection, route-leak protection and inbound filters. | 0.0.1 | 6.2 | Default routing table only |
| Dynamic routing: OSPF | Exchanges routes with internal routers. | 0.0.1 | 6.2 | Default routing table only |
| Appliance's own traffic routed | The appliance's own connections (DNS upstreams, NTP, updates) follow the static and default routes, like forwarded traffic. | 0.0.2 | 6.2 | |
| DHCP server | Hands out addresses on the LAN (range, gateway, DNS, reservations by MAC). The active-lease table shows every device, and one click turns a lease into a reservation. | 0.0.1 | 6.3 | |
| DHCP relay | Forwards the DHCP requests of chosen interfaces to central DHCP servers, several subnets through one relay. | next | 6.3 | DHCPv4 and DHCPv6; beside the appliance's own DHCP server on other interfaces |
| DNS resolver with filtering | Answers DNS for the LAN and blocks domains with response-policy (RPZ) lists. | 0.0.1 | 6.3 | |
| WireGuard remote access | VPN for users' laptops and phones; the appliance creates each client's configuration, as text and QR code. | 0.0.1 | 6.4 | |
| IPsec site-to-site | Connects branch offices or a partner network over IKEv2 with pre-shared keys. | 0.0.1 | 6.4 | Pre-shared keys only; peers by IP address |

## Firewall

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Zones | Groups interfaces into zones (LAN, Internet, DMZ, …); rules are written between zones. | 0.0.1 | 7.1 | |
| Stateful firewall rules | Ordered allow, deny and reject rules by zone, address, service, application, user and time; replies to allowed connections pass automatically. Hit counts per rule. | 0.0.1 | 7.3 | |
| Address objects | Named hosts, networks, ranges and groups, reused across rules. | 0.0.1 | 7.2 | |
| Host-name objects | Rules on a name such as `backup.vendor.com`; the appliance follows the addresses it resolves to. | 0.0.1 | 7.2 | Approximate for large CDNs |
| Country objects | Block or allow traffic by country (free DB-IP data, refreshed monthly). | 0.0.1 | 7.2 | |
| Service objects | Named protocols and ports (`https`, `rdp`), reused across rules. | 0.0.1 | 7.2 | |
| Zone protection | Drops spoofed sources and reserved or private sources on the Internet zone, before any rule. | 0.0.1 | 7.1 | |
| Control-plane protection | Limits the traffic the data ports hand to the appliance's own services, so a flood cannot overload them. | 0.0.1 | 7.1 | |
| Time-based rules (schedules) | Rules that apply only at certain times, for example social media allowed at lunchtime only. | 0.0.2 | 7.3 | |
| User and group rules | Rules by user or group, learned from RADIUS accounting (Wi-Fi controllers, VPN, NAC), for example "only the finance group reaches the accounting server". | 0.0.2 | 7.3 | Needs a RADIUS accounting source |
| Denied-connection logging | Blocked connections appear in the connection log with the rule that blocked them. Use it to find what a rule is stopping, or to see scans. | 0.0.2 | 7.3 | At most 1000 records a second |
| Bandwidth limits | Download and upload limits for a rule as a whole, per user or per client address, for example "guests 5 Mbit/s each". | 0.0.2 | 7.3 | IPv4; drops excess traffic: over the Internet TCP reaches 90–97% of the limit, between local networks (under 1 ms) one connection about half |
| DSCP marking | Marks a rule's packets with a DSCP value, so the ISP or the WAN treats them with priority. | 0.0.2 | 7.3 | IPv4 |
| Shaping and priority queues | Shapes the Internet link slightly below its rate so that voice and video go first and every connection gets a fair share when the line is full. Rules can set a priority. | 0.0.2 | 7.3 | |
| Source NAT (masquerade) | LAN clients reach the Internet behind the appliance's public address. | 0.0.1 | 7.4 | |
| Port forwarding (destination NAT) | Publishes an internal server on the public address, for example WAN TCP 443 to the web server. | 0.0.1 | 7.4 | |
| Hairpin NAT | Inside clients reach a published server by its public address, decided by the rules from their own zone. | 0.0.2 | 7.4 | IPv4 TCP and UDP |
| Static 1:1 NAT | Gives an inside host a public address of its own, all ports, both ways, on an extra public address. | next | 7.4 | Not reachable from inside by the public address |
| Carrier-grade NAT (CGNAT) | Puts many subscribers behind few public addresses: each subscriber gets one address and a fixed block of ports (deterministic, RFC 7422), with a session limit per subscriber and a lookup from public address and port to subscriber instead of a connection log. | next | 7.4 | IPv4; up to 16,384 subscribers; one outside interface |
| Several source NAT rules | One translation per Internet link, each by that link's own addresses; port forwards and pools on extra public addresses; a NAT session limit. | next | 7.4 | One rule per egress interface |
| ICMP errors through the firewall | Path-MTU discovery, traceroute and "port unreachable" answers work through the firewall, so TCP does not stall over links with a smaller MTU. | 0.0.2 | 7.3 | |

## Application control

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Application identification | Recognises several hundred applications in the traffic (YouTube, Teams, Netflix, SSH, …) by deep packet inspection (nDPI) inside the data plane. | 0.0.1 | 9.2 | IPv4 |
| Application blocking | Rules by application or category, for example "no streaming from the office network". | 0.0.1 | 7.3 | IPv4 |
| Custom applications | Your own applications by host name, server network or port, for services the appliance does not recognise; rules use them like any application. | next | 7.2 | Needs the next data-plane build; not yet run on a data plane |
| TLS inspection | Decrypts the HTTPS of chosen clients so the full address of each page is known and logged. Banking and financial sites, and sites you list, are never decrypted. The appliance makes the CA that clients install, or uses your enterprise sub-CA. | next | 7.6 | IPv4 and IPv6; the IDS/IPS inspects the decrypted traffic just after each exchange (not with the memif transport); about 3.2 Gbit/s on a 2-vCPU lab VM (no hardware figure) |

## Intrusion detection and prevention

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| IDS / IPS with Suricata | Inspects the traffic of the rules you choose for attacks. Detect mode only alerts; Prevent mode drops matching packets inline. | 0.0.1 | 8.1 | IPv4 |
| Managed rule feeds | Downloads and updates the free ET Open ruleset automatically; profiles choose categories and which rules drop. | 0.0.1 | 8.1 | |
| Threats page | The alerts with source, destination, signature and severity, searchable. | 0.0.1 | 8.2 | |
| Blocking on alerts | In Detect mode, an alert of the chosen severity cuts the rest of its connection and can block the attacker's address for a while. Exception list, unblock button, audit record for every block. | 0.0.2 | 8.3 | IPv4 through inspected interfaces |
| Policy and alert-triggered capture | Keeps the packets of a rule's connections, all of them or only those an alert names (including the packets from before the alert). Download as pcap for forensics in Wireshark. | 0.0.2 | 8.4 | IPv4 allow rules; files not yet encrypted on disk |

## Visibility and reporting

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Dashboard | Throughput, connections, active clients, traffic by zone, top applications and clients, latest alerts, over 15 minutes to 7 days. | 0.0.1 | 9.1 | |
| Applications report | Traffic per application over a period. | 0.0.1 | 9.2 | |
| Live connections | The connections passing now, with their applications. | 0.0.1 | 9.3 | |
| Clients | Traffic, applications and destinations per device, by address, host name and MAC. | 0.0.1 | 9.4 | |
| Users | Traffic per user (from RADIUS accounting), and connections filtered by user, for example "what did Alice do yesterday?". | 0.0.2 | 9.4 | Needs a RADIUS accounting source |
| Connection log (sessions) | Searchable history of every connection: who, to what, when, how much, which application, which rule, any alert. | 0.0.1 | 9.5 | |
| NAT log | Answers "who used our public address X, port Y at time T", for example when an abuse complaint arrives. | 0.0.1 | 9.6 | |
| Retention | How long connection, NAT and capture history is kept. | 0.0.1 | 9.7 | |
| Host resources | CPU, memory and disk of the appliance. | 0.0.1 | 10.1 | |

## Management and operation

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Web interface and API | Everything is managed from a browser or the documented REST API (OpenAPI). | 0.0.1 | 4 | |
| Commit, versions and rollback | Changes are collected, validated and committed as a whole. Every commit is a version you can compare and go back to. Commit-confirmed undoes a change that cut you off. | 0.0.1 | 5 | |
| Accounts and roles | One account per person; roles admin, operator and auditor (read only). | 0.0.1 | 4.3 | |
| Two-factor login | TOTP codes (Google or Microsoft Authenticator, …); accounts lock after failed logins. | 0.0.1 | 4.3 | |
| API keys | Keys for scripts and integrations, with a role and an expiry, revocable; their use is audited. | 0.0.1 | 4.3 | |
| Own TLS certificate | Use your certificate for the web interface. | 0.0.1 | 4.2 | |
| E-mail notifications | Mails on failed health checks, VPN or BGP sessions down, a port losing its link, and critical alerts. | 0.0.1 | 10.2 | |
| Backups | Backup and restore of the configuration, optionally with every version, accounts and secrets, encrypted with a passphrase. | 0.0.1 | 10.3 | |
| Audit log | Who changed what and when, including logins and capture downloads. | 0.0.1 | 10.4 | |
| Safe updates with rollback | `install.sh --upgrade` updates in place, waits for the new release to become ready, and puts the previous one back by itself if it does not. `gencore-rollback` undoes an update later. | 0.0.2 | 10.5 | Run from the command line |
| CPU isolation | The data plane's worker threads run on dedicated CPUs next to the network ports; the kernel keeps other work off them. | 0.0.2 | 10.5 | Applies after the reboot the update asks for |
| Support bundle | One file with the logs, state and diagnostics for Gencore support. | 0.0.1 | 10.6 | |
| Diagnostics | Ping, traceroute and packet capture from the web interface. | 0.0.1 | 10.7 | |
