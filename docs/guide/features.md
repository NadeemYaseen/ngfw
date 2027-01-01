# Gencore NGFW: features

Everything the product does, from the first release to the latest, grouped by area. Each row
gives the release that first shipped the feature and the section of the administrator guide
(`admin-guide.md`) that explains it.

**How this list is kept:** a feature is added in the same change as the release notes of the
release that contains it. Rows of a release that is not yet delivered carry that release's
number and the release table says so. A feature that is built but in no release yet is not
listed. Limits a customer should know before relying on a feature are in the *Notes* column and
in section 12 of the guide. "Not on hardware" means measured or tested in virtual machines only.

| Release | State |
| --- | --- |
| 0.0.1 | delivered 2026-12-02 |
| 0.0.2 | released 2026-12-08; runs at the customer's site |
| 0.0.3 | released 2026-12-31 |
| 0.0.4 | released 2026-12-31: TLS inspection |
| 0.0.5 | in preparation, not yet released: IPDR |

## Installation and platform

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Installer for Debian 13 servers | One bundle and an answers file install the whole firewall on a Debian 13 server or VM; clear messages for a wrong port address or a missing IOMMU. | 0.0.1 | 3.1–3.5 | |
| Signed bundles | Each bundle is signed; `gencore-upgrade` checks the next bundle's signature before anything from it runs. | 0.0.3 | 3.2, 10.5 | Signed with a development key until the release key ceremony; check the SHA-256 checksum |
| Network card check | `gencore-agent nics` lists each card, how the data plane will use it and whether Gencore has tested it; cards without a DPDK driver fall back to AF_XDP. | 0.0.3 | 2.1 | |
| VMware and KVM virtual machines | Runs on virtio and VMXNET3 cards, with or without a virtual IOMMU. Without an IOMMU the data ports run through AF_XDP. | 0.0.1 | 2.2 | AF_XDP: lower packet rate, MTU at most 1500 |
| NVIDIA/Mellanox ConnectX cards | Their ports stay on the kernel's `mlx5_core` driver, which the data plane shares; no IOMMU needed. | 0.0.3 | 2.1 | Not yet tested on a ConnectX card |
| Appliance image (OVA, QCOW2) | GencoreOS with a read-only, verified system and two system slots; an update that does not become ready rolls back by itself. | 0.0.3 | 3.6 | Preview |
| Installer ISO | Installs GencoreOS on a server from a CD, virtual media or USB stick, interactively or from an answers file. | 0.0.3 | 3.7 | Tested in QEMU, not on physical servers |
| Cloud images (AWS, Google Cloud) | One disk image to import as an AMI or a Compute Engine image; settings read from the cloud's metadata on first start. | 0.0.3 | 3.8 | Tested on emulated metadata, not on real instances |
| Secure Boot and encrypted data partition | The image boots only signed kernels; with a TPM 2.0 the data partition is LUKS2-encrypted and unlocked by the TPM. | 0.0.3 | 4.7 | GencoreOS image |
| CPU layout by server size | Data-plane workers on dedicated CPUs next to the ports; servers with 16 or more CPUs get more workers. | 0.0.2 | 10.5 | Upgrades keep the existing layout |

## Interfaces and routing

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| High-speed data plane | Forwards traffic on the data ports in software at high speed (FD.io VPP with DPDK); the firewall, NAT, application identification and IPS steering run inside it. | 0.0.1 | 1 | Throughput not measured on hardware |
| Interfaces and VLANs | Addresses and MTU per port; 802.1Q VLANs to serve several networks on one port. A VLAN takes its parent's MTU. | 0.0.1 | 6.1 | |
| Link aggregation (bonds) | LACP (802.3ad), active-backup or static bonds to a switch. | 0.0.1 | 6.1 | Not yet tested against a physical switch |
| Bridges | Joins ports, VLANs or bonds into one segment, like a switch. | 0.0.1 | 6.1 | No spanning tree |
| Filtering bridges | Traffic between the members of a bridge passes the bridge zone's rules. | 0.0.3 | 6.1 | Not inspected or recorded as flows |
| Link state and speed | Whether each data port has a link, and at what speed. | 0.0.1 | 6.1 | |
| LLDP | Announces the firewall to the switches on chosen ports and lists the switch and port each one announces. | 0.0.3 | 6.1 | |
| IPv6 for LAN clients | Router advertisements on chosen interfaces: clients form their own addresses (SLAAC) and learn the DNS servers. | 0.0.3 | 6.3 | |
| IPv6 from the ISP and prefix delegation | The WAN takes its IPv6 address and route from the ISP and requests a delegated prefix; LANs are numbered from it and follow renumbering. | 0.0.3 | 6.1 | Not over PPPoE |
| PPPoE Internet connection | Dials the ISP over PPPoE (PAP or CHAP), on a port or a VLAN. | 0.0.2 | 6.1 | One PPPoE connection per appliance |
| Static routes and VRFs | Routes to networks behind other routers, the default route, and separate routing tables (VRFs). | 0.0.1 | 6.1, 6.2 | VRFs since 0.0.3 |
| Multi-WAN | Up to 8 Internet links share new connections by weight; links of a higher tier are backups. Health checks move traffic off a failed link. | 0.0.3 | 6.2 | |
| Policy routes | Sends chosen traffic over a chosen link, for example the guests over the second ISP. | 0.0.3 | 6.2 | |
| BGP | Routes with ISPs and other sites: BFD, route-leak protection, prefix filters, local preference, AS-path prepend and MED for two ISPs. | 0.0.1 | 6.2 | Default routing table only |
| OSPF | Routes with internal routers; passive interfaces; BFD for fast failure detection. | 0.0.1 | 6.2 | BFD since 0.0.3; default routing table only |
| Appliance's own traffic routed | The appliance's own connections (DNS, NTP, updates) follow the static and default routes. | 0.0.2 | 6.2 | |

## Network services

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| DHCP server | Hands out addresses (range, gateway, DNS, reservations by MAC); one click turns a lease into a reservation. | 0.0.1 | 6.3 | |
| DHCPv6 server | IPv6 addresses handed out and recorded, fixed addresses by DUID; router advertisement mode SLAAC, DHCPv6 or both. | 0.0.3 | 6.3 | |
| DHCP relay | Forwards the DHCPv4 and DHCPv6 requests of chosen interfaces to central DHCP servers, beside the appliance's own server on others. | 0.0.3 | 6.3 | |
| DNS resolver with filtering | Answers DNS for the LAN and blocks domains with response-policy (RPZ) lists and web categories. | 0.0.1 | 6.3 | Web categories since 0.0.3 |
| DNS64 | Gives IPv6-only clients addresses for IPv4-only names, for NAT64. | 0.0.3 | 7.4 | |
| NTP, host name and time zone | Applied on commit from System settings. | 0.0.3 | — | |
| PPPoE server | Subscribers dial in over PPPoE with a network user's password and get an address, DNS and rate limits from their profile. | 0.0.3 | 6.1 | |
| Subscriber quotas and notice page | Daily and monthly traffic and time limits per profile; over the limit a user moves to a slower profile or is blocked, and a notice page says why. | 0.0.3 | 6.1 | |

## VPN

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| WireGuard remote access | VPN for laptops and phones; the appliance creates each client's configuration as text and QR code. Peers can be edited; full tunnel with the firewall's DNS resolver. | 0.0.1 | 6.4 | Peers by IP address |
| IPsec site-to-site | IKEv2 to branch offices or partners, with pre-shared keys or certificates (own VPN CA or your PKI), elliptic-curve groups, PFS, peers by DNS name. | 0.0.1 | 6.4 | Certificates since 0.0.3; no revocation checks |
| IPsec remote access | Windows, macOS, iOS and Android connect with their built-in VPN client by user name and password; address pool, DNS, full or split tunnel. | 0.0.3 | 6.4 | Passwords (EAP-MSCHAPv2) only |
| OpenVPN server | Users connect with OpenVPN Connect by importing one profile and signing in with their network user's password or through RADIUS. | 0.0.3 | 6.4 | IPv4 only; one server per appliance |

## High availability

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Active/passive pair | Two appliances share virtual addresses (VRRP); interface tracking, configuration sync, DHCP lease sync, NAT on the virtual address. | 0.0.3 | 6.5 | Tested on lab VMs, not on VMware or hardware |
| Connection sync | Running connections and their NAT sessions move to the other node at takeover; scales to large tables; a returning node waits for the connections before taking over again. | 0.0.3 | 6.5 | Needs firewall engine v2 |

## Firewall

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Zones | Groups interfaces into zones (LAN, Internet, DMZ, …); rules are written between zones. | 0.0.1 | 7.1 | |
| Stateful firewall rules | Ordered allow, deny and reject rules by zone, address, service, application, web category, user, device and time; replies pass automatically. | 0.0.1 | 7.3 | |
| Rule editing | Drag rules to reorder them; tick several to enable, disable, tag or delete them together. | 0.0.3 | 7.3 | |
| Rule hit history | Connections each rule allowed or denied over 30 days and its last hit, to find rules to remove. | 0.0.3 | 7.3 | |
| Address objects | Named hosts, networks, ranges and groups. | 0.0.1 | 7.2 | |
| Host-name objects | Rules on a name such as `backup.vendor.com`; the appliance follows its addresses. | 0.0.1 | 7.2 | Approximate for large CDNs |
| Country objects | Allow or block by country (free DB-IP data, refreshed monthly). | 0.0.1 | 7.2 | |
| Device objects | Rules and queues by MAC address; the object follows the device's current addresses. | 0.0.3 | 7.2 | A device can change its MAC: use to limit or block, not to grant |
| Threat feeds | Blocks known-malicious addresses (for example abuse.ch's botnet C2 list) through address objects kept current without a commit; Tor exit addresses as the `tor-exits` feed. | 0.0.3 | 7.2 | |
| Service objects | Named protocols and ports, reused across rules. | 0.0.1 | 7.2 | |
| Time-based rules (schedules) | Rules that apply only at certain times. | 0.0.2 | 7.3 | |
| User and group rules | Rules by user or group, from network users, VPN logins and RADIUS accounting. | 0.0.2 | 7.3 | |
| Denied-connection logging | Blocked connections in the connection log with the rule that blocked them. | 0.0.2 | 7.3 | At most 1000 records a second |
| Zone protection | Drops spoofed, reserved or private sources on the Internet zone before any rule. | 0.0.1 | 7.1 | |
| Zone flood protection | Alarm, activate and maximum rates for new TCP SYN, UDP and ICMP connections per zone, and a cap on sessions per source address. | 0.0.3 | 7.1 | |
| Control-plane protection | Limits the traffic the data ports hand to the appliance's own services. | 0.0.1 | 7.1 | |
| Connection timeouts | Idle timeouts for TCP, UDP and ping, for the firewall's connections and NAT. | 0.0.3 | 9.3 | |
| Stricter TCP state | Only a new connection's SYN opens a connection; stray ACKs, RSTs and FINs are dropped. | 0.0.3 | — | Connections cut by a data-plane restart reconnect from the client |
| ICMP errors through the firewall | Path-MTU discovery, traceroute and "port unreachable" work through the firewall. | 0.0.2 | 7.3 | |
| Session firewall v2 | Gencore's session firewall: shadow mode to compare, then enforcing alone; logs denials, lists every live connection. | 0.0.3 | 7.7 | Default engine stays v1 |
| FTP and TFTP gateways (ALGs) | Lets through the data connection an FTP or TFTP control connection announces. | 0.0.3 | 7.7 | Engine v2 |
| Block a client or user | Stops all of a client's or user's traffic at once, for a time or until unblocked. | 0.0.3 | 9.4 | |

## NAT

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Source NAT (masquerade) | LAN clients reach the Internet behind the appliance's public address. | 0.0.1 | 7.4 | |
| Port forwarding (destination NAT) | Publishes an internal server on the public address. | 0.0.1 | 7.4 | |
| Hairpin NAT | Inside clients reach a published server by its public address. | 0.0.2 | 7.4 | IPv4 TCP and UDP |
| Static 1:1 NAT | Gives an inside host a public address of its own, all ports, both ways. | 0.0.3 | 7.4 | Not reachable from inside by the public address |
| Several source NAT rules and extra public addresses | One translation per Internet link; port forwards and pools on extra public addresses; a NAT session limit. | 0.0.3 | 7.4 | One rule per egress interface |
| Carrier-grade NAT (CGNAT) | Each subscriber gets one public address and a fixed port block (deterministic, RFC 7422), with a session limit and a lookup from public address and port to subscriber. | 0.0.3 | 7.4 | IPv4; up to 16,384 subscribers; one outside interface |
| NAT64 | IPv6-only clients reach IPv4 servers through the NAT64 prefix, with DNS64. | 0.0.3 | 7.4 | Engine v1 only |

## Users and network access

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Network users | One list of people who connect by VPN or PPPoE, with groups, expiry and a password each, or from a directory (LDAP); disabling a user disconnects them within seconds. | 0.0.3 | 7.3 | |
| Users from RADIUS accounting | Learns who uses which address from Wi-Fi controllers, VPN and NAC systems. | 0.0.2 | 7.3 | Needs a RADIUS accounting source |
| Network access control and captive portal | Devices in chosen zones stay restricted until an administrator approves them or their user signs in on the sign-in page. | 0.0.3 | 7.5 | Plain HTTP portal |

## Bandwidth

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Bandwidth limits | Download and upload limits for a rule as a whole, per user or per client. | 0.0.2 | 7.3 | Drops excess traffic: over the Internet TCP reaches 90–97% of the limit, between local networks one connection about half |
| Queues | A limit for every client of a zone, a group of addresses or users, set up in one place; the most specific queue applies. | 0.0.3 | 7.3 | |
| Shaping and priority queues | Shapes the Internet link below its rate so voice and video go first; marks ECN-capable traffic instead of dropping it. | 0.0.2 | 7.3 | ECN marking since 0.0.3 |
| DSCP marking | Marks a rule's packets with a DSCP value for the ISP or the WAN. | 0.0.2 | 7.3 | |

## Application and web control

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Application identification | Recognises several hundred applications (YouTube, Teams, Netflix, SSH, …) by deep packet inspection inside the data plane, also from the server certificate. | 0.0.1 | 9.2 | IPv6 since 0.0.3 |
| Application blocking | Rules by application or category. | 0.0.1 | 7.3 | |
| Custom applications | Your own applications by host name, server network or port. | 0.0.3 | 7.2 | |
| Web categories | Block or allow sites by category (59 categories from the Université Toulouse Capitole lists, updated daily), in the firewall and in the DNS resolver. | 0.0.3 | 7.2 | Lists can come signed from Gencore updates |
| TLS inspection | Decrypts the HTTPS of chosen clients, so the full address of each page is known and logged and web categories apply to it. Banking and financial sites, and sites you list, are never decrypted. The appliance makes the CA clients install, or uses your enterprise sub-CA. | 0.0.4 | 7.6 | IPv4 and IPv6; about 3.2 Gbit/s on a 2-vCPU lab VM, not on hardware |
| Decrypted traffic to the IDS/IPS | The IDS/IPS inspects the decrypted HTTPS of inspected clients, and a drop rule ends the connection. | 0.0.4 | 7.6 | Just after each exchange, not inline; not with the memif IPS transport |

## Intrusion detection and threats

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| IDS / IPS with Suricata | Inspects the traffic of chosen rules for attacks. Detect mode alerts; Prevent mode drops inline. | 0.0.1 | 8.1 | IPv6 since 0.0.3 |
| Managed rule feeds | Downloads and updates ET Open automatically, or signed from Gencore updates; profiles choose categories and which rules drop. Rule licences recorded. | 0.0.1 | 8.1 | |
| Custom IPS rules | Your own Suricata rules, written or loaded from a file, installed with the feeds. | 0.0.3 | 8.1 | |
| IPS bypass | Stops inspecting a connection after a number of MiB, or once a trusted application is recognised. | 0.0.3 | 8.1 | Off by default |
| Faster inline IPS (memif) | One Suricata packet thread per CPU given to it. | 0.0.3 | 8.1 | |
| Threats page and alert tuning | Alerts with source, destination, signature and severity; the noisiest signatures; suppress a false positive everywhere or for one host. | 0.0.1 | 8.2 | Tuning since 0.0.3 |
| Blocking on alerts | An alert of the chosen severity cuts its connection and can block the attacker's address for a while; exception list, unblock, audit record. | 0.0.2 | 8.3 | |
| Policy and alert-triggered capture | Keeps the packets of a rule's connections, or of those an alert names, as pcap, encrypted on disk. | 0.0.2 | 8.4 | Allow rules; encryption since 0.0.3 |
| ARP spoofing and loop alerts | Alerts when a host poisons ARP caches, claims the gateway's address, or a loop floods a port. | 0.0.3 | 8.5 | |
| Zeek network logs | Optional sensor: every connection, DNS query, HTTP request, TLS handshake and file in chosen zones, with notices. | 0.0.3 | 8.6 | Off by default |

## Visibility and reports

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Dashboard | Live throughput per interface, active clients, traffic by zone, top applications, clients and countries, sessions, latest alerts. | 0.0.1 | 9.1 | Live parts since 0.0.3 |
| Applications report | Traffic per application over a period, and right now (last 2 seconds). | 0.0.1 | 9.2 | |
| Live connections | The connections passing now, with their applications; close one or all of a client's. | 0.0.1 | 9.3 | |
| Clients | Per device: live speed, traffic over up to 2 years, applications, sites visited, device type and operating system, DHCP identity, JA4 fingerprints. Devices without a DHCP lease are recognised too. | 0.0.1 | 9.4 | Most of the client page since 0.0.3 |
| Users | Traffic, applications and addresses per user, up to 12 months back. | 0.0.2 | 9.4 | |
| Web activity | Sites clients visited with categories, users and traffic, over up to 12 months. | 0.0.3 | 9.4 | Full addresses with TLS inspection (0.0.4) |
| Connection log (sessions) | Searchable history of every connection: who, to what, when, how much, which application, which rule, how it ended, any alert. Flow records and saved views. | 0.0.1 | 9.5 | |
| NAT log | Answers "who used our public address X, port Y at time T". | 0.0.1 | 9.6 | |
| IPDR: subscriber lookups | Who had a public address and port at a time: subscriber, device and login, with how sure the answer is. One question, a pasted request, or a server and who contacted it. Every search needs a case or a reason. | 0.0.5 | 9.6 | |
| IPDR: cases and signed reports | Requests with agency, legal basis, due date, people and history; PDF reports and evidence files with a signature that can be checked later. | 0.0.5 | 9.6 | Kept in the archive, not in the configuration backup |
| IPDR portal | Its own sign-in page and role: its users see the IPDR pages and nothing else. Organisation, logo and colour can be set. | 0.0.5 | 9.6 | |
| Subscriber history and NAT capacity | Logins, addresses and connections of a subscriber; ports in use per public address; disk calculator. | 0.0.5 | 9.6 | |
| Retention per data set | How long flows, sessions, web activity, alerts, the NAT log and summaries are kept, up to two years, with a disk estimate. | 0.0.1 | 9.7 | Per data set since 0.0.3 |
| Reports | Daily, weekly and monthly PDF and CSV reports, downloaded or mailed on a schedule. | 0.0.3 | 9.8 | |

## Management and operation

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Web interface and API | Everything is managed from a browser or the documented REST API (OpenAPI); forms instead of JSON. | 0.0.1 | 4 | |
| Commit, versions and rollback | Changes are validated and committed as a whole; every commit is a version you can compare and go back to; commit-confirmed undoes a change that cut you off. | 0.0.1 | 5 | |
| Accounts, roles and two-factor login | One account per person; admin, operator and auditor roles, and a role for the IPDR portal only (0.0.5); TOTP codes; lockout after failed logins. | 0.0.1 | 4.3 | |
| API keys | Keys for scripts with a role and an expiry, revocable and audited. | 0.0.1 | 4.3 | |
| Own TLS certificate | Your certificate for the web interface. | 0.0.1 | 4.2 | |
| Services on the data networks | The appliance answers on its data networks only for the services you configured. | 0.0.3 | 4.4 | |
| Management access | The server answers only the web interface, the API, SSH and the services you list, from the addresses you list. | 0.0.3 | 4.5 | |
| Encryption at rest | Passwords, two-factor seeds and keys encrypted on disk with a key sealed to the TPM where there is one. | 0.0.3 | 4.6 | |
| Hardened services | The agent runs as its own user with only the privileges it needs; the capture writer, GeoIP update, filter loader, IKE daemon and TLS proxy run sandboxed. | 0.0.3 | — | TLS proxy since 0.0.4 |
| Health and metrics | Readiness checks, resources, and a Prometheus metrics endpoint on the appliance. | 0.0.1 | 10.1 | |
| SNMP monitoring | Read-only SNMPv3 and SNMPv2c with the data plane's real interface counters. | 0.0.3 | 10.1 | No traps |
| E-mail notifications | Mails on failed health checks, VPN or BGP down, lost links and critical alerts. | 0.0.1 | 10.2 | |
| Backups | Encrypted backup and restore of the configuration, versions, accounts and secrets. | 0.0.1 | 10.3 | |
| Audit log and remote logging | Who changed what and when; logs and records to syslog or a SIEM. | 0.0.1 | 10.4 | Remote logging since 0.0.3 |
| Safe updates with rollback | `install.sh --upgrade` or `gencore-upgrade` updates in place and puts the previous release back if the new one does not become ready; image installs update from System › Updates or an update server. | 0.0.2 | 10.5 | Update server since 0.0.3 |
| Support bundle | One file with the logs, state and diagnostics for support, from the web page or the console. | 0.0.1 | 10.6 | |
| Diagnostics | Ping, traceroute and packet capture from the web interface. | 0.0.1 | 10.7 | |
| About and third-party notices | Version, notices and the source code offer for GPL and LGPL components. | 0.0.3 | 10.8 | |
| Licences | System › Licence shows the licence state and entitlements, checked offline; expiry never stops traffic. | 0.0.3 | 10.9 | Production licence key not issued yet |

## Gencore Central (several appliances)

| Feature | What it does / use case | Since | Guide | Notes |
| --- | --- | --- | --- | --- |
| Central management | Enrols appliances, groups them, and pushes policy packages, object libraries and configuration with staged rollouts; packages are edited with the appliance's forms. | 0.0.3 | 10.10–10.13 | Central is installed separately (`central/README.md`) |
| Tenants | One Central for several customers, each with its own appliances, policy, users and audit trail. | 0.0.3 | 10.10 | |
| Confirming identity for sensitive changes | Asks for the password or a security key again before risky changes. | 0.0.3 | 10.14 | |
| Fleet reports | Reports for the whole fleet, a group or chosen appliances, with a comparison of sites. | 0.0.3 | 10.15 | |
| Alert rules and unusual traffic | Alerts on conditions built from a form, and on traffic far from what is usual at that time. | 0.0.3 | 10.15 | |
| Router and switch flows | Collects NetFlow, IPFIX and sFlow from routers and switches. | 0.0.3 | 10.15 | Not yet tested with a real router |
| Sign-in hardening | SAML key rotation and FIDO metadata checks for security keys. | 0.0.3 | 10.15 | |
| IPDR for a fleet | Lookups over all appliances and routers of a tenant, with cases and the portal in Central. | 0.0.5 | 10.16 | |
| IPDR from MikroTik, Juniper and other routers | NAT logs by syslog, IPFIX or NetFlow v9; logins from RADIUS accounting or the MikroTik API; generated router configuration. | 0.0.5 | 10.16 | Not yet tested with real routers |
