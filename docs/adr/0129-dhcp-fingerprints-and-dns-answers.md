# ADR-0129: DHCP fingerprints and DNS answers from gdpi, and device classification from DHCP

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

ADR-0128 gave gdpi its own DHCPv4 and DNS parsers. Their results only name a flow; they are
not exported. Two consumers wait for them:

- **TEL-07 client identification.** ADR-0100 classifies devices from host names, user agents
  and applications. It left out the strongest passive signal NAC products and NGFWs use: the
  DHCP request itself. The usual practice (Fingerbank, PacketFence, Forescout, Palo Alto
  Networks' Device-ID, Cisco ISE's DHCP probe) is:
  - the **parameter request list** (option 55), in order, as the fingerprint;
  - the **vendor class identifier** (option 60);
  - the host name (option 12 or 81), the client MAC, and the message type.

  The order of option 55 is fixed by each DHCP client implementation (Windows' DHCP client,
  Apple's `configd`, Android's, ISC dhclient, dhcpcd, udhcpc, printer firmware). So it names
  the client software, and with it the OS family, even when the MAC is randomized and the host
  name is generic.
- **FQDN address objects** (later): a firewall resolves a name the way clients do by watching
  DNS answers ("DNS snooping", as in Fortinet's FQDN addresses and Palo Alto's DNS-based
  objects). It needs name → addresses with their TTL.

Fingerprint databases (`02-license-policy.md`): Fingerbank's is sold, and its 2012 ODbL dump is
stale and share-alike (ADR-0100). Satori's DHCP fingerprint files and other community lists
have no licence terms we could confirm for commercial redistribution (unverified). So none is
shipped.

## Decision

1. **gdpi exports DHCP and DNS messages, not per-flow state.**
   - Each message is its own IPFIX record, written when the packet passes.
   - Nothing new is kept per flow, so flow memory is unchanged.
   - This also fits the traffic:
     - All of a network's DHCP discovers share one 5-tuple (0.0.0.0:68 → 255.255.255.255:67).
     - A client renews on the same flow for hours.
     - DNS answers come after gdpi has classified the flow on its query.
   - Only UDP packets with ports 67/68 on both sides, or source port 53, are parsed. The check
     is a port test before any parsing.
   - Records go out only while export is on (`gdpi { no-export }` turns them off with the
     rest).
2. **DHCP record** (own template, IPv4 only, as DHCPv4 is):
   - sent for discover, request and inform, which carry the client's fingerprint;
   - and for an ack, which binds the client MAC to its address (`yiaddr`), so the MAC → IP
     link exists even where the appliance is not the DHCP server.

   Fields:

   | IE | Name | Type | Content |
   | --- | --- | --- | --- |
   | IANA 8, 12, 7, 11, 4 | addresses, ports, protocol | | the packet's |
   | Gencore 1 | gencoreSessionId | unsigned64 | the flow's |
   | Gencore 20 | gencoreDhcpMessageType | unsigned8 | option 53 |
   | Gencore 21 | gencoreDhcpClientHwAddr | macAddress | `chaddr` (not the frame source: relays forward it) |
   | Gencore 22 | gencoreDhcpHostName | string, variable | option 12, else the name of option 81 |
   | Gencore 23 | gencoreDhcpVendorClass | string, variable | option 60 |
   | Gencore 24 | gencoreDhcpParamList | octetArray, variable | option 55, in order |
   | Gencore 25 | gencoreDhcpRequestedAddress | ipv4Address | option 50 |
   | Gencore 26 | gencoreDhcpClientAddress | ipv4Address | `ciaddr` |
   | Gencore 27 | gencoreDhcpYourAddress | ipv4Address | `yiaddr` (ack) |

   The requested address is kept: it is the address a client asks back after a reboot, before
   any ack.
3. **DNS record** (own template per family): every response to an A or AAAA question, over
   UDP. Other questions (PTR, TXT, HTTPS, SRV) are not exported; FQDN objects do not need them.

   Fields:

   | IE | Name | Type | Content |
   | --- | --- | --- | --- |
   | IANA 8/27, 12/28 | sourceIPv4/6Address, destinationIPv4/6Address | | the **client** (the response's destination), then the server |
   | IANA 7, 11, 4 | ports, protocol | | client port, server port |
   | Gencore 1 | gencoreSessionId | unsigned64 | the flow's |
   | Gencore 28 | gencoreDnsQueryName | string, variable | lower case |
   | Gencore 29 | gencoreDnsQueryType | unsigned16 | |
   | Gencore 30 | gencoreDnsResponseCode | unsigned8 | |
   | Gencore 31 | gencoreDnsAnswerTtl | unsigned32 | lowest TTL of the answers kept |
   | Gencore 32 | gencoreDnsAnswers | octetArray, variable | up to 8 A/AAAA answers, 16 bytes each (IPv4 mapped) |
   | Gencore 33 | gencoreDnsCname | string, variable | the CNAME chain's last target |

   Strings use IPFIX variable-length encoding (RFC 7011 §7), so a record is as long as its
   names. TCP DNS answers are not exported: they are rare, and would need reassembly of the
   response.
4. **The agent stores them.**
   - `gencore.dhcp_events` (migration 013): one row per DHCP record. It holds the MAC, the
     message type, host name, vendor class, the fingerprint (option 55 as `1,3,6,15`, the
     common notation), the requested, client and offered addresses, and the classification of
     §5. Kept 30 days, in the "web" retention data set.
   - `gencore.dhcp_devices`: a rollup per appliance and MAC, filled by a materialized view.
     It holds first and last seen, and the latest host name, vendor class, fingerprint, OS
     family, device type and address. Kept 365 days after a device was last seen, in the
     "stats" data set.
   - `gencore.dns_answers`: one row per DNS record. It holds the client and server, the name,
     type, response code, the answer addresses, the CNAME and the TTL. Kept 30 days, in the
     "web" data set. It is read only by the API for now; FQDN objects will read it.
   - Central's ingest accepts the two raw tables. The rollup is built by Central's own copy of
     the view.
5. **Classification from DHCP** extends `agent/internal/devclass` (ADR-0100) with Gencore's own
   rules:
   - Vendor class patterns, weight 3, because the client names itself:
     - `MSFT 5.0` / `MSFT 98`: Windows;
     - `android-dhcp-N`: Android;
     - `dhcpcd-…:Linux…`: Linux, or Android before 9;
     - `udhcp`: embedded Linux (IoT);
     - printer and VoIP makers' strings;
     - `PXEClient`, Ubiquiti, Cisco and others.
   - Option 55 orders of common clients, weight 2:
     - Windows 10/11;
     - Apple, starting `1,121,3,6,15,…,119,252`. With 95/44/46 it is macOS, else iOS/iPadOS;
     - ISC dhclient;
     - Android without vendor class.

   The rules are written from public descriptions of these DHCP clients' behaviour. They are
   **unverified** against a real customer network, like ADR-0100's rules.

   The same function runs:
   - at ingest, to fill `dhcp_events.os_family` and `device_type`, for lists and SQL;
   - at read time on the client page, with the other evidence. Better rules then still apply
     to stored fingerprints.

   This supersedes ADR-0100 §4's plan to write the fingerprint into
   `client_identity.dhcp_fingerprint`. That table is keyed by address, while a DHCP request
   comes from 0.0.0.0 and is keyed by MAC. The client detail fills its
   `identity.dhcp_fingerprint` from `dhcp_devices` when it is read.
6. **API and UI**:
   - `GET /api/v1/analytics/dhcp-devices`: the rollup, with a MAC, host name or vendor search.
   - `GET /api/v1/analytics/dns-answers`: answers of a window, by client, name or address.
   - The client detail gains `dhcp` (the device's latest DHCP fingerprint) and the DHCP signals
     in `device`. The Clients list gains the device type and OS family, and the DHCP host name
     when the identity has none.
7. **Privacy and retention.**
   - Host names often carry a person's name ("Janes-iPhone"), and MAC addresses identify a
     device. Both are personal data, as `client_identity` already is.
   - They stay on the appliance and its Central. Nothing goes to a third party, and no cloud
     lookup is made.
   - They are covered by the configurable retention (ADR-0110): "web" for the raw events, and
     "stats" for the device rollup. An operator who must keep less sets those data sets
     shorter.
   - DNS answers show which names a client resolved. They are as sensitive as the DNS events
     Suricata already logs, and kept the same way. Reading them needs the analytics read
     permission, like the other explorers.

8. **Counters:** `show gdpi` counts the DHCP and DNS records exported. The extractors'
   comparison with nDPI now compares host names without case: a DHCP host name keeps its
   case, and nDPI's is lowered. Before, every upper-case DHCP name counted as "differs".

## Alternatives considered

- **Keep the fields per flow and add them to the classification record:**
  - Classification ends on the first DNS query, before the answer.
  - One DHCP flow carries every client's discover.
  - About 400 bytes per flow for fields that 99% of flows do not have.

  Rejected.
- **Fingerbank's database or API, Satori's lists:** must be bought, have unclear terms, or send
  client data out (ADR-0100). Rejected.
- **DHCP options from Kea's lease hooks:** Kea's API does not return option 55. It only covers
  appliances that are the DHCP server, and it needs a hook library in C++ under Kea's MPL
  process. Rejected for now. gdpi sees the requests wherever the appliance forwards or serves
  them.
- **Write DNS answers into `dns_events` (Suricata's):** the two sources would duplicate rows
  where IDS runs. That table's columns follow EVE. Rejected for a purpose-built table.
- **Export every DNS response (all types):** more volume for no consumer. Can be widened later.

## Consequences

- Clients get an OS family from their DHCP request even with a private MAC and a generic name.
  The Clients list shows a device type and OS for each client with DHCP, a host name or a
  browser.
- FQDN objects have their source: name, addresses and TTL per answer, per client.
- One record per DHCP message (a few per client per lease) and one per A/AAAA answer. On a busy
  network the DNS records are the larger part, about 80–150 bytes each (unmeasured). The export
  cost belongs in PERF-04 with the end records'.
- DNS answers that gdpi does not see are missing:
  - answers over TCP;
  - DoH/DoT;
  - answers the appliance's own resolver sends from the Linux side, if that path bypasses
    gdpi's output arc (unverified).

  Unbound's logs could fill the last case later.
- Unverified:
  - the rules on real devices;
  - the record cost at high DNS rates;
  - which of the appliance's own DHCP and DNS replies gdpi sees on the lab's linux-cp setup.

  The live test checks a forwarded DHCP request and DNS answer in the dev VPP container.

## Addendum 2026-12-27: the appliance's own DHCP server, record flush, networkd

Lab check (`tools/lab/tel07-check.sh`, docs/lab/2026-12-27-lab-checks.md, TEL-07): a
systemd-networkd client on the lab's lan, served by the appliance's Kea, asking the appliance's
resolver for Internet names. Three findings, fixed:

- **gdpi does not see the acks of the appliance's own Kea:** they leave through linux-cp, not
  through gdpi's arcs. `dhcp_devices.addr` came only from acks and `ciaddr`, so such a device had
  no address, and its client page no DHCP device. ClickHouse migration 020 rebuilds
  `dhcp_devices_mv`: a request's requested address (option 50) also gives the address. An ack
  or `ciaddr` still wins when it is the latest message with an address. A request the server
  refuses (NAK) leaves the address it asked for until the next message with one. Rows already
  aggregated keep their empty address until the device's next request.
- **Records waited in the worker's buffer:** a worker sent its buffers at the end of a frame
  only when a flow record had been written in it. A DNS answer or DHCP message alone in a frame
  waited for that worker's next flow record (the live test failed when nothing followed). Now
  a DHCP or DNS record also sends them.
- **systemd-networkd** sends its parameter request list sorted
  (`1,3,6,12,15,33,42,114,120,121,162` on the lab). BusyBox udhcpc's default list
  (`1,3,6,12,15,28,42`) starts the same way. Rule `^1,3,6,12,15(,|$)`: OS family Linux, no
  device type.

Verified on the lab:

- the DHCP host name, fingerprint, OS family and address of the networkd client;
- `dns_answers` for example.com and wikipedia.org, answered by the appliance's resolver;
- the client page: OS Linux and the MAC's maker.

The appliance's resolver answers do pass gdpi on the lab's linux-cp setup, which answers the
last unverified point above for DNS. For DHCP, the acks do not pass.
