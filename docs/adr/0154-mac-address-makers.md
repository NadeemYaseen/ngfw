# ADR-0154: MAC address makers from the IEEE public listing

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

Device classification (ADR-0100, ADR-0129) names a client's maker only from user agents, host
names and the platforms of its applications. The usual signal is missing: the organisation the
first three bytes of the MAC address (the OUI) are assigned to. Firewalls, access-point
controllers and network scanners all show it (FortiGate, UniFi, Wireshark, Nmap).

ADR-0100 left the IEEE MA-L public listing open (OPEN-QUESTIONS 22) because its redistribution
terms were not checked. They are now. Debian's `ieee-data` package, which redistributes the
listing, quotes IEEE's statement: "IEEE does not assert any copyright in the OUI Public Listing
or attempt to restrict distribution of the listing in any way". IEEE also "strongly encourage[s]
those who use the list to obtain it directly from IEEE (and to update it on a regular basis)".
This statement was read in Debian's copyright file, not on an IEEE page (unverified at the
source). Debian, Wireshark and Nmap ship the listing or a table derived from it.

The listing names the maker of the network interface. For phones, computers from the large
brands and consumer devices this is the device's maker. For many devices it is the maker of the
chip or module (Intel, Espressif, Texas Instruments, Murata), or a contract manufacturer.
Phones and recent laptops use a randomized (locally administered) MAC per network, which names
no maker.

## Decision

1. Ship a snapshot of the IEEE MA-L listing in `pkg/oui`: an embedded gzip table of block and
   shortened organisation name (about 40,000 blocks, 340 KB), loaded on first use.
   `tools/oui-gen` builds it from IEEE's `oui.csv`. It drops legal suffixes such as "Co., Ltd."
   and "Inc.", and leaves out the blocks of the IEEE Registration Authority itself (parents of
   MA-M and MA-S blocks). `make oui` downloads the listing from IEEE and rebuilds the table.
   Run it before each release, as IEEE asks.
2. Report the organisation as the device's **MAC address maker** (`device.mac_vendor`) on the
   client page, whatever it is. A locally administered or group address gets none.
3. Let it vote for the device's maker only when it is a maker of whole devices, named in
   `devclass`'s list (Apple, Samsung, Dell, Cisco and so on), and with the lowest weight (1):
   a user agent, host name, DHCP rule or application outweighs it. A chip or module maker is
   listed in the evidence but does not become the maker. The vote does not touch the type or the
   operating system.
4. The Clients list shows the maker beside the type and the operating system.

MA-M and MA-S blocks (28 and 36 bits) are not used: they are small, mostly industrial, and
the MA-L listing covers consumer and office devices.

## Alternatives considered

- **Download the listing on each appliance**: always current, but appliances without Internet
  access would have none, and the lookup would depend on IEEE's site being up. Rejected; the
  release refresh follows IEEE's request well enough for a slowly changing list.
- **Take every OUI organisation as the device's maker**: wrong for a large share of devices,
  since a Dell laptop with an Intel card would read "Intel". Rejected.
- **Wireshark's `manuf` file**: it is derived from the same listing with hand-made short
  names, but it lives in a GPL repository and its terms for the added names are not separate.
  Rejected; the IEEE listing is the source.

## Consequences

- Clients with a vendor MAC show their maker even without a browser or a revealing host name.
- The table ages between releases; new blocks show no maker until the next release.
- The binary grows by about 340 KB.
- The device-maker list is Gencore's and short; a missing maker shows only as the MAC maker.
  Extend it as reports arrive (TEL-07).
