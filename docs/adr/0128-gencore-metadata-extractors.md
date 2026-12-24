# ADR-0128: Gencore TLS, QUIC, DNS and DHCP metadata extractors in gdpi

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)

## Context

gdpi names each flow (SNI, DNS query, DHCP host name), fingerprints TLS and QUIC clients
(JA4, ADR-0102), and checks the host's URL categories (ADR-0089), all from what nDPI 5.0
returns. nDPI 6.x moved its TLS, QUIC, DNS and DHCP dissectors under ntop's dual licence,
which needs a paid licence for commercial use. ADR-0031's addendum (Q14, 2026-11-26) decided
to stay on nDPI 5.0 for now and to write Gencore extractors for these four protocols (task
DPI-08). With them, gdpi no longer depends on those dissectors and can move to nDPI 6.x's LGPL
core. The same parsers also serve FQDN objects (DNS answers) and client identification (DHCP
options), and TLS inspection later (DPI-10).

Leading NGFW vendors own their application identification and its metadata (Palo Alto
Networks App-ID, Fortinet). Others license a commercial engine, which our constraints exclude.

## Decision

1. **Gencore's own parsers**, in `dataplane/plugins/gdpi/meta.{h,c}`. They are plain C with no
   VPP dependency, so tests and fuzzing build them alone. Every read is bounds-checked.
   - **TLS ClientHello** over TCP. The hello is reassembled in order from the side that sends
     it, across segments and TLS records (up to 16 KB). Retransmissions and overlaps are
     accepted; a gap ends the attempt. Output: SNI (lower case), first ALPN, highest offered
     version, and JA4 computed from FoxIO's specification (BSD-3-Clause). GREASE is left out
     of ciphers, extensions, signature algorithms and versions.
   - **QUIC client Initial**: v1 (RFC 9001), v2 (RFC 9369), drafts 23 to 32 and mvfst's
     versions.
     - Keys are derived from the first Initial's destination connection id, kept when the
       client changes it. After a Retry, the new id's keys are tried.
     - Header protection is removed and the payload is decrypted with AES-128-GCM, with the
       tag checked.
     - CRYPTO frames are gathered at their offsets: out of order, within a packet or across
       Initials, as Chrome sends its post-quantum hellos.
     - The hello inside is parsed as for TLS, with transport `q`.
   - **DNS** (UDP, and TCP after its length):
     - query name and type, response code;
     - up to 8 A/AAAA answers with the lowest TTL;
     - the CNAME chain's last target;
     - compression with a loop limit.
   - **DHCPv4**:
     - message type and client MAC;
     - host name (option 12, else the FQDN of option 81);
     - vendor class (60), parameter request list (55), requested address (50).
2. **Crypto is OpenSSL's libcrypto** (Apache-2.0, Debian `libssl3t64`), linked dynamically. It
   provides HMAC-SHA-256 for HKDF, AES-ECB for header protection, AES-GCM and SHA-256. It is
   already on the appliance for VPP. Cipher contexts are kept per thread. No crypto code of our
   own.
3. **In gdpi**:
   - Each packet of a flow still classifying is fed to the extractors before nDPI. A flow
     holds 16 bytes of state; a buffer is allocated only while a hello spans packets, and is
     freed when the hello is complete or classification ends.
   - On a result, the flow's host name, URL categories and JA4 are Gencore's. Otherwise nDPI's
     are used, as before.
   - When classification ends, gdpi counts how the two compare per field (same, differs,
     Gencore only, nDPI only). `show gdpi` prints the counts, which are the field evidence for
     the switch to nDPI 6.
   - `gdpi { metadata ndpi }` in startup.conf turns the extractors off: nDPI's names only.
4. **Either side may send the hello.** A flow first seen after its SYN has its directions
   swapped. Once a hello starts, the other side is not parsed. Until then, packets that do
   not start one (a server banner, a version-negotiation probe) are skipped, up to 8 packets.
5. **Known differences from nDPI 5.0**, kept on purpose:
   - An SNI that is an IP address: RFC 6066 forbids it, but some devices send it. nDPI
     writes `i` in JA4; we write `d`, as the specification says whenever the SNI extension is
     present.
   - A hello that follows other bytes on the connection is found and named; nDPI names only
     the outer protocol. Examples: after a SOCKS handshake (nDPI's Shadowsocks, Trojan and VMess
     samples, which carry the hello in clear after a short prefix), or after STARTTLS in SMTP,
     POP, MySQL and PostgreSQL. URL filtering therefore applies to the inner name. Proxies that
     encrypt the inner hello stay unnamed.
   - A DNS inverse query (opcode 1, obsolete) is not named.
6. **Tests:**
   - Unit tests with ASan and UBSan cover:
     - RFC 9001 and RFC 9369 key vectors;
     - packets built and encrypted in the test;
     - splits, overlaps, gaps, wrapping sequence numbers;
     - GREASE and non-alphanumeric ALPN;
     - DNS compression loops, DHCP FQDN.
   - A comparison with the pinned nDPI over its own sample captures (601 pcaps, test data
     only). On 2026-12-24, over the TLS, QUIC, DNS and DHCP flows of those captures:
     - host names: 451 equal, none different, 6 found only by Gencore (proxied hellos, one
       DHCP name), 1 only by nDPI (an inverse query);
     - JA4: 411 equal (one with the IP-address SNI above), none different, 12 found only by
       Gencore (proxies and STARTTLS), 1 only by nDPI (a non-TLS RDP packet nDPI fingerprints).
   - A libFuzzer target (`fuzz_gdpi_meta`) in the weekly fuzz job.

## Alternatives considered

- **Keep nDPI's dissectors and buy ntop's licence** (Q14 option c): rejected in ADR-0031's
  addendum (nothing that must be bought).
- **Our own AES, GCM and SHA-256**: rejected. Writing crypto ourselves adds risk for no gain;
  OpenSSL is permissive, maintained, uses AES-NI, and is already shipped.
- **VPP's crypto infrastructure (vnet crypto)**: rejected. It has no HKDF, and key handles
  per flow do not fit a one-off decrypt of one or two Initials.
- **Replace nDPI's values silently, without comparison counters**: rejected. A data-plane
  change this wide needs field evidence before nDPI's dissectors go.
- **Extend nDPI 5.0's dissectors (LGPL)**: rejected as the long-term path. It keeps us tied
  to a frozen release (ADR-0031).

## Consequences

- gdpi's host names, URL category checks and JA4 for these four protocols no longer need
  nDPI's dual-licensed dissectors. The move to nDPI 6.x's LGPL core still needs its own task:
  application classification of TLS/QUIC (nDPI matches the SNI to applications in those
  dissectors) must be fed from our SNI. That work is recorded under DPI-08 and Q14.
- The gdpi package depends on `libssl3t64`.
- DNS answers and DHCP options are parsed but not exported yet. Exporting them needs IPFIX
  fields and agent changes; FQDN objects and client identification are their consumers.
- Unverified until the next data-plane build runs on the lab appliance: the live check here
  ran in the dev VPP container (`TestLiveDPIEndRecord`; the JA4 came from the extractor and
  matched nDPI's).
