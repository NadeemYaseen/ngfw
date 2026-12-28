# ADR-0137: gdpi on nDPI 6's LGPL core, built without the dual-licensed dissectors

- Status: accepted (2026-12-25, after the parity measurement below)
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Supersedes: ADR-0031's nDPI 5.0 pin (5.0 stays the test reference)

## Context

ADR-0031 pinned nDPI 5.0 because nDPI 6.0 puts its TLS, QUIC, DNS and DHCP dissectors under
ntop's dual licence. Its addendum (Q14) chose option (b) as the long-term path: Gencore
extractors (DPI-08, ADR-0128, done), then gdpi on nDPI 6.x's LGPL core (DPI-11).

### Licence findings, read from the nDPI source on 2026-12-25

Verified (tag `6.0`, commit `1a5293396337f9a72dfee1fa070b2c4b0a0a3aaf`, 2026-08-28):

- `COPYING` is LGPL-3.0. `README.license.md`: the core is LGPLv3. For-profit projects may use
  only the LGPLv3 components unless they sign ntop's commercial licence.
- `ndpi_init_detection_module()` takes an `enum ndpi_license_type`. With
  `NDPI_LICENSE_FOR_PROFIT_LGPL`, `ndpi_register_dissector()` (`ndpi_main.c`) skips every
  dissector registered as `DISSECTOR_LICENSE_NTOP_DUAL_LICENSE`.
- Four dissectors are registered that way: `src/lib/protocols/tls.c`, `quic.c`, `dns.c` and
  `dhcp.c`. The first three also carry the header "dual Licensed under LGPLv3 and commercial nDPI
  license". `dhcp.c` still has a plain LGPL-3.0 header, but ntop registers it as dual-licensed;
  we treat it as dual-licensed.
- No other file is marked. A header scan of every `.c`, `.h` and `.inc` under `src/lib` and
  `src/include` found 376 LGPL, 3 dual-licensed, and the rest permissive third-party code:
  MIT, BSD, Apache-2.0, public domain, and CRoaring's Apache/MIT. There is no GPL. Against 5.0,
  the non-LGPL set changed only by the three dual headers and new files:
  `third_party/{src,include}/isolation_forest.*` (ntop copyright, no licence notice) and
  `third_party/src/fuzz/nallocinc.c` (MIT, fuzzing only).
- Code that is not in the four files still calls into them:
  - `http.c` calls `switch_extra_dissection_to_tls_obfuscated_heur`;
  - `rdp.c` calls `ndpi_search_tls_tcp`;
  - `stun.c` and `rtp.c` call `is_dtls`, and `stun.c` also calls `switch_to_tls`;
  - the mail dissectors and `ftp_control.c` call `switch_extra_dissection_to_tls`;
  - `ndpi_main.c` calls `init_*_dissector` and `fpc_dns_cache_key_from_flow`;
  - `ndpi_utils.c` calls `ndpi_quic_version2str`, which is public API.

  The runtime switch alone therefore still runs dual-licensed code, for example on STARTTLS.
- No configure or meson option leaves the four files out. 6.0 has no meson build.
  `src/lib/Makefile.in` compiles `protocols/*.c` by wildcard. `--disable-plugin-support` turns off
  runtime-loaded dissectors.
- The gdpi API calls are unchanged from 5.0, except that `ndpi_init_detection_module` gains the
  licence argument.
- Tag `6.1-qubitowl` (2026-10-23) has the same marked file set. It is not a numbered release,
  so it is not used.

Unverified:

- Whether ntop's README can restrict code it also offers under LGPLv3 (LGPLv3 §7/§10 suggest it
  cannot). This is a legal reading, not tested. We do not rely on it.
- Whether `isolation_forest.c`, which has no notice, is covered by the repository's LGPL `COPYING`.
  That is likely, but ntop has not stated it. gdpi does not call it.

## Decision

1. **Build libndpi from nDPI 6.0 without the four files.** Industry practice for a
   licence-encumbered part of a library is to leave it out at build time, as FFmpeg's
   `--disable-nonfree`/`--disable-gpl` do; a runtime switch is not enough.
   `dataplane/ndpi/configure.sh` is the one way every build (the package, the fuzz and test
   images) prepares and configures the tree:
   - it checks that the checkout is the pinned `NDPI_COMMIT`;
   - `prepare.sh` audits the tree and fails if the marked file set differs from the reviewed
     list, so a new version cannot add a dual-licensed file silently. It also fails if the
     functions the four files define differ from `removed-symbols.txt` (104 names);
   - it removes `tls.c`, `quic.c`, `dns.c` and `dhcp.c`;
   - it adds `dataplane/ndpi/gencore_lgpl_core.c`. This file is ours and LGPL-3.0-or-later,
     because it becomes part of the library. It defines the symbols the LGPL code calls, as
     no-ops or "not found", and none of its code comes from the removed files;
   - configure: libndpi only, no runtime-loaded dissectors, no global context (gdpi passes
     none), libnuma reported absent. The library then needs only libc and libm.
   - `prepare.sh --check-lib` checks a built library: none of the 104 functions, the stubs
     present, `NEEDED` only libc and libm. The package build and CI (`dataplane.yml`
     build-plugins, on the shipped `.deb`) both run it.
2. **Initialise nDPI as `NDPI_LICENSE_FOR_PROFIT_LGPL`** as well, as defence in depth (gdpi,
   the fuzz target, the tests).
3. **Linking does not change.** libndpi stays a shared library (`libndpi.so.6`), linked
   dynamically by gdpi (ADR-0005). `gencore-libndpi` 6.0-1 depends on libc6 only and ships the
   LGPL text and, in `gencore-changes/`, `prepare.sh`, `configure.sh`, `gencore_lgpl_core.c`
   and `removed-symbols.txt` (the complete change), plus the upstream tag and commit. The
   third-party notices say it is modified.
4. **gdpi classifies TLS, QUIC, DNS and DHCP from Gencore's extractors.**
   `dataplane/plugins/gdpi/appid.{h,c}` (Gencore's code, shared by gdpi's node, the comparison
   and the fuzz target) runs on each packet of a flow before nDPI. When the extractors name the
   flow, the result is its classification and nDPI does not see the packet:
   - the SNI or QUIC name goes through nDPI's public `ndpi_match_host_subprotocol`: a match
     gives `TLS.<app>`/`QUIC.<app>`, no match the protocol alone, with the match's category and
     breed (custom categories included);
   - DNS is `DNS` whatever the name, as nDPI's default (`dns.subclassification` off); the name
     still goes through the match for its risks. DHCP is `DHCP`;
   - TLS on 465/587, 993 and 995 is SMTPS, IMAPS and POPS (IANA). After a clear-text start that
     nDPI's LGPL dissectors named (SMTP, POP3, IMAP, FTP, RDP), the TLS hello continues that
     protocol (SMTPS, POPS, IMAPS, FTPS, `TLS.RDP`);
   - with no name match: DoT on port 853 (RFC 7858) and DoQ by ALPN `doq` (RFC 9250) are
     `DoH_DoT`; ALPN `anydesk/…` is AnyDesk; a `www.<random>.com|.net` name that nDPI's public
     DGA check judges random is Tor.

   Where the extractors do not name the flow:
   - a DHCP message without a host name is DHCP;
   - DNS messages on 5353 and 5355 are mDNS and LLMNR;
   - a QUIC long-header packet of a version in use (RFC 8999 invariants) is QUIC, once the
     extractors cannot read a hello (version negotiation, versions they do not decrypt,
     Google QUIC public headers). For versions they decrypt, gdpi waits for the Initial;
   - DTLS records (DTLS 1.0, 1.2 and OpenSSL's 0x0100) are DTLS, and TLS records without a
     hello are TLS, both only while nDPI has named nothing.

   `meta.c` gained the Google QUIC Q020–Q046 client hello (CHLO), which travels in the clear,
   and the QUIC draft-22 Initial salt (mvfst's 0xfaceb001). `show gdpi` counts the flows Gencore
   classified. The `metadata ndpi` startup option is accepted and ignored: nDPI has no names left
   for these protocols. JA4 and names stay with ADR-0128.
5. **Acceptance (DPI-11)**, `dataplane/test/meta.sh`, in CI (`gdpi-meta`):
   - `meta_compare` still compares the extractors with nDPI 5.0, the test oracle
     (`NDPI_REF_TAG=5.0`, built only in the test image, never shipped), and must keep parity;
   - `appid_dump` is built against 5.0 (nDPI alone, as gdpi was) and against the LGPL core
     (gdpi's code, then nDPI) and run over the pinned nDPI's sample captures.
     `appid_compare.py` fails on any flow whose protocol, category or breed differs and is not
     listed in `dataplane/test/appid_expected.tsv`. Each listed flow has a reason, and the
     reasons are explained below. `appid_dump -m` gives each version's host-list match for a
     name, which separates upstream list changes from losses.

## Alternatives considered

- **Full nDPI 6.0 with only the runtime switch:** rejected. The dual-licensed code ships, and the
  LGPL dissectors still call it (STARTTLS, STUN, RDP).
- **Our extractors as nDPI dissectors inside libndpi:** rejected. They would become part of the
  LGPL library, while ADR-0128 keeps them Gencore code. The library keeps only trivial stubs.
- **ntop's commercial licence:** rejected in ADR-0031's addendum (nothing that must be bought).
- **Stay on 5.0:** this freezes protocol coverage (ADR-0031). It remains the state until DPI-11's
  acceptance passes.

## Consequences

- Releases need the source of the modified libndpi: the upstream tag plus the files shipped
  in the package (`gencore-changes/`).
- gdpi's TLS, QUIC, DNS and DHCP classification is Gencore code. A new nDPI release brings new
  host lists for free, but no new heuristics for these protocols.
- Fixed while measuring: `meta.sh` matched only the 180 `.pcapng` captures (`\.pcapng?$`), not
  the 418 `.pcap` and 2 `.cap` ones. Over all of them `meta_compare` shows 36 DNS and 2 JA4
  differences that existed before. These are now named as known differences:
  - nDPI names a DNS flow with several messages from its last message and replaces characters
    it does not accept; Gencore uses the first message as received;
  - for an empty list, nDPI hashes to `e3b0c44298fc` (SHA-256 of nothing), FoxIO's JA4
    specification to `000000000000`.

  DHCP host names are now compared without regard to case, as gdpi does. Every other
  difference still fails the test.

### Parity measured on 2026-12-25

Captures: the 629 files of nDPI 6.0's `tests/cfgs/default/pcap`, of which 611 have IP flows;
9,999 flows. Reference: nDPI 5.0 alone, as gdpi drove it before (32 packets, giveup guess).

| | flows |
|---|---|
| same protocol (`master.app`) | 9,686 (96.9%) |
| same protocol, category and breed | 9,656 |
| differences, all reviewed in `appid_expected.tsv` | 343 |
| – nDPI 6.0 upstream (new dissectors, host lists, categories) | 137 |
| – better than 5.0 | 88 |
| – changed, neither better nor worse | 3 |
| – worse than 5.0 (losses) | 115 (1.15%) |

Of the 2,336 flows that 5.0 classified as TLS, QUIC, DTLS, DNS, DHCP, mDNS, LLMNR or a mail
protocol over TLS, 2,207 (94.5%) get the same protocol name. Before the recovery (the
extractors and the host match only), 413 flows had a different protocol; now 313 do.

The same build passed:

- meta_compare (host 1,335 same and JA4 972 same, 0 unexplained);
- the unit tests;
- the four fuzz targets, 60 s each with ASan/UBSan, the nDPI one on the LGPL core;
- the gdpi live tests in the dev VPP container: DPI end record (now also `TLS.YouTube` from
  the SNI), URL categories, custom apps, capture, client rates, IPS bypass, alert block, and
  DHCP and DNS records.

Better (88):

- 83 DNS flows (`badpackets.pcap`) whose messages 5.0 rejected for their lengths;
- 3 flows where the extractor reads a client hello 5.0 missed (a hello in a TCP ACK, and a
  name 6.0's list knows);
- 2 fuzz flows of TLS records.

Changed (3): TLS records without a hello are now named TLS, where 5.0 left the flow to its IP
guess (ApplePush, AWS).

### Losses and why (115 flows)

| reason | flows | what 5.0 did, in the removed code | recovery |
|---|---|---|---|
| `loss-cert` | 82 | Named the application from the server certificate, when the client sent no SNI or an SNI its lists did not know: Webex 25, Waze 12, Teams 6, FortiClient 5, DNScrypt 4, Facebook/KakaoTalk 6, Cloudflare 3, AnyDesk 3, Tor 2, 16 others (FTPS.Huawei among them). | Possible only for TLS 1.2 and older, where the certificate is in the clear. That needs a Gencore X.509 name extractor on the server's first flight, fuzzed like the others: a follow-up (DPI-12). TLS 1.3 hides the certificate from 5.0 too. |
| `loss-stun-dtls` | 12 | STUN handed DTLS to `tls.c`, so the flow became `DTLS.<app>`. | The application of the STUN flow is kept (`STUN.GoogleCall` instead of `DTLS.GoogleCall`). Only the master protocol changes, and nothing in gdpi's policy depends on it. Not recovered. |
| `loss-dtls-app` | 4 | Named DTLS flows from the DTLS hello or certificate (RockstarGames, WindowsUpdate, Discord). | These flows are now DTLS without the application (recognised from the records). A DTLS hello parser is the same work as the TLS one plus the cookie; it is in the DPI-12 follow-up. |
| `loss-gquic-encrypted` | 4 | Decrypted Google QUIC Q050, T050 and T051 Initials with Google's own salts. | QUIC without the name. Google retired these versions in 2021–2022, so they are not worth new code. |
| `loss-tls-cache` | 3 | Cached Signal's servers from their TLS names, so later STUN flows became SignalVoip. | The cache is private nDPI state. Not recovered; the STUN flows stay STUN. |
| `loss-tls-meta` | 3 | Category or breed from the TLS dissector's own checks: a POPS breed marked unsafe, a Media category from a certificate. | Not recovered. gdpi's URL categories come from its own lists (ADR-0063), not from nDPI's. |
| `loss-quic-extra` | 2 | Named Snapchat calls from QUIC packets after the handshake. | QUIC, or `QUIC.Snapchat` from 6.0's host list. Not recovered. |
| `loss-fuzzed` | 2 | Accepted a corrupted DNS message and a QUIC header with a 32-byte connection id. | None: they are corrupt. |
| `loss-quic-nonstandard` | 1 | A QUIC Initial with an empty destination connection id (RFC 9000 §7.2 wants 8 bytes or more), seen with Yggdrasil. | The keys come from that id; nothing to decrypt. |
| `loss-rdp-tls` | 1 | `rdp.c` handed the flow to TLS (`TLS.RDP`). | nDPI 6's RDP dissector now finishes first, so the flow is `RDP`. |
| `loss-starttls` | 1 | `SMTPS.Google`: the TLS dissector ran after STARTTLS. | nDPI 6's SMTP dissector had not named the flow SMTP by the time the hello came, so it is `TLS`. The other STARTTLS captures (SMTP, POP3, FTP) are recovered. |

The losses listed in this ADR's context were measured as follows:

- TLS from certificates: 82 flows plus 4 DTLS;
- DTLS in STUN: 12;
- Tor and AnyDesk heuristics: recovered from the SNI and ALPN, except 2 Tor and 3 AnyDesk
  flows that 5.0 named from the certificate;
- LLMNR and mDNS: recovered, no flow lost;
- DHCP without a host name: recovered, no flow lost.

## Addendum 2026-12-25: certificates (DPI-12)

ADR-0142 adds the follow-up that the `loss-cert` and `loss-dtls-app` rows above name. gdpi now
reads the server's certificate under TLS 1.2 and older, and parses DTLS hellos and
certificates. 77 of those 86 flows match nDPI 5.0 again, and parity rises to 97.6%. The other 9
were not certificate cases and are listed under their real reasons in `appid_expected.tsv`.

## Addendum 2026-12-28: ABI check (DPI-01)

The plugin build compares the built libndpi's ABI with a baseline recorded for the pin,
`dataplane/ndpi/abi/libndpi.abi` (`dataplane/ndpi/abi-check.sh`). The tool is libabigail
(Debian's abigail-tools, Apache-2.0 WITH LLVM-exception, build container only). `abidw` reads
the library's DWARF, limited to nDPI's public headers and without source locations, so the
same source gives the same file. `abidiff` compares it with the baseline.

- Any difference fails the build, compatible ones too. The report names each added, removed or
  changed function, variable and type. gdpi links libndpi dynamically, and its package depends
  on the libndpi built with it, so a pin change is the moment to read it: the struct layouts
  gdpi uses and the SONAME.
- The reviewer then records the new baseline from the same build: `NDPI_ABI_UPDATE=1
  dataplane/scripts/build-plugins.sh <VPP .debs>` writes `dataplane/out/libndpi.abi` without
  comparing. CI uploads it as the `libndpi-abi` artifact.
- Checked locally: the build of the current pin equals its baseline (1,734 ELF symbols). With
  one function removed from a copy of the baseline, the build failed and reported "1 Added
  function ... ndpi_get_proto_name". The CI build has not run the step yet.
