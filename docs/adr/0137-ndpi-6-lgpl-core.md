# ADR-0137: gdpi on nDPI 6's LGPL core, built without the dual-licensed dissectors

- Status: proposed (DPI-11 in progress; the build is not switched yet, see "State on 2026-12-25")
- Date: 2026-12-25
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)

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
   `dataplane/ndpi/prepare.sh` handles this:
   - it audits the tree and fails if the marked file set differs from the reviewed list, so a
     new version cannot add a dual-licensed file silently;
   - it removes `tls.c`, `quic.c`, `dns.c` and `dhcp.c`;
   - it adds `dataplane/ndpi/gencore_lgpl_core.c`. This file is ours and LGPL-3.0-or-later,
     because it becomes part of the library. It defines the symbols the LGPL code calls, as
     no-ops or "not found", and none of its code comes from the removed files.
   - `prepare.sh --check-lib` checks a built library for the removed files' functions.
2. **Initialise nDPI as `NDPI_LICENSE_FOR_PROFIT_LGPL`** as well, as defence in depth.
3. **Linking does not change.** libndpi stays a shared library, linked dynamically by gdpi
   (ADR-0005). `gencore-libndpi` ships the LGPL text, `gencore_lgpl_core.c` and `prepare.sh`
   (the complete change), plus the upstream tag and commit.
4. **gdpi classifies TLS, QUIC, DNS and DHCP from Gencore's extractors.**
   `dataplane/plugins/gdpi/appid.{h,c}` turns the SNI or DNS name into an application, category
   and breed through nDPI's public `ndpi_match_host_subprotocol`, the way 5.0's dissectors did:
   a match gives `TLS.<app>`, and no match gives the protocol alone. When the extractors name a
   flow, its classification ends. JA4 and names stay with ADR-0128.
5. **Acceptance (DPI-11):**
   - `meta_compare` still compares against nDPI 5.0, the test oracle (`NDPI_REF_TAG`), and
     must keep parity;
   - application classification of nDPI's sample captures through gdpi on the LGPL core must
     be no worse than 5.0. `dataplane/test/appid_dump.c` is built against each and the outputs
     are compared, and every difference is explained.

## Alternatives considered

- **Full nDPI 6.0 with only the runtime switch:** rejected. The dual-licensed code ships, and the
  LGPL dissectors still call it (STARTTLS, STUN, RDP).
- **Our extractors as nDPI dissectors inside libndpi:** rejected. They would become part of the
  LGPL library, while ADR-0128 keeps them Gencore code. The library keeps only trivial stubs.
- **ntop's commercial licence:** rejected in ADR-0031's addendum (nothing that must be bought).
- **Stay on 5.0:** this freezes protocol coverage (ADR-0031). It remains the state until DPI-11's
  acceptance passes.

## Consequences

- When the switch is complete, nDPI loses some behaviour, which the comparison must quantify:
  - TLS detection from certificates, for flows without a matching SNI;
  - DTLS inside STUN/WebRTC;
  - Tor and AnyDesk TLS heuristics;
  - LLMNR and mDNS, which `dns.c` handled;
  - DHCP flows without a host name, unless gdpi classifies them.
- Releases need the source of the modified libndpi: the upstream tag plus the two files shipped
  in the package.

### State on 2026-12-25 (work stopped early on the coordinator's instruction)

Verified:

- the licence findings above;
- `prepare.sh` passes on 6.0, and fails as intended on a 5.0 tree (the marked set differs);
- the static LGPL-core libndpi builds in the `gencore-dp-meta` container (configure with
  `--with-only-libndpi --disable-plugin-support`), and `--check-lib` passes;
- a test program linked against it initialises and finalises in `NDPI_LICENSE_FOR_PROFIT_LGPL`
  mode, which shows that no symbol is left undefined.

Open (DPI-11 stays `doing`):

- `appid.c` and `appid_dump.c` have not been compiled or run;
- the build still pins nDPI 5.0. `NDPI_NEXT_TAG=6.0` is recorded in `dataplane/VERSIONS`;
- the remaining changes:
  - `Dockerfile.plugins`, the fuzz and meta Dockerfiles: `prepare.sh`, `NDPI_REF_TAG`;
  - `CMakeLists.txt` (`libndpi=6.0.0`), and `appid.c` in the gdpi sources;
  - `custom.c`'s `ndpi_init_detection_module` licence argument;
  - `node.c`: classify on the extractor result;
  - the package contents and the check that libndpi links nothing beyond libc and libm (6.0
    probes libnuma);
- the meta and classification comparisons, the fuzz run, the live tests and the CI ABI check.
