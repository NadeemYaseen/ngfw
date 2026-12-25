# ADR-0102: JA4 TLS client fingerprints from gdpi; no JA3 and no other JA4+ methods

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

DPI-03 asks for TLS client fingerprints. The schema, the IPFIX design (Gencore IE 7
`gencoreJa4`), the agent's decoder, `flows.ja4`, `sessions.ja4` and the client page already carry
a JA4. Nothing filled it yet.

The options:

- **JA3** (Salesforce, BSD-3-Clause), an MD5 over the client hello. Since 2023 Chromium-based
  browsers shuffle the order of TLS extensions, so one browser yields many JA3 hashes. JA3 has
  been largely replaced by JA4 in current products and threat intelligence. nDPI 5.0 no longer
  computes client JA3, only the server's JA3S.
- **JA4** (FoxIO), the TLS client fingerprint, in readable `a_b_c` form: protocol, version, SNI
  presence, cipher and extension counts, ALPN, then sorted hashes. It is insensitive to
  extension order. Its licence is BSD-3-Clause, and FoxIO states it has no patent claims.
  nDPI 5.0 computes it (`ja4_client`, on by default) for TLS and QUIC client hellos.
- **The other JA4+ methods** (JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T and later) are under the
  FoxIO License 1.1. A vendor that sells them needs an OEM licence.

## Decision

1. When classification ends, gdpi keeps nDPI's JA4 for flows nDPI dissected as TLS, QUIC or
   DTLS. These are the only protocols where the `tls_quic` part of the union is valid.
2. gdpi exports it as Gencore IE 7 (36 bytes, NUL-filled when absent), in the classification
   and end records (ADR-0101). `show gdpi flows verbose` prints it.
3. The agent fills `flows.ja4` and `sessions.ja4` through the existing join. The client page
   lists a client's fingerprints.
4. JA3 is not computed. The other JA4+ methods are not implemented. Both are recorded as
   rejected in `02-license-policy.md`.
5. Mapping JA4 to software or OS needs a fingerprint database. FoxIO's ja4db is not assessed
   yet, and none is bundled. JA4 serves as an identifier for search, threat-intel matching and
   correlation, not yet as device-classification evidence (ADR-0100).

## Alternatives considered

- **Compute JA3 ourselves:** unstable for current browsers, and a second hash to maintain.
  Rejected.
- **JA4S/JA4H from the FoxIO suite:** needs an OEM licence for a commercial product. Rejected.
- **Extract the client hello ourselves (DPI-08):** that is the long-term route off nDPI's
  dissectors. When it lands, the Gencore extractor computes JA4 from its BSD specification.
  Until then nDPI's computation is used.

## Consequences

- Each TLS/QUIC flow and session carries the client's JA4. Verified live: `TestLiveDPIEndRecord`
  sees a JA4 on an OpenSSL TLS 1.3 handshake, and none on plain TCP.
- Each flow entry is 37 bytes larger (about 2.4 MB per worker at 64k flows), and each record 36
  bytes larger.
- The export templates change. Collectors relearn them from the template refresh; the agent
  decodes by IE, so the field order does not matter to it.
