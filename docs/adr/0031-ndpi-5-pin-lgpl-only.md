# ADR-0031: Pin nDPI 5.0; nDPI 6.0's dual-licensed dissectors are not usable

- Status: superseded by ADR-0137 (2026-12-25: gdpi on nDPI 6.0's LGPL core; 5.0 stays the test reference). Was: accepted (stage 1); the long-term path is an open question for the product owner (Q14)
- Date: 2026-11-26
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0005 builds DPI (the `gdpi` VPP plugin) on nDPI, dynamically linked under LGPL-3.0. The
licence register approves "nDPI 4.14+ / 5.x". `dataplane/VERSIONS` pinned `NDPI_TAG=6.0`, which
does not match the register.

When we started DPI-01 we read the nDPI 6.0 tree (tag `6.0`, committed 2026-08-28):

- `README.license.md` and the CHANGELOG announce a **dual-licence model**. The core stays
  LGPL-3.0. Some ntop components are "dual-licensed": for-profit projects may use only the LGPL
  components, unless they sign a commercial licence with ntop.
- `ndpi_init_detection_module()` now takes an `enum ndpi_license_type`. With
  `NDPI_LICENSE_FOR_PROFIT_LGPL`, `ndpi_main.c` refuses to register dissectors marked
  `DISSECTOR_LICENSE_NTOP_DUAL_LICENSE` ("Dissector %s not loaded: incompatible license").
- **The dual-licensed dissectors are `tls.c`, `quic.c`, `dns.c` and `dhcp.c`.** That is 4 of
  264, but they are the most valuable ones: TLS and QUIC SNI identify most modern application
  traffic, and DNS is the base for FQDN objects and client analytics.

Gencore NGFW is a for-profit product. Our hard constraint is "nothing that must be bought", so
the commercial ntop licence is excluded. That leaves nDPI 6.x without TLS, QUIC, DNS or DHCP
classification.

nDPI **5.0** (tag `5.0`, 2025-11-17, commit 375f99ef) has no licence type and no dual-licence
notice. Every dissector, `tls.c` included, carries the LGPL-3.0-or-later header. A release
already published under LGPL-3.0 stays under LGPL-3.0.

## Decision

1. **Pin `NDPI_TAG=5.0`** in `dataplane/VERSIONS` for gdpi (DPI-01/02). It is dynamically
   linked, as ADR-0005 requires.
2. **Do not take code, patches or dissector updates from nDPI 6.0 or later** into our tree or
   our libndpi build unless the file is plainly LGPL with no dual-licence marking. Treat
   `tls.c`, `quic.c`, `dns.c` and `dhcp.c` from 6.x as off-limits. Any fix we make to those
   files in 5.0 is ours to make under LGPL-3.0, and we publish it (ADR-0005's LGPL obligation).
3. The licence register states the constraint: "nDPI ≤ 5.0 only; 6.x dual-licensed dissectors
   excluded".

## Alternatives considered

- **nDPI 6.0 in `FOR_PROFIT_LGPL` mode.** Licence-clean, but no TLS, QUIC, DNS or DHCP
  classification. That is not a state-of-the-art NGFW.
- **nDPI 6.0 in `NOT_FOR_PROFIT` mode.** Misrepresents our use. Rejected.
- **The ntop commercial licence.** Forbidden by the "nothing that must be bought" constraint. A
  product-owner decision could change that (Q14).
- **Gencore-authored TLS, QUIC, DNS and DHCP metadata extractors on top of nDPI 6.x's LGPL
  core.** Viable longer term: SNI and DNS parsing are well-specified and also needed for TLS
  inspection and FQDN objects. It is a larger job, so it is listed as an option for Q14, not
  started now.

## Consequences

- We are frozen on nDPI 5.0's protocol coverage. Signature and dissector updates for the other
  260 dissectors can still come from 6.x if those files stay plain LGPL, but cherry-picking
  needs a per-file licence check (add to IDS-07-style audit automation as DPI-01 follow-up).
- The licence register and `dataplane/VERSIONS` change with this ADR.
- New open question Q14: stay on 5.0 and maintain those dissectors ourselves, write our own
  extractors (above), or buy the ntop licence (needs an exception to the constraint).
- ADR-0005 remains in force; this ADR narrows its version choice.

## Addendum 2026-11-26: Q14 decided by industry practice

- **The product owner asked that open review points follow industry practice.**
  - Leading NGFW vendors own their application-identification engine: Palo Alto Networks
    App-ID, Fortinet application control.
  - Others license a commercial DPI engine. Enea, which sells Qosmos ixEngine, claims that 75%
    of the vendors who embed commercial traffic classification use it. That is a vendor claim,
    unverified.
  - Licensing is excluded by the "nothing that must be bought" constraint, so the
    industry-practice path open to Gencore is to own the engine.
- **Decision.** Q14 option (a) now, option (b) as the long-term path:
  - stay on nDPI 5.0 (LGPL-3.0, dynamically linked), maintaining the TLS, QUIC, DNS and DHCP
    dissectors ourselves under LGPL and publishing fixes;
  - write Gencore TLS, QUIC, DNS and DHCP metadata extractors, which also serve TLS inspection
    and FQDN objects. With them, gdpi can move to nDPI 6.x's LGPL core without the
    dual-licensed dissectors.

  Option (c), the ntop licence, is not taken. Tracked as task DPI-08.

Sources:

- [Enea: DPI for next-generation firewalls](https://www.enea.com/solutions/deep-packet-inspection-traffic-intelligence/cybersecurity/next-generation-firewalls/)
- [Enea Qosmos: networking vendors](https://www.enea.com/solutions/dpi-traffic-intelligence/networking/)
