# Open Questions for the Product Owner (Gencore / Nauman)

Answers go here with date; resolved items move to the bottom.

1. **Team & budget**: how many engineers, which skills (VPP/C is the scarce one), and the target GA date? The roadmap assumes ~7 FTE and 18 months.
2. **Reference hardware**: can we procure two ENT-24-class servers with Intel E810 (or Mellanox ConnectX-6) NICs plus a TRex generator box now? Phase 0 depends on it.
3. **First target market**: ISP/MSSP, enterprise, or government? Affects Phase 2/3 priorities (e.g. carrier NAT and BGP vs. identity and TLS inspection).
4. **Standalone-first or Central-first** for early customers? Plan assumes standalone works at 0.1 and Central arrives at 0.5.
5. **Source licensing of Gencore's own code**: fully proprietary, or open-core (e.g. publish VPP plugins under Apache-2.0 to attract community/upstream fixes, keep Central proprietary)? Default in plan: proprietary, upstream only bug fixes.
6. **Branding/naming**: product name "Gencore NGFW", OS "GencoreOS", management "Gencore Central" — confirm or rename.
7. **IANA Private Enterprise Number**: Gencore must apply (free) for IPFIX enterprise IEs and SNMP OIDs. Who owns the application?
8. **Data residency / cloud**: will Central be offered as Gencore-hosted SaaS later? Affects multi-tenancy design in Phase 2.
9. **Certification ambitions**: ICSA / Common Criteria within 2 years? Drives logging/crypto design cost.
10. **Spamhaus and other feeds with custom terms**: accept exclusion, or will Gencore negotiate? Currently excluded.
11. **Virtual appliance images for public clouds** at GA or later?
12. **Signing HSMs** (ADR-0019): approve buying release-signing hardware: Nitrokey HSM 2
    (open hardware) or YubiHSM 2, about four units for three root officers and the signing
    service. This is hardware, not software licensing; development uses SoftHSM2 until then.
13. **Root key officers** (ADR-0019): name three people at Gencore to hold the TUF root keys and
    attend the yearly key ceremony.
14. **nDPI licence change (ADR-0031)**: nDPI 6.0 (2026-08) made its TLS, QUIC, DNS and DHCP
    dissectors "dual-licensed": for-profit products must buy an ntop licence to use them. We
    pinned nDPI 5.0, the last release that is LGPL-3.0 throughout. Longer term, choose one:
    (a) stay on 5.0 and maintain those four dissectors ourselves (LGPL, published);
    (b) write Gencore TLS/QUIC/DNS/DHCP metadata extractors and use 6.x's LGPL core;
    (c) license from ntop, which needs an exception to "nothing that must be bought".
    Recommendation: (a) now, (b) as TLS inspection work starts.

## Resolved

- 2026-11-13: No purchased components; no licenses that restrict commercial use or force opening our code. (Owner)
- 2026-11-13: Commercial, state-of-the-art product quality bar; not a prototype. (Owner)
