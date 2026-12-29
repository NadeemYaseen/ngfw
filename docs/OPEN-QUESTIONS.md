# Open Questions for the Product Owner (Gencore / Nauman)

Answers go here with date; resolved items move to the bottom. Numbers are kept when items are
resolved, so the list has gaps.

<!-- markdownlint-disable MD029 -->

4. **Standalone-first or Central-first** for early customers? Plan assumes standalone works at 0.1 and Central arrives at 0.5.
5. **Source licensing of Gencore's own code**: fully proprietary, or open-core (e.g. publish VPP plugins under Apache-2.0 to attract community/upstream fixes, keep Central proprietary)? Default in plan: proprietary, upstream only bug fixes.
8. **Data residency / cloud**: will Central be offered as Gencore-hosted SaaS later? Affects multi-tenancy design in Phase 2.
9. **Certification ambitions**: ICSA / Common Criteria within 2 years? Drives logging/crypto design cost.
10. **Spamhaus and other feeds with custom terms**: accept exclusion, or will Gencore negotiate? Currently excluded.
11. ~~**Virtual appliance images for public clouds** at GA or later?~~ Answered 2026-12-28
    (see Resolved).
12. **Signing HSMs** (ADR-0019): approve buying release-signing hardware: Nitrokey HSM 2
    (open hardware) or YubiHSM 2, about four units for three root officers and the signing
    service. This is hardware, not software licensing; development uses SoftHSM2 until then.
13. **Root key officers** (ADR-0019): name three people at Gencore to hold the TUF root keys and
    attend the yearly key ceremony.
17. **Customer network**: where the appliance sits (replacing a router/firewall, or behind
    the ISP router); WAN type (static, DHCP, or PPPoE: the PPPoE client is built, DP-13); VLANs;
    servers to publish (port forwards); an existing DHCP server to keep or replace.
21. **Public update server** (ADR-0085): appliances without Central can fetch signed updates
    from a mirror. A public Gencore mirror needs:
    - hosting: any static HTTPS host, such as object storage with a CDN;
    - an hourly `gencore-central export-mirror` from Gencore's release Central;
    - a published URL for customers to enter.

    Until then, sites use their own Central's export or upload GencoreOS bundles by hand.
    Not needed for the current customer, whose appliance runs the software edition on VMware.

## Resolved

- 2026-12-29: Q23 release key ceremony and Q24 licence key and support contacts: **deferred
  by the owner to the end of development and testing**, before the first shipment to an
  external customer. The current customer is Gencore's own tester, so Gencore knows what it
  receives. Until then releases are tagged and delivered unsigned, checked by SHA-256, and
  appliances run unlicensed with nothing withheld. Both are gates of the first external
  shipment (`docs/plan/11-delivery-plan.md`). What they need when that time comes:
  - Q23: a Gencore key holder and a witness create the offline release key with
    `docs/security/release-key-ceremony.md` (ADR-0071, SEC-02): about 30 minutes, no purchase,
    a live USB laptop and two USB drives.
  - Q24: at the same ceremony, `go run ./tools/license keygen` makes the licence signing key
    (ADR-0132); its public line goes into `pkg/license/keys.go`, and `tools/license issue`
    issues licences. Also the support e-mail, telephone and business hours for
    `docs/plan/13-support-processes.md` §2 (DOC-05).
- 2026-12-29: SEC-07 image scan triage of the same day
  (`docs/security/triage-2026-12-29-image-scan.md`): approved by the owner as proposed.

- 2026-12-28: Q11 cloud images: built now and supported from the next release, as FortiGate,
  Palo Alto and pfSense Plus ship cloud images from their main releases. One GencoreOS disk is
  exported for AWS (stream-optimised VMDK) and Google Cloud (tar.gz). First boot reads its
  answers from the cloud's metadata or a NoCloud seed with our own bootstrap, not cloud-init.
  Data ports without an IOMMU use AF_XDP (ADR-0172). Azure and marketplace listings wait: Azure
  needs a different NIC path, and listings need the owner's cloud accounts. (Claude, by
  industry practice)

- 2026-12-27: Q22 IEEE OUI listing: yes. IEEE asserts no copyright in the OUI public listing
  and does not restrict its distribution. It asks users to take the list from IEEE and refresh
  it. This statement is quoted in Debian's `ieee-data` copyright file and was not read on an
  IEEE page (unverified at the source). Debian, Wireshark and Nmap ship it. The appliance embeds
  a snapshot that is refreshed from IEEE before each release (ADR-0154). (Claude, by industry
  practice)

- 2026-12-24: numbering fixed. The release key ceremony was added on 2026-12-09 as a second
  "20" while Q20 (customer-facing naming and language) was already resolved; it is now Q23.
  Q6 branding: closed by the 2026-11-26 answer to Q20 ("Gencore NGFW" is correct); GencoreOS
  and Gencore Central stay the component names, as is usual for sub-brands of a product
  name, unless the owner renames them. Q19 scheduled reports: answered by building them as
  common practice has it (TEL-15, ADR-0110, ADR-0111: daily summaries, PDF and CSV reports by
  e-mail, off by default); no owner answer was recorded. (Claude, by industry practice)

- 2026-11-26: Q15 connection tracking: "follow industry standard". Done as NAT event logging
  (ADR-0039, RFC 8158). The NAT log is searchable by public address, port and time, with CSV
  export and audited searches. Its retention is its own setting, `NAT_RETENTION_DAYS` (default
  180 days; the customer sets the legal minimum). Sessions now show the public address and the
  matching rule. "Who" is the IP, MAC and DHCP host name; directory user names stay future work.
  Q16 customer hardware: unknown, so the guide and installer stay generic: minimums, installer
  checks, NICs supported by DPDK. Q18: the customer's network manager installs with the guide;
  Gencore steps in if needed. Q20: the name "Gencore NGFW" and English are correct. (Owner)

- 2026-11-26: Q1 team: the owner and Claude, no other engineers. Q2 reference hardware: none
  will be bought; performance is measured in the KVM lab only and on the customer's hardware at
  installation. Q3 market: a single customer. Q7 IANA enterprise number: deferred; the lab
  placeholder (65535) is used inside the appliance only, which is acceptable while no third-party
  collector reads Gencore's IPFIX records. (Owner)

- 2026-11-26: Q14 nDPI licence path, decided by industry practice at the owner's instruction: stay on nDPI 5.0 (a) and write Gencore TLS/QUIC/DNS/DHCP extractors (b, task DPI-08); no ntop licence (ADR-0031 addendum). Also by industry practice: ADR-0035 accepted (per-rule inspection, separate busy/down failure modes, ADR-0038), EVE spool for every event type (ADR-0036 addendum), suricata-update style rule overrides and Vectorscan (ADR-0037 addendum). (Owner, via review)

- 2026-11-13: No purchased components; no licenses that restrict commercial use or force opening our code. (Owner)
- 2026-11-13: Commercial, state-of-the-art product quality bar; not a prototype. (Owner)
