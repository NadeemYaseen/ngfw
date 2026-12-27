# ADR-0100: Device classification from passive evidence with Gencore rules

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

TEL-07 asks for each client's device type (phone, computer, TV, printer and so on), operating
system and maker. NGFWs and NAC products infer these passively.

Their usual signals:

- the DHCP parameter request list (option 55) and vendor class (option 60);
- the host name;
- the MAC address prefix (OUI);
- HTTP user agents;
- traffic to platform services.

They match these signals against a fingerprint database.

What the appliance has today (2026-12-24):

- the host name from Kea leases;
- the MAC from leases or the neighbour tables (TEL-05);
- HTTP user agents (`http_events`);
- the nDPI application of each flow.

DHCP options are not captured: Kea's lease API does not return them, and the Gencore DHCP
extractor is DPI-08, phase 3.

Licence constraints (`docs/research/02-license-policy.md`):

- **Fingerbank**, the common open database, is now sold as a licensed database or a metered
  cloud API. The 2012 ODbL release is stale and share-alike. Neither fits.
- **Nmap's OS database** is under the NPSL, which restricts commercial redistribution.
- **The IEEE MA-L (OUI) public listing** is free to download. Its redistribution terms are not
  verified (OPEN-QUESTIONS 22).

## Decision

1. Classify with Gencore-authored rules in `agent/internal/devclass`. Each signal votes for a
   type, an operating system and a maker, with these weights:
   - a browser user agent: 3;
   - a host name: 2;
   - an application used by one platform only: 1.

   The value with the most weight wins for each field.

   Confidence:
   - **high** when a browser named the platform, or the votes reach 5;
   - **medium** from 2;
   - **low** below that.

   A locally administered MAC address is reported as a private (randomized) MAC. It names no
   maker.
2. Classify when the data is read (`GET /api/v1/analytics/clients/{ip}`, field `device`), not
   when it is collected. Better rules then apply to past data, and nothing is rewritten. The
   result lists its evidence, so an operator can see why.
3. Ship no third-party fingerprint database. MAC-prefix makers wait for OPEN-QUESTIONS 22. When
   allowed, the IEEE listing would be downloaded at build time, and filled into
   `client_identity.vendor` by the identity sources.
4. When DPI-08 extracts DHCP options, add option 55/60 rules, and record them in
   `client_identity.dhcp_fingerprint`.

## Alternatives considered

- **Fingerbank database or cloud API:** must be bought, and the cloud API sends client data to a
  third party. Rejected.
- **Classify at ingest and store `device_type`:** rules could not improve past data, and the user
  agents live in another table. A later central rollup can still store the result.
- **Machine-learned classifier:** needs labelled data we do not have. Rejected for now.

## Consequences

- Devices that show a browser, or a default host name, are classified. Others are "unknown",
  except when an application hints at them. The rules are unverified against a real customer
  network: the lab and the customer's traffic will show which rules are missing. The nDPI
  application names used by the rules are unverified too.
- The client page shows the type, OS and maker, the confidence, the private-MAC flag, and the
  evidence as a tooltip.
- Follow-up tasks:
  - TEL-07 device classification in the clients list (a stored rollup);
  - DPI-08 DHCP option rules;
  - OUI makers after OPEN-QUESTIONS 22.

## Addendum 2026-12-27

OPEN-QUESTIONS 22 is answered. The MAC address block's organisation (IEEE MA-L listing) is
shown as the MAC address maker, and it votes for the maker with weight 1 only when it is a
maker of whole devices (ADR-0154). The clients list shows the maker.
