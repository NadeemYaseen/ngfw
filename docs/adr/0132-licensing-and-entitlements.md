# ADR-0132: Licensing and entitlements: signed licence files verified offline, never stopping traffic

- Status: accepted
- Date: 2026-12-25
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)

## Context

DOC-04 asks for an entitlement and licensing system: offline-capable licence files and
feature flags. Gencore sells one product in several tiers (`00-vision-and-scope.md`: Edge,
Enterprise, Datacenter, Virtual, and Central for fleets). The vision promises "no per-feature
licenses": every tier runs the same software with every feature.

Constraints:

- **Offline.** Appliances may have no Internet access, and Gencore runs no licence server. Any
  check must work with nothing but the file and keys built into the product.
- **The customer runs VMware VMs** (the first site runs 0.0.2 on VMware/VMXNET3). VMs are
  cloned, restored from snapshots and moved between hosts; HA pairs exist (ADR-0122).
- **Upgrades must not break the running site.** It has no licence today, and none can be issued
  until Gencore holds a signing key.
- **No purchased components** (`02-license-policy.md`). The standard library's
  `crypto/ed25519` is enough.

How the industry does it (vendor documentation, summarised; not verified by us):

- **Fortinet** (FortiGate and FortiGate-VM): a licence file per device or VM, uploaded in the
  GUI; FortiGuard subscriptions (IPS, AV, web filter) run to a contract date. After expiry
  traffic still flows; signature updates stop and the device warns ahead.
- **Palo Alto Networks** (VM-Series, Panorama): auth codes that become licence keys. Expired
  threat-prevention subscriptions stop new content updates, but the firewall keeps enforcing
  with what is installed. Panorama licences cap how many firewalls it manages.
- **Cisco Smart Licensing** (and its offline Specific License Reservation): "out of compliance"
  is reported and warned about. For many products nothing is switched off.
- **Sophos and Check Point**: subscription blades stop updating after expiry, with grace
  periods. Base firewalling continues.
- **Signed licence files** verified offline with an embedded public key are the usual design for
  disconnected installations (JetBrains offline keys, HashiCorp Enterprise licences, Elastic
  licences). The signature is Ed25519 or RSA over a small JSON payload.

The common rules are: never stop forwarding traffic, warn well before expiry, give a grace
period, and degrade only the services the subscription pays for. Updates are the main one.

## Decision

1. **Model: tier plus subscription term.** A licence names the customer, the **tier** (edge,
   enterprise, datacenter, virtual), the **kind** and the **features** it entitles. It has a term:
   `not_before` to `expires_at`, usually a year, renewed by a new licence with a new number.
   - All tiers include all features by default (the vision's "no per-feature licenses"). The
     feature list exists for evaluation licences and future bundles, not to split the product.
   - Features are **subscription services**:
     - `ips_updates`: ruleset updates;
     - `threat_intel`: threat feeds and URL category lists;
     - `geoip_updates`: GeoIP data;
     - `central`: management by Central;
     - `support`: Gencore support (`docs/plan/13-support-processes.md`).
   - Kinds:
     - **appliance**: one appliance, standalone or managed;
     - **fleet**: a pool of N appliance seats held by Central. It sets how many appliances
       Central may manage, and Central hands it to each appliance it covers.

   The tier is informational on the appliance; throughput is not metered.

2. **Signed licence files.** A `.lic` file is a JSON envelope:
   `{"format":"gencore-license-v1","key_id","payload","signature"}`.
   - `payload` is the base64 of the JSON entitlement.
   - `signature` is Ed25519 over `"gencore-license-v1\n"` followed by those exact payload
     bytes. This separates the domain, so a licence key signs nothing else, and needs no JSON
     canonicalisation.
   - `key_id` is the first 16 hex digits of the SHA-256 of the public key, so keys can be
     rotated: products trust a list of keys.
   - Unknown fields are refused in the envelope and the payload. Files are limited to 64 KiB.
   - Verification is offline, in `pkg/license`, used by both the agent and Central. Nothing
     calls home.

3. **Expiry never stops traffic.** Forwarding, firewall, NAT, routing, VPN, DPI and IDS/IPS with
   the rules already installed work with or without a licence. When a licence is past its grace
   period:
   - the appliance's updater refuses update-repository artefacts of the classes `rulesets`,
     `feeds` (threat feeds and URL categories) and `geoip`, before anything is downloaded. The
     refusal is reported to Central as "rejected" with the reason. It is not recorded as final,
     so the same offer installs once the licence is renewed;
   - **GencoreOS updates are never withheld**, so security fixes reach every appliance. As is
     usual, access to new releases is governed at Gencore's distribution, not on the device;
   - feeds the customer configures with their own URL (their own sources) are not Gencore
     services and are not gated.

4. **States and warnings.**
   - The states are `valid`, `expiring` (60 days or fewer before expiry), `grace` (after expiry,
     30 days by default, 0 to 90 days as set in the licence), `expired` (past grace),
     `not_yet_valid` (before `not_before`, treated like expired) and `unlicensed`.
   - The UI, the API and the support bundle show every non-valid state with a sentence that
     says what still works. The agent logs the warnings daily.
   - **Central** stops enrolling and approving *new* appliances when its fleet licences are
     used up or past grace. Appliances it already manages stay managed: configuration,
     monitoring and updates continue. The check sits where the first device certificate is
     issued, so it covers auto-approving tokens and manual approval, and not renewals.
     Without any fleet licence, Central is not limited.

5. **No hardware binding.** Licences are not bound to CPU ids, MAC addresses or VM UUIDs.
   VMware clones, restores and host moves change those, and binding would turn routine
   operations into outages. Instead:
   - A licence can **optionally list appliance device ids** (the agent's random UUID in
     `<data_dir>/device-id`). The appliance and Central refuse a bound licence elsewhere.
   - Appliance counts are enforced where they can be: Central counts seats (an appliance
     licence goes to one device, a fleet licence to at most N).
   - Beyond that, licensing is contractual, and audits go through support bundles. These hold
     the licence state. This is the honour-system model that Cisco and others use for offline
     and virtual deployments.
   - An HA pair needs two seats. That is simple, and the pair is two appliances.
   - The appliance keeps the latest time it has seen. A clock set back more than a day does not
     revive an expired licence.

6. **Unlicensed appliances are not degraded, for now.** No licence has been issued yet, and none
   can be until Gencore holds the signing key (§8). Until then:
   - an appliance with no licence runs everything and shows "No licence" (`enforced: false`);
   - this keeps the current site and the upgrade path unchanged;
   - once every installation has a licence, a later ADR can make unlicensed appliances behave
     like expired ones after an evaluation period;
   - a licence that is installed is enforced as described in §3.

7. **Development licences.** For tests and the lab:
   - products also trust the **development keys** in a configured file:
     - agent: `license_dev_keys_file` or `GENCORE_AGENT_LICENSE_DEV_KEYS_FILE`;
     - Central: `GENCORE_CENTRAL_LICENSE_DEV_KEYS_FILE`;
   - development keys are honoured while no production key is compiled in, or in a
     development build (version `dev`);
   - a development key can only sign licences marked `dev: true`. These show as "development
     licence" everywhere;
   - tests generate their keys at run time. No private key is ever committed.

8. **Issuing tool and the Gencore key.** `tools/license` (`gencore-license`) is internal and not
   shipped. It has four commands:
   - `keygen`: writes `<out>.key`, a base64 Ed25519 seed with mode 0600 that is never
     overwritten, and `<out>.pub`;
   - `issue`: tier, kind, appliances, device ids, features or `all`, start, days or expiry,
     grace, dev, note;
   - `verify`: checks a file against a public key file;
   - `show`: prints the payload without verifying it.

   The production key is created by a Gencore key holder on an offline machine, at the same
   sitting as the release key ceremony (`docs/security/release-key-ceremony.md`, OPEN-Q23).
   The private key is kept encrypted on two offline media, like the release key. Its public
   line is committed to `pkg/license/keys.go`, and from then on development keys are refused
   in release builds. To rotate, add the new key, issue renewals with it, and remove the old
   key one release after the last licence it signed has expired.

9. **Distribution through Central.** Central stores uploaded licence files (migration 024:
   `licenses` with the raw file and the payload columns, and `license_assignments` with one
   licence per device), verifies them on upload, and assigns them:
   - appliance licences go to one device;
   - fleet licences go to as many devices as they cover;
   - bound licences go only to the devices they name;
   - expired licences are not assigned;
   - licences with assignments cannot be deleted.

   The heartbeat reply carries `license_hash`, the SHA-256 of the assigned file. When it
   differs, the agent fetches `GET /device/v1/license` and **verifies the file again with its
   own keys**: Central can hand out a licence but cannot make one.
   - A Central assignment takes precedence over a locally installed licence. Unassigning
     falls back to the local one.
   - A local override (ADR-0023) does not stop licence delivery. A licence is not
     configuration.
   - A file the appliance refuses is not fetched again until Central assigns another.

   Standalone appliances take the file in **System › Licence** (or
   `PUT /api/v1/system/license`, admin). Fleet licences are refused there.

## Alternatives considered

- **Online activation or a licence server.** This is the usual design for SaaS-connected
  products. It was rejected: appliances are often offline, Gencore runs no such service, and a
  licence server becomes a dependency that can take down customer networks.
- **Hardware or VM binding** (CPU id, NIC MAC, SMBIOS UUID). Rejected for VMware clones,
  snapshots and HA (§5). Optional binding to the device id gives the same protection where a
  customer wants it, without breaking restores.
- **Stopping features at expiry**, such as switching IPS off or blocking configuration
  changes. Rejected: no major vendor stops protection already in place, and doing so would
  turn a missed renewal into a security incident.
- **Per-feature licences per tier.** Rejected: they contradict the vision's "no per-feature
  licenses". The feature list is kept only for evaluations and future bundles.
- **JWT or X.509 attribute certificates as the format.** They work, but bring algorithm
  negotiation (JWT `alg`) or ASN.1 parsing for no gain. A fixed Ed25519 envelope is smaller and
  simpler to verify.
- **Enforcing on unlicensed appliances now.** Rejected for this release (§6): no licence can be
  issued yet, and the current site would lose ruleset updates on upgrade.

## Consequences

- New code:
  - `pkg/license`: format, sign, verify, states, keys;
  - `agent/internal/licensing`: the appliance store, Central precedence and the clock guard;
  - the updater's gate;
  - agent API `GET`, `PUT` and `DELETE /api/v1/system/license`, and `license.json` in support
    bundles;
  - Central API `/api/v1/licensing`, `/api/v1/licenses`, `/api/v1/license-assignments` and
    `PUT`/`DELETE /api/v1/devices/{id}/license`, plus the device route
    `/device/v1/license`;
  - the capacity check at certificate issue;
  - System › Licence on the appliance and Central › Licences;
  - the `tools/license` CLI.
- Store errors from a device certificate signer are now wrapped with `%w`, so the capacity
  refusal reaches the API as 403 `license.capacity`.
- Capacity is a soft limit: two concurrent enrolments can exceed it by one.
- Open (owner): create the production licence key (with OPEN-Q23) and commit its public line.
  Then issue the current customer's licence.
- Open: e-mail warnings ahead of expiry through the notification settings; a Central alert
  rule for licences that are expiring; deciding when unlicensed installations stop receiving
  subscription updates (§6).
