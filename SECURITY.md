# Security Policy

Gencore takes the security of Gencore NGFW (the appliance software, GencoreOS, the data plane
and Gencore Central) seriously. If you believe you have found a vulnerability, please tell us
privately so that we can fix it before it is public.

## Reporting a vulnerability

- **E-mail:** `<SECURITY-CONTACT: e.g. security@gencore.example>` *(placeholder: the product
  owner fills in the real address before this policy is published)*.
- **Encryption:** PGP key `<PGP-FINGERPRINT>` at `<PGP-KEY-URL>` *(placeholder)*. Please
  encrypt anything that contains exploit details or customer data.
- Please do **not** report vulnerabilities through public issues, forums or social media.
- The same contact is published in machine-readable form as `security.txt` (RFC 9116; template
  `docs/security/security.txt`, to be served at `/.well-known/security.txt` on Gencore's site).

Include what you can:

- the product and version (`gencore-agent version`, the Central version, or the release
  bundle name);
- the component (web UI, agent API, data plane, VPN, IDS, Central, update path, …);
- steps to reproduce, a proof of concept, and the impact you observed;
- whether the issue is already known to others or public;
- how you would like to be credited (or that you prefer not to be).

## What is in scope

- Gencore NGFW releases and the current development branch: the agent and its API, the web UI,
  GencoreOS images and installers, the release bundles and their update and signing path, the
  Gencore VPP plugins, and Gencore Central.
- Third-party components as we ship and configure them (VPP, DPDK, nDPI, Suricata, FRR,
  strongSwan, OpenVPN, Kea, Unbound, ClickHouse, Debian packages). A flaw in the upstream
  component itself should also go to its maintainers; we will help coordinate.

Out of scope: denial of service by traffic volume alone (bandwidth exhaustion), findings that
need physical access to an unlocked appliance or a compromised administrator account,
self-XSS, missing best-practice headers without a demonstrated impact, social engineering of
Gencore staff or customers, and tests against systems you do not own or are not authorised to
test (including any customer's appliance).

## What you can expect

| Step | Target |
| --- | --- |
| Acknowledgement of your report | within 3 business days |
| First assessment (confirmed or not, severity) | within 10 business days |
| Status updates | at least every 14 days until it is fixed |
| Fix released | by severity: Critical 7 days, High 30 days, Medium 90 days, Low with the next planned release (from confirmation) |

The severity rating, the fix targets and how fixes ship are described in
[docs/security/vulnerability-management.md](docs/security/vulnerability-management.md).

## Coordinated disclosure

- We ask you to keep the details private until a fix is available, or for **90 days** from
  your report, whichever comes first. We may ask for more time when a fix needs an upstream
  project or customer deployments are at risk; we will explain why.
- When the fix is released we publish an advisory in the release notes (affected versions, the
  fix, workarounds, credit to the reporter unless you prefer otherwise) and request a CVE
  identifier where the issue warrants one.
- If a vulnerability is being exploited in the wild, we may publish an advisory with
  mitigations before a fix is ready.

## Safe harbour

We will not pursue or support legal action against you for security research that:

- is done in good faith to find and report vulnerabilities in Gencore NGFW;
- tests only systems you own or are explicitly authorised to test (for example your own
  appliance or a lab installation), and avoids harm to others' data, privacy and service;
- accesses, keeps or shares no more data than needed to demonstrate the issue, and deletes
  it afterwards;
- gives us reasonable time to fix the issue before disclosure, as above.

We consider such research authorised, and we will not treat it as a violation of our licence
terms' restrictions on reverse engineering for the purpose of finding vulnerabilities. If a
third party takes action against you for research that followed this policy, we will make it
known that you acted under it. This safe harbour follows the disclose.io core terms (CC0).

We do not currently run a paid bug bounty.
