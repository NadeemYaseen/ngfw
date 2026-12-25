# Support processes

How Gencore supports customers of Gencore NGFW and Gencore Central: what support is offered,
how a case is opened, how fast Gencore responds, how diagnostics are collected, how cases are
escalated, how security issues are handled, and how long a release is supported (DOC-05).

The terms follow common practice for network security vendors: Fortinet, Palo Alto Networks,
Cisco TAC and Check Point. Each defines four severities, measures response time from the
moment a case is opened, and keeps security reports out of ordinary support. Their published
figures are summarised from vendor support pages and are not verified by us. The targets
below are Gencore's own.

## 1. Who is entitled

Support is a subscription service. It is the `support` feature of the licence
(ADR-0132, **System › Licence** on the appliance, **Licences** in Central).

- A licence that is valid, expiring or in its grace period entitles support at the tier its
  contract names.
- After the grace period, Gencore still takes the case. It points the customer to the renewal
  and helps only with security issues (§7) and with getting the licence renewed.
- **Transition:** no licence files have been issued yet, because the production signing key is
  pending (ADR-0132 §8). Until they are, the current customer's contract is the entitlement.
- The case form asks for the **licence number** and the appliance's **device id**. Both are on
  System › Licence and in every support bundle (`license.json`).

## 2. Support tiers

| | Standard | Premium |
| --- | --- | --- |
| Included with | every subscription | an add-on to the contract |
| Hours for Severity 1 and 2 | business hours, Monday to Friday, in the customer's time zone named in the contract | 24 × 7 × 365 |
| Hours for Severity 3 and 4 | business hours | business hours |
| Channels | support e-mail, case portal | support e-mail, case portal, telephone for Severity 1 |
| Remote session (customer-controlled screen share) | when Gencore asks | when either side asks |
| Named contact at Gencore | no | yes |
| Upgrade planning help (once a year) | no | yes |

The contacts are `<SUPPORT-CONTACT>` and `<SUPPORT-PHONE>`. They are placeholders: the owner
fills them in before the first contract that uses them (OPEN-QUESTIONS Q24).

## 3. Severity levels and response targets

The customer proposes a severity when opening the case. The support engineer confirms it, and
may change it with the customer's agreement as the facts become clear.

| Severity | Definition | Examples |
| --- | --- | --- |
| **1: Critical** | Production network down or severely affected; no workaround. | Traffic does not pass; both HA nodes down; the appliance does not boot after an update and rollback failed; a suspected active compromise |
| **2: High** | Major function impaired; production runs degraded; no acceptable workaround. | HA failover does not work; VPN for a site down; IPS forced into bypass; Central cannot push configuration to a group |
| **3: Medium** | Partial or non-critical loss of function; a workaround exists. | A report is wrong; one page of the UI fails; a single client misclassified; a ruleset update fails but the old one runs |
| **4: Low** | Questions, documentation, cosmetic issues, feature requests. | How to configure a feature; a typo; a request for a new report |

Targets are measured from the time the case is opened:

| Severity | First response, Premium | First response, Standard | Updates to the customer | Target for a workaround or restoration |
| --- | --- | --- | --- | --- |
| 1 | 1 hour, any time | 2 business hours | every 4 hours (Premium: every 2) until restored | 24 hours |
| 2 | 4 hours, any time | 4 business hours | every business day | 3 business days |
| 3 | 1 business day | 1 business day | every 3 business days | next regular release, or a documented workaround |
| 4 | 2 business days | 2 business days | when there is news | considered for a future release |

- "First response" means a support engineer has read the case, confirmed the severity, and
  asked for what is missing. An automatic acknowledgement does not count.
- A Severity 1 case continues outside business hours only under Premium. Under Standard, it
  continues at the start of the next business day unless the customer has bought an incident
  extension.
- Restoration comes first: a workaround, a rollback (`gencore-rollback`, guide 10.5), or a
  configuration change. The root-cause fix follows in a release.
- The customer keeps someone reachable for a Severity 1 case. If they cannot, the case moves
  to Severity 2.

## 4. Opening a case

The customer sends:

1. the licence number and the device id (System › Licence);
2. the product version (System › About, or `gencore-agent -version`);
3. the severity and its business impact;
4. what happened, when it started, what changed just before it (updates, configuration
   commits: System › Configuration shows the history), and what was already tried;
5. a **support bundle** (§5) taken while the problem is present, or as soon after it as
   possible;
6. for traffic problems, a packet capture (Diagnostics › Packet capture, guide 10.7) of one
   failing connection, if the customer agrees to share traffic.

Within the first response, the support engineer records the case, its severity, and the
versions concerned. They check the known issues: the release notes' "Not yet verified" lists,
guide §11 Troubleshooting and §12 Current limits, and the knowledge base (§8).

## 5. Diagnostic data: the support bundle

The bundle is a `.tar.gz` with a `manifest.json` listing every file and every collection error
(OS-08). It can be taken three ways:

- **Web UI:** System › Support bundle (admin role). The download is recorded in the audit log.
- **API:** `POST /api/v1/system/support-bundle` (permission `system:backup`).
- **Console:** `sudo gencore-agent support-bundle -config /etc/gencore/agent.json`, for when
  the web UI or API is not reachable. It writes `/var/tmp/gencore-support-<host>-<time>.tar.gz`,
  or the file named with `-out` (`-out -` writes to standard output). It reads the
  configuration store read-only, so it also works while the agent runs, and it is recorded in
  the audit log. It leaves out what only the running agent has: health checks and live
  data-plane counters.

What it contains:

- versions;
- health;
- the running and candidate configuration with every secret replaced by `<redacted>`
  (`secret://` references are kept, password hashes removed);
- configuration history metadata;
- the last 1000 audit entries;
- the hardware plan;
- the licence state;
- data-plane counters;
- engine configurations, with FRR passwords redacted;
- host facts;
- the last 5000 lines of agent and engine logs;
- VPP `show` output;
- the nftables rule sets;
- the agent's heap profile and goroutine stacks.

It never contains the strongSwan secrets file, private keys, the secrets store, or traffic.

**Handling.** A bundle holds IP addresses, host names and user names, which are personal data
under most privacy laws.

- Customers send it through the case portal, or another channel agreed for the contract, not
  as a plain e-mail attachment.
- Gencore keeps bundles only with the case, restricted to the engineers working on it.
- Bundles are deleted 90 days after the case is closed, unless the customer asks for earlier
  deletion.
- Packet captures are treated the same way.
- A data processing agreement covers this where the customer's law requires one.

**Central.** Central has no bundle command yet. For a Central problem, the customer sends:

- `gencore-central version`;
- the service log (`docker compose logs gencore-central`, or `kubectl logs` for the Helm
  deployment) for the time of the problem;
- the readiness output (`/readyz`).

For an appliance managed by Central, the appliance's own bundle is the main source.

## 6. Escalation

| Level | Who | Takes |
| --- | --- | --- |
| L1: intake | the support engineer on duty | every case: severity, data collection, known issues and the knowledge base, configuration help, workarounds |
| L2: product engineering | Gencore engineers for the area (data plane, Central, IDS, VPN) | reproducing the fault in the lab, analysing bundles and captures, deciding whether it is a defect |
| L3: development | the component's code owner (`CODEOWNERS`) | code fixes, patches, the release that carries them (`09-release-process.md`) |

Escalation is automatic by time when the restoration target is at risk:

- Severity 1: to L2 at once and to L3 after 4 hours without a workaround; the owner is told
  at once;
- Severity 2: to L2 after one business day, to L3 after three;
- Severity 3 and 4: to L2 when L1 cannot answer within the response target.

The customer can also ask for a management escalation at any time, to the owner of the
support process (Gencore product owner). They get an answer within one business day, or
4 hours for Severity 1.

Cases caused by an upstream component (VPP, DPDK, Suricata, FRR, strongSwan, nDPI, ClickHouse,
Debian) are still owned by Gencore. L2 or L3 reports the issue upstream, with the customer's
data removed, and carries a patch when the upstream fix is not yet released
(`dataplane/patches/` for VPP).

## 7. Security issues

Security reports do not go through ordinary support cases.

- Anyone who suspects a vulnerability in Gencore NGFW follows `SECURITY.md`: a private
  channel, optionally encrypted. This includes customers, researchers and Gencore staff.
- A support engineer who sees a possible vulnerability in a case moves the details to that
  channel. They keep only a reference in the case, and do not discuss exploit details there.
- Triage, rating, fix deadlines and disclosure follow `docs/security/vulnerability-management.md`
  (SEC-07, ADR-0119). The deadlines are Critical 7 days, High 30, Medium 90. Out-of-band
  security releases follow `09-release-process.md` "Security releases".
- A **suspected active compromise** of a customer's appliance is a Severity 1 support case.
  The vulnerability handling runs beside it.
  - First, the customer keeps the evidence: a support bundle, the audit log
    (System › Audit, exported), and captures.
  - Then Gencore helps contain the compromise: isolate the management network, rotate the
    admin credentials and API keys, and re-image from a signed release.
- Security fixes are never withheld for licensing reasons (ADR-0132 §3).

## 8. Knowledge base

- **Where:** customer-facing articles are the admin guide's §11 Troubleshooting and §12 Current
  limits, plus each release's "Not yet verified" list in the release notes. Longer articles
  go to `docs/guide/kb/` and are linked from §11.
- **When:** support writes or updates an article:
  - after every Severity 1 or 2 case;
  - after any question that came up twice;
  - when a release changes a documented behaviour.
- **What:** the symptom as the customer sees it, how to confirm it (the bundle file or command
  to look at), the workaround, and the release that fixes it.
- A case is closed only after the customer confirms the problem is solved, or after 10
  business days without a reply following a proposed solution. The closing note says whether a
  knowledge-base change was made.

## 9. Release support and end of life

Gencore NGFW is before 1.0, with releases 0.0.x delivered to one customer (`11-delivery-plan.md`).
The policy has two stages.

**Before 1.0 (now):**

- The **latest release** is supported. The **previous release** stays supported for **90 days**
  after its successor is delivered, so each site has a window to upgrade.
- Fixes, including security fixes, ship in a new release. The upgrade path from every
  supported release to the latest is tested (QA-04, `09-release-process.md`).

**From 1.0 (general availability):**

- Each **minor release** (1.1, 1.2, …) receives bug and security fixes in patch releases for
  **18 months** after it is delivered.
- Once a year, one minor release is named **long-term support (LTS)**. It receives security
  and critical fixes for **36 months**.
- **End of life is announced at least 6 months ahead**, in the release notes and to every
  contract contact. After end of life, Gencore answers questions but makes no fixes. The fix
  for any issue is to upgrade.
- An upgrade is supported from any release still in support, directly or through at most one
  intermediate release named in the release notes.

**Platforms:**

- A GencoreOS release reaches end of life no later than its Debian base's LTS end
  (`os/VERSIONS`).
- A hardware or hypervisor platform is dropped only with the same 6-month notice.
- Third-party components follow their upstream support windows (VPP, Suricata, ClickHouse LTS;
  `dataplane/VERSIONS`). A release whose components leave upstream support is either rebased
  or brought to end of life with that release line.

**Licensing:** end of life of a release is independent of the licence. A valid subscription
entitles the customer to upgrade to a supported release.

## 10. Review

The support process owner reviews this document once a year and after every Severity 1 case.
They look at the response times reached against the targets, the escalations, and the
knowledge-base changes. The figures go into `docs/STATUS.md`.
