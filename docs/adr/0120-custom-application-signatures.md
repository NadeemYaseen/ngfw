# ADR-0120: Custom application signatures (nDPI custom protocols)

- Status: accepted
- Date: 2026-12-24
- Deciders: Claude (by industry practice, at the product owner's standing instruction)

Number note: picked with room for ADRs other sessions were adding (0116 was on master).

## Context

DPI-06 asks for custom application signatures managed from the UI and Central. Operators need
to name in-house and regional applications that nDPI does not know (an intranet, a payroll
SaaS, a local bank), so that app rules, bandwidth limits, IPS bypass and reports can use them,
as they can on Palo Alto (custom App-ID), Fortinet (custom application signatures) or Sophos.

What exists:

- gdpi runs nDPI 5.0 per worker thread (ADR-0032). App objects name nDPI protocols and
  categories; gdpi resolves the names to protocol ids when the agent sets an app rule or a
  bypass policy (ADR-0034, ADR-0090), and refuses unknown names, so the commit fails with the
  name.
- `security.dpi.custom_apps` was reserved in the appliance model (AGT-02) with hosts, prefixes
  and ports, validated, but nothing rendered it.
- nDPI 5.0 reads custom protocols from a file (`ndpi_load_protocols_file`, the format of its
  `protos.txt`): `host:"<name>"` (matched against TLS/QUIC SNI, HTTP Host and DNS names),
  `ip:<prefix>`, `ipv6:[<prefix>]`, `tcp:<port>` / `udp:<low>-<high>`, then `@<Name>`. A name
  that is already an nDPI protocol extends that protocol instead of creating one. The file is
  read only while a detection module is initialised, before `ndpi_finalize_initialization`.
  Custom protocols get ids after nDPI's own, in file order.
- Central compiles each device's appliance document from a template, a policy package and an
  override (ADR-0018): any field of the document, `security.dpi` included, is managed from
  Central's templates without Central-specific code.

## Decision

1. **Model: `security.dpi.custom_apps[]`** in the appliance configuration (not the policy
   document): a custom application is a classification definition, like DPI itself, and the
   policy only refers to it by name, as it does to nDPI's applications.
   - `name`: a letter, then letters, digits, `_` and `-`, at most 48 (no `.`: app objects
     use `Master.App`; spaces and quotes would be rewritten by nDPI);
   - `description`;
   - `hosts`: host names, matched by nDPI's host matcher against the SNI, HTTP Host and DNS
     names;
   - `prefixes`: server networks, IPv4 or IPv6;
   - `ports`: `tcp:<port>`, `udp:<port>` or `tcp:<low>-<high>`, at most 5 per protocol
     (nDPI keeps 5 port ranges per protocol).

   Limits: 256 applications, 64 hosts and 64 prefixes each. At least one host, prefix or port.
   Names are unique, case-insensitively (nDPI looks names up without case).
2. **The agent renders one line per application** into a protocols file and loads it into
   gdpi, before app rules are set, so rules can name new applications in the same commit. The
   file's id (a hash of its content) is read back for drift repair. Removing the last
   application unloads the file.
3. **gdpi 0.14.0, `gdpi_custom_protocols_load` / `_get`:** under the barrier, gdpi builds a new
   module for every thread with the file and swaps them in; on any error nothing changes.
   - The call carries the number of applications the agent wrote; gdpi compares it with the
     protocols the file added, so a name that collides with an nDPI protocol (which would
     silently extend it) or a duplicate fails the commit. The agent cannot check this itself:
     it does not have nDPI's name list.
   - Flows still being classified finish with nDPI's guess, through the normal end of
     classification (verdict and record). Classified flows keep their application, renumbered
     by name. App rules and bypass policies are resolved again against the new module. The
     per-application counters grow, and the custom range is zeroed.
   - Before any interface is enabled the file is checked and kept; the modules are built with
     it at the first enable.
4. **Reports, rules and the UI** see custom applications under their names, as nDPI's (IPFIX
   records carry the name). The UI gets a "Custom applications" tab under Policy › Objects; app
   objects name them like any application.
5. **Central:** no new service. The custom applications are part of the appliance document, so
   templates (and device overrides) carry them; the template editor validates them with the
   appliance's own validation.
6. **Signature updates** (the task's "update pipeline") are the configuration itself: operators
   edit, Central rolls the template out with its staged deployment. A Gencore-published
   signature feed (signed, through ENG-05's feed pipeline) is a later step if customers ask.

## Alternatives considered

- **Custom applications in the policy document:** they would travel with policy packages, but
  `security.dpi` already holds DPI settings, and signatures are not rules. Central templates
  reach them either way.
- **Matching in gdpi instead of nDPI** (host suffixes against the SNI, as URL categories do,
  ADR-0089): it would work without touching nDPI's modules, but the application would not be an
  nDPI protocol, so app rules, counters, records and bypass would each need a second code path.
- **Restarting VPP to load the file:** simplest in C, but every edit would interrupt
  forwarding. Rebuilding the modules under the barrier costs one module initialisation per
  thread (tens of milliseconds and a few MB each, unverified until measured on the dev VPP).
- **nDPI's `nbpf:` and `ja4:` rules:** nBPF is not compiled in; JA4 rules can follow when
  someone asks (JA4 fingerprints are already recorded, ADR-0102).
- **Letting a custom name extend an nDPI protocol** (nDPI's own behaviour): convenient, but an
  operator could change what "YouTube" matches by accident. Refused; adding hosts to a built-in
  protocol can be a separate, explicit option later.

## Consequences

- Operators define applications without waiting for nDPI; rules, limits, bypass and reports use
  them by name.
- Every change rebuilds the nDPI modules: flows being classified at that moment get nDPI's guess
  instead of a full classification.
- How nDPI ranks a custom port rule against its own dissectors, and its host matching
  (suffix with label boundary or substring), are as documented upstream and **unverified** here
  until the live test on the dev VPP: the C change compiles (plugin build in Docker,
  2026-12-24) but has not run. The dataplane CI and a `TestLiveCustomApps` run are needed
  before the feature ships.
- Follow-up: the live test; categories for custom applications (nDPI takes a numeric category
  id); an explicit "extend a built-in application" option; a signed signature feed if asked.

## Addendum 2026-12-27: live check

`TestLiveCustomApps` passes on the dev VPP, with gdpi built from source at the CI build's level
(run 52037211141).

- A custom application matched by host name is denied by an app rule; a TLS connection with
  another name to the same server passes.
- A custom application matched by server port is classified.
- A name nDPI already has fails the commit and leaves the loaded set.

Host-name and port matching are therefore no longer unverified. Categories for custom
applications, extending a built-in application, and a signed signature feed stay follow-ups.
