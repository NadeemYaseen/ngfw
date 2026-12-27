# ADR-0011: Engine configuration is generated in Go with token whitelists, not text templates

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

The agent renders the appliance configuration into third-party engine configs: Kea (JSON), and
the line-oriented Unbound and FRR formats, later strongSwan and Suricata (ADR-0004, ADR-0006).
The first scaffold (`engines/*/…tmpl`, 2026-11-13) used Go `text/template`. The agent threat
model (TB1, "config injection") rates the vtysh path medium risk and requires strict whitelist
tokenisation. A text template interpolates strings verbatim, so a newline in a BGP neighbor
description, an RPZ URL or a hostname becomes a new engine statement (for FRR that can mean
arbitrary routing changes; for Unbound, new `server:` options). JSON templates have the same
problem with quotes.

## Decision

1. Every engine renderer is Go code in `agent/internal/render` that builds its output
   programmatically. JSON engines (Kea) marshal Go values with `encoding/json`, which escapes
   everything by construction.
2. Line-oriented engines (Unbound, FRR, later strongSwan swanctl.conf) pass every
   operator-supplied value through a typed token check before it is written: identifiers,
   host names, DNS names, IP addresses and prefixes (parsed and re-printed by `net/netip`), http(s)
   URLs, and no-space passwords. A value that fails is a render error, reported as an
   `engine.<name>.render` problem at commit/validate time. Free text (descriptions) is sanitised to a
   single line without comment or quote characters.
3. Engine-native validators run on staged copies during `Applier.DryRun` (`kea-dhcp4 -t`,
   `unbound-checkconf`, `vtysh --dryrun`). On appliance builds a missing validator is an error
   (`renderers.strict`); on developer machines it is a warning.
4. Apply writes only changed files (atomic rename), reloads or restarts the engine's systemd unit,
   and restores the previous files if the reload fails. Engines not used by the configuration are
   stopped. Order: FRR, Kea, Unbound (routing before the services that depend on reachability).
5. Golden files of the example appliance configuration (`agent/internal/render/testdata/`) are the
   reference output; the `engines/{kea,unbound,frr}` templates are removed. `engines/` keeps
   packaging notes and the templates not yet replaced (Suricata, strongSwan).

## Alternatives considered

- **text/template with escaping helpers**: every call site has to remember the right helper; one
  omission reopens the injection. Rejected.
- **FRR northbound gRPC / YANG instead of frr.conf**: typed and attractive, but the northbound API
  does not yet cover all daemons we need and adds a gRPC dependency on an FRR build option. Revisit
  for incremental changes when ENG-01 reaches route maps and BFD.
- **Kea control-channel `config-set` instead of files**: avoids restarts, but a file on disk is
  still needed for boot; we can add `config-reload` over the control socket later without changing
  the generator.

## Consequences

- `agent/internal/render`: `Pipeline` (implements `configstore.Applier`), `Engine`, `Kea`,
  `Unbound`, `FRR`, `StrongSwan`, `Systemd`, `ExecRunner`; wired when `renderers.enabled` is true.
- strongSwan has no offline syntax checker; its renderer relies on the whitelist and writes the PSK
  base64-encoded so no secret character can alter the syntax.
- New engines follow the same pattern (strongSwan for ENG-03, Suricata for IDS-03). The VPP
  renderer (AGT-03) is a separate engine-like stage using govpp instead of files.
- The token checks duplicate some `pkg/appconfig` validation on purpose: the validator protects the
  operator experience, the renderer protects the engine.

## Addendum 2026-12-27: drift repair and restarts

- **Drift repair.** Every 5 minutes the agent applies the running configuration to the engines
  again (`Pipeline.Repair`), holding the configuration store's commit lock
  (`Store.WithRunning`), so a commit cannot race it.
  - A file that differs from what its engine renders is written back, and the engine
    reloaded.
  - An engine that should run but does not is started. Before, a crashed engine that systemd
    gave up on was only reported by the health check (QA-05).
  - Drift is logged and published as `engines.drift_repaired`.
  - On the lab appliance, timesyncd's drop-in was changed and the unit stopped by hand. The
    next pass, 260 s later, wrote the file back and started the unit.
- **Restart instead of reload.** An engine can ask for one per change (`RestartChecker`).
  Unbound does so when its `module-config` changes (ADR-0094 addendum 2026-12-27).
