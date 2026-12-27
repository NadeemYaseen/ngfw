# ADR-0018: Central config model (templates, policy packages, overrides) and pull delivery

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

CEN-04 manages appliance configuration from Central. It covers:

- shared objects and policy packages;
- templates with variables and per-device overrides;
- compiling to a device document, with versions, diff, scheduled push and rollback;
- drift detection.

The appliance already owns a transactional, versioned, validated config store with
commit-confirmed (ADR-0006, `07-config-store-design.md`). Its document is `pkg/appconfig.Config`,
and the security policy inside it is `pkg/policy.Policy`. Devices talk to Central over the mTLS
device channel (ADR-0015), which has no server push yet.

## Decision

1. **Compile, don't merge on the device.** Central compiles one complete `appconfig.Config` per
   device and the appliance commits it as-is. The device never interprets templates. Every
   input layer is applied in order with RFC 7386 JSON merge patch:
   1. the template assigned to the device, or else to its group;
   2. the policy package assigned to the device or its group, which replaces `/policy` whole;
   3. the device's override patch.

   Arrays are replaced, not merged, because that is merge-patch semantics. Overrides that touch
   a list restate the whole list.
2. **Variables** are substituted in the parsed JSON tree, never in text, so a value cannot inject
   structure.
   - A string leaf that is exactly `${name}` takes the variable's JSON value, of any type.
   - `${name}` inside a longer string is replaced by the value's string form.
   - Precedence, highest first: device variables, group variables, template defaults, built-ins
     (`device.name`, `device.id`, `device.serial`, `group.name`).
   - An undefined variable is a compile error.
   - `$${` escapes a literal `${`.
3. **Validation and versions.** The compiled document gets metadata (source `central`, author,
   message) and must pass `appconfig.Validate`, the same validator the appliance runs. Each
   deploy stores an immutable device config version: document, content hash, author, message,
   and the template and package revisions used. Rollback redeploys an earlier version's document
   as a new version. Diffs use the appliance's merge patch and unified diff, which move to
   `pkg/`.
4. **Pull delivery over the device channel.**
   - The heartbeat reply names the desired version and its content hash. A version with a
     future `not_before` is withheld until then, which gives scheduled push.
   - When the device's last applied Central version differs, the agent fetches the document
     (`GET /device/v1/config`) and commits it with source `central`. The commit uses
     commit-confirmed (10 minutes), which the agent confirms after its next successful
     heartbeat. A change that cuts the device off from Central therefore reverts by itself.
   - The agent reports the result (`POST /device/v1/config/status`): applied or failed, problems,
     and the resulting running content hash.
5. **Drift.** The content hash is SHA-256 of the canonical document without `metadata`
   (`appconfig.ContentHash`). Every heartbeat reports the running content hash. A device whose
   running hash differs from its applied Central version's hash has drifted, for example
   through a local change on the appliance UI. Central shows this. Re-deploying restores the
   Central version. AGT-07's "local override" mode, which refuses Central changes, is a later
   agent option.
6. **Scope.** Templates and policy packages are fleet-wide objects (global operator to change).
   Assigning them, setting variables and overrides, previewing and deploying are per device and
   group-scoped (ADR-0016).

## Alternatives considered

- **Server push over a stream.** This waits for the gRPC streams of CEN-06. With a 60-second
  heartbeat, pull keeps the push latency within a minute and needs no new transport.
- **Text templates (Go `text/template`) over JSON.** Rejected: structure injection, and errors
  only surface after parsing.
- **Per-section ownership (Central owns policy, device owns network).** It is attractive for
  branch autonomy but needs a merge on the device and conflict rules. Overrides in Central cover
  the per-site differences for v1.

## Consequences

- Secrets stay `secret://` references. Their values must already exist on the device, so
  distributing them (VPN PSKs, certificates) is a follow-up.
- A full template must contain every required section, including local admin users. Validation
  catches an incomplete one before anything is stored.
- Push latency is the heartbeat interval. Central can shorten it for devices with pending
  versions later.

## Addendum 2026-12-27: device wake (ADR-0157)

The stream deferred here is not built. Central wakes a device through an HTTPS long-poll
(`GET /device/v1/wait`) driven by PostgreSQL notifications, and the device pulls as before.
A deploy now reaches a device in seconds rather than at its heartbeat interval.
