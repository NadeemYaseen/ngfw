# ADR-0155: Saved explorer views kept on the appliance, per administrator

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

The Sessions and Flow records explorers can save their filters under a name (UI-06). Until
now the views were kept in the browser's local storage, so they were lost with the browser
profile and missing on another computer. Firewall consoles keep such settings per
administrator on the device or the manager (FortiGate's per-admin GUI settings, Palo Alto's
saved log filters, SIEM saved searches).

Saved views are not configuration. Saving one must not create a commit, a version or an audit
entry, and must not need the configuration permission: an auditor saves views too.

## Decision

1. Keep the views in `<data_dir>/views.json` (mode 0600, written atomically), keyed by
   administrator and explorer (`agent/internal/prefs`).
2. `GET` and `PUT /api/v1/auth/views/{view}` read and replace the signed-in administrator's
   views of one explorer. Only browser sessions can use them (API keys have no user of their
   own); any role can. The limits are 50 views per explorer, unique names up to 60
   characters, and up to 24 filters of up to 256 characters each.
3. A removed administrator's views are deleted when the configuration that removes them is
   applied. Only local administrators sign in, so the configured users are all the owners.
4. The UI moves views an earlier release kept in the browser to the appliance once, the first
   time an explorer opens with none stored there.

The views are not in configuration backups, which hold configuration, secrets and keys. Losing
them costs an administrator a few clicks.

## Alternatives considered

- **Store them in the configuration**: every save would be a commit with a version and an audit
  entry, and would need the configuration permission. Rejected.
- **Keep them in the browser**: the earlier behaviour. They are lost with the profile and not
  shared across computers. Rejected.
- **Keep them in Central**: an appliance without Central would have none. Central's own
  console can keep its views the same way when it gets explorers.

## Consequences

- Views follow the administrator across browsers on the same appliance. They do not follow
  them across appliances.
- One more state file in the data directory. Its size is bounded by the limits and by 1,000
  administrators.
