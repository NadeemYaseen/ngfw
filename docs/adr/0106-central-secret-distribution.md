# ADR-0106: Central distributes secrets to devices

- Status: accepted
- Date: 2026-12-24
- Deciders: Gencore (owner), Claude (decided by industry practice at the owner's instruction)
- Implements: CEN-04 "secret distribution"

## Context

An appliance's configuration document never holds key material. Pre-shared keys, VPN user
passwords, RADIUS and BGP secrets are `secret://<name>` references into the appliance's own
secret store (ADR-0011). Central compiles and pushes documents (ADR-0018), but until now every
referenced value had to be set on each appliance by hand. That does not scale to a fleet. It
also makes rotation, such as changing a shared site-to-site key, a device-by-device job.

Management systems separate the two kinds of data the same way. FortiManager keeps device
secrets encrypted in its database and installs them with the configuration. Panorama keeps
them in templates, encrypted with a master key. Ansible and Terraform keep references to a
vault and resolve them at apply time.

## Decision

1. **Central holds named secrets** (`central_secrets`, migration 014):
   - Each value is sealed with Central's secrets key (AES-256-GCM, ADR-0016 §5). The
     associated data is the secret's name, so a sealed value cannot be moved to another row.
   - The API is write-only. `GET /api/v1/secrets` (auditor) lists the names, descriptions,
     versions and how many devices use each. `PUT /api/v1/secrets/{name}` and `DELETE` need
     an admin and are audited.
   - Password hashes are refused, as on the appliance.
   - A secret that any device's desired configuration references cannot be deleted.
2. **Documents do not change.** Templates and packages keep `secret://<name>`. A device's
   desired document is what defines the secrets it gets: a jsonpath query finds every string
   starting with `secret://`.
   - Names Central does not hold are the appliance's own (set locally) and are left alone.
   - A device can therefore mix Central-managed and local secrets.
3. **Delivery over the device channel (mTLS):**
   - The heartbeat reply carries `secrets_hash`: a hash over the referenced names and their
     change counters. Every write moves the counter. The hash reveals no value.
   - When the hash differs from the one the device last stored, the device fetches
     `GET /device/v1/secrets`. That returns only the values its own desired document
     references, and each fetch is audited.
   - The agent writes the values that differ into its secret store, then records the hash.
4. **Ordering and re-apply:**
   - Secrets are synced before a new configuration version is fetched, so the version is
     validated and rendered with the values it references.
   - When only a value changed, the agent commits the running document again (`Reapply`).
     It does this **provisionally**, with the 10-minute commit-confirmed used for pushes,
     because a changed VPN key can cut the path to Central. The next heartbeat confirms it.
   - Under local override (ADR-0023) nothing is fetched.
5. **What Central and the device do not do:**
   - Central does not push secrets that are no longer referenced.
   - The device keeps old values: they are harmless, and its store refuses to delete
     referenced ones.

## Alternatives considered

- **Inline the values into the pushed document:** this breaks the rule that documents hold no
  key material. Versions, diffs, drift hashes and exports would all carry secrets. Rejected.
- **An external vault (HashiCorp Vault/OpenBao) queried by devices:** it adds a component and
  a second trust path for every appliance. A vault can still feed Central's API later.
- **Per-device or per-group values for one name:** this is useful for per-site keys, but
  template variables already cover it (`secret://psk-${device.name}`). Revisit if operators
  ask.

## Consequences

- One `PUT` rotates a key on every device that uses it within a heartbeat or two. Each
  device's re-apply is confirmed like a deployment and visible in its version history.
- Central's secrets key is now needed for device configuration, not only for SSO and TOTP.
  Losing it means setting every value again, so `central/README.md` now says to back the key
  file up separately from the database backups.
- Each heartbeat costs one indexed query over the device's latest document.
- End-to-end test: `TestSecretDistributionEndToEnd` runs a real Central, PostgreSQL and an
  enrolled agent with a real config and secret store. It checks:
  - delivery before apply;
  - no re-apply when nothing changed;
  - rotation with confirm;
  - refusing to delete a secret in use;
  - that the value never appears in the API.
