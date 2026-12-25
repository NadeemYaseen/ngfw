# ADR-0085: Updates from a mirror for appliances without Central

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0022 (release service and updater), ADR-0081 (A/B updates), AGT-08

## Context

The updater (ADR-0022) installs signed artefacts only on offers from Gencore Central:

- GencoreOS bundles;
- GeoIP data;
- later, rulesets and feeds.

ADR-0022 §4 says that appliances without Central "use the same client against a plain HTTPS
mirror URL", but nothing builds a mirror or uses one. Today an appliance without Central has
two ways to update:

- GencoreOS: the operator uploads a bundle by hand (ADR-0081 §8);
- GeoIP: nothing.

Standalone firewalls usually work the same way: the appliance checks a vendor or local update
server on a schedule, installs signature and data updates by itself, and installs system
updates only when the operator chooses. A local mirror serves sites without Internet access.
Examples: pfSense and OPNsense mirrors, FortiGuard and its local FortiManager cache, Palo Alto
dynamic updates and Panorama.

## Decision

1. **The mirror is a static copy of Central's TUF repository**, served by any HTTPS server
   (nginx, object storage, a CDN):
   - `gencore-central export-mirror -dir D` writes it:
     - `D/metadata/` holds every root version, the current `N.targets.json` and delegated
       roles, `N.snapshot.json`, and `timestamp.json` written last, so a mirror copied while
       it is being written never points at missing files;
     - `D/targets/<class>/…/<sha256>.<name>` holds the published targets whose artefact has
       been uploaded. These are hard links to Central's blobs when on the same filesystem,
       else copies.
     - Targets no longer published are removed. Old metadata stays, because it is small and
       clients may still ask for it.
   - Central's timestamp expires after 1 day (ADR-0022 §1), so the export runs on a timer,
     hourly, like any TUF mirror sync.
   - Integrity does not depend on the mirror: the agent verifies everything against its own
     TUF root, exactly as with Central.
2. **The update server is part of the appliance configuration:**
   - `system.updates.server` is the mirror's base URL. It must be HTTPS; HTTP is allowed only
     for a private address (`http://10.0.0.5/…` on an isolated site).
   - `system.updates.channel` is `stable` (the default) or `beta`.
   - Nothing is checked when the server is empty, which is the default. Gencore will publish
     its public server's URL when it runs one; until then sites use their own Central's export.
   - An appliance enrolled in Central ignores the setting: Central's rollouts decide.
3. **Checking:**
   - The agent checks the server 5 minutes after start, then every 6 hours, and when the
     operator presses *Check now*.
   - For each class it can install, it picks the newest target that:
     - is on the channel;
     - is compatible with this appliance (RAUC compatible string, for `os`);
     - does not need a newer agent than this one;
     - is newer than the installed version.
4. **Installing:**
   - **Data classes** (`geoip`, later `rulesets` and `feeds`) install automatically: they are
     verified, and they take effect without a reboot.
   - **GencoreOS** is shown on System › Updates as available. It is installed only when an
     administrator presses *Install*. The reboot is a separate action, as with an uploaded
     bundle, and the A/B health gate and rollback (ADR-0081) apply unchanged.
   - Both paths use the same checks and records as Central's offers. Downgrades are never
     offered.
5. **API:**
   - `GET /api/v1/system/updates` gains `mirror`: server, channel, last check, error, and the
     available targets.
   - `POST /api/v1/system/updates/check` checks now.
   - `POST /api/v1/system/updates/install {target}` installs an available target.
   - Both POSTs need the admin role and are audited.

## Alternatives considered

- **Mirror URL in the agent's process configuration** (`/etc/gencore/agent.json`): this would
  need shell access to change. Rejected: the update server is an operator setting like NTP or
  syslog.
- **Install GencoreOS automatically in a maintenance window:** this is what Central's rollouts
  are for (stages, failure thresholds). Without Central, the operator's click is the safe
  default, and the industry norm for system updates.
- **Let the mirror sign snapshot and timestamp:** that would put an online key on every mirror.
  Rejected: a mirror holds no keys at all.

## Consequences

- Sites without Central get GeoIP and system updates from a server they control, or from
  Gencore's once it exists.
- An appliance trusts a mirror no more than Central: the TUF root decides.
- Running the public update server (hosting, the hourly export) is an operations task for
  Gencore. It is recorded in OPEN-QUESTIONS.
