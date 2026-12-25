# ADR-0091: Network user directory

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)
- Relates to: ADR-0040 (secret store), ADR-0050 (user rules, RADIUS accounting), ADR-0055
  (users in flows), ADR-0066 (PPPoE server, queues), ADR-0067 (user blocks), ADR-0077 (IPsec
  remote access); tasks AGT-13, DP-17, DP-19, DP-20, DP-21, FW-15

## Context

The customer wants one set of network users: people who dial PPPoE, connect by VPN or log in
at a portal. They are not administrators of the appliance. Today each method has its own
list: IPsec remote access has `users` inside its connection, and the PPPoE server (DP-17),
OpenVPN (DP-20) and the captive portal (FW-15) would each add another. A user who uses two
methods would be kept twice, and disabling them would take two edits.

The methods need different secrets:

- PAP compares the password.
- CHAP and MS-CHAPv2, including EAP-MSCHAPv2 for IKEv2, need the clear-text password or, for
  MS-CHAPv2, its NT hash. No one-way hash serves CHAP.

So the passwords must be stored recoverably. Industry practice is the same:

- MikroTik's PPP secrets and User Manager, and FreeRADIUS's `Cleartext-Password`, keep them
  readable.
- Fortinet's and Palo Alto's local user databases keep them recoverably wherever CHAP or
  MS-CHAP is offered.

Each consumer is a separate daemon with mature authentication code:

- `pppd`, for PAP, CHAP and MS-CHAPv2 from `chap-secrets` or RADIUS;
- strongSwan, for EAP-MSCHAPv2 from loaded shared secrets or `eap-radius`;
- later, OpenVPN and the portal.

Small ISPs and campuses also run a RADIUS server of their own, which should be usable instead
of the local list.

## Decision

1. **The directory is configuration**:
   - `identity.users[]`:
     - `name`: `^[A-Za-z0-9._@-]{1,64}$`, unique without regard to case;
     - `password`: a `secret://` reference, required;
     - `groups`: names from `identity.groups`;
     - `disabled`;
     - `expires`: an RFC 3339 time;
     - `description`;
     - `services`: which of `vpn`, `pppoe` and `portal` the user may use; empty means all.
   - `identity.groups[]`: `name` (`^[A-Za-z0-9._-]{1,64}$`) and `description`.

   DP-17 adds the PPPoE fields (profile, static address) and DP-21 adds quotas. Network users
   are separate from administrators (`system.users`) and never log in to the management API.
2. **Passwords live in the secret store, never in the configuration.**
   - The UI and API set a user's password through the secret API (`PUT /secrets/{id}`,
     write-only, audited without the value). The configuration only holds the reference
     `secret://nu-<name>`. A name with characters a secret id cannot hold, or longer than 40
     characters, gets a hash suffix. Backups without secrets carry no passwords.
   - Logs and the audit trail never carry a password.
   - Daemons get the passwords from the agent: strongSwan over VICI in memory; `pppd` from a
     `chap-secrets` file in `/run` (tmpfs, mode 0600) that DP-17 renders.
   - Storing the clear text is required by CHAP and MS-CHAPv2. Sealing the secret store at
     rest is SEC-05's job.
3. **Consumers name the groups they admit.**
   - IPsec remote access gets `directory_groups`: directory users in any of these groups may
     connect, `*` meaning every directory user. Its own `users` stay valid, for configurations
     made before the directory.
   - The PPPoE server (DP-17), OpenVPN (DP-20) and the portal (FW-15) take the same field.
   - A user is admitted only if all of these hold:
     - they are enabled and not expired;
     - their `services` allow the method;
     - they are in an admitted group.
   - A name in both lists is refused at commit.
4. **Changes take effect at once.**
   - A commit that disables, deletes, expires or re-passwords a user re-renders what the
     daemons hold, as before.
   - It also ends that user's sessions: strongSwan terminates their IKE SAs on the service's
     next pass, within 5 s; DP-17 does the same for PPPoE.
   - The agent rechecks expiry every minute, so an expired user is cut off without a commit.
5. **External RADIUS is a consumer setting, not a proxy.** A consumer may authenticate against
   a RADIUS server instead of the directory: strongSwan with `eap-radius`, `pppd` with its
   `radius` plugin. The agent does not proxy RADIUS. Logins from those sessions still reach
   the login table through the same session reports. This is the RADIUS-server option of
   DP-17 and DP-19; it is configured there.
6. **One login table.** Sessions of directory users join the login table (ADR-0050) under
   their source (`ipsec`, later `pppoe`, `portal`) with their directory groups. User rules,
   flows, user blocks (ADR-0067) and queues (DP-16) therefore treat them like users reported
   by RADIUS accounting.
7. **UI: Identity › Network users.** Users with their groups, services, state, expiry and
   connected sessions, set password, enable and disable; groups.

## Alternatives considered

- **A RADIUS server inside the agent** that every daemon asks, as MikroTik's User Manager
  does. It would give one place to authenticate and to account. But it means implementing
  EAP-MSCHAPv2 and MPPE key derivation ourselves, which is security-critical protocol code.
  The daemons already do this well from local secrets. DP-21 needs live usage, which gdpi's
  per-client counters and the session reports provide. A local RADIUS server remains possible
  later behind the same directory.
- **Bundle FreeRADIUS** (GPL-2.0, as a separate process). That is another daemon with its own
  configuration language to render, secure and upgrade, for what the daemons above do
  natively.
- **Store hashes only.** CHAP and MS-CHAPv2 (EAP) cannot use them, and they are the methods
  Windows, MikroTik and the IKEv2 built-in clients use.
- **Keep per-method user lists.** That is the problem this ADR solves.

## Consequences

- One user, one password, every method. Disabling a user cuts every session.
- Passwords are recoverable from the secret store by root on the appliance, as on every
  product that offers CHAP. Sealing at rest is SEC-05.
- Follow-ups:
  - DP-17 renders `chap-secrets` from the directory and admits by `directory_groups`;
  - DP-21 adds quotas, expiry actions and usage to users;
  - FW-15 and DP-20 consume the directory.
