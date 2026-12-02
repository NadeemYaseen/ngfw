# ADR-0050: User-based rules from RADIUS accounting

- Status: accepted
- Date: 2026-12-02
- Deciders: Claude (owner direction: "focus on building the product")

## Context

Firewall rules have a `users` field (FW-01), and the renderer refused it. Policy by person or
group is expected of an NGFW. To enforce it, the appliance must know which user is at which
address. The common agentless way is RADIUS accounting (RFC 2866). Wi-Fi controllers, VPN
concentrators and 802.1X switches already send Accounting-Start, Interim-Update and Stop
messages carrying the user name, the client's address and often a group (Class, Filter-Id).
FortiGate's RSSO and Palo Alto's User-ID support it for this purpose.

## Decision

1. **The agent receives RADIUS accounting** on UDP 1813 (configurable) in the data-plane
   namespace, where the LAN addresses are. It is configured in `identity.radius_accounting`:
   - **Clients** are addresses or CIDRs, each with a shared secret held in the secret store
     (`secret://`).
   - **Messages from anyone else are dropped**, as are messages with a wrong authenticator.
   - **Each accepted message is answered** with an Accounting-Response.
2. **The protocol is implemented in the agent** (about 200 lines: authenticators, attributes),
   with no new dependency. Only accounting is implemented: the appliance never authenticates
   users.
3. **The login table** holds address → user and groups, from User-Name, Framed-IP-Address, and
   Class and Filter-Id:
   - Start and Interim-Update set an entry; Stop removes it.
   - Accounting-On or Accounting-Off removes every entry from that client (a restarted
     controller).
   - An entry without a renewal for the session timeout (12 h by default) expires, so a lost
     Stop does not leave a user's rules on an address.
4. **Compile:** a rule's `users` matches a user name or a group, case-insensitively. Its
   sources are narrowed to the addresses where they are logged in. With nobody logged in, the
   rule matches nothing. A rule with users but no identity source configured raises a warning.
5. **The agent re-applies when the login table changes** (checked every 5 seconds). The ACLs are
   replaced in place: connections opened while a user was logged in continue after the Stop,
   as for schedules (ADR-0049).
6. **UI:** Policy › Users shows the RADIUS clients (the secret goes to the secret store) and who
   is logged in now. The rule editor has a "Users or groups" field. API:
   `GET /api/v1/identity/logins`.

## Alternatives considered

- **Captive portal (web login on the appliance).** It needs a user directory and a portal; it
  is a later identity source for networks without a controller. RADIUS accounting covers
  sites with managed Wi-Fi or VPN, and asks nothing of the user.
- **Windows event log / AD agent.** It needs software on the domain controller. Rejected for
  the first source.
- **A RADIUS library** (layeh.com/radius, MPL-2.0). Accounting needs only a small, stable part
  of the protocol; writing it avoids a dependency.

## Consequences

- Verified on the lab: RADIUS packets were sent over the LAN from the client VM to the
  appliance, and "LAN to Internet" was restricted to group `staff`.
  - New TCP connections were blocked with nobody logged in.
  - They passed when alice logged in with Class `staff`.
  - They were blocked again after her Stop.
  - They were blocked when bob logged in with group `guests`.
  - A wrong shared secret got no answer.
- Hardening found on the way: adding the `identity` section made the configuration store's
  integrity check fail for every version written by 0.0.1. The check re-encoded documents with
  the current struct. It now hashes the stored bytes, and a regression test covers a version
  written by an older release.
- Open: IPv6 client addresses (Framed-IPv6-Address), more identity sources (captive portal),
  user names in the connection log.
