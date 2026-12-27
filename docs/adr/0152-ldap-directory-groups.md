# ADR-0152: Groups and logins from an LDAP or Active Directory directory

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

Rules, queues and reports can name users and groups (ADR-0050). Today a login's groups come from
two places:

- the RADIUS accounting message (Class, Filter-Id);
- the appliance's own network user directory (ADR-0091), for the users it lists.

Most customers keep their users and groups in Active Directory or another LDAP directory. To
write "finance may reach the ERP" they would have to copy every user into the appliance, or make
the RADIUS server send groups. TEL-05 left LDAP open.

Every NGFW maps users to groups from LDAP: Palo Alto (group mapping), FortiGate (LDAP servers
in user groups), OPNsense and pfSense (LDAP authentication servers). Two uses come up:

- **group mapping:** the groups of a user that some source reports as logged in;
- **authentication:** a user logs in at the captive portal or the OpenVPN server with their
  directory password.

Finding *where* a user is logged in from the domain controllers' security logs (Palo Alto's
User-ID agent, FortiGate FSSO) is a different feature. It needs WMI or an agent on the domain
controllers, and is not decided here.

## Decision

1. **`identity.ldap`** configures one directory:
   - `servers`: one or more `ldaps://` or `ldap://` URLs, tried in order;
   - `start_tls`: required with `ldap://`. Plain LDAP sends the bind password in clear, so the
     configuration refuses it;
   - `ca`: PEM certificates the servers' certificates must chain to (default: the system's
     roots). The server name is always checked;
   - `bind_dn` and `bind_password` (a `secret://` reference): the service account that searches;
   - `base_dn`: where users and groups are searched;
   - `user_attribute`: the attribute a login name is matched against, by default
     `sAMAccountName` (Active Directory); `uid` for OpenLDAP;
   - `user_filter`: an extra filter, by default `(objectClass=person)`;
   - `nested`: also the groups the user's groups belong to, with Active Directory's
     `LDAP_MATCHING_RULE_IN_CHAIN`. Otherwise the groups are the user's `memberOf`. When the
     entry has no `memberOf` (OpenLDAP without the memberof overlay), they are the groups that
     list the user (`member`, `uniqueMember`, or `memberUid` of a posixGroup);
   - `refresh`: how long groups are kept before they are looked up again, default 15 min.
2. **Names:**
   - A login name `DOMAIN\alice` is looked up as `alice`. A name `alice@corp.example` matches
     `userPrincipalName`, or the attribute with or without the realm.
   - A group is known by the CN of its DN (`CN=Finance,OU=Groups,…` is `Finance`), as rules
     already match group names without case. Two groups with the same CN in different OUs are
     one name.
3. **Group mapping for every login source.** A login's groups are its own (RADIUS Class and
   Filter-Id), plus the directory's:
   - the appliance's network user directory, for the users it lists;
   - otherwise LDAP.

   This also applies to RADIUS accounting logins, which before had only their own groups.
4. **Lookups never block a login:**
   - A login whose user is not cached starts with its own groups. A background lookup follows
     (4 at a time, one per user in flight), and when it completes the user's logins get the
     groups and the rules follow them.
   - Users with a login are looked up again after `refresh`. A user that is not found is
     remembered as such for 5 minutes.
   - When the servers cannot be reached, the last known groups stay (a login does not lose
     its access while a domain controller restarts). The health check `ldap` warns.
   - The cache is bounded (100,000 users).
5. **Authentication at the portal and the OpenVPN server.** A user the appliance's directory
   does not admit is checked against LDAP, then against the service's RADIUS servers:
   - search the user with the service account;
   - bind as the user's DN with the given password, on a separate connection;
   - admitted only when one of the user's groups is named in the service's `directory_groups`.
     `*` admits the appliance's own users only, so adding LDAP never admits a whole domain.
     A user LDAP does not admit is still tried against RADIUS, as a local user is;
   - when the directory cannot be reached and the service has no RADIUS servers, the login
     fails as "no server answered", not as a wrong password.

   The failure limits of ADR-0112 apply as before. An admitted LDAP user stays admitted while
   their cached groups still include an admitted group.
6. **Validation:** with `identity.ldap` set, a `directory_groups` name that is not in
   `identity.groups` is taken as an LDAP group, not refused.
7. **Test before commit:** `POST /api/v1/identity/ldap/test` takes LDAP settings and a user
   name, and returns the user's DN and groups or the server's error. It checks no password.
8. **Library:** go-ldap v3 (MIT), with go-asn1-ber (MIT) and go-ntlmssp (MIT), in the agent.

## Alternatives considered

- **Synchronise the directory into the configuration** (copy users and groups on a schedule):
  rejected. A commit per directory change, configurations as large as the domain, and stale
  copies.
- **Look groups up synchronously at login:** rejected. RADIUS accounting arrives in bursts, and a
  slow domain controller would delay every login source.
- **Plain LDAP allowed with a warning:** rejected. The service account's password would cross the
  network in clear, and Active Directory hardening (LDAP signing, channel binding) refuses it
  anyway.
- **`*` admits every LDAP user:** rejected. It would let a whole domain log in where an
  administrator meant only the appliance's own users.
- **Group names by full DN:** rejected for rules. They are long and change when an OU is renamed.
  CN is what other products show.

## Consequences

- User-based rules work with the groups customers already have, without a RADIUS server that
  sends them.
- Logins of users not yet cached match group rules a moment after they start (one lookup).
- The agent holds a directory service account. Its password is in the secret store, and a
  read-only account is enough (the guide says so).
- Follow-ups: logins from domain controller logs (Windows events), several directories, admin
  login to the appliance through LDAP (separate from network users).
