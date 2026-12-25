# ADR-0083: Certificate authentication for site-to-site IPsec

- Status: accepted
- Date: 2026-12-23
- Deciders: Claude (owner direction: settle open decisions by industry practice)

## Context

Site-to-site IPsec authenticates with a pre-shared key only (ADR-0042, ADR-0077). DP-07 lists
certificates as open. ECP groups and PFS are no longer open: they became available when IKE
moved to strongSwan (ADR-0077). Certificates matter in practice:

- Corporate security policies and audits often forbid shared keys between sites.
- A PSK is a password that both administrators must exchange and keep secret.
- With many sites, revoking one site's access means changing the key everywhere.

strongSwan, which negotiates IKE since ADR-0077, supports X.509 authentication. The appliance
already runs a small certificate authority for remote access (ADR-0077 §5): an RSA-3072 VPN CA
in the secret store, which issues the server certificate.

## Decision

1. **`auth` per connection: `psk` (default) or `certificate`.** With `certificate`:
   - **`peer_ca`** (required) holds the certificate, PEM, of the authority that issued the
     peer's certificate. Several certificates may be concatenated (a root and its
     intermediates).
     - It is public data, so it lives in the appliance document, not in the secret store.
     - strongSwan accepts the peer only with a certificate that chains to it.
   - **The peer's identity is checked** against its certificate:
     - `remote_id`, or the peer's IP address when it is given as an address, must appear in the
       certificate (as subject alternative name or subject DN);
     - a peer on `%any` or a host name needs `remote_id`.
   - **The appliance's own certificate:**
     - **Default: issued by the appliance's VPN CA** for the connection's local identity
       (`local_id`, else the local address). It is renewed like the remote-access server
       certificate (30 days before it expires, or when the identity or the CA changes).
     - Between two Gencore appliances, each one's `peer_ca` is the other's VPN CA, downloaded
       from Network › VPN.
     - **Or imported:** `certificate` is a `secret://` reference to a PEM bundle: the
       certificate, its intermediates and its private key (RSA or ECDSA). This is for customers
       with their own PKI, and for identities the generated certificate does not cover (a
       distinguished name).
2. **Checked before the commit** (data-plane compile):
   - the PEM parses;
   - the imported key matches its certificate;
   - `peer_ca` holds at least one CA certificate;
   - an imported certificate is not expired.

   Each failure is a problem on the field, like the existing PSK checks.
3. **Loaded over VICI:**
   - the key with `load-key`;
   - the connection with `local.auth = pubkey`, `local.certs` (the leaf), `remote.auth =
     pubkey`, `remote.cacerts` (from `peer_ca`) and `remote.id`;
   - intermediates of an imported bundle with `load-cert`.

   No PSK is loaded for such a connection.
4. **No CRL or OCSP checking in this step.** To revoke a site, an administrator removes or
   replaces its `peer_ca` (when each site has its own CA, as between Gencore appliances) or
   reissues the remote certificate under a new CA. Revocation checking is added if a customer
   PKI needs it. It needs the appliance to reach the CRL distribution point from the
   data-plane namespace.

## Alternatives considered

- **Raw public keys (RFC 7670)**: simpler, but few peers support them, and other vendors'
  firewalls expect X.509.
- **A per-connection CA** instead of the appliance's VPN CA. Rejected: more keys to keep, and
  no gain, since each appliance's CA is already unique to it.
- **Storing `peer_ca` as a secret.** Rejected: it is public, and keeping it in the document
  makes it visible in diffs and backups.

## Consequences

- Two Gencore appliances can be connected without a shared secret: each one trusts the
  other's VPN CA.
- An appliance's VPN CA now also vouches for its site certificates. A peer trusting that CA
  accepts any identity the CA issues, so `remote_id` must be set (or default to the peer's
  address) to pin the specific peer. The model enforces this.
- Revocation is by trust-anchor change only, until CRL/OCSP support is added.
