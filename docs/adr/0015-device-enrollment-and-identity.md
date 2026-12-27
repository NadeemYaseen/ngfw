# ADR-0015: Device enrolment, identity certificates and the v1 device channel

- Status: accepted
- Date: 2026-11-16
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

CEN-02 turns an appliance into a managed device: it proves who it is once, receives an identity,
and uses that identity for every later call to Central. The threat models
(`docs/security/threat-model-agent.md` TB2, `threat-model-central.md` TB2) require:

- single-use, short-lived enrolment tokens;
- optional manual approval;
- certificates that authorise only their own device (SAN = device UUID);
- a server-side device mapping checked on every call;
- 90-day certificates with automatic renewal;
- re-enrolment only after an admin action.

The architecture names gRPC/mTLS streams for the agent link. Nothing streams yet: config push
is CEN-04 and telemetry at scale is CEN-06.

## Decision

1. **Internal CA.** Central holds an ECDSA P-256 device CA (10-year validity) created by
   `gencore-central init-ca`. In v1 the key is a 0600 file mounted from a secret. Moving it to an
   HSM or KMS is part of INF-05. The CA also issues the server certificate of the device
   listener for the configured host names, so agents trust exactly one root.
2. **Device certificates.** ECDSA P-256, 90 days, `ExtKeyUsageClientAuth`, subject CN and URI SAN
   `urn:gencore:device:<uuid>`. The agent generates the key on the appliance and sends a CSR. The
   private key never leaves the device.
3. **Enrolment.**
   1. The operator creates an enrolment token in Central (`gce_` + 256 bits, SHA-256 at rest).
      Each token has an expiry, a use limit, an optional group and an `auto_approve` flag.
   2. Central shows the token once together with the CA fingerprint.
   3. On the appliance, `gencore-agent enroll --central URL --token … --ca-fingerprint sha256:…`
      fetches the CA certificate and checks its SHA-256 fingerprint before trusting it. Trust on
      first use is therefore anchored in an out-of-band value.
   4. The agent posts its device id, serial and CSR.
   5. With `auto_approve` the certificate comes back at once. Otherwise the device waits as
      `pending`, the agent polls, and an operator approves the device.
   6. A device that already holds a certificate cannot enrol again until an admin resets its
      enrolment. A pre-registered device with a serial must present that serial.
4. **Identity check on every call.** The device listener (default `:8443`) requires a client
   certificate chained to the device CA. The handler then looks up the device by the SAN. The
   call is accepted only if the device is `active` and the certificate serial is its current one,
   or its previous one until the new one is first used. That window covers a renewal response
   lost in transit. A disabled device or a reset enrolment therefore takes effect immediately.
   No CRL is needed inside Central.
5. **Renewal and heartbeat.** Over mTLS the agent sends:
   - a heartbeat every minute, carrying the agent version, running config version and health
     (this updates `last_seen`);
   - a new CSR once less than a third of its certificate's lifetime remains.
6. **v1 transport is HTTPS with JSON** on the device listener, using shared wire types in
   `pkg/enroll`. Bidirectional gRPC streams are added with CEN-04 and CEN-06, on the same
   listener and the same certificates.

## Alternatives considered

- **ACME or EST (RFC 7030) for enrolment.** They fit public-CA or generic PKI deployments.
  They add a protocol surface without covering approval or serial binding, which we need
  anyway. We may expose EST later for third-party devices.
- **CRL or OCSP for revocation.** Central is the only relying party, and it checks the database
  on every call. A CRL would only matter if other services verified device certificates.
- **gRPC from the first call.** It brings in a gRPC dependency and codegen before any stream
  exists. The HTTP endpoints remain useful for bootstrap and debugging.
- **TPM-bound keys.** These are desirable but need hardware (LAB-01). The CSR flow allows a
  TPM-resident key later without a protocol change.

## Consequences

- Compromising the CA key compromises device identity fleet-wide. Hardening it is part of INF-05.
- Agents must keep their certificate valid. A device offline for more than 90 days re-enrols
  with a new token after an admin reset.
- Without a TPM, enrolment security depends on keeping tokens secret. Mitigations are short
  expiry, single use, manual approval and serial binding.

## Addendum 2026-12-27: device wake (ADR-0157)

The stream deferred here is not built. Central wakes a device through an HTTPS long-poll
(`GET /device/v1/wait`) driven by PostgreSQL notifications, and the device pulls as before.
A deploy now reaches a device in seconds rather than at its heartbeat interval.
