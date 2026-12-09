# ADR-0071: Signed release bundles with an offline key until the HSM signing service

- Status: accepted
- Date: 2026-12-09
- Deciders: Claude (contractor team); delivery plan M1 hardening (SEC-02)

## Context

ADR-0019 and `docs/plan/08-release-signing.md` plan release signing with HSMs, TUF roles and
three root officers. That needs hardware and people decided by the product owner (open questions
12 and 13), and it serves GencoreOS updates through Central.

What customers install today is the software-edition bundle, delivered by hand with a
`SHA256SUMS` file inside it. A checksum delivered with the file proves nothing against someone
who can change the file: they change the checksums too. So nothing tells the customer, or an
installed appliance, that a bundle comes from Gencore.

Industry practice for downloadable releases without a signing service is a detached signature
made with an offline key, and a public key handed over out of band (Debian release files, Git
tags, OpenBSD signify).

## Decision

1. **Every bundle is signed** with an Ed25519 key in OpenSSH's signature format, made with
   `ssh-keygen -Y sign` under the namespace `gencore-bundle`. The signature travels next to
   the bundle as `<bundle>.tar.gz.sig`. The key is created and kept offline by Gencore
   (`docs/security/release-key-ceremony.md`). It is never on a build machine.
2. **First installation: checked by hand.** The customer runs `ssh-keygen -Y verify` (guide
   3.2) with the public key Gencore gives them out of band. OpenSSH is on Linux, macOS and
   Windows 10 and later. Nothing new is needed on the customer's side.
3. **Every later upgrade: checked by the installed appliance.** The bundle carries the trusted
   keys (`release-signers`, installed to `/usr/share/gencore/release-signers`). The installed
   `gencore-upgrade` runs `gencore-agent verify-bundle` against those keys **before** it
   unpacks the new bundle. Only then does it check the bundle's checksums and run its installer.
   - `gencore-agent verify-bundle` is a Go verifier of the format (`pkg/sshsig`, Ed25519 and
     SHA-512 only), interoperable with ssh-keygen both ways (tested), and fuzzed.
   - It needs no OpenSSH on the server.
   - A new key reaches the appliances inside a bundle signed by the old one (rotation in the
     ceremony document).
4. **The release process signs** (step 4). `tools/release/sign-bundle.sh` refuses a key that
   `os/release/release-signers` does not list, so an unusable signature is caught before
   delivery.
5. **Until the first ceremony** `release-signers` is empty: bundles are unsigned, and
   `gencore-upgrade` says so and points to the manual check. There is no switch to skip a
   signature check that exists.
6. **This is interim.** GencoreOS updates through Central keep ADR-0019 (TUF and RAUC). When
   the HSM signing service exists, it signs software-edition bundles the same way, and the
   ceremony becomes the TUF root ceremony.

## Consequences

- A bundle changed after signing, or signed by anyone else, is refused by every appliance from
  0.0.3 on, and by the customer's manual check.
- The security of every installation rests on the offline key and the out-of-band handover of
  the public key. The ceremony document covers loss and compromise.
- Upgrades from releases before 0.0.3 (no `gencore-upgrade`) are checked by hand once.

## Alternatives considered

- **GnuPG signatures**: same idea, a larger tool with a key format customers find harder to
  check. OpenSSH is already everywhere.
- **minisign or signify**: good tools, but not installed by default on Debian or Windows.
- **Wait for the HSM signing service**: leaves today's deliveries unsigned for months.
- **Sign only `SHA256SUMS` inside the bundle**: the check would then run from inside the
  unverified bundle. The signature must cover the file as delivered.
