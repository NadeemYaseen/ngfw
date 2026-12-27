# ADR-0168: TUF release keys on PKCS#11 tokens

- Status: accepted
- Date: 2026-12-27
- Deciders: Nadeem Yaseen (contractor), pending product-owner review

## Context

ADR-0019 put the TUF keys in two places:

- the root keys (2 of 3) with three different people;
- the targets and class keys in a PKCS#11 HSM on the release runner.

ADR-0022 §7 built the release tool (`gencore-release`) with Ed25519 key files for development,
"behind a signer interface, so the PKCS#11 HSM signer (SEC-02) can replace the file keys".
That signer is the last open item of CEN-05.

Constraints:

- **Builds.** The agent and Central are built without cgo (static binaries, distroless
  images). A PKCS#11 module is a C library loaded with dlopen, so its binding needs cgo.
- **Ed25519.** ADR-0019 names Nitrokey HSM 2 and YubiHSM 2. The YubiHSM 2 signs Ed25519
  (PKCS#11 3.0 `CKM_EDDSA`); the Nitrokey HSM 2 (SmartCard-HSM) signs ECDSA P-256 but not
  Ed25519 (both unverified: vendor documentation, no device here). TUF and go-tuf accept both
  key types (`ecdsa-sha2-nistp256`; checked in go-tuf 2.4.2's `KeyFromPublicKey`).
- **No purchase for development.** SoftHSM2 (BSD-2-Clause) is a software token for tests, as
  ADR-0019 §5 planned.

Practice in TUF-based projects (unverified: from their documentation as remembered, not
re-checked for this ADR): python-tuf's `securesystemslib` HSM signer, sigstore's pkcs11key and
Notary sign through PKCS#11 with the key never leaving the token, select keys by label or URI,
read the PIN from the environment or a prompt, and keep no secret in the repository.

## Decision

1. **A key store interface in `pkg/tufrepo`** (`KeyStore`: Signer, Generate, Close). The file
   keys are one implementation (`FileKeys`).
   - A repository whose keys are elsewhere says so in `keys/store.json`: the kind and its
     settings, with no secret.
   - Every command then uses that store. Such a repository never falls back to file keys.
2. **The PKCS#11 store** (`pkg/tufrepo/pkcs11keys`, `github.com/miekg/pkcs11`, BSD-3-Clause)
   registers the kind `pkcs11`. Only `gencore-release` imports it. Without cgo it builds as a
   stub that explains the missing support.
   - **Keys by label:** a key is the token object labelled `gencore-tuf-<name>` (`root-1` …
     `root-3`, `targets`, `os`, `rulesets`, `feeds`, `geoip`).
   - **Tokens:** one default token, and `key_tokens` for keys on other tokens: each root
     officer's own.
   - **Init** makes missing keys on their token: sensitive, not extractable, sign only. The type
     is Ed25519 by default, `ecdsa-p256` for tokens without EdDSA. Keys already made with the
     vendor's tool are used as they are.
   - **Signing:** Ed25519 signs the message (pure EdDSA). ECDSA signs its SHA-256 digest, and
     the signature is DER-encoded as TUF expects. Every signature is checked against the public
     key before it is used.
   - **PINs:** `GENCORE_PKCS11_PIN_<LABEL>`, then `GENCORE_PKCS11_PIN` for the default token,
     then the terminal. Never in the repository.
   - **A token that is not inserted** makes its keys unavailable, not an error by itself. A new
     root is written only with the root threshold of signatures (also enforced for file keys).
3. **Central's online key** (snapshot, timestamp) stays sealed in Central (ADR-0022 §1). It
   re-signs automatically, and Central has no cgo.
4. **Tests run on SoftHSM2** in CI (`GENCORE_REQUIRE_PKCS11=1`, so they cannot skip):
   - a repository on tokens with both key types;
   - targets added and re-signed, a new root with one officer away, and refusal under the
     threshold;
   - the keys are sensitive and cannot be read;
   - each step passes Central's verification (`Trusted.Apply`).

## Alternatives considered

- **ThalesGroup/crypto11** (MIT) on top of the same binding. Its `crypto.Signer` covers RSA and
  ECDSA, but not Ed25519, our default.
- **pkcs11-tool or OpenSSL's engine as a subprocess.** That means parsing another tool's output
  and sending each signature's input through files, for no gain over the binding.
- **A cgo build of Central for the online key.** It would lose the static, distroless image,
  and the online key re-signs every day, which is what an online key is for.
- **A separate signing daemon.** ADR-0019's release runner is already the signing service;
  another network hop adds attack surface.

## Consequences

- `gencore-release init --pkcs11-module … --pkcs11-token … [--pkcs11-key-token root-N=…]`
  creates a production repository. The ceremony document has the procedure (part 6).
- `gencore-release` must be built with cgo for production signing; the Makefile target already
  is.
- miekg/pkcs11 is registered; SoftHSM2 is registered as test-only. CI installs softhsm2.
- CEN-05 has nothing left in code. The key ceremony itself and the token purchase stay with
  SEC-02 and OPEN-QUESTIONS Q12.
