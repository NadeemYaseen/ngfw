# ADR-0124: Secrets and packet captures encrypted at rest (TPM-sealed key where present)

- Status: accepted
- Date: 2026-12-24
- Deciders: Claude (contractor team); SEC-05, closes CAP-02's open item

## Context

The appliance keeps credentials in its secret store (`<data_dir>/secrets`, one file per
`secret://` id, mode 0600): admin password hashes, TOTP seeds, WireGuard private and
pre-shared keys, IPsec PSKs, PPPoE, routing-protocol, RADIUS and SMTP passwords. Until now they
were plaintext files: anything that copies the data directory (a disk image, a support engineer
taking a copy of `/var/lib/gencore-agent`, a backup tool, a disk sent back for replacement)
copies them.

Packet captures (CAP-01..04, ADR-0060) hold the contents of traffic, passwords in unencrypted
protocols included. capd writes them as pcapng segments; the agent serves downloads. capd runs
sandboxed with no network, write access only to its directory and no secret (OS-06, ADR-0069).

Constraints:

- Most deployments are VMs (the first customer runs VMware) or servers that may or may not have
  a TPM 2.0. The dev box has none. The solution must work, and say what it does, without one.
- No purchase, permissive licences only, no Python in product paths; Go stdlib crypto preferred.
- Upgrades can roll back to the release before (ADR-0052): the release before cannot read new
  formats.
- Full-disk encryption of `/data` with a TPM-sealed LUKS key belongs to the GencoreOS image
  (OS-10) and is not what this ADR builds. Here: application-level encryption that works on the
  software edition (customer's Debian, OS-11) as well.

Industry practice: an envelope scheme. A key-encryption key (KEK) protected by hardware where
there is hardware (TPM sealing, as systemd-cryptenroll, Clevis and Windows BitLocker do;
firewall vendors keep their master key in the TPM where the box has one), a root-only key file
otherwise; data keys derived from it per purpose; AEAD (AES-256-GCM) for each value. Bulk
data (captures) in fixed-size authenticated chunks so it can be streamed and read at random
offsets (the STREAM construction used by age and Tink's streaming AEAD).

## Decision

### 1. The key-encryption key

- One 32-byte random KEK per appliance, in `<data_dir>/keys` (directory 0700), opened once per
  process by `agent/internal/keyring`.
- **TPM 2.0 present** (`/dev/tpmrm0` exists and `tpm2-tools` is installed): the KEK is sealed
  to the TPM as a keyed-hash object under a primary key that is re-created from the owner
  hierarchy's seed with a fixed template (ECC P-256, SHA-256) each time; only the object's
  blobs are stored (`kek.tpm.pub`, `kek.tpm.priv`, 0600). No persistent handle and no NV index
  are used. The object's attributes are `fixedtpm|fixedparent|userwithauth|noda`, with no
  authorization value and **no PCR policy**: an OS or firmware update must not lock the
  appliance out of its own secrets. The blobs load only in the TPM that made them (checked
  against a software TPM: another TPM's `tpm2_load` fails its integrity check).
- **No TPM**: the KEK is the file `kek.key` (0600 in the 0700 directory). Mode bits looser than
  0600 are refused.
- A file KEK moves into a TPM that appears later (a vTPM added to the VM): it is sealed, the
  sealed copy is unsealed and compared, and only then is the file removed. If sealing fails,
  the file KEK stays and the reason is reported.
- A sealed KEK that cannot be unsealed (the disk in another machine, the TPM cleared, the TPM
  removed from the VM) stops the agent at start with that error. It never creates a new KEK
  over a sealed one: that would orphan everything encrypted under the old.
- The process configuration (`/etc/gencore/agent.json`) has `key_protection`: `auto` (default:
  TPM when present, else file), `tpm` (refuse to start without a TPM) or `file` (never seal; a
  KEK already sealed stays sealed). It is a machine setting, not part of the appliance
  configuration document, because it must be known before the secret store is opened.
- Keys for each use are derived from the KEK with HKDF-SHA256 (`info` = "gencore-ngfw " +
  purpose): `secrets/v1` for the secret store, `capture/v1` for captures. The KEK never
  encrypts data itself.
- **Reported**: the agent's start-up log (`protection`, `tpm_present`, `detail`) and
  `GET /api/v1/secrets` (`protection`: `tpm` or `file`, `tpm_present`, `detail` saying why the
  KEK is a file, and the number of stored values `encrypted` and `plaintext`). The web UI shows
  it beside the capture encryption option.
- TPM access is the `tpm2-tools` CLI as a separate process (BSD-3-Clause, registered in
  `02-license-policy.md`; the installer and the image add the Debian package). The secret goes
  to `tpm2_create` on standard input and comes back from `tpm2_unseal` on standard output; it
  is never written to a file. Context files are in a private temporary directory removed after
  each operation.

What each form protects (stated in the admin guide):

- **File KEK**: the secrets are useless in copies of the secrets directory, support material
  and anything that takes the store without `keys/`; it does **not** protect a stolen disk or
  a full image of the data partition, because the key file is on it.
- **TPM KEK**: also protects a disk or disk image taken away from the appliance. It does not
  protect against someone who holds the running appliance (or the whole VM with its vTPM
  state), or root on it.

### 2. What is encrypted, and the migration

- **The secret store.** Each value is `"\x00gcsec1\n"`, a 12-byte random nonce and the AES-256-GCM
  ciphertext, authenticated with the secret's id (a file copied to another id does not
  decrypt). The `secret://` reference format and the store's API are unchanged; every component
  reads through it (checked: nothing reads the files directly).
- **Migration on upgrade:** at the agent's start every plaintext value is re-written encrypted
  (atomic rename per file; a crash leaves either form, both readable). Until then plaintext
  values are still read. The count of plaintext values left is in `GET /api/v1/secrets`.
- **Rollback:** the installer snapshots `/var/lib/gencore-agent` before an upgrade, with the
  plaintext secrets, and a rollback restores that snapshot (ADR-0052); the release before never
  sees an encrypted value. Consequence: the pre-upgrade snapshot keeps plaintext secrets until
  the installer prunes it (it keeps the last two upgrades' snapshots) or the administrator
  deletes `/var/lib/gencore/upgrade/<date>-0.0.2`. Said in the release notes.
- **Backups** are unchanged: a backup with secrets holds the values, encrypted under the
  backup passphrase (AGT-09: Argon2id and AES-256-GCM), so it restores onto another appliance;
  the restore encrypts them under that appliance's KEK.

### 3. Packet captures

- **One option for the appliance**, `security.capture_encrypt` (boolean, default off), not per
  capture profile: capd writes all profiles into one segment stream (ADR-0060 §5), and
  per-profile encryption would split it for no gain in protection. The web UI has it under the
  capture profiles.
- **capd holds no key that decrypts.** The agent derives an X25519 key pair from the KEK
  (`capture/v1`) and gives capd only the public half in `capd.json` (`encrypt_to`). Per
  segment capd makes an ephemeral X25519 key; the segment's data key is HKDF-SHA256 over the
  shared secret (salt: a random 16-byte file id; info: both public keys). A compromised capd
  can read only what it is capturing now, not what is on disk.
- **Format** (same file name `<start>.pcapng`; detected by its magic):
  `GCPCAPE1`, chunk size (64 KiB), key id (8 bytes of SHA-256 of the recipient key), the
  ephemeral public key, the file id; then fixed-size slots, one per 64 KiB of the pcapng
  plaintext: 12-byte nonce, 4-byte length, AES-256-GCM ciphertext and tag. Each slot is
  authenticated with the header, its index and its length, so slots cannot be reordered,
  moved between files or the header changed. Fixed slots map a plaintext offset (the `.idx`
  entry) to one slot: a download reads only the slots that hold the session's packets.
- **Growing segments:** every slot but the last is full. The last is sealed again with a fresh
  random nonce as it grows (each segment has its own data key, so the number of random nonces
  per key stays in the thousands, far below GCM's limit), at most every 250 ms, and at once when
  the segment closes. A reader that meets the last slot being re-sealed, or torn by a crash,
  treats it as not yet written: at most the last 64 KiB of a crashed segment is lost.
- **Fail closed:** when the option is on and capd's key is unusable, capd drops the packets and
  counts them (`not_encrypted`, with an error in its status) rather than store them in the
  clear. Turning the option on or off closes the open segment; the next follows the setting.
  Segments already written keep their form; plaintext segments from before stay readable.
- **Downloads** (`GET /api/v1/captures/<session>.pcap`, `capture:read`, audited) are decrypted in the
  agent and streamed as the same plain pcap as before. Nothing in the API changes. Segments
  encrypted to another key (another appliance's disk) are refused.
- **Not encrypted:** the `.idx` and `.sum.json` sidecars and the ClickHouse `capture_index`
  rows: addresses, ports, times and counts, the same information as the flow records, which
  are not encrypted either. Encrypting them would make listing sessions need the key in capd
  and the indexer for no gain over the flow records.
- **Cost:** AES-GCM with AES-NI runs at gigabytes per second per core (unverified on our
  hardware; CAP-05 measures capture at 10 Gbit/s with encryption on and off).

### 4. Out of scope

- Full-disk encryption of `/data` (LUKS with a TPM-sealed key, measured boot, Secure Boot):
  OS-10.
- Other key files on disk: the API's TLS key (`tls/api.key`), the Central device key
  (`device.key`), API key hashes, the audit log, ClickHouse data, the telemetry spool. Engine
  configuration files that a separate process must read in plaintext (strongSwan, pppd, FRR,
  Kea) stay root-only files written from the decrypted values.
- PCR-bound sealing, a TPM PIN or a passphrase at boot (unattended appliances must restart on
  their own), remote attestation, KMIP or an external KMS/HSM.
- Rotation of the KEK and re-encryption of existing values and captures; crypto-erase of
  captures and the KEK on factory reset (today factory reset deletes the secret values).
- Encrypted pcap export (a password-protected download for a third party).
- Recovering a sealed KEK after the TPM is cleared or the board replaced: the recovery is a
  backup with secrets (encrypted with a passphrase), restored on the new appliance. The guide
  says so.

## Alternatives considered

- **A Go TPM library (google/go-tpm, Apache-2.0)** instead of the CLI: no extra package on
  the appliance, but more code of our own talking TPM commands, and the CLI is what
  administrators can use to inspect the TPM. Rejected for now; the `Sealer` interface lets us
  switch without touching callers.
- **systemd-creds** (seals to the TPM or a host key): ties secrets to systemd ≥ 250 and its
  host key in `/var/lib/systemd/credential.secret`; same protection as ours, less control over
  migration and reporting. Rejected.
- **One symmetric capture key given to capd:** simpler, but capd (sandboxed, parses ring
  records from the data plane) would then hold a key that decrypts every capture on disk.
  Rejected for the public-key envelope.
- **Encrypting each pcapng block** instead of fixed slots: index offsets would need a mapping
  table, and the many small blocks cost a 28-byte overhead per packet. Rejected.
- **Per-profile encryption:** see §3.
- **Default on:** off by default keeps the option explicit and the cost measured first
  (CAP-05). Revisit when CAP-05 has numbers.

## Consequences

- Positive: credentials are no longer readable from copies of the data directory; on machines
  with a TPM they are bound to the machine. Captures can be kept encrypted with no change to
  downloads. capd stays without secrets.
- Negative: a TPM-sealed appliance whose TPM is cleared or whose disk moves to another machine
  loses its secrets and encrypted captures (recover from a backup with secrets). The agent's
  start runs a few TPM commands (well under a second on a vTPM; unverified on hardware TPMs,
  which are slower).
- Unverified: sealing through `/dev/tpmrm0` on real hardware and on a VMware vTPM (the code
  path was run against swtpm and tpm2-tools 5.6 over its TCP interface); AES-GCM throughput on
  capture hardware (CAP-05).
- Follow-up: CAP-05 (throughput with encryption), OS-10 (LUKS), SEC-06 (pen test of the
  result); KEK rotation and crypto-erase on factory reset when a customer asks.
