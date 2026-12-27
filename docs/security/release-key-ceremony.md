# Release key ceremony (interim release key, ADR-0071)

The release key signs every customer bundle. Whoever holds it can make appliances install
anything, so it lives offline, with Gencore, never on a build or development machine. This
procedure needs no purchase: an offline computer, two USB drives and OpenSSH. It is replaced by
the HSM-based signing of ADR-0019 when the HSMs exist; the same procedure then becomes the
yearly TUF root ceremony.

## People

- **Key holder**: a Gencore person (product owner or a person they name). Holds the passphrase.
- **Witness**: a second person who watches every step and signs the log.

The contractor (Claude / the development team) does not see the private key or the passphrase.

## Equipment

- An offline computer: a laptop booted from a Debian live USB, with networking disabled
  (Wi-Fi off, no cable). Nothing from it is ever connected to a network.
- Two new USB drives (A and B) for the encrypted private key, stored in two different places
  (for example the office safe and a bank deposit box).
- A third USB drive for moving bundles and public files in and out.

## 1. Create the key (once)

On the offline computer:

```sh
ssh-keygen -t ed25519 -a 200 -C "Gencore release key 2026" -f gencore-release-2026
# choose a passphrase of at least 6 random words; write it on paper, kept with drive B
ssh-keygen -l -f gencore-release-2026.pub      # the fingerprint: SHA256:...
cp gencore-release-2026 gencore-release-2026.pub /media/A/ ; cp gencore-release-2026 gencore-release-2026.pub /media/B/
cp gencore-release-2026.pub /media/transfer/
shred -u gencore-release-2026                  # the live system keeps nothing anyway
```

The witness reads the fingerprint back, and both write it into the ceremony log (below).

## 2. Publish the public key

From the transfer drive, on a normal computer:

1. Add the key to `os/release/release-signers` and commit it (signed commit):

   ```text
   release@gencore namespaces="gencore-bundle" ssh-ed25519 AAAA... Gencore release key 2026
   ```

2. Give the same line to each customer through a channel other than the one bundles come by
   (e-mail plus the fingerprint read out by phone).
3. Every bundle built after this commit carries the key; appliances installed from it check
   every later upgrade with it (`gencore-upgrade`).

## 3. Sign a release (every release)

1. Build the bundle (release process step 4) and copy `gencore-ngfw-vX.Y.Z.tar.gz` and
   `tools/release/sign-bundle.sh` to the transfer drive, with `os/release/release-signers`.
2. On the offline computer, with drive A:

   ```sh
   SIGNERS=/media/transfer/release-signers /media/transfer/sign-bundle.sh \
     /media/A/gencore-release-2026 /media/transfer/gencore-ngfw-vX.Y.Z.tar.gz
   ```

   It asks for the passphrase, writes the `.sig`, checks it against the published keys and
   prints both SHA-256 sums.
3. Copy the `.sig` back and deliver it with the bundle. Note the release and the sums in the
   signing log.

## 4. Rotation and loss

- **Planned rotation** (yearly, or when the key holder changes): create the new key (step 1),
  add it to `release-signers` **next to** the old one, and sign that release with the **old**
  key. Appliances learn the new key from a bundle they trust. Once every customer runs that
  release, remove the old key in a later release signed by the new one.
- **Lost drive or passphrase**: use the other copy. If both are lost, customers must check the
  next bundle by hand (guide 3.2) with a new key given out of band.
- **Suspected compromise**: tell every customer at once, out of band, not to install bundles
  signed by that key. Create a new key; the next release removes the old key and is checked by
  hand by each customer (guide 3.2).

## 5. GencoreOS update authority (appliance image, ADR-0081)

Appliances installed from the GencoreOS image (OVA, QCOW2) check update bundles with RAUC,
which uses X.509 signatures (CMS), not the SSH key above. The same people, offline computer
and drives hold a second key pair: an **update authority** (a certificate authority, valid
10 years) and a **signing certificate** it issues (valid 2 years). The images trust the
authority, so the signing certificate can be replaced without a new image.

Create them once, on the offline computer:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -days 3650 \
  -keyout gencoreos-ca.key -out gencoreos-ca.pem -subj "/O=Gencore/CN=GencoreOS update authority 2026" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 \
  -keyout gencoreos-signing.key -out signing.csr -subj "/O=Gencore/CN=GencoreOS bundle signing 2026"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' > ext
openssl x509 -req -in signing.csr -CA gencoreos-ca.pem -CAkey gencoreos-ca.key -CAcreateserial \
  -days 730 -extfile ext -out gencoreos-signing.pem
openssl x509 -noout -fingerprint -sha256 -in gencoreos-ca.pem      # into the ceremony log
cp gencoreos-ca.* gencoreos-signing.* /media/A/ ; cp gencoreos-ca.* gencoreos-signing.* /media/B/
cp gencoreos-ca.pem /media/transfer/
```

Both private keys are encrypted with the passphrase that `openssl` asks for. The authority's
key is used again only to issue the next signing certificate.

**Publish:** commit `gencoreos-ca.pem` as `os/release/rauc-keyring.pem` (signed commit). Customer
images are built with it: `os/build-image.sh <out> --bundle <release bundle> --keyring
os/release/rauc-keyring.pem`. Such a build writes `gencoreos-X.Y.Z.unsigned.raucb`.

**Sign each image release:** copy the unsigned bundle, `tools/release/sign-os-bundle.sh` and
`os/release/rauc-keyring.pem` to the transfer drive. On the offline computer (with Debian's
`rauc` package installed from the transfer drive), with drive A:

```sh
KEYRING=/media/transfer/rauc-keyring.pem /media/transfer/sign-os-bundle.sh \
  /media/A/gencoreos-signing.pem /media/A/gencoreos-signing.key /media/transfer/gencoreos-X.Y.Z.unsigned.raucb
```

It writes `gencoreos-X.Y.Z.raucb`, checks it against the published authority and prints both
SHA-256 sums for the log. Deliver the signed bundle; appliances refuse the unsigned one.

**Rotation:** issue a new signing certificate from the authority before the old one expires
(bundles are checked at their signing time, so delivered bundles stay valid). A new
authority is published like a new SSH key (part 4): a release signed under the old authority
carries an image whose keyring holds both.

## 6. TUF repository keys on tokens (ADR-0168)

This part is used once Central's release service carries update metadata (ADR-0022) and the
tokens exist (ADR-0019 §5: Nitrokey HSM 2 or YubiHSM 2, OPEN-QUESTIONS Q12). Until then the
release tool's file keys sign, and only in development and CI.

**Tokens:**

- the release token, on the release runner: targets and the four class keys (os, rulesets,
  feeds, geoip);
- three root tokens, one per root officer, kept by them: root-1, root-2 and root-3. Two of the
  three sign a root (ADR-0019 §1).

**Create the repository (once, all officers present):**

1. Initialise each token with its own PIN and SO PIN (the vendor's tool).
2. On the offline computer, with every token inserted, run:

   ```sh
   gencore-release init --repo repo --online-key central-online-key.json \
     --pkcs11-module <the token's PKCS#11 library> --pkcs11-token release \
     --pkcs11-key-token root-1=officer-1 --pkcs11-key-token root-2=officer-2 \
     --pkcs11-key-token root-3=officer-3
   ```

   - The keys are made on the tokens and cannot be exported. Each officer types their PIN when
     asked.
   - Add `--pkcs11-key-type ecdsa-p256` for tokens without Ed25519. The Nitrokey HSM 2 is one.
   - `repo/keys/` then holds only `store.json`: the module, the token labels and no secret.
3. Write in the log:
   - the key IDs that `metadata/1.root.json` lists;
   - the SHA-256 of `1.root.json`, which appliance images ship as their trust anchor.

**Every release, on the release runner:**

- `add`, `resign`, `feeds`, `urlcat` and `rulesets` sign on the release token.
- The runner gets the token's PIN from `GENCORE_PKCS11_PIN`, kept in its protected environment.

**Yearly root signing, or a new online key** (`rotate-online`):

- Two officers bring their tokens. The tool signs with the root tokens present.
- It refuses to write a root with fewer signatures than the threshold.

## Ceremony log

Keep a dated log, signed by the key holder and the witness:

- the date, place and people;
- the fingerprint of each key created;
- where drives A and B are stored;
- for each release signed, the version and the SHA-256 of the bundle and of its `.sig`;
- the fingerprint of the GencoreOS update authority, and for each image release the SHA-256 of
  the unsigned and the signed `.raucb`;
- for the TUF repository (part 6): the key IDs of each root, and which officer's token holds
  each root key.
