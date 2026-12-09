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

## Ceremony log

Keep a dated log, signed by the key holder and the witness:
- the date, place and people;
- the fingerprint of each key created;
- where drives A and B are stored;
- for each release signed, the version and the SHA-256 of the bundle and of its `.sig`.
