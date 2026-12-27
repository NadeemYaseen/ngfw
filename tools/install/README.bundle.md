# Gencore NGFW installation bundle

Version: @VERSION@

This bundle installs Gencore NGFW on a server running Debian 13. The administrator guide is in
`docs/`: `admin-guide.pdf` to print, `admin-guide.html` to open in a browser, and
`admin-guide.md` with its screenshots in `docs/img/`. `docs/release-notes.md` lists what
this release contains and what is not yet verified. `docs/features.md` lists every feature of the product
and the release it came with. `docs/site/index.html` opens the documentation site of this
release in a browser: the guide, the release notes, the features and the API reference of the
appliance and of Central.

## Contents

| Path | What it is |
| --- | --- |
| `install.sh` | The installer (run as root) |
| `install.conf.example` | The settings to fill in, copied to `install.conf` |
| `debs/` | Data plane packages (VPP with Gencore plugins, Suricata) |
| `bin/gencore-agent` | The appliance agent with the web interface |
| `clickhouse/schema/` | Schema of the connection history database |
| `docs/` | Administrator guide |
| `release-signers` | Gencore's release keys: later upgrades must be signed by one of them |
| `THIRD-PARTY-NOTICES.txt` | Licences and notices of the third-party software included, and the source code offer |
| `SHA256SUMS` | Checksums of every file in the bundle |

## Install in short

Read sections 2 and 3 of the guide first: they list the hardware, the information to collect
and each step.

1. Check that the bundle arrived intact:

   ```sh
   sha256sum -c SHA256SUMS --quiet && echo bundle OK
   ```

2. Copy `install.conf.example` to `install.conf`, and fill in the ports and addresses (guide
   section 3.3).
3. Run `sudo ./install.sh install.conf`, then open the web interface at the address it prints
   (guide sections 3.4 and 4.1).

Running the installer again with a newer bundle upgrades the appliance and keeps its
configuration.
