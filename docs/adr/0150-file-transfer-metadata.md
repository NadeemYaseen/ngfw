# ADR-0150: File transfer metadata from Suricata

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore (product owner, via the industry-practice rule), Claude (contractor)
- Relates to: ADR-0036 (EVE spool), ADR-0149 (e-mail metadata), IDS-05 (`fileinfo` was left
  open until the table existed)

## Context

Suricata, which already runs on zones with an IDS or IPS profile, tracks the files that cross
its parsers: HTTP bodies, SMTP attachments, FTP, SMB and NFS transfers. Its EVE `files` output
writes one `fileinfo` record per file, with the file's name, size, completion state, type
(libmagic) and hashes, next to the protocol's own record (`http` or `smtp`, `email`). IDS-05
left these records unread, because no table existed for them.

Checked on Suricata 8.0.8, the pinned version, with captured HTTP downloads, an HTTP upload and
an SMTP message with an attachment (2026-12-27):

- **Sender:** the record's source is the side that sent the file. For a download that is the
  server, for an upload or an attachment it is the client.
- **Body limits:** the product's `suricata.yaml` had no `app-layer` section, so HTTP ran on
  Suricata's compiled-in body limit, not the 100 KiB of Suricata's packaged config. A
  20,000-byte download was reported as a closed file of 4,096 bytes, with the hash of that
  part. The same limit capped how much of an HTTP body the IDS and IPS rules inspected.
- **Explicit limits:** with request and response body limits of 100 KiB, files up to the limit
  have their full size and the right hash. A 300 KB file is reported as `TRUNCATED` at
  102,400 bytes.
- **E-mail metadata (ADR-0149)** is the same with or without these settings.

How others handle it:

- **Palo Alto** (WildFire submissions and data filtering logs), **FortiGate** (file filter
  logs) and **Zeek** (`files.log`) record the file name, type, size and a hash per transfer.
  None of them keeps the file by default.
- Hashes are what threat hunting looks up: a SHA-256 is matched against threat intelligence,
  and an MD5 or SHA-1 adds nothing to it today.

## Decision

1. **Suricata's EVE output includes `files` with `force-hash: [sha256]` and
   `force-magic: yes`.** No file is stored: Suricata's file store stays off.
2. **The HTTP body limits are set explicitly to Suricata's packaged defaults:** request and
   response body limits of 100 KiB. Files past the limit are marked `TRUNCATED`, and their hash
   covers only the part Suricata saw.
3. **One row per file** goes to `gencore.file_events` (ClickHouse migration 018), with:
   - the sender and receiver addresses and ports, and the application protocol;
   - the file name, type, size, state and SHA-256;
   - for HTTP, the host, URL and content type;
   - for SMTP, the envelope sender.

   Rows are kept like the other protocol events (retention data set "web", 30 days).
4. **The client page lists the files a client sent or received**, newest first, with the
   direction from the client's side. The hash is shown only for a complete file (`CLOSED`).
   For a truncated or partial one, the page says so instead of showing a hash that matches
   nothing.

## Consequences

- The IDS and IPS rules now inspect up to 100 KiB of each HTTP body, not 4 KiB. More rules can
  match, and inspection costs more CPU and memory per HTTP transaction. The limit is the one
  Suricata ships and documents; it is not configurable yet.
- File records exist only where Suricata runs (zones with an IDS or IPS profile) and only for
  clear text. A file in HTTPS or SMTP over TLS has no row. Its flows and TLS records show the
  server only.
- A file larger than 100 KiB over HTTP has no full hash. Raising the limit, or making it 0
  (unlimited, which gave the right hash for the 300 KB file), trades memory for complete hashes.
  That is a later, measured choice (PERF-04).
- libmagic, which Suricata's build already links, is now relied on for file types. It is
  registered in the licence policy.

## Alternatives considered

- **Keep files with Suricata's file store:** that gives the most for forensics, but it means
  disk use, the privacy of file contents and handling malware on the appliance. Captures
  (CAP-01) already cover forensic needs for chosen flows.
- **MD5 and SHA-1 as well:** threat intelligence feeds key on SHA-256 now, and each extra hash
  costs CPU per byte.
- **Unlimited HTTP bodies:** complete hashes for every file, but memory per transaction is
  then bounded only by the stream depth. It is not chosen without a measurement.
