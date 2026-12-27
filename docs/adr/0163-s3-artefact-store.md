# ADR-0163: S3-compatible artefact store for the release service

- Status: accepted
- Date: 2026-12-27
- Deciders: Gencore engineering (Claude)

## Context

The release service (ADR-0022) keeps artefacts as `sha256/<hex>` files in a directory that
every Central replica shares. With more than one replica that directory must be on
ReadWriteMany storage (NFS, CephFS, EFS). Cloud and Kubernetes deployments usually have an
object store instead, and ADR-0022 named "an S3-compatible store" as a later option that
needed a dependency review. CEN-05 lists it as open.

## Decision

1. **A `BlobStore` interface**: Size, Put, Open, and a spool directory. Two implementations:
   - `FSStore`, the existing directory layout, which stays the default;
   - `S3Store`, which keeps objects as `<prefix>sha256/<hex>` in a bucket of any
     S3-compatible service (AWS S3, Ceph RGW, MinIO, versitygw and others).
2. **Verify before store, unchanged.** An upload is streamed to a spool file, and its
   SHA-256 and size limit are checked. Only then is it handed to the store: renamed into
   place for a directory, uploaded with its known length (multipart for large files) for S3.
   The store never holds unverified content, and devices still verify every byte against the
   signed TUF metadata.
3. **Serving.** Devices still download through Central's device channel, which streams from
   the store. There are no presigned redirects: appliances may not reach the object store,
   and the device channel's mTLS and rollout gating stay in front of every download. The
   mirror export (ADR-0085) copies from S3, and hard-links only from a directory store.
4. **Configuration.**
   - `GENCORE_CENTRAL_RELEASE_S3_BUCKET` selects S3, with `_ENDPOINT` (`https://host[:port]`
     or `http://...`), `_PREFIX` and `_REGION`.
   - Credentials come from the standard AWS chain: `AWS_ACCESS_KEY_ID` and
     `AWS_SECRET_ACCESS_KEY`, the credentials file, or the instance's IAM role (IRSA). Central
     adds no secret format of its own.
   - `GENCORE_CENTRAL_RELEASE_DIR`, if set, is then only the spool.
   - Central checks that the bucket exists at start and refuses to run without it.
   - Helm: `release.s3.*` with an emptyDir spool volume; compose: the same variables.
5. **Client library:** `minio-go` v7 (Apache-2.0), a client for any S3-compatible service,
   registered with its dependencies in the licence register. It is the client library only;
   the MinIO server (AGPL) is not shipped.

## Consequences

- Multi-replica Central no longer needs ReadWriteMany storage.
- Each Target listing makes one HEAD request per target to the bucket. Listings are small
  (tens of targets).
- Tests:
  - a store contract runs against the directory store, an in-process S3 fake (in CI), and a
    real S3 server when `GENCORE_S3_TEST_ENDPOINT` is set (checked against versitygw with a
    20 MiB multipart object);
  - the mirror export test runs on each store.
