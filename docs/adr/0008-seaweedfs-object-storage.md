# ADR-0008: SeaweedFS 4.x as object storage

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

PTY recordings, artifacts, pause snapshots, prompt bundles and the XTDB object layer need an S3-compatible object store with a permissive license, safe garbage collection and the ability to pin blobs referenced by frozen contexts. MinIO Community was archived in April 2026 and was rejected; Garage uses AGPL-3.0 and was also rejected. The same S3 API (`object_store`) is used across all deployment profiles, and any customer S3 can be plugged in without code changes.

## Decision

SeaweedFS (Apache-2.0) via `object_store` + `staging/` + `s3_blob_references` (`pg_advisory_xact_lock` against the GC race) and `frozen_context` pinning.

## Consequences

- Uploads go through `staging/` with two-phase registration in `s3_blob_references` (`pending` with a 24 h TTL, then `pinned` after the XTDB commit); the Projector completes `pending → pinned` if PostgreSQL fails after the XTDB commit.
- The daily GC serializes on `pg_advisory_xact_lock(hashtextextended(organization_id::text || ':' || s3_key, 0))` and verifies there are no live references before deleting expired `pending` or unpinned blobs.
- Non-PII shared artifacts use refcounts; per-subject PII blobs use per-subject keys and are force-deleted on erasure regardless of `pinned_until`.
- `single-node` gains one additional container in its stack.
- SeaweedFS 4.59 Compliance Object Lock support for the `xfeat-audit-worm` bucket is validated in Block 0 spike `XF-9`; if absent, a dedicated S3 WORM contour would be used (Plan B4), which is not activated (`XF-14`).

## References

- Spec §0 "Key architectural decisions" summary table (Object storage)
- Spec §3.3 (data ownership matrix: PTY recordings, artifacts, prompt bundles, pause snapshots), §4.1 (storage decisions), §4.2 (S3 two-phase GC), §8.4 (blob lifecycle and TTL cleanup)
- Spec §13 (alternatives), §12 (risks)
- Related ADRs: ADR-0001, ADR-0002, ADR-0007, ADR-0013
