# ADR-0007: PII data map, external Erasure Ledger, S3 crypto-shredding and GDPR `ERASE`

- Status: Accepted
- Date: 2026-12-26
- Deciders: XFeat architecture (initial baseline)

## Context

Personal data is spread across PostgreSQL, XTDB, S3 blobs, worker node caches, telemetry and backups. GDPR erasure must survive restore from backups, must not resurrect erased data through the `XTDB → PG` projection, and must not destroy unrelated data. XTDB `ERASE` is required instead of `UPDATE` because normal updates leave prior versions visible in `FOR SYSTEM_TIME ALL`. Pseudonymized identifiers (UUIDs, HMAC IPs, `organization_member_id`) are not automatically anonymous and require documented retention, lawful basis, access control and privacy/legal review. The Data Map also distinguishes XFeat-controlled scope from external Git/CI/issue systems and user plaintext copies.

## Decision

The user's personal data is moved to `organization_user_profiles` with `pseudonym_salt`; XTDB and `audit_events` use strictly `OrganizationMemberId` (separate from the PostgreSQL `UserId`); per-subject PII blobs in S3 are encrypted with keys (`subject_s3_keys`) without deduplication between subjects; all `erasure_requests` are duplicated into an external minimized append-only Erasure Ledger with pseudonymization/retention assessment (`xfeat-audit-worm`, events `requested`/`completed`), applied in full during DR restore before opening traffic.

## Consequences

- Erasure spans XTDB (`ERASE` + `erasure_tombstones`), PostgreSQL projections and operational tables (after the `sync_watermarks.last_applied_tx_id >= erasure_tx_id` barrier), S3 (key destruction in `subject_s3_keys` and forced deletion of per-subject blobs above `pinned_until`), worker caches and telemetry.
- Backups do not resurrect erased subjects: every restore replays the external Erasure Ledger completely, including requests completed after the restore point, before user traffic is opened.
- Crypto-shredding per-subject blobs requires no deduplication between subjects; shared non-PII artifacts use organization keys and normal refcounts. Old PostgreSQL backups in the base `PgEnvelope` contour are not crypto-shredded at the KEK level and rely on hard retention (`backup_retention_days <= 30`), access control and Erasure Ledger replay; Enterprise OpenBao can add per-subject Transit KEKs.
- `audit_events` are not erased by default; their hash chain remains intact and they are classified as potentially pseudonymous personal data.
- `completed` covers only the declared XFeat-controlled scope; external copies and retention exceptions are reported separately as outstanding actions.

## References

- Spec §0 "Key architectural decisions" summary table (Domain and history (SSoT); Secret storage and delivery where applicable)
- Spec §3.3 (data ownership matrix), §4.3 (restore runbook and organization purge), §5.1 (identifier domain separation), §8.4 (Retention, PII Data Map, GDPR `ERASE`, immutable audit)
- Spec §15.1 items 5-6, §15.2 items 5, 10-12, 14
- Related ADRs: ADR-0002, ADR-0008
