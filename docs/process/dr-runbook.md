# Disaster Recovery Runbook

Operational procedure for coordinated backup and restore of the XFeat stores, the external Erasure Ledger replay, organization purge teardown, and the WORM audit perimeter. Validated on the pinned stack by the reproducible `mise run test:system:backup-restore` drill.

## Backup and restore perimeter

| Component                          | Backup artifact                                                                                                               | Restore role                                                                                                                                                             |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| SeaweedFS data perimeter           | Cold or versioned snapshot of the `xfeat-blobs` and `xfeat-xtdb` buckets                                                      | Restored to `T_s3 >= T_xtdb`                                                                                                                                             |
| Apache Kafka `4.4.0`               | Replicated topics and the persisted broker/controller log directory                                                           | Restores the XTDB log topics, including `xtdb-log` and per-organization `xtdb-organization-<organization_id>` topics                                                     |
| XTDB `2.2.1`                       | Reconstructed from the Kafka log and the `xfeat-xtdb` object store (`xtdb-object-store` prefix and per-organization prefixes) | Restored to `T_xtdb`; must pass `/healthz/ready` (paired with `Node started` on the team Kafka/S3 profile; see register D7) plus database attach/query checks before use |
| PostgreSQL `19` + `pgvector` `1.0` | `pg_basebackup` base backup plus continuous WAL archive                                                                       | Point-in-time recovery to `T_pg >= T_xtdb` with `recovery_target_time` and `recovery_target_action = 'promote'`                                                          |
| Independent WORM perimeter         | SeaweedFS `xfeat-audit-worm` bucket with Object Lock (Compliance mode)                                                        | **Never restored from the data backup.** Read during restore replay; its ledger and audit segments are authoritative                                                     |

The external Erasure Ledger and the WORM audit bucket are outside the restorable set. External Git origins, CI logs, issue trackers and user-held plaintext copies are outside the XFeat-controlled scope and are reported as external actions or retention exceptions.

## Recovery point objectives by profile (`R7-DR-01`)

- **`team` profile:** target `RPO <= 5 min` and `RTO <= 30 min` require continuous PostgreSQL WAL archiving, replicated Kafka topics with `acks=all` and correct `min.insync.replicas`/replication factor, S3 versioning and a confirmed cross-store checkpoint. Measure and record the actual recovery point and restore duration during the drill; do not promise the target without these controls.
- **`single-node` profile:** `RPO <= 5 min` is promised only with active continuous backup of PostgreSQL WAL and the XTDB `!Local` log to an independent medium or remote backup target, with a control snapshot at least every 5 minutes. Without an independent medium the profile must display the actual point of the last successful backup and state that loss of the host or disk is not recoverable. An hourly local snapshot is not sufficient for the 5-minute RPO.
- **Backup retention:** `backup_retention_days <= 30`; in the base `PgEnvelopeSecretBackend` perimeter, old PostgreSQL backups are not crypto-shredded at the KEK level and rely on hard retention, access control and mandatory Erasure Ledger replay on every restore. Enterprise OpenBao per-subject Transit KEKs (`XF-55`) add physical key destruction for old backups.

## Backup procedure

1. Record the coordinated backup point and verify all stores are reachable.
2. Run `pg_basebackup` against PostgreSQL; keep WAL archiving active and confirm the WAL segment covering the target point is archived.
3. Snapshot or replicate the Kafka log directory. The pinned Apache Kafka `4.4.0` image stores logs under `/tmp/kafka-logs` by default unless `KAFKA_LOG_DIRS` is set; the dev stack sets `KAFKA_LOG_DIRS=/var/lib/kafka/data` so the named volume is the actual log location.
4. Snapshot the `xfeat-blobs` and `xfeat-xtdb` buckets or volumes. XTDB state is reconstructed from the Kafka log and `xfeat-xtdb`; ensure the checkpoint ordering satisfies `T_s3 >= T_xtdb`.
5. Do **not** include `xfeat-audit-worm` in the restored data backup. Confirm its Object Lock configuration and that the WORM instance remains available independently.
6. Delete this backup point only after the retention window expires and the external Erasure Ledger and WORM audit records have their own documented retention basis (legal review required; UUIDs, hashes and `organization_member_id` are potentially pseudonymous personal data).

## Restore procedure (strict order)

Do not open user traffic until every step below completes and verification passes.

1. **Restore the data object store (SeaweedFS `xfeat-blobs` and `xfeat-xtdb`)** to `T_s3 >= T_xtdb`. Verify bucket object listings and object checksums.
2. **Restore Kafka and XTDB `2.2.1`** from the backed-up log topics and `xfeat-xtdb` storage to `T_xtdb`. Verify `/healthz/ready` (paired with the `Node started` log line on the team Kafka/S3 profile; see [upstream-delta register](../reference/xtdb-upstream-deltas.md) D7), that the primary `xtdb` database and expected `organization_<uuid_with_underscores>` databases attach, and that queries return the expected snapshot. If the XTDB log and Arrow blocks disagree, reindex from the log before opening traffic; `XTDB_SKIP_DBS` is only a scoped recovery tool for a failed per-organization log (see [Failed per-organization log (`XTDB_SKIP_DBS`)](#failed-per-organization-log-xtdb_skip_dbs)), not a general restore bypass.
3. **Restore PostgreSQL `19` by PITR** from the base backup and WAL archive to `T_pg >= T_xtdb` (`recovery_target_time`, `recovery_target_action = 'promote'`). Verify `pg_is_in_recovery() = false`, `organizations`, `secrets`, `budgets`, `subject_s3_keys`, projections and the PITR target probe row. Confirm the WAL archive used for recovery contains only WAL through the chosen target, not later erase transactions.
4. **Read and replay the external Erasure Ledger** from the live independent WORM bucket before opening traffic:
   - List segment objects under `organizations/<organization_id>/erasure/segments/`; ignore the `.sig.json` sidecars in the event list and fetch each sidecar with its segment.
   - Verify every event: deterministic `event_id = sha256(erasure_request_id || ':' || stage)`, payload `checksum_sha256`, segment `sha256` against the signed manifest, pinned `key_id` and Ed25519 signature over the exact segment bytes. Any missing, invalid or ambiguous event is **fail-closed** — stop the restore.
   - Select every `completed` erasure request, including requests completed after `T_restore`, and replay all of them before traffic:
     - XTDB: repeat strictly `ERASE` for all target entities in the organization database (never `UPDATE`), record the new transaction ID, confirm absence in current state, `FOR ALL SYSTEM_TIME` and prior `AS OF` snapshots, and wait for block upload plus compactor confirmation (`xtdb_block_last_upload_time_seconds` strictly beyond the erase epoch, `compactor_job_timer_seconds_count` advanced, `compactor_jobs_available = 0`).
     - PostgreSQL: repeat subject/projection cleanup, null erased profile fields and `organization_member_id`/`pseudonym_salt`, delete memberships in that organization only, recreate `erasure_tombstones` and the completed `erasure_requests` state and stage receipt digests, and delete `s3_blob_references` for erased personal blobs.
     - Subject keys: destroy the restored `subject_s3_keys` row (`is_destroyed = true`, `dek_encrypted = NULL`, `destroyed_at` set). The restored old wrapped key must not be reused; re-inviting a subject allocates a new `organization_member_id` and fresh key material.
     - `xfeat-blobs`: force-delete every per-subject object for erased subjects (regardless of `pinned_until`). For an `organization_purge`, delete the whole `organizations/<organization_id>/` prefix including `staging/` and complete the organization teardown steps below.
     - Recreate or verify the external ledger receipt state; the WORM ledger itself is append-only and is not modified by the restore.
   - Record the verified ledger replay result and the actual recovery point; only then continue.
5. **Repair derived state and leases:** reset `sync_watermarks` if inconsistent with XTDB, rebuild `projection_*` tables from XTDB through the `Projector`/`Reconciler` (mark affected runs `source_erased = true` if PITR shifted blob references), and move unclosed `run_leases`/`claiming` rows to `ClaimReconciler`/`LeaseReaper`.
6. **Open traffic** and record the actual RPO/RTO, reconciliation actions, external actions and retention exceptions.

## Organization purge teardown checklist

Use the signed `organization_purge` service principal through the reference PostgreSQL functions in [`postgres-schema.sql`](../reference/database/postgres-schema.sql):

1. Transition to `purging` (`mark_organization_purging()`), append and verify the WORM ledger `requested` event, then advance `requested`.
2. Before any XTDB `ERASE`, read `xtdb_storage_kms_key_reference` (and `worker_cache_kms_key_reference` if provisioned) from the organization control document (`organization_controls`) and persist it with `record_organization_xtdb_storage_kms_key_reference()`/`record_organization_worker_cache_kms_key_reference()`. Missing key reference stops the purge fail-closed.
3. Stop new writes, uploads and claims; revoke node join tokens and worker nodes; cancel unfinished runs.
4. `ERASE` all organization data in the organization XTDB database, confirm absence in current/history/`AS OF` and wait for compaction confirmation (block upload strictly beyond the erase epoch, compactor metrics advanced and `compactor_jobs_available = 0`); advance `xtdb_erased`. Do not advance `xtdb_compacted` until `s3_cleaned` has been recorded: the PostgreSQL allowlist requires `s3_cleaned` before `xtdb_compacted`, and `storage_detached` after `xtdb_compacted`.
5. Delete all `xfeat-blobs` objects under `organizations/<organization_id>/` (including `staging/`, ignoring `pinned_until`) and destroy subject/organization DEKs; advance `s3_cleaned`. Record the worker cache inventory (`worker_cache_not_provisioned` or `worker_cache_keys_destroyed`) and advance that receipt after `s3_cleaned` and before `storage_detached` (the allowlist permits it through `xtdb_compacted`). Record the telemetry purge and advance `telemetry_purged` while the request is in `xtdb_erased`, `s3_cleaned`, `xtdb_compacted`, or `storage_detached`. Then advance `xtdb_compacted` once the compaction confirmation from step 4 is complete.
6. `DETACH DATABASE` is asynchronous. Record `storage_detached_at` only after the non-destructive probe `ATTACH DATABASE organization_<uuid_with_underscores> WITH $$ partitions: 2 $$` (where the database name is `organization_` plus the organization UUID with `-` replaced by `_`; `<uuid_with_underscores>` is the underscored UUID) returns `xtdb/multi-partition-not-yet-enabled` (handling `xtdb/db-being-detached` with bounded retry); advance `storage_detached` only after that probe confirms teardown. `DETACH` hides the database and returns quickly but does not delete S3 objects, Kafka topics or the shared node disk cache.
7. After teardown: delete the XTDB organization prefix `organizations/<organization_id>/` from `xfeat-xtdb`, delete the organization Kafka log topics (`xtdb-organization-<organization_id>` and `xtdb-organization-<organization_id>-replica`), and wipe the shared `diskCache` entries. Deleting cache files under a running XTDB node breaks reads for neighboring tenant databases; wipe and restart/reload the node (or isolate per-organization caches). Verify neighboring databases and prefixes remain intact. Destroy the captured storage key reference; after `storage_detached` is recorded, advance `xtdb_storage_key_destroyed` and `telemetry_purged` (if not advanced earlier).
8. Append and verify the WORM ledger `completed` event; advance `completed`; call `purge_organization()` last with the signed `organization_purge` context. Only then are the organization row, erasure request, tombstones and S3 reference rows cascaded.

## WORM perimeter (`xfeat-audit-worm`)

- Create the bucket with Object Lock enabled at creation (`s3.bucket.create -name xfeat-audit-worm -withLock` in the dev stack); Object Lock cannot be enabled retroactively for an existing non-locked bucket without an explicit irreversible enablement, and unflagged buckets return `ObjectLockConfigurationNotFoundError`.
- Store each Erasure Ledger segment with `x-amz-object-lock-mode: COMPLIANCE`, a retention date reflecting the legal retention basis, and legal hold as required. Confirmed on SeaweedFS `4.59`: version delete in COMPLIANCE mode is denied (`403 AccessDenied`), `x-amz-bypass-governance-retention` does not bypass it, retention cannot be shortened or switched from COMPLIANCE to GOVERNANCE, and legal hold denies deletion until released.
- Restrict application credentials from `s3:PutObjectRetention`, `s3:PutObjectLegalHold`, `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention` and unrestricted overwrite; only the WORM administrator role may release legal hold or manage retention. Overwriting a key creates a new version rather than changing the old one; verification must read a pinned version and check the signed sidecar manifest against exact bytes.
- Classify the ledger and WORM audit records as potentially pseudonymous personal data until privacy/legal review confirms lawful basis, retention, access control and subject-rights handling. Never label the ledger "0 PII".
- The WORM bucket is not part of the data restore set; its availability is required before opening restored traffic.

## Failed per-organization log (`XTDB_SKIP_DBS`)

`XTDB_SKIP_DBS` is a scoped recovery tool for a failed per-organization log, not a general restore bypass. It is verified on the local-log secondary in `XF-4`; validation on the team Kafka/S3 profile is owned by `XF-9`/`XF-60`.

1. Stop all XTDB nodes.
2. Identify the failing database in the startup logs (startup fails with an invalid transaction log state, such as an empty log with an epoch/offset mismatch) and back up its storage if needed.
3. Start all nodes with `XTDB_SKIP_DBS=<database_name>` (or `skipDbs` in node configuration). The database becomes dormant: its configuration stays in the primary block catalog, node health is unaffected, and other organizations stay readable and writable. A dormant database is excluded from connections and cross-database queries.
4. Fix the underlying log (restore the local log directory or recreate the Kafka topic with its records), stop all nodes, remove `XTDB_SKIP_DBS`, and restart. The database resumes from its existing storage and log state.

Limits:

- Permanent removal via `DETACH DATABASE <name>` while the database is dormant is documented upstream but not exercised by `XF-4` and is `[REQUIRES VERIFICATION]`; `XF-43`/`XF-9` own the storage/erase decision.
- An out-of-sync log with intact storage (epoch/offset mismatch or empty log) requires the epoch procedure instead of `XTDB_SKIP_DBS`.
- `XTDB_SKIP_TXS` does not skip attach messages, so a failed `ATTACH` open is not covered by this procedure.

## Validation

The reproducible drill is `mise run test:system:backup-restore`. It validates Object Lock behavior and signed segment verification, organization purge with async `DETACH` teardown and neighbor isolation, and a full `ERASE` → old backup restore → external ledger replay with PITR, crypto-shredding and no resurrection. Upstream XTDB 2.2.1 differences affecting these procedures are recorded in the [upstream-delta register](../reference/xtdb-upstream-deltas.md) (rows D5, D7, D8, D9). Run `mise run fmt` and `mise run check` after editing this runbook.
