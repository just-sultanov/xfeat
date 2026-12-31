# XF-9 — Backup/restore (XTDB + PostgreSQL + S3), external Erasure Ledger and S3 Object Lock

## Question and gate

- Issue: [#9](https://github.com/just-sultanov/xfeat/issues/9) (`XF-9`).
- Gate: Block 0 start gate; mandatory for Block 1 (`XF-1`, `XF-2`/`XF-3`/`XF-4`, `XF-5`/`XF-6`/`XF-7`, `XF-8`, `XF-9`).
- Owning revision-7 controls:
  - `R7-XTDB-02` — async `DETACH` and tenant database data cleanup: teardown is confirmed; the per-organization XTDB object-store prefix/key is isolated and cleaned without affecting a neighboring tenant.
  - `R7-GDPR-01` — Erasure Ledger and organization purge: restore drill re-applies the ledger before opening traffic; organization purge requires the terminal state, both WORM receipts, S3 and XTDB cleanup, confirmed detach and key destruction.
  - `R7-DR-01` — profile-specific RPO: team and single-node recovery points are treated separately; without an independent continuous backup the actual recovery point is displayed and 5-minute RPO is not promised.
- Upstream-delta register: [XTDB 2.2.1 upstream documentation delta register](../reference/xtdb-upstream-deltas.md) (rows D1, D2, D5, D6, D8, D9).
- DoD items covered here:
  - `ERASE` → restore from an old backup → deleted data did not return;
  - WORM perimeter confirmed on SeaweedFS `4.59` for `xfeat-audit-worm`: Compliance mode, legal hold, retention, delete denial, signed segment verification;
  - purge of one organization deletes/crypto-shreds all its objects in `xfeat-blobs` and XTDB object storage without touching other tenant databases;
  - `DETACH` is considered complete only after observable teardown;
  - external Erasure Ledger with deterministic stage event IDs, checksum, signature and read-after-write receipt;
  - DR runbook written and classified potentially pseudonymous personal data retained.

## Environment

- Check date: 2026-12-28.
- Base commit: `8d92183` (`main` at task start; spike changes are in the same change as this record).
- Local environment: macOS 27.3.1 arm64, Docker `29.10.2`, Docker Compose `v5.8.1`, `mise` `2026.12.19 macos-arm64`, `fnox` `1.55.0`.
- Toolchains recorded by the XF-9 spike harness and required by `mise run test:system:backup-restore`: `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`.
- Rust dependencies pinned by `Cargo.lock` for `crates/xfeat-store`: `base64 0.23.1`, `chacha20poly1305 0.10.1`, `chrono 0.4.46`, `ed25519-dalek 2.2.0`, `getrandom 0.4.4`, `hmac 0.13.0`, `serde 1.0.230`, `serde_json 1.0.157`, `sha2 0.11.3`, `tokio 1.55.1`, `tokio-postgres 0.7.19`, `uuid 1.30.0`.
- Pinned images from `deploy/docker-compose.dev.yml` and the ephemeral XF-9 stack:
  - XTDB `ghcr.io/xtdb/xtdb-aws:2.2.1@sha256:2d0dd1d7cf24b98651c323e6cf3d1dfc173edd1bb921e7423cfbeb3ecc3e7d9c`;
  - SeaweedFS `chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef` (two separate instances: data perimeter `xfeat-blobs`/`xfeat-xtdb`, independent WORM perimeter `xfeat-audit-worm`);
  - Apache Kafka `4.4.0` (`sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f`);
  - PostgreSQL `19` + pgvector `1.0` (`pgvector/pgvector:1.0.0-pg19@sha256:982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837`).
- Fixture and reference validation:
  - `crates/xfeat-test-support/tests/fixtures/xtdb-xf9.yaml` mirrors `deploy/xtdb/config.yaml` (Kafka log + S3 storage + shared `diskCache`) with small `rowsPerBlock`/`flushDuration` values so block upload and compaction metrics advance within the test window;
  - the full `docs/reference/database/postgres-schema.sql` (`bootstrap.sql` as superuser, then `migration.sql` as `xfeat_owner`) was loaded without errors on PostgreSQL 19 and its functions were exercised by the spike (`mark_organization_purging`, `create_erasure_request`, `advance_erasure_request`, `record_organization_xtdb_storage_kms_key_reference`, `purge_organization`);
  - `organization_controls` (the XTDB organization control document read before `ERASE`) was added to `docs/reference/database/xtdb-schema.sql` and `docs/domain-model.md` in the same change;
  - the XTDB reference schema's `organization_<uuid_with_underscores>` naming, `organizations/<organization_id>` S3 prefix and Kafka topic names from `attach` examples were used unchanged;
  - `deploy/docker-compose.dev.yml` was fixed to set `KAFKA_LOG_DIRS=/var/lib/kafka/data`; otherwise the pinned Kafka image writes to `/tmp/kafka-logs` and the named log volume mounted at `/var/lib/kafka/data` is empty, so a Kafka log backup would silently miss all topics.

## Reproduction

> **Historical note (migrated by XF-160):** The evidence below was recorded from the original XF-9 spike harness, which used `mise run spike:xf9:test`, `crates/xfeat-store/tests/spike.rs`, `crates/xfeat-store/tests/fixtures/xtdb-xf9.yaml` and `#[ignore]`/`--ignored` test flags. The permanent suite is now `mise run test:system:backup-restore`, driven by `crates/xfeat-system-tests/tests/backup_restore.rs` with the shared fixture `crates/xfeat-test-support/tests/fixtures/xtdb-xf9.yaml`. The recorded excerpts and outcome below are preserved verbatim and are not proof that the migrated suite has been executed. `[REQUIRES VERIFICATION]` The migrated suite has not yet been executed on a Linux x86_64 Docker host.

From the repository root (requires Linux x86_64 and Docker with at least 5 GiB free disk; starts dedicated ephemeral test containers/volumes, runs the WORM, purge and restore tests sequentially, then removes all containers and volumes):

```bash
mise run test:system:backup-restore
mise run check
```

`mise run test:system:backup-restore` creates the data and WORM SeaweedFS instances, Kafka, PostgreSQL with WAL archiving, and XTDB, loads the full PostgreSQL reference schema, then builds and runs:

```bash
mise exec -- cargo test --locked -p xfeat-store --lib
mise exec -- cargo test --locked -p xfeat-system-tests --test backup_restore worm_object_lock_and_signed_segments -- --exact --nocapture
mise exec -- cargo test --locked -p xfeat-system-tests --test backup_restore organization_purge_and_async_detach -- --exact --nocapture
mise exec -- cargo test --locked -p xfeat-system-tests --test backup_restore backup_restore_erasure_ledger_replay -- --exact --nocapture
```

The permanent driver lives in `crates/xfeat-system-tests/tests/backup_restore.rs`; the task starts one shared stack in `target/system-tests/backup-restore-<token>` and runs each of the three tests in order with `--exact --nocapture` from that work directory. The key output excerpts from the recorded XF-9 run are below; the current suite is reproducible with `mise run test:system:backup-restore` on a supported Linux x86_64 Docker host. The operational procedure is in the [Disaster Recovery Runbook](../process/dr-runbook.md).

## Evidence

### 1. WORM Object Lock and signed Erasure Ledger (`spike.rs` — `worm_object_lock_and_signed_segments`)

The WORM bucket is created at bucket creation with `s3.bucket.create -name xfeat-audit-worm -withLock`. Observed behavior:

```text
WORM bucket: object_lock=enabled versioning=Enabled
WORM compliance: mode=COMPLIANCE legal_hold=ON delete_denied=403 bypass_denied=403 shorten_denied=403 mode_switch_denied=403
WORM legal hold: held_delete_denied=403 released_delete=204
erasure ledger: event_id_prefix=c8bfa8abab0c version=670abea3c61569c3dba29e9436014cb3 signature_verified=true receipt_sha256_present=true
erasure ledger tamper check: tampered_current_rejected=true original_version_preserved=true
```

- An object written with `x-amz-object-lock-mode: COMPLIANCE`, `x-amz-object-lock-retain-until-date` and `x-amz-object-lock-legal-hold: ON` reports the same mode/date/legal hold through `GET ?retention` / `GET ?legal-hold`.
- `DELETE ?versionId=...` is denied with `403 AccessDenied`, including with `x-amz-bypass-governance-retention: true`.
- Shortening COMPLIANCE retention and switching COMPLIANCE to GOVERNANCE are both denied with `403`, and retention is unchanged afterwards.
- Legal hold independently denies version deletion (`403`); releasing the hold via `PutObjectLegalHold` succeeds (`200`) and the unprotected version then deletes (`204`).
- The Erasure Ledger writes each stage segment as `organizations/<organization_id>/erasure/segments/<event_id>.json` plus a `.sig.json` manifest with the same Object Lock headers. The deterministic event ID is `sha256(erasure_request_id || ':' || stage)`, the payload has a SHA-256 checksum, the manifest carries the segment SHA-256 and an Ed25519 signature over the exact segment bytes. Read-after-write fetches both objects back, verifies payload checksum, segment checksum and signature, checks the pinned `key_id`, and returns a receipt containing version IDs, digests and `receipt_sha256` (the digest passed to `advance_erasure_request`).
- Repeating the append returns the existing version and receipt instead of creating a new version.
- Overwriting the current object key creates a newer version (SeaweedFS versioning behavior), but the signed verification fails for the tampered current bytes while the original locked version remains readable and intact.

**Findings / restrictions:**

- Object Lock is not enabled on pre-existing buckets; a bucket created without `-withLock` returns `ObjectLockConfigurationNotFoundError`, and retroactive enablement via `s3.bucket.lock -enable` is irreversible. The dev task `mise-tasks/dev/buckets` now creates `xfeat-audit-worm` with `-withLock`; deployment readiness must verify the bucket Object Lock configuration before the first write.
- The S3 administrator credentials can release legal holds and change retention on unprotected/later versions. The WORM writer/application role must be restricted (deny version delete, retention, legal-hold and bypass-governance operations) so only the WORM administrator can manage those controls.
- Overwrite is a new version, not an in-place mutation; replay and verification must read the pinned version and verify the signed segment manifest against exact bytes, failing closed on any mismatch.
- Plan **B4 is not activated** for the pinned SeaweedFS `4.59` perimeter; residual certification/compliance questions remain for production (see Outcome).

### 2. Organization purge, async `DETACH`, tenant isolation and shared cache

`organization_purge_and_async_detach` creates organizations A and B, attaches their XTDB databases, seeds SQL/XTDB/S3 data, drives the full PostgreSQL state machine with signed tenant contexts (HMAC signature over the canonical JSONB array from `TenantContextSigner`), and verifies that organization B is untouched. Observed output:

```text
org purge requested: request_id=637164c2-3120-4735-b251-ebda1668d767 ledger_event_prefix=fd2cac13faa9 receipt_sha256_present=true
org purge xtdb_erased: tx_id=8 current=0 history=0 as_of=0
org purge s3_cleaned: deleted_blobs=2 org_b_blobs_preserved=1 subject_keys_destroyed=true
org purge xtdb_compacted: erase_epoch=1798415493.381756 block_upload=1798415495.000000 compactor_jobs=7->10 available=0
org purge detach: command_ms=14 teardown_probe_attempts=16 teardown_ms=434 prefix_objects_after_detach=44
org purge storage cleanup: xtdb_prefix_objects_deleted=44 org_b_xtdb_objects=32 kafka_topics_deleted=true cache_marker_before=true cache_marker_after=false org_b_task_count=1
org purge completed: status=completed ledger_completed=true storage_key_ref_captured=true storage_key_destroyed=true
org purge finalized: organization_a_deleted=true organization_b_preserved=true
```

- The opaque `xtdb_storage_kms_key_reference` is read from `organization_controls` before `ERASE` and persisted with `record_organization_xtdb_storage_kms_key_reference()`; missing capture fails closed by the PostgreSQL stage check. `worker_cache_not_provisioned` was recorded through the signed allowlist, and `purge_organization()` succeeded only after both WORM receipts, `s3_cleaned_at`, `xtdb_compacted_at`, `storage_detached_at`, `xtdb_storage_key_destroyed_at`, telemetry and worker-cache inventory were present. The final call cascaded the organization, erasure request and related rows; organization B rows and keys remained.
- `ERASE` removes target rows from current state, `FOR ALL SYSTEM_TIME` and prior `AS OF` snapshots. Compaction confirmation used the XF-3 mechanism (`xtdb_block_last_upload_time_seconds` strictly after the erase epoch, `compactor_job_timer_seconds_count` advanced past baseline, `compactor_jobs_available = 0`).
- `DETACH DATABASE` returned after ~14 ms, but `storage_detached` was recorded only after 16 bounded probes returned `xtdb/multi-partition-not-yet-enabled` (~434 ms teardown). After `DETACH`, the organization A XTDB prefix still contained 44 objects (DETACH does not delete S3 objects or Kafka topics); after teardown the prefix was deleted, organization A Kafka topics were deleted, and organization B's 32 XTDB objects and topics remained intact.
- The node-level `diskCache` (`/var/lib/xtdb/buffers`) is shared across databases. The erased organization marker was present in the cache before purge (`cache_marker_before=true`). Deleting cache files **while XTDB was running** made a neighboring database query fail with `xtdb.error/unknown` on a missing cached Arrow file; wiping the cache and restarting the XTDB node recovered organization B from its own Kafka/S3 state (`org_b_task_count=1`) and no erased marker reappeared. Purge must therefore wipe/restart or isolate per-organization cache; raw live deletion is unsafe.
- `purge_organization()` rejects completion without all required receipts/stages; the test exercised the real PostgreSQL 19 reference functions for the allowlist state machine, idempotent stage receipts, key reference capture, async-detach stage ordering and final cascade.

### 3. Coordinated backup/restore with external Erasure Ledger replay (`backup_restore_erasure_ledger_replay`)

The test seeds a subject user, encrypted S3 PTY blob, `subject_s3_keys`, `s3_blob_references`, projection rows, XTDB entities and control document. At a pre-`ERASE` point it takes PostgreSQL `pg_basebackup`, archives WAL covering the target time, and cold-snapshots the Kafka log volume and data SeaweedFS volume. It records `restore_target=2026-12-27T23:51:53.280803Z`, then completes a real subject `ERASE` (XTDB `ERASE`, PG cleanup, key destruction, S3 deletion, `erasure_tombstones`, compaction and both WORM ledger events). Observed output:

```text
backup snapshot: pg_basebackup=true wal_archive=true kafka_volume=true s3_volume=true restore_target=2026-12-27T23:51:53.280803Z
original ERASE completed: request_id=01a2b9eb-5de8-76d3-9697-704d6b2e6a89 tx_id=9 compacted=1798415552(3.000s) status=completed
restore baseline before ledger replay: profile_resurrected=true subject_key_active=true xtdb_row=true s3_blob_decryptable=true projection_row=true
ledger replay applied: events_verified=2 requested_and_completed_verified=true xtdb_replay_tx=9 xtdb_replay_compact_upload=1798415588.000 profile_erased=true membership_deleted=true subject_key_destroyed=true s3_blob_deleted=true tombstone_recreated=true keep_data_preserved=true resurrection=false
```

- All live containers and data volumes are removed and recreated from the pre-`ERASE` backups only; the independent WORM SeaweedFS instance is never restored.
- PostgreSQL PITR is restored from `pg_basebackup` plus the archived WAL with `recovery_target_time` and `recovery_target_action='promote'`; a probe row committed after the target is absent while the row committed before the target is present, confirming PITR honored the target. WAL archiving was forced by a write transaction after `pg_basebackup` followed by `pg_switch_wal()` and waiting for `archived_count` to advance.
- Before ledger replay the restored backup resurrects the erased state (profile fields, active subject key, decryptable S3 blob, XTDB row and projection row). The test then reads and verifies the external ledger for the organization (2 events: `requested` and `completed`, deterministic IDs/checksums/Ed25519 signatures and read-after-write receipts verified), replays all completed requests: re-`ERASE` in restored XTDB, waits for compaction, repeats PG cleanup, destroys the restored `subject_s3_keys` (`is_destroyed=true`, `dek_encrypted=NULL`), deletes the S3 subject blob, recreates `erasure_tombstones` and the completed `erasure_requests` state with verified stage digests.
- Post-replay checks confirm no resurrection: profile is erased with null direct identifiers/member link/salt, membership deleted, subject key destroyed (old wrapped DEK not present or reused), blob reference and S3 object gone, tombstone exists, projection target row gone, non-target projection/XTDB/S3 keep-data intact, target absent from XTDB current/history/`AS OF`, and the WORM ledger still verifies unchanged. A fresh subject key generation produces new DEK material and is not derived from the old wrapped key.
- The WORM ledger's segment verification is fail-closed: tampering with the current object version fails signature verification while the original version remains readable; backup restore never touches the WORM bucket.

### 4. Profile-specific RPO (`R7-DR-01`)

The spike validates the restore mechanics and ledger barrier on the isolated stack (backup point → erase → restore → replay). It does not claim a production RPO: the actual recovery point depends on the backup cadence. Per `R7-DR-01`, the runbook records that `team` needs continuous PostgreSQL WAL archiving, replicated Kafka and S3 checkpointing for `RPO <= 5 min`, and `single-node` needs independent continuous WAL/XTDB `!Local` log backup; otherwise the UI/config displays the actual last backup point and does not promise 5-minute RPO or host-loss recovery.

## Outcome

**Go with restrictions (`restricted`) for `R7-XTDB-02`, `R7-GDPR-01` and `R7-DR-01`. Plan B4 is not activated; Plan B2b is not activated.**

Proven on the pinned images: SeaweedFS `4.59` Object Lock COMPLIANCE/legal-hold/retention/delete-denial behavior and Ed25519 signed Erasure Ledger read-after-write receipts; full organization purge through the PostgreSQL 19 reference functions with per-organization XTDB prefix/Kafka topic/cache cleanup and neighbor isolation; asynchronous `DETACH` teardown probe and storage/key cleanup; coordinated Kafka + XTDB + SeaweedFS + PostgreSQL PITR restore with external ledger replay and no resurrection.

Remaining `[REQUIRES VERIFICATION]` / follow-ups:

- **WORM production hardening (`XF-17`, `XF-43`, `XF-60`):** verify Object Lock configuration at deployment readiness, deny the application writer role retention/legal-hold/delete-version/bypass permissions, keep WORM credentials separate from data S3, re-verify SeaweedFS Object Lock and signed segment behavior on upgrades, and obtain legal/privacy sign-off for WORM retention; the ledger/audit records are potentially pseudonymous personal data, not "0 PII".
- **Purge orchestrator (`XF-43`, `XF-60`):** implement the concrete production orchestrator using signed service contexts and `xfeat_admin`/`xfeat_projector` roles (the spike connected as the superuser to exercise all reference functions), capture key refs before `ERASE`, wipe/restart shared XTDB `diskCache` or isolate caches (raw deletion under a running node breaks neighbors), and delete XTDB S3 prefixes/Kafka topics only after confirmed teardown. XTDB 2.2.1 has no public teardown API; recheck the `partitions: 2` probe on upgrades.
- **ERASE GC horizon (`XF-43`, `XF-9` follow-up):** for subject `ERASE`, superseded XTDB object-store files still containing erased bytes remain until XTDB GC (`blocksToKeep`/`garbageLifetime`); organization purge covers physical prefix deletion after `DETACH` teardown. The purge SLA implementation must choose and verify the GC horizon or prefix cleanup where physical destruction is claimed.
- **Restore automation (`XF-43`, `XF-60`):** production restore must use the signed roles/functions and `finalize_erased_user_if_orphaned` as applicable, reconstruct erasure bookkeeping/tombstones from verified ledger events, and enforce `backup_retention_days <= 30`; the spike exercised direct SQL as superuser for the replay prototype. Measure actual profile RPO/RTO in the deploy drill.
- **Kafka log persistence:** confirmed that the pinned `apache/kafka:4.4.0` image defaults to `/tmp/kafka-logs`; the dev compose configuration now sets `KAFKA_LOG_DIRS=/var/lib/kafka/data`. Verify production deployment manifests use the same persistent log directory before relying on Kafka volume backups.
- **Migrated suite execution (`XF-160`):** `[REQUIRES VERIFICATION]` execute `mise run test:system:backup-restore` on a supported Linux x86_64 Docker host with at least 5 GiB free disk; the recorded evidence above came from the original XF-9 spike harness, not the migrated suite.

## Clearance records

Not a clearance task; no clearance record applies.
