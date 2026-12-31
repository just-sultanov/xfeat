# XFeat XTDB operations

XFeat-only reference for XTDB deployment topology, organization database provisioning and purge, disaster recovery, and production gaps. It summarizes verified local evidence; authoritative procedures remain `docs/architecture/data-and-storage.md`, `docs/architecture/privacy-and-erasure.md`, `docs/process/dr-runbook.md`, `docs/reference/database/xtdb-schema.sql`, and the `docs/spikes/XF-*.md` reports. This is not a replacement for those sources.

## Contents

- [Deployment topology](#deployment-topology)
- [Database and namespace facts](#database-and-namespace-facts)
- [Development stack configuration](#development-stack-configuration)
- [Per-organization `ATTACH` configuration](#per-organization-attach-configuration)
- [Health and readiness](#health-and-readiness)
- [Organization provisioning saga](#organization-provisioning-saga)
- [Organization purge sequence](#organization-purge-sequence)
- [Backup, restore, and DR](#backup-restore-and-dr)
- [Failure recovery runbooks](#failure-recovery-runbooks)
- [Production gaps and safety rules](#production-gaps-and-safety-rules)
- [Owning tasks and local evidence](#owning-tasks-and-local-evidence)

## Deployment topology

- **Isolation modes.** Organizations select `organizations.xtdb_isolation_mode` and placement through the `xtdb_clusters` registry (`docs/architecture/data-and-storage.md`, `docs/adr/0002-xtdb-isolation-modes-and-worm-audit.md`, `docs/architecture/security.md`):
  - `shared_cluster` — database-per-organization on one XTDB cluster. Application-level isolation through the `XtdbClient` validator plus the optional external pgwire router allowlist; `max_databases` bounds and shards load. Isolation is connection-level/application-level unless the router is enabled, and even the router allowlist is connection-level.
  - `dedicated_cluster` — a physically separate XTDB cluster per organization (own JVM, log, S3 bucket/credentials); `max_databases = 1`; routing is strictly to the dedicated `xtdb_cluster_id`.
  - Child organizations (`parent_organization_id`) may use either mode. A parent organization has no implicit data access to a child; each child has its own XTDB database, PostgreSQL organization rows, S3 prefix, and explicit memberships.
  - `xtdb_clusters` rows include `id`, `isolation_mode`, `log_backend`, `pgwire_dsn_secret_name`, `max_databases`, and `is_active`. Provisioning selects an active row matching the requested mode; absence is a terminal error.
- **Primary database and organization databases.** Every XTDB node/cluster has a primary database named `xtdb`. Organization databases are secondary databases attached to the primary:
  - name: `organization_<uuid_with_underscores>` — the full 128-bit organization UUID with `-` replaced by `_`; example `organization_0193f1a0_0000_7000_8000_000000000001`;
  - helper: `organization_database_name()` in `crates/xfeat-xtdb/src/attach.rs`; reference example in `docs/reference/database/xtdb-schema.sql`; domain description in `docs/domain-model.md`.
- **Routing.** `XtdbTenantRouter` (`crates/xfeat-xtdb/src/router.rs`) maps an organization to its cluster placement and manages `XtdbClient` pools (`deadpool-postgres`, pool size 16, `RecyclingMethod::Fast`, `NoTls` in the prototype). Provisioning treats `xtdb/db-exists` as idempotent `AlreadyAttached`, compensates a failed fresh initialization with `DETACH`, and requires preflight backend reachability before `ATTACH`.
- **Single-node profile.** XTDB `2.2.1` with local log `!Local` and local storage `!Local` (no Kafka), alongside PostgreSQL 19, SeaweedFS, and Caddy. `docs/architecture/data-and-storage.md` 4.1 documents `deploy/docker-compose.single-node.yml`, but that file is not present in the current repository; the current `deploy/` tree has `docker-compose.dev.yml`, `xtdb/config.yaml`, `postgres/`, `caddy/`, and `ci/`. The single-node shape is exercised through `crates/xfeat-test-support/tests/fixtures/xtdb-local.yaml` (`log: !Local`, `storage: !Local`).

## Database and namespace facts

- **Organization database name:** `organization_<uuid_with_underscores>`.
- **Per-organization S3 prefix (shared bucket `xfeat-xtdb`):** `organizations/<organization_id>` with the hyphenated UUID. The primary database uses prefix `xtdb-object-store` in the development bucket. `xfeat-blobs` is the separate SeaweedFS bucket for artifacts and PTY snapshots; `xfeat-audit-worm` is the independent Object-Lock WORM bucket and is never part of the restored data set.
- **Per-organization Kafka topics (shared cluster):** `xtdb-organization-<organization_id>` and its replica `xtdb-organization-<organization_id>-replica`. The development primary database uses topics `xtdb-log` and `xtdb-log-replica` from environment variables `XTDB_LOG_TOPIC` and `XTDB_REPLICA_LOG_TOPIC`. XF-17 report prose uses a shortened topic form; `crates/xfeat-xtdb/src/attach.rs` and `docs/reference/database/xtdb-schema.sql` are authoritative.
- **Per-organization `!Local` paths (dedicated/local):** `<root>/organizations/<organization_id>/log` and `<root>/organizations/<organization_id>/storage`.
- **`diskCache`:** node-level and shared across all databases on a node; development path `/var/lib/xtdb/buffers`. XTDB 2.2.1 keys cache entries by object-store location (not database name), does not evict on detach, and requires each node to have its own path.
- **Organization control document:** `organization_controls` in the organization XTDB database with `_id = organization:<organization_id>`; stores the opaque `xtdb_storage_kms_key_reference`, `worker_cache_kms_key_reference`, and `cache_epoch`. Read and persist the key references to PostgreSQL before `ERASE` during purge.

## Development stack configuration

- `deploy/xtdb/config.yaml` is the repository's only deployment XTDB configuration and is composed by `deploy/docker-compose.dev.yml`:
  - `server: {host: '*', port: 5432}`; host-mapped as `127.0.0.1:5433:5432`.
  - `flightSql: {host: '*', port: 3000}`; exposed but unused by XFeat (Plan B2a not activated).
  - `remotes`: `kafkaCluster: !Kafka {bootstrapServers: !Env KAFKA_BOOTSTRAP_SERVERS}` and `s3Remote: !S3 {accessKey: !Env AWS_ACCESS_KEY_ID, secretKey: !Env AWS_SECRET_ACCESS_KEY}`.
  - `log: !Kafka {cluster: kafkaCluster, topic: !Env XTDB_LOG_TOPIC, replicaTopic: !Env XTDB_REPLICA_LOG_TOPIC, autoCreateTopic: true}`.
  - `storage: !Remote {objectStore: !S3 {bucket: !Env XTDB_S3_BUCKET, prefix: "xtdb-object-store", endpoint: !Env XTDB_S3_ENDPOINT, remote: s3Remote, pathStyleAccessEnabled: true}}`.
  - top-level `diskCache: {path: /var/lib/xtdb/buffers}`.
  - `healthz: {host: '*', port: 8080}`; host-mapped as `127.0.0.1:8081:8080`.
- Compose environment for XTDB: `KAFKA_BOOTSTRAP_SERVERS=kafka:9092`, `XTDB_LOG_TOPIC=xtdb-log`, `XTDB_REPLICA_LOG_TOPIC=xtdb-log-replica`, `XTDB_S3_BUCKET=xfeat-xtdb`, `XTDB_S3_ENDPOINT=http://seaweedfs:8333`, `AWS_REGION=us-east-1`, and S3 credentials from environment/`fnox` secrets (never committed).
- Compose services: `postgres`, `seaweedfs`, `kafka`, `xtdb`, `keycloak`, `caddy`. Startup creates buckets `xfeat-blobs`, `xfeat-xtdb`, and `xfeat-audit-worm` (the WORM bucket with `-withLock` created at bucket creation). The stack has **no `authn` block** and relies on network isolation and plaintext pgwire; this is a development-only posture.
- The XTDB compose healthcheck probes `GET /healthz/ready` with `wget -q -O /dev/null http://127.0.0.1:8080/healthz/ready`. Kafka `4.4.0` defaults to `/tmp/kafka-logs`; `deploy/docker-compose.dev.yml` sets `KAFKA_LOG_DIRS=/var/lib/kafka/data` so log backups capture data (fixed in XF-9).
- Shared integration fixtures live under `crates/xfeat-test-support/tests/fixtures/`: `xtdb-kafka.yaml` (in-memory primary, Kafka/S3 remotes, `indexer.rowsPerBlock: 2`, `flushDuration: PT1S`, node `diskCache`), `xtdb-local.yaml` (`!Local` log/storage), `xtdb-authz.yaml` (`!UserList` with `xtdb` superuser and `alice` non-superuser, throwaway passwords only), and `xtdb-recovery.yaml` (primary `!Local` log/storage with Kafka/S3 remotes; the test attaches `organization_a` on Kafka/S3 and `organization_b` on dedicated `!Local` paths). The XF-17 repository, BlobStore and WORM audit integration suites run with `mise run test:integration -- -p xfeat-xtdb`, `mise run test:integration -- -p xfeat-store` and `mise run test:integration -- -p xfeat-server` against these shared fixtures.

## Per-organization `ATTACH` configuration

- `ATTACH DATABASE <database_name> WITH $$ <YAML> $$;` is submitted on the primary `xtdb` database; `DETACH DATABASE <database_name>` removes it. The YAML serializer in `crates/xfeat-xtdb/src/attach.rs` builds both shapes and asserts the body does not contain `$$`.
- **Kafka/S3 shape (`shared_cluster`, `log_backend = kafka`):**

```yaml
log: !Kafka
  cluster: kafkaCluster
  topic: "xtdb-organization-<organization_id>"
  replicaTopic: "xtdb-organization-<organization_id>-replica"
  autoCreateTopic: true
storage: !Remote
  objectStore: !S3
    bucket: "xfeat-xtdb"
    prefix: "organizations/<organization_id>"
    remote: s3Remote
    endpoint: "<XTDB_S3_ENDPOINT>"
    region: "<AWS_REGION>"
    pathStyleAccessEnabled: true
```

- **Local shape (`dedicated_cluster` with `log_backend = local`):**

```yaml
log: !Local
  path: "<root>/organizations/<organization_id>/log"
storage: !Local
  path: "<root>/organizations/<organization_id>/storage"
```

- **Allowed top-level keys:** `critical`, `externalSource`, `log`, `mode`, `partitions`, `storage`. XFeat uses `log` and `storage`; `partitions: 2` is used only as the non-destructive teardown probe. Do not add undocumented keys from upstream snippets without validating on 2.2.1 (`references/xfeat-pinned-2.2.1.md`, D6).
- **Failure semantics:** repeated `ATTACH` raises `xtdb/db-exists`, which XFeat classifies as idempotent success; immediate re-attach during async detach raises `xtdb/db-being-detached` (bounded retry); a failed open leaves an attach message in the primary source log and causes `Ingestion stopped` on primary writes (preflight log/S3 reachability; treat as fatal source-log incident, not an in-place retry). `XTDB_SKIP_TXS` does not skip attach messages.

## Health and readiness

- XTDB exposes `/healthz/started`, `/healthz/alive`, `/healthz/ready`, and Prometheus `/metrics` on `healthz.port` (Docker `8080`). `/healthz/started` and `/healthz/alive` consider only critical databases: the primary `xtdb` plus secondaries attached with `critical: true`. XFeat's organization attach shapes do not set `critical: true`, so secondaries default to non-critical and their failures appear in the `X-XTDB-Databases-Unhealthy` header rather than failing `/healthz/alive`.
- **Readiness caveat:** XF-17 and XF-18 observed `/healthz/ready` not returning on an empty primary Kafka database (`startup targets: {"xtdb" [0]}`) while pgwire and the node were healthy. XFeat fixtures wait for the `Node started` log line instead. Do not treat `/healthz/ready` as the sole startup gate for the team Kafka/S3 profile; production composite readiness and failover remain `[REQUIRES VERIFICATION]` (`XF-18`/`XF-30`/`XF-60`).
- The DR runbook requires `/healthz/ready` verification after restore, but in practice pair it with the `Node started` log and explicit database attach/query checks because of the empty-primary caveat.
- **Metrics used for erasure/purge confirmation:** `xtdb_block_last_upload_time_seconds{db="<organization_database>"}` (must advance strictly beyond the erasure commit epoch), `compactor_job_timer_seconds_count` (advance past pre-erasure baseline), and `compactor_jobs_available` (return to `0`). These two compactor metrics have no per-database label on 2.2.1; confirm with the database's block-upload timestamp and absence queries. `xtdb_compactor_221_opt_in`/`XTDB_COMPACTOR_221_OPT_IN` is not used by XFeat.
- XFeat's own control-plane `/readyz` is gated by `leader_leases` (PostgreSQL) and is separate from XTDB health endpoints.

## Organization provisioning saga

Sources: `docs/architecture/data-and-storage.md` (4.2 and 3.3.1), `docs/spikes/XF-17.md`, `crates/xfeat-xtdb/src/router.rs`. Provisioning is an idempotent saga with retry and compensating rollback:

1. Select an active `xtdb_clusters` row with the required `isolation_mode` and `log_backend`; if absent, fail terminally.
2. PostgreSQL: create `organizations` in `provisioning` with explicit `xtdb_cluster_id` and `xtdb_isolation_mode`, initialize `sync_watermarks` at `(-1, -1, NULL)`, provision the organization memory partition, and create `organization_user_profiles`/memberships.
3. XTDB: for `shared_cluster`, run idempotent `ATTACH DATABASE organization_<uuid_with_underscores> WITH $$ <YAML> $$` (treat `xtdb/db-exists` as success) and initialize base documents; for `dedicated_cluster`, call the external cluster provisioner and verify database presence without an "already attached" error. Preflight log/S3 reachability before attaching.
4. Verify the S3 prefix `organizations/<organization_id>`.
5. Transition the organization to `active`.

Retryable errors (network/XTDB timeout) keep status `provisioning` and resume from the unfinished step via `bootstrap_idempotency_keys`. Terminal errors (invalid configuration/quota) run a compensating rollback (`DETACH` on partial creation) and move to `provisioning_failed`; retry requires a new `Idempotency-Key` and cleanup. XF-17 verified idempotent repeat attach, failed-init rollback `DETACH` with the `partitions: 2` probe, and re-provisioning.

## Organization purge sequence

Strict sequence from `docs/process/dr-runbook.md` "Organization purge teardown checklist" and `docs/architecture/data-and-storage.md` 4.2; use the signed `organization_purge` service principal through the reference PostgreSQL functions:

1. Transition to `purging` (`mark_organization_purging()`), append and verify the WORM ledger `requested` event, and advance `requested`. Stop new writes, uploads, and claims; revoke node join tokens and worker nodes; cancel unfinished runs.
2. **Before any XTDB `ERASE`**, read `xtdb_storage_kms_key_reference` (and `worker_cache_kms_key_reference` when provisioned) from `organization_controls` and persist them with `record_organization_xtdb_storage_kms_key_reference()` / `record_organization_worker_cache_kms_key_reference()`. Missing XTDB storage key reference stops the purge fail-closed.
3. `ERASE` all organization data in the organization XTDB database; confirm absence in current state, `FOR ALL SYSTEM_TIME`, and prior `AS OF`; wait for compaction confirmation using the metrics above; advance `xtdb_erased` and `xtdb_compacted`. Never use `UPDATE`/`DELETE` instead of `ERASE`.
4. Delete all `xfeat-blobs` objects under `organizations/<organization_id>/` (including `staging/`, ignoring `pinned_until`), destroy subject/organization DEKs, record worker cache inventory (`worker_cache_not_provisioned` or `worker_cache_keys_destroyed` with receipt), and purge managed telemetry; advance the allowlisted stages. `audit_events`/WORM audit are retained only under a documented lawful basis and are not erased by default.
5. `DETACH DATABASE organization_<uuid_with_underscores>`. Record `storage_detached_at` only after the non-destructive probe `ATTACH DATABASE organization_<uuid_with_underscores> WITH $$ partitions: 2 $$` reports `xtdb/multi-partition-not-yet-enabled`, handling `xtdb/db-being-detached` with bounded retry. `DETACH` hides the database and returns quickly (XF-9 measured ~14 ms) but does not delete S3 objects, Kafka topics, or shared node `diskCache` entries.
6. After confirmed teardown: delete the XTDB organization prefix `organizations/<organization_id>/` from `xfeat-xtdb`, delete Kafka topics `xtdb-organization-<organization_id>` and `-replica`, and wipe shared `diskCache` entries with a node restart/reload (or isolate per-organization caches). Deleting cache files under a running node breaks reads for neighboring tenant databases (XF-9 observed `xtdb.error/unknown` on a missing cached Arrow file). Verify neighboring databases and prefixes remain intact.
7. Destroy the captured XTDB storage key reference; advance `storage_detached`, `xtdb_storage_key_destroyed`, and `telemetry_purged`.
8. Append and verify the WORM ledger `completed` event; advance `completed`; call `purge_organization()` last with the signed `organization_purge` context. Only then are the organization row, erasure request, tombstones, and S3 reference rows cascaded.

`purge_organization()` requires `status = 'completed'`, non-empty `erasure_tx_id`, `ledger_requested_at`, `s3_cleaned_at`, `xtdb_compacted_at`, `ledger_completed_at`, `storage_detached_at`, `xtdb_storage_kms_key_reference`, `xtdb_storage_key_destroyed_at`, `worker_cache_inventory_completed_at`, the appropriate worker cache state/receipt, and `telemetry_purged_at`; it rejects completion without them. The purge order matters because `purge_organization()` cascades the state needed to resume cleanup.

## Backup, restore, and DR

- **Perimeters (`docs/process/dr-runbook.md`):**
  - SeaweedFS data: cold or versioned snapshot of buckets `xfeat-blobs` and `xfeat-xtdb`; restore to `T_s3 >= T_xtdb`.
  - Apache Kafka `4.4.0`: replicated topics and persisted broker/controller log directory (ensure `KAFKA_LOG_DIRS` points at the persisted volume; the upstream default `/tmp/kafka-logs` silently loses backups). Restores XTDB log topics including `xtdb-log` and `xtdb-organization-<organization_id>` topics.
  - XTDB `2.2.1`: reconstructed from the Kafka log and `xfeat-xtdb` storage (`xtdb-object-store` prefix and per-organization prefixes); restore to `T_xtdb` and verify `/healthz/ready` plus actual database attach and query.
  - PostgreSQL `19` + `pgvector 1.0`: `pg_basebackup` plus continuous WAL archive; point-in-time recovery to `T_pg >= T_xtdb` with `recovery_target_time` and `recovery_target_action = 'promote'`.
  - Independent WORM perimeter: SeaweedFS `xfeat-audit-worm` with Object Lock (Compliance) is **never restored from the data backup**; read it during restore replay and retain its ledger and audit segments as authoritative.
- **Backup procedure:** record the coordinated backup point and verify all stores; run `pg_basebackup` with WAL archiving active; snapshot/replicate the Kafka log directory; snapshot `xfeat-blobs` and `xfeat-xtdb` volumes checking `T_s3 >= T_xtdb`; exclude `xfeat-audit-worm`; delete a backup point only after the retention window (`backup_retention_days <= 30`) and legal retention basis. Upstream general guidance backs up storage before log; XFeat requires the coordinated point and restore order below.
- **Restore procedure (strict order; no user traffic until every step passes):**
  1. Restore `xfeat-blobs` and `xfeat-xtdb` to `T_s3 >= T_xtdb`; verify object listings and checksums.
  2. Restore Kafka and XTDB `2.2.1` to `T_xtdb`; verify `/healthz/ready` (and `Node started`), primary `xtdb` and expected `organization_<uuid_with_underscores>` databases attach, and queries return the expected snapshot. If the XTDB log and Arrow blocks disagree, reindex from the log before opening traffic; `XTDB_SKIP_DBS` is only a scoped recovery tool for a failed per-organization log, not a general restore bypass.
  3. Restore PostgreSQL by PITR to `T_pg >= T_xtdb`; verify `pg_is_in_recovery() = false`, organizations, secrets, budgets, `subject_s3_keys`, projections, and the PITR target probe row. Confirm the WAL archive used contains only WAL through the target, not later erase transactions.
  4. **Read and replay the external Erasure Ledger from the live WORM bucket before opening traffic:** verify every event (deterministic ID `sha256(erasure_request_id || ':' || stage)`, payload checksum, segment SHA-256, key ID, Ed25519 signature); fail closed on any missing/invalid/ambiguous event. Select every `completed` request, including requests completed after `T_restore`, and replay: repeat strictly `ERASE` in XTDB, confirm absence + block upload + compactor confirmation; repeat PostgreSQL cleanup, null erased profile fields and `organization_member_id`/`pseudonym_salt`, delete memberships only in that organization, recreate `erasure_tombstones` and completed `erasure_requests` state; destroy restored `subject_s3_keys` (`is_destroyed = true`, `dek_encrypted = NULL`); force-delete per-subject `xfeat-blobs` objects regardless of `pinned_until`; for `organization_purge`, delete the whole `organizations/<organization_id>/` prefix including `staging/` and complete teardown steps. The WORM ledger itself is append-only and is not modified by restore.
  5. Repair derived state and leases: reset `sync_watermarks` if inconsistent with XTDB, rebuild `projection_*` via Projector/Reconciler (mark affected runs `source_erased = true` if PITR shifted blob references), move unclosed `run_leases`/`claiming` rows to `ClaimReconciler`/`LeaseReaper`.
  6. Open traffic and record the actual RPO/RTO, reconciliation actions, external actions, and retention exceptions.
- **Profile RPO/RTO (`docs/process/dr-runbook.md`, `R7-DR-01`):** `team` RPO <= 5 min / RTO <= 30 min require continuous PostgreSQL WAL archiving, replicated Kafka (`acks=all`, correct `min.insync.replicas`/replication factor), S3 versioning, and a confirmed cross-store checkpoint; `single-node` RPO <= 5 min requires active continuous backup of PostgreSQL WAL and the XTDB `!Local` log to an independent medium/remote target with a control snapshot at least every 5 minutes (without an independent medium it displays the actual last backup point and does not promise host-loss recovery). The drill `mise run test:system:backup-restore` validates mechanics, not production cadence.

## Failure recovery runbooks

- **Failed per-organization log (`XTDB_SKIP_DBS`, verified on local-log secondary in XF-4):** stop all XTDB nodes; identify the failing database in startup logs and back up its storage if needed; start all nodes with `XTDB_SKIP_DBS=<database_name>` (or `skipDbs` config). The database becomes dormant: configuration stays in the primary block catalog, health is unaffected, other organizations stay readable and writable. To recover, fix the underlying log (restore local directory or recreate Kafka topic with its records), stop all nodes, remove `XTDB_SKIP_DBS`, restart. Permanent removal via `DETACH DATABASE <name>` while dormant is documented upstream but not exercised by XF-4 and is `[REQUIRES VERIFICATION]`; `XF-43`/`XF-9` own the storage/erase decision. Validate on the team Kafka/S3 profile (`XF-9`/`XF-60`).
- **Out-of-sync XTDB log with intact storage:** startup fails with an epoch/offset mismatch or empty log. Stop all nodes; determine current epoch; create a higher epoch (typically epoch + 1); optionally prepare a clean log topic/directory; update every node config; restart all together. Storage files remain; unindexed transactions are lost unless replayed. Always back up storage before epoch changes; epochs move forward only.
- **Failed `ATTACH` open:** treat as a fatal primary source-log incident; `XTDB_SKIP_TXS` does not skip attach messages. Preflight log/storage reachability; the source-log recovery runbook for a failed `ATTACH` is still an open follow-up cited by `XF-2.md` (`XF-21`/`XF-43`), and `XTDB_SKIP_TXS` does not cover attach messages.
- **Ingestion stopped:** restart or failover may clear temporary indexing errors; persistent deterministic protocol errors are rare; collect logs and follow the upstream troubleshooting runbook. Skipping transactions with `XTDB_SKIP_TXS` is atomic across all nodes and does not skip attach messages.

## Production gaps and safety rules

**Open production gaps (never present as complete):**

- Production pgwire TLS/mTLS, router credentials, and XTDB authentication; development config has no `authn` block and plaintext router/prototype (owners `XF-17`/`XF-60`).
- Production composite readiness and failover on team Kafka/S3; `/healthz/ready` did not return on an empty primary Kafka database (`XF-18`/`XF-30`/`XF-60`).
- Production Kafka durability/topic settings (pre-created source and replica topics, exactly one partition each, replication factor >= 3, `min.insync.replicas > 1`, `unclean.leader.election.enable=false`, `LogAppendTime`, retention sized for backups, persistent log directory); dev `autoCreateTopic: true` with single-broker Kafka `4.4.0` is only for development (`XF-60`, D9).
- Production purge orchestrator using signed roles and functions, shared `diskCache` wipe/restart or per-organization cache isolation, and deletion of XTDB prefixes/topics only after confirmed teardown (`XF-43`/`XF-60`).
- `ERASE` GC-retention boundary and physical purge SLA (GC horizon or prefix cleanup), plus re-verification of the `partitions: 2` teardown probe on upgrades (`XF-43`/`XF-9`, D2/D5).
- WORM production hardening: deployment readiness Object Lock preflight, separation of WORM credentials, denial of retention/legal-hold/delete-version/bypass permissions to the application writer, legal/privacy retention sign-off; ledger/audit fields remain potentially pseudonymous personal data, not "0 PII" (`XF-17`/`XF-43`/`XF-60`).
- Restore automation with signed roles/functions, `finalize_erased_user_if_orphaned`, and measured profile RPO/RTO restore drills (`XF-43`/`XF-60`).
- `XTDB_SKIP_DBS` on the team Kafka/S3 profile and its purge/restore interaction (`XF-9`/`XF-43`/`XF-60`).
- Multi-region XTDB HA is outside v1.0; no 2.2.2+ features until an explicit upgrade and re-verification; XTQL/ADBC/Flight SQL and analytical exports (`arrow-flight`) remain unused/post-v1.0.

**Safety rules:**

- Never delete S3 prefixes, Kafka topics, or cache files before confirmed teardown and recorded receipts.
- Never delete files from a shared `diskCache` under a running XTDB node; wipe and restart or isolate per organization.
- Never claim immediate physical destruction from `ERASE`; require absence queries, block upload, compactor metrics, and the GC/prefix-cleanup step for physical purge claims.
- Never use `UPDATE`/`DELETE` instead of `ERASE` for personal data; never erase `audit_events` by default.
- Never put secrets in XTDB documents, configuration, or logs; use `!Env`, PostgreSQL/OpenBao, or runtime secrets.
- Never rely on XTDB roles for tenant isolation, allow cross-database SQL in application code, permit direct tenant pgwire access in `shared_cluster`, or expose the unused Flight SQL port as an application dependency.
- Never set `storage_detached_at` on `DETACH` return; never restore the WORM bucket from a data backup; never open traffic before the Erasure Ledger replay completes.
- Always preserve `[REQUIRES VERIFICATION]` markers, use `mise run` tasks, and keep local docs/spikes authoritative over upstream `main` documentation.

## Owning tasks and local evidence

- Owning tasks: `XF-43` (subject `ERASE` and organization purge production implementation, GC horizon, purge orchestrator), `XF-9` (backup/restore, external Erasure Ledger, WORM drill; restricted go), `XF-60` (production deployment manifests, Kafka durability, restore automation, measured RPO/RTO), `XF-17` (tenant router/repository, pgwire router, WORM exporter), `XF-18` (Projector, Reconciler, leader leases, failover), with `XF-30`/`XF-21` for chaos readiness and source-log recovery.
- Local sources: `docs/architecture/data-and-storage.md`, `docs/architecture/security.md`, `docs/architecture/privacy-and-erasure.md`, `docs/adr/0002-xtdb-isolation-modes-and-worm-audit.md`, `docs/process/dr-runbook.md`, `docs/reference/sources.md`, `docs/reference/xtdb-upstream-deltas.md`, `docs/reference/database/xtdb-schema.sql`, `docs/reference/database/postgres-schema.sql`, `docs/domain-model.md`, `deploy/xtdb/config.yaml`, `deploy/docker-compose.dev.yml`, `crates/xfeat-xtdb/src/attach.rs`, `router.rs`, `pgwire_router.rs`, `client.rs`, `repository.rs`; spikes `docs/spikes/XF-2.md`, `XF-3.md`, `XF-4.md`, `XF-9.md`, `XF-14.md`, `XF-17.md`, `XF-18.md`.
- Pinned version, discrepancies, and traps: `references/xfeat-pinned-2.2.1.md`; hard guardrails: `references/xfeat-guardrails.md`.
